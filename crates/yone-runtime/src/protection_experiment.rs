//! Isolated, unwired experiment for card 05's outbound protection contract.
//!
//! This module exists only in test builds until a production host-protection
//! contract/ABI is reviewed and approved. It defines no OS socket protection,
//! no FFI, no runtime wiring and no fallback: a simulated host must explicitly
//! confirm each socket before the simulated network may record a first packet.
//! The egress inventory and approval questions live in the bilingual proposal.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use tokio::sync::{oneshot, Notify};

static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressPurpose {
    DirectTcp,
    NamedTcp,
    NamedTls,
    WebSocket,
    DnsUdp,
    DnsTcp,
    DnsTls,
    DnsHttps,
    HealthProbe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectionRequest {
    pub instance_id: u64,
    pub socket_id: u64,
    pub generation: u64,
    pub purpose: EgressPurpose,
}

/// Single-use capability token carrying the issuing instance and generation.
/// Operations validate instance, generation and one-time state; copying the
/// value does not duplicate authority and cannot confirm a different socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectionPermit {
    pub instance_id: u64,
    pub socket_id: u64,
    pub generation: u64,
    pub purpose: EgressPurpose,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionError {
    QueueFull,
    InvalidGeneration,
    UnknownSocket,
    StaleConfirmation,
    Rejected,
    TimedOut,
    Cancelled,
    StalePermit,
    DuplicateDecision,
}

impl std::fmt::Display for ProtectionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl std::error::Error for ProtectionError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtectionEvent {
    Created(ProtectionRequest),
    Requested(ProtectionRequest),
    Confirmed(ProtectionPermit),
    Connected(ProtectionPermit),
    Released(ProtectionPermit),
    Rejected(u64),
    TimedOut(u64),
    Cancelled(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PermitState {
    Confirmed,
    Used,
    Released,
}

struct Pending {
    request: ProtectionRequest,
    decision: oneshot::Sender<Result<ProtectionPermit, ProtectionError>>,
}

struct HostState {
    instance_id: u64,
    generation: u64,
    next_socket: u64,
    pending: HashMap<u64, Pending>,
    confirmed: HashMap<u64, PermitState>,
    events: Vec<ProtectionEvent>,
}

pub struct SimulatedProtectionHost {
    max_pending: usize,
    state: Mutex<HostState>,
    changed: Notify,
}

impl SimulatedProtectionHost {
    pub fn new(generation: u64, max_pending: usize) -> Self {
        assert!(generation > 0 && max_pending > 0);
        Self {
            max_pending,
            state: Mutex::new(HostState {
                instance_id: NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed),
                generation,
                next_socket: 1,
                pending: HashMap::new(),
                confirmed: HashMap::new(),
                events: Vec::new(),
            }),
            changed: Notify::new(),
        }
    }

    pub fn instance_id(&self) -> u64 {
        self.state.lock().unwrap().instance_id
    }

    pub fn create_socket(&self, purpose: EgressPurpose) -> ProtectionRequest {
        let mut state = self.state.lock().unwrap();
        let request = ProtectionRequest {
            instance_id: state.instance_id,
            socket_id: state.next_socket,
            generation: state.generation,
            purpose,
        };
        state.next_socket = state.next_socket.saturating_add(1);
        state.events.push(ProtectionEvent::Created(request));
        request
    }

    pub fn current_generation(&self) -> u64 {
        self.state.lock().unwrap().generation
    }

    pub fn pending_count(&self) -> usize {
        self.state.lock().unwrap().pending.len()
    }

    pub fn events(&self) -> Vec<ProtectionEvent> {
        self.state.lock().unwrap().events.clone()
    }

    pub async fn wait_for_pending(&self, count: usize) {
        loop {
            if self.pending_count() >= count {
                return;
            }
            self.changed.notified().await;
        }
    }

    pub async fn request_protection(
        &self,
        request: ProtectionRequest,
    ) -> Result<ProtectionPermit, ProtectionError> {
        let (sender, receiver) = oneshot::channel();
        {
            let mut state = self.state.lock().unwrap();
            if request.instance_id != state.instance_id {
                return Err(ProtectionError::UnknownSocket);
            }
            if request.generation != state.generation {
                return Err(ProtectionError::StaleConfirmation);
            }
            if state.pending.len() >= self.max_pending {
                return Err(ProtectionError::QueueFull);
            }
            if state.pending.contains_key(&request.socket_id)
                || state.confirmed.contains_key(&request.socket_id)
            {
                return Err(ProtectionError::DuplicateDecision);
            }
            state.events.push(ProtectionEvent::Requested(request));
            state.pending.insert(
                request.socket_id,
                Pending {
                    request,
                    decision: sender,
                },
            );
        }
        self.changed.notify_waiters();
        struct PendingCleanup<'a> {
            host: &'a SimulatedProtectionHost,
            socket_id: u64,
        }
        impl Drop for PendingCleanup<'_> {
            fn drop(&mut self) {
                let removed = {
                    let mut state = self.host.state.lock().unwrap();
                    let removed = state.pending.remove(&self.socket_id).is_some();
                    if removed {
                        state
                            .events
                            .push(ProtectionEvent::Cancelled(self.socket_id));
                    }
                    removed
                };
                if removed {
                    self.host.changed.notify_waiters();
                }
            }
        }
        let _cleanup = PendingCleanup {
            host: self,
            socket_id: request.socket_id,
        };
        match receiver.await {
            Ok(result) => result,
            Err(_) => Err(ProtectionError::Cancelled),
        }
    }

    pub fn approve(&self, socket_id: u64) -> Result<(), ProtectionError> {
        let mut state = self.state.lock().unwrap();
        let Some(pending) = state.pending.remove(&socket_id) else {
            return Err(if socket_id < state.next_socket {
                ProtectionError::StaleConfirmation
            } else {
                ProtectionError::UnknownSocket
            });
        };
        if pending.request.instance_id != state.instance_id
            || pending.request.generation != state.generation
        {
            return Err(ProtectionError::StaleConfirmation);
        }
        let permit = ProtectionPermit {
            instance_id: state.instance_id,
            socket_id,
            generation: pending.request.generation,
            purpose: pending.request.purpose,
        };
        state.events.push(ProtectionEvent::Confirmed(permit));
        state.confirmed.insert(socket_id, PermitState::Confirmed);
        if pending.decision.send(Ok(permit)).is_err() {
            state.confirmed.remove(&socket_id);
            state.events.push(ProtectionEvent::Cancelled(socket_id));
            return Err(ProtectionError::Cancelled);
        }
        Ok(())
    }

    pub fn reject(&self, socket_id: u64) -> Result<(), ProtectionError> {
        let mut state = self.state.lock().unwrap();
        let Some(pending) = state.pending.remove(&socket_id) else {
            return Err(ProtectionError::StaleConfirmation);
        };
        state.events.push(ProtectionEvent::Rejected(socket_id));
        let _ = pending.decision.send(Err(ProtectionError::Rejected));
        Ok(())
    }

    pub fn timeout(&self, socket_id: u64) -> Result<(), ProtectionError> {
        let mut state = self.state.lock().unwrap();
        let Some(pending) = state.pending.remove(&socket_id) else {
            return Err(ProtectionError::StaleConfirmation);
        };
        state.events.push(ProtectionEvent::TimedOut(socket_id));
        let _ = pending.decision.send(Err(ProtectionError::TimedOut));
        Ok(())
    }

    pub fn cancel_generation(&self, generation: u64) -> Result<(), ProtectionError> {
        if generation == 0 {
            return Err(ProtectionError::InvalidGeneration);
        }
        let mut state = self.state.lock().unwrap();
        if generation <= state.generation {
            return Err(ProtectionError::InvalidGeneration);
        }
        state.generation = generation;
        state.confirmed.clear();
        let pending = std::mem::take(&mut state.pending);
        for (id, entry) in pending {
            state.events.push(ProtectionEvent::Cancelled(id));
            let _ = entry.decision.send(Err(ProtectionError::Cancelled));
        }
        Ok(())
    }

    /// The simulated network records a connection/first packet only once for
    /// a single-use confirmed permit belonging to this instance and generation.
    pub fn connect_and_send_first_packet(
        &self,
        permit: ProtectionPermit,
    ) -> Result<(), ProtectionError> {
        let mut state = self.state.lock().unwrap();
        if permit.instance_id != state.instance_id
            || permit.generation != state.generation
            || state.confirmed.get(&permit.socket_id) != Some(&PermitState::Confirmed)
        {
            return Err(ProtectionError::StalePermit);
        }
        state.confirmed.insert(permit.socket_id, PermitState::Used);
        state.events.push(ProtectionEvent::Connected(permit));
        Ok(())
    }

    pub fn release(&self, permit: ProtectionPermit) -> Result<(), ProtectionError> {
        let mut state = self.state.lock().unwrap();
        if permit.instance_id != state.instance_id
            || permit.generation != state.generation
            || state.confirmed.get(&permit.socket_id) != Some(&PermitState::Used)
        {
            return Err(ProtectionError::StalePermit);
        }
        state
            .confirmed
            .insert(permit.socket_id, PermitState::Released);
        state.events.push(ProtectionEvent::Released(permit));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn barrier_prevents_network_until_explicit_host_confirmation() {
        let host = Arc::new(SimulatedProtectionHost::new(1, 4));
        let request = host.create_socket(EgressPurpose::NamedTls);
        let h = Arc::clone(&host);
        let worker = tokio::spawn(async move {
            let permit = h.request_protection(request).await?;
            h.connect_and_send_first_packet(permit)?;
            h.release(permit)
        });
        host.wait_for_pending(1).await;
        assert!(!worker.is_finished());
        assert!(!host
            .events()
            .iter()
            .any(|event| matches!(event, ProtectionEvent::Connected(_))));
        host.approve(request.socket_id).unwrap();
        assert_eq!(worker.await.unwrap(), Ok(()));
        let events = host.events();
        let confirmed = events
            .iter()
            .position(|event| matches!(event, ProtectionEvent::Confirmed(_)))
            .unwrap();
        let connected = events
            .iter()
            .position(|event| matches!(event, ProtectionEvent::Connected(_)))
            .unwrap();
        let released = events
            .iter()
            .position(|event| matches!(event, ProtectionEvent::Released(_)))
            .unwrap();
        assert!(confirmed < connected && connected < released);
        assert_eq!(host.pending_count(), 0);
    }

    #[tokio::test]
    async fn rejection_timeout_and_queue_bound_leave_no_network_or_pending_socket() {
        let host = Arc::new(SimulatedProtectionHost::new(1, 2));
        let first = host.create_socket(EgressPurpose::DnsUdp);
        let second = host.create_socket(EgressPurpose::DirectTcp);
        let third = host.create_socket(EgressPurpose::HealthProbe);
        let h1 = Arc::clone(&host);
        let task1 = tokio::spawn(async move { h1.request_protection(first).await });
        let h2 = Arc::clone(&host);
        let task2 = tokio::spawn(async move { h2.request_protection(second).await });
        host.wait_for_pending(2).await;
        assert_eq!(
            host.request_protection(third).await,
            Err(ProtectionError::QueueFull)
        );
        host.reject(first.socket_id).unwrap();
        assert_eq!(task1.await.unwrap(), Err(ProtectionError::Rejected));
        host.timeout(second.socket_id).unwrap();
        assert_eq!(task2.await.unwrap(), Err(ProtectionError::TimedOut));
        assert_eq!(host.pending_count(), 0);
        assert!(!host
            .events()
            .iter()
            .any(|event| matches!(event, ProtectionEvent::Connected(_))));
        assert_eq!(
            host.approve(first.socket_id),
            Err(ProtectionError::StaleConfirmation)
        );
        assert_eq!(
            host.reject(second.socket_id),
            Err(ProtectionError::StaleConfirmation)
        );
    }

    #[tokio::test]
    async fn generation_rollover_voids_old_confirmations_and_supports_new_rounds() {
        let host = Arc::new(SimulatedProtectionHost::new(1, 2));
        let old = host.create_socket(EgressPurpose::DirectTcp);
        let h = Arc::clone(&host);
        let old_task = tokio::spawn(async move { h.request_protection(old).await });
        host.wait_for_pending(1).await;
        host.cancel_generation(2).unwrap();
        assert_eq!(old_task.await.unwrap(), Err(ProtectionError::Cancelled));
        assert_eq!(
            host.approve(old.socket_id),
            Err(ProtectionError::StaleConfirmation)
        );
        let new_request = host.create_socket(EgressPurpose::NamedTcp);
        assert_eq!(new_request.generation, 2);
        assert!(new_request.socket_id > old.socket_id);
        let h = Arc::clone(&host);
        let new_task = tokio::spawn(async move { h.request_protection(new_request).await });
        host.wait_for_pending(1).await;
        host.approve(new_request.socket_id).unwrap();
        let permit = new_task.await.unwrap().unwrap();
        host.connect_and_send_first_packet(permit).unwrap();
        host.cancel_generation(3).unwrap();
        assert_eq!(
            host.connect_and_send_first_packet(permit),
            Err(ProtectionError::StalePermit)
        );
        assert_eq!(host.release(permit), Err(ProtectionError::StalePermit));
    }

    #[tokio::test]
    async fn two_hosts_and_one_hundred_rejection_rounds_reclaim_all_pending_state() {
        let first = Arc::new(SimulatedProtectionHost::new(1, 4));
        let second = Arc::new(SimulatedProtectionHost::new(1, 4));
        let s = Arc::clone(&second);
        let second_task = tokio::spawn(async move {
            let request = s.create_socket(EgressPurpose::DnsTcp);
            let permit = s.request_protection(request).await?;
            s.connect_and_send_first_packet(permit)?;
            s.release(permit)
        });
        second.wait_for_pending(1).await;
        for _ in 0..100 {
            let request = first.create_socket(EgressPurpose::WebSocket);
            let h = Arc::clone(&first);
            let task = tokio::spawn(async move { h.request_protection(request).await });
            first.wait_for_pending(1).await;
            assert_eq!(second.pending_count(), 1);
            first.reject(request.socket_id).unwrap();
            assert_eq!(task.await.unwrap(), Err(ProtectionError::Rejected));
            assert_eq!(first.pending_count(), 0);
        }
        let ok = first.create_socket(EgressPurpose::DnsTls);
        let h = Arc::clone(&first);
        let ok_task = tokio::spawn(async move { h.request_protection(ok).await });
        first.wait_for_pending(1).await;
        first.approve(ok.socket_id).unwrap();
        let permit = ok_task.await.unwrap().unwrap();
        first.connect_and_send_first_packet(permit).unwrap();
        first.release(permit).unwrap();
        assert_eq!(first.pending_count(), 0);
        assert_eq!(
            second
                .events()
                .iter()
                .filter(|e| matches!(e, ProtectionEvent::Connected(_)))
                .count(),
            0
        );
        let _extra = second.create_socket(EgressPurpose::DnsHttps);
        second.cancel_generation(2).unwrap();
        assert_eq!(second.pending_count(), 0);
        assert!(second_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn real_loopback_connection_is_opened_only_after_confirmation() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let host = Arc::new(SimulatedProtectionHost::new(1, 1));
        let request = host.create_socket(EgressPurpose::DirectTcp);
        let h = Arc::clone(&host);
        let h2 = Arc::clone(&host);
        let task = tokio::spawn(async move {
            let permit = h.request_protection(request).await?;
            let stream = tokio::time::timeout(
                Duration::from_secs(2),
                tokio::net::TcpStream::connect(address),
            )
            .await
            .map_err(|_| ProtectionError::TimedOut)??;
            h2.connect_and_send_first_packet(permit)?;
            h2.release(permit)?;
            drop(stream);
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        });
        host.wait_for_pending(1).await;
        assert!(!host
            .events()
            .iter()
            .any(|e| matches!(e, ProtectionEvent::Connected(_))));
        host.approve(request.socket_id).unwrap();
        let accepted = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        drop(accepted);
        task.await.unwrap().unwrap();
        let events = host.events();
        let c = events
            .iter()
            .position(|e| matches!(e, ProtectionEvent::Confirmed(_)))
            .unwrap();
        let n = events
            .iter()
            .position(|e| matches!(e, ProtectionEvent::Connected(_)))
            .unwrap();
        assert!(c < n);
    }

    #[tokio::test]
    async fn cross_instance_used_after_release_and_double_release_are_rejected() {
        let a = Arc::new(SimulatedProtectionHost::new(1, 2));
        let b = SimulatedProtectionHost::new(1, 2);
        let req = a.create_socket(EgressPurpose::DirectTcp);
        let h = Arc::clone(&a);
        let task = tokio::spawn(async move { h.request_protection(req).await });
        a.wait_for_pending(1).await;
        a.approve(req.socket_id).unwrap();
        let permit = task.await.unwrap().unwrap();
        assert!(b.connect_and_send_first_packet(permit).is_err());
        a.connect_and_send_first_packet(permit).unwrap();
        a.release(permit).unwrap();
        assert!(a.connect_and_send_first_packet(permit).is_err());
        assert!(a.release(permit).is_err());
    }

    #[tokio::test]
    async fn aborting_pending_request_removes_all_pending_state() {
        let a = Arc::new(SimulatedProtectionHost::new(1, 1));
        let req = a.create_socket(EgressPurpose::DnsUdp);
        let h = Arc::clone(&a);
        let task = tokio::spawn(async move { h.request_protection(req).await });
        a.wait_for_pending(1).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(a.pending_count(), 0);
        assert_eq!(
            a.approve(req.socket_id),
            Err(ProtectionError::StaleConfirmation)
        );
    }
}
