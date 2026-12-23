//! An isolated in-memory TCP-like network with named endpoints and finite buffers.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use crate::stream::MemoryStream;

const DEFAULT_BUFFER_CAPACITY: usize = 64 * 1024;
const DEFAULT_BACKLOG: usize = 16;
const FIRST_LISTENER_PORT: u16 = 40_000;
const FIRST_CLIENT_PORT: u16 = 49_152;
const LISTENER_PORT_COUNT: usize = (u16::MAX as usize - FIRST_LISTENER_PORT as usize) + 1;

#[derive(Debug)]
struct ConnectWaiter {
    token: u64,
    waker: Waker,
}

#[derive(Clone, Copy, Debug)]
struct WaiterRegistration {
    listener_token: u64,
    waiter_token: u64,
}

#[derive(Debug)]
struct ListenerSlot {
    token: u64,
    backlog: usize,
    pending: VecDeque<(MemoryStream, SocketAddr)>,
    accept_waker: Option<Waker>,
    connect_waiters: Vec<ConnectWaiter>,
}

#[derive(Debug)]
struct NetState {
    listeners: BTreeMap<SocketAddr, ListenerSlot>,
    next_listener_port: u16,
    next_client_port: u16,
    next_token: u64,
    next_waiter_token: u64,
}

impl NetState {
    fn new() -> Self {
        Self {
            listeners: BTreeMap::new(),
            next_listener_port: FIRST_LISTENER_PORT,
            next_client_port: FIRST_CLIENT_PORT,
            next_token: 0,
            next_waiter_token: 0,
        }
    }
}

/// An independent in-memory network address space.
///
/// Cloned handles share one address space. Different instances never connect to
/// each other. A listener must be bound before a client can connect; connecting
/// to an unbound address fails immediately with `ConnectionRefused`. Once the
/// accept backlog is full, connects remain pending until an accept makes room or
/// the listener is closed.
#[derive(Clone, Debug)]
pub struct MemoryNetwork {
    inner: Arc<Mutex<NetState>>,
    buffer_capacity: usize,
    backlog: usize,
}

impl Default for MemoryNetwork {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(NetState::new())),
            buffer_capacity: DEFAULT_BUFFER_CAPACITY,
            backlog: DEFAULT_BACKLOG,
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn wake_all(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

fn store_waker(slot: &mut Option<Waker>, waker: &Waker) {
    match slot {
        Some(existing) if existing.will_wake(waker) => {}
        _ => *slot = Some(waker.clone()),
    }
}

fn next_listener_port(port: u16) -> u16 {
    if port == u16::MAX {
        FIRST_LISTENER_PORT
    } else {
        port + 1
    }
}

impl MemoryNetwork {
    /// Creates an isolated network with default finite buffers and backlog.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an isolated network with a custom per-direction buffer bound.
    pub fn with_buffer_capacity(capacity: usize) -> Self {
        assert!(capacity > 0, "buffer capacity must be greater than zero");
        Self {
            buffer_capacity: capacity,
            ..Self::default()
        }
    }

    /// Sets the maximum number of completed-but-unaccepted connections.
    pub fn with_backlog(mut self, backlog: usize) -> Self {
        assert!(backlog > 0, "backlog must be greater than zero");
        self.backlog = backlog;
        self
    }

    /// The configured per-direction stream buffer bound.
    pub fn buffer_capacity(&self) -> usize {
        self.buffer_capacity
    }

    /// Binds a named endpoint.
    ///
    /// Port zero scans the listener port range `40000..=65535` from a rotating
    /// cursor and binds the first unused address deterministically inside this
    /// network instance. Explicit ports are bound exactly as supplied. Closing
    /// a listener releases its address for a later explicit or automatic bind;
    /// only a completely occupied range returns `AddrNotAvailable`.
    pub fn bind(&self, addr: SocketAddr) -> io::Result<(MemoryListener, SocketAddr)> {
        let mut state = lock(&self.inner);
        let bound = if addr.port() == 0 {
            let mut port = state.next_listener_port;
            let mut selected = None;
            for _ in 0..LISTENER_PORT_COUNT {
                let mut candidate = addr;
                candidate.set_port(port);
                if !state.listeners.contains_key(&candidate) {
                    selected = Some((candidate, next_listener_port(port)));
                    break;
                }
                port = next_listener_port(port);
            }
            // Commit the cursor only after finding a port. A failed scan must
            // not move it or wrap onto an occupied endpoint.
            let (candidate, following) = selected
                .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no ports left"))?;
            state.next_listener_port = following;
            candidate
        } else {
            addr
        };
        if state.listeners.contains_key(&bound) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("memory address already in use: {bound}"),
            ));
        }
        state.next_token = state.next_token.wrapping_add(1);
        let token = state.next_token;
        state.listeners.insert(
            bound,
            ListenerSlot {
                token,
                backlog: self.backlog,
                pending: VecDeque::new(),
                accept_waker: None,
                connect_waiters: Vec::new(),
            },
        );
        Ok((
            MemoryListener {
                inner: Arc::clone(&self.inner),
                addr: bound,
                token,
            },
            bound,
        ))
    }

    /// Connects to a bound listener in this network, returning a pending future
    /// while the accept backlog is full.
    pub fn connect(&self, addr: SocketAddr) -> Connect {
        Connect {
            inner: Arc::clone(&self.inner),
            addr,
            buffer_capacity: self.buffer_capacity,
            waiter: None,
        }
    }
}

/// A bound in-memory listener. Dropping it closes the listener and wakes waiters.
#[derive(Debug)]
pub struct MemoryListener {
    inner: Arc<Mutex<NetState>>,
    addr: SocketAddr,
    token: u64,
}

impl MemoryListener {
    /// The address this listener is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Waits for one client connection accepted from the FIFO backlog.
    pub fn accept(&self) -> Accept<'_> {
        Accept {
            inner: Arc::clone(&self.inner),
            addr: self.addr,
            token: self.token,
            _marker: PhantomData,
        }
    }
}

impl Drop for MemoryListener {
    fn drop(&mut self) {
        let mut wakers = Vec::new();
        {
            let mut state = lock(&self.inner);
            if state
                .listeners
                .get(&self.addr)
                .is_some_and(|slot| slot.token == self.token)
            {
                if let Some(mut slot) = state.listeners.remove(&self.addr) {
                    wakers.extend(slot.accept_waker.take());
                    wakers.extend(slot.connect_waiters.into_iter().map(|waiter| waiter.waker));
                    // `slot.pending` closes queued streams as it is dropped.
                }
            }
        }
        wake_all(wakers);
    }
}

/// Future returned by [`MemoryListener::accept`].
pub struct Accept<'a> {
    inner: Arc<Mutex<NetState>>,
    addr: SocketAddr,
    token: u64,
    _marker: PhantomData<&'a MemoryListener>,
}

impl Future for Accept<'_> {
    type Output = io::Result<(MemoryStream, SocketAddr)>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = lock(&this.inner);
        let Some(slot) = state.listeners.get_mut(&this.addr) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("memory listener is closed: {}", this.addr),
            )));
        };
        if slot.token != this.token {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "memory listener was replaced",
            )));
        }
        if let Some((stream, peer)) = slot.pending.pop_front() {
            slot.accept_waker = None;
            let waiters = std::mem::take(&mut slot.connect_waiters)
                .into_iter()
                .map(|waiter| waiter.waker)
                .collect();
            drop(state);
            wake_all(waiters);
            return Poll::Ready(Ok((stream, peer)));
        }
        store_waker(&mut slot.accept_waker, cx.waker());
        Poll::Pending
    }
}

/// Future returned by [`MemoryNetwork::connect`].
///
/// While the accept backlog is full, dropping this future cancels the pending
/// connect and detaches its wake registration without advancing the client
/// port cursor. Re-polling with another waker replaces this future's own
/// registration rather than accumulating stale wakers.
pub struct Connect {
    inner: Arc<Mutex<NetState>>,
    addr: SocketAddr,
    buffer_capacity: usize,
    waiter: Option<WaiterRegistration>,
}

fn refused(addr: SocketAddr) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionRefused,
        format!("connection refused: {addr}"),
    )
}

impl Future for Connect {
    type Output = io::Result<MemoryStream>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut guard = lock(&this.inner);
        let NetState {
            listeners,
            next_client_port,
            next_waiter_token,
            ..
        } = &mut *guard;
        let client_port = *next_client_port;
        let Some(slot) = listeners.get_mut(&this.addr) else {
            this.waiter = None;
            return Poll::Ready(Err(refused(this.addr)));
        };
        if slot.pending.len() >= slot.backlog {
            let listener_token = slot.token;
            let existing = this
                .waiter
                .filter(|registration| registration.listener_token == listener_token)
                .and_then(|registration| {
                    let waiter_token = registration.waiter_token;
                    slot.connect_waiters
                        .iter_mut()
                        .find(|entry| entry.token == waiter_token)
                        .map(|entry| (waiter_token, entry))
                });
            let waiter_token = if let Some((waiter_token, entry)) = existing {
                if !entry.waker.will_wake(cx.waker()) {
                    entry.waker.clone_from(cx.waker());
                }
                waiter_token
            } else {
                *next_waiter_token = (*next_waiter_token).wrapping_add(1);
                let waiter_token = *next_waiter_token;
                slot.connect_waiters.push(ConnectWaiter {
                    token: waiter_token,
                    waker: cx.waker().clone(),
                });
                waiter_token
            };
            this.waiter = Some(WaiterRegistration {
                listener_token,
                waiter_token,
            });
            return Poll::Pending;
        }
        if let Some(registration) = this.waiter.take() {
            if registration.listener_token == slot.token {
                slot.connect_waiters
                    .retain(|entry| entry.token != registration.waiter_token);
            }
        }
        let accept_waker = slot.accept_waker.take();
        let (client, server) = MemoryStream::pair(this.buffer_capacity);
        let peer_ip = if this.addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        };
        let peer = SocketAddr::new(peer_ip, client_port);
        slot.pending.push_back((server, peer));
        *next_client_port = if client_port == u16::MAX {
            FIRST_CLIENT_PORT
        } else {
            client_port + 1
        };
        drop(guard);
        if let Some(waker) = accept_waker {
            waker.wake();
        }
        Poll::Ready(Ok(client))
    }
}

impl Drop for Connect {
    fn drop(&mut self) {
        let Some(registration) = self.waiter.take() else {
            return;
        };
        let mut state = lock(&self.inner);
        let Some(slot) = state.listeners.get_mut(&self.addr) else {
            return;
        };
        if slot.token == registration.listener_token {
            slot.connect_waiters
                .retain(|entry| entry.token != registration.waiter_token);
        }
    }
}
