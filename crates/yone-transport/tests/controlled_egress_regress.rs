#[cfg(feature = "controlled-egress")]
mod enabled {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use yone_transport::controlled_egress::{
        connect_tcp_addr, connect_tcp_addr_with_context, connect_udp_addr_with_context, scope,
        ControlledNetwork, EgressPurpose, ProtectionError,
    };

    /// E1. The approval deadline is an absolute instant captured at
    /// registration, so a scheduler that never polled the timeout can never let
    /// an expired approval take effect, and an approval that expires before the
    /// owner consumes it can never take effect either. Every expired request is
    /// reclaimed exactly once and never reaches the peer.
    #[tokio::test(flavor = "current_thread")]
    async fn absolute_approval_deadline_holds_without_a_scheduler_poll() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Before the deadline an approval still takes effect.
        let early = Arc::new(ControlledNetwork::with_limits(
            4,
            Duration::from_millis(400),
        ));
        let e = early.clone();
        let early_task = tokio::spawn(scope(e, async move {
            connect_tcp_addr(addr, EgressPurpose::DirectTcp).await
        }));
        early.wait_for_pending(1).await;
        let early_id = early.pending_requests()[0].socket_id;
        early.approve(early_id).unwrap();
        let (_server, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("an approval granted before the deadline must connect")
            .unwrap();
        let stream = tokio::time::timeout(Duration::from_secs(2), early_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        drop(stream);
        assert_eq!(early.stats().connected, 1);
        assert_eq!(early.stats().held_sockets, 0);

        // The deadline is absolute: the single-threaded runtime is blocked for
        // the whole window, so the timeout future was never polled and only the
        // captured deadline can refuse the late approval.
        let strict = Arc::new(ControlledNetwork::with_limits(4, Duration::from_millis(25)));
        let s = strict.clone();
        let late_task = tokio::spawn(scope(s, async move {
            connect_tcp_addr(addr, EgressPurpose::DirectTcp).await
        }));
        strict.wait_for_pending(1).await;
        let late_id = strict.pending_requests()[0].socket_id;
        std::thread::sleep(Duration::from_millis(110));
        assert!(
            strict.approve(late_id).is_err(),
            "an approval granted after the absolute deadline must be refused"
        );
        assert!(
            strict.approve(late_id).is_err(),
            "a repeated approval on an expired request must stay refused"
        );
        let late = tokio::time::timeout(Duration::from_secs(2), late_task)
            .await
            .unwrap()
            .unwrap();
        assert!(late.is_err(), "an expired approval must never connect");
        assert!(
            tokio::time::timeout(Duration::from_millis(350), listener.accept())
                .await
                .is_err(),
            "an expired approval must never reach the peer"
        );
        let stats = strict.stats();
        assert_eq!(stats.approved, 0);
        assert_eq!(stats.connected, 0);
        assert_eq!(stats.timed_out, 1);
        assert_eq!(
            stats.reclaimed, 1,
            "an expired request is reclaimed exactly once"
        );
        assert_eq!(stats.pending, 0);
        assert_eq!(stats.held_sockets, 0);

        // An approval granted in time but consumed only after the deadline
        // must not take effect either.
        let parked = Arc::new(ControlledNetwork::with_limits(4, Duration::from_millis(25)));
        let p = parked.clone();
        let parked_task = tokio::spawn(scope(p, async move {
            connect_tcp_addr(addr, EgressPurpose::DirectTcp).await
        }));
        parked.wait_for_pending(1).await;
        let parked_id = parked.pending_requests()[0].socket_id;
        parked.approve(parked_id).unwrap();
        std::thread::sleep(Duration::from_millis(110));
        let consumed = tokio::time::timeout(Duration::from_secs(2), parked_task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            consumed.is_err(),
            "an approval consumed after its deadline must not connect"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(350), listener.accept())
                .await
                .is_err(),
            "an approval consumed after its deadline must never reach the peer"
        );
        let stats = parked.stats();
        assert_eq!(stats.connected, 0);
        assert_eq!(stats.timed_out, 1);
        assert_eq!(stats.reclaimed, 1);
        assert_eq!(stats.pending, 0);
        assert_eq!(stats.held_sockets, 0);

        // Queue delay: the request decided in time still succeeds, while the
        // request whose decision arrives after its own deadline is refused.
        let queued = Arc::new(ControlledNetwork::with_limits(
            4,
            Duration::from_millis(200),
        ));
        let q1 = queued.clone();
        let q2 = queued.clone();
        let first = tokio::spawn(scope(q1, async move {
            connect_tcp_addr(addr, EgressPurpose::NamedTcp).await
        }));
        let second = tokio::spawn(scope(q2, async move {
            connect_tcp_addr(addr, EgressPurpose::NamedTcp).await
        }));
        queued.wait_for_pending(2).await;
        let ids: Vec<u64> = queued
            .pending_requests()
            .iter()
            .map(|request| request.socket_id)
            .collect();
        assert_eq!(ids.len(), 2);
        queued.approve(ids[0]).unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        let (_accepted, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("the request decided in time must connect")
            .unwrap();
        std::thread::sleep(Duration::from_millis(260));
        assert!(
            queued.approve(ids[1]).is_err(),
            "a decision that arrives after the deadline must be refused"
        );
        let mut succeeded = 0;
        let mut refused = 0;
        for task in [first, second] {
            match tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
            {
                Ok(stream) => {
                    succeeded += 1;
                    drop(stream);
                }
                Err(_) => refused += 1,
            }
        }
        assert_eq!((succeeded, refused), (1, 1));
        assert!(
            tokio::time::timeout(Duration::from_millis(350), listener.accept())
                .await
                .is_err(),
            "the late approval must never reach the peer"
        );
        let stats = queued.stats();
        assert_eq!(stats.connected, 1);
        assert_eq!(stats.timed_out, 1);
        assert_eq!(stats.reclaimed, 1);
        assert_eq!(stats.released_sockets, 1);
        assert_eq!(stats.pending, 0);
        assert_eq!(stats.held_sockets, 0);
    }

    /// E2. Only the current owner may publish one legitimate new candidate,
    /// exactly once. A retired epoch can never be republished, and replays,
    /// out-of-order completions, foreign epochs and pre-stop candidates are
    /// refused without disturbing the published epoch or its pending requests.
    #[tokio::test(flavor = "current_thread")]
    async fn retired_epoch_never_republishes_and_candidates_publish_once() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // A socket approved under a retired epoch stays dead, and the retired
        // epoch itself can never be published again.
        let network = Arc::new(ControlledNetwork::new());
        let old = network.allocate_generation(1);
        network.activate_epoch(&old, true).unwrap();
        let old_ctx = old.clone();
        let udp_task = tokio::spawn(async move {
            connect_udp_addr_with_context(&old_ctx, peer_addr, EgressPurpose::DnsUdp).await
        });
        network.wait_for_pending(1).await;
        let udp_id = network.pending_requests()[0].socket_id;
        network.approve(udp_id).unwrap();
        let socket = tokio::time::timeout(Duration::from_secs(2), udp_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        network.advance_generation(2);
        assert!(
            socket.send(b"old").await.is_err(),
            "a socket of a retired epoch must not send"
        );
        assert!(
            matches!(
                network.activate_epoch(&old, false),
                Err(ProtectionError::StaleGeneration)
            ),
            "a retired epoch must never be published again"
        );
        assert!(
            socket.send(b"late").await.is_err(),
            "a republished retired epoch must not revive its socket"
        );
        let mut buf = [0u8; 16];
        assert!(
            tokio::time::timeout(Duration::from_millis(350), peer.recv_from(&mut buf))
                .await
                .is_err(),
            "a retired epoch must never deliver a datagram"
        );
        drop(socket);

        // A candidate may be published exactly once.
        let cand = network.allocate_generation(3);
        network.activate_epoch(&cand, false).unwrap();
        assert!(
            network.activate_epoch(&cand, false).is_err(),
            "a candidate may only be published once"
        );

        // Out-of-order completion and foreign epochs are refused and never
        // disturb the published epoch or its pending requests.
        let older = network.allocate_generation(4);
        let newer = network.allocate_generation(5);
        network.activate_epoch(&newer, false).unwrap();
        let foreign_net = Arc::new(ControlledNetwork::new());
        let foreign = foreign_net.allocate_generation(9);
        let n = network.clone();
        let pending_task = tokio::spawn(scope(n, async move {
            connect_tcp_addr(addr, EgressPurpose::DirectTcp).await
        }));
        network.wait_for_pending(1).await;
        let pending_id = network.pending_requests()[0].socket_id;
        let before = network.context_snapshot();
        assert!(
            network.activate_epoch(&older, false).is_err(),
            "an out-of-order candidate must be refused"
        );
        assert!(
            network.activate_epoch(&cand, false).is_err(),
            "a replayed candidate must be refused"
        );
        assert!(
            network.activate_epoch(&foreign, false).is_err(),
            "a foreign epoch must be refused"
        );
        let after = network.context_snapshot();
        assert_eq!(before.config_generation(), after.config_generation());
        assert_eq!(before.network_generation(), after.network_generation());
        assert_eq!(
            network.pending_count(),
            1,
            "a refused publication must not cancel a pending request"
        );
        assert_eq!(network.stats().cancelled, 0);
        network.approve(pending_id).unwrap();
        let (_server, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let stream = tokio::time::timeout(Duration::from_secs(2), pending_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        drop(stream);

        // A candidate reserved before a stop can never clear the stopped state;
        // only a candidate reserved after the stop may publish again.
        let pre_stop = network.allocate_generation(6);
        network.stop();
        assert!(
            network.activate_epoch(&pre_stop, false).is_err(),
            "a pre-stop candidate must be refused"
        );
        assert!(
            network.activate_epoch(&pre_stop, true).is_err(),
            "a pre-stop candidate must not clear the stopped state"
        );
        let n = network.clone();
        let denied = scope(n, connect_tcp_addr(addr, EgressPurpose::DirectTcp)).await;
        assert!(
            denied.is_err(),
            "a stopped network must refuse new requests"
        );
        let post_stop = network.allocate_generation(7);
        network.activate_epoch(&post_stop, true).unwrap();
        let n = network.clone();
        let revived = tokio::spawn(scope(n, async move {
            connect_tcp_addr(addr, EgressPurpose::DirectTcp).await
        }));
        network.wait_for_pending(1).await;
        let revived_id = network.pending_requests()[0].socket_id;
        network.approve(revived_id).unwrap();
        let (_server, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let stream = tokio::time::timeout(Duration::from_secs(2), revived)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        drop(stream);

        // The same Arc handed to a second engine instance is refused, and a
        // foreign engine can never reserve an epoch on it.
        let shared = Arc::new(ControlledNetwork::new());
        assert!(shared.try_bind_engine(11));
        assert!(
            !shared.try_bind_engine(12),
            "a second engine instance must not take over the network"
        );
        assert!(shared.try_bind_engine(11), "the owning engine may restart");
        assert!(
            shared.try_allocate_generation(12, 1).is_err(),
            "a foreign engine must not reserve an epoch"
        );
        let owned = shared.try_allocate_generation(11, 1).unwrap();
        shared.activate_epoch(&owned, true).unwrap();
        shared.stop();
        let n = shared.clone();
        let after_stop = scope(n, connect_tcp_addr(addr, EgressPurpose::DirectTcp)).await;
        assert!(
            after_stop.is_err(),
            "a stopped shared network must refuse the second instance"
        );
    }

    /// E3. A parked UDP receive is woken by an applicable revocation or stop
    /// without an outer timeout, without busy polling and without a datagram
    /// from the peer, and a datagram that arrives late is never delivered.
    #[tokio::test(flavor = "current_thread")]
    async fn forced_revocation_wakes_parked_udp_receive_and_drops_late_bytes() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let network = Arc::new(ControlledNetwork::new());
        let ctx = network.allocate_generation(1);
        network.activate_epoch(&ctx, true).unwrap();
        let c = ctx.clone();
        let task = tokio::spawn(async move {
            let socket =
                connect_udp_addr_with_context(&c, peer_addr, EgressPurpose::DnsUdp).await?;
            let mut buf = [0u8; 16];
            let result = socket.recv(&mut buf).await;
            Ok::<_, std::io::Error>((socket, result))
        });
        network.wait_for_pending(1).await;
        let id = network.pending_requests()[0].socket_id;
        network.approve(id).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(network.stats().held_sockets, 1);
        network.revoke_all();
        let (socket, result) = tokio::time::timeout(Duration::from_millis(350), task)
            .await
            .expect("a parked receive must be woken by forced revocation")
            .unwrap()
            .unwrap();
        assert!(result.is_err(), "a revoked receive must not deliver bytes");
        let text = result.unwrap_err().to_string();
        assert!(text.contains("REVOKED"), "unexpected error: {text}");
        // A datagram that arrives after the revocation is never delivered.
        peer.send_to(b"late", socket.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        assert!(
            socket.recv(&mut buf).await.is_err(),
            "a revoked socket must not deliver a late datagram"
        );
        drop(socket);
        let stats = network.stats();
        assert_eq!(stats.pending, 0);
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.active, 0);
        assert_eq!(stats.released_sockets, 1);

        // A datagram that is already queued when the revocation lands must be
        // discarded instead of delivered.
        let ready_net = Arc::new(ControlledNetwork::new());
        let ready_ctx = ready_net.allocate_generation(1);
        ready_net.activate_epoch(&ready_ctx, true).unwrap();
        let rc = ready_ctx.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let ready_task = tokio::spawn(async move {
            let socket =
                connect_udp_addr_with_context(&rc, peer_addr, EgressPurpose::DnsUdp).await?;
            let local = socket.local_addr()?;
            let _ = tx.send(local);
            let mut buf = [0u8; 16];
            let result = socket.recv(&mut buf).await;
            Ok::<_, std::io::Error>((socket, result))
        });
        ready_net.wait_for_pending(1).await;
        let ready_id = ready_net.pending_requests()[0].socket_id;
        ready_net.approve(ready_id).unwrap();
        let local = rx.await.unwrap();
        // Queue a datagram without polling the reader, then revoke.
        peer.try_send_to(b"late", local).unwrap();
        ready_net.revoke_all();
        let (socket, result) = tokio::time::timeout(Duration::from_millis(350), ready_task)
            .await
            .expect("a parked receive must be woken even with queued data")
            .unwrap()
            .unwrap();
        assert!(
            result.is_err(),
            "queued bytes must never be delivered after a revocation"
        );
        drop(socket);
        assert_eq!(ready_net.stats().held_sockets, 0);

        // Revoking one socket must not disturb another socket of the same
        // instance.
        let pair = Arc::new(ControlledNetwork::new());
        let pair_ctx = pair.allocate_generation(1);
        pair.activate_epoch(&pair_ctx, true).unwrap();
        let c1 = pair_ctx.clone();
        let c2 = pair_ctx.clone();
        let t1 = tokio::spawn(async move {
            connect_udp_addr_with_context(&c1, peer_addr, EgressPurpose::DnsUdp).await
        });
        let t2 = tokio::spawn(async move {
            connect_udp_addr_with_context(&c2, peer_addr, EgressPurpose::DnsUdp).await
        });
        pair.wait_for_pending(2).await;
        let ids: Vec<u64> = pair
            .pending_requests()
            .iter()
            .map(|request| request.socket_id)
            .collect();
        pair.approve(ids[0]).unwrap();
        pair.approve(ids[1]).unwrap();
        let s1 = t1.await.unwrap().unwrap();
        let s2 = t2.await.unwrap().unwrap();
        pair.revoke(s1.socket_id()).unwrap();
        assert!(s1.send(b"one").await.is_err());
        assert_eq!(s2.send(b"two").await.unwrap(), 3);
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"two");
        drop(s1);
        drop(s2);
        let stats = pair.stats();
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.active, 0);
        assert_eq!(stats.released_sockets, 2);
    }

    /// E4. A silent read on an already written TCP stream stays parked and
    /// keeps its held socket, and an applicable revocation wakes it without an
    /// outer timeout and without a byte from the peer. Bytes that are queued
    /// when the revocation lands are never delivered.
    #[tokio::test(flavor = "current_thread")]
    async fn forced_revocation_wakes_parked_tcp_read_and_drops_late_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let network = Arc::new(ControlledNetwork::new());
        let ctx = network.allocate_generation(1);
        network.activate_epoch(&ctx, true).unwrap();
        let c = ctx.clone();
        let task = tokio::spawn(async move {
            let mut stream =
                connect_tcp_addr_with_context(&c, addr, EgressPurpose::DirectTcp).await?;
            stream.write_all(b"hello").await?;
            let mut buf = [0u8; 8];
            let result = stream.read(&mut buf).await;
            Ok::<_, std::io::Error>((stream, result))
        });
        network.wait_for_pending(1).await;
        let id = network.pending_requests()[0].socket_id;
        network.approve(id).unwrap();
        let (mut server, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut hello = [0u8; 5];
        server.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"hello");
        // A silent peer must not complete the read and must not release the
        // held socket.
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(
            !task.is_finished(),
            "a silent peer must not complete the read"
        );
        assert_eq!(network.stats().held_sockets, 1);
        network.revoke_all();
        let (mut stream, result) = tokio::time::timeout(Duration::from_millis(350), task)
            .await
            .expect("a parked read must be woken by forced revocation")
            .unwrap()
            .unwrap();
        assert!(result.is_err(), "a revoked read must not deliver bytes");
        let text = result.unwrap_err().to_string();
        assert!(text.contains("REVOKED"), "unexpected error: {text}");
        // Late bytes are never delivered to the caller.
        server.write_all(b"late").await.unwrap();
        let mut buf = [0u8; 8];
        assert!(
            stream.read(&mut buf).await.is_err(),
            "a revoked stream must not deliver late bytes"
        );
        drop(stream);
        let stats = network.stats();
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.active, 0);
        assert_eq!(stats.released_sockets, 1);

        // Bytes that are already queued when the revocation lands must be
        // discarded instead of delivered, and no notification may be lost
        // between registering a waker and parking.
        for _ in 0..16 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let round = Arc::new(ControlledNetwork::new());
            let rctx = round.allocate_generation(1);
            round.activate_epoch(&rctx, true).unwrap();
            let rc = rctx.clone();
            let parked = tokio::spawn(async move {
                let mut stream =
                    connect_tcp_addr_with_context(&rc, addr, EgressPurpose::DirectTcp).await?;
                stream.write_all(b"x").await?;
                let mut buf = [0u8; 8];
                let result = stream.read(&mut buf).await;
                Ok::<_, std::io::Error>((stream, result))
            });
            round.wait_for_pending(1).await;
            let rid = round.pending_requests()[0].socket_id;
            round.approve(rid).unwrap();
            let (mut server, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut first = [0u8; 1];
            server.read_exact(&mut first).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            // Queue one byte without polling the reader, then revoke.
            server.try_write(b"late").unwrap();
            round.revoke_all();
            let (mut stream, result) = tokio::time::timeout(Duration::from_millis(350), parked)
                .await
                .expect("a parked read must be woken even with queued data")
                .unwrap()
                .unwrap();
            assert!(
                result.is_err(),
                "queued bytes must never be delivered after a revocation"
            );
            let mut buf = [0u8; 8];
            assert!(stream.read(&mut buf).await.is_err());
            drop(stream);
            drop(server);
            assert_eq!(round.stats().held_sockets, 0);
        }
    }

    /// E5. An approval that is cancelled in the same poll it was granted is
    /// reclaimed exactly once by whichever of cancel, revoke_all, rollover or
    /// stop wins, and every late operation on it is refused.
    #[tokio::test(flavor = "current_thread")]
    async fn approval_then_cancel_reclaims_each_request_exactly_once() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        for round in 0..100u64 {
            let network = Arc::new(ControlledNetwork::new());
            let ctx = network.allocate_generation(1);
            network.activate_epoch(&ctx, true).unwrap();
            let c = ctx.clone();
            let task = tokio::spawn(async move {
                connect_tcp_addr_with_context(&c, addr, EgressPurpose::NamedTcp).await
            });
            network.wait_for_pending(1).await;
            let id = network.pending_requests()[0].socket_id;
            network.approve(id).unwrap();
            // No await between the approval and the disposition: on the
            // single-threaded runtime the owner has not consumed it yet.
            match round % 4 {
                0 => {}
                1 => network.revoke_all(),
                2 => {
                    network.advance_generation(2);
                }
                _ => {
                    network.stop();
                }
            }
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert!(
                network.revoke(id).is_err(),
                "a late revoke must be refused (round {round})"
            );
            assert!(
                network.approve(id).is_err(),
                "a late approval must be refused (round {round})"
            );
            let stats = network.stats();
            assert_eq!(
                stats.reclaimed, 1,
                "each request is reclaimed exactly once (round {round})"
            );
            assert_eq!(stats.pending, 0);
            assert_eq!(stats.held_sockets, 0);
            assert_eq!(stats.active, 0);
            assert_eq!(stats.connected, 0);
            assert_eq!(stats.released_sockets, 0);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "no cancelled request may ever reach the peer"
        );
    }
}

#[cfg(not(feature = "controlled-egress"))]
#[test]
fn controlled_feature_disabled_in_default_build() {}
