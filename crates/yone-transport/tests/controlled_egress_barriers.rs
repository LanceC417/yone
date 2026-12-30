#[cfg(feature = "controlled-egress")]
mod enabled {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::Notify;
    use yone_transport::controlled_egress::{
        connect_tcp_addr_with_context, connect_tcp_addr_with_context_by,
        connect_udp_addr_with_context, ConnectHook, ControlledNetwork, EgressPurpose,
        MAX_CONFIRM_TIMEOUT,
    };

    /// The reservation, the prepared real object and the host's decision are
    /// bound to one another: the deadline is the shortest of the protection
    /// ceiling, the configured timeout and the caller's remaining deadline, and
    /// the request the host decides on carries the identity of the one object
    /// the owner already holds.
    #[tokio::test(flavor = "current_thread")]
    async fn prepared_object_identity_and_deadline_are_bound_to_one_reservation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();

        // The configured timeout wins when it is shorter than the request
        // deadline; the peer never accepts and the object is reclaimed once.
        let network = Arc::new(ControlledNetwork::with_limits(
            4,
            Duration::from_millis(120),
        ));
        let ctx = network.allocate_generation(1);
        network.activate_epoch(&ctx, true).unwrap();
        let before = Instant::now();
        let c = ctx.clone();
        let task = tokio::spawn(async move {
            connect_tcp_addr_with_context_by(
                &c,
                peer,
                EgressPurpose::DirectTcp,
                Some(before + Duration::from_millis(500)),
            )
            .await
        });
        network.wait_for_pending(1).await;
        let request = network.pending_requests().remove(0);
        assert_eq!(request.instance_id, network.instance_id());
        assert!(matches!(request.purpose, EgressPurpose::DirectTcp));
        assert_eq!(request.peer, Some(peer));
        assert_eq!(request.config_generation, ctx.config_generation());
        assert_eq!(request.network_generation, ctx.network_generation());
        assert_ne!(request.object_serial, 0);
        let local = request
            .object_local_addr
            .expect("the bound prepared object reports its local address");
        assert_ne!(local.port(), 0);
        assert_eq!(
            network.stats().held_sockets,
            1,
            "the owner already holds exactly one prepared object"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(60), listener.accept())
                .await
                .is_err(),
            "the host must not reach the peer before the approval"
        );
        let result = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert!(result.unwrap_err().to_string().contains("TIMEOUT"));
        assert!(before.elapsed() < Duration::from_millis(450));
        let stats = network.stats();
        assert_eq!(stats.timed_out, 1);
        assert_eq!(stats.reclaimed, 1);
        assert_eq!(stats.pending, 0);
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.connected, 0);

        // The caller's remaining deadline wins when it is shorter.
        let strict = Arc::new(ControlledNetwork::with_limits(
            4,
            Duration::from_millis(500),
        ));
        let sctx = strict.allocate_generation(1);
        strict.activate_epoch(&sctx, true).unwrap();
        let now = Instant::now();
        let short = now + Duration::from_millis(30);
        let c = sctx.clone();
        let task = tokio::spawn(async move {
            connect_tcp_addr_with_context_by(&c, peer, EgressPurpose::NamedTcp, Some(short)).await
        });
        strict.wait_for_pending(1).await;
        let result = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert!(result.unwrap_err().to_string().contains("TIMEOUT"));
        assert!(now.elapsed() < Duration::from_millis(300));
        assert_eq!(strict.stats().held_sockets, 0);

        // The protection ceiling wins when both are longer.
        let wide = Arc::new(ControlledNetwork::with_limits(4, MAX_CONFIRM_TIMEOUT));
        let wctx = wide.allocate_generation(1);
        wide.activate_epoch(&wctx, true).unwrap();
        let now = Instant::now();
        let c = wctx.clone();
        let task = tokio::spawn(async move {
            connect_tcp_addr_with_context_by(
                &c,
                peer,
                EgressPurpose::NamedTcp,
                Some(now + Duration::from_secs(30)),
            )
            .await
        });
        wide.wait_for_pending(1).await;
        let result = tokio::time::timeout(Duration::from_secs(4), task)
            .await
            .unwrap()
            .unwrap();
        assert!(result.unwrap_err().to_string().contains("TIMEOUT"));
        assert!(now.elapsed() >= MAX_CONFIRM_TIMEOUT);
        assert!(now.elapsed() < MAX_CONFIRM_TIMEOUT + Duration::from_millis(500));
        assert_eq!(wide.stats().held_sockets, 0);
        assert_eq!(wide.stats().reclaimed, 1);
    }

    fn gated_hook() -> (ConnectHook, Arc<Notify>, Arc<Notify>, Arc<AtomicU64>) {
        let reached = Arc::new(Notify::new());
        let gate = Arc::new(Notify::new());
        let seen = Arc::new(AtomicU64::new(0));
        let hook: ConnectHook = {
            let reached = reached.clone();
            let gate = gate.clone();
            let seen = seen.clone();
            Arc::new(move |socket_id: u64| {
                let reached = reached.clone();
                let gate = gate.clone();
                let seen = seen.clone();
                Box::pin(async move {
                    seen.store(socket_id, Ordering::SeqCst);
                    reached.notify_one();
                    gate.notified().await;
                })
            })
        };
        (hook, reached, gate, seen)
    }

    /// A deterministic multi-threaded barrier between the consumed approval and
    /// the connect right: when the revocation wins there, the peer must never
    /// see an accept.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn revocation_that_wins_before_the_connect_right_never_accepts() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        let network = Arc::new(ControlledNetwork::new());
        let ctx = network.allocate_generation(1);
        network.activate_epoch(&ctx, true).unwrap();
        let (hook, reached, gate, seen) = gated_hook();
        network.set_connect_hook(Some(hook));
        let c = ctx.clone();
        let task = tokio::spawn(async move {
            connect_tcp_addr_with_context(&c, peer, EgressPurpose::DirectTcp).await
        });
        network.wait_for_pending(1).await;
        let request = network.pending_requests().remove(0);
        let id = request.socket_id;
        network.approve(id).unwrap();
        reached.notified().await;
        assert_eq!(
            seen.load(Ordering::SeqCst),
            id,
            "the barrier must sit between the consumed approval and the connect right"
        );
        assert_eq!(network.stats().connected, 0);
        assert_eq!(network.stats().held_sockets, 1);
        network.revoke(id).unwrap();
        gate.notify_one();
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err(), "a revoked lease must not connect");
        let text = result.unwrap_err().to_string();
        assert!(text.contains("REVOKED"), "unexpected error: {text}");
        assert!(
            tokio::time::timeout(Duration::from_millis(350), listener.accept())
                .await
                .is_err(),
            "no accept may happen when the revocation wins the connect right"
        );
        let stats = network.stats();
        assert_eq!(stats.connected, 0);
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.released_sockets, 1);
        assert_eq!(stats.revoked, 1);
        assert_eq!(stats.pending, 0);
    }

    /// When the connect right has already been won and the real socket has
    /// connected, but the first write has not, a revocation must leave zero
    /// business bytes at the peer, and the stream must be the very object the
    /// host approved.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn revocation_after_connect_but_before_first_write_is_zero_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        let network = Arc::new(ControlledNetwork::new());
        let ctx = network.allocate_generation(1);
        network.activate_epoch(&ctx, true).unwrap();
        let (hook, reached, gate, _seen) = gated_hook();
        network.set_connected_hook(Some(hook));
        let c = ctx.clone();
        let task = tokio::spawn(async move {
            connect_tcp_addr_with_context(&c, peer, EgressPurpose::NamedTcp).await
        });
        network.wait_for_pending(1).await;
        let request = network.pending_requests().remove(0);
        network.approve(request.socket_id).unwrap();
        tokio::time::timeout(Duration::from_secs(2), reached.notified())
            .await
            .unwrap();
        let (mut server, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            network.stats().connected,
            1,
            "the real TCP handshake must have completed before the connected barrier"
        );
        network.revoke(request.socket_id).unwrap();
        gate.notify_one();
        let mut stream = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            stream.object_serial(),
            request.object_serial,
            "the connected stream must be the approved object"
        );
        assert!(
            request.object_local_addr.is_some(),
            "the approved request must carry the prepared object's address"
        );
        assert_eq!(
            stream.local_addr().unwrap(),
            request.object_local_addr.unwrap(),
            "the stream's local address is the prepared object's bound address"
        );
        let written = stream.write_all(b"business").await;
        assert!(written.is_err(), "a revoked stream must not write");
        let text = written.unwrap_err().to_string();
        assert!(text.contains("REVOKED"), "unexpected error: {text}");
        let mut buf = [0u8; 16];
        assert!(
            tokio::time::timeout(Duration::from_millis(350), server.read(&mut buf))
                .await
                .is_err(),
            "no business byte may reach the peer"
        );
        drop(stream);
        drop(server);
        let stats = network.stats();
        assert_eq!(stats.connected, 1);
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.released_sockets, 1);
        assert_eq!(stats.revoked, 1);
    }

    /// The same connected barrier for the first UDP datagram.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn revocation_before_the_first_udp_datagram_delivers_nothing() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let network = Arc::new(ControlledNetwork::new());
        let ctx = network.allocate_generation(1);
        network.activate_epoch(&ctx, true).unwrap();
        let (hook, reached, gate, _seen) = gated_hook();
        network.set_connected_hook(Some(hook));
        let c = ctx.clone();
        let task = tokio::spawn(async move {
            connect_udp_addr_with_context(&c, peer_addr, EgressPurpose::DnsUdp).await
        });
        network.wait_for_pending(1).await;
        let request = network.pending_requests().remove(0);
        network.approve(request.socket_id).unwrap();
        reached.notified().await;
        assert_eq!(network.stats().connected, 1);
        network.revoke(request.socket_id).unwrap();
        gate.notify_one();
        let socket = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(socket.object_serial(), request.object_serial);
        assert_eq!(
            socket.local_addr().unwrap(),
            request.object_local_addr.unwrap(),
            "the bound socket must be the approved object"
        );
        assert!(
            socket.send(b"first").await.is_err(),
            "a revoked socket must not send its first datagram"
        );
        let mut buf = [0u8; 16];
        assert!(
            tokio::time::timeout(Duration::from_millis(350), peer.recv_from(&mut buf))
                .await
                .is_err(),
            "no datagram may reach the peer"
        );
        drop(socket);
        let stats = network.stats();
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.released_sockets, 1);
        assert_eq!(stats.revoked, 1);
    }
}

#[cfg(not(feature = "controlled-egress"))]
#[test]
fn controlled_feature_disabled_in_default_build() {}
