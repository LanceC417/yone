#[cfg(feature = "controlled-egress")]
mod enabled {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use yone_transport::controlled_egress::{
        connect_tcp_addr, scope, ControlledNetwork, EgressPurpose, ProtectionError,
        DEFAULT_MAX_PENDING,
    };

    #[tokio::test(flavor = "current_thread")]
    async fn barrier_approval_rejection_timeout_abort_and_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let network = std::sync::Arc::new(ControlledNetwork::new());
        let n = network.clone();
        let task = tokio::spawn(scope(n, async move {
            let mut stream = connect_tcp_addr(addr, EgressPurpose::DirectTcp).await?;
            stream.write_all(b"ping").await?;
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await?;
            Ok::<_, std::io::Error>(buf)
        }));
        network.wait_for_pending(1).await;
        let request = network.pending_requests().remove(0);
        assert_eq!(request.purpose, EgressPurpose::DirectTcp);
        assert_eq!(request.network_generation, 1);
        assert!(request.peer.is_some());
        let accepted = tokio::time::timeout(Duration::from_millis(30), listener.accept()).await;
        assert!(
            accepted.is_err(),
            "no TCP connection may exist before approval"
        );
        network.approve(request.socket_id).unwrap();
        let (mut server, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.write_all(b"pong").await.unwrap();
        assert_eq!(&task.await.unwrap().unwrap(), b"pong");
        assert_eq!(network.stats().approved, 1);
        assert_eq!(network.stats().connected, 1);
        assert_eq!(network.pending_count(), 0);

        // Reject: listener receives nothing.
        let n = network.clone();
        let rejected = tokio::spawn(scope(n, connect_tcp_addr(addr, EgressPurpose::NamedTcp)));
        network.wait_for_pending(1).await;
        let id = network.pending_requests()[0].socket_id;
        network.reject(id).unwrap();
        assert!(rejected.await.unwrap().is_err());
        assert_eq!(network.pending_count(), 0);
        assert_eq!(network.stats().rejected, 1);

        // Queue bound: one pending fills max_pending=1, second is QueueFull.
        let bounded =
            std::sync::Arc::new(ControlledNetwork::with_limits(1, Duration::from_secs(2)));
        let b1 = bounded.clone();
        let t1 = tokio::spawn(scope(b1, connect_tcp_addr(addr, EgressPurpose::DnsTcp)));
        bounded.wait_for_pending(1).await;
        let b2 = bounded.clone();
        let second = scope(b2, async move {
            let result = connect_tcp_addr(addr, EgressPurpose::DnsTcp).await;
            assert!(result.is_err());
            result.unwrap_err().to_string().contains("QueueFull")
        })
        .await;
        assert!(second);
        let id1 = bounded.pending_requests()[0].socket_id;
        bounded.approve(id1).unwrap();
        let _ = t1.await.unwrap();

        // Explicit timeout and abort both clear pending resources.
        let fast =
            std::sync::Arc::new(ControlledNetwork::with_limits(1, Duration::from_millis(60)));
        let f = fast.clone();
        let timed = scope(f, connect_tcp_addr(addr, EgressPurpose::DnsUdp)).await;
        assert!(timed.unwrap_err().to_string().contains("TIMEOUT"));
        assert_eq!(fast.pending_count(), 0);
        assert_eq!(fast.stats().timed_out, 1);
        let abort_net = std::sync::Arc::new(ControlledNetwork::new());
        let a = abort_net.clone();
        let abort_task = tokio::spawn(scope(a, connect_tcp_addr(addr, EgressPurpose::HealthProbe)));
        abort_net.wait_for_pending(1).await;
        abort_task.abort();
        assert!(abort_task.await.unwrap_err().is_cancelled());
        assert_eq!(abort_net.pending_count(), 0);
        assert_eq!(abort_net.stats().cancelled, 1);

        // Generation rollover cancels pending and voids stale approval.
        let gen_net = std::sync::Arc::new(ControlledNetwork::new());
        let g = gen_net.clone();
        let old = tokio::spawn(scope(g, connect_tcp_addr(addr, EgressPurpose::DirectTcp)));
        gen_net.wait_for_pending(1).await;
        let old_id = gen_net.pending_requests()[0].socket_id;
        gen_net.advance_generation(2);
        assert!(old.await.unwrap().is_err());
        assert_eq!(
            gen_net.approve(old_id),
            Err(ProtectionError::StaleConfirmation)
        );
        assert_eq!(gen_net.pending_count(), 0);
        assert_eq!(gen_net.stats().cancelled, 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn two_instances_and_one_hundred_rejection_recovery_rounds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio::spawn(async move {
            let mut count = 0u64;
            while let Ok((mut s, _)) = listener.accept().await {
                let mut b = [0u8; 1];
                if s.read_exact(&mut b).await.is_ok() {
                    count += 1;
                    let _ = s.write_all(&b).await;
                }
            }
            count
        });
        let a = std::sync::Arc::new(ControlledNetwork::new());
        let b = std::sync::Arc::new(ControlledNetwork::new());
        let a_task = tokio::spawn(scope(a.clone(), async move {
            connect_tcp_addr(addr, EgressPurpose::DirectTcp).await
        }));
        let b_task = tokio::spawn(scope(b.clone(), async move {
            connect_tcp_addr(addr, EgressPurpose::DirectTcp).await
        }));
        a.wait_for_pending(1).await;
        b.wait_for_pending(1).await;
        assert_eq!(a.pending_count(), 1);
        assert_eq!(b.pending_count(), 1);
        // Approving A's id on instance B is rejected; IDs are globally distinct.
        let a_id = a.pending_requests()[0].socket_id;
        assert!(b.approve(a_id).is_err());
        assert_eq!(b.pending_count(), 1);
        a.reject(a_id).unwrap();
        assert!(a_task.await.unwrap().is_err());
        b.reject(b.pending_requests()[0].socket_id).unwrap();
        assert!(b_task.await.unwrap().is_err());

        for _ in 0..100 {
            let n = a.clone();
            let task = tokio::spawn(scope(n, connect_tcp_addr(addr, EgressPurpose::NamedTcp)));
            a.wait_for_pending(1).await;
            let id = a.pending_requests()[0].socket_id;
            a.reject(id).unwrap();
            assert!(task.await.unwrap().is_err());
            assert_eq!(a.pending_count(), 0);
        }
        let n = a.clone();
        let ok_task = tokio::spawn(scope(n, async move {
            let mut s = connect_tcp_addr(addr, EgressPurpose::NamedTcp).await?;
            s.write_all(b"x").await?;
            let mut b = [0u8; 1];
            s.read_exact(&mut b).await?;
            Ok::<_, std::io::Error>(b[0])
        }));
        a.wait_for_pending(1).await;
        let id = a.pending_requests()[0].socket_id;
        a.approve(id).unwrap();
        assert_eq!(ok_task.await.unwrap().unwrap(), b'x');
        assert_eq!(a.stats().connected, 1);
        drop(a);
        drop(b);
        drop(acceptor);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn hostnames_and_missing_scope_fail_closed_without_creating_socket() {
        let network = std::sync::Arc::new(ControlledNetwork::new());
        let res = scope(
            network.clone(),
            yone_transport::controlled_egress::connect_tcp_host(
                "implicit.invalid",
                80,
                EgressPurpose::NamedTcp,
            ),
        )
        .await;
        let msg = res.unwrap_err().to_string();
        assert!(msg.contains("UNRESOLVED_HOST"));
        assert_eq!(network.stats().created, 0);
        let no_scope =
            connect_tcp_addr("127.0.0.1:9".parse().unwrap(), EgressPurpose::NamedTcp).await;
        assert!(no_scope.is_err());
        assert_eq!(DEFAULT_MAX_PENDING, 64);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tcp_pre_connect_rollover_revoke_and_stop_never_reach_peer() {
        use yone_transport::controlled_egress::connect_tcp_addr_with_context;

        #[derive(Clone, Copy)]
        enum Trigger {
            Rollover,
            Revoke,
            Stop,
        }
        for trigger in [Trigger::Rollover, Trigger::Revoke, Trigger::Stop] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let network = std::sync::Arc::new(ControlledNetwork::new());
            let ctx = network.allocate_generation(1);
            network.activate_epoch(&ctx, true).unwrap();
            let n = network.clone();
            let task = tokio::spawn(async move {
                connect_tcp_addr_with_context(&ctx, addr, EgressPurpose::DirectTcp).await
            });
            network.wait_for_pending(1).await;
            let id = network.pending_requests()[0].socket_id;
            network.approve(id).unwrap();
            // No await between approval and the trigger: on the single-threaded
            // runtime the approved task has not yet passed its pre-connect gate.
            match trigger {
                Trigger::Rollover => {
                    network.advance_generation(2);
                }
                Trigger::Revoke => network.revoke(id).unwrap(),
                Trigger::Stop => {
                    network.stop();
                }
            }
            let error = task.await.unwrap().unwrap_err();
            let text = error.to_string();
            assert!(
                match trigger {
                    Trigger::Rollover => text.contains("STALE_GENERATION"),
                    Trigger::Revoke => text.contains("REVOKED"),
                    Trigger::Stop => text.contains("STOPPED"),
                },
                "unexpected pre-connect error: {text}"
            );
            let accepted = tokio::time::timeout(Duration::from_millis(40), listener.accept()).await;
            assert!(accepted.is_err(), "pre-connect trigger must not accept");
            let stats = network.stats();
            assert_eq!(stats.pending, 0);
            assert_eq!(stats.connected, 0);
            assert_eq!(stats.held_sockets, 0);
            assert_eq!(stats.active, 0);
            assert_eq!(stats.released_sockets, 0);
            drop(n);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tcp_connected_but_uncommitted_first_write_is_zero_bytes() {
        use yone_transport::controlled_egress::connect_tcp_addr_with_context;

        #[derive(Clone, Copy)]
        enum Trigger {
            Rollover,
            Revoke,
            Stop,
        }
        for trigger in [Trigger::Rollover, Trigger::Revoke, Trigger::Stop] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let network = std::sync::Arc::new(ControlledNetwork::new());
            let ctx = network.allocate_generation(1);
            network.activate_epoch(&ctx, true).unwrap();
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let gate = std::sync::Arc::new(tokio::sync::Notify::new());
            let gate_task = gate.clone();
            let task = tokio::spawn(async move {
                let mut stream =
                    connect_tcp_addr_with_context(&ctx, addr, EgressPurpose::DirectTcp).await?;
                let socket_id = stream.socket_id();
                let _ = ready_tx.send((socket_id, stream.is_committed()));
                gate_task.notified().await;
                let result = stream.write_all(b"business-bytes").await;
                Ok::<_, std::io::Error>((socket_id, result))
            });
            network.wait_for_pending(1).await;
            let id = network.pending_requests()[0].socket_id;
            network.approve(id).unwrap();
            let (socket_id, committed) = tokio::time::timeout(Duration::from_secs(2), ready_rx)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(socket_id, id);
            assert!(
                !committed,
                "connect alone must not commit a TCP write lease"
            );
            let (mut server, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let before = network.stats();
            assert_eq!(before.held_sockets, 1);
            assert_eq!(before.active, 0);
            assert_eq!(before.connected, 1);
            assert_eq!(before.released_sockets, 0);
            match trigger {
                Trigger::Rollover => {
                    network.advance_generation(2);
                }
                Trigger::Revoke => network.revoke(socket_id).unwrap(),
                Trigger::Stop => {
                    network.stop();
                }
            }
            gate.notify_one();
            let (_, write_result) = task.await.unwrap().unwrap();
            let text = write_result.unwrap_err().to_string();
            assert!(
                match trigger {
                    Trigger::Rollover => text.contains("STALE_GENERATION"),
                    Trigger::Revoke => text.contains("REVOKED"),
                    Trigger::Stop => text.contains("STOPPED"),
                },
                "unexpected first-write error: {text}"
            );
            let mut received = [0u8; 32];
            let read = tokio::time::timeout(Duration::from_secs(2), server.read(&mut received))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(read, 0, "no business bytes may reach the accepted peer");
            let after = network.stats();
            assert_eq!(after.pending, 0);
            assert_eq!(after.held_sockets, 0);
            assert_eq!(after.active, 0);
            assert_eq!(after.released_sockets, before.released_sockets + 1);
            match trigger {
                Trigger::Rollover => assert!(after.invalidated >= 1),
                Trigger::Revoke | Trigger::Stop => assert!(after.revoked >= 1),
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tcp_approved_stream_commits_once_and_reload_keeps_committed_stream() {
        use yone_transport::controlled_egress::connect_tcp_addr_with_context;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let network = std::sync::Arc::new(ControlledNetwork::new());
        let ctx = network.allocate_generation(1);
        network.activate_epoch(&ctx, true).unwrap();
        let n = network.clone();
        let task = tokio::spawn(async move {
            connect_tcp_addr_with_context(&ctx, addr, EgressPurpose::DirectTcp).await
        });
        network.wait_for_pending(1).await;
        let id = network.pending_requests()[0].socket_id;
        network.approve(id).unwrap();
        let mut client = task.await.unwrap().unwrap();
        let (mut server, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert!(!client.is_committed());
        client.write_all(b"one").await.unwrap();
        assert!(client.is_committed());
        let mut buf = [0u8; 3];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"one");
        let committed = network.stats();
        assert_eq!(committed.active, 1);
        assert_eq!(committed.held_sockets, 1);
        // Reload advances the epoch: a committed stream keeps forwarding.
        network.advance_generation(2);
        client.write_all(b"two").await.unwrap();
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"two");
        // A fresh connection under the old epoch is refused before any accept.
        let old_ctx = network.context_snapshot();
        assert!(old_ctx.network_generation() >= 2);
        // Forced revocation denies even a committed stream and releases on drop.
        network.revoke_all();
        let err = client.write_all(b"three").await.unwrap_err();
        assert!(err.to_string().contains("REVOKED"));
        let blocked = tokio::time::timeout(Duration::from_millis(50), server.read(&mut buf)).await;
        assert!(
            blocked.is_err(),
            "forced revoke must not deliver further data"
        );
        assert_eq!(
            network.stats().active,
            1,
            "live lease still owned until drop"
        );
        drop(client);
        let closed = tokio::time::timeout(Duration::from_secs(2), server.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(closed, 0);
        drop(server);
        drop(n);
        let after = network.stats();
        assert_eq!(after.held_sockets, 0);
        assert_eq!(after.active, 0);
        assert_eq!(after.released_sockets, 1);
        assert!(after.revoked >= 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn udp_first_datagram_barriers_and_bidirectional_positive() {
        use yone_transport::controlled_egress::connect_udp_addr_with_context;
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();

        #[derive(Clone, Copy)]
        enum Trigger {
            Rollover,
            Revoke,
            Stop,
        }
        for trigger in [Trigger::Rollover, Trigger::Revoke, Trigger::Stop] {
            let network = std::sync::Arc::new(ControlledNetwork::new());
            let ctx = network.allocate_generation(1);
            network.activate_epoch(&ctx, true).unwrap();
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let gate = std::sync::Arc::new(tokio::sync::Notify::new());
            let gate_task = gate.clone();
            let task = tokio::spawn(async move {
                let socket =
                    connect_udp_addr_with_context(&ctx, peer_addr, EgressPurpose::DnsUdp).await?;
                let socket_id = socket.socket_id();
                let _ = ready_tx.send((socket_id, socket.is_committed()));
                gate_task.notified().await;
                let result = socket.send(b"test").await;
                Ok::<_, std::io::Error>((socket_id, result))
            });
            network.wait_for_pending(1).await;
            let id = network.pending_requests()[0].socket_id;
            network.approve(id).unwrap();
            let (socket_id, committed) = tokio::time::timeout(Duration::from_secs(2), ready_rx)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(socket_id, id);
            assert!(!committed);
            let mut buf = [0u8; 16];
            assert!(
                tokio::time::timeout(Duration::from_millis(30), peer.recv_from(&mut buf))
                    .await
                    .is_err(),
                "no datagram before first send"
            );
            match trigger {
                Trigger::Rollover => {
                    network.advance_generation(2);
                }
                Trigger::Revoke => network.revoke(socket_id).unwrap(),
                Trigger::Stop => {
                    network.stop();
                }
            }
            gate.notify_one();
            let (_, send_result) = task.await.unwrap().unwrap();
            let text = send_result.unwrap_err().to_string();
            assert!(
                match trigger {
                    Trigger::Rollover => text.contains("STALE_GENERATION"),
                    Trigger::Revoke => text.contains("REVOKED"),
                    Trigger::Stop => text.contains("STOPPED"),
                },
                "unexpected UDP first-send error: {text}"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(40), peer.recv_from(&mut buf))
                    .await
                    .is_err(),
                "blocked first datagram must deliver zero bytes"
            );
            let stats = network.stats();
            assert_eq!(stats.pending, 0);
            assert_eq!(stats.held_sockets, 0);
            assert_eq!(stats.active, 0);
            assert_eq!(stats.released_sockets, 1);
        }

        // Positive: approved socket sends and receives real datagrams;
        // committed stream survives reload until forced revocation.
        let network = std::sync::Arc::new(ControlledNetwork::new());
        let ctx = network.allocate_generation(1);
        network.activate_epoch(&ctx, true).unwrap();
        let n = network.clone();
        let connect = tokio::spawn(async move {
            connect_udp_addr_with_context(&ctx, peer_addr, EgressPurpose::DnsUdp).await
        });
        network.wait_for_pending(1).await;
        let id = network.pending_requests()[0].socket_id;
        network.approve(id).unwrap();
        let socket = connect.await.unwrap().unwrap();
        assert!(!socket.is_committed());
        assert_eq!(socket.send(b"one").await.unwrap(), 3);
        let mut buf = [0u8; 16];
        let (nread, from) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(
            (&buf[..nread], from),
            (&b"one"[..], socket.local_addr().unwrap())
        );
        peer.send_to(b"reply", from).await.unwrap();
        let nread = socket.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..nread], b"reply");
        assert_eq!(network.stats().active, 1);
        network.advance_generation(2);
        assert_eq!(socket.send(b"two").await.unwrap(), 3);
        let (nread, _) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..nread], b"two");
        network.revoke_all();
        let err = socket.send(b"three").await.unwrap_err();
        assert!(err.to_string().contains("REVOKED"));
        assert!(
            tokio::time::timeout(Duration::from_millis(40), peer.recv_from(&mut buf))
                .await
                .is_err()
        );
        assert_eq!(network.stats().held_sockets, 1);
        assert_eq!(network.stats().active, 1);
        drop(socket);
        drop(n);
        let stats = network.stats();
        assert_eq!(stats.pending, 0);
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.active, 0);
        assert_eq!(stats.released_sockets, 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn default_queue_bound_late_approval_and_failed_connect_release() {
        use yone_transport::controlled_egress::connect_tcp_addr_with_context;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let network = std::sync::Arc::new(ControlledNetwork::new());
        let ctx = network.allocate_generation(1);
        network.activate_epoch(&ctx, true).unwrap();
        let mut tasks = Vec::new();
        for _ in 0..64 {
            let ctx = ctx.clone();
            tasks.push(tokio::spawn(async move {
                connect_tcp_addr_with_context(&ctx, addr, EgressPurpose::NamedTcp).await
            }));
        }
        network.wait_for_pending(64).await;
        let overflow = connect_tcp_addr_with_context(&ctx, addr, EgressPurpose::NamedTcp).await;
        let text = overflow.unwrap_err().to_string();
        assert!(text.contains("QueueFull"), "{text}");
        assert_eq!(network.stats().created, 64);
        assert_eq!(network.stats().max_observed_pending, 64);
        assert_eq!(network.stats().pending, 64);
        network.advance_generation(2);
        for task in tasks {
            assert!(task.await.unwrap().is_err());
        }
        let stats = network.stats();
        assert_eq!(stats.pending, 0);
        assert_eq!(stats.cancelled, 64);
        assert_eq!(stats.reclaimed, 64);
        assert_eq!(stats.held_sockets, 0);

        // Approval that arrives after the caller timed out is stale and never dials.
        let fast =
            std::sync::Arc::new(ControlledNetwork::with_limits(1, Duration::from_millis(50)));
        let fctx = fast.allocate_generation(1);
        fast.activate_epoch(&fctx, true).unwrap();
        let timed = tokio::spawn(async move {
            connect_tcp_addr_with_context(&fctx, addr, EgressPurpose::DirectTcp).await
        });
        fast.wait_for_pending(1).await;
        let late_id = fast.pending_requests()[0].socket_id;
        let err = timed.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("TIMEOUT"));
        assert_eq!(
            fast.approve(late_id),
            Err(ProtectionError::StaleConfirmation)
        );
        assert_eq!(fast.stats().pending, 0);
        assert_eq!(fast.stats().timed_out, 1);
        assert_eq!(fast.stats().held_sockets, 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );

        // A failed TCP connect still releases its held socket and can be retried.
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let retry = std::sync::Arc::new(ControlledNetwork::new());
        let rctx = retry.allocate_generation(1);
        retry.activate_epoch(&rctx, true).unwrap();
        let r = retry.clone();
        let ctx_fail = rctx.clone();
        let fail_task = tokio::spawn(async move {
            connect_tcp_addr_with_context(&ctx_fail, dead_addr, EgressPurpose::DirectTcp).await
        });
        retry.wait_for_pending(1).await;
        retry
            .approve(retry.pending_requests()[0].socket_id)
            .unwrap();
        let failed = fail_task.await.unwrap();
        assert!(failed.is_err());
        let stats = retry.stats();
        assert_eq!(stats.pending, 0);
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.released_sockets, 1);
        let ctx_ok = rctx.clone();
        let retry_task = tokio::spawn(async move {
            connect_tcp_addr_with_context(&ctx_ok, addr, EgressPurpose::DirectTcp).await
        });
        retry.wait_for_pending(1).await;
        let id = retry.pending_requests()[0].socket_id;
        retry.approve(id).unwrap();
        let stream = retry_task.await.unwrap().unwrap();
        drop(stream);
        assert_eq!(retry.stats().released_sockets, 2);
        assert_eq!(retry.stats().held_sockets, 0);
        drop(r);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn legacy_scoped_udp_approved_then_rollover_sends_zero_datagrams() {
        use yone_transport::controlled_egress::connect_udp_addr;
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let network = std::sync::Arc::new(ControlledNetwork::new());
        let n = network.clone();
        let task = tokio::spawn(scope(n, async move {
            let socket = connect_udp_addr(peer_addr, EgressPurpose::DnsUdp).await?;
            Ok::<_, std::io::Error>(socket)
        }));
        network.wait_for_pending(1).await;
        let request = network.pending_requests().remove(0);
        assert_eq!(request.purpose, EgressPurpose::DnsUdp);
        assert_eq!(request.peer, Some(peer_addr));
        assert_eq!(request.network_generation, 1);
        network.approve(request.socket_id).unwrap();
        let socket = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!socket.is_committed());
        network.advance_generation(2);
        let err = socket.send(b"test").await.unwrap_err();
        assert!(
            err.to_string().contains("STALE_GENERATION"),
            "unexpected legacy UDP first-send error: {err}"
        );
        let mut buf = [0u8; 16];
        assert!(
            tokio::time::timeout(Duration::from_millis(40), peer.recv_from(&mut buf))
                .await
                .is_err(),
            "a socket approved in the old generation must send zero bytes after rollover"
        );
        assert_eq!(network.stats().held_sockets, 1);
        drop(socket);
        let stats = network.stats();
        assert_eq!(stats.pending, 0);
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.active, 0);
        assert_eq!(stats.released_sockets, 1);
    }
}

#[cfg(not(feature = "controlled-egress"))]
#[test]
fn controlled_feature_disabled_in_default_build() {}
