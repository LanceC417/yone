#[cfg(feature = "controlled-egress")]
mod enabled {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use yone_core::parse_config;
    use yone_runtime::{
        ControlledEgressPurpose as Purpose, ControlledNetwork, FullEngine, ImportCollisionPolicy,
        ImportOptions, TrustAnchors,
    };

    const DIRECT_CONFIG: &str = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,DIRECT\n";

    async fn echo_loop(listener: TcpListener, accepted: Arc<AtomicUsize>) {
        while let Ok((mut stream, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4];
                if stream.read_exact(&mut buf).await.is_ok() && &buf == b"ping" {
                    let _ = stream.write_all(b"pong").await;
                }
            });
        }
    }

    async fn read_connect_response(client: &mut TcpStream) -> Vec<u8> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") && head.len() < 4096 {
            let mut byte = [0u8; 1];
            if client.read_exact(&mut byte).await.is_err() {
                break;
            }
            head.push(byte[0]);
        }
        head
    }

    #[tokio::test(flavor = "current_thread")]
    async fn direct_connect_is_blocked_before_approval_then_carries_round_trip() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn(echo_loop(target, accepted.clone()));
        let network = Arc::new(ControlledNetwork::new());
        let engine = FullEngine::with_controlled_network(
            parse_config(DIRECT_CONFIG).unwrap(),
            TrustAnchors::Webpki,
            network.clone(),
        );
        let addr = engine.start().await.unwrap().mixed_address.unwrap();
        let mut client = TcpStream::connect(&addr).await.unwrap();
        client
            .write_all(
                format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), network.wait_for_pending(1))
            .await
            .unwrap();
        let request = network.pending_requests().remove(0);
        assert_eq!(request.purpose, Purpose::DirectTcp);
        assert_eq!(request.config_generation, 1);
        assert_eq!(request.peer, Some(target_addr));
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "no target accept before approval"
        );
        network.approve(request.socket_id).unwrap();
        let response =
            tokio::time::timeout(Duration::from_secs(2), read_connect_response(&mut client))
                .await
                .unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        client.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut pong))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&pong, b"pong");
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        let stats = network.stats();
        assert!(stats.created >= 1 && stats.approved >= 1 && stats.connected >= 1);
        engine.stop().await;
        server.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rejected_stopped_and_reloaded_pending_requests_never_reach_target() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn(echo_loop(target, accepted.clone()));
        let network = Arc::new(ControlledNetwork::new());
        let engine = FullEngine::with_controlled_network(
            parse_config(DIRECT_CONFIG).unwrap(),
            TrustAnchors::Webpki,
            network.clone(),
        );
        let addr = engine.start().await.unwrap().mixed_address.unwrap();

        // Reject
        let mut client = TcpStream::connect(&addr).await.unwrap();
        client
            .write_all(
                format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        network.wait_for_pending(1).await;
        let id = network.pending_requests()[0].socket_id;
        network.reject(id).unwrap();
        let _ = read_connect_response(&mut client).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(network.pending_count(), 0);
        assert_eq!(accepted.load(Ordering::SeqCst), 0);

        // Stop while pending
        drop(client);
        let mut client2 = TcpStream::connect(&addr).await.unwrap();
        client2
            .write_all(
                format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        network.wait_for_pending(1).await;
        let id2 = network.pending_requests()[0].socket_id;
        engine.stop().await;
        assert_eq!(network.pending_count(), 0);
        assert!(network.stats().cancelled >= 1);
        assert!(network.approve(id2).is_err());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 0);

        // Restart and reload while pending: old confirmation invalid, new gen works.
        let addr = engine.start().await.unwrap().mixed_address.unwrap();
        let mut client3 = TcpStream::connect(&addr).await.unwrap();
        client3
            .write_all(
                format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        network.wait_for_pending(1).await;
        let old_id = network.pending_requests()[0].socket_id;
        engine.reload_config(DIRECT_CONFIG).unwrap();
        assert_eq!(network.pending_count(), 0);
        assert!(network.approve(old_id).is_err());
        let _ = read_connect_response(&mut client3).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 0);

        let mut client4 = TcpStream::connect(&addr).await.unwrap();
        client4
            .write_all(
                format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        network.wait_for_pending(1).await;
        let new_req = network.pending_requests().remove(0);
        assert!(new_req.socket_id > old_id);
        network.approve(new_req.socket_id).unwrap();
        let response =
            tokio::time::timeout(Duration::from_secs(2), read_connect_response(&mut client4))
                .await
                .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"));
        client4.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client4.read_exact(&mut pong))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&pong, b"pong");
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        engine.stop().await;
        server.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn named_http_node_is_protected_and_domain_requires_refusal() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let acc = accepted.clone();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = upstream_listener.accept().await.unwrap();
            acc.fetch_add(1, Ordering::SeqCst);
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut b = [0u8; 1];
                stream.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            assert!(head.starts_with(b"CONNECT "));
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            stream.write_all(b"pong").await.unwrap();
        });
        let config = format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nproxies:\n  - {{name: n, type: http, server: 127.0.0.1, port: {}}}\nproxy-groups:\n  - {{name: pick, type: select, proxies: [n]}}\nrules:\n  - MATCH,pick\n",
        upstream_addr.port()
    );
        let network = Arc::new(ControlledNetwork::new());
        let engine = FullEngine::with_controlled_network(
            parse_config(&config).unwrap(),
            TrustAnchors::Webpki,
            network.clone(),
        );
        let addr = engine.start().await.unwrap().mixed_address.unwrap();
        let mut client = TcpStream::connect(&addr).await.unwrap();
        client
            .write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
            .await
            .unwrap();
        network.wait_for_pending(1).await;
        let req = network.pending_requests().remove(0);
        assert_eq!(req.peer, Some(upstream_addr));
        assert_eq!(req.purpose, Purpose::NamedTcp);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
        network.approve(req.socket_id).unwrap();
        let response =
            tokio::time::timeout(Duration::from_secs(2), read_connect_response(&mut client))
                .await
                .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"));
        client.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut pong))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&pong, b"pong");
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        engine.stop().await;
        upstream.await.unwrap();

        // Hostnames are refused before creating a protected socket or using system DNS.
        let domain_config = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nproxies:\n  - {name: n, type: http, server: implicit.invalid, port: 8080}\nproxy-groups:\n  - {name: pick, type: select, proxies: [n]}\nrules:\n  - MATCH,pick\n";
        let dnet = Arc::new(ControlledNetwork::new());
        let deng = FullEngine::with_controlled_network(
            parse_config(domain_config).unwrap(),
            TrustAnchors::Webpki,
            dnet.clone(),
        );
        let daddr = deng.start().await.unwrap().mixed_address.unwrap();
        let mut dc = TcpStream::connect(&daddr).await.unwrap();
        dc.write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
            .await
            .unwrap();
        let mut dc_buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), dc.read_to_end(&mut dc_buf)).await;
        assert_eq!(
            dnet.stats().created,
            0,
            "hostname refused before socket registration"
        );
        assert_eq!(dnet.pending_count(), 0);
        assert_eq!(dnet.stats().approved, 0);
        deng.stop().await;
    }
    const REJECT_CONFIG: &str = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,REJECT\n";

    async fn wait_handshake_page(engine: &FullEngine) {
        for _ in 0..200 {
            let page = engine.connection_page(0, 32).unwrap();
            if page.items.iter().any(|item| item.stage == "handshake") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("accepted connection never reached handshake stage");
    }

    async fn spawn_health_proxy(
        accepted: Arc<AtomicUsize>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                        let mut byte = [0u8; 1];
                        if stream.read_exact(&mut byte).await.is_err() {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    if stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                        let mut byte = [0u8; 1];
                        if stream.read_exact(&mut byte).await.is_err() {
                            return;
                        }
                        request.push(byte[0]);
                    }
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        (addr, task)
    }

    fn health_config(proxy_port: u16, lazy: bool) -> String {
        format!(
            "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nproxies:\n  - {{name: alpha, type: http, server: 127.0.0.1, port: {proxy_port}}}\nproxy-groups:\n  - {{name: auto, type: url-test, url: http://127.0.0.1:9/health, interval: 300, timeout: 4, tolerance: 0, lazy: {lazy}, proxies: [alpha]}}\nrules:\n  - MATCH,auto\n"
        )
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ordinary_and_controlled_instances_coexist_without_pollution() {
        let ordinary_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ordinary_addr = ordinary_target.local_addr().unwrap();
        let ordinary_accepted = Arc::new(AtomicUsize::new(0));
        let ordinary_server = tokio::spawn(echo_loop(ordinary_target, ordinary_accepted.clone()));
        let controlled_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let controlled_addr = controlled_target.local_addr().unwrap();
        let controlled_accepted = Arc::new(AtomicUsize::new(0));
        let controlled_server =
            tokio::spawn(echo_loop(controlled_target, controlled_accepted.clone()));
        let ordinary = FullEngine::new(parse_config(DIRECT_CONFIG).unwrap());
        let ordinary_listener = ordinary.start().await.unwrap().mixed_address.unwrap();
        let network = Arc::new(ControlledNetwork::new());
        let controlled = FullEngine::with_controlled_network(
            parse_config(DIRECT_CONFIG).unwrap(),
            TrustAnchors::Webpki,
            network.clone(),
        );
        let controlled_listener = controlled.start().await.unwrap().mixed_address.unwrap();

        // The ordinary instance does not create host approvals even though the
        // controlled feature is compiled into this same binary and the other
        // live instance is controlled.
        let mut client = TcpStream::connect(&ordinary_listener).await.unwrap();
        client
            .write_all(
                format!("CONNECT {ordinary_addr} HTTP/1.1\r\nHost: {ordinary_addr}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let response =
            tokio::time::timeout(Duration::from_secs(2), read_connect_response(&mut client))
                .await
                .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"));
        client.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        assert_eq!(ordinary_accepted.load(Ordering::SeqCst), 1);
        assert_eq!(controlled_accepted.load(Ordering::SeqCst), 0);
        assert_eq!(network.stats().created, 0);
        assert_eq!(network.pending_count(), 0);

        // The controlled instance in the same binary still requires approval.
        let mut cclient = TcpStream::connect(&controlled_listener).await.unwrap();
        cclient
            .write_all(
                format!("CONNECT {controlled_addr} HTTP/1.1\r\nHost: {controlled_addr}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), network.wait_for_pending(1))
            .await
            .unwrap();
        let req = network.pending_requests().remove(0);
        assert_eq!(req.purpose, Purpose::DirectTcp);
        assert_eq!(req.instance_id, network.instance_id());
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(controlled_accepted.load(Ordering::SeqCst), 0);
        network.approve(req.socket_id).unwrap();
        let response =
            tokio::time::timeout(Duration::from_secs(2), read_connect_response(&mut cclient))
                .await
                .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"));
        cclient.write_all(b"ping").await.unwrap();
        cclient.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        assert_eq!(controlled_accepted.load(Ordering::SeqCst), 1);

        // Stopping/revoking the controlled instance leaves the ordinary
        // instance and all of its future sessions intact.
        controlled.stop().await;
        network.revoke_all();
        let mut again = TcpStream::connect(&ordinary_listener).await.unwrap();
        again
            .write_all(
                format!("CONNECT {ordinary_addr} HTTP/1.1\r\nHost: {ordinary_addr}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let response =
            tokio::time::timeout(Duration::from_secs(2), read_connect_response(&mut again))
                .await
                .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"));
        again.write_all(b"ping").await.unwrap();
        again.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        assert_eq!(ordinary_accepted.load(Ordering::SeqCst), 2);
        assert_eq!(controlled_accepted.load(Ordering::SeqCst), 1);
        ordinary.stop().await;
        ordinary_server.abort();
        controlled_server.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn old_handshake_after_reload_cannot_issue_new_generation_request() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn(echo_loop(target, accepted.clone()));
        let network = Arc::new(ControlledNetwork::new());
        let engine = FullEngine::with_controlled_network(
            parse_config(DIRECT_CONFIG).unwrap(),
            TrustAnchors::Webpki,
            network.clone(),
        );
        let addr = engine.start().await.unwrap().mixed_address.unwrap();
        let mut client = TcpStream::connect(&addr).await.unwrap();
        wait_handshake_page(&engine).await;
        assert_eq!(network.stats().config_generation, 1);
        engine.reload_config(REJECT_CONFIG).unwrap();
        assert_eq!(engine.config_generation(), 2);
        assert_eq!(network.stats().config_generation, 2);
        // The pre-reload handshake session is still pinned to generation 1.
        // It must not borrow generation 2 to register an outbound approval.
        client
            .write_all(
                format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        loop {
            let pending = network.pending_requests();
            assert!(
                pending.iter().all(|req| req.config_generation != 2),
                "old handshake must never request generation-2 permission: {pending:?}"
            );
            assert!(
                pending.is_empty(),
                "stale session must be refused before registration"
            );
            if std::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let response =
            tokio::time::timeout(Duration::from_secs(1), read_connect_response(&mut client))
                .await
                .unwrap_or_default();
        assert!(!response.starts_with(b"HTTP/1.1 200"));
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
        assert_eq!(network.stats().created, 0);
        assert_eq!(network.stats().cancelled, 0);

        // A newly accepted session after the successful reload is a genuine
        // generation-2 session and uses the new reject rule.
        let mut rejected_client = TcpStream::connect(&addr).await.unwrap();
        rejected_client
            .write_all(
                format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            read_connect_response(&mut rejected_client),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(network.pending_count(), 0);
        assert_eq!(accepted.load(Ordering::SeqCst), 0);

        // A further successful reload publishes generation 3; new sessions
        // can request and receive permission under that explicit generation.
        engine.reload_config(DIRECT_CONFIG).unwrap();
        assert_eq!(engine.config_generation(), 3);
        let mut fresh = TcpStream::connect(&addr).await.unwrap();
        fresh
            .write_all(
                format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        network.wait_for_pending(1).await;
        let req = network.pending_requests().remove(0);
        assert_eq!(req.config_generation, 3);
        assert_eq!(req.network_generation, network.stats().network_generation);
        network.approve(req.socket_id).unwrap();
        let response =
            tokio::time::timeout(Duration::from_secs(2), read_connect_response(&mut fresh))
                .await
                .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"));
        fresh.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        fresh.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        engine.stop().await;
        server.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn protected_health_probe_requests_approval_and_honors_decisions() {
        let accepted = Arc::new(AtomicUsize::new(0));
        let (proxy_addr, proxy_task) = spawn_health_proxy(accepted.clone()).await;
        let network = Arc::new(ControlledNetwork::new());
        let engine = FullEngine::with_controlled_network(
            parse_config(&health_config(proxy_addr.port(), false)).unwrap(),
            TrustAnchors::Webpki,
            network.clone(),
        );
        engine.start().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), network.wait_for_pending(1))
            .await
            .unwrap();
        let req = network.pending_requests().remove(0);
        assert_eq!(req.purpose, Purpose::HealthProbe);
        assert_eq!(req.peer, Some(proxy_addr));
        assert_eq!(req.config_generation, 1);
        assert_eq!(req.network_generation, network.stats().network_generation);
        assert_eq!(req.instance_id, network.instance_id());
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
        assert_eq!(engine.health().groups["auto"].completed_rounds, 0);
        network.approve(req.socket_id).unwrap();
        let mut alive = false;
        for _ in 0..300 {
            let health = engine.health();
            if health.groups["auto"].completed_rounds >= 1 {
                let node = &health.groups["auto"].nodes["alpha"];
                alive = node.alive && node.outcome == "HEALTH_OK";
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(alive, "approved health probe must complete successfully");
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        assert_eq!(network.pending_count(), 0);
        engine.stop().await;
        proxy_task.abort();

        // Rejected probes never open a transport and leave no pending entry.
        let rejected_accepts = Arc::new(AtomicUsize::new(0));
        let (reject_proxy, reject_task) = spawn_health_proxy(rejected_accepts.clone()).await;
        let rnet = Arc::new(ControlledNetwork::new());
        let rengine = FullEngine::with_controlled_network(
            parse_config(&health_config(reject_proxy.port(), false)).unwrap(),
            TrustAnchors::Webpki,
            rnet.clone(),
        );
        rengine.start().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), rnet.wait_for_pending(1))
            .await
            .unwrap();
        let reject_req = rnet.pending_requests().remove(0);
        assert_eq!(reject_req.purpose, Purpose::HealthProbe);
        assert_eq!(reject_req.peer, Some(reject_proxy));
        rnet.reject(reject_req.socket_id).unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(rejected_accepts.load(Ordering::SeqCst), 0);
        assert_eq!(rnet.pending_count(), 0);
        assert_eq!(rnet.stats().connected, 0);
        rengine.stop().await;
        reject_task.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn protected_manual_health_probe_requests_approval_without_ambient_scope() {
        let accepted = Arc::new(AtomicUsize::new(0));
        let (proxy_addr, proxy_task) = spawn_health_proxy(accepted.clone()).await;
        let network = Arc::new(ControlledNetwork::new());
        let engine = Arc::new(FullEngine::with_controlled_network(
            parse_config(&health_config(proxy_addr.port(), true)).unwrap(),
            TrustAnchors::Webpki,
            network.clone(),
        ));
        engine.start().await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            network.pending_count(),
            0,
            "lazy group has no automatic round"
        );
        let manual = {
            let engine = engine.clone();
            tokio::spawn(async move { engine.probe_group_now("auto").await })
        };
        tokio::time::timeout(Duration::from_secs(2), network.wait_for_pending(1))
            .await
            .unwrap();
        let req = network.pending_requests().remove(0);
        assert_eq!(req.purpose, Purpose::HealthProbe);
        assert_eq!(req.peer, Some(proxy_addr));
        assert_eq!(req.config_generation, 1);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
        network.approve(req.socket_id).unwrap();
        let snapshot = tokio::time::timeout(Duration::from_secs(2), manual)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.completed_rounds, 1);
        assert!(snapshot.nodes["alpha"].alive);
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        assert_eq!(network.pending_count(), 0);
        engine.stop().await;
        proxy_task.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn controlled_apply_import_publishes_new_generation_and_rolls_back_failures() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let acc = accepted.clone();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = upstream_listener.accept().await.unwrap();
            acc.fetch_add(1, Ordering::SeqCst);
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut b = [0u8; 1];
                stream.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            assert!(head.starts_with(b"CONNECT "));
            assert!(String::from_utf8_lossy(&head).contains("Proxy-Authorization: Basic "));
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            stream.write_all(b"pong").await.unwrap();
        });

        let baseline = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nproxies:\n  - {name: old-http, type: http, server: 127.0.0.1, port: 9}\nproxy-groups:\n  - {name: manual, type: select, proxies: [old-http]}\nrules:\n  - MATCH,manual\n";
        let input = format!(
            "http://bob:p%40per-route-secret@127.0.0.1:{}#old-http\n",
            upstream_addr.port()
        );
        let network = Arc::new(ControlledNetwork::new());
        let engine = FullEngine::with_controlled_network(
            parse_config(baseline).unwrap(),
            TrustAnchors::Webpki,
            network.clone(),
        );
        let addr = engine.start().await.unwrap().mixed_address.unwrap();

        // A baseline mismatch fails before any candidate epoch or request is
        // reserved; the published snapshot and the approval network are intact.
        let drifted = baseline.replace("port: 9}", "port: 10}");
        let error = engine
            .apply_import(
                &drifted,
                input.as_bytes(),
                ImportOptions::strict(),
                ImportCollisionPolicy::Replace,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, "IMPORT_BASELINE_DRIFT");
        assert_eq!(engine.status().state, "running");
        assert_eq!(engine.config_generation(), 1);
        assert_eq!(engine.selection_revision(), 0);
        assert_eq!(network.stats().created, 0);
        assert_eq!(network.pending_count(), 0);

        // A successful controlled import publishes generation 2, and the next
        // real request is approved against that exact generation and peer.
        let receipt = engine
            .apply_import(
                baseline,
                input.as_bytes(),
                ImportOptions::strict(),
                ImportCollisionPolicy::Replace,
            )
            .await
            .expect("controlled import");
        assert_eq!(
            (receipt.previous_generation, receipt.generation),
            (1, 2),
            "import generation"
        );
        assert_eq!(receipt.replaced_nodes, 1, "import replaced nodes");
        assert_eq!(engine.config_generation(), 2, "engine generation");
        let mut client = TcpStream::connect(&addr).await.unwrap();
        client
            .write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(8), network.wait_for_pending(1))
            .await
            .expect("controlled import request pending");
        let request = network.pending_requests().remove(0);
        assert_eq!(request.peer, Some(upstream_addr), "import request peer");
        assert_eq!(request.purpose, Purpose::NamedTcp, "import request purpose");
        assert_eq!(
            request.config_generation, 2,
            "import request config generation"
        );
        assert_eq!(
            request.network_generation,
            network.stats().network_generation,
            "import request live network generation"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 0, "pre-approval accept");
        network.approve(request.socket_id).unwrap();
        let response =
            tokio::time::timeout(Duration::from_secs(2), read_connect_response(&mut client))
                .await
                .expect("connect response timeout");
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "unexpected connect response: {}",
            String::from_utf8_lossy(&response)
        );
        client.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut pong))
            .await
            .expect("echo timeout")
            .unwrap();
        assert_eq!(&pong, b"pong");
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "proxy accepts");
        engine.stop().await;
        upstream.await.unwrap();
        let net = network.stats();
        assert_eq!(
            (
                net.created,
                net.approved,
                net.connected,
                net.released_sockets
            ),
            (1, 1, 1, 1),
            "import request lifecycle: {net:?}"
        );
        assert_eq!(network.pending_count(), 0, "import pending cleanup");
        assert_eq!(net.held_sockets, 0, "import held cleanup");
        assert_eq!(net.active, 0, "import active cleanup");

        // A failure after the candidate epoch was reserved (the network was
        // externally stopped) rejects the activation and leaves generation 1
        // published. The reserved candidate is released with its last owner.
        let rollback_net = Arc::new(ControlledNetwork::new());
        let rollback = FullEngine::with_controlled_network(
            parse_config(baseline).unwrap(),
            TrustAnchors::Webpki,
            rollback_net.clone(),
        );
        rollback.start().await.unwrap();
        rollback_net.stop();
        let error = rollback
            .apply_import(
                baseline,
                input.as_bytes(),
                ImportOptions::strict(),
                ImportCollisionPolicy::Replace,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, "CONTROLLED_NETWORK_CONFLICT");
        assert_eq!(rollback.status().state, "running", "rollback status");
        assert_eq!(rollback.config_generation(), 1, "rollback generation");
        assert_eq!(rollback_net.pending_count(), 0, "rollback pending");
        let rollback_stats = rollback_net.stats();
        assert_eq!(
            (rollback_stats.created, rollback_stats.connected),
            (0, 0),
            "rollback creates no socket: {rollback_stats:?}"
        );
        rollback.stop().await;
    }
}

#[cfg(not(feature = "controlled-egress"))]
#[test]
fn controlled_runtime_feature_disabled_in_default_build() {}
