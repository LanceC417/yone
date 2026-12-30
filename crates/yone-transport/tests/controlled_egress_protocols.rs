#[cfg(feature = "controlled-egress")]
mod common;

#[cfg(feature = "controlled-egress")]
mod enabled {

    use std::sync::Arc;
    use std::time::Duration;

    use super::common::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use yone_transport::controlled_egress::{ControlledNetwork, EgressPurpose};
    use yone_transport::{
        EgressPolicy, ShadowsocksConfig, ShadowsocksConnector, TargetAddr, TlsClientBuilder,
        WebSocketConnector,
    };

    const IO: Duration = Duration::from_secs(5);

    fn controlled_policy(config_generation: u64) -> (Arc<ControlledNetwork>, EgressPolicy) {
        let network = Arc::new(ControlledNetwork::new());
        let context = network.allocate_generation(config_generation);
        network.activate_epoch(&context, true).unwrap();
        let policy = EgressPolicy::controlled(context);
        (network, policy)
    }

    async fn approve_one(network: &ControlledNetwork, expected: EgressPurpose) -> u64 {
        network.wait_for_pending(1).await;
        let requests = network.pending_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].purpose, expected);
        assert_eq!(requests[0].config_generation, 1);
        let id = requests[0].socket_id;
        network.approve(id).unwrap();
        id
    }

    async fn assert_no_accept(listener: &TcpListener, label: &str) {
        assert!(
            tokio::time::timeout(Duration::from_millis(40), listener.accept())
                .await
                .is_err(),
            "{label}: no TCP accept may occur before approval"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn plain_ws_handshake_is_gated_by_approval_and_carries_frames() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (network, policy) = controlled_policy(1);
        let connector = Arc::new(
            WebSocketConnector::new("127.0.0.1", port, "/controlled")
                .unwrap()
                .without_tls(),
        );

        // Reject: no TCP connection, no handshake bytes, no held socket.
        let rejected_connector = connector.clone();
        let rejected_policy = policy.clone();
        let rejected = tokio::spawn(async move {
            rejected_connector
                .connect_with_policy(&rejected_policy)
                .await
        });
        network.wait_for_pending(1).await;
        let request = network.pending_requests().remove(0);
        assert_eq!(request.purpose, EgressPurpose::WebSocket);
        assert_no_accept(&listener, "ws reject").await;
        network.reject(request.socket_id).unwrap();
        assert!(rejected.await.unwrap().is_err());
        assert_no_accept(&listener, "ws rejected").await;
        let stats = network.stats();
        assert_eq!(stats.rejected, 1);
        assert_eq!(stats.connected, 0);
        assert_eq!(stats.held_sockets, 0);

        // Approve: handshake first write is committed and frames round trip.
        let accepted_connector = connector.clone();
        let accepted_policy = policy.clone();
        let task = tokio::spawn(async move {
            let mut stream = accepted_connector
                .connect_with_policy(&accepted_policy)
                .await?;
            stream.write_all(b"ws controlled payload").await?;
            stream.flush().await?;
            let mut reply = [0u8; 11];
            stream.read_exact(&mut reply).await?;
            Ok::<_, yone_transport::TransportError>(reply)
        });
        network.wait_for_pending(1).await;
        assert_eq!(
            network.pending_requests()[0].purpose,
            EgressPurpose::WebSocket
        );
        assert_no_accept(&listener, "ws approve").await;
        let id = network.pending_requests()[0].socket_id;
        network.approve(id).unwrap();
        let (mut server, _) = tokio::time::timeout(IO, listener.accept())
            .await
            .unwrap()
            .unwrap();
        let request = accept_client_handshake(&mut server).await.unwrap();
        assert_eq!(request.target, "/controlled");
        let frame = read_client_frame(&mut server).await.unwrap();
        assert_eq!(frame.payload, b"ws controlled payload");
        send_server_binary(&mut server, b"ws reply!!!")
            .await
            .unwrap();
        let reply = tokio::time::timeout(IO, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"ws reply!!!");
        let stats = network.stats();
        assert_eq!(stats.connected, 1);
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.released_sockets, 1);
        assert_eq!(stats.pending, 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wss_tls_and_ws_handshakes_are_gated_and_commit_before_application_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (network, policy) = controlled_policy(1);
        let tls = TlsClientBuilder::new("127.0.0.1")
            .unwrap()
            .with_custom_root(CA_DER)
            .alpn_protocols([b"http/1.1".as_slice()])
            .unwrap()
            .build()
            .unwrap();
        let connector = Arc::new(
            WebSocketConnector::new("127.0.0.1", port, "/wss")
                .unwrap()
                .with_tls(tls),
        );
        let rejected_connector = connector.clone();
        let rejected_policy = policy.clone();
        let rejected = tokio::spawn(async move {
            rejected_connector
                .connect_with_policy(&rejected_policy)
                .await
        });
        network.wait_for_pending(1).await;
        let request = network.pending_requests().remove(0);
        assert_eq!(request.purpose, EgressPurpose::NamedTls);
        assert_no_accept(&listener, "wss reject").await;
        network.reject(request.socket_id).unwrap();
        assert!(rejected.await.unwrap().is_err());
        assert_no_accept(&listener, "wss rejected").await;
        assert_eq!(network.stats().connected, 0);
        assert_eq!(network.stats().held_sockets, 0);

        let accepted_connector = connector.clone();
        let accepted_policy = policy.clone();
        let task = tokio::spawn(async move {
            let mut stream = accepted_connector
                .connect_with_policy(&accepted_policy)
                .await?;
            stream.write_all(b"wss controlled payload").await?;
            stream.flush().await?;
            let mut reply = [0u8; 12];
            stream.read_exact(&mut reply).await?;
            Ok::<_, yone_transport::TransportError>(reply)
        });
        network.wait_for_pending(1).await;
        assert_eq!(
            network.pending_requests()[0].purpose,
            EgressPurpose::NamedTls
        );
        assert_no_accept(&listener, "wss approve").await;
        let id = network.pending_requests()[0].socket_id;
        network.approve(id).unwrap();
        let (tcp, _) = tokio::time::timeout(IO, listener.accept())
            .await
            .unwrap()
            .unwrap();
        let acceptor = tls_acceptor(IP_CERT_DER, IP_KEY_DER, &[b"http/1.1".as_slice()]);
        let mut server = tokio::time::timeout(IO, acceptor.accept(tcp))
            .await
            .unwrap()
            .unwrap();
        let request = accept_client_handshake(&mut server).await.unwrap();
        assert_eq!(request.target, "/wss");
        let frame = read_client_frame(&mut server).await.unwrap();
        assert_eq!(frame.payload, b"wss controlled payload");
        send_server_binary(&mut server, b"wss reply!!!")
            .await
            .unwrap();
        let reply = tokio::time::timeout(IO, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"wss reply!!!");
        let stats = network.stats();
        assert_eq!(stats.connected, 1);
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.released_sockets, 1);
        assert_eq!(stats.pending, 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shadowsocks_dial_requires_approval_and_first_write_is_revocable_before_any_byte() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = ShadowsocksConfig::new("aes-128-gcm", "synthetic-r2-password").unwrap();
        let connector = ShadowsocksConnector::new("127.0.0.1", port, config).unwrap();
        let target = TargetAddr::from_host("127.0.0.1", 9).unwrap();

        // Reject: no TCP accept and no held socket.
        let (reject_network, reject_policy) = controlled_policy(1);
        let rejected_connector = connector.clone();
        let rejected_target = target.clone();
        let rejected = tokio::spawn(async move {
            rejected_connector
                .connect_with_policy(&rejected_target, &reject_policy)
                .await
        });
        reject_network.wait_for_pending(1).await;
        let request = reject_network.pending_requests().remove(0);
        assert_eq!(request.purpose, EgressPurpose::NamedTcp);
        assert_no_accept(&listener, "ss reject").await;
        reject_network.reject(request.socket_id).unwrap();
        assert!(rejected.await.unwrap().is_err());
        assert_no_accept(&listener, "ss rejected").await;
        assert_eq!(reject_network.stats().connected, 0);
        assert_eq!(reject_network.stats().held_sockets, 0);

        // Approved and TCP-connected, but revoke before the first protocol write.
        let (network, policy) = controlled_policy(1);
        let c = connector.clone();
        let p = policy.clone();
        let t = target.clone();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
        let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let mut stream = c.connect_with_policy(&t, &p).await?;
            let _ = ready_tx.send(());
            let _ = go_rx.await;
            let result = stream.write_all(b"secret before revoke").await;
            Ok::<_, yone_transport::TransportError>(result)
        });
        let id = approve_one(&network, EgressPurpose::NamedTcp).await;
        let (mut server, _) = tokio::time::timeout(IO, listener.accept())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(IO, ready_rx).await.unwrap().unwrap();
        let stats = network.stats();
        assert_eq!(stats.connected, 1);
        assert_eq!(stats.held_sockets, 1);
        assert_eq!(stats.active, 0, "first write has not happened yet");
        network.revoke(id).unwrap();
        let _ = go_tx.send(());
        let outcome = tokio::time::timeout(IO, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let err = outcome.unwrap_err();
        assert!(
            err.to_string().contains("REVOKED"),
            "unexpected error: {err}"
        );
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_millis(60), server.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "revoked Shadowsocks socket must send zero bytes");
        let stats = network.stats();
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.released_sockets, 1);
        assert_eq!(stats.revoked, 1);

        // Positive: approval then real first protocol write reaches the peer.
        let (network, policy) = controlled_policy(1);
        let c = connector.clone();
        let p = policy.clone();
        let t = target.clone();
        let task = tokio::spawn(async move {
            let mut stream = c.connect_with_policy(&t, &p).await?;
            stream.write_all(b"ss first write").await?;
            stream.flush().await?;
            drop(stream);
            Ok::<_, yone_transport::TransportError>(())
        });
        approve_one(&network, EgressPurpose::NamedTcp).await;
        let (mut server, _) = tokio::time::timeout(IO, listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut buf = vec![0u8; 256];
        let n = tokio::time::timeout(IO, server.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "approved Shadowsocks first write must reach peer");
        tokio::time::timeout(IO, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let stats = network.stats();
        assert_eq!(stats.connected, 1);
        assert_eq!(stats.active, 0);
        assert_eq!(stats.held_sockets, 0);
        assert_eq!(stats.released_sockets, 1);
        assert_eq!(stats.pending, 0);
    }
}

#[cfg(not(feature = "controlled-egress"))]
#[test]
fn controlled_egress_protocols_feature_disabled_in_default_build() {}
