mod common;

use std::net::IpAddr;
use std::time::Duration;

use common::*;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use yone_transport::{
    build_trojan_request, build_vless_request, establish_trojan, establish_vless,
    read_vless_response, OutboundProtocol, TargetAddr, TlsClientBuilder, TransportConfig,
    TrojanConfig, Uuid, VlessConfig, VlessError, VlessResponse, WebSocketConfig,
};

const IO_TIMEOUT: Duration = Duration::from_secs(15);
const PASSWORD: &str = "trojan loopback secret";
const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const UUID_BYTES: [u8; 16] = [
    0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3, 0x08, 0x11,
];

fn sha224_hex_independent(data: &[u8]) -> Vec<u8> {
    let digest = Sha224::digest(data);
    let mut out = Vec::with_capacity(56);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in digest {
        out.push(HEX[usize::from(byte >> 4)]);
        out.push(HEX[usize::from(byte & 0x0f)]);
    }
    assert_eq!(out.len(), 56);
    out
}

fn manual_socks(target: &TargetAddr) -> Vec<u8> {
    let mut out = Vec::new();
    match target.ip_addr() {
        Some(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Some(IpAddr::V6(ip)) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        None => {
            let domain = target.domain_name().expect("DNS target");
            out.push(3);
            out.push(u8::try_from(domain.len()).unwrap());
            out.extend_from_slice(domain.as_bytes());
        }
    }
    out.extend_from_slice(&target.port().to_be_bytes());
    out
}

fn manual_trojan(password: &str, target: &TargetAddr, initial: &[u8]) -> Vec<u8> {
    let mut out = sha224_hex_independent(password.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.push(0x01);
    out.extend_from_slice(&manual_socks(target));
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(initial);
    out
}

fn manual_vless(uuid: &[u8; 16], target: &TargetAddr, initial: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00];
    out.extend_from_slice(uuid);
    out.extend_from_slice(&[0x00, 0x01]);
    out.extend_from_slice(&target.port().to_be_bytes());
    match target.ip_addr() {
        Some(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Some(IpAddr::V6(ip)) => {
            out.push(3);
            out.extend_from_slice(&ip.octets());
        }
        None => {
            let domain = target.domain_name().expect("DNS target");
            out.push(2);
            out.push(u8::try_from(domain.len()).unwrap());
            out.extend_from_slice(domain.as_bytes());
        }
    }
    out.extend_from_slice(initial);
    out
}

async fn await_peer(peer: JoinHandle<Result<(), String>>) {
    timeout(IO_TIMEOUT, peer)
        .await
        .expect("peer timed out")
        .expect("peer panicked")
        .expect("peer checks failed");
}

async fn read_exact_checked(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    expected: &[u8],
) -> Result<(), String> {
    let mut actual = vec![0u8; expected.len()];
    stream
        .read_exact(&mut actual)
        .await
        .map_err(|err| format!("peer read_exact failed: {err}"))?;
    if actual != expected {
        return Err(format!(
            "wire mismatch: expected {expected:02x?}, got {actual:02x?}"
        ));
    }
    Ok(())
}

async fn tcp_listener() -> TcpListener {
    TcpListener::bind(("127.0.0.1", 0)).await.unwrap()
}

async fn accept_tcp(listener: &TcpListener) -> Result<TcpStream, String> {
    let (stream, peer) = listener
        .accept()
        .await
        .map_err(|err| format!("accept failed: {err}"))?;
    if !peer.ip().is_loopback() {
        return Err(format!("unexpected peer {peer}"));
    }
    Ok(stream)
}

fn localhost_client() -> yone_transport::TlsClient {
    TlsClientBuilder::new("localhost")
        .unwrap()
        .with_custom_root(CA_DER)
        .build()
        .unwrap()
}

#[test]
fn trojan_request_matches_independent_sha224_and_wire_layout() {
    let targets = [
        TargetAddr::domain("upstream.example", 443).unwrap(),
        TargetAddr::from_host("198.51.100.9", 8443).unwrap(),
        TargetAddr::from_host("2001:db8::1", 443).unwrap(),
    ];
    for target in &targets {
        let initial = b"early trojan payload";
        let expected = manual_trojan(PASSWORD, target, initial);
        assert_eq!(&expected[..56], sha224_hex_independent(PASSWORD.as_bytes()));
        assert_eq!(&expected[56..59], b"\r\n\x01");
        assert_eq!(
            build_trojan_request(PASSWORD, target, initial).unwrap(),
            expected
        );
        let config = TrojanConfig::new(PASSWORD).unwrap();
        assert_eq!(config.request(target, initial), expected);
        assert_eq!(
            config.request(target, &[]),
            expected[..expected.len() - initial.len()]
        );
    }
    let mut domain_socks = vec![3, 16];
    domain_socks.extend_from_slice(b"upstream.example");
    domain_socks.extend_from_slice(&443u16.to_be_bytes());
    assert_eq!(manual_socks(&targets[0]), domain_socks);
    assert!(TrojanConfig::new("").is_err());
    let redacted = format!("{:?}", TrojanConfig::new(PASSWORD).unwrap());
    assert!(!redacted.contains(PASSWORD));
}

#[test]
fn vless_uuid_is_strict_and_config_debug_is_redacted() {
    let uuid = Uuid::parse_str(UUID).unwrap();
    assert_eq!(uuid.as_bytes(), &UUID_BYTES);
    assert_eq!(Uuid::parse_str(&UUID.to_ascii_uppercase()).unwrap(), uuid);
    assert_eq!(UUID.parse::<Uuid>().unwrap(), uuid);
    assert_eq!(uuid.to_canonical_string(), UUID);
    let invalid = [
        "",
        "b831381d63244d53ad4f8cda48b30811",
        "{b831381d-6324-4d53-ad4f-8cda48b30811}",
        "urn:uuid:b831381d-6324-4d53-ad4f-8cda48b30811",
        "b831381d-6324-4d53-ad4f-8cda48b3081",
        "b831381d-6324-4d53-ad4f-8cda48b308110",
        "b831381d-6324-4d53-ad4f-8cda48b3081g",
        "b831381d-6324-4d53-ad4f-8cda48b30811 ",
        "b831381d6324-4d53-ad4f-8cda48b30811-",
        "b831381d-6324-4d53-ad4f-8cda48b3-0811",
    ];
    for candidate in invalid {
        let err = Uuid::parse_str(candidate).unwrap_err();
        assert_eq!(err.code(), "TRANSPORT_VLESS_INVALID_UUID");
        assert!(VlessConfig::new(candidate).is_err());
    }
    let config = VlessConfig::new(UUID).unwrap();
    for rendered in [format!("{uuid:?}"), format!("{config:?}")] {
        assert!(!rendered.contains(UUID));
        assert!(!rendered.contains("b831381d"));
    }
}

#[test]
fn vless_request_matches_independent_layout_for_all_address_types() {
    let uuid = Uuid::parse_str(UUID).unwrap();
    let config = VlessConfig::new(UUID).unwrap();
    let targets = [
        TargetAddr::from_host("198.51.100.23", 8080).unwrap(),
        TargetAddr::domain("vlESS.example", 443).unwrap(),
        TargetAddr::from_host("2001:db8::cafe", 443).unwrap(),
    ];
    for target in &targets {
        let actual = build_vless_request(&uuid, target);
        let expected = manual_vless(&UUID_BYTES, target, &[]);
        assert_eq!(actual, expected);
        assert_eq!(config.request(target), expected);
        assert_eq!(VlessConfig::from_uuid(uuid).request(target), expected);
    }
    assert_eq!(
        config.request(&targets[0]).len(),
        1 + 16 + 1 + 1 + 2 + 1 + 4
    );
    assert_eq!(config.request(&targets[1])[19..23], [0x01, 0xbb, 0x02, 13]);
    assert_eq!(&config.request(&targets[1])[23..36], b"vless.example");
    let v6_request = config.request(&targets[2]);
    assert_eq!(v6_request.len(), 1 + 16 + 1 + 1 + 2 + 1 + 16);
    assert_eq!(v6_request[19..22], [0x01, 0xbb, 0x03]);
    assert_eq!(v6_request[22], 0x20);
    assert_eq!(
        &v6_request[22..],
        &"2001:db8::cafe"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets()
    );
}

#[tokio::test]
async fn vless_response_parses_addons_and_fails_closed_on_bad_or_truncated_headers() {
    let (mut client, mut server) = tokio::io::duplex(64);
    server
        .write_all(&[0x00, 0x02, 0xaa, 0xbb, b'o', b'k'])
        .await
        .unwrap();
    let response = read_vless_response(&mut client).await.unwrap();
    assert_eq!(
        response,
        VlessResponse {
            version: 0,
            addons_len: 2
        }
    );
    let mut app = [0u8; 2];
    client.read_exact(&mut app).await.unwrap();
    assert_eq!(&app, b"ok");

    let (mut client, mut server) = tokio::io::duplex(64);
    server.write_all(&[0x00, 0x00, b'!']).await.unwrap();
    assert_eq!(
        read_vless_response(&mut client).await.unwrap(),
        VlessResponse {
            version: 0,
            addons_len: 0
        }
    );
    let mut marker = [0u8; 1];
    client.read_exact(&mut marker).await.unwrap();
    assert_eq!(marker, [b'!']);

    let (mut client, mut server) = tokio::io::duplex(64);
    server.write_all(&[0x01, 0x00]).await.unwrap();
    let err = read_vless_response(&mut client).await.unwrap_err();
    assert_eq!(err.code(), "TRANSPORT_VLESS_INVALID_RESPONSE_VERSION");
    assert!(matches!(
        err,
        yone_transport::TransportError::Vless(VlessError::InvalidResponseVersion)
    ));

    for truncated in [&[][..], &[0x00], &[0x00, 0x03, 0x01, 0x02]] {
        let (mut client, mut server) = tokio::io::duplex(64);
        if !truncated.is_empty() {
            server.write_all(truncated).await.unwrap();
        }
        server.shutdown().await.unwrap();
        let err = read_vless_response(&mut client).await.unwrap_err();
        assert_eq!(err.code(), "TRANSPORT_VLESS_TRUNCATED_RESPONSE");
        assert!(matches!(
            err,
            yone_transport::TransportError::Vless(VlessError::TruncatedResponse)
        ));
    }
}

async fn echo_vless_server(mut io: DuplexStream, expected: Vec<u8>) -> Result<(), String> {
    read_exact_checked(&mut io, &expected).await?;
    io.write_all(&[0x00, 0x03, 0xde, 0xad, 0xbe, b'p', b'o', b'n', b'g'])
        .await
        .map_err(|err| format!("peer response write failed: {err}"))?;
    io.flush()
        .await
        .map_err(|err| format!("peer flush failed: {err}"))?;
    read_exact_checked(&mut io, b"later").await?;
    io.write_all(b"!")
        .await
        .map_err(|err| format!("peer final write failed: {err}"))?;
    io.flush()
        .await
        .map_err(|err| format!("peer final flush failed: {err}"))?;
    Ok(())
}

#[tokio::test]
async fn vless_establish_over_arbitrary_stream_sends_request_and_skips_response_addons() {
    let target = TargetAddr::domain("upstream.example", 8443).unwrap();
    let expected = manual_vless(&UUID_BYTES, &target, b"early");
    let (client_io, server_io) = tokio::io::duplex(4096);
    let peer = tokio::spawn(echo_vless_server(server_io, expected));
    let config = VlessConfig::new(UUID).unwrap();
    let mut stream = timeout(
        IO_TIMEOUT,
        establish_vless(client_io, &config, &target, b"early"),
    )
    .await
    .expect("establish timed out")
    .expect("establish failed");
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
    stream.write_all(b"later").await.unwrap();
    stream.flush().await.unwrap();
    let mut final_byte = [0u8; 1];
    stream.read_exact(&mut final_byte).await.unwrap();
    assert_eq!(&final_byte, b"!");
    await_peer(peer).await;
}

#[tokio::test]
async fn trojan_establish_over_tls_duplex_stream_matches_sha224_request() {
    let target = TargetAddr::domain("upstream.example", 443).unwrap();
    let expected = manual_trojan(PASSWORD, &target, b"early payload");
    let (client_io, server_io) = tokio::io::duplex(4096);
    let acceptor = localhost_acceptor(&[]);
    let peer = tokio::spawn(async move {
        let mut tls = acceptor
            .accept(server_io)
            .await
            .map_err(|err| format!("server TLS accept failed: {err}"))?;
        read_exact_checked(&mut tls, &expected).await?;
        tls.write_all(b"trojan reply")
            .await
            .map_err(|err| format!("server reply failed: {err}"))?;
        tls.flush()
            .await
            .map_err(|err| format!("server flush failed: {err}"))?;
        read_exact_checked(&mut tls, b"followup").await?;
        Ok(())
    });
    let secure = timeout(IO_TIMEOUT, async {
        localhost_client().connect(client_io).await
    })
    .await
    .expect("TLS connect timed out")
    .expect("TLS connect failed");
    let config = TrojanConfig::new(PASSWORD).unwrap();
    let mut stream = timeout(
        IO_TIMEOUT,
        establish_trojan(secure, &config, &target, b"early payload"),
    )
    .await
    .expect("Trojan establish timed out")
    .expect("Trojan establish failed");
    let mut reply = [0u8; 12];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"trojan reply");
    stream.write_all(b"followup").await.unwrap();
    stream.flush().await.unwrap();
    await_peer(peer).await;
}

#[tokio::test]
async fn unified_trojan_over_strict_tls_connects_to_local_peer() {
    let listener = tcp_listener().await;
    let port = listener.local_addr().unwrap().port();
    let target = TargetAddr::domain("trojan-target.example", 443).unwrap();
    let initial = b"trojan initial bytes";
    let reply = b"trojan upstream reply";
    let expected = manual_trojan(PASSWORD, &target, initial);
    let peer_expected = expected.clone();
    let peer = tokio::spawn(async move {
        let tcp = accept_tcp(&listener).await?;
        let mut tls = localhost_acceptor(&[])
            .accept(tcp)
            .await
            .map_err(|err| format!("server TLS accept failed: {err}"))?;
        read_exact_checked(&mut tls, &peer_expected).await?;
        tls.write_all(reply)
            .await
            .map_err(|err| format!("server reply failed: {err}"))?;
        tls.flush()
            .await
            .map_err(|err| format!("server flush failed: {err}"))?;
        read_exact_checked(&mut tls, b"trojan followup").await?;
        Ok(())
    });
    let config = TransportConfig::new(
        "127.0.0.1",
        port,
        OutboundProtocol::Trojan {
            config: TrojanConfig::new(PASSWORD).unwrap(),
            target: target.clone(),
        },
    )
    .unwrap();
    assert!(config.has_tls());
    assert!(config.tls_client().is_some());
    assert!(config.websocket_config().is_none());
    assert_eq!(config.server_host(), "127.0.0.1");
    assert_eq!(config.server_port(), port);
    assert_eq!(config.protocol().name(), "trojan");
    assert_eq!(config.protocol().target(), &target);
    config.validate().unwrap();
    let config = config.with_tls(localhost_client()).unwrap();
    let mut stream = timeout(IO_TIMEOUT, config.connect_with_payload(initial))
        .await
        .expect("unified Trojan connect timed out")
        .expect("unified Trojan connect failed");
    let mut actual = vec![0u8; reply.len()];
    timeout(IO_TIMEOUT, stream.read_exact(&mut actual))
        .await
        .expect("reply read timed out")
        .unwrap();
    assert_eq!(actual, reply);
    stream.write_all(b"trojan followup").await.unwrap();
    stream.flush().await.unwrap();
    await_peer(peer).await;
}

#[tokio::test]
async fn unified_trojan_default_trust_rejects_private_ca_and_never_sends_password() {
    let listener = tcp_listener().await;
    let port = listener.local_addr().unwrap().port();
    let peer = tokio::spawn(async move {
        let tcp = accept_tcp(&listener).await?;
        let accepted = localhost_acceptor(&[]).accept(tcp).await;
        if accepted.is_ok() {
            return Err("server unexpectedly completed TLS with an untrusted client".to_string());
        }
        Ok(())
    });
    let target = TargetAddr::domain("blocked.example", 443).unwrap();
    let config = TransportConfig::new(
        "localhost",
        port,
        OutboundProtocol::Trojan {
            config: TrojanConfig::new(PASSWORD).unwrap(),
            target,
        },
    )
    .unwrap();
    assert!(config.has_tls());
    let err = match timeout(IO_TIMEOUT, config.connect_with_payload(b"private payload"))
        .await
        .expect("default-trust connection timed out")
    {
        Ok(_) => panic!("private CA must not be trusted by default"),
        Err(err) => err,
    };
    assert_eq!(err.code(), "TRANSPORT_TLS_CERTIFICATE_INVALID");
    let rendered = format!("{err} {err:?}");
    assert!(!rendered.contains(PASSWORD));
    assert!(!rendered.contains("private payload"));
    await_peer(peer).await;
}

#[tokio::test]
async fn unified_vless_raw_tcp_establishes_and_remains_bidirectional() {
    let listener = tcp_listener().await;
    let port = listener.local_addr().unwrap().port();
    let target = TargetAddr::domain("raw-vless.example", 80).unwrap();
    let initial = b"vless raw initial";
    let reply = b"vless-raw-reply";
    let expected = manual_vless(&UUID_BYTES, &target, initial);
    let peer_expected = expected.clone();
    let peer = tokio::spawn(async move {
        let mut tcp = accept_tcp(&listener).await?;
        read_exact_checked(&mut tcp, &peer_expected).await?;
        let mut response = vec![0x00, 0x02, 0xaa, 0xbb];
        response.extend_from_slice(reply);
        tcp.write_all(&response)
            .await
            .map_err(|err| format!("server reply failed: {err}"))?;
        tcp.flush()
            .await
            .map_err(|err| format!("server flush failed: {err}"))?;
        read_exact_checked(&mut tcp, b"raw-after").await?;
        tcp.write_all(b"final")
            .await
            .map_err(|err| format!("server final reply failed: {err}"))?;
        tcp.flush()
            .await
            .map_err(|err| format!("server final flush failed: {err}"))?;
        Ok(())
    });
    let config = TransportConfig::new(
        "127.0.0.1",
        port,
        OutboundProtocol::Vless {
            config: VlessConfig::new(UUID).unwrap(),
            target: target.clone(),
        },
    )
    .unwrap();
    assert!(config.has_tls());
    assert_eq!(config.protocol().name(), "vless");
    assert_eq!(config.protocol().target(), &target);
    let config = config.without_tls().unwrap();
    assert!(!config.has_tls());
    assert!(config.websocket_config().is_none());
    let mut stream = timeout(IO_TIMEOUT, config.connect_with_payload(initial))
        .await
        .expect("unified raw VLESS connect timed out")
        .expect("unified raw VLESS connect failed");
    let mut actual = vec![0u8; reply.len()];
    timeout(IO_TIMEOUT, stream.read_exact(&mut actual))
        .await
        .expect("reply read timed out")
        .unwrap();
    assert_eq!(actual, reply);
    stream.write_all(b"raw-after").await.unwrap();
    stream.flush().await.unwrap();
    let mut final_reply = [0u8; 5];
    stream.read_exact(&mut final_reply).await.unwrap();
    assert_eq!(&final_reply, b"final");
    await_peer(peer).await;
}

#[tokio::test]
async fn unified_vless_over_custom_root_tls_establishes_and_streams() {
    let listener = tcp_listener().await;
    let port = listener.local_addr().unwrap().port();
    let target = TargetAddr::domain("tls-vless.example", 443).unwrap();
    let initial = b"vless tls initial";
    let reply = b"vless-tls-reply";
    let expected = manual_vless(&UUID_BYTES, &target, initial);
    let peer_expected = expected.clone();
    let peer = tokio::spawn(async move {
        let tcp = accept_tcp(&listener).await?;
        let mut tls = localhost_acceptor(&[])
            .accept(tcp)
            .await
            .map_err(|err| format!("server TLS accept failed: {err}"))?;
        read_exact_checked(&mut tls, &peer_expected).await?;
        let mut response = vec![0x00, 0x01, 0xff];
        response.extend_from_slice(reply);
        tls.write_all(&response)
            .await
            .map_err(|err| format!("server reply failed: {err}"))?;
        tls.flush()
            .await
            .map_err(|err| format!("server flush failed: {err}"))?;
        read_exact_checked(&mut tls, b"tls-followup").await?;
        Ok(())
    });
    let config = TransportConfig::new(
        "127.0.0.1",
        port,
        OutboundProtocol::Vless {
            config: VlessConfig::new(UUID).unwrap(),
            target,
        },
    )
    .unwrap();
    let config = config.with_tls(localhost_client()).unwrap();
    assert!(config.has_tls());
    assert!(config.websocket_config().is_none());
    let mut stream = timeout(IO_TIMEOUT, config.connect_with_payload(initial))
        .await
        .expect("unified TLS VLESS connect timed out")
        .expect("unified TLS VLESS connect failed");
    let mut actual = vec![0u8; reply.len()];
    timeout(IO_TIMEOUT, stream.read_exact(&mut actual))
        .await
        .expect("reply read timed out")
        .unwrap();
    assert_eq!(actual, reply);
    stream.write_all(b"tls-followup").await.unwrap();
    stream.flush().await.unwrap();
    await_peer(peer).await;
}

#[tokio::test]
async fn unified_vless_over_websocket_and_custom_root_tls_roundtrips() {
    let listener = tcp_listener().await;
    let port = listener.local_addr().unwrap().port();
    let target = TargetAddr::domain("wss-vless.example", 443).unwrap();
    let initial = b"vless wss initial";
    let reply = b"vless-wss-fragmented-reply";
    let expected = manual_vless(&UUID_BYTES, &target, initial);
    let peer_expected = expected.clone();
    let peer = tokio::spawn(async move {
        let tcp = accept_tcp(&listener).await?;
        let mut tls = localhost_acceptor(&[])
            .accept(tcp)
            .await
            .map_err(|err| format!("server TLS accept failed: {err}"))?;
        let request = accept_client_handshake(&mut tls).await?;
        if request.method != "GET" || request.target != "/vless-ws" {
            return Err(format!(
                "unexpected WebSocket request line: {} {}",
                request.method, request.target
            ));
        }
        let expected_host = format!("127.0.0.1:{port}");
        if request.single("host")? != expected_host {
            return Err("unexpected WebSocket Host header".to_string());
        }
        let frame = read_client_frame(&mut tls).await?;
        if !frame.fin || frame.opcode != 0x2 || frame.payload != peer_expected {
            return Err("VLESS request did not arrive as one masked binary frame".to_string());
        }
        let mut response = vec![0x00, 0x03, 0xde, 0xad, 0xbe];
        response.extend_from_slice(reply);
        let split = 6;
        tls.write_all(&common::encode_server_frame(false, 0x2, &response[..split]))
            .await
            .map_err(|err| format!("server first WS fragment write failed: {err}"))?;
        tls.write_all(&common::encode_server_frame(true, 0x0, &response[split..]))
            .await
            .map_err(|err| format!("server final WS fragment write failed: {err}"))?;
        tls.flush()
            .await
            .map_err(|err| format!("server flush failed: {err}"))?;
        let after = read_client_frame(&mut tls).await?;
        if !after.fin || after.opcode != 0x2 || after.payload != b"wss-after" {
            return Err("followup payload did not arrive as a masked binary frame".to_string());
        }
        Ok(())
    });
    let config = TransportConfig::new(
        "127.0.0.1",
        port,
        OutboundProtocol::Vless {
            config: VlessConfig::new(UUID).unwrap(),
            target,
        },
    )
    .unwrap();
    let config = config
        .with_tls(localhost_client())
        .unwrap()
        .with_websocket_path("/vless-ws")
        .unwrap();
    assert!(config.has_tls());
    assert!(config.websocket_config().is_some());
    let mut stream = timeout(IO_TIMEOUT, config.connect_with_payload(initial))
        .await
        .expect("unified WSS VLESS connect timed out")
        .expect("unified WSS VLESS connect failed");
    let mut actual = vec![0u8; reply.len()];
    timeout(IO_TIMEOUT, stream.read_exact(&mut actual))
        .await
        .expect("reply read timed out")
        .unwrap();
    assert_eq!(actual, reply);
    stream.write_all(b"wss-after").await.unwrap();
    stream.flush().await.unwrap();
    await_peer(peer).await;
}

#[tokio::test]
async fn unified_trojan_over_websocket_and_custom_root_tls_roundtrips() {
    let listener = tcp_listener().await;
    let port = listener.local_addr().unwrap().port();
    let target = TargetAddr::domain("wss-trojan.example", 443).unwrap();
    let initial = b"trojan wss initial";
    let reply = b"trojan-wss-fragmented-reply";
    let expected = manual_trojan(PASSWORD, &target, initial);
    let peer_expected = expected.clone();
    let peer = tokio::spawn(async move {
        let tcp = accept_tcp(&listener).await?;
        let mut tls = localhost_acceptor(&[])
            .accept(tcp)
            .await
            .map_err(|err| format!("server TLS accept failed: {err}"))?;
        let request = accept_client_handshake(&mut tls).await?;
        if request.method != "GET" || request.target != "/trojan-ws" {
            return Err(format!(
                "unexpected WebSocket request line: {} {}",
                request.method, request.target
            ));
        }
        let expected_host = format!("127.0.0.1:{port}");
        if request.single("host")? != expected_host {
            return Err("unexpected WebSocket Host header".to_string());
        }
        let frame = read_client_frame(&mut tls).await?;
        if !frame.fin || frame.opcode != 0x2 || frame.payload != peer_expected {
            return Err("Trojan request did not arrive as one masked binary frame".to_string());
        }
        let split = 8;
        tls.write_all(&common::encode_server_frame(false, 0x2, &reply[..split]))
            .await
            .map_err(|err| format!("server first WS fragment write failed: {err}"))?;
        tls.write_all(&common::encode_server_frame(true, 0x0, &reply[split..]))
            .await
            .map_err(|err| format!("server final WS fragment write failed: {err}"))?;
        tls.flush()
            .await
            .map_err(|err| format!("server flush failed: {err}"))?;
        let after = read_client_frame(&mut tls).await?;
        if !after.fin || after.opcode != 0x2 || after.payload != b"trojan-wss-after" {
            return Err("followup payload did not arrive as a masked binary frame".to_string());
        }
        Ok(())
    });
    let config = TransportConfig::new(
        "127.0.0.1",
        port,
        OutboundProtocol::Trojan {
            config: TrojanConfig::new(PASSWORD).unwrap(),
            target,
        },
    )
    .unwrap();
    let config = config
        .with_tls(localhost_client())
        .unwrap()
        .with_websocket_path("/trojan-ws")
        .unwrap();
    assert!(config.has_tls());
    assert!(config.websocket_config().is_some());
    let mut stream = timeout(IO_TIMEOUT, config.connect_with_payload(initial))
        .await
        .expect("unified WSS Trojan connect timed out")
        .expect("unified WSS Trojan connect failed");
    let mut actual = vec![0u8; reply.len()];
    timeout(IO_TIMEOUT, stream.read_exact(&mut actual))
        .await
        .expect("reply read timed out")
        .unwrap();
    assert_eq!(actual, reply);
    stream.write_all(b"trojan-wss-after").await.unwrap();
    stream.flush().await.unwrap();
    await_peer(peer).await;
}

#[test]
fn unified_connector_rejects_unsupported_layer_combinations_and_bad_hosts() {
    let target = TargetAddr::domain("target.example", 443).unwrap();
    let ws = WebSocketConfig::for_host("/ws", "localhost", 443).unwrap();
    let ss_proto = OutboundProtocol::Shadowsocks {
        config: yone_transport::ShadowsocksConfig::new("aes-128-gcm", "transport test password")
            .unwrap(),
        target: target.clone(),
    };
    assert_eq!(ss_proto.name(), "shadowsocks");
    assert_eq!(ss_proto.target(), &target);
    let ss = TransportConfig::new("localhost", 8388, ss_proto.clone()).unwrap();
    assert!(!ss.has_tls());
    assert!(ss.tls_client().is_none());
    assert!(ss.websocket_config().is_none());
    ss.validate().unwrap();
    let err = ss.with_tls(localhost_client()).unwrap_err();
    assert!(err.is_unsupported_config());
    assert_eq!(err.code(), "TRANSPORT_UNSUPPORTED_CONFIG");
    let err = TransportConfig::new("localhost", 8388, ss_proto)
        .unwrap()
        .with_websocket(ws.clone())
        .unwrap_err();
    assert_eq!(err.code(), "TRANSPORT_UNSUPPORTED_CONFIG");

    let trojan_proto = OutboundProtocol::Trojan {
        config: TrojanConfig::new(PASSWORD).unwrap(),
        target: target.clone(),
    };
    assert_eq!(trojan_proto.name(), "trojan");
    let trojan = TransportConfig::new("localhost", 443, trojan_proto.clone()).unwrap();
    assert!(trojan.has_tls());
    assert!(trojan.tls_client().is_some());
    assert!(trojan.websocket_config().is_none());
    assert_eq!(
        trojan.without_tls().unwrap_err().code(),
        "TRANSPORT_UNSUPPORTED_CONFIG"
    );
    let trojan_ws = TransportConfig::new("localhost", 443, trojan_proto)
        .unwrap()
        .with_websocket(ws.clone())
        .unwrap();
    assert!(trojan_ws.has_tls());
    assert!(trojan_ws.tls_client().is_some());
    assert!(trojan_ws.websocket_config().is_some());
    trojan_ws.validate().unwrap();
    assert_eq!(
        trojan_ws.without_tls().unwrap_err().code(),
        "TRANSPORT_UNSUPPORTED_CONFIG"
    );

    let vless_proto = OutboundProtocol::Vless {
        config: VlessConfig::new(UUID).unwrap(),
        target,
    };
    assert_eq!(vless_proto.name(), "vless");
    let vless = TransportConfig::new("localhost", 443, vless_proto.clone()).unwrap();
    assert!(vless.has_tls());
    let vless = vless.without_tls().unwrap().with_websocket(ws).unwrap();
    assert!(!vless.has_tls());
    assert!(vless.websocket_config().is_some());
    vless.validate().unwrap();
    for bad_host in ["", "bad host", "localhost/path", "[::1", "user@localhost"] {
        let err = TransportConfig::new(bad_host, 443, vless_proto.clone()).unwrap_err();
        assert_eq!(err.code(), "TRANSPORT_INVALID_HOST");
        let rendered = format!("{err} {err:?}");
        assert!(!rendered.contains(UUID));
        assert!(!rendered.contains(PASSWORD));
    }
}
