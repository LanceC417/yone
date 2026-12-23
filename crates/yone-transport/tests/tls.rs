mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use yone_transport::{TlsClient, TlsClientBuilder, TlsError, TokioRustlsStream, TransportError};

const IO_TIMEOUT: Duration = Duration::from_secs(8);

fn tls_error(err: TransportError) -> TlsError {
    match err {
        TransportError::Tls(e) => e,
        other => panic!("expected TLS error, got {other:?}"),
    }
}

/// Start one loopback TLS peer that verifies the decrypted request and replies.
async fn start_tls_echo(
    acceptor: TlsAcceptor,
    expected_request: Vec<u8>,
    reply: Vec<u8>,
) -> (SocketAddr, JoinHandle<Result<(), String>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let (tcp, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept: {e}"))?;
        let mut tls = acceptor
            .accept(tcp)
            .await
            .map_err(|e| format!("server TLS accept: {e}"))?;
        let mut buf = vec![0u8; expected_request.len()];
        tls.read_exact(&mut buf)
            .await
            .map_err(|e| format!("read request: {e}"))?;
        if buf != expected_request {
            return Err(format!("server got unexpected plaintext {buf:?}"));
        }
        tls.write_all(&reply)
            .await
            .map_err(|e| format!("write reply: {e}"))?;
        tls.flush().await.map_err(|e| format!("flush reply: {e}"))?;
        tls.shutdown()
            .await
            .map_err(|e| format!("shutdown TLS: {e}"))?;
        Ok(())
    });
    (addr, handle)
}

fn assert_static_stream<S>(_stream: &TokioRustlsStream<S>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
}

#[tokio::test]
async fn strict_tls_tcp_echo_succeeds_with_custom_root_and_alpn() {
    let acceptor = localhost_acceptor(&[b"h2".as_slice(), b"http/1.1".as_slice()]);
    let (addr, server) = start_tls_echo(
        acceptor,
        b"hello over tls".to_vec(),
        b"verified reply".to_vec(),
    )
    .await;
    let client = TlsClientBuilder::new("localhost")
        .expect("valid DNS name")
        .with_custom_root(CA_DER)
        .alpn_protocols([b"h2".as_slice()])
        .expect("valid ALPN")
        .build()
        .expect("strict TLS client builds");
    let tcp = TcpStream::connect(addr).await.expect("connect loopback");
    let mut stream = tokio::time::timeout(IO_TIMEOUT, client.connect(tcp))
        .await
        .expect("TLS handshake timeout")
        .expect("trusted localhost certificate and ALPN must succeed");
    assert_eq!(
        stream.get_ref().get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice())
    );
    stream
        .write_all(b"hello over tls")
        .await
        .expect("write encrypted request");
    stream.flush().await.expect("flush encrypted request");
    let mut reply = [0u8; 14];
    stream
        .read_exact(&mut reply)
        .await
        .expect("read encrypted reply");
    assert_eq!(&reply, b"verified reply");
    drop(stream);
    tokio::time::timeout(IO_TIMEOUT, server)
        .await
        .expect("server timeout")
        .expect("server task panicked")
        .expect("server verified request and sent reply");
}

#[tokio::test]
async fn tls_wraps_arbitrary_async_stream_and_validates_ip_san() {
    // 1. Arbitrary S: an in-memory DuplexStream, not a TCP socket.
    let (client_io, server_io) = tokio::io::duplex(4096);
    let acceptor = localhost_acceptor(&[]);
    let server = tokio::spawn(async move {
        let mut tls = acceptor
            .accept(server_io)
            .await
            .map_err(|e| format!("duplex TLS accept: {e}"))?;
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf)
            .await
            .map_err(|e| format!("duplex read: {e}"))?;
        if &buf != b"dupx" {
            return Err("unexpected duplex request".to_string());
        }
        tls.write_all(b"done")
            .await
            .map_err(|e| format!("duplex write: {e}"))?;
        tls.flush()
            .await
            .map_err(|e| format!("duplex flush: {e}"))?;
        Ok::<(), String>(())
    });
    let client = TlsClientBuilder::new("localhost")
        .expect("valid name")
        .with_custom_root(CA_DER)
        .build()
        .expect("build");
    let mut stream: TokioRustlsStream<tokio::io::DuplexStream> =
        tokio::time::timeout(IO_TIMEOUT, client.connect(client_io))
            .await
            .expect("duplex handshake timeout")
            .expect("TLS over arbitrary AsyncRead+AsyncWrite stream");
    assert_static_stream(&stream);
    stream
        .write_all(b"dupx")
        .await
        .expect("write duplex plaintext");
    stream.flush().await.expect("flush duplex plaintext");
    let mut buf = [0u8; 4];
    stream
        .read_exact(&mut buf)
        .await
        .expect("read duplex reply");
    assert_eq!(&buf, b"done");
    drop(stream);
    tokio::time::timeout(IO_TIMEOUT, server)
        .await
        .expect("duplex server timeout")
        .expect("duplex server task panicked")
        .expect("duplex server succeeded");

    // 2. IP target with an IP SAN certificate; no SNI is sent for an IP literal.
    let acceptor = tls_acceptor(IP_CERT_DER, IP_KEY_DER, &[]);
    let (addr, server) = start_tls_echo(acceptor, b"ping".to_vec(), b"pong".to_vec()).await;
    let ip_client = TlsClientBuilder::new("127.0.0.1")
        .expect("valid IP")
        .with_custom_root(CA_DER)
        .build()
        .expect("build");
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = tokio::time::timeout(IO_TIMEOUT, ip_client.connect(tcp))
        .await
        .expect("IP TLS timeout")
        .expect("IP SAN must match 127.0.0.1");
    stream.write_all(b"ping").await.expect("write IP request");
    stream.flush().await.expect("flush IP request");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read IP reply");
    assert_eq!(&buf, b"pong");
    drop(stream);
    tokio::time::timeout(IO_TIMEOUT, server)
        .await
        .expect("IP server timeout")
        .expect("IP server task")
        .expect("IP server verified request");
}

#[tokio::test]
async fn explicit_server_name_override_is_still_strictly_verified() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acceptor = localhost_acceptor(&[]);
    let server = tokio::spawn(async move {
        let (tcp, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept: {e}"))?;
        let mut tls = acceptor
            .accept(tcp)
            .await
            .map_err(|e| format!("accept TLS: {e}"))?;
        let sni = tls.get_ref().1.server_name().map(str::to_ascii_lowercase);
        let mut buf = [0u8; 6];
        tls.read_exact(&mut buf)
            .await
            .map_err(|e| format!("read: {e}"))?;
        tls.write_all(b"ok")
            .await
            .map_err(|e| format!("write: {e}"))?;
        tls.flush().await.map_err(|e| format!("flush: {e}"))?;
        Ok::<(Option<String>, [u8; 6]), String>((sni, buf))
    });
    let client = TlsClientBuilder::new("127.0.0.1")
        .expect("IP target")
        .server_name("proxy.test")
        .expect("explicit SNI override")
        .with_custom_root(CA_DER)
        .build()
        .expect("build");
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = tokio::time::timeout(IO_TIMEOUT, client.connect(tcp))
        .await
        .expect("handshake timeout")
        .expect("proxy.test is present in SAN and signed by trusted test CA");
    stream.write_all(b"sni-ok").await.expect("write");
    stream.flush().await.expect("flush");
    let mut buf = [0u8; 2];
    stream.read_exact(&mut buf).await.expect("read");
    assert_eq!(&buf, b"ok");
    drop(stream);
    let (sni, request) = tokio::time::timeout(IO_TIMEOUT, server)
        .await
        .expect("server timeout")
        .expect("server panicked")
        .expect("server succeeded");
    assert_eq!(
        sni.as_deref(),
        Some("proxy.test"),
        "SNI must use the explicit server_name, not the IP target"
    );
    assert_eq!(&request, b"sni-ok");
}

/// Attempt a client handshake that must fail closed, and require the TLS peer
/// to also reject it (so no application plaintext is exchanged).
async fn rejected_handshake(acceptor: TlsAcceptor, client: TlsClient) -> TlsError {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept TCP: {e}"))?;
        let mut tls = acceptor
            .accept(tcp)
            .await
            .map_err(|e| format!("server rejected TLS: {e}"))?;
        let mut buf = [0u8; 32];
        let n = tls
            .read(&mut buf)
            .await
            .map_err(|e| format!("read after accept: {e}"))?;
        Ok::<usize, String>(n)
    });
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let result = tokio::time::timeout(IO_TIMEOUT, client.connect(tcp))
        .await
        .expect("rejected TLS handshake timed out");
    let err = match result {
        Ok(_stream) => panic!("strict TLS validation unexpectedly succeeded"),
        Err(err) => err,
    };
    let code = match &err {
        TransportError::Tls(e) => e.code(),
        _ => err.code(),
    };
    assert_eq!(
        err.to_string(),
        code,
        "Display must only be the stable code"
    );
    let server_result = tokio::time::timeout(IO_TIMEOUT, server)
        .await
        .expect("server did not reject failed handshake")
        .expect("server task panicked");
    assert!(
        server_result.is_err(),
        "server completed TLS/app exchange despite client rejection: {server_result:?}"
    );
    tls_error(err)
}

#[tokio::test]
async fn untrusted_certificate_chain_is_rejected_even_with_custom_root() {
    let err = rejected_handshake(
        tls_acceptor(UNTRUSTED_CERT_DER, UNTRUSTED_KEY_DER, &[]),
        TlsClientBuilder::new("localhost")
            .expect("name")
            .with_custom_root(CA_DER)
            .build()
            .expect("build"),
    )
    .await;
    assert_eq!(err, TlsError::CertificateInvalid);
    assert_eq!(err.code(), "TRANSPORT_TLS_CERTIFICATE_INVALID");
}

#[tokio::test]
async fn default_webpki_trust_is_enabled_and_rejects_private_test_ca() {
    let client = TlsClientBuilder::new("localhost")
        .expect("name")
        .build()
        .expect("bundled WebPKI roots must be available offline");
    let err = rejected_handshake(localhost_acceptor(&[]), client).await;
    assert_eq!(err, TlsError::CertificateInvalid);
    assert_eq!(err.code(), "TRANSPORT_TLS_CERTIFICATE_INVALID");
}

#[tokio::test]
async fn hostname_mismatch_is_rejected_for_dns_and_ip_targets() {
    // Trusted chain, but DNS:localhost certificate is presented for IP target.
    let client = TlsClientBuilder::new("127.0.0.1")
        .expect("valid IP")
        .with_custom_root(CA_DER)
        .build()
        .expect("build");
    let err = rejected_handshake(localhost_acceptor(&[]), client).await;
    assert_eq!(err, TlsError::HostnameMismatch);
    assert_eq!(err.code(), "TRANSPORT_TLS_HOSTNAME_MISMATCH");

    // Trusted chain, but certificate only names localhost/proxy.test.
    let client = TlsClientBuilder::new("wrong.example.test")
        .expect("valid DNS")
        .with_custom_root(CA_DER)
        .build()
        .expect("build");
    let err = rejected_handshake(localhost_acceptor(&[]), client).await;
    assert_eq!(err, TlsError::HostnameMismatch);
}

#[tokio::test]
async fn alpn_mismatch_fails_closed_with_coded_error() {
    let client = TlsClientBuilder::new("localhost")
        .expect("name")
        .with_custom_root(CA_DER)
        .alpn_protocols([b"h2".as_slice()])
        .expect("alpn")
        .build()
        .expect("build");
    let err = rejected_handshake(localhost_acceptor(&[b"http/1.1".as_slice()]), client).await;
    assert_eq!(err, TlsError::AlpnFailed);
    assert_eq!(err.code(), "TRANSPORT_TLS_ALPN_FAILED");
}
