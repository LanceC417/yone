use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use yone_core::parse_config;
use yone_runtime::FullEngine;

const DIRECT_CONFIG: &str = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,DIRECT\n";

/// Ordinary engines must keep using their ordinary egress path from the same
/// source build whether or not the optional controlled-egress feature is
/// compiled into this test binary. Compiling the capability must not switch
/// ordinary instances into an approval-gated mode.
#[tokio::test(flavor = "current_thread")]
async fn ordinary_engine_direct_works_with_and_without_controlled_feature() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let acc = accepted.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        acc.fetch_add(1, Ordering::SeqCst);
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        stream.write_all(b"pong").await.unwrap();
    });
    let engine = FullEngine::new(parse_config(DIRECT_CONFIG).unwrap());
    let addr = engine.start().await.unwrap().mixed_address.unwrap();
    let mut client = TcpStream::connect(&addr).await.unwrap();
    client
        .write_all(
            format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap();
        head.push(byte[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    client.write_all(b"ping").await.unwrap();
    let mut pong = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut pong))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&pong, b"pong");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    engine.stop().await;
    server.await.unwrap();
}
