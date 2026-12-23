mod common;

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use common::counting_waker;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yone_testkit::MemoryNetwork;

fn local(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

#[tokio::test]
async fn listeners_require_prior_bind_and_networks_never_share_namespaces() {
    let first = MemoryNetwork::new();
    let second = MemoryNetwork::new();
    let unbound = local(40_000);
    assert_eq!(
        first.connect(unbound).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionRefused
    );

    let (listener, addr) = first.bind(local(0)).unwrap();
    assert_eq!(listener.local_addr(), addr);
    assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(addr.port(), 0);
    let (other_listener, other_addr) = first.bind(local(0)).unwrap();
    assert_ne!(addr.port(), other_addr.port());
    drop(other_listener);
    assert_eq!(
        first.bind(addr).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    assert_eq!(
        second.connect(addr).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionRefused,
        "another MemoryNetwork must not reach this listener"
    );

    let mut client = first.connect(addr).await.unwrap();
    let (mut server, peer) = listener.accept().await.unwrap();
    assert_eq!(
        peer,
        local(49_152),
        "client endpoints are deterministic within a network"
    );
    client.write_all(b"ping").await.unwrap();
    client.shutdown().await.unwrap();
    let mut request = [0u8; 4];
    server.read_exact(&mut request).await.unwrap();
    assert_eq!(&request, b"ping");
    let mut byte = [0u8; 1];
    assert_eq!(server.read(&mut byte).await.unwrap(), 0);
    server.write_all(b"pong").await.unwrap();
    server.shutdown().await.unwrap();
    let mut response = [0u8; 4];
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"pong");
    assert_eq!(client.read(&mut byte).await.unwrap(), 0);

    drop(listener);
    assert_eq!(
        first.connect(addr).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionRefused
    );
}

#[tokio::test]
async fn full_backlog_suspends_connects_until_accept_or_listener_drop() {
    let net = MemoryNetwork::new().with_backlog(1);
    let (listener, addr) = net.bind(local(0)).unwrap();
    let first_client = net.connect(addr).await.unwrap();
    let (waker, hits) = counting_waker();
    let mut cx = Context::from_waker(&waker);

    let mut second = Box::pin(net.connect(addr));
    assert!(matches!(second.as_mut().poll(&mut cx), Poll::Pending));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let (server_one, peer_one) = listener.accept().await.unwrap();
    assert_eq!(peer_one, local(49_152));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "accept must wake waiting connect"
    );
    let _second_client = match second.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(stream)) => stream,
        other => panic!("freed backlog slot did not admit connect: {other:?}"),
    };
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let (third_waker, third_hits) = counting_waker();
    let mut third_cx = Context::from_waker(&third_waker);
    let mut third = Box::pin(net.connect(addr));
    assert!(matches!(third.as_mut().poll(&mut third_cx), Poll::Pending));
    assert_eq!(third_hits.load(Ordering::SeqCst), 0);
    drop(listener);
    assert_eq!(
        third_hits.load(Ordering::SeqCst),
        1,
        "closing listener must wake waiting connect"
    );
    assert!(matches!(
        third.as_mut().poll(&mut third_cx),
        Poll::Ready(Err(ref error)) if error.kind() == io::ErrorKind::ConnectionRefused
    ));
    drop(first_client);
    drop(_second_client);
    drop(server_one);
}

#[tokio::test]
async fn dropping_a_listener_closes_queued_handsakes_and_propagates_configured_buffer_bound() {
    let net = MemoryNetwork::with_buffer_capacity(3);
    assert_eq!(net.buffer_capacity(), 3);
    let (listener, addr) = net.bind(local(0)).unwrap();
    let mut client = net.connect(addr).await.unwrap();
    assert_eq!(client.capacity(), 3);
    client.write_all(b"abc").await.unwrap();
    drop(listener);
    let mut byte = [0u8; 1];
    assert_eq!(client.read(&mut byte).await.unwrap(), 0);
    assert_eq!(
        client.write(b"x").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        net.connect(addr).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionRefused
    );
}
