//! Regression boundaries for in-memory endpoint allocation and Connect cancellation.

mod common;

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use common::counting_waker;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yone_testkit::{MemoryNetwork, MemoryStream};

const FIRST_LISTENER_PORT: u16 = 40_000;
const LAST_LISTENER_PORT: u16 = 65_535;
const LAST_CLIENT_PORT: u16 = 65_535;
const LISTENER_PORT_COUNT: usize = 25_536;
const FIRST_CLIENT_PORT: u16 = 49_152;

fn local(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn expect_ready(poll: Poll<io::Result<MemoryStream>>, action: &str) -> MemoryStream {
    match poll {
        Poll::Ready(Ok(stream)) => stream,
        Poll::Ready(Err(error)) => panic!("{action}: {error}"),
        Poll::Pending => panic!("{action}: unexpectedly pending"),
    }
}

#[tokio::test]
async fn dropping_a_pending_connect_prevents_a_stale_wake_when_accept_advances_the_queue() {
    let net = MemoryNetwork::new().with_backlog(1);
    let (listener, addr) = net.bind(local(0)).unwrap();
    let first_client = net.connect(addr).await.unwrap();

    let (cancelled_waker, cancelled_hits) = counting_waker();
    let mut cancelled_cx = Context::from_waker(&cancelled_waker);
    let mut cancelled = Box::pin(net.connect(addr));
    assert!(matches!(
        cancelled.as_mut().poll(&mut cancelled_cx),
        Poll::Pending
    ));
    drop(cancelled);

    let (first_server, first_peer) = listener.accept().await.unwrap();
    assert_eq!(first_peer, local(FIRST_CLIENT_PORT));
    assert_eq!(
        cancelled_hits.load(Ordering::SeqCst),
        0,
        "a cancelled connect must not be woken by an unrelated accept"
    );
    assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);

    let second_client = net.connect(addr).await.unwrap();
    let (second_server, second_peer) = listener.accept().await.unwrap();
    assert_eq!(second_peer, local(FIRST_CLIENT_PORT + 1));
    assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);
    drop((first_client, first_server, second_client, second_server));
}

#[tokio::test]
async fn cancelling_one_of_several_pending_connects_preserves_other_wakes_and_ports() {
    let net = MemoryNetwork::new().with_backlog(1);
    let (listener, addr) = net.bind(local(0)).unwrap();
    let first_client = net.connect(addr).await.unwrap();

    let (cancelled_waker, cancelled_hits) = counting_waker();
    let mut cancelled_cx = Context::from_waker(&cancelled_waker);
    let mut cancelled = Box::pin(net.connect(addr));
    assert!(matches!(
        cancelled.as_mut().poll(&mut cancelled_cx),
        Poll::Pending
    ));

    let (survivor_waker, survivor_hits) = counting_waker();
    let mut survivor_cx = Context::from_waker(&survivor_waker);
    let mut survivor = Box::pin(net.connect(addr));
    assert!(matches!(
        survivor.as_mut().poll(&mut survivor_cx),
        Poll::Pending
    ));
    drop(cancelled);

    let (first_server, first_peer) = listener.accept().await.unwrap();
    assert_eq!(first_peer, local(FIRST_CLIENT_PORT));
    assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);
    assert_eq!(survivor_hits.load(Ordering::SeqCst), 1);

    let survivor_client = expect_ready(
        survivor.as_mut().poll(&mut survivor_cx),
        "surviving connect after accept",
    );
    let (second_server, second_peer) = listener.accept().await.unwrap();
    assert_eq!(
        second_peer,
        local(FIRST_CLIENT_PORT + 1),
        "the cancelled connect must not consume a client port"
    );
    assert_eq!(survivor_hits.load(Ordering::SeqCst), 1);
    drop((first_client, first_server, survivor_client, second_server));
}

#[tokio::test]
async fn connects_sharing_a_waker_have_independent_cancellation_and_wake_registrations() {
    let net = MemoryNetwork::new().with_backlog(1);
    let (listener, addr) = net.bind(local(0)).unwrap();
    let first_client = net.connect(addr).await.unwrap();
    let (waker, hits) = counting_waker();
    let mut cx = Context::from_waker(&waker);

    let mut cancelled = Box::pin(net.connect(addr));
    let mut survivor = Box::pin(net.connect(addr));
    assert!(matches!(cancelled.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(survivor.as_mut().poll(&mut cx), Poll::Pending));
    drop(cancelled);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let (first_server, first_peer) = listener.accept().await.unwrap();
    assert_eq!(first_peer, local(FIRST_CLIENT_PORT));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "the surviving future sharing the waker must still be woken exactly once"
    );
    let survivor_client = expect_ready(survivor.as_mut().poll(&mut cx), "survivor sharing a waker");
    let (second_server, second_peer) = listener.accept().await.unwrap();
    assert_eq!(second_peer, local(FIRST_CLIENT_PORT + 1));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    drop((first_client, first_server, survivor_client, second_server));

    let net = MemoryNetwork::new().with_backlog(1);
    let (listener, addr) = net.bind(local(0)).unwrap();
    let first_client = net.connect(addr).await.unwrap();
    let (waker, hits) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    let mut first = Box::pin(net.connect(addr));
    let mut second = Box::pin(net.connect(addr));
    assert!(matches!(first.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(second.as_mut().poll(&mut cx), Poll::Pending));
    drop((first, second));
    let (first_server, first_peer) = listener.accept().await.unwrap();
    assert_eq!(first_peer, local(FIRST_CLIENT_PORT));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "cancelling both futures must remove both registrations even when they share a waker"
    );
    drop((first_client, first_server));
}

#[tokio::test]
async fn repolling_with_a_new_waker_replaces_the_replaced_waker() {
    let net = MemoryNetwork::new().with_backlog(1);
    let (listener, addr) = net.bind(local(0)).unwrap();
    let first_client = net.connect(addr).await.unwrap();
    let (old_waker, old_hits) = counting_waker();
    let (new_waker, new_hits) = counting_waker();
    let mut old_cx = Context::from_waker(&old_waker);
    let mut new_cx = Context::from_waker(&new_waker);
    let mut waiting = Box::pin(net.connect(addr));
    assert!(matches!(waiting.as_mut().poll(&mut old_cx), Poll::Pending));
    assert!(matches!(waiting.as_mut().poll(&mut new_cx), Poll::Pending));

    let (first_server, first_peer) = listener.accept().await.unwrap();
    assert_eq!(first_peer, local(FIRST_CLIENT_PORT));
    assert_eq!(
        old_hits.load(Ordering::SeqCst),
        0,
        "the replaced waker must not be retained"
    );
    assert_eq!(new_hits.load(Ordering::SeqCst), 1);
    let waiting_client = expect_ready(
        waiting.as_mut().poll(&mut new_cx),
        "repolled connect after accept",
    );
    let (second_server, second_peer) = listener.accept().await.unwrap();
    assert_eq!(second_peer, local(FIRST_CLIENT_PORT + 1));
    drop((first_client, first_server, waiting_client, second_server));
}

#[tokio::test]
async fn dropping_a_repolled_connect_removes_its_replacement_registration() {
    let net = MemoryNetwork::new().with_backlog(1);
    let (listener, addr) = net.bind(local(0)).unwrap();
    let first_client = net.connect(addr).await.unwrap();
    let (old_waker, old_hits) = counting_waker();
    let (new_waker, new_hits) = counting_waker();
    let mut old_cx = Context::from_waker(&old_waker);
    let mut new_cx = Context::from_waker(&new_waker);
    let mut waiting = Box::pin(net.connect(addr));
    assert!(matches!(waiting.as_mut().poll(&mut old_cx), Poll::Pending));
    assert!(matches!(waiting.as_mut().poll(&mut new_cx), Poll::Pending));
    drop(waiting);

    let (first_server, first_peer) = listener.accept().await.unwrap();
    assert_eq!(first_peer, local(FIRST_CLIENT_PORT));
    assert_eq!(old_hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        new_hits.load(Ordering::SeqCst),
        0,
        "cancelling after a waker replacement must also remove the new registration"
    );
    drop((first_client, first_server));
}

#[tokio::test]
async fn a_woken_waiter_re_registers_if_another_woken_connect_takes_the_only_slot() {
    let net = MemoryNetwork::new().with_backlog(1);
    let (listener, addr) = net.bind(local(0)).unwrap();
    let first_client = net.connect(addr).await.unwrap();
    let (first_waiter_waker, first_waiter_hits) = counting_waker();
    let (cancelled_waker, cancelled_hits) = counting_waker();
    let (third_waker, third_hits) = counting_waker();
    let mut first_cx = Context::from_waker(&first_waiter_waker);
    let mut cancelled_cx = Context::from_waker(&cancelled_waker);
    let mut third_cx = Context::from_waker(&third_waker);
    let mut first_waiter = Box::pin(net.connect(addr));
    let mut cancelled = Box::pin(net.connect(addr));
    let mut third = Box::pin(net.connect(addr));
    assert!(matches!(
        first_waiter.as_mut().poll(&mut first_cx),
        Poll::Pending
    ));
    assert!(matches!(
        cancelled.as_mut().poll(&mut cancelled_cx),
        Poll::Pending
    ));
    assert!(matches!(third.as_mut().poll(&mut third_cx), Poll::Pending));
    drop(cancelled);

    let (accepted_first, first_peer) = listener.accept().await.unwrap();
    assert_eq!(first_peer, local(FIRST_CLIENT_PORT));
    assert_eq!(first_waiter_hits.load(Ordering::SeqCst), 1);
    assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);
    assert_eq!(third_hits.load(Ordering::SeqCst), 1);

    let second_client = expect_ready(
        first_waiter.as_mut().poll(&mut first_cx),
        "first woken waiter filling the vacant slot",
    );
    assert_eq!(third_hits.load(Ordering::SeqCst), 1);
    assert!(matches!(third.as_mut().poll(&mut third_cx), Poll::Pending));
    assert_eq!(third_hits.load(Ordering::SeqCst), 1);

    let (second_server, second_peer) = listener.accept().await.unwrap();
    assert_eq!(second_peer, local(FIRST_CLIENT_PORT + 1));
    assert_eq!(
        third_hits.load(Ordering::SeqCst),
        2,
        "the still-pending waiter must be woken again after re-registering"
    );
    let third_client = expect_ready(
        third.as_mut().poll(&mut third_cx),
        "third connect after re-registering",
    );
    let (third_server, third_peer) = listener.accept().await.unwrap();
    assert_eq!(
        third_peer,
        local(FIRST_CLIENT_PORT + 2),
        "the cancelled middle connect must not consume a client port"
    );
    assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);
    drop((
        first_client,
        accepted_first,
        second_client,
        second_server,
        third_client,
        third_server,
    ));
}

#[tokio::test]
async fn a_stale_pending_connect_cannot_detach_a_waiter_from_a_rebound_listeners_slot() {
    let net = MemoryNetwork::new().with_backlog(1);
    let (old_listener, addr) = net.bind(local(0)).unwrap();
    assert_eq!(addr, local(FIRST_LISTENER_PORT));
    let old_queued_client = net.connect(addr).await.unwrap();
    let (old_waker, old_hits) = counting_waker();
    let mut old_cx = Context::from_waker(&old_waker);
    let mut abandoned = Box::pin(net.connect(addr));
    assert!(matches!(
        abandoned.as_mut().poll(&mut old_cx),
        Poll::Pending
    ));
    drop(old_listener);
    assert_eq!(old_hits.load(Ordering::SeqCst), 1);

    let (new_listener, rebound_addr) = net.bind(addr).unwrap();
    assert_eq!(rebound_addr, addr);
    assert_eq!(new_listener.local_addr(), addr);
    let new_queued_client = net.connect(addr).await.unwrap();
    let (new_waker, new_hits) = counting_waker();
    let mut new_cx = Context::from_waker(&new_waker);
    let mut new_pending = Box::pin(net.connect(addr));
    assert!(matches!(
        new_pending.as_mut().poll(&mut new_cx),
        Poll::Pending
    ));

    drop(abandoned);
    assert_eq!(old_hits.load(Ordering::SeqCst), 1);
    assert_eq!(new_hits.load(Ordering::SeqCst), 0);
    let (new_server, new_peer) = new_listener.accept().await.unwrap();
    assert_eq!(new_peer, local(FIRST_CLIENT_PORT + 1));
    assert_eq!(
        new_hits.load(Ordering::SeqCst),
        1,
        "dropping the old future must not remove the new listener slot's waiter"
    );
    let new_pending_client = expect_ready(
        new_pending.as_mut().poll(&mut new_cx),
        "new listener pending connect",
    );
    let (last_server, last_peer) = new_listener.accept().await.unwrap();
    assert_eq!(
        last_peer,
        local(FIRST_CLIENT_PORT + 2),
        "the abandoned connect on the closed listener must not consume a client port"
    );
    assert_eq!(old_hits.load(Ordering::SeqCst), 1);
    drop((
        old_queued_client,
        new_queued_client,
        new_server,
        new_pending_client,
        last_server,
    ));
}

#[test]
fn automatic_listener_ports_cover_the_full_range_and_reclaim_every_closed_port() {
    let net = MemoryNetwork::new();
    let mut listeners = Vec::with_capacity(LISTENER_PORT_COUNT);
    for index in 0..LISTENER_PORT_COUNT {
        let (listener, addr) = net.bind(local(0)).unwrap();
        let expected = FIRST_LISTENER_PORT + index as u16;
        assert_eq!(addr, local(expected));
        assert_eq!(listener.local_addr(), local(expected));
        listeners.push(listener);
    }
    let exhausted = net.bind(local(0)).unwrap_err();
    assert_eq!(exhausted.kind(), io::ErrorKind::AddrNotAvailable);

    // The failed scan left the rotating cursor at the start of the busy range.
    let header = 50_000u16 - FIRST_LISTENER_PORT;
    let interior = listeners.remove(usize::from(header));
    drop(interior);
    let (reclaimed, reclaimed_addr) = net.bind(local(0)).unwrap();
    assert_eq!(
        reclaimed_addr,
        local(50_000),
        "a freed interior port must be found by wrapping the scan"
    );
    let original_last = listeners.pop().unwrap();
    assert_eq!(original_last.local_addr(), local(LAST_LISTENER_PORT));
    drop(original_last);
    listeners.push(reclaimed);

    let (explicit, explicit_addr) = net.bind(local(LAST_LISTENER_PORT)).unwrap();
    assert_eq!(explicit_addr, local(LAST_LISTENER_PORT));
    let duplicate = net.bind(local(LAST_LISTENER_PORT)).unwrap_err();
    assert_eq!(duplicate.kind(), io::ErrorKind::AddrInUse);
    drop(explicit);

    let (reclaimed_last, last_addr) = net.bind(local(0)).unwrap();
    assert_eq!(
        last_addr,
        local(LAST_LISTENER_PORT),
        "the scan must reach the final port after explicitly freeing it"
    );
    drop(reclaimed_last);
    drop(listeners);
    let (restarted, restarted_addr) = net.bind(local(0)).unwrap();
    assert_eq!(
        restarted_addr,
        local(FIRST_LISTENER_PORT),
        "after closing all listeners the cursor must not wrap onto an occupied port"
    );
    drop(restarted);
}

#[test]
fn explicit_listener_binding_is_exact_and_does_not_move_the_automatic_cursor() {
    let net = MemoryNetwork::new();
    let (automatic, automatic_addr) = net.bind(local(0)).unwrap();
    assert_eq!(automatic_addr, local(FIRST_LISTENER_PORT));
    let (explicit, explicit_addr) = net.bind(local(FIRST_CLIENT_PORT)).unwrap();
    assert_eq!(explicit_addr, local(FIRST_CLIENT_PORT));
    let duplicate = net.bind(local(FIRST_CLIENT_PORT)).unwrap_err();
    assert_eq!(duplicate.kind(), io::ErrorKind::AddrInUse);
    let (next_automatic, next_addr) = net.bind(local(0)).unwrap();
    assert_eq!(next_addr, local(FIRST_LISTENER_PORT + 1));
    drop(explicit);
    let (rebound, rebound_addr) = net.bind(local(FIRST_CLIENT_PORT)).unwrap();
    assert_eq!(rebound_addr, local(FIRST_CLIENT_PORT));
    let occupied = net.bind(local(FIRST_LISTENER_PORT)).unwrap_err();
    assert_eq!(occupied.kind(), io::ErrorKind::AddrInUse);
    drop((automatic, next_automatic, rebound));
}

#[tokio::test]
async fn client_port_metadata_wraps_and_reused_ports_keep_independent_streams() {
    let net = MemoryNetwork::new().with_backlog(2);
    let (listener, addr) = net.bind(local(0)).unwrap();
    let mut first_client = net.connect(addr).await.unwrap();
    let (mut first_server, first_peer) = listener.accept().await.unwrap();
    assert_eq!(first_peer, local(FIRST_CLIENT_PORT));

    for port in (FIRST_CLIENT_PORT + 1)..=LAST_CLIENT_PORT {
        let client = net.connect(addr).await.unwrap();
        let (server, peer) = listener.accept().await.unwrap();
        assert_eq!(peer, local(port));
        drop((client, server));
    }
    let mut wrapped_client = net.connect(addr).await.unwrap();
    let (mut wrapped_server, wrapped_peer) = listener.accept().await.unwrap();
    assert_eq!(
        wrapped_peer, first_peer,
        "client source-port metadata wraps to the first metadata port"
    );

    for port in [FIRST_CLIENT_PORT + 1, FIRST_CLIENT_PORT + 2] {
        let client = net.connect(addr).await.unwrap();
        let (server, peer) = listener.accept().await.unwrap();
        assert_eq!(peer, local(port));
        drop((client, server));
    }

    first_client.write_all(b"first").await.unwrap();
    wrapped_client.write_all(b"second").await.unwrap();
    let mut first_bytes = [0u8; 5];
    let mut wrapped_bytes = [0u8; 6];
    first_server.read_exact(&mut first_bytes).await.unwrap();
    wrapped_server.read_exact(&mut wrapped_bytes).await.unwrap();
    assert_eq!(&first_bytes, b"first");
    assert_eq!(&wrapped_bytes, b"second");
    drop((first_client, first_server, wrapped_client, wrapped_server));
}
