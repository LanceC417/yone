use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use yone_runtime::{Elapsed, RuntimeEnv};
use yone_testkit::{FaultDirection, FaultEnv, FaultKind, FaultPlan, FaultRole, FaultRule, TestEnv};

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

#[tokio::test]
async fn write_error_lands_at_exact_position_once_and_recovers() {
    let base = TestEnv::new();
    let rule = FaultRule::error(
        FaultRole::Connected,
        FaultDirection::Write,
        5,
        ErrorKind::BrokenPipe,
    );
    let plan = FaultPlan::new().with(rule);
    let env = FaultEnv::with_plan(base.clone(), plan.clone());
    let (listener, addr) = env.bind(loopback()).await.unwrap();
    let mut client = env.connect(addr).await.unwrap();
    let (mut server, peer) = env.accept(&listener).await.unwrap();
    assert!(peer.ip().is_loopback());
    client.write_all(b"12345").await.unwrap();
    let mut prefix = [0u8; 5];
    env.timeout(Duration::from_secs(1), server.read_exact(&mut prefix))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&prefix, b"12345");
    assert!(
        plan.hits().is_empty(),
        "the fault fires only when a further write reaches byte five"
    );
    let error = client.write_all(b"6tail").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    let message = error.to_string();
    assert!(message.contains("byte 5"), "{message}");
    assert!(message.contains("Connected Write"), "{message}");
    let hits = plan.hits();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule, rule);
    assert_eq!(
        server.inner().inbound_buffered(),
        0,
        "no byte at or beyond the fault is passed through"
    );
    plan.assert_exhausted().unwrap();
    client.write_all(b"6tail").await.unwrap();
    let mut tail = [0u8; 5];
    env.timeout(Duration::from_secs(1), server.read_exact(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&tail, b"6tail");
    assert_eq!(
        plan.hits().len(),
        1,
        "an exhausted rule does not fire twice"
    );
}

#[tokio::test]
async fn reset_at_exact_read_position_poisons_later_io_without_consuming_tail() {
    let base = TestEnv::new();
    let rule = FaultRule::reset(FaultRole::Accepted, FaultDirection::Read, 3);
    let plan = FaultPlan::new().with(rule);
    let env = FaultEnv::with_plan(base.clone(), plan.clone());
    let (listener, addr) = env.bind(loopback()).await.unwrap();
    let mut client = env.connect(addr).await.unwrap();
    let (mut server, _) = env.accept(&listener).await.unwrap();
    client.write_all(b"abcdef").await.unwrap();
    let mut prefix = [0u8; 3];
    env.timeout(Duration::from_secs(1), server.read_exact(&mut prefix))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&prefix, b"abc");
    assert_eq!(server.read_position(), 3);
    let mut scratch = [0u8; 1];
    let error = server.read(&mut scratch).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionReset);
    assert_eq!(
        server.inner().inbound_buffered(),
        3,
        "reset does not deliver buffered bytes after the boundary"
    );
    assert!(server.is_reset());
    let write_error = server.write_all(b"reply").await.unwrap_err();
    assert_eq!(write_error.kind(), ErrorKind::ConnectionReset);
    let flush_error = server.flush().await.unwrap_err();
    assert_eq!(flush_error.kind(), ErrorKind::ConnectionReset);
    let shutdown_error = server.shutdown().await.unwrap_err();
    assert_eq!(shutdown_error.kind(), ErrorKind::ConnectionReset);
    assert_eq!(
        plan.hits(),
        vec![yone_testkit::FaultHit {
            stream: plan.hits()[0].stream,
            rule
        }]
    );
    plan.assert_exhausted().unwrap();
}

#[tokio::test]
async fn stall_holds_without_advancing_time_and_unhit_rules_are_diagnosed() {
    let base = TestEnv::new();
    let clock = base.clock().clone();
    let stalled = FaultRule::stall(FaultRole::Connected, FaultDirection::Write, 2);
    let missed = FaultRule::reset(FaultRole::Accepted, FaultDirection::Read, 99);
    let plan = FaultPlan::new().with(stalled).with(missed);
    let env = FaultEnv::with_plan(base.clone(), plan.clone());
    let (listener, addr) = env.bind(loopback()).await.unwrap();
    let mut client = env.connect(addr).await.unwrap();
    let (server, _) = env.accept(&listener).await.unwrap();
    client.write_all(b"ab").await.unwrap();
    let task = base.spawn(async move {
        let result = env
            .timeout(Duration::from_secs(5), client.write_all(b"cd"))
            .await;
        (result, client)
    });
    for _ in 0..1000 {
        if !plan.hits().is_empty() {
            break;
        }
        base.yield_now().await;
    }
    assert_eq!(plan.hits().len(), 1);
    assert_eq!(plan.hits()[0].rule, stalled);
    assert_eq!(
        clock.now(),
        Duration::ZERO,
        "stall itself never advances time"
    );
    assert!(
        !task.is_finished(),
        "the waiter stays pending until its explicit deadline"
    );
    clock.advance(Duration::from_secs(5));
    let (result, client) = task.await.unwrap();
    assert!(
        matches!(result, Err(Elapsed)),
        "the outer deadline must win and cancel the stalled write"
    );
    assert_eq!(client.write_position(), 2);
    assert_eq!(plan.hits().len(), 1, "subsequent stalls are not new hits");
    let error = plan.assert_exhausted().unwrap_err();
    assert_eq!(error.remaining, vec![missed]);
    let message = error.to_string();
    assert!(message.contains("1 planned fault"), "{message}");
    assert!(message.contains("Accepted Read at byte 99"), "{message}");
    assert!(!plan.is_exhausted());
    assert_eq!(server.inner().inbound_buffered(), 2);
}

#[tokio::test]
async fn empty_plan_is_transparent_and_multiple_rules_fire_in_order() {
    let base = TestEnv::new();
    let plan = FaultPlan::new()
        .with(FaultRule::error(
            FaultRole::Accepted,
            FaultDirection::Write,
            0,
            ErrorKind::ConnectionAborted,
        ))
        .with(FaultRule::new(
            FaultRole::Accepted,
            FaultDirection::Write,
            0,
            FaultKind::Error(ErrorKind::BrokenPipe),
        ));
    let env = FaultEnv::with_plan(base.clone(), plan.clone());
    let (listener, addr) = env.bind(loopback()).await.unwrap();
    let mut client = env.connect(addr).await.unwrap();
    let (mut server, _) = env.accept(&listener).await.unwrap();
    client.write_all(b"hello").await.unwrap();
    let mut hello = [0u8; 5];
    server.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"hello");
    server.write_all(b"x").await.unwrap_err();
    assert_eq!(
        server.write_all(b"x").await.unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(plan.hits().len(), 2);
    assert!(plan
        .hits()
        .iter()
        .all(|hit| hit.stream == plan.hits()[0].stream));
    assert!(plan.hits()[0].rule.at == 0 && plan.hits()[1].rule.at == 0);
    plan.assert_exhausted().unwrap();
}

#[tokio::test]
async fn read_before_a_bounded_boundary_into_a_prefilled_buffer_advances_correctly() {
    let base = TestEnv::new();
    let plan = FaultPlan::new().with(FaultRule::stall(
        FaultRole::Accepted,
        FaultDirection::Read,
        5,
    ));
    let env = FaultEnv::with_plan(base.clone(), plan.clone());
    let (listener, addr) = env.bind(loopback()).await.unwrap();
    let mut client = env.connect(addr).await.unwrap();
    let (mut server, _) = env.accept(&listener).await.unwrap();
    client.write_all(b"abcdefgh").await.unwrap();
    let mut storage = [0u8; 16];
    storage[..3].copy_from_slice(b"pre");
    let mut buf = ReadBuf::new(&mut storage);
    buf.advance(3);
    std::future::poll_fn(|cx| std::pin::Pin::new(&mut server).poll_read(cx, &mut buf))
        .await
        .unwrap();
    assert_eq!(buf.filled(), b"preabcde");
    assert_eq!(server.read_position(), 5);
    assert!(plan.hits().is_empty());
    let mut scratch = [0u8; 1];
    let mut stalled = ReadBuf::new(&mut scratch);
    let second = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::pin::Pin::new(&mut server).poll_read(cx, &mut stalled))
    })
    .await;
    assert!(matches!(second, std::task::Poll::Pending));
    assert_eq!(plan.hits().len(), 1);
    plan.assert_exhausted().unwrap();
}
