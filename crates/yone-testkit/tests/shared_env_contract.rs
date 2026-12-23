//! Shared runtime-environment contract exercised against both production
//! `TokioEnv` and deterministic `TestEnv`. The same generic checks run over
//! each implementation; time-expiry control remains adapter-specific because
//! only the test clock may be advanced explicitly.

use std::future::{pending, ready};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use yone_core::parse_config;
use yone_runtime::{Elapsed, RuntimeEnv, TokioEnv};
use yone_testkit::TestEnv;

const BOUNDED_WAIT: Duration = Duration::from_secs(5);

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

async fn accept_within<E: RuntimeEnv>(env: &E, listener: &E::Listener) -> E::Stream {
    env.timeout(BOUNDED_WAIT, env.accept(listener))
        .await
        .expect("accept must not hit the bounded wait")
        .expect("accept should yield a connected stream")
        .0
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
        assert!(head.len() <= 8 * 1024, "test proxy head stayed bounded");
    }
    Ok(head)
}

async fn stream_contract<E: RuntimeEnv>(env: E) {
    let (listener, addr) = env.bind(loopback(0)).await.unwrap();
    assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(addr.port(), 0, "port zero is chosen by the environment");
    let Err(error) = env.bind(addr).await else {
        panic!("a duplicate bind must fail");
    };
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);

    let mut client = env.connect(addr).await.unwrap();
    let (mut server, peer) = env
        .timeout(BOUNDED_WAIT, env.accept(&listener))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);

    client.write_all(b"ping").await.unwrap();
    client.shutdown().await.unwrap();
    let mut request = Vec::new();
    server.read_to_end(&mut request).await.unwrap();
    assert_eq!(
        &request, b"ping",
        "half-close preserves queued bytes then EOF"
    );

    server.write_all(b"pong").await.unwrap();
    server.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_eq!(
        &response, b"pong",
        "the peer can still write after remote FIN"
    );

    drop(listener);
    let Err(error) = env.connect(addr).await else {
        panic!("a listener that was dropped must not accept new connections");
    };
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
}

async fn task_contract<E: RuntimeEnv>(env: E) {
    let first = env.now();
    env.yield_now().await;
    assert!(env.now() >= first, "monotonic time never moves backwards");
    assert_eq!(env.timeout(BOUNDED_WAIT, ready(7u8)).await, Ok(7));
    let handle = env.spawn(async { 6u8 * 7 });
    assert_eq!(handle.await.unwrap(), 42);

    let mut tasks = JoinSet::new();
    env.spawn_tracked(&mut tasks, async { pending::<()>().await });
    env.yield_now().await;
    tasks.abort_all();
    let joined = env
        .timeout(BOUNDED_WAIT, tasks.join_next())
        .await
        .unwrap()
        .unwrap();
    let error = joined.expect_err("aborting an unfinished tracked task is an error");
    assert!(error.is_cancelled());
    assert!(tasks.is_empty(), "aborted background work is drained");
}

async fn engine_contract<E: RuntimeEnv>(env: E) {
    let (backend, backend_addr) = env.bind(loopback(0)).await.unwrap();
    let config = parse_config("mode: rule\nmixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();
    let engine = yone_runtime::Engine::with_env(config, env.clone());
    let started = engine.start().await.unwrap();
    assert_eq!(started.state, "running");
    let proxy_addr: SocketAddr = started.mixed_address.as_deref().unwrap().parse().unwrap();
    assert_ne!(proxy_addr.port(), backend_addr.port());

    let mut client = env.connect(proxy_addr).await.unwrap();
    let request = format!("CONNECT {backend_addr} HTTP/1.1\r\nHost: {backend_addr}\r\n\r\n");
    env.timeout(BOUNDED_WAIT, client.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let head = env
        .timeout(BOUNDED_WAIT, read_head(&mut client))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        head,
        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Yone\r\n\r\n"
    );
    let mut upstream = accept_within(&env, &backend).await;

    let payload = b"direct-relay-payload";
    let reply = b"origin-response";
    env.timeout(BOUNDED_WAIT, client.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    client.shutdown().await.unwrap();
    let mut observed = vec![0u8; payload.len()];
    env.timeout(BOUNDED_WAIT, upstream.read_exact(&mut observed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&observed, payload);
    let mut eof = [0u8; 1];
    assert_eq!(
        env.timeout(BOUNDED_WAIT, upstream.read(&mut eof))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    upstream.write_all(reply).await.unwrap();
    upstream.shutdown().await.unwrap();
    let mut returned = Vec::new();
    env.timeout(BOUNDED_WAIT, client.read_to_end(&mut returned))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&returned, reply);

    for _ in 0..10_000 {
        let status = engine.status();
        if status.stats.direct == 1 && status.stats.active == 0 {
            assert_eq!(status.stats.accepted, 1);
            assert_eq!(status.stats.rejected, 0);
            assert_eq!(status.stats.unsupported, 0);
            assert_eq!(status.stats.failed, 0);
            assert_eq!(status.stats.bytes_up, payload.len() as u64);
            assert_eq!(status.stats.bytes_down, reply.len() as u64);
            let stopped = engine.stop().await;
            assert_eq!(stopped.state, "stopped");
            assert_eq!(stopped.mixed_address, None);
            assert_eq!(stopped.stats, status.stats);
            assert!(env.connect(proxy_addr).await.is_err());
            return;
        }
        env.yield_now().await;
    }
    panic!("direct relay did not reach its terminal counters");
}

#[tokio::test]
async fn tokio_env_and_test_env_pass_the_same_stream_contract() {
    stream_contract(TokioEnv::new()).await;
    stream_contract(TestEnv::new()).await;
}

#[tokio::test]
async fn tokio_env_and_test_env_pass_the_same_task_and_timeout_contract() {
    task_contract(TokioEnv::new()).await;
    task_contract(TestEnv::new()).await;
}

#[tokio::test]
async fn tokio_env_and_test_env_pass_the_same_engine_traffic_contract() {
    engine_contract(TokioEnv::new()).await;
    engine_contract(TestEnv::new()).await;
}

#[tokio::test]
async fn tokio_env_expires_pending_work_without_advancing_a_test_clock() {
    let env = TokioEnv::new();
    let before = env.now();
    assert_eq!(
        env.timeout(Duration::from_millis(10), pending::<()>())
            .await,
        Err(Elapsed)
    );
    assert!(env.now() >= before);
}
