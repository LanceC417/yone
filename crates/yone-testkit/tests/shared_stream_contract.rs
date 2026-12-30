//! Stream-level contract shared by the production `TokioEnv` and the memory
//! `TestEnv`. These checks do not use an engine or production encoders as an
//! oracle: they drive the environment streams directly and compare observable
//! bytes, readiness, errors, and resource cleanup.

mod common;

use std::future::{poll_fn, Future};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use common::{counting_waker, notifying_counting_waker};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use yone_runtime::{RuntimeEnv, TokioEnv};
use yone_testkit::TestEnv;

const BOUNDED_WAIT: Duration = Duration::from_secs(5);
const CHUNK: usize = 16 * 1024;
const MAX_FILL_ATTEMPTS: usize = 2_048; // 32 MiB ceiling for an adapter probe.

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn pattern(offset: usize, bytes: &mut [u8]) {
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = ((offset + index) % 251) as u8;
    }
}

fn assert_pattern(offset: usize, bytes: &[u8]) {
    for (index, byte) in bytes.iter().enumerate() {
        let expected = ((offset + index) % 251) as u8;
        assert_eq!(
            *byte, expected,
            "byte {index} at stream offset {offset} was changed or reordered"
        );
    }
}

fn closed_write(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
    )
}

fn aborted_connection(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

async fn connected<E: RuntimeEnv>(env: &E) -> (E::Stream, E::Stream) {
    let (listener, addr) = env.bind(loopback(0)).await.unwrap();
    let client = env.connect(addr).await.unwrap();
    let (server, peer) = env
        .timeout(BOUNDED_WAIT, env.accept(&listener))
        .await
        .expect("accept must not hit the bounded wait")
        .expect("a listener must accept its connected client");
    assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
    (client, server)
}

/// Writes pattern chunks into `writer` until the adapter backpressures it.
/// Returns all accepted bytes and the first chunk not accepted by the poll.
/// The caller keeps the not-yet-written tail for cancellation/retry checks.
fn fill_until_pending<S: AsyncWrite + Unpin>(
    writer: &mut S,
    waker: &std::task::Waker,
) -> (usize, Vec<u8>) {
    let mut cx = Context::from_waker(waker);
    let mut accepted = 0usize;
    let mut chunk = vec![0u8; CHUNK];
    for _ in 0..MAX_FILL_ATTEMPTS {
        pattern(accepted, &mut chunk);
        match Pin::new(&mut *writer).poll_write(&mut cx, &chunk) {
            Poll::Ready(Ok(0)) => panic!("a non-empty write returned zero bytes"),
            Poll::Ready(Ok(count)) => {
                assert!(count <= chunk.len());
                accepted += count;
            }
            Poll::Pending => return (accepted, chunk),
            Poll::Ready(Err(error)) => panic!("stream failed before backpressure: {error}"),
        }
    }
    panic!("adapter buffered more than 32 MiB without signaling backpressure");
}

async fn backpressure_cancel_and_errors<E: RuntimeEnv>(env: E) {
    let (mut writer, mut reader) = connected(&env).await;
    let (waker, hits) = counting_waker();
    let (accepted, pending_tail) = fill_until_pending(&mut writer, &waker);
    assert!(
        accepted > 0,
        "backpressure arrives only after accepting a prefix"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "no peer has drained the buffer yet"
    );

    // The pending write poll is abandoned here (cancelled); no bytes from its
    // tail may be emitted before an explicit retry.
    // Draining is a separate task so a production runtime can also turn its
    // I/O driver and wake the abandoned readiness registration.
    let drain_env = env.clone();
    let drainer = env.spawn(async move {
        let mut observed = 0usize;
        let mut chunk = vec![0u8; CHUNK];
        while observed < accepted {
            let wanted = CHUNK.min(accepted - observed);
            drain_env
                .timeout(BOUNDED_WAIT, reader.read_exact(&mut chunk[..wanted]))
                .await
                .expect("draining accepted bytes must make progress")
                .expect("peer remains open while it drains");
            assert_pattern(observed, &chunk[..wanted]);
            observed += wanted;
        }
        (reader, observed)
    });
    let (mut reader, observed) = drainer.await.unwrap();
    assert_eq!(observed, accepted);
    assert!(
        hits.load(Ordering::SeqCst) > 0,
        "draining the peer must wake the backpressured writer (hits={})",
        hits.load(Ordering::SeqCst)
    );

    env.timeout(BOUNDED_WAIT, writer.write_all(&pending_tail))
        .await
        .expect("the resumed write must not hit the bounded wait")
        .expect("the resumed write should complete after the peer drains");
    let total = accepted + pending_tail.len();
    writer.shutdown().await.unwrap();

    let mut tail = vec![0u8; pending_tail.len()];
    env.timeout(BOUNDED_WAIT, reader.read_exact(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert_pattern(accepted, &tail);
    let mut byte = [0u8; 1];
    assert_eq!(
        env.timeout(BOUNDED_WAIT, reader.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0,
        "FIN must follow exactly the accepted and retried bytes"
    );
    assert!(
        total >= CHUNK,
        "the contract exercised at least one full chunk"
    );

    // The peer direction remains writable after the remote write half closes.
    reader.write_all(b"pong").await.unwrap();
    reader.shutdown().await.unwrap();
    let mut reply = [0u8; 4];
    env.timeout(BOUNDED_WAIT, writer.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"pong");
    assert_eq!(writer.read(&mut byte).await.unwrap(), 0);

    let writer_error = writer.write(b"late").await.unwrap_err();
    assert!(
        closed_write(&writer_error),
        "writing after local shutdown must be an explicit error: {writer_error}"
    );
    let reader_error = reader.write(b"late").await.unwrap_err();
    assert!(
        closed_write(&reader_error),
        "writing after local shutdown must be an explicit error: {reader_error}"
    );
}

/// How an adapter aborts an established endpoint. The production adapter drops
/// its socket while unread peer bytes are queued (the TCP reset path); the
/// memory double marks the link reset before dropping its endpoint.
trait AbortStream: RuntimeEnv {
    fn abort_stream(&self, stream: Self::Stream);
}

impl AbortStream for TokioEnv {
    fn abort_stream(&self, stream: Self::Stream) {
        drop(stream);
    }
}

impl AbortStream for TestEnv {
    fn abort_stream(&self, stream: Self::Stream) {
        stream.reset();
        drop(stream);
    }
}

async fn reset_is_explicit_not_eof_or_success<E: AbortStream>(env: E) {
    let (mut client, server) = connected(&env).await;
    let (waker, hits, wake_notify) = notifying_counting_waker();
    let (_accepted, pending_tail) = fill_until_pending(&mut client, &waker);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    env.abort_stream(server);
    // Observe the existing waiter before trying another write: Tokio's single
    // write-waiter slot can be replaced by the retry's task waker. Wait for the
    // actual wake notification under the bounded deadline rather than polling a
    // fixed yield count that depends on scheduler timing.
    let notified = wake_notify.notified();
    tokio::pin!(notified);
    env.timeout(BOUNDED_WAIT, notified)
        .await
        .expect("aborting the peer must wake the writer registration promptly");
    assert!(
        hits.load(Ordering::SeqCst) > 0,
        "aborting the peer must wake the backpressured writer registration (hits={})",
        hits.load(Ordering::SeqCst)
    );

    let write = env
        .timeout(BOUNDED_WAIT, client.write_all(&pending_tail))
        .await
        .expect("an aborted connection must settle, not wait forever");
    let write_error = write.expect_err("an aborted connection must not accept the pending tail");
    assert!(
        aborted_connection(&write_error),
        "pending write must observe an explicit disconnect, got {write_error}"
    );
    let again = client.write(b"after-reset").await.unwrap_err();
    assert!(aborted_connection(&again));

    // A failing write can consume the pending TCP reset on Linux. Use a
    // fresh connection to test the read as the first operation after reset.
    // Neither a successful write nor a clean EOF is a valid first result.
    let (mut client, server) = connected(&env).await;
    let (waker, _) = counting_waker();
    let _ = fill_until_pending(&mut client, &waker);
    env.abort_stream(server);
    let mut scratch = [0u8; 64];
    let read = env
        .timeout(BOUNDED_WAIT, client.read(&mut scratch))
        .await
        .expect("reset must settle the read, not hang");
    let read_error = read.expect_err("reset must not masquerade as clean EOF");
    assert!(
        aborted_connection(&read_error),
        "read must observe an explicit reset/disconnect, got {read_error}"
    );
}

async fn cancelled_accept_does_not_consume_a_connection<E: RuntimeEnv>(env: E) {
    let (listener, addr) = env.bind(loopback(0)).await.unwrap();
    let (waker, hits) = counting_waker();
    let mut cx = Context::from_waker(&waker);

    // Poll an accept once with no client. Drop that pending future.
    let mut abandoned = Box::pin(env.accept(&listener));
    let first = poll_fn(|_| Poll::Ready(abandoned.as_mut().poll(&mut cx))).await;
    assert!(matches!(first, Poll::Pending));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    drop(abandoned);

    let mut client = env.connect(addr).await.unwrap();
    let (mut server, _) = env
        .timeout(BOUNDED_WAIT, env.accept(&listener))
        .await
        .expect("a fresh accept must not inherit the cancelled wait")
        .expect("a fresh accept must receive the queued connection");
    env.timeout(BOUNDED_WAIT, client.write_all(b"survives-cancel"))
        .await
        .unwrap()
        .unwrap();
    let mut received = [0u8; 15];
    env.timeout(BOUNDED_WAIT, server.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, b"survives-cancel");
}

#[tokio::test]
async fn backpressure_cancel_half_close_and_errors_hold_on_both_adapters() {
    backpressure_cancel_and_errors(TokioEnv::new()).await;
    backpressure_cancel_and_errors(TestEnv::new()).await;
}

#[tokio::test]
async fn reset_wakes_writers_and_fails_reads_on_both_adapters() {
    reset_is_explicit_not_eof_or_success(TokioEnv::new()).await;
    reset_is_explicit_not_eof_or_success(TestEnv::new()).await;
}

#[tokio::test]
async fn cancelled_accept_is_transparent_on_both_adapters() {
    cancelled_accept_does_not_consume_a_connection(TokioEnv::new()).await;
    cancelled_accept_does_not_consume_a_connection(TestEnv::new()).await;
}
