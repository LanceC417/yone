//! Regression boundaries for bounded scripted-peer head reads.

mod common;

use std::future::Future;
use std::io;
use std::task::{Context, Poll};

use common::counting_waker;
use tokio::io::AsyncWriteExt;
use yone_testkit::{run_scripted_peer, MemoryStream, PeerStep, PeerTranscript};

fn expect_ready(
    poll: Poll<io::Result<PeerTranscript>>,
    context: &str,
) -> io::Result<PeerTranscript> {
    match poll {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("{context}: peer remained pending instead of settling"),
    }
}

#[tokio::test]
async fn read_head_fails_as_soon_as_maximum_bytes_arrive_without_a_terminator() {
    const BOUND: usize = 600;
    let (mut sender, receiver) = MemoryStream::pair(1024);
    let (waker, _hits) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    let mut peer = Box::pin(run_scripted_peer(
        receiver,
        &[PeerStep::ReadHead { max_bytes: BOUND }],
    ));

    sender.write_all(&vec![b'x'; BOUND - 1]).await.unwrap();
    assert!(
        matches!(peer.as_mut().poll(&mut cx), Poll::Pending),
        "a head below its byte bound must still wait for the terminator"
    );

    // No EOF and no more writes will occur: reaching the bound is itself decisive.
    sender.write_all(b"x").await.unwrap();
    let error = expect_ready(
        peer.as_mut().poll(&mut cx),
        "exact bound without terminator",
    )
    .expect_err("a head that reaches max_bytes without a terminator must be rejected");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("without terminator"), "{error}");
    assert!(error.to_string().contains(&BOUND.to_string()), "{error}");
}

#[tokio::test]
async fn read_head_rejects_a_one_byte_bound_without_a_terminator_without_reading_more() {
    let (mut sender, receiver) = MemoryStream::pair(8);
    let (waker, _hits) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    let mut peer = Box::pin(run_scripted_peer(
        receiver,
        &[PeerStep::ReadHead { max_bytes: 1 }],
    ));
    sender.write_all(b"x").await.unwrap();
    let error = expect_ready(peer.as_mut().poll(&mut cx), "one-byte bound")
        .expect_err("one byte without a terminator exhausts a one-byte bound");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("without terminator"), "{error}");
}

#[tokio::test]
async fn read_head_accepts_a_terminator_at_the_exact_bound_and_preserves_following_bytes() {
    let head = b"GET /boundary HTTP/1.1\r\nHost: fixture\r\n\r\n";
    let body = b"tail";
    let (mut sender, receiver) = MemoryStream::pair(head.len() + body.len());
    sender.write_all(head).await.unwrap();
    sender.write_all(body).await.unwrap();
    let transcript = run_scripted_peer(
        receiver,
        &[
            PeerStep::ReadHead {
                max_bytes: head.len(),
            },
            PeerStep::ReadExact { bytes: body.len() },
        ],
    )
    .await
    .unwrap();
    assert_eq!(transcript.heads, vec![head.to_vec()]);
    assert_eq!(transcript.exact, vec![body.to_vec()]);
}

#[tokio::test]
async fn read_head_accepts_the_longest_terminated_head_and_rejects_it_one_byte_under_bound() {
    let head = b"GET /boundary HTTP/1.1\r\nHost: fixture\r\n\r\n";
    let (mut exact_sender, exact_receiver) = MemoryStream::pair(64);
    exact_sender.write_all(head).await.unwrap();
    let accepted = run_scripted_peer(
        exact_receiver,
        &[PeerStep::ReadHead {
            max_bytes: head.len(),
        }],
    )
    .await
    .unwrap();
    assert_eq!(accepted.heads, vec![head.to_vec()]);

    let (mut short_sender, short_receiver) = MemoryStream::pair(64);
    short_sender.write_all(head).await.unwrap();
    let error = run_scripted_peer(
        short_receiver,
        &[PeerStep::ReadHead {
            max_bytes: head.len() - 1,
        }],
    )
    .await
    .expect_err("a head one byte over its bound must be rejected");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    let message = error.to_string();
    assert!(message.contains("exceeds bound"), "{message}");
    assert!(message.contains(&(head.len() - 1).to_string()), "{message}");
}

#[tokio::test]
async fn read_head_reports_unexpected_eof_only_when_eof_arrives_below_the_bound() {
    let (mut sender, receiver) = MemoryStream::pair(64);
    sender.write_all(b"short\r\n").await.unwrap();
    sender.shutdown().await.unwrap();
    let (waker, _hits) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    let mut peer = Box::pin(run_scripted_peer(
        receiver,
        &[PeerStep::ReadHead { max_bytes: 32 }],
    ));
    let error = expect_ready(peer.as_mut().poll(&mut cx), "EOF below bound")
        .expect_err("EOF before a complete head must be reported");
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(error.to_string().contains("7 bytes"), "{error}");
}
