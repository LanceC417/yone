mod common;

use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, Waker};

use common::counting_waker;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use yone_testkit::MemoryStream;

fn poll_read(stream: &mut MemoryStream, buf: &mut [u8], waker: &Waker) -> Poll<io::Result<usize>> {
    let mut read_buf = ReadBuf::new(buf);
    let mut cx = Context::from_waker(waker);
    match Pin::new(stream).poll_read(&mut cx, &mut read_buf) {
        Poll::Ready(result) => Poll::Ready(result.map(|()| read_buf.filled().len())),
        Poll::Pending => Poll::Pending,
    }
}

fn poll_write(stream: &mut MemoryStream, bytes: &[u8], waker: &Waker) -> Poll<io::Result<usize>> {
    let mut cx = Context::from_waker(waker);
    Pin::new(stream).poll_write(&mut cx, bytes)
}

#[tokio::test]
async fn bounded_buffers_apply_backpressure_until_the_peer_reads() {
    let (mut writer, mut reader) = MemoryStream::pair(4);
    assert_eq!(writer.capacity(), 4);
    assert_eq!(writer.write(b"abcdef").await.unwrap(), 4);
    assert_eq!(writer.outbound_buffered(), 4);
    assert_eq!(reader.inbound_buffered(), 4);

    let (waker, hits) = counting_waker();
    assert!(matches!(
        poll_write(&mut writer, b"x", &waker),
        Poll::Pending
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(writer.outbound_buffered(), 4);

    let mut first = [0u8; 2];
    reader.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"ab");
    assert_eq!(writer.outbound_buffered(), 2);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "reading must wake the blocked writer"
    );

    assert!(matches!(
        poll_write(&mut writer, b"x", &waker),
        Poll::Ready(Ok(1))
    ));
    assert_eq!(writer.outbound_buffered(), 3);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let mut rest = [0u8; 3];
    reader.read_exact(&mut rest).await.unwrap();
    assert_eq!(&rest, b"cdx");
    assert_eq!(writer.outbound_buffered(), 0);
    assert_eq!(reader.inbound_buffered(), 0);

    writer.shutdown().await.unwrap();
    let mut tail = Vec::new();
    reader.read_to_end(&mut tail).await.unwrap();
    assert!(tail.is_empty());
}

#[tokio::test]
async fn half_close_preserves_unread_bytes_and_the_peer_reply_direction() {
    let (mut client, mut server) = MemoryStream::pair(8);
    client.write_all(b"request").await.unwrap();
    client.shutdown().await.unwrap();
    assert!(client.is_write_closed());
    assert!(!server.is_write_closed());
    assert_eq!(client.outbound_buffered(), 7);

    let mut received = [0u8; 7];
    server.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"request");
    let mut byte = [0u8; 1];
    assert_eq!(
        server.read(&mut byte).await.unwrap(),
        0,
        "FIN is explicit EOF"
    );

    server.write_all(b"reply").await.unwrap();
    server.shutdown().await.unwrap();
    let mut reply = [0u8; 5];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply");
    assert_eq!(client.read(&mut byte).await.unwrap(), 0);
    let error = client.write(b"late").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    let error = server.write(b"late").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn dropping_a_reader_wakes_writers_discards_its_unread_input_and_preserves_its_queued_output()
{
    let (mut a, mut b) = MemoryStream::pair(8);
    a.write_all(b"queued-a").await.unwrap();
    b.write_all(b"queued-b").await.unwrap();
    let (waker, hits) = counting_waker();
    assert!(matches!(
        poll_write(&mut a, b"overflow", &waker),
        Poll::Pending
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    drop(b);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "dropping the reader must wake the full-buffer writer"
    );
    assert_eq!(
        a.outbound_buffered(),
        0,
        "bytes queued for the dropped reader are discarded"
    );
    assert_eq!(
        a.inbound_buffered(),
        8,
        "bytes already written by the dropped peer remain readable"
    );
    assert!(a.is_write_closed());
    let mut delivered = [0u8; 8];
    a.read_exact(&mut delivered).await.unwrap();
    assert_eq!(&delivered, b"queued-b");
    let mut byte = [0u8; 1];
    assert_eq!(a.read(&mut byte).await.unwrap(), 0);
    let error = a.write(b"more").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert!(matches!(
        poll_write(&mut a, b"more", &waker),
        Poll::Ready(Err(ref error)) if error.kind() == io::ErrorKind::BrokenPipe
    ));
}

#[tokio::test]
async fn reset_wakes_blocked_readers_and_writers_and_fails_both_ends() {
    let (mut writer, mut peer) = MemoryStream::pair(2);
    writer.write_all(b"ab").await.unwrap();
    let (write_waker, write_hits) = counting_waker();
    assert!(matches!(
        poll_write(&mut writer, b"c", &write_waker),
        Poll::Pending
    ));
    assert_eq!(write_hits.load(Ordering::SeqCst), 0);

    let (mut reader, resetter) = MemoryStream::pair(2);
    let (read_waker, read_hits) = counting_waker();
    let mut scratch = [0u8; 1];
    assert!(matches!(
        poll_read(&mut reader, &mut scratch, &read_waker),
        Poll::Pending
    ));
    assert_eq!(read_hits.load(Ordering::SeqCst), 0);

    peer.reset();
    assert!(writer.is_reset() && peer.is_reset());
    assert_eq!(write_hits.load(Ordering::SeqCst), 1);
    assert_eq!(writer.outbound_buffered(), 0);
    assert_eq!(peer.inbound_buffered(), 0);
    assert!(matches!(
        poll_write(&mut writer, b"c", &write_waker),
        Poll::Ready(Err(ref error)) if error.kind() == io::ErrorKind::ConnectionReset
    ));
    let mut byte = [0u8; 1];
    assert_eq!(
        peer.read(&mut byte).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(
        writer.write(b"c").await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(
        writer.shutdown().await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    peer.reset();
    assert_eq!(
        write_hits.load(Ordering::SeqCst),
        1,
        "repeated reset must not double-wake"
    );

    resetter.reset();
    assert!(reader.is_reset() && resetter.is_reset());
    assert_eq!(read_hits.load(Ordering::SeqCst), 1);
    assert!(matches!(
        poll_read(&mut reader, &mut scratch, &read_waker),
        Poll::Ready(Err(ref error)) if error.kind() == io::ErrorKind::ConnectionReset
    ));
}
