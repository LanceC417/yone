//! Bounded, connected in-memory byte streams with TCP-like half-close and reset.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    A,
    B,
}

struct Pipe {
    bytes: VecDeque<u8>,
    /// The writing endpoint sent FIN or was dropped.
    write_closed: bool,
    /// The reading endpoint was dropped; further writes must fail.
    read_closed: bool,
}

impl Pipe {
    fn new() -> Self {
        Self {
            bytes: VecDeque::new(),
            write_closed: false,
            read_closed: false,
        }
    }
}

struct LinkState {
    /// Bytes written by A and read by B.
    a_to_b: Pipe,
    /// Bytes written by B and read by A.
    b_to_a: Pipe,
    reset: Option<Side>,
    a_read: Option<Waker>,
    a_write: Option<Waker>,
    b_read: Option<Waker>,
    b_write: Option<Waker>,
}

/// One endpoint of a bounded in-memory TCP-like stream.
///
/// Each direction has an independent finite buffer. A write that finds the
/// peer-bound buffer full stays pending until the peer reads or closes. Shutdown
/// half-closes only the local write side; unread bytes remain available to the
/// peer before it observes end-of-file. Dropping an endpoint closes both of its
/// directions, discards bytes already received by it, and makes subsequent peer
/// writes fail. [`MemoryStream::reset`] discards both queues and turns reads and
/// writes into `ConnectionReset` errors on both ends.
pub struct MemoryStream {
    inner: Arc<Mutex<LinkState>>,
    side: Side,
    capacity: usize,
}

impl fmt::Debug for MemoryStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryStream")
            .field("side", &self.side)
            .field("capacity", &self.capacity)
            .finish()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn wake_all(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

fn store_waker(slot: &mut Option<Waker>, waker: &Waker) {
    match slot {
        Some(existing) if existing.will_wake(waker) => {}
        _ => *slot = Some(waker.clone()),
    }
}

fn reset_error() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "memory stream was reset")
}

impl MemoryStream {
    /// Creates a connected pair whose per-direction buffers hold `capacity` bytes.
    pub fn pair(capacity: usize) -> (Self, Self) {
        assert!(
            capacity > 0,
            "MemoryStream capacity must be greater than zero"
        );
        let inner = Arc::new(Mutex::new(LinkState {
            a_to_b: Pipe::new(),
            b_to_a: Pipe::new(),
            reset: None,
            a_read: None,
            a_write: None,
            b_read: None,
            b_write: None,
        }));
        (
            Self {
                inner: Arc::clone(&inner),
                side: Side::A,
                capacity,
            },
            Self {
                inner,
                side: Side::B,
                capacity,
            },
        )
    }

    /// Discards queued bytes and fails all current and future I/O on both ends
    /// with `ConnectionReset` until the endpoints are dropped.
    pub fn reset(&self) {
        let mut state = lock(&self.inner);
        if state.reset.is_some() {
            return;
        }
        state.reset = Some(self.side);
        state.a_to_b.bytes.clear();
        state.b_to_a.bytes.clear();
        let wakers = [
            state.a_read.take(),
            state.a_write.take(),
            state.b_read.take(),
            state.b_write.take(),
        ]
        .into_iter()
        .flatten()
        .collect();
        drop(state);
        wake_all(wakers);
    }

    /// Whether either endpoint has called [`MemoryStream::reset`].
    pub fn is_reset(&self) -> bool {
        lock(&self.inner).reset.is_some()
    }

    /// Bytes currently queued and waiting to be read by the peer.
    pub fn outbound_buffered(&self) -> usize {
        let state = lock(&self.inner);
        self.outbound(&state).bytes.len()
    }

    /// Bytes currently queued by the peer and waiting to be read locally.
    pub fn inbound_buffered(&self) -> usize {
        let state = lock(&self.inner);
        self.inbound(&state).bytes.len()
    }

    /// Whether this endpoint has shut down or dropped its write side.
    pub fn is_write_closed(&self) -> bool {
        let state = lock(&self.inner);
        self.outbound(&state).write_closed || self.outbound(&state).read_closed
    }

    /// The configured per-direction buffer bound.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    fn outbound<'a>(&self, state: &'a LinkState) -> &'a Pipe {
        match self.side {
            Side::A => &state.a_to_b,
            Side::B => &state.b_to_a,
        }
    }

    fn inbound<'a>(&self, state: &'a LinkState) -> &'a Pipe {
        match self.side {
            Side::A => &state.b_to_a,
            Side::B => &state.a_to_b,
        }
    }
}

impl Drop for MemoryStream {
    fn drop(&mut self) {
        let mut state = lock(&self.inner);
        let mut wakers = Vec::new();
        if state.reset.is_none() {
            match self.side {
                Side::A => {
                    // A finishes writing to B and stops reading from B.
                    state.a_to_b.write_closed = true;
                    state.b_to_a.read_closed = true;
                    state.b_to_a.bytes.clear();
                    wakers.extend(state.b_read.take());
                    wakers.extend(state.b_write.take());
                }
                Side::B => {
                    // B finishes writing to A and stops reading from A.
                    state.b_to_a.write_closed = true;
                    state.a_to_b.read_closed = true;
                    state.a_to_b.bytes.clear();
                    wakers.extend(state.a_read.take());
                    wakers.extend(state.a_write.take());
                }
            }
        }
        match self.side {
            Side::A => {
                state.a_read = None;
                state.a_write = None;
            }
            Side::B => {
                state.b_read = None;
                state.b_write = None;
            }
        }
        drop(state);
        wake_all(wakers);
    }
}

fn poll_read_pipe(
    pipe: &mut Pipe,
    own_read: &mut Option<Waker>,
    peer_write: &mut Option<Waker>,
    waker: &Waker,
    buf: &mut ReadBuf<'_>,
    wake: &mut Vec<Waker>,
) -> Poll<io::Result<()>> {
    if !pipe.bytes.is_empty() {
        let limit = buf.remaining().min(pipe.bytes.len());
        if limit == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut taken = Vec::with_capacity(limit);
        for _ in 0..limit {
            if let Some(byte) = pipe.bytes.pop_front() {
                taken.push(byte);
            }
        }
        buf.put_slice(&taken);
        *own_read = None;
        if let Some(peer) = peer_write.take() {
            wake.push(peer);
        }
        Poll::Ready(Ok(()))
    } else if pipe.write_closed {
        *own_read = None;
        Poll::Ready(Ok(()))
    } else {
        store_waker(own_read, waker);
        Poll::Pending
    }
}

fn poll_write_pipe(
    pipe: &mut Pipe,
    own_write: &mut Option<Waker>,
    peer_read: &mut Option<Waker>,
    waker: &Waker,
    buf: &[u8],
    capacity: usize,
    wake: &mut Vec<Waker>,
) -> Poll<io::Result<usize>> {
    if pipe.write_closed || pipe.read_closed {
        *own_write = None;
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "memory stream write side is closed",
        )));
    }
    if buf.is_empty() {
        *own_write = None;
        return Poll::Ready(Ok(0));
    }
    let remaining = capacity.saturating_sub(pipe.bytes.len());
    if remaining == 0 {
        store_waker(own_write, waker);
        return Poll::Pending;
    }
    let written = buf.len().min(remaining);
    pipe.bytes.extend(&buf[..written]);
    *own_write = None;
    if let Some(peer) = peer_read.take() {
        wake.push(peer);
    }
    Poll::Ready(Ok(written))
}

impl AsyncRead for MemoryStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = lock(&self.inner);
        if state.reset.is_some() {
            return Poll::Ready(Err(reset_error()));
        }
        let mut wake = Vec::new();
        let result = match self.side {
            Side::A => {
                let LinkState {
                    b_to_a,
                    a_read,
                    b_write,
                    ..
                } = &mut *state;
                poll_read_pipe(b_to_a, a_read, b_write, cx.waker(), buf, &mut wake)
            }
            Side::B => {
                let LinkState {
                    a_to_b,
                    b_read,
                    a_write,
                    ..
                } = &mut *state;
                poll_read_pipe(a_to_b, b_read, a_write, cx.waker(), buf, &mut wake)
            }
        };
        drop(state);
        wake_all(wake);
        result
    }
}

impl AsyncWrite for MemoryStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = lock(&self.inner);
        if state.reset.is_some() {
            return Poll::Ready(Err(reset_error()));
        }
        let mut wake = Vec::new();
        let result = match self.side {
            Side::A => {
                let LinkState {
                    a_to_b,
                    a_write,
                    b_read,
                    ..
                } = &mut *state;
                poll_write_pipe(
                    a_to_b,
                    a_write,
                    b_read,
                    cx.waker(),
                    buf,
                    self.capacity,
                    &mut wake,
                )
            }
            Side::B => {
                let LinkState {
                    b_to_a,
                    b_write,
                    a_read,
                    ..
                } = &mut *state;
                poll_write_pipe(
                    b_to_a,
                    b_write,
                    a_read,
                    cx.waker(),
                    buf,
                    self.capacity,
                    &mut wake,
                )
            }
        };
        drop(state);
        wake_all(wake);
        result
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let state = lock(&self.inner);
        if state.reset.is_some() {
            return Poll::Ready(Err(reset_error()));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = lock(&self.inner);
        if state.reset.is_some() {
            return Poll::Ready(Err(reset_error()));
        }
        let mut wake = Vec::new();
        match self.side {
            Side::A => {
                state.a_to_b.write_closed = true;
                state.a_write = None;
                if let Some(peer) = state.b_read.take() {
                    wake.push(peer);
                }
            }
            Side::B => {
                state.b_to_a.write_closed = true;
                state.b_write = None;
                if let Some(peer) = state.a_read.take() {
                    wake.push(peer);
                }
            }
        }
        drop(state);
        wake_all(wake);
        Poll::Ready(Ok(()))
    }
}
