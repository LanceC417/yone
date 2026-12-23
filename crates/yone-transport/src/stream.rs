//! Object-safe async byte stream abstraction used by every transport layer.

use tokio::io::{AsyncRead, AsyncWrite};

/// Anything that is asynchronously readable and writable.
///
/// This is blanket-implemented for all types implementing `AsyncRead` and
/// `AsyncWrite`. For example `TcpStream`, `TokioRustlsStream<S>`,
/// `WebSocketStream<S>` and `ShadowsocksStream<S>` satisfy it. Trojan and
/// VLESS connections expose their established stream as a `BoxStream`
/// (`Box<dyn AsyncStream + Unpin + Send>`) rather than separate named stream
/// types.
pub trait AsyncStream: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite + ?Sized> AsyncStream for T {}

/// Type-erased, pinned, sendable async byte stream.
pub type BoxStream = Box<dyn AsyncStream + Unpin + Send>;

/// Box any compatible stream for returning from dynamic protocol selection.
pub fn box_stream<S>(stream: S) -> BoxStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    Box::new(stream)
}
