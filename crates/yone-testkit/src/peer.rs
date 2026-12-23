//! Bounded, programmable byte peers for raw, HTTP, and CONNECT-style fixtures.
//!
//! A script is data: the peer performs only explicit reads, sends, and write
//! half-closes. It never calls production encoders or parsers, so a test can
//! use it as an independent conversation participant. Invalid scripts are
//! rejected before any stream I/O happens.

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum total buffered/sent script budget per peer run (one MiB).
pub const MAX_SCRIPTED_PEER_BYTES: usize = 1_048_576;

/// One explicit action performed by a programmable peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerStep {
    /// Read through the end of an HTTP-style head (`\r\n\r\n`), bounded by `max_bytes`.
    /// Bytes read beyond the head stay available to following steps.
    ReadHead { max_bytes: usize },
    /// Consume exactly this many bytes from the stream and record them.
    ReadExact { bytes: usize },
    /// Write these raw bytes in full.
    Send(Vec<u8>),
    /// Half-close the write side (FIN); prior queued bytes remain readable by the peer.
    ShutdownWrite,
}

/// What a scripted peer actually observed while following its steps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerTranscript {
    /// Complete heads read by `ReadHead`, including their terminating blank line.
    pub heads: Vec<Vec<u8>>,
    /// Exact payloads consumed by `ReadExact`, in order.
    pub exact: Vec<Vec<u8>>,
    /// Total payload bytes written by `Send`.
    pub bytes_sent: usize,
}

fn invalid(index: usize, detail: impl Into<String>) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("invalid scripted peer step {index}: {}", detail.into()),
    )
}

fn validate(script: &[PeerStep]) -> io::Result<()> {
    let mut planned = 0usize;
    for (index, step) in script.iter().enumerate() {
        let amount = match step {
            PeerStep::ReadHead { max_bytes } => {
                if *max_bytes == 0 || *max_bytes > MAX_SCRIPTED_PEER_BYTES {
                    return Err(invalid(
                        index,
                        format!("ReadHead max_bytes must be in 1..={MAX_SCRIPTED_PEER_BYTES}"),
                    ));
                }
                *max_bytes
            }
            PeerStep::ReadExact { bytes } => {
                if *bytes == 0 || *bytes > MAX_SCRIPTED_PEER_BYTES {
                    return Err(invalid(
                        index,
                        format!("ReadExact bytes must be in 1..={MAX_SCRIPTED_PEER_BYTES}"),
                    ));
                }
                *bytes
            }
            PeerStep::Send(bytes) => {
                if bytes.len() > MAX_SCRIPTED_PEER_BYTES {
                    return Err(invalid(index, "Send payload exceeds the peer byte budget"));
                }
                bytes.len()
            }
            PeerStep::ShutdownWrite => 0,
        };
        planned = planned
            .checked_add(amount)
            .ok_or_else(|| invalid(index, "script byte total overflow"))?;
        if planned > MAX_SCRIPTED_PEER_BYTES {
            return Err(invalid(
                index,
                format!("script exceeds total budget of {MAX_SCRIPTED_PEER_BYTES} bytes"),
            ));
        }
    }
    Ok(())
}

fn head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|start| start + 4)
}

async fn read_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    pending: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    loop {
        if let Some(end) = head_end(pending) {
            if end > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("peer head of {end} bytes exceeds bound {max_bytes}"),
                ));
            }
            let rest = pending.split_off(end);
            let head = std::mem::replace(pending, rest);
            return Ok(head);
        }
        if pending.len() >= max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("peer head exceeds bound {max_bytes} without terminator"),
            ));
        }
        // Never read beyond the remaining allowance until a head is complete.
        // Otherwise a peer that sends exactly `max_bytes` without a terminator
        // could keep this step pending, and a failing read would consume bytes
        // past its advertised bound.
        let mut chunk = [0u8; 256];
        let limit = chunk.len().min(max_bytes - pending.len());
        let read = stream.read(&mut chunk[..limit]).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "peer reached EOF after {} bytes without a complete head",
                    pending.len()
                ),
            ));
        }
        pending.extend_from_slice(&chunk[..read]);
    }
}

async fn read_exact<S: AsyncRead + Unpin>(
    stream: &mut S,
    pending: &mut Vec<u8>,
    bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut data = Vec::with_capacity(bytes);
    let take = bytes.min(pending.len());
    data.extend(pending.drain(..take));
    if data.len() < bytes {
        let offset = data.len();
        data.resize(bytes, 0);
        stream.read_exact(&mut data[offset..]).await?;
    }
    Ok(data)
}

/// Runs `script` on one stream and returns the observed transcript.
///
/// Requests are bounded to avoid unbounded harness buffers; an HTTP response
/// or proxy handshake is just a `Send`, and a tunnel is explicit `ReadExact`
/// followed by `Send` steps. The stream is not closed implicitly before return;
/// use `ShutdownWrite` when the peer should emit FIN. Dropping the stream after
/// return closes it. Callers supply any outer deadline.
pub async fn run_scripted_peer<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    script: &[PeerStep],
) -> io::Result<PeerTranscript> {
    validate(script)?;
    let mut transcript = PeerTranscript::default();
    let mut pending = Vec::new();
    for step in script {
        match step {
            PeerStep::ReadHead { max_bytes } => {
                let head = read_head(&mut stream, &mut pending, *max_bytes).await?;
                transcript.heads.push(head);
            }
            PeerStep::ReadExact { bytes } => {
                let data = read_exact(&mut stream, &mut pending, *bytes).await?;
                transcript.exact.push(data);
            }
            PeerStep::Send(bytes) => {
                stream.write_all(bytes).await?;
                stream.flush().await?;
                transcript.bytes_sent += bytes.len();
            }
            PeerStep::ShutdownWrite => {
                stream.shutdown().await?;
            }
        }
    }
    Ok(transcript)
}
