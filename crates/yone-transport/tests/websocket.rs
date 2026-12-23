mod common;

use std::collections::HashSet;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use yone_transport::{
    TlsClientBuilder, TlsError, TransportError, WebSocketConfig, WebSocketConnector,
    WebSocketError, WebSocketStream,
};

const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Test-only transport shim that delivers at most a few bytes per poll, to
/// exercise partial underlying reads/writes across HTTP headers and frames.
struct TinyIo<S> {
    inner: S,
    max_read: usize,
    max_write: usize,
}

impl<S> TinyIo<S> {
    fn new(inner: S, max_read: usize, max_write: usize) -> Self {
        Self {
            inner,
            max_read,
            max_write,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TinyIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let cap = buf.remaining().min(self.max_read);
        let mut scratch = [0u8; 16];
        let mut limited = ReadBuf::new(&mut scratch[..cap]);
        match Pin::new(&mut self.inner).poll_read(cx, &mut limited) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(limited.filled());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TinyIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = buf.len().min(self.max_write);
        Pin::new(&mut self.inner).poll_write(cx, &buf[..n])
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn wait_task<T>(task: tokio::task::JoinHandle<T>) -> T {
    match tokio::time::timeout(IO_TIMEOUT, task).await {
        Ok(Ok(value)) => value,
        Ok(Err(e)) => panic!("peer task panicked: {e}"),
        Err(_) => panic!("peer task did not finish before timeout"),
    }
}

#[tokio::test]
async fn masked_client_frames_and_fragmented_server_data_roundtrip() {
    let (client_io, mut server_io) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        let req = accept_client_handshake(&mut server_io).await?;
        assert_eq!(req.method, "GET");
        assert_eq!(req.version, "HTTP/1.1");
        assert_eq!(req.target, "/chat?room=7&token=abc");
        assert_eq!(req.single("host")?, "example.test:8080");
        assert!(req
            .headers
            .iter()
            .all(|(name, _)| name.eq_ignore_ascii_case("host")
                || name.eq_ignore_ascii_case("upgrade")
                || name.eq_ignore_ascii_case("connection")
                || name.eq_ignore_ascii_case("sec-websocket-key")
                || name.eq_ignore_ascii_case("sec-websocket-version")));

        // Client data uses a complete masked binary frame.
        let first = read_client_frame(&mut server_io).await?;
        assert!(first.fin, "application writes must be complete frames");
        assert_eq!(first.opcode, 0x2);
        assert_eq!(first.payload, b"hello");

        // Fragment a binary message around an interleaved ping, and split the
        // wire bytes into tiny chunks to exercise partial reads.
        let mut wire = Vec::new();
        wire.extend_from_slice(&encode_server_frame(false, 0x2, b"bin-"));
        wire.extend_from_slice(&encode_server_frame(true, 0x9, b"ping!"));
        wire.extend_from_slice(&encode_server_frame(false, 0x0, b"-frag-"));
        wire.extend_from_slice(&encode_server_frame(true, 0x0, b"end"));
        for chunk in wire.chunks(3) {
            server_io
                .write_all(chunk)
                .await
                .map_err(|e| format!("write fragmented binary: {e}"))?;
            server_io
                .flush()
                .await
                .map_err(|e| format!("flush fragmented binary: {e}"))?;
        }

        // Reading the ping must have queued a masked pong with identical payload.
        let pong = read_client_frame(&mut server_io).await?;
        assert!(pong.fin);
        assert_eq!(pong.opcode, 0xA);
        assert_eq!(pong.payload, b"ping!");

        // Text frames are streamed as bytes, including code points split across
        // binary/continuation frame boundaries with interleaved control traffic.
        let text = "你好🌍";
        let bytes = text.as_bytes();
        assert_eq!(bytes.len(), 10);
        let mut text_wire = Vec::new();
        text_wire.extend_from_slice(&encode_server_frame(false, 0x1, &bytes[..2]));
        text_wire.extend_from_slice(&encode_server_frame(true, 0xA, b""));
        text_wire.extend_from_slice(&encode_server_frame(false, 0x0, &bytes[2..7]));
        text_wire.extend_from_slice(&encode_server_frame(true, 0x0, &bytes[7..]));
        for chunk in text_wire.chunks(1) {
            server_io
                .write_all(chunk)
                .await
                .map_err(|e| format!("write fragmented text: {e}"))?;
        }
        server_io
            .flush()
            .await
            .map_err(|e| format!("flush fragmented text: {e}"))?;

        let after_text = read_client_frame(&mut server_io).await?;
        assert!(after_text.fin);
        assert_eq!(after_text.opcode, 0x2);
        assert_eq!(after_text.payload, b"after-text");

        // Client shutdown sends a masked normal-closure frame; echo the status
        // code back and finish the closing handshake.
        let close = read_client_frame(&mut server_io).await?;
        assert!(close.fin);
        assert_eq!(close.opcode, 0x8);
        assert_eq!(close.payload, [0x03, 0xE8]);
        server_io
            .write_all(&encode_server_frame(true, 0x8, &[0x03, 0xE8]))
            .await
            .map_err(|e| format!("write close reply: {e}"))?;
        server_io
            .flush()
            .await
            .map_err(|e| format!("flush close reply: {e}"))?;
        Ok::<(), String>(())
    });

    let config = WebSocketConfig::new("/chat?room=7&token=abc", "example.test:8080").unwrap();
    // Underlying stream accepts only 2 written bytes and returns at most 3 read
    // bytes per poll, across the handshake and every frame.
    let mut ws = WebSocketStream::handshake(TinyIo::new(client_io, 3, 2), &config)
        .await
        .expect("handshake");
    ws.write_all(b"hello").await.expect("write binary request");
    ws.flush().await.expect("flush binary request");

    let mut received = [0u8; 13];
    ws.read_exact(&mut received)
        .await
        .expect("read fragmented binary");
    assert_eq!(&received, b"bin--frag-end");

    let expected_text = "你好🌍".as_bytes();
    let mut got_text = vec![0u8; expected_text.len()];
    ws.read_exact(&mut got_text)
        .await
        .expect("read fragmented text");
    assert_eq!(got_text, expected_text);

    ws.write_all(b"after-text").await.expect("write after text");
    ws.flush().await.expect("flush after text");
    ws.shutdown().await.expect("send normal close frame");
    let mut eof_probe = [0u8; 1];
    assert_eq!(
        ws.read(&mut eof_probe).await.expect("read close reply"),
        0,
        "close reply ends stream"
    );
    drop(ws);
    wait_task(server).await.expect("echo peer checks");
}

#[tokio::test]
async fn server_close_is_stream_eof_and_client_echoes_status_code() {
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        accept_client_handshake(&mut server_io).await?;
        let mut payload = vec![0x03, 0xE9]; // 1001 Going Away
        payload.extend_from_slice(b"bye");
        server_io
            .write_all(&encode_server_frame(true, 0x8, &payload))
            .await
            .map_err(|e| e.to_string())?;
        server_io.flush().await.map_err(|e| e.to_string())?;
        let reply = read_client_frame(&mut server_io).await?;
        assert!(reply.fin);
        assert_eq!(reply.opcode, 0x8);
        assert_eq!(
            reply.payload,
            vec![0x03, 0xE9],
            "reply echoes status code without peer reason"
        );
        Ok::<(), String>(())
    });
    let config = WebSocketConfig::new("/close", "server.test").unwrap();
    let mut ws = WebSocketStream::handshake(client_io, &config)
        .await
        .expect("handshake");
    let mut buf = [0u8; 16];
    assert_eq!(
        ws.read(&mut buf)
            .await
            .expect("peer close yields clean EOF"),
        0
    );
    assert_eq!(ws.read(&mut buf).await.expect("EOF remains"), 0);
    let err = ws
        .write_all(b"late")
        .await
        .expect_err("writes after peer close must fail");
    assert_eq!(
        TransportError::code_of_io(&err),
        Some("TRANSPORT_WS_CLOSED")
    );
    assert_eq!(err.to_string(), "TRANSPORT_WS_CLOSED");
    wait_task(server).await.expect("close peer checks");
}

#[tokio::test]
async fn server_frame_length_boundaries_and_masked_client_writes() {
    const INCOMING: [usize; 4] = [125, 126, 65_535, 65_536];
    const OUTGOING: [usize; 7] = [125, 126, 127, 16_384, 16_385, 65_535, 70_000];
    let (client_io, mut server_io) = tokio::io::duplex(2 * 1024 * 1024);
    let server = tokio::spawn(async move {
        accept_client_handshake(&mut server_io).await?;
        for &len in &INCOMING {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 31 + len) % 251) as u8).collect();
            // 125 uses 7-bit length; 126/65535 use 16-bit; 65536 uses 64-bit.
            server_io
                .write_all(&encode_server_frame(true, 0x2, &payload))
                .await
                .map_err(|e| format!("write server payload len {len}: {e}"))?;
        }
        server_io
            .flush()
            .await
            .map_err(|e| format!("flush server payloads: {e}"))?;

        let mut masks = HashSet::new();
        for &len in &OUTGOING {
            let mut received = Vec::with_capacity(len);
            let mut frames = 0usize;
            while received.len() < len {
                let frame = read_client_frame(&mut server_io).await?;
                assert!(frame.fin);
                assert_eq!(frame.opcode, 0x2);
                assert!(!frame.payload.is_empty());
                assert!(frame.payload.len() <= 16 * 1024);
                masks.insert(frame.mask);
                received.extend_from_slice(&frame.payload);
                frames += 1;
            }
            let expected: Vec<u8> = (0..len).map(|i| ((i * 17 + len / 3) % 251) as u8).collect();
            assert_eq!(received.len(), len, "client write length");
            assert_eq!(
                received, expected,
                "client payload integrity for length {len}"
            );
            assert_eq!(
                frames,
                len.div_ceil(16 * 1024),
                "client chunks each write into complete masked frames"
            );
        }
        let close = read_client_frame(&mut server_io).await?;
        assert_eq!(close.opcode, 0x8);
        Ok::<HashSet<[u8; 4]>, String>(masks)
    });

    let config = WebSocketConfig::new("/sizes", "sizes.test").unwrap();
    let mut ws = WebSocketStream::handshake(client_io, &config)
        .await
        .expect("handshake");
    for &len in &INCOMING {
        let mut got = vec![0u8; len];
        ws.read_exact(&mut got)
            .await
            .unwrap_or_else(|e| panic!("read server frame len {len}: {e}"));
        let expected: Vec<u8> = (0..len).map(|i| ((i * 31 + len) % 251) as u8).collect();
        assert_eq!(got, expected, "server payload integrity for length {len}");
    }
    for &len in &OUTGOING {
        let expected: Vec<u8> = (0..len).map(|i| ((i * 17 + len / 3) % 251) as u8).collect();
        ws.write_all(&expected)
            .await
            .unwrap_or_else(|e| panic!("write payload len {len}: {e}"));
        ws.flush().await.expect("flush payload");
    }
    ws.shutdown().await.expect("shutdown websocket");
    let masks = wait_task(server).await.expect("size peer checks");
    assert!(
        masks.len() > 1,
        "each client frame should use a fresh random masking key"
    );
}

fn base_response(req: &ClientHandshake) -> Vec<u8> {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nServer: yone-test-peer\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept_for_key(&req.key)
    ).into_bytes()
}

async fn handshake_with_responder<F>(
    config: WebSocketConfig,
    responder: F,
) -> Result<WebSocketStream<tokio::io::DuplexStream>, TransportError>
where
    F: FnOnce(&ClientHandshake) -> Vec<u8> + Send + 'static,
{
    let (client_io, mut server_io) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        let raw = read_http_head(&mut server_io).await?;
        let req = parse_client_handshake(&raw)?;
        let response = responder(&req);
        server_io
            .write_all(&response)
            .await
            .map_err(|e| format!("write response: {e}"))?;
        server_io
            .flush()
            .await
            .map_err(|e| format!("flush response: {e}"))?;
        let _ = server_io.shutdown().await;
        Ok::<ClientHandshake, String>(req)
    });
    let result = tokio::time::timeout(IO_TIMEOUT, WebSocketStream::handshake(client_io, &config))
        .await
        .expect("client handshake timed out");
    let verified = wait_task(server)
        .await
        .expect("server reads a valid client request");
    assert_eq!(verified.method, "GET");
    result
}

async fn expect_handshake_error<F>(config: WebSocketConfig, expected: WebSocketError, responder: F)
where
    F: FnOnce(&ClientHandshake) -> Vec<u8> + Send + 'static,
{
    let code = expected.code();
    match handshake_with_responder(config, responder).await {
        Ok(_) => panic!("handshake unexpectedly accepted; expected {code}"),
        Err(err) => {
            match &err {
                TransportError::WebSocket(actual) => {
                    assert_eq!(actual, &expected, "wrong error code")
                }
                other => panic!("wrong error category: {} ({other:?})", other.code()),
            }
            assert_eq!(
                err.to_string(),
                code,
                "Display must be only the stable code"
            );
            assert_eq!(
                TransportError::WebSocket(expected).into_io().to_string(),
                code
            );
        }
    }
}

#[tokio::test]
async fn handshake_accepts_case_insensitive_tokens_and_unknown_headers() {
    let config = WebSocketConfig::new("/ok", "ok.test").unwrap();
    let ws = handshake_with_responder(config, |req| {
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nupgrade: WebSocket\r\nconnection: keep-alive, Upgrade\r\nserver: peer\r\nx-unknown: ignored\r\nsec-websocket-accept: {}\r\n\r\n",
            accept_for_key(&req.key)
        ).into_bytes()
    }).await.expect("valid RFC 6455 response with mixed-case header names");
    drop(ws);
}

#[tokio::test]
async fn invalid_handshake_responses_fail_with_stable_codes() {
    type Responder = Box<dyn FnOnce(&ClientHandshake) -> Vec<u8> + Send>;
    let cases: Vec<(&str, Responder, WebSocketError)> = vec![
        (
            "status not 101",
            Box::new(|req| {
                String::from_utf8(base_response(req))
                    .unwrap()
                    .replace("101 Switching Protocols", "200 OK")
                    .into_bytes()
            }),
            WebSocketError::HandshakeRejected,
        ),
        (
            "HTTP/1.0 status line",
            Box::new(|req| {
                String::from_utf8(base_response(req))
                    .unwrap()
                    .replace("HTTP/1.1 101", "HTTP/1.0 101")
                    .into_bytes()
            }),
            WebSocketError::HandshakeMalformed,
        ),
        (
            "wrong Upgrade",
            Box::new(|req| {
                String::from_utf8(base_response(req))
                    .unwrap()
                    .replace("Upgrade: websocket", "Upgrade: h2c")
                    .into_bytes()
            }),
            WebSocketError::HandshakeInvalidUpgrade,
        ),
        (
            "missing Upgrade",
            Box::new(|req| {
                String::from_utf8(base_response(req))
                    .unwrap()
                    .replace("Upgrade: websocket\r\n", "")
                    .into_bytes()
            }),
            WebSocketError::HandshakeInvalidUpgrade,
        ),
        (
            "duplicate Upgrade",
            Box::new(|req| {
                String::from_utf8(base_response(req))
                    .unwrap()
                    .replace(
                        "Upgrade: websocket\r\n",
                        "Upgrade: websocket\r\nUpgrade: websocket\r\n",
                    )
                    .into_bytes()
            }),
            WebSocketError::HandshakeInvalidUpgrade,
        ),
        (
            "Connection without upgrade token",
            Box::new(|req| {
                String::from_utf8(base_response(req))
                    .unwrap()
                    .replace("Connection: keep-alive, Upgrade", "Connection: keep-alive")
                    .into_bytes()
            }),
            WebSocketError::HandshakeInvalidConnection,
        ),
        (
            "duplicate Connection",
            Box::new(|req| {
                String::from_utf8(base_response(req))
                    .unwrap()
                    .replace(
                        "Connection: keep-alive, Upgrade\r\n",
                        "Connection: keep-alive, Upgrade\r\nConnection: Upgrade\r\n",
                    )
                    .into_bytes()
            }),
            WebSocketError::HandshakeInvalidConnection,
        ),
        (
            "wrong accept",
            Box::new(|req| {
                String::from_utf8(base_response(req))
                    .unwrap()
                    .replace(&accept_for_key(&req.key), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                    .into_bytes()
            }),
            WebSocketError::HandshakeInvalidAccept,
        ),
        (
            "missing accept",
            Box::new(|_req| {
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec()
            }),
            WebSocketError::HandshakeInvalidAccept,
        ),
        (
            "extension not requested",
            Box::new(|req| {
                let base = String::from_utf8(base_response(req)).unwrap();
                base.replace(
                    "\r\n\r\n",
                    "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
                )
                .into_bytes()
            }),
            WebSocketError::HandshakeUnsupportedExtension,
        ),
        (
            "subprotocol not requested",
            Box::new(|req| {
                let base = String::from_utf8(base_response(req)).unwrap();
                base.replace("\r\n\r\n", "\r\nSec-WebSocket-Protocol: chat\r\n\r\n")
                    .into_bytes()
            }),
            WebSocketError::HandshakeUnsupportedSubprotocol,
        ),
        (
            "obs-fold header",
            Box::new(|req| {
                String::from_utf8(base_response(req))
                    .unwrap()
                    .replace(
                        "Server: yone-test-peer\r\n",
                        "Server: yone-test-peer\r\n folded\r\n",
                    )
                    .into_bytes()
            }),
            WebSocketError::HandshakeMalformed,
        ),
        (
            "header without colon",
            Box::new(|req| {
                String::from_utf8(base_response(req))
                    .unwrap()
                    .replace("Server: yone-test-peer\r\n", "BrokenHeader\r\n")
                    .into_bytes()
            }),
            WebSocketError::HandshakeMalformed,
        ),
        (
            "truncated before CRLFCRLF",
            Box::new(|req| {
                let mut bytes = base_response(req);
                bytes.truncate(bytes.len() - 4);
                bytes
            }),
            WebSocketError::HandshakeTruncated,
        ),
    ];
    for (_name, responder, expected) in cases {
        let config = WebSocketConfig::new("/invalid", "invalid.test").unwrap();
        expect_handshake_error(config, expected, responder).await;
    }

    // A well-formed but oversized response header is rejected by size limit.
    expect_handshake_error(
        WebSocketConfig::new("/invalid", "invalid.test")
            .unwrap()
            .with_max_handshake_size(64)
            .unwrap(),
        WebSocketError::HandshakeHeaderTooLarge,
        base_response,
    )
    .await;
}

async fn frame_read_error_code(config: WebSocketConfig, wire: Vec<u8>) -> Option<&'static str> {
    let (client_io, mut server_io) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        accept_client_handshake(&mut server_io).await?;
        if !wire.is_empty() {
            server_io
                .write_all(&wire)
                .await
                .map_err(|e| format!("write frame bytes: {e}"))?;
            server_io
                .flush()
                .await
                .map_err(|e| format!("flush frame bytes: {e}"))?;
        }
        let _ = server_io.shutdown().await;
        Ok::<(), String>(())
    });
    let mut ws = tokio::time::timeout(IO_TIMEOUT, WebSocketStream::handshake(client_io, &config))
        .await
        .expect("handshake timeout")
        .expect("setup handshake must succeed");
    let err = tokio::time::timeout(IO_TIMEOUT, async {
        let mut buf = [0u8; 128];
        loop {
            match ws.read(&mut buf).await {
                Ok(0) => return io::Error::other("unexpected clean EOF"),
                Ok(_) => continue,
                Err(e) => return e,
            }
        }
    })
    .await
    .expect("malformed frame read timed out");
    wait_task(server).await.expect("peer setup");
    TransportError::code_of_io(&err)
}

#[tokio::test]
async fn malformed_server_frames_are_rejected_with_coded_errors() {
    let default_cfg = WebSocketConfig::new("/frames", "frames.test").unwrap();
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "masked server frame",
            vec![0x82, 0x80, 0x01, 0x02, 0x03, 0x04],
            "TRANSPORT_WS_MASKED_SERVER_FRAME",
        ),
        (
            "reserved bit",
            vec![0xC2, 0x00],
            "TRANSPORT_WS_RESERVED_BITS",
        ),
        (
            "unknown opcode",
            vec![0x83, 0x00],
            "TRANSPORT_WS_INVALID_OPCODE",
        ),
        (
            "fragmented ping",
            vec![0x09, 0x00],
            "TRANSPORT_WS_FRAGMENTED_CONTROL_FRAME",
        ),
        (
            "non-minimal 16-bit length",
            {
                let mut w = vec![0x82, 0x7E, 0x00, 0x7D];
                w.extend(std::iter::repeat_n(0x41, 125));
                w
            },
            "TRANSPORT_WS_NON_CANONICAL_LENGTH",
        ),
        (
            "64-bit length high bit",
            vec![0x82, 0x7F, 0x80, 0, 0, 0, 0, 0, 0, 0],
            "TRANSPORT_WS_INVALID_LENGTH",
        ),
        (
            "invalid UTF-8 text",
            vec![0x81, 0x02, 0xC0, 0x80],
            "TRANSPORT_WS_INVALID_UTF8",
        ),
        (
            "invalid close payload",
            vec![0x88, 0x01, 0x03],
            "TRANSPORT_WS_INVALID_CLOSE_PAYLOAD",
        ),
        (
            "unexpected continuation",
            vec![0x80, 0x00],
            "TRANSPORT_WS_UNEXPECTED_CONTINUATION",
        ),
        (
            "data frame during fragmented text",
            {
                let mut w = encode_server_frame(false, 0x1, b"a");
                w.extend_from_slice(&encode_server_frame(true, 0x2, b"b"));
                w
            },
            "TRANSPORT_WS_EXPECTED_CONTINUATION",
        ),
        (
            "raw EOF without close",
            Vec::new(),
            "TRANSPORT_WS_UNEXPECTED_EOF",
        ),
    ];
    for (name, wire, expected) in cases {
        let got = frame_read_error_code(default_cfg.clone(), wire).await;
        assert_eq!(got, Some(expected), "case: {name}");
    }

    let small_cfg = default_cfg
        .with_max_frame_size(8)
        .unwrap()
        .with_max_message_size(8)
        .unwrap();
    assert_eq!(
        frame_read_error_code(
            small_cfg.clone(),
            encode_server_frame(true, 0x2, b"123456789")
        )
        .await,
        Some("TRANSPORT_WS_FRAME_TOO_LARGE"),
    );
    let mut fragmented = encode_server_frame(false, 0x2, b"12345");
    fragmented.extend_from_slice(&encode_server_frame(true, 0x0, b"67890"));
    assert_eq!(
        frame_read_error_code(small_cfg, fragmented).await,
        Some("TRANSPORT_WS_MESSAGE_TOO_LARGE"),
    );
}

#[tokio::test]
async fn plain_ws_connector_is_explicit_and_echoes_frames() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut tcp, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept: {e}"))?;
        let req = accept_client_handshake(&mut tcp).await?;
        assert_eq!(req.target, "/plain?x=1");
        assert_eq!(req.single("host")?, format!("127.0.0.1:{port}"));
        let frame = read_client_frame(&mut tcp).await?;
        assert!(frame.fin);
        assert_eq!(frame.opcode, 0x2);
        assert_eq!(frame.payload, b"plain request");
        send_server_binary(&mut tcp, b"plain echo").await?;
        Ok::<(String, u16), String>((req.target, port))
    });
    let default_connector = WebSocketConnector::new("127.0.0.1", port, "/plain?x=1").unwrap();
    assert!(
        default_connector.has_tls(),
        "connector must default to strict TLS"
    );
    let connector = default_connector.without_tls();
    assert!(!connector.has_tls());
    assert_eq!(connector.host(), "127.0.0.1");
    assert_eq!(connector.port(), port);
    let mut stream = tokio::time::timeout(IO_TIMEOUT, connector.connect())
        .await
        .expect("connect timeout")
        .expect("plain ws connect");
    stream
        .write_all(b"plain request")
        .await
        .expect("write framed request");
    stream.flush().await.expect("flush framed request");
    let mut buf = [0u8; 10];
    stream.read_exact(&mut buf).await.expect("read framed echo");
    assert_eq!(&buf, b"plain echo");
    let (target, actual_port) = wait_task(server).await.expect("ws peer checks");
    assert_eq!(target, "/plain?x=1");
    assert_eq!(actual_port, port);
}

#[tokio::test]
async fn wss_connector_performs_strict_tls_and_fragment_echo_over_boxstream() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept TCP: {e}"))?;
        let acceptor = localhost_acceptor(&[b"http/1.1".as_slice()]);
        let mut tls = acceptor
            .accept(tcp)
            .await
            .map_err(|e| format!("server TLS: {e}"))?;
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice())
        );
        let req = accept_client_handshake(&mut tls).await?;
        assert_eq!(req.method, "GET");
        assert_eq!(req.target, "/secure");
        assert_eq!(req.single("host")?, format!("localhost:{port}"));
        let frame = read_client_frame(&mut tls).await?;
        assert!(frame.fin);
        assert_eq!(frame.opcode, 0x2);
        assert_eq!(frame.payload, b"tls websocket payload");
        // Reply with two unmasked binary fragments.
        let bytes = b"secure echo";
        tls.write_all(&encode_server_frame(false, 0x2, &bytes[..6]))
            .await
            .map_err(|e| format!("write: {e}"))?;
        tls.write_all(&encode_server_frame(true, 0x0, &bytes[6..]))
            .await
            .map_err(|e| format!("write: {e}"))?;
        tls.flush().await.map_err(|e| format!("flush: {e}"))?;
        Ok::<(), String>(())
    });
    let tls = TlsClientBuilder::new("localhost")
        .expect("DNS")
        .with_custom_root(CA_DER)
        .alpn_protocols([b"http/1.1".as_slice()])
        .expect("ALPN")
        .build()
        .expect("strict TLS");
    let connector = WebSocketConnector::new("localhost", port, "/secure")
        .unwrap()
        .with_tls(tls);
    assert!(connector.has_tls());
    let mut stream = tokio::time::timeout(IO_TIMEOUT, connector.connect())
        .await
        .expect("WSS connect timeout")
        .expect("WSS connect with custom strict root");
    stream
        .write_all(b"tls websocket payload")
        .await
        .expect("write WSS payload");
    stream.flush().await.expect("flush WSS payload");
    let mut reply = [0u8; 11];
    stream
        .read_exact(&mut reply)
        .await
        .expect("read fragmented WSS echo");
    assert_eq!(&reply, b"secure echo");
    wait_task(server)
        .await
        .expect("WSS independent peer checks");
}

#[tokio::test]
async fn wss_connector_default_trust_rejects_private_ca_and_closes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept TCP: {e}"))?;
        let acceptor = tls_acceptor(UNTRUSTED_CERT_DER, UNTRUSTED_KEY_DER, &[]);
        let mut tls = acceptor
            .accept(tcp)
            .await
            .map_err(|e| format!("server rejected TLS: {e}"))?;
        let mut byte = [0u8; 1];
        let n = tls
            .read(&mut byte)
            .await
            .map_err(|e| format!("read after accept: {e}"))?;
        Ok::<usize, String>(n)
    });
    let connector = WebSocketConnector::new("localhost", port, "/must-fail").unwrap();
    assert!(connector.has_tls());
    let err = match tokio::time::timeout(IO_TIMEOUT, connector.connect())
        .await
        .expect("connect timeout")
    {
        Ok(_) => panic!("WSS connector accepted an untrusted private CA certificate"),
        Err(e) => e,
    };
    match &err {
        TransportError::Tls(actual) => assert_eq!(actual, &TlsError::CertificateInvalid),
        other => panic!("wrong error category: {} ({other:?})", other.code()),
    }
    assert_eq!(err.to_string(), "TRANSPORT_TLS_CERTIFICATE_INVALID");
    let server_result = tokio::time::timeout(IO_TIMEOUT, server)
        .await
        .expect("peer task timed out")
        .expect("peer task panicked");
    assert!(
        server_result.is_err(),
        "TLS peer must reject failed verification: {server_result:?}"
    );
}
