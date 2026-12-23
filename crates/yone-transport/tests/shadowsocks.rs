//! Shadowsocks SIP004 loopback tests against an independent reference peer.
//!
//! The reference peer below deliberately does NOT use `ShadowsocksStream` or
//! the crate's key-derivation helpers: it reimplements EVP_BytesToKey (MD5),
//! HKDF-SHA1 and the AEAD frame layout directly on md5/hkdf/sha1/ring, then
//! decrypts and echoes the client's real Tokio byte stream.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use hkdf::Hkdf;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use yone_transport::{
    derive_session_key, evp_bytes_to_key, OutboundProtocol, ShadowsocksCipher, ShadowsocksConfig,
    ShadowsocksConnector, ShadowsocksStream, TargetAddr, TransportConfig, TransportError,
};

const IO_TIMEOUT: Duration = Duration::from_secs(15);
const PASSWORD: &str = "correct horse battery staple";

#[derive(Clone, Copy, Debug)]
enum RefCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

const ALL_CIPHERS: [RefCipher; 3] = [
    RefCipher::Aes128Gcm,
    RefCipher::Aes256Gcm,
    RefCipher::ChaCha20Poly1305,
];

impl RefCipher {
    fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-ietf-poly1305",
        }
    }
    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
    fn algorithm(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128Gcm => &aead::AES_128_GCM,
            Self::Aes256Gcm => &aead::AES_256_GCM,
            Self::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        }
    }
}

/// OpenSSL EVP_BytesToKey(MD5, no salt, one iteration), written independently.
fn ref_master(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut material = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    while material.len() < key_len {
        let mut input = Vec::with_capacity(prev.len() + password.len());
        input.extend_from_slice(&prev);
        input.extend_from_slice(password);
        prev = md5::compute(input).0.to_vec();
        material.extend_from_slice(&prev);
    }
    material.truncate(key_len);
    material
}

fn nonce_at(counter: u128) -> Nonce {
    assert!(counter < (1u128 << 96));
    let raw = counter.to_le_bytes();
    let mut bytes = [0u8; 12];
    bytes.copy_from_slice(&raw[..12]);
    Nonce::assume_unique_for_key(bytes)
}

struct RefAead {
    key: LessSafeKey,
    counter: u128,
}

fn ref_session_key(cipher: RefCipher, master: &[u8], salt: &[u8]) -> Vec<u8> {
    assert_eq!(master.len(), cipher.key_len());
    assert_eq!(salt.len(), cipher.key_len());
    let hk = Hkdf::<Sha1>::new(Some(salt), master);
    let mut subkey = vec![0u8; cipher.key_len()];
    hk.expand(b"ss-subkey", &mut subkey)
        .expect("HKDF-SHA1 expand");
    subkey
}

impl RefAead {
    fn new(cipher: RefCipher, master: &[u8], salt: &[u8]) -> Self {
        let subkey = ref_session_key(cipher, master, salt);
        let key = LessSafeKey::new(UnboundKey::new(cipher.algorithm(), &subkey).expect("AEAD key"));
        Self { key, counter: 0 }
    }
    fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let nonce = nonce_at(self.counter);
        let mut out = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut out)
            .expect("seal");
        self.counter += 1;
        out
    }
    fn open(&mut self, mut ciphertext: Vec<u8>) -> Vec<u8> {
        let nonce = nonce_at(self.counter);
        let plain_len = self
            .key
            .open_in_place(nonce, Aad::empty(), &mut ciphertext)
            .expect("reference peer authentication")
            .len();
        ciphertext.truncate(plain_len);
        self.counter += 1;
        ciphertext
    }
}

/// Test-only transport shim: at most `max_read` bytes per read and
/// `max_write` bytes per write, exercising partial writes and buffered frames.
struct DripIo<S> {
    inner: S,
    max_read: usize,
    max_write: usize,
}

impl<S> DripIo<S> {
    fn new(inner: S, max_read: usize, max_write: usize) -> Self {
        Self {
            inner,
            max_read,
            max_write,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for DripIo<S> {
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

impl<S: AsyncWrite + Unpin> AsyncWrite for DripIo<S> {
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

/// Decrypt exactly `expected_len` bytes of client plaintext from raw wire data.
async fn reference_read_client_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    cipher: RefCipher,
    password: &[u8],
    expected_len: usize,
) -> Result<(Vec<u8>, Vec<Vec<u8>>), String> {
    let mut salt = vec![0u8; cipher.key_len()];
    reader
        .read_exact(&mut salt)
        .await
        .map_err(|e| format!("read client salt: {e}"))?;
    let master = ref_master(password, cipher.key_len());
    let mut aead = RefAead::new(cipher, &master, &salt);
    let mut chunks = Vec::new();
    let mut total = 0usize;
    while total < expected_len {
        let mut sealed_length = [0u8; 18];
        reader
            .read_exact(&mut sealed_length)
            .await
            .map_err(|e| format!("read sealed length: {e}"))?;
        let length_bytes = aead.open(sealed_length.to_vec());
        if length_bytes.len() != 2 {
            return Err(format!(
                "decrypted length block has {} bytes",
                length_bytes.len()
            ));
        }
        let length = u16::from_be_bytes([length_bytes[0], length_bytes[1]]) as usize;
        if length == 0 || length > 0x3fff {
            return Err(format!("client used invalid chunk length {length}"));
        }
        if total + length > expected_len {
            return Err(format!(
                "client padded plaintext beyond expected {expected_len} bytes"
            ));
        }
        let mut sealed_payload = vec![0u8; length + 16];
        reader
            .read_exact(&mut sealed_payload)
            .await
            .map_err(|e| format!("read sealed payload: {e}"))?;
        let plain = aead.open(sealed_payload);
        if plain.len() != length {
            return Err(format!(
                "decrypted payload length {} != {length}",
                plain.len()
            ));
        }
        total += length;
        chunks.push(plain);
    }
    Ok((salt, chunks))
}

/// Build a valid server-to-client encrypted stream with a fixed test-only salt
/// and a deliberately awkward chunk schedule (including 125/126/16383).
fn reference_server_wire(
    cipher: RefCipher,
    password: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, Vec<usize>) {
    let salt = vec![0x5Au8; cipher.key_len()];
    let master = ref_master(password, cipher.key_len());
    let mut aead = RefAead::new(cipher, &master, &salt);
    let mut wire = salt;
    let schedule = [
        1usize, 125, 126, 0x3fff, 4096, 0x3fff, 0x3fff, 7, 0x3fff, 31,
    ];
    let mut sizes = Vec::new();
    let mut pos = 0usize;
    let mut idx = 0usize;
    while pos < plaintext.len() {
        let want = schedule[idx % schedule.len()];
        idx += 1;
        let len = want.min(plaintext.len() - pos).min(0x3fff);
        let sealed_length = aead.seal(&(len as u16).to_be_bytes());
        let sealed_payload = aead.seal(&plaintext[pos..pos + len]);
        wire.extend_from_slice(&sealed_length);
        wire.extend_from_slice(&sealed_payload);
        sizes.push(len);
        pos += len;
    }
    (wire, sizes)
}

#[test]
fn key_derivation_matches_independent_evp_md5_and_hkdf_sha1_reference() {
    // OpenSSL EVP_BytesToKey(md5, "password", no salt): D1 = MD5("password").
    let master16 = evp_bytes_to_key(b"password", 16);
    assert_eq!(format!("{:02x}", master16[0]), "5f");
    assert_eq!(hex(&master16), "5f4dcc3b5aa765d61d8327deb882cf99");
    // D2 = MD5(D1 || "password"), independently computed.
    let master32 = evp_bytes_to_key(b"password", 32);
    assert_eq!(
        hex(&master32),
        "5f4dcc3b5aa765d61d8327deb882cf992b95990a9151374abd8ff8c5a7a0fe08"
    );
    assert_eq!(&master32[..16], &master16[..]);
    for cipher in ALL_CIPHERS {
        let master = ref_master(PASSWORD.as_bytes(), cipher.key_len());
        assert_eq!(
            &evp_bytes_to_key(PASSWORD.as_bytes(), cipher.key_len())[..],
            &master[..]
        );
        assert_eq!(master.len(), cipher.key_len());
        let salt = vec![0x42u8; cipher.key_len()];
        let independent = ref_session_key(cipher, &master, &salt);
        let crate_key = derive_session_key(
            ShadowsocksCipher::from_name(cipher.name()).unwrap(),
            &master,
            &salt,
        )
        .unwrap();
        assert_eq!(
            &crate_key[..],
            &independent[..],
            "session key for {}",
            cipher.name()
        );
        assert_eq!(crate_key.len(), cipher.key_len());
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

async fn assert_loopback_echo(cipher: RefCipher, target: TargetAddr) {
    let password = PASSWORD;
    let payload: Vec<u8> = (0..70_000u32)
        .map(|i| ((i * 37 + i / 251 + 11) % 251) as u8)
        .collect();
    let mut target_header = Vec::new();
    target.encode_socks(&mut target_header);
    let mut expected_client_plain = target_header.clone();
    expected_client_plain.extend_from_slice(&payload);
    let expected_len = expected_client_plain.len();
    let config = ShadowsocksConfig::new(cipher.name(), password)
        .expect("supported cipher and non-empty password");
    assert_eq!(config.cipher().name(), cipher.name());
    assert!(format!("{config:?}").contains("<redacted>"));
    assert!(!format!("{config:?}").contains(password));

    let (client_duplex, mut server_io) = tokio::io::duplex(4096);
    let client_io = DripIo::new(client_duplex, 7, 11);
    let mut client = ShadowsocksStream::new(client_io, config.clone(), target.clone());
    assert_eq!(client.target(), &target);

    let expected_for_server = expected_client_plain.clone();
    let expected_payload = payload.clone();
    let server = tokio::spawn(async move {
        let (client_salt, chunks) = reference_read_client_message(
            &mut server_io,
            cipher,
            password.as_bytes(),
            expected_len,
        )
        .await?;
        if client_salt.len() != cipher.key_len() {
            return Err("wrong client salt length".to_string());
        }
        let mut joined = Vec::new();
        for chunk in &chunks {
            joined.extend_from_slice(chunk);
        }
        if joined != expected_for_server {
            return Err(format!(
                "client plaintext mismatch: got {} bytes, expected {}",
                joined.len(),
                expected_for_server.len()
            ));
        }
        // Every client chunk is filled to the protocol maximum (16383 bytes),
        // with the target address at the very start of chunk one and no padding.
        if chunks[0].len() != 0x3fff {
            return Err(format!(
                "first client chunk length {}, expected full 16383",
                chunks[0].len()
            ));
        }
        // The target address shares the first chunk with payload, and the
        // cipher fills every chunk to 16383 bytes except possibly the last.
        let sizes: Vec<usize> = chunks.iter().map(Vec::len).collect();
        if sizes.len() != expected_len.div_ceil(0x3fff)
            || sizes[..sizes.len() - 1].iter().any(|&n| n != 0x3fff)
            || sizes[sizes.len() - 1] == 0
            || sizes[sizes.len() - 1] > 0x3fff
        {
            return Err(format!("unexpected client chunk schedule: {sizes:?}"));
        }
        let (reply_wire, reply_sizes) =
            reference_server_wire(cipher, password.as_bytes(), &expected_payload);
        server_io
            .write_all(&reply_wire)
            .await
            .map_err(|e| format!("reference write: {e}"))?;
        server_io
            .flush()
            .await
            .map_err(|e| format!("reference flush: {e}"))?;
        Ok::<(Vec<u8>, Vec<Vec<u8>>, Vec<usize>), String>((client_salt, chunks, reply_sizes))
    });

    let (reply, peer_info) = tokio::time::timeout(IO_TIMEOUT, async {
        client
            .write_all(&payload)
            .await
            .expect("client write_all over dripping underlying transport");
        client.flush().await.expect("client flush");
        let mut reply = vec![0u8; payload.len()];
        let read_result = client.read_exact(&mut reply).await;
        let peer_result = tokio::time::timeout(IO_TIMEOUT, server)
            .await
            .expect("reference peer timed out")
            .expect("reference peer panicked");
        read_result.expect("client read_exact echoed ciphertext");
        (
            reply,
            peer_result.expect("reference peer rejected client wire bytes"),
        )
    })
    .await
    .expect("shadowsocks loopback roundtrip timed out");
    assert_eq!(reply, payload);
    let (_client_salt, client_chunks, reply_sizes) = peer_info;
    assert!(reply_sizes.contains(&1));
    assert!(reply_sizes.contains(&126));
    assert!(reply_sizes.contains(&0x3fff));
    assert_eq!(
        client_chunks.iter().map(|c| c.len()).sum::<usize>(),
        expected_len
    );
    assert!(
        target_header.len() >= 1 + 1 + 1 + 2,
        "target header must be non-empty and match the address kind"
    );
}

#[tokio::test]
async fn aes_128_gcm_echoes_large_payload_to_ipv4_target_over_dripping_duplex() {
    assert_loopback_echo(
        RefCipher::Aes128Gcm,
        TargetAddr::ip("203.0.113.7".parse().unwrap(), 8080).unwrap(),
    )
    .await;
}

#[tokio::test]
async fn aes_256_gcm_echoes_large_payload_to_domain_target_over_dripping_duplex() {
    assert_loopback_echo(
        RefCipher::Aes256Gcm,
        TargetAddr::domain("upstream.example", 443).unwrap(),
    )
    .await;
}

#[tokio::test]
async fn chacha20_ietf_poly1305_echoes_large_payload_to_ipv6_target_over_dripping_duplex() {
    assert_loopback_echo(
        RefCipher::ChaCha20Poly1305,
        TargetAddr::ip("2001:db8::443".parse().unwrap(), 443).unwrap(),
    )
    .await;
}

/// Read the first encrypted client frame from a fresh stream and return raw wire bytes.
async fn first_client_wire(cipher_name: &str) -> Vec<u8> {
    let (client_io, mut server_io) = tokio::io::duplex(8192);
    let config = ShadowsocksConfig::new(cipher_name, PASSWORD).unwrap();
    let target = TargetAddr::domain("salt-check.example", 443).unwrap();
    let mut client = ShadowsocksStream::new(client_io, config, target);
    client
        .write_all(b"same plaintext every time")
        .await
        .unwrap();
    client.flush().await.unwrap();
    let key_len = if cipher_name == "aes-128-gcm" { 16 } else { 32 };
    let mut salt = vec![0u8; key_len];
    server_io.read_exact(&mut salt).await.unwrap();
    salt
}

#[tokio::test]
async fn client_salts_are_fresh_random_and_never_repeat_between_streams() {
    for cipher in ALL_CIPHERS {
        let first = first_client_wire(cipher.name()).await;
        let second = first_client_wire(cipher.name()).await;
        assert_eq!(first.len(), cipher.key_len());
        assert_eq!(second.len(), cipher.key_len());
        assert_ne!(
            first,
            second,
            "two streams reused the same salt for {}",
            cipher.name()
        );
        assert!(first.iter().any(|&b| b != 1), "client salt looks constant");
        assert!(second.iter().any(|&b| b != first[0]));
    }
}

#[tokio::test]
async fn unsupported_ciphers_and_empty_passwords_are_rejected_without_plaintext_fallback() {
    for name in [
        "none",
        "plain",
        "table",
        "rc4-md5",
        "aes-256-cfb",
        "chacha20",
        "chacha20-poly1305",
        "AES-128-GCM",
        " aes-128-gcm",
        "aes-128-gcm ",
        "aead_aes_128_gcm",
        "",
    ] {
        let err = ShadowsocksConfig::new(name, "secret-password-value").unwrap_err();
        assert_eq!(
            err.code(),
            "TRANSPORT_SS_UNSUPPORTED_CIPHER",
            "cipher name {name:?}"
        );
        let rendered = format!("{err} {err:?}");
        assert!(
            !rendered.contains("secret-password-value"),
            "error leaked password: {rendered}"
        );
    }
    for cipher in ALL_CIPHERS {
        let err = ShadowsocksConfig::new(cipher.name(), "").unwrap_err();
        assert_eq!(err.code(), "TRANSPORT_SS_INVALID_PASSWORD");
    }
}

/// Feed `wire` from a raw loopback peer, expect a coded read failure, verify the
/// stream stays closed, and return only the prefix authenticated before failure.
/// AEAD chunks are authenticated independently, so a clean earlier chunk may
/// legitimately be delivered before a later tampered chunk is rejected; no byte
/// of a failing chunk is ever emitted.
async fn expect_failed_read(cipher_name: &str, wire: Vec<u8>, expected_code: &str) -> Vec<u8> {
    let (client_io, mut peer_io) = tokio::io::duplex(4096);
    let config = ShadowsocksConfig::new(cipher_name, PASSWORD).unwrap();
    let target = TargetAddr::domain("must-not-be-emitted.example", 443).unwrap();
    let mut client = ShadowsocksStream::new(client_io, config, target);
    peer_io.write_all(&wire).await.unwrap();
    peer_io.shutdown().await.unwrap();
    let mut buf = [0u8; 256];
    let mut authenticated = Vec::new();
    let err = tokio::time::timeout(IO_TIMEOUT, async {
        loop {
            match client.read(&mut buf).await {
                Ok(0) => panic!("expected failure {expected_code}, but peer reached clean EOF"),
                Ok(n) => authenticated.extend_from_slice(&buf[..n]),
                Err(err) => break err,
            }
        }
    })
    .await
    .expect("malicious peer read timed out");
    assert_eq!(TransportError::code_of_io(&err), Some(expected_code));
    assert_eq!(
        err.to_string(),
        expected_code,
        "io::Error Display should remain the stable code"
    );
    assert_eq!(
        err.get_ref().map(ToString::to_string).as_deref(),
        Some(expected_code)
    );

    let second = tokio::time::timeout(IO_TIMEOUT, client.read(&mut buf))
        .await
        .expect("sticky read timeout")
        .unwrap_err();
    assert_eq!(
        TransportError::code_of_io(&second),
        Some("TRANSPORT_SS_CLOSED")
    );
    let write_err = client.write_all(b"cannot resume").await.unwrap_err();
    assert_eq!(
        TransportError::code_of_io(&write_err),
        Some("TRANSPORT_SS_CLOSED")
    );
    authenticated
}

#[tokio::test]
async fn tampered_server_chunks_fail_authentication_and_close_stream_fail_closed() {
    const PLAINTEXT: &[u8] = b"confidential server payload";
    for cipher in ALL_CIPHERS {
        let (clean, sizes) = reference_server_wire(cipher, PASSWORD.as_bytes(), PLAINTEXT);
        assert_eq!(
            sizes,
            vec![1, 26],
            "reference schedule starts with a one-byte chunk"
        );
        let key_len = cipher.key_len();
        let first_length_start = key_len;
        let first_payload_start = key_len + 18;
        let first_payload_tag_end = first_payload_start + sizes[0] + 16;
        // Alter the encrypted length block (last tag byte of the 18-byte block).
        let mut bad_length = clean.clone();
        bad_length[first_length_start + 17] ^= 0x01;
        let emitted =
            expect_failed_read(cipher.name(), bad_length, "TRANSPORT_SS_AUTH_FAILED").await;
        assert!(
            emitted.is_empty(),
            "tampered length block emitted plaintext"
        );
        // Alter the first payload chunk ciphertext after a valid length block.
        let mut bad_body = clean.clone();
        bad_body[first_payload_start] ^= 0x80;
        let emitted = expect_failed_read(cipher.name(), bad_body, "TRANSPORT_SS_AUTH_FAILED").await;
        assert!(emitted.is_empty(), "tampered ciphertext emitted plaintext");
        // Alter only the authentication tag of the first payload chunk.
        let mut bad_first_tag = clean.clone();
        bad_first_tag[first_payload_tag_end - 1] ^= 0x40;
        let emitted =
            expect_failed_read(cipher.name(), bad_first_tag, "TRANSPORT_SS_AUTH_FAILED").await;
        assert!(
            emitted.is_empty(),
            "tampered authentication tag emitted plaintext"
        );
        // Alter the final chunk tag: only already-authenticated earlier chunks
        // may be returned, and the stream must still fail rather than reach EOF.
        let mut bad_last_tag = clean;
        let last = bad_last_tag.len() - 1;
        bad_last_tag[last] ^= 0x40;
        let emitted =
            expect_failed_read(cipher.name(), bad_last_tag, "TRANSPORT_SS_AUTH_FAILED").await;
        assert_eq!(
            emitted,
            &PLAINTEXT[..sizes[0]],
            "only the independently authenticated first chunk may be delivered for {}",
            cipher.name()
        );
    }
}

#[tokio::test]
async fn truncated_server_salt_length_or_payload_reports_truncated_and_closes() {
    let (full, _) = reference_server_wire(
        RefCipher::Aes128Gcm,
        PASSWORD.as_bytes(),
        b"payload that should never leak",
    );
    let key_len = 16usize;
    for cut in [
        1usize,
        key_len - 1,
        key_len,
        key_len + 1,
        key_len + 17,
        key_len + 18,
        key_len + 18 + 5,
        full.len() - 1,
    ] {
        assert!(cut < full.len());
        expect_failed_read(
            "aes-128-gcm",
            full[..cut].to_vec(),
            "TRANSPORT_SS_TRUNCATED",
        )
        .await;
    }
}

#[tokio::test]
async fn decrypted_length_zero_or_above_16383_is_rejected_as_invalid_length() {
    let cipher = RefCipher::ChaCha20Poly1305;
    let key_len = cipher.key_len();
    let salt = vec![0x77u8; key_len];
    let master = ref_master(PASSWORD.as_bytes(), key_len);
    for bad in [0u16, 0x4000, 0xffff] {
        let mut wire = salt.clone();
        let mut aead = RefAead::new(cipher, &master, &salt);
        wire.extend_from_slice(&aead.seal(&bad.to_be_bytes()));
        // An attacker cannot obtain this valid length block from the client;
        // receiving a correctly authenticated forbidden length must still fail closed.
        expect_failed_read(cipher.name(), wire, "TRANSPORT_SS_INVALID_LENGTH").await;
    }
}

#[tokio::test]
async fn shadowsocks_connector_roundtrips_over_real_tcp_with_reference_peer() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let cipher = RefCipher::Aes256Gcm;
    let password = PASSWORD.to_string();
    let target = TargetAddr::domain("connector.example", 8443).unwrap();
    let payload: Vec<u8> = (0..50_000u32).map(|i| ((i * 19 + 3) % 253) as u8).collect();
    let mut header = Vec::new();
    target.encode_socks(&mut header);
    let mut expected = header;
    expected.extend_from_slice(&payload);
    let expected_len = expected.len();
    let payload_for_server = payload.clone();
    let server = tokio::spawn(async move {
        let (mut tcp, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept: {e}"))?;
        let (_salt, chunks) =
            reference_read_client_message(&mut tcp, cipher, password.as_bytes(), expected_len)
                .await?;
        let joined: Vec<u8> = chunks.concat();
        if joined != expected {
            return Err("TCP peer saw wrong decrypted request".to_string());
        }
        let (wire, _) = reference_server_wire(cipher, password.as_bytes(), &payload_for_server);
        tcp.write_all(&wire)
            .await
            .map_err(|e| format!("write reply: {e}"))?;
        tcp.flush().await.map_err(|e| format!("flush reply: {e}"))?;
        Ok::<(), String>(())
    });
    let connector = ShadowsocksConnector::new(
        "127.0.0.1",
        port,
        ShadowsocksConfig::new(cipher.name(), PASSWORD).unwrap(),
    )
    .unwrap();
    assert_eq!(connector.host(), "127.0.0.1");
    assert_eq!(connector.port(), port);
    let mut stream = tokio::time::timeout(IO_TIMEOUT, connector.connect(&target))
        .await
        .expect("connect timed out")
        .expect("TCP connect + stream construction");
    let got = tokio::time::timeout(IO_TIMEOUT, async {
        stream
            .write_all(&payload)
            .await
            .expect("write encrypted payload over TCP");
        stream.flush().await.expect("flush encrypted payload");
        let mut got = vec![0u8; payload.len()];
        stream
            .read_exact(&mut got)
            .await
            .expect("read encrypted echo over TCP");
        got
    })
    .await
    .expect("TCP echo timeout");
    assert_eq!(got, payload);
    tokio::time::timeout(IO_TIMEOUT, server)
        .await
        .expect("peer timeout")
        .expect("peer panicked")
        .expect("reference TCP peer checks");
}
#[tokio::test]
async fn unified_connector_routes_shadowsocks_three_ciphers_with_initial_payload() {
    for cipher in ALL_CIPHERS {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();
        let target = TargetAddr::domain("unified-ss.example", 443).unwrap();
        let payload: Vec<u8> = (0..4096u32).map(|i| ((i * 29 + 11) % 251) as u8).collect();
        let mut header = Vec::new();
        target.encode_socks(&mut header);
        let mut expected = header;
        expected.extend_from_slice(&payload);
        let expected_len = expected.len();
        let reply_payload = payload.clone();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener
                .accept()
                .await
                .map_err(|e| format!("accept: {e}"))?;
            let (_salt, chunks) =
                reference_read_client_message(&mut tcp, cipher, PASSWORD.as_bytes(), expected_len)
                    .await?;
            if chunks.concat() != expected {
                return Err("unified peer saw wrong first encrypted request".to_string());
            }
            let (wire, _) = reference_server_wire(cipher, PASSWORD.as_bytes(), &reply_payload);
            tcp.write_all(&wire)
                .await
                .map_err(|e| format!("write reply: {e}"))?;
            tcp.flush().await.map_err(|e| format!("flush reply: {e}"))?;
            Ok::<(), String>(())
        });
        let config = TransportConfig::new(
            "127.0.0.1",
            port,
            OutboundProtocol::Shadowsocks {
                config: ShadowsocksConfig::new(cipher.name(), PASSWORD).unwrap(),
                target: target.clone(),
            },
        )
        .unwrap();
        assert!(!config.has_tls());
        assert!(config.tls_client().is_none());
        assert!(config.websocket_config().is_none());
        assert_eq!(config.protocol().name(), "shadowsocks");
        assert_eq!(config.protocol().target(), &target);
        config.validate().unwrap();
        let mut stream = tokio::time::timeout(IO_TIMEOUT, config.connect_with_payload(&payload))
            .await
            .expect("unified connect timed out")
            .expect("unified Shadowsocks connect");
        let got = tokio::time::timeout(IO_TIMEOUT, async {
            let mut got = vec![0u8; payload.len()];
            stream
                .read_exact(&mut got)
                .await
                .expect("read reply through unified stream");
            got
        })
        .await
        .expect("unified echo timeout");
        assert_eq!(got, payload, "cipher {}", cipher.name());
        tokio::time::timeout(IO_TIMEOUT, server)
            .await
            .expect("peer timeout")
            .expect("peer panicked")
            .expect("reference peer checks");
    }
}
