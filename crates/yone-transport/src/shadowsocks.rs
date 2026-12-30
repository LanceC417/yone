//! Shadowsocks SIP004 AEAD client stream.
//!
//! Supported ciphers: `aes-128-gcm`, `aes-256-gcm` and
//! `chacha20-ietf-poly1305`. Every TCP connection uses a random salt per
//! direction, an HKDF-SHA1 subkey with info `ss-subkey`, and independently
//! incrementing 96-bit little-endian nonces. Plaintext is split into
//! length-prefixed chunks: encrypted 2-byte big-endian length (at most
//! `0x3FFF`) followed by the encrypted payload. Both parts carry a 16-byte
//! AEAD tag. No legacy stream ciphers or plaintext fallback exist.
//!
//! SIP004 does not provide replay rejection for server-to-client response
//! salts. This client uses fresh random salts per direction and rejects a
//! repeated nonce within one connection, but it does not keep a cross-connection
//! salt cache or claim anti-replay against a captured response stream.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::str::FromStr;
use std::task::{Context, Poll};

use hkdf::Hkdf;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::address::TargetAddr;
use crate::error::{Result, ShadowsocksError, TransportError};
use crate::stream::{box_stream, BoxStream};

/// Maximum plaintext payload per SIP004 chunk (`0x3FFF`).
pub const SHADOWSOCKS_MAX_CHUNK_SIZE: usize = 0x3FFF;
/// AEAD tag length in bytes (all supported ciphers).
pub const SHADOWSOCKS_TAG_LEN: usize = 16;
const HKDF_INFO: &[u8] = b"ss-subkey";
const LENGTH_BLOCK: usize = 2 + SHADOWSOCKS_TAG_LEN;
const MAX_NONCE: u128 = 1u128 << 96;

/// AEAD ciphers supported by [`ShadowsocksStream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ShadowsocksCipher {
    /// `aes-128-gcm` (16-byte key, 16-byte salt).
    Aes128Gcm,
    /// `aes-256-gcm` (32-byte key, 32-byte salt).
    Aes256Gcm,
    /// `chacha20-ietf-poly1305` (32-byte key, 32-byte salt).
    ChaCha20IetfPoly1305,
}

impl ShadowsocksCipher {
    /// Parse a standard Shadowsocks cipher name. Unknown names (including
    /// legacy stream ciphers and `none`) return
    /// [`ShadowsocksError::UnsupportedCipher`]; there is no fallback.
    pub fn from_name(name: &str) -> Result<Self> {
        match name {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" => Ok(Self::ChaCha20IetfPoly1305),
            _ => Err(ShadowsocksError::UnsupportedCipher.into()),
        }
    }

    /// Standard Shadowsocks name of this cipher.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20IetfPoly1305 => "chacha20-ietf-poly1305",
        }
    }

    /// Master/session key length in bytes (also the salt length).
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20IetfPoly1305 => 32,
        }
    }

    fn ring_algorithm(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128Gcm => &aead::AES_128_GCM,
            Self::Aes256Gcm => &aead::AES_256_GCM,
            Self::ChaCha20IetfPoly1305 => &aead::CHACHA20_POLY1305,
        }
    }
}

impl fmt::Display for ShadowsocksCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for ShadowsocksCipher {
    type Err = TransportError;

    fn from_str(value: &str) -> Result<Self> {
        Self::from_name(value)
    }
}

/// OpenSSL `EVP_BytesToKey` with MD5, no salt, one iteration:
/// `D_i = MD5(D_{i-1} || password)`, `D_0 = empty`; output is the
/// concatenation of `D_i` truncated to `key_len`.
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Zeroizing<Vec<u8>> {
    let mut key = Zeroizing::new(Vec::with_capacity(key_len));
    let mut block: Vec<u8> = Vec::new();
    while key.len() < key_len {
        let mut input = Zeroizing::new(Vec::with_capacity(block.len() + password.len()));
        input.extend_from_slice(&block);
        input.extend_from_slice(password);
        let digest = md5::compute(&input[..]);
        block = digest.0.to_vec();
        key.extend_from_slice(&block);
    }
    key.truncate(key_len);
    key
}

/// Derive a per-direction session key: HKDF-SHA1(salt, master key, info
/// `ss-subkey`).
pub fn derive_session_key(
    cipher: ShadowsocksCipher,
    master_key: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if master_key.len() != cipher.key_len() || salt.len() != cipher.key_len() {
        return Err(ShadowsocksError::CryptoFailure.into());
    }
    let hkdf = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut subkey = Zeroizing::new(vec![0u8; cipher.key_len()]);
    hkdf.expand(HKDF_INFO, &mut subkey)
        .map_err(|_| ShadowsocksError::CryptoFailure)?;
    Ok(subkey)
}

/// Validated Shadowsocks client configuration (cipher and non-empty password).
///
/// The derived master key is kept in zeroizing memory and never included in
/// `Debug` output or errors.
#[derive(Clone)]
pub struct ShadowsocksConfig {
    cipher: ShadowsocksCipher,
    master_key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for ShadowsocksConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowsocksConfig")
            .field("cipher", &self.cipher)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl ShadowsocksConfig {
    /// Build a configuration from a standard cipher name and password.
    /// Unsupported ciphers return [`ShadowsocksError::UnsupportedCipher`], an
    /// empty password returns [`ShadowsocksError::InvalidPassword`].
    pub fn new(cipher_name: &str, password: impl AsRef<str>) -> Result<Self> {
        let cipher = ShadowsocksCipher::from_name(cipher_name)?;
        Self::with_cipher(cipher, password)
    }

    /// Build a configuration from a typed cipher and password.
    pub fn with_cipher(cipher: ShadowsocksCipher, password: impl AsRef<str>) -> Result<Self> {
        let password = password.as_ref();
        if password.is_empty() {
            return Err(ShadowsocksError::InvalidPassword.into());
        }
        let master_key = evp_bytes_to_key(password.as_bytes(), cipher.key_len());
        Ok(Self { cipher, master_key })
    }

    /// Supported cipher.
    pub fn cipher(&self) -> ShadowsocksCipher {
        self.cipher
    }
}

/// AEAD state for one direction of one connection.
struct AeadState {
    key: LessSafeKey,
    nonce: u128,
}

impl AeadState {
    fn new(cipher: ShadowsocksCipher, subkey: &[u8]) -> Result<Self> {
        let unbound = UnboundKey::new(cipher.ring_algorithm(), subkey)
            .map_err(|_| ShadowsocksError::CryptoFailure)?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            nonce: 0,
        })
    }

    fn next_nonce(&self) -> Result<Nonce> {
        if self.nonce >= MAX_NONCE {
            return Err(ShadowsocksError::NonceExhausted.into());
        }
        let raw = self.nonce.to_le_bytes();
        let mut bytes = [0u8; 12];
        bytes.copy_from_slice(&raw[..12]);
        Ok(Nonce::assume_unique_for_key(bytes))
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.next_nonce()?;
        let mut output = Vec::with_capacity(plaintext.len() + SHADOWSOCKS_TAG_LEN);
        output.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut output)
            .map_err(|_| ShadowsocksError::CryptoFailure)?;
        self.nonce += 1;
        Ok(output)
    }

    fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.next_nonce()?;
        let mut output = Vec::with_capacity(ciphertext.len());
        output.extend_from_slice(ciphertext);
        let plain = self
            .key
            .open_in_place(nonce, Aad::empty(), &mut output)
            .map_err(|_| ShadowsocksError::AuthFailed)?;
        let plain_len = plain.len();
        output.truncate(plain_len);
        self.nonce += 1;
        Ok(output)
    }
}

/// Create the initial SIP004 plaintext: target SOCKS address directly followed
/// by the first application payload, with no padding.
fn first_chunk_plaintext(target: &TargetAddr, payload: &[u8]) -> Vec<u8> {
    let mut plain = Vec::with_capacity(1 + 1 + 255 + 2 + payload.len());
    target.encode_socks(&mut plain);
    plain.extend_from_slice(payload);
    plain
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadPhase {
    NeedSalt,
    NeedLength,
    NeedPayload(usize),
    Closed,
}

/// Bidirectional Shadowsocks SIP004 AEAD byte stream over `S`.
///
/// `AsyncWrite` frames and encrypts application bytes (the very first write
/// prepends the target address in the same chunk). `AsyncRead` authenticates
/// and decrypts server chunks, returning their raw payload bytes. Authentication
/// failures, invalid lengths and truncated chunks are sticky errors; the stream
/// never emits unauthenticated plaintext.
pub struct ShadowsocksStream<S> {
    inner: S,
    config: ShadowsocksConfig,
    target: TargetAddr,
    target_sent: bool,
    write_cipher: Option<AeadState>,
    out_buf: Vec<u8>,
    out_pos: usize,
    read_phase: ReadPhase,
    read_cipher: Option<AeadState>,
    read_authenticated_chunk: bool,
    wire: Vec<u8>,
    wire_pos: usize,
    stage: Vec<u8>,
    plain: Vec<u8>,
    plain_pos: usize,
    write_closed: bool,
    failed: bool,
}

impl<S> fmt::Debug for ShadowsocksStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowsocksStream")
            .field("cipher", &self.config.cipher)
            .field("target", &self.target)
            .field("read_phase", &self.read_phase)
            .field("write_started", &self.write_cipher.is_some())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> ShadowsocksStream<S> {
    /// Wrap an already-connected transport for `target` using `config`.
    ///
    /// No bytes are sent until the first `poll_write`/`write`; the salt and
    /// first encrypted chunk are emitted together so the target request and
    /// initial payload can travel in one write.
    pub fn new(inner: S, config: ShadowsocksConfig, target: TargetAddr) -> Self {
        Self {
            inner,
            config,
            target,
            target_sent: false,
            write_cipher: None,
            out_buf: Vec::new(),
            out_pos: 0,
            read_phase: ReadPhase::NeedSalt,
            read_cipher: None,
            read_authenticated_chunk: false,
            wire: Vec::new(),
            wire_pos: 0,
            stage: Vec::new(),
            plain: Vec::new(),
            plain_pos: 0,
            write_closed: false,
            failed: false,
        }
    }

    /// Borrow the underlying transport.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Target address carried in the first chunk.
    pub fn target(&self) -> &TargetAddr {
        &self.target
    }

    fn queued_len(&self) -> usize {
        self.out_buf.len() - self.out_pos
    }

    fn fail<T>(&mut self, err: TransportError) -> Poll<io::Result<T>> {
        self.failed = true;
        Poll::Ready(Err(err.into_io()))
    }

    fn poll_drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    self.failed = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowsocks transport write returned zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
                Poll::Ready(Err(err)) => {
                    self.failed = true;
                    return Poll::Ready(Err(err));
                }
            }
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }

    /// Encrypt one plaintext chunk: sealed length block followed by sealed payload.
    fn seal_chunk(cipher: &mut AeadState, plaintext: &[u8]) -> Result<Vec<u8>> {
        debug_assert!(!plaintext.is_empty() && plaintext.len() <= SHADOWSOCKS_MAX_CHUNK_SIZE);
        let length = (plaintext.len() as u16).to_be_bytes();
        let sealed_len = cipher.seal(&length)?;
        let sealed_payload = cipher.seal(plaintext)?;
        let mut out = Vec::with_capacity(sealed_len.len() + sealed_payload.len());
        out.extend_from_slice(&sealed_len);
        out.extend_from_slice(&sealed_payload);
        Ok(out)
    }

    fn poll_fill_stage(&mut self, need: usize, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        while self.stage.len() < need {
            if self.wire_pos < self.wire.len() {
                let take = (need - self.stage.len()).min(self.wire.len() - self.wire_pos);
                self.stage
                    .extend_from_slice(&self.wire[self.wire_pos..self.wire_pos + take]);
                self.wire_pos += take;
                if self.wire_pos == self.wire.len() {
                    self.wire.clear();
                    self.wire_pos = 0;
                }
                continue;
            }
            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(false));
                    }
                    self.wire.clear();
                    self.wire.extend_from_slice(rb.filled());
                    self.wire_pos = 0;
                }
            }
        }
        Poll::Ready(Ok(true))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ShadowsocksStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.failed {
                return Poll::Ready(Err(
                    TransportError::Shadowsocks(ShadowsocksError::Closed).into_io()
                ));
            }
            if this.plain_pos < this.plain.len() {
                let start = this.plain_pos;
                let end = this.plain.len();
                let take = (end - start).min(buf.remaining());
                buf.put_slice(&this.plain[start..start + take]);
                this.plain_pos += take;
                if this.plain_pos == this.plain.len() {
                    this.plain.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match this.read_phase {
                ReadPhase::Closed => return Poll::Ready(Ok(())),
                ReadPhase::NeedSalt => {
                    let key_len = this.config.cipher.key_len();
                    match this.poll_fill_stage(key_len, cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return this.fail(TransportError::Io(err)),
                        Poll::Ready(Ok(false)) => {
                            if this.stage.is_empty() {
                                this.read_phase = ReadPhase::Closed;
                                return Poll::Ready(Ok(()));
                            }
                            return this.fail(ShadowsocksError::Truncated.into());
                        }
                        Poll::Ready(Ok(true)) => {}
                    }
                    let salt = std::mem::take(&mut this.stage);
                    let subkey = match derive_session_key(
                        this.config.cipher,
                        &this.config.master_key,
                        &salt,
                    ) {
                        Ok(key) => key,
                        Err(err) => return this.fail(err),
                    };
                    match AeadState::new(this.config.cipher, &subkey) {
                        Ok(state) => this.read_cipher = Some(state),
                        Err(err) => return this.fail(err),
                    }
                    this.read_phase = ReadPhase::NeedLength;
                }
                ReadPhase::NeedLength => {
                    match this.poll_fill_stage(LENGTH_BLOCK, cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return this.fail(TransportError::Io(err)),
                        Poll::Ready(Ok(false)) => {
                            // EOF between authenticated frames is a normal half-close.
                            // Before the first authenticated reply and on a partial
                            // frame, EOF is a truncated stream.
                            if this.stage.is_empty() && this.read_authenticated_chunk {
                                this.read_phase = ReadPhase::Closed;
                                return Poll::Ready(Ok(()));
                            }
                            return this.fail(ShadowsocksError::Truncated.into());
                        }
                        Poll::Ready(Ok(true)) => {}
                    }
                    let sealed_len = std::mem::take(&mut this.stage);
                    let Some(cipher) = this.read_cipher.as_mut() else {
                        return this.fail(ShadowsocksError::CryptoFailure.into());
                    };
                    let length_plain = match cipher.open(&sealed_len) {
                        Ok(plain) => plain,
                        Err(err) => return this.fail(err),
                    };
                    if length_plain.len() != 2 {
                        return this.fail(ShadowsocksError::InvalidLength.into());
                    }
                    let payload_len =
                        u16::from_be_bytes([length_plain[0], length_plain[1]]) as usize;
                    if payload_len == 0 || payload_len > SHADOWSOCKS_MAX_CHUNK_SIZE {
                        return this.fail(ShadowsocksError::InvalidLength.into());
                    }
                    this.read_phase = ReadPhase::NeedPayload(payload_len);
                }
                ReadPhase::NeedPayload(payload_len) => {
                    let sealed_len = payload_len + SHADOWSOCKS_TAG_LEN;
                    match this.poll_fill_stage(sealed_len, cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return this.fail(TransportError::Io(err)),
                        Poll::Ready(Ok(false)) => {
                            return this.fail(ShadowsocksError::Truncated.into());
                        }
                        Poll::Ready(Ok(true)) => {}
                    }
                    let sealed_payload = std::mem::take(&mut this.stage);
                    let Some(cipher) = this.read_cipher.as_mut() else {
                        return this.fail(ShadowsocksError::CryptoFailure.into());
                    };
                    let plain = match cipher.open(&sealed_payload) {
                        Ok(plain) => plain,
                        Err(err) => return this.fail(err),
                    };
                    if plain.len() != payload_len {
                        return this.fail(ShadowsocksError::AuthFailed.into());
                    }
                    this.plain = plain;
                    this.plain_pos = 0;
                    this.read_authenticated_chunk = true;
                    this.read_phase = ReadPhase::NeedLength;
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ShadowsocksStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.failed || this.write_closed {
            return Poll::Ready(Err(
                TransportError::Shadowsocks(ShadowsocksError::Closed).into_io()
            ));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.queued_len() > 0 {
            match this.poll_drain_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => {
                    this.failed = true;
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(())) => {}
            }
        }

        let cipher = this.config.cipher;
        let key_len = cipher.key_len();
        let mut output = Vec::new();
        if this.write_cipher.is_none() {
            let mut salt = Zeroizing::new(vec![0u8; key_len]);
            let rng = SystemRandom::new();
            if rng.fill(&mut salt[..]).is_err() {
                return this.fail(ShadowsocksError::RngFailed.into());
            }
            let subkey = match derive_session_key(cipher, &this.config.master_key, &salt) {
                Ok(key) => key,
                Err(err) => return this.fail(err),
            };
            let state = match AeadState::new(cipher, &subkey) {
                Ok(state) => state,
                Err(err) => return this.fail(err),
            };
            this.write_cipher = Some(state);
            output.extend_from_slice(&salt);
        }

        // The first chunk starts with the target address; shrink the payload
        // so target plus payload still fits one length-delimited chunk.
        let target_header_len = if this.target_sent {
            0
        } else {
            let mut header = Vec::new();
            this.target.encode_socks(&mut header);
            header.len()
        };
        let max_payload = SHADOWSOCKS_MAX_CHUNK_SIZE - target_header_len;
        let n = buf.len().min(max_payload);
        let plaintext = if this.target_sent {
            buf[..n].to_vec()
        } else {
            first_chunk_plaintext(&this.target, &buf[..n])
        };
        let sealed = {
            let state = this
                .write_cipher
                .as_mut()
                .expect("write cipher initialized");
            match Self::seal_chunk(state, &plaintext) {
                Ok(sealed) => sealed,
                Err(err) => return this.fail(err),
            }
        };
        output.extend_from_slice(&sealed);
        if !this.target_sent {
            this.target_sent = true;
        }
        this.out_buf = output;
        this.out_pos = 0;
        // The frame is fully buffered; drive the underlying write once. If it
        // returns Pending the ciphertext stays queued until flush/next write.
        match this.poll_drain_out(cx) {
            Poll::Pending => {}
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => {
                this.failed = true;
                return Poll::Ready(Err(err));
            }
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.failed {
            return Poll::Ready(Err(
                TransportError::Shadowsocks(ShadowsocksError::Closed).into_io()
            ));
        }
        match this.poll_drain_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => {
                this.failed = true;
                return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.failed {
            return Poll::Ready(Err(
                TransportError::Shadowsocks(ShadowsocksError::Closed).into_io()
            ));
        }
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        match this.poll_drain_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => {
                this.failed = true;
                return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                this.write_closed = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }
}

/// Convenience TCP connector using Shadowsocks (no TLS layer; SIP004 is
/// already an encrypted AEAD protocol).
#[derive(Clone, Debug)]
pub struct ShadowsocksConnector {
    server_host: String,
    server_port: u16,
    config: ShadowsocksConfig,
}

impl ShadowsocksConnector {
    /// Create a connector to the Shadowsocks server at `server_host:server_port`.
    pub fn new(
        server_host: impl AsRef<str>,
        server_port: u16,
        config: ShadowsocksConfig,
    ) -> Result<Self> {
        let server = TargetAddr::from_host(server_host.as_ref(), server_port)
            .map_err(|_| crate::error::ConfigError::InvalidHost)?;
        Ok(Self {
            server_host: server.host().to_owned(),
            server_port,
            config,
        })
    }

    /// Server address host.
    pub fn host(&self) -> &str {
        &self.server_host
    }

    /// Server port.
    pub fn port(&self) -> u16 {
        self.server_port
    }

    /// Connect to the server and wrap it in a [`ShadowsocksStream`] for `target`.
    pub async fn connect(&self, target: &TargetAddr) -> Result<BoxStream> {
        let tcp = TcpStream::connect((self.server_host.as_str(), self.server_port)).await?;
        let stream = ShadowsocksStream::new(tcp, self.config.clone(), target.clone());
        Ok(box_stream(stream))
    }

    /// Explicit-policy Shadowsocks connect: Ordinary keeps the OS dial path;
    /// Controlled dials only under the pinned epoch.
    #[cfg(feature = "controlled-egress")]
    pub async fn connect_with_policy(
        &self,
        target: &TargetAddr,
        policy: &crate::egress::EgressPolicy,
    ) -> Result<BoxStream> {
        self.connect_with_policy_purpose(target, policy, None).await
    }

    /// Explicit-policy Shadowsocks connect with optional purpose override.
    #[cfg(feature = "controlled-egress")]
    pub async fn connect_with_policy_purpose(
        &self,
        target: &TargetAddr,
        policy: &crate::egress::EgressPolicy,
        purpose: Option<crate::controlled_egress::EgressPurpose>,
    ) -> Result<BoxStream> {
        match policy {
            crate::egress::EgressPolicy::Ordinary => self.connect(target).await,
            crate::egress::EgressPolicy::Controlled(context) => {
                let purpose = purpose.unwrap_or(crate::controlled_egress::EgressPurpose::NamedTcp);
                let tcp = crate::controlled_egress::connect_tcp_host_with_context(
                    context,
                    &self.server_host,
                    self.server_port,
                    purpose,
                )
                .await?;
                let stream = ShadowsocksStream::new(tcp, self.config.clone(), target.clone());
                Ok(box_stream(stream))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evp_master_key_first_block_is_md5_of_password() {
        // MD5("password") = 5f4dcc3b5aa765d61d8327deb882cf99
        let key = evp_bytes_to_key(b"password", 16);
        assert_eq!(key.len(), 16);
        assert_eq!(
            key[..],
            [
                0x5f, 0x4d, 0xcc, 0x3b, 0x5a, 0xa7, 0x65, 0xd6, 0x1d, 0x83, 0x27, 0xde, 0xb8, 0x82,
                0xcf, 0x99
            ]
        );
        let key32 = evp_bytes_to_key(b"password", 32);
        assert_eq!(key32.len(), 32);
        assert_eq!(&key32[..16], &key[..]);
        assert_ne!(&key32[16..], &key[..]);
        let expected = md5::compute([&key[..], b"password".as_slice()].concat());
        assert_eq!(&key32[16..], &expected.0[..]);
    }

    #[test]
    fn cipher_selection_is_strict() {
        assert_eq!(
            ShadowsocksCipher::from_name("aes-128-gcm")
                .unwrap()
                .key_len(),
            16
        );
        assert_eq!(
            ShadowsocksCipher::from_name("aes-256-gcm")
                .unwrap()
                .key_len(),
            32
        );
        assert_eq!(
            ShadowsocksCipher::from_name("chacha20-ietf-poly1305")
                .unwrap()
                .key_len(),
            32
        );
        for bad in [
            "",
            "none",
            "plain",
            "aes-256-cfb",
            "rc4-md5",
            "AES-128-GCM",
            "chacha20-poly1305",
            "aes256gcm",
        ] {
            let err = ShadowsocksCipher::from_name(bad).unwrap_err();
            assert_eq!(err.code(), "TRANSPORT_SS_UNSUPPORTED_CIPHER", "{bad}");
        }
        assert_eq!(
            ShadowsocksConfig::new("aes-128-gcm", "")
                .unwrap_err()
                .code(),
            "TRANSPORT_SS_INVALID_PASSWORD"
        );
    }

    #[test]
    fn session_key_derivation_is_per_salt_and_length_checked() {
        let master = [7u8; 32];
        let a = derive_session_key(ShadowsocksCipher::Aes256Gcm, &master, &[1u8; 32]).unwrap();
        let b = derive_session_key(ShadowsocksCipher::Aes256Gcm, &master, &[2u8; 32]).unwrap();
        let a2 = derive_session_key(ShadowsocksCipher::Aes256Gcm, &master, &[1u8; 32]).unwrap();
        assert_eq!(a.len(), 32);
        assert_eq!(a, a2);
        assert_ne!(a, b);
        // Direct HKDF-SHA1 reference computed with the hkdf crate from RFC 5869 inputs.
        let ikm = [0x0bu8; 32];
        let salt = [0x11u8; 32];
        let hk = Hkdf::<Sha1>::new(Some(&salt), &ikm);
        let mut expected = [0u8; 32];
        hk.expand(b"ss-subkey", &mut expected).unwrap();
        assert_eq!(
            derive_session_key(ShadowsocksCipher::Aes256Gcm, &ikm, &salt).unwrap()[..],
            expected
        );
        assert!(derive_session_key(ShadowsocksCipher::Aes128Gcm, &master, &[0u8; 16]).is_err());
        assert!(
            derive_session_key(ShadowsocksCipher::Aes256Gcm, &master[..16], &[0u8; 32]).is_err()
        );
    }

    #[test]
    fn aead_seal_open_roundtrip_and_nonce_increment() {
        let master = [3u8; 32];
        let salt = [9u8; 32];
        let subkey =
            derive_session_key(ShadowsocksCipher::ChaCha20IetfPoly1305, &master, &salt).unwrap();
        let mut sealer = AeadState::new(ShadowsocksCipher::ChaCha20IetfPoly1305, &subkey).unwrap();
        let mut opener = AeadState::new(ShadowsocksCipher::ChaCha20IetfPoly1305, &subkey).unwrap();
        let c1 = sealer.seal(b"hello").unwrap();
        assert_eq!(sealer.nonce, 1);
        assert_eq!(c1.len(), b"hello".len() + SHADOWSOCKS_TAG_LEN);
        assert_eq!(opener.open(&c1).unwrap(), b"hello");
        assert_eq!(opener.nonce, 1);
        let c2 = sealer.seal(b"hello").unwrap();
        assert_ne!(c1, c2, "nonce must change between operations");
        // Tampering fails and produces no plaintext.
        let mut tampered = c2.clone();
        tampered[0] ^= 1;
        assert_eq!(
            opener.open(&tampered).unwrap_err().code(),
            "TRANSPORT_SS_AUTH_FAILED"
        );
        assert_eq!(opener.nonce, 1, "failed open does not advance nonce");
        // Replay of c1 at nonce 1 fails authentication.
        assert_eq!(
            opener.open(&c1).unwrap_err().code(),
            "TRANSPORT_SS_AUTH_FAILED"
        );
    }

    #[test]
    fn nonce_exhaustion_is_reported() {
        let mut state = AeadState::new(ShadowsocksCipher::Aes128Gcm, &[1u8; 16]).unwrap();
        state.nonce = MAX_NONCE - 1;
        assert!(state.seal(b"x").is_ok());
        assert_eq!(state.nonce, MAX_NONCE);
        assert_eq!(
            state.seal(b"x").unwrap_err().code(),
            "TRANSPORT_SS_NONCE_EXHAUSTED"
        );
        assert_eq!(
            state.open(&[0u8; 17]).unwrap_err().code(),
            "TRANSPORT_SS_NONCE_EXHAUSTED"
        );
    }

    #[test]
    fn first_chunk_contains_target_without_padding() {
        let target = TargetAddr::domain("example.com", 443).unwrap();
        let plain = first_chunk_plaintext(&target, b"GET / HTTP/1.0\r\n\r\n");
        let mut addr = Vec::new();
        target.encode_socks(&mut addr);
        assert_eq!(&plain[..addr.len()], &addr[..]);
        assert_eq!(&plain[addr.len()..], b"GET / HTTP/1.0\r\n\r\n");
        assert_eq!(plain.len(), addr.len() + 18);
    }
}
