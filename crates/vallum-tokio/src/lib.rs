// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Async Tokio stream transport over `vallum-protocol`.
//!
//! `vallum-protocol` itself stays runtime-agnostic and synchronous. This crate
//! wraps [`vallum_protocol::Channel`] and [`vallum_protocol::carrier::stream`]
//! length-prefixed framing into [`VallumStream`], giving callers both:
//!
//! - discrete framed encrypted messages (`send_message`, `send_message_padded`, `recv_message`), and
//! - a byte-stream adapter implementing [`tokio::io::AsyncRead`] and [`tokio::io::AsyncWrite`].

#![warn(missing_docs)]

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use vallum_protocol::carrier::stream::{frame, FrameError, FrameReader};
use vallum_protocol::{
    Channel, CryptoSuite, DeterministicAccept, DeterministicInit, Error as ProtocolError,
    HandshakeConfig, InitHelloInfo, Initiator, Responder, StaticIdentity,
    DEFAULT_HANDSHAKE_READ_TIMEOUT,
};

pub mod attest;
#[cfg(feature = "reach")]
pub mod presence;
pub mod verify;

#[cfg(unix)]
pub use attest::{accept_unix_attested, verify_unix_peer, UnixPeerPolicy};
pub use attest::{
    format_token_prelude, format_unix_prelude, read_token_prelude, read_unix_prelude,
    write_token_prelude, write_unix_prelude, AttestError, AttestedPeer, PinFingerprint,
    ProvenanceToken, MAX_PRELUDE_LEN, PRELUDE_PREFIX, PROVENANCE_TOKEN_LEN,
};
#[cfg(feature = "origin-crypto")]
pub use verify::{parse_pin_file, PinFileError, PinParseError};
pub use verify::{AcceptGate, AcceptPermit, PeerPin, PeerVerifier, PinVerifier};

/// Maximum plaintext bytes sealed into a single encrypted frame by [`AsyncWrite`].
///
/// Leaving margin below `vallum_protocol::sans_io::core::MAX_DATA_MESSAGE` ensures
/// the sealed `Data` TLV envelope plus length prefix fits well inside
/// `vallum_protocol::carrier::stream::MAX_FRAME`.
pub const MAX_STREAM_CHUNK: usize = 14 * 1024;

/// Errors returned by [`VallumStream`] and [`PendingAccept`] operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum StreamError {
    /// A protocol, handshake, or AEAD error from `vallum-protocol`.
    Protocol(ProtocolError),
    /// A length-prefixed stream framing error from `vallum-carrier`.
    Frame(FrameError),
    /// An underlying async I/O error.
    Io(io::Error),
    /// The underlying transport reached EOF mid-handshake or mid-frame.
    UnexpectedEof,
    /// The peer verifier refused the session: unknown outbound target or
    /// unadmitted inbound peer hint.
    VerifierRefused,
}

impl StreamError {
    /// Returns a stable, machine-readable error code for structured logs and telemetry.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Protocol(err) => err.code(),
            Self::Frame(err) => match err {
                FrameError::Empty => "frame.empty",
                FrameError::TooLong { .. } => "frame.too_long",
                FrameError::Truncated { .. } => "frame.truncated",
                FrameError::BadUpgrade => "frame.bad_upgrade",
            },
            Self::Io(_) => "stream.io",
            Self::UnexpectedEof => "stream.unexpected_eof",
            Self::VerifierRefused => "stream.verifier_refused",
        }
    }

    fn into_io_error(self) -> io::Error {
        match self {
            Self::Io(err) => err,
            Self::UnexpectedEof => {
                io::Error::new(io::ErrorKind::UnexpectedEof, Self::UnexpectedEof)
            }
            other @ (Self::Protocol(_) | Self::Frame(_) | Self::VerifierRefused) => {
                io::Error::other(other)
            }
        }
    }
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(err) => fmt::Display::fmt(err, f),
            Self::Frame(err) => fmt::Display::fmt(err, f),
            Self::Io(err) => fmt::Display::fmt(err, f),
            Self::UnexpectedEof => f.write_str("unexpected EOF on vallum stream"),
            Self::VerifierRefused => f.write_str("peer verifier refused the session"),
        }
    }
}

impl std::error::Error for StreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(err) => Some(err),
            Self::Frame(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::UnexpectedEof | Self::VerifierRefused => None,
        }
    }
}

impl From<ProtocolError> for StreamError {
    fn from(err: ProtocolError) -> Self {
        Self::Protocol(err)
    }
}

impl From<FrameError> for StreamError {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}

impl From<io::Error> for StreamError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// An inbound connection whose `InitHello` has been identified, awaiting peer lookup.
///
/// Created by [`VallumStream::identify`] so a server can inspect [`Self::info`] to
/// select the matching `PeerIdentity` before sending `RespHello`.
#[derive(Debug)]
pub struct PendingAccept<T> {
    inner: T,
    reader: FrameReader,
    info: InitHelloInfo,
}

impl<T> PendingAccept<T> {
    /// Decoded metadata from the initiator's `InitHello` (`suite_id`, `sender_index`, `peer_hint`).
    #[must_use]
    pub fn info(&self) -> &InitHelloInfo {
        &self.info
    }

    /// Unwraps the underlying transport stream, abandoning the handshake.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> PendingAccept<T> {
    /// Completes the responder handshake using OS randomness (`os-rng` feature).
    ///
    /// # Errors
    ///
    /// Returns [`StreamError`] if handshake validation, OS entropy, framing, or transport I/O fails.
    #[cfg(feature = "os-rng")]
    pub async fn accept(self, config: HandshakeConfig<'_>) -> Result<VallumStream<T>, StreamError> {
        let timeout = config.handshake_read_timeout;
        let (responder, resp_hello) = Responder::accept_identified(config, &self.info)?;
        finish_responder_stream(self.inner, self.reader, responder, &resp_hello, timeout).await
    }

    /// Completes the responder handshake deterministically from explicit caller inputs.
    ///
    /// # Errors
    ///
    /// Returns [`StreamError`] if handshake validation, framing, or transport I/O fails.
    pub async fn accept_deterministic(
        self,
        config: HandshakeConfig<'_>,
        inputs: DeterministicAccept,
    ) -> Result<VallumStream<T>, StreamError> {
        let timeout = config.handshake_read_timeout;
        let (responder, resp_hello) =
            Responder::accept_identified_deterministic(config, &self.info, inputs)?;
        finish_responder_stream(self.inner, self.reader, responder, &resp_hello, timeout).await
    }
}

const STREAM_READ_SCRATCH_SIZE: usize = 16 * 1024;

/// Authenticated, encrypted async stream transport wrapping a `tokio` byte stream `T`.
#[derive(Debug)]
pub struct VallumStream<T> {
    inner: T,
    channel: Channel,
    reader: FrameReader,
    read_scratch: Box<[u8; STREAM_READ_SCRATCH_SIZE]>,
    decrypted_buf: Vec<u8>,
    decrypted_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<T: AsyncRead + AsyncWrite + Unpin> VallumStream<T> {
    fn from_parts(inner: T, channel: Channel, reader: FrameReader) -> Self {
        Self {
            inner,
            channel,
            reader,
            read_scratch: Box::new([0u8; STREAM_READ_SCRATCH_SIZE]),
            decrypted_buf: Vec::new(),
            decrypted_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    /// Runs the 3-message Vallum handshake as initiator over `inner` using OS entropy
    /// (`os-rng` feature).
    ///
    /// # Errors
    ///
    /// Returns [`StreamError`] if entropy, handshake negotiation, framing, or I/O fails.
    #[cfg(feature = "os-rng")]
    pub async fn connect(inner: T, config: HandshakeConfig<'_>) -> Result<Self, StreamError> {
        let timeout = config.handshake_read_timeout;
        let (initiator, init_hello) = Initiator::start(config)?;
        finish_initiator_stream(inner, initiator, &init_hello, timeout).await
    }

    /// Runs the 3-message Vallum handshake as initiator using explicit deterministic inputs.
    ///
    /// # Errors
    ///
    /// Returns [`StreamError`] if handshake negotiation, framing, or I/O fails.
    pub async fn connect_deterministic(
        inner: T,
        config: HandshakeConfig<'_>,
        inputs: DeterministicInit,
    ) -> Result<Self, StreamError> {
        let timeout = config.handshake_read_timeout;
        let (initiator, init_hello) = Initiator::start_deterministic(config, inputs)?;
        finish_initiator_stream(inner, initiator, &init_hello, timeout).await
    }

    /// Reads `InitHello` and decrypts its sealed peer hint without finishing the handshake.
    ///
    /// Multi-peer responders can call this to look up the caller's `PeerIdentity` before
    /// finishing via `PendingAccept::accept` or [`PendingAccept::accept_deterministic`].
    ///
    /// # Errors
    ///
    /// Returns [`StreamError`] if transport I/O, framing, or `InitHello` decryption fails.
    pub async fn identify(
        mut inner: T,
        suite: &dyn CryptoSuite,
        local: &StaticIdentity,
    ) -> Result<PendingAccept<T>, StreamError> {
        let mut reader = FrameReader::new();
        let init_hello = read_required_frame(
            &mut inner,
            &mut reader,
            Some(DEFAULT_HANDSHAKE_READ_TIMEOUT),
        )
        .await?;
        let info = Responder::identify(suite, local, &init_hello)?;
        Ok(PendingAccept {
            inner,
            reader,
            info,
        })
    }

    /// Runs the 3-message Vallum handshake as responder over `inner` using OS entropy
    /// (`os-rng` feature).
    ///
    /// # Errors
    ///
    /// Returns [`StreamError`] if entropy, handshake validation, framing, or I/O fails.
    #[cfg(feature = "os-rng")]
    pub async fn accept(inner: T, config: HandshakeConfig<'_>) -> Result<Self, StreamError> {
        let suite = std::sync::Arc::clone(&config.suite);
        let local = config.local;
        let pending = Self::identify(inner, &*suite, local).await?;
        pending.accept(config).await
    }

    /// Runs the 3-message Vallum handshake as responder using explicit deterministic inputs.
    ///
    /// # Errors
    ///
    /// Returns [`StreamError`] if handshake validation, framing, or I/O fails.
    pub async fn accept_deterministic(
        inner: T,
        config: HandshakeConfig<'_>,
        inputs: DeterministicAccept,
    ) -> Result<Self, StreamError> {
        let suite = std::sync::Arc::clone(&config.suite);
        let local = config.local;
        let pending = Self::identify(inner, &*suite, local).await?;
        pending.accept_deterministic(config, inputs).await
    }

    /// Encrypts and writes one discrete framed message onto the stream.
    ///
    /// Any previously buffered `AsyncWrite` bytes are flushed before writing the frame.
    ///
    /// # Errors
    ///
    /// Returns [`StreamError`] if sealing, framing, or transport I/O fails.
    pub async fn send_message(&mut self, plaintext: &[u8]) -> Result<(), StreamError> {
        self.flush_pending_writes().await?;
        let packet = self.channel.seal(plaintext)?;
        write_framed(&mut self.inner, &packet).await
    }

    /// Encrypts and writes one discrete framed message padded to at least `min_len` wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`StreamError`] if sealing, framing, or transport I/O fails.
    pub async fn send_message_padded(
        &mut self,
        plaintext: &[u8],
        min_len: usize,
    ) -> Result<(), StreamError> {
        self.flush_pending_writes().await?;
        let packet = self.channel.seal_padded(plaintext, min_len)?;
        write_framed(&mut self.inner, &packet).await
    }

    /// Reads and decrypts the next discrete framed message.
    ///
    /// Returns `Ok(None)` only when the peer closes the underlying stream cleanly on a
    /// frame boundary. Partial trailing bytes yield [`StreamError::UnexpectedEof`].
    ///
    /// # Errors
    ///
    /// Returns [`StreamError`] if transport I/O, framing, replay checks, or AEAD verification fails.
    pub async fn recv_message(&mut self) -> Result<Option<Vec<u8>>, StreamError> {
        if self.decrypted_pos < self.decrypted_buf.len() {
            let leftover = self.decrypted_buf[self.decrypted_pos..].to_vec();
            self.decrypted_buf.clear();
            self.decrypted_pos = 0;
            return Ok(Some(leftover));
        }
        let Some(packet) = read_frame(&mut self.inner, &mut self.reader).await? else {
            return Ok(None);
        };
        let plaintext = self.channel.open(&packet)?;
        Ok(Some(plaintext))
    }

    /// Flushes any pending encrypted bytes and shuts down the underlying stream.
    ///
    /// # Errors
    ///
    /// Returns [`StreamError`] if flushing or shutting down the underlying stream fails.
    pub async fn shutdown(&mut self) -> Result<(), StreamError> {
        self.flush_pending_writes().await?;
        self.inner.shutdown().await?;
        Ok(())
    }

    async fn flush_pending_writes(&mut self) -> Result<(), StreamError> {
        if self.write_pos < self.write_buf.len() {
            self.inner
                .write_all(&self.write_buf[self.write_pos..])
                .await?;
            self.write_buf.clear();
            self.write_pos = 0;
            self.inner.flush().await?;
        }
        Ok(())
    }
}

impl<T> VallumStream<T> {
    /// Returns a shared reference to the underlying [`Channel`].
    #[must_use]
    pub fn channel(&self) -> &Channel {
        &self.channel
    }

    /// Returns a mutable reference to the underlying [`Channel`].
    pub fn channel_mut(&mut self) -> &mut Channel {
        &mut self.channel
    }

    /// Returns a shared reference to the underlying async stream.
    #[must_use]
    pub fn get_ref(&self) -> &T {
        &self.inner
    }

    /// Returns a mutable reference to the underlying async stream.
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    /// Consumes the [`VallumStream`] and returns the inner async transport.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> VallumStream<T> {
    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "underlying stream wrote zero bytes",
                )));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for VallumStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        loop {
            if me.decrypted_pos < me.decrypted_buf.len() {
                let remaining = me.decrypted_buf.len() - me.decrypted_pos;
                let to_copy = remaining.min(buf.remaining());
                buf.put_slice(&me.decrypted_buf[me.decrypted_pos..me.decrypted_pos + to_copy]);
                me.decrypted_pos += to_copy;
                if me.decrypted_pos == me.decrypted_buf.len() {
                    me.decrypted_buf.clear();
                    me.decrypted_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match me
                .reader
                .next_frame()
                .map_err(|err| StreamError::from(err).into_io_error())?
            {
                Some(packet) => {
                    let plain = me
                        .channel
                        .open(&packet)
                        .map_err(|err| StreamError::from(err).into_io_error())?;
                    if plain.is_empty() {
                        continue;
                    }
                    me.decrypted_buf = plain;
                    me.decrypted_pos = 0;
                }
                None => {
                    let mut read_buf = ReadBuf::new(&mut *me.read_scratch);
                    ready!(Pin::new(&mut me.inner).poll_read(cx, &mut read_buf))?;
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        if me.reader.pending() == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(StreamError::UnexpectedEof.into_io_error()));
                    }
                    me.reader.push(filled);
                }
            }
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VallumStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_drain_write_buf(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(MAX_STREAM_CHUNK);
        let packet = self
            .channel
            .seal(&buf[..chunk_len])
            .map_err(|err| StreamError::from(err).into_io_error())?;
        self.write_buf = frame(&packet).map_err(|err| StreamError::from(err).into_io_error())?;
        self.write_pos = 0;

        if let Poll::Ready(Err(err)) = self.poll_drain_write_buf(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write_buf(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write_buf(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn finish_initiator_stream<T: AsyncRead + AsyncWrite + Unpin>(
    mut inner: T,
    initiator: Initiator<'_>,
    init_hello: &[u8],
    timeout: Option<Duration>,
) -> Result<VallumStream<T>, StreamError> {
    write_framed(&mut inner, init_hello).await?;
    let mut reader = FrameReader::new();
    let resp_hello = read_required_frame(&mut inner, &mut reader, timeout).await?;
    let (channel, init_conf) = initiator.finish(&resp_hello)?;
    write_framed(&mut inner, &init_conf).await?;
    Ok(VallumStream::from_parts(inner, channel, reader))
}

async fn finish_responder_stream<T: AsyncRead + AsyncWrite + Unpin>(
    mut inner: T,
    mut reader: FrameReader,
    responder: Responder,
    resp_hello: &[u8],
    timeout: Option<Duration>,
) -> Result<VallumStream<T>, StreamError> {
    write_framed(&mut inner, resp_hello).await?;
    let init_conf = read_required_frame(&mut inner, &mut reader, timeout).await?;
    let channel = responder.finish(&init_conf)?;
    Ok(VallumStream::from_parts(inner, channel, reader))
}

async fn write_framed<T: AsyncWrite + Unpin>(
    inner: &mut T,
    packet: &[u8],
) -> Result<(), StreamError> {
    let framed = frame(packet)?;
    inner.write_all(&framed).await?;
    inner.flush().await?;
    Ok(())
}

async fn read_required_frame<T: AsyncRead + AsyncWrite + Unpin>(
    inner: &mut T,
    reader: &mut FrameReader,
    timeout: Option<Duration>,
) -> Result<Vec<u8>, StreamError> {
    // Handshake reads carry a total frame deadline so a peer cannot hold
    // connection state open by dribbling bytes (slowloris): the timeout wraps
    // assembly of the whole frame, so dribbling cannot extend it.
    // Established-stream reads go through read_frame directly and may idle
    // indefinitely.
    let frame = match timeout {
        Some(limit) => tokio::time::timeout(limit, read_frame(inner, reader))
            .await
            .map_err(|_| {
                StreamError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "handshake read timed out",
                ))
            })??,
        None => read_frame(inner, reader).await?,
    };
    frame.ok_or(StreamError::UnexpectedEof)
}

async fn read_frame<T: AsyncRead + AsyncWrite + Unpin>(
    inner: &mut T,
    reader: &mut FrameReader,
) -> Result<Option<Vec<u8>>, StreamError> {
    let mut chunk = vec![0u8; STREAM_READ_SCRATCH_SIZE];
    loop {
        let frame = reader.next_frame()?;
        if let Some(reply) = reader.take_upgrade_reply() {
            inner.write_all(reply).await?;
            inner.flush().await?;
        }
        if let Some(packet) = frame {
            return Ok(Some(packet));
        }
        let n = inner.read(&mut chunk).await?;
        if n == 0 {
            return if reader.pending() == 0 {
                Ok(None)
            } else {
                Err(StreamError::UnexpectedEof)
            };
        }
        reader.push(&chunk[..n]);
    }
}
