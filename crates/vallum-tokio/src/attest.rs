// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Connection-scoped prelude attestation channel (ADR-0076).
//!
//! When a byte-level tunnel bridge accepts an authenticated peer and opens a
//! fresh connection to an application's non-keyless **mesh ingress**, it writes
//! exactly one attestation line before splicing a single client byte:
//!
//! - **Portable TCP form (256-bit provenance token):**
//!   `VALLUM-ATTEST <64-hex-pin-fingerprint> <64-hex-token>\r\n`
//! - **Preferred Linux Unix-socket form (`SO_PEERCRED`):**
//!   `VALLUM-ATTEST <64-hex-pin-fingerprint>\r\n`
//!
//! The ingress reads strictly byte-by-byte up to `\n` (bounded by
//! [`MAX_PRELUDE_LEN`]) so zero bytes of the client's following stream are ever
//! over-read. Because the client's bytes never occupy the prelude position,
//! forged `VALLUM-ATTEST` lines sent by a peer arrive strictly *after* the
//! bridge's prelude as ordinary malformed HTTP data.
//!
//! This module carries **no scope vocabulary, no roles, and no entitlements**
//! (ADR-0076 §4 / ADR-0059). It attests *which pinned machine* opened the
//! connection; authorization belongs solely to the application.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Fixed prefix opening every ADR-0076 prelude line.
pub const PRELUDE_PREFIX: &str = "VALLUM-ATTEST";
/// Length of a raw provenance token in bytes (256 bits).
pub const PROVENANCE_TOKEN_LEN: usize = 32;
/// Maximum allowed wire length of a prelude line, including `\r\n`.
pub const MAX_PRELUDE_LEN: usize = 160;

/// Errors returned when parsing, verifying, or loading ADR-0076 prelude state.
///
/// Neither [`fmt::Display`] nor [`fmt::Debug`] ever embeds provenance token bytes.
#[derive(Debug)]
#[non_exhaustive]
pub enum AttestError {
    /// Underlying async or file I/O failure.
    Io(io::Error),
    /// The stream reached EOF before the prelude `\r\n` terminator arrived.
    UnexpectedEof,
    /// The prelude line exceeded [`MAX_PRELUDE_LEN`] bytes.
    TooLong,
    /// The prelude failed strict shape, prefix, delimiter, or hex validation.
    MalformedPrelude,
    /// The supplied provenance token did not match the expected 256-bit secret.
    BadToken,
    /// Unix `SO_PEERCRED` peer identity did not match [`UnixPeerPolicy`].
    PeerCredMismatch,
}

impl fmt::Display for AttestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => fmt::Display::fmt(err, f),
            Self::UnexpectedEof => f.write_str("unexpected EOF reading VALLUM-ATTEST prelude"),
            Self::TooLong => f.write_str("VALLUM-ATTEST prelude exceeded maximum length"),
            Self::MalformedPrelude => f.write_str("malformed VALLUM-ATTEST prelude"),
            Self::BadToken => f.write_str("VALLUM-ATTEST provenance token mismatch"),
            Self::PeerCredMismatch => f.write_str("unix peer credentials did not match policy"),
        }
    }
}

impl std::error::Error for AttestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for AttestError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Full 256-bit pin fingerprint (ADR-0076). Never the 8-byte peer hint.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PinFingerprint([u8; 32]);

impl PinFingerprint {
    /// Wraps a raw 32-byte pin fingerprint.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw 32-byte fingerprint.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parses an exact 64-character **lowercase** hex string.
    ///
    /// Rejects 8-byte peer hints (16 hex chars), uppercase hex, and whitespace.
    pub fn from_hex(s: &str) -> Result<Self, AttestError> {
        Ok(Self(decode_hex32_lower(s)?))
    }

    /// Encodes as a 64-character lowercase hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex32_lower(&self.0)
    }
}

impl fmt::Debug for PinFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PinFingerprint")
            .field(&self.to_hex())
            .finish()
    }
}

impl fmt::Display for PinFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 256-bit provenance token shared between the tunnel bridge and TCP mesh ingress.
///
/// Scrubbed on drop; [`fmt::Debug`] is permanently redacted so token material
/// cannot leak into logs or error messages.
#[derive(Clone)]
pub struct ProvenanceToken([u8; PROVENANCE_TOKEN_LEN]);

impl ProvenanceToken {
    /// Wraps a raw 32-byte provenance token.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; PROVENANCE_TOKEN_LEN]) -> Self {
        Self(bytes)
    }

    /// Parses an exact 64-character lowercase hex string.
    pub fn from_hex(s: &str) -> Result<Self, AttestError> {
        Ok(Self(decode_hex32_lower(s)?))
    }

    /// Encodes as a 64-character lowercase hex string for wire or file storage.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex32_lower(&self.0)
    }

    /// Constant-time comparison against another token.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (&a, &b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    /// Loads a hex-encoded token from a `0600` file (trims trailing CR/LF only).
    pub fn load_file(path: &Path) -> Result<Self, AttestError> {
        let raw = fs::read_to_string(path)?;
        let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
        Self::from_hex(trimmed)
    }

    /// Writes the hex-encoded token atomically with `0600` permissions on Unix.
    pub fn save_file_0600(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(path)?;
        let mut hex = self.to_hex();
        hex.push('\n');
        let res = file
            .write_all(hex.as_bytes())
            .and_then(|()| file.sync_all());
        scrub_string(&mut hex);
        res
    }
}

impl Drop for ProvenanceToken {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&mut self.0);
    }
}

impl fmt::Debug for ProvenanceToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProvenanceToken([REDACTED])")
    }
}

/// Verified peer identity extracted from an ADR-0076 prelude line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestedPeer {
    /// Full 256-bit fingerprint of the peer whose handshake the bridge terminated.
    pub fingerprint: PinFingerprint,
}

/// Formats the portable TCP token prelude line (`VALLUM-ATTEST <fp> <token>\r\n`).
#[must_use]
pub fn format_token_prelude(fp: &PinFingerprint, token: &ProvenanceToken) -> String {
    format!("{PRELUDE_PREFIX} {} {}\r\n", fp.to_hex(), token.to_hex())
}

/// Formats the Linux Unix-socket prelude line (`VALLUM-ATTEST <fp>\r\n`).
#[must_use]
pub fn format_unix_prelude(fp: &PinFingerprint) -> String {
    format!("{PRELUDE_PREFIX} {}\r\n", fp.to_hex())
}

/// Writes a token-authenticated prelude line and flushes before client bytes flow.
pub async fn write_token_prelude<W: AsyncWrite + Unpin>(
    writer: &mut W,
    fp: &PinFingerprint,
    token: &ProvenanceToken,
) -> Result<(), AttestError> {
    let mut line = format_token_prelude(fp, token);
    let res = writer.write_all(line.as_bytes()).await;
    scrub_string(&mut line);
    res?;
    writer.flush().await?;
    Ok(())
}

/// Writes a Unix-socket prelude line and flushes before client bytes flow.
pub async fn write_unix_prelude<W: AsyncWrite + Unpin>(
    writer: &mut W,
    fp: &PinFingerprint,
) -> Result<(), AttestError> {
    let line = format_unix_prelude(fp);
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads and strictly validates a TCP token prelude line without over-reading.
pub async fn read_token_prelude<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_token: &ProvenanceToken,
) -> Result<AttestedPeer, AttestError> {
    let mut buf = read_crlf_line(reader).await?;
    let res = parse_token_prelude_bytes(&buf, expected_token);
    scrub_bytes(&mut buf);
    res
}

/// Reads and strictly validates a Unix-socket prelude line without over-reading.
pub async fn read_unix_prelude<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<AttestedPeer, AttestError> {
    let buf = read_crlf_line(reader).await?;
    let line = std::str::from_utf8(&buf).map_err(|_| AttestError::MalformedPrelude)?;
    let (prefix, fp_hex) = line.split_once(' ').ok_or(AttestError::MalformedPrelude)?;
    if prefix != PRELUDE_PREFIX {
        return Err(AttestError::MalformedPrelude);
    }
    let fingerprint = PinFingerprint::from_hex(fp_hex)?;
    Ok(AttestedPeer { fingerprint })
}

fn parse_token_prelude_bytes(
    buf: &[u8],
    expected_token: &ProvenanceToken,
) -> Result<AttestedPeer, AttestError> {
    let line = std::str::from_utf8(buf).map_err(|_| AttestError::MalformedPrelude)?;
    let mut parts = line.split(' ');
    let prefix = parts.next().ok_or(AttestError::MalformedPrelude)?;
    let fp_hex = parts.next().ok_or(AttestError::MalformedPrelude)?;
    let tok_hex = parts.next().ok_or(AttestError::MalformedPrelude)?;
    if parts.next().is_some() || prefix != PRELUDE_PREFIX {
        return Err(AttestError::MalformedPrelude);
    }
    let fingerprint = PinFingerprint::from_hex(fp_hex)?;
    let supplied = ProvenanceToken::from_hex(tok_hex)?;
    if !supplied.ct_eq(expected_token) {
        return Err(AttestError::BadToken);
    }
    Ok(AttestedPeer { fingerprint })
}

/// Reads strictly one byte at a time until `\r\n`, returning bytes without `\r\n`.
async fn read_crlf_line<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, AttestError> {
    let mut buf = Vec::with_capacity(MAX_PRELUDE_LEN);
    loop {
        if buf.len() >= MAX_PRELUDE_LEN {
            return Err(AttestError::TooLong);
        }
        let mut byte = [0u8; 1];
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            return Err(AttestError::UnexpectedEof);
        }
        buf.push(byte[0]);
        if byte[0] == b'\n' {
            if buf.len() < 2 || buf[buf.len() - 2] != b'\r' {
                return Err(AttestError::MalformedPrelude);
            }
            buf.truncate(buf.len() - 2);
            return Ok(buf);
        }
    }
}

fn encode_hex32_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex32_lower(s: &str) -> Result<[u8; 32], AttestError> {
    let raw = s.as_bytes();
    if raw.len() != 64 {
        return Err(AttestError::MalformedPrelude);
    }
    let mut out = [0u8; 32];
    for (dst, pair) in out.iter_mut().zip(raw.as_chunks::<2>().0) {
        let hi = hex_nibble_lower(pair[0]).ok_or(AttestError::MalformedPrelude)?;
        let lo = hex_nibble_lower(pair[1]).ok_or(AttestError::MalformedPrelude)?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn scrub_bytes(buf: &mut [u8]) {
    buf.fill(0);
    core::hint::black_box(buf);
}

fn scrub_string(s: &mut String) {
    // Clearing alone keeps bytes on the heap; overwrite first (safe via `as_mut_vec`).
    let _ = s.len();
    let mut bytes = std::mem::take(s).into_bytes();
    scrub_bytes(&mut bytes);
}

/// Kernel peer-credential policy for Unix-domain mesh ingress sockets (`SO_PEERCRED`).
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixPeerPolicy {
    /// Required connecting process UID (typically the bridge user's UID).
    pub expected_uid: u32,
    /// Optional required connecting process GID.
    pub expected_gid: Option<u32>,
    /// Optional expected bridge executable path (verified on Linux via `/proc/<pid>/exe`).
    pub expected_exe: Option<PathBuf>,
}

#[cfg(unix)]
impl UnixPeerPolicy {
    /// Builds a policy requiring the peer process to match `expected_uid`.
    #[must_use]
    pub const fn for_uid(expected_uid: u32) -> Self {
        Self {
            expected_uid,
            expected_gid: None,
            expected_exe: None,
        }
    }
}

/// Verifies Unix-domain peer credentials against `policy`.
#[cfg(unix)]
pub fn verify_unix_peer(
    stream: &tokio::net::UnixStream,
    policy: &UnixPeerPolicy,
) -> Result<tokio::net::unix::UCred, AttestError> {
    let cred = stream.peer_cred()?;
    if cred.uid() != policy.expected_uid {
        return Err(AttestError::PeerCredMismatch);
    }
    if let Some(gid) = policy.expected_gid {
        if cred.gid() != gid {
            return Err(AttestError::PeerCredMismatch);
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(expected_exe) = &policy.expected_exe {
        let pid = cred.pid().ok_or(AttestError::PeerCredMismatch)?;
        let actual =
            fs::read_link(format!("/proc/{pid}/exe")).map_err(|_| AttestError::PeerCredMismatch)?;
        if actual != *expected_exe {
            return Err(AttestError::PeerCredMismatch);
        }
    }
    Ok(cred)
}

/// Verifies `SO_PEERCRED` first, then reads the `VALLUM-ATTEST <64-hex>\r\n` prelude.
#[cfg(unix)]
pub async fn accept_unix_attested(
    stream: &mut tokio::net::UnixStream,
    policy: &UnixPeerPolicy,
) -> Result<(AttestedPeer, tokio::net::unix::UCred), AttestError> {
    let cred = verify_unix_peer(stream, policy)?;
    let peer = read_unix_prelude(stream).await?;
    Ok((peer, cred))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn fp(fill: u8) -> PinFingerprint {
        PinFingerprint::from_bytes([fill; 32])
    }

    fn tok(fill: u8) -> ProvenanceToken {
        ProvenanceToken::from_bytes([fill; 32])
    }

    #[tokio::test]
    async fn token_prelude_roundtrip_preserves_following_bytes_and_forged_line() {
        let (mut bridge, mut ingress) = tokio::io::duplex(512);
        let pin = fp(0xab);
        let token = tok(0xcd);
        let forged_payload = format!(
            "GET / HTTP/1.1\r\nX-Note: VALLUM-ATTEST {}\r\n\r\n",
            fp(0xff).to_hex()
        );

        let writer = tokio::spawn({
            let token = token.clone();
            let payload = forged_payload.clone();
            async move {
                write_token_prelude(&mut bridge, &pin, &token)
                    .await
                    .expect("write prelude");
                bridge
                    .write_all(payload.as_bytes())
                    .await
                    .expect("write payload");
            }
        });

        let attested = read_token_prelude(&mut ingress, &token)
            .await
            .expect("read prelude");
        assert_eq!(attested.fingerprint, pin);

        let mut rest = String::new();
        ingress
            .read_to_string(&mut rest)
            .await
            .expect("read payload");
        assert_eq!(rest, forged_payload);
        writer.await.expect("writer join");
    }

    #[tokio::test]
    async fn wrong_token_fails_without_leaking_material() {
        let (mut bridge, mut ingress) = tokio::io::duplex(256);
        let pin = fp(0x11);
        let real = tok(0x22);
        let wrong = tok(0x33);
        write_token_prelude(&mut bridge, &pin, &wrong)
            .await
            .expect("write");
        let err = read_token_prelude(&mut ingress, &real)
            .await
            .expect_err("must reject wrong token");
        assert!(matches!(err, AttestError::BadToken));
        let rendered = format!("{err} {err:?}");
        assert!(!rendered.contains(&wrong.to_hex()));
        assert!(!rendered.contains(&real.to_hex()));
        assert!(format!("{real:?}").contains("REDACTED"));
    }

    #[tokio::test]
    async fn rejects_hint_uppercase_trailing_missing_cr_and_oversize() {
        let cases = [
            // 8-byte peer hint (16 hex chars)
            format!("VALLUM-ATTEST {} {}\r\n", "aa".repeat(8), tok(1).to_hex()),
            // uppercase hex
            format!(
                "VALLUM-ATTEST {} {}\r\n",
                fp(0xab).to_hex().to_ascii_uppercase(),
                tok(1).to_hex()
            ),
            // trailing garbage field
            format!(
                "VALLUM-ATTEST {} {} extra\r\n",
                fp(1).to_hex(),
                tok(1).to_hex()
            ),
            // missing CR
            format!("VALLUM-ATTEST {} {}\n", fp(1).to_hex(), tok(1).to_hex()),
            // oversize
            format!("VALLUM-ATTEST {}\r\n", "a".repeat(MAX_PRELUDE_LEN + 8)),
        ];
        for raw in cases {
            let mut cur = std::io::Cursor::new(raw.into_bytes());
            assert!(
                read_token_prelude(&mut cur, &tok(1)).await.is_err(),
                "malformed prelude must fail closed"
            );
        }
    }

    #[test]
    fn token_file_roundtrip_is_0600_on_unix() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("vallum-attest-tok-{nanos}.hex"));
        let token = tok(0x5a);
        token.save_file_0600(&path).expect("save");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let loaded = ProvenanceToken::load_file(&path).expect("load");
        assert!(loaded.ct_eq(&token));
        let _ = fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_peercred_and_prelude_e2e() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let sock = std::env::temp_dir().join(format!("vallum-attest-{nanos}.sock"));
        let listener = tokio::net::UnixListener::bind(&sock).expect("bind");
        let pin = fp(0x7e);

        let srv = tokio::spawn({
            let policy_uid = current_uid(&listener);
            async move {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut policy = UnixPeerPolicy::for_uid(policy_uid);
                #[cfg(target_os = "linux")]
                {
                    policy.expected_exe = Some(std::env::current_exe().expect("exe"));
                }
                let (attested, _cred) = accept_unix_attested(&mut stream, &policy)
                    .await
                    .expect("accept attested");
                let mut tail = Vec::new();
                stream.read_to_end(&mut tail).await.expect("read tail");
                (attested, tail)
            }
        });

        let mut client = tokio::net::UnixStream::connect(&sock)
            .await
            .expect("connect");
        write_unix_prelude(&mut client, &pin)
            .await
            .expect("write unix prelude");
        client
            .write_all(b"GET /health HTTP/1.1\r\n\r\n")
            .await
            .expect("write tail");
        drop(client);

        let (attested, tail) = srv.await.expect("srv join");
        assert_eq!(attested.fingerprint, pin);
        assert_eq!(tail, b"GET /health HTTP/1.1\r\n\r\n");

        // Mismatched UID must fail closed.
        let sock2 = std::env::temp_dir().join(format!("vallum-attest-bad-{nanos}.sock"));
        let l2 = tokio::net::UnixListener::bind(&sock2).expect("bind2");
        let c2 = tokio::spawn({
            let sock2 = sock2.clone();
            async move {
                let mut s = tokio::net::UnixStream::connect(&sock2)
                    .await
                    .expect("conn2");
                let _ = write_unix_prelude(&mut s, &pin).await;
            }
        });
        let (mut s2, _) = l2.accept().await.expect("accept2");
        let bad_policy = UnixPeerPolicy::for_uid(u32::MAX - 1);
        let err = accept_unix_attested(&mut s2, &bad_policy)
            .await
            .expect_err("wrong uid must fail");
        assert!(matches!(err, AttestError::PeerCredMismatch));
        let _ = c2.await;

        let _ = fs::remove_file(&sock);
        let _ = fs::remove_file(&sock2);
    }

    #[cfg(unix)]
    fn current_uid(_listener: &tokio::net::UnixListener) -> u32 {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0)
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    }
}
