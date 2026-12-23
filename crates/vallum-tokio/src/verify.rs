// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Peer identity resolution and admission — the trust seam for vallum streams.
//!
//! Vallum's handshake cryptographically binds the expected peer identity: a
//! responder that does not hold the secret matching the pinned `PeerIdentity`
//! cannot complete the handshake, and an initiator the responder does not know
//! cannot be decapsulated at all. Verification is therefore inherent — what
//! remains is the *policy* question of which identities are expected and
//! admitted. That policy is the seam this module defines.
//!
//! v1 ships [`PinVerifier`] — static pinning, the `known_hosts` model for
//! services. The registry-backed verifier (fleet identity resolution) is
//! deliberately deferred to the A5 control plane; because the seam is a
//! trait, it slots in without touching the transport.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[cfg(feature = "os-rng")]
use tokio::net::{TcpStream, ToSocketAddrs};
use vallum_protocol::sans_io::core::handshake::{
    peer_fingerprint, peer_hint, PEER_FINGERPRINT_SIZE, PEER_HINT_SIZE,
};
use vallum_protocol::{CryptoSuite, PeerIdentity};
#[cfg(feature = "os-rng")]
use vallum_protocol::{HandshakeConfig, StaticIdentity};

#[cfg(feature = "os-rng")]
use crate::{StreamError, VallumStream};

/// Everything needed to expect or admit one peer: its identity and the suite
/// the pin was made under.
///
/// The suite is part of the pin — not a global deployment setting — because
/// the peer hint is computed over `suite_id ‖ public key`: a pin is only
/// meaningful for the suite it was computed under, and mixed-suite fleets are
/// a legitimate migration state.
#[derive(Clone)]
pub struct PeerPin {
    suite: Arc<dyn CryptoSuite>,
    peer: PeerIdentity,
}

impl PeerPin {
    /// Builds a pin from its parts.
    #[must_use]
    pub fn new(suite: impl Into<Arc<dyn CryptoSuite>>, peer: PeerIdentity) -> Self {
        Self {
            suite: suite.into(),
            peer,
        }
    }

    /// The suite this pin was made under.
    #[must_use]
    pub fn suite(&self) -> &Arc<dyn CryptoSuite> {
        &self.suite
    }

    /// The pinned peer identity.
    #[must_use]
    pub fn peer(&self) -> &PeerIdentity {
        &self.peer
    }

    /// The peer hint an initiator presenting this identity produces — the
    /// accept-side lookup key.
    #[must_use]
    pub fn hint(&self) -> [u8; PEER_HINT_SIZE] {
        peer_hint(self.suite.as_ref(), self.peer.kem())
    }

    /// The full 256-bit pin fingerprint (ADR-0076). Its first 8 bytes equal [`Self::hint`].
    #[must_use]
    pub fn fingerprint(&self) -> [u8; PEER_FINGERPRINT_SIZE] {
        peer_fingerprint(self.suite.as_ref(), self.peer.kem())
    }

    /// Lowercase 64-character hex encoding of [`Self::fingerprint`].
    #[must_use]
    pub fn fingerprint_hex(&self) -> String {
        let mut out = String::with_capacity(PEER_FINGERPRINT_SIZE * 2);
        for b in self.fingerprint() {
            use fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    /// Parses a `vallum1:` public line into a [`PeerPin`].
    ///
    /// # Errors
    ///
    /// Returns [`PinParseError::BadPublicLine`] if `public_line` is malformed,
    /// or [`PinParseError::UnknownSuite`] if this build does not support the
    /// suite encoded in the line.
    #[cfg(feature = "origin-crypto")]
    pub fn from_public_line(public_line: &str) -> Result<Self, PinParseError> {
        use vallum_protocol::Suite;

        let (suite_id, peer) = PeerIdentity::from_public_line(public_line)
            .map_err(|_| PinParseError::BadPublicLine)?;
        let suite = Suite::from_id(suite_id).map_err(|_| PinParseError::UnknownSuite)?;
        Ok(Self::new(suite, peer))
    }

    /// Builds a [`PeerPin`] directly from a confirmed [`vallum_protocol::reach::ReachOutcome`].
    ///
    /// Enforces that the suite encoded in `outcome.peer_public_line` matches
    /// `outcome.suite_id` so a mis-matched pairing payload cannot silently pin
    /// under a different suite.
    ///
    /// # Errors
    ///
    /// Returns [`PinParseError`] if the peer public line is malformed, names an
    /// unsupported suite, or disagrees with `outcome.suite_id`.
    #[cfg(all(feature = "origin-crypto", feature = "reach"))]
    pub fn from_reach_outcome(
        outcome: &vallum_protocol::reach::ReachOutcome,
    ) -> Result<Self, PinParseError> {
        let pin = Self::from_public_line(&outcome.peer_public_line)?;
        let actual = pin.suite.suite_id();
        if actual != outcome.suite_id {
            return Err(PinParseError::SuiteMismatch {
                expected: outcome.suite_id,
                actual,
            });
        }
        Ok(pin)
    }
}

/// Errors converting a single `vallum1:` public line or Reach outcome into a [`PeerPin`].
#[cfg(feature = "origin-crypto")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinParseError {
    /// The public line did not parse.
    BadPublicLine,
    /// The public line named a suite this build does not support.
    UnknownSuite,
    /// The suite encoded in the public line disagreed with the Reach outcome's negotiated suite.
    SuiteMismatch {
        /// Negotiated suite identifier carried on the Reach outcome.
        expected: u16,
        /// Suite identifier decoded from the peer's `vallum1:` public line.
        actual: u16,
    },
}

#[cfg(feature = "origin-crypto")]
impl fmt::Display for PinParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadPublicLine => f.write_str("invalid vallum1 public line"),
            Self::UnknownSuite => f.write_str("unknown or unsupported suite"),
            Self::SuiteMismatch { expected, actual } => write!(
                f,
                "public line suite 0x{actual:04x} disagrees with reach outcome suite 0x{expected:04x}"
            ),
        }
    }
}

#[cfg(feature = "origin-crypto")]
impl std::error::Error for PinParseError {}

impl fmt::Debug for PeerPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerPin")
            .field("suite_id", &self.suite.suite_id())
            .field("peer", &self.peer)
            .finish()
    }
}

/// The trust seam: which peers may we dial, and which peers may dial us.
///
/// Both directions are one trait because a pinning table naturally answers
/// both; registry-backed implementations (A5) may answer them from the same
/// source of truth as well.
///
/// Implementations must be cheap and non-blocking: they are consulted on the
/// connection path. Resolution that requires I/O belongs behind a cache.
pub trait PeerVerifier: Send + Sync + fmt::Debug {
    /// Outbound resolution: the pin expected of the service at `target`,
    /// or `None` to refuse the dial. `target` is an opaque service name —
    /// in static deployments typically the host or role name.
    fn expect(&self, target: &str) -> Option<PeerPin>;

    /// Inbound admission: the pin matching the peer hint decoded from an
    /// `InitHello`, or `None` to refuse the session. Refusal happens before
    /// `RespHello` is sent — the initiator learns nothing beyond rejection.
    fn admit(&self, hint: &[u8; PEER_HINT_SIZE]) -> Option<PeerPin>;
}

/// Static pinning: the v1 verifier.
///
/// Outbound targets are pinned by name; inbound peers are admitted by their
/// peer hint. The two tables are independent on purpose — a client that only
/// dials need not admit anyone, a server that only accepts need not pin
/// targets — but in service-to-service deployments both sides of a peering
/// are typically configured from the same pin file.
///
/// Rotation in v1 is operational, not cryptographic: replace the pin and
/// restart (or rebuild the verifier behind `Arc` swap). That is the honest
/// small-fleet answer; lifecycle machinery is A5's explicitly.
#[derive(Debug, Default)]
pub struct PinVerifier {
    targets: HashMap<String, PeerPin>,
    admitted: HashMap<[u8; PEER_HINT_SIZE], PeerPin>,
}

impl PinVerifier {
    /// An empty verifier: refuses everything until pins are added.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins an outbound target by name.
    pub fn pin_target(&mut self, target: impl Into<String>, pin: PeerPin) {
        self.targets.insert(target.into(), pin);
    }

    /// Admits an inbound peer.
    pub fn admit_peer(&mut self, pin: PeerPin) {
        let hint = pin.hint();
        self.admitted.insert(hint, pin);
    }

    /// Convenience: the same pin in both directions under `name` — the common
    /// service-to-service peering shape.
    pub fn pin_both(&mut self, target: impl Into<String>, pin: PeerPin) {
        self.pin_target(target, pin.clone());
        self.admit_peer(pin);
    }

    /// Pins a peer bidirectionally straight from a confirmed Reach pairing outcome.
    ///
    /// This bridges zero-trust 3-word Reach pairing into [`dial`] and [`accept`]
    /// without manual key files or out-of-band copying.
    ///
    /// # Errors
    ///
    /// Returns [`PinParseError`] if `outcome.peer_public_line` is invalid,
    /// unsupported, or disagrees with `outcome.suite_id`.
    #[cfg(all(feature = "origin-crypto", feature = "reach"))]
    pub fn pin_reach_outcome(
        &mut self,
        target: impl Into<String>,
        outcome: &vallum_protocol::reach::ReachOutcome,
    ) -> Result<(), PinParseError> {
        let pin = PeerPin::from_reach_outcome(outcome)?;
        self.pin_both(target, pin);
        Ok(())
    }
}

impl PeerVerifier for PinVerifier {
    fn expect(&self, target: &str) -> Option<PeerPin> {
        self.targets.get(target).cloned()
    }

    fn admit(&self, hint: &[u8; PEER_HINT_SIZE]) -> Option<PeerPin> {
        self.admitted.get(hint).cloned()
    }
}

/// Parses pins from a pin-file: one `name suite_public_line` pair per line.
///
/// The line format is whitespace-separated: the target name (or `-` for
/// admission-only pins), then a `vallum1:` public line. Blank lines and `#`
/// comments are skipped. This is the v1 configuration surface — deliberately
/// a flat file, because flat files are what config management already ships.
#[cfg(feature = "origin-crypto")]
pub fn parse_pin_file(content: &str) -> Result<PinVerifier, PinFileError> {
    let mut verifier = PinVerifier::new();
    for (index, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let name = parts.next().unwrap_or_default();
        let public_line = parts.next().ok_or(PinFileError::MissingLine(index + 1))?;
        if parts.next().is_some() {
            return Err(PinFileError::ExtraFields(index + 1));
        }
        let pin = PeerPin::from_public_line(public_line).map_err(|err| match err {
            PinParseError::BadPublicLine | PinParseError::SuiteMismatch { .. } => {
                PinFileError::BadPublicLine(index + 1)
            }
            PinParseError::UnknownSuite => PinFileError::UnknownSuite(index + 1),
        })?;
        if name == "-" {
            verifier.admit_peer(pin);
        } else {
            verifier.pin_both(name, pin);
        }
    }
    Ok(verifier)
}

/// Errors parsing a pin file, with 1-based line numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinFileError {
    /// A line had a name but no public line.
    MissingLine(usize),
    /// A line had more than two fields.
    ExtraFields(usize),
    /// The public line did not parse.
    BadPublicLine(usize),
    /// The public line named a suite this build does not support.
    UnknownSuite(usize),
}

impl fmt::Display for PinFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingLine(line) => write!(f, "pin file line {line}: missing public line"),
            Self::ExtraFields(line) => write!(f, "pin file line {line}: unexpected extra fields"),
            Self::BadPublicLine(line) => write!(f, "pin file line {line}: invalid public line"),
            Self::UnknownSuite(line) => write!(f, "pin file line {line}: unknown suite"),
        }
    }
}

impl std::error::Error for PinFileError {}

/// Dials a vallum-secured TCP connection to the service named `target`.
///
/// The verifier resolves `target` to a pin — suite and expected peer identity
/// — and the handshake cryptographically enforces it: a responder not holding
/// the pinned secret cannot complete the session. There is no anonymous or
/// unverified mode; refusing unknown targets is the verifier's whole job.
///
/// # Errors
///
/// Returns [`StreamError::VerifierRefused`] when the verifier has no pin for
/// `target`, [`StreamError::Io`] when the TCP connect fails, and the usual
/// handshake/framing errors otherwise.
#[cfg(feature = "os-rng")]
pub async fn dial(
    addr: impl ToSocketAddrs,
    target: &str,
    local: &StaticIdentity,
    verifier: &dyn PeerVerifier,
) -> Result<VallumStream<TcpStream>, StreamError> {
    let pin = verifier
        .expect(target)
        .ok_or(StreamError::VerifierRefused)?;
    let tcp = TcpStream::connect(addr).await.map_err(StreamError::Io)?;
    let config = HandshakeConfig::new(Arc::clone(pin.suite()), local, pin.peer());
    VallumStream::connect(tcp, config).await
}

/// Accepts one vallum-secured TCP connection, admitting by verifier.
///
/// `suite` is the deployment suite used to decrypt the incoming `InitHello`;
/// an initiator speaking a different suite fails before admission is even
/// consulted. The peer hint is then looked up in the verifier: unknown peers
/// are refused before `RespHello` is sent and learn nothing beyond rejection.
/// Because the hint is computed over `suite_id ‖ public key`, an admitted pin
/// structurally agrees with the suite the initiator actually used — no
/// separate suite negotiation check is needed.
///
/// The accept loop itself is caller-owned: `TcpListener::accept` in a loop,
/// spawn per connection, hand each socket here.
///
/// # Errors
///
/// Returns [`StreamError::VerifierRefused`] for unadmitted peers, and the
/// usual handshake/framing/I/O errors otherwise.
#[cfg(feature = "os-rng")]
pub async fn accept(
    tcp: TcpStream,
    suite: &dyn CryptoSuite,
    local: &StaticIdentity,
    verifier: &dyn PeerVerifier,
) -> Result<VallumStream<TcpStream>, StreamError> {
    let pending = VallumStream::identify(tcp, suite, local).await?;
    let pin = verifier
        .admit(pending.info().peer_hint())
        .ok_or(StreamError::VerifierRefused)?;
    let config = HandshakeConfig::new(Arc::clone(pin.suite()), local, pin.peer());
    pending.accept(config).await
}

/// Concurrency gate for a caller-owned accept loop.
///
/// The library cannot cap connections it does not own — the accept loop is
/// the host's (`TcpListener::accept` in a loop, spawn per connection). This
/// gate makes the cap one line: acquire a permit before spawning the
/// per-connection task, and the permit releases when the task ends. Together
/// with the handshake read deadline ([`vallum_protocol::DEFAULT_HANDSHAKE_READ_TIMEOUT`])
/// it bounds both half-open stalls and total in-flight connection state.
///
/// `try_acquire` refuses immediately at the cap (fail fast under flood);
/// `acquire` waits for a slot.
#[derive(Debug)]
pub struct AcceptGate {
    permits: Arc<Semaphore>,
}

impl AcceptGate {
    /// A gate admitting at most `max_concurrent` in-flight connections.
    #[must_use]
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_concurrent)),
        }
    }

    /// Wait for a connection slot.
    // The semaphore is never closed, so owned acquisition cannot fail.
    #[allow(clippy::expect_used)]
    pub async fn acquire(&self) -> AcceptPermit {
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .expect("accept gate semaphore is never closed");
        AcceptPermit { _permit: permit }
    }

    /// Take a connection slot if one is free, else `None`.
    pub fn try_acquire(&self) -> Option<AcceptPermit> {
        Arc::clone(&self.permits)
            .try_acquire_owned()
            .ok()
            .map(|permit| AcceptPermit { _permit: permit })
    }
}

/// Held for the lifetime of one accepted connection; dropping it frees the slot.
#[derive(Debug)]
pub struct AcceptPermit {
    _permit: OwnedSemaphorePermit,
}
