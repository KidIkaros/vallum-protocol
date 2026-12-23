// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! High-level 3-message handshake and committing AEAD channel (`Initiator` / `Responder` / `Channel`).
//!
//! For callers that want authenticated post-quantum key exchange and
//! replay-protected message transport without managing layer-3 routing tables or
//! sans-IO event loops, this module exposes a linear state machine:
//!
//! 1. `Initiator::start` → sends `InitHello`
//! 2. `Responder::accept` (or `Responder::identify` → `Responder::accept_identified`) → sends `RespHello`
//! 3. `Initiator::finish` (or `Initiator::finish_rekey`) → yields `Channel` + `InitConf`
//! 4. `Responder::finish` (or `Responder::finish_rekey`) → yields matching `Channel`
//! 5. Both endpoints exchange messages via `Channel::seal` / `Channel::open`, and
//!    ratchet epochs forward via [`Channel::rekey_config`].

use core::fmt;
use core::num::NonZeroU32;
use core::time::Duration;
use std::sync::Arc;

pub use vallum_core::handshake::InitHelloInfo;
use vallum_core::handshake::{
    initiator_hello_with_psk, initiator_process_resp, responder_accept_with_psk,
    responder_identify, responder_process_conf, InitiatorState, ResponderState, SessionKeys,
};
use vallum_core::identity::{PeerIdentity, StaticIdentity};
pub use vallum_core::RETAIN_PREVIOUS_EPOCH_MS;
use vallum_core::{DataError, Role, Session, Tai64n};
use vallum_crypto::{CryptoSuite, SharedSecret};

use crate::error::Error;
#[cfg(feature = "os-rng")]
use crate::runtime::{OsRng, SystemClock};

/// Default idle deadline for a single handshake frame read.
///
/// Generous for a post-quantum handshake on a slow link, fatal to a stalled
/// one: a peer that dribbles handshake bytes to hold connection state open
/// (slowloris) is disconnected after this much silence. Applies to handshake
/// reads only — established streams may idle indefinitely.
pub const DEFAULT_HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Configuration for one [`Initiator`] or [`Responder`] handshake.
#[derive(Clone)]
#[non_exhaustive]
pub struct HandshakeConfig<'a> {
    /// Cryptographic suite used for the handshake and resulting [`Channel`].
    pub suite: Arc<dyn CryptoSuite>,
    /// Local endpoint's static secret identity.
    pub local: &'a StaticIdentity,
    /// Remote peer's expected static public identity.
    pub peer: &'a PeerIdentity,
    /// Optional 256-bit pre-shared key mixed into the admission tag and key schedule.
    pub psk: Option<SharedSecret>,
    /// Optional epoch claim / minimum agreed epoch (`ADR-0019` epoch negotiation).
    pub epoch_claim: Option<u64>,
    /// Total deadline for one handshake frame read; `None` disables it.
    ///
    /// The deadline bounds assembly of a whole frame, not the gaps between
    /// individual reads, so a peer dribbling one byte at a time cannot extend
    /// it (slowloris). Defaults to [`DEFAULT_HANDSHAKE_READ_TIMEOUT`]. Runtime
    /// adapters apply it to handshake reads only, never to established-stream
    /// reads.
    pub handshake_read_timeout: Option<Duration>,
}

impl fmt::Debug for HandshakeConfig<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeConfig")
            .field("suite_id", &self.suite.suite_id())
            .field("has_psk", &self.psk.is_some())
            .field("epoch_claim", &self.epoch_claim)
            .field("handshake_read_timeout", &self.handshake_read_timeout)
            .finish_non_exhaustive()
    }
}

impl<'a> HandshakeConfig<'a> {
    /// Creates a handshake configuration with no PSK and default epoch (`0`).
    #[must_use]
    pub fn new(
        suite: impl Into<Arc<dyn CryptoSuite>>,
        local: &'a StaticIdentity,
        peer: &'a PeerIdentity,
    ) -> Self {
        Self {
            suite: suite.into(),
            local,
            peer,
            psk: None,
            epoch_claim: None,
            handshake_read_timeout: Some(DEFAULT_HANDSHAKE_READ_TIMEOUT),
        }
    }

    /// Attaches a 256-bit pre-shared key mixed into the admission tag and key schedule.
    #[must_use]
    pub fn with_psk(mut self, psk: SharedSecret) -> Self {
        self.psk = Some(psk);
        self
    }

    /// Sets the epoch claim / minimum agreed epoch (`ADR-0019` epoch negotiation).
    #[must_use]
    pub fn with_epoch_claim(mut self, epoch: u64) -> Self {
        self.epoch_claim = Some(epoch);
        self
    }

    /// Sets the idle deadline for one handshake frame read (`None` disables).
    #[must_use]
    pub fn with_handshake_read_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.handshake_read_timeout = timeout;
        self
    }
}

/// Explicit deterministic inputs for [`Initiator::start_deterministic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeterministicInit {
    /// Explicit non-zero 32-bit local sender index announced in `InitHello`.
    pub sender_index: NonZeroU32,
    /// Caller-supplied TAI64N wall timestamp for anti-replay protection.
    pub wall: Tai64n,
    /// Caller-supplied 32-byte handshake entropy seed.
    pub seed: [u8; 32],
}

impl DeterministicInit {
    /// Creates deterministic initiator inputs.
    #[must_use]
    pub const fn new(sender_index: NonZeroU32, wall: Tai64n, seed: [u8; 32]) -> Self {
        Self {
            sender_index,
            wall,
            seed,
        }
    }
}

/// Explicit deterministic inputs for [`Responder::accept_deterministic`] and
/// [`Responder::accept_identified_deterministic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeterministicAccept {
    /// Explicit non-zero 32-bit local sender index announced in `RespHello`.
    pub sender_index: NonZeroU32,
    /// Caller-supplied 32-byte handshake entropy seed.
    pub seed: [u8; 32],
}

impl DeterministicAccept {
    /// Creates deterministic responder inputs.
    #[must_use]
    pub const fn new(sender_index: NonZeroU32, seed: [u8; 32]) -> Self {
        Self { sender_index, seed }
    }
}

/// Initiator side of a 3-message Vallum authenticated key exchange.
///
/// Borrows the local [`StaticIdentity`] for zero-copy synchronous and sans-IO
/// handshakes without forcing `Arc` wrapping on the caller.
pub struct Initiator<'a> {
    suite: Arc<dyn CryptoSuite>,
    local: &'a StaticIdentity,
    state: InitiatorState,
}

impl fmt::Debug for Initiator<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Initiator")
            .field("suite_id", &self.suite.suite_id())
            .field("state", &self.state)
            .finish()
    }
}

impl<'a> Initiator<'a> {
    /// Starts a new handshake using OS entropy and the system wall clock (`os-rng` feature).
    ///
    /// Returns the pending [`Initiator`] state and the `InitHello` wire bytes to send.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Entropy`] if OS randomness fails, [`Error::Clock`] if the system
    /// clock precedes the UNIX epoch, or [`Error::Handshake`] if KEM encapsulation or
    /// message framing fails.
    #[cfg(feature = "os-rng")]
    pub fn start(config: HandshakeConfig<'a>) -> Result<(Self, Vec<u8>), Error> {
        let inputs = DeterministicInit::new(
            OsRng::session_index()?,
            SystemClock::try_wall_now()?,
            OsRng::seed()?,
        );
        Self::start_deterministic(config, inputs)
    }

    /// Starts a deterministic handshake using explicit caller-supplied inputs.
    ///
    /// Useful in sans-IO loops, deterministic simulations, and `no-os-rng` targets.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if KEM encapsulation or message framing fails.
    pub fn start_deterministic(
        config: HandshakeConfig<'a>,
        inputs: DeterministicInit,
    ) -> Result<(Self, Vec<u8>), Error> {
        let (init_hello, state) = initiator_hello_with_psk(
            &*config.suite,
            config.local,
            config.peer,
            inputs.sender_index.get(),
            *inputs.wall.as_bytes(),
            &inputs.seed,
            config.psk.as_ref(),
            config.epoch_claim,
        )?;
        Ok((
            Self {
                suite: config.suite,
                local: config.local,
                state,
            },
            init_hello,
        ))
    }

    /// Consumes the responder's `RespHello`, returning an authenticated [`Channel`] and
    /// the final `InitConf` bytes to transmit.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if parsing, key confirmation, or identity signature
    /// verification fails.
    pub fn finish(self, resp_hello: &[u8]) -> Result<(Channel, Vec<u8>), Error> {
        let (init_conf, keys) =
            initiator_process_resp(&*self.suite, self.state, self.local, resp_hello)?;
        let channel = Channel::from_session_keys(self.suite, &keys, Role::Initiator)?;
        Ok((channel, init_conf))
    }

    /// Consumes the responder's `RespHello` and installs the new epoch on an existing
    /// [`Channel`], returning the final `InitConf` bytes to transmit.
    ///
    /// The superseded receiving key is retained until [`Channel::expire_previous`] or
    /// [`Channel::retire_previous`] so in-flight packets sealed under the prior epoch
    /// continue to open during cutover.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if `RespHello` verification fails, or [`Error::Data`]
    /// if the suite changed or the negotiated epoch is stale/exhausted.
    pub fn finish_rekey(
        self,
        channel: &mut Channel,
        resp_hello: &[u8],
        now_ms: u64,
    ) -> Result<Vec<u8>, Error> {
        let (init_conf, keys) =
            initiator_process_resp(&*self.suite, self.state, self.local, resp_hello)?;
        channel.install_epoch(&self.suite, &keys, Role::Initiator, now_ms)?;
        Ok(init_conf)
    }
}

/// Responder side of a 3-message Vallum authenticated key exchange.
pub struct Responder {
    suite: Arc<dyn CryptoSuite>,
    state: ResponderState,
}

impl fmt::Debug for Responder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Responder")
            .field("suite_id", &self.suite.suite_id())
            .field("state", &self.state)
            .finish()
    }
}

impl Responder {
    /// Parses an incoming `InitHello` and recovers its sealed peer hint without completing
    /// the key exchange, letting a multi-peer responder look up the matching [`PeerIdentity`]
    /// and pass `info` directly to [`Self::accept_identified_deterministic`] (or
    /// `Responder::accept_identified` when `os-rng` is enabled).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if parsing or op-A decapsulation fails.
    pub fn identify(
        suite: &dyn CryptoSuite,
        local: &StaticIdentity,
        init_hello: &[u8],
    ) -> Result<InitHelloInfo, Error> {
        Ok(responder_identify(suite, local, init_hello)?)
    }

    /// Validates an `InitHello` from `config.peer` and builds `RespHello` using OS entropy
    /// (`os-rng` feature).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Entropy`] if OS randomness fails, or [`Error::Handshake`] if parsing,
    /// peer-hint matching, PSK tag verification, KEM operations, or signing fail.
    #[cfg(feature = "os-rng")]
    pub fn accept(
        config: HandshakeConfig<'_>,
        init_hello: &[u8],
    ) -> Result<(Self, Vec<u8>), Error> {
        let info = responder_identify(&*config.suite, config.local, init_hello)?;
        Self::accept_identified(config, &info)
    }

    /// Completes responder acceptance from a previously decoded [`InitHelloInfo`] using OS
    /// entropy (`os-rng` feature), avoiding a second op-A decapsulation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Entropy`] if OS randomness fails, or [`Error::Handshake`] if
    /// peer-hint matching, PSK tag verification, KEM operations, or signing fail.
    #[cfg(feature = "os-rng")]
    pub fn accept_identified(
        config: HandshakeConfig<'_>,
        info: &InitHelloInfo,
    ) -> Result<(Self, Vec<u8>), Error> {
        let inputs = DeterministicAccept::new(OsRng::session_index()?, OsRng::seed()?);
        Self::accept_identified_deterministic(config, info, inputs)
    }

    /// Deterministically accepts an `InitHello` using explicit caller-supplied inputs.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] on invalid messages, PSK mismatch, peer-hint mismatch,
    /// or cryptographic failure.
    pub fn accept_deterministic(
        config: HandshakeConfig<'_>,
        init_hello: &[u8],
        inputs: DeterministicAccept,
    ) -> Result<(Self, Vec<u8>), Error> {
        let info = responder_identify(&*config.suite, config.local, init_hello)?;
        Self::accept_identified_deterministic(config, &info, inputs)
    }

    /// Deterministically accepts a previously identified `InitHelloInfo` without repeating
    /// op-A decapsulation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] on PSK mismatch, peer-hint mismatch, or cryptographic failure.
    pub fn accept_identified_deterministic(
        config: HandshakeConfig<'_>,
        info: &InitHelloInfo,
        inputs: DeterministicAccept,
    ) -> Result<(Self, Vec<u8>), Error> {
        let agreed_epoch = info
            .claim()
            .map(|claim| claim.max(config.epoch_claim.unwrap_or(0)));
        let (resp_hello, state) = responder_accept_with_psk(
            &*config.suite,
            config.local,
            config.peer,
            info,
            inputs.sender_index.get(),
            &inputs.seed,
            config.psk.as_ref(),
            agreed_epoch,
        )?;
        Ok((
            Self {
                suite: config.suite,
                state,
            },
            resp_hello,
        ))
    }

    /// Consumes the initiator's final `InitConf` and establishes an authenticated [`Channel`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if key confirmation or identity signature verification fails.
    pub fn finish(self, init_conf: &[u8]) -> Result<Channel, Error> {
        let keys = responder_process_conf(&*self.suite, self.state, init_conf)?;
        Channel::from_session_keys(self.suite, &keys, Role::Responder)
    }

    /// Consumes the initiator's final `InitConf` and installs the new epoch on an existing
    /// [`Channel`], returning the agreed epoch number.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if key confirmation or identity signature verification
    /// fails, or [`Error::Data`] if the suite changed or the negotiated epoch is stale/exhausted.
    pub fn finish_rekey(
        self,
        channel: &mut Channel,
        init_conf: &[u8],
        now_ms: u64,
    ) -> Result<u64, Error> {
        let keys = responder_process_conf(&*self.suite, self.state, init_conf)?;
        channel.install_epoch(&self.suite, &keys, Role::Responder, now_ms)
    }
}

/// An authenticated, replay-protected committing AEAD message channel supporting
/// post-compromise epoch ratcheting via fresh handshakes.
pub struct Channel {
    suite: Arc<dyn CryptoSuite>,
    session: Session,
    role: Role,
    transcript: [u8; 32],
}

impl fmt::Debug for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Channel")
            .field("suite_id", &self.suite_id())
            .field("role", &self.role)
            .field("epoch", &self.epoch())
            .field("own_index", &self.own_index())
            .field("peer_index", &self.peer_index())
            .finish_non_exhaustive()
    }
}

impl Channel {
    fn from_session_keys(
        suite: Arc<dyn CryptoSuite>,
        keys: &SessionKeys,
        role: Role,
    ) -> Result<Self, Error> {
        let session = Session::establish(&*suite, keys, role)?;
        Ok(Self {
            suite,
            session,
            role,
            transcript: keys.transcript,
        })
    }

    fn install_epoch(
        &mut self,
        suite: &Arc<dyn CryptoSuite>,
        keys: &SessionKeys,
        role: Role,
        now_ms: u64,
    ) -> Result<u64, Error> {
        let epoch = self.session.advance(&**suite, keys, role, now_ms)?;
        self.role = role;
        self.transcript = keys.transcript;
        Ok(epoch)
    }

    /// Encrypts and authenticates `plaintext` into a Vallum data-plane packet.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Data`] if the session counter is exhausted, the payload exceeds
    /// the framing cap, or AEAD sealing fails.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.session.seal(&*self.suite, plaintext)?)
    }

    /// Encrypts `plaintext` padded to `target_len` pre-image bytes for uniform packet sizing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Data`] if `target_len` is smaller than `plaintext.len() + 2` or
    /// sealing fails.
    pub fn seal_padded(&mut self, plaintext: &[u8], target_len: usize) -> Result<Vec<u8>, Error> {
        Ok(self
            .session
            .seal_padded(&*self.suite, plaintext, target_len)?)
    }

    /// Decrypts, authenticates, and replay-checks an inbound Vallum data-plane packet
    /// against the live epoch or (while retained) the superseded epoch.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Data`] if authentication fails, the packet targets another session
    /// index, or its counter is a replay.
    pub fn open(&mut self, packet: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.session.open(&*self.suite, packet)?)
    }

    /// Returns `true` once the sender counter reaches Vallum's soft rekey threshold.
    #[must_use]
    pub fn needs_rekey(&self) -> bool {
        self.session.needs_rekey()
    }

    /// Returns the next monotonic epoch claim (`epoch + 1`) for a rekey handshake.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Data`] with `EpochExhausted` if the current epoch is `u64::MAX`.
    pub fn next_epoch_claim(&self) -> Result<u64, Error> {
        let current = self.session.epoch();
        current
            .checked_add(1)
            .ok_or(Error::Data(DataError::EpochExhausted { epoch: current }))
    }

    /// Builds a [`HandshakeConfig`] pinned to this channel's suite and pre-populated with
    /// the next epoch claim (`epoch + 1`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Data`] with `EpochExhausted` if the current epoch is `u64::MAX`.
    pub fn rekey_config<'a>(
        &self,
        local: &'a StaticIdentity,
        peer: &'a PeerIdentity,
    ) -> Result<HandshakeConfig<'a>, Error> {
        let next = self.next_epoch_claim()?;
        Ok(HandshakeConfig::new(Arc::clone(&self.suite), local, peer).with_epoch_claim(next))
    }

    /// Erases any retained superseded epoch once [`RETAIN_PREVIOUS_EPOCH_MS`] has elapsed
    /// since the last rekey, returning `true` if a superseded epoch was erased.
    pub fn expire_previous(&mut self, now_ms: u64) -> bool {
        self.session.expire_previous(now_ms)
    }

    /// Erases any retained superseded epoch immediately, returning `true` if one was active.
    pub fn retire_previous(&mut self) -> bool {
        self.session.retire_previous()
    }

    /// Returns the 16-bit cryptographic suite identifier bound to this channel.
    #[must_use]
    pub fn suite_id(&self) -> u16 {
        self.session.suite_id()
    }

    /// Returns this endpoint's active 32-bit receiver session index.
    #[must_use]
    pub fn own_index(&self) -> u32 {
        self.session.own_index()
    }

    /// Returns the remote peer's active 32-bit receiver session index.
    #[must_use]
    pub fn peer_index(&self) -> u32 {
        self.session.peer_index()
    }

    /// Returns the agreed session epoch (`0` for an initial handshake).
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.session.epoch()
    }

    /// Returns the superseded epoch still retained for in-flight packets, if any.
    #[must_use]
    pub fn previous_epoch(&self) -> Option<u64> {
        self.session.previous_epoch()
    }

    /// Returns `true` if a superseded epoch is currently retained receive-only.
    #[must_use]
    pub fn retains_previous(&self) -> bool {
        self.session.retains_previous()
    }

    /// Returns whether this endpoint acted as [`Role::Initiator`] or [`Role::Responder`]
    /// in the most recent handshake.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// Returns the 32-byte handshake transcript hash bound into the active epoch's keys.
    #[must_use]
    pub const fn transcript(&self) -> &[u8; 32] {
        &self.transcript
    }
}
