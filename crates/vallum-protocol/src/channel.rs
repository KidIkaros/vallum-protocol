// SPDX-License-Identifier: Apache-2.0

//! High-level 3-message handshake and committing AEAD channel (`Initiator` / `Responder` / `Channel`).
//!
//! For callers that want authenticated post-quantum key exchange and
//! replay-protected message transport without managing layer-3 routing tables or
//! sans-IO event loops, this module exposes a linear state machine:
//!
//! 1. `Initiator::start` → sends `InitHello`
//! 2. `Responder::accept` → validates `InitHello`, sends `RespHello`
//! 3. `Initiator::finish` → verifies responder, yields `(Channel, InitConf)`
//! 4. `Responder::finish` → verifies `InitConf`, yields matching `Channel`
//! 5. Both endpoints exchange messages via `Channel::seal` / `Channel::open`.

use core::fmt;
use std::sync::Arc;

use vallum_core::handshake::{
    initiator_hello_with_psk, initiator_process_resp, responder_accept_with_psk,
    responder_identify, responder_process_conf, InitHelloInfo, InitiatorState, ResponderState,
    SessionKeys,
};
use vallum_core::{establish_epoch, Receiver, Role, Sender, Tai64n};
use vallum_crypto::{CryptoSuite, SharedSecret};

use crate::error::Error;
use crate::identity::{Identity, PeerIdentity};
#[cfg(feature = "os-rng")]
use crate::runtime::{OsRng, SystemClock};

/// Optional parameters controlling a 1-to-1 [`Initiator`]/[`Responder`] handshake.
#[derive(Debug, Clone, Default)]
pub struct HandshakeOptions {
    psk: Option<SharedSecret>,
    sender_index: Option<u32>,
    epoch_claim: Option<u64>,
}

impl HandshakeOptions {
    /// Creates default handshake options (no PSK, OS-chosen session index, pre-epoch `0` wire).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds an optional 256-bit pre-shared key into the handshake admission tag and key schedule.
    #[must_use]
    pub fn with_psk(mut self, psk: SharedSecret) -> Self {
        self.psk = Some(psk);
        self
    }

    /// Overrides the 32-bit local sender index announced in the handshake header.
    #[must_use]
    pub fn with_sender_index(mut self, sender_index: u32) -> Self {
        self.sender_index = Some(sender_index);
        self
    }

    /// Sets the epoch claim / minimum agreed epoch (`ADR-0019` epoch negotiation).
    #[must_use]
    pub fn with_epoch_claim(mut self, epoch: u64) -> Self {
        self.epoch_claim = Some(epoch);
        self
    }
}

/// Initiator side of a 3-message Vallum authenticated key exchange.
pub struct Initiator {
    suite: Arc<dyn CryptoSuite>,
    state: InitiatorState,
}

impl fmt::Debug for Initiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Initiator")
            .field("suite_id", &self.suite.suite_id())
            .field("state", &self.state)
            .finish()
    }
}

impl Initiator {
    /// Starts a new handshake using OS entropy and the system wall clock (`os-rng` feature).
    ///
    /// Returns the pending [`Initiator`] state and the `InitHello` wire bytes to send.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if KEM encapsulation or message framing fails.
    #[cfg(feature = "os-rng")]
    pub fn start(
        suite: impl Into<Arc<dyn CryptoSuite>>,
        local: &Identity,
        peer: &PeerIdentity,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::start_with_options(suite, local, peer, &HandshakeOptions::default())
    }

    /// Starts a new handshake with explicit [`HandshakeOptions`] using OS entropy (`os-rng` feature).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if KEM encapsulation or message framing fails.
    #[cfg(feature = "os-rng")]
    pub fn start_with_options(
        suite: impl Into<Arc<dyn CryptoSuite>>,
        local: &Identity,
        peer: &PeerIdentity,
        options: &HandshakeOptions,
    ) -> Result<(Self, Vec<u8>), Error> {
        let mut opts = options.clone();
        if opts.sender_index.is_none() {
            opts.sender_index = Some(OsRng::session_index());
        }
        let seed = OsRng::seed();
        Self::start_deterministic(suite, local, peer, &opts, SystemClock::wall_now(), &seed)
    }

    /// Starts a deterministic handshake using caller-supplied wall timestamp and 32-byte seed.
    ///
    /// Useful in sans-IO loops, deterministic simulations, and `no-os-rng` targets.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if KEM encapsulation or message framing fails.
    pub fn start_deterministic(
        suite: impl Into<Arc<dyn CryptoSuite>>,
        local: &Identity,
        peer: &PeerIdentity,
        options: &HandshakeOptions,
        wall: Tai64n,
        seed: &[u8; 32],
    ) -> Result<(Self, Vec<u8>), Error> {
        let suite = suite.into();
        let sender_index = options.sender_index.unwrap_or(1);
        let (init_hello, state) = initiator_hello_with_psk(
            &*suite,
            local.as_static(),
            peer,
            sender_index,
            *wall.as_bytes(),
            seed,
            options.psk.as_ref(),
            options.epoch_claim,
        )?;
        Ok((Self { suite, state }, init_hello))
    }

    /// Consumes the responder's `RespHello`, returning an authenticated [`Channel`] and
    /// the final `InitConf` bytes to transmit.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if parsing, key confirmation, or identity signature
    /// verification fails.
    pub fn finish(self, local: &Identity, resp_hello: &[u8]) -> Result<(Channel, Vec<u8>), Error> {
        let (init_conf, keys) =
            initiator_process_resp(&*self.suite, self.state, local.as_static(), resp_hello)?;
        let channel = Channel::from_session_keys(self.suite, &keys, Role::Initiator)?;
        Ok((channel, init_conf))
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
    /// the key exchange, letting a multi-peer responder look up the matching [`PeerIdentity`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if parsing or op-A decapsulation fails.
    pub fn identify(
        suite: &dyn CryptoSuite,
        local: &Identity,
        init_hello: &[u8],
    ) -> Result<InitHelloInfo, Error> {
        Ok(responder_identify(suite, local.as_static(), init_hello)?)
    }

    /// Validates an `InitHello` from `peer` and builds `RespHello` using OS entropy (`os-rng` feature).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if parsing, peer-hint matching, PSK tag verification,
    /// KEM operations, or signing fail.
    #[cfg(feature = "os-rng")]
    pub fn accept(
        suite: impl Into<Arc<dyn CryptoSuite>>,
        local: &Identity,
        peer: &PeerIdentity,
        init_hello: &[u8],
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::accept_with_options(suite, local, peer, init_hello, &HandshakeOptions::default())
    }

    /// Validates an `InitHello` with explicit [`HandshakeOptions`] using OS entropy (`os-rng` feature).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] on invalid messages or cryptographic verification failures.
    #[cfg(feature = "os-rng")]
    pub fn accept_with_options(
        suite: impl Into<Arc<dyn CryptoSuite>>,
        local: &Identity,
        peer: &PeerIdentity,
        init_hello: &[u8],
        options: &HandshakeOptions,
    ) -> Result<(Self, Vec<u8>), Error> {
        let mut opts = options.clone();
        if opts.sender_index.is_none() {
            opts.sender_index = Some(OsRng::session_index());
        }
        let seed = OsRng::seed();
        Self::accept_deterministic(suite, local, peer, init_hello, &opts, &seed)
    }

    /// Deterministically accepts an `InitHello` using a caller-supplied 32-byte seed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] on invalid messages, PSK mismatch, peer-hint mismatch,
    /// or cryptographic failure.
    pub fn accept_deterministic(
        suite: impl Into<Arc<dyn CryptoSuite>>,
        local: &Identity,
        peer: &PeerIdentity,
        init_hello: &[u8],
        options: &HandshakeOptions,
        seed: &[u8; 32],
    ) -> Result<(Self, Vec<u8>), Error> {
        let suite = suite.into();
        let sender_index = options.sender_index.unwrap_or(2);
        let info = responder_identify(&*suite, local.as_static(), init_hello)?;
        let agreed_epoch = info
            .claim()
            .map(|claim| claim.max(options.epoch_claim.unwrap_or(0)));
        let (resp_hello, state) = responder_accept_with_psk(
            &*suite,
            local.as_static(),
            peer,
            &info,
            sender_index,
            seed,
            options.psk.as_ref(),
            agreed_epoch,
        )?;
        Ok((Self { suite, state }, resp_hello))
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
}

/// An authenticated, replay-protected committing AEAD message channel.
pub struct Channel {
    suite: Arc<dyn CryptoSuite>,
    sender: Sender,
    receiver: Receiver,
    role: Role,
    transcript: [u8; 32],
}

impl fmt::Debug for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Channel")
            .field("suite_id", &self.suite.suite_id())
            .field("role", &self.role)
            .field("epoch", &self.receiver.epoch())
            .finish_non_exhaustive()
    }
}

impl Channel {
    fn from_session_keys(
        suite: Arc<dyn CryptoSuite>,
        keys: &SessionKeys,
        role: Role,
    ) -> Result<Self, Error> {
        let epoch = keys.epoch.unwrap_or(0);
        let (sender, receiver) = establish_epoch(
            &*suite,
            &keys.key,
            &keys.transcript,
            epoch,
            role,
            keys.own_index,
            keys.peer_index,
        )?;
        Ok(Self {
            suite,
            sender,
            receiver,
            role,
            transcript: keys.transcript,
        })
    }

    /// Encrypts and authenticates `plaintext` into a Vallum data-plane packet.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Data`] if the session counter is exhausted, the payload exceeds
    /// the framing cap, or AEAD sealing fails.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.sender.seal(&*self.suite, plaintext)?)
    }

    /// Encrypts `plaintext` padded to `target_len` pre-image bytes for uniform packet sizing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Data`] if `target_len` is smaller than `plaintext.len() + 2` or
    /// sealing fails.
    pub fn seal_padded(&mut self, plaintext: &[u8], target_len: usize) -> Result<Vec<u8>, Error> {
        Ok(self
            .sender
            .seal_padded(&*self.suite, plaintext, target_len)?)
    }

    /// Decrypts, authenticates, and replay-checks an inbound Vallum data-plane packet.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Data`] if authentication fails, the packet targets another session
    /// index, or its counter is a replay.
    pub fn open(&mut self, packet: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.receiver.open(&*self.suite, packet)?)
    }

    /// Returns `true` once the sender counter reaches Vallum's soft rekey threshold.
    #[must_use]
    pub fn needs_rekey(&self) -> bool {
        self.sender.needs_rekey()
    }

    /// Returns the agreed session epoch (`0` for an initial handshake).
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.receiver.epoch()
    }

    /// Returns whether this endpoint acted as [`Role::Initiator`] or [`Role::Responder`].
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// Returns the 32-byte handshake transcript hash bound into all keys.
    #[must_use]
    pub const fn transcript(&self) -> &[u8; 32] {
        &self.transcript
    }
}
