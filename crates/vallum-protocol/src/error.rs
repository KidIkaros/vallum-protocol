// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Unified error type for high-level `vallum-protocol` operations.

use core::fmt;

#[cfg(feature = "carrier")]
use vallum_carrier::FrameError;
use vallum_core::{DataError, HandshakeError, PublicLineError};
use vallum_crypto::{AeadError, SuiteError};
#[cfg(feature = "tunnel")]
use vallum_tunnel::ConfigError;

/// An error returned when the operating system fails to supply cryptographic entropy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntropyError(String);

impl EntropyError {
    /// Creates an [`EntropyError`] from a diagnostic message.
    #[must_use]
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EntropyError {}

/// An error returned when the host wall clock cannot produce a valid [`vallum_core::Tai64n`] stamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockError(String);

impl ClockError {
    /// Creates a [`ClockError`] from a diagnostic message.
    #[must_use]
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for ClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ClockError {}

/// An error returned by the high-level `vallum-protocol` API.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A cryptographic suite selection or validation error.
    Suite(SuiteError),
    /// A handshake or identity-verification error.
    Handshake(HandshakeError),
    /// A data-plane AEAD or replay protection error.
    Data(DataError),
    /// A tunnel peer or routing configuration error (`tunnel` feature).
    #[cfg(feature = "tunnel")]
    Config(ConfigError),
    /// A stream framing error (`carrier` feature).
    #[cfg(feature = "carrier")]
    Frame(FrameError),
    /// A `vallum1:` public-identity line encoding or decoding error.
    PublicLine(PublicLineError),
    /// A carrier AEAD error.
    Aead(AeadError),
    /// Operating-system entropy acquisition failure.
    Entropy(EntropyError),
    /// System wall-clock failure (e.g., pre-UNIX-epoch host clock).
    Clock(ClockError),
}

impl Error {
    /// Returns a stable, machine-readable error code for structured logs and telemetry.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Suite(_) => "suite.invalid",
            Self::Handshake(err) => match err {
                HandshakeError::Wire(_) => "handshake.wire",
                HandshakeError::WrongMessageType { .. } => "handshake.wrong_message_type",
                HandshakeError::SuiteMismatch { .. } => "handshake.suite_mismatch",
                HandshakeError::VersionMismatch { .. } => "handshake.version_mismatch",
                HandshakeError::WrongReceiverIndex { .. } => "handshake.wrong_receiver_index",
                HandshakeError::Confirmation => "handshake.confirmation",
                HandshakeError::IdentityMissing => "handshake.identity_missing",
                HandshakeError::IdentityUnexpected => "handshake.identity_unexpected",
                HandshakeError::IdentityInvalid => "handshake.identity_invalid",
                HandshakeError::IdentityNotYetValid => "handshake.identity_not_yet_valid",
                HandshakeError::IdentityExpired => "handshake.identity_expired",
                HandshakeError::PeerHintMismatch => "handshake.peer_hint_mismatch",
                HandshakeError::RespTag => "handshake.resp_tag",
                HandshakeError::PskTag => "handshake.psk_tag",
                HandshakeError::NoSigningIdentity => "handshake.no_signing_identity",
                HandshakeError::Kem(_) => "handshake.kem",
                HandshakeError::Kdf(_) => "handshake.kdf",
                HandshakeError::Sign(_) => "handshake.sign",
                HandshakeError::Suite(_) => "handshake.suite",
                HandshakeError::Aead(_) => "handshake.aead",
                _ => "handshake.unknown",
            },
            Self::Data(err) => match err {
                DataError::Wire(_) => "data.wire",
                DataError::Aead(_) => "data.aead",
                DataError::Kdf(_) => "data.kdf",
                DataError::Replay { .. } => "data.replay",
                DataError::CounterExhausted { .. } => "data.counter_exhausted",
                DataError::WrongIndex { .. } => "data.wrong_index",
                DataError::EpochExhausted { .. } => "data.epoch_exhausted",
                DataError::EpochStale { .. } => "data.epoch_stale",
                DataError::PaddingTooSmall { .. } => "data.padding_too_small",
                DataError::SuiteChanged { .. } => "data.suite_changed",
                _ => "data.unknown",
            },
            #[cfg(feature = "tunnel")]
            Self::Config(err) => match err {
                ConfigError::OverlappingAllowedIps { .. } => "config.overlapping_allowed_ips",
                ConfigError::UnknownPeer => "config.unknown_peer",
                ConfigError::DuplicatePeer { .. } => "config.duplicate_peer",
                _ => "config.unknown",
            },
            #[cfg(feature = "carrier")]
            Self::Frame(err) => match err {
                FrameError::Empty => "frame.empty",
                FrameError::TooLong { .. } => "frame.too_long",
                FrameError::Truncated { .. } => "frame.truncated",
                FrameError::BadUpgrade => "frame.bad_upgrade",
            },
            Self::PublicLine(_) => "identity.public_line",
            Self::Aead(_) => "carrier.aead",
            Self::Entropy(_) => "entropy.unavailable",
            Self::Clock(_) => "clock.invalid",
        }
    }

    /// Returns `true` if this error rejected a replayed or out-of-window data packet.
    #[must_use]
    pub fn is_replay(&self) -> bool {
        matches!(self, Self::Data(DataError::Replay { .. }))
    }

    /// Returns `true` if the active session counter is exhausted and requires a fresh handshake.
    #[must_use]
    pub fn is_rekey_required(&self) -> bool {
        matches!(self, Self::Data(DataError::CounterExhausted { .. }))
    }

    /// Returns `true` if authentication, confirmation, identity, or AEAD verification failed.
    #[must_use]
    pub fn is_auth_failure(&self) -> bool {
        matches!(
            self,
            Self::Handshake(
                HandshakeError::Confirmation
                    | HandshakeError::IdentityMissing
                    | HandshakeError::IdentityUnexpected
                    | HandshakeError::IdentityInvalid
                    | HandshakeError::IdentityNotYetValid
                    | HandshakeError::IdentityExpired
                    | HandshakeError::PeerHintMismatch
                    | HandshakeError::RespTag
                    | HandshakeError::PskTag
                    | HandshakeError::Aead(_)
            ) | Self::Data(DataError::Aead(_))
                | Self::Aead(_)
        )
    }

    /// Returns `true` if the failure comes from transient host OS environment conditions.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Entropy(_) | Self::Clock(_))
    }

    /// Returns `true` if this error is a tunnel peer or routing configuration error (`tunnel` feature).
    #[cfg(feature = "tunnel")]
    #[must_use]
    pub fn is_config_error(&self) -> bool {
        matches!(self, Self::Config(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Suite(err) => fmt::Display::fmt(err, f),
            Self::Handshake(err) => fmt::Display::fmt(err, f),
            Self::Data(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "tunnel")]
            Self::Config(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "carrier")]
            Self::Frame(err) => fmt::Display::fmt(err, f),
            Self::PublicLine(err) => fmt::Display::fmt(err, f),
            Self::Aead(err) => fmt::Display::fmt(err, f),
            Self::Entropy(err) => fmt::Display::fmt(err, f),
            Self::Clock(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Suite(err) => Some(err),
            Self::Handshake(err) => Some(err),
            Self::Data(err) => Some(err),
            #[cfg(feature = "tunnel")]
            Self::Config(err) => Some(err),
            #[cfg(feature = "carrier")]
            Self::Frame(err) => Some(err),
            Self::PublicLine(err) => Some(err),
            Self::Aead(err) => Some(err),
            Self::Entropy(err) => Some(err),
            Self::Clock(err) => Some(err),
        }
    }
}

impl From<SuiteError> for Error {
    fn from(err: SuiteError) -> Self {
        Self::Suite(err)
    }
}

impl From<HandshakeError> for Error {
    fn from(err: HandshakeError) -> Self {
        Self::Handshake(err)
    }
}

impl From<DataError> for Error {
    fn from(err: DataError) -> Self {
        Self::Data(err)
    }
}

#[cfg(feature = "tunnel")]
impl From<ConfigError> for Error {
    fn from(err: ConfigError) -> Self {
        Self::Config(err)
    }
}

#[cfg(feature = "carrier")]
impl From<FrameError> for Error {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}

impl From<PublicLineError> for Error {
    fn from(err: PublicLineError) -> Self {
        Self::PublicLine(err)
    }
}

impl From<AeadError> for Error {
    fn from(err: AeadError) -> Self {
        Self::Aead(err)
    }
}

impl From<EntropyError> for Error {
    fn from(err: EntropyError) -> Self {
        Self::Entropy(err)
    }
}

impl From<ClockError> for Error {
    fn from(err: ClockError) -> Self {
        Self::Clock(err)
    }
}
