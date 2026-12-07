// SPDX-License-Identifier: Apache-2.0

//! Unified error type for high-level `vallum-protocol` operations.

use core::fmt;

use vallum_core::{DataError, HandshakeError};
use vallum_crypto::{AeadError, SuiteError};
use vallum_tunnel::{ConfigError, FrameError};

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
    /// A tunnel peer or routing configuration error.
    Config(ConfigError),
    /// A stream framing error.
    Frame(FrameError),
    /// A carrier AEAD error.
    Aead(AeadError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Suite(err) => fmt::Display::fmt(err, f),
            Self::Handshake(err) => fmt::Display::fmt(err, f),
            Self::Data(err) => fmt::Display::fmt(err, f),
            Self::Config(err) => fmt::Display::fmt(err, f),
            Self::Frame(err) => fmt::Display::fmt(err, f),
            Self::Aead(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Suite(err) => Some(err),
            Self::Handshake(err) => Some(err),
            Self::Data(err) => Some(err),
            Self::Config(err) => Some(err),
            Self::Frame(err) => Some(err),
            Self::Aead(err) => Some(err),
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

impl From<ConfigError> for Error {
    fn from(err: ConfigError) -> Self {
        Self::Config(err)
    }
}

impl From<FrameError> for Error {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}

impl From<AeadError> for Error {
    fn from(err: AeadError) -> Self {
        Self::Aead(err)
    }
}
