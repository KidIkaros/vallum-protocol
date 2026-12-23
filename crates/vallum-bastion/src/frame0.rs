// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Pluggable post-handshake Frame-0 authentication and live liveness hooks.
//!
//! Keeps `vallum-bastion` independent of any specific capability-identity
//! protocol while allowing higher-level consumers (e.g. an external
//! Origin Passport adapter) to bind a Frame-0 exchange directly to the
//! negotiated [`AuthenticatedSession::transcript`] and enforce periodic
//! revocation/expiry cutoffs on open tunnels.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::transport::AuthenticatedSession;

/// Boxed `Send` future returned by [`Frame0Authenticator::authenticate`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Type-erased error returned by Frame-0 authentication and liveness hooks.
pub type Frame0Error = Box<dyn Error + Send + Sync>;

/// Object-safe async tunnel stream passed to [`Frame0Authenticator::authenticate`].
pub trait Frame0Stream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Frame0Stream for T {}

/// Per-connection liveness guard returned by [`Frame0Authenticator::authenticate`].
///
/// When [`SessionLiveness::liveness_interval`] returns `Some(interval)`, the
/// bastion accept loop periodically calls [`SessionLiveness::check_liveness`]
/// and terminates the active relay tunnel as soon as it returns `Err`.
pub trait SessionLiveness: fmt::Debug + Send + Sync {
    /// Optional human-readable summary logged once Frame-0 succeeds.
    fn summary(&self) -> Option<String> {
        None
    }

    /// Optional interval between live revocation/expiry checks on open tunnels.
    fn liveness_interval(&self) -> Option<Duration> {
        None
    }

    /// Re-validates the active session at `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns a [`Frame0Error`] when the session has expired, been revoked, or
    /// its backing revocation state is stale/unavailable.
    fn check_liveness(&self, now_unix: u64) -> Result<(), Frame0Error>;
}

/// Server-side Frame-0 authentication hook run immediately after the Vallum
/// handshake completes and before connecting to the upstream TCP target.
pub trait Frame0Authenticator: fmt::Debug + Send + Sync {
    /// Authenticates `stream` using the completed Vallum `session` metadata
    /// (including `session.suite_id` and `session.transcript`) at `now_unix`.
    fn authenticate<'a>(
        &'a self,
        stream: &'a mut dyn Frame0Stream,
        session: &'a AuthenticatedSession,
        now_unix: u64,
    ) -> BoxFuture<'a, Result<Box<dyn SessionLiveness>, Frame0Error>>;
}
