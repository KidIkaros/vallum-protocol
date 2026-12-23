// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Host clock, operating-system randomness, and thin runtime edge adapter.
//!
//! Lower protocol crates (`vallum-core`, `vallum-tunnel`, `vallum-carrier`) take
//! time and entropy as explicit inputs so they remain deterministic and
//! replayable in tests. This module supplies standard-library adapters at the
//! edge.

#[cfg(feature = "os-rng")]
use core::num::NonZeroU32;
#[cfg(all(feature = "os-rng", feature = "tunnel"))]
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use vallum_core::Tai64n;
#[cfg(all(feature = "os-rng", feature = "tunnel"))]
use vallum_crypto::CryptoSuite;
#[cfg(feature = "os-rng")]
use vallum_crypto::Randomness;
#[cfg(feature = "tunnel")]
use vallum_tunnel::Clock;
#[cfg(all(feature = "os-rng", feature = "tunnel"))]
use vallum_tunnel::{Action, Device, Event, PeerConfig};

use crate::error::ClockError;
#[cfg(feature = "os-rng")]
use crate::error::EntropyError;
#[cfg(all(feature = "os-rng", feature = "tunnel"))]
use crate::error::Error;
#[cfg(all(feature = "os-rng", feature = "tunnel"))]
use crate::identity::StaticIdentity;

/// Operating-system entropy source backed by `getrandom` (`os-rng` feature).
///
/// High-level methods (`try_fill`, `seed`, `session_index`) return
/// [`EntropyError`] on failure. The infallible [`Randomness`] implementation
/// required by sans-IO state machines panics rather than exposing zeroed key
/// material if the operating system refuses randomness.
#[cfg(feature = "os-rng")]
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRng;

#[cfg(feature = "os-rng")]
impl OsRng {
    /// Creates an [`OsRng`] handle.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Fills `out` with fresh operating-system randomness.
    ///
    /// # Errors
    ///
    /// Returns [`EntropyError`] if `getrandom` fails.
    pub fn try_fill(out: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::fill(out)
            .map_err(|err| EntropyError::new(format!("OS randomness failed: {err}")))
    }

    /// Draws 32 fresh cryptographic bytes from the operating system.
    ///
    /// # Errors
    ///
    /// Returns [`EntropyError`] if `getrandom` fails.
    pub fn seed() -> Result<[u8; 32], EntropyError> {
        let mut out = [0u8; 32];
        Self::try_fill(&mut out)?;
        Ok(out)
    }

    /// Draws a non-zero 32-bit session index.
    ///
    /// # Errors
    ///
    /// Returns [`EntropyError`] if `getrandom` fails.
    pub fn session_index() -> Result<NonZeroU32, EntropyError> {
        loop {
            let mut bytes = [0u8; 4];
            Self::try_fill(&mut bytes)?;
            if let Some(index) = NonZeroU32::new(u32::from_be_bytes(bytes)) {
                return Ok(index);
            }
        }
    }
}

#[cfg(feature = "os-rng")]
impl Randomness for OsRng {
    fn fill(&mut self, out: &mut [u8]) {
        if let Err(err) = Self::try_fill(out) {
            panic!("vallum-protocol: {err}");
        }
    }
}

/// Host monotonic + wall clock adapter for [`Tai64n`] and transport clocks.
#[derive(Debug, Clone)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// Anchors the monotonic clock at the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }

    /// Returns elapsed monotonic milliseconds since this clock was created.
    #[must_use]
    pub fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Reads the current wall clock as a [`Tai64n`] stamp.
    ///
    /// # Errors
    ///
    /// Returns [`ClockError`] if the system clock precedes the UNIX epoch.
    pub fn try_wall_now() -> Result<Tai64n, ClockError> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|err| ClockError::new(format!("system clock precedes UNIX epoch: {err}")))?;
        Ok(Tai64n::from_unix(elapsed.as_secs(), elapsed.subsec_nanos()))
    }

    /// Reads both monotonic and wall clocks into a transport [`Clock`] (`tunnel` feature).
    ///
    /// # Errors
    ///
    /// Returns [`ClockError`] if the system clock precedes the UNIX epoch.
    #[cfg(feature = "tunnel")]
    pub fn try_now(&self) -> Result<Clock, ClockError> {
        Ok(Clock::new(self.monotonic_ms(), Self::try_wall_now()?))
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

/// Thin edge adapter driving a pure sans-IO [`Device`] with [`SystemClock`] and [`OsRng`]
/// (`os-rng` + `tunnel` features).
///
/// Unlike a stateful wrapper that traps [`Device`] inside itself, [`HostRuntime`]
/// leaves the caller in direct ownership of the [`Device`] state machine so
/// deterministic replay and event-loop integration remain unobstructed.
#[cfg(all(feature = "os-rng", feature = "tunnel"))]
#[derive(Debug, Clone, Default)]
pub struct HostRuntime {
    clock: SystemClock,
    rng: OsRng,
}

#[cfg(all(feature = "os-rng", feature = "tunnel"))]
impl HostRuntime {
    /// Creates a new [`HostRuntime`] anchored at the current monotonic instant.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Constructs a new [`Device`] seeded by [`OsRng`] and anchored at this runtime's clock.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] if peers duplicate identities or claim overlapping prefixes.
    pub fn create_device(
        &mut self,
        suite: impl Into<Arc<dyn CryptoSuite>>,
        identity: StaticIdentity,
        peers: Vec<PeerConfig>,
    ) -> Result<Device, Error> {
        let now_ms = self.clock.monotonic_ms();
        Ok(Device::new(
            suite.into(),
            identity,
            peers,
            &mut self.rng,
            now_ms,
        )?)
    }

    /// Feeds one [`Event`] into `device` using the current [`SystemClock`] and [`OsRng`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Clock`] if the host wall clock precedes the UNIX epoch.
    pub fn step(&mut self, device: &mut Device, event: Event) -> Result<Vec<Action>, Error> {
        let now = self.clock.try_now()?;
        Ok(device.handle(now, event, &mut self.rng))
    }

    /// Advances timers, retransmissions, keepalives, and shaper schedules on `device`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Clock`] if the host wall clock precedes the UNIX epoch.
    pub fn poll(&mut self, device: &mut Device) -> Result<Vec<Action>, Error> {
        self.step(device, Event::Tick)
    }

    /// Borrows the underlying [`SystemClock`].
    #[must_use]
    pub fn clock(&self) -> &SystemClock {
        &self.clock
    }

    /// Mutably borrows the underlying [`OsRng`].
    pub fn rng_mut(&mut self) -> &mut OsRng {
        &mut self.rng
    }
}
