// SPDX-License-Identifier: Apache-2.0

//! Host clock and operating-system randomness adapters.
//!
//! The lower protocol crates (`vallum-core`, `vallum-tunnel`) take time and
//! entropy as inputs so they remain deterministic in tests. This module supplies
//! standard-library implementations for production callers.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use vallum_core::Tai64n;
use vallum_tunnel::Clock;
#[cfg(feature = "os-rng")]
use vallum_tunnel::Randomness;

/// Operating-system entropy source backed by `getrandom` (`os-rng` feature).
///
/// Fails closed: if the operating system refuses to provide random bytes, the
/// process aborts immediately rather than exposing predictable keys or partial
/// zero buffers.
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

    /// Draws 32 fresh cryptographic bytes from the operating system.
    #[must_use]
    pub fn seed() -> [u8; 32] {
        let mut out = [0u8; 32];
        Self.fill(&mut out);
        out
    }

    /// Draws a non-zero 32-bit session index.
    #[must_use]
    pub fn session_index() -> u32 {
        loop {
            let mut bytes = [0u8; 4];
            Self.fill(&mut bytes);
            let index = u32::from_be_bytes(bytes);
            if index != 0 {
                return index;
            }
        }
    }
}

#[cfg(feature = "os-rng")]
impl Randomness for OsRng {
    fn fill(&mut self, out: &mut [u8]) {
        if getrandom::fill(out).is_err() {
            eprintln!("vallum-protocol: operating system refused randomness; aborting");
            std::process::abort();
        }
    }
}

/// Host monotonic + wall clock adapter for [`vallum_tunnel::Clock`].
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
    #[must_use]
    pub fn wall_now() -> Tai64n {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(elapsed) => Tai64n::from_unix(elapsed.as_secs(), elapsed.subsec_nanos()),
            Err(_) => Tai64n::ZERO,
        }
    }

    /// Reads both monotonic and wall clocks into a transport [`Clock`].
    #[must_use]
    pub fn now(&self) -> Clock {
        Clock::new(self.monotonic_ms(), Self::wall_now())
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}
