// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Caller-supplied randomness boundary for deterministic sans-IO state machines.
//!
//! Lower crates (`vallum-core`, `vallum-tunnel`, `vallum-carrier`) hold no RNG,
//! so a test can replay a session byte for byte and the protocol core cannot
//! quietly grow a dependency on a global entropy source. The engine asks for
//! bytes; the caller decides where they come from.

/// A source of unpredictable bytes.
///
/// Implementations must not be predictable to an observer and must not repeat
/// across calls. A deterministic implementation is acceptable **only** in tests,
/// where reproducibility is the point.
pub trait Randomness {
    /// Fill `out` with random bytes.
    fn fill(&mut self, out: &mut [u8]);

    /// One uniformly random `u64`.
    ///
    /// A default built on [`Randomness::fill`], because a uniform byte string is
    /// a uniform integer and a separate method would invite an implementation
    /// that is uniform-looking but biased.
    fn draw_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill(&mut bytes);
        u64::from_le_bytes(bytes)
    }
}

impl<R: Randomness + ?Sized> Randomness for &mut R {
    fn fill(&mut self, out: &mut [u8]) {
        (**self).fill(out);
    }
}

impl<R: Randomness + ?Sized> Randomness for Box<R> {
    fn fill(&mut self, out: &mut [u8]) {
        (**self).fill(out);
    }
}
