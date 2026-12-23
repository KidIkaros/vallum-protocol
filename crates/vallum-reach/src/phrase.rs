// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! 3-word Reach pairing phrases and rotating blinded rendezvous slots.

use core::fmt;

use vallum_crypto::{frame, scrub, CryptoSuite, Randomness};

use crate::ReachError;

/// Default blinded slot rotation window (10 minutes).
pub const EPOCH_WINDOW_SECS: u64 = 600;

/// Minimum numeric prefix for a human-entered Reach phrase.
pub const MIN_CHANNEL: u8 = 1;
/// Maximum numeric prefix for a human-entered Reach phrase.
pub const MAX_CHANNEL: u8 = 99;

/// Domain separation labels for slot and Auto-Reach CPace secret derivation.
const SLOT_DOMAIN: &[u8] = b"vallum:reach:slot:v1";
const AUTO_SLOT_DOMAIN: &[u8] = b"vallum:reach:auto:slot:v1";
const AUTO_PAKE_DOMAIN: &[u8] = b"vallum:reach:auto:pake:v1";

/// A human-spoken 3-token Reach phrase (`<channel>-<word1>-<word2>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachPhrase {
    /// Channel number (`1..=99`).
    pub channel: u8,
    /// First dictionary word.
    pub word1: &'static str,
    /// Second dictionary word.
    pub word2: &'static str,
}

impl fmt::Display for ReachPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}-{}", self.channel, self.word1, self.word2)
    }
}

/// Blinded mailbox address and password-related string (`PRS`) used by the
/// current CPace pairing exchange.
///
/// For human phrases the PRS is the exact canonical lowercase phrase
/// (`NN-word1-word2`). For zero-prompt Auto-Reach it is a window-bound
/// high-entropy secret derived from the ADR-0055 root secret. The value is
/// zeroized on drop and never sent to the rendezvous server.
#[derive(Clone, PartialEq, Eq)]
pub struct SlotCredentials {
    /// Unlinkable 32-byte mailbox identifier sent to the rendezvous server.
    pub slot_id: [u8; 32],
    pake_prs: Vec<u8>,
}

impl SlotCredentials {
    /// Password-related string input for the CPace exchange.
    pub fn pake_prs(&self) -> &[u8] {
        &self.pake_prs
    }
}

impl Drop for SlotCredentials {
    fn drop(&mut self) {
        scrub(&mut self.pake_prs);
    }
}

impl fmt::Debug for SlotCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotCredentials")
            .field("slot_id", &self.slot_id)
            .field("pake_prs", &"[REDACTED]")
            .finish()
    }
}

/// Compute the epoch window bucket for a Unix timestamp (`unix_secs / 600`).
pub const fn epoch_window(unix_secs: u64) -> u64 {
    unix_secs / EPOCH_WINDOW_SECS
}

/// Sample a fresh `<1..=99>-<word1>-<word2>` pairing phrase (~22.6 bits + live PAKE/KEM).
///
/// The channel uses rejection sampling: reducing a byte modulo 99 would make
/// channels `1..=58` slightly more likely than `59..=99` because 256 is not a
/// multiple of 99. Values `198..=255` are redrawn so every channel has exactly
/// two accepted byte representatives. The two word positions index a 256-word
/// list directly and are already unbiased.
pub fn generate_phrase(rng: &mut dyn Randomness) -> ReachPhrase {
    const CHANNEL_ACCEPT_BELOW: u8 = 198; // 2 * 99, the largest multiple of 99 below 256

    let channel = loop {
        let mut byte = [0u8; 1];
        rng.fill(&mut byte);
        if byte[0] < CHANNEL_ACCEPT_BELOW {
            let channel = (byte[0] % MAX_CHANNEL) + MIN_CHANNEL;
            scrub(&mut byte);
            break channel;
        }
        scrub(&mut byte);
    };
    let mut raw = [0u8; 2];
    rng.fill(&mut raw);
    let word1 = WORDLIST[raw[0] as usize];
    let word2 = WORDLIST[raw[1] as usize];
    scrub(&mut raw);
    ReachPhrase {
        channel,
        word1,
        word2,
    }
}

/// Parse a user-entered pairing phrase (`42-amber-falcon` or whitespace trimmed).
pub fn parse_phrase(input: &str) -> Result<ReachPhrase, ReachError> {
    let trimmed = input.trim().to_ascii_lowercase();
    let mut parts = trimmed.split('-');
    let ch_str = parts
        .next()
        .ok_or(ReachError::InvalidPhrase("missing channel number"))?;
    let w1 = parts
        .next()
        .ok_or(ReachError::InvalidPhrase("missing first word"))?;
    let w2 = parts
        .next()
        .ok_or(ReachError::InvalidPhrase("missing second word"))?;
    if parts.next().is_some() {
        return Err(ReachError::InvalidPhrase("expected <num>-<word>-<word>"));
    }
    let channel: u8 = ch_str
        .parse()
        .map_err(|_| ReachError::InvalidPhrase("invalid channel number"))?;
    if !(MIN_CHANNEL..=MAX_CHANNEL).contains(&channel) {
        return Err(ReachError::InvalidPhrase("channel must be 1..=99"));
    }
    let word1 = lookup_word(w1).ok_or(ReachError::InvalidPhrase("unknown first word"))?;
    let word2 = lookup_word(w2).ok_or(ReachError::InvalidPhrase("unknown second word"))?;
    Ok(ReachPhrase {
        channel,
        word1,
        word2,
    })
}

/// Look up a single wordlist word by value (case-sensitive lowercase).
pub fn lookup_word(word: &str) -> Option<&'static str> {
    WORDLIST.iter().copied().find(|&w| w == word)
}

/// Derive a rotating blinded rendezvous slot and CPace PRS from a 3-word phrase.
///
/// The PRS intentionally does not include the window: rotation and rendezvous
/// unlinkability are supplied by `slot_id`, which CPace also uses as its `sid`.
pub fn derive_phrase_slot(
    suite: &dyn CryptoSuite,
    phrase: &ReachPhrase,
    window: u64,
) -> Result<SlotCredentials, ReachError> {
    let canonical = phrase.to_string().into_bytes();
    let win_bytes = window.to_be_bytes();
    let slot_input = frame(&[&canonical, &win_bytes]);
    let slot_id = suite.hash(SLOT_DOMAIN, &slot_input);

    Ok(SlotCredentials {
        slot_id,
        pake_prs: canonical,
    })
}

/// Derive a zero-prompt Own-Device Auto-Reach slot and window-bound CPace PRS
/// from an ADR-0055 32-byte root secret.
pub fn derive_auto_slot(
    suite: &dyn CryptoSuite,
    root_secret: &[u8; 32],
    window: u64,
) -> Result<SlotCredentials, ReachError> {
    let win_bytes = window.to_be_bytes();
    let mut slot_id = [0u8; 32];
    suite.kdf(&win_bytes, root_secret, AUTO_SLOT_DOMAIN, &mut slot_id)?;
    let mut pake_prs = vec![0u8; 32];
    suite.kdf(&win_bytes, root_secret, AUTO_PAKE_DOMAIN, &mut pake_prs)?;
    Ok(SlotCredentials { slot_id, pake_prs })
}

/// Look up a word by byte index (used for 2-word visual confirmation sparks).
pub const fn word_at(idx: u8) -> &'static str {
    WORDLIST[idx as usize]
}

/// 256 short, distinct, phonetically clear lowercase English nouns/adjectives.
pub const WORDLIST: [&str; 256] = [
    "acorn", "agate", "alder", "amber", "anchor", "anise", "anvil", "apple", "apron", "arch",
    "arrow", "aspen", "aster", "atlas", "atoll", "attic", "aurora", "autumn", "badge", "basalt",
    "basin", "beacon", "beech", "birch", "bison", "blade", "blaze", "bloom", "bluff", "board",
    "bolt", "bough", "boulder", "bower", "brace", "braid", "bramble", "brass", "breeze", "brick",
    "bridge", "brine", "brook", "brush", "bucket", "buckler", "bud", "bugle", "cairn", "canary",
    "candle", "cannon", "canoe", "canopy", "canyon", "cape", "cardinal", "cargo", "carver",
    "cascade", "castle", "cedar", "cellar", "chalk", "chapel", "charter", "chasm", "cherry",
    "chestnut", "chime", "chisel", "cinder", "cipher", "citadel", "clay", "cliff", "cloak",
    "clock", "clover", "cobalt", "cobble", "comet", "compass", "copper", "coral", "cord", "cork",
    "cornet", "cougar", "cove", "cradle", "crane", "creek", "crest", "cricket", "crimson",
    "crocus", "crown", "crystal", "current", "cypress", "dagger", "daisy", "damson", "dawn",
    "delta", "depot", "desert", "dew", "diamond", "dinghy", "dock", "dolmen", "dolphin", "dome",
    "dove", "dragon", "drift", "drum", "dune", "dusk", "eagle", "easel", "echo", "eddy", "elder",
    "elm", "ember", "emerald", "enclave", "engine", "equinox", "ermine", "estuary", "ether",
    "falcon", "fern", "ferry", "field", "fig", "finch", "fjord", "flame", "flannel", "flax",
    "fleece", "flint", "float", "flora", "flute", "foothill", "forest", "forge", "fossil",
    "fountain", "fox", "frame", "frost", "gable", "galley", "garden", "garnet", "gate", "gazebo",
    "gecko", "geyser", "glacier", "glade", "glass", "glint", "globe", "granite", "grape", "gravel",
    "grotto", "grove", "gull", "harbor", "harp", "harvest", "haven", "hawk", "hazel", "hearth",
    "heather", "helix", "helm", "hemlock", "heron", "hickory", "hilltop", "hollow", "horizon",
    "horn", "hound", "indigo", "inlet", "iris", "iron", "island", "ivory", "ivy", "jacket", "jade",
    "jaguar", "jasper", "javelin", "jay", "jet", "juniper", "kayak", "keel", "kestrel", "kettle",
    "key", "kiln", "kite", "knoll", "lagoon", "larch", "lark", "latch", "lantern", "laurel",
    "lava", "leaf", "ledge", "lemon", "leopard", "lichen", "lilac", "linden", "linen", "linnet",
    "lizard", "lock", "lodge", "loft", "loom", "lotus", "lumber", "lunar", "lute", "lynx", "lyre",
    "magnet", "magpie", "maple", "meadow", "mesa", "mist", "moss", "myrtle", "nebula", "oak",
    "olive",
];
