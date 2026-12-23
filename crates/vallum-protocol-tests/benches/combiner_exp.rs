// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! EXPERIMENTAL — benchmark-only combiner variants.
//!
//! This harness exists to answer one question with evidence: what does the
//! combiner primitive choice cost, and would a BLAKE3 funnel — 256-bit or a
//! 512-bit XOF variant — be meaningfully faster than the shipped `0x0006`
//! dual combiner?
//!
//! Nothing here is wire-admitted, registered, or adoptable:
//!
//! - no suite id is assigned (the dead `0x0005` stays dead; `0x0007` does not
//!   exist — ids are the *last* step of adoption, never the first step of
//!   experimentation);
//! - the constructions live only in this bench crate, which never links into
//!   a shipped binary;
//! - `parse_suite`, `Suite::from_id`, keygen, and every production path
//!   are untouched, so the ADR-0054 freeze surface is unchanged.
//!
//! Constructions measured:
//!
//! - `hkdf_blake3_256`: RFC 5869 over HMAC-BLAKE3-256 — the construction the
//!   SDK already uses for the BLAKE3 channel of the `0x0006` dual combiner,
//!   re-implemented here because the test-boundary doctrine keeps this crate
//!   from naming SDK internals. As a single-channel funnel this is the
//!   retired-`0x0005` concept.
//! - `hkdf_blake3_512`: the same envelope over HMAC-BLAKE3-XOF-64 — BLAKE3's
//!   extendable output squeezed to 64 bytes as the hash inside HMAC. Not a
//!   standardized construction; measured because the operator asked what it
//!   costs, not because width is a security upgrade (it is not one at these
//!   sizes).
//!
//! Both handshake wrappers report suite id `0x0006` so wire shapes and
//! transcripts are byte-identical across the matrix — the *only* variable is
//! the combiner primitive.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use vallum_core::{
    initiator_hello, initiator_process_resp, responder_process_conf, responder_process_init,
    PeerIdentity, StaticIdentity,
};
use vallum_crypto::{
    AeadError, CryptoSuite, Encapsulation, KdfError, KemError, KemPublicKey, KemRole, KemSecretKey,
    LegKind, PakeError, PakeGroup, PakeRole, PakeSession, SharedSecret, SigError, SignPublicKey,
    SignSecretKey, WireSizes, KEM_ENCAPS_RANDOMNESS, PAKE_RANDOMNESS,
};
use vallum_crypto_sdk::Suite;

// ── experimental constructions (bench-local, unadopted) ─────────────────────

/// BLAKE3 XOF squeezed to `out.len()` bytes — the "hash" inside the HMAC
/// envelope. For `out.len() == 32` this is plain BLAKE3; for 64 it is the
/// experimental BLAKE3-XOF-64.
fn blake3_xof(chunks: &[&[u8]], out: &mut [u8]) {
    let mut hasher = blake3::Hasher::new();
    for chunk in chunks {
        hasher.update(chunk);
    }
    let mut reader = hasher.finalize_xof();
    reader.fill(out);
}

/// HMAC over BLAKE3's XOF, 64-byte block size per the BLAKE3 spec. `width` is
/// the hash output length the envelope is parameterized with: 32 reproduces
/// the SDK's existing HMAC-BLAKE3, 64 is the experimental variant.
fn hmac_blake3_xof(key: &[u8], data: &[u8], width: usize, out: &mut [u8]) {
    debug_assert_eq!(out.len(), width);
    const BLOCK: usize = 64;
    const IPAD: u8 = 0x36;
    const OPAD: u8 = 0x5c;

    // Keys longer than the block size are compressed by the hash first, per
    // RFC 2104. Combiner inputs here never reach this path (the salt key is a
    // 32-byte transcript hash), but the construction is written correctly.
    let mut key_padded = [0u8; BLOCK];
    if key.len() > BLOCK {
        let mut compressed = vec![0u8; width];
        blake3_xof(&[key], &mut compressed);
        key_padded[..width].copy_from_slice(&compressed);
    } else {
        key_padded[..key.len()].copy_from_slice(key);
    }

    let mut inner_key = [0u8; BLOCK];
    let mut outer_key = [0u8; BLOCK];
    for i in 0..BLOCK {
        inner_key[i] = key_padded[i] ^ IPAD;
        outer_key[i] = key_padded[i] ^ OPAD;
    }

    let mut inner_hash = vec![0u8; width];
    blake3_xof(&[&inner_key, data], &mut inner_hash);
    blake3_xof(&[&outer_key, &inner_hash], out);
}

/// HKDF (RFC 5869) over HMAC-BLAKE3-XOF with hash width `WIDTH`. Extract PRK
/// is `WIDTH` bytes; expand rounds produce `WIDTH` bytes each.
fn hkdf_blake3_xof<const WIDTH: usize>(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    out: &mut [u8],
) -> Result<(), KdfError> {
    if out.is_empty() || out.len() > 255 * WIDTH {
        return Err(KdfError::new("invalid HKDF-BLAKE3-XOF output length"));
    }
    let salt = salt.unwrap_or(&[]);

    let mut prk = vec![0u8; WIDTH];
    hmac_blake3_xof(salt, ikm, WIDTH, &mut prk);

    let mut t_prev: Vec<u8> = Vec::new();
    let mut written = 0usize;
    let mut counter = 0u8;
    while written < out.len() {
        counter = counter
            .checked_add(1)
            .ok_or_else(|| KdfError::new("HKDF-BLAKE3-XOF output too long"))?;
        let mut input = Vec::with_capacity(t_prev.len() + info.len() + 1);
        input.extend_from_slice(&t_prev);
        input.extend_from_slice(info);
        input.push(counter);
        let mut t_i = vec![0u8; WIDTH];
        hmac_blake3_xof(&prk, &input, WIDTH, &mut t_i);

        let take = (out.len() - written).min(WIDTH);
        out[written..written + take].copy_from_slice(&t_i[..take]);
        written += take;
        t_prev = t_i;
    }

    vallum_crypto::scrub(&mut prk);
    Ok(())
}

/// The single-channel funnel shapes under test: the retired-`0x0005` concept
/// at 256 bits, and the operator's 512-bit XOF question.
#[derive(Clone, Copy)]
enum ExpCombiner {
    Blake3Only256,
    Blake3Only512,
}

fn exp_combiner(
    mode: ExpCombiner,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), KdfError> {
    // Distinct experimental framing so nothing in this harness can collide
    // with a production label even accidentally.
    match mode {
        ExpCombiner::Blake3Only256 => {
            let framed = vallum_crypto::frame(&[b"vallum/exp/combiner/blake3-256-only", info]);
            hkdf_blake3_xof::<32>(ikm, Some(salt), &framed, out)
        }
        ExpCombiner::Blake3Only512 => {
            let framed = vallum_crypto::frame(&[b"vallum/exp/combiner/blake3-512-only", info]);
            hkdf_blake3_xof::<64>(ikm, Some(salt), &framed, out)
        }
    }
}

// ── wrapper suite: production 0x0006 in every respect except the combiner ──

struct ExpSuite {
    inner: Suite,
    mode: ExpCombiner,
}

impl PakeGroup for ExpSuite {
    fn pake_start(
        &self,
        role: PakeRole,
        prs: &[u8],
        ci: &[u8],
        sid: &[u8],
        randomness: &[u8; PAKE_RANDOMNESS],
    ) -> Result<Box<dyn PakeSession>, PakeError> {
        self.inner.pake_start(role, prs, ci, sid, randomness)
    }
}

impl CryptoSuite for ExpSuite {
    fn suite_id(&self) -> u16 {
        // Identical id — hence identical wire shape and transcript — so the
        // combiner primitive is the only variable in the handshake matrix.
        self.inner.suite_id()
    }

    fn sizes(&self) -> WireSizes {
        self.inner.sizes()
    }

    fn leg_kinds(&self) -> &'static [LegKind] {
        self.inner.leg_kinds()
    }

    fn kem_keygen(
        &self,
        seed: &[u8; 32],
        role: KemRole,
    ) -> Result<(KemPublicKey, KemSecretKey), KemError> {
        self.inner.kem_keygen(seed, role)
    }

    fn kem_encaps(
        &self,
        pk: &KemPublicKey,
        randomness: &[u8; KEM_ENCAPS_RANDOMNESS],
    ) -> Result<Encapsulation, KemError> {
        self.inner.kem_encaps(pk, randomness)
    }

    fn kem_decaps(
        &self,
        sk: &KemSecretKey,
        ciphertext: &[u8],
    ) -> Result<Vec<SharedSecret>, KemError> {
        self.inner.kem_decaps(sk, ciphertext)
    }

    fn kdf(&self, salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
        self.inner.kdf(salt, ikm, info, out)
    }

    fn kdf_combiner(
        &self,
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        exp_combiner(self.mode, salt, ikm, info, out)
    }

    fn hash(&self, domain: &[u8], data: &[u8]) -> [u8; 32] {
        self.inner.hash(domain, data)
    }

    fn aead_seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 24],
        ad: &[u8],
        pt: &[u8],
    ) -> Result<Vec<u8>, AeadError> {
        self.inner.aead_seal(key, nonce, ad, pt)
    }

    fn aead_open(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 24],
        ad: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>, AeadError> {
        self.inner.aead_open(key, nonce, ad, ct)
    }

    fn sign_keygen(&self, seed: &[u8; 32]) -> Result<(SignPublicKey, SignSecretKey), SigError> {
        self.inner.sign_keygen(seed)
    }

    fn sign(&self, sk: &SignSecretKey, msg: &[u8]) -> Result<Vec<u8>, SigError> {
        self.inner.sign(sk, msg)
    }

    fn verify(&self, pk: &SignPublicKey, msg: &[u8], sig: &[u8]) -> bool {
        self.inner.verify(pk, msg, sig)
    }
}

// ── microbenchmark: the combiner at production-shaped inputs ────────────────

/// Production-realistic combiner inputs: 32-byte transcript-hash salt, 96
/// bytes of concatenated leg secrets (three 32-byte legs), a framed label,
/// 32-byte output.
fn combiner_inputs() -> ([u8; 32], [u8; 96], Vec<u8>, [u8; 32]) {
    let salt = [0x42; 32];
    let mut ikm = [0u8; 96];
    for (i, b) in ikm.iter_mut().enumerate() {
        *b = i as u8;
    }
    let info = vallum_crypto::frame(&[b"vallum/kem/v1"]);
    (salt, ikm, info, [0u8; 32])
}

fn bench_combiner_micro(c: &mut Criterion) {
    let (salt, ikm, info, _) = combiner_inputs();
    let mut group = c.benchmark_group("combiner_exp/micro");

    let s4 = Suite::from_id(0x0004).expect("0x0004 compiled in");
    let s6 = Suite::from_id(0x0006).expect("0x0006 compiled in");

    group.bench_function("prod-0x0004-single-hkdf-sha3_256", |b| {
        b.iter_batched(
            || [0u8; 32],
            |mut out| {
                s4.kdf_combiner(
                    black_box(&salt),
                    black_box(&ikm),
                    black_box(&info),
                    &mut out,
                )
                .expect("combiner");
                black_box(out)
            },
            BatchSize::SmallInput,
        );
    });

    group.bench_function("prod-0x0006-dual-sha3_512-xor-blake3_256", |b| {
        b.iter_batched(
            || [0u8; 32],
            |mut out| {
                s6.kdf_combiner(
                    black_box(&salt),
                    black_box(&ikm),
                    black_box(&info),
                    &mut out,
                )
                .expect("combiner");
                black_box(out)
            },
            BatchSize::SmallInput,
        );
    });

    group.bench_function("exp-blake3-256-only", |b| {
        b.iter_batched(
            || [0u8; 32],
            |mut out| {
                exp_combiner(
                    ExpCombiner::Blake3Only256,
                    black_box(&salt),
                    black_box(&ikm),
                    black_box(&info),
                    &mut out,
                )
                .expect("combiner");
                black_box(out)
            },
            BatchSize::SmallInput,
        );
    });

    group.bench_function("exp-blake3-512-only", |b| {
        b.iter_batched(
            || [0u8; 32],
            |mut out| {
                exp_combiner(
                    ExpCombiner::Blake3Only512,
                    black_box(&salt),
                    black_box(&ikm),
                    black_box(&info),
                    &mut out,
                )
                .expect("combiner");
                black_box(out)
            },
            BatchSize::SmallInput,
        );
    });

    group.finish();
}

// ── full-handshake matrix: only the combiner varies ─────────────────────────

const TIMESTAMP: [u8; 12] = [
    0x40, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78,
];

const I_STATIC: [u8; 32] = [0x11; 32];
const R_STATIC: [u8; 32] = [0x22; 32];
const I_SEED: [u8; 32] = [0x33; 32];
const R_SEED: [u8; 32] = [0x44; 32];

fn bench_full_exchange(c: &mut Criterion) {
    let mut group = c.benchmark_group("combiner_exp/full_exchange");

    let s6 = Suite::from_id(0x0006).expect("0x0006 compiled in");
    let s4 = Suite::from_id(0x0004).expect("0x0004 compiled in");

    // (label, suite as trait object). All four share identical legs, wire
    // shapes, and transcripts; production suites appear as themselves.
    let variants: Vec<(&str, Box<dyn CryptoSuite>)> = vec![
        ("prod-0x0004-single-sha3_256", Box::new(s4)),
        ("prod-0x0006-dual", Box::new(s6)),
        (
            "exp-blake3-256-only",
            Box::new(ExpSuite {
                inner: s6,
                mode: ExpCombiner::Blake3Only256,
            }),
        ),
        (
            "exp-blake3-512-only",
            Box::new(ExpSuite {
                inner: s6,
                mode: ExpCombiner::Blake3Only512,
            }),
        ),
    ];

    for (label, suite) in &variants {
        let suite: &dyn CryptoSuite = suite.as_ref();
        let initiator = StaticIdentity::generate(suite, &I_STATIC).expect("initiator");
        let responder = StaticIdentity::generate(suite, &R_STATIC).expect("responder");
        let i_peer = PeerIdentity::from_identity(&initiator);
        let r_peer = PeerIdentity::from_identity(&responder);

        group.bench_function(*label, |b| {
            b.iter(|| {
                let (ih, state) =
                    initiator_hello(suite, &initiator, &r_peer, 1, TIMESTAMP, &I_SEED)
                        .expect("hello");
                let (rh, r_state) =
                    responder_process_init(suite, &responder, &i_peer, &ih, 2, &R_SEED)
                        .expect("response");
                let (ic, _i_keys) =
                    initiator_process_resp(suite, state, &initiator, &rh).expect("process");
                black_box(responder_process_conf(suite, r_state, &ic).expect("confirm"));
            });
        });
    }

    group.finish();
}

fn benches(c: &mut Criterion) {
    bench_combiner_micro(c);
    bench_full_exchange(c);
}

criterion_group! {
    name = combiner_exp;
    config = Criterion::default().sample_size(20);
    targets = benches
}
criterion_main!(combiner_exp);
