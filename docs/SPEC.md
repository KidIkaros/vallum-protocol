# Vallum Protocol Specification (`v1` Wire Format)

Vallum is a three-message, post-quantum hybrid authenticated key exchange (AKE) and committing AEAD layer-3 tunnel protocol. This document summarizes the frozen `v1` wire specification implemented across [`vallum-core`](../crates/vallum-core), [`vallum-tunnel`](../crates/vallum-tunnel), and [`vallum-carrier`](../crates/vallum-carrier).

For mathematical security reductions, proof obligations, and Tamarin models, see [`docs/proof/`](proof/).

---

## 1. Cryptographic Suites

Every handshake message header binds a 16-bit suite identifier into the transcript. Downgrade across suites is detected because the transcript root feeds all confirmation MACs and transport keys.

| Suite ID | Name | KEM Legs | Combiner | Signatures | AEAD |
|---|---|---|---|---|---|
| `0x0001` | `x25519-sntrup761` | X25519 + sntrup761 | HKDF-SHA3-256 | Ed25519 + Falcon-1024 | ChaCha20-BLAKE3 (256-bit, 24-byte nonce) |
| `0x0002` | `x25519-mlkem768` | X25519 + ML-KEM-768 | HKDF-SHA3-256 | Ed25519 + Falcon-1024 | ChaCha20-BLAKE3 |
| `0x0003` | `x25519-sntrup761-mlkem768` | X25519 + sntrup761 + ML-KEM-768 | HKDF-SHA3-256 | Ed25519 + Falcon-1024 | ChaCha20-BLAKE3 |
| `0x0004` | `x25519-sntrup761-hqc128` | X25519 + sntrup761 + HQC-128 | HKDF-SHA3-256 | Ed25519 + Falcon-1024 | ChaCha20-BLAKE3 |
| `0x0006` | `x25519-sntrup761-hqc128-dual` (**default**) | X25519 + sntrup761 + HQC-128 | Dual-KDF (HKDF-SHA3-512 ⊕ HKDF-BLAKE3) | Ed25519 + Falcon-1024 | ChaCha20-BLAKE3 |
| `0x0007` | `decaf448-sntrup761-hqc128-dual` (opt-in) | decaf448 + sntrup761 + HQC-128 | Dual-KDF (HKDF-SHA3-512 ⊕ HKDF-BLAKE3) | Ed448 + Falcon-1024 | ChaCha20-BLAKE3 |

Suite `0x0005` is intentionally retired and invalid.

---

## 2. Wire Framing & Envelopes

### 2.1 Transport Message Header (`8` bytes)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  version (1)  |  msg_type (1) |         suite_id (2 BE)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      sender_or_receiver_index (4 BE)          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- `version`: `0x01`.
- `msg_type`: `0x01` (`InitHello`), `0x02` (`RespHello`), `0x03` (`InitConf`), `0x04` (`Data`), `0x06` (`CookieReply`). Value `0x07` is reserved for fragmentation envelopes (`segment`).
- Handshake and data messages carry TLV fields (`u16 tag` BE ‖ `u16 len` BE ‖ `value`). Duplicate tags and messages exceeding `16 KiB` (`MAX_HANDSHAKE_MESSAGE` / `MAX_DATA_MESSAGE`) are rejected.

### 2.2 Segmentation Envelope (`01 07`, UDP MTU Protection)

Large PQ handshake payloads (e.g. ~4.6 KiB tri-hybrid `InitHello`) exceed standard IP MTUs and would be dropped by NATs if fragmented at L3. `vallum_carrier::segment` splits oversized messages into UDP-safe fragments prefixed with:

```text
version (1B = 0x01) || type (1B = 0x07) || message_id (4B BE) || offset (2B BE) || total (2B BE) || payload
```

Fragments are treated as completely untrusted until reassembled and authenticated by `mac1` or AEAD verification.

---

## 3. Three-Message Handshake (AKE)

```text
Initiator                                                   Responder
─────────                                                   ─────────
InitHello  ── STATIC_CT (A: init→resp static),
              EPHEMERAL_PK, SEALED_HINT,
              TIMESTAMP, [EPOCH], [PSK_TAG], MAC1/MAC2 ──▶  [admit_handshake -> op A decaps]
           ◀── EPHEMERAL_CT (B: resp→init ephem),
               STATIC_CT (C: resp→init static),
               CONFIRMATION (conf_r), [IDENTITY_SIG],
               [EPOCH], PRE_TAG, MAC1/MAC2               ──  RespHello
InitConf   ── CONFIRMATION (conf_i), [IDENTITY_SIG],
              MAC1/MAC2                                 ──▶ [verify conf_i, sig, commit timestamp]
```

### Key Properties

1. **MEX Randomness Binding:** Encapsulation randomness for static operations **A** and **C** is derived from *both* fresh handshake entropy and the sender's static secret key so an RNG failure or subversion alone cannot leak the shared secret (`docs/proof/eck-pfs-psk.md`).
2. **Pre-decapsulation Admission:** Responders verify `mac1` (and under load `mac2` cookie MAC) *before* invoking any KEM decapsulation (`docs/proof/resp-tag.md`). Initiators verify `PRE_TAG` (keyed by op-A) before decapsulating `RespHello` to block blind DoS decapsulation amplification.
3. **Key Schedule:** Lengths are explicitly framed (`len(part) ‖ part`) before hashing/KDF:
   - `TR1 = H("vallum/tr/init", suite_id ‖ sid_i ‖ epk_i ‖ ct_A ‖ timestamp [‖ epoch_claim])`
   - `TR  = H("vallum/tr/resp", suite_id ‖ TR1 ‖ sid_r ‖ ct_B ‖ ct_C [‖ agreed_epoch])`
   - `ROOT = KDF_combiner(salt = TR, ikm = ss_A ‖ ss_B ‖ ss_C, info = "vallum/kem/v1")`
   - `PSK  = frame([spk_i, spk_r])` mixed with configured PSK (UKS mitigation) -> `KEY`
   - `conf_r = KDF(KEY, TR, "vallum/confirm/resp/v1")`
   - `TR2 = H("vallum/tr/conf", suite_id ‖ TR ‖ conf_r)`
   - `conf_i = KDF(KEY, TR2, "vallum/confirm/init/v1")`
4. **Fail-Closed Hybrid Signatures:** When a peer is configured with a `SignPublicKey`, both classical and `Falcon-1024` signatures over `(domain, TR)` **must** verify (`docs/proof/hybrid-identity.md`): `Ed25519 + Falcon-1024` for suites `0x0001`–`0x0006`, and `Ed448 + Falcon-1024` for Suite `0x0007` (`ADR-0061`). Signature expectation is strictly local configuration and never negotiated on the wire.
5. **Epoch Ratchet:** Forward-secure epochs advance only via fresh 3-message handshakes (`ADR-0019`), never symmetric chaining (`docs/proof/ratchet-pcs.md`). Superseded epochs remain receive-only briefly for in-flight packets and are then zeroized.

---

## 4. Data Plane & Carriers

- **AEAD:** 256-bit committing `ChaCha20-BLAKE3` (`nonce = direction_prefix(16B) ‖ counter(8B BE)`). Header bytes (`8B`) + counter (`8B`) are bound as associated data.
- **Anti-Replay:** 2048-bit sliding-window counter check executed *strictly after* AEAD verification (`docs/proof/committing-aead-multikey.md`).
- **In-band Padding:** Pre-image inside ciphertext carries `u16 BE payload_len ‖ payload ‖ zero_pad`, allowing constant-size or probabilistic `Shaper` state machines without leaking packet lengths (`docs/proof/traffic-shaping.md`).
- **Carrier Framing (`vallum_protocol::carrier`):**
  - `stream`: 2-byte length prefix (`MAX_FRAME = 32 KiB`) and optional HTTP/1.1 `Upgrade: vallum` prelude (`ADR-0026`), wrapped for async I/O by `vallum-tokio`'s `VallumStream`.
  - `lwo`: Lightweight Wire Obfuscation v2 (zero-overhead UDP header XOR masking + handshake length jitter).
  - `ss`: Shadowsocks-style `[24B nonce || ChaCha20-BLAKE3 AEAD(tag="vallum-ss-v1")]` datagram wrapper (`ADR-0057`).

---

## 5. Pasteable Public Identity Format & Frozen Test Vectors

### 5.1 Public Identity Line (`vallum1:`)

Operators and out-of-band provisioning flows exchange peer public keys via a single colon-delimited UTF-8 line implemented in `vallum-core` (`PeerIdentity::to_public_line` / `PeerIdentity::from_public_line`):

```text
vallum1:<4-hex-suite-id>:<kem-public-hex>:<signing-public-hex | ->
```

- `vallum1`: fixed format tag ([`PUBLIC_LINE_TAG`](../crates/vallum-core/src/identity.rs)).
- `<4-hex-suite-id>`: lowercase zero-padded 16-bit suite identifier (`0001`, `0002`, `0003`, `0004`, `0006`, `0007`).
- `<kem-public-hex>`: non-empty hex-encoded static KEM public key.
- `<signing-public-hex | ->`: non-empty hex-encoded hybrid signing public key when signatures are required (P3), or literal `-` for KEM-only (P1).
- Decoders strip all Unicode whitespace before splitting on `:` so terminal/TOML line-wrapping round-trips losslessly.

### 5.2 Known Answer Tests (KAT)

Deterministic cross-suite test vectors covering `vallum1:` public lines, all three handshake messages (`InitHello`, `RespHello`, `InitConf`), transcript hashes, session keys, confirmation tags, and first encrypted `Data` packets for suites `0x0001`–`0x0004`, `0x0006`, and `0x0007` are frozen in [`docs/vectors/v1.json`](vectors/v1.json) and verified continuously by [`crates/vallum-protocol-tests/tests/vectors.rs`](../crates/vallum-protocol-tests/tests/vectors.rs). Vector format v2 additionally covers the signing surface: per-suite runs with signing identities freeze the deterministic surface byte-exactly (signing-bearing public lines, the signature-free `InitHello`) and pin the exact wire lengths of the nonce-randomized signed messages (`RespHello`, `InitConf`), since signature bytes themselves are non-reproducible by design; live relational assertions (both signatures verify, transcripts/keys agree, data roundtrips) run on every verification pass.
