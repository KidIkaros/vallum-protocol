# Verification roadmap — what the symbolic assurance covers, and what it should cover next

**Status:** scoping analysis — agent-drafted, pending operator review. Decides
nothing by itself; it exists so the next verification tranche is chosen with
the inventory in view rather than by enthusiasm.
**Depends on:** everything it inventories — [`tamarin.md`](tamarin.md),
[`eck-pfs-psk.md`](eck-pfs-psk.md), [`ratchet-pcs.md`](ratchet-pcs.md),
[`resp-tag.md`](resp-tag.md), [`hybrid-identity.md`](hybrid-identity.md),
[`committing-aead-multikey.md`](committing-aead-multikey.md), and the
ADR-0064/0065/0068/0069 migration-evidence series.
**Code change:** none.

---

## 1. The inventory — what is already established, honestly read

Assurance artefacts accumulate silently in this repository, so the first job
of a roadmap is to say what is *done* — because the natural next-step answer
("verify the handshake") has been obsolete since the Tamarin obligation closed.

| Artefact | What it establishes | What it does not |
|---|---|---|
| [`tamarin/vallum.spthy`](tamarin/vallum.spthy) — 8 lemmas, verified | symbolic agreement (both directions, injective), clean-session key secrecy, PFS, epoch-root independence for the three-message AKE | computational security; the full eCK game (no ephemeral-reveal oracle); anything outside the handshake+epoch axis |
| [`tamarin/psk_tag.spthy`](tamarin/psk_tag.spthy) — 3 lemmas, verified | configured-PSK admission blocks blind DoS decapsulation; timestamp replay accepted at most once | cookies, the mac1/mac2 surface generally, cost arguments |
| P1 adaptation ([`eck-pfs-psk.md`](eck-pfs-psk.md)) | the paper-proof skeleton mapped onto the actual exchange, deviations named and adjudicated | it is not machine-checked, and says so |
| P0 combiner obligation | the hybrid-combiner lemma as an assumption surface | unproven by any artefact in this repository — academic-cryptographer territory, out of realistic project scope without collaboration |
| P2/P3/P4/P6.8 gate documents | committing-AEAD boundary behaviour, fail-closed hybrid signatures, ratchet PCS rationale, pre-decapsulation admission | each is explicit about which half is test-frozen and which is primitive assumption |
| Constant-time measurement (DudeCT) | the AEAD/tag comparisons measured clean, including the false positive it caught | measurement, not proof — a point result on one host class |
| Frozen KAT vectors, all suites | byte-exact wire determinism across implementations, forever | nothing about adversaries |
| sans-io state machine tests | the migration/freshness/consent machines' *intra-machine* logic (11+15 tests in `migration.rs`/`freshness.rs` alone) | nothing about adversarial interaction — a correct machine can still be a deceived one |

The shape of the coverage, stated plainly: **the data-plane handshake is
symbolically verified; everything that makes vallum vallum is not.** The
enrolment ceremony and the roaming machinery — the two properties the
positioning analysis identifies as the differentiators — have no adversarial
verification at all. Their correctness rests on implementation tests, which
answer "does the machine do what I wrote" and cannot answer "can an attacker
make the machine do what I did not intend".

## 2. The unverified surface, ranked by where a flaw would hurt

### T1 — the Reach enrolment exchange (VRC3, CPace + hybrid KEM)

`crates/vallum-reach/src/exchange.rs` — 956 lines, zero adversarial analysis.

This is the highest-value target, for two reasons. It is the enrolment story —
the only decentralized zero-trust enrolment design in the space, per the
positioning analysis — so a flaw here is a flaw in the product's reason to
exist. And it is cryptographically non-trivial in exactly the way symbolic
tools are good at attacking: a three-message authenticated exchange composing
a PAKE with hybrid KEMs, encrypted payloads, capability negotiation, and
candidate advertisement.

The tractable symbolic questions:

- **Mutual authentication binding.** Does completion imply both parties hold
  the same session key and the same view of the peer's identity line — the
  agreement properties the handshake model already demonstrates for the
  tunnel AKE?
- **Capability and candidate integrity.** Can a man-in-the-middle rewrite the
  requested capability or the advertised candidates without detection? This
  is a downgrade question, and it is the one with operational teeth: an
  attacker who can silently narrow `Exit` to `MeshOnly`, or strip candidates,
  degrades the victim's coverage while the ceremony reports success. (The
  #67 coverage work makes the consequence concrete: a tunnel can be
  *legitimately* narrower than intended, so narrowing must be detectable.)
- **Transcript confusion across roles.** Can offerer and joiner messages be
  reflected or interleaved across concurrent sessions? The slot-derivation
  design is meant to prevent this; a model is how that stops being a hope.

The honestly-intractable part, stated now so nobody expects it: **offline
dictionary resistance is a computational property.** The three-word phrase
has little entropy; the design claim is that CPace gives no offline verifier,
so each guess costs an online interaction. Symbolic models can show the key
is not derivable *without* the phrase and that the transcript does not leak
the phrase — necessary conditions — but the quantified guessing bound is a
computational argument (CPace's own analysis, Abdalla–Haase–Hesse, is the
right citation, and the composition with the hybrid KEM is the part that
would want a paper proof). What symbolic verification *can* catch — a
transcript binding bug that reintroduces a verifier — is exactly the class of
flaw that silent composition errors produce, which is why the model is worth
building even though the headline property stays out of its reach.

Effort shape: the largest single item on this list. CPace is a morphism-based
PAKE on decaf448; the symbolic encoding needs the same public-key-encryption
abstraction the handshake model uses for KEMs, plus the weak-secret password
pattern. Precedent exists in the literature (SPAKE2 and CPace-adjacent
Tamarin models), so this is adaptation, not invention.

### T2 — migration and endpoint evidence (ADR-0064/0065/0069)

`crates/vallum-reach/src/{migration,freshness,probe,consent_driver,migration_driver}.rs`
— the roaming machinery, newest and most complex surface in the protocol, and
the one where dogfooding already found compounding interaction defects
(ADR-0068's own context section is a list of them).

The symbolic questions are Dolev–Yao-shaped and tractable:

- **Endpoint redirection resistance.** Can an off-path attacker cause a peer's
  validated endpoint to migrate to an attacker-chosen tuple? ADR-0069's rule —
  a handshake round trip is evidence only for the tuple it proved — is a
  protocol invariant a model can state and check, rather than a prose
  discipline reviewers must re-derive.
- **Evidence unforgeability and replay.** Can validation echoes or
  round-trip evidence be replayed across epochs, sessions, or tuples? The
  exact-path-id binding exists to prevent this; the model is where "exists
  to prevent" becomes "prevents".
- **Amplification bounds as invariants.** The 3× received-byte echo budget is
  a ratio property — borderline symbolic, but the *shape* ("no answer without
  a prior authenticated input on that tuple") is exactly symbolic.

The explicitly-out-of-scope part: **consent timing**. The 30 s expiry, the
4–6 s challenge cadence, the escalation patience — real-time properties are
not expressible in a Dolev–Yao model, and chasing them there is how
verification projects die. They belong to the state machine tests that
already exist, and — if more rigor is ever wanted — to timed model checking
(Uppaal-class), which this roadmap deliberately does not propose.

### T3 — strengthening the existing handshake model

Cheap, incremental, high value-per-effort:

- **Ephemeral-reveal oracles** — the current model approximates eCK without
  ephemeral compromise. Adding the oracle tightens PFS claims toward the real
  game. Days-scale work on an artefact that already exists.
- **Identity-signature downgrade** — `IDENTITY_SIG` fields are absent from the
  model entirely. The interesting question is narrow: can a man-in-the-middle
  strip or alter the signature-bearing fields undetected? If they are
  transcript-bound, the existing agreement lemmas already do most of the
  work and the extension is small; the model is how "should be" becomes "is".

### T4 — drift control: the proofs were not in any gate — **done**

Neither `scripts/verify.sh` nor CI ran the Tamarin models. They were proven
once, by hand, and every wire change since was a silent opportunity for the
model and the code to diverge — §6 of `tamarin.md` already warns the mapping
is manual. A verification artefact that is not re-run is a photograph, not a
guard.

**Closed alongside this roadmap.** `scripts/verify-tamarin.sh` pins the exact
toolchain the proof document records (Tamarin 1.12.0 / Maude 3.5.1),
hash-checks the downloads — a verification gate that trusts its prover
blindly would be attestation theatre — and fails unless every lemma of both
models verifies. CI runs it on every push with the toolchain cached. Writing
the harness was also the inventory's empirical audit: both models were
re-proven live for this document (all 11 lemmas, ~25 s total), so the
"verified" column above is a measurement, not a citation of stale output.
The harness stays out of `scripts/verify.sh` deliberately: the offline gate
of record must run in seconds without network, and the 16 MB toolchain is a
poor tax on every format check.

## 3. Explicitly excluded, with reasons

- **The data plane, symbolically.** AEAD correctness is P2's computational
  obligation; a symbolic data-plane model adds little beyond what the
  handshake model's key secrecy already implies. The interesting data-plane
  properties (replay window behavior, padding integrity) are implementation
  properties — fuzzing and the existing test suite's territory.
- **Segmentation, shaping, cookie economics.** Implementation-security and
  cost arguments; not symbolic protocol properties.
- **The P0 combiner lemma as a computational proof.** Real cryptographic
  reduction work — the single most academically valuable artifact the
  project could produce, and not producible by project labor alone. If a
  collaboration ever materializes (a university group, a motivated reviewer),
  this is what they should be handed.
- **ProVerif as a second tool.** Evaluated and deliberately deprioritized:
  Tamarin's mutable-state support fits the epoch/migration machinery, the
  toolchain is already validated here, and two tools is two drift problems.
  ProVerif's niche would be the enrolment exchange if Tamarin's PAKE encoding
  proves intractable — a contingency, not a plan.

## 4. Recommended sequencing

1. ~~**Drift control first (T4).**~~ Done — see §2.T4. It was the
   precondition for trusting anything built next, which is why it could not
   wait for this document's review cycle.
2. **The enrolment exchange (T1).** The differentiator, the largest tractable
   gap, and — because enrolment precedes everything else a peer does — the
   surface where a flaw has the widest blast radius. Scope the first model to
   the three-message exchange and the agreement/downgrade lemmas; treat the
   offline-resistance composition question as a documented non-claim, not a
   quiet omission.
3. **Migration evidence (T2).** Second in complexity and in blast radius —
   a redirection flaw is a session-hijack primitive. The ADR series gives the
   invariants in prose; the model pins them.
4. **Handshake model strengthening (T3)** opportunistically, whenever the
   enrolment/migration work stalls — it is the ideal filler because the model
   and its iteration costs are already understood.

The ordering logic is uniform: blast radius × novelty ÷ existing coverage.
The handshake already has its model; everything here is measured against that
baseline.

## 5. What formal verification does not give this project

Said once, plainly, because the positioning depends on not overclaiming:

- **Nothing about implementation-model correspondence.** The models are of
  the design as transcribed; a transcription that drifts is invisible to the
  prover. T4 mitigates drift of the *models*; drift of the *transcription*
  is mitigated only by the frozen vectors and the wire-spec discipline.
- **Nothing about side channels.** Dolev–Yao adversaries read no timings.
  The DudeCT measurement is the only artefact in that class, and it is a
  measurement.
- **Nothing computational.** The primitives and their composition are
  assumptions throughout. That is not a defect of the method; it is the
  method's boundary, and the reason the P0 obligation stays visible rather
  than being implied away.
- **No substitute for the review passes.** Every defect the dogfooding sweeps
  found (ADR-0068's list, the IP_PKTINFO class, the probe-subprocess wedge)
  lived below the abstraction floor of any symbolic model. The evidence
  hierarchy in this project is: tests catch implementation errors, models
  catch composition errors, review catches everything — and the third does
  not shrink because the first two grow.
