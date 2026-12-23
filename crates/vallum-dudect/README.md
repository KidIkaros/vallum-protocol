# vallum-dudect — vendored `dudect-bencher` 0.7.0

This crate is a **vendored copy** of [`dudect-bencher`](https://github.com/RustCrypto/utils/tree/master/dudect-bencher) 0.7.0 (MIT OR Apache-2.0 — see `LICENSE-MIT.upstream` / `LICENSE-APACHE.upstream`), vendored for the vallum-protocol workspace because the upstream crate's only maintained-version dependency path pulls `clap` 2.x → `ansi_term` + `atty`, which are unmaintained and flagged by `cargo audit` (`atty`: unaligned-read soundness advisory).

## Vendoring delta

- `clap` removed entirely. The CLI surface of the `ctbench_main!` harness is two optional positional arguments (`--n` sample count, `--t` t-value threshold in upstream's loosest sense); parsing is hand-rolled inside the macro expansion with identical behavior.
- `ctrlc` added for clean Ctrl-C interruption of long runs.
- Everything else — the DudeCT statistical methodology, the `CtRunner` API, the continuous-testing model — is byte-identical upstream logic. **Do not modify statistics or RNG behavior here**; if upstream fixes land, re-vendor rather than patch.

## Usage

The framework builds a standalone binary that continuously re-measures until interrupted. See `crates/vallum-crypto-sdk/examples/ct_control.rs` in the workspace for the canonical pattern (the positive control — deliberately variable-time, must always report a leak):

```rust,ignore
use vallum_dudect::rand::RngExt;
use vallum_dudect::{ctbench_main, BenchRng, Class, CtRunner};

fn my_bench(runner: &mut CtRunner, rng: &mut BenchRng) {
    // prepare Left/Right input classes, then:
    // runner.run_one(class, || { /* the operation under test */ });
}

ctbench_main!(my_bench);
```

`CtRunner` instances are constructed inside the generated harness `main` and passed to your bench function — there is no user-facing constructor; the macro is the entry point.

## Reference

DudeCT: *"Dude, is my code constant time?"* — Reparaz, Balasch, Verbauwhede, [ePrint 2016/1123](https://eprint.iacr.org/2016/1123.pdf).
