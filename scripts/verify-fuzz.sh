#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0
#
# Bounded fuzz smoke for the wire-decode surfaces. Deliberately separate
# from verify.sh: libFuzzer needs nightly + cargo-fuzz, which a bare clone
# must not require. Run before releases and after touching any decoder.
#
#   ./scripts/verify-fuzz.sh           # 20s per target
#   FUZZ_SECONDS=600 ./scripts/verify-fuzz.sh   # deep run

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

SECONDS_PER_TARGET=${FUZZ_SECONDS:-20}
TARGETS="mailbox_request_decode mailbox_response_decode path_probe_decode phrase_parse candidate_pairs"

if ! cargo +nightly --version >/dev/null 2>&1; then
    echo "SKIP: nightly toolchain required for cargo-fuzz" >&2
    exit 2
fi
if ! command -v cargo-fuzz >/dev/null 2>&1 && ! ls "$HOME/.cargo/bin/cargo-fuzz" >/dev/null 2>&1; then
    echo "SKIP: cargo-fuzz not installed (cargo install cargo-fuzz)" >&2
    exit 2
fi

# Regenerate the seed corpus so it can never drift from the codecs.
cargo run --manifest-path fuzz/Cargo.toml --bin gen_corpus >/dev/null 2>&1

for target in $TARGETS; do
    echo "==> fuzz $target (${SECONDS_PER_TARGET}s)"
    cargo +nightly fuzz run "$target" -- "fuzz/corpus/$target" "-max_total_time=$SECONDS_PER_TARGET" 2>&1 \
        | grep -E 'DONE|panic|ERROR|Test unit' | tail -2
done

echo "PASS: fuzz smoke green"
