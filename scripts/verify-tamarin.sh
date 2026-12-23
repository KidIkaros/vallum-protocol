#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0
#
# Symbolic verification gate: re-prove the Tamarin models of the handshake
# and the configured-PSK admission surface.
#
# The models are the protocol's machine-checked design evidence — and a proof
# that is never re-run is a photograph, not a guard. This harness pins the
# exact toolchain `docs/proof/tamarin.md` records (Tamarin 1.12.0 / Maude
# 3.5.1), verifies the download hashes so the gate does not become a supply
# chain of its own, and fails unless every lemma verifies.
#
# Deliberately not part of scripts/verify.sh: the gate of record must run
# offline and in seconds, while this harness fetches a pinned toolchain on
# first use. CI runs it on every push; locally it is one command:

#     scripts/verify-tamarin.sh
#
# Runtime is about half a minute on a quiet host — 22 s for the handshake
# model, 6 s for the admission model, plus first-run extraction.

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

TAMARIN_VERSION=1.12.0
TAMARIN_TARBALL="tamarin-prover-${TAMARIN_VERSION}-linux64-ubuntu.tar.gz"
TAMARIN_URL="https://github.com/tamarin-prover/tamarin-prover/releases/download/${TAMARIN_VERSION}/${TAMARIN_TARBALL}"
TAMARIN_SHA256=201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6

MAUDE_VERSION=3.5.1
MAUDE_ZIP="Maude-${MAUDE_VERSION}-linux-x86_64.zip"
MAUDE_URL="https://github.com/maude-lang/Maude/releases/download/Maude${MAUDE_VERSION}/${MAUDE_ZIP}"
MAUDE_SHA256=72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c

TOOLCHAIN="${TAMARIN_HOME:-${XDG_CACHE_HOME:-$HOME/.cache}/vallum-tamarin/${TAMARIN_VERSION}}"

fetch_pinned() {
    # $1 url, $2 tarball name, $3 expected sha256, $4 destination directory.
    # The hash check is the point: a verification gate that trusts its
    # prover's download blindly is attestation theatre, not verification.
    local url=$1 name=$2 expected=$3 dest=$4
    mkdir -p "$dest"
    local archive="$dest/$name"
    if [ ! -f "$archive" ]; then
        echo "==> fetch $name"
        curl -sfSL "$url" -o "$archive"
    fi
    echo "$expected  $archive" | sha256sum --check --quiet
}

if [ ! -x "$TOOLCHAIN/tamarin-prover" ]; then
    mkdir -p "$TOOLCHAIN"
    fetch_pinned "$TAMARIN_URL" "$TAMARIN_TARBALL" "$TAMARIN_SHA256" "$TOOLCHAIN"
    fetch_pinned "$MAUDE_URL" "$MAUDE_ZIP" "$MAUDE_SHA256" "$TOOLCHAIN"
    tar xzf "$TOOLCHAIN/$TAMARIN_TARBALL" -C "$TOOLCHAIN"
    unzip -q "$TOOLCHAIN/$MAUDE_ZIP" -d "$TOOLCHAIN/maude"
fi

fail=0
for model in vallum psk_tag; do
    echo "==> prove docs/proof/tamarin/${model}.spthy"
    output=$(PATH="$TOOLCHAIN/maude:$PATH" "$TOOLCHAIN/tamarin-prover" \
        --prove "docs/proof/tamarin/${model}.spthy" +RTS -M3G -RTS 2>&1) || {
        echo "$output" | tail -20
        echo "FAIL: prover itself errored on ${model}"
        fail=1
        continue
    }
    echo "$output" | sed -n '/summary of summaries/,/^==/p' | grep -E "verified|falsified|processing time" || true
    # Every lemma must verify. A falsified lemma is a design flaw found; a
    # missing line is a model that no longer parses — both are failures,
    # because silence here is exactly the drift this gate exists to catch.
    lemmas=$(grep -cE "^\s+(executable|[a-z_]+) \((exists-trace|all-traces)\):" <<<"$output" || true)
    verified=$(grep -cE "verified \(" <<<"$output" || true)
    falsified=$(grep -cE "falsified" <<<"$output" || true)
    if [ "$falsified" -gt 0 ] || [ "$lemmas" -eq 0 ] || [ "$verified" -ne "$lemmas" ]; then
        echo "FAIL: ${model} — ${verified}/${lemmas} lemmas verified"
        fail=1
    else
        echo "ok: ${model} — all ${verified} lemmas verified"
    fi
done

if [ "$fail" -ne 0 ]; then
    echo "FAIL: symbolic verification did not hold" >&2
    exit 1
fi
echo "PASS: both models verify"
