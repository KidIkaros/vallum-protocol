#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Full verification gate for the standalone Vallum protocol repository.

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

echo "==> format check"
cargo fmt --all -- --check

echo "==> clippy (-D warnings)"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> workspace unit & integration tests"
cargo test --workspace

echo "==> doc tests"
cargo test --workspace --doc

echo "==> documentation build (RUSTDOCFLAGS=-D warnings)"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

echo "==> vallum-protocol feature matrix"
RUSTFLAGS="-D warnings" cargo check -p vallum-protocol --no-default-features
RUSTFLAGS="-D warnings" cargo check -p vallum-protocol --no-default-features --features sdk
RUSTFLAGS="-D warnings" cargo check -p vallum-protocol --no-default-features --features sdk,os-rng

echo "==> runnable examples"
cargo run --example handshake_channel -p vallum-protocol
cargo run --example in_memory_tunnel -p vallum-protocol

echo "PASS: vallum-protocol verification green"
