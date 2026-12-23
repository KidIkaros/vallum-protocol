#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0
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
RUSTDOCFLAGS="-D warnings" cargo doc -p vallum-protocol --no-default-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p vallum-tokio --no-default-features --no-deps

echo "==> vallum-protocol & crypto-sdk feature matrix"
RUSTFLAGS="-D warnings" cargo check -p vallum-crypto-sdk --no-default-features
RUSTFLAGS="-D warnings" cargo check -p vallum-protocol --no-default-features
cargo test -p vallum-protocol --no-default-features
RUSTFLAGS="-D warnings" cargo check -p vallum-protocol --no-default-features --features origin-crypto
RUSTFLAGS="-D warnings" cargo check -p vallum-protocol --no-default-features --features origin-crypto,os-rng
RUSTFLAGS="-D warnings" cargo check -p vallum-protocol --no-default-features --features tunnel
RUSTFLAGS="-D warnings" cargo check -p vallum-protocol --no-default-features --features carrier
RUSTFLAGS="-D warnings" cargo check -p vallum-protocol --no-default-features --features origin-crypto,reach
RUSTFLAGS="-D warnings" cargo check -p vallum-protocol --all-features
RUSTFLAGS="-D warnings" cargo check -p vallum-tokio --no-default-features
cargo test -p vallum-tokio --no-default-features

echo "==> runnable examples"
cargo run --example handshake_channel -p vallum-protocol
cargo run --example in_memory_tunnel -p vallum-protocol
cargo run --example reach_pairing -p vallum-protocol --features reach

echo "==> vallum-demo loopback end-to-end smoke test"
# Real UDP sockets on the host's primary interface: pairing through a real
# rendezvous mailbox, direct-path validation, tunnel transport, and the
# validated-roaming showcase. `timeout` bounds regression hangs.
timeout 180 cargo run -p vallum-demo -- loopback --bench-ms 120000 --rebind-ms 1500

echo "PASS: vallum-protocol verification green"
