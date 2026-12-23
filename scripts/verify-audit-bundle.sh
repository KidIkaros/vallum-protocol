#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0
#
# One-command reproducer for external auditors inspecting a frozen
# vallum-protocol snapshot paired with pinned origin-crypto-sdk.

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

echo "=== vallum-protocol Audit Bundle Verification ==="
echo "Git HEAD:   $(git rev-parse HEAD)"
echo "Git tag(s): $(git tag --points-at HEAD | tr '\n' ' ')"
grep -n 'origin-crypto-sdk =' Cargo.toml || true

bash scripts/verify.sh

if command -v cargo-audit >/dev/null 2>&1; then
    echo "==> supply chain audit (cargo audit)"
    cargo audit
else
    echo "note: cargo-audit not installed; skipping local RustSec scan"
fi

echo "==> frozen artifact SHA-256 checksums"
sha256sum AUDIT_SCOPE.md docs/AUDITOR_RFP.md docs/SPEC.md docs/vectors/v1.json

echo "PASS: vallum-protocol audit bundle verified"
