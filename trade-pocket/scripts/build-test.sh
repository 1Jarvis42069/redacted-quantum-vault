#!/bin/bash
# Build both SBF programs, then run the Mollusk tests. Run from the repo root.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build-sbf --offline --manifest-path Cargo.toml --sbf-out-dir target/deploy 2>&1 | tail -5
cargo build-sbf --offline --manifest-path mock-venue/Cargo.toml --sbf-out-dir target/deploy 2>&1 | tail -5
RUST_LOG=error cargo test --offline --lib 2>&1 | tail -40
