#!/bin/bash
set -euo pipefail
# POOL_CHECKOUT: another checkout of the pool repo (e.g. a worktree at the pinned commit while the shared one moves);
# every check below still applies to it.
POOL="$(cd "${POOL_CHECKOUT:-$(dirname "$0")/../../../../pool}" && pwd)"
# V7 unified: the pool HEAD may be a merge commit, so the pin is the content the checker and the ELF are built from,
# not the commit: the pool/stmt and pool/program trees of 66e718807fcf5faf86b6db083330f6ee04c98cb9 (PIN.json poolCommit;
# V7 r5: op 67 destination passes the vault reserved-zero rule (reviewer F4); V7 r4 simple: pool/program op 67 takes the new vault's config; V7 r3 freeze: pool/stmt as aee96cc (SIMD-0433 F-1)). The ELF sha below pins the build itself.
test "$(git -C "$POOL" rev-parse HEAD:pool/stmt)" = 8a868a23225666e95b24e69ea27078929ef3eee5
test "$(git -C "$POOL" rev-parse HEAD:pool/program)" = b930ec7938ccea91e0225780034b0836d5e87774
test -z "$(git -C "$POOL" status --porcelain --untracked-files=no)"
test "$(git -C "$POOL/third_party/Plonky3" rev-parse HEAD)" = a21e3ed42905040ad49c519e402f018381c12d0c
test -z "$(git -C "$POOL/third_party/Plonky3" status --porcelain --untracked-files=no)"
test "$(shasum -a 256 "$POOL/out/prod/verifier.so" | cut -d ' ' -f 1)" = a6ffb7f42d3a6b6a9dc0b1f70e62a6d0b8966d015cdf043235935d67bb89ff3a
echo 'pool/ELF/Plonky3 pins verified'
