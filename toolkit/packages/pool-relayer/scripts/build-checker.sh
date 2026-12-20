#!/bin/bash
# Reproducible build of the native checker (pool-relay-verify), independent of where the trees are checked out.
# Why: cargo hashes a path dependency's absolute path into its -C metadata, which changes symbol names and code layout,
# and rustc embeds absolute source paths in panic locations. So the same commits built at two paths gave two shas
# (freeze-r2 MERGE.md). This script builds the committed trees at ONE fixed path, with a fixed target dir and the
# cargo home remapped, then copies the binary to native/target/release/pool-relay-verify, where the relayer and its
# tests look for it. PIN.json checkerSha256 pins the result of this script.
# Usage: scripts/build-checker.sh <localnet|devnet|mainnet-beta>
# POOL_CHECKOUT=<dir> builds from another checkout of the pool repo; check-pin.sh still refuses it unless its HEAD,
# Plonky3 and ELF are the pinned ones.
# Builds HEAD of the site and pool repos (uncommitted changes under native/ or scripts/ are refused; check-pin.sh
# refuses a dirty pool). One build at a time (lock dir).
set -euo pipefail
CLUSTER=${1:?usage: build-checker.sh <localnet|devnet|mainnet-beta>}
case "$CLUSTER" in localnet|devnet|mainnet-beta) ;; *) echo "build-checker: unknown cluster $CLUSTER" >&2; exit 2;; esac
HERE="$(cd "$(dirname "$0")/.." && pwd -P)"               # packages/pool-relayer
SITE="$(git -C "$HERE" rev-parse --show-toplevel)"
POOL="$(cd "${POOL_CHECKOUT:-$HERE/../../../pool}" && pwd -P)"   # check-pin.sh checks the same POOL_CHECKOUT
P3="$(cd "$POOL/third_party" && pwd -P)"
CH="$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)"
[ -z "${RUSTFLAGS:-}" ] || { echo "build-checker: RUSTFLAGS is set; refusing (the pinned build uses only its own flags)" >&2; exit 2; }
# Untracked files count too; only the target dir is left out (the freeze gate makes it a symlink, which the
# `target/` ignore pattern does not match).
[ -z "$(git -C "$SITE" status --porcelain -- packages/pool-relayer/native packages/pool-relayer/scripts ':(exclude)packages/pool-relayer/native/target')" ] ||
  { echo "build-checker: uncommitted changes under pool-relayer/native or scripts; commit them first" >&2; exit 2; }
bash "$HERE/scripts/check-pin.sh"

STAGE=/tmp/pool-relay-verify-build                          # fixed: the sha depends on this path
LOCK=$STAGE.lock
# reviewer r29 relayer2 M1: never replace a checker a process is running from this path (the relayer itself runs a
# private copy, src/verify.ts); the new build lands by rename, so even a missed reader keeps its old inode.
OUT="$HERE/native/target/release/pool-relay-verify"
in_use() { [ -e "$OUT" ] && lsof -t -- "$OUT" >/dev/null 2>&1; }
if in_use; then echo "build-checker: $OUT is running (lsof); stop that process first, nothing was built" >&2; exit 3; fi
mkdir "$LOCK" 2>/dev/null || { echo "build-checker: $LOCK exists (another build running, or a stale lock to remove)" >&2; exit 2; }
cleanup() {
  git -C "$SITE" worktree remove --force "$STAGE/site" >/dev/null 2>&1 || true
  git -C "$POOL" worktree remove --force "$STAGE/pool" >/dev/null 2>&1 || true
  git -C "$SITE" worktree prune; git -C "$POOL" worktree prune
  rm -rf "$STAGE" "$LOCK"
}
trap cleanup EXIT
rm -rf "$STAGE"; mkdir -p "$STAGE"
git -C "$SITE" worktree prune; git -C "$POOL" worktree prune
git -C "$SITE" worktree add --detach "$STAGE/site" HEAD >/dev/null
git -C "$POOL" worktree add --detach "$STAGE/pool" HEAD >/dev/null
ln -s "$P3" "$STAGE/pool/third_party"                         # gitignored in the pool repo, as in the canonical tree
mkdir -p "$STAGE/pool/out/prod"; cp "$POOL/out/prod/verifier.so" "$STAGE/pool/out/prod/"   # check-pin.sh pins its sha
cd "$STAGE/site/packages/pool-relayer"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$STAGE/target" RUSTFLAGS="--remap-path-prefix=$CH=/cargo" \
  cargo build --release --offline --locked --features "cluster-$CLUSTER" --manifest-path native/Cargo.toml
mkdir -p "$HERE/native/target/release"
if in_use; then echo "build-checker: $OUT started running during the build; stop it first, nothing was installed" >&2; exit 3; fi
cp "$STAGE/target/release/pool-relay-verify" "$OUT.new.$$"; mv -f "$OUT.new.$$" "$OUT"
echo "checker sha256 $(shasum -a 256 "$OUT" | cut -d' ' -f1) ($CLUSTER, site $(git -C "$SITE" rev-parse --short HEAD), pool $(git -C "$POOL" rev-parse --short HEAD))"
