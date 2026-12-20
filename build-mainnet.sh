#!/bin/bash
# Freeze 2 V1-d (DESIGN §9, reviewer F3, C-08): the mainnet release guard. Builds `--features mainnet` and refuses when
#   - GOV_POINTER or OWN_PROGRAM_DATA is not the PDA re-derived from the program id, or the cluster byte is not 1
#     (cargo test hatch::release). GOV-POINTER.md: no governance address is compiled in; InitGovernance names it on
#     chain after the upgrade, so the build takes no governance argument;
#   - the ELF contains TEST_GOVERNANCE_CONFIG, or lacks GOV_POINTER (elf-scan.sh);
#   - the source is not a clean git checkout (reviewer F4: no "commit unknown"), any build-affecting variable is set
#     (CARGO_*, RUSTC*, RUSTFLAGS*, ...) or any cargo config file applies (reviewer R1); the test and both builds run
#     under `env -i` (HOME, PATH, TMPDIR, plus CARGO_TARGET_DIR);
#   - a second build in a fresh target dir gives a different ELF hash.
# Then writes target/release-mainnet/RELEASE.json (schema 2: ELF sha256 of both builds, governance address, commit, hashes of the lockfile,
# manifests and scripts, tool versions and binary hashes, features and flags) and checks it with release-schema.py.
# Usage: ./build-mainnet.sh
# This only builds; it never deploys. Before any real key moves, rehearse the upgrade, InitGovernance and a tag-4 move
# into the governance vault on the same build configuration (audit-loop/v7/treasury-lp-upgrade/govptr.sh).
set -euo pipefail
cd "$(dirname "$0")"
[ $# -eq 0 ] || { echo "usage: build-mainnet.sh (no governance argument: GOV-POINTER.md)" >&2; exit 1; }
export PATH="$HOME/.cargo/bin:$PATH"
fail() { echo "build-mainnet: REFUSED: $*" >&2; exit 1; }
const_hex() { # the 32-byte array literal of constant $1 in src/state.rs, as hex
  python3 -I -c '
import re,sys
s=open("src/state.rs").read()
m=re.search(r"pub const "+sys.argv[1]+r": Pubkey = \[([0-9, ]+)\];",s)
print(bytes(int(x) for x in m.group(1).split(",")).hex())' "$1"
}
POINTER_HEX="$(const_hex GOV_POINTER)"
[ "$(git rev-parse --show-toplevel 2>/dev/null)" = "$(pwd -P)" ] || fail "not a git checkout of this tree (no verifiable commit)"
COMMIT="$(git rev-parse HEAD)"
[ -z "$(git status --porcelain)" ] || fail "the worktree has uncommitted changes"
for v in RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS RUSTC_WRAPPER CARGO_BUILD_RUSTC_WRAPPER; do
  [ -z "${!v:-}" ] || fail "$v is set (the build must not depend on environment flags)"
done
# reviewer R1: no build-affecting variable may be set at all (CARGO_PROFILE_*, RUSTC, RUSTUP_TOOLCHAIN, ...), and the
# test and both builds run under `env -i` with an allow list, so the receipt describes the build it made.
BAD_ENV="$(env | cut -d= -f1 | grep -E '^(CARGO_|RUSTC|RUSTFLAGS|RUSTDOC|RUSTUP_TOOLCHAIN|SBF_|BPF_)' | grep -vx CARGO_TARGET_DIR | tr '\n' ' ' || true)"
[ -z "$BAD_ENV" ] || fail "build-affecting environment variables are set: $BAD_ENV"
# No cargo config file may apply: from this tree up to / and in ~/.cargo (CARGO_HOME is not passed through).
d="$(pwd -P)"
while :; do
  for f in "$d/.cargo/config" "$d/.cargo/config.toml"; do [ ! -e "$f" ] || fail "a cargo config file applies: $f"; done
  [ "$d" = / ] && break; d="$(dirname "$d")"
done
for f in "$HOME/.cargo/config" "$HOME/.cargo/config.toml"; do [ ! -e "$f" ] || fail "a cargo config file applies: $f"; done
clean() { env -i HOME="$HOME" PATH="$PATH" TMPDIR="${TMPDIR:-/tmp}" "$@"; }
clean CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}" cargo test --offline --locked --features mainnet --lib hatch::release::release_guard -- --exact \
  > build-mainnet-test.log 2>&1 || fail "release_guard test failed (see build-mainnet-test.log)"
grep -q "test hatch::release::release_guard ... ok" build-mainnet-test.log || fail "release_guard did not run"
# reviewer R3: the repeat build and RELEASE.json live under target/ (ignored), so a successful build leaves the tree clean.
TARGET1="${CARGO_TARGET_DIR:-target}"; TARGET2="$TARGET1/repeat"
sbf() { # target dir, out dir, log
  rm -rf "$2"
  clean CARGO_TARGET_DIR="$1" cargo build-sbf --offline --arch v3 --tools-version v1.56 --skip-tools-install --features mainnet \
    --sbf-out-dir "$2" -- --locked > "$3" 2>&1 || fail "cargo build-sbf failed (see $3)"
  find "$2" -name "*-keypair.json" -type f -delete
  [ -f "$2/redacted_pq_vault.so" ] || fail "no ELF in $2"
}
OUT=target/release-mainnet
sbf "$TARGET1" "$OUT" build-mainnet-sbf.log
rm -rf "$TARGET2"
sbf "$TARGET2" "$OUT-repeat" build-mainnet-sbf-repeat.log
ELF="$OUT/redacted_pq_vault.so"
./elf-scan.sh "$ELF" "$POINTER_HEX" >/dev/null || exit 1
SHA="$(shasum -a 256 "$ELF" | cut -d' ' -f1)"
SHA2="$(shasum -a 256 "$OUT-repeat/redacted_pq_vault.so" | cut -d' ' -f1)"
[ "$SHA" = "$SHA2" ] || fail "the repeat build differs ($SHA vs $SHA2)"
rm -rf "$TARGET2"
PT="$HOME/.cache/solana/v1.56/platform-tools"
python3 -I - "$ELF" "$SHA" "$SHA2" "$TARGET1" "$TARGET2" "$POINTER_HEX" "$COMMIT" "$PT" <<'PY' > "$OUT/RELEASE.json" || fail "could not write RELEASE.json"
import hashlib, json, subprocess, sys
elf, sha, sha2, t1, t2, hx, commit, pt = sys.argv[1:]
def h(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()
def ver(*c): return subprocess.run(c, capture_output=True, text=True, check=True).stdout.splitlines()[0].strip()
files = ['Cargo.lock', 'Cargo.toml', 'rust-toolchain.toml', 'build-mainnet.sh', 'elf-scan.sh', 'release-schema.py']
hashes = {f: h(f) for f in files}
hashes['platform-tools rustc'] = h(pt + '/rust/bin/rustc'); hashes['platform-tools ld.lld'] = h(pt + '/llvm/bin/ld.lld')
print(json.dumps({
    'schema': 2, 'commit': commit, 'worktree_clean': True,
    'elf': elf, 'elf_sha256': sha,
    'builds': [{'target_dir': t1, 'elf_sha256': sha}, {'target_dir': t2, 'elf_sha256': sha2}],
    'governance_pointer_hex': hx, 'cluster': 1,
    'hashes': hashes,
    'tools': {'cargo-build-sbf': ver('cargo-build-sbf', '--version'), 'platform-tools rustc': ver(pt + '/rust/bin/rustc', '--version'),
              'host rustc': ver('rustc', '--version'), 'host cargo': ver('cargo', '--version')},
    'build': {'features': ['mainnet'], 'arch': 'v3', 'tools_version': 'v1.56', 'flags': ['--offline', '--locked'],
              'rustflags_env': {}, 'env': ['HOME', 'PATH', 'TMPDIR'], 'cargo_config': None},
}, indent=2))
PY
./release-schema.py "$OUT/RELEASE.json" >/dev/null || fail "RELEASE.json fails the schema ($(./release-schema.py "$OUT/RELEASE.json" 2>&1))"
[ -z "$(git status --porcelain)" ] || fail "the build left the worktree dirty"
echo "build-mainnet: OK $SHA (repeat build matches) governance pointer $POINTER_HEX commit $COMMIT ($OUT/RELEASE.json)"
