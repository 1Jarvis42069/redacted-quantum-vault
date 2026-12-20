#!/bin/bash
# Freeze 2 V1-d rows, and the accepted case. Each runs build-mainnet.sh on a throwaway copy of this tree, committed to
# a throwaway git repo (ARCHIVE=1: no repo), with state.rs edited as the row needs. GOV-POINTER.md: no governance
# address is compiled in any more, so the rows on GOVERNANCE_CONFIG became v1-release-pointer (GOV_POINTER edited).
# Usage: ./build-mainnet-selftest.sh [rows...]   (default: all). Prints one "ROW <name> PASS|FAIL" line per row.
set -uo pipefail
cd "$(dirname "$0")"
SRC="$PWD"
WORK="${SELFTEST_DIR:-${TMPDIR:-/tmp}/v1-release-selftest}"
export CARGO_TARGET_DIR="$WORK/target"
mkdir -p "$WORK"
X_HEX=$(python3 -I -c 'print(bytes(range(0x40, 0x60)).hex())'); Y_HEX=$(python3 -I -c 'print(bytes(range(0x60, 0x80)).hex())')
TEST_HEX=$(python3 -I -c '
import re
s=open("src/state.rs").read()
m=re.search(r"pub const TEST_GOVERNANCE_CONFIG: Pubkey = \[([0-9, ]+)\];",s)
print(bytes(int(x) for x in m.group(1).split(",")).hex())')
POINTER_HEX=$(python3 -I -c '
import re
s=open("src/state.rs").read()
m=re.search(r"pub const GOV_POINTER: Pubkey = \[([0-9, ]+)\];",s)
print(bytes(int(x) for x in m.group(1).split(",")).hex())')
copy() { # CLUSTER0=1 forces the cluster byte to 0, OWNPD_BAD=1 / POINTER_BAD=1 change OWN_PROGRAM_DATA / GOV_POINTER
  local d="$WORK/tree"; rm -rf "$d"; mkdir -p "$d"
  git ls-files -co --exclude-standard -z | rsync -a --from0 --files-from=- ./ "$d/"
  python3 -I - "$d/src/state.rs" "${CLUSTER0:-0}" "${OWNPD_BAD:-0}" "${POINTER_BAD:-0}" <<'PY'
import sys
p=sys.argv[1]; s=open(p).read()
for flag,o,n in ((sys.argv[3],'pub const OWN_PROGRAM_DATA: Pubkey = [162, ','pub const OWN_PROGRAM_DATA: Pubkey = [163, '),
                 (sys.argv[4],'pub const GOV_POINTER: Pubkey = [226, ','pub const GOV_POINTER: Pubkey = [227, ')):
    assert s.count(o)==1
    if flag=='1': s=s.replace(o,n)
c='pub const CLUSTER: u8 = if cfg!(feature = "mainnet") { 1 } else { 0 };'
assert s.count(c)==1
if sys.argv[2]=='1': s=s.replace(c,'pub const CLUSTER: u8 = 0;')
open(p,'w').write(s)
PY
  if [ "${ARCHIVE:-0}" != 1 ]; then
    (cd "$d" && git init -q && git add -A && git -c user.name=selftest -c user.email=selftest@localhost commit -q -m selftest) >&2
  fi
  echo "$d"
}
row() { # name, want (ok|refused), reason grep
  local d; d=$(copy)
  local out; out=$(cd "$d" && ./build-mainnet.sh 2>&1; echo "exit=$?")
  local why; why=$(cat "$d/build-mainnet-test.log" 2>/dev/null | grep -o "release guard: [a-zA-Z_ ]*" | head -1)
  local res=FAIL
  if [ "$2" = ok ]; then
    local rel="$d/target/release-mainnet/RELEASE.json"
    echo "$out" | grep -q "exit=0" && [ -f "$rel" ] && grep -q "\"governance_pointer_hex\": \"$POINTER_HEX\"" "$rel" \
      && "$SRC/release-schema.py" "$rel" >/dev/null && [ -z "$(git -C "$d" status --porcelain)" ] && res=PASS
  else
    echo "$out" | grep -q "exit=0" || { echo "$out$why" | grep -q "$3" && res=PASS; }
  fi
  echo "ROW $1 $res ($(echo "$out" | grep -o 'REFUSED: .*\|OK .*' | head -1) $why)"
  [ "$res" = PASS ]
}
lddw() { # the 32-byte key $1 (hex) as four lddw r1 slot pairs (8-byte aligned when appended to an aligned file)
  python3 -I -c '
import sys
k=bytes.fromhex(sys.argv[1]); out=b""
for j in range(4):
    w=k[8*j:8*j+8]; out+=bytes([0x18,1,0,0])+w[:4]+bytes(4)+w[4:]
print(out.hex())' "$1"; }
scan() { # name, bytes appended to the accepted build's ELF (hex), reason grep [, expected hex: default X]
  local elf="$WORK/tree/target/release-mainnet/redacted_pq_vault.so" bad="$WORK/scan.so"
  [ -f "$elf" ] || { echo "ROW $1 FAIL (run the ok row first)"; return 1; }
  cp "$elf" "$bad"; python3 -I -c 'import sys,os; n=os.path.getsize(sys.argv[1]); open(sys.argv[1],"ab").write(bytes(-n % 8))' "$bad"; python3 -I -c 'import sys; open(sys.argv[1],"ab").write(bytes.fromhex(sys.argv[2]))' "$bad" "$2"
  local out; out=$("$SRC/elf-scan.sh" "$bad" "${4:-$POINTER_HEX}" 2>&1; echo "exit=$?")
  local res=FAIL; echo "$out" | grep -q "exit=0" || { echo "$out" | grep -q "$3" && res=PASS; }
  echo "ROW $1 $res ($(echo "$out" | grep -o 'REFUSED: .*\|OK' | head -1))"
  [ "$res" = PASS ]
}
schema() { # name, python edit of the accepted RELEASE.json (r = the dict), reason grep: release-schema.py refuses it
  local rel="$WORK/tree/target/release-mainnet/RELEASE.json" bad="$WORK/bad-release.json"
  [ -f "$rel" ] || { echo "ROW $1 FAIL (run the ok row first)"; return 1; }
  "$SRC/release-schema.py" "$rel" >/dev/null || { echo "ROW $1 FAIL (the accepted RELEASE.json fails the schema)"; return 1; }
  python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); exec(sys.argv[3]); json.dump(r,open(sys.argv[2],"w"))' "$rel" "$bad" "$2"
  local out; out=$("$SRC/release-schema.py" "$bad" 2>&1; echo "exit=$?")
  local res=FAIL; echo "$out" | grep -q "exit=0" || { echo "$out" | grep -q "$3" && res=PASS; }
  echo "ROW $1 $res ($(echo "$out" | grep -o 'release-schema: .*' | head -1))"
  [ "$res" = PASS ]
}
fixture() { # name, form, key hex, reason grep, want (refused|missed): elf-scan.sh on a pinned-compiler fixture object
  local d="$WORK/fixtures/$1"; rm -rf "$d"
  python3 -I "$SRC/release-fixtures.py" "$3" "$d" >/dev/null || { echo "ROW $1 FAIL (fixture build)"; return 1; }
  local out; out=$("$SRC/elf-scan.sh" "$d/$2.o" "$X_HEX" 2>&1; echo "exit=$?")
  local res=FAIL
  if [ "$5" = refused ]; then echo "$out" | grep -q "$4" && res=PASS
  else echo "$out" | grep -q "$4" || res=PASS; fi
  echo "ROW $1 $res ($(echo "$out" | grep -o 'REFUSED: .*\|OK' | head -1))"
  [ "$res" = PASS ]
}
ROWS=("${@:-pointer cluster own-pd archive rustflags profile-env cargo-config ok elf-test elf-test-lddw elf-missing elf-test-u32-word scan-error-file scan-error-key schema-commit-unknown schema-builds-differ schema-same-target schema-no-lock-hash schema-features schema-no-pointer fx-test-u64 fx-test-u32 fx-test-rodata fx-test-u16-known-miss fx-test-u8-known-miss}")
rc=0
for r in ${ROWS[@]}; do case $r in
  pointer) POINTER_BAD=1 row v1-release-pointer refused "GOV_POINTER is not the governance pointer PDA" || rc=1;;
  cluster) CLUSTER0=1 row v1-release-cluster refused "cluster byte" || rc=1;;
  ok) row v1-release-ok ok "" || rc=1;;
  elf-test) scan v1-release-elf-test "$TEST_HEX" "contains TEST_GOVERNANCE_CONFIG" || rc=1;;
  elf-test-lddw) scan v1-release-elf-test-lddw "$(lddw "$TEST_HEX")" "contains TEST_GOVERNANCE_CONFIG" || rc=1;;
  archive) ARCHIVE=1 row v1-release-archive refused "not a git checkout" || rc=1;;
  own-pd) OWNPD_BAD=1 row v1-release-own-pd refused "OWN_PROGRAM_DATA is not the ProgramData" || rc=1;;
  profile-env) CARGO_PROFILE_RELEASE_OPT_LEVEL=1 row v1-release-profile-env refused "build-affecting environment variables are set: CARGO_PROFILE_RELEASE_OPT_LEVEL" || rc=1;;
  cargo-config) mkdir -p "$WORK/.cargo" && printf '[profile.release]\nopt-level = 1\n' > "$WORK/.cargo/config.toml"
    row v1-release-cargo-config refused "a cargo config file applies: .*$(basename "$WORK")/.cargo/config.toml" || rc=1
    rm -rf "$WORK/.cargo";;
  rustflags) RUSTFLAGS="-C opt-level=1" row v1-release-rustflags refused "RUSTFLAGS is set" || rc=1;;
  schema-commit-unknown) schema v1-release-schema-commit-unknown 'r["commit"]="unknown"' "commit is not a 40-hex" || rc=1;;
  schema-builds-differ) schema v1-release-schema-builds-differ 'r["builds"][1]["elf_sha256"]="0"*64' "the two builds differ" || rc=1;;
  schema-same-target) schema v1-release-schema-same-target 'r["builds"][1]["target_dir"]=r["builds"][0]["target_dir"]' "reused the target dir" || rc=1;;
  schema-no-lock-hash) schema v1-release-schema-no-lock-hash 'del r["hashes"]["Cargo.lock"]' "hash of Cargo.lock missing" || rc=1;;
  schema-no-pointer) schema v1-release-schema-no-pointer 'del r["governance_pointer_hex"]' "governance_pointer_hex not 64 hex" || rc=1;;
  schema-features) schema v1-release-schema-features 'r["build"]["features"]=["mainnet","localtest"]' "features are not exactly" || rc=1;;
  scan-error-file) out=$("$SRC/elf-scan.sh" "$WORK/no-such.so" "$X_HEX" 2>&1; echo "exit=$?")
    res=FAIL; echo "$out" | grep -q "exit=0" || { echo "$out" | grep -q "scan error (exit 2) looking for TEST_GOVERNANCE_CONFIG" && res=PASS; }
    echo "ROW v1-release-scan-error-file $res ($(echo "$out" | grep -o 'REFUSED: .*' | head -1))"; [ $res = PASS ] || rc=1;;
  scan-error-key) out=$("$SRC/elf-scan.sh" "$SRC/release-schema.py" "zz$X_HEX" 2>&1; echo "exit=$?")
    res=FAIL; echo "$out" | grep -q "exit=0" || { echo "$out" | grep -q "scan error (exit 2) looking for the expected key" && res=PASS; }
    echo "ROW v1-release-scan-error-key $res ($(echo "$out" | grep -o 'REFUSED: .*' | head -1))"; [ $res = PASS ] || rc=1;;
  elf-test-u32-word) scan v1-release-elf-test-u32-word "${TEST_HEX:8:8}" "contains TEST_GOVERNANCE_CONFIG" || rc=1;;
  fx-test-u64) fixture v1-release-fx-test-u64 u64 "$TEST_HEX" "contains TEST_GOVERNANCE_CONFIG" refused || rc=1;;
  fx-test-u32) fixture v1-release-fx-test-u32 u32 "$TEST_HEX" "contains TEST_GOVERNANCE_CONFIG" refused || rc=1;;
  fx-test-rodata) fixture v1-release-fx-test-rodata rodata "$TEST_HEX" "contains TEST_GOVERNANCE_CONFIG" refused || rc=1;;
  fx-test-u16-known-miss) fixture v1-release-fx-test-u16-known-miss u16 "$TEST_HEX" "contains TEST_GOVERNANCE_CONFIG" missed || rc=1;;
  fx-test-u8-known-miss) fixture v1-release-fx-test-u8-known-miss u8 "$TEST_HEX" "contains TEST_GOVERNANCE_CONFIG" missed || rc=1;;
  elf-missing) scan v1-release-elf-missing "" "does not contain the expected key" "$Y_HEX" || rc=1;;
esac; done
exit $rc
