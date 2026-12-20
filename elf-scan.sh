#!/bin/bash
# Freeze 2 V1-d: refuse an ELF that holds TEST_GOVERNANCE_CONFIG, or lacks the expected key (GOV-POINTER.md: the
# governance pointer, GOV_POINTER). Called by build-mainnet.sh. Usage: ./elf-scan.sh <elf> <expected key hex>
set -euo pipefail
cd "$(dirname "$0")"
ELF="$1"; EXPECTED_HEX="$2"
const_hex() {
  python3 -I -c '
import re,sys
s=open("src/state.rs").read()
m=re.search(r"pub const "+sys.argv[1]+r": Pubkey = \[([0-9, ]+)\];",s)
print(bytes(int(x) for x in m.group(1).split(",")).hex())' "$1"
}
# What this scan can and cannot show (reviewer F2). It looks for a 32-byte key in the forms the pinned compiler is seen
# to emit: contiguous bytes (data), 64-bit `lddw` immediates (two 4-byte halves), 32-bit instruction immediates
# (`jne r2, imm32`) and 4-byte data chunks.
# `contains any` (absence, the forbidden keys): the whole key, or ANY of its eight 4-byte words, at ANY offset of
#   the file. Every form above stores at least one such word verbatim. A false positive only refuses a build.
# `contains all` (presence, the expected key): the whole key, or all four 8-byte words as `lddw` immediates.
# It cannot see a key built from 8- or 16-bit pieces, from arithmetic, or from a 4-byte window not aligned to the
# key's 4-byte boundaries; build-mainnet-selftest.sh pins two such compiled fixtures as known misses. The source
# guard (hatch::release::release_guard on the exact build features) is the primary check; this scan is a backstop.
# reviewer R4: exit 0 = found, 1 = absent, 2 = any error (unreadable file, malformed key, bad mode). Callers refuse on
# anything but the answer they need, so an error can never read as "absent".
contains() {
  python3 -I - "$ELF" "$1" "$2" <<'PY'
import sys
try:
    e = open(sys.argv[1], "rb").read(); key = bytes.fromhex(sys.argv[3]); mode = sys.argv[2]
    assert len(key) == 32 and mode in ("any", "all") and len(e) > 0
except BaseException as x:
    print("elf-scan: error: %r" % (x,), file=sys.stderr); sys.exit(2)
if key in e: sys.exit(0)
if mode == "any":
    sys.exit(0 if any(key[4 * j:4 * j + 4] in e for j in range(8)) else 1)
imms = set()
i = e.find(b"\x18")
while 0 <= i <= len(e) - 16:
    if e[i + 8] == 0:
        imms.add(e[i + 4:i + 8] + e[i + 12:i + 16])
    i = e.find(b"\x18", i + 1)
sys.exit(0 if all(key[8 * j:8 * j + 8] in imms for j in range(4)) else 1)
PY
}
fail() { echo "build-mainnet: REFUSED: $*" >&2; exit 1; }
check() { # mode, key hex, name: refuse unless the answer is the one wanted (absent for any, present for all)
  local r=0; contains "$1" "$2" || r=$?
  case "$1:$r" in
    any:1|all:0) ;;
    any:0) fail "the ELF contains $3";;
    all:1) fail "the ELF does not contain $3";;
    *) fail "scan error (exit $r) looking for $3";;
  esac
}
check any "$(const_hex TEST_GOVERNANCE_CONFIG)" TEST_GOVERNANCE_CONFIG
check all "$EXPECTED_HEX" "the expected key"
echo "elf-scan: OK"
