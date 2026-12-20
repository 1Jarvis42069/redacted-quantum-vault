#!/usr/bin/env python3
"""Freeze 2 V1-d / reviewer F2: compile key-comparison fixtures with the pinned sBPFv3 compiler (platform-tools v1.56)
for elf-scan.sh. Each fixture compares a pointer's bytes with KEY in one representation. Usage:
release-fixtures.py <key hex> <out dir>; writes <form>.o for each form and prints their names."""
import os, subprocess, sys
key = bytes.fromhex(sys.argv[1]); out = sys.argv[2]
RUSTC = os.path.expanduser('~/.cache/solana/v1.56/platform-tools/rust/bin/rustc')
def words(n):
    return [int.from_bytes(key[i:i + n], 'little') for i in range(0, 32, n)]
def cmp(t, n):
    return ' && '.join(f'core::ptr::read_volatile(p.add({i})) == {w}{t}' for i, w in enumerate(words(n)))
FORMS = {
    'u64': f'pub unsafe extern "C" fn key_matches(p: *const u64) -> u64 {{ ({cmp("u64", 8)}) as u64 }}',
    'u32': f'pub unsafe extern "C" fn key_matches(p: *const u32) -> u64 {{ ({cmp("u32", 4)}) as u64 }}',
    'rodata': 'static KEY: [u8; 32] = [' + ', '.join(map(str, key)) + '];\n'
              'pub unsafe extern "C" fn key_matches(p: *const [u8; 32]) -> u64 { (*p == *core::hint::black_box(&KEY)) as u64 }',
    # Known misses (documented in elf-scan.sh and DESIGN section 9): pieces narrower than 4 bytes.
    'u16': f'pub unsafe extern "C" fn key_matches(p: *const u16) -> u64 {{ ({cmp("u16", 2)}) as u64 }}',
    'u8': f'pub unsafe extern "C" fn key_matches(p: *const u8) -> u64 {{ ({cmp("u8", 1)}) as u64 }}',
}
os.makedirs(out, exist_ok=True)
for name, body in FORMS.items():
    src = os.path.join(out, name + '.rs')
    open(src, 'w').write('#![no_std]\n#[no_mangle]\n' + body + '\n')
    subprocess.run([RUSTC, '--target', 'sbpfv3-solana-solana', '-C', 'opt-level=3', '--crate-type=lib', '--emit=obj',
                    '-o', os.path.join(out, name + '.o'), src], check=True)
    print(name)
