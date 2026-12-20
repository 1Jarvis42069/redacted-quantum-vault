#!/usr/bin/env python3
"""Freeze 2 V1-d / reviewer F4: check a RELEASE.json build receipt. Usage: release-schema.py RELEASE.json
Exits 1 with "release-schema: <reason>" when a field is missing, malformed or unknown, or the two builds differ."""
import json, re, sys
HEX64 = re.compile(r'^[0-9a-f]{64}$')
def need(c, why):
    if not c: sys.exit('release-schema: ' + why)
try:
    r = json.load(open(sys.argv[1]))
except Exception as e:
    sys.exit('release-schema: not JSON (%s)' % e)
need(isinstance(r, dict), 'not an object')
need(r.get('schema') == 2, 'schema is not 2')
need(re.fullmatch(r'[0-9a-f]{40}', str(r.get('commit', ''))), 'commit is not a 40-hex git commit')
need(r.get('worktree_clean') is True, 'worktree not clean')
need(HEX64.match(str(r.get('elf_sha256', ''))), 'elf_sha256 not 64 hex')
b = r.get('builds')
need(isinstance(b, list) and len(b) == 2, 'builds is not two entries')
need(all(isinstance(x, dict) and HEX64.match(str(x.get('elf_sha256', ''))) for x in b), 'a build hash is not 64 hex')
need(b[0]['elf_sha256'] == b[1]['elf_sha256'] == r['elf_sha256'], 'the two builds differ')
need(b[0].get('target_dir') != b[1].get('target_dir'), 'the repeat build reused the target dir')
need(r.get('cluster') == 1, 'cluster is not 1')
need(HEX64.match(str(r.get('governance_pointer_hex', ''))), 'governance_pointer_hex not 64 hex')
h = r.get('hashes')
need(isinstance(h, dict), 'hashes missing')
for k in ('Cargo.lock', 'Cargo.toml', 'rust-toolchain.toml', 'build-mainnet.sh', 'elf-scan.sh', 'release-schema.py',
          'platform-tools rustc', 'platform-tools ld.lld'):
    need(HEX64.match(str(h.get(k, ''))), 'hash of %s missing' % k)
t = r.get('tools')
need(isinstance(t, dict), 'tools missing')
for k in ('cargo-build-sbf', 'platform-tools rustc', 'host rustc', 'host cargo'):
    need(isinstance(t.get(k), str) and t[k] and 'unknown' not in t[k], 'tool version of %s missing' % k)
bd = r.get('build')
need(isinstance(bd, dict), 'build missing')
need(bd.get('features') == ['mainnet'], 'features are not exactly [mainnet]')
need(bd.get('arch') == 'v3' and bd.get('tools_version') == 'v1.56', 'arch/tools version not v3/v1.56')
need(bd.get('flags') == ['--offline', '--locked'], 'flags differ')
need(bd.get('rustflags_env') == {}, 'RUSTFLAGS-type environment was set')
need(bd.get('env') == ['HOME', 'PATH', 'TMPDIR'], 'the build environment is not the env -i allow list')
print('release-schema: OK')
