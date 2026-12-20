# Pool program binary (test fixture)

`pool_mainnet.so` is an earlier mainnet-feature build of our pool program (not the bytes now on mainnet), used only inside the local test machine (mollusk) by
`v7_t1_4_governance_upgrades_v6_and_the_pool` in `src/tests_v5.rs` (V7 B1, DESIGN-V7.md test T1.4): the program-key
governance vault upgrades a program other than V6, the pool, at the pool's own address. The test only needs a real
pool ELF the loader accepts; it never runs the pool's instructions.

- Program id: `2v5Bpm3wuVuFfUSvxPykxEY2mWLbVmMwryaVy6JkRLYg`
- Source: freeze2/pool commit 78de2c5, `scripts/build-prod.sh mainnet-beta` (audit-loop/r16/pool-mainnet-build.md),
  copied from `audit-loop/r16/pool-mainnet-artifacts/pool-mainnet-build1.so`.
- sha256 `34bd4cd0091699fb04fd5252ed19e39a3b5a43d50ecb2f5f19e09fcccb062196` (411,464 bytes); build 2 of the same source
  has the same sha256.
