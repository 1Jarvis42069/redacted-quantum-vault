> **Historical (v3 and earlier). Not the deployed program.** See `SECURITY.md` and `README.md` for the program as it is.

# redacted-pq-vault — Audit Handoff

A **quantum-resistant, rotating M-of-N multisig** for Solana. Spend authorization
uses **checksummed Winternitz one-time signatures (WOTS)** — hash-based, so
secure against Shor — verified inside a normal (pinocchio, non-Anchor) program.
An **optional Ed25519 co-signer** adds classical defense-in-depth. Custodies SOL,
SPL Token, and Token-2022 (including the transfer-fee and transfer-hook
extensions).

> Status: **localnet only, unaudited externally.** Twice internally deep-audited
> (see History). Do NOT put real funds on this until an external audit. This doc
> described v3 at the time; `SECURITY.md` and `README.md` now describe the
> program as deployed.

Program ID (localnet): `EnByiohhPE1UjEcBc9vu5U29pS2orbaL3qfR86RvvW9b`
Companion transfer-hook demo program: `Ay5trkbQTULytvVkiNT6jHtwyL5gfC2QQBXN7EASpg7b`

---

## What to protect / trust boundary

- **Assets:** the config PDA holds SOL (it IS the treasury) and is the authority
  of the multisig's SPL/Token-2022 token accounts.
- **Trust boundary:** `propose`/`approve`/`execute` are **permissionless** —
  anyone can submit them; the WOTS approvals (and optional Ed25519 co-sign) are
  the only authorization. Assume the transaction submitter is an attacker.
- **Audit as if funded.**

## Security model

A spend requires **M valid WOTS approvals** from distinct members of the current
set, optionally **plus** a classical Ed25519 co-signature.

- **Post-quantum:** WOTS is hash-based (keccak/sha256). 28-byte (224-bit)
  scalars ⇒ ~112-bit quantum security via Grover. The co-signer is a *classical*
  key (Shor-breakable) and therefore contributes **zero** PQ security — it is
  defense-in-depth for the classical era only. The PQ guarantee rests entirely on
  the WOTS layer standing alone, which (post-fix) it does.
- **One-time discipline:** WOTS leaks on key REUSE, and approvals are published
  on-chain *before* the spend. Two protections make this safe: (1) the WOTS impl
  is **checksummed** (a published signature cannot be forward-hashed into a
  forgery), and (2) a **one-open-proposal lock** + **mandatory non-no-op
  rotation** ensure a key signs at most once per member-set epoch.

---

## Architecture

- **Member set = stored leaves.** The config stores the member leaves EXPANDED
  (not a Merkle root), so `approve` is a direct `config.leaves[leaf_index]`
  lookup with **no per-transaction Merkle proof** — this is what lets a real
  M-of-N fit Solana's 1232-byte tx with a 952-byte signature. `MAX_MEMBERS = 8`.
- **A member leaf** = `keccak(all 34 WOTS pubkey scalars)`; the WOTS master
  secret is a 32-byte seed, chain seeds derived `keccak(master ‖ i)`.
- **Rotation.** Because keys are one-time, every spend rotates the member set.
  The next set is **committed** as `new_root = sha256(next 256-byte leaves
  region)`, which every approver signs. `execute` receives the expanded next
  leaves as instruction data, verifies the commitment, validates well-formedness,
  and installs them. Rotation keeps `member_count`/`threshold` fixed (rotate the
  N keys; changing N/threshold is a future feature — see Limitations).
- **Lifecycle:** `create_multisig` → `propose` (takes the lock) → `approve` × M →
  `execute` (pays out, rotates, releases lock, closes proposal). `cancel` clears
  an abandoned proposal.

### Account layouts

**Config** (331 B), PDA seeds `[multisig_id]`:
```
[0]        threshold
[1]        member_count (N <= 8)
[2..34]    multisig_id        (PDA seed; also the CPI signer seed)
[34]       bump
[35..67]   ed25519_authority  (all-zero = no classical co-signer)
[67..75]   open_nonce         (the one in-flight proposal's nonce; 0 = none)
[75..331]  member_leaves      (8 x 32; first member_count populated, rest zero)
```

**Proposal** (220 B), PDA seeds `[config_key, nonce]`:
```
[0..32]    config_key
[32..40]   amount
[40..72]   destination        (wallet for SOL, token account for SPL)
[72..80]   nonce
[80..112]  new_root           (sha256 of the committed next leaves)
[112..144] mint               (zero = native SOL)
[144]      count              (approvals collected)
[145]      member_count       (snapshot)
[146..178] bitmap             (which member indices approved)
[178..186] threshold_reached_at (Clock unix_timestamp when count FIRST hit threshold, i64 LE; 0 = not yet)
[186..218] recovery_root        (sha256 of the recovery next leaves; frozen by the first RecoverApprove)
[218]      recovery_count
[219]      recovery_bitmap      (members who signed recovery; MAX_MEMBERS = 8 fits one byte)
```

**Canonical approval message** (144 B, what each member WOTS-signs):
`config_key ‖ amount ‖ destination ‖ nonce ‖ new_root ‖ mint`

### Instruction reference (`src/instructions/`)

Discriminators 0-2 (an inherited single-sig vault) were **removed** along with
the checksum-less `solana-winternitz` dependency; the enum uses explicit
discriminants so 3-8 are unchanged. 0-2 now return `InvalidInstructionData`.

| # | Name | Data | Accounts | Notes |
|---|------|------|----------|-------|
| 3 | CreateMultisig | `multisig_id(32)‖threshold(1)‖member_count(1)‖ed25519(32)‖leaves(256)‖bump(1)` | payer(s), config(w), system | Validates member set (`validate_member_set`). |
| 4 | Propose | `amount(8)‖dest(32)‖nonce(8)‖new_root(32)‖mint(32)‖bump(1)` | payer(s), config(w), proposal(w), system | Takes the open-proposal lock; nonce≠0. |
| 5 | Approve | `signature(952)‖leaf_index(1)` | config, proposal(w) | Recovers leaf, compares `config.leaves[leaf_index]`, sets bitmap bit. |
| 6 | Execute | `next_leaves(256)` | config(w), proposal(w), destination(w), [cosigner(s)] | SOL payout + rotate + unlock + close. |
| 7 | ExecuteSpl | `next_leaves(256)` | config(w), proposal(w), source(w), mint, dest(w), token_program, [cosigner(s)], [hook accts] | `TransferChecked` CPI signed by config PDA; token_program allowlisted. |
| 8 | Cancel | — (count==0) or `next_leaves(256)` (count>0) | config(w), proposal(w), refundee(w), [cosigner(s)] | count==0: rotation-free clear. count>0: MUST supply the committed rotation set (rotates exactly like `execute`, retiring exposed keys); pure-WOTS additionally **time-locked** to `threshold_reached_at + CANCEL_DELAY_SECS` (3600 s) once quorum is reached, so a front-runner can never beat a prompt `execute`. A sub-threshold proposal (`threshold_reached_at == 0`) is cancellable immediately (can't be executed → no race). Hybrid co-signer may cancel immediately. Never moves funds. |
| 9 | RecoverApprove | `recovery_root(32) \| leaf_index(1) \| sig(1088)` | config, proposal(w) | Emergency recovery, step 1. Only when the open proposal has `count > 0`. Signer must be UNSPENT on it (approve bit clear) and not already have signed recovery. WOTS over `sha256("redacted-pq-vault:emergency-recover:v1") \| config_key \| nonce \| recovery_root` (104 B; domain-separated from approvals). First signer freezes `recovery_root`. ≈506k CU. |
| 10 | RecoverExecute | `next_leaves(256)` | config(w), proposal(w) | Emergency recovery, step 2. Needs `recovery_count >= threshold`, `sha256(next_leaves) == recovery_root`, a well-formed set, and NO spent leaf (approvers or recovery signers) anywhere in it. Same `CANCEL_DELAY_SECS` head start as cancel if the proposal reached quorum. Rotates, releases the lock, returns proposal rent to the vault. Never moves funds; no co-signer needed. |

### Key invariants (where to focus a review)

1. **Membership** (`approve.rs`): recovered WOTS leaf must equal
   `config.leaves[leaf_index]`; `leaf_index < member_count`; `proposal.config_key
   == config.key()`; one bitmap bit per index (no double-vote).
2. **Well-formed set** (`validate_member_set` in `create_multisig.rs`, enforced
   at create AND every rotation): `1 ≤ threshold ≤ member_count ≤ 8`; populated
   slots non-zero + pairwise-distinct; padding slots all-zero.
3. **Rotation binding** (`checked_new_leaves` in `execute.rs`):
   `sha256(next_leaves) == proposal.new_root` (member-signed); `next_leaves !=
   current` (no-op reject, retires keys); `validate_member_set` on the new set.
4. **One open proposal** (`propose.rs` lock; `execute`/`cancel` clear it):
   `config.open_nonce` ⇒ a key can't sign two proposals on the same epoch.
5. **CPI safety** (`execute_spl.rs`): `token_program` hard-allowlisted to SPL
   Token / Token-2022 before the config-PDA-signed CPI; trailing hook accounts
   forwarded with their own (non-elevated) signer/writable flags.
6. **Co-signer** (`check_cosigner`): if `ed25519_authority != 0`, the first
   `extra` account must equal it and be a tx signer.
7. **Proposal authenticity** (`assert_proposal_pda`): proposal must live at PDA
   `[config_key, nonce]`.
8. **Cancel/execute race** (`cancel.rs`): approvers sign ONE message that
   authorizes both outcomes, so `cancel`-with-rotation of an approved proposal
   is time-locked in pure-WOTS mode, measured from **quorum**
   (`Clock >= threshold_reached_at + CANCEL_DELAY_SECS`, 3600 s; stamped in
   `approve.rs` when count first hits threshold) — `execute` is available the
   instant quorum is reached and gets a full delay of head start regardless of
   how long the approval round took, so it always wins the race. A sub-threshold
   proposal (`threshold_reached_at == 0`) is cancellable immediately (no race).
   The hybrid co-signer is a distinguished authority and cancels without delay.

---

## Audit history (internal)

Two `deep-audit` passes (multi-agent adversarial + source verification).

**Round 1 (Merkle-root design) — fixed:**
- **C-1 CRITICAL:** `execute_spl` invoked an arbitrary caller-supplied
  `token_program` signed by the config PDA → drain. **Fixed:** hard allowlist.
- **C-2 CRITICAL:** bundled WOTS was checksum-LESS → a published approval could be
  forged. **Fixed:** wrote a **checksummed** WOTS (`wots/`), + one-open-proposal
  lock so keys aren't reused.
- **H-1:** no-op rotation re-armed spent keys. **Fixed:** reject `new == current`.

**Round 2 (stored-leaf redesign) — fixed:**
- Headline attacks (config substitution, relayer installing an attacker set) —
  **refuted**; all Round-1 fixes confirmed surviving.
- **HIGH:** rotation didn't carry `member_count`/`threshold` → size-changing
  rotation could brick the vault or leave stale slots. **Fixed:** rotation now
  enforces `validate_member_set` against the config's member_count/threshold.
- **MEDIUM:** `create_multisig` didn't validate leaves. **Fixed:** same helper.
- **LOW (L-1):** proposal PDA not re-derived. **Fixed:** `assert_proposal_pda`.

**Round 3 (independent external pass, "reviewer") — no new CRITICAL/HIGH; all prior
fixes re-confirmed.** Hygiene/defense-in-depth items it raised, now addressed:
- **Removed the single-sig vault** (ix 0-2) and the checksum-less crate entirely
  (binary 58 KB → 52 KB).
- **Token-account owner checks** in `execute_spl`: `source`/`mint`/`destination`
  must be owned by the allowlisted token program before any read/CPI.
- **Explicit `is_writable()`/`is_signer()` guards** on the mutated/authority
  accounts of every multisig instruction (redundant with the runtime, but fails
  fast with a clear error). Regression-tested (`execute_rejects_readonly_config`,
  `execute_spl_rejects_wrong_token_account_owner`).
- Silenced the pinocchio `unexpected_cfgs` build warnings.

Refuted / cleared in review: cross-proposal replay, arithmetic/rent
underflow/panic, reentrancy/CEI, hook signer-flag elevation, double-vote, padding
forgery, config==proposal aliasing.

**Round 4 (2026-07-01/02, independent auditor agents + source verification) — fixed:**
- **H-1 (HIGH):** in HYBRID mode the co-signer could cancel an APPROVED proposal
  and `cancel` closed it WITHOUT rotating — a member's published one-time WOTS
  signature survived, so re-propose + re-approve meant one-time-key reuse (voids
  the PQ guarantee); also hit the honest abandon→cancel→re-propose path.
  **Fixed (rotate-on-cancel):** a count>0 cancel MUST supply the committed
  `next_leaves` (verified by `checked_new_leaves`, same helper as `execute`) and
  rotates before releasing the lock. Never moves funds.
- **M-1 (MED):** pure-WOTS: one member approving then refusing froze funds
  forever (approved proposal uncancellable, lock never cleared). **Resolved by
  the same rotate-on-cancel change.**
- **Residual from that fix (MED→LOW):** approvers sign ONE message authorizing
  both `execute` and `cancel`-with-rotation, so whoever learns `new_leaves`
  (revealed when `execute` broadcasts) could front-run a cancel and deny the
  payout (funds safe, one key generation burned). **Fixed (time-locked cancel):**
  proposal records `created_at` (Clock); pure-WOTS cancel of an approved
  proposal requires `now >= created_at + CANCEL_DELAY_SECS` (3600 s). Execute is
  available immediately at threshold → the executor always wins the race;
  M-1 recovery still works after the delay; hybrid co-signer (distinguished
  authority, must sign anyway) keeps immediate cancel. Tests:
  `cancel_approved_pure_wots_time_locked` (1 s early → reject) +
  `cancel_rotates_approved_pure_wots` (exactly at the boundary → allowed).
- **M-2 (client, out of program scope):** browser client kept WOTS masters only
  in React state (reload = unspendable; naive localStorage = catastrophic).
  Fixed in the app: deterministic seed→(member,epoch) derivation, encrypted
  keystore, chain-as-source-of-truth resume, multi-device member cards. See
  `apps/web/lib/pq-{keystore,cards}.ts`.

**Round 5 (2026-07-02, 4 parallel adversarial agents on the delta + integration seams; lead-verified) — core SAFE, availability gap found:**
Verified sound under refutation: no theft/drain, no key-reuse path, C-1 SPL allowlist + owner binding hold before the PDA-signed CPI, hook account flags not elevated (+ runtime blocks the reentrant cycle), custom-error swaps are control-flow-identical, `canOperate` gates every spend at the handler level, RPC allowlist defeats host-confusion tricks, mandatory card verification is enforced at the region-build boundary, WOTS TS port internally consistent, own-slot safety holds, keystore crypto correct.
- **HIGH (open — see Known Limitations "Permanent brick"):** a single member can permanently freeze the vault with an unsatisfiable `new_root`. No safe one-tx fix; needs a threshold-authorized emergency-recovery protocol. NOT fixed this round — flagged for external audit + design decision.
- **MEDIUM (fixed):** the pure-WOTS approved-cancel time-lock was measured from `created_at` (propose), giving zero race protection for any multisig that reached quorum >3600 s after propose (the common case for a human treasury). **Fixed:** repurposed the `[178..186]` slot as `threshold_reached_at`, stamped in `approve.rs` when count first hits threshold; `cancel.rs` now gates on `threshold_reached_at + DELAY`. Also makes a sub-threshold proposal (never-reached, field==0) cancellable immediately, fixing a 1-hour sub-threshold freeze. Tests: `cancel_rotates_approved_pure_wots` (boundary allow), `cancel_approved_pure_wots_time_locked` (1 s early reject), `cancel_subthreshold_immediate_pure_wots` (early clock allow). 25 tests total.
- **LOW (fixed):** `execute_spl` CEI — rotate + clear `open_nonce` now happen BEFORE the CPI (defense-in-depth vs a re-entrant hook; runtime already blocks the cycle). Client: `parseConfig` clamps `member_count ≤ MAX_MEMBERS`; `loadKeystore` honors the stored PBKDF2 `iters`; `verifiedFps` is no longer trusted across sessions (out-of-band fingerprint re-confirmed each session — closes a localStorage-write bypass of mandatory verification weaker than the XSS ceiling); wallet fee-payer path wired for propose/fund; UI warns when the hybrid co-signer == the fee-payer wallet (no independent 2nd factor); broadcast connection asserted against the RPC allowlist.

**Accepted / documented (not fixed — low value, external auditor can weigh in):**
- `execute_spl` uses `std::vec::Vec` (pinocchio `std` feature) to assemble the
  variable transfer-hook account list for `slice_invoke_signed`. Hook lists are
  small/bounded; the alloc is on the SPL hook path only.
- Proposal `bitmap` is 32 bytes (256 bits) though `MAX_MEMBERS=8` uses 1 — kept
  as headroom; ~31 bytes of proposal rent.
- Errors use standard `ProgramError` + a handful of `Custom(n)` for key paths (0x100 WOTS sig fail/double-approve, 0x200 bad rotation/root/no-op/malformed). See source for ERR_* consts and comments mapping failures. Still no full custom enum for size reasons.

## Browser client (`apps/web`)

Integrated as `/quantum-vault-multi` (production-shaped multi-device with cards, passkey, deterministic derivation, backup phrase, live time-lock countdown, SPL support via executeSplIxRegion, optional hybrid cosigner, wallet-adapter for fees) and `/quantum-vault` (single-seed sandbox, dev-only nav). Client mirrors on-chain layouts (`PROPOSAL_SPACE=186`, `threshold_reached_at` at `[178..186]`). Features: canOperate gate (cards + custody), RPC allowlist, env flags for safe prod rollout, educational alerts. Regression scripts + `pnpm check:pq` (compiles pq-*.ts + passkey/backup tests). Production deploy requires `NEXT_PUBLIC_PQ_VAULT_ENABLED=1` and `NEXT_PUBLIC_PQ_PROGRAM_ID` set to the audited program. On-chain program logs ("PQ: ...") for observability.

## Production readiness checklist (post-audit / pre-mainnet funds)

- [ ] External on-chain + client audit completed.
- [ ] Deploy audited program; set NEXT_PUBLIC_PQ_VAULT_ENABLED=1 and NEXT_PUBLIC_PQ_PROGRAM_ID to the mainnet ID.
- [ ] Strict CSP (nonce-based) on hosting site for the web app.
- [ ] Monitor program logs ("PQ: ...") + proposal PDAs for activity.
- [ ] Test hybrid + SPL end-to-end on devnet with real wallets.
- [ ] User docs / help center live (explain one-time keys, cards, time-lock, recovery).
- [ ] Backup/restore + passkey flows user-tested.
- [ ] On-chain program authority set immutable or controlled by audited multisig.
- [ ] Indexer or notifications for multi-party proposals (optional but recommended for UX).

**Note (2026-07-03):** a hybrid co-signer recovery override was added to `cancel` (it bypasses the new_root match when the co-signer authorizes), with client support, and warning banners were added to the quantum pages for deploys that are not localnet.

## Known limitations / not done

- **HIGH — Permanent brick by a single member (unsatisfiable `new_root`) — MITIGATED 2026-10-14 by
  emergency recovery (v3 below); pending external review.** Before v3, one member approving a proposal
  whose `new_root` nobody could open froze a pure-WOTS vault forever. (The earlier note here said the
  hybrid co-signer was not an escape hatch — that was stale: `cancel.rs` skips `checked_new_leaves`
  when the co-signer signs, which unbricks hybrid vaults but is the takeover vector below.)
  **Residual limits:** recovery needs `member_count - count >= threshold` unspent members, so an
  N-of-N vault, or a stuck proposal that already burned too many keys, stays frozen. At the planned
  3-of-4: one bricker leaves exactly 3 unspent — recoverable, zero margin.
- **⚠️ HIGH — Hybrid co-signer is a unilateral takeover — OPEN (trust decision).** The co-signer can
  cancel any approved proposal immediately (no time lock) and rotate to ANY well-formed set it
  chooses, including one it alone controls; it can then spend. Since v3 it can no longer keep a
  spent key, but it can still pick a fresh set it owns. Pure-WOTS vaults (zero `ed25519_authority`)
  are unaffected. The planned treasury is pure-WOTS; do not configure a co-signer on a hot machine.
- **⚠️ HIGH (pre-existing) — signature harvesting via count==0 cancel — OPEN.** Found by the independent
  pass 2026-10-18. Anyone can propose and anyone can clear a `count == 0` proposal with no rotation
  (`cancel.rs:104-110`). If a member's `approve` lands AFTER that cancel, the tx fails but its 1,088-byte
  signature is still published on-chain, and the key is not rotated. The web client then signs the next
  proposal with the SAME epoch key (`quantum-vault-multi/page.tsx:442`; count==0 cancel keeps `epoch`,
  `:529`). Each round leaks one more signature from one key; Monte Carlo on this WOTS (w=256, 34 chains):
  P(one random message forgeable) ≈ 2^-40 at 2 leaks, 2^-20 at 3, 2^-14 at 4, and the attacker grinds
  dest/nonce/new_root freely. Construct-only: the ordering step (cancel landing between the client's read
  and its approve) is unproven on mainnet. Fixes: (1) client keeps a persistent (multisig, member, epoch)
  → sha256(message) log and never signs a different message at an epoch it has signed in; (2) restrict
  propose AND count==0 cancel to an allowlisted proposer (planned: Jarvis), which removes the outsider
  race entirely; (3) optionally time-lock count==0 cancel.
- **MEDIUM — recovery-root poisoning — OPEN.** The first RecoverApprove freezes `recovery_root`; one
  unspent colluder can poison recovery for the stuck proposal (test `audit_recovery_root_poisoning_2_of_4`).
  Adds capability only when `member_count - threshold >= 2` (LOW at the planned 3-of-4, where a second
  colluder's refusal already blocks recovery). Fix: tally votes per candidate root (≤ 8 × (root, bitmap)
  slots) so a poisoner wastes only their own vote.
- **FIXED 2026-10-18 — hybrid co-signer bypass via recovery (regression in v3).** RecoverExecute had no
  co-signer check, so on a hybrid vault a WOTS-only quorum could rotate the member set without the
  co-signer. Both recovery instructions now refuse hybrid vaults (they unbrick via the co-signer cancel
  path); test `recovery_refused_on_hybrid_vault`, mutation-checked.
- **External audit pending** — required before mainnet/real funds.
- **Rotation keeps N + threshold fixed** (rotate keys only). Changing membership
  size/threshold needs them committed in `new_root` too — a future feature.
- **Fresh-key responsibility is off-chain:** the program enforces the set is
  well-formed and rotates, but cannot verify a member chose a genuinely *fresh*
  WOTS key. Members must never reuse a key.
- **176/112-bit:** 224-bit keccak scalars (≈112-bit quantum). For NIST L1 (128-bit
  quantum) use 256-bit hashes — larger signatures, re-check the 1232-byte budget.
- `MAX_MEMBERS = 8`.

---

## Observability (added for prod)
Program emits `sol_log("PQ: ...")` on success paths (propose created, member approved, execute SOL/SPL + rotate, cancel complete). Useful for indexers, monitoring approved proposals, and post-spend rotation without parsing full accounts. No rich events (pinocchio minimalism).

## Build / test / run

> **Gotcha:** build the program with `--offline` — without it, `cargo build-sbf`
> re-resolves and pulls an SBF-incompatible `getrandom 0.3.x`. `--offline` uses
> the committed lockfile.

```bash
# WOTS primitive (checksum + forgery-resistance unit tests)
cd wots && cargo test

# Program: build + 24 mollusk tests (incl. SPL positive guards)
cd .. && cargo build-sbf --offline && cargo test --offline

# Deploy to a running `solana-test-validator`
solana program deploy target/deploy/redacted_pq_vault.so \
  --program-id target/deploy/redacted_pq_vault-keypair.json --url localhost

# Transfer-hook demo program (only needed for the `hook` demo)
cd hook-program && cargo build-sbf --offline && \
  solana program deploy target/deploy/transfer_hook_counter.so \
  --program-id target/deploy/transfer_hook_counter-keypair.json --url localhost

# End-to-end demos (real RPC txs, run as 2-of-3 / 2-of-2)
cd ../client
cargo run --bin demo     # SOL
cargo run --bin spl      # SPL Token + Token-2022
cargo run --bin hybrid   # Ed25519 co-signer enforced
cargo run --bin fee      # Token-2022 transfer-fee mint
cargo run --bin hook     # Token-2022 transfer-hook mint
```

## Source map

```
wots/src/lib.rs                       checksummed WOTS (sign/recover_leaf/pubkey_leaf) + tests
src/lib.rs                            entrypoint + dispatch (inline(never) wrappers for big frames)
src/instructions/vault_instructions.rs  discriminator enum
src/instructions/create_multisig.rs   config layout + validate_member_set
src/instructions/propose.rs           proposal layout + open-proposal lock
src/instructions/approve.rs           WOTS verify + direct leaf lookup
src/instructions/execute.rs           SOL payout + rotation + check_cosigner/checked_new_leaves/assert_proposal_pda
src/instructions/execute_spl.rs       SPL/Token-2022 TransferChecked CPI + hook forwarding + rotation
src/instructions/cancel.rs            release lock on an abandoned proposal
src/tests.rs                          24 mollusk tests (incl. cancel time-lock + rotate-on-cancel + positive SPL guards + custom error paths + logging)
hook-program/src/lib.rs               minimal transfer-hook counter (demo)
client/src/{main,bin/*}.rs            5 live-localnet demos
```

## v2 — 2026-09-15: WOTS 224→256-bit (tx v1 era)

- **Why now:** Solana transaction v1 (SIMD-0296/0385) activated on mainnet 2026-09-15 (epoch 1,035), raising the
  envelope from 1,232 to 4,096 bytes. The 224-bit truncation in v1 existed only to fit 1,232 bytes.
- **Change:** `wots::N` 28→32 (full keccak-256 chains); `SIG_LEN` 952→1088; leaf/commit unchanged in shape (32 B).
  Approve ix data = 1089 B. Approve tx ≈ 1.3 KB → **requires tx v1**; test `approve` now asserts `1232 < len ≤ 4096`.
- **Security level:** 128-bit quantum / 256-bit classical per chain (NIST L1-class), up from 112/224.
- **Vector (byte-verified Rust ⇄ ui/wots.mjs ⇄ apps/web/lib/pq-wots.ts):** master=[1;32] →
  leaf `b265247d00cd77cea48f42d76bb50d0879d075a73595c4fd16e6b2aed8ec02bd`, sig 1088 B.
- **CU:** approve ≈ 598k (unchanged order; +N bytes per chain step).
- **Toolchain note:** build the program with platform-tools ≤ v1.52 (Agave 3.1.x `cargo-build-sbf`) until the mollusk
  harness is bumped — platform-tools v1.54 (Agave 4.2.2) emits an SBPF version the pinned runtime rejects
  ("Access violation in unknown section"). The 4.2.2 `solana-test-validator` IS required for tx v1 at runtime.
- Tests: 25/25.

## v3 — 2026-10-14: emergency recovery + spent-key retirement

- **RecoverApprove (9) / RecoverExecute (10)** — threshold recovery for the single-member brick (design: an internal proposal,
  reviewed and
  extended here). Recovery authority is the same unspent-WOTS quorum that could spend; a member who
  approved the stuck proposal is structurally ineligible.
- **Gap the design missed, closed:** `approve` now rejects a member whose recovery bit is set — signing
  recovery spends the one-time key, and a later approval with it would be the two-signature WOTS break.
- **Pre-existing gap closed (all rotation paths):** rotation used to require only `new set != current set`,
  so a committed set that kept a spent leaf (e.g. swapped one non-approver) re-armed that key.
  `assert_spent_retired` now rejects ANY leaf spent on the proposal (approve bitmap | recovery bitmap)
  appearing anywhere in the next set, in `execute`, `execute_spl`, both `cancel` branches and
  `RecoverExecute`. The web client already rotates every member each epoch, so legitimate flows are unaffected.
- **Layout:** proposal 186 → 220 B (recovery fields zero-init). Nothing is deployed (program id has no
  account on mainnet or devnet, verified 2026-10-14), so no migration.
- **Tests: 39/39** (+14, incl. the two audit tests) — 53/53 after v3.1: unbrick 3-of-4, spent member rejected, double-sign + root switch, count==0
  rejected, approve⇄recovery signature non-replay both ways, approve after recovery rejected, below
  threshold, wrong set, re-arm of bricker AND recovery-signer keys, time lock after quorum, partial
  rotation in execute + cancel, tx v1 size. Each new guard was mutation-checked: removing it makes its
  test fail.
- **Not done:** client UI/ix builders for recovery (program path only); proposer allowlist (design open).

## v3.1 — 2026-10-18: deep-audit v2 re-audit fixes (program tests + web client)

Re-audit with deep-audit v2 (author pass + an independent second pass; reports kept
internally). Program logic unchanged except the v3 hybrid fix above.

- **Program tests 39 → 53, every key guard mutation-proven.** A mutation run (each guard's whole condition
  disabled, full suite) showed 11 of 20 guards could be deleted with all tests passing — several negative tests
  passed for the wrong reason (`is_err()` without the error code). Added `guard_*` tests that build a state where
  ONLY that guard can fail and assert its specific error (double-approve, proposal↔config binding, execute
  threshold / destination / native-only / rent floor, co-signer wrong key AND present-but-not-signing, SPL token
  program / destination / threshold, propose nonce 0), each with a passing baseline. Re-run: **20/20 caught**,
  both halves of `check_cosigner` caught separately. (Mutation lesson: disable the WHOLE condition —
  `if false && A || B` leaves B active.)
- **Web client (`apps/web`):**
  - HIGH fixed: `/quantum-vault-multi` sent LEGACY transactions — an approve (1,090-B ix) serialises to 1,366 >
    1,232 B, so Approve could never work there. Both vault pages now send only through `lib/pq-tx.ts sendVaultTx`
    (tx v1). Proven: `scripts/pq-sendpath-test.cjs` completes a 3-of-4 spend through that path on localnet.
  - HIGH fixed (client half of signature harvesting): `lib/pq-signlog.ts` claims each (vault, member, epoch) key
    for ONE message before its signature can leave the device; a different message is refused; the claim is
    released only when the wallet rejected before broadcast. Replay test: outsider cancels → member's approve
    fails → next proposal at the same epoch is REFUSED for that key. Unit test 9 checks, mutation-checked.
    Program half (proposer allowlist for propose + count==0 cancel) still OPEN — see Known limitations.
  - HIGH fixed: Propose sent a fixed 0.05 SOL to `Keypair.generate()` (unrecoverable) — now a user-entered
    destination + amount, checked against the vault's spendable balance; Fund amount is an input too.
  - MEDIUM fixed: Approve / Execute / Execute-SPL show a confirmation dialog of amount, destination, asset and
    proposal # read from the chain at click time, behind an "I checked" checkbox; execute pays the CHAIN
    destination, not React state. Approve now signs the proposal's real mint (SPL approvals were signed as SOL).
  - MEDIUM fixed: priority fee in the v1 header (75th pct of recent fees on the tx's writable accounts, floor
    10,000 / cap 500,000 lamports; 0 on localnet), CU limit 1.4M → 700k (approve ≈598k measured); wallet path now
    waits for confirmation (it returned before landing).
  - MEDIUM fixed: sandbox approve re-reads the proposal from chain. Vault shape selectable, default 3-of-4,
    on-chain config wins after creation. Recovery UI: Sign recovery / Complete recovery (pure-WOTS; refuses a
    root that differs from the member's own seed + verified cards; honours the quorum time-lock).
  - LOW fixed: RPC field applies on blur; SPL nonce no longer bumps twice; dice field is a masked text input
    (not type=password); token metadata uses one getMultipleAccountsInfo (≤100 mints) instead of one call per mint;
    mainnet banner no longer recommends a co-signer.
- **Verified:** cargo 53/53; check:pq (seedgen + signlog + passkey); localnet send-path, recovery and lifecycle
  e2e on solana-test-validator 4.2.2; live BONK/JUP/WIF metadata via public RPC (2 RPC calls for 3 tokens);
  whole-project tsc 0 errors, eslint 0 errors. **Not verified:** interactive browser click-through of the new
  dialogs — `next dev` cannot hydrate under the site's CSP (no `unsafe-eval`); needs a production build.
- **Independent review of the fixes (second pass)** — closed after it:
  every pre-broadcast failure on BOTH send paths (keypair + wallet) and the page's RPC-allowlist check is now
  marked `notBroadcast` (was: wallet popup rejection only → falsely locked keys), `scripts/pq-tx-test.cjs`;
  confirmation wait capped at 120 s; Approve / Sign recovery disable themselves with an explanation when this
  device's key for the epoch already signed (`hasSigned`); the dialog checkbox names what that dialog asks you to
  check; the single-device sandbox now refuses any network but localnet/devnet (no spend dialog there, and its
  banner had recommended a co-signer). Localnet e2e re-run after the sender change: all pass (a failure AFTER
  broadcast still keeps the claim). These follow-ups have NOT had their own independent pass yet.
- **Still OPEN before real funds:** program half of signature harvesting (proposer allowlist for propose AND
  count==0 cancel — pq-signlog is per-device only); recovery-root poisoning (N−M≥2 shapes); hybrid co-signer
  unilateral takeover (don't configure one); interactive browser click-through of the dialogs (needs a production
  build); external audit.
