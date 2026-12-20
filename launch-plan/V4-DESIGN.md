# V4-DESIGN.md: Redacted PQ Vault, Program v4 (pinocchio)

> This is a working design document. It refers to internal plans, checklists and scripts that are not published, and parts of it predate the program as deployed: `SECURITY.md` says which. Where it and the code disagree, the code wins.


**Status:** design for the dev session (launch checklist item 2), built from the approved plan (A–G), reviewer code check of 2026-11-09, the owner's product spec and the v3 account layouts in AUDIT.md.

**Tags used in this document:**
- **⚠️ VERIFY-n**: an inference that must be checked against the code or the runtime before it is implemented. Section 9 lists them all.
- **🗳 DECISION-n**: a value or policy for the dev session to set. A default is given.

**Corrections to the plan text that this design depends on:**
- The approve signature is **1,088 B** (34 chains × 32 B, keccak-256). The plan's "Approve: same 953 B data" is stale; v4 Approve data is **1,090 B**.
- The approve runs in a **v1 transaction (SIMD-0296, 4,096 B, no lookup tables)**. The 1,232-B squeeze and the "256-bit WOTS forces a two-step approve" objection no longer apply.
- There is now room for a priority-fee instruction on every approve, and AppendChunk can carry about 3.5 KB.

---

## 0. Constants

| Name | Value | Note |
|---|---|---|
| `MAX_MEMBERS` | 8 | Unchanged from v3 |
| `MAX_PROPOSERS` | 4 | |
| `MAX_ALLOWLIST` | 16 | Applies only to top-level CPI targets (see §2.6) |
| `MAX_KEYS` | 56 | 64-account lock limit minus 8 fixed accounts in the execute tx (⚠️ VERIFY-5) |
| `MAX_IX` | 16 | |
| `MAX_IX_ACCOUNTS` | 56 | |
| `BUFFER_HEADER` | 40 | |
| `MAX_PAYLOAD` | 10,200 | Buffer account ≤ 10,240 B, the limit for creating an account via CPI (⚠️ VERIFY-6) |
| `MAX_FILLS` | 4 | Payload version 2 (§3.1a): open ranges per payload. Two private spends: 2 × (proof + tree positions) |
| `MAX_FILL_BYTES` | 512 | Total length of all open ranges. One Rings proof is 192 B, its tree positions 4 B per input tree |
| `RINGS_POOL` | `ring1GaLCuJnkUMVkX2JeZLTTX17wKsV4fZmPVzXANW` | The one program whose instructions may carry open ranges (P15) |
| `WOTS_SIG_LEN` | 1,088 | 34 × 32 B |
| `SCHEME_NONE` / `SCHEME_WOTS_K256_V2` | 0 / 1 | Values 2–255 are reserved (Falcon / ML-DSA, v5) |
| `MAX_TIME_LOCK_SECS` | 1,209,600 (14 d) | 🗳 DECISION-1 |
| `MAX_VALIDITY_SECS` | 2,592,000 (30 d) | Guarantees the lock can always be released (I10) |
| `MIN_EXEC_WINDOW_SECS` | 3,600 | Requires `valid_until ≥ now + time_lock + MIN_EXEC_WINDOW` |
| `CANCEL_DELAY_SECS` | 3,600 | 🗳 DECISION-2 |
| `COUNT0_CANCEL_MIN_AGE_SECS` | 0 | Plan B.3.3 option. 🗳 DECISION-3 |
| `GOVERNANCE_CONFIG` | compile-time `Pubkey` | `PDA([gov_multisig_id])` under the v4 program ID. Computable before deploy because the program keypair is known |
| `GOV_MIN_TIME_LOCK_SECS` | 604,800 (7 d) | 🗳 DECISION-4 |
| `DOMAIN_TAG` | `b"redacted-pq-vault:approve:v4"` (28 B) | |

**Hard denylist.** These are always rejected as a CPI target, and also as any committed key where noted:
- our own program ID (rejected as any key, not only as a program);
- `BPFLoader1111…`, `BPFLoader2111…`, `BPFLoaderUpgradeab1e…` (allowed only by the governance rule in §2.6), `LoaderV4…` and `NativeLoader1111…`;
- `ComputeBudget111…`;
- the Ed25519, Secp256k1 and Secp256r1 precompiles. They can't be CPI'd anyway; denying them gives a clear error.

**PDA seeds.** Seeds are concatenated with no length prefix, so the total seed lengths must all differ. They do (invariant I13):

| Account | Seeds | Total seed length |
|---|---|---|
| Config | `[multisig_id]` | 32 B (kept from v3) |
| Vault | `[config, b"vault"]` | 37 B |
| Proposal | `[config, nonce_le8]` | 40 B (kept from v3) |
| Buffer | `[config, nonce_le8, b"buffer"]` | 46 B |

---

## 1. Account layouts

All integers are little-endian. Every account our program owns starts with an `account_type` byte (1 = Config, 2 = Proposal, 3 = Buffer). Each handler checks the owner, the type, the exact length and, for Config, the version.

### 1.1 Config: 1,088 B, PDA `[multisig_id]`, owner = v4 program

| Off | Size | Field | Notes |
|---|---|---|---|
| 0 | 1 | `account_type` = 1 | |
| 1 | 1 | `layout_version` = 4 | |
| 2 | 1 | `bump` | Config PDA bump |
| 3 | 1 | `vault_bump` | |
| 4 | 1 | `threshold` | ≥ 1 |
| 5 | 1 | `member_count` | = popcount(`member_mask`) |
| 6 | 1 | `member_mask` | Bit i = slot i occupied. **Changed from v3:** slots are no longer contiguous, because removing a member zeroes its slot and indexes stay stable |
| 7 | 1 | `flags` | Bit 0 `OPEN_MODE` (allowlist ignored, denylist still enforced). Bits 1–7 must be 0 |
| 8 | 1 | `proposer_count` | 1..4 |
| 9 | 1 | `allowlist_count` | 0..16 |
| 10 | 2 | reserved (0) | |
| 12 | 4 | `time_lock_secs` u32 | |
| 16 | 8 | `open_nonce` u64 | 0 = no open proposal |
| 24 | 8 | `last_nonce` u64 | Highest nonce ever proposed; goes up by exactly 1 per proposal |
| 32 | 32 | `multisig_id` | |
| 64 | 32 | `vault` | Cached `PDA([config, "vault"])`, so Approve and Execute skip re-deriving it |
| 96 | 8 | `member_scheme[8]` | Per-slot scheme byte: 0 = empty, 1 = WOTS-K256-v2 |
| 104 | 32 | `slot_epoch[8]` u32 | Per-slot rotation counter. Clients derive keys from (cluster, program, config, slot, epoch). ⚠️ VERIFY-14 (v3 may use a global epoch) |
| 136 | 256 | `member_leaves[8][32]` | Occupied slots non-zero and distinct; empty slots zero |
| 392 | 128 | `proposers[4][32]` | ed25519. Can propose, append, finalize and cancel; no authority over funds |
| 520 | 512 | `allowlist[16][32]` | First `allowlist_count` entries are valid, the rest zero |
| 1032 | 4 | `settings_epoch` u32 | How many settings changes the vault has carried out (ExecuteConfig adds one; kept since the upgrade of November 2026, 0 before). A member's opening of a settings change names it: `message.rs` `opening_number` |
| 1036 | 52 | reserved (0) | Room for future fields (for example a per-vault cancel delay) |

The leaf is a 32-B commitment to the member's public key, so a future scheme with large public keys (Falcon 897 B) keeps `leaf = H(pk)` and passes `pk` in the Approve data. The scheme byte plus the 32-B leaf is all the forward-compatibility state needed.

### 1.2 Proposal: 512 B, PDA `[config, nonce_le8]`, owner = v4 program

| Off | Size | Field | Notes |
|---|---|---|---|
| 0 | 1 | `account_type` = 2 | |
| 1 | 1 | `bump` | |
| 2 | 1 | `kind` | 0 = EXEC, 1 = CONFIG |
| 3 | 1 | `status` | 0 = UPLOADING, 1 = ACTIVE (finalized). Executed and cancelled proposals are closed, not marked |
| 4 | 1 | `count` | |
| 5 | 1 | `approval_bitmap` | Bit i = slot i approved. (v3 used 32 B for this; 1 B is enough) |
| 6 | 1 | `member_mask_snapshot` | Must equal config while open |
| 7 | 1 | `threshold_snapshot` | Must equal config while open |
| 8 | 4 | `time_lock_secs` snapshot u32 | Goes into the message |
| 12 | 4 | `buffer_len` u32 | Declared payload length |
| 16 | 4 | `buffer_written` u32 | |
| 20 | 4 | reserved | |
| 24 | 8 | `nonce` u64 | |
| 32 | 8 | `created_at` i64 | |
| 40 | 8 | `valid_until` i64 | |
| 48 | 8 | `threshold_reached_at` i64 | Set **once**, when `count` first reaches threshold |
| 56 | 8 | `last_approval_at` i64 | |
| 64 | 32 | `config` | |
| 96 | 32 | `proposer` | Holder of the lock and recipient of the rent refund |
| 128 | 32 | `buffer` | Buffer PDA key |
| 160 | 32 | `new_root` | `sha256(next_leaves)`, **computed on-chain** |
| 192 | 32 | `payload_hash` | Zero while UPLOADING; `sha256(payload)` set at Finalize |
| 224 | 256 | `next_leaves[8][32]` | Non-zero exactly for slots in the current `member_mask` |
| 480 | 32 | reserved | |

The **open-proposal lock** consists of `config.open_nonce`, `proposal.nonce`, `proposal.proposer`, `proposal.created_at` and `proposal.valid_until`.

### 1.3 Buffer: `40 + buffer_len` B, PDA `[config, nonce_le8, "buffer"]`, owner = v4 program

| Off | Size | Field |
|---|---|---|
| 0 | 1 | `account_type` = 3 |
| 1 | 1 | `bump` |
| 2 | 2 | reserved |
| 4 | 4 | `payload_len` u32 (= `proposal.buffer_len`) |
| 8 | 32 | `proposal` key |
| 40 | `payload_len` | canonical payload (§3.1) |

`payload_hash` is the sha256 of bytes `[40 .. 40 + payload_len]` only. The header is excluded (mutation target M-17).

### 1.4 Vault PDA `[config, "vault"]`

- Owned by the **System program**, `data_len == 0`. The program never creates it; it exists once lamports are sent to it.
- Holds all SOL; owns every ATA; is the Rings UTXO owner; and on the governance vault it is the **program upgrade authority**.
- It signs only through `invoke_signed` inside ExecuteExec, with seeds `[config, b"vault", [vault_bump]]`.
- The config PDA holds only its own rent. This fixes v3, where `execute.rs:175-179` moved SOL by editing the config account's lamports.

---

## 2. Instructions

The discriminator is the first byte of instruction data.
- **Retired:** 4, 6, 7 (legacy transfer), 9, 10 (recovery) and any undefined value fail with `RetiredInstruction`.
- **Added 2026-11-11:** Retire (19), and a changed Approve, Propose, Execute and Cancel: see §10, which overrides what §2.2, §2.5 and §2.7–2.9 say about member keys.
- **Clock:** handlers read the time through the `Clock::get()` syscall; no sysvar account is passed.
- **Errors:** listed in §2.10.
- **Account flags:** s = signer, w = writable.

**Checks shared by every handler that takes a config and a proposal:**
- **C-CFG:** `owner == program_id`, `len == 1088`, `type == 1`, `version == 4`.
- **C-PROP:** owner, `len == 512`, `type == 2`, `proposal.config == config.key`, `proposal.nonce == config.open_nonce`.
- **C-BUF:** owner, `type == 3`, `buffer.key == proposal.buffer`, `buffer.proposal == proposal.key`, `len == 40 + buffer_len`.

**Closing an account** means: move all its lamports to the recipient, zero the data, resize it to 0 and assign it to the System program. This prevents revival within the same transaction.

**Prefunded PDAs.** An attacker can predict `last_nonce + 1` and send lamports to the PDA so that `create_account` fails. Every PDA creation therefore checks the existing lamports: if they are above 0, do `transfer` of any shortfall, then `allocate`, then `assign`, all signed with the PDA seeds. Otherwise use `create_account`.

### 2.1 CreateMultisig (3)

**Data**

| Off | Size | Field |
|---|---|---|
| 0 | 32 | `multisig_id` |
| 32 | 1 | `threshold` |
| 33 | 1 | `member_count` (initial slots `0..n`) |
| 34 | 1 | `flags` |
| 35 | 1 | `proposer_count` |
| 36 | 4 | `time_lock_secs` |
| 40 | 32 | `ed25519_authority` (**must be all zero**; kept only so that check 4 has a testable rejection) |
| 72 | 8 | `member_scheme[8]` |
| 80 | 256 | `member_leaves[8][32]` |
| 336 | 128 | `proposers[4][32]` |
| 464 | 1 | `allowlist_count` |
| 465 | 32 × n | `allowlist` |

The maximum size is 977 B, which needs a v1 tx.

**Accounts:** 0 payer (s, w) · 1 config (w) · 2 System program.

**Checks, in order:**
1. Payer is a signer → `MissingSignature`.
2. `data.len == 465 + 32 × allowlist_count`, and `allowlist_count ≤ 16` → `MalformedData`.
3. `ed25519_authority` is all zero → `HybridRemoved`.
4. `1 ≤ threshold`, `member_count ≤ 8`, and `member_count − threshold ≥ 1` → `InvalidThreshold` / `NoMargin`.
5. Member set: slots `< n` have a non-zero leaf and scheme == 1; slots `≥ n` have a zero leaf and scheme == 0; all leaves are pairwise distinct → `InvalidMemberSet` / `UnsupportedScheme` / `DuplicateLeaf`.
6. `1 ≤ proposer_count ≤ 4`; proposers are non-zero and distinct; unused entries are zero → `InvalidProposers`.
7. Allowlist entries are non-zero, distinct and not on the denylist. The upgradeable loader is allowed only if `config == GOVERNANCE_CONFIG` → `InvalidAllowlist` / `DeniedProgram`.
8. `time_lock ≤ MAX_TIME_LOCK`. If `config == GOVERNANCE_CONFIG`: `time_lock ≥ GOV_MIN_TIME_LOCK` and `OPEN_MODE` is not set → `TimeLockOutOfRange` / `InvalidFlags`.
9. `flags & !1 == 0` → `InvalidFlags`.
10. `find_program_address([multisig_id]) == config.key` → `InvalidPda`. The config must be uninitialised (data_len 0, System owner) → `AlreadyInitialized`.
11. Compute `vault, vault_bump = find_program_address([config, "vault"])`.

**State changes:** create the config (1,088 B, rent from the payer, with the prefund handling); write every field; `open_nonce = last_nonce = 0`; `slot_epoch = 0`.

**Log:** `sol_log_data(["PQ4", 0x01 create, config, vault])`.

### 2.2 ProposeExec (11) / ProposeConfig (15)

Both use one handler; `kind` = 0 for 11 and 1 for 15.

**Data**

| Off | Size | Field |
|---|---|---|
| 0 | 8 | `nonce` |
| 8 | 8 | `valid_until` i64 |
| 16 | 4 | `payload_len` |
| 20 | 1 | `flags` (bit 0 = FINALIZE when complete) |
| 21 | 256 | `next_leaves[8][32]` |
| 277 | rest | inline chunk (0..`payload_len` B) |

**Accounts:** 0 proposer (s, w; pays rent) · 1 config (w) · 2 proposal (w) · 3 buffer (w) · 4 System program.

**Checks, in order:**
1. C-CFG.
2. The proposer signs and is in `config.proposers[..proposer_count]` → `NotProposer`.
3. `config.open_nonce == 0` → `ProposalOpen`.
4. `nonce == config.last_nonce + 1` (which also rules out 0) → `StaleNonce`. Changed 2026-11-11 (audit pass 1, reviewer S1): with "any higher nonce" one proposer device could propose `u64::MAX`, cancel, and leave the vault without a usable nonce for ever.
5. `now < valid_until ≤ now + MAX_VALIDITY` and `valid_until ≥ now + time_lock + MIN_EXEC_WINDOW` → `BadValidity`.
6. `1 ≤ payload_len ≤ MAX_PAYLOAD` and `inline_len ≤ payload_len` → `PayloadTooLarge` / `MalformedData`.
7. For each slot i: `next_leaves[i] ≠ 0` if and only if `member_mask` bit i is set → `InvalidMemberSet`.
8. Non-zero `next_leaves` are pairwise distinct → `DuplicateLeaf`.
9. No non-zero `next_leaves[i]` equals any current `member_leaves[j]` (all 8 × 8 pairs) → `LeafNotFresh`.
10. Proposal PDA `[config, nonce]` and buffer PDA `[config, nonce, "buffer"]` match the passed keys and are uninitialised → `InvalidPda` / `AlreadyInitialized`.

**State changes:**
- Create the proposal (512 B) and the buffer (40 + `payload_len`), with the proposer paying and the prefund handling.
- Write the proposal: kind, `status = UPLOADING`, the snapshots, nonce, `created_at = now`, `valid_until`, proposer, buffer, `next_leaves`, and `new_root = sha256(next_leaves[0..256])`.
- Write the buffer header, copy the inline chunk and set `buffer_written = inline_len`.
- Set `config.open_nonce = nonce` and `config.last_nonce = nonce`.
- If FINALIZE is set and `written == len`, run the §2.4 logic in the same instruction. Otherwise, if FINALIZE is set, fail with `Incomplete`.

**Log:** `["PQ4", 0x02 propose, nonce, kind, new_root]`.

> For a **config** proposal, `next_leaves` is the *rotation* of the current members, including members the payload removes. Cancel needs those leaves. Members being added come from the payload (§3.2).

### 2.3 AppendChunk (12)

**Data:** `flags u8` (bit 0 FINALIZE) · `offset u32` · chunk.

**Accounts:** 0 proposer (s) · 1 config · 2 proposal (w) · 3 buffer (w).

**Checks, in order:**
1. C-CFG, C-PROP, C-BUF.
2. The signer equals `proposal.proposer` → `NotProposer`.
3. `status == UPLOADING` → `AlreadyFinalized`.
4. `now ≤ valid_until` → `Expired`.
5. `offset == buffer_written` (sequential only, no overwrites) → `BadOffset`.
6. `offset + chunk_len ≤ buffer_len` and `chunk_len ≥ 1` → `PayloadTooLarge`.

**State changes:** copy the chunk; `buffer_written += chunk_len`. If FINALIZE is set: when `written == len`, run §2.4, otherwise fail with `Incomplete`.

### 2.4 Finalize (13)

**Data:** none. **Accounts:** 0 proposer (s) · 1 config · 2 proposal (w) · 3 buffer.

**Checks, in order:**
1. C-CFG, C-PROP, C-BUF.
2. The signer equals `proposal.proposer` → `NotProposer`.
3. `status == UPLOADING` → `AlreadyFinalized`.
4. `buffer_written == buffer_len` → `Incomplete`.
5. `now ≤ valid_until` → `Expired`.
6. Parse and validate the payload: kind 0 uses §3.1 with the rules in §2.6; kind 1 uses §3.2. The parse runs zero-copy over the buffer.

**State changes:** `payload_hash = sha256(buffer[40..40 + len])`; `status = ACTIVE`. The buffer is now frozen: AppendChunk rejects a non-UPLOADING proposal, and nothing else writes to it.

**Log:** `["PQ4", 0x03 finalize, nonce, kind, payload_hash]`.

### 2.5 Approve (5)

**Superseded 2026-11-11 by §10 point 2** (data `slot ‖ next_link ‖ sig` = 1,122 B; config is writable; the seat's key changes here).

**Data:** `slot u8` · `sig[1088]` = **1,090 B**.

⚠️ VERIFY-1: v3's Approve may not carry a slot byte (953 = 1 + 952 suggests it doesn't, which would mean v3 searches for the matching leaf). v4 makes the slot explicit.

**Accounts:** 0 config · 1 proposal (w). The fee payer can be any relayer or operator key and isn't read. No member wallet ever pays fees.

**Checks, in order:**
1. C-CFG, C-PROP.
2. `status == ACTIVE` → `NotFinalized`.
3. `now ≤ valid_until` → `Expired`.
4. `slot < 8`, `member_mask` bit `slot` is set, and `scheme[slot] == 1` → `BadSlot` / `UnsupportedScheme`.
5. `approval_bitmap` bit `slot` is clear → `AlreadyApproved`.
6. Rebuild the message M (§3.3) **from stored fields only**: `config.vault`, the proposal fields and `program_id`.
7. `wots::verify(sig, M)` recovers a public-key commitment that equals `member_leaves[slot]` → `BadSignature`. ⚠️ VERIFY-2: confirm the parameters (w = 256, 32 + 2 chains), how the leaf is derived, and whether `wots` hashes M internally the way v3 passes its 144-B message.

**State changes:**
- Set bitmap bit `slot`; `count += 1`; `last_approval_at = now`.
- If `count ≥ threshold` and `threshold_reached_at == 0`, set `threshold_reached_at = now`.
- Approvals past the threshold are allowed. They are harmless, because the full set rotates on execute.

**Log:** `["PQ4", 0x04 approve, nonce, slot, count]`.

### 2.6 Payload rules checked at Finalize (kind 0)

These run against the §3.1 encoding:

| # | Rule | Error |
|---|---|---|
| P1 | `version ∈ {1, 2}` | `MalformedPayload` |
| P2 | `1 ≤ n_keys ≤ MAX_KEYS` | `KeyCountExceeded` |
| P3 | Keys pairwise distinct (O(n²), ≤ 1,540 compares) | `DuplicateKey` |
| P4 | No key ∈ {config, proposal, buffer, program_id} | `ForbiddenKey` |
| P5 | Each flag byte satisfies `flags & !0b11 == 0` | `MalformedPayload` |
| P6 | Signer bit (bit 1) set **only** on `key == config.vault` | `ForbiddenSigner` |
| P7 | `1 ≤ n_ix ≤ MAX_IX`; each `prog_idx < n_keys`; `n_acc ≤ MAX_IX_ACCOUNTS`; each `acc_idx < n_keys`; `data_len ≤ remaining` | `MalformedPayload` |
| P8 | Program key is not writable | `WritableProgram` |
| P9 | Program key is not on the denylist (loader excepted by P11) | `DeniedProgram` |
| P10 | Program key is in the allowlist, unless `OPEN_MODE` is set | `NotAllowlisted` |
| P11 | If the program is the upgradeable loader: `config == GOVERNANCE_CONFIG`, `time_lock ≥ GOV_MIN_TIME_LOCK`, and `u32 data[0..4]` ∈ {3 Upgrade, 4 SetAuthority, 6 ExtendProgram, 7 SetAuthorityChecked} (⚠️ VERIFY-10) | `LoaderDenied` |
| P12 | Every key is referenced at least once, as a program or an account (no hidden padding keys) | `UnusedKey` |
| P13 | The cursor ends exactly at `payload_len` (version 2: after the annex) | `TrailingBytes` |
| P14 | Version 2 only. `n_fill ≤ MAX_FILLS`; every open range names an existing instruction, has `len ≥ 1` and lies inside that instruction's data; the ranges are sorted by (instruction, offset) and do not overlap; their total length is ≤ `MAX_FILL_BYTES` | `BadFill` |
| P15 | Version 2 only. The program of an instruction with an open range is `RINGS_POOL`; every byte of every open range is zero in the payload | `FillDenied`; `BadFill` |

Three points about scope:
- P14 and P15 say **where** bytes may be left open, not what they mean. The program does not know where a Rings proof sits inside a pool call: a proposer can leave any ≤ 512 bytes of a pool call open, and whoever executes chooses them (ExecuteExec is permissionless). The approver's client must therefore refuse any open range that is not exactly a spend's proof and its tree positions (§5.6).
- The allowlist governs **top-level CPI targets only**. Jupiter's own inner calls into AMMs are not policed; only the post-checks in §6 bound what they can do.
- That is why `OPEN_MODE` comes with a hard warning in the client.

### 2.7 ExecuteExec (14): permissionless

**Data:** `nonce u64`, then the bytes for the payload's open ranges, concatenated in table order (version 2; nothing for version 1).

**Accounts:**

| # | Account | Flags |
|---|---|---|
| 0 | config | w |
| 1 | proposal | w |
| 2 | buffer | w |
| 3 | vault | r; w if it is committed writable |
| 4 | rent_recipient | w |
| 5 .. 5 + n_keys | the committed keys, in order | writable as committed |

**Checks, in order:**
1. C-CFG, C-PROP, C-BUF; `kind == 0` → `WrongKind`.
2. `data.len() ≥ 8` → `MalformedData`; `data.nonce == proposal.nonce` → `NonceMismatch`.
3. `status == ACTIVE` → `NotFinalized`.
4. `count ≥ config.threshold` and `threshold_reached_at ≠ 0` → `BelowThreshold`.
5. `now ≥ threshold_reached_at + time_lock_secs` → `TimeLocked`.
6. `now ≤ valid_until` → `Expired`.
7. `accounts[3].key == config.vault` → `InvalidPda`.
8. `accounts[4].key == proposal.proposer` → `WrongRentRecipient`.
7a. `data.len() − 8 ==` the total length of the payload's open ranges (0 for version 1) → `MalformedData`. The bytes themselves are written after the state changes below.
9. `accounts.len() == 5 + n_keys` → `KeyMismatch`.
10. For each i: `accounts[5+i].key == keys[i]` → `KeyMismatch`; committed writable implies passed writable → `WritableMismatch`.
11. Loader Upgrade only: the buffer account named in the Upgrade instruction (its account index 2) has loader state `Buffer` with `authority == vault`. ⚠️ VERIFY-10: the layout is assumed to be `u32 tag = 1`, then `[4] = 1`, then `[5..37] = authority`. Fails with `UpgradeBufferAuthority`.
12. Pre-snapshot for the post-checks (§6.2): a list of the vault-owned token accounts, mints and stake accounts among the writable committed keys. These are fixed-size stack arrays; there are at most 56.

**State changes, before any CPI:**
- Rotate the full set: for each occupied slot i, `member_leaves[i] = next_leaves[i]` and `slot_epoch[i] += 1`.
- `open_nonce = 0`.
- Drop every `RefMut` on config and proposal.
- **Step 7a, version 2 only:** copy the executor's bytes into the open ranges of the buffer, in table order. Nothing else in the buffer changes: every account, every program and every other data byte is what the members approved. The mutable borrow on the buffer ends before the CPI loop.

**CPI loop:** for each instruction in the buffer, build the metas from the committed flags (signer only for the vault), build the account-info slice from `accounts[5..]`, and call `invoke_signed(..., &[[config, b"vault", [vault_bump]]])`.
- The instruction data points zero-copy into the buffer. The buffer is never passed to a CPI, so holding a shared borrow on it is safe.
- Whether the filled bytes are good is decided by the called program (the Rings pool verifies the proof against the rest of the call). If it refuses, the CPI fails and the whole transaction reverts: no rotation, the proposal stays open, the buffer's open ranges are zero again.
- ⚠️ VERIFY-12/13: pinocchio's matching of account infos to metas, its handling of duplicate accounts, and whether the program account must be among the infos.

**Post-checks:** §6.2 → `VaultTampered`, `TokenAuthorityChanged`, `StakeAuthorityChanged`, `ConfigRentViolation`.

**Close:** close the proposal and the buffer to the rent recipient.

**Log:** `["PQ4", 0x05 execute, nonce, kind, payload_hash, rotated_mask]`.

### 2.8 ExecuteConfig (16): permissionless

**Data:** `nonce u64`. **Accounts:** 0 config (w) · 1 proposal (w) · 2 buffer (w) · 3 rent_recipient (w).

**Checks:** 1–6 and 8 as in §2.7, with `kind == 1`. Then parse §3.2 again; it was already validated at Finalize, and the second parse is defence in depth.

**State changes, in this order:**
1. **Rotate:** each occupied slot takes `next_leaves[i]` and `slot_epoch[i] += 1`.
2. **Remove:** for each bit in `remove_mask`, set leaf = 0 and scheme = 0, and clear the mask bit.
3. **Add:** for each bit in `add_mask`, set the leaf from `add_leaves`, set the scheme from `add_scheme`, set the mask bit, and `slot_epoch[i] += 1`. A slot that was also removed (replace) gets **one** epoch increment in total.
4. Write `threshold`, `time_lock_secs`, `flags`, `proposers` and `allowlist`; recompute `member_count`.
5. Re-run `validate_config` on the final state: I4, the governance minimums and the allowlist rules → `InvalidMemberSet` and related errors.
6. `open_nonce = 0`; close both accounts.

**Log:** `0x06`.

### 2.9 Cancel (8)

**Data:** `nonce u64`. **Accounts:** 0 config (w) · 1 proposal (w) · 2 buffer (w) · 3 rent_recipient (w) · 4 (optional) a listed proposer (s).

**Checks, in order:**
1. C-CFG, C-PROP, C-BUF; `data.nonce == proposal.nonce`; `accounts[3] == proposal.proposer`.
2. Choose the case:

| Case | Condition | Authority | Timing |
|---|---|---|---|
| **E** (expired) | `now > valid_until` | Permissionless | None. The proposal can't execute, so there is nothing to race |
| **U** (upload abandoned) | `status == UPLOADING` and `now > created_at + UPLOAD_WINDOW` (3,600 s), not expired | Permissionless | None. No key has signed an unfinished upload; it only holds the slot (audit pass 1, reviewer G9; added 2026-11-11) |
| **Z** (zero) | `count == 0` and not expired (includes UPLOADING inside the upload window) | Account 4 signs and is in `config.proposers`; any listed proposer, so a dead Jarvis can't hold the lock → `NotProposer` | `now ≥ created_at + COUNT0_CANCEL_MIN_AGE` → `CancelTooEarly` |
| **S** (spent) | `count > 0` and not expired | Listed proposer, as in Z | `anchor = threshold_reached_at ≠ 0 ? threshold_reached_at + time_lock : last_approval_at`; require `now ≥ anchor + CANCEL_DELAY` → `CancelTooEarly` |

3. **Rotate only spent slots** (cases E and S when `count > 0`): for each bit set in `approval_bitmap`, `member_leaves[i] = next_leaves[i]` and `slot_epoch[i] += 1`. Unspent slots keep their leaf. There can be no duplicates: `next_leaves` are distinct among themselves and disjoint from the old set (propose checks 8–9).
4. `open_nonce = 0`; close both accounts.

**Log:** `["PQ4", 0x07 cancel, nonce, case, rotated_mask]`.

**Timing in case S:**
- Once quorum is reached, executors get a window of `CANCEL_DELAY` after the time lock ends, so a cancel can never beat an execute.
- Before quorum, approvers get `CANCEL_DELAY` after each approval.
- The time lock is **not** a veto window. Its purpose is giving outside observers time to react (users exiting before a governance upgrade). 🗳 DECISION-5: confirm that this is the intended semantics.

### 2.10 Errors (`ProgramError::Custom(n)`)

| n | Error | n | Error | n | Error |
|---|---|---|---|---|---|
| 1 | InvalidAccountOwner | 19 | BadValidity | 37 | BadSignature |
| 2 | InvalidAccountType | 20 | PayloadTooLarge | 38 | NonceMismatch |
| 3 | InvalidPda | 21 | BadOffset | 39 | BelowThreshold |
| 4 | AlreadyInitialized | 22 | AlreadyFinalized | 40 | TimeLocked |
| 5 | HybridRemoved | 23 | NotFinalized | 41 | KeyMismatch |
| 6 | InvalidThreshold | 24 | Incomplete | 42 | WritableMismatch |
| 7 | NoMargin | 25 | MalformedPayload | 43 | WrongRentRecipient |
| 8 | InvalidMemberSet | 26 | TrailingBytes | 44 | VaultTampered |
| 9 | DuplicateLeaf | 27 | DuplicateKey | 45 | TokenAuthorityChanged |
| 10 | LeafNotFresh | 28 | UnusedKey | 46 | StakeAuthorityChanged |
| 11 | UnsupportedScheme | 29 | ForbiddenKey | 47 | CancelTooEarly |
| 12 | InvalidProposers | 30 | ForbiddenSigner | 48 | ConfigRentViolation |
| 13 | InvalidAllowlist | 31 | NotAllowlisted | 49 | RetiredInstruction |
| 14 | DeniedProgram | 32 | LoaderDenied | 50 | UpgradeBufferAuthority |
| 15 | TimeLockOutOfRange | 33 | WritableProgram | 51 | WrongKind |
| 16 | NotProposer | 34 | Expired | 52 | KeyCountExceeded |
| 17 | ProposalOpen | 35 | BadSlot | 53 | MalformedData |
| 18 | StaleNonce | 36 | AlreadyApproved | 54 | InvalidFlags / MissingSignature (55) |

Swaps and open ranges: 56 BadIntent · 57 SlippageExceeded · 58 BadFill (P14; an open range that is not zero in the payload) · 59 FillDenied (an open range in an instruction that does not call `RINGS_POOL`). Key schedule: 60 NotAnApproval (Retire: the bytes are not an approval by this seat of this vault on this cluster).

### 2.11 Governance-vault upgrade path

1. Deploy v4 with a fresh program keypair. Derive `GOVERNANCE_CONFIG = PDA([gov_multisig_id])` and compile it in.
2. Run CreateMultisig for the governance vault: pure WOTS, `time_lock ≥ 7 d`, no open mode, allowlist = `[BPFLoaderUpgradeable]`.
3. The deployer key runs loader `SetAuthority(program → gov vault PDA)`. Verify on-chain that ProgramData's authority equals the vault PDA, and that the deployer key no longer holds any authority.
4. **Each upgrade:**
   - Write the new ELF to a loader buffer, then `SetBufferAuthority(buffer → gov vault PDA)`. From then on only the vault can change or close it.
   - The client checks that the buffer's sha256 equals the verifiable build hash.
   - ProposeExec with a single Upgrade instruction, then approve, wait the 7-day time lock, then ExecuteExec. Execute check 11 enforces the buffer authority.
5. **Going immutable:** a `SetAuthority(new = None)` proposal through the same path.
6. **Circular risk:** if a bug breaks ExecuteExec, upgrades are frozen too. Accepted per plan B.5.

⚠️ **VERIFY-9 (blocking):** can a program be upgraded by a CPI from the program being upgraded (self-upgrade)? Test this on LiteSVM and devnet first. If the runtime forbids it, deploy a **second instance** of the v4 bytecode (governance program G) that holds the upgrade authority of the main program M; G's own authority is set to None or to a vault on M.

---

## 3. Encodings

### 3.1 Exec payload (kind 0), canonical

```
u8   version            = 1
u8   n_keys             (1..=56)
[u8;32] × n_keys        keys (resolved pubkeys; never lookup-table indexes)
u8   × n_keys           flags  (bit0 = writable, bit1 = signer; signer ⇒ key == vault)
u8   n_ix               (1..=16)
repeat n_ix:
  u8   prog_idx
  u8   n_acc
  u8 × n_acc  acc_idx
  u32  data_len (LE)
  [u8; data_len] data
```

- Per-key flags work like a Solana message: the writable bit is the union over all instructions.
- Encoding is canonical because P3, P12 and P13 leave no freedom in key order or padding beyond what the proposer chose, and the bytes themselves are what get hashed.
- The approver's client re-downloads the buffer from chain, checks `sha256 == payload_hash`, and decodes **those same bytes** for review.

### 3.1a Exec payload version 2: bytes left open until execution

Added 2026-11-10 for private spends (§5.6). Version 2 is the version 1 body with `version = 2`, followed by a trailer:

```
u8   n_fill             (0..=4)
repeat n_fill:
  u8   ix               index of the instruction the range belongs to
  u16  offset (LE)      inside that instruction's data
  u16  len (LE)         (≥ 1)
u16  annex_len (LE)
[u8; annex_len] annex   opaque to the program
```

- An **open range** is a stretch of one instruction's data that the members do not fix. In the payload it is all zeros (P15), so one spend has one `payload_hash` no matter when its proof is made. ExecuteExec receives the bytes and writes them in before the CPI loop (§2.7 step 7a).
- Only instructions that call the Rings pool may have open ranges (P15). Everything else is refused at Finalize.
- The **annex** is covered by `payload_hash` like every other payload byte and is never read by the program. The client puts there what a member's device needs to produce the open bytes at execution (§5.6).
- A version 2 payload with `n_fill = 0` is legal: an annex without open bytes.

### 3.2 Config-change payload (kind 1)

```
u8   version = 1
u8   new_threshold
u8   remove_mask        (⊆ current member_mask)
u8   add_mask           (∩ (member_mask & !remove_mask) == 0; may overlap remove_mask = "replace")
[u8;32] × popcnt(add_mask)   add_leaves (slot order; non-zero, distinct,
                              ∉ current leaves, ∉ next_leaves)
u8   × popcnt(add_mask)      add_scheme (== 1)
u32  new_time_lock_secs
u8   new_flags
u8   proposer_count, [u8;32] × proposer_count   (full replacement)
u8   allowlist_count, [u8;32] × allowlist_count (full replacement)
```

**Checks at Finalize (computed on the result state):**
- `new_member_count − new_threshold ≥ 1` and `new_threshold ≥ 1`;
- the §2.1 rules for time lock, governance, proposers and allowlist;
- no trailing bytes.

Fails with `NoMargin`, `InvalidMemberSet`, etc. Added leaves come from fingerprint-verified invite cards, derived for epoch `slot_epoch[i] + 1`.

### 3.3 WOTS message M (210 B, fixed layout)

**Superseded 2026-11-11 by §10 point 3:** 211 B, tag `…approve:v5`, bytes 133..165 = the seat's next link, byte 210 = the seat.

| Off | Size | Field |
|---|---|---|
| 0 | 28 | `"redacted-pq-vault:approve:v4"` |
| 28 | 32 | `program_id` |
| 60 | 32 | `config` |
| 92 | 32 | `vault_pda` |
| 124 | 8 | `nonce` u64 LE |
| 132 | 1 | `kind` (0 exec, 1 config) |
| 133 | 32 | `new_root` |
| 165 | 32 | `payload_hash` |
| 197 | 8 | `valid_until` i64 LE |
| 205 | 4 | `time_lock_secs` u32 LE |
| 209 | 1 | `cluster` (0 devnet build, 1 mainnet build; `state.rs CLUSTER`) |

- **Separation from v3:** v3's raw 144-B message has a different length and no tag. Including `program_id` stops replay across deployments.
- **Separation between kinds:** the `kind` byte separates exec from config.
- **Cluster:** the program cannot ask which cluster it runs on (there is no genesis-hash syscall), so the build says it: the last byte of M is a constant, 0 in the default build and 1 with `--features mainnet` (added 2026-11-11, audit pass 1, reviewer G14). An approval given on devnet is therefore not a signature on mainnet even for the same program id, vault and keys (test: a mainnet-tagged signature is refused by the devnet build with `BadSignature`). Per-cluster keystores stay a client rule (SL1). A mainnet build made without the feature fails loudly: the site's mainnet message never verifies.
- **Injectivity:** nonces never repeat and the proposal is immutable after Finalize, so **(config, nonce) maps to exactly one M** (I2).

### 3.4 Client sign-log rules

| # | Rule |
|---|---|
| SL1 | One keystore per (genesis_hash, program_id). v3 and v4 keystores are separate namespaces |
| SL2 | Log key = (genesis, program, config, slot, slot_epoch, leaf); value = (`sha256(M)`, nonce, proposal key) |
| SL3 | **Write-ahead:** the entry is fsynced before the signature leaves the device. After a crash, re-emitting the signature for the *same* M is allowed (WOTS is deterministic, so it is byte-identical) |
| SL4 | Refuse to sign any M' ≠ M with a leaf that already has an entry |
| SL5 | **Chain check before signing:** `config.member_leaves[slot] == local leaf` and `slot_epoch` matches. Scan `getSignaturesForAddress(config)` back to the last `rotate` event for the slot, **including failed transactions and inner instructions** (someone may wrap our Approve in a CPI). Any Approve with this slot that references a proposal account ≠ the current one means the key is **dirty**: refuse (⚠️ VERIFY-17) |
| SL6 | Recompute M from chain: `payload_hash` from the buffer bytes, `new_root = sha256(next_leaves)`, `next_leaves[slot] ==` own derived leaf for epoch + 1, and also check other members' slots wherever a fingerprint-verified card is held |
| SL7 | Simulate first. Never send unless `status == ACTIVE`. Refuse within `APPROVE_SAFETY` (10 min, 🗳 DECISION-6) of `valid_until`, or when a case-S cancel will be eligible within that window |
| SL8 | Each slot lives in exactly one keystore. Export is a **move**: the source marks the slot "moved" and refuses to sign |
| SL9 | Remove v3 `page.tsx:442/529` (re-signing with the same epoch key) |

---

## 4. Transaction size and compute

The v1 overhead is assumed to be about the same as legacy (sigs + header + keys + blockhash). ⚠️ VERIFY-4: confirm the exact SIMD-0296 encoding, and whether LiteSVM can serialize v1 transactions. Measure every row in phase 0 and record it in `src/tests.rs` (that file already asserts 1,232 < approve ≤ 4,096).

| Tx | Format | Composition | Est. size | Limit | CU |
|---|---|---|---|---|---|
| CreateMultisig | v1 | 1 sig, 4 keys, data ≤ 977 | ≤ ~1,250 | 4,096 | ~30k + create |
| Propose (+ inline + finalize) | v1 | 1 sig, 6 keys (proposer, config, proposal, buffer, System, program) + CU limit/price; data 277 + inline | inline ≤ **~3,200 B** | 4,096 | ~50k + 2 creates + sha256 |
| AppendChunk | v1 | 1 sig, 5 keys + CU limit/price; data 5 + chunk | chunk ≤ **~3,500 B** (target 3,584 max) | 4,096 | ~10k |
| Finalize | legacy / v1 | 1 sig, 4 keys | ~250 | — | parse O(n²) + sha256(≤10 KB): ≲ 40k |
| **Approve** | **v1 (required)** | 1 sig (relayer), 5 static keys (payer, config, proposal, program, ComputeBudget), SetCULimit + **SetCUPrice** + Approve (1,090) | **~1,380 B** | 4,096; **no lookup tables in v1** (none needed) | **1,072,198 − 32,385·k CU**, k = high byte of the signature's checksum, usually 14–17 (≈ 520k–620k), worst case 1.07M; clients ask for 1.2M (measured 2026-11-10, VERIFY-16 last section) |
| 2 approves bundled (optional, via relayer) | v1 | as above, 2 × 1,096 | ~2,480 | 4,096 | ~1.0M ≤ 1.4M |
| **ExecuteExec** | **v0 + lookup tables** | 1 sig, static: payer, program, ComputeBudget; everything else via lookup tables (≈1 B each); data 9 B, plus the open bytes of a version 2 payload (196 B for one private spend, ≤ 512 B) | ~400 B at 61 accounts | 1,232 | ~20–40k + callees |
| ExecuteExec (alternative) | v1, no lookup tables | 61 accounts × 32 | ~2,250 | 4,096 | same |

The binding limit on execute is the **per-tx account-lock limit** (assumed 64 → `MAX_KEYS = 56`; ⚠️ VERIFY-5). The tx byte size is not the constraint. ExecuteExec carries no signature payload, so it can use v0 with lookup tables. The commitment covers resolved keys, so lookup tables are a size device only.

**Transactions per operation (3-of-5):**

| Operation | Payload | Txs |
|---|---|---|
| SOL / SPL transfer | ~200–400 B | Propose + finalize inline (1) + 3 approves + execute = **5** |
| Jupiter swap (30–40 keys) | ~1.3–1.6 KB | **5** (fits inline) |
| Rings private spend (send or make public), version 2 | 4,951 B measured for the smallest (one input, SOL): body ≈ 0.85 KB + plan in the annex 4,097 B. Two inputs: 5,971 B measured (about 1,020 B per extra input) | Propose + 1 append (+ finalize) + 3 + 1 = **6** |
| Rings unshield → swap → reshield | ~4.5–6 KB (⚠️ VERIFY-16), plus the plan in the annex ≈ 4.1 KB | Propose + 2 appends + 3 + 1 = **7** (estimate) |
| Maximum payload | 10,200 B | Propose + 2 appends + 3 + 1 = **7** |

**Other limits:**
- **CPI depth:** our program → Jupiter → AMM → Token is 4 levels (⚠️ VERIFY-8: limit 4 vs 8). Each payload instruction is a separate top-level CPI, so depth doesn't add up across instructions.
- **Rent fronted by the proposer, refunded on close:** proposal ≈ 0.0045 SOL; buffer ≤ ≈ 0.072 SOL at 10,240 B.

---

## 5. Rings integration (adapter boundary, no Rings bytes)

**On-chain:** Rings is just allowlisted program IDs; every Rings action is an exec payload signed by the vault PDA through `invoke_signed`. There is no Rings-specific program code, so integrating Rings needs no re-audit of the program. The TS adapter does go into audit tranche 2.

**Client interface** (in `lib/privacy/rings-adapter.ts`, implementing the `PrivacyBackend` seam):

```ts
interface PayloadIx { programId: PublicKey; keys: { pubkey: PublicKey; isSigner: boolean; isWritable: boolean }[]; data: Uint8Array }
interface AdapterPlan {
  ixs: PayloadIx[];
  programs: PublicKey[];          // must ⊆ config.allowlist
  expiresAt: number;              // earliest of proof / Merkle-root / quote expiry
  cuEstimate: number;
  decoded: DecodedAction[];       // for the review popup
  expectedDeltas: BalanceDelta[]; // checked against simulation
  publicResidual?: { mint: PublicKey; maxAmount: bigint };
}
interface RingsAdapter {
  shield(v: VaultCtx, mint: PublicKey, amount: bigint): Promise<AdapterPlan>;
  privateTransfer(v: VaultCtx, mint: PublicKey, amount: bigint, to: RingsAddress): Promise<AdapterPlan>;
  unshield(v: VaultCtx, mint: PublicKey, amount: bigint, dest: PublicKey): Promise<AdapterPlan>;
}
```

**The composer rejects a plan unless all of these hold:**
- every `isSigner` key equals the vault PDA;
- programs ⊆ allowlist;
- merged keys ≤ 56;
- gate G4 (proof lifetime vs time lock) is **gone** since 2026-11-10: a private spend's proof is no longer part of
  what the members approve, it is made when the proposal executes (§5.6), so a proposal cannot outlive its proof. The
  `expiresAt` field of `AdapterPlan` is replaced by `open` (the open ranges and the annex, or null). History: with the
  proof made at propose time, a stale proof left the vault locked for at least `CANCEL_DELAY` and used up the
  approvers' one-time keys, and a vault whose time lock was longer than the proof lifetime (mainnet ≈ 2–28 h measured)
  could not spend privately at all;
- the encoded payload is ≤ `MAX_PAYLOAD` (a spend carries its plan in the annex, ≈ 4.1 KB at the smallest);
- `Σ cuEstimate + 60k ≤ 1.4M`;
- **version 1 payloads only** (making private, registering, anything without a spend): nothing needs a secret or `signMessage` at execute time; every byte is inside the payload. A private **spend** is different since 2026-11-10: see §5.6.

**unshield → swap → reshield** is the concatenation of:
1. `unshield(mint_in, amt_in, dest = vault ATA)`
2. Jupiter `exactIn(amt_in → mint_out, min_out)`, with min_out committed in the instruction data
3. `shield(mint_out, min_out)`

Points to check:
- The amount actually received minus `min_out` stays **public** in the vault ATA and is shown as `publicResidual`. The alternative is an ExactOut route with a public residual on the input side.
- The unshield amount itself is public at exit, so in this flow the swap amount is public. The help book must say so.
- CU budget: 3 × ~140k (Rings, given) + Jupiter 100–600k + ~40k overhead ≈ 0.56–1.06M. If a route goes over, split it into two proposals.

### 5.6 Private spends: members approve the terms, the proof is made at execution

Decided 2026-11-10. Program side: §2.6 P14/P15, §2.7 step 7a, §3.1a. Client side: `lib/privacy/rings-adapter.ts`, `lib/privacy/rings-check.ts`. Devnet experiment: `rings-proto/fresh.ts`.

**What is fixed at approval and what is not.** A Rings spend ("transact") is one call to the pool. Its data names the nullifiers, the new commitments, the encrypted notes, the public amount and recipient, and ends with the tree positions the proof was made against; in between sits the 192-byte proof. On a SOL withdrawal with one input the call is 592 B, the proof is at offset 361 and the tree positions are the last 4 B (`u16 LE utxoRootIndex | u16 LE nullifierRootIndex`; 4 B per input tree). The members approve every byte except those two stretches. A different valid proof proves the same pinned statement, so the executor cannot change who is paid, what, or how much. This rests on the pool recomputing its public-input hash from the call's own bytes: read in the SDK, not independently verified on the deployed pool (audit item).

**How a device makes the proof later.** The SDK's cut is `keys.proveIndexed(request, context)`. The request names the asset, amounts, blindings and the recipient but **no** nullifier secret: the keys object adds `nk` itself. The adapter records the request when the plan is built, and stores it in the payload's annex, sealed:

```
annex = 0x01 | nonce (12 B, random) | AES-256-GCM(plan text)        additional data = the vault's address
key   = SHA-256("redacted-pq-vault annex v1" ‖ vk)
plan text = JSON of the request; bigint as { "$n": "…" }, bytes as { "$b": "hex" }; minContextSlot dropped
```

The plan is sealed because it names what Rings hides (asset, amount). Anyone with the vault's viewing key can read it, which is every member and nobody else. The annex is opaque to the program, so this format can change after the program freeze; the first byte is the format number. Audit note: a reviewer may prefer HKDF to the plain hash.

**Execution.** The executing device reads the payload from chain, opens the annex, calls the prover with the recorded request against the trees as they are now (0.3–0.8 s measured), and sends `ExecuteExec(nonce ‖ proof ‖ tree positions)`. **Only a member's device can execute a private spend**, because only it holds `nk` and `vk`. Everything else stays executable by anyone.

**What an approver's screen must refuse** (`checkSpend`; the program cannot do this, §2.6):
- any open range that is not exactly the 192 B of a spend's proof plus that spend's tree positions. An open range anywhere else in a pool call (a deposit's amount or owner, a recipient) would let whoever executes choose those bytes;
- an open range in a pool call that is not a spend;
- a spend whose own expiry field is set (`expiryUnixTs`, u64 at data offset 1; the SDK's default is all `ff` = none). With a date in it the pool would refuse the spend after that date (error 7005) and the proposal could become impossible to execute.

A wrong or hostile annex cannot change the spend: the proof is checked by the pool against the approved bytes. The worst it can do is make the proposal impossible to execute. The approver's screen therefore makes a proof from the annex and simulates the inner instructions before approving ("accepted right now"); this costs one call to Helius's prover per check.

**What can still go stale.** Nothing between approval and execution. Between making the proof and landing the transaction, two clocks run: the pool keeps the last 500 state roots and the last 100 nullifier roots (errors 7008 and 7015). On devnet 500 roots lasted 12.7–14 min; the mainnet pace of the nullifier-root history is not measured. A refused execution reverts completely and can be repeated with a newer proof.

**Sizes.** The smallest spend's payload is 4,951 B, so it does not fit one propose transaction: the client sends Propose with the first 2,800 B, then AppendChunk in pieces of ≤ 3,200 B, the last one together with Finalize. A proposal whose upload stopped half way has no approvals and its proposer can cancel it. The composer refuses a plan whose payload would exceed `MAX_PAYLOAD`.

**Measured on devnet 2026-11-10** (program upgrade `TimbGcxV…dj57WRJ`, slot 520931888; proposal #6 of the 2-of-3 test vault, 0.002 SOL from the private balance to a new address):

| Step | Result |
|---|---|
| Propose, payload 4,951 B (annex 4,097 B, not sealed in this script) | 2 transactions: `31sGNkNw…AJaVVa`, `2SSJotsu…enwQbowT` |
| Approve by members 0 and 1 | `5WND48Xy…av9HMF`, `5w7imhQa…diyceb` |
| Payload read back from chain | 2 open ranges (192 B at 361, 4 B at 588) in instruction 0, all zero |
| Execute with made-up bytes in both ranges | refused, pool error 7015 (the made-up tree positions fail first); proposal untouched |
| Wait until the proof made at planning is stale | 951 s, the tree stored 521 newer roots (it keeps 500) |
| Execute with that stale proof and its tree positions | refused, pool error 7008; proposal untouched |
| New proof from the annex as read from chain | 1.7 s, differs from the first proof |
| Execute with the new proof | `3g4pKfJj…9ejBkYX` (finalized): 727 B on the wire (v1, no lookup tables), 148,851 CU |
| After | recipient holds exactly 2,000,000 lamports; proposal closed; `open_nonce = 0`; vault's private SOL 0.025 → 0.023 |

The approver check's refusals were exercised the same day with altered bytes (`rings-proto/check-test.ts`, nothing sent): an open range one byte early, one byte longer, reaching back before the tree positions, the proof alone, the public amount as a third range or in place of the proof, and a spend with a date set are all refused; exactly the proof plus the tree positions passes.

Also run the same day (VERIFY-16, last section): a spend with two inputs (payload 5,971 B, pool data 625 B, proof still at 361, tree positions still 4 B at 621 because they are 4 B per tree and not per input; execute 760 B, 156,977 CU); in the browser with the sealed annex, a SOL spend, a token spend, and a token spend executed 1,038 s after approval, when the tree had stored 514 newer roots.

Not yet covered: two spends in one proposal, and more than two inputs.

**⚠️ VERIFY-16 (open questions for the Rings research):**
- (a) Do all three operations accept a PDA signer via CPI?
- (b) Does generating a proof need a secret (nullifier or viewing key)? Who holds it, and can it spend without the PDA (gate G9)?
- (c) How deep is the Merkle-root history, and how long are proofs valid (≥ 7 d + window for the governance vault; ≥ quorum latency otherwise)?
- (d) Can a shield commit to a variable amount computed on-chain?
- (e) How many accounts does each instruction use?
- (f) Is there an unshield-to-bridge path so the vault isn't linked to the bridge transfer?
- (g) Can we always exit if operators are offline (gate G10)?

---

## 6. Safety

### 6.1 Ordering and reentrancy

- In every instruction, **all state is written before any CPI**: rotate, `open_nonce = 0`, and the proposal is effectively consumed because the lock is cleared. Config and proposal borrows are dropped before `invoke_signed`.
- Execute is atomic: any failed inner call reverts everything, including the rotation.
- **Reentrancy:**
  - A → B → A is blocked by the runtime.
  - Direct self-CPI is blocked because our program is denied as any key (P4/P9). A callee that tries to invoke us hits the runtime's reentrancy error (test T-EX-REENTRY).
  - Config, proposal and buffer are never passed to callees (P4), so callees can't touch them even in principle.
- **Signer privilege:** the vault's signer privilege does propagate into the callee's own CPIs. The §6.2 post-checks bound what a callee can do with it.

### 6.2 Post-CPI checks (O(n_keys), all cheap reads)

1. Vault: `owner == System` and `data_len == 0` → `VaultTampered`. This blocks bricking via `Assign` or `Allocate`.
2. Config: `lamports ≥ rent_exempt(1088)` → `ConfigRentViolation`. This is defensive only, since nobody else can debit config.
3. **Token-authority guard (strengthening over the plan, 🗳 DECISION-7).** Callees can only touch accounts we pass, and we pass exactly the committed keys, so this check is complete. For every writable committed key owned by Token or Token-2022:
   - **Accounts** (len ≥ 165): if owner (bytes 32..64) equaled the vault before the calls, then afterwards either the account is closed (lamports 0 or System owner), or owner == vault, delegate is None (`[72..76] == 0`), and close authority (129..133 / 133..165) is None or the vault. Separately, any token account whose owner is the vault after the calls must have no delegate. This catches accounts created during the execute.
   - **Mints** (82 B, or Token-2022 with account-type byte 165 == 1): if the mint or freeze authority was the vault before, afterwards it is the vault or None. Revoking to None is allowed so launched tokens can renounce.
   - ⚠️ VERIFY-11: all layout offsets above; Token-2022 extension authorities are out of scope.
   - The client hard blocks (plan A.6) stay as well.
4. **Stake guard:** for writable stake-program accounts whose staker (12..44) or withdrawer (44..76) was the vault before, both must still be the vault afterwards, or the account must be closed → `StakeAuthorityChanged` (⚠️ VERIFY-11).

### 6.3 Rent

- The proposer pays for the proposal and buffer; both are refunded to `proposal.proposer` on execute or cancel, and nothing else can direct that refund.
- The config's rent is paid by its creator and is never debited.
- The vault may be emptied to 0 lamports. The runtime itself rejects rent-paying states with `0 < lamports < minimum`.

### 6.4 MEV note

Execute is permissionless, so an executor can choose the worst moment inside `[executable, valid_until]`, and the committed slippage is the maximum anyone can extract. The client sets short `valid_until` values and tight slippage on swaps.

### 6.5 Invariants for the auditor

| # | Invariant |
|---|---|
| I1 | At most one open proposal per config. `open_nonce ≠ 0` if and only if a proposal PDA `[config, open_nonce]` exists |
| I2 | `last_nonce` increases by exactly 1 per proposal. Proposal fields that feed M are immutable after Finalize, so (config, nonce) maps to exactly one M |
| I3 | Once a proposal closes, no leaf that verified a signature for it is still in `member_leaves`. Execute rotates every slot; cancel rotates every set bitmap bit |
| I4 | Occupied slots are non-zero, distinct, scheme 1; empty slots are zero, scheme 0; `member_count == popcnt(mask)`; `threshold ≥ 1`; `member_count − threshold ≥ 1` |
| I5 | The vault PDA is the only account that ever gets a signer privilege from us; config, proposal and buffer never reach a CPI |
| I6 | Every CPI target is on the allowlist (or open mode is set) and not on the denylist; the loader is used only by `GOVERNANCE_CONFIG` with `time_lock ≥ GOV_MIN` and allowed tags |
| I7 | The executed instructions are byte-identical to the buffer whose sha256 is the `payload_hash` that ≥ threshold slots signed, except inside the open ranges of a version 2 payload: those lie only in the data of instructions that call `RINGS_POOL`, are ≤ 512 B in total, are zero in the hashed payload, and their positions and lengths are part of the hashed payload. The executed keys and programs equal the committed ones |
| I8 | After execute: the vault is system-owned with data_len 0; touched vault token accounts, mints and stake accounts keep vault authority and have no delegate |
| I9 | State is written before CPIs; there are no live borrows across a CPI |
| I10 | The lock can always be released: `valid_until ≤ created_at + 30 d`, after which cancel is permissionless |
| I11 | No ed25519 key has authority over funds. Proposers can only open, append, finalize and cancel; `ed25519_authority` is always zero |
| I12 | Closed accounts are zeroed, resized and assigned to System; the refund goes only to `proposal.proposer` |
| I13 | PDA seed totals (32/37/40/46 B) are distinct, so PDAs of different types can't collide |
| I14 | `threshold_reached_at` is written once; execute happens at or after `threshold_reached_at + time_lock`; a case-S cancel happens at or after `anchor + CANCEL_DELAY` |
| I15 | Disjointness: non-zero `next_leaves` ∩ current leaves = ∅, so a partial rotation can never create a duplicate leaf |

---

## 7. Test plan

**Tools:**
- **LiteSVM** (Rust) for full transactions, CPIs, clock warps and tx-size assertions.
- **mollusk** for single-instruction checks and CU measurements.
- **cargo-mutants** for mutation testing.
- A differential test: the TS decoder and the Rust parser run over the same fuzzed payloads.

Every row below is a test that fails without its check.

**CreateMultisig:**
- `create_ok_3of5`
- `create_rejects_nonzero_ed25519_authority` (check 4)
- `create_rejects_threshold_zero`
- `create_rejects_no_margin`
- `create_rejects_member_count_9`
- `create_rejects_zero_leaf_occupied`
- `create_rejects_leaf_in_empty_slot`
- `create_rejects_dup_leaf`
- `create_rejects_scheme_not_1`
- `create_rejects_scheme_on_empty`
- `create_rejects_zero_proposers` / `…_dup_proposer` / `…_5_proposers`
- `create_rejects_denied_in_allowlist` (self, loader, ComputeBudget)
- `create_rejects_allowlist_dup` / `…_17`
- `create_rejects_time_lock_over_max`
- `create_gov_requires_min_time_lock`
- `create_gov_rejects_open_mode`
- `create_rejects_bad_flags`
- `create_rejects_wrong_pda`
- `create_rejects_existing`
- `create_ok_prefunded_pda`
- `create_sets_vault_cache_correct`

**Propose:**
- `propose_rejects_non_proposer`
- `propose_rejects_when_open`
- `propose_rejects_nonce_equal_last`
- `propose_rejects_nonce_reuse_after_cancel`
- `propose_rejects_valid_until_past` / `…_over_30d` / `…_inside_timelock_window`
- `propose_rejects_len_0` / `…_over_max` / `…_inline_gt_len`
- `propose_rejects_next_zero_for_member` / `…_next_for_empty_slot` / `…_next_dup`
- `propose_rejects_next_equals_current_same_slot`
- `propose_rejects_next_equals_current_cross_slot`
- `propose_rejects_wrong_proposal_pda` / `…_wrong_buffer_pda`
- `propose_ok_prefunded_pdas`
- `propose_new_root_is_sha256_next_leaves`
- `propose_sets_open_and_last_nonce`
- `propose_inline_finalize_ok`
- `propose_finalize_flag_incomplete_fails`

**AppendChunk:**
- `append_rejects_other_proposer`
- `append_rejects_after_finalize`
- `append_rejects_gap` / `…_overlap`
- `append_rejects_overflow`
- `append_rejects_expired`
- `append_rejects_foreign_buffer`
- `append_3584_byte_chunk_fits_v1`

**Finalize** (one test per P1–P13, plus):
- `finalize_rejects_incomplete`
- `finalize_rejects_non_proposer`
- `finalize_hash_equals_client_sha256_excludes_header`
- `finalize_open_mode_allows_unlisted`
- `finalize_open_mode_still_denies_self_and_loader`
- `finalize_gov_upgrade_ok`
- `finalize_gov_rejects_deploy_tag_2`
- `finalize_rejects_loader_v4`
- `finalize_cfg_rejects_remove_nonmember` / `…_add_occupied` / `…_add_dup` / `…_add_equals_current` / `…_add_equals_next` / `…_margin` / `…_threshold0` / `…_gov_timelock_below_min` / `…_scheme_ne_1` / `…_trailing`

**Approve:**
- `approve_rejects_uploading`
- `approve_rejects_expired` (at the boundary: `valid_until` passes, `+1` fails)
- `approve_rejects_other_config_proposal`
- `approve_rejects_empty_slot`
- `approve_rejects_double`
- `approve_rejects_sig_from_other_slot`
- `approve_rejects_mutated_M_{program_id,config,vault,nonce,kind,new_root,payload_hash,valid_until,time_lock}` (9 tests)
- `approve_rejects_v3_message_sig`
- `approve_threshold_reached_at_set_once`
- `approve_tx_size_gt_1232_le_4096`
- `approve_cu_under_limit`

**ExecuteExec:**
- `exec_rejects_below_threshold`
- `exec_timelock_boundary` (`t−1` fails, `t` passes)
- `exec_valid_until_boundary`
- `exec_rejects_nonce_mismatch`
- `exec_rejects_key_substitution_each_index`
- `exec_rejects_missing_key` / `…_extra_key` / `…_reordered`
- `exec_rejects_readonly_for_writable`
- `exec_rejects_wrong_vault`
- `exec_rejects_wrong_rent_recipient`
- `exec_rotates_all_and_bumps_epochs`
- `exec_clears_lock_closes_refunds`
- `exec_inner_failure_reverts_rotation`
- `exec_post_assign_vault_fails`
- `exec_post_allocate_vault_fails`
- `exec_guard_set_authority_fails`
- `exec_guard_delegate_fails`
- `exec_guard_close_authority_fails`
- `exec_guard_wsol_close_to_vault_ok`
- `exec_guard_new_ata_delegate_fails`
- `exec_guard_mint_authority_none_ok`
- `exec_guard_mint_authority_other_fails`
- `exec_stake_authorize_fails`
- `exec_reentry_cpi_into_us_fails`
- `exec_sol_transfer_ok`
- `exec_ata_create_transfer_checked_ok`
- `exec_upgrade_rejects_buffer_wrong_authority`
- `exec_gov_self_upgrade` (VERIFY-9)
- `exec_v0_alt_56_keys_fits`
- `exec_account_lock_limit`

**ExecuteExec with open bytes (payload version 2), written 2026-11-10.** These need a program at the Rings pool's address. mollusk 0.0.13 cannot register a built-in there, so `test-pool/` is a test-only stand-in (accepts a call whose first account signed and whose data has no zero byte, and refuses anything else with error 7008, the real pool's number for a failed proof; so the zeroed data the members approved is refused and the same data with the open bytes filled in is accepted; it checks no proof); build it with `(cd test-pool && cargo build-sbf --offline)` before `cargo test --offline`. It is never deployed.
- `fresh_bytes_are_written_at_execute_and_judged_by_the_called_program`: too few or too many bytes → `MalformedData`; bytes the pool refuses fail the whole instruction with the pool's error and leave the proposal open; good bytes execute the pool call and the pinned payment after it.
- `version_1_and_fill_free_version_2_take_no_bytes_at_execute`: extra bytes after the nonce → `MalformedData` for both.
- `finalize_enforces_fill_rules`: an open range in a System transfer (the amount) → `FillDenied`; non-zero bytes in an open range → `BadFill`; too many, empty, overlapping, out-of-order, out-of-bounds ranges and a range naming no instruction → `BadFill`; a broken trailer → `MalformedPayload`; bytes after the annex → `TrailingBytes`.

**Swap intents after audit pass 1 (2026-11-11).** (a) The intent names the classic Token program only; Token-2022 is refused at propose (`BadIntent`), because a fee or hook mint can deliver less than the members' minimum and the hook is code the members never saw. (b) Inside a route the only signer is the swap authority (by seeds). Whoever signed the outer transaction, a fee payer or a relay, signs nothing inside the route (`swap.rs`), so a relay that pays for an execute cannot have its own token accounts drawn on by a route somebody else wrote (reviewer S4). A market that pays out therefore pays as a delegate of the swap authority or from accounts the route's own program controls. Tests (2026-11-11) run the real Token program inside the test machine (`test-fixtures/spl-token/`, the on-chain binary): only the approved amount leaves the vault and unspent input returns; below the members' or the executor's minimum the swap reverts; a route may call only the intent's routers; an outer signer's signature does not reach the route. Each rule was also undone once to see its test fail.

**Build procedure (devnet runs the v3 build; the tests run the default one):** `cargo build-sbf --offline --arch v3` → copy `target/deploy/redacted_pq_vault.so` to `.localnet/v4-sbpfv3.so` → `cargo build-sbf --offline` again → `cargo test --offline`. Deploy the copied file; verify with `solana program dump` and a sha256 of both. **Mainnet:** both `build-sbf` calls take `--features mainnet` (the cluster byte of §3.3), and the site signs with cluster 1.

**ExecuteConfig:**
- `cfgx_rotate_then_remove_then_add`
- `cfgx_replace_slot_single_epoch_bump`
- `cfgx_threshold_change`
- `cfgx_timelock_change_waits_old_timelock`
- `cfgx_replace_proposers_allowlist`
- `cfgx_final_state_revalidated`

**Cancel:**
- `cancel_z_listed_ok`
- `cancel_z_other_listed_ok`
- `cancel_z_outsider_fails`
- `cancel_z_uploading_ok`
- `cancel_s_before_delay_fails` (boundary)
- `cancel_s_after_delay_rotates_only_spent`
- `cancel_s_unlisted_fails`
- `cancel_s_cannot_beat_execute`
- `cancel_e_permissionless_rotates_spent`
- `cancel_refunds_proposer_only`
- `prop_partial_rotation_never_duplicates` (property test)

**Regression and integration:**
- `brick_garbage_leaf_own_slot_others_execute`
- `brick_garbage_leaf_nonapprover_slot_only_that_slot_locked_then_config_replace_recovers`
- `diff_decoder_vs_parser_fuzz`
- Devnet dry runs: Jupiter swap, Rings G3/G4, governance upgrade.

**Mutation targets** (each surviving mutant is a finding):
- `>=` ↔ `>` in the time-lock, `valid_until`, threshold and cancel-delay comparisons;
- the margin check;
- disjointness (propose check 9);
- the duplicate-leaf loop;
- the bitmap set and the `AlreadyApproved` check;
- the once-only write of `threshold_reached_at`;
- P6 signer;
- P10 allowlist lookup;
- P4 self deny;
- P12 unused key;
- P13 trailing bytes;
- off-by-one in the key-compare loop;
- the writable check;
- the cancel rotation mask (bitmap vs full) and the execute rotation (full vs bitmap);
- the epoch increment;
- clearing `open_nonce`;
- updating `last_nonce`;
- the vault owner and data_len post-check;
- each token-guard predicate;
- the loader tag set;
- the `GOVERNANCE_CONFIG` comparison;
- the rent-recipient comparison;
- field order in M;
- the sha256 range over the buffer (M-17);
- the prefund branch.

---

## 8. Migration v3 → v4 (new program ID)

1. **Phase-0 gates:** VERIFY-4, 5 and 9 resolved; devnet E2E done.
2. **Deploy v4** under a fresh keypair. Create the governance vault and move the upgrade authority (§2.11). Record it in the launch checklist.
3. **Per v3 vault** (one vault first, with small amounts, before the audit):
   - CreateMultisig on v4 with **fresh** keys. The new config PDA means a new derivation namespace; never reuse v3 keys.
   - Anyone can create the v4 vault's ATAs (owner = vault PDA) for each SPL mint held.
   - Each asset moves with a v3 legacy proposal (4/6/7) whose destination is the v4 vault PDA (SOL) or the v4 vault's ATA (SPL). That is one proposal per asset, run sequentially because of the one-proposal lock, and each one rotates v3 keys.
   - A v3 hybrid vault is drained the same way, then abandoned (check 4).
   - The v3 config keeps its rent: v3 has no close instruction (⚠️ VERIFY-18).
   - ⚠️ VERIFY-19: Token-2022 mints with transfer hooks may fail under v3's token-program allowlist. Check every held mint.
4. **Umbra balances** (owned by the classical wallet per `lib/umbra-shield.ts`): unshield with the connected wallet, send to the v4 vault, then re-shield with a Rings `shield` proposal. This is the step that brings privacy under pillar 7.
5. **Check:** v3 balances are rent-only, v4 balances match, and the signer audit (check 7) shows no member wallet as a fee payer.
6. **Client:**
   - v3 becomes a read-only "legacy vault: migrate" screen.
   - The v4 sign-log is a new namespace; v3 logs are kept read-only.
   - Removed: `lib/squads`, the cosigner/hybrid UI, and the re-sign-same-epoch path.

---

## 9. Inferences to verify (consolidated)

| # | Item | Where to check |
|---|---|---|
| 1 | Does v3 Approve carry a slot byte, or search for the leaf? | `src/approve.rs`, `src/tests.rs` |
| 2 | WOTS parameters (w = 256, 34 chains), leaf = H(chain tops) with which hash, and does `verify` hash M internally? | `wots/src/lib.rs` |
| 3 | Approve CU with a 1,088-B signature | mollusk measurement |
| 4 | Exact SIMD-0296 v1 overhead; LiteSVM v1 support | runtime docs, LiteSVM |
| 5 | Account-lock limit (64 vs a raised value) | current runtime |
| 6 | 10 KiB data limit for creating an account via CPI | runtime |
| 7 | Maximum CPI account infos / instruction accounts | runtime |
| 8 | Maximum invoke depth (4 vs 8) | runtime |
| 9 | **Self-upgrade via CPI is allowed** (blocking) | LiteSVM + devnet |
| 10 | Upgradeable-loader instruction tags; buffer-authority offsets | loader source |
| 11 | Token / Token-2022 / Stake byte offsets used by the guards | program sources |
| 12 | pinocchio `invoke_signed` account-info matching and duplicates | pinocchio source |
| 13 | Must the callee's program account be passed among the infos? | pinocchio / runtime |
| 14 | Does the client derive keys from a global or a per-slot epoch? | client keystore |
| 15 | Next-key cards exist so a proposer can fill `next_leaves` for every member | client / invite relay |
| 16 | Rings items (a)–(g) in §5 | Rings research |
| 17 | `getSignaturesForAddress` returns failed txs; inner-instruction Approves are decodable | RPC test |
| 18 | v3 has no config-close instruction | v3 source |
| 19 | Behaviour of v3's SPL allowlist with Token-2022 hook mints | v3 source |

**Dev-session decisions:**

| # | Decision | Default |
|---|---|---|
| 1 | Maximum time lock | 14 d |
| 2 | `CANCEL_DELAY` | 1 h |
| 3 | Minimum age before a count==0 cancel | 0 |
| 4 | Governance minimum time lock | 7 d |
| 5 | Time-lock semantics | no veto (see §2.9) |
| 6 | `APPROVE_SAFETY` | 10 min |
| 7 | On-chain token/stake authority guard | adopt; it goes beyond the plan |

The guard in decision 7 is the one real departure from the plan: the plan said these checks were too expensive on-chain, but they only read the accounts passed to the execute, at most 56.

---

## 10. Key schedule: every seat's keys are fixed when the member joins (2026-11-11)

Owner's decisions 2 and 1 of audit pass 1. **This section replaces every mention of `next_leaves`, `new_root` and "rotate on execute/cancel" in §1.2, §2.2, §2.5, §2.7–2.9, §3.3 and §6.5 (I3, I15).** Code: `state::advance_seat`, `message.rs`, `instructions/approve.rs`, `instructions/retire.rs`; tests in `src/tests.rs`.

**Before.** The proposer device put all members' next keys into the proposal; members checked them against cards they held; the keys changed when the proposal executed (all seats) or was cancelled (seats that had signed). Three problems: whoever controls a proposer device or plants a card chooses members' next keys (audit C4/G11); a signature that reaches the chain after a cancel leaves a signed key in place (reviewer S2, reviewer cancel-Z); and a card runs out after 128 keys with no way on chain to continue (C7).

**Now.**

1. **A seat carries a link, not a key.** `C_LEAVES[slot] = sha256(one-time key ‖ next link)`. A member makes N one-time keys when they join, builds the links from the last to the first, and brings only the first link (in CreateMultisig or in a settings change that adds them). The last link ends in a value nobody can open. The program does not know N.
2. **Approve (5)**: data `slot(1) ‖ next_link(32) ‖ sig(1088)`, accounts `[config (writable), proposal (writable)]`. The program rebuilds the message, recovers the one-time key from the signature and requires `sha256(key ‖ next_link) == C_LEAVES[slot]` (`BadSignature` otherwise), `next_link != 0` (`LeafNotFresh`). It then sets `C_LEAVES[slot] = next_link`, adds 1 to `C_SLOT_EPOCH[slot]` and counts the approval. The key is replaced the moment its signature counts.
3. **Message M is 211 B**, tag `redacted-pq-vault:approve:v5`: bytes 133..165 = `next_link` (was `new_root`), new byte 210 = the seat. Naming the seat means one signature counts for one seat even if two seats ever carry the same link (a member can build their keys on top of another member's link; test `one_signature_counts_for_one_seat…`). The new tag means no signature made over the old layout can be read under the new one.
4. **Retire (19)**, permissionless: data `slot(1) ‖ sig(1088) ‖ M(211)`, accounts `[config (writable)]`. For a signature that was never counted (it arrived after a cancel or an expiry, or never arrived). M must carry this program, config, vault, cluster, tag and seat (`NotAnApproval`, 60); its nonce must not be the open proposal's (`ProposalOpen`: that signature belongs in Approve, which anyone may send, so nobody can turn an approval on its way into a mere key change; §11 narrows this to the open proposal's own approval); then the same check and the same move as Approve. Nothing else changes. Log: `["PQ4", 0x09 retire, slot, epoch]` (0x08 is the swap).
5. **Propose** carries no member keys (header 21 B, was 277). **Execute, swap and cancel change no member key.** A settings change adds 1 to the epoch of seats it fills, and leaves the others alone.
6. **A seat that has used its last key** signs nothing more until the members give it new keys: a settings change that removes and adds in the same seat (test `a_seat_runs_out…`). Clients must warn well before that.
7. Proposal account: 160..192 and 224..480 are unused. Size stays 512 B until the pre-mainnet freeze so that proposals open across the upgrade can still be cancelled.

**Why a chain and not "the signature names the next key".** With a free choice, one forged signature (possible once a one-time key has signed twice) would hand the seat to the forger for good, and a member could copy another member's announced next key ahead of them. With the chain a forged signature is worth one approval and the seat goes on to the member's own next key.

**What a seat's duplicates can do.** Create and add refuse a link the vault already carries. Later duplicates can only be built deliberately (point 3) and count for nothing; while two seats carry the same link a settings change that keeps both is refused at Finalize (`DuplicateLeaf`) until the honest one of the two signs anything.

**Measured (mollusk, 2026-11-11):** Approve worst case 1,072,398 CU (was 1,072,198), 32,385 CU less per unit of the checksum's high byte; Retire 586,188 CU on a message where Approve costs about the same; Retire instruction data 1,301 B (v1 transaction). 35 tests; each new rule removed in turn makes a named test fail (`mutate-keys.sh`).

## 11. A vault whose listed devices are all lost (audit C5, 2026-11-11)

**The problem.** Only a listed device can open a proposal, and the list changes only by a proposal. A vault that lost every listed device could approve nothing again, with all its members' keys intact.

**The rule.** A member can open a settings change from any device. Nothing else can be opened this way.

1. **ProposeConfigAsMember (20).** Data: an Approve's data (`slot(1) ‖ next link(32) ‖ sig(1088)`) followed by a ProposeConfig's data (21 B header, the whole payload inline, the finalize flag set). Accounts as ProposeConfig; the first is any funded signer and need not be listed. The program runs ProposeConfig without the listed-device check and then Approve on the proposal it just made. The member signed the usual 211-byte approval message for exactly this proposal (number, kind, payload hash, valid_until, time lock, seat, next link) before it existed. If that signature does not verify, the instruction fails as a whole and nothing is opened.
2. **What it gives.** Any member, at any time, can put a settings change in front of the others; it uses one of that member's keys and counts as their approval. The threshold is untouched: at 1 of n the member could already execute what a listed device opened; above that, the other members still decide. The fee payer is recorded as the proposer and gets the rent back. It has no right to cancel.
3. **What it does not give.** No payment, swap or intent (kind is fixed to CONFIG; a payment's bytes are parsed as a settings change and fail). No proposal while one is open. No second instruction to finish later: an upload in parts would leave an unapproved proposal behind, which is what the listed-device rule exists to prevent.
4. **Retire (19) takes an optional second account, the open proposal.** A signature made to open a change can lose its number to another proposal: it then carries the open proposal's nonce without being its approval, and §10's rule would leave that key unable to sign anything until the other proposal closes. With the open proposal shown (`check_proposal`: owner, type, this vault, the open nonce), the program rebuilds that proposal's approval message for the seat and refuses only if the two are equal. Without the account it refuses as before.

**Holding the slot.** A member can occupy the single proposal slot with a change nobody wants, one key per try. If a listed device is left, it cancels after 60 minutes and can open its own proposal (for instance removing that member) in the same transaction. If none is left, the proposal expires at its valid_until (at most 30 days), anyone clears it, and another member can open theirs in that same transaction. No funds move in either case. Before this section, a member could not hold the slot at all; a listed device could, and can.

**In flight.** Whoever sees an opening before it lands (the leader, the RPC provider) can send Retire with its signature first: the seat moves on, the opening fails, the member signs again with the next key. That costs one of 128 keys per try and is open only to parties that could drop the transaction anyway. Refusing Retire for a number no proposal has carried yet would close it, but would leave a key whose opening was lost unable to sign anything until someone else uses that number; a member who can always sign matters more here.

**Rejected.** (a) One member lists a new device on their own say: skips the threshold. (b) A separate "open" message that is not an approval: a second signed format, and Retire could not take it. (c) Cancel by the opener: whoever sends the member's signed opening first becomes the opener.

**Measured (mollusk, 2026-11-11):** opening adds 23,513 CU to the approval it carries: worst case 1,095,911 CU; 1,218 B of instruction data for a 97 B change (about 2,040 B at the largest settings payload; v1 transaction). Retire without the second account 586,203 CU; with it the program builds and compares one more 211-byte message (not measured separately). 39 tests; each new rule removed in turn makes a named test fail (`mutate-d3.sh`, 9 mutations).

## 12. Signatures with 4-bit digits (decision 4, mainnet gate A1, 2026-11-11)

Supersedes every "1,088 B" signature size, "w = 256, 34 chains" and compute figure above (§0, §2.5, §5 sizes, §10, §11). The config account is still 1,088 B; that number is unrelated.

1. **Parameters (`wots::w16`).** The message is hashed with keccak-256 and read as 64 digits of 4 bits (high half of each byte first). Checksum = Σ(15 − digit), at most 960, written as 3 more digits. 67 chains of 15 keccak-256 steps over full 32-byte values. Private chain start `keccak(master ‖ 16 ‖ i)`; the 16 keeps it apart from the 8-bit-digit seeds of the same master. Signature = each chain walked 15 − digit steps: **2,144 B**. Leaf = keccak of the 67 chain ends. Checking walks Σ digits steps, **at most 960** (and always a multiple of 15), against up to 8,160 before.
2. **Why it is still a signature.** Whoever holds one signature can only hash its values further, which reaches digests whose digits are all the same or smaller; any such digest has a larger checksum, so one of its checksum digits is larger and that chain would have to be walked backward. Test `lowering_message_digits_raises_a_checksum_digit` (fails when any one checksum digit is dropped). This is the textbook Winternitz scheme with w = 16, the parameter XMSS (RFC 8391) and SPHINCS+ use; like the 8-bit version it has no per-chain or per-step tweak (WOTS+). Its security rests on keccak-256 being one-way and collision-resistant on 32-byte values, one signature per key (§10). **For the auditors:** is the untweaked form acceptable at 256-bit chain values, or should the chains take an address tweak before mainnet (a format change, so it must be decided before the mainnet deploy)?
3. **Program.** `SCHEME_WOTS_K256_W16 = 2` is the only accepted scheme; 1 (the 8-bit digits, devnet until today) is refused at creation, when a member is added, and by Approve and Retire. `WOTS_SIG_LEN = 2144`. Approve data `slot(1) ‖ next link(32) ‖ sig(2144)` = 2,178 B; Retire `slot(1) ‖ sig(2144) ‖ M(211)` = 2,357 B; ProposeConfigAsMember = Approve data + ProposeConfig data. All need v1 transactions, as before.
4. **Measured (mollusk, 2026-11-11, commit de5b21a).** Approve = 5,914 + 127 per hash step: **worst case 127,834 CU** (was 1,072,398), most messages 63,000 to 78,000. Retire 68,358 CU at 495 steps (worst about 127,400). Member-opened settings change: worst case 151,347 CU. On devnet (program sha256 4a3cee75…fb3228): two approvals at 80,210 and 72,594 CU, approve transaction 2,426 B, retire transaction 2,572 B. Estimate, not measured: a member-opened change at the largest settings payload (915 B) is about 3,400 B of transaction, under the 4,096 B limit.
5. **Site.** `lib/pq-wots16.ts`, checked against the crate's vector by `scripts/pq-wots16-test.ts`. A member's 128 keys take about 0.5 s to make in node (3.9 s before). `lib/pq-wots.ts` and the crate's top-level functions stay for the older vault.
6. **Not changed.** The compute limit the site asks for (still 1,200,000, shared with the older vault) is lowered per instruction in site batch 2 (gate B4).

