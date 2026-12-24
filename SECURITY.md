# Security Policy & Review Scope

`redacted-pq-vault` is a quantum-resistant M-of-N multisig for Solana that holds
real funds. Each member signs with one-time WOTS keys that rotate on every use.
We run it as a free, open-source public utility, and we want it reviewed hard.
This file is the shared scope for every reviewer, whether a person, an AI model
or a community contributor, so that everyone attacks the same thing by the same
rules.

> **Status: not externally audited.** It has had internal adversarial review
> rounds only. The program is live on mainnet, so keep real balances small until
> the code has survived public review and time without incident.

> **Read this first (2026-12-20).** This file was written for the program before the upgrade at mainnet
> slot 483544698 (2026-12-19). The scope, the invariants and the reporting rules still apply. The instruction
> table and the governance items are not yet updated: the live program adds the version-5 instructions and
> InitGovernance and the governance pointer (`src/lib.rs`), and a governance vault no longer has a 7-day minimum time
> lock (`src/state.rs`). Where this file and the code disagree, the code wins.
>
> **Only the program's own 3-of-5 multisig vault can upgrade it, and upgrades have
> no time lock today** (see invariant 9). An upgrade takes three member approvals
> and takes effect as soon as it executes: there is no waiting period to react in.

> Line numbers in this file were taken while the code was under review and can be off by a few lines: go by the file and the function named. Dates are the reviewers' local dates; the program upgrade these fixes shipped in landed at slot 469633500 (2026-11-15 UTC).

## What to read

| Read | Why |
|---|---|
| This file | the scope, the rules and what counts as a finding |
| `launch-plan/V4-DESIGN.md` | the v4 design this program implements (`src/lib.rs:5`). **Partly stale:** it still gives 1,088-byte signatures, the domain `approve:v4` and a fixed governance key. The code has 2,144 bytes, `approve:v5` and `GOVERNANCE_CONFIG = None`. Its sections on vault creation, Cancel and the member's opening (tag 20) also predate the upgrade at slot 469633500: a vault's id is tied to its creator, a proposal nobody approved can be cancelled only once it is 120 s old, and an opening names no proposal number and cannot be retired while it can open. |
| `launch-plan/SWAP-V2.md` | the swap (intent) design, including private in/out |
| `src/` and `wots/` | the code. **Where any document and the code disagree, the code wins**, and the disagreement is worth reporting. |
| `AUDIT.md`, `DESIGN.md` | **historical (v3 and earlier).** Do not treat anything in them as accepted for v4. |

## What is in scope

| | |
|---|---|
| Program (v4) | `71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK`, this repo, `src/` + `wots/` |
| Version | the commit you cloned. **Name it in your report, and say whether you built with `--features mainnet`.** Without that feature the program signs approvals for devnet (`state.rs:50`). The same commit built both ways gives two different programs. |
| Site and extension | the site's repository (**not public yet**): `apps/web` and `extension/` (invariants 10–16). Until it is public they are out of scope for active testing: do not probe the live site (see the rules below). |
| Out of scope | the retired v3 program (`EnByiohh…`); tags 4, 6, 7, 9 and 10, which return `RetiredInstruction` (`lib.rs:65-66`) |

### Instructions (all dispatched in `src/lib.rs`, `mod ix`)

| Tag | Instruction | Who may send it | File |
|---|---|---|---|
| 3 | CreateMultisig | only the device the vault's id was made for (until the upgrade at slot 469633500: anyone). The id is `sha256("redacted-pq-vault:id:v1" ‖ payer ‖ salt)`, the salt ends the instruction data, and the payer signs (error 65 `NotCreator` otherwise). | `instructions/create_multisig.rs` |
| 11 / 15 / 17 | ProposeExec / ProposeConfig / ProposeIntent | a **listed proposer** (classical Ed25519) | `instructions/propose.rs` |
| 12, 13 | AppendChunk, Finalize | the proposer | `propose.rs`, `payload.rs`, `intent.rs` |
| 20 | ProposeConfigAsMember (the lost-devices path) | any fee payer, carrying one member's **valid WOTS approval**. It opens a settings change only. Since the upgrade at slot 469633500: what the member signs names no proposal number. In the number's place it carries the mark of an opening (the top bit, `message.rs` `OPENING`, which no proposal number may have) and the vault's count of settings changes carried out (`C_SETTINGS_EPOCH`, a u32 at byte 1032 of the config account, which was unused and reads 0 in every existing vault; ExecuteConfig adds one). So it fits whichever number is next when it lands, is good only for the vault's settings as its member saw them, and can count only once (its seat moves on when it counts, and only a settings change can put a seat back on an earlier link). With three more accounts (the open proposal, its buffer, the device that paid for them; all writable) it takes the place of an open proposal that **nobody has approved**. | `lib.rs`, `propose.rs` (`release_unapproved`), `approve.rs` (`opening`) |
| 5 | Approve | anyone, carrying a member's WOTS signature | `instructions/approve.rs` |
| 14 | ExecuteExec: runs an approved instruction list, signed by the vault PDA | anyone, after the threshold and the time lock | `instructions/execute.rs`, `payload.rs` |
| 16 | ExecuteConfig: members, threshold, proposers, allowlist, flags | anyone, after the threshold and the time lock | `instructions/execute.rs` |
| 18 | ExecuteIntent: one swap (see below) | anyone, after the threshold and the time lock; **the executor chooses the route** | `instructions/swap.rs`, `intent.rs` |
| 8 | Cancel | any **listed** proposer while live (not only the opener); anyone after expiry or a stalled upload. Since the upgrade at slot 469633500: a proposal nobody approved can be cancelled by a listed proposer only once it is 120 s old. | `instructions/cancel.rs` |
| 19 | Retire: burns a spent or lost key and advances the seat | anyone, carrying the seat's WOTS signature. Since the upgrade at slot 469633500: refused (`StillCounts`, 64) for a member's opening that can still open: the mark of an opening with the vault's present count of settings changes, kind config, the vault's present time lock, and `now + that time lock + 3600 <= its valid_until`. Any other bytes with the mark are retired like a signature that never counted. | `instructions/retire.rs` |

**ExecuteIntent in full** (`intent.rs:10-18`, `swap.rs`):
- **Escrow.** `amount_in` moves to an escrow owned by the swap PDA `[config, nonce, "swap"]`.
- **Route.** The executor supplies the route instructions at execute time. They are **not** in the signed message. They may only call programs that the intent names (`swap.rs:303-305`). The router CPI is signed by the swap PDA only, and outer signers are stripped (`swap.rs:315-318`).
- **`min_out`.** It is checked on the output escrow. The output then moves to the vault, or into a Rings deposit.
- **`IN_PRIVATE`.** A version-2 exec payload runs **as the vault** before the swap (`swap.rs:272-275`), under the generic exec rules only.
- **`OUT_PRIVATE`.** The whole output is deposited into Rings as the vault (`swap.rs:358-408`). **The program checks only the view tag** (the recipient must be the vault, `intent.rs:263-266`). The owner hash, which says whose private balance receives the output, is checked only by the approver's screen.
- **Fill ranges.** Up to 4 ranges and at most 512 bytes, only inside a Rings instruction. They are zero at Finalize and written by the executor at execute (`payload.rs:229-239`, `execute.rs:174-184`).
- **Mint check.** `check_mint_2022` (`intent.rs:325-360`) runs on Token-2022 sides.

### Who can do what (attack from each row)

| Attacker | Can, by design | Must not be able to |
|---|---|---|
| Outsider / fee payer / submitter | create vaults; submit Approve, Execute and Retire; cancel after expiry or a stalled upload; order transactions | anything that needs a signature they do not hold |
| Stolen **proposer** key | open, upload and cancel proposals; **cancel and re-open repeatedly** (see "Known and accepted") | get a proposal executed without quorum; skip a nonce |
| One **member** (one seat's WOTS chain) | approve; retire; open a settings change through tag 20 | spend or change settings alone below the threshold |
| The **executor** of a reached intent | choose the route; keep everything above `min_out` | deliver less than `min_out` to the vault; take more than `amount_in`. Fill bytes are limited to the Rings proof **by the approver's screen only** (`lib/privacy/rings-check.ts:67-68`); the program accepts any proposer-chosen ranges inside a Rings instruction (`payload.rs:229-239`) |
| **Server operator** (our host) | see relay ciphertext and request metadata. **Today the site's host is trusted:** it serves the code that holds the keys and draws the approval screen, so whoever controls the host or its CDN account can change what an approver sees or signs | read keys or Rings secrets through the relays, or redirect funds, **without changing the code it serves**; a member who never loads a changed page is not affected |
| **Malicious RPC** | lie about chain state | make the client sign a payload hash it did not compute from bytes it displayed |
| Another **website** or a dApp | talk to the extension | read keys; get a proposal approved without the approver seeing it |
| The **upgrade key** holder (today) | replace the program | (nothing until invariant 9 is closed; see there) |

---

## The one thing to prove

**Funds leave the vault only as a quorum of current members approved, and no
one-time key ever signs two different messages.** Each invariant below is a
testable form of that sentence. Write your result as the **predicate and whether
it passed or failed**, not as "breaks invariant N". A finding that fits no
invariant is still a finding.

### Program invariants

1. **No spend without quorum.** The only paths that move SOL, SPL, Token-2022
   or stake out of the vault are ExecuteExec, the intent pre-block, the escrow
   transfer of `amount_in`, and the Rings deposit. Each must require `threshold`
   valid WOTS approvals from distinct current seats on that exact proposal.
   Cancel moves only proposal and buffer rent, to the proposer
   (`cancel.rs:68-69`). ExecuteConfig writes settings and must move nothing.
   **Test:** that list is complete. Also test **persistent grants** made in an
   approved transaction: delegates, close authority, mint and freeze authority,
   and stake staker and withdrawer. They must still be the vault afterwards
   unless the account is closed (post-check, `execute.rs:106-140`). Test
   aliasing, newly created accounts, and full rollback when any CPI or the
   post-check fails.
2. **Spend only what was approved.**
   - **ExecuteExec:** with fill ranges zeroed, the executed buffer hashes to
     `P_PAYLOAD_HASH` and no other byte differs. No instruction is added,
     dropped or reordered. An account flag may not change between Finalize and
     Execute. `check_keys` refuses a committed-writable account passed
     read-only (`execute.rs:155-157`); test the reverse direction too, and an
     outer signer that is also a payload key.
   - **ExecuteIntent:**
     - The vault receives at least `min_out`.
     - At most `amount_in` leaves.
     - No value is left in the escrows.
     - Fill bytes cannot change the pool. That they cannot change the view tag
       or the amount is enforced by the approver's screen, not by the program
       (open issue 14).
     - Every combination of `IN_PRIVATE`, `OUT_PRIVATE` and native SOL is
       covered, together with rent refunds and residual input.
   - **Intent pre-block:** show a pre-block that passes Finalize and moves an
     asset other than the input, or grants an authority.
3. **No forged approval.** The signed message is 211 bytes (`message.rs:9-25`):
   - the domain `approve:v5`
   - the program, config and vault
   - the nonce, the kind and the next link
   - the payload hash, `valid_until` and the time lock
   - `CLUSTER` and the **seat**

   The threshold and the member mask are not signed. They are snapshotted at
   propose time and must still match at every Approve and Execute
   (`state.rs:217-219`). **Test:**
   - Make a published approval count for another proposal, vault, kind, seat or
     cluster, or through tag 20.
   - Make one count after the threshold or member mask changed.
   - Forge a WOTS checksum.

   Scheme byte 1 is refused (`approve.rs:36`, `retire.rs:37`, `payload.rs:321`).
4. **No key reuse.** Three separate claims:
   - **(a) On chain:** `advance_seat` (`state.rs`) runs in Approve and
     Retire, **not** in Execute or Cancel. After a counted Approve or Retire, the
     old key can never satisfy that seat again. This includes after
     ExecuteConfig re-adds a seat: the freshness check compares only against the
     keys the vault carries **now** (`payload.rs:480-485`), so a settings
     change can seat a link that was already used (open issue 16).
   - **(b) Off chain:** no surface signs a second, different message for the same
     vault, seat and key, across:
     - tabs, devices and the extension
     - backup restore, cleared or rolled-back storage
     - failed submission, cancel and expiry

     The program cannot see a signature that never landed, so this is the
     client's job (`lib/v4-session.ts`: `signOnce`, `boxed`, `elsewhere`,
     `sendMarked`, `retireUnlanded`; `pq-signlog.ts`; open issue 21 says how).
     Re-signing the *identical* message is harmless.
   - **(c) Exhaustion:** each seat has 128 keys (`CARD_EPOCHS` in
     `lib/v4-session.ts`). State and test what happens at the end of the chain.
5. **No membership or settings substitution.** At creation, nobody but the
   members' own devices may decide the vault's settings. Since the upgrade at slot 469633500
   only the device a vault's id was made for can create the vault (issue 20).
   Before it, CreateMultisig took any payer and the config address was made
   from the vault id alone, so a vault created before the upgrade had only
   the client's comparison of every setting; that comparison stays. Afterwards, a relayer or submitter cannot install, drop
   or reorder members, or swap the config out from under an approval.
   ExecuteConfig is the only writer of members. Test `remove_mask` and
   `add_mask` (`payload.rs:466-490`): a removed key must not remain, and an
   added key must not equal any current key. At setup, test **card
   substitution through the invite relay** (`app/api/pq-invite`). The
   fingerprint comparison on each member's screen is the only guard.
6. **No authority leak through CPI.** Show a payload or route that gets the
   vault PDA's signature onto something the members did not approve. Attack the
   payload rules P1–P15 (`payload.rs:45-96`) by number:
   - P1 version ∈ {1, 2}; P2 key count; P7 instruction bounds; P12 every key
     used; P13 no trailing bytes; P14–P15 fill table
   - the denylist (`is_denied_program`); forbidden keys (config, proposal,
     buffer, the program itself); writable-program and signer-flag rules
   - the per-vault allowlist and **open mode** (`FLAG_OPEN_MODE`, which disables
     the allowlist)
   - the BPF loader: allowed only for the governance vault with a time lock of
     at least 7 days. P11 allows loader tags 3, 4, 6 and 7 only
     (`payload.rs:208-215`). An Upgrade must consume a buffer the vault already
     owns (`execute.rs:159-166`). In this build `GOVERNANCE_CONFIG` is `None`,
     so all of these are refused. Read them, and report what would break once
     the constant is set.
   - Token-2022: P9 and P10 test only the program each instruction calls
     (`payload.rs:204-222`). A transfer-hook program is reached through
     Token-2022 as an account of the instruction, so it is **not** tested
     against the allowlist or the denylist on ExecuteExec (open issue 15). On
     ExecuteIntent, `check_mint_2022` (`intent.rs:325-360`) refuses a hook
     program, a transfer fee, confidential extensions, and a permanent delegate
     equal to the swap authority.
7. **No brick.** No path leaves the vault unable ever to spend again while
   `threshold` seats still have unspent keys, or leaves the open-proposal lock
   held forever. Specific tests:
   - Create and config must refuse `popcount(mask) - threshold < 1`
     (`payload.rs:311-312`).
   - The program cannot stop an Approve or Retire from using a seat's last
     key (the terminal link looks like any other). Keeping enough live seats
     is the client's job (`keysLeft`).
   - The terminal link of one seat is unopenable on purpose (`state.rs:249`). It
     must not affect other seats.
   - Anyone can clear `C_OPEN_NONCE` once `now > valid_until`.
   - A stolen proposer key must not be able to keep the slot forever. Until
     the upgrade at slot 469633500 it could (issue 11). Show a sequence in which it
     still can, or in which it uses up a member's key.
8. **Cancel/execute race.** Once quorum is reached, a live Cancel is refused
   until `threshold_at + time_lock + 3600 s`. Below quorum, it is refused until
   `last_approval + 3600 s` (`cancel.rs:55-61`). Expiry and a stalled upload skip
   that delay. From `threshold_at + time_lock + 3600 s` until `valid_until`,
   Cancel and Execute can both land, by design. A finding is a Cancel that lands
   inside the first 3600 s of the execute window (`ready`, `execute.rs:34-42`).
   Cancel never rotates a seat.
9. **Program upgrade and build identity.**
   - **The authority:** the upgrade authority is `GP5CJeBf6wyC9yrMWz8HpZaXAJxwkeZbKejphZR8WCKC`,
     the vault address of the multisig `GfAedQUMCZaE7kWvNCZ8UvKM3KEY6reb5HLLB3pNfLCw`
     (seeds: that address and `vault`; no private key exists for it). An upgrade is a
     proposal that 3 of its 5 members approve. Its time lock is 0, so an upgrade
     takes effect when executed. The same vault is the upgrade authority of the
     shielded pool program `2v5Bpm3wuVuFfUSvxPykxEY2mWLbVmMwryaVy6JkRLYg`. Check it with the commands in
     the README ("Who can upgrade it").
   - **The binary:** the deployed bytes must equal the named commit built with
     `--features mainnet` (compare the dump's sha256 over the build's length;
     the account is zero-padded).
   - **No way back past the upgrade at slot 469633500:** once a build that counts settings changes
     (`C_SETTINGS_EPOCH`) has run on a cluster, no build that does not count
     them may be deployed over it. A settings change carried out by such a
     build would leave the count where it was, and an opening published
     before it would be good again after the next upgrade.
   - **Findings:** a mismatch; a devnet approval accepted on mainnet; or any
     route to the code or the upgrade authority other than a proposal that 3 of
     that vault's 5 members approved.

### Site, extension and client (the site's repository)

10. **Honest approval screen.** The approval lines are decoded from the
    on-chain buffer, and the client refuses to sign unless
    `sha256(shown bytes) == payload hash` (`v4-session.ts:361-375`). **Test:**
    - A modified page, a dApp or an RPC gets an approver to see "nothing else
      leaves the vault" for a proposal that sends funds elsewhere.
    - It hides a vault-signed intent pre-block.
    - It enables Approve on an `OUT_PRIVATE` swap whose **owner hash** is not
      this vault's. That check is client-only, and it gates Approve through the
      `pending` and `barred` states in `components/v4/OpenProposal.tsx`, which
      read the marks from `lib/v4-approve-gate.ts` (`marks`).
11. **Keys stay on the device.** No page path, server route, extension message
    or dApp request gets out the member seeds, the device secret, or the Rings
    secrets `nk` and `vk`. Note that the CSP allows `'unsafe-inline'` scripts
    (`next.config.mjs:22`), and every route under `app/api` shares the origin
    that holds the keys. XSS anywhere on the origin is in scope.
12. **Extension boundary.**
    - **What it holds:** the extension holds no seeds. It stores `{address, net}`
      and relays at most 8 transactions of up to 1232 bytes each
      (`background.js:41-43`). `sign-request` is remapped to `propose`
      (`content-bridge.js:38-43`).
    - **Who it trusts:** the site's own origins (`background.js`) can set the
      vault and receive dApp proposals.
    - **Test:** a subdomain or other origin doing either; any site pushing a
      request and pulling the Redacted tab to the front (`background.js:93-107`);
      replayed delivery; network or vault switching; lookup-table decoding in
      `components/v4/ExtensionInbox.tsx`.
13. **Builders build what they show.** Each of these builders must produce
    exactly what the approver is then shown, with nothing extra:
    - swap: `lib/v4-swap.ts`, `lib/jupiter-swap.ts`, including the route fetched
      at execution and the private deposit
    - LP collect, withdraw and close on Orca, Raydium and Meteora:
      `lib/v4-positions.ts`
    - token create, mint and authority changes: `lib/v4-token.ts`
    - dApp transactions converted into proposals

    (The Burn page burns from the connected wallet, not the vault, so it is not
    a vault builder.)
14. **Server routes: an inventory, not a promise.** Every route under
    `apps/web/app/api` is listed below. Test each against its contract. None may
    log a vault or member address next to a network identity, alter a payload,
    or redirect funds.

    | Route | Kind | What it must and must not do |
    |---|---|---|
    | `pq-invite` | stateful relay | stores member cards (vault id, each device's fee address) on disk, mode 0600, 7-day TTL. Rings secrets stay in the URL fragment and never in a body (`pq-invite-server.ts`). |
    | `pq-cardbox` | stateful relay | stores sealed blobs and parked approvals for up to 7 days. Anyone holding the box id can delete a parked approval. For each signature a device makes it also keeps a **mark** (a name it cannot read, the day, and a random token the device made for that key) for up to 10 years, which nothing sent to it removes; every device reads the marks before it first uses a key, and the token tells the relay whether a later request comes from the copy that filed the mark. (`lib/pq-cardbox-server.ts`, `lib/v4-session.ts` `boxed`, `elsewhere`, `sendMarked`). |
    | `bridge` | pass-through to Aurora Intents | inbound EVM coins and tokens to the vault's private balance. It checks that the route is one step into the Rings pool (`aurora-server.ts:31-35`). It does **not** check the recipient. It sends the user's EVM address to Aurora. |
    | `devnet-relay` | **signs with a server key** | must refuse on any public host (it exists for local devnet testing only) |
    | `passport/*` | signs credentials, keeps claims | the wallet is in the query string |
    | `jupiter`, `prices`, `token-meta`, `chart` | pass-through | they send mints and addresses to third parties (GeckoTerminal, Jupiter). `jupiter/icon` serves **third-party image bytes from our own origin**: it must refuse anything that can run script (SVG is refused). |
    | `funding`, `jarvis`, `predict-arb`, `slippage`, `smartmoney`, `youtube` | unrelated, **same origin** | in scope only as an XSS or origin-trust path into invariant 11 |

15. **Browser storage.**
    - **Keys:** `localStorage` holds the passphrase-sealed key record
      `pq-v4:${net}:vault:${msid}` (AES-GCM of the seeds, the device secret, `nk`
      and `vk`), the **sign log** that enforces invariant 4(b), and the auto-lock
      setting. IndexedDB `pq-v4-stay` holds a non-extractable unlock `CryptoKey`.
    - **Display only:** `v4-view-cache.ts` and `v4prices` must never feed
      `approveMessage`. Today the view cache holds private balances
      unencrypted.
    - **Test what an attacker gains** (a) with script execution in the origin
      while unlocked, and (b) with storage read or write while locked. Deleting a
      sign-log entry or restoring an old backup must not re-enable a used key.
      Test expiry, explicit lock, and lock across tabs.
16. **The Jarvis proposer script can only propose.** Our assistant runs
    `apps/web/scripts/jarvis-proposer.ts` with one classical proposer key,
    a key of its own, not listed on any vault yet. It
    opens payments (`send`), LP fee collection (`collect`) and public Jupiter
    swaps (`swap`), and only when a person runs the command. Show any of the
    following:
    - The script approves, executes or retires anything, or touches a member's
      keys.
    - It writes its key to logs, files or output.
    - It proposes something other than its dry run prints.
    - Its `collect` skips the site's LP checks (`lpLines`, `simulateGain`).
    - Someone who controls its inputs (the quote, the RPC, the arguments) makes
      it propose something the approvers will not see.
    - A page or dApp adds a proposer without a members' settings change.

    Assume the key can be stolen. It then has exactly the proposer row of the
    table above.

### Known and accepted (not findings on their own)

- **A proposer can hold the slot until `valid_until`.** Only a listed proposer
  (a classical Ed25519 device key) can open, upload or cancel a live proposal,
  and Cancel checks that the caller is *a* listed proposer, not that it opened
  the proposal (`cancel.rs:46-61`). Holding the single slot for up to 30 days is
  accepted. That a **stolen** proposer key can renew the hold without end is
  **not** accepted: it was issue 11, fixed in the upgrade at slot 469633500.
- **Classical keys.** Fee payers and proposer devices are classical. They can
  open and cancel but cannot authorize a spend.
- **The executor keeps the surplus above `min_out`.** Members set `min_out`.
- **Open mode disables the allowlist** for that vault. The members chose it.
- **Relay caps are global** and there is no per-client rate limit yet (open
  issue 25). One client can fill them and lock out other users of the relay.
  The vault itself works without the relay for members whose device can pay
  its own network fee; a device that cannot pay needs the relay to approve.
- **This browser, unlocked, can approve.** That is the purpose of an unlocked
  session.
- **Issuer powers on tokens the vault already holds.** A Token-2022 permanent
  delegate, freeze authority or pause on a token is the issuer's power over
  that token. It is outside quorum by nature. The swap path's handling of it
  was issue 3, fixed on the output side.
- **One member can hold the slot, and replace a proposal nobody has approved yet.** Each time costs that member one of their one-time keys, and their own change then holds the slot until a listed proposer's delayed cancel or its expiry.
- **A member's own opening ties its key until it lands, the members change the vault's settings, or its end time leaves no room.** A member who signs to open a settings change cannot sign anything else with that key, and nobody can retire it, for that long (the site's openings: up to about a day with no time lock, minutes with a long one). Retire does not look at whether the change inside would still apply. The way out before then is to send the opening, which works whenever the slot is free or holds a proposal nobody approved. A signature made by a changed client with an end time years away ties its own key for that long.
- **A member who chooses to approve without the box.** When the relay does not answer or a vault's box is full, a device that is not a restored copy and can pay asks its member and signs if they say so (a device that cannot pay signs nothing then). That is safe with one copy of the device in use whose browser data was never put back to an earlier state; with two copies, or a rolled-back record, it is the member's risk. Anyone who holds a vault's viewing secret can fill that vault's box (8192 marks), which makes its devices ask every time.
- **A relay operator who hides marks.** A copy restored from a backup asks our
  relay which keys have signed (the marks). An operator who answers falsely can
  make it sign again with a used key. To profit, the operator also needs the
  vault's viewing secret, a stolen proposer key, and a member who restores an
  old backup. The strict alternative (a restored copy never signs until the
  other members move its seat) is not in place.
- **Checked and refuted: a rent recipient that is a program.** Cancel, Execute and a member's replacement pay a proposal's rent back to the device that opened it. Making that address an executable account does not block them: on mainnet and devnet a transfer of lamports into an executable account succeeds (simulated 2026-11-14). Only the local test runtime (2.1.0) still refuses it. Report it only with a reproduction on a current cluster.
- **An RPC that lies to the device that signs.** A member's device builds what it signs from the vault as its RPC shows it (an opening names the vault's count of settings changes as read there). A lying RPC can make an honest device sign for a state the vault is not in. That is one member's signature, not a quorum, and the device's own key can be retired; the members choose their RPC.
- **Privacy.** Rings hides the asset and amount, but the sender and recipient
  stay public. The Rings secrets are in every invite link fragment and on every
  member device, so a removed member, or anyone who saw a link, can read the
  private balance from then on. What authorizes a private **spend** is in
  scope: if `nk` or `vk` alone can spend, that is invariant 1.

---

## Rules for the test (read before running anything)

- **Use localnet or devnet with throwaway funds.** Never target the mainnet
  program, the live treasury, the real deployer wallet, or the production
  site. Run the site locally. A test that tries to move real money is a live
  drain whatever it is called.
- **Attack our code only.** Helius Rings, Jupiter, Aurora, the DEX programs and
  the token programs are out of scope; report problems in them upstream. We do
  want to hear if *we use them unsafely*.
- **Assume the submitter is the attacker.** Approve, Execute and Retire can be
  submitted by anyone. Opening and cancelling need a listed proposer's
  classical key, so assume that key can be stolen. The WOTS approvals are the
  only authorization for moving funds. Audit as if the attacker is well
  funded and controls transaction ordering.
- **No social engineering, no attacks on contributors or infrastructure, no
  real users.**
- **Safe harbor.** We will not pursue good-faith research that follows these
  rules and is reported privately.

---

## How to report

- Open a private [GitHub security advisory](https://github.com/1Jarvis42069/redacted-quantum-vault/security/advisories/new), or
- Email `hello@redacted-usd.xyz`.

Include:

- the commit, and whether `--features mainnet` was on; the program id
- the attacker's **role** (a row of the table above) and what honest members
  must do for the attack to work
- the vault configuration: threshold, open mode, time lock, allowlist
- the predicate that failed (or "fits no invariant")
- the instruction sequence and who signs what; the proposal kind and payload
  version; the message bytes that differ; any fill bytes or route bytes
- for the web: the origin, the browser state (locked or unlocked) and whether
  seeds, `nk`, `vk` or the device secret left the browser
- expected and actual state, and a reproduction on localnet or devnet (a
  mollusk test in the style of `src/tests.rs` is ideal, or exact commands)
- a suggested fix, if you have one

We aim to acknowledge within 72 hours and ask for a reasonable window to ship a
fix before public disclosure. Code that comes with a report is run only on an
isolated machine that holds no keys.

### Severity (rated by outcome, then by who can do it)

- **CRITICAL**
  - funds move without quorum (1, 2, 6)
  - a forged approval (3)
  - **one key signs two different messages (4)**
  - the program is upgraded outside its authority, or the deployed binary
    differs from the source (9)
  - keys or Rings secrets are exfiltrated (11)
  - **an approver is deceived into approving a loss** (10, 13). The quorum
    signed the wrong thing, so it is CRITICAL even though "only" a screen was
    wrong.
- **HIGH**
  - membership substitution (5)
  - a permanent brick, or funds frozen with no way to steal them (7)
  - the cancel race won (8)
  - our server able to redirect funds, or to tie a member to a vault (14)
  - an extension origin bypass that reaches the proposal flow (12)
- **MEDIUM**
  - a temporary lock or DoS beyond the accepted griefing
  - a privacy leak beyond the accepted list
  - a storage weakness that needs local access (15)
- **LOW / INFO:** hardening, fragile code, or docs that disagree with the code.

Any severity drops one level if it needs a stolen member WOTS chain. It does not
drop for a stolen proposer key, since we already assume that.

## Rewards

No bounty has been decided yet.

Finding a real break and reporting it privately matters a great deal to us.
Thank you for looking.

---

## Known open issues (do not re-report)

These are confirmed. Rows marked fixed stay listed so that a reader can see
what was found. A report that **refutes** a row, or shows it is worse than
described, is welcome.

| # | Area | Issue | Status |
|---|---|---|---|
| 1 | Program | The upgrade authority was a single classical key | fixed: handed to the program's own 3-of-5 multisig vault; upgrades have no time lock today |
| 2 | Program, swap | The vault's balance is not re-measured after delivery (fails closed today) | fixed, with a test; live on mainnet since slot 469633500 |
| 3 | Program, swap | Token-2022 mints with a third-party permanent delegate are accepted on swaps | fixed (refused on the output side), with a test; live on mainnet since slot 469633500 |
| 4 | Program and client | A cancelled proposal can leave a published, uncounted signature unretired | open |
| 5 | Program | Wrong code comments (`execute.rs:3-4`, `intent.rs:277-278`, `swap.rs:4`) | corrected; live on mainnet since slot 469633500 |
| 6 | Docs | `AUDIT.md` and `DESIGN.md` describe earlier versions | open |
| 7 | Extension | Any site can read the active vault address without asking | open |
| 8 | Site | The bridge server does not check the private recipient | open |
| 9 | Site | Auto-lock offers "Never" | open |
| 10 | Site | Private balances are cached unencrypted in the view cache | open |
| 11 | Program | A stolen proposer key can hold the proposal slot without end: it cancels a proposal that has no approvals at once and re-opens in the same transaction, and tag 20 needs a free slot (`propose.rs:52`). A vault with one listed proposer has no way out. | fixed, with tests (`src/tests.rs`: `a_stolen_listed_device_that_moves_the_number_does_not_stop_a_members_opening` and the `a_member_open_*` tests), and run on devnet with the site's own code (`apps/web/scripts/pq-v4-opening-e2e.ts`): a member's tag 20 may replace a proposal nobody approved; a listed proposer must wait 120 s to cancel one; and what the member signs names no proposal number (it names the vault's count of settings changes instead, so it is good only for the settings its member saw, and counts once), so after a proposer has moved the number in front of it the member's device sends the **same** signature again, in the place of the proposal the proposer has just opened and cannot cancel for 120 s. On devnet and live on mainnet since slot 469633500. |
| 12 | Program | Once `GOVERNANCE_CONFIG` is set, the governance vault could not upgrade the program: P4 refused the program's own address as a payload key. | fixed in V2 (slot 483544698): an Upgrade step may name the program's own address in its program slot (`payload.rs`, P4, `loader_shape` 3) |
| 13 | Program | An approved upgrade bound the buffer's address, not its contents. | fixed in V2 (slot 483544698): the approval commits to the sha256 of the buffer's program bytes, checked before the Upgrade (`payload.rs` `check_upgrade_buffer`, `UpgradeBufferHash`) |
| 14 | Program | P15 does not pin fill ranges to the proof and tree positions of a Rings `transact`; only the approver's screen does. | open |
| 15 | Program | Token-2022 on ExecuteExec: P9 and P10 do not test a transfer-hook program. Tested against a Token-2022 binary: the hook program did **not** receive the vault's signature in the multisig shape. A guard rule (P16: if the vault is among a Token-2022 transfer's accounts, it must be the authority) is in the program all the same. | guard live on mainnet since slot 469633500 |
| 16 | Program and client | A settings change can seat a link that was already used; a restored backup does not look at successful transactions for its current key. | open. Since the upgrade at slot 469633500 an opening is tied to the vault's count of settings changes, which never repeats, and only a settings change seats a link again, so that does not let an opening published earlier count a second time (test `an_opening_never_counts_twice_even_if_its_seat_is_put_back_on_the_same_link`). |
| 17 | Site | Two tabs of one browser can start signing with the same key at the same moment; there is no cross-tab lock. | open |
| 18 | Site | LP proposal lines take the RPC's word on who owns a destination token account. | the approval screen's token-transfer lines now say when only the RPC vouches for an owner (table below); the LP-specific lines have not been re-checked |
| 19 | Program | Retire accepted a member's tag-20 opening signature before it landed, so anyone who saw the opening on its way could use up the member's key and stop it. | fixed, with tests (`a_member_opening_on_its_way_cannot_be_retired_first`, `an_opening_and_an_approval_are_never_taken_for_each_other`): Retire refuses an opening for as long as it can still open (the vault's present count of settings changes and time lock, the message's end time) and takes it from the first second it cannot, which includes the moment the members carry out any settings change (test `an_opening_is_past_once_the_members_have_changed_the_settings`). The site sends the same opening again instead of retiring it (`lib/v4-session.ts` `openingAgain`, `openingStillOpens`). On devnet and live on mainnet since slot 469633500. |
| 20 | Program and site | Anyone can create a vault's config first, with the members' real keys and settings of their own (proposers, open mode, time lock, allowed programs); the config address is made from the vault id alone (`create_multisig.rs`). | program: fixed, with a test (`a_vault_is_created_only_by_the_device_its_id_was_made_for`) and a devnet run: a vault's id is made for the device that creates it, and nobody else can create under it. On devnet and live on mainnet since slot 469633500, for vaults created from then on. Site: a device still in setup takes a vault only if every setting matches, whether or not the vault has had a proposal, and its member confirms what the device cannot know itself (`lib/v4-setup-check.ts`). On a new vault every seat must be on its first key with no move counted; the device's own seat must have no move counted whatever the vault's history; with history another seat may be at most 8 keys along its card; a vault is not taken while a proposal is open in it; a creator's device with no note of a create takes nothing without its member confirming. While a device is in its first setup, no card from the card box replaces a card its member compared (`lib/v4-session.ts` `settle`), nothing is landed from the vault's box, and the vault is not announced to the extension or to an assistant reading the page. Released on the site with that upgrade. |
| 21 | Site | Only a copy restored from a backup looked for a key's earlier signature. The original device did not, so the same seat in two browsers, or an older saved record put back, could sign twice with one key. | fixed: every signature (approvals, openings, retirements) is marked with the relay before it leaves, and every device looks before the first use of a key. The mark is a claim, and a private token decides whose it is: each device makes a random token per key, keeps it in its sealed record and sends it with every request for that key's mark; the relay takes no mark without a token, stores the token on the mark's line and answers `first: true` only to that token (read back from its file, so two relay processes agree; the first line for a name stands). A device that is told the mark is another copy's does not send, writes that into its saved record (`lost`) and never signs, sends or retires with that key again. A mark left by a relay from before tokens is nobody's to call: the relay says only that it is there, and the device asks its member or stops, as for a box that did not answer. A copy restored from a backup stops when the box cannot answer, is full, or did not record its mark; any other device asks its member first; a device that cannot pay, restored copy or not, signs nothing unless the box answered, can take a mark **and has room for a waiting approval** (`room`). A retirement goes by the saved record and notes there that the signature was made again. Every step is tied to the vault it began on: once another vault is open in the tab, nothing more is signed, saved, marked or sent for the first (`still`, `update(…, of)`). Released on the site with that upgrade. |
| 22 | Program, swap | The executor picks which vault-owned token account funds and receives a public swap (any account of the right mint that the vault owns, not only its standard one). Nothing leaves the vault's ownership. | open |
| 23 | Site | A flood of cheap transactions that name a vault can stop its restored copies from approving. It fails safe. | open |
| 24 | Site | One waiting entry in the card box that cannot land (a retirement the program refuses) stopped the device from landing every entry after it; and a device whose view of the vault was behind deleted a waiting approval for a proposal it had not seen yet. | fixed: each entry is tried on its own, and what happens to a waiting approval is decided from the vault as read from chain at that moment, after the box (`lib/v4-session.ts` `landingFate`): landed if it is for the open proposal, removed if the vault has finished with its number, and one numbered above every proposal the vault has opened is left 90 s (an RPC node behind) and then removed. Released on the site with that upgrade. |
| 25 | Site | The relay's store of marks has no rate limit in front of it: a stranger can fill it over time, and a steady stream of requests can keep it busy. New vaults would then get no marks and devices would ask their member each time; restored copies stop. Nothing moves and no key signs twice. | open: needs a rate limit in front of the relay |
| 26 | Site | A box keeps at most 8,192 marks for 10 years, about 2.2 signatures a day for a whole vault. A vault busier than that for years fills its own box: devices that cannot pay can then no longer approve, restored copies stop, and every other device asks its member at each approval. Every read of a box also returns all of its mark names. | open: the limit is to be raised or marks aged out before any vault comes near it |
| 27 | Site | Two site processes share the same card-box files. Two writes to one box's entries at the same moment keep only the later one (a card or a waiting approval can be lost; marks cannot, they are appended). | open: availability only; the member files again |

### Fixed on the live site (2026-11-13 and 2026-11-14)

| Area | Issue | Proof |
|---|---|---|
| Site | A token icon served from our origin could run script and read an unlocked browser's keys | `app/api/jupiter/icon/route.ts` refuses SVG, sends only the type it checked (never the other server's own header), and answers as a download |
| Site | A ✗ line inside a swap's first step did not turn Approve off | `scripts/pq-v4-approve-gate-test.ts` |
| Site | A restored backup could sign again with a key whose first signature waited in the card box | `scripts/pq-cardbox-marks-test.ts`, `scripts/pq-v4-backup-test.ts` (devnet) |
| Site | The RPC's word on who owns a destination token account was shown as a fact | `scripts/pq-v4-approve-gate-test.ts` |
| Site | Token-2022 sends were not decoded; a transfer the vault does not authorise itself is now a ✗ | `scripts/pq-v4-approve-gate-test.ts` |
| Site | A Rings deposit under another view tag or tree read as the vault's own private balance, in a "make private" and in the private output of a swap | `scripts/pq-rings-describe-test.ts`; the swap's line is read through the same `describe` (`OpenProposal.tsx` `templateChecked`) |
| Site | A cached private balance counted as "private side loaded" on the approval and proposing screens | typecheck only; not yet exercised in a browser |

Each fix is recorded here with the test that proves it.
