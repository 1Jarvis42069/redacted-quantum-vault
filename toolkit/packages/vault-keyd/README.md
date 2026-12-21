# vault-keyd: the desktop key store for a shared seat

One seat (a human seat, role (c)) shared by the member's desktop UI and the member's agent
(ONE-PUSH-DESIGN-v4.md 2.7). One daemon owns the seat's WOTS (w16) chain; both clients ask it for signatures over
local sockets and never see key material. Property K1: it never releases two signatures for one (seat, index) with
different messages, across clients, crashes and retries. `test/keyd.test.ts` backs it.

## Threat model

- **The agent holds a full member key.** Whatever controls the agent (prompt injection, a bad plug-in) can ask this
  seat to approve, veto or open a settings change. On chain that is a stolen human seat (2.7, section 5).
- **An agent that can run shell commands as the member's user (audit r1).** Cursor, Codex, Claude Code and most coding
  agents can, by default. Such an agent can connect to `ui.sock` as well as `agent.sock`, so `ui.sock` asks too: every
  signature that is not an agent payment within budget, from either socket, waits for the member's Allow in a desktop
  dialog that says what is signed (below). The agent's budget, pause and 24 h spend are held in the daemon's memory, so
  editing their files while it runs changes nothing, and a budget change or a resume asks at the desktop. Restarting the
  daemon needs the chain key, and the Keychain item is made with no trusted application (`-T ""`), so every read asks the
  member: answer **Allow**, never Always Allow. What this still does not stop: a process with Accessibility permission
  that clicks the dialogs itself, and malware the member lets through a Keychain prompt. For a seat the agent must never
  reach at all, run the agent as another macOS user (both sockets are 0600 in a 0700 directory, so other users are
  kept out), or use an MCP-only agent with no shell. A Keychain item made by an older restore keeps its old access list:
  make a fresh chain (restore) to get the new one.
- **Malware on the desktop is a stolen seat** once the member allows it at a Keychain prompt or a dialog.
- **What origin protects.** The UI talks to `ui.sock` and the agent to `agent.sock`; the socket a request comes in on
  is its origin (a client cannot claim another). Only `agent.sock` can sign unattended (a payment within budget), can be
  paused, and cannot set the budget, resume itself or read the reserved message.
- The chain file is AES-256-GCM (key from the macOS Keychain, service `redacted-pq-keyd`, account
  `<config>-<seat>-<8 random hex>`, one item per chain, named in `state.json`; stores made before use `<config>-<seat>`),
  bound to its config and seat. The journal and the log hold indexes and message hashes only.

## How K1 is kept

1. **One process.** The daemon holds an exclusive `O_EXLOCK` lock on `daemon.lock` for its whole life; a second
   daemon on the directory refuses to start. The lock goes when the process dies. On a platform without `O_EXLOCK`
   (anything but macOS) it refuses to start rather than run unlocked.
2. **One sequence at a time.** Every request runs under an in-process mutex and an exclusive lock on `seat.lock`.
3. **Journal before signature.** Under the lock: read the next index i and the pending record. A pending record whose
   message differs is refused, forever. The same message gets the same signature (WOTS signing is deterministic, so
   it is recomputed, never stored). Otherwise the message is checked (v6, this program, this vault, this seat, next
   link = link i+1 of this chain; a failure journals nothing), then `state.json` gets "index i reserved for
   sha256(message)" (temp file, fsync, rename, fsync of the directory), and only then is the signature computed.
4. **Crash rule.** A reserved index with no known outcome is treated as published: it stays reserved, `status`
   reports it as "landed if still live, else retire it (Retire5)", and only its own message is ever signed again (for
   Retire5, which takes that same signature and message).
5. **Resolution.** On every request and every 15 s the daemon reads the seat's on-chain link (finalized). When it has
   moved past i (landed or retired), the pending record clears and i becomes the on-chain index. A jump past keys this
   store never released is logged as a warning (another copy of the chain?). A link that is not on this chain at all
   (seat replaced, or a fresh chain not installed yet) blocks new signatures.

## The desktop tap

The daemon asks for a tap (an `osascript` dialog, Refuse by default, refused after 120 s) before signing anything
that is not an agent's **simple payment within budget**: every veto, settings opening (OpenConfig5), BURN, any other
approval, and every request from `ui.sock`. The same message again (a retry of a reserved index) is the same
signature and does not ask twice. The dialog is read from chain (audit r1; it used to show only a payload hash):
for an approval or veto, the proposal (finalized) must be active, of this vault, at that index, with the message's
payload hash, or the request is refused with nothing to ask; the dialog then lists every payment its payload makes
(System Transfer: lamports and recipient; TransferChecked: amount, mint and recipient token account), how many other
steps it has that this store does not decode, its proposer, and its declared outflow cap. A settings opening must
come with its change bytes (`"change"` in the request; the SDK's `openConfigWith` sends them), whose sha256 is the
message's payload hash, and the dialog shows the decoded change. The 245-byte v6 message carries the action, kind, proposal index and payload hash, not what the
proposal pays, so the daemon reads the proposal from chain (finalized) and lets an agent approval through unattended
only when all of these hold:
- it approves a queue proposal of kind exec, and that proposal is active, of this vault, at that index;
- the proposal's payload hash equals the message's (a finalized proposal never changes, invariant 3), so what was read
  is what the signature approves;
- the payload itself (read from chain, its sha256 the message's) has a declaration (the program refuses any execution
  that moves more of an asset than declared, or an undeclared asset: error 71), the chain read's copy agrees with it
  entry for entry, and every step is one this store reads in its exact shape (a System transfer from the vault; a
  TransferChecked from the vault's own token account, four accounts; a token account made for the recipient with the
  real programs at its derived address), with no bytes filled at execution and no upgrade;
- what those steps pay, asset by asset (a made token account's rent as SOL), is within the declaration;
- every declared amount is within the member's `perProposal` budget for that asset, and the 24 h total of unattended
  approvals over the budget's period (`periodSecs`, 24 h when absent; an agent invite sets its scope's period) stays
  within `perDay` (checked under the seat lock; a proposal counts once however often it is signed;
  a proposal that never executes still counts).

The budget is set from `ui.sock` only, with a desktop tap: `{"op":"set-budget","budget":{"<mint or NATIVE_MINT>":{"perProposal":"…","perDay":"…","periodSecs":"…"}}}`
in base units. No budget = every agent approval asks. An RPC error reading the proposal also means asking, never
signing unattended. For a shared human seat the program charges no agent budget, so this budget is the only cap on
what the agent approves unattended.

`pause-agent` (from `ui.sock` only) makes `agent.sock` refuse everything until `resume-agent`; it survives a restart
(the `agent-paused` file). Every request is appended to `requests.log` with its origin, action, message hash and
outcome, and for a released signature how it was allowed (`via`: `ui`, `budget`, `full-seat`, `again` for the same message already allowed, or `tap`), never a signature or key.

`set-full-seat` (from `ui.sock` only; `{on, settings}`) gives the agent a FULL seat: what this seat can approve and the
store can read signs with no tap and no budget, counted in the same 20-per-24 h cap. `settings: true` adds settings
changes (members, threshold, time lock); without it they ask. Each "on" asks at the desktop; "off" does not. Kept in
the `agent-full-seat` and `agent-full-seat-settings` files; at start a found file is asked about again and removed on a
decline. A burn, a second copy of an open proposal, low keys and the key reserve still ask. The vault owner sets it from
a terminal with the vault CLI: `agent-seat --set full [--settings]`, `--set off`, `--set pause`, `--set resume`,
`--set status` (it talks to `ui.sock` next to the settings' `agent.sock`; `full` and `resume` refuse without a terminal). Not an MCP
tool. `ui.sock` is not owner-only: a shell agent running as the same user can reach it, so these prompts say "A program
on this computer asks (it may be your agent…)" and the desktop Allow is the control. Its requests.log origin is `ui`.
The 24 h budget counts a proposal only when a signature for it is released, not a request refused after the budget
check (an index reserved for another message, a wrong next link).

## Protocol

Newline-delimited JSON, one request per line, one reply per line (`{"ok":true,...}` or `{"ok":false,"error":...}`):
`{"op":"next"}` → `{index, next}` (hex link i+1); `{"op":"sign","message":"<245 bytes hex>"}` → `{index, hash,
signature}`; `{"op":"status"}`; `{"op":"pause-agent"}`, `{"op":"resume-agent"}`; `{"op":"pending"}` (`ui.sock` only) → the reserved
message and its signature, so the member can land it (Approve5/Veto5 need only a fee payer) or retire it (Retire5)
when the agent asked for a signature and never sent it. `src/client.ts` is an SDK
`VoteSigner` over it, so `approveWith(keydClient(sock, seat), ctx)` works unchanged.

## Run it

```sh
# a fresh chain in a NEW directory (never resumes an old one); creates a new Keychain item for this chain once the directory checks pass (an old chain's item stays until you remove it)
node src/restore.ts --dir ~/.config/redacted-pq-keyd/<config>-<seat> --config <config> --seat <seat> --shared
# prints link0 and the ConfigChange (members: remove the seat, add it with link0): open it as a settings change
# (OpenConfig5) from a human seat, get it approved and executed. Then:
node --disable-sigusr1 src/daemon.ts --dir ~/.config/redacted-pq-keyd/<config>-<seat> --config <config> --seat <seat> --rpc <url>
```

Tests: `node --test test/*.test.ts` (test keys, a fake chain view and a fake dialog; no Keychain, no network).

## Limits

- macOS only (`O_EXLOCK`, `F_FULLFSYNC`). Every journal write ends with `F_FULLFSYNC` (through `/usr/bin/python3`, since
  Node cannot call it), so it survives a power cut, not only a process crash. No python3 = the store refuses to sign.
- The seat epoch is not watched; a replaced seat shows up as "not on this chain".
- **Copies and restores (audit r1).** `state.json` records chain.enc's file identity (device, inode) when restore makes
  the store; a copied or restored directory (cp -r, Time Machine, Migration Assistant) has another one and never starts,
  because its journal may be behind a signature already published. Make a fresh chain instead. A journal made before
  this check adopts the file it sits by on its next start. `restore` makes its chain only in a new or empty directory.
