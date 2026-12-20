// Starting a proposal on a v5 vault from the site (SITE-V5-PLAN.md S6): every v4 screen that proposes (send, make
// private / public, swap, LP, create token, extension inbox, fee top-up, Rings registration) builds the same steps as
// before; for a vault on config layout 5 they go out as Propose5 (SDK propose5Txs) with an exec payload 5
// (encodeExecPayload5) or a swap intent v2. The choices are the agent CLI's (packages/vault-sdk/src/cli.ts `propose`,
// `send`, `swap`, `collect`):
//   - the proposer and payer is this device's key, which must be on the vault's proposer list, under its open limit;
//   - plain payments (only System transfers from the vault, or only one token's ATA CreateIdempotent + TransferChecked
//     pairs) are rebuilt by the SDK's paymentPlan: exact spend limits and the outflow declaration, so the program's
//     recognizer (v5.rs recognize, 1.10) classes them PAYMENT. They must come out byte for byte the same steps, or they
//     are not treated as payments;
//   - everything else carries the spend limits measured by simulation (lib/v4-limits spendLimits) and the declaration
//     measured step by step as the program does (outflow5; an empty declaration means nothing may leave): class none,
//     only people's approvals count (as the CLI's collect);
//   - a swap is an intent v2; with no private side the program classes it SWAP;
//   - the size rule per transaction is lib/v5-exec fit5 (SDK txForm), applied where it is sent.
// Validity: 7 days plus the time lock, from when it is made (the plan's default; the CLI uses lock + 1 hour + 5 minutes,
// at least a day), never past the program's 30-day cap. The screens say the wait and the expiry apart (owner 2026-12-19:
// "Why does it have a seven-day time lock? I chose no time lock"). Settings changes are not proposals on v5 (they open a member's lane: lib/v5-lane, S8), and a
// swap can only execute on mainnet (S5), so both are refused here in plain words, never sent the v4 way.
// No React and nothing of the browser here: scripts/pq-v5-propose-test.ts and scripts/pq-v5-devnet-propose.ts run it.
import { PublicKey, SystemProgram, type TransactionInstruction } from "@solana/web3.js";
import { authMinWaitOf, guardValidUntil, hasTag7Hatch, longer, t22CountsOf, waitsAuthorityLock,
  ASSOCIATED_TOKEN_PROGRAM, BUFFER_HEADER, FLAG_OPEN_MODE, IN_PRIVATE, JUPITER, KIND_CONFIG, KIND_EXEC, KIND_INTENT, MAX_PAYLOAD, MAX_VALIDITY_SECS,
  LOADER_UPGRADEABLE, PROGRAM_ID, programDataPda, NATIVE_MINT, OUT_PRIVATE, PROPOSAL_SPACE, STATUS_ACTIVE, STATUS_UPLOADING, SYSTEM_PROGRAM, TOKEN_2022_PROGRAM, TOKEN_PROGRAM, decodeIntent, encodeExecPayload5, eqBytes, kb, paymentPlan, propose5Txs, tokenAccountSize,
  roughBoundWords, stepProblems5, checkedSteps5, decodeExecPayload5, assertMigratable, migrationPayload, type AccountReader, type Config5View, type MintInfo, type Payment, type Proposal5View,
} from "@redacted-usd/vault-sdk";
import { sha256 } from "@noble/hashes/sha256";
import type { V5View } from "@/lib/v5-view";
import * as v4 from "@/lib/pq-vault-v4";
import { isGovernanceVault5 } from "@/lib/v5-loader";
import { duration } from "@/lib/duration";

export const VALID_DAYS5 = 7;
/** From this many open proposals ahead in the line on, the screen warns that the new one waits behind them all. */
export const LONG_LINE5 = 5;
export const SETTINGS5 = "on a vault of the new program a settings change (such as allowing a program) is not a proposal in the line: a member opens it with their own key in Settings, and the members approve it there under Transactions";
export const SWAP_DEVNET5 = "swaps on vaults of the new program are executed through Jupiter, which exists on mainnet only, so a swap cannot be proposed on devnet";
type Open = { fills: { ix: number; offset: number; length: number }[]; annex: Uint8Array } | null;
const short = (k: PublicKey) => `${k.toBase58().slice(0, 4)}…${k.toBase58().slice(-4)}`;
const at = (t: bigint) => new Date(Number(t) * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC";

/** This device's entry on the vault's proposer list, or why it cannot start a proposal (the program's checks in
 *  propose5.rs: listed, under its limit of open proposals). */
export function entry5(cfg: Config5View, device: PublicKey): { j: number; left: number } | { refused: string } {
  const j = cfg.policy.proposers.findIndex((p) => eqBytes(kb(p.key), device.toBytes()));
  if (j < 0) return { refused: `This device (${device.toBase58()}) is not on this vault's list of proposers, so it cannot start a proposal. The members add it with a settings change; until then a listed device proposes.` };
  const lim = cfg.policy.proposers[j]!.limit, open = cfg.proposerOpen[j] ?? 0;
  // Audit r3 (reviewer client L): limit 0 opens none on chain (propose5.rs), never "no limit"
  if (lim === 0) return { refused: "This device's limit on open proposals is 0 (a setting from before the program refused 0), so the vault opens none for it: the members raise it with a settings change." };
  if (open >= lim) return { refused: `This device already has ${open} proposal${open === 1 ? "" : "s"} open, its limit: execute or clear one first.` };
  return { j, left: lim - open };
}

/** Valid until: the time lock plus VALID_DAYS5 days, within the program's bounds (propose5.rs: past lock + 1 hour,
 *  at most 30 days ahead). */
export function validUntil5(cfg: Config5View, now: number, step?: { kind: number; payload: Uint8Array }): bigint {
  // D2 guard + V1 tag-7 hatch (DESIGN §9, C-03): an exec that moves an authority or runs a tag-7 hatch gets at least
  // now + 24 h to approve + effectiveLock + 1 h, both within 30 days.
  const isTag7 = !!step && step.kind === KIND_EXEC && hasTag7Hatch(step.payload);
  const g = step ? guardValidUntil(now, cfg.policy.timeLockSecs, waitsAuthorityLock(step.kind, step.payload, cfg.vault, undefined, t22CountsOf(cfg)), authMinWaitOf(cfg), isTag7) : null;
  const t = BigInt(Math.floor(now)), want = t + BigInt(cfg.policy.timeLockSecs + VALID_DAYS5 * 86_400), cap = t + BigInt(MAX_VALIDITY_SECS);
  return longer(g, want < cap ? want : cap);
}

/** Open proposals in front of a new one (the line from the head on, as the view read it). */
export const ahead5 = (view: V5View) => view.queue.filter((s) => s.p).length + Number(view.more);

/** What the propose screens show for this device: `block` when it cannot start a proposal, else null; `note`: its
 *  remaining allowance, the validity a new proposal gets, and a warning when the line ahead is long. */
export function gate5(view: V5View, device: PublicKey | null, now: number): { block: string | null; note: string } {
  if (!device) return { block: "Loading…", note: "" };
  const e = entry5(view.cfg, device), n = ahead5(view), until = validUntil5(view.cfg, now);
  if ("refused" in e) return { block: e.refused, note: "" };
  const allowance = `This device may open ${e.left} more proposal${e.left === 1 ? "" : "s"} (its limit, until one is executed or cleared).`;
  // Review G1-11: the site gives lock + 7 days; waitSummary's "24 h to approve" is the CLI's window, not this one.
  // Owner 2026-12-19: "the time lock plus 7 days" read as a 7-day time lock. The wait and the expiry, said apart.
  const lock = view.cfg.policy.timeLockSecs;
  const valid = (lock ? `Once approved, a new proposal waits ${duration(lock)} (the time lock) before it can run.` : "A new proposal can run as soon as it is approved (no time lock).")
    + ` If it has not run by ${at(until)}, it expires.`;
  const line = n >= LONG_LINE5 ? ` ⚠ ${n} proposals are in line ahead of it and the vault runs them in order: it runs only after each of them is executed or cleared, and if that takes past ${at(until)} it expires and has to be proposed again.`
    : n ? ` ${n} proposal${n === 1 ? " is" : "s are"} in line ahead of it.` : "";
  return { block: null, note: `${allowance} ${valid}${line}` };
}

/** Programs the vault may not call (none in open mode), as the CLI checks before proposing. */
export const missing5 = (cfg: Config5View, programs: PublicKey[]) =>
  cfg.policy.flags & FLAG_OPEN_MODE ? [] : programs.filter((p, i) => programs.findIndex((q) => q.equals(p)) === i && !cfg.policy.allowlist.some((a) => eqBytes(kb(a), p.toBytes())));

// The payload's account table carries one signer / writable flag per account (an account writable in one step is
// writable in all), so steps are compared as the exec payload 5 encodes them: what goes on chain.
const sameSteps = (vault: PublicKey, a: TransactionInstruction[], b: TransactionInstruction[]) =>
  Buffer.from(encodeExecPayload5(vault, a).payload).equals(Buffer.from(encodeExecPayload5(vault, b).payload));
const u64 = (d: Uint8Array, o: number) => new DataView(d.buffer, d.byteOffset, d.byteLength).getBigUint64(o, true);

/** The payments `ixs` are, when they are exactly the steps the SDK's paymentPlan makes for them (SOL, or one token),
 *  else null. Read from the steps, then rebuilt and compared byte for byte (as encoded): nothing is a payment by its
 *  looks alone. */
export function payments5(vault: PublicKey, ixs: TransactionInstruction[]): { pays: Payment[]; mint: MintInfo | null } | null {
  if (!ixs.length) return null;
  let pays: Payment[] = [], mint: MintInfo | null = null;
  const d0 = new Uint8Array(ixs[0]!.data);
  if (ixs[0]!.programId.equals(SYSTEM_PROGRAM)) {
    for (const ix of ixs) { const d = new Uint8Array(ix.data); if (!ix.programId.equals(SYSTEM_PROGRAM) || d.length !== 12 || d[0] !== 2 || ix.keys.length !== 2) return null; pays.push({ to: ix.keys[1]!.pubkey, amount: u64(d, 4) }); }
  } else if (ixs[0]!.programId.equals(ASSOCIATED_TOKEN_PROGRAM) && d0.length === 1 && ixs.length % 2 === 0) {
    const t = ixs[1]!, td = new Uint8Array(t.data);
    if (!(t.programId.equals(TOKEN_PROGRAM) || t.programId.equals(TOKEN_2022_PROGRAM)) || td.length !== 10 || t.keys.length !== 4) return null;
    mint = { mint: t.keys[1]!.pubkey, decimals: td[9]!, program: t.programId };
    for (let i = 0; i < ixs.length; i += 2) { const x = ixs[i]!, y = ixs[i + 1]!, yd = new Uint8Array(y.data); if (x.keys.length !== 6 || yd.length !== 10) return null; pays.push({ to: x.keys[2]!.pubkey, amount: u64(yd, 1) }); }
  } else return null;
  try {
    const plan = paymentPlan(vault, pays, mint);
    if (plan.ixs.length !== ixs.length || !sameSteps(vault, plan.ixs, ixs)) return null;
  } catch { return null; }
  return { pays, mint };
}

export type Class5 = "PAYMENT" | "SWAP" | "none";
export type Body5 = { kind: number; payload: Uint8Array; programs: PublicKey[]; klass: Class5; what: string };
/** The exec payload 5 for `ixs` (a private spend's open stretches in `open`). `limits`: spend limits measured by
 *  simulation (lib/v4-limits spendLimits), asked only for steps that are not plain payments. */
export async function execBody5(vault: PublicKey, ixs: TransactionInstruction[], open: Open, limits: (ixs: TransactionInstruction[], open: Open) => Promise<Map<string, bigint> & { declare?: Map<string, bigint>; rough?: true }>, rentOf?: (bytes: number) => Promise<number>): Promise<Body5> {
  const programs = ixs.map((ix) => ix.programId);
  const pay = open?.fills.length ? null : payments5(vault, ixs);
  if (pay) {
    let tokenRent: bigint | undefined;
    if (pay.mint) {
      if (!rentOf) throw new Error("live rentOf is required to declare token account rent");
      const raw = await rentOf(tokenAccountSize(pay.mint.program));
      if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw <= 0) {
        throw new Error(`invalid live token account rent: ${String(raw)}`);
      }
      tokenRent = BigInt(raw);
    }
    const plan = paymentPlan(vault, pay.pays, pay.mint, tokenRent);
    return { kind: KIND_EXEC, payload: encodeExecPayload5(vault, plan.ixs, { limits: plan.limits, declare: plan.declare }).payload, programs, klass: "PAYMENT",
      what: `a payment (an agent's approval may count within its budget), declaring ${[...plan.declare].map(([a, m]) => `${m.toLocaleString("en-US")} of ${a === "So11111111111111111111111111111111111111112" ? "SOL (lamports)" : short(new PublicKey(a))}`).join(" and ")}` };
  }
  const lim = await limits(ixs, open);
  // owner 11-22 item C8 (P5: an empty declaration means nothing may leave): what may leave, declared per asset
  const declare = new Map([...(lim.declare ?? new Map<string, bigint>())].filter(([, m]) => m > 0n));
  if (lim.size && !declare.size) throw new Error("its spend limits came without the outflow they add up to, so its declaration cannot be written (the vault program would let nothing leave)");
  if (declare.size > 4) throw new Error(`${declare.size} different assets would leave the vault in it, and a proposal can declare at most 4: split it into smaller proposals`);
  const named = (a: string, m: bigint) => {
    const asset = new PublicKey(a), name = asset.equals(NATIVE_MINT) ? "SOL (lamports)" : short(asset);
    return lim.rough ? roughBoundWords(asset, m, name) : `${m.toLocaleString("en-US")} of ${name}`;
  };
  return { kind: KIND_EXEC, payload: encodeExecPayload5(vault, ixs, { limits: lim, declare, fills: open?.fills, annex: open?.annex }).payload, programs, klass: "none",
    what: declare.size ? `people approve it (declaring ${[...declare].map(([a, m]) => named(a, m)).join(" and ")}; the spend limits bound it too)` : "people approve it (nothing leaves the vault)" };
}

/** A swap intent as the swap screen made it, checked for what this site can execute on v5 (S5: version 2 through
 *  Jupiter, mainnet only). */
export function intentBody5(payload: Uint8Array, net: "devnet" | "mainnet"): Body5 {
  if (net !== "mainnet") throw new Error(SWAP_DEVNET5);
  const it = decodeIntent(payload);
  if (it.version !== 2) throw new Error("only a swap of the current kind (version 2) can be proposed");
  if (!it.routers.some((r) => r.equals(JUPITER))) throw new Error("the swap must allow Jupiter, the only router this site asks for a route when it executes");
  // Audit r21-check C5 (reviewer L): a swap from the private balance runs its pre block (the Rings withdrawal) with a proof
  // left for the executor. The program bounds that block itself (intent.rs pre_view: exec payload version 2, so no
  // declaration; swap.rs: every spend limit 0 with dust counted, and nothing paid anywhere but the swap's input), but
  // the v5 approval card cannot read the proof without the vault's privacy keys (lib/v5-card: a filled step is unread),
  // so a member could never approve it here: refused before it holds the queue.
  if (it.flags & IN_PRIVATE) throw new Error("a swap from the vault's private balance cannot be proposed on this vault yet: its approval card cannot read the private withdrawal it starts with. Make the tokens public first (a separate proposal), then swap from the public balance");
  const priv = !!(it.flags & (IN_PRIVATE | OUT_PRIVATE));
  return { kind: KIND_INTENT, payload, programs: it.routers, klass: priv ? "none" : "SWAP",
    what: priv ? "people approve it (a swap with a private side)" : "a swap (an agent's approval may count within its budget)" };
}

/** A plan checked against the v5 settings, the same way the old adapter checked one: only the vault signs, its programs
 *  are allowed, it fits one proposal. These screens do not build a private plan. Private SOL uses the pool at /pool. */
export function planCheck5(cfg: Config5View, vault: PublicKey, p: { ixs: TransactionInstruction[]; programs: PublicKey[]; open: Open }) {
  for (const ix of p.ixs) for (const k of ix.keys) if (k.isSigner && !k.pubkey.equals(vault)) throw new Error(`needs a signature from ${k.pubkey.toBase58()}, which is not the vault`);
  const miss = missing5(cfg, p.programs);
  if (miss.length) throw new Error(`not on the vault's allowed list: ${miss.map((m) => m.toBase58()).join(", ")}`);
  const size = encodeExecPayload5(vault, p.ixs, { fills: p.open?.fills, annex: p.open?.annex }).payload.length; // throws over 56 accounts
  if (size > MAX_PAYLOAD) throw new Error(`too large for one proposal (${size} of ${MAX_PAYLOAD} bytes): spend a smaller amount, so that fewer separate pieces of private funds are used`);
}

/** owner 11-22 items C5, C6: what the program would refuse at execute in these steps (as the CLI's propose checks),
 *  refused before the proposal is opened, read from chain; a read that fails refuses too. */
export async function precheck5(vault: PublicKey, body: Body5, chain: AccountReader) {
  const p = await stepProblems5(vault, checkedSteps5(body.kind, body.payload), chain); // audit r21 C6: a swap's pre block too
  if (p.length) throw new Error(p.join(" "));
}

/** Audit r21 C6: the same check for a vault on the v4 program (its payloads are v4's): an execute's steps, or a swap's
 *  pre block. r18 (reviewer sign-off H1): a settings proposal on `config` too. The move to layout 5 (0x80) is checked on
 *  the config as read now against everything the program checks at its execute (SDK assertMigratable, validate5): the
 *  program refuses a bad move only at the execute, after the members have spent one-time keys. (V7: the governance
 *  vault's v4 settings changes have no rule of their own.) */
export async function precheck4(vault: PublicKey, kind: number, payload: Uint8Array, chain: AccountReader, config?: PublicKey) {
  if (kind === v4.KIND_CONFIG && config) {
    if (migrationPayload(payload) === "migration") {
      const a = await chain.getAccountInfo(config);
      if (!a) throw new Error("the vault's settings could not be read, so the move cannot be checked before proposing: try again. Nothing was proposed.");
      assertMigratable(a.data);
    }
  }
  const ixs = kind === v4.KIND_EXEC ? v4.decodeExecPayload(payload)
    : kind === v4.KIND_INTENT ? (() => { const pre = v4.decodeIntentPayload(payload).pre; return pre ? v4.decodeExecPayload(pre) : []; })() : [];
  const p = await stepProblems5(vault, ixs, chain, 4);
  if (p.length) throw new Error(p.join(" "));
}

/** Rent the proposer puts into the proposal's two accounts (back to it when the proposal closes). */
export const rentBytes5 = (payload: Uint8Array) => [PROPOSAL_SPACE, BUFFER_HEADER + payload.length];

export type Plan5 = { idx: bigint; validUntil: bigint; txs: TransactionInstruction[][]; klass: Class5; what: string };
/** The Propose5 transactions for `body`, from the vault as just read from chain, with every check the CLI makes before
 *  sending (listed proposer under its limit, allowed programs, payload size). Throws in plain words. */
export function propose5Plan(config: PublicKey, view: V5View, device: PublicKey, body: Body5, now: number): Plan5 {
  if (body.kind === KIND_CONFIG) throw new Error(SETTINGS5);
  const cfg = view.cfg, e = entry5(cfg, device);
  if ("refused" in e) throw new Error(e.refused);
  const universalHatch = body.kind === KIND_EXEC && (() => {
    try {
      const ixs = v4.decodeExecPayload(body.payload);
      return ixs.length === 1 && isExternalHatch(ixs[0]!, cfg.vault);
    } catch { return false; }
  })();
  const miss = missing5(cfg, body.programs).filter(p => !(universalHatch && p.equals(LOADER_UPGRADEABLE)));
  if (miss.length) throw new Error(`the vault may not call ${miss.map((m) => m.toBase58()).join(", ")}; ${SETTINGS5.replace(/^on a vault/, "on this vault")}`);
  if (body.payload.length > MAX_PAYLOAD) throw new Error(`the proposal is ${body.payload.length.toLocaleString("en-US")} bytes; at most ${MAX_PAYLOAD.toLocaleString("en-US")} fit`);
  const idx = cfg.lastNonce + 1n, validUntil = validUntil5(cfg, now, body);
  return { idx, validUntil, txs: propose5Txs({ kind: body.kind, proposer: device, config, idx, payload: body.payload, validUntil, gov: isGovernanceVault5(cfg.vault) }), klass: body.klass, what: body.what };
}

/** Audit r9 (reviewer client M, reviewer client M, reviewer client M): the same proposal from this device already open, or its
 *  upload unfinished with the same bytes so far (a retry after a send whose fate was unknown that landed after all), is
 *  refused with its index; a read that fails refuses too (the check would be incomplete). The queue rows the view did not
 *  read, or could not, are read here. Returns the refusal, or null. */
export const DUP_SCAN_MAX = 4096n;
export async function duplicate5(view: V5View, device: PublicKey, body: Body5, now: number,
  readProposal: (idx: bigint) => Promise<Proposal5View | null>, readPayload: (buffer: PublicKey) => Promise<Uint8Array>): Promise<string | null> {
  const want = sha256(body.payload), t = BigInt(Math.floor(now));
  const rows: { idx: bigint; p: Proposal5View | null | undefined }[] = view.queue.map((s) => ({ idx: s.idx, p: s.unreadable ? undefined : s.p }));
  const last = view.queue.length ? view.queue[view.queue.length - 1]!.idx : view.cfg.head - 1n;
  // bounded like the CLI's scan (audit r11, reviewer client L: a lying RPC's huge queue would freeze the tab)
  if (view.cfg.lastNonce - view.cfg.head >= DUP_SCAN_MAX) return `the queue reads as ${view.cfg.lastNonce - view.cfg.head + 1n} proposals, too many to check for this same one: check the RPC, or propose it with the CLI's --again`; // the way out (audit r12, reviewer site L)
  for (let i = last + 1n; i <= view.cfg.lastNonce; i++) rows.push({ idx: i, p: undefined });
  for (let k = 0; k < rows.length; k += 16) {
    const why = await Promise.all(rows.slice(k, k + 16).map(async (r): Promise<string | null> => {
      let p = r.p;
      if (p === undefined) { try { p = await readProposal(r.idx); } catch { return `proposal #${r.idx} could not be read, so this page cannot tell whether it is this same proposal: try again`; } }
      if (!p || !p.proposer.equals(device) || p.kind !== body.kind || p.validUntil <= t) return null;
      if (p.status === STATUS_ACTIVE && eqBytes(p.payloadHash, want)) return `proposal #${r.idx} from this device is this same proposal, already open (an earlier send that landed). If you meant to make it twice, clear #${r.idx} first or change it`;
      if (p.status === STATUS_UPLOADING && p.bufLen === body.payload.length) {
        let got: Uint8Array;
        try { got = await readPayload(p.buffer); } catch { return `proposal #${r.idx}'s upload could not be read, so this page cannot tell whether it is this same proposal: try again`; }
        if (eqBytes(got.subarray(0, p.bufWritten), body.payload.subarray(0, p.bufWritten))) return `proposal #${r.idx} from this device is this same proposal, its upload unfinished (an earlier send). Clear #${r.idx} first`;
      }
      return null;
    }));
    const hit = why.find((w) => w);
    if (hit) return hit;
  }
  return null;
}

/** The payload a set of Propose5 / Append5 transactions carries, put back together from their instruction bytes
 *  (what the program writes into the buffer; tests compare it with the card's reading). */
export function payloadOf5(txs: TransactionInstruction[][]): Uint8Array {
  const [first, ...rest] = txs.map((t) => new Uint8Array(t[0]!.data)), len = new DataView(first!.buffer, first!.byteOffset).getUint32(18, true);
  const out = new Uint8Array(len); out.set(first!.subarray(23), 0);
  for (const d of rest) out.set(d.subarray(6), new DataView(d.buffer, d.byteOffset).getUint32(2, true));
  return out;
}

/** A transfer the SDK's paymentPlan would make for a public payment of `mint` (null: SOL), for the send dialog. */
export const payIxs5 = (vault: PublicKey, to: PublicKey, amount: bigint, mint: MintInfo | null) =>
  mint ? paymentPlan(vault, [{ to, amount }], mint).ixs : [SystemProgram.transfer({ fromPubkey: vault, toPubkey: to, lamports: amount })];

/** "2 of 3 members (at least 1 of them a person)": who must approve a proposal on this vault. */
export const need5 = (cfg: Config5View) => `${cfg.policy.threshold} of ${cfg.seats.length} members (at least ${cfg.policy.humanFloor} of them ${cfg.policy.humanFloor === 1 ? "a person" : "people"})`;

/** Exact universal hatch shape; the live authority is checked by approval and execution. */
export function isExternalHatch(ix: TransactionInstruction, vault: PublicKey): boolean {
  const k = ix.keys;
  return ix.programId.equals(LOADER_UPGRADEABLE) && ix.data.length === 4 && ix.data[0] === 7 && ix.data.subarray(1).every(b => b === 0)
    && k.length === 3 && k[0]!.isWritable && !k[0]!.isSigner && !k[0]!.pubkey.equals(programDataPda(PROGRAM_ID))
    && k[1]!.pubkey.equals(vault) && k[1]!.isSigner && k[2]!.isSigner && !k[2]!.pubkey.equals(vault);
}
