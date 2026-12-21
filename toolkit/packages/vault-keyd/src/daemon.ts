// The desktop key store for one shared seat (ONE-PUSH-DESIGN-v4.md 2.7, property K1). One process owns the seat's
// WOTS chain; the desktop UI and the member's agent ask it for signatures over two local sockets. Under one exclusive
// lock it journals "index i reserved for sha256(message)" and fsyncs before any signature exists, so no interleaving
// of the two clients, no crash and no retry releases two signatures for one index with different messages.
//   node --disable-sigusr1 src/daemon.ts --dir <state dir> --config <config address> --seat <n> --rpc <url>
import { appendFileSync, chmodSync, closeSync, existsSync, lstatSync, mkdirSync, readFileSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { createHash, randomBytes } from "node:crypto";
import { execFile, execFileSync } from "node:child_process";
import { join } from "node:path";
import { parseArgs } from "node:util";
import * as sdk from "../../vault-sdk/src/index.ts";
import * as wots from "../../../apps/web/lib/pq-wots16.ts";
import { chainFileId, chainLinks, exlock, masterKey, openChain, readState, writeAtomic, writeState, type Origin } from "./store.ts";

export type DaemonOptions = {
  dir: string; config: string; seat: number;
  /** The 32-byte key of chain.enc (production: keychainKey). */
  keySource(): Promise<Uint8Array>;
  /** The seat's current on-chain link, or null when the seat is empty (production: rpcChainView). */
  chainView(): Promise<Uint8Array | null>;
  /** The highest one-time-key index this chain ever signed with, kept outside state.json (production: keychainHighWater,
   *  a Keychain item beside the chain key). read: null = never written; write: synchronous, before any signature. */
  highWater: { read(): Promise<number | null>; write(i: number): void };
  /** A desktop tap for a risky agent request; true = allowed (production: osascriptConfirm). */
  confirm(summary: string): Promise<boolean>;
  /** A queue proposal as on chain, finalized (production: rpcProposalView). Without it every agent signature asks. */
  proposalView?(idx: bigint): Promise<sdk.Proposal5View | null>;
  /** A proposal's payload bytes from its buffer, finalized (production: rpcPayloadView), for the desktop dialog. */
  payloadView?(buffer: sdk.PublicKey): Promise<Uint8Array | null>;
  /** owner 12-12 key reserve: an account's lamports (production: rpcBalanceView), to tell a move of everything to a new
   *  vault. Without it (or without proposalView and payloadView) only the seat's own renewal passes the reserve. */
  balanceView?(k: sdk.PublicKey): Promise<bigint | null>;
  /** Live rent exemption lookup (production: rpcRent), used by the key reserve's fullMoveTo check for 165-byte token accounts. */
  rentView?(bytes: number): Promise<number | bigint | null>;
  /** V7 trading pockets: the pocket program's id (a setting, never built in) and an account reader. With it, the
   *  dialog reads the pocket's owner steps in words (never blind), with ⚠ on what widens the hot trading key; without
   *  it they count as steps this store cannot read. Never used for an unattended approval: those are payments only. */
  tradePocket?: { program: sdk.PublicKey; accounts: sdk.AccountReader; venues?: Map<string, string>; quote?: string;
    /** r28 M-3: the feed table (--feeds), so a SET_FEED step reads as a symbol and a feed for another mint is flagged. */ feeds?: sdk.FeedRow[];
    /** r28 L-3: the RPC the comparisons are read from (only its host is shown) and its slot, when known. */ rpc?: string; slot?: () => Promise<number> };
  /** V7 r2 (reviewer C): the pool program's id (a setting, never built in) and an account reader. With it, a proposal's pool
   *  pause, resume and fee wallet steps (ops 57, 58, 66) read in the approval card's words, checked against the pool's
   *  Config (sdk.readPoolGovStep); without it, or when a check fails, they are ✗ and nobody approves them here. The
   *  agent never approves a pool governance step: the desktop is asked. */
  pool?: { program: sdk.PublicKey; accounts: sdk.AccountReader; rent?: (bytes: number) => Promise<number | bigint> };
  /** V7 r4b (reviewer H-F3): reads a handover step's receiving vault settings (production: rpcReader). Without it such a
   *  step reads ✗ (who would govern cannot be shown) and this store does not approve it. */
  accounts?: sdk.AccountReader;
  /** Tests only (the crash tests' child): where to die mid-sign. Production never sets it (audit r15, reviewer SDK L: the
   *  hooks were read from the environment). */
  testCrashAt?: "after-debit" | "after-journal";
};

/** What the member lets the agent approve unattended, per asset (a mint, or NATIVE_MINT for SOL), in base units:
 *  `perProposal` caps each proposal's declared outflow, `perDay` the sum over the last `periodSecs` (default 24 h; an
 *  agent seat's invite sets its scope's period, audit r1). Set from the UI only. */
export type AgentBudget = Record<string, { perProposal: string; perDay: string; periodSecs?: string }>;
type Spend = { idx: string; ph?: string; asset: string; amount: string; at: number }; // ph: the payload hash (audit r4)
const DAY_MS = 86_400_000;
/** X-1 (audit round 1): the budget caps value, and this caps the number of one-time keys the agent may spend with no
 *  desktop tap in any 24 h, whatever the amounts. The next one asks at the desktop. */
export const UNATTENDED_MAX_PER_DAY = 20;

const PENDING_RULE = "treated as published: landed if still live, else retire it (Retire5); only this message is ever signed at this index";
const POLL_MS = 15_000;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const sha256hex = (m: Uint8Array) => createHash("sha256").update(m).digest("hex");
/** The account's declaration and the payload's are the same set of (asset, amount), both ways (audit r3, reviewer SDK H1). */
const sameDecl = (acct: { asset: sdk.PublicKey; amount: bigint }[], signed: Map<string, bigint>) =>
  acct.length === signed.size && new Set(acct.map((d) => d.asset.toBase58())).size === acct.length && acct.every((d) => signed.get(d.asset.toBase58()) === d.amount);

const assetName = (k: sdk.PublicKey) => (k.equals(sdk.NATIVE_MINT) ? "SOL (lamports)" : k.toBase58());
const json = (x: unknown) => JSON.stringify(x, (_, v) => (typeof v === "bigint" ? v.toString() : v instanceof Uint8Array ? hex(v) : v));
/** Known fields of ConfigChange (C-01 exhaustiveness guard: unknown fields are refused instead of silently dropped). */
const KNOWN_CONFIG_KEYS = new Set(["guard", "rules", "veto", "members", "roles", "proposers", "allowlist", "extras"]);

/** Format a decoded ConfigChange for the desktop dialog (C-01, DESIGN §10): guard comes first with secs===0 as
 *  "OFF (0s)" and flags & 1 as "Token-2022 extensions exempt"; refuses any unknown field on `c`. */
export function formatConfigWords(c: sdk.ConfigChange): string {
  for (const k of Object.keys(c)) {
    if (!KNOWN_CONFIG_KEYS.has(k)) throw new Error(`unknown settings change field: ${k}`);
  }
  const { guard, rules, veto, members, roles, proposers, allowlist, extras } = c;
  const guardView = guard
    ? {
        secs: guard.secs === 0 ? "OFF (0s)" : `${guard.secs}s`,
        ...(guard.flags & sdk.AUTH_T22_EXEMPT ? { flags: "Token-2022 extensions exempt" } : { flags: guard.flags }),
      }
    : undefined;
  const ordered = {
    ...(guardView && { guard: guardView }),
    ...(rules && { rules }),
    ...(veto && { veto }),
    ...(members && { members: { remove: members.remove, add: members.add } }),
    ...(roles && { roles }),
    ...(proposers && { proposers }),
    ...(allowlist && { allowlist }),
    ...(extras && { extras }),
  };
  return `settings change ${json(ordered)}`;
}

/** A settings change in words for the dialog: its decoded fields, as the program will apply them. */
// Throws: never asked unread (audit r2). Guard first (C-01), then rules, veto, members (removals first), roles, rest.
const configWords = (change: Uint8Array) => formatConfigWords(sdk.decodeConfigChange(change));
/** An execute payload in words (every payment it makes: System Transfer; TransferChecked), and how many of its steps
 * this store could not read. A step is read by the SDK's one strict reader (sdk.readPayStep; audit round 1, C1-01c:
 * the same one the CLI describes steps with); a step whose bytes are filled at execution, or an upgrade, is not read
 * either. */
function execWords(x: sdk.ExecView, vault: sdk.PublicKey, tp?: TpOpts & { source?: string }, pool: sdk.PoolGovRead = { program: null }, receivers: sdk.ReceiverReads = new Map()): { words: string; unread: number; out: Map<string, bigint>; flags: number; blocked: number; gov: number; govBlocked: number; handover: number } {
  const pays: string[] = [], out = new Map<string, bigint>();
  let flags = 0, blocked = 0, gov = 0, govBlocked = 0, handover = 0, hasPay = false;
  // What the read steps move, per asset (audit r4, reviewer client L): rent of a made token account counts as SOL.
  const add = (asset: sdk.PublicKey, n: bigint) => out.set(asset.toBase58(), (out.get(asset.toBase58()) ?? 0n) + n);
  let unread = 0;
  const matchedUpgrades = new Set<string>();
  const committedHash = (buf: sdk.PublicKey) => (x.upgradeTable ?? []).find((e) => x.keys[e.key]?.pubkey.equals(buf))?.hash;
  const filled = new Set(x.fills.map((f) => f.ix));
  x.ixs.forEach((ix, i) => {
    const d = new Uint8Array(ix.data);
    const loaderTag = !filled.has(i) && ix.programId.equals(sdk.LOADER_UPGRADEABLE) && d.length === 4 ? new DataView(d.buffer, d.byteOffset, d.byteLength).getUint32(0, true) : null;
    if (loaderTag === sdk.LOADER_IX.UPGRADE && ix.keys.length === 7 && ix.keys[6]!.pubkey.equals(vault)) {
      const hash = committedHash(ix.keys[2]!.pubkey);
      if (hash) {
        matchedUpgrades.add(ix.keys[2]!.pubkey.toBase58());
        pays.push(`Upgrade program ${ix.keys[1]!.pubkey.toBase58()} from buffer ${ix.keys[2]!.pubkey.toBase58()} (spill ${ix.keys[3]!.pubkey.toBase58()}, committed hash ${Buffer.from(hash).toString("hex")}; verify build hash independently)`);
        gov++;
        return;
      }
    }
    const s = filled.has(i) ? null : sdk.readPayStep(ix, vault);
    const t = !s && !filled.has(i) && tp ? sdk.readTradePocketStep(ix, tp.program, vault, tp) : null;
    if (t) {
      pays.push(`${t.blocked?.length ? "✗ " : ""}${t.words}${t.warnings.map((w) => ` ⚠ ${w}`).join("")}${(t.blocked ?? []).map((w) => ` ✗ ${w}`).join("")}`);
      flags += t.warnings.length;
      if (t.blocked?.length) blocked++;
      return;
    }
    // V7 r2 (reviewer C): a pool pause / resume / fee wallet step, in the site card's words (sdk.readPoolGovStep)
    const g = !s && !filled.has(i) ? sdk.readPoolGovStep(ix, vault, pool) : null;
    if (g) {
      const plain = (w: string) => w.replace(/\s*\(Custom \d+\)/g, "").replace(/;\s*Custom \d+\)/g, ")");
      pays.push(`${g.blocked.length ? "✗ " : ""}${g.words}${g.blocked.map((w) => ` ✗ ${plain(w)}`).join("")}${g.warnings.map((w) => ` ⚠ ${plain(w)}`).join("")}`);
      gov++;
      if (g.blocked.length) govBlocked++;
      return;
    }
    // V7 r4 simple (DESIGN-HANDOVER-SIMPLE.md): a handover step (SetGovernance 37, a key move by loader tag 4, the
    // pool's op 67), each its own proposal, in the site card's words (sdk.govStepWords / keyMoveWords /
    // poolHandoverWords); a governance step, so never approved by the agent, and refused (✗) outside its one shape
    const h = !s && !filled.has(i) ? sdk.govStepWords(ix, vault) ?? sdk.keyMoveWords(ix, vault) ?? sdk.poolHandoverWords(ix, vault, pool.program) : null;
    if (h) {
      // V7 r4 (reviewer C-L1): a clean handover step carries the site card's ⚠ line (it cannot be undone) and an up-front
      // warning in the dialog (dialogText `handover`), as the site's card asks for its ⚠ to be ticked.
      // V7 r4b (reviewer H-F3): with the receiving vault's approvals and lock, read now (sdk.receiverLine), or ✗
      const rl = h.startsWith("✗") ? null : sdk.receiverLine(ix, vault, pool.program, receivers);
      pays.push(h.startsWith("✗") ? h : rl && !rl.ok ? `✗ ${h} ${rl.words}` : `${h} ${rl!.words}`);
      gov++;
      if (h.startsWith("✗") || !rl?.ok) govBlocked++;
      else handover++;
      return;
    }
    if (!s) unread++;
    else if (s.kind === "sol") { hasPay = true; pays.push(`${s.amount} lamports to ${s.to.toBase58()}`); add(sdk.NATIVE_MINT, s.amount); }
    else if (s.kind === "token") { hasPay = true; pays.push(`${s.amount} base units of ${s.mint.toBase58()} to token account ${s.to.toBase58()}`); add(s.mint, s.amount); }
    else { hasPay = true; pays.push(`a token account for ${s.owner.toBase58()} (rent only)`); add(sdk.NATIVE_MINT, s.rent); }
  });
  for (const e of x.upgradeTable) {
    const k = x.keys[e.key]?.pubkey.toBase58();
    if (!k || !matchedUpgrades.has(k)) unread++;
  }
  return { words: `${pays.length ? `${hasPay ? "pays " : ""}${pays.join("; ")}` : "makes no payment"}${unread ? `; plus ${unread} step(s) this store cannot read` : ""}${tp?.source ? ` (${tp.source})` : ""}`, unread, out, flags, blocked, gov, govBlocked, handover };
}
type TpOpts = sdk.TpReadOpts & { program: sdk.PublicKey };
/** The trading pockets an execute payload touches, read now, and their accounts' mints: what the step reader compares a
 *  change against. A pocket that cannot be read is said so in the words (the reader then flags every change). */
async function tpOpts(o: NonNullable<DaemonOptions["tradePocket"]>, ixs: sdk.TransactionInstruction[]): Promise<TpOpts & { source?: string }> {
  const read = async (k: sdk.PublicKey) => { const a = await o.accounts.getAccountInfo(k); return a ? { owner: a.owner, data: new Uint8Array(a.data) } : null; };
  const c = await sdk.tpReadContext(ixs, o.program, read, o.feeds);
  const slot = o.slot ? await o.slot().catch(() => null) : null;
  return { program: o.program, venues: o.venues, quote: o.quote ?? c.quote, current: c.current, mintOf: c.mintOf, ...(c.feeds ? { feeds: c.feeds } : {}),
    ...(ixs.some((ix) => ix.programId.equals(o.program)) ? { source: sdk.tpSourceWords(o.rpc, slot, "finalized") } : {}) };
}

/** The desktop dialog's text: the warnings and the outflow cap first, then the steps, cut at DIALOG_STEPS characters
 *  with that said up front (audit r19, reviewer L: an unbounded step list came first, the warnings last). */
export const DIALOG_STEPS = 900;
/** The longest validity a settings opening may ask for: the longest time lock (14 days) plus a day. */
export const OPEN_MAX_SECS = 15 * 86_400;
export function dialogText(head: string, cap: string, steps: string, unread: number, label = "Steps", flags = 0, handover = 0): string {
  const cut = steps.length > DIALOG_STEPS;
  const warn = [handover ? `⚠ ${handover} governance handover step(s): this vault cannot undo them, only the receiving vault can hand back. Check the receiving vault's members, threshold and time lock on the vault page before you allow this.` : "",
    unread ? `⚠ ${unread} step(s) this store cannot read.` : "", flags ? `⚠ ${flags} warning(s) on trading pocket steps (marked ⚠ below): what widens the hot trading key or pays elsewhere than the vault.` : "", cut ? `⚠ The ${label === "Steps" ? "list of steps" : "change"} is cut here: read it in full on the vault page before you allow this.` : ""].filter(Boolean).join(" ");
  return `${head}.${warn ? ` ${warn}` : ""}${cap ? ` ${cap[0]!.toUpperCase()}${cap.slice(1)}.` : ""} ${label}: ${cut ? `${steps.slice(0, DIALOG_STEPS)}…` : steps}.`;
}

/** A swap intent in words: what it sells, the least it must buy, and where it may route (audit r2, reviewer SDK M5). */
function intentWords(it: sdk.IntentView, vault: sdk.PublicKey): { words: string; unread: number } {
  const side = (native: boolean, priv: boolean, mint: sdk.PublicKey) => `${assetName(mint)}${native ? " (native SOL)" : ""}${priv ? " (private)" : ""}`;
  const pre = it.pre ? execWords(sdk.decodeExecPayload5(it.pre), vault) : null;
  const words = `SWAP ${it.amountIn} base units of ${side(!!(it.flags & sdk.IN_NATIVE), !!(it.flags & sdk.IN_PRIVATE), it.inMint)} for at least ${it.minOut} base units of ${side(!!(it.flags & sdk.OUT_NATIVE), !!(it.flags & sdk.OUT_PRIVATE), it.outMint)}, routed only through ${it.routers.map((r) => r.toBase58()).join(", ") || "no router"}${pre ? `; first a private step that ${pre.words}` : ""}${it.template ? "; the output goes to a private note" : `; output to ${sdk.swapOutputWords(vault, it)}`}`;
  // Audit r3 (reviewer SDK M2): where a private output goes is not shown here (the template's note), so it counts as unread:
  // the agent never approves it, the desktop is told to read it on the vault page.
  return { words, unread: (pre?.unread ?? 0) + (it.template ? 1 : 0) };
}

export async function startDaemon(o: DaemonOptions) {
  const { dir, config, seat } = o;
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  const lifeLock = exlock(join(dir, "daemon.lock")); // held until this process exits: a second daemon on the dir refuses
  let servers: Server[] = [], timer: NodeJS.Timeout | undefined;
  try {
    // Audit r3 (reviewer client H): chain.enc (and the journal) must be files of this directory, never symbolic links: a link
    // keeps the target's dev/ino and nlink, so a second directory could run a second store on the same chain with its
    // own lock, and sign two messages at one index.
    for (const f of ["chain.enc", "state.json"]) if (existsSync(join(dir, f)) && !lstatSync(join(dir, f)).isFile()) throw new Error(`${dir}/${f} is not a plain file (a symbolic link?): a second store could share this chain. Refused`);
    const { seed, n } = openChain(dir, await o.keySource(), config, seat);
    const links = chainLinks(seed, n);
    readState(dir); // no journal = no store (restore writes it); never default to index 0
    const configBytes = new sdk.PublicKey(config).toBytes(), program = sdk.PROGRAM_ID.toBytes(), vaultKey = sdk.vaultPda(new sdk.PublicKey(config));
    // A copied or restored directory (cp -r, Time Machine, Migration Assistant) has a journal that may be behind a
    // signature already published: refuse it (audit r1). A journal from before this check adopts the file it sits by.
    const st0 = readState(dir), fid = chainFileId(dir);
    // Audit r2 (reviewer SDK M4): a hard link keeps dev/ino, so a second name for chain.enc is refused too; and a journal
    // without the file record is adopted only while no index was ever used (index 0, nothing pending), since a copy
    // with the record deleted would otherwise be adopted as the original.
    if (statSync(join(dir, "chain.enc")).nlink !== 1) throw new Error(`${dir}/chain.enc has another name (a hard link): a second store could share its journal's past. Remove the other link`);
    if (!st0.file) {
      if (st0.index !== 0 || st0.pending) throw new Error(`${dir} has a journal with no record of its chain file and indexes already used: it may be a copy. Never resume it: make a fresh chain (restore) in a new directory`);
      writeState(dir, { ...st0, file: fid });
    } else if (st0.file.dev !== fid.dev || st0.file.ino !== fid.ino) throw new Error(`${dir} is a copy or a restore of a key store (chain.enc is not the file its journal was made with): its journal may be behind what was published. Never resume it: make a fresh chain (restore) in a new directory`);
    // owner 11-22 item 1 (B): a high-water mark of the last index used, outside state.json. A journal put back from a
    // backup, or edited, is behind it and never signs again. A store made before this adopts its journal's own mark.
    let hw = await o.highWater.read();
    if (hw === null) { hw = st0.pending ? st0.pending.index : st0.index - 1; o.highWater.write(hw); }
    const setHw = (i: number) => { if (i > hw!) { o.highWater.write(i); hw = i; } };
    const rolledBack = (i: number) => new Error(`state.json's index ${i} is below the key store's high-water mark ${hw} (kept in the Keychain): this journal was put back from a copy or edited, and a key at or below the mark may already be published. Never resume it: make a fresh chain (restore) in a new directory`);
    const pausedFile = join(dir, "agent-paused"), fullFile = join(dir, "agent-full-seat"), fullSetFile = join(dir, "agent-full-seat-settings"), budgetFile = join(dir, "agent-budget.json"), spendFile = join(dir, "agent-spend.json");
    // Pause, budget and spend are read from their files once, at start, and held here: a process that edits the files
    // while the store runs changes nothing (audit r1). The files only carry them across a restart, and a restart needs
    // the chain key, which the Keychain gives only on the member's Allow (restore.ts).
    let paused = existsSync(pausedFile);
    // owner 2026-12-20 ("if an agent has a full seat, they have a full seat. That should be whoever sets up the vault's
    // preference"): a FULL seat, set from the desktop UI only and never by default, lets the agent approve what a person
    // at this seat can (an upgrade, a key move, a governance or trading pocket step it can read) with no desktop tap.
    // Every refusal that is not about who approves still holds: unreadable or ✗ steps, the last key, the key reserve, a
    // second copy, and the X-1 count of keys spent unasked in 24 h. Settings changes (members, threshold, time lock) are a
    // second choice on top (owner 2026-12-21: "That should be a choice. if you want your full seat agent to be able to change
    // settings you can click it on"); BURN never goes unasked (it only spends keys).
    // reviewer2-21 M1: a file found at start (planted, or a copy put back after the owner turned it off) is asked about
    // again at the desktop before it counts; a decline removes it.
    // reviewer2-21 N1/N2: settings are asked as their own question, and whatever is dropped is written to requests.log.
    const startLog = (e: object) => appendFileSync(join(dir, "requests.log"), JSON.stringify({ at: new Date().toISOString(), origin: "start", ...e }) + "\n", { mode: 0o600 });
    let fullSeat = existsSync(fullFile), fullSettings = fullSeat && existsSync(fullSetFile);
    if (fullSeat && !(await o.confirm(`The key store starts with seat ${seat}'s agent on a FULL seat (it approves what it can read with no tap here): keep it?`))) {
      fullSeat = false; fullSettings = false; rmSync(fullFile, { force: true }); rmSync(fullSetFile, { force: true });
      startLog({ op: "full-seat", ok: false, why: "not kept at start: the agent's full seat is off" });
    }
    if (fullSettings && !(await o.confirm(`The key store starts with seat ${seat}'s agent ALSO allowed to change settings (add or remove members, change the threshold or time lock) with no tap here: keep that?`))) {
      fullSettings = false; rmSync(fullSetFile, { force: true });
      startLog({ op: "full-seat-settings", ok: false, why: "not kept at start: settings changes ask again" });
    }
    if (!fullSeat) rmSync(fullSetFile, { force: true });
    let budgetNow: AgentBudget = existsSync(budgetFile) ? JSON.parse(readFileSync(budgetFile, "utf8")) : {};
    let spendNow: Spend[] = existsSync(spendFile) ? JSON.parse(readFileSync(spendFile, "utf8")) : [];
    // X-1: when each unattended signature spent a new key (ms), kept like the spend rows.
    const signsFile = join(dir, "agent-signs.json");
    let signsNow: number[] = existsSync(signsFile) ? JSON.parse(readFileSync(signsFile, "utf8")) : [];
    const recentSigns = () => signsNow.filter((at) => Date.now() - at < DAY_MS);
    // X-1: the one use the seat's last key is kept for: a settings change that removes THIS seat and seats it anew (the
    // change restore.ts gives), opened by this seat or approved by it. Read from the bytes the message's hash signs.
    const ownRenewal = async (m: Uint8Array, change: Uint8Array | null): Promise<boolean> => {
      let raw: Uint8Array | null = null;
      if (m[25] === sdk.ACTION_OPEN_CONFIG) raw = change;
      else if (m[25] === sdk.ACTION_APPROVE && m[167] === sdk.KIND_CONFIG && o.proposalView && o.payloadView) {
        const p = await o.proposalView(sdk.dv(m).getBigUint64(159, true)).catch(() => null);
        raw = p ? await o.payloadView(p.buffer).catch(() => null) : null;
      }
      if (!raw || sha256hex(raw) !== hex(m.subarray(168, 200))) return false;
      try { const mem = sdk.decodeConfigChange(raw).members; return !!mem && ((mem.remove >> seat) & 1) === 1 && mem.add.some((a) => a.seat === seat); } catch { return false; }
    };
    // owner 12-12 key reserve: below sdk.KEY_RESERVE keys left, an approval or a settings opening is signed only when it is
    // this seat's own renewal or a move of everything to a new vault (sdk.fullMoveTo, read from chain; a read that
    // fails counts as no move).
    const reserveExit = async (m: Uint8Array, change: Uint8Array | null): Promise<boolean> => {
      if (await ownRenewal(m, change)) return true;
      if (m[25] !== sdk.ACTION_APPROVE || m[167] !== sdk.KIND_EXEC || !o.proposalView || !o.payloadView || !o.balanceView) return false;
      const p = await o.proposalView(sdk.dv(m).getBigUint64(159, true)).catch(() => null);
      const raw = p ? await o.payloadView(p.buffer).catch(() => null) : null;
      if (!raw || sha256hex(raw) !== hex(m.subarray(168, 200))) return false;
      let ixs: sdk.TransactionInstruction[];
      try { const ev = sdk.decodeExecPayload5(raw); if (ev.fills.length) return false; ixs = ev.ixs; } catch { return false; }
      const keys = [vaultKey, ...ixs.flatMap((ix) => ix.keys.map((k) => k.pubkey))], seen = new Map<string, bigint | null>();
      for (const k of keys) if (!seen.has(k.toBase58())) seen.set(k.toBase58(), await o.balanceView(k).catch(() => null));
      // Live rent of a 165-byte token account. A Token-2022 account (170+ bytes) costs more, so a move making one is read as
      // leaving SOL behind: refused, never wrongly passed. Workaround: create the destination's token account first (V3-LIST).
      const needsAtaRent = ixs.some((ix) => ix.programId.equals(sdk.ASSOCIATED_TOKEN_PROGRAM));
      let ataRent = 0n;
      if (needsAtaRent) {
        const rentFn = o.rentView ?? o.pool?.rent;
        const rawRent = rentFn ? await rentFn(165).catch(() => null) : null;
        if (rawRent === null || rawRent === undefined) return false;
        ataRent = typeof rawRent === "bigint" ? rawRent : BigInt(rawRent);
        if (ataRent <= 0n) return false;
      }
      return sdk.fullMoveTo(vaultKey, ixs, (k) => seen.get(k.toBase58()) ?? null, ataRent) !== null;
    };
    const budget = () => budgetNow, spent = () => spendNow;
    const windowMs = (asset: string) => { const p = budgetNow[asset]?.periodSecs; return p ? Number(p) * 1000 : DAY_MS; };
    // A simple payment, read from chain: the message approves queue proposal idx; that proposal is active, its payload
    // hash is the message's (a finalized proposal never changes, invariant 3), its class is PAYMENT, and each declared
    // outflow (the most the program lets execute move, error 71) is within the member's per-proposal budget. Returns
    // the declaration, or null = not provably simple, so the desktop asks.
    const simplePayment = async (m: Uint8Array): Promise<{ decl: { asset: string; amount: bigint }[]; words: string } | null> => {
      const idx = sdk.dv(m).getBigUint64(159, true);
      if (!o.proposalView || m[25] !== sdk.ACTION_APPROVE || m[167] !== sdk.KIND_EXEC || (idx & sdk.LANE_BIT) !== 0n) return null;
      const p = await o.proposalView(idx).catch(() => null), b = budget();
      if (!p || !p.config.equals(new sdk.PublicKey(config)) || p.idx !== idx || p.status !== sdk.STATUS_ACTIVE || p.kind !== sdk.KIND_EXEC
        || p.klass !== sdk.CLASS_PAYMENT || !eq(p.payloadHash, m.subarray(168, 200)) || p.declaration.length === 0) return null;
      // Audit r2 (reviewer client H1): the class and declaration above come from the RPC's account read, and neither is in
      // the signed message. The payload is: its sha256 is message bytes 168..200. Cap on the declaration decoded from
      // those bytes (what the program enforces, execute5.rs check_declaration), and only when the account agrees with
      // it entry for entry; anything else asks the member.
      const raw = o.payloadView ? await o.payloadView(p.buffer).catch(() => null) : null;
      if (!raw || sha256hex(raw) !== hex(m.subarray(168, 200))) return null;
      let x: sdk.ExecView;
      try { x = sdk.decodeExecPayload5(raw); } catch { return null; }
      // Audit r3 (reviewer SDK H1): the cap is checked on the signed declaration itself, every entry of it (the RPC's copy
      // was compared one way only: a list naming SOL twice matched a signed {SOL, B} of the same size, and B was never
      // checked; a copy that differs is refused when the member is asked, see describe). And the class is the payload's
      // own: every step a payment this store reads, not the RPC's word for it.
      // the RPC's copy agrees with the payload's both ways, as describe checks (audit r5, reviewer client L)
      if (!sameDecl(p.declaration, x.declaration)) return null;
      const decl = [...x.declaration].map(([asset, amount]) => ({ asset, amount }));
      const w = execWords(x, vaultKey);
      if (decl.length === 0 || w.unread !== 0) return null;
      // Audit r4 (reviewer client L): what the steps pay, asset by asset, is within the declaration, so the debit is never
      // less than what the payload says it pays (the program would refuse it anyway, error 71, after the vote is cast).
      if ([...w.out].some(([a, n]) => n > (x.declaration.get(a) ?? 0n))) return null;
      return decl.every((d) => b[d.asset] && d.amount <= BigInt(b[d.asset]!.perProposal)) ? { decl, words: w.words } : null;
    };
    let onChain: number | null = null; // index of the on-chain link in this chain; -1 not on it; null not known yet

    let tail: Promise<unknown> = Promise.resolve();
    // In-process mutex, then the seat lock across processes, for the whole read-check-journal-sign sequence.
    const locked = <T>(f: () => T): Promise<T> => {
      const r = tail.then(() => { const fd = exlock(join(dir, "seat.lock")); try { return f(); } finally { closeSync(fd); } });
      tail = r.catch(() => {});
      return r;
    };
    const log = (e: object) => appendFileSync(join(dir, "requests.log"), JSON.stringify({ at: new Date().toISOString(), ...e }) + "\n", { mode: 0o600 });

    // Resolution: when the on-chain link moves past the journal's index, the pending record clears and i advances.
    // strict (before a signature, owner 11-22 item 1 C): a failed read refuses instead of signing on an older one.
    const poll = async (strict = false) => {
      let link: Uint8Array | null;
      try { link = await o.chainView(); } catch (e) {
        log({ op: "poll", error: String((e as Error).message ?? e) });
        if (strict) throw new Error(`the seat's link could not be read from chain (${String((e as Error).message ?? e)}): nothing is signed without it`);
        return;
      }
      await locked(() => {
        const j = link ? links.findIndex((l) => eq(l, link!)) : -1, s = readState(dir);
        onChain = j;
        if (j > s.index) {
          if (!s.pending || j > s.pending.index + 1) log({ op: "poll", warning: `the seat link moved from ${s.index} to ${j}, past keys this store never released: is there another copy of this chain?` });
          writeState(dir, { ...s, index: j, pending: null });
        }
      });
    };

    // The words of the desktop dialog, read from chain: what the proposal pays and to whom, its declared outflow, or the
    // settings change itself. Refuses what is not on chain to read (audit r1: a tap over a payload hash alone was blind,
    // and let an agent pre-sign an approval for a proposal it would make later).
    const describe = async (m: Uint8Array, change: Uint8Array | null, origin: Origin): Promise<string> => {
      const v = sdk.dv(m), idx = v.getBigUint64(159, true), hash = m.subarray(168, 200);
      const until = new Date(Number(v.getBigInt64(200, true)) * 1000).toISOString(), head = `Seat ${seat} of vault ${config}`;
      if (m[25] === sdk.ACTION_OPEN_CONFIG) {
        if (!change || sha256hex(change) !== hex(hash)) throw new Error("a settings opening needs its change: the bytes whose sha256 the message signs");
        // Audit r19 (reviewer program L): an opening the program refuses still spends the key, and that signature holds the
        // seat until its validity runs out; the site asks for the time lock plus a day, so more than the longest lock
        // (14 days) plus a day is refused here.
        if (Number(v.getBigInt64(200, true)) > Date.now() / 1000 + OPEN_MAX_SECS) throw new Error(`a settings opening valid for more than ${OPEN_MAX_SECS / 86_400} days holds this seat that long if the program refuses it: open it from the vault page`);
        return dialogText(`${head}: OPEN A SETTINGS CHANGE (valid until ${until})`, "", configWords(change), 0, "Change"); // audit r20 (reviewers L)
      }
      if (m[25] === sdk.ACTION_APPROVE || m[25] === sdk.ACTION_VETO) {
        const verb = m[25] === sdk.ACTION_APPROVE ? "APPROVE" : "VETO";
        const p = o.proposalView ? await o.proposalView(idx).catch(() => null) : null;
        if (!p || !p.config.equals(new sdk.PublicKey(config)) || p.idx !== idx || p.status !== sdk.STATUS_ACTIVE || !eq(p.payloadHash, hash))
          throw new Error(`proposal #${idx} is not on chain (finalized) and active with the payload this message signs: nothing to ${verb.toLowerCase()}`);
        const raw = o.payloadView ? await o.payloadView(p.buffer).catch(() => null) : null;
        // Audit r2 (reviewer M2, reviewer SDK M5): an approval is asked only over a payload read from chain, matching the hash,
        // decoded. A veto may still be cast unread: stopping a proposal you cannot read is safe.
        // Audit r3 (reviewer SDK M1): the kind the member is told is the one the message signs, and an execute's outflow
        // cap is the payload's declaration (what the program enforces), never the RPC's copy alone.
        if (p.kind !== m[167]) throw new Error(`proposal #${idx}: the chain read says kind ${p.kind}, the message signs kind ${m[167]}: refused`);
        let body: { words: string; unread: number; flags?: number; blocked?: number; gov?: number; govBlocked?: number; handover?: number } | null = null, signedDecl: Map<string, bigint> | null = null, lone: boolean | null = null;
        if (raw && sha256hex(raw) === hex(p.payloadHash)) {
          let x: sdk.ExecView | null = null;
          try { if (p.kind === sdk.KIND_EXEC) x = sdk.decodeExecPayload5(raw); } catch { x = null; }
          const tp = x && o.tradePocket ? await tpOpts(o.tradePocket, x.ixs) : undefined;
          const pool = x && o.pool ? await sdk.poolGovReadContext(x.ixs, o.pool.program, (k) => o.pool!.accounts.getAccountInfo(k), o.pool.rent) : undefined;
          const receivers = x ? await sdk.readReceivers(x.ixs, vaultKey, o.pool?.program ?? null, o.accounts ?? { getAccountInfo: async () => { throw new Error("no reader"); } }) : new Map();
          try { body = p.kind === sdk.KIND_EXEC ? execWords((() => { if (!x) throw new Error("undecodable"); signedDecl = x.declaration; lone = sdk.loneUpgrade(x.ixs); return x; })(), vaultKey, tp, pool, receivers) : p.kind === sdk.KIND_CONFIG ? { words: configWords(raw), unread: 0 } : p.kind === sdk.KIND_INTENT ? intentWords(sdk.decodeIntent(raw), vaultKey) : null; }
          catch { body = null; }
        }
        if (verb === "APPROVE" && !body) throw new Error(`proposal #${idx}: its payload could not be read from chain or does not decode, so there is nothing to show before an approval: approve it from the vault page`);
        // Steps this store cannot read: the agent never gets an approval for them; the desktop is asked with that said
        // plainly (the member reads them on the vault page, which shows every step).
        if (verb === "APPROVE" && body!.unread && origin === "agent") throw new Error(`proposal #${idx} has ${body!.unread} step(s) this store cannot read: the agent may not approve it; approve it from the vault page`);
        // r29 reviewer cards #2/#3: a trading pocket step moving tokens or rent out of the pocket to anything but the vault's own
        // accounts (✗ in its words) is approved by no one through this store, as the vault page's card does not either
        // V7 r2 (reviewer C): a pool governance step that is ✗ (no pool program set, another program, a Config that is not read
        // or names another vault, a wallet the pool refuses) is approved by no one here; a clean one only at the desktop.
        if (verb === "APPROVE" && body!.govBlocked) throw new Error(`proposal #${idx} has ${body!.govBlocked} pool governance step(s) marked ✗ (${body!.words.slice(0, 500)}): this store does not approve it`);
        if (verb === "APPROVE" && body!.gov && origin === "agent" && !fullSeat) throw new Error(`proposal #${idx} has ${body!.gov} pool governance step(s) (pause, resume, fee wallet, value cap, Float, fee, proof suite or deadline) or governance handover step(s): the agent may not approve it; approve it at the desktop or on the vault page`);
        if (verb === "APPROVE" && body!.blocked) throw new Error(`proposal #${idx} has ${body!.blocked} trading pocket step(s) that move tokens, SOL or rent out of the pocket to an account that is not the vault's own (✗): this store does not approve it`);
        // r28 I-1: a trading pocket step that widens the hot key (⚠) stays a vault-page decision: the agent never gets an
        // approval for it, and the desktop is told to read it in full there (the dialog may be cut)
        if (verb === "APPROVE" && body!.flags && origin === "agent" && !fullSeat) throw new Error(`proposal #${idx} has ${body!.flags} warning(s) on trading pocket steps (what widens the hot trading key or pays elsewhere than the vault): the agent may not approve it; approve it from the vault page`);
        const words = body ? body.words + (body.unread ? " (read those steps on the vault page before you allow this)" : "") + (body.flags ? " (read the ⚠ steps in full on the vault page before you allow this)" : "") : "its payload could not be read here";
        // V7 r1 C1-M1 (reviewer): a dialog cut at DIALOG_STEPS can hide the very ⚠ step (a new trading key after many small
        // payments). A widening step is then approved from the vault page only, from either socket.
        if (verb === "APPROVE" && body?.gov && words.length > DIALOG_STEPS) throw new Error(`proposal #${idx} has ${body.gov} pool governance step(s) and its step list is longer than this dialog can show (${DIALOG_STEPS} characters): approve it from the vault page`);
        if (verb === "APPROVE" && body?.flags && words.length > DIALOG_STEPS) throw new Error(`proposal #${idx} has ${body.flags} warning(s) on trading pocket steps and its step list is longer than this dialog can show (${DIALOG_STEPS} characters): approve it from the vault page`);
        const unreadN = body?.unread ?? 0;
        if (signedDecl && !sameDecl(p.declaration, signedDecl)) throw new Error(`proposal #${idx}: the chain read's outflow cap differs from the one in the payload it commits to: refused`);
        // Audit r21-check C7 (program P1): SOL declared at 10^18 or more on anything but a lone loader Upgrade fails at
        // execute (71) and caps nothing: an approval of it is refused, not only described.
        if (verb === "APPROVE" && signedDecl && [...(signedDecl as Map<string, bigint>)].some(([a, amount]) => a === sdk.NATIVE_MINT.toBase58() && sdk.unbounded(sdk.NATIVE_MINT, amount)) && lone !== true)
          throw new Error(`proposal #${idx} declares unbounded SOL, which the vault program accepts only on a lone program upgrade, and it is not one: it fails at execute, so this store does not approve it`);
        // Audit r4 (reviewer SDK L3): only an execute has a declaration the program enforces. A settings change or an intent
        // shows none (the RPC's copy would read as a cap that does not exist); an execute whose payload was not read (a
        // veto) shows the RPC's copy, said to be unchecked.
        // Audit r21 C3: an unbounded amount is never printed as a number; unbounded SOL reads as an upgrade's only on a lone
        // Upgrade. Audit r21-check C7: SOL from 10^18 (program P1, SDK unbounded), and "at most" only before a number.
        const cap = (ds: { asset: sdk.PublicKey; amount: bigint }[]) => `may leave the vault: ${ds.map((d) => sdk.unbounded(d.asset, d.amount) ? sdk.unboundedWords(d.asset, assetName(d.asset), lone) : `at most ${d.amount} of ${assetName(d.asset)}`).join("; ")}`;
        // Audit r21 C2 (program item 34): an empty declaration declares every asset 0.
        const none = "it declares no outflow: nothing may leave the vault";
        const decl = p.kind !== sdk.KIND_EXEC ? "" : signedDecl
          ? `; ${(signedDecl as Map<string, bigint>).size ? cap([...(signedDecl as Map<string, bigint>)].map(([a, amount]) => ({ asset: new sdk.PublicKey(a), amount }))) : none}`
          : `; ${p.declaration.length ? `${cap(p.declaration)} (the chain read's copy, not checked against the payload)` : `${none} (the chain read's copy, not checked against the payload)`}`;
        return dialogText(`${head}: ${verb} proposal #${idx} by ${p.proposer.toBase58()} (valid until ${until})`, decl.replace(/^; /, ""), words, unreadN, "Steps", body?.flags ?? 0, body?.handover ?? 0);
      }
      return `${head}: ${m[25] === sdk.ACTION_BURN ? "BURN a one-time key" : `action ${m[25]}`} (valid until ${until}).`;
    };

    const sign = async (origin: Origin, msgHex: unknown, changeHex: unknown, lastKey?: unknown) => {
      if (lastKey !== undefined && lastKey !== true) throw new Error("lastKey: true or absent");
      if (typeof msgHex !== "string" || !/^([0-9a-f]{2})*$/i.test(msgHex)) throw new Error("message: hex expected");
      const m = new Uint8Array(Buffer.from(msgHex, "hex"));
      if (m.length !== sdk.MSG6_LEN || !eq(m.subarray(0, 25), sdk.VOTE_DOMAIN)) throw new Error("not a v6 message (245 bytes, vote domain)");
      if (!eq(m.subarray(26, 58), program) || !eq(m.subarray(58, 90), configBytes)) throw new Error("the message is for another program or vault");
      // r29 reviewer I-2: the vault field is this config's vault PDA (the program rebuilds it so; a message naming another
      // vault would only spend a key)
      if (!eq(m.subarray(90, 122), vaultKey.toBytes())) throw new Error("the message names another vault than this config's: refused");
      // r29 reviewer I-1: the four actions the program knows, and a BURN exactly as the program takes it (epoch, digest, idx,
      // kind, hash and valid_until all zero): anything else would spend a key on a message nothing can use
      if (m[25]! < sdk.ACTION_APPROVE || m[25]! > sdk.ACTION_BURN) throw new Error(`action ${m[25]} is none the vault program knows (1 to 4): refused`);
      if (m[25] === sdk.ACTION_BURN && m.subarray(123, 208).some((b) => b !== 0)) throw new Error("a BURN message has its epoch, digest, index, kind, hash and validity all zero: refused");
      if (m[208] !== seat) throw new Error(`the message is for seat ${m[208]}, this store holds seat ${seat}`);
      if (changeHex !== undefined && (typeof changeHex !== "string" || !/^([0-9a-f]{2})*$/i.test(changeHex))) throw new Error("change: hex expected");
      const change = typeof changeHex === "string" ? new Uint8Array(Buffer.from(changeHex, "hex")) : null;
      // An index reserved for another message refuses before anything asks; the same message again (a retry) is the
      // same signature, already allowed once, and does not ask again.
      await poll(true); // a landed signature first clears its reservation
      const h0 = sha256hex(m), s0 = readState(dir);
      if (s0.pending && s0.pending.hash !== h0) throw new Error(`index ${s0.pending.index} is reserved for another message (${PENDING_RULE}): refused`);
      // Audit r3 (reviewer L): "again" without a new prompt only for the origin that was allowed: a message the member
      // allowed from the desktop UI is asked again when the agent socket asks for it.
      const again = s0.pending?.hash === h0 && !(origin === "agent" && s0.pending.origin !== "agent");
      let unattended: { asset: string; amount: bigint }[] | null = null;
      let unattendedWords: string | undefined;
      if (origin === "agent") {
        if (paused) throw new Error("the agent is paused in the key store");
        const sp = fullSeat ? null : await simplePayment(m); // a full seat is not held to the payment budget (reviewer2-21 M3)
        if (sp) { unattended = sp.decl; unattendedWords = sp.words; }
      }
      // X-1 (audit round 1): a message that takes a NEW key (not a retry of the reserved one) is checked against the keys
      // left. Low on keys (the site's rule, never below 1): nothing is unattended, and the dialog says so first. The last
      // key signs only this seat's own renewal; the desktop UI alone may say `lastKey` to spend it on something else.
      const left0 = n - s0.index;
      let keyNote = "", reserveAsk = false;
      if (!s0.pending && left0 >= 1 && left0 <= sdk.lowKeys(n)) {
        unattended = null;
        keyNote = `⚠ ${left0} one-time keys left on this seat: renew it soon (a settings change that seats it anew). `;
        if (left0 === 1) {
          if (await ownRenewal(m, change)) keyNote = "⚠ LAST KEY of this seat, used here for the seat's own renewal. ";
          else if (origin === "ui" && lastKey === true) keyNote = "⚠ LAST KEY of this seat, and this is NOT its renewal: after it the seat signs nothing, and only the other members can seat it anew. ";
          else throw new Error("this is the seat's last one-time key: it is kept for the seat's own renewal (a settings change that seats it anew, see restore); anything else is refused");
        }
      }
      if (!s0.pending && (m[25] === sdk.ACTION_APPROVE || m[25] === sdk.ACTION_OPEN_CONFIG) && sdk.underReserve(left0)) {
        if (!(await reserveExit(m, change))) throw new Error(sdk.reserveRefusal(left0));
        unattended = null; // a way out is always asked on the desktop
        reserveAsk = true;
      }
      // X-1: a cap on the keys the budget may spend in 24 h. Over it the desktop is asked, told why.
      if ((unattended || (origin === "agent" && fullSeat)) && !s0.pending && recentSigns().length >= UNATTENDED_MAX_PER_DAY) { // reviewer2-21 L3: say why
        unattended = null;
        keyNote += `⚠ The agent already signed ${UNATTENDED_MAX_PER_DAY} times unattended in the last 24 h. `;
      }
      // Audit r9 (reviewer client H, reviewer SDK L, sheet 24): a second proposal with the payload of one the budget already
      // signed (a retried propose that landed twice) is the same payment again: the desktop asks, naming the first.
      // Audit r10 (reviewer SDK M): only while that first copy is still open on chain; once it has executed (closed) or no
      // longer accepts votes, the same payment again (a recurring one) is an ordinary budget payment. A read that fails
      // counts as open.
      let dupNote = "";
      const closedTwins = new Set<string>();
      // owner 11-22 item 29: a first copy's row is kept past its window for as long as that first copy is open on chain (a
      // failed read counts as open), so a second copy asks however late it comes. Rows inside the window stay as before.
      const now = Date.now(), inWindow = (x: Spend) => now - x.at < Math.max(DAY_MS, windowMs(x.asset)), stillOpen = new Set<string>();
      if (m[25] === sdk.ACTION_APPROVE) for (const x of spent()) {
        if (inWindow(x) || !x.ph) continue;
        const p = o.proposalView ? await o.proposalView(BigInt(x.idx)).then((v) => v, () => undefined) : undefined;
        if (p === null || (p && (p.status !== sdk.STATUS_ACTIVE || hex(p.payloadHash) !== x.ph))) continue;
        stillOpen.add(`${x.idx}:${x.ph}`);
      }
      const kept = (x: Spend) => inWindow(x) || stillOpen.has(`${x.idx}:${x.ph}`);
      if (unattended || (origin === "agent" && fullSeat && m[25] === sdk.ACTION_APPROVE)) { // reviewer2-21 M2: a full seat asks on a second copy too
        const idx = sdk.dv(m).getBigUint64(159, true).toString(), ph = hex(m.subarray(168, 200));
        for (const x of spent().filter((x) => x.ph === ph && x.idx !== idx && kept(x))) {
          if (closedTwins.has(x.idx)) continue;
          const p = o.proposalView ? await o.proposalView(BigInt(x.idx)).then((v) => v, () => undefined) : undefined; // no reader: counts as open (reviewer2-21 N5)
          if (p === null || (p && (p.status !== sdk.STATUS_ACTIVE || !eq(p.payloadHash, m.subarray(168, 200))))) { closedTwins.add(x.idx); continue; }
          unattended = null; dupNote = `⚠ Proposal #${x.idx} with this same payload was already allowed (from the budget or at the desktop) and is still open: this looks like a second copy. `;
          break;
        }
      }
      // Every signature that is not an agent payment within budget asks at the desktop, from the UI socket too: a
      // process that reaches ui.sock as the member's user then still needs the member's Allow (audit r1).
      // A full seat (above): no tap, but only where nothing else asks the desktop, and within the X-1 count.
      const settingsStep = m[25] === sdk.ACTION_OPEN_CONFIG || (m[25] === sdk.ACTION_APPROVE && m[167] === sdk.KIND_CONFIG);
      const full = origin === "agent" && fullSeat && (!settingsStep || fullSettings) && m[25] !== sdk.ACTION_BURN
        && !unattended && !again && !keyNote && !dupNote && !reserveAsk && !s0.pending && recentSigns().length < UNATTENDED_MAX_PER_DAY;
      if (!unattended && !again) {
        const words = await describe(m, change, origin);
        // the second-copy warning first, never after a cut step list (audit r20, reviewer L)
        if (!full && !(await o.confirm(`${origin === "agent" ? "Your agent asks" : "A program on this computer asks (the desktop UI socket; it may be your agent: if you did not just ask for this yourself, Refuse)"}: ${keyNote}${dupNote}${words}`))) throw new Error("declined at the desktop");
        if (origin === "agent" && paused) throw new Error("the agent is paused in the key store"); // paused while the dialog was up
      }
      await poll(true);
      // How the signature was allowed, for requests.log: the desktop UI itself, the agent's budget, or a desktop tap.
      const via = origin === "ui" ? "ui" : unattended ? "budget" : full ? "full-seat" : again ? "again" : "tap";
      return locked(() => {
        // Again under the lock (reviewer r2 client L): a pause that lands while this request waited on the chain reads (or the
        // lock) still stops it, so no agent signature is released after the member paused the agent.
        if (origin === "agent" && paused) throw new Error("the agent is paused in the key store");
        // reviewer2-21 L1: a full seat taken back while this request waited is not used
        if (full && (!fullSeat || (settingsStep && !fullSettings))) throw new Error("the agent's full seat was taken back: ask again");
        const s = readState(dir), h = sha256hex(m);
        let debit = () => {};
        if (unattended) { // the 24 h budget, under the lock; a proposal counts once however often it is signed
          // A proposal is its index AND its payload (audit r4, reviewer client M): a lying RPC's dust proposal signed at a
          // future index (then retired) does not let the real proposal there skip the budget.
          const idx = sdk.dv(m).getBigUint64(159, true).toString(), ph = hex(m.subarray(168, 200)), now = Date.now(), b = budget();
          const keep = spent().filter(kept), fresh = !keep.some((x) => x.idx === idx && x.ph === ph && x.asset !== ""); // a desktop-allowed row costs nothing and counts nothing (audit r12, reviewer SDK L)
          // the same check under the lock: two copies asked at once cannot both pass on the budget
          const twin = keep.find((x) => x.ph === ph && x.idx !== idx && !closedTwins.has(x.idx));
          if (twin) throw new Error(`proposal #${twin.idx} with this same payload was already allowed (from the budget or at the desktop): approve this copy from the desktop`);
          for (const d of fresh ? unattended : []) {
            const used = keep.filter((x) => x.asset === d.asset && now - x.at < windowMs(d.asset)).reduce((a, x) => a + BigInt(x.amount), 0n);
            if (!b[d.asset] || used + d.amount > BigInt(b[d.asset]!.perDay)) throw new Error(`over the agent's budget for ${d.asset} in its period: approve it from the desktop`);
          }
          // Counted only when a signature is released (below), not for a request refused by the checks after this one.
          if (fresh) debit = () => { const next = [...keep, ...unattended!.map((d) => ({ idx, ph, asset: d.asset, amount: d.amount.toString(), at: now }))]; writeAtomic(spendFile, JSON.stringify(next)); spendNow = next; };
        } else if (m[25] === sdk.ACTION_APPROVE) {
          // An approval the member allowed at the desktop is remembered by its payload, at no budget cost, so a later copy
          // of it is not signed from the budget unasked (audit r10, reviewer client L); from the desktop UI too (audit r11,
          // reviewer client M, reviewer L, reviewer SDK L).
          const idx = sdk.dv(m).getBigUint64(159, true).toString(), ph = hex(m.subarray(168, 200)), now = Date.now();
          const keep = spent().filter(kept);
          // reviewer2-21 M2: the same twin check under the lock, so two copies asked at once cannot both pass unasked
          const twin = full ? keep.find((x) => x.ph === ph && x.idx !== idx && !closedTwins.has(x.idx)) : undefined;
          if (twin) throw new Error(`proposal #${twin.idx} with this same payload was already allowed and is still open: approve this copy from the desktop`);
          if (!keep.some((x) => x.idx === idx && x.ph === ph)) debit = () => { const next = [...keep, { idx, ph, asset: "", amount: "0", at: now }]; writeAtomic(spendFile, JSON.stringify(next)); spendNow = next; };
        }
        if (s.pending) {
          if (s.pending.hash !== h) throw new Error(`index ${s.pending.index} is reserved for another message (${PENDING_RULE}): refused`);
          if (s.pending.index < hw!) throw rolledBack(s.pending.index);
          debit();
          setHw(s.pending.index); // a crash after the journal, before the mark: the mark first, then the signature
          return { index: s.pending.index, hash: h, via, ...(unattendedWords ? { decoded: unattendedWords } : {}), signature: hex(wots.signChecked(masterKey(seed, s.pending.index), m)) }; // same message: same signature
        }
        const i = s.index;
        if (onChain === -1) throw new Error("the seat's on-chain link is not on this chain (seat replaced, or a fresh chain not yet installed)");
        if (i >= n) throw new Error("this chain is used up: install a fresh one (restore)");
        if (i <= hw!) throw rolledBack(i); // a fresh reservation needs an index never used
        // X-1: the keys-left checks above were made for the index read before the dialog; a seat that moved since is
        // checked again from the start.
        if (n - i !== left0) throw new Error("the seat's one-time keys moved while this request waited: ask again");
        if (!eq(m.subarray(213, 245), links[i + 1]!)) throw new Error(`the message's next link is not link ${i + 1} of this seat`);
        // The budget row BEFORE the journal (audit r13, reviewer SDK L PoC, reviewer M, reviewer L: the r12 order let a journaled
        // message be released again, by the agent's retry or the UI's pending read, with no row). A crash between them
        // charges the budget for a signature never released: fail-closed, it frees itself when the window passes.
        debit();
        if (unattended || full) { const next = [...recentSigns(), Date.now()]; writeAtomic(signsFile, JSON.stringify(next)); signsNow = next; } // X-1: a key spent unattended, counted before it exists
        if (o.testCrashAt === "after-debit") process.kill(process.pid, "SIGKILL"); // test hook: between the row and the journal (audit r14, reviewer SDK L)
        writeState(dir, { ...s, index: i, pending: { index: i, hash: h, origin, at: new Date().toISOString(), message: hex(m) } }); // journal, fsynced
        setHw(i); // the Keychain mark, before the signature exists (owner 11-22 item 1 B)
        if (o.testCrashAt === "after-journal") process.kill(process.pid, "SIGKILL"); // test hook: crash before the reply
        return { index: i, hash: h, via, ...(unattendedWords ? { decoded: unattendedWords } : {}), signature: hex(wots.signChecked(masterKey(seed, i), m)) };
      });
    };

    const status = () => {
      const s = readState(dir);
      return { seat, config, index: s.index, keysLeft: n - s.index, keysLow: n - s.index <= sdk.lowKeys(n), agentPaused: paused, agentFullSeat: fullSeat, agentFullSettings: fullSettings,
        onChain: onChain === null ? "unknown" : onChain < 0 ? "not on this chain" : `link ${onChain}`,
        pending: s.pending && { index: s.pending.index, hash: s.pending.hash, origin: s.pending.origin, at: s.pending.at, rule: PENDING_RULE } };
    };

    const handle = async (origin: Origin, req: { op?: unknown; message?: unknown }): Promise<object> => {
      if (origin === "agent" && paused) throw new Error("the agent is paused in the key store");
      switch (req.op) {
        case "status": await poll(); return status();
        case "next": {
          await poll();
          const s = readState(dir);
          if (s.index >= n) throw new Error("this chain is used up: install a fresh one (restore)");
          return { index: s.index, next: hex(links[s.index + 1]!) };
        }
        case "sign": return sign(origin, req.message, (req as { change?: unknown }).change, (req as { lastKey?: unknown }).lastKey);
        case "pending": { // the reserved message and its signature, so the member can land it (Approve5/Veto5) or retire it (Retire5)
          if (origin !== "ui") throw new Error("only the desktop UI reads the reserved message");
          const s = readState(dir);
          if (!s.pending) return { pending: null };
          if (!s.pending.message) return { pending: { ...s.pending, rule: PENDING_RULE } };
          if (s.pending.index < hw!) throw rolledBack(s.pending.index);
          setHw(s.pending.index);
          const m = new Uint8Array(Buffer.from(s.pending.message, "hex"));
          return { pending: { ...s.pending, rule: PENDING_RULE, signature: hex(wots.signChecked(masterKey(seed, s.pending.index), m)) } };
        }
        case "set-budget": {
          if (origin !== "ui") throw new Error("only the desktop UI sets the agent's budget");
          const b = (req as { budget?: unknown }).budget;
          if (!b || typeof b !== "object") throw new Error("budget: { <asset>: { perProposal, perDay } } expected");
          for (const [k, v] of Object.entries(b as Record<string, { perProposal?: unknown; perDay?: unknown }>)) {
            new sdk.PublicKey(k);
            if (![v?.perProposal, v?.perDay].every((x) => typeof x === "string" && /^\d{1,20}$/.test(x))) throw new Error(`budget for ${k}: perProposal and perDay as decimal strings`);
          }
          for (const [k, v] of Object.entries(b as Record<string, { periodSecs?: unknown }>)) {
            if (v.periodSecs !== undefined && !(typeof v.periodSecs === "string" && /^[1-9]\d{0,9}$/.test(v.periodSecs))) throw new Error(`budget for ${k}: periodSecs as a decimal string`);
          }
          if (!(await o.confirm(`A program on this computer asks (it may be your agent: if you did not just ask for this yourself, Refuse): set seat ${seat}'s agent budget to ${json(b)}`))) throw new Error("declined at the desktop");
          writeAtomic(budgetFile, JSON.stringify(b));
          budgetNow = b as AgentBudget;
          return { budget: b };
        }
        case "pause-agent": case "resume-agent":
          if (origin !== "ui") throw new Error("only the desktop UI pauses or resumes the agent");
          if (req.op === "pause-agent") { paused = true; writeFileSync(pausedFile, "", { mode: 0o600 }); }
          else {
            if (!(await o.confirm(`A program on this computer asks (it may be your agent: if you did not just ask for this yourself, Refuse): resume seat ${seat}'s agent`))) throw new Error("declined at the desktop");
            rmSync(pausedFile, { force: true }); paused = false;
          }
          return { agentPaused: paused };
        // reviewer2-21 (agent-seat review): these three seat controls arrive on ui.sock, which a shell agent on this computer
        // can reach too, so their prompts never say the desktop asked.
        case "set-full-seat": { // owner 2026-12-20/21: the vault owner's choice, from the desktop UI only; each "on" asks at the desktop
          if (origin !== "ui") throw new Error("only the desktop UI sets whether the agent has a full seat");
          const on = (req as { on?: unknown }).on, settings = (req as { settings?: unknown }).settings ?? false;
          if (typeof on !== "boolean") throw new Error("on: true or false");
          if (typeof settings !== "boolean") throw new Error("settings: true or false");
          if (settings && !on) throw new Error("settings changes come on top of a full seat: turn the full seat on with them");
          if (!on) { fullSeat = false; fullSettings = false; rmSync(fullSetFile, { force: true }); rmSync(fullFile, { force: true }); } // reviewer2-21 L2: memory first
          else {
            if ((!fullSeat || (settings && !fullSettings)) && !(await o.confirm(`A program on this computer asks (it may be your agent: if you did not just ask for this yourself, Refuse): give seat ${seat}'s agent a FULL seat. It then approves, with no tap here, everything this seat can approve that it can read: payments of any size (no budget), program upgrades, moves of a program's upgrade key, governance handovers, pool and trading pocket settings, and vetoes of open proposals${settings ? ". ALSO SETTINGS CHANGES: it may add or remove members and change the threshold or time lock" : ". Settings changes (members, threshold, time lock) still ask here"}. A second copy of a proposal, low keys and more than ${UNATTENDED_MAX_PER_DAY} signatures in 24 h still ask. Allow only for an agent you trust as you trust yourself`))) throw new Error("declined at the desktop");
            writeFileSync(fullFile, "", { mode: 0o600 });
            if (settings) writeFileSync(fullSetFile, "", { mode: 0o600 }); else rmSync(fullSetFile, { force: true });
            fullSeat = true; fullSettings = settings;
          }
          return { agentFullSeat: fullSeat, agentFullSettings: fullSettings };
        }
        default: throw new Error(`unknown request ${JSON.stringify(req.op)}`);
      }
    };

    const reply = async (origin: Origin, line: string) => {
      let req: { op?: unknown; message?: unknown } = {}, out: object;
      try { req = JSON.parse(line); out = { ok: true, ...(await handle(origin, req)) }; }
      catch (e) { out = { ok: false, error: String((e as Error).message ?? e) }; }
      const r = out as { ok: boolean; error?: string; hash?: string; index?: number; via?: string; decoded?: string };
      log({ origin, op: req.op, ...(typeof req.message === "string" && req.message.length === 490 ? { action: Number.parseInt(req.message.slice(50, 52), 16), hash: sha256hex(Buffer.from(req.message, "hex")) } : {}),
        ok: r.ok, ...(r.index !== undefined ? { index: r.index } : {}), ...(r.via ? { via: r.via } : {}), ...(r.decoded ? { decoded: r.decoded } : {}), ...(r.error ? { error: r.error } : {}) });
      return JSON.stringify(out) + "\n";
    };

    const serve = (origin: Origin) => createServer((c) => {
      let buf = "", queue = Promise.resolve();
      c.setEncoding("utf8");
      c.on("error", () => {});
      c.on("data", (d: string) => {
        buf += d;
        if (buf.length > 65_536) { c.destroy(); return; }
        for (let k = buf.indexOf("\n"); k >= 0; k = buf.indexOf("\n")) {
          const line = buf.slice(0, k);
          buf = buf.slice(k + 1);
          queue = queue.then(async () => { const r = await reply(origin, line); if (!c.destroyed) c.write(r); });
        }
      });
    });

    await poll();
    for (const origin of ["ui", "agent"] as const) {
      const path = join(dir, `${origin}.sock`), srv = serve(origin);
      if (existsSync(path)) unlinkSync(path); // stale from a dead daemon; we hold the life lock
      const mask = process.umask(0o177);
      try { await new Promise<void>((res, rej) => { srv.once("error", rej); srv.listen(path, () => res()); }); } finally { process.umask(mask); }
      chmodSync(path, 0o600);
      servers.push(srv);
    }
    if ((statSync(dir).mode & 0o077) !== 0) throw new Error(`${dir} must be 0700`);
    timer = setInterval(() => { poll().catch(() => {}); }, POLL_MS);
    timer.unref();
    return {
      status,
      async close() {
        clearInterval(timer);
        await Promise.all(servers.map((s) => new Promise((r) => s.close(r))));
        for (const p of ["ui.sock", "agent.sock"]) rmSync(join(dir, p), { force: true });
        await tail.catch(() => {});
        closeSync(lifeLock);
      },
    };
  } catch (e) {
    clearInterval(timer);
    for (const s of servers) s.close();
    closeSync(lifeLock);
    throw e;
  }
}

// ---- production defaults ----

/** The chain key from the macOS Keychain: service redacted-pq-keyd, the account state.json names (older stores:
 * <config>-<seat>), 64 hex characters. */
export async function keychainKey(account: string): Promise<Uint8Array> {
  if (!/^[\w.@:-]+$/.test(account)) throw new Error("keychain: unexpected characters in the account");
  const h = execFileSync("security", ["find-generic-password", "-s", "redacted-pq-keyd", "-a", account, "-w"], { encoding: "utf8" }).trim();
  if (!/^[0-9a-f]{64}$/i.test(h)) throw new Error("the Keychain item is not a 32-byte hex key");
  return new Uint8Array(Buffer.from(h, "hex"));
}

/** A new chain key for a restore, made in the Keychain and handed over on stdin (`security -i`), never in argv. Its
 * account is <config>-<seat>-<8 random hex> and is returned for state.json (audit r4, reviewer SDK M1): each chain has its
 * own item, so making a new chain leaves the old one's key in place until the member removes it. Audit r3
 * (reviewer SDK L2): an item already there is refused, never reused: a restore makes a new chain, so an old item is either
 * stale or planted by another process running as the member (with an access list that lets it read the key). It is not
 * deleted here either: a chain directory still in use may need it. */
export function newChainKey(config: string, seat: number, sec: typeof execFileSync = execFileSync): string {
  const account = `${config}-${seat}-${randomBytes(4).toString("hex")}`;
  if (!/^[\w.@:-]+$/.test(account)) throw new Error("keychain: unexpected characters in the account");
  let there = true;
  try { sec("security", ["find-generic-password", "-s", "redacted-pq-keyd", "-a", account], { stdio: "ignore" }); } catch { there = false; } // no -w: the key is not read
  if (there) throw new Error(`a Keychain item redacted-pq-keyd / ${account} already exists, and a restore never reuses one. If no chain directory of yours uses it any more (or you did not make it), remove it with \`security delete-generic-password -s redacted-pq-keyd -a ${account}\` and run this again.`);
  // -T "": no application may read it without the member's Allow in a Keychain prompt, `security` included (audit r1).
  try { sec("security", ["-i"], { input: `add-generic-password -s redacted-pq-keyd -a "${account}" -T "" -w "${randomBytes(32).toString("hex")}"\n`, stdio: ["pipe", "ignore", "ignore"] }); }
  catch (e) { try { dropChainKey(account, sec); } catch { /* reported below */ } throw new Error(`keychain: making ${account} failed (${e instanceof Error ? e.message : String(e)}); if it is listed, remove it with \`security delete-generic-password -s redacted-pq-keyd -a ${account}\``, { cause: e }); }
  return account;
}

/** owner 11-22 item 1 (B): the high-water mark in the Keychain, beside the chain key: service redacted-pq-keyd, account
 *  <chain account>-hw, the last index used as decimal. Made by `security` (no -T ""), so reading and updating it asks
 *  nothing; it guards against a journal put back from a backup or copy, not against a process running as the member. A
 *  read that fails for any reason but "not there" (44) refuses the start. */
export function keychainHighWater(account: string, sec: typeof execFileSync = execFileSync): DaemonOptions["highWater"] {
  const acct = `${account}-hw`;
  if (!/^[\w.@:-]+$/.test(acct)) throw new Error("keychain: unexpected characters in the account");
  return {
    async read() {
      let out: string;
      try { out = String(sec("security", ["find-generic-password", "-s", "redacted-pq-keyd", "-a", acct, "-w"], { encoding: "utf8" })).trim(); }
      catch (e) { if ((e as { status?: number }).status === 44) return null; throw new Error(`keychain: could not read ${acct}`, { cause: e }); }
      if (!/^(-1|\d{1,9})$/.test(out)) throw new Error(`keychain: ${acct} is not an index`);
      return Number(out);
    },
    write(i) {
      if (!Number.isInteger(i) || i < -1) throw new Error("keychain: the high-water mark is an index");
      // in argv (an index is no secret), so a failed write exits non-zero and throws: no signature follows it
      sec("security", ["add-generic-password", "-U", "-s", "redacted-pq-keyd", "-a", acct, "-w", String(i)], { stdio: "ignore" });
    },
  };
}

/** Removes an item newChainKey made in this same restore, when its key could not be read (audit r5, reviewer SDK L). */
export function dropChainKey(account: string, sec: typeof execFileSync = execFileSync): void {
  if (!/^[\w.@:-]+$/.test(account)) throw new Error("keychain: unexpected characters in the account");
  try { sec("security", ["delete-generic-password", "-s", "redacted-pq-keyd", "-a", account], { stdio: "ignore" }); }
  catch (e) {
    // 44: not there, nothing to remove; anything else (a denied prompt) is said, not swallowed (audit r7, reviewers SDK)
    if ((e as { status?: number }).status !== 44) throw new Error(`keychain: could not remove ${account}`, { cause: e });
  }
}

/** Plain JSON-RPC getAccountInfo at finalized commitment, for the SDK decoders. */
/** --feeds <file>: the feed table, as a JSON list or as the CLI's settings file (its "tradePocket.feeds"): one file can
 *  serve both (r28 M-3). Anything malformed refuses the start. */
export function readFeedsFile(path: string): sdk.FeedRow[] {
  const j = JSON.parse(readFileSync(path, "utf8")) as unknown;
  return sdk.parseFeedTable(Array.isArray(j) ? j : (j as { tradePocket?: { feeds?: unknown } })?.tradePocket?.feeds ?? (() => { throw new Error(`${path} holds no feed table (a list, or "tradePocket.feeds")`); })());
}
/** --known-venues <file>: venue program → name, as a JSON object or as the CLI's settings file ("tradePocket.venues"),
 *  so a venue the member knows is named, not flagged, in the dialog. Anything malformed refuses the start. */
export function readVenuesFile(path: string): Map<string, string> {
  const j = JSON.parse(readFileSync(path, "utf8")) as { tradePocket?: { venues?: unknown } } | null;
  const v = j && typeof j === "object" && "tradePocket" in j ? j.tradePocket?.venues : j;
  if (v === undefined || v === null) throw new Error(`${path} holds no venue list (an object, or "tradePocket.venues")`);
  return sdk.parseVenueNames(v);
}
function rpcSlot(rpc: string): () => Promise<number> {
  return async () => {
    const r = await fetch(rpc, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getSlot", params: [{ commitment: "finalized" }] }) });
    const j = await r.json() as { result?: unknown };
    if (!r.ok || typeof j.result !== "number") throw new Error("rpc: no slot");
    return j.result;
  };
}
function rpcRent(rpc: string): (bytes: number) => Promise<number> {
  return async (bytes: number) => {
    const r = await fetch(rpc, { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getMinimumBalanceForRentExemption", params: [bytes] }) });
    const j = await r.json() as { result?: unknown };
    if (!r.ok || typeof j.result !== "number") throw new Error("rpc: no rent");
    return j.result;
  };
}
function rpcReader(rpc: string): sdk.AccountReader {
  return {
    async getAccountInfo(k) {
      const r = await fetch(rpc, { method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getAccountInfo", params: [k.toBase58(), { encoding: "base64", commitment: "finalized" }] }) });
      if (!r.ok) throw new Error(`rpc: HTTP ${r.status}`);
      const j = await r.json() as { error?: { message: string }; result?: { value?: unknown } };
      if (j?.error) throw new Error(j.error.message);
      // a reply without a value is an error, not "no such account" (audit r11, reviewer SDK L, reviewer client M); only null
      // is "no such account", anything else not shaped as an account is an error too (audit r12, reviewer client M)
      if (!j?.result || typeof j.result !== "object" || !("value" in j.result)) throw new Error("rpc: a reply without a value");
      const v = j.result.value as { data?: unknown; owner?: unknown } | null;
      if (v === null) return null;
      if (typeof v !== "object" || !Array.isArray(v.data) || typeof v.data[0] !== "string" || typeof v.owner !== "string") throw new Error("rpc: a malformed account");
      return { data: new Uint8Array(Buffer.from(v.data[0], "base64")), owner: new sdk.PublicKey(v.owner) };
    },
  };
}
/** A proposal's payload from its buffer, finalized. */
export function rpcPayloadView(rpc: string): (buffer: sdk.PublicKey) => Promise<Uint8Array | null> {
  const conn = rpcReader(rpc);
  return (b) => sdk.fetchPayload(conn, b);
}
/** An account's lamports, finalized (the key reserve's move check); null when the read fails. */
export function rpcBalanceView(rpc: string): (k: sdk.PublicKey) => Promise<bigint | null> {
  return async (k) => {
    const r = await fetch(rpc, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getBalance", params: [k.toBase58(), { commitment: "finalized" }] }) });
    if (!r.ok) return null;
    const j = await r.json() as { result?: { value?: unknown } };
    return typeof j?.result?.value === "number" ? BigInt(j.result.value) : null;
  };
}
/** The seat's link from chain, finalized. */
export function rpcChainView(rpc: string, config: string, seat: number): () => Promise<Uint8Array | null> {
  const conn = rpcReader(rpc);
  return async () => (await sdk.fetchConfig5(conn, new sdk.PublicKey(config))).seats.find((s) => s.seat === seat)?.link ?? null;
}

/** A queue proposal from chain, finalized. */
export function rpcProposalView(rpc: string, config: string): (idx: bigint) => Promise<sdk.Proposal5View | null> {
  const conn = rpcReader(rpc);
  return (idx) => sdk.fetchProposal5(conn, sdk.proposalPda(new sdk.PublicKey(config), idx));
}

/** A desktop dialog; Refuse is the default, and no answer in 120 s refuses. */
export function osascriptConfirm(text: string): Promise<boolean> {
  const script = ['on run argv', 'display dialog (item 1 of argv) with title "Redacted key store" buttons {"Refuse", "Allow"} default button "Refuse" cancel button "Refuse" giving up after 120', 'end run'];
  return new Promise((res) => execFile("osascript", [...script.flatMap((l) => ["-e", l]), text], (err, out) => res(!err && /button returned:Allow/.test(out) && !/gave up:true/.test(out))));
}

/** Audit r2 (reviewer SDK C1): a debugger attached to this process reads the seed. `kill -USR1` opens Node's inspector on
 *  127.0.0.1:9229 with no authentication unless the process runs with --disable-sigusr1; --inspect, --require, --import
 *  and loaders (flags or NODE_OPTIONS) put foreign code or a debugger in it from the start. Returns why it refuses. */
export function unsafeRuntime(execArgv: readonly string[], nodeOptions: string | undefined, inspectorUrl: string | undefined): string | null {
  if (!execArgv.includes("--disable-sigusr1")) return "run it as `node --disable-sigusr1 src/daemon.ts ...`: without that flag kill -USR1 opens a debugger that reads the seed";
  // Audit r3 (reviewer SDK L1): an allowlist, not a denylist. A Node config file (--experimental-config-file, or the default
  // one) loaded --import code past the old list. Exactly that one flag, and nothing in NODE_OPTIONS.
  const bad = [...execArgv.filter((f) => f !== "--disable-sigusr1"), ...(nodeOptions ?? "").split(/\s+/).filter(Boolean)][0];
  if (bad) return `refusing to run with ${bad}: only \`node --disable-sigusr1\` runs the process that holds the seed (any other flag may put a debugger or other code inside it)`;
  if (inspectorUrl) return "refusing to run with an open inspector";
  return null;
}

if (import.meta.main) {
  const why = unsafeRuntime(process.execArgv, process.env.NODE_OPTIONS, (await import("node:inspector")).url());
  if (why) { console.error(`vault-keyd: ${why}`); process.exit(2); }
  const { values: a } = parseArgs({ options: { dir: { type: "string" }, config: { type: "string" }, seat: { type: "string" }, rpc: { type: "string" }, "trade-pocket-program": { type: "string" }, "pool-program": { type: "string" }, feeds: { type: "string" }, "known-venues": { type: "string" } } });
  if (!a.dir || !a.config || !a.seat || !a.rpc) throw new Error("usage: node --disable-sigusr1 src/daemon.ts --dir <state dir> --config <config address> --seat <n> --rpc <url> [--pool-program <id>] [--trade-pocket-program <id> [--feeds <feed table or CLI settings file>] [--known-venues <venue names or CLI settings file>]]");
  const seat = Number(a.seat), config = a.config;
  if (!existsSync(join(a.dir, "state.json"))) throw new Error(`${a.dir} holds no key store (no state.json): make one with src/restore.ts, or pass the directory you made`);
  const account = readState(a.dir).keychain ?? `${config}-${seat}`;
  const d = await startDaemon({ dir: a.dir, config, seat, keySource: () => keychainKey(account), highWater: keychainHighWater(account), chainView: rpcChainView(a.rpc, config, seat), confirm: osascriptConfirm, proposalView: rpcProposalView(a.rpc, config), payloadView: rpcPayloadView(a.rpc), balanceView: rpcBalanceView(a.rpc), rentView: rpcRent(a.rpc),
    ...(a["pool-program"] ? { pool: { program: new sdk.PublicKey(a["pool-program"]), accounts: rpcReader(a.rpc), rent: rpcRent(a.rpc) } } : {}), accounts: rpcReader(a.rpc),
    ...(a["trade-pocket-program"] ? { tradePocket: { program: new sdk.PublicKey(a["trade-pocket-program"]), accounts: rpcReader(a.rpc), rpc: a.rpc, slot: rpcSlot(a.rpc),
      ...(a.feeds ? { feeds: readFeedsFile(a.feeds) } : {}), ...(a["known-venues"] ? { venues: readVenuesFile(a["known-venues"]) } : {}) } } : {}) });
  console.log(`key store for seat ${seat} of ${config}: ${join(a.dir, "ui.sock")} (desktop UI), ${join(a.dir, "agent.sock")} (agent)`);
  for (const sig of ["SIGINT", "SIGTERM"] as const) process.on(sig, () => { d.close().then(() => process.exit(0)); });
}
