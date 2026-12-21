// Hot pockets (V7 B3; owner 2026-12-11: Jarvis keeps a full vote on the treasury vault, so there is no agent seat).
// A pocket is a plain wallet (a relayer fee payer, the rent wallet that tops up the pool float, a regular wallet, a
// debit card's top-up wallet, a trading pocket). A refill is an ordinary SOL payment proposal from the treasury vault to
// the pocket, approved by the vault's usual threshold (3 of 4).
//
// owner 2026-12-11 ~14:00 ET: "We do not want to dictate what anybody's cap is; that should be a setting when they
// create the hot pocket, with flexibility to change it afterwards." So each pocket in the settings file carries its own
// limits, set by its owner when the pocket is added and changeable later: at most maxPerRefill per refill and per24h in
// any rolling 24 h of chain time (each a lamport amount, or null = no limit), and minRefill (a smaller refill is not
// worth a proposal). Nothing here holds a default; the docs only SUGGEST 0.5 SOL per refill and 1 SOL per 24 h for a
// relayer or rent pocket.
//
// The limits are OFF-CHAIN: this tooling refuses to build a refill above the pocket's per-refill limit, or above what
// is left of its own rolling 24 h budget. The vault program does not know them, so any 3 members can still approve a
// larger payment by hand; that is the normal vault rule, and intended. A trading pocket's trade limits live on chain
// (owner-set); this tooling only refills it with SOL, under the same off-chain limits.
//
// The 24 h budget is counted from the chain, never from a local counter, PER POCKET: successful transactions in the
// last 24 h of CHAIN time (the block time of the newest finalized slot; the machine's clock only has to agree with it
// within 60 s) that moved SOL from the vault to that pocket (System Transfer [2,0,0,0], top level or inner), plus the
// refills to it still open in the vault's queue. The history read covers every listed pocket at once, and any read
// that fails, a history that does not add up to the vault's balance, block times that run backwards by more than the
// slack, a listed pocket's lamports rising beyond the transfers counted to it, or a token payment to a listed pocket in
// the window throws: nothing is built (for every kind: a trading pocket's entry is the trading key's own fee wallet,
// r28 L-4; the tokens the pocket trades sit in accounts its program address owns, which is never on the list).
//
// Operator-side limits (reviewer re-check 12-11 L3/L4; by design): the pocket list and its limits live in one settings
// file that only the operator edits (pocket-add, pocket-set-limits, pocket-remove on the command line; an agent on MCP
// can only list them). Each pocket's budget counts only that pocket's own payments, so removing a pocket or running a
// second settings file frees no other pocket's budget; but every added pocket adds its own budget to what may leave
// the vault in 24 h. The one-refill-at-a-time lock is a file in this machine's temp folder: two machines (or two temp
// folders) can each run a refill at once, and right after a crash a three-way race on one machine can leave two
// holders. The open-refill count in the vault's queue catches the second proposal once the first has landed.
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { STATUS_ACTIVE, STATUS_UPLOADING, KIND_EXEC, TOKEN_PROGRAM, TOKEN_2022_PROGRAM, IX5, PROGRAM_ID } from "./constants.ts";
import { fetchPayload, fetchProposal5, type AccountReader, type Config5View } from "./accounts.ts";
import { proposalPda } from "./instructions.ts";
import { decodeExecPayload5, encodeExecPayload5, paymentPlan, readPayStep } from "./payload.ts";
import { sha256 } from "@noble/hashes/sha256";
import { eqBytes } from "./bytes.ts";

/** The rolling window every pocket's per24h limit is counted over (chain time). */
export const POCKET_WINDOW_SECS = 86_400;
export const POCKET_KINDS = ["relayer", "rent", "wallet", "card", "trading"] as const;
export type PocketKind = (typeof POCKET_KINDS)[number];
/** One pocket's limits, set by its owner (lamports; null = no limit). */
export type PocketLimits = { maxPerRefill: bigint | null; per24h: bigint | null; minRefill: bigint };
export type CardProvider = string | { kind: "phantom-cash"; address: string };
export const providerAddress = (p: CardProvider) => typeof p === "string" ? p : p.address;
export const providerArg = (p: CardProvider) => typeof p === "string" ? p : `phantom-cash:${p.address}`;
export const CARD_NO_DAILY_LIMIT_WARNING = "⚠ This pocket may pay any address, no daily limit.";
export const cardSlippageOK = (bps: unknown): bps is number =>
  typeof bps === "number" && Number.isSafeInteger(bps) && bps >= 0;

function canonicalProviderAddress(address: string): boolean {
  try { return new PublicKey(address).toBase58() === address; } catch { return false; }
}

function parseProvider(value: unknown, at: string): CardProvider {
  let address = value;
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const provider = value as Record<string, unknown>;
    if (provider.kind !== "phantom-cash" || Object.keys(provider).some((k) => k !== "kind" && k !== "address"))
      throw new Error(`${at}: a provider entry must have kind "phantom-cash" and an address`);
    address = provider.address;
  }
  if (typeof address !== "string" || !canonicalProviderAddress(address))
    throw new Error(`${at}: provider ${String(address)} is not an address`);
  return typeof value === "string" ? address : { kind: "phantom-cash", address };
}

export function parseProviderArgs(value: string): CardProvider[] | null {
  if (value === "none") return null;
  return value.split(",").map((x) => x.trim()).filter(Boolean).map((x) =>
    parseProvider(x.startsWith("phantom-cash:") ? { kind: "phantom-cash", address: x.slice("phantom-cash:".length) } : x, "providers"));
}

/** A debit card pocket (kind "card") also pays card top-up invoices itself (card-pay), signed by its own key from the
 *  Keychain: `keychainAccount` names that key, `maxPerPayment` is its owner's per-invoice limit (lamports; null = none),
 *  `per24h` its owner's limit on what the pocket spends in any rolling 24 h of chain time (lamports; null = none), and
 *  `providers` the allowed external destinations (null = any). */
export type CardSettings = { keychainAccount: string; maxPerPayment: bigint | null; per24h: bigint | null; providers: CardProvider[] | null; cash?: { maxPerPayment: bigint | null; per24h: bigint | null }; maxSwapSlippageBps?: number };
export type Pocket = { address: string; kind: PocketKind; label: string; limits: PocketLimits; card?: CardSettings };

function checkLimits(l: PocketLimits) {
  if ((l.maxPerRefill !== null && l.maxPerRefill <= 0n) || (l.per24h !== null && l.per24h <= 0n) || l.minRefill < 0n) throw new Error("pocket limits: per refill and per 24 h above 0 (or none), minimum 0 or more");
  if (l.maxPerRefill !== null && l.per24h !== null && l.maxPerRefill > l.per24h) throw new Error("pocket limits: the per-refill limit is above the 24 h limit");
}

const POCKET_FIELDS = ["address", "kind", "label", "maxPerRefill", "per24h", "minRefill", "keychainAccount", "maxPerPayment", "cardPer24h", "providers", "maxCashPerPayment", "cashPer24h", "maxSwapSlippageBps"];
const CARD_FIELDS = ["keychainAccount", "maxPerPayment"], CARD_OPTIONAL = ["cardPer24h", "providers", "maxCashPerPayment", "cashPer24h", "maxSwapSlippageBps"];
/** r28 L-6: names and labels shown in dialogs are printable ASCII only (no bidirectional or zero-width characters). */
export const PRINTABLE_ASCII = /^[\x20-\x7e]+$/;
const lamportsField = (v: unknown, what: string, nullable: boolean): bigint | null => {
  if (v === null && nullable) return null;
  if (typeof v === "string" && /^\d{1,20}$/.test(v) && BigInt(v) < 1n << 64n) return BigInt(v);
  if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) return BigInt(v);
  throw new Error(`${what}: lamports as a whole number below 2^64${nullable ? ", or null for no limit" : ""}`);
};
/** The settings file's "pockets" (each an object with its own limits). Throws on anything else: the old list of plain
 *  addresses is refused, never given assumed limits. Absent = no pockets. */
export function parsePockets(raw: unknown): Pocket[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) throw new Error(`"pockets" in the settings file is not a list`);
  if (raw.some((x) => typeof x === "string")) throw new Error(`"pockets" in the settings file is the old list of plain addresses, with no limits of their own. No limits are assumed: delete the "pockets" line from the settings file, then add each pocket again with its owner's limits: pocket-add --address <addr> --kind <${POCKET_KINDS.join("|")}> --label <name> --max-per-refill <SOL|none> --per-24h <SOL|none> [--min-refill <SOL>] --yes`);
  const seen = new Set<string>();
  return raw.map((x, i) => {
    const at = `pocket ${i + 1}`;
    if (!x || typeof x !== "object" || Array.isArray(x)) throw new Error(`${at}: not an object`);
    const o = x as Record<string, unknown>;
    const extra = Object.keys(o).filter((k) => !POCKET_FIELDS.includes(k));
    if (extra.length) throw new Error(`${at}: unknown field(s) ${extra.join(", ")} (fields: ${POCKET_FIELDS.join(", ")})`);
    if (typeof o.address !== "string") throw new Error(`${at}: no address`);
    let address: string;
    try { address = new PublicKey(o.address).toBase58(); } catch { throw new Error(`${at}: ${o.address} is not an address`); }
    if (address !== o.address) throw new Error(`${at}: ${o.address} is not an address`);
    if (seen.has(address)) throw new Error(`${at}: ${address} is listed twice`);
    seen.add(address);
    if (!POCKET_KINDS.includes(o.kind as PocketKind)) throw new Error(`${at}: kind must be one of ${POCKET_KINDS.join(", ")}`);
    if (typeof o.label !== "string" || !o.label.trim() || o.label.length > 64 || !PRINTABLE_ASCII.test(o.label)) throw new Error(`${at}: label is 1 to 64 printable ASCII characters`);
    if (!("maxPerRefill" in o) || !("per24h" in o) || !("minRefill" in o)) throw new Error(`${at}: maxPerRefill, per24h and minRefill are all set by the pocket's owner (null = no limit for the first two)`);
    const limits: PocketLimits = { maxPerRefill: lamportsField(o.maxPerRefill, `${at} maxPerRefill`, true), per24h: lamportsField(o.per24h, `${at} per24h`, true), minRefill: lamportsField(o.minRefill, `${at} minRefill`, false)! };
    try { checkLimits(limits); } catch (e) { throw new Error(`${at}: ${(e as Error).message}`); }
    if (o.kind !== "card") {
      if ([...CARD_FIELDS, ...CARD_OPTIONAL].some((k) => k in o)) throw new Error(`${at}: keychainAccount and card payment and swap settings belong to a card pocket only`);
      return { address, kind: o.kind as PocketKind, label: o.label, limits };
    }
    if (!CARD_FIELDS.every((k) => k in o)) throw new Error(`${at}: a card pocket names its key (keychainAccount) and its owner's per-payment limit (maxPerPayment, lamports or null = none)`);
    if (typeof o.keychainAccount !== "string" || !/^[\w.@:-]{1,64}$/.test(o.keychainAccount)) throw new Error(`${at}: keychainAccount is 1 to 64 letters, digits or . @ : - _`);
    const maxPerPayment = lamportsField(o.maxPerPayment, `${at} maxPerPayment`, true);
    if (maxPerPayment === 0n) throw new Error(`${at}: maxPerPayment above 0, or null for none`);
    const per24h = "cardPer24h" in o ? lamportsField(o.cardPer24h, `${at} cardPer24h`, true) : null;
    if (per24h === 0n) throw new Error(`${at}: cardPer24h above 0, or null for none`);
    if (maxPerPayment !== null && per24h !== null && maxPerPayment > per24h) throw new Error(`${at}: maxPerPayment is above cardPer24h`);
    let providers: CardProvider[] | null = null;
    if ("providers" in o && o.providers !== null) {
      if (!Array.isArray(o.providers) || !o.providers.length) throw new Error(`${at}: providers is a non-empty list of addresses or Phantom Cash entries, or null for any`);
      providers = o.providers.map((v) => parseProvider(v, at));
    }
    let cash: CardSettings["cash"];
    if ("maxCashPerPayment" in o || "cashPer24h" in o) {
      if (!("maxCashPerPayment" in o) || !("cashPer24h" in o)) throw new Error(`${at}: set both CASH limits (raw CASH units or null for none)`);
      const max = lamportsField(o.maxCashPerPayment, `${at} maxCashPerPayment`, true);
      const day = lamportsField(o.cashPer24h, `${at} cashPer24h`, true);
      if (max === 0n || day === 0n || (max !== null && day !== null && max > day)) throw new Error(`${at}: CASH limits must be positive or none, and per payment cannot exceed per 24 h`);
      cash = { maxPerPayment: max, per24h: day };
    }
    const maxSwapSlippageBps = o.maxSwapSlippageBps;
    if (maxSwapSlippageBps !== undefined && !cardSlippageOK(maxSwapSlippageBps)) throw new Error(`${at}: maxSwapSlippageBps is a nonnegative whole number in basis points`);
    return { address, kind: "card", label: o.label, limits, card: { keychainAccount: o.keychainAccount, maxPerPayment, per24h, providers,
      ...(cash ? { cash } : {}), ...(maxSwapSlippageBps === undefined ? {} : { maxSwapSlippageBps }) } };
  });
}
/** A pocket as the settings file stores it (lamports as decimal strings, null = no limit). */
export function pocketJson(p: Pocket): Record<string, string | CardProvider[] | number | null> {
  const s = (v: bigint | null) => (v === null ? null : v.toString());
  return { address: p.address, kind: p.kind, label: p.label, maxPerRefill: s(p.limits.maxPerRefill), per24h: s(p.limits.per24h), minRefill: p.limits.minRefill.toString(),
    ...(p.card ? { keychainAccount: p.card.keychainAccount, maxPerPayment: s(p.card.maxPerPayment), cardPer24h: s(p.card.per24h), providers: p.card.providers, ...(p.card.cash ? { maxCashPerPayment: s(p.card.cash.maxPerPayment), cashPer24h: s(p.card.cash.per24h) } : {}),
      ...(p.card.maxSwapSlippageBps === undefined ? {} : { maxSwapSlippageBps: p.card.maxSwapSlippageBps }) } : {}) };
}

export type RefillInput = {
  /** The pocket's balance now, lamports. */ balance: bigint;
  /** SOL paid to THIS pocket in the window (executed) plus open refills to it (pending), lamports. */ used: bigint;
  /** This pocket's own limits (its owner's setting). */ limits: PocketLimits;
  /** The amount asked for; required when the pocket has neither limit (there is nothing to take the largest of). */ want?: bigint;
  /** Optional drain check: lamports the pocket spent over `overSecs`, against the expected spend per day. */
  drain?: { spent: bigint; overSecs: number; expectedPerDay: bigint };
};
export type RefillPlan = {
  /** The amount asked for, else min(per refill, per 24 h − used) over the limits set; 0 below the minimum. */ amount: bigint;
  /** What is left of the 24 h limit; null = no 24 h limit. */ remaining: bigint | null;
  /** True when any alert fires. */ alert: boolean;
  /** budget80: used + amount ≥ 80% of the 24 h limit (none without one). drain: the pocket spends faster than expected. */
  alerts: ("budget80" | "drain")[];
};

/** The refill for one pocket, under its own limits. Pure. Throws on inputs that cannot be right, on an amount asked
 *  for above a limit, and on a pocket with no limit at all and no amount asked for. */
export function refillPlan(i: RefillInput): RefillPlan {
  const l = i.limits;
  checkLimits(l);
  if (i.balance < 0n || i.used < 0n) throw new Error("balance and used are 0 or more lamports");
  const remaining = l.per24h === null ? null : i.used >= l.per24h ? 0n : l.per24h - i.used;
  let amount: bigint;
  if (i.want !== undefined) {
    if (i.want <= 0n || i.want >= 1n << 64n) throw new Error("a refill is above zero and below 2^64 lamports");
    if (l.maxPerRefill !== null && i.want > l.maxPerRefill) throw new Error(`${i.want} lamports is above this pocket's ${l.maxPerRefill} per refill`);
    if (remaining !== null && i.want > remaining) throw new Error(`${i.want} lamports is above what is left of this pocket's 24 h limit (${remaining} of ${l.per24h})`);
    amount = i.want;
  } else {
    const caps = [l.maxPerRefill, remaining].filter((x): x is bigint => x !== null);
    if (!caps.length) throw new Error("this pocket has no per-refill and no 24 h limit: name the amount to refill");
    amount = caps.reduce((a, b) => (a < b ? a : b));
  }
  if (amount < l.minRefill || amount <= 0n) amount = 0n;
  const alerts: RefillPlan["alerts"] = [];
  if (l.per24h !== null && (i.used + amount) * 5n >= l.per24h * 4n) alerts.push("budget80");
  if (i.drain) {
    const d = i.drain;
    if (d.spent < 0n || d.expectedPerDay < 0n || !(d.overSecs > 0)) throw new Error("drain: spent ≥ 0, expected per day ≥ 0, over more than 0 seconds");
    if (d.spent * 86_400n > d.expectedPerDay * BigInt(Math.floor(d.overSecs))) alerts.push("drain");
  }
  return { amount, remaining, alert: alerts.length > 0, alerts };
}

/** The refill proposal's payload: one System Transfer [2,0,0,0] ‖ lamports with accounts [vault, pocket] (the program's
 *  payment shape, v5.rs payment_ix), the vault's spend limit and the SOL declaration both exactly `amount`. Refused
 *  above the pocket's per-refill limit, above what is left of its 24 h limit, or at zero. */
export function pocketRefillPayload(vault: PublicKey, pocket: PublicKey, amount: bigint, at: { balance: bigint; used: bigint; limits: PocketLimits }): { payload: Uint8Array; ixs: TransactionInstruction[] } {
  const l = at.limits;
  checkLimits(l);
  if (amount <= 0n) throw new Error("a refill is above zero");
  if (l.maxPerRefill !== null && amount > l.maxPerRefill) throw new Error(`${amount} lamports is above the ${l.maxPerRefill} per refill`);
  if (at.balance < 0n || at.used < 0n) throw new Error("balance and used are 0 or more lamports");
  if (l.per24h !== null && at.used + amount > l.per24h) throw new Error(`${amount} lamports is above what is left of the pocket's ${POCKET_WINDOW_SECS} s budget (${l.per24h > at.used ? l.per24h - at.used : 0n} of ${l.per24h})`);
  if (pocket.equals(vault)) throw new Error("the pocket is the vault itself");
  const plan = paymentPlan(vault, [{ to: pocket, amount }], null);
  const { payload } = encodeExecPayload5(vault, plan.ixs, { limits: plan.limits, declare: plan.declare });
  return { payload, ixs: plan.ixs };
}

// ---- the 24 h budget, from the chain ----
// Raw JSON-RPC (encoding "json", maxSupportedTransactionVersion 1): the vault's transactions are version 1, which
// web3.js cannot parse (the same read as apps/web/lib/v4-session.ts).
type RawIx = { programIdIndex: number; accounts: number[]; data: string };
type TokenBal = { accountIndex: number; mint: string; owner?: string; uiTokenAmount: { amount: string } };
export type RawTx = {
  slot?: number;
  meta: { err: unknown; preBalances: number[]; postBalances: number[]; preTokenBalances?: TokenBal[] | null; postTokenBalances?: TokenBal[] | null;
    innerInstructions?: { instructions: RawIx[] }[] | null; loadedAddresses?: { writable: string[]; readonly: string[] } | null } | null;
  transaction: { message: { accountKeys: string[]; instructions: RawIx[]; header?: { numRequiredSignatures: number } } };
};
export type HistoryReader = {
  /** Chain time: the block time (unix s) of the newest finalized slot. */
  chainTime(): Promise<number>;
  signatures(vault: PublicKey, before?: string): Promise<{ signature: string; slot: number; blockTime?: number | null; err: unknown; memo?: string | null }[]>;
  transaction(sig: string): Promise<RawTx | null>;
  /** The vault's lamports, read at a slot at or after `minSlot`. */
  balance(vault: PublicKey, minSlot: number): Promise<bigint>;
};
/** A HistoryReader over a JSON-RPC endpoint. Any HTTP or RPC error throws. */
export function rpcHistory(url: string, f: typeof fetch = fetch, retryWaitMs = 500): HistoryReader {
  // V2.1 (devnet run 12-17): a public RPC answers 429 to a run of getTransaction calls, and pocket-refill / card-pay failed
  // every time. A busy answer (429 or 5xx) or a dropped connection is asked again with a growing wait, up to 6 tries.
  const rpc = async (method: string, params: unknown[]) => {
    let r: Response | undefined;
    for (let i = 0; ; i++) {
      try { r = await f(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) }); }
      catch (e) { if (i >= 5) throw e; r = undefined; }
      if (r && r.status !== 429 && r.status < 500) break;
      if (i >= 5) break;
      await new Promise((ok) => setTimeout(ok, retryWaitMs * 2 ** i));
    }
    if (!r!.ok) throw new Error(`${method}: HTTP ${r!.status}`);
    const res = r!;
    const j = await res.json() as { result?: unknown; error?: { message?: string } };
    if (j.error) throw new Error(`${method}: ${j.error.message ?? "RPC error"}`);
    return j.result;
  };
  return {
    chainTime: async () => {
      const slot = await rpc("getSlot", [{ commitment: "finalized" }]);
      if (typeof slot !== "number") throw new Error("getSlot: no slot");
      const t = await rpc("getBlockTime", [slot]);
      if (typeof t !== "number") throw new Error(`getBlockTime: slot ${slot} has no block time`);
      return t;
    },
    signatures: async (vault, before) => rpc("getSignaturesForAddress", [vault.toBase58(), { limit: 1000, commitment: "confirmed", ...(before ? { before } : {}) }]) as never,
    transaction: async (sig) => rpc("getTransaction", [sig, { encoding: "json", commitment: "confirmed", maxSupportedTransactionVersion: 1 }]) as never,
    balance: async (vault, minSlot) => BigInt((await rpc("getBalance", [vault.toBase58(), { commitment: "confirmed", minContextSlot: minSlot }]) as { value: number }).value),
  };
}
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/** Base58 text to bytes (RPC instruction data). */
export function b58bytes(s: string): Uint8Array {
  let n = 0n;
  for (const c of s) { const v = B58.indexOf(c); if (v < 0) throw new Error("bad base58"); n = n * 58n + BigInt(v); }
  const out: number[] = [];
  for (; n > 0n; n >>= 8n) out.unshift(Number(n & 0xffn));
  for (const c of s) { if (c !== "1") break; out.unshift(0); }
  return Uint8Array.from(out);
}
const SYSTEM = "11111111111111111111111111111111";
/** The machine's clock may differ from chain time by at most this (s); more and nothing is built. */
export const MAX_CLOCK_SKEW_SECS = 60;
/** The history walk goes this far (s) past the window's start, and refuses a history whose block times run backwards
 *  by more than this. */
export const BLOCK_TIME_SLACK_SECS = 3_600;

/** `now` for the budget: chain time (the newest finalized slot's block time). Throws when it cannot be read, or when
 *  the machine's clock `localNow` (unix s) differs from it by more than `maxSkewSecs`. */
export async function chainNow(h: HistoryReader, localNow: number, maxSkewSecs = MAX_CLOCK_SKEW_SECS): Promise<number> {
  const t = await h.chainTime();
  if (!Number.isFinite(t) || !Number.isFinite(localNow)) throw new Error("chain time or the machine's clock could not be read: the budget cannot be counted");
  if (Math.abs(localNow - t) > maxSkewSecs) throw new Error(`this machine's clock (${localNow}) differs from chain time (${t}) by ${Math.abs(localNow - t)} s, more than ${maxSkewSecs} s: the 24 h budget cannot be counted; fix the clock`);
  return t;
}
/** THE token rule for pockets, shared by the executed-history reader and the queued-proposal reader (reviewer r27 M2):
 *  a token account owned by a listed pocket gaining tokens is refused, whatever its kind (r28 L-4: a "trading" entry
 *  on the pocket list is the trading key's own fee wallet, so tokens paid to it are value in the hot key's hands; the
 *  tokens a trading pocket trades sit in accounts owned by its program address, which is never on this list and so
 *  is "none" here). "none": not a pocket's account.
 *  `where` names the transaction or proposal for the message. */
export function pocketTokenRule(owner: string, mint: string, pockets: Set<string>, trading: Set<string>, where: string, windowSecs = POCKET_WINDOW_SECS): "none" {
  if (!pockets.has(owner)) return "none";
  throw new Error(`a pocket's token account gained ${mint} in ${where}: a payment this tool does not count (wrapped SOL or a token). Nothing is built until it is more than ${windowSecs / 3600} h old, or a person checks it`);
}
export type PocketPayment = { signature: string; time: number; to: string; lamports: bigint };

/** SOL the vault paid to any of `pockets` (System Transfer, top level or inner, accounts [vault, pocket]) in successful
 *  transactions with blockTime ≥ now − windowSecs. `now` is chain time (chainNow), never the machine's clock alone.
 *
 *  The walk does not stop at the first block time before the window: it goes on until it has read a transaction more
 *  than `slackSecs` older than the window's start (or the history ends), and counts every transaction in the window it
 *  meets on the way, in any order. That covers the window provided block times never run backwards by more than
 *  `slackSecs` (Solana's block times are not expected to step back at all; not verified here, so every pair read is checked); a history that shows a larger step back is refused.
 *  After the stop point the walk does not just end (reviewer re-check L2): it goes on checking the block times of at least
 *  the next 1,000 listed signatures (or to the history's start), without reading those transactions, and refuses if any
 *  lies in the window or steps back by more than `slackSecs`. A step back deeper in the listing than that is not seen.
 *
 *  Fails closed (throws) when:
 *  - block times run backwards (an older transaction listed with a later block time) by more than `slackSecs`;
 *  - a page, a transaction or a block time cannot be read, or more than `maxPages` pages of 1,000 lie in the window;
 *  - the history is short: the vault's lamports must chain from transaction to transaction (each one's balance after
 *    = the next newer one's balance before), from the newest one to the vault's balance now (read at or after the
 *    newest slot), and back to the first transaction before the window, or to 0 where the history starts. A
 *    transaction that moved the vault's SOL and is missing from the history breaks the chain;
 *  - any token account owned by a pocket gained tokens in a vault transaction in the window (wrapped SOL or any other
 *    token paid to a pocket is not counted here, so nothing is built until that payment is older than the window).
 *    A trading pocket's entry included (r28 L-4): see pocketTokenRule.
 *
 *  `byPocket` is each pocket's own total (its own 24 h budget is counted against it); `used` is the sum. */
export async function pocketPaymentsInWindow(h: HistoryReader, vault: PublicKey, pockets: PublicKey[], now: number, windowSecs = POCKET_WINDOW_SECS, maxPages = 10, slackSecs = BLOCK_TIME_SLACK_SECS, trading: PublicKey[] = []): Promise<{ used: bigint; byPocket: Map<string, bigint>; payments: PocketPayment[] }> {
  if (!pockets.length) throw new Error("no pocket address");
  const cutoff = now - windowSecs, stopBelow = cutoff - slackSecs, want = new Set(pockets.map((p) => p.toBase58())), v = vault.toBase58();
  const short = (why: string) => new Error(`the vault's history looks incomplete (${why}): the budget cannot be counted`);
  const tradingSet = new Set(trading.map((p) => p.toBase58())), payments: PocketPayment[] = [];
  if ([...tradingSet].some((k) => !want.has(k))) throw new Error("a trading pocket is not on the pocket list");
  let before: string | undefined, newerPre: bigint | null = null, newestSlot: number | null = null, newestPost: bigint | null = null, minTime = Infinity;
  let past = false, afterStop = 0;
  const read = async (sig: string) => {
    const tx = await h.transaction(sig);
    if (!tx || !tx.meta) throw new Error(`transaction ${sig} could not be read: the budget cannot be counted`);
    const keys = [...tx.transaction.message.accountKeys, ...(tx.meta.loadedAddresses?.writable ?? []), ...(tx.meta.loadedAddresses?.readonly ?? [])];
    const vi = keys.indexOf(v);
    if (vi < 0 || tx.meta.preBalances[vi] === undefined || tx.meta.postBalances[vi] === undefined) throw short(`${sig} does not list the vault's balance`);
    return { tx, keys, pre: BigInt(tx.meta.preBalances[vi]!), post: BigInt(tx.meta.postBalances[vi]!) };
  };
  const link = (post: bigint, sig: string) => {
    if (newerPre === null) { newestPost = post; } else if (post !== newerPre) throw short(`the vault held ${post} after ${sig}, but ${newerPre} before the next transaction listed`);
  };
  for (let page = 0; ; page++) {
    if (!past && page >= maxPages) throw new Error(`the vault has more than ${maxPages * 1000} transactions in the window and the ${slackSecs} s before it: the budget cannot be counted completely`);
    const sigs = await h.signatures(vault, before);
    for (const s of sigs) {
      if (typeof s.blockTime !== "number") throw new Error(`transaction ${s.signature} has no block time: the budget cannot be counted`);
      if (s.blockTime - minTime > slackSecs) throw new Error(`block times run backwards: ${s.signature} is listed as older than a transaction at ${minTime} but has block time ${s.blockTime}, more than ${slackSecs} s later: the window cannot be shown complete, so the budget cannot be counted`);
      if (s.blockTime < minTime) minTime = s.blockTime;
      // Past the stop point: block times only. One in the window would step back more than the slack: refused above.
      if (past) { afterStop++; continue; }
      if (newestSlot === null) newestSlot = s.slot;
      if (s.err) continue; // a failed transaction moves none of the vault's SOL (the vault, a PDA, never pays fees)
      const r = await read(s.signature);
      link(r.post, s.signature);
      newerPre = r.pre;
      if (r.tx.meta!.err) throw short(`${s.signature} is listed as successful but failed`);
      // Far enough before the window: its balance closes the chain. One merely before the window does not end the walk.
      if (s.blockTime < stopBelow) { past = true; continue; }
      if (s.blockTime < cutoff) continue; // before the window, but within the slack: read on
      // Partial RPC data fails closed (reviewer re-check L1): a vault payment is an inner instruction, so a missing
      // innerInstructions list, or an account index the keys do not cover, could hide one.
      const innerList = r.tx.meta!.innerInstructions;
      if (!Array.isArray(innerList) || !innerList.every((x) => x && Array.isArray(x.instructions))) throw short(`${s.signature} has no inner instruction list`);
      const counted = new Map<string, bigint>();
      // r29 N-1: who owns each token account this transaction names (as the RPC reports it), so SOL sent by the vault
      // into a pocket's token account (wrapped SOL) is refused like any token payment to a pocket.
      const tokOwner = new Map<string, { owner?: string; mint: string }>();
      for (const t of [...(r.tx.meta!.preTokenBalances ?? []), ...(r.tx.meta!.postTokenBalances ?? [])]) { const k = r.keys[t.accountIndex]; if (k) tokOwner.set(k, { owner: t.owner, mint: t.mint }); }
      for (const ix of [...r.tx.transaction.message.instructions, ...innerList.flatMap((x) => x.instructions)]) {
        if (r.keys[ix.programIdIndex] === undefined || !Array.isArray(ix.accounts) || ix.accounts.some((a) => r.keys[a] === undefined)) throw short(`${s.signature} has an instruction whose account index has no key`);
        if (r.keys[ix.programIdIndex] !== SYSTEM || r.keys[ix.accounts[0]!] !== v) continue;
        const d = b58bytes(ix.data);
        if (d.length !== 12 || d[0] !== 2 || d[1] || d[2] || d[3]) continue; // Transfer only
        const tok = tokOwner.get(r.keys[ix.accounts[1]!]!);
        if (tok) {
          if (typeof tok.owner !== "string" || !tok.owner) throw new Error(`the vault sent SOL to token account ${r.keys[ix.accounts[1]!]} in ${s.signature} and its owner is not given: it may be a pocket's, so the budget cannot be counted`);
          pocketTokenRule(tok.owner, tok.mint, want, tradingSet, `vault transaction ${s.signature}`, windowSecs);
        }
        if (!want.has(r.keys[ix.accounts[1]!]!)) continue;
        const to = r.keys[ix.accounts[1]!]!, lamports = new DataView(d.buffer).getBigUint64(4, true);
        payments.push({ signature: s.signature, time: s.blockTime, to, lamports });
        counted.set(to, (counted.get(to) ?? 0n) + lamports);
      }
      // Balance cross-check (L1): a pocket's lamports may not rise in a vault transaction by more than the transfers
      // counted to it. SOL reaching a pocket any other way (another program, a closed account) is refused, not missed.
      for (const [i, k] of r.keys.entries()) {
        if (!want.has(k)) continue;
        const pb = r.tx.meta!.preBalances[i], qb = r.tx.meta!.postBalances[i];
        if (typeof pb !== "number" || typeof qb !== "number") throw short(`${s.signature} does not list pocket ${k}'s balance`);
        if (BigInt(qb) - BigInt(pb) > (counted.get(k) ?? 0n)) throw new Error(`pocket ${k} gained ${BigInt(qb) - BigInt(pb)} lamports in vault transaction ${s.signature}, more than the ${counted.get(k) ?? 0n} counted as System transfers from the vault: SOL reached it another way, so the budget cannot be counted`);
      }
      const pre = new Map((r.tx.meta!.preTokenBalances ?? []).map((t) => [t.accountIndex, BigInt(t.uiTokenAmount.amount)]));
      for (const t of r.tx.meta!.postTokenBalances ?? []) {
        if (BigInt(t.uiTokenAmount.amount) <= (pre.get(t.accountIndex) ?? 0n)) continue;
        // A gain whose owner the RPC does not name could be a pocket's: fail closed.
        if (typeof t.owner !== "string" || !t.owner) throw new Error(`a token account gained ${t.mint} in vault transaction ${s.signature} and its owner is not given: it may be a pocket's, so the budget cannot be counted`);
        pocketTokenRule(t.owner, t.mint, want, tradingSet, `vault transaction ${s.signature}`, windowSecs);
      }
    }
    if (sigs.length < 1000) { if (!past && newerPre !== null && newerPre !== 0n) throw short(`the oldest transaction listed starts with ${newerPre} lamports in the vault, not 0`); break; }
    if (past && afterStop >= 1000) break;
    before = sigs[sigs.length - 1]!.signature;
  }
  const bal = await h.balance(vault, newestSlot ?? 0);
  if ((newestPost ?? 0n) !== bal) throw short(`the vault holds ${bal} lamports, but ${newestPost ?? 0n} after the newest transaction listed`);
  const byPocket = new Map<string, bigint>();
  for (const p of payments) byPocket.set(p.to, (byPocket.get(p.to) ?? 0n) + p.lamports);
  return { used: payments.reduce((a, p) => a + p.lamports, 0n), byPocket, payments };
}

/** SOL that open proposals in the vault's queue would pay to any of `pockets` (refills approved or waiting, not yet
 *  executed), so two refills open at once cannot pass the budget together. `now` is chain time (chainNow). Throws on any read error, a payload whose
 *  hash differs, or an unfinished upload (it cannot be read yet). */
export async function pendingToPockets(conn: AccountReader, config: PublicKey, cfg: Config5View, pockets: PublicKey[], now: number, trading: PublicKey[] = []): Promise<bigint> {
  return [...(await pendingByPocket(conn, config, cfg, pockets, now, trading)).values()].reduce((a, b) => a + b, 0n);
}
const TOKEN_PROGRAMS = [TOKEN_PROGRAM.toBase58(), TOKEN_2022_PROGRAM.toBase58()];
/** reviewer r27 M2: every step of an open proposal, held to the history reader's rule. SOL System transfers to a pocket are
 *  summed; a token transfer's destination is resolved (an ATA made earlier in the same payload, else the token account
 *  read now) and put through pocketTokenRule; a step that cannot be read is refused if it names a pocket, or writes a
 *  token account a pocket owns (by the same rule), or writes an account that does not exist yet and is not made
 *  earlier in the payload (what it becomes cannot be known). A transfer to a destination that cannot be resolved is
 *  refused. `known` lets a reader vouch for other steps (trade-pocket owner steps): it returns the token accounts the
 *  step may pay into and the SOL destinations, or null when the step is not one of its own. */
export type KnownStep = (ix: TransactionInstruction) => { tokenDests: PublicKey[]; solDests: PublicKey[] } | null;
async function scanPayloadForPockets(conn: AccountReader, ixs: TransactionInstruction[], vault: PublicKey, want: Set<string>, trading: Set<string>, where: string, sum: Map<string, bigint>, known?: KnownStep) {
  const made = new Map<string, { owner: string; mint: string }>();
  const tokenOwner = async (k: PublicKey): Promise<{ owner: string; mint: string } | "missing" | "other"> => {
    const m = made.get(k.toBase58());
    if (m) return m;
    const a = await conn.getAccountInfo(k);
    if (!a) return "missing";
    if (!TOKEN_PROGRAMS.includes(a.owner.toBase58()) || a.data.length < 165) return "other";
    return { mint: new PublicKey(a.data.slice(0, 32)).toBase58(), owner: new PublicKey(a.data.slice(32, 64)).toBase58() };
  };
  const tokenDest = async (k: PublicKey, step: string) => {
    const t = await tokenOwner(k);
    if (t === "missing" || t === "other") throw new Error(`${where}, ${step}: pays tokens to ${k.toBase58()}, whose owner cannot be established (${t === "missing" ? "no such account, and not made earlier in the proposal" : "not a token account"}): the open payments to pockets cannot be counted`);
    pocketTokenRule(t.owner, t.mint, want, trading, where);
  };
  for (const [i, ix] of ixs.entries()) {
    const step = `step ${i + 1}`, st = readPayStep(ix, vault);
    if (st?.kind === "sol") {
      if (want.has(st.to.toBase58())) sum.set(st.to.toBase58(), (sum.get(st.to.toBase58()) ?? 0n) + st.amount);
      else { const t = await tokenOwner(st.to); if (t !== "missing" && t !== "other") pocketTokenRule(t.owner, t.mint, want, trading, where); } // r29 N-1: SOL into a pocket's token account (wrapped SOL)
      continue;
    }
    if (st?.kind === "ata") { made.set(ix.keys[1]!.pubkey.toBase58(), { owner: st.owner.toBase58(), mint: st.mint.toBase58() }); continue; }
    if (st?.kind === "token") { await tokenDest(st.to, step); continue; }
    const k = known?.(ix);
    if (k) {
      for (const t of k.tokenDests) await tokenDest(t, step);
      for (const d of k.solDests) if (want.has(d.toBase58())) throw new Error(`${where}, ${step}: moves SOL to pocket ${d.toBase58()} other than by a System transfer: the open payments to pockets cannot be counted`);
      continue;
    }
    if (ix.keys.some((m) => want.has(m.pubkey.toBase58()))) throw new Error(`${where}, ${step}: a step this tool cannot read names pocket ${ix.keys.find((m) => want.has(m.pubkey.toBase58()))!.pubkey.toBase58()}: the open payments to pockets cannot be counted`);
    for (const m of ix.keys.filter((x) => x.isWritable && !x.pubkey.equals(vault))) {
      const t = await tokenOwner(m.pubkey);
      if (t === "missing") throw new Error(`${where}, ${step}: a step this tool cannot read writes ${m.pubkey.toBase58()}, which does not exist yet: what it pays into cannot be established, so the open payments to pockets cannot be counted (refill after it runs or expires)`);
      if (t !== "other") pocketTokenRule(t.owner, t.mint, want, trading, where);
    }
  }
}
/** pendingToPockets, per pocket (address → lamports open to it); a pocket with nothing open is absent. */
export async function pendingByPocket(conn: AccountReader, config: PublicKey, cfg: Config5View, pockets: PublicKey[], now: number, trading: PublicKey[] = [], known?: KnownStep): Promise<Map<string, bigint>> {
  const want = new Set(pockets.map((p) => p.toBase58())), tradingSet = new Set(trading.map((p) => p.toBase58()));
  if (cfg.lastNonce - cfg.head >= 256n) throw new Error("more than 256 proposals in the queue: the open refills cannot be counted");
  const sum = new Map<string, bigint>();
  for (let i = cfg.head; i <= cfg.lastNonce; i++) {
    const p = await fetchProposal5(conn, proposalPda(config, i));
    // Open while now ≤ valid_until: the program expires a proposal only at t > valid_until (execute.rs).
    if (!p || p.lane || p.kind !== KIND_EXEC || p.validUntil < BigInt(now) || p.epoch !== cfg.settingsEpoch) continue;
    if (p.status === STATUS_UPLOADING) throw new Error(`proposal #${i} is still uploading: the open refills cannot be counted until it is finished or cancelled`);
    if (p.status !== STATUS_ACTIVE) continue;
    const payload = await fetchPayload(conn, p.buffer);
    if (!eqBytes(sha256(payload), p.payloadHash)) throw new Error(`proposal #${i}'s buffer is not the payload it commits to`);
    await scanPayloadForPockets(conn, decodeExecPayload5(payload).ixs, cfg.vault, want, tradingSet, `open proposal #${i}`, sum, known);
  }
  return sum;
}

// ---- the pocket's kind, on chain (owner 2026-12-20: "Kind only on chain") ----
// pocket-refill puts one Memo program instruction in the transaction that opens the refill proposal: "pocket:<kind>
// <address>". The kind only, never the pocket's name. It sits beside the vault program's Propose5, not inside the
// payload: a step inside would make the refill class 0 instead of PAYMENT (the program's is_payment lists System
// Transfer, TransferChecked and ATA create only), and the key store would then ask at the desktop for every refill.
// The vault program reads no other instruction of the transaction (propose5 has no instruction introspection), so
// the proposal itself is unchanged. Every device reads the tag from the config's history (chainPockets), so a pocket
// an agent made shows on the site with nothing to paste.
export const MEMO_PROGRAM = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
const POCKET_TAG = /^pocket:(relayer|rent|wallet|card|trading) ([1-9A-HJ-NP-Za-km-z]{32,44})$/;
export const pocketTagText = (kind: PocketKind, address: PublicKey) => `pocket:${kind} ${address.toBase58()}`;
/** The memo instruction (no accounts, so no signer) that tags a refill proposal's transaction with the pocket's kind. */
export const pocketTagIx = (kind: PocketKind, address: PublicKey) =>
  new TransactionInstruction({ programId: MEMO_PROGRAM, keys: [], data: Buffer.from(pocketTagText(kind, address), "utf8") });

export type ChainPocket = { address: string; kind: PocketKind; signature: string };
/** The pocket a transaction tags, or null. It counts only when all of these hold: the transaction succeeded; it holds
 *  the tag as a Memo instruction; and the vault program's Propose5 on `config` in the same transaction opened an EXEC
 *  proposal whose whole payload is inline and pays the tagged address with a System transfer from `vault`. Propose5
 *  succeeds only for a proposer on the vault's list, so a stranger cannot tag a vault's pockets: anyone can write a
 *  memo naming the config, but not one that opens a proposal of this vault. */
export function readPocketTag(tx: RawTx, config: PublicKey, vault: PublicKey, program: PublicKey = PROGRAM_ID): ChainPocket | null {
  if (!tx.meta || tx.meta.err) return null;
  const keys = [...tx.transaction.message.accountKeys, ...(tx.meta.loadedAddresses?.writable ?? []), ...(tx.meta.loadedAddresses?.readonly ?? [])];
  const paid = new Set<string>();
  let tag: RegExpExecArray | null = null, proposed = false;
  for (const ix of tx.transaction.message.instructions) {
    const prog = keys[ix.programIdIndex];
    let d: Uint8Array;
    try { d = b58bytes(ix.data); } catch { return null; }
    if (prog === MEMO_PROGRAM.toBase58()) {
      const t = POCKET_TAG.exec(Buffer.from(d).toString("utf8"));
      if (!t || tag) return null; // one tag per transaction
      tag = t;
    } else if (prog === program.toBase58() && d[0] === IX5.PROPOSE5) {
      // kind u8 ‖ idx u64 ‖ validUntil i64 ‖ payloadLen u32 ‖ finalize u8 ‖ inline (instructions.ts propose5Ix)
      if (d.length < 23 || d[1] !== KIND_EXEC || keys[ix.accounts[1]!] !== config.toBase58()) continue;
      const len = new DataView(d.buffer, d.byteOffset, d.byteLength).getUint32(18, true), inline = d.subarray(23);
      if (d[22] !== 1 || inline.length !== len) continue;
      let v: ReturnType<typeof decodeExecPayload5>;
      try { v = decodeExecPayload5(inline); } catch { continue; }
      for (const s of v.ixs) {
        if (s.programId.equals(SYSTEM_KEY) && s.data.length === 12 && s.data[0] === 2 && s.keys.length === 2 && s.keys[0]!.pubkey.equals(vault)) paid.add(s.keys[1]!.pubkey.toBase58());
      }
      proposed = true;
    }
  }
  if (!tag || !proposed || !paid.has(tag[2]!)) return null;
  return { kind: tag[1] as PocketKind, address: tag[2]!, signature: "" };
}
const SYSTEM_KEY = new PublicKey(SYSTEM);
/** The pockets tagged in the config's history, newest tag first, one per address (its newest tag). Reads at most
 *  `maxPages` pages of 1,000 signatures and only the transactions whose memo (as the RPC lists it) is a pocket tag. */
export async function chainPockets(h: Pick<HistoryReader, "signatures" | "transaction">, config: PublicKey, vault: PublicKey, maxPages = 3, program: PublicKey = PROGRAM_ID): Promise<ChainPocket[]> {
  const out = new Map<string, ChainPocket>();
  let before: string | undefined;
  for (let page = 0; page < maxPages; page++) {
    const sigs = await h.signatures(config, before);
    for (const s of sigs) {
      // The RPC lists memos as "[<length>] <text>", several joined by "; ".
      if (s.err || !s.memo || !/(^|\] )pocket:[a-z]+ [1-9A-HJ-NP-Za-km-z]{32,44}($|;)/.test(s.memo)) continue;
      const tx = await h.transaction(s.signature);
      const p = tx ? readPocketTag(tx, config, vault, program) : null;
      if (p && !out.has(p.address)) out.set(p.address, { ...p, signature: s.signature });
    }
    if (sigs.length < 1000) break;
    before = sigs[sigs.length - 1]!.signature;
  }
  return [...out.values()];
}
