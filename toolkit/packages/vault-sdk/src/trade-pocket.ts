// Trading pocket tooling, vault side and trader side (V7; research/trading-pocket.md R2.8). The pocket program
// (trade-pocket, /tmp/v7-r4/trade-pocket src/lib.rs at 8cb5d74) holds SPL Token accounts whose token owner is its PDA
// `auth`. The OWNER (a V6 vault) creates it, lists venues, sets the trading key, the price check and daily limits,
// deposits, withdraws, sweeps, rescues and closes, each as an ordinary exec proposal; the TRADING KEY (a hot key) may only
// TRADE through a listed venue (value must stay in the pocket's own accounts) and switch itself off (REVOKE_SELF).
//
// A trading pocket is NOT a hot pocket (pockets.ts): it is funded with tokens through these proposals, never with the
// SOL refill tool. The program id is always a setting (settings "tradePocket": { "program": ... }), never built in.
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { ASSOCIATED_TOKEN_PROGRAM, MAX_IX, NATIVE_MINT, SYSTEM_PROGRAM, TOKEN_2022_PROGRAM, TOKEN_PROGRAM } from "./constants.ts";
import { cat, dv, eqBytes, u16, u32, u64, u8 } from "./bytes.ts";
import { ataAddress, encodeExecPayload5 } from "./payload.ts";

export const TP_IX = { INIT: 0, SET_VENUES: 1, SET_TRADER: 2, REVOKE: 3, DEPOSIT: 4, WITHDRAW: 5, TRADE: 6, SET_RISK: 7, SET_FEED: 8, REVOKE_SELF: 9, SWEEP: 10, CLOSE: 11, RESCUE: 12 } as const;
/** The program's error numbers (lib.rs PocketError), for messages. */
export const TP_ERRORS: Record<number, string> = {
  6000: "NotOwner", 6001: "NotTrader", 6002: "Revoked", 6003: "VenueNotAllowed", 6004: "VenueForbidden", 6005: "BadPocket", 6006: "BadAuth",
  6007: "BadTokenAccount", 6008: "NotRegistered", 6009: "AccountsMismatch", 6010: "TooManyIn", 6011: "OutputShort", 6012: "OtherAccountFell",
  6013: "AccountChanged", 6014: "AuthChanged", 6015: "BadData", 6016: "OracleMissing", 6017: "OracleBad", 6018: "OracleStale", 6019: "PriceDeviation",
  6020: "MathOverflow", 6021: "DailyNotional", 6022: "DailyLoss", 6023: "NativeMismatch", 6024: "Unpriced",
};
/** Plain words for the errors a trading key meets most (trader tool messages). */
export const TP_ERROR_WORDS: Record<number, string> = {
  6001: "this key is not the pocket's trading key", 6002: "the pocket's trading key is revoked: only the owner's vote sets a key again",
  6003: "the venue is not on the pocket's list (the owner's vote adds venues)",
  6010: "the venue would take more than max-in from the sold account", 6011: "the venue would pay less than min-out into the bought account",
  6018: "the price is too old, or published more than 10 s ahead of the chain clock: try again with a fresh price update",
  6019: "the trade loses more against the oracle price than the owner allows",
  6021: "the daily value-traded limit would be passed", 6022: "the daily loss limit would be passed",
  6023: "a wrapped-SOL pocket account is out of sync (SOL sent to it is not yet in its token amount), or the trade moved SOL outside the token amounts: sync it first (this tool adds SyncNative before every trade) and check the venue instruction",
  6024: "the price check is off and the owner has not allowed trading without it: the owner sets a price check (trade-pocket-risk)",
};
/** The program (eb872ed, r27 M1) is at this many seconds of future publish time on a price. */
export const TP_MAX_FUTURE_SECS = 10;
export const TP_MAX_VENUES = 8, TP_MAX_ACCOUNTS = 8;
// State layout (lib.rs).
const DISC = new TextEncoder().encode("TPOCKET1");
const S_OWNER = 8, S_TRADER = 40, S_AUTH = 72, S_AUTH_BUMP = 104, S_BUMP = 105, S_NVEN = 106, S_NACC = 107, S_ID = 108, S_VENUES = 140;
const S_ACCOUNTS = S_VENUES + 32 * TP_MAX_VENUES, S_MAX_AGE = S_ACCOUNTS + 32 * TP_MAX_ACCOUNTS, S_MAX_DEV = S_MAX_AGE + 4;
const S_DAY_NOTIONAL = S_MAX_DEV + 2, S_DAY_LOSS = S_DAY_NOTIONAL + 8, S_RISK_FLAGS = S_DAY_LOSS + 8, S_FEEDS = S_RISK_FLAGS + 1, FEED_LEN = 66;
const S_BINS = S_FEEDS + FEED_LEN * TP_MAX_ACCOUNTS, NBINS = 25, BIN_LEN = 24;
export const TP_POCKET_LEN = S_BINS + BIN_LEN * NBINS; // 1,803
export const FEED_NONE = 0, FEED_PYTH_V2 = 1;
/** Pyth Solana Receiver, the owner the program requires of a price account (oracle.rs PYTH_RECEIVER). */
export const PYTH_RECEIVER = new PublicKey("rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ");
export const PYTH_V2_DISC = Uint8Array.of(34, 241, 35, 99, 157, 126, 244, 205);
/** Pyth push oracle (lib.rs PYTH_PUSH_ORACLE): SET_FEED kind 1 requires the price account to be its PDA [0u16 LE, feed id]. */
export const PYTH_PUSH_ORACLE = new PublicKey("pythWSnswVUd12oZpeFP8e9CVaEqJg25g1Vtc2biRsT");
/** The push oracle's price account for a feed (shard 0), the only one SET_FEED accepts. */
export const pythPushAccount = (feedId: Uint8Array) => PublicKey.findProgramAddressSync([Buffer.from([0, 0]), Buffer.from(feedId)], PYTH_PUSH_ORACLE)[0];

// ---- ids, addresses ----
/** A pocket id is 32 bytes; here a name of 1-32 printable ASCII characters, zero padded, so it reads back on chain
 *  (r28 L-6: no bidirectional or zero-width characters that could make a dialog read differently). */
export function pocketId(name: string): Uint8Array {
  const b = new TextEncoder().encode(name);
  if (!b.length || b.length > 32 || !/^[\x20-\x7e]+$/.test(name)) throw new Error("a trading pocket name is 1 to 32 printable ASCII characters");
  const id = new Uint8Array(32); id.set(b); return id;
}
export function idName(id: Uint8Array): string {
  let n = id.length; while (n > 0 && id[n - 1] === 0) n--;
  const s = new TextDecoder("utf-8", { fatal: false }).decode(id.subarray(0, n));
  return n && /^[\x20-\x7e]+$/.test(s) ? s : `0x${Buffer.from(id).toString("hex")}`;
}
export type PocketRef = { program: PublicKey; owner: PublicKey; id: Uint8Array };
export function tradePocketPdas(r: PocketRef) {
  if (r.id.length !== 32) throw new Error("a pocket id is 32 bytes");
  const [state, stateBump] = PublicKey.findProgramAddressSync([Buffer.from("pocket"), r.owner.toBuffer(), Buffer.from(r.id)], r.program);
  const [auth, authBump] = PublicKey.findProgramAddressSync([Buffer.from("auth"), state.toBuffer()], r.program);
  return { state, stateBump, auth, authBump };
}
/** The pocket's token account for a mint: auth's associated token account (classic SPL Token only; the program refuses
 *  Token-2022). No one holds a keypair for it. */
export const pocketAta = (auth: PublicKey, mint: PublicKey) => ataAddress(auth, mint, TOKEN_PROGRAM);

// ---- the risk settings (SET_RISK) ----
/** SET_RISK flag bits (lib.rs RISK_*): every unbounded setting is named, never implied by a 0. */
export const RISK_UNPRICED_OK = 1, RISK_NO_NOTIONAL_LIMIT = 2, RISK_NO_LOSS_LIMIT = 4, RISK_FLAGS_ALL = 7;
export type Risk = { maxAgeSecs: number; maxDevBps: number; dayNotional: bigint; dayLoss: bigint; flags: number };
/** Price check off and trading refused (Unpriced): the state of a fresh pocket. */
export const RISK_OFF: Risk = { maxAgeSecs: 0, maxDevBps: 0, dayNotional: 0n, dayLoss: 0n, flags: 0 };
/** Whether the trading key may trade at all under `r` (the program refuses TRADE with the check off unless flag 1). */
export const riskTradable = (r: Risk) => r.maxAgeSecs > 0 || (r.flags & RISK_UNPRICED_OK) !== 0;
/** The open settings in words, each one the program only accepts with its flag (the ⚠ list). */
export function riskOpen(r: Risk): string[] {
  if (r.maxAgeSecs === 0) return r.flags & RISK_UNPRICED_OK ? ["trading without a price check"] : [];
  return [...(r.dayNotional === 0n ? ["no daily volume limit"] : []), ...(r.dayLoss === 0n ? ["no daily loss limit"] : [])];
}
/** The program's SET_RISK rules (lib.rs set_risk), so a step that reads is one the program accepts. */
export function checkRisk(r: Risk) {
  if (!Number.isInteger(r.flags) || r.flags < 0 || r.flags > 0xff || (r.flags & ~RISK_FLAGS_ALL) !== 0) throw new Error("risk flags: only 1 (trading without a price check), 2 (no daily volume limit), 4 (no daily loss limit)");
  if (!Number.isInteger(r.maxAgeSecs) || r.maxAgeSecs < 0 || r.maxAgeSecs > 0xffff_ffff) throw new Error("max age: whole seconds, 0 (check off) to 2^32-1");
  if (!Number.isInteger(r.maxDevBps) || r.maxDevBps < 0 || r.maxDevBps > 10_000) throw new Error("max deviation: 0 to 10,000 bps");
  for (const [k, v] of [["daily notional", r.dayNotional], ["daily loss", r.dayLoss]] as const) if (v < 0n || v >= 1n << 64n) throw new Error(`${k}: 0 (none) to 2^64-1 millionths of the quote currency`);
  if (r.maxAgeSecs === 0 && (r.dayNotional !== 0n || r.dayLoss !== 0n)) throw new Error("daily limits need the price check on (max age above 0): the program refuses them otherwise");
  if (r.maxAgeSecs > 0 && r.dayNotional === 0n && !(r.flags & RISK_NO_NOTIONAL_LIMIT)) throw new Error("no daily volume limit must be said (flag 2): the program refuses a 0 without it");
  if (r.maxAgeSecs > 0 && r.dayLoss === 0n && !(r.flags & RISK_NO_LOSS_LIMIT)) throw new Error("no daily loss limit must be said (flag 4): the program refuses a 0 without it");
}
const riskBytes = (r: Risk) => { checkRisk(r); return cat(u32(r.maxAgeSecs), u16(r.maxDevBps), u64(r.dayNotional), u64(r.dayLoss), u8(r.flags)); };
/** Micro-quote amounts (6 decimals) in words: 500000000 → "500 (quote)". */
export const microWords = (v: bigint, quote = "quote") => (v === 0n ? "no limit" : `${v / 1_000_000n}${v % 1_000_000n ? `.${(v % 1_000_000n).toString().padStart(6, "0").replace(/0+$/, "")}` : ""} ${quote}`);
export function riskWords(r: Risk, quote = "quote"): string {
  if (r.maxAgeSecs === 0) return r.flags & RISK_UNPRICED_OK ? "price check OFF: ⚠ trading without a price check (no daily limits)" : "price check OFF: trading is refused until the owner sets a price check";
  const lim = (v: bigint, none: string) => (v === 0n ? `⚠ ${none}` : microWords(v, quote));
  return `price check ON (price at most ${r.maxAgeSecs} s old, a trade may lose at most ${r.maxDevBps / 100}% against it); daily value traded: ${lim(r.dayNotional, "no daily volume limit")}; daily loss: ${lim(r.dayLoss, "no daily loss limit")} (rolling 24 h, chain clock)`;
}
/** What a new risk setting widens against the current one (each a phrase); [] when it only tightens or keeps. */
export function riskWidens(was: Risk, now: Risk): string[] {
  const w: string[] = [];
  if (!riskTradable(now)) return w; // trading refused: nothing can widen
  const lim = (a: bigint, b: bigint) => (b === 0n ? a !== 0n : a !== 0n && b > a); // 0 = none
  if (!riskTradable(was) && riskTradable(now)) w.push("lets the trading key trade again (it was refused: price check off)");
  if (was.maxAgeSecs !== 0 && now.maxAgeSecs === 0 && riskTradable(now)) w.push("turns the price check OFF and lets trading go on without it");
  if (was.maxAgeSecs !== 0 && now.maxAgeSecs > was.maxAgeSecs) w.push(`accepts older prices (${was.maxAgeSecs} s → ${now.maxAgeSecs} s)`);
  if (now.maxAgeSecs !== 0 && now.maxDevBps > was.maxDevBps && was.maxAgeSecs !== 0) w.push(`allows a bigger loss per trade (${was.maxDevBps} → ${now.maxDevBps} bps)`);
  if (lim(was.dayNotional, now.dayNotional)) w.push(`raises the daily value traded (${microWords(was.dayNotional)} → ${microWords(now.dayNotional)})`);
  if (lim(was.dayLoss, now.dayLoss)) w.push(`raises the daily loss limit (${microWords(was.dayLoss)} → ${microWords(now.dayLoss)})`);
  return w;
}

// ---- price feeds (SET_FEED), and the feed table ----
export type Feed = { kind: number; decimals: number; account: PublicKey; feedId: Uint8Array };
/** One row of the settings' feed table: a Pyth push-feed account for a mint. `symbol` is "BASE/QUOTE", e.g. SOL/USD. */
export type FeedRow = { mint: PublicKey; symbol: string; quote: string; account: PublicKey; feedId: Uint8Array };
/** The settings' "tradePocket.feeds" list: [{ mint, symbol: "SOL/USD", account, feedId: 64 hex }]. Throws on anything
 *  malformed or a mint listed twice. No feed is built in: the owner picks them (and the CLI checks each on chain). */
export function parseFeedTable(raw: unknown): FeedRow[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) throw new Error(`"tradePocket.feeds" is not a list`);
  const seen = new Set<string>();
  return raw.map((x, i) => {
    const at = `feed ${i + 1}`, o = (x ?? {}) as Record<string, unknown>;
    const key = (k: string) => { try { return new PublicKey(String(o[k])); } catch { throw new Error(`${at}: ${k} is not an address`); } };
    const mint = key("mint"), account = key("account");
    if (typeof o.symbol !== "string" || !/^[A-Za-z0-9.]{1,12}\/[A-Za-z]{1,8}$/.test(o.symbol)) throw new Error(`${at}: symbol is BASE/QUOTE, e.g. SOL/USD`);
    if (typeof o.feedId !== "string" || !/^(0x)?[0-9a-fA-F]{64}$/.test(o.feedId)) throw new Error(`${at}: feedId is 32 bytes of hex`);
    if (seen.has(mint.toBase58())) throw new Error(`${at}: mint ${mint.toBase58()} is listed twice`);
    seen.add(mint.toBase58());
    const feedId = Uint8Array.from(Buffer.from(o.feedId.replace(/^0x/, ""), "hex"));
    if (!account.equals(pythPushAccount(feedId))) throw new Error(`${at}: account is not the Pyth push-oracle account of this feed id (${pythPushAccount(feedId).toBase58()}), the only one the program accepts`);
    return { mint, symbol: o.symbol, quote: o.symbol.split("/")[1]!.toUpperCase(), account, feedId };
  });
}
/** The settings' "tradePocket.venues": { "<program id>": "<name>" }. Names are 1-32 printable ASCII characters (r28
 *  L-6: they reach the approval dialog). Throws on anything else. */
export function parseVenueNames(raw: unknown): Map<string, string> {
  const m = new Map<string, string>();
  if (raw === undefined) return m;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error(`"tradePocket.venues" is not an object of program id → name`);
  for (const [k, v] of Object.entries(raw)) {
    let id: string;
    try { id = new PublicKey(k).toBase58(); } catch { throw new Error(`tradePocket.venues: ${k} is not an address`); }
    if (typeof v !== "string" || v.length > 32 || !/^[\x20-\x7e]+$/.test(v)) throw new Error(`tradePocket.venues: the name for ${id} is 1 to 32 printable ASCII characters`);
    m.set(id, v);
  }
  return m;
}
/** The feeds for a pocket's mints, in order. Refused when a mint has no row, or the rows' quote currencies differ: the
 *  program compares values across tokens, so every feed of one pocket must be priced in the same currency. */
export function pickFeeds(table: FeedRow[], mints: PublicKey[]): FeedRow[] {
  const rows = mints.map((m) => { const r = table.find((x) => x.mint.equals(m)); if (!r) throw new Error(`no price feed in the table for mint ${m.toBase58()}`); return r; });
  const quotes = [...new Set(rows.map((r) => r.quote))];
  if (quotes.length > 1) throw new Error(`the feeds are priced in different currencies (${rows.map((r) => r.symbol).join(", ")}): one pocket's feeds must all share one quote currency`);
  return rows;
}
/** r28 L-2: the quote currency of the pockets a proposal touches, from their own feeds (the pockets' feeds now, and the
 *  SET_FEED steps in the proposal) matched against the feed table: one currency, else "quote" (none known) or the
 *  currencies found joined by "/" (mixed: the program refuses to compare them, the words say so). */
export function tpQuote(table: FeedRow[], states: TradePocketState[], ixs: TransactionInstruction[] = [], program?: PublicKey): string {
  const accts: { account: PublicKey; feedId: Uint8Array }[] = states.flatMap((s) => s.feeds.filter((f) => f.kind !== FEED_NONE));
  for (const ix of ixs) {
    const d = new Uint8Array(ix.data);
    if (program && ix.programId.equals(program) && d[0] === TP_IX.SET_FEED && d.length === 67 && d[2] === FEED_PYTH_V2) accts.push({ account: new PublicKey(d.slice(3, 35)), feedId: d.slice(35, 67) });
  }
  const q = [...new Set(accts.map((a) => table.find((r) => r.account.equals(a.account) && eqBytes(r.feedId, a.feedId))?.quote).filter((x): x is string => !!x))];
  return q.length === 1 ? q[0]! : q.length ? q.join("/") : "quote";
}
export type PythPrice = { feedId: Uint8Array; price: bigint; conf: bigint; expo: number; publishTime: bigint };
/** A Pyth PriceUpdateV2 account checked as the program checks it at TRADE (oracle.rs), less the age (that needs the
 *  chain clock): owner, discriminator, length, Full verification, feed id, price above 0. Throws with the reason. */
export function readPythAccount(acc: { data: Uint8Array; owner: PublicKey } | null, feedId: Uint8Array): PythPrice {
  if (!acc) throw new Error("the price account does not exist");
  if (!acc.owner.equals(PYTH_RECEIVER)) throw new Error(`the price account is owned by ${acc.owner.toBase58()}, not the Pyth receiver`);
  const d = acc.data;
  if (d.length < 133 || !eqBytes(d.subarray(0, 8), PYTH_V2_DISC)) throw new Error("the price account is not a Pyth PriceUpdateV2");
  if (d[40] !== 1) throw new Error("the price account is not fully verified (Full)");
  if (!eqBytes(d.subarray(41, 73), feedId)) throw new Error("the price account holds another feed id");
  const v = dv(d), price = v.getBigInt64(73, true);
  if (price <= 0n) throw new Error("the price account's price is not above 0");
  return { feedId: d.slice(41, 73), price, conf: v.getBigUint64(81, true), expo: v.getInt32(89, true), publishTime: v.getBigInt64(93, true) };
}
/** oracle.rs value_micro: `amount` base units at price × 10^expo quote per whole token, in millionths of the quote;
 *  `up` rounds up (what the pocket gives), else down (what it gets). */
export function valueMicro(amount: bigint, price: bigint, expo: number, decimals: number, up: boolean): bigint {
  const v = amount * price, e = expo + 6 - decimals;
  if (e >= 0) return v * 10n ** BigInt(e);
  const d = 10n ** BigInt(-e);
  return up ? (v + d - 1n) / d : v / d;
}

// ---- the state account ----
export type Bucket = { hour: bigint; given: bigint; shortfall: bigint };
export type TradePocketState = {
  owner: PublicKey; trader: PublicKey | null; revoked: boolean; auth: PublicKey; authBump: number; bump: number; id: Uint8Array; name: string;
  venues: PublicKey[]; accounts: PublicKey[]; risk: Risk; feeds: Feed[]; buckets: Bucket[];
};
export function decodeTradePocket(data: Uint8Array): TradePocketState {
  if (data.length !== TP_POCKET_LEN || !eqBytes(data.subarray(0, 8), DISC)) throw new Error("not a trading pocket state account");
  const v = dv(data), k = (o: number) => new PublicKey(data.slice(o, o + 32));
  const nv = data[S_NVEN]!, na = data[S_NACC]!;
  if (nv > TP_MAX_VENUES || na > TP_MAX_ACCOUNTS) throw new Error("a trading pocket with too many venues or accounts");
  const traderBytes = data.subarray(S_TRADER, S_TRADER + 32), revoked = traderBytes.every((b) => b === 0), id = data.slice(S_ID, S_ID + 32);
  return {
    owner: k(S_OWNER), trader: revoked ? null : k(S_TRADER), revoked, auth: k(S_AUTH), authBump: data[S_AUTH_BUMP]!, bump: data[S_BUMP]!, id, name: idName(id),
    venues: Array.from({ length: nv }, (_, i) => k(S_VENUES + 32 * i)), accounts: Array.from({ length: na }, (_, i) => k(S_ACCOUNTS + 32 * i)),
    risk: { maxAgeSecs: v.getUint32(S_MAX_AGE, true), maxDevBps: v.getUint16(S_MAX_DEV, true), dayNotional: v.getBigUint64(S_DAY_NOTIONAL, true), dayLoss: v.getBigUint64(S_DAY_LOSS, true), flags: data[S_RISK_FLAGS]! },
    feeds: Array.from({ length: na }, (_, i) => { const o = S_FEEDS + FEED_LEN * i; return { kind: data[o]!, decimals: data[o + 1]!, account: k(o + 2), feedId: data.slice(o + 34, o + 66) }; }),
    buckets: Array.from({ length: NBINS }, (_, b) => { const o = S_BINS + BIN_LEN * b; return { hour: v.getBigUint64(o, true), given: v.getBigUint64(o + 8, true), shortfall: v.getBigUint64(o + 16, true) }; }),
  };
}
/** The rolling 24 h figures exactly as TRADE adds them up (record_and_limit): every bucket whose hour + 24 ≥ the hour of
 *  `nowSecs` (chain clock). Saturating, as on chain. */
export function usedInWindow(s: Pick<TradePocketState, "buckets">, nowSecs: number | bigint): { given: bigint; shortfall: bigint } {
  const MAX = (1n << 64n) - 1n, hour = (BigInt(nowSecs) < 0n ? 0n : BigInt(nowSecs)) / 3600n;
  let given = 0n, shortfall = 0n;
  for (const b of s.buckets) if (b.hour + 24n >= hour) { given += b.given; shortfall += b.shortfall; }
  return { given: given > MAX ? MAX : given, shortfall: shortfall > MAX ? MAX : shortfall };
}

// ---- instruction builders (owner = the vault in a proposal; the program checks the signer) ----
const meta = (pubkey: PublicKey, isSigner: boolean, isWritable: boolean) => ({ pubkey, isSigner, isWritable });
const ix = (program: PublicKey, keys: ReturnType<typeof meta>[], data: Uint8Array) => new TransactionInstruction({ programId: program, keys, data: Buffer.from(data) });
function venuesOk(program: PublicKey, venues: PublicKey[]) {
  if (venues.length > TP_MAX_VENUES) throw new Error(`at most ${TP_MAX_VENUES} venues`);
  for (const [i, v] of venues.entries()) {
    if (v.equals(program) || v.equals(TOKEN_PROGRAM) || v.equals(TOKEN_2022_PROGRAM) || v.equals(SYSTEM_PROGRAM)) throw new Error(`${v.toBase58()} may not be a venue (this program, a token program or the System program)`);
    if (venues.slice(0, i).some((w) => w.equals(v))) throw new Error(`venue ${v.toBase58()} is listed twice`);
  }
}
export function tpInitIx(r: PocketRef, o: { payer: PublicKey; trader: PublicKey; venues: PublicKey[]; accounts: PublicKey[] }) {
  const { state, auth } = tradePocketPdas(r);
  venuesOk(r.program, o.venues);
  if (o.trader.equals(PublicKey.default)) throw new Error("a trading key is needed");
  if (!o.accounts.length || o.accounts.length > TP_MAX_ACCOUNTS) throw new Error(`1 to ${TP_MAX_ACCOUNTS} token accounts`);
  return ix(r.program, [meta(state, false, true), meta(r.owner, true, false), meta(o.payer, true, true), meta(auth, false, false), meta(SYSTEM_PROGRAM, false, false),
    ...o.accounts.map((a) => meta(a, false, false))], cat(u8(TP_IX.INIT), r.id, o.trader.toBytes(), ...o.venues.map((v) => v.toBytes())));
}
const ownerIx = (r: PocketRef, op: number, data: Uint8Array = new Uint8Array(), extra: ReturnType<typeof meta>[] = [], stateWritable = true) =>
  ix(r.program, [meta(tradePocketPdas(r).state, false, stateWritable), meta(r.owner, true, false), ...extra], cat(u8(op), data));
export const tpSetVenuesIx = (r: PocketRef, venues: PublicKey[]) => { venuesOk(r.program, venues); return ownerIx(r, TP_IX.SET_VENUES, cat(...venues.map((v) => v.toBytes()))); };
export const tpSetTraderIx = (r: PocketRef, trader: PublicKey) => { if (trader.equals(PublicKey.default)) throw new Error("a trading key is needed (revoke clears it)"); return ownerIx(r, TP_IX.SET_TRADER, trader.toBytes()); };
export const tpRevokeIx = (r: PocketRef) => ownerIx(r, TP_IX.REVOKE);
export const tpSetRiskIx = (r: PocketRef, risk: Risk) => ownerIx(r, TP_IX.SET_RISK, riskBytes(risk));
export function tpSetFeedIx(r: PocketRef, o: { index: number; tokenAccount: PublicKey; mint: PublicKey; kind: number; account: PublicKey; feedId: Uint8Array }) {
  if (!Number.isInteger(o.index) || o.index < 0 || o.index >= TP_MAX_ACCOUNTS) throw new Error("feed index out of range");
  if (o.kind !== FEED_NONE && o.kind !== FEED_PYTH_V2) throw new Error("feed kind is 0 (none) or 1 (Pyth PriceUpdateV2)");
  if (o.feedId.length !== 32) throw new Error("a feed id is 32 bytes");
  if (o.kind === FEED_PYTH_V2 && !o.account.equals(pythPushAccount(o.feedId))) throw new Error(`price account ${o.account.toBase58()} is not the Pyth push-oracle account of this feed (${pythPushAccount(o.feedId).toBase58()}): the program refuses it`);
  return ownerIx(r, TP_IX.SET_FEED, cat(u8(o.index), u8(o.kind), o.account.toBytes(), o.feedId), [meta(o.tokenAccount, false, false), meta(o.mint, false, false)]);
}
const amt = (a: bigint) => { if (a <= 0n || a >= 1n << 64n) throw new Error("an amount above 0 and below 2^64"); return u64(a); };
export const tpDepositIx = (r: PocketRef, o: { source: PublicKey; dest: PublicKey; amount: bigint }) =>
  ownerIx(r, TP_IX.DEPOSIT, amt(o.amount), [meta(o.source, false, true), meta(o.dest, false, true), meta(TOKEN_PROGRAM, false, false)], false);
export const tpWithdrawIx = (r: PocketRef, o: { source: PublicKey; dest: PublicKey; amount: bigint }) =>
  ownerIx(r, TP_IX.WITHDRAW, amt(o.amount), [meta(o.source, false, true), meta(o.dest, false, true), meta(tradePocketPdas(r).auth, false, false), meta(TOKEN_PROGRAM, false, false)], false);
export const tpSweepIx = (r: PocketRef, dest: PublicKey) =>
  ownerIx(r, TP_IX.SWEEP, undefined, [meta(tradePocketPdas(r).auth, false, true), meta(dest, false, true), meta(SYSTEM_PROGRAM, false, false)], false);
/** CLOSE (8cb5d74): the registered accounts in order, then one destination token account per account (same order and
 *  mint) that takes its whole balance; then every account, auth and the state are closed, all rent to `dest`. */
export function tpCloseIx(r: PocketRef, dest: PublicKey, accounts: PublicKey[], outs: PublicKey[]) {
  if (!accounts.length || outs.length !== accounts.length) throw new Error("one destination token account per registered account");
  return ownerIx(r, TP_IX.CLOSE, undefined, [meta(dest, false, true), meta(tradePocketPdas(r).auth, false, true), meta(TOKEN_PROGRAM, false, false), meta(SYSTEM_PROGRAM, false, false),
    ...accounts.map((a) => meta(a, false, true)), ...outs.map((a) => meta(a, false, true))]);
}
/** RESCUE (12): TransferChecked of `amount` out of any token account whose token owner is the pocket's auth (one someone
 *  else made for it, which TRADE refuses), classic SPL Token or Token-2022, into `dest`. No extra (transfer hook) accounts. */
export function tpRescueIx(r: PocketRef, o: { source: PublicKey; mint: PublicKey; dest: PublicKey; tokenProgram: PublicKey; amount: bigint }) {
  if (!o.tokenProgram.equals(TOKEN_PROGRAM) && !o.tokenProgram.equals(TOKEN_2022_PROGRAM)) throw new Error("the token program is SPL Token or Token-2022");
  return ownerIx(r, TP_IX.RESCUE, amt(o.amount), [meta(o.source, false, true), meta(o.mint, false, false), meta(o.dest, false, true), meta(tradePocketPdas(r).auth, false, false), meta(o.tokenProgram, false, false)], false);
}
/** ATA CreateIdempotent paid by `payer` (the vault), classic SPL Token unless `tokenProgram`: the shape readPayStep reads as "ata". */
export const ataCreateIx = (payer: PublicKey, owner: PublicKey, mint: PublicKey, tokenProgram = TOKEN_PROGRAM) => new TransactionInstruction({ programId: ASSOCIATED_TOKEN_PROGRAM, data: Buffer.from([1]), keys: [
  meta(payer, true, true), meta(ataAddress(owner, mint, tokenProgram), false, true), meta(owner, false, false), meta(mint, false, false), meta(SYSTEM_PROGRAM, false, false), meta(tokenProgram, false, false)] });

// ---- trader side ----
export const tpRevokeSelfIx = (program: PublicKey, state: PublicKey, trader: PublicKey) => ix(program, [meta(state, false, true), meta(trader, true, false)], u8(TP_IX.REVOKE_SELF));
/** TRADE around one venue instruction: state, trading key, auth, venue program, the registered accounts in order, the two
 *  price accounts (sold token's, bought token's) when the price check is on, then the venue's accounts as given. The
 *  pocket signs for auth inside the call, so auth is never a signer here; no other account may ask to sign but the
 *  trading key. Checked against the state read now: venue listed, trading key set and the one given, indexes, feeds. */
export function tpTradeIx(program: PublicKey, state: PublicKey, s: TradePocketState, o: { trader: PublicKey; venueIx: TransactionInstruction; iIn: number; iOut: number; maxIn: bigint; minOut: bigint }) {
  if (s.revoked || !s.trader) throw new Error("the pocket's trading key is revoked: trading is off until the owner sets a key");
  if (!riskTradable(s.risk)) throw new Error(`${TP_ERROR_WORDS[6024]} (Unpriced)`);
  if (!s.trader.equals(o.trader)) throw new Error(`this key ${o.trader.toBase58()} is not the pocket's trading key ${s.trader.toBase58()}`);
  if (!s.venues.some((v) => v.equals(o.venueIx.programId))) throw new Error(`venue ${o.venueIx.programId.toBase58()} is not on the pocket's list (the owner's vote adds venues)`);
  const n = s.accounts.length;
  if (!Number.isInteger(o.iIn) || !Number.isInteger(o.iOut) || o.iIn < 0 || o.iOut < 0 || o.iIn >= n || o.iOut >= n || o.iIn === o.iOut) throw new Error(`in and out are two different account indexes below ${n}`);
  if (o.minOut < 1n) throw new Error("min-out is at least 1");
  const venueKeys = o.venueIx.keys.map((k) => {
    if (k.isSigner && !k.pubkey.equals(s.auth) && !k.pubkey.equals(o.trader)) throw new Error(`the venue instruction asks ${k.pubkey.toBase58()} to sign: only the trading key signs a trade`);
    return meta(k.pubkey, k.pubkey.equals(s.auth) ? false : k.isSigner, k.isWritable);
  });
  const check = s.risk.maxAgeSecs > 0, oracles: PublicKey[] = [];
  if (check) for (const i of [o.iIn, o.iOut]) {
    if (s.feeds[i]!.kind === FEED_NONE) throw new Error(`the price check is on and token account ${i} has no price feed: the program refuses this trade`);
    oracles.push(s.feeds[i]!.account);
  }
  return ix(program, [meta(state, false, check), meta(o.trader, true, false), meta(s.auth, false, false), meta(o.venueIx.programId, false, false),
    ...s.accounts.map((a) => meta(a, false, true)), ...oracles.map((a) => meta(a, false, false)), ...venueKeys],
  cat(u8(TP_IX.TRADE), u8(o.iIn), u8(o.iOut), amt(o.maxIn), u64(o.minOut), new Uint8Array(o.venueIx.data)));
}

/** SPL Token SyncNative (17) on a wrapped-SOL account: brings its token amount up to its lamports less the reserve.
 *  Permissionless. */
export const syncNativeIx = (account: PublicKey) => new TransactionInstruction({ programId: TOKEN_PROGRAM, keys: [meta(account, false, true)], data: Buffer.from([17]) });
/** One trade as the transaction must carry it: a SyncNative for every registered wrapped-SOL account (`mints[i]` = the
 *  mint of `s.accounts[i]`, read now), then TRADE. The program (eb872ed) refuses TRADE while a wrapped-SOL account is
 *  unsynced (NativeMismatch, 6023): anyone can send SOL to it by a plain transfer at any time. */
export function tpTradeIxs(program: PublicKey, state: PublicKey, s: TradePocketState, mints: (PublicKey | null)[], o: Parameters<typeof tpTradeIx>[3]): TransactionInstruction[] {
  if (mints.length !== s.accounts.length) throw new Error("one mint per registered account");
  const i = mints.findIndex((m) => m === null);
  if (i >= 0) throw new Error(`pocket account ${i} (${s.accounts[i]!.toBase58()}) could not be read`);
  return [...s.accounts.filter((_, j) => mints[j]!.equals(NATIVE_MINT)).map(syncNativeIx), tpTradeIx(program, state, s, o)];
}

// ---- wrapped SOL, vault side: SOL in by a plain transfer + SyncNative; out by WITHDRAW + CloseAccount ----
/** Deposit `lamports` of the vault's SOL into a pocket's wrapped-SOL account: a System transfer, then SyncNative so the
 *  token amount counts it (the program refuses TRADE on an unsynced account, 6023). */
export const wrapIxs = (vault: PublicKey, pocketAccount: PublicKey, lamports: bigint): TransactionInstruction[] => {
  amt(lamports);
  return [new TransactionInstruction({ programId: SYSTEM_PROGRAM, keys: [meta(vault, true, true), meta(pocketAccount, false, true)], data: Buffer.from(cat(u32(2), u64(lamports))) }), syncNativeIx(pocketAccount)];
};
/** SPL Token CloseAccount (9) of the vault's own wrapped-SOL account into the vault: its SOL and rent back to the vault. */
export const unwrapIx = (vault: PublicKey) => new TransactionInstruction({ programId: TOKEN_PROGRAM, data: Buffer.from([9]),
  keys: [meta(ataAddress(vault, NATIVE_MINT, TOKEN_PROGRAM), false, true), meta(vault, false, true), meta(vault, true, false)] });
/** The two SPL Token steps the wrapped-SOL flow uses, read strictly: SyncNative (one writable account, moves nothing),
 *  and CloseAccount of the vault's own wrapped-SOL account into the vault, the vault signing. Anything else: null. */
function readWrapStep(t: TransactionInstruction, vault: PublicKey): TpStepWords | null {
  const d = new Uint8Array(t.data), k = t.keys;
  if (!t.programId.equals(TOKEN_PROGRAM) || d.length !== 1) return null;
  if (d[0] === 17 && k.length === 1 && k[0]!.isWritable && !k[0]!.isSigner)
    return { op: "SYNC_NATIVE", warnings: [], words: `sync wrapped-SOL account ${k[0]!.pubkey.toBase58()} (counts SOL already in it; moves nothing)` };
  const wsol = ataAddress(vault, NATIVE_MINT, TOKEN_PROGRAM);
  if (d[0] === 9 && k.length === 3 && k[0]!.pubkey.equals(wsol) && k[1]!.pubkey.equals(vault) && k[2]!.pubkey.equals(vault) && k[2]!.isSigner && !k[0]!.isSigner)
    return { op: "UNWRAP", warnings: [], words: `unwrap: close the vault's wrapped-SOL account ${wsol.toBase58()}, all its SOL back to the vault` };
  return null;
}

// ---- proposals: each an ordinary V6 exec payload from the owner vault ----
export type TpProposal = { ixs: TransactionInstruction[]; payload: Uint8Array; limits: Map<string, bigint>; declare: Map<string, bigint> };
/** The vault's own classic SPL wrapped-SOL ATA token balance (0n when absent or not a classic SPL wSOL account owned by the vault). */
export async function readVaultWsolBalance(
  read: (k: PublicKey) => Promise<{ owner: PublicKey; data: Uint8Array } | null>,
  vault: PublicKey,
): Promise<bigint> {
  const a = await read(ataAddress(vault, NATIVE_MINT, TOKEN_PROGRAM));
  if (!a || !a.owner.equals(TOKEN_PROGRAM) || a.data.length < 165 || a.data[108] === 0) return 0n;
  if (!new PublicKey(a.data.slice(0, 32)).equals(NATIVE_MINT) || !new PublicKey(a.data.slice(32, 64)).equals(vault)) return 0n;
  return new DataView(a.data.buffer, a.data.byteOffset, a.data.byteLength).getBigUint64(64, true);
}
function build(vault: PublicKey, ixs: TransactionInstruction[], sol: bigint, tokens: Map<string, bigint> = new Map(), unwrapSol = 0n, vaultWsol = 0n): TpProposal {
  if (ixs.length > MAX_IX) throw new Error(`${ixs.length} steps; a proposal holds at most ${MAX_IX}: split it`);
  if (unwrapSol < 0n || vaultWsol < 0n) throw new Error("an amount is at least 0");
  const limits = new Map<string, bigint>(), declare = new Map<string, bigint>();
  if (sol > 0n) limits.set(vault.toBase58(), sol);
  if (vaultWsol > 0n) limits.set(ataAddress(vault, NATIVE_MINT, TOKEN_PROGRAM).toBase58(), vaultWsol);
  if (sol + unwrapSol + vaultWsol > 0n) declare.set(NATIVE_MINT.toBase58(), sol + unwrapSol + vaultWsol);
  for (const [mint, a] of tokens) { limits.set(ataAddress(vault, new PublicKey(mint), TOKEN_PROGRAM).toBase58(), a); declare.set(mint, a); }
  const { payload } = encodeExecPayload5(vault, ixs, { limits, declare });
  return { ixs, payload, limits, declare };
}
const refOf = (program: PublicKey, vault: PublicKey, id: Uint8Array): PocketRef => ({ program, owner: vault, id });
export type CreateInput = { program: PublicKey; id: Uint8Array; trader: PublicKey; venues: PublicKey[]; mints: PublicKey[];
  /** Base units per mint (base58) to move from the vault's own token account into the pocket. */ deposits?: Map<string, bigint>;
  /** One row per mint, in the order of `mints` (pickFeeds). */ feeds?: FeedRow[]; risk?: Risk;
  /** Rent, lamports, read live: the state account (TP_POCKET_LEN bytes) and one token account (165 bytes). */ rent: { state: bigint; tokenAccount: bigint } };
/** Create: auth's ATA per mint (the vault pays rent), INIT (the vault pays the state's rent), DEPOSIT per mint given, and
 *  SET_FEED per mint + SET_RISK when given. SOL declared = the rents; each deposited mint declared at its amount. */
export function proposeCreate(vault: PublicKey, o: CreateInput): TpProposal {
  const r = refOf(o.program, vault, o.id), { auth } = tradePocketPdas(r);
  if (new Set(o.mints.map((m) => m.toBase58())).size !== o.mints.length) throw new Error("a mint is named twice");
  const accounts = o.mints.map((m) => pocketAta(auth, m));
  const ixs = [...o.mints.map((m) => ataCreateIx(vault, auth, m)), tpInitIx(r, { payer: vault, trader: o.trader, venues: o.venues, accounts })];
  const tokens = new Map<string, bigint>();
  let wrapped = 0n;
  for (const [mint, a] of o.deposits ?? []) {
    const i = o.mints.findIndex((m) => m.toBase58() === mint);
    if (i < 0) throw new Error(`a deposit names mint ${mint}, which the pocket does not hold`);
    if (o.mints[i]!.equals(NATIVE_MINT)) { ixs.push(...wrapIxs(vault, accounts[i]!, a)); wrapped += a; continue; }
    ixs.push(tpDepositIx(r, { source: ataAddress(vault, new PublicKey(mint), TOKEN_PROGRAM), dest: accounts[i]!, amount: a }));
    tokens.set(mint, a);
  }
  if (o.feeds) {
    if (o.feeds.length !== o.mints.length || o.feeds.some((f, i) => !f.mint.equals(o.mints[i]!))) throw new Error("one feed per mint, in the same order (pickFeeds)");
    pickFeeds(o.feeds, o.mints);
    o.feeds.forEach((f, i) => ixs.push(tpSetFeedIx(r, { index: i, tokenAccount: accounts[i]!, mint: f.mint, kind: FEED_PYTH_V2, account: f.account, feedId: f.feedId })));
  }
  if (o.risk) {
    if (o.risk.maxAgeSecs > 0 && !o.feeds) throw new Error("the price check needs a feed for every token (the feed table)");
    ixs.push(tpSetRiskIx(r, o.risk));
  }
  return build(vault, ixs, o.rent.state + o.rent.tokenAccount * BigInt(o.mints.length) + wrapped, tokens);
}
export const proposeVenues = (vault: PublicKey, program: PublicKey, id: Uint8Array, venues: PublicKey[]) => build(vault, [tpSetVenuesIx(refOf(program, vault, id), venues)], 0n);
export const proposeTrader = (vault: PublicKey, program: PublicKey, id: Uint8Array, trader: PublicKey) => build(vault, [tpSetTraderIx(refOf(program, vault, id), trader)], 0n);
export const proposeRevoke = (vault: PublicKey, program: PublicKey, id: Uint8Array) => build(vault, [tpRevokeIx(refOf(program, vault, id))], 0n);
export const proposeRisk = (vault: PublicKey, program: PublicKey, id: Uint8Array, risk: Risk) => build(vault, [tpSetRiskIx(refOf(program, vault, id), risk)], 0n);
/** SET_FEED for every registered account, from the feed table (refused when quote currencies differ). */
export function proposeFeeds(vault: PublicKey, program: PublicKey, id: Uint8Array, s: Pick<TradePocketState, "accounts">, mints: PublicKey[], table: FeedRow[]) {
  if (mints.length !== s.accounts.length) throw new Error("one mint per registered account");
  const rows = pickFeeds(table, mints), r = refOf(program, vault, id);
  return build(vault, rows.map((f, i) => tpSetFeedIx(r, { index: i, tokenAccount: s.accounts[i]!, mint: f.mint, kind: FEED_PYTH_V2, account: f.account, feedId: f.feedId })), 0n);
}
export function proposeDeposit(vault: PublicKey, program: PublicKey, id: Uint8Array, s: Pick<TradePocketState, "accounts">, items: { mint: PublicKey; account: PublicKey; amount: bigint }[]) {
  const r = refOf(program, vault, id), tokens = new Map<string, bigint>();
  let wrapped = 0n;
  const ixs = items.flatMap((x) => {
    if (!s.accounts.some((a) => a.equals(x.account))) throw new Error(`${x.account.toBase58()} is not one of the pocket's accounts`);
    if (x.mint.equals(NATIVE_MINT)) { wrapped += x.amount; return wrapIxs(vault, x.account, x.amount); }
    tokens.set(x.mint.toBase58(), (tokens.get(x.mint.toBase58()) ?? 0n) + x.amount);
    return [tpDepositIx(r, { source: ataAddress(vault, x.mint, TOKEN_PROGRAM), dest: x.account, amount: x.amount })];
  });
  return build(vault, ixs, wrapped, tokens);
}
/** WITHDRAW to the vault's own token account for each mint (made first if missing; up to its rent declared in SOL, plus
 *  any unwrapped wSOL amount — including any pre-existing balance `vaultWsol` in the vault's own wSOL ATA, which also
 *  needs a spend limit because CloseAccount closes that holding in execute5). */
export function proposeWithdraw(vault: PublicKey, program: PublicKey, id: Uint8Array, items: { mint: PublicKey; account: PublicKey; amount: bigint }[], tokenAccountRent: bigint, vaultWsol = 0n) {
  const r = refOf(program, vault, id), ixs: TransactionInstruction[] = [], made = new Set<string>();
  let unwrap = 0n;
  for (const x of items) {
    if (!made.has(x.mint.toBase58())) { ixs.push(ataCreateIx(vault, vault, x.mint)); made.add(x.mint.toBase58()); }
    ixs.push(tpWithdrawIx(r, { source: x.account, dest: ataAddress(vault, x.mint, TOKEN_PROGRAM), amount: x.amount }));
    if (x.mint.equals(NATIVE_MINT)) unwrap += x.amount;
  }
  // wrapped SOL comes back as SOL: the vault's own wrapped-SOL account is closed into the vault (its rent back too)
  const hasWsol = made.has(NATIVE_MINT.toBase58());
  if (hasWsol) ixs.push(unwrapIx(vault));
  return build(vault, ixs, tokenAccountRent * BigInt(made.size), new Map(), unwrap, hasWsol ? vaultWsol : 0n);
}
export const proposeSweep = (vault: PublicKey, program: PublicKey, id: Uint8Array) => build(vault, [tpSweepIx(refOf(program, vault, id), vault)], 0n);
/** Close (8cb5d74): the vault's own token account per mint (made first if missing; up to its rent declared in SOL, plus
 *  any unwrapped wSOL amount and any pre-existing balance `vaultWsol` in the vault's own wSOL ATA, which also needs a
 *  spend limit because CloseAccount closes that holding in execute5), then CLOSE, which moves each account's whole
 *  balance at execution into it and all rent to the vault; wrapped SOL is then unwrapped into the vault. For non-wSOL
 *  tokens, a trade or token sent in before execute cannot block it; if more wSOL arrives in the pocket before execute,
 *  execute5 fails closed with error 71 (DeclarationExceeded) — anyone can send wrapped SOL to the pocket or the vault, so revoking the trading key does not prevent this: cancel the proposal and re-propose. */
export function proposeClose(vault: PublicKey, program: PublicKey, id: Uint8Array, s: Pick<TradePocketState, "accounts">, held: { mint: PublicKey; amount?: bigint }[], tokenAccountRent: bigint, vaultWsol = 0n) {
  if (held.length !== s.accounts.length) throw new Error("one mint per registered account");
  const outs = held.map((h) => ataAddress(vault, h.mint, TOKEN_PROGRAM));
  const ixs = [...held.map((h) => ataCreateIx(vault, vault, h.mint)), tpCloseIx(refOf(program, vault, id), vault, s.accounts, outs)];
  let unwrap = 0n;
  for (const h of held) if (h.mint.equals(NATIVE_MINT)) {
    if (h.amount !== undefined && h.amount < 0n) throw new Error("an amount is at least 0");
    unwrap += h.amount ?? 0n;
  }
  const hasWsol = held.some((h) => h.mint.equals(NATIVE_MINT));
  if (hasWsol) ixs.push(unwrapIx(vault));
  return build(vault, ixs, tokenAccountRent * BigInt(held.length), new Map(), unwrap, hasWsol ? vaultWsol : 0n);
}
/** Rescue: move `amount` out of a token account the pocket's auth owns but did not register (TRADE refuses those) into
 *  the vault's own token account for its mint (made first if missing; its rent declared, plus `amount` and any
 *  pre-existing `vaultWsol` when unwrapping classic wrapped SOL). Wrapped SOL is unwrapped. */
export function proposeRescue(vault: PublicKey, program: PublicKey, id: Uint8Array, o: { source: PublicKey; mint: PublicKey; tokenProgram: PublicKey; amount: bigint }, tokenAccountRent: bigint, vaultWsol = 0n) {
  const dest = ataAddress(vault, o.mint, o.tokenProgram);
  const ixs = [ataCreateIx(vault, vault, o.mint, o.tokenProgram), tpRescueIx(refOf(program, vault, id), { ...o, dest })];
  const unwrap = o.mint.equals(NATIVE_MINT) && o.tokenProgram.equals(TOKEN_PROGRAM);
  if (unwrap) ixs.push(unwrapIx(vault));
  return build(vault, ixs, tokenAccountRent, new Map(), unwrap ? o.amount : 0n, unwrap ? vaultWsol : 0n);
}

// ---- reading a proposal step back, in words ----
/** `blocked` (r29 reviewer cards #2/#3): reasons the step must not be approved from the tooling's screens (✗), e.g. tokens
 *  out of the pocket to an account that is not the vault's own. Every screen counts such a step as one it cannot approve. */
export type TpStepWords = { op: keyof typeof TP_IX | "SYNC_NATIVE" | "UNWRAP"; words: string; warnings: string[]; blocked?: string[] };
export type TpReadOpts = {
  /** Venue program → name (the settings' known venues). A venue not on it is flagged. */ venues?: Map<string, string>;
  /** The pocket as it is now, by state address, to say what a change widens. */ current?: (state: PublicKey) => TradePocketState | null;
  /** A pocket token account → its mint (read beforehand), to check that a WITHDRAW pays the vault's own account. */
  mintOf?: (tokenAccount: PublicKey) => PublicKey | null;
  /** The quote currency of the pocket's own feeds (tpQuote); default "quote". */ quote?: string;
  /** r28 M-3: the settings' feed table, so a SET_FEED step reads as a symbol and is flagged when its feed is not in the
   *  table or the table names it for another mint. Without it every SET_FEED is flagged as unchecked. */ feeds?: FeedRow[];
};
const OPS = Object.fromEntries(Object.entries(TP_IX).map(([k, v]) => [v, k])) as Record<number, keyof typeof TP_IX>;
/** One step of `program` read in words, or null (not this program, or not exactly a shape the tooling builds: then it is
 *  "cannot read"). The owner must be `vault` and the only signer; TRADE and REVOKE_SELF (the trading key's) are never
 *  read as a vault step. `warnings` name what widens the trading key's powers or moves value off the vault. */
export function readTradePocketStep(t: TransactionInstruction, program: PublicKey, vault: PublicKey, o: TpReadOpts = {}): TpStepWords | null {
  if (t.programId.equals(TOKEN_PROGRAM)) return readWrapStep(t, vault);
  if (!t.programId.equals(program) || t.data.length < 1) return null;
  const d = new Uint8Array(t.data), k = t.keys, op = OPS[d[0]!], body = d.subarray(1);
  if (op === undefined || op === "TRADE" || op === "REVOKE_SELF") return null;
  if (k.length < 2 || !k[1]!.pubkey.equals(vault) || !k[1]!.isSigner) return null;
  // r29 reviewer cards #4: the vault may show as a signer wherever it is named (a payload's account list merges its flags,
  // so a step paying the vault carries the vault's signer flag); no other account may sign
  if (k.some((m) => m.isSigner && !m.pubkey.equals(vault))) return null;
  const state = k[0]!.pubkey, cur = o.current?.(state) ?? null, warnings: string[] = [], quote = o.quote ?? "quote";
  const name = cur ? `"${cur.name}" ` : "";
  const venueName = (v: PublicKey) => { const n = o.venues?.get(v.toBase58()); if (!n) warnings.push(`venue ${v.toBase58()} is not on your known-venue list`); return n ? `${n} (${v.toBase58()})` : v.toBase58(); };
  const at = `trading pocket ${name}${state.toBase58()}`;
  const toVault = (dest: PublicKey, mint?: PublicKey) => dest.equals(vault) || (mint ? dest.equals(ataAddress(vault, mint, TOKEN_PROGRAM)) : false);
  const isTok = (i: number) => k[i]?.pubkey.equals(TOKEN_PROGRAM);
  // r28 I-2: a token account with its mint, when known
  const acct = (a: PublicKey) => { const m = o.mintOf?.(a); return m ? `${a.toBase58()} (mint ${m.toBase58()})` : `${a.toBase58()} (mint not read)`; };
  switch (op) {
    case "INIT": {
      if (k.length < 6 || body.length < 64 || (body.length - 64) % 32 || !k[4]!.pubkey.equals(SYSTEM_PROGRAM) || !k[2]!.pubkey.equals(vault)) return null;
      const id = body.slice(0, 32), pdas = tradePocketPdas({ program, owner: vault, id });
      if (!pdas.state.equals(state) || !k[3]!.pubkey.equals(pdas.auth)) return null;
      const trader = new PublicKey(body.slice(32, 64)), venues = Array.from({ length: (body.length - 64) / 32 }, (_, i) => new PublicKey(body.slice(64 + 32 * i, 96 + 32 * i)));
      const accts = k.slice(5).map((m) => m.pubkey);
      warnings.push(`trading key ${trader.toBase58()} may trade this pocket's tokens (never withdraw them)`);
      return { op, warnings, words: `create trading pocket "${idName(id)}" ${state.toBase58()} (the vault pays its rent): trading key ${trader.toBase58()}; venues ${venues.map(venueName).join(", ") || "none"}; holds token accounts ${accts.map(acct).join(", ")}; it cannot trade until a SET_RISK step` };
    }
    case "SET_VENUES": {
      if (k.length !== 2 || body.length % 32 || body.length / 32 > TP_MAX_VENUES) return null;
      const venues = Array.from({ length: body.length / 32 }, (_, i) => new PublicKey(body.slice(32 * i, 32 * i + 32)));
      const added = cur ? venues.filter((v) => !cur.venues.some((w) => w.equals(v))) : venues;
      if (added.length) warnings.push(cur ? `adds venue(s) ${added.map(String).join(", ")}` : "the pocket could not be read: every venue counts as added");
      return { op, warnings, words: `${at}: the trading key may trade only on ${venues.map(venueName).join(", ") || "no venue (trading stops)"}` };
    }
    case "SET_TRADER": {
      if (k.length !== 2 || body.length !== 32) return null;
      const t2 = new PublicKey(body);
      warnings.push(`a new trading key ${t2.toBase58()}${cur?.trader ? ` replaces ${cur.trader.toBase58()}` : ""}`);
      return { op, warnings, words: `${at}: set the trading key to ${t2.toBase58()}` };
    }
    case "REVOKE":
      if (k.length !== 2 || body.length) return null;
      return { op, warnings, words: `${at}: revoke the trading key (trading stops at once; withdrawals still work)` };
    case "SET_RISK": {
      if (k.length !== 2 || body.length !== 23) return null;
      const v = dv(body), risk: Risk = { maxAgeSecs: v.getUint32(0, true), maxDevBps: v.getUint16(4, true), dayNotional: v.getBigUint64(6, true), dayLoss: v.getBigUint64(14, true), flags: body[22]! };
      try { checkRisk(risk); } catch { return null; }
      for (const f of riskOpen(risk)) warnings.push(f === "trading without a price check" ? "trading without a price check: a bad trade is not stopped (a stolen key can trade the pocket away at any price)" : f);
      if (cur) warnings.push(...riskWidens(cur.risk, risk)); else if (riskTradable(risk)) warnings.push("the pocket could not be read: cannot say whether this raises a limit");
      return { op, warnings, words: `${at}: ${riskWords(risk, quote)}` };
    }
    case "SET_FEED": {
      if (k.length !== 4 || body.length !== 66 || (body[1] !== FEED_NONE && body[1] !== FEED_PYTH_V2)) return null;
      const i = body[0]!, acc = new PublicKey(body.slice(2, 34)), feedId = body.slice(34, 66), was = cur?.feeds[i];
      if (body[1] === FEED_PYTH_V2 && !acc.equals(pythPushAccount(feedId))) return null; // the program refuses it (OracleBad)
      if (!cur || !was || was.kind !== body[1] || !was.account.equals(acc) || !eqBytes(was.feedId, feedId)) warnings.push(`changes the price source of token account ${i}`);
      const mint = k[3]!.pubkey;
      if (body[1] === FEED_NONE) return { op, warnings, words: `${at}: no price feed for token account ${i} (${k[2]!.pubkey.toBase58()}, mint ${mint.toBase58()})` };
      // r28 M-3: the program does not check which mint a feed prices; the table does, here
      const row = o.feeds?.find((r) => r.account.equals(acc) && eqBytes(r.feedId, feedId));
      if (!o.feeds) warnings.push("no feed table to check this feed against: what it prices is not known");
      else if (!row) warnings.push(`Pyth account ${acc.toBase58()} with this feed id is not in your feed table: what it prices is not known`);
      else if (!row.mint.equals(mint)) warnings.push(`your feed table has this feed (${row.symbol}) for mint ${row.mint.toBase58()}, not for ${mint.toBase58()}: the price check would compare against another token's price`);
      return { op, warnings, words: `${at}: price token account ${i} (${k[2]!.pubkey.toBase58()}, mint ${mint.toBase58()}) by ${row ? `${row.symbol} ` : ""}Pyth account ${acc.toBase58()}, feed ${Buffer.from(feedId).toString("hex")}` };
    }
    case "DEPOSIT":
      if (k.length !== 5 || body.length !== 8 || !isTok(4)) return null;
      // V7 r1 C1-M2 (reviewer): value off the vault, into what the hot trading key can trade: ⚠, like cli.ts
      // TRADE_POCKET_WIDENING, so agent.sock refuses it and the card shows the mark.
      warnings.push("moves tokens from the vault into the trading pocket (the trading key can then trade them)");
      return { op, warnings, words: `${at}: move ${dv(body).getBigUint64(0, true)} base units from the vault's token account ${acct(k[2]!.pubkey)} into pocket account ${acct(k[3]!.pubkey)} (the trading key can then trade them)` };
    case "WITHDRAW": {
      if (k.length !== 6 || body.length !== 8 || !isTok(5)) return null;
      // r29 reviewer cards #5: tokens out of the pocket go to the vault's own token account, or the step is ✗
      const dest = k[3]!.pubkey, mint = o.mintOf?.(k[2]!.pubkey) ?? null, blocked: string[] = [];
      if (!mint) blocked.push(`could not read the mint of pocket account ${k[2]!.pubkey.toBase58()}, so not check that ${dest.toBase58()} is the vault's own token account`);
      else if (!toVault(dest, mint)) blocked.push(`the tokens go to ${dest.toBase58()}, not the vault's own token account`);
      return { op, warnings, blocked, words: `${at}: move ${dv(body).getBigUint64(0, true)} base units out of pocket account ${acct(k[2]!.pubkey)} to token account ${dest.toBase58()}${blocked.length ? "" : " (the vault's own token account)"}` };
    }
    case "SWEEP":
      if (k.length !== 5 || body.length || !k[4]!.pubkey.equals(SYSTEM_PROGRAM)) return null;
      return { op, warnings, blocked: toVault(k[3]!.pubkey) ? [] : [`the SOL goes to ${k[3]!.pubkey.toBase58()}, not the vault`], words: `${at}: move all SOL on its signing address ${k[2]!.pubkey.toBase58()} to ${k[3]!.pubkey.toBase58()}` };
    case "CLOSE": {
      // 8cb5d74: state, owner, rent destination, auth, token program, System, n registered accounts, n destinations
      const n = (k.length - 6) / 2;
      if (k.length < 8 || !Number.isInteger(n) || body.length || !isTok(4) || !k[5]!.pubkey.equals(SYSTEM_PROGRAM)) return null;
      if (cur && (cur.accounts.length !== n || cur.accounts.some((a, i) => !a.equals(k[6 + i]!.pubkey)))) return null; // the program refuses it
      const blocked: string[] = [];
      if (!toVault(k[2]!.pubkey)) blocked.push(`the rent goes to ${k[2]!.pubkey.toBase58()}, not the vault`);
      const moves = Array.from({ length: n }, (_, i) => {
        const from = k[6 + i]!.pubkey, to = k[6 + n + i]!.pubkey, mint = o.mintOf?.(from) ?? null;
        if (!mint) blocked.push(`could not read the mint of pocket account ${from.toBase58()}, so not check that ${to.toBase58()} is the vault's own token account`);
        else if (!toVault(to, mint)) blocked.push(`the tokens of ${from.toBase58()} (mint ${mint.toBase58()}) go to ${to.toBase58()}, not the vault's own token account`);
        return `all of ${acct(from)} to ${to.toBase58()}${mint && toVault(to, mint) ? " (the vault's own token account)" : ""}`;
      });
      return { op, warnings, blocked, words: `${at}: close it: move ${moves.join("; ")}; then close its accounts, all rent to ${k[2]!.pubkey.toBase58()}` };
    }
    case "RESCUE": {
      // state, owner, source, mint, destination, auth, token program (the tooling passes no transfer-hook extras)
      if (k.length !== 7 || body.length !== 8 || !(k[6]!.pubkey.equals(TOKEN_PROGRAM) || k[6]!.pubkey.equals(TOKEN_2022_PROGRAM))) return null;
      if (cur && !k[5]!.pubkey.equals(cur.auth)) return null;
      const src = k[2]!.pubkey, mint = k[3]!.pubkey, dest = k[4]!.pubkey, own = dest.equals(ataAddress(vault, mint, k[6]!.pubkey));
      const blocked = own ? [] : [`the tokens go to ${dest.toBase58()}, not the vault's own token account for mint ${mint.toBase58()}`];
      return { op, warnings, blocked, words: `${at}: rescue ${dv(body).getBigUint64(0, true)} base units of mint ${mint.toBase58()} from token account ${src.toBase58()} (owned by the pocket's signing address, not one it trades) to ${dest.toBase58()}${own ? " (the vault's own token account)" : ""}` };
    }
  }
  return null;
}

/** For the hot-pocket refill guard (pockets.ts pendingByPocket `known`): an owner step of the trading pocket program,
 *  read in its exact shape, with where it can move value: DEPOSIT and WITHDRAW pay into a token account (checked by
 *  the pocket token rule), SWEEP and CLOSE pay SOL to a destination (refused if it is a pocket). Other steps move
 *  nothing to an outside account. null: not this program's step in a shape the tooling builds. */
export function tradePocketKnownStep(program: PublicKey, vault: PublicKey) {
  return (t: TransactionInstruction): { tokenDests: PublicKey[]; solDests: PublicKey[] } | null => {
    const r = readTradePocketStep(t, program, vault);
    if (!r) return null;
    const k = t.keys;
    if (r.op === "DEPOSIT" || r.op === "WITHDRAW") return { tokenDests: [k[3]!.pubkey], solDests: [] };
    if (r.op === "SWEEP") return { tokenDests: [], solDests: [k[3]!.pubkey] };
    // a blocked step (✗ on every screen) still names where it pays: the refill guard checks those like any other
    if (r.op === "CLOSE") { const n = (k.length - 6) / 2; return { tokenDests: k.slice(6 + n).map((m) => m.pubkey), solDests: [k[2]!.pubkey] }; }
    if (r.op === "RESCUE") return { tokenDests: [k[4]!.pubkey], solDests: [] };
    if (r.op === "UNWRAP") return { tokenDests: [], solDests: [vault] };
    if (r.op === "SYNC_NATIVE") return { tokenDests: [k[0]!.pubkey], solDests: [] }; // r29 N-1: the SOL it counts becomes tokens of that account
    return { tokenDests: [], solDests: [] };
  };
}

/** r29 I-c: `commitment` names the commitment both the slot and the pockets were read at.
 *  r28 L-3: where the comparison state came from, for the words: the RPC's host only (a URL path or query may hold an
 *  API key) and the slot it answered at, when known. That state is not part of the proposal: it can differ by execute. */
export function tpSourceWords(rpc: string | undefined, slot: number | null | undefined, commitment?: "confirmed" | "finalized"): string {
  let host = "the configured RPC";
  try { if (rpc) host = new URL(rpc).host || host; } catch { /* not a URL: keep the generic name */ }
  return `trading pocket steps compared with the pockets as read from ${host}${typeof slot === "number" ? ` at ${commitment ? `${commitment} ` : ""}slot ${slot}` : ""}, not with anything the proposal fixes: they can change before it executes`;
}
/** What the step reader compares against, read once for a whole proposal (shared by the CLI's vote and the desktop key
 *  store): the trading pockets it touches as they are now, the mints of every token account its steps name (read from
 *  chain, or from an associated-account step earlier in the proposal), the quote currency of those pockets' own feeds
 *  (r28 L-2) and the feed table (r28 M-3). `read` failing or returning null leaves an entry unknown, never guessed. */
export async function tpReadContext(ixs: TransactionInstruction[], program: PublicKey, read: (k: PublicKey) => Promise<{ owner: PublicKey; data: Uint8Array } | null>, table: FeedRow[] | undefined, extra: TradePocketState[] = []): Promise<Required<Pick<TpReadOpts, "current" | "mintOf" | "quote">> & { feeds?: FeedRow[]; states: TradePocketState[] }> {
  const get = async (k: PublicKey) => { try { return await read(k); } catch { return null; } };
  const states = new Map<string, TradePocketState>(), mints = new Map<string, PublicKey>();
  for (const ix of ixs) {
    // r29 I-a: only Create / CreateIdempotent of the very address derived from (owner, mint, token program)
    if (ix.programId.equals(ASSOCIATED_TOKEN_PROGRAM) && ix.keys.length >= 6 && (ix.data.length === 0 || (ix.data.length === 1 && ix.data[0]! <= 1))
      && ix.keys[1]!.pubkey.equals(ataAddress(ix.keys[2]!.pubkey, ix.keys[3]!.pubkey, ix.keys[5]!.pubkey))) mints.set(ix.keys[1]!.pubkey.toBase58(), ix.keys[3]!.pubkey);
    const k = ix.keys[0]?.pubkey;
    if (!ix.programId.equals(program) || !k || states.has(k.toBase58())) continue;
    const a = await get(k);
    try { if (a && a.owner.equals(program)) states.set(k.toBase58(), decodeTradePocket(new Uint8Array(a.data))); } catch { /* unread */ }
  }
  const all = [...states.values(), ...extra];
  const names = new Set<string>([...all.flatMap((s) => s.accounts.map(String)), ...ixs.filter((ix) => ix.programId.equals(program)).flatMap((ix) => ix.keys.slice(2).map((m) => m.pubkey.toBase58()))]);
  for (const n of names) {
    if (mints.has(n)) continue;
    const a = await get(new PublicKey(n));
    if (a && a.owner.equals(TOKEN_PROGRAM) && a.data.length === 165) mints.set(n, new PublicKey(a.data.slice(0, 32)));
  }
  return { states: all, current: (k) => states.get(k.toBase58()) ?? null, mintOf: (k) => mints.get(k.toBase58()) ?? null,
    quote: table ? tpQuote(table, all, ixs, program) : "quote", ...(table ? { feeds: table } : {}) };
}
