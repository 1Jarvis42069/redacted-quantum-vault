#!/usr/bin/env node
// pq-trader: the trading key's own tool (V7 trading pocket, research/trading-pocket.md R2.8 item 7). It holds ONLY the
// hot trading key, never a vault key: it can trade through the pocket (value must stay in the pocket; the program
// checks) and switch the key off (revoke-self). Nothing it signs can move money out of the pocket. A dry run is the
// default; --yes signs and sends.
//
//   PQ_TRADER_SETTINGS=/path/trader.json node packages/vault-sdk/src/trader-cli.ts <command> [options]
//
//   status                                   the pocket as the program sees it: key, venues, accounts, limits, 24 h used
//                                            and left, this key's SOL for fees
//   quote  (trade's or jupiter's options)    the trade, simulated and never signed: what it would sell and buy, what it
//                                            adds to the 24 h limits, or the program's refusal in words
//   trade --in <mint|index> --out <mint|index> --max-in <raw> --min-out <raw> --venue-ix <file.json>
//                                            one TRADE around one venue instruction (JSON: { programId, accounts:
//                                            [{ pubkey, isSigner, isWritable }], data: base64 }), built for the pocket's
//                                            signing address as the user (e.g. Raydium CPMM swap_base_input, or Jupiter
//                                            swap-instructions with the pocket's accounts as source and destination)
//   jupiter --in <mint|index> --out <mint|index> (--route-file <file.json> | --allow-jupiter-api --amount <raw>
//           --slippage-bps <n>)              one TRADE around a Jupiter route (jupiter-route.ts), as a v0 transaction with
//                                            Jupiter's lookup tables, simulated first; Token-2022 mints and routes deeper
//                                            than TRADE can carry are refused. Jupiter's API is called (and learns the
//                                            pocket's signing address) only with --allow-jupiter-api
//   (trade and jupiter are always simulated first, a dry run too; a trade the program would refuse is never sent)
//   revoke-self                              the kill switch: clears this key on chain at once; only the owner (a vault
//                                            vote) can set a key again
//
// Settings (JSON): { "program": "<trading pocket program id>", "owner": "<owner vault address>", "name": "<pocket name>",
// "trader": "<this key's address>", "keychainAccount": "<macOS Keychain account, service jarvis>", "rpc": "<url>" }; or
// "keyFile": "<path to a solana-keygen JSON file, mode 0600>" in place of keychainAccount. The key never appears in output.
import { readFileSync, realpathSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { type AddressLookupTableAccount, Connection, type Keypair, MessageV0, PublicKey, TransactionInstruction, VersionedTransaction } from "@solana/web3.js";
import * as sdk from "./index.ts";
import { base58, macKeychain, sendLegacy } from "./cli.ts";

export type TraderSettings = { program: string; owner: string; name: string; trader: string; keychainAccount?: string; keyFile?: string; rpc?: string };
export type TraderKey = { publicKey: PublicKey; send(txs: TransactionInstruction[][]): Promise<string[]>;
  /** One v0 transaction with lookup tables (jupiter). */ sendV0?(ixs: TransactionInstruction[], alts: AddressLookupTableAccount[]): Promise<string> };
export type Simulation = { err: unknown; logs: string[]; unitsConsumed?: number; /** the watched accounts after the run, same order (null = none) */ accounts?: (Uint8Array | null)[] };
export type TraderDeps = { conn: sdk.AccountReader & { getBalance?(k: PublicKey): Promise<number> }; settings: TraderSettings; out: (line: string) => void; key: () => Promise<TraderKey>; now: () => number;
  /** --venue-ix and --route-file files; default: the file system. */ readFile?: (path: string) => string;
  /** Jupiter's public API (GET without body, POST with one). Called only under --allow-jupiter-api. */ fetchJson?: (url: string, body?: unknown) => Promise<unknown>;
  /** A simulation through the configured RPC (no signature checked): jupiter refuses to send without one. */
  simulate?: (payer: PublicKey, ixs: TransactionInstruction[], alts: AddressLookupTableAccount[], watch?: PublicKey[]) => Promise<Simulation> };
export const TRADER_OPTIONS: Record<string, string[]> = { status: [], quote: ["in", "out", "max-in", "min-out", "venue-ix", "route-file", "allow-jupiter-api", "amount", "slippage-bps"],
  trade: ["in", "out", "max-in", "min-out", "venue-ix", "yes"], jupiter: ["in", "out", "route-file", "allow-jupiter-api", "amount", "slippage-bps", "yes"], "revoke-self": ["yes"] };
export const TRADER_HELP: Record<string, string> = {
  status: "The trading pocket this key trades for: whether this key is its trading key or revoked, the venues, the token accounts and balances, the price check and daily limits, the last 24 h used as the program counts it and what is left of each daily limit, and this key's SOL for fees. Reads only.",
  quote: "A trade simulated and never signed: give trade's options (venue-ix) or jupiter's (route-file, or allow-jupiter-api with amount and slippage-bps). Says what it would sell and buy and what it adds to the 24 h limits, or why the program would refuse it (for example the daily value-traded limit, the daily loss limit, the loss against the oracle price, a venue off the list). Signs and sends nothing.",
  trade: "One trade through the pocket: in and out = the token sold and bought (mint, or the account index); max-in = most raw units sold; min-out = least raw units bought (at least 1); venue-ix = a JSON file with the venue's instruction ({ programId, accounts, data: base64 }) built with the pocket's signing address as the user. The venue must be on the pocket's list; the program refuses any trade that moves value out of the pocket, and, with the price check on, one that loses more than the owner allows against the oracle or passes a daily limit. Always simulated first (a dry run too): a trade the program would refuse is refused here with the reason and never sent. Dry run by default; send = true signs with the trading key.",
  jupiter: "One trade through the pocket along a Jupiter route: in and out = the token sold and bought (mint, or the account index). The route is Jupiter's quote and swap-instructions response, built with the pocket's signing address as the user, either from route-file (JSON { quote, swap }) or, only with allow-jupiter-api, fetched from Jupiter's public API with amount (raw units sold) and slippage-bps (Jupiter then learns the pocket's signing address; without the flag nothing is sent to Jupiter). Only the swap instruction runs, inside TRADE (no setup, cleanup or other instructions); max-in = the quote's in amount, min-out = its slippage floor. Every mint on the route must be a classic SPL Token mint (Token-2022 refused). Sent as a v0 transaction with Jupiter's lookup tables, read from the configured RPC; always simulated first, and refused when the simulation fails, in particular when the route is deeper than TRADE can carry (TRADE, Jupiter, the AMM and its token transfers use 4 of the runtime's 5 levels). Dry run by default; send = true signs with the trading key.",
  "revoke-self": "The kill switch: this key switches itself off on chain at once; trading stops until the owner (a vault vote) sets a key again. Dry run by default; send = true signs with the trading key.",
};
class Refused extends Error {}
const amountAt = (d: Uint8Array | null | undefined) => (d && d.length >= 72 ? Buffer.from(d).readBigUInt64LE(64) : null);
const q = (v: bigint) => (v === 0n ? "0 quote" : sdk.microWords(v));
/** What is left of each daily limit after `used` (the program's own rolling 24 h sums). */
function leftWords(r: sdk.Risk, used: { given: bigint; shortfall: bigint }): string {
  if (!r.maxAgeSecs) return "no daily limits (price check off)";
  const left = (cap: bigint, u: bigint) => (cap === 0n ? "no limit" : `${q(cap > u ? cap - u : 0n)} of ${sdk.microWords(cap)}`);
  return `left in the rolling 24 h: value traded ${left(r.dayNotional, used.given)}, loss ${left(r.dayLoss, used.shortfall)}`;
}
/** A failed simulation in words: the first program that failed; the pocket's own errors by name and meaning. */
function simWords(program: PublicKey, sim: Simulation): string {
  const line = sim.logs.find((l) => / failed: /.test(l)), m = line?.match(/^Program (\S+) failed: (.*)$/), hit = m?.[2]!.match(/custom program error: (0x[0-9a-f]+)/i);
  const n = hit ? parseInt(hit[1]!, 16) : NaN, mine = m?.[1] === program.toBase58();
  const why = mine && sdk.TP_ERRORS[n] ? `the pocket program refuses it: ${sdk.TP_ERRORS[n]}${sdk.TP_ERROR_WORDS[n] ? `: ${sdk.TP_ERROR_WORDS[n]}` : ""}` : m ? `${m[1] === program.toBase58() ? "the pocket program" : `program ${m[1]}`} fails: ${m[2]}` : "";
  return `${JSON.stringify(sim.err)}${why ? `; ${why}` : sim.logs.length ? `; last log: ${sim.logs[sim.logs.length - 1]}` : ""}`;
}
/** Every trade is simulated before anything is signed (a dry run and a quote too), and refused, with the reason, when the
 *  program would refuse it; else what it would do: tokens sold and bought, and what it adds to the 24 h limits. */
async function simulateTrade(d: TraderDeps, p: { program: PublicKey; state: PublicKey; st: sdk.TradePocketState; me: PublicKey }, ixs: TransactionInstruction[], alts: AddressLookupTableAccount[], iIn: number, iOut: number, what: string) {
  if (!d.simulate) throw new Refused(`this setup cannot simulate: a ${what} is never sent unsimulated`);
  const inAcc = p.st.accounts[iIn]!, outAcc = p.st.accounts[iOut]!;
  const [preIn, preOut] = await Promise.all([inAcc, outAcc].map(async (a) => amountAt((await d.conn.getAccountInfo(a))?.data)));
  const sim = await d.simulate(p.me, ixs, alts, [inAcc, outAcc, p.state]), depth = sdk.invokeDepth(sim.logs);
  if (sdk.isDepthError(sim.err, sim.logs)) throw new Refused(`the route is deeper than TRADE can carry (simulation: ${JSON.stringify(sim.err)}; deepest call ${depth} of ${sdk.STACK_LIMIT}): ask Jupiter for a simpler route (onlyDirectRoutes) or another venue`);
  if (sim.err) throw new Refused(`the simulation failed: ${simWords(p.program, sim)}. Nothing signed or sent.`);
  d.out(`  ✓ simulated: ${sim.unitsConsumed ?? "?"} compute units, deepest call ${depth} of ${sdk.STACK_LIMIT}`);
  const [postIn, postOut, postState] = sim.accounts ?? [];
  const aIn = amountAt(postIn), aOut = amountAt(postOut);
  if (preIn != null && preOut != null && aIn !== null && aOut !== null) d.out(`  quote: sells ${preIn - aIn} of account ${iIn} (raw units; a wrapped-SOL account's synced SOL counts in), buys ${aOut - preOut} of account ${iOut}`);
  if (p.st.risk.maxAgeSecs && postState) {
    const before = sdk.usedInWindow(p.st, d.now()), after = sdk.usedInWindow(sdk.decodeTradePocket(postState), d.now());
    d.out(`  counts ${q(after.given - before.given)} value traded and ${q(after.shortfall - before.shortfall)} loss toward the daily limits; then ${leftWords(p.st.risk, after)}`);
  }
}
/** A --venue-ix or --route-file, as JSON. Never the key file, and a parse error never quotes the file (an MCP caller names
 *  the path, so a file it could not otherwise read must not come back in an error). */
function readJson(d: TraderDeps, opt: Record<string, string | true>, k: string): unknown {
  const path = str(opt, k), real = (p: string) => { try { return realpathSync(p); } catch { return resolve(p); } };
  if (d.settings.keyFile !== undefined && real(path) === real(d.settings.keyFile)) throw new Refused(`--${k} names the trading key's own file`);
  let text: string;
  try { text = (d.readFile ?? ((p) => readFileSync(p, "utf8")))(path); } catch (e) { throw new Refused(`--${k}: ${(e as NodeJS.ErrnoException).code ?? "cannot read"} ${path}`); }
  try { return JSON.parse(text); } catch { throw new Refused(`--${k}: ${path} is not JSON (its text is not shown)`); }
}
const str = (opt: Record<string, string | true>, k: string) => { const v = opt[k]; if (typeof v !== "string") throw new Refused(`--${k} <value> is needed`); return v; };

async function pocket(d: TraderDeps) {
  const s = d.settings, program = new PublicKey(s.program), owner = new PublicKey(s.owner), me = new PublicKey(s.trader);
  const { state } = sdk.tradePocketPdas({ program, owner, id: sdk.pocketId(s.name) });
  const a = await d.conn.getAccountInfo(state);
  if (!a || !a.owner.equals(program)) throw new Refused(`no trading pocket "${s.name}" of ${owner.toBase58()} (${state.toBase58()})`);
  const st = sdk.decodeTradePocket(new Uint8Array(a.data));
  if (!st.owner.equals(owner)) throw new Refused("the pocket's owner is not the settings' owner");
  return { program, state, st, me };
}
async function keyFor(d: TraderDeps, me: PublicKey) {
  const k = await d.key();
  if (!k.publicKey.equals(me)) throw new Refused(`the key is ${k.publicKey.toBase58()}, but the settings name ${me.toBase58()}`);
  return k;
}
const COMMANDS: Record<string, (d: TraderDeps, opt: Record<string, string | true>, yes: boolean) => Promise<void>> = {
  async status(d) {
    const { state, st, me } = await pocket(d), used = sdk.usedInWindow(st, d.now());
    d.out(`Trading pocket "${st.name}" ${state.toBase58()} (signing address ${st.auth.toBase58()})`);
    d.out(st.revoked ? "  trading key: REVOKED" : st.trader!.equals(me) ? "  trading key: this key" : `  trading key: ${st.trader!.toBase58()} (NOT this key)`);
    d.out(`  venues: ${st.venues.map(String).join(", ") || "none"}`);
    for (const [i, a] of st.accounts.entries()) {
      const x = await d.conn.getAccountInfo(a);
      d.out(`  account ${i}: ${a.toBase58()}${x && x.data.length >= 72 ? ` holds ${Buffer.from(x.data).readBigUInt64LE(64)} of ${new PublicKey(x.data.slice(0, 32)).toBase58()}` : " (unread)"}`);
    }
    d.out(`  ${sdk.riskWords(st.risk)}`);
    if (st.risk.maxAgeSecs) d.out(`  last 24 h: traded ${q(used.given)}, lost ${q(used.shortfall)}; ${leftWords(st.risk, used)}`);
    if (d.conn.getBalance) d.out(`  this key's SOL for fees: ${(await d.conn.getBalance(me)) / 1e9}`);
  },
  async quote(d, opt) {
    if ((opt["venue-ix"] !== undefined) === (opt["route-file"] !== undefined || opt["allow-jupiter-api"] !== undefined)) throw new Refused("give --venue-ix (a venue instruction) or a Jupiter route (--route-file, or --allow-jupiter-api), one of them");
    if (opt["venue-ix"] !== undefined) return COMMANDS.trade!(d, opt, false);
    for (const k of ["max-in", "min-out"]) if (opt[k] !== undefined) throw new Refused(`--${k} is the venue trade's; a Jupiter route sets its own`);
    return COMMANDS.jupiter!(d, opt, false);
  },
  async trade(d, opt, yes) {
    const { program, state, st, me } = await pocket(d);
    const mints = await Promise.all(st.accounts.map(async (a) => { const x = await d.conn.getAccountInfo(a); return x && x.data.length >= 32 ? new PublicKey(x.data.slice(0, 32)) : null; }));
    const index = (v: string) => {
      if (/^\d$/.test(v)) return Number(v);
      const i = mints.findIndex((m) => m?.toBase58() === v);
      if (i < 0) throw new Refused(`the pocket holds no account for ${v}`);
      return i;
    };
    const raw = (k: string) => { const v = str(opt, k); if (!/^\d+$/.test(v)) throw new Refused(`--${k} is raw units`); return BigInt(v); };
    let j: { programId: string; accounts: { pubkey: string; isSigner: boolean; isWritable: boolean }[]; data: string };
    j = readJson(d, opt, "venue-ix") as typeof j;
    if (!j || typeof j.programId !== "string" || !Array.isArray(j.accounts) || typeof j.data !== "string") throw new Refused("--venue-ix is { programId, accounts: [{ pubkey, isSigner, isWritable }], data: base64 }");
    const venueIx = new TransactionInstruction({ programId: new PublicKey(j.programId), data: Buffer.from(j.data, "base64"),
      keys: j.accounts.map((a) => ({ pubkey: new PublicKey(a.pubkey), isSigner: !!a.isSigner, isWritable: !!a.isWritable })) });
    let ixs: TransactionInstruction[];
    try { ixs = sdk.tpTradeIxs(program, state, st, mints, { trader: me, venueIx, iIn: index(str(opt, "in")), iOut: index(str(opt, "out")), maxIn: raw("max-in"), minOut: raw("min-out") }); }
    catch (e) { throw new Refused((e as Error).message); }
    const size = sdk.legacySize(me, ixs);
    d.out(`Trade on pocket "${st.name}": sell at most ${str(opt, "max-in")} of account ${index(str(opt, "in"))}, buy at least ${str(opt, "min-out")} of account ${index(str(opt, "out"))}, through ${venueIx.programId.toBase58()}; ${sdk.riskWords(st.risk)}; ${ixs.length > 1 ? `${ixs.length - 1} wrapped-SOL account(s) synced first; ` : ""}${size} bytes`);
    if (size > sdk.LEGACY_MAX) throw new Refused(`the transaction is ${size} bytes, over ${sdk.LEGACY_MAX}: a v1 transaction or lookup table is not built here yet`);
    await simulateTrade(d, { program, state, st, me }, ixs, [], index(str(opt, "in")), index(str(opt, "out")), "trade");
    if (!yes) { d.out("  ✓ checks pass. Dry run: nothing signed or sent. Add --yes to trade."); return; }
    d.out(`  ✓ sent ${(await (await keyFor(d, me)).send([ixs]))[0]}`);
  },
  async jupiter(d, opt, yes) {
    const { program, state, st, me } = await pocket(d);
    const mints = await Promise.all(st.accounts.map(async (a) => { const x = await d.conn.getAccountInfo(a); return x && x.data.length >= 32 ? new PublicKey(x.data.slice(0, 32)) : null; }));
    const index = (v: string) => { if (/^\d$/.test(v)) return Number(v); const i = mints.findIndex((m) => m?.toBase58() === v); if (i < 0) throw new Refused(`the pocket holds no account for ${v}`); return i; };
    const iIn = index(str(opt, "in")), iOut = index(str(opt, "out")), inMint = mints[iIn], outMint = mints[iOut];
    if (!inMint || !outMint) throw new Refused("a pocket account could not be read");
    const inAccount = st.accounts[iIn]!, outAccount = st.accounts[iOut]!;
    let route: sdk.JupiterRoute;
    if (opt["route-file"] !== undefined) {
      if (opt["allow-jupiter-api"] !== undefined || opt.amount !== undefined || opt["slippage-bps"] !== undefined) throw new Refused("--route-file or --allow-jupiter-api (with --amount and --slippage-bps), not both");
      route = readJson(d, opt, "route-file") as sdk.JupiterRoute;
    } else {
      // Privacy: Jupiter learns nothing from this tool unless the trader asks for it here
      if (opt["allow-jupiter-api"] !== true) throw new Refused("no route: give --route-file <file.json>, or --allow-jupiter-api --amount <raw> --slippage-bps <n> to fetch one (Jupiter's API then sees the pocket's signing address)");
      if (!d.fetchJson) throw new Refused("this setup cannot reach Jupiter's API");
      const amount = (() => { const v = str(opt, "amount"); if (!/^\d+$/.test(v)) throw new Refused("--amount is raw units"); return BigInt(v); })();
      let url: string;
      try { url = sdk.jupiterQuoteUrl({ inMint, outMint, amount, slippageBps: Number(str(opt, "slippage-bps")) }); } catch (e) { throw new Refused((e as Error).message); }
      const quote = await d.fetchJson(url) as sdk.JupiterQuote;
      if (quote?.inAmount !== amount.toString()) throw new Refused("Jupiter quoted another amount than asked");
      const req = sdk.jupiterSwapIxsRequest(quote, st.auth, outAccount);
      route = { quote, swap: await d.fetchJson(req.url, req.body) as sdk.JupiterSwapIxs };
    }
    let r: ReturnType<typeof sdk.checkJupiterRoute>;
    try { r = sdk.checkJupiterRoute(route, { auth: st.auth, inMint, outMint, inAccount, outAccount }); } catch (e) { throw new Refused(e instanceof Error ? e.message : String(e)); }
    // every mint on the route, read from the configured RPC: classic SPL Token only
    const owners = await Promise.all(r.mints.map(async (m) => { try { return (await d.conn.getAccountInfo(m))?.owner ?? null; } catch { return null; } }));
    const t22 = sdk.token2022Problems(r.mints, owners);
    if (t22.length) throw new Refused(t22.join("; "));
    // lookup tables, from the configured RPC too (never from Jupiter)
    let alts: AddressLookupTableAccount[];
    try { alts = await Promise.all(r.alts.map(async (k) => sdk.lookupTable(k, await d.conn.getAccountInfo(k)))); } catch (e) { throw new Refused((e as Error).message); }
    let ixs: TransactionInstruction[];
    try { ixs = sdk.tpTradeIxs(program, state, st, mints, { trader: me, venueIx: r.swap, iIn, iOut, maxIn: r.maxIn, minOut: r.minOut }); }
    catch (e) { throw new Refused((e as Error).message); }
    ixs = [sdk.computeLimitIx(Math.min(1_400_000, (r.cuLimit ?? 1_200_000) + 100_000)), ...ixs];
    let size: number;
    try { size = sdk.v0Size(me, ixs, alts); } catch (e) { throw new Refused(`the transaction does not fit (${(e as Error).message})`); }
    d.out(`Jupiter trade on pocket "${st.name}": sell ${r.maxIn} of ${inMint.toBase58()} (account ${iIn}) for at least ${r.minOut} of ${outMint.toBase58()} (account ${iOut}) via ${r.hops.join(" → ")}; ${sdk.riskWords(st.risk)}; v0, ${alts.length} lookup table(s), ${size} bytes`);
    if (size > sdk.LEGACY_MAX) throw new Refused(`the transaction is ${size} bytes, over ${sdk.LEGACY_MAX} even with the lookup tables: ask Jupiter for a route with fewer accounts (maxAccounts)`);
    await simulateTrade(d, { program, state, st, me }, ixs, alts, iIn, iOut, "route");
    if (!yes) { d.out("  ✓ checks pass. Dry run: nothing signed or sent. Add --yes to trade."); return; }
    const k = await keyFor(d, me);
    if (!k.sendV0) throw new Refused("this key cannot send a v0 transaction");
    d.out(`  ✓ sent ${await k.sendV0(ixs, alts)}`);
  },
  async "revoke-self"(d, _opt, yes) {
    const { program, state, st, me } = await pocket(d);
    if (st.revoked) throw new Refused("the pocket's trading key is already revoked");
    if (!st.trader!.equals(me)) throw new Refused(`this key is not the pocket's trading key (${st.trader!.toBase58()})`);
    d.out(`Revoke this key on pocket "${st.name}": trading stops at once; only the owner's vote sets a key again.`);
    if (!yes) { d.out("  Dry run: nothing signed or sent. Add --yes to revoke."); return; }
    d.out(`  ✓ revoked ${(await (await keyFor(d, me)).send([[sdk.tpRevokeSelfIx(program, state, me)]]))[0]}`);
  },
};
export async function runTraderCli(argv: string[], d: TraderDeps): Promise<number> {
  const [cmd, ...rest] = argv;
  if (!cmd || !(cmd in TRADER_OPTIONS)) { d.out(`commands: ${Object.keys(TRADER_OPTIONS).join(" | ")}`); return cmd ? 1 : 0; }
  try {
    const opt: Record<string, string | true> = {};
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i]!;
      if (!a.startsWith("--") || !TRADER_OPTIONS[cmd]!.includes(a.slice(2))) throw new Refused(`unknown argument: ${a}`);
      const nxt = rest[i + 1];
      if (nxt === undefined || nxt.startsWith("--")) opt[a.slice(2)] = true; else { opt[a.slice(2)] = nxt; i++; }
    }
    await COMMANDS[cmd]!(d, opt, opt.yes === true);
    return 0;
  } catch (e) {
    // a refusal of this tool's own is already in words (a simulation's names the program that failed); a send error is not
    const m = e instanceof Error ? e.message : String(e), hit = e instanceof Refused ? null : m.match(/custom program error: (0x[0-9a-f]+)/i), n = hit ? parseInt(hit[1]!, 16) : NaN;
    d.out(`✗ ${m}${sdk.TP_ERRORS[n] ? ` (pocket program: ${sdk.TP_ERRORS[n]}${sdk.TP_ERROR_WORDS[n] ? `: ${sdk.TP_ERROR_WORDS[n]}` : ""})` : ""}`);
    return 1;
  }
}
export function loadTraderSettings(): TraderSettings {
  const path = process.env.PQ_TRADER_SETTINGS;
  if (!path) throw new Error("set PQ_TRADER_SETTINGS to the trading key's settings file (program, owner, name, trader, keychainAccount, rpc)");
  const s = JSON.parse(readFileSync(path, "utf8")) as TraderSettings;
  for (const k of ["program", "owner", "name", "trader", "rpc"] as const) if (typeof s[k] !== "string") throw new Error(`the trader settings file names no ${k}`);
  if (s.keyFile !== undefined && typeof s.keyFile !== "string") throw new Error("the trader settings' keyFile is a path");
  return s;
}
export function realTraderDeps(s: TraderSettings, out: (l: string) => void): TraderDeps {
  const conn = new Connection(s.rpc!, "confirmed");
  return { conn, settings: s, out, now: () => Math.floor(Date.now() / 1000), async key() {
    let kp: Keypair;
    if (s.keyFile !== undefined) {
      // a local key file, as solana-keygen writes it; its text is never shown (keypairFromSecretJson hides it)
      if (s.keychainAccount !== undefined) throw new Error("the trader settings name both keyFile and keychainAccount: name one");
      const mode = statSync(s.keyFile).mode & 0o777;
      if (mode & 0o077) throw new Error(`the key file ${s.keyFile} can be read by other users (mode ${mode.toString(8)}): chmod 600 it`);
      kp = sdk.keypairFromSecretJson(readFileSync(s.keyFile, "utf8"), `the key file ${s.keyFile}`);
    } else {
      if (!s.keychainAccount) throw new Error("the trader settings file names no keychainAccount (or keyFile)");
      const raw = macKeychain.get(s.keychainAccount);
      if (raw === null) throw new Error(`no key in the Keychain (service jarvis, account ${s.keychainAccount})`);
      kp = sdk.keypairFromSecretJson(raw, `the Keychain key ${s.keychainAccount}`);
    }
    return { publicKey: kp.publicKey, send: (txs) => sendLegacy(conn, kp, txs), async sendV0(ixs, alts) {
      const { blockhash, lastValidBlockHeight } = await conn.getLatestBlockhash("confirmed");
      const tx = new VersionedTransaction(MessageV0.compile({ payerKey: kp.publicKey, instructions: ixs, recentBlockhash: blockhash, addressLookupTableAccounts: alts }));
      tx.sign([kp]);
      const sig = base58(tx.signatures[0]!);
      try {
        const got = await conn.sendRawTransaction(tx.serialize());
        if (got !== sig) throw new Error(`the RPC answered with signature ${got}, not this transaction's`);
        const r = await conn.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, "confirmed");
        if (r.value.err) throw new Error(`transaction ${sig} failed on chain: ${JSON.stringify(r.value.err)}`);
        return sig;
      } catch (e) { throw new Error(`${(e as Error).message} — check ${sig} in an explorer before trading again`); }
    } };
  },
  async fetchJson(url, body) {
    if (!url.startsWith(`${sdk.JUPITER_API}/`)) throw new Error("only Jupiter's API");
    const r = await fetch(url, body === undefined ? {} : { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error(`Jupiter: HTTP ${r.status}`);
    return r.json();
  },
  async simulate(payer, ixs, alts, watch) {
    const tx = new VersionedTransaction(MessageV0.compile({ payerKey: payer, instructions: ixs, recentBlockhash: PublicKey.default.toBase58(), addressLookupTableAccounts: alts }));
    const r = await conn.simulateTransaction(tx, { sigVerify: false, replaceRecentBlockhash: true, commitment: "confirmed", ...(watch?.length ? { accounts: { encoding: "base64" as const, addresses: watch.map((k) => k.toBase58()) } } : {}) });
    return { err: r.value.err, logs: r.value.logs ?? [], ...(r.value.unitsConsumed !== undefined ? { unitsConsumed: r.value.unitsConsumed } : {}),
      ...(r.value.accounts ? { accounts: r.value.accounts.map((a) => (a ? new Uint8Array(Buffer.from(a.data[0]!, "base64")) : null)) } : {}) };
  } };
}
if (import.meta.main) {
  let s: TraderSettings;
  try { s = loadTraderSettings(); } catch (e) { console.error(`✗ ${(e as Error).message}`); process.exit(1); }
  process.exit(await runTraderCli(process.argv.slice(2), realTraderDeps(s, (l) => console.log(l))));
}
