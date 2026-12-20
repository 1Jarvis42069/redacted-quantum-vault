// Checks before a proposal is opened (owner 11-22 items C5, C6; audit r21 C6): steps the vault program refuses at execute
// (P1, P2, item 27 as program F1 has it, and a token multisig account in a step) are refused here first, in plain words, so nobody approves a proposal
// that can never run. Used by the CLI's propose (src/cli.ts) and the site's (apps/web/lib/v5-propose.ts). The program
// stays the authority: this only reads the steps and the accounts they name.
import { PublicKey, type TransactionInstruction } from "@solana/web3.js";
import { ASSOCIATED_TOKEN_PROGRAM, KIND_EXEC, KIND_INTENT, TOKEN_2022_PROGRAM, TOKEN_PROGRAM } from "./constants.ts";
import { decodeExecPayload5, decodeIntent } from "./payload.ts";
import type { AccountReader } from "./accounts.ts";

/** A token program's multisig account: exactly this size (Token-2022 pads any other account away from it). */
export const TOKEN_MULTISIG_LEN = 355;
/** The highest transfer fee the vault sets or creates (P2): 10%. */
export const MAX_FEE_BPS = 1000;
const EXT_TRANSFER_FEE = 1, EXT_CONFIDENTIAL_MINT = 4, EXT_PERMANENT_DELEGATE = 12;
const AUTH_MINT_TOKENS = 0, AUTH_TRANSFER_FEE_CONFIG = 4, AUTH_PERMANENT_DELEGATE = 8;

const u16 = (d: Uint8Array, o: number) => d[o]! | (d[o + 1]! << 8);
const u64 = (d: Uint8Array, o: number) => new DataView(d.buffer, d.byteOffset).getBigUint64(o, true);
const key = (d: Uint8Array, o: number) => d.length >= o + 32 ? new PublicKey(d.subarray(o, o + 32)).toBase58() : null;
/** A Token-2022 mint's state as these checks need it: its mint authority, permanent delegate, whether it has ext 4,
 *  and its transfer fee settings at the start (older, newer: basis points and maximum fee), when it has ext 1. */
type Fee = { bps: number; max: bigint };
type MintState = { authority: string | null; delegate: string | null; confidential: boolean; fee: { older: Fee; newer: Fee } | null };
function mintState(a: { data: Uint8Array; owner: PublicKey } | null): MintState {
  const s: MintState = { authority: null, delegate: null, confidential: false, fee: null };
  if (!a || !a.owner.equals(TOKEN_2022_PROGRAM) || a.data.length < 82) return s;
  const d = a.data;
  if (d[0] === 1) s.authority = key(d, 4);
  if (d.length > 166 && d[165] === 1) for (let o = 166; o + 4 <= d.length;) {
    const t = u16(d, o), len = u16(d, o + 2);
    if (t === 0 && len === 0) break;
    if (t === EXT_CONFIDENTIAL_MINT) s.confidential = true;
    // TransferFeeConfig: config authority 32, withdraw authority 32, withheld 8, older {epoch 8, max 8, bps 2} at 72,
    // newer at 90 (the program's fee_setting)
    if (t === EXT_TRANSFER_FEE && len >= 108 && o + 4 + 108 <= d.length) s.fee = { older: { max: u64(d, o + 4 + 80), bps: u16(d, o + 4 + 88) }, newer: { max: u64(d, o + 4 + 98), bps: u16(d, o + 4 + 106) } };
    if (t === EXT_PERMANENT_DELEGATE && len === 32 && d.subarray(o + 4, o + 36).some((x) => x)) s.delegate = key(d, o + 4);
    o += 4 + len;
  }
  return s;
}

// Audit r21 (program 4f14e0c, lead): the program's 32 KB heap. Each step's account list stays allocated for the whole
// execute, and v5 keeps a record and a holding per writable key. Measured by the program's tests: 16 steps naming 6
// accounts each pass (v4, 53 writable token accounts; v5, 36); 16 steps naming about 17 each, or a v5 execute with 44
// writable token accounts, run out of heap. Refused here above those points: more than 16 x 16 accounts named over all
// steps, or (v5) more than 43 writable token accounts.
export const HEAP_MAX_NAMED = 256, HEAP_MAX_WRITABLE_TOKEN5 = 43;
const isTokenAccount = (a: { data: Uint8Array; owner: PublicKey }) => (a.owner.equals(TOKEN_PROGRAM) || a.owner.equals(TOKEN_2022_PROGRAM)) && (a.data.length === 165 || (a.data.length > 165 && a.data[165] === 2));

/** Why the vault program would refuse these steps, or none. A read that fails is a problem too: the check would be
 *  incomplete. `version`: the program path that runs them (4: a v4 vault; 5: v5, the default). */
export async function stepProblems5(vault: PublicKey, ixs: TransactionInstruction[], chain: AccountReader, version: 4 | 5 = 5): Promise<string[]> {
  const problems: string[] = [], v = vault.toBase58();
  const names = [...new Set(ixs.flatMap((ix) => ix.keys.map((k) => k.pubkey.toBase58())))];
  const read = new Map<string, { data: Uint8Array; owner: PublicKey } | null>();
  for (let i = 0; i < names.length; i += 16) await Promise.all(names.slice(i, i + 16).map(async (n) => {
    try { read.set(n, await chain.getAccountInfo(new PublicKey(n))); }
    catch (e) { problems.push(`account ${n} could not be read (${e instanceof Error ? e.message : String(e)}), so the checks before proposing are incomplete: try again.`); }
  }));
  const named = ixs.reduce((t, ix) => t + ix.keys.length, 0);
  if (named > HEAP_MAX_NAMED) problems.push(`its steps name ${named} accounts in all, more than the vault program's memory holds in one execute (at most ${HEAP_MAX_NAMED}): it would fail when executed. Split it into smaller proposals.`);
  if (version === 5) {
    const writable = [...new Set(ixs.flatMap((ix) => ix.keys.filter((k) => k.isWritable).map((k) => k.pubkey.toBase58())))];
    const tokens = writable.filter((k) => { const a = read.get(k); return !!a && isTokenAccount(a); }).length;
    if (tokens > HEAP_MAX_WRITABLE_TOKEN5) problems.push(`it changes ${tokens} token accounts, more than the vault program's memory holds in one execute (at most ${HEAP_MAX_WRITABLE_TOKEN5}): it would fail when executed. Split it into smaller proposals.`);
  }
  // owner 11-22 item C6: a token program's multisig account in any step
  ixs.forEach((ix, i) => {
    for (const k of ix.keys) {
      const a = read.get(k.pubkey.toBase58());
      if (a && (a.owner.equals(TOKEN_PROGRAM) || a.owner.equals(TOKEN_2022_PROGRAM)) && a.data.length === TOKEN_MULTISIG_LEN)
        problems.push(`step ${i + 1} passes ${k.pubkey.toBase58()}, a token program's multisig account: the vault refuses any step that does (it could stand in as a signer the vault did not count).`);
    }
  });
  // owner 11-22 item C5: P1, P2; audit r21 C6: program F1 (new item 27), F3, F4. Each mint's state as the steps go, from
  // chain and what the token-program steps set.
  const mints = new Map<string, MintState>();
  const mintOf = (m: string) => { let s = mints.get(m); if (!s) { s = mintState(read.get(m) ?? null); mints.set(m, s); } return s; };
  // Program F1: a mint with ext 4 where the vault holds the mint authority, now or at any boundary so far, and the
  // permanent delegate, now or at any boundary so far: each latched on its own (audit r21-check C3, reviewer L: the
  // program's PRE_MINT_AUTH and delegate bit, execute.rs lower_supply and check_confidential).
  const hadAuth = new Set<string>(), hadDelegate = new Set<string>();
  const latch = () => { for (const [m, s] of mints) { if (s.authority === v) hadAuth.add(m); if (s.delegate === v) hadDelegate.add(m); } };
  const both = { has: (m: string) => { const s = mints.get(m); return !!s?.confidential && hadAuth.has(m) && hadDelegate.has(m); } };
  for (const n of names) mintOf(n);
  latch();
  ixs.forEach((ix, i) => {
    const step = `step ${i + 1}`;
    if (!ix.programId.equals(TOKEN_2022_PROGRAM) && !ix.programId.equals(TOKEN_PROGRAM)) {
      // owner 11-22: and the Associated Token program's Create ([] or [0]) and CreateIdempotent ([1]); not RecoverNested ([2])
      const ad = ix.data;
      if (ix.programId.equals(ASSOCIATED_TOKEN_PROGRAM) && (ad.length === 0 || (ad.length === 1 && (ad[0] === 0 || ad[0] === 1)))) return;
      for (const m of new Set(ix.keys.map((k) => k.pubkey.toBase58()))) if (both.has(m))
        problems.push(`${step} calls ${ix.programId.toBase58()} with mint ${m}, which has confidential transfers and the vault as both its mint authority and its permanent delegate (each now or at an earlier step of this proposal): the vault lets only the token program itself touch such a mint (mint, burn, freeze, thaw, transfer, seize, set authority), and the Associated Token program create an account for it.`);
      return;
    }
    if (!ix.programId.equals(TOKEN_2022_PROGRAM)) return;
    const d = new Uint8Array(ix.data), m = ix.keys[0]?.pubkey.toBase58();
    if (!m || !d.length) return;
    // F4: no other program, and not from none to one
    if (d[0] === 36 && d[1] === 1) problems.push(`${step} changes the transfer-hook program of mint ${m}: once a mint exists the vault never changes its hook program, nor gives one to a mint that has none (giving up the hook authority is allowed).`);
    if (d[0] === 26 && d[1] === 0) { // InitializeTransferFeeConfig: two optional keys, then the maximum fee and the rate
      let o = 2; o += d[o] ? 33 : 1; o += d[o] ? 33 : 1;
      if (u16(d, o) > MAX_FEE_BPS) problems.push(`${step} gives mint ${m} a transfer fee of ${u16(d, o) / 100}%: the vault creates no fee above ${MAX_FEE_BPS / 100}%.`);
    }
    if (d[0] === 26 && d[1] === 5 && d.length >= 12) { // SetTransferFee: bps, then the maximum fee; it sets the newer
      const bps = u16(d, 2), max = u64(d, 4), f = mintOf(m).fee;
      // An inherited fee above 10% may stay or be lowered (item 16): the newer at most the start's newer rate and its
      // maximum fee (program F3). The program bounds the newer by the higher of 10% and the start's newer, so a mint
      // whose start newer is 10% or less gets no newer above 10%, whatever its older.
      const inherited = f && f.newer.bps > MAX_FEE_BPS;
      if (bps > MAX_FEE_BPS && !inherited) problems.push(`${step} sets mint ${m}'s transfer fee to ${bps / 100}%: the vault sets no fee above ${MAX_FEE_BPS / 100}%.`);
      if (bps > MAX_FEE_BPS && inherited && bps > f.newer.bps) problems.push(`${step} raises mint ${m}'s transfer fee to ${bps / 100}% (it was ${f.newer.bps / 100}%): a fee above ${MAX_FEE_BPS / 100}% the mint already had may stay or be lowered, never raised.`);
      if (bps > MAX_FEE_BPS && inherited && max > f.newer.max) problems.push(`${step} raises mint ${m}'s maximum transfer fee to ${max} (it was ${f.newer.max}): on a fee above ${MAX_FEE_BPS / 100}% the mint already had, the maximum may stay or be lowered, never raised.`);
    }
    if (d[0] === 27 && d[1] === 0) mintOf(m).confidential = true;
    if (d[0] === 35) mintOf(m).delegate = key(d, 1);
    if (d[0] === 20 || d[0] === 0) mintOf(m).authority = key(d, 2);
    if (d[0] === 6) {
      const to = d[2] === 1 ? key(d, 3) : null, by = ix.keys[1]?.pubkey.toBase58();
      if (d[1] === AUTH_TRANSFER_FEE_CONFIG && to && to !== v && by === v) problems.push(`${step} hands mint ${m}'s transfer-fee authority from the vault to ${to}: the vault never moves it to another key (giving it up is allowed).`);
      if (d[1] === AUTH_MINT_TOKENS) mintOf(m).authority = to;
      if (d[1] === AUTH_PERMANENT_DELEGATE) mintOf(m).delegate = to;
    }
    latch();
  });
  return problems;
}

/** The steps the precheck reads in a v5 proposal: an execute's, or a swap's pre block (audit r21 C6); none otherwise. */
export function checkedSteps5(kind: number, payload: Uint8Array): TransactionInstruction[] {
  if (kind === KIND_EXEC) return decodeExecPayload5(payload).ixs;
  if (kind === KIND_INTENT) { const pre = decodeIntent(payload).pre; return pre ? decodeExecPayload5(pre).ixs : []; }
  return [];
}
