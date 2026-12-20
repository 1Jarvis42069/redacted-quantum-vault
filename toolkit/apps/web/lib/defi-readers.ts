// DeFi steps of an exec proposal in plain words (V7 r3: "v7 can stake SOL, lend, borrow, no limits on DeFi"): native
// staking (the Stake program), SPL stake pools (JitoSOL), Kamino lending (klend v2) and wrapped-SOL SyncNative. Read by
// lib/v4-approve-gate stepLine, so the v5 card and the v4 screen read them the same way. Each reader takes exactly one
// shape (program, tag or discriminator, data length, the vault in the signer's place); anything else returns null and
// stays "unrecognised" (fail closed). Marks as elsewhere: ✗ value leaves a position the vault controls for anywhere but
// the vault (as the trading pocket rule); ⚠ something the member should know before approving (a borrow can be
// liquidated, a pool or market this card does not know).
import { PublicKey, StakeProgram, SystemInstruction, SystemProgram, type TransactionInstruction } from "@solana/web3.js";
import { NATIVE_MINT, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID } from "@solana/spl-token";
import { sha256 } from "@noble/hashes/sha256";

export const STAKE_POOL_PROGRAM = new PublicKey("SPoo1Ku8WFXoNDMHPsrGSTSG1Y47rzgn41SLUNakuHy");
export const KLEND_PROGRAM = new PublicKey("KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD");
/** Stake pools this card names (pool account → name). Any other pool gets a ⚠: its fees and manager are its own. */
export const KNOWN_STAKE_POOLS: Record<string, string> = { Jito4APyf642JPZPx3hGc6WWJ8zPKtRbRs4P815Awbb: "Jito (JitoSOL)" };
/** Kamino markets this card names. Any other market gets a ⚠. */
export const KNOWN_KAMINO_MARKETS: Record<string, string> = { "7u3HeHxYDLhnCoErrtycNokbQYbWGzLs6JSDqGAv5PfF": "Kamino main market" };
export const LIQUIDATION_WARNING = "if the collateral loses value, Kamino can sell part of it to repay the loan (liquidation)";
/** V7 r3 reviewer D-L2: beside the declared ceiling when the proposal wraps SOL or moves it into Stake, a stake pool or
 *  Kamino (docs-text DeFi paragraph): why the ceiling is about double what the steps move. A ceiling, not a payment. */
export const DOUBLED_CEILING_NOTE = "Why that is about double what the steps move: the vault program counts each holding that drops (the vault's SOL, then its wrapped SOL or stake account) and does not net SOL moving between the vault's own accounts. It is a ceiling checked while it runs, not a second payment";
/** Does this step move the vault's SOL into another of its holdings (a wrap, a stake account, a stake pool, Kamino)? */
export const movesSolInside = (ix: TransactionInstruction) => ix.programId.equals(StakeProgram.programId) || ix.programId.equals(STAKE_POOL_PROGRAM) || ix.programId.equals(KLEND_PROGRAM)
  || (ix.programId.equals(TOKEN_PROGRAM_ID) && new Uint8Array(ix.data)[0] === 17 && ix.data.length === 1);
const STAKE_SPACE = 200;
const MAX = (1n << 64n) - 1n;

/** `ixs`: every step of the proposal, in order (V7 r3 reviewer F3: a new stake account reads clean only when a later
 *  step of the same proposal initializes it for the vault). Without it such a create is ✗ (fail closed). */
export type DefiCtx = { vault: PublicKey; name: (mint: PublicKey) => string; minted: (mint: PublicKey, units: bigint) => string; own: (mint: PublicKey, account: PublicKey) => string; ixs?: readonly TransactionInstruction[] };

const sol = (l: bigint) => { const f = (l % 1_000_000_000n).toString().padStart(9, "0").replace(/0+$/, ""); return `${(l / 1_000_000_000n).toLocaleString("en-US")}${f ? `.${f}` : ""} SOL`; };
const u32 = (d: Uint8Array, o: number) => new DataView(d.buffer, d.byteOffset, d.byteLength).getUint32(o, true);
const u64 = (d: Uint8Array, o: number) => new DataView(d.buffer, d.byteOffset, d.byteLength).getBigUint64(o, true);
const i64 = (d: Uint8Array, o: number) => new DataView(d.buffer, d.byteOffset, d.byteLength).getBigInt64(o, true);
const key = (d: Uint8Array, o: number) => new PublicKey(d.subarray(o, o + 32));
const short = (k: PublicKey) => k.toBase58();
const vaultAta = (vault: PublicKey, mint: PublicKey, account: PublicKey) => [TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID].some((p) => PublicKey.findProgramAddressSync([vault.toBuffer(), p.toBuffer(), mint.toBuffer()], new PublicKey("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"))[0].equals(account));
const DONT = "do not approve";

// ---------------- the Stake program ----------------
/** A Stake program step, or null. */
export function stakeLine(ix: TransactionInstruction, c: DefiCtx): string | null {
  if (!ix.programId.equals(StakeProgram.programId)) return null;
  const d = new Uint8Array(ix.data), k = ix.keys.map((x) => x.pubkey), v = c.vault;
  if (d.length < 4) return null;
  const tag = u32(d, 0), is = (i: number) => !!k[i]?.equals(v);
  const acct = (i: number) => (k[i] ? `stake account ${short(k[i]!)}` : "a stake account");
  switch (tag) {
    case 0: { // Initialize: staker, withdrawer, lockup (unix i64, epoch u64, custodian)
      if (d.length !== 116 || k.length < 2) return null;
      const staker = key(d, 4), withdrawer = key(d, 36), unix = i64(d, 68), epoch = u64(d, 76), custodian = key(d, 84);
      if (!staker.equals(v) || !withdrawer.equals(v)) return `✗ Set up ${acct(0)} with staker ${staker.equals(v) ? "the vault" : short(staker)} and withdrawer ${withdrawer.equals(v) ? "the vault" : short(withdrawer)}: its SOL would not be the vault's to take back — ${DONT}`;
      const locked = unix !== 0n || epoch !== 0n;
      return `${locked ? "⚠ " : ""}Set up ${acct(0)} for the vault${locked ? `, locked until ${unix ? new Date(Number(unix) * 1000).toISOString().slice(0, 10) : ""}${unix && epoch ? " and " : ""}${epoch ? `epoch ${epoch}` : ""}: nothing can be withdrawn before then${custodian.equals(PublicKey.default) ? "" : `, except by ${short(custodian)}`}` : ""}`;
    }
    case 9: // InitializeChecked: stake, rent, staker, withdrawer (signs)
      if (d.length !== 4 || k.length < 4) return null;
      return is(2) && is(3) ? `Set up ${acct(0)} for the vault` : `✗ Set up ${acct(0)} with staker ${short(k[2]!)} and withdrawer ${short(k[3]!)}, not only the vault: its SOL would not be the vault's to take back — ${DONT}`;
    case 1: case 10: { // Authorize (new key in data) / AuthorizeChecked (new key signs, keys[3])
      if ((tag === 1 && d.length !== 40) || (tag === 10 && d.length !== 8) || k.length < 3 || !is(2)) return null;
      const who = tag === 1 ? key(d, 4) : k[3], role = u32(d, tag === 1 ? 36 : 4) === 1 ? "withdraw" : "stake";
      if (!who) return null;
      return who.equals(v) ? `Keep the vault as the one who may ${role} with ${acct(0)}` : `✗ Hand the right to ${role} with ${acct(0)} to ${short(who)}: ${role === "withdraw" ? "they could take its SOL" : "they could move or stop its stake"} — ${DONT}`;
    }
    case 2: // DelegateStake: stake, vote, clock, stake history, config, authority
      if (d.length !== 4 || k.length < 6 || !is(5)) return null;
      return `Stake ${acct(0)} with validator ${short(k[1]!)}`;
    case 3: // Split: stake, split stake, authority
      if (d.length !== 12 || k.length < 3 || !is(2)) return null;
      return `Move ${sol(u64(d, 4))} from ${acct(0)} into stake account ${short(k[1]!)} (the vault controls both)`;
    case 4: // Withdraw: stake, to, clock, stake history, withdraw authority, [custodian]
      if (d.length !== 12 || k.length < 5 || !is(4)) return null;
      return is(1) ? `Withdraw ${sol(u64(d, 4))} from ${acct(0)} back into the vault`
        : `✗ Withdraw ${sol(u64(d, 4))} from ${acct(0)} to ${short(k[1]!)}, not the vault: SOL in a stake account is not covered by the outflow declaration — ${DONT}`;
    case 5: // Deactivate: stake, clock, authority
      if (d.length !== 4 || k.length < 3 || !is(2)) return null;
      return `Unstake ${acct(0)}: it stops earning and can be withdrawn after the current epoch (about 2 days)`;
    case 7: // Merge: destination, source, clock, stake history, authority
      if (d.length !== 4 || k.length < 5 || !is(4)) return null;
      return `Merge stake account ${short(k[1]!)} into ${acct(0)} (the vault controls both)`;
    default: return null;
  }
}

/** Does `ix` initialize stake account `stake` with the vault as staker and withdrawer (Initialize or InitializeChecked)? */
const initsForVault = (ix: TransactionInstruction, stake: PublicKey, v: PublicKey) => {
  if (!ix.programId.equals(StakeProgram.programId) || !ix.keys[0]?.pubkey.equals(stake)) return false;
  const d = new Uint8Array(ix.data);
  if (d.length === 116 && u32(d, 0) === 0) return key(d, 4).equals(v) && key(d, 36).equals(v);
  return d.length === 4 && u32(d, 0) === 9 && ix.keys.length >= 4 && ix.keys[2]!.pubkey.equals(v) && ix.keys[3]!.pubkey.equals(v);
};
/** A seed as the card may print it (V7 r4, reviewer C-L3): quoted when it is printable ASCII only, else its bytes in
 *  hex, so no control, bidi or look-alike character reaches the card's words. */
// Round 5 (reviewer S4-13): a seed that is not plain text is not spelled out in bytes; the stake account's address,
// printed beside it, is what members check.
export const seedWords = (seed: string) => /^[\x20-\x7e]*$/.test(seed) ? JSON.stringify(seed) : "not plain text";
/** System CreateAccountWithSeed of a stake account from the vault (base = vault, so no extra signer), or null. The
 *  Stake program's Initialize needs no signature, so an account left uninitialized is anyone's to initialize for
 *  themselves (V7 r3 reviewer F3): clean only when a later step of this proposal initializes it for the vault. */
export function stakeCreateLine(ix: TransactionInstruction, c: DefiCtx): string | null {
  if (!ix.programId.equals(SystemProgram.programId) || ix.data.length < 4 || new Uint8Array(ix.data)[0] !== 3) return null;
  let a: ReturnType<typeof SystemInstruction.decodeCreateWithSeed>;
  try { a = SystemInstruction.decodeCreateWithSeed(ix); } catch { return null; }
  if (!a.programId.equals(StakeProgram.programId) || a.space !== STAKE_SPACE || !a.fromPubkey.equals(c.vault) || !a.basePubkey.equals(c.vault)) return null;
  const words = `Put ${sol(BigInt(a.lamports))} from the vault into a new stake account ${short(a.newAccountPubkey)} (seed ${seedWords(a.seed)}; this includes its rent)`;
  const later = c.ixs ? c.ixs.slice(c.ixs.indexOf(ix) + 1) : [];
  if (later.some((x) => initsForVault(x, a.newAccountPubkey, c.vault))) return words;
  return `✗ ${words}, but no later step of this proposal sets it up for the vault: anyone could then make it theirs and take its SOL — ${DONT}`;
}

// ---------------- SPL stake pools ----------------
/** DepositSol (14) and WithdrawSol (16) of the SPL stake pool program, or null. */
export function stakePoolLine(ix: TransactionInstruction, c: DefiCtx): string | null {
  if (!ix.programId.equals(STAKE_POOL_PROGRAM)) return null;
  const d = new Uint8Array(ix.data), k = ix.keys.map((x) => x.pubkey), v = c.vault;
  if (d.length !== 9 || !k[0]) return null;
  const known = KNOWN_STAKE_POOLS[k[0].toBase58()], pool = known ?? `stake pool ${short(k[0])}`;
  const unknown = known ? "" : ` ⚠ This card does not know this pool: its fees and its manager are its own`;
  if (d[0] === 14) { // pool, withdraw authority, reserve, from (signs), destination pool tokens, manager fee, referrer fee, pool mint, system, token, [deposit authority]
    if (k.length < 10 || !k[3]!.equals(v)) return null;
    const mint = k[7]!, referrer = k[6]!.equals(k[4]!) ? "" : ` ⚠ Part of the pool's deposit fee goes to ${short(k[6]!)}`;
    return `Deposit ${sol(u64(d, 1))} from the vault into ${pool}; the pool's tokens (${c.name(mint)}) go to ${c.own(mint, k[4]!)}${unknown}${referrer}`;
  }
  if (d[0] === 16) { // pool, withdraw authority, user transfer authority (signs), source pool tokens, reserve, destination (system), manager fee, pool mint, clock, stake history, stake program, token, [sol withdraw authority]
    if (k.length < 12 || !k[2]!.equals(v)) return null;
    const mint = k[7]!, what = `Swap ${c.minted(mint, u64(d, 1))} from ${c.own(mint, k[3]!)} back to SOL at ${pool}`;
    // V7 r3 reviewer F7 / reviewer D-L1: a payout anywhere but the vault is ✗, as Stake Withdraw and Kamino borrow / withdraw
    if (!k[5]!.equals(v)) return `✗ ${what}, paid to ${short(k[5]!)}, not the vault — ${DONT}${unknown}`;
    return `${what}, into the vault${unknown}`;
  }
  return null;
}

// ---------------- Kamino lending (klend) ----------------
const disc = (name: string) => sha256(new TextEncoder().encode(`global:${name}`)).subarray(0, 8);
const KL = Object.fromEntries(["refresh_reserve", "refresh_obligation", "init_user_metadata", "init_obligation", "init_obligation_farms_for_reserve", "refresh_obligation_farms_for_reserve",
  "deposit_reserve_liquidity_and_obligation_collateral_v2", "borrow_obligation_liquidity_v2", "repay_obligation_liquidity_v2", "withdraw_obligation_collateral_and_redeem_reserve_collateral_v2"]
  .map((n) => [n, disc(n)])) as Record<string, Uint8Array>;
const isKl = (d: Uint8Array, n: string) => d.length >= 8 && KL[n]!.every((b, i) => d[i] === b);
/** The vault's own Kamino position in `market` (klend PDA [tag 0, id 0, owner, market, default, default]: the one
 *  position vault-sdk defi.ts kaminoPdas builds for; the test checks the two agree). */
export const vaultObligation = (vault: PublicKey, market: PublicKey) => PublicKey.findProgramAddressSync(
  [Uint8Array.of(0), Uint8Array.of(0), vault.toBuffer(), market.toBuffer(), PublicKey.default.toBuffer(), PublicKey.default.toBuffer()], KLEND_PROGRAM)[0];

/** A Kamino klend step, or null. `market`: index of the lending market among the step's accounts. */
export function klendLine(ix: TransactionInstruction, c: DefiCtx): string | null {
  if (!ix.programId.equals(KLEND_PROGRAM)) return null;
  const d = new Uint8Array(ix.data), k = ix.keys.map((x) => x.pubkey), v = c.vault, is = (i: number) => !!k[i]?.equals(v);
  const market = (i: number) => { const m = k[i]; if (!m) return { w: "a Kamino market", unknown: "" }; const n = KNOWN_KAMINO_MARKETS[m.toBase58()];
    return { w: n ?? `Kamino market ${short(m)}`, unknown: n ? "" : " ⚠ This card does not know this Kamino market" }; };
  const amount = (mint: PublicKey, a: bigint, all: string) => (a === MAX ? all : c.minted(mint, a));
  // V7 r3 reviewer F2: every step that names a Kamino position (obligation) must name the vault's own; klend lets anyone
  // repay any position, so a repay of someone else's loan would move the vault's tokens into it.
  const notOurs = (o: number, mk: number) => { const ob = k[o], m = k[mk]; return !ob || !m || !ob.equals(vaultObligation(v, m)); };
  const foreign = (o: number, what: string) => `✗ ${what} on Kamino position ${k[o] ? short(k[o]!) : "(none named)"}, which is not the vault's own position in that market — ${DONT}`;
  if (isKl(d, "refresh_reserve") && d.length === 8 && k.length >= 2) return `Update the prices of Kamino reserve ${short(k[0]!)} (moves nothing)`;
  if (isKl(d, "refresh_obligation") && d.length === 8 && k.length >= 2) return notOurs(1, 0) ? foreign(1, "Update") : `Update the vault's Kamino position ${short(k[1]!)} (moves nothing)`;
  if (isKl(d, "refresh_obligation_farms_for_reserve") && d.length === 9 && k.length >= 7) return notOurs(1, 6) ? foreign(1, "Update a reward farm") : `Update the Kamino reward farm of the vault's position (moves nothing)`;
  if (isKl(d, "init_user_metadata") && d.length === 40 && k.length >= 3 && is(0) && is(1)) return `Set up the vault's Kamino account (the vault pays its rent)`;
  if (isKl(d, "init_obligation") && d.length === 10 && k.length >= 4 && is(0) && is(1)) { const m = market(3); return `Open the vault's Kamino position ${short(k[2]!)} in ${m.w} (the vault pays its rent)${m.unknown}`; }
  if (isKl(d, "init_obligation_farms_for_reserve") && d.length === 9 && k.length >= 8 && is(0) && is(1)) return notOurs(2, 7) ? foreign(2, "Join a reward farm") : `Join the reward farm of Kamino reserve ${short(k[4]!)} for the vault's position (the vault pays its rent)`;
  if (isKl(d, "deposit_reserve_liquidity_and_obligation_collateral_v2") && d.length === 16 && k.length >= 13 && is(0)) {
    const mint = k[5]!, m = market(2);
    if (notOurs(1, 2)) return foreign(1, `Lend ${amount(mint, u64(d, 8), `all the ${c.name(mint)} in it`)} from ${c.own(mint, k[9]!)}`);
    return `Lend ${amount(mint, u64(d, 8), `all the ${c.name(mint)} in it`)} from ${c.own(mint, k[9]!)} on ${m.w}, as collateral of the vault's position${m.unknown}`;
  }
  if (isKl(d, "borrow_obligation_liquidity_v2") && d.length === 16 && k.length >= 11 && is(0)) {
    const mint = k[5]!, m = market(2), what = amount(mint, u64(d, 8), `as much ${c.name(mint)} as allowed`);
    if (notOurs(1, 2)) return foreign(1, `Borrow ${what}`);
    if (!vaultAta(v, mint, k[8]!)) return `✗ Borrow ${what} on ${m.w} against the vault's collateral, paid to ${short(k[8]!)}, not the vault's own token account: the vault would owe what someone else receives — ${DONT}`;
    return `⚠ Borrow ${what} on ${m.w} against the vault's collateral, into the vault's own token account: ${LIQUIDATION_WARNING}${m.unknown}`;
  }
  if (isKl(d, "repay_obligation_liquidity_v2") && d.length === 16 && k.length >= 8 && is(0)) {
    const mint = k[4]!, m = market(2);
    if (notOurs(1, 2)) return foreign(1, `Repay ${amount(mint, u64(d, 8), `the whole ${c.name(mint)} loan`)} from ${c.own(mint, k[6]!)}`);
    return `Repay ${amount(mint, u64(d, 8), `the whole ${c.name(mint)} loan`)} of the vault's position on ${m.w}, from ${c.own(mint, k[6]!)}${m.unknown}`;
  }
  if (isKl(d, "withdraw_obligation_collateral_and_redeem_reserve_collateral_v2") && d.length === 16 && k.length >= 13 && is(0)) {
    const mint = k[5]!, m = market(2), a = u64(d, 8), what = a === MAX ? `all the vault's ${c.name(mint)} collateral` : `${a.toLocaleString("en-US")} Kamino collateral units of the ${c.name(mint)} reserve`;
    if (notOurs(1, 2)) return foreign(1, `Withdraw ${what}`);
    if (!vaultAta(v, mint, k[9]!)) return `✗ Withdraw ${what} from ${m.w} to ${short(k[9]!)}, not the vault's own token account — ${DONT}`;
    return `Withdraw ${what} from ${m.w} into the vault's own token account${m.unknown}`;
  }
  return null;
}

/** SyncNative (classic Token 17): the token amount of a wrapped-SOL account catches up with its SOL. Moves nothing. */
export function syncNativeLine(ix: TransactionInstruction, c: DefiCtx): string | null {
  if (!ix.programId.equals(TOKEN_PROGRAM_ID) || ix.data.length !== 1 || new Uint8Array(ix.data)[0] !== 17 || ix.keys.length !== 1) return null;
  const a = ix.keys[0]!.pubkey;
  return vaultAta(c.vault, NATIVE_MINT, a) ? "Count the SOL in the vault's wrapped-SOL account as wrapped SOL (moves nothing)" : `Count the SOL in wrapped-SOL account ${short(a)} as wrapped SOL (moves nothing)`;
}

/** Every DeFi reader, in order: the first that reads the step. */
export const defiLine = (ix: TransactionInstruction, c: DefiCtx): string | null =>
  stakeCreateLine(ix, c) ?? stakeLine(ix, c) ?? stakePoolLine(ix, c) ?? klendLine(ix, c) ?? syncNativeLine(ix, c);
