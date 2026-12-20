// V7 r3 (owner: "v7 can stake SOL lend borrow no limits on DeFi"): instruction builders for the common DeFi flows, as the
// defi-capability fork harness built and ran them (audit-loop/v7/defi-capability/run.ts, 11 PASS on a mainnet fork):
// native stake, the SPL stake pool (JitoSOL), Kamino klend v2. Each returns plain instructions whose only signer is the
// vault PDA (base = vault seeds, no extra keypair: payload.rs lets only the vault sign); the CLI's propose-ixs path
// turns them into one ordinary proposal. Account layouts read here: spl-stake-pool StakePool (Borsh), klend Reserve and
// Obligation (zero-copy, offsets from klend's IDL; the harness's layout.mjs).
import { PublicKey, StakeProgram, SystemProgram, TransactionInstruction, Authorized, Lockup, SYSVAR_CLOCK_PUBKEY, SYSVAR_INSTRUCTIONS_PUBKEY, SYSVAR_RENT_PUBKEY, SYSVAR_STAKE_HISTORY_PUBKEY } from "@solana/web3.js";
import { sha256 } from "@noble/hashes/sha256";
import { ASSOCIATED_TOKEN_PROGRAM, NATIVE_MINT, TOKEN_PROGRAM } from "./constants.ts";
import { ataAddress } from "./payload.ts";

export const STAKE_POOL_PROGRAM = new PublicKey("SPoo1Ku8WFXoNDMHPsrGSTSG1Y47rzgn41SLUNakuHy");
export const JITO_POOL = new PublicKey("Jito4APyf642JPZPx3hGc6WWJ8zPKtRbRs4P815Awbb");
export const KLEND = new PublicKey("KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD");
export const KFARMS = new PublicKey("FarmsPZpWu9i7Kky8tPN37rs2TpmMrAZrC7S7vJa91Hr");
export const KAMINO_MAIN_MARKET = new PublicKey("7u3HeHxYDLhnCoErrtycNokbQYbWGzLs6JSDqGAv5PfF");
export const U64_MAX = (1n << 64n) - 1n;
export const STAKE_SPACE = StakeProgram.space;

const W = (k: PublicKey) => ({ pubkey: k, isSigner: false, isWritable: true }), R = (k: PublicKey) => ({ pubkey: k, isSigner: false, isWritable: false });
const VS = (v: PublicKey, w: boolean) => ({ pubkey: v, isSigner: true, isWritable: w });
const u64le = (n: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, n, true); return b; };
const cat = (...p: Uint8Array[]) => { const o = new Uint8Array(p.reduce((s, x) => s + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return Buffer.from(o); };
const key = (d: Uint8Array, o: number) => new PublicKey(d.subarray(o, o + 32));

/** The vault's own associated token account, made if missing (the vault pays its rent). */
export const ataIdempotentIx = (vault: PublicKey, mint: PublicKey, owner = vault, program = TOKEN_PROGRAM) => new TransactionInstruction({ programId: ASSOCIATED_TOKEN_PROGRAM,
  keys: [VS(vault, true), W(ataAddress(owner, mint, program)), R(owner), R(mint), R(SystemProgram.programId), R(program)], data: Buffer.from([1]) });
export const syncNativeIx = (account: PublicKey) => new TransactionInstruction({ programId: TOKEN_PROGRAM, keys: [W(account)], data: Buffer.from([17]) });
export const closeAccountIx = (account: PublicKey, vault: PublicKey) => new TransactionInstruction({ programId: TOKEN_PROGRAM, keys: [W(account), W(vault), VS(vault, false)], data: Buffer.from([9]) });

// ---------------- native stake ----------------
/** The stake account the vault makes with `seed` (createWithSeed, base = vault): no extra signer. */
export const stakeAccountOf = (vault: PublicKey, seed: string) => PublicKey.createWithSeed(vault, seed, StakeProgram.programId);
/** Create a stake account holding `lamports` (rent included; the caller adds it) and delegate it to `vote`. */
export async function stakeIxs(vault: PublicKey, vote: PublicKey, lamports: bigint, seed: string): Promise<{ ixs: TransactionInstruction[]; stake: PublicKey }> {
  if (seed.length < 1 || seed.length > 32) throw new Error("the seed is 1 to 32 characters");
  const stake = await stakeAccountOf(vault, seed);
  return { stake, ixs: [...StakeProgram.createAccountWithSeed({ fromPubkey: vault, stakePubkey: stake, basePubkey: vault, seed, authorized: new Authorized(vault, vault), lockup: new Lockup(0, 0, PublicKey.default), lamports: Number(lamports) }).instructions,
    ...StakeProgram.delegate({ stakePubkey: stake, authorizedPubkey: vault, votePubkey: vote }).instructions] };
}
export const unstakeIxs = (vault: PublicKey, stake: PublicKey) => StakeProgram.deactivate({ stakePubkey: stake, authorizedPubkey: vault }).instructions;
export const withdrawStakeIxs = (vault: PublicKey, stake: PublicKey, lamports: bigint) => StakeProgram.withdraw({ stakePubkey: stake, authorizedPubkey: vault, toPubkey: vault, lamports: Number(lamports) }).instructions;

// ---------------- SPL stake pool (JitoSOL) ----------------
export type StakePool = { pool: PublicKey; withdrawAuthority: PublicKey; reserveStake: PublicKey; poolMint: PublicKey; managerFeeAccount: PublicKey; tokenProgram: PublicKey; solDepositAuthority: PublicKey | null; solWithdrawAuthority: PublicKey | null };
/** spl-stake-pool's StakePool account (Borsh), the fields DepositSol and WithdrawSol need. */
export function readStakePool(pool: PublicKey, owner: PublicKey, d: Uint8Array): StakePool {
  if (!owner.equals(STAKE_POOL_PROGRAM) || d[0] !== 1) throw new Error(`${pool.toBase58()} is not a stake pool of the SPL stake pool program`);
  let o = 0;
  const u8 = () => d[o++]!, pk = () => { const k = key(d, o); o += 32; return k; }, skip = (n: number) => { o += n; };
  const opt = () => (u8() ? pk() : null), fee = () => skip(16), future = () => { if (u8()) fee(); };
  u8(); pk(); pk(); pk(); u8(); pk(); const reserveStake = pk(), poolMint = pk(), managerFeeAccount = pk(), tokenProgram = pk();
  skip(24); skip(48); fee(); future(); opt(); opt(); fee(); fee(); future(); u8();
  const solDepositAuthority = opt(); fee(); u8(); const solWithdrawAuthority = opt();
  return { pool, withdrawAuthority: PublicKey.findProgramAddressSync([pool.toBuffer(), Buffer.from("withdraw")], STAKE_POOL_PROGRAM)[0], reserveStake, poolMint, managerFeeAccount, tokenProgram, solDepositAuthority, solWithdrawAuthority };
}
/** DepositSol (14): `lamports` from the vault, the pool's tokens into the vault's own token account (made if missing). */
export function stakePoolDepositIxs(vault: PublicKey, p: StakePool, lamports: bigint): TransactionInstruction[] {
  if (p.solDepositAuthority) throw new Error(`stake pool ${p.pool.toBase58()} takes SOL deposits only with its deposit authority's signature`);
  const dest = ataAddress(vault, p.poolMint, p.tokenProgram);
  return [ataIdempotentIx(vault, p.poolMint, vault, p.tokenProgram), new TransactionInstruction({ programId: STAKE_POOL_PROGRAM, data: cat(Uint8Array.of(14), u64le(lamports)),
    keys: [W(p.pool), R(p.withdrawAuthority), W(p.reserveStake), VS(vault, true), W(dest), W(p.managerFeeAccount), W(dest), W(p.poolMint), R(SystemProgram.programId), R(p.tokenProgram)] })];
}
/** WithdrawSol (16): `amount` pool tokens from the vault's own account back to SOL into the vault; `close` also closes the token account. */
export function stakePoolWithdrawIxs(vault: PublicKey, p: StakePool, amount: bigint, close: boolean): TransactionInstruction[] {
  if (p.solWithdrawAuthority) throw new Error(`stake pool ${p.pool.toBase58()} pays SOL out only with its withdraw authority's signature`);
  const src = ataAddress(vault, p.poolMint, p.tokenProgram);
  return [new TransactionInstruction({ programId: STAKE_POOL_PROGRAM, data: cat(Uint8Array.of(16), u64le(amount)),
    keys: [W(p.pool), R(p.withdrawAuthority), VS(vault, false), W(src), W(p.reserveStake), W(vault), W(p.managerFeeAccount), W(p.poolMint), R(SYSVAR_CLOCK_PUBKEY), R(SYSVAR_STAKE_HISTORY_PUBKEY), R(StakeProgram.programId), R(p.tokenProgram)] }),
    ...(close ? [closeAccountIx(src, vault)] : [])];
}

// ---------------- Kamino klend v2 ----------------
/** klend Reserve field offsets (8-byte discriminator included; klend IDL, the harness's layout.mjs). */
export const RESERVE = { lendingMarket: 32, farmCollateral: 64, farmDebt: 96, liquidityMint: 128, liquiditySupply: 160, feeVault: 192, liquidityTokenProgram: 408, collateralMint: 2560, collateralSupply: 2600,
  scopePrices: 5112, switchboardPrice: 5160, switchboardTwap: 5192, pythPrice: 5224 } as const;
/** klend Obligation: deposits (8 x 136 bytes from 96), borrows (5 x 200 bytes from 1208); each entry starts with its reserve. */
export const OBLIGATION = { deposits: 96, depositSize: 136, borrows: 1208, borrowSize: 200 } as const;
export type Reserve = { reserve: PublicKey; market: PublicKey; mint: PublicKey; supply: PublicKey; feeVault: PublicKey; tokenProgram: PublicKey; collateralMint: PublicKey; collateralSupply: PublicKey;
  farmCollateral: PublicKey; farmDebt: PublicKey; scope: PublicKey; pyth: PublicKey; sbPrice: PublicKey; sbTwap: PublicKey };
export function readReserve(reserve: PublicKey, owner: PublicKey, d: Uint8Array): Reserve {
  if (!owner.equals(KLEND) || d.length < 5256) throw new Error(`${reserve.toBase58()} is not a Kamino reserve`);
  const f = (o: number) => key(d, o);
  return { reserve, market: f(RESERVE.lendingMarket), mint: f(RESERVE.liquidityMint), supply: f(RESERVE.liquiditySupply), feeVault: f(RESERVE.feeVault), tokenProgram: f(RESERVE.liquidityTokenProgram),
    collateralMint: f(RESERVE.collateralMint), collateralSupply: f(RESERVE.collateralSupply), farmCollateral: f(RESERVE.farmCollateral), farmDebt: f(RESERVE.farmDebt),
    scope: f(RESERVE.scopePrices), pyth: f(RESERVE.pythPrice), sbPrice: f(RESERVE.switchboardPrice), sbTwap: f(RESERVE.switchboardTwap) };
}
/** The reserves an obligation holds (deposits, then borrows): refresh_obligation needs them, in that order. */
export function obligationReserves(d: Uint8Array): PublicKey[] {
  const out: PublicKey[] = [], z = (k: PublicKey) => k.equals(PublicKey.default);
  for (let i = 0; i < 8; i++) { const k = key(d, OBLIGATION.deposits + OBLIGATION.depositSize * i); if (!z(k)) out.push(k); }
  for (let i = 0; i < 5; i++) { const k = key(d, OBLIGATION.borrows + OBLIGATION.borrowSize * i); if (!z(k)) out.push(k); }
  return out;
}
const disc = (n: string) => sha256(new TextEncoder().encode(`global:${n}`)).subarray(0, 8);
const kix = (n: string, keys: TransactionInstruction["keys"], args: Uint8Array = new Uint8Array(0)) => new TransactionInstruction({ programId: KLEND, keys, data: cat(disc(n), args) });
const NONE = R(KLEND), Z = PublicKey.default;
export const kaminoPdas = (vault: PublicKey, market: PublicKey) => {
  const lma = PublicKey.findProgramAddressSync([Buffer.from("lma"), market.toBuffer()], KLEND)[0];
  const userMeta = PublicKey.findProgramAddressSync([Buffer.from("user_meta"), vault.toBuffer()], KLEND)[0];
  const obligation = PublicKey.findProgramAddressSync([Uint8Array.of(0), Uint8Array.of(0), vault.toBuffer(), market.toBuffer(), Z.toBuffer(), Z.toBuffer()], KLEND)[0];
  return { lma, userMeta, obligation, farmUser: (farm: PublicKey) => PublicKey.findProgramAddressSync([Buffer.from("user"), farm.toBuffer(), obligation.toBuffer()], KFARMS)[0] };
};
const refreshReserve = (r: Reserve) => kix("refresh_reserve", [W(r.reserve), R(r.market), r.pyth.equals(Z) ? NONE : R(r.pyth), r.sbPrice.equals(Z) ? NONE : R(r.sbPrice), r.sbTwap.equals(Z) ? NONE : R(r.sbTwap), r.scope.equals(Z) ? NONE : R(r.scope)]);
const farm = (o: ReturnType<typeof kaminoPdas>, f: PublicKey) => (f.equals(Z) ? [NONE, NONE] : [W(o.farmUser(f)), W(f)]);
/** What the vault's Kamino position has on chain, for the builders: which accounts exist, and the reserves it holds
 *  (each read in full: refresh_obligation refreshes every one of them first). */
export type KaminoState = { userMeta: boolean; obligation: boolean; farms: Set<string>; held: Reserve[] };
function refreshAll(o: ReturnType<typeof kaminoPdas>, s: KaminoState, also: Reserve) {
  const list = [...s.held]; if (!list.some((r) => r.reserve.equals(also.reserve))) list.push(also);
  const seen = new Set<string>(), uniq = list.filter((r) => !seen.has(r.reserve.toBase58()) && seen.add(r.reserve.toBase58()));
  return [...uniq.map(refreshReserve), kix("refresh_obligation", [R(also.market), W(o.obligation), ...s.held.map((r) => R(r.reserve))])];
}
/** Lend `amount` of the reserve's token as collateral (SOL: wrapped first). Opens the vault's Kamino account,
 *  position and reward farm when missing. */
export function kaminoDepositIxs(vault: PublicKey, r: Reserve, amount: bigint, s: KaminoState): TransactionInstruction[] {
  const o = kaminoPdas(vault, r.market), src = ataAddress(vault, r.mint, r.tokenProgram), sol = r.mint.equals(NATIVE_MINT), ixs: TransactionInstruction[] = [];
  if (sol) ixs.push(ataIdempotentIx(vault, NATIVE_MINT), SystemProgram.transfer({ fromPubkey: vault, toPubkey: src, lamports: amount }), syncNativeIx(src));
  if (!s.userMeta) ixs.push(kix("init_user_metadata", [VS(vault, false), VS(vault, true), W(o.userMeta), NONE, R(SYSVAR_RENT_PUBKEY), R(SystemProgram.programId)], Z.toBytes()));
  if (!s.obligation) ixs.push(kix("init_obligation", [VS(vault, false), VS(vault, true), W(o.obligation), R(r.market), R(Z), R(Z), R(o.userMeta), R(SYSVAR_RENT_PUBKEY), R(SystemProgram.programId)], Uint8Array.of(0, 0)));
  if (!r.farmCollateral.equals(Z) && !s.farms.has(r.farmCollateral.toBase58())) ixs.push(kix("init_obligation_farms_for_reserve", [VS(vault, true), R(vault), W(o.obligation), R(o.lma), W(r.reserve), W(r.farmCollateral), W(o.farmUser(r.farmCollateral)), R(r.market), R(KFARMS), R(SYSVAR_RENT_PUBKEY), R(SystemProgram.programId)], Uint8Array.of(0)));
  ixs.push(...refreshAll(o, s.obligation ? s : { ...s, held: [] }, r));
  ixs.push(kix("deposit_reserve_liquidity_and_obligation_collateral_v2", [VS(vault, true), W(o.obligation), R(r.market), R(o.lma), W(r.reserve), R(r.mint), W(r.supply), W(r.collateralMint), W(r.collateralSupply), W(src), NONE, R(TOKEN_PROGRAM), R(r.tokenProgram), R(SYSVAR_INSTRUCTIONS_PUBKEY), ...farm(o, r.farmCollateral), R(KFARMS)], u64le(amount)));
  return ixs;
}
/** Borrow `amount` of the reserve's token into the vault's own token account (made if missing). */
export function kaminoBorrowIxs(vault: PublicKey, r: Reserve, amount: bigint, s: KaminoState): TransactionInstruction[] {
  if (!s.obligation) throw new Error("the vault has no Kamino position yet: deposit collateral first");
  const o = kaminoPdas(vault, r.market), dest = ataAddress(vault, r.mint, r.tokenProgram);
  return [ataIdempotentIx(vault, r.mint, vault, r.tokenProgram), ...refreshAll(o, s, r),
    kix("borrow_obligation_liquidity_v2", [VS(vault, false), W(o.obligation), R(r.market), R(o.lma), W(r.reserve), R(r.mint), W(r.supply), W(r.feeVault), W(dest), NONE, R(r.tokenProgram), R(SYSVAR_INSTRUCTIONS_PUBKEY), ...farm(o, r.farmDebt), R(KFARMS)], u64le(amount))];
}
/** Repay `amount` (U64_MAX: the whole loan) from the vault's own token account. */
export function kaminoRepayIxs(vault: PublicKey, r: Reserve, amount: bigint, s: KaminoState): TransactionInstruction[] {
  if (!s.obligation) throw new Error("the vault has no Kamino position");
  const o = kaminoPdas(vault, r.market);
  return [...refreshAll(o, s, r), kix("repay_obligation_liquidity_v2", [VS(vault, false), W(o.obligation), R(r.market), W(r.reserve), R(r.mint), W(r.supply), W(ataAddress(vault, r.mint, r.tokenProgram)), R(r.tokenProgram), R(SYSVAR_INSTRUCTIONS_PUBKEY), ...farm(o, r.farmDebt), R(o.lma), R(KFARMS)], u64le(amount))];
}
/** Withdraw `amount` collateral units (U64_MAX: all) into the vault's own token account; SOL is unwrapped (its
 *  wrapped-SOL account closed) when `unwrap`. */
export function kaminoWithdrawIxs(vault: PublicKey, r: Reserve, amount: bigint, s: KaminoState, unwrap: boolean): TransactionInstruction[] {
  if (!s.obligation) throw new Error("the vault has no Kamino position");
  const o = kaminoPdas(vault, r.market), dest = ataAddress(vault, r.mint, r.tokenProgram);
  return [ataIdempotentIx(vault, r.mint, vault, r.tokenProgram), ...refreshAll(o, s, r),
    kix("withdraw_obligation_collateral_and_redeem_reserve_collateral_v2", [VS(vault, true), W(o.obligation), R(r.market), R(o.lma), W(r.reserve), R(r.mint), W(r.collateralSupply), W(r.collateralMint), W(r.supply), W(dest), NONE, R(TOKEN_PROGRAM), R(r.tokenProgram), R(SYSVAR_INSTRUCTIONS_PUBKEY), ...farm(o, r.farmCollateral), R(KFARMS)], u64le(amount)),
    ...(unwrap && r.mint.equals(NATIVE_MINT) ? [closeAccountIx(dest, vault)] : [])];
}

// ---------------- raw instructions (propose-ixs) ----------------
/** propose-ixs input: [{ programId, keys: [{ pubkey, isSigner, isWritable }], data: base64 }]. Only the vault may be a
 *  signer (the vault program signs for its PDA alone; any other signer would make the execute fail). */
export function parseIxsJson(json: string, vault: PublicKey): TransactionInstruction[] {
  let raw: unknown;
  try { raw = JSON.parse(json); } catch { throw new Error("--ixs is not JSON"); }
  if (!Array.isArray(raw) || !raw.length) throw new Error("--ixs: a non-empty JSON array of instructions");
  return raw.map((x, i) => {
    const o = x as { programId?: unknown; keys?: unknown; data?: unknown };
    if (typeof o?.programId !== "string" || !Array.isArray(o.keys) || typeof o.data !== "string") throw new Error(`--ixs[${i}]: { programId, keys, data (base64) } expected`);
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(o.data)) throw new Error(`--ixs[${i}].data is not base64`);
    const keys = o.keys.map((k, j) => {
      const kk = k as { pubkey?: unknown; isSigner?: unknown; isWritable?: unknown };
      if (typeof kk?.pubkey !== "string" || typeof kk.isSigner !== "boolean" || typeof kk.isWritable !== "boolean") throw new Error(`--ixs[${i}].keys[${j}]: { pubkey, isSigner, isWritable } expected`);
      const pubkey = new PublicKey(kk.pubkey);
      if (kk.isSigner && !pubkey.equals(vault)) throw new Error(`--ixs[${i}].keys[${j}]: ${kk.pubkey} as a signer: only the vault (${vault.toBase58()}) can sign inside a proposal`);
      return { pubkey, isSigner: kk.isSigner, isWritable: kk.isWritable };
    });
    return new TransactionInstruction({ programId: new PublicKey(o.programId), keys, data: Buffer.from(o.data, "base64") });
  });
}
/** The JSON propose-ixs takes, for instructions built elsewhere. */
export const ixsJson = (ixs: TransactionInstruction[]) => JSON.stringify(ixs.map((ix) => ({ programId: ix.programId.toBase58(), keys: ix.keys.map((k) => ({ pubkey: k.pubkey.toBase58(), isSigner: k.isSigner, isWritable: k.isWritable })), data: Buffer.from(ix.data).toString("base64") })));
