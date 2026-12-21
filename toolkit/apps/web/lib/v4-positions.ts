// LP positions the vault holds (owner, 2026-11-12: "a positions section in overview and assets and a way to manage
// them on all 3 dexs"). Five kinds on three venues: Orca Whirlpools (position NFT), Raydium CLMM (position NFT),
// Raydium CPMM (a fungible LP token), Meteora DAMM v2 (position NFT) and Meteora DLMM (a position account the vault owns).
// Reading uses each venue's own SDK against the member's RPC. Managing is collect fees, take liquidity out (part or
// all) and close: instructions built with the vault as the position's owner, then proposed like any other payment.
// Only the vault signs inside a proposal, so opening a NEW position (it needs a fresh mint key's signature) is not here:
// a position opened from a wallet and sent to the vault is managed from here.
// The approval side (lpLines) does not trust these builders: it reads every account a proposed LP instruction writes
// and refuses one that could send the tokens anywhere but the vault or the position's own pool.
import { ComputeBudgetProgram, Connection, PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import { TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID } from "@solana/spl-token";
import { sha256 } from "@noble/hashes/sha256";
import * as v4 from "@/lib/pq-vault-v4";
import { rpcFetch } from "@/lib/rpc-cool";

// Round 5 (reviewer S2-L2): DataView reads, not Buffer methods; the browser's Buffer polyfill may lack them, and account
// data may be a plain Uint8Array (as vault-sdk payload.ts readPayStep, D4-M1).
const dvOf = (d: Uint8Array) => new DataView(d.buffer, d.byteOffset, d.byteLength);
const rdU64 = (d: Uint8Array, o: number) => dvOf(d).getBigUint64(o, true);
const rdI32 = (d: Uint8Array, o: number) => dvOf(d).getInt32(o, true);
const rdU32 = (d: Uint8Array, o: number) => dvOf(d).getUint32(o, true);
const rdU16 = (d: Uint8Array, o: number) => dvOf(d).getUint16(o, true);

export type Dex = "orca" | "raydium-clmm" | "raydium-clmm-locked" | "raydium-cpmm" | "meteora-damm" | "meteora-dlmm";
const MAIN = v4.NET === "mainnet";
export const LP_PROGRAMS: Record<Dex, { id: PublicKey; venue: string; kind: string }> = {
  orca: { id: new PublicKey("whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc"), venue: "Orca", kind: "Whirlpool" },
  "raydium-clmm": { id: new PublicKey(MAIN ? "CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK" : "DRayAUgENGQBKVaX8owNhgzkEDyoHTGVEGHVJT1E9pfH"), venue: "Raydium", kind: "Concentrated (CLMM)" },
  // A Raydium CLMM position locked for good ("Burn & Earn"): the vault holds its Fee Key NFT, the lock program holds the
  // position. Fees and rewards can be collected through the lock program; the liquidity can never come out (owner 11-17).
  "raydium-clmm-locked": { id: new PublicKey(MAIN ? "LockrWmn6K5twhz3y9w1dQERbmgSaRkfnTeTKbpofwE" : "DRay25Usp3YJAi7beckgpGUC7mGJ2cR1AVPxhYfwVCUX"), venue: "Raydium", kind: "Concentrated (CLMM), locked" },
  "raydium-cpmm": { id: new PublicKey(MAIN ? "CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C" : "DRaycpLY18LhpbydsBWbVJtxpNv9oXPgjRSfpF2bWpYb"), venue: "Raydium", kind: "Standard (CPMM)" },
  "meteora-damm": { id: new PublicKey("cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG"), venue: "Meteora", kind: "DAMM v2" },
  "meteora-dlmm": { id: new PublicKey("LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo"), venue: "Meteora", kind: "DLMM" },
};
export const dexOfProgram = (p: PublicKey) => (Object.keys(LP_PROGRAMS) as Dex[]).find((d) => LP_PROGRAMS[d].id.equals(p));
// CPMM's LP mint authority, which also owns its pool vaults (seed "vault_and_lp_mint_auth_seed").
const CPMM_AUTH = PublicKey.findProgramAddressSync([Buffer.from("vault_and_lp_mint_auth_seed")], LP_PROGRAMS["raydium-cpmm"].id)[0];
const DAMM_AUTH = PublicKey.findProgramAddressSync([Buffer.from("pool_authority")], LP_PROGRAMS["meteora-damm"].id)[0];

export type Position = {
  dex: Dex;
  id: string;              // the position NFT's mint; for DLMM the position account; for CPMM the LP mint
  pool: string;
  mintA: string; mintB: string; decA: number; decB: number;
  amountA: bigint; amountB: bigint;   // what taking all the liquidity out would give now
  feeA: bigint | null; feeB: bigint | null; // fees waiting to be collected; null: none to collect separately (CPMM keeps them in the pool) or unread
  inRange: boolean | null;
  lockedNote?: string;     // part of the liquidity is locked and cannot be taken out
  canWithdraw: boolean;
  share?: bigint;          // CPMM: LP tokens held
};
export type Act = { kind: "collect" } | { kind: "withdraw"; bps: number; close: boolean } | { kind: "close" }; // close: an empty position only

const conn = (rpc: string) => new Connection(rpc, { commitment: "confirmed", fetch: rpcFetch, disableRetryOnRateLimit: true }); // paced (lib/rpc-cool)
const big = (x: { toString(): string } | bigint | number | string | null | undefined) => x === null || x === undefined ? 0n : BigInt(x.toString());
async function decimals(c: Connection, mints: string[]): Promise<Map<string, number>> {
  const u = [...new Set(mints)], out = new Map<string, number>();
  for (let i = 0; i < u.length; i += 100) {
    const r = await c.getMultipleParsedAccounts(u.slice(i, i + 100).map((m) => new PublicKey(m)));
    r.value.forEach((a, j) => { const d = (a?.data as { parsed?: { info?: { decimals?: number } } } | undefined)?.parsed?.info?.decimals; if (d !== undefined) out.set(u[i + j]!, d); });
  }
  return out;
}

// ---- reading ----

/** Every LP position the vault holds, with what it is worth in its two tokens. `errors`: a venue that could not be read. */
export async function readPositions(rpc: string, vault: PublicKey): Promise<{ positions: Position[]; errors: string[] }> {
  const c = conn(rpc), errors: string[] = [];
  const parts = await Promise.all((Object.entries({ orca: readOrca, "raydium-clmm": readClmm, "raydium-clmm-locked": readClmmLocked, "raydium-cpmm": readCpmm, "meteora-damm": readDamm, "meteora-dlmm": readDlmm }) as [Dex, (c: Connection, rpc: string, v: PublicKey) => Promise<Omit<Position, "decA" | "decB">[]>][])
    .map(([d, f]) => f(c, rpc, vault).catch((e) => { errors.push(`${LP_PROGRAMS[d].venue} ${LP_PROGRAMS[d].kind}: ${e instanceof Error ? e.message.slice(0, 120) : String(e)}`); return []; })));
  const raw = parts.flat(), mints = raw.flatMap((p) => [p.mintA, p.mintB]);
  // Owner 2026-12-18 (phone: treasury "$855,532,708,462" for a ~$800 LP): a failed decimals read used to fall back to 0
  // decimals, so raw units showed as whole tokens (SOL x1e9). Now: up to 3 tries, and a position whose decimals are still
  // unknown is left out with a note, never shown at a wrong value.
  let dec = new Map<string, number>();
  for (let i = 0; i < 3 && mints.some((m) => !dec.has(m)); i++) dec = await decimals(c, mints).catch(() => dec);
  const known = raw.filter((p) => dec.has(p.mintA) && dec.has(p.mintB));
  if (known.length < raw.length) errors.push(`LP positions: ${raw.length - known.length} position(s) not shown: token decimals could not be read (try again)`);
  return { positions: known.map((p) => ({ ...p, decA: dec.get(p.mintA)!, decB: dec.get(p.mintB)! })), errors };
}

async function orcaKit(rpc: string, vault: PublicKey) {
  const [kit, orca] = await Promise.all([import("@solana/kit"), import("@orca-so/whirlpools")]);
  const authority = kit.createNoopSigner(kit.address(vault.toBase58()));
  // Wrapped SOL goes through the vault's own token account (never a throwaway keypair, which would have to sign); the
  // vault pays any account it opens.
  orca.setNativeMintWrappingStrategy("ata"); orca.setDefaultFunder(authority);
  return { kit, orca, authority, r: kit.createSolanaRpc(rpc), deployment: MAIN ? orca.WhirlpoolDeployment.mainnet : orca.WhirlpoolDeployment.devnet };
}
async function readOrca(c: Connection, rpc: string, vault: PublicKey) {
  const { kit, orca, authority, r, deployment } = await orcaKit(rpc, vault);
  // Found by hand (11-17: the SDK's fetchPositionsForOwner decodes every NFT the vault holds and failed on a Raydium Fee
  // Key, error 8100002): an Orca position is the account ["position", nft mint] the Whirlpool program owns. Position bundles
  // are not read (as before). Layout: whirlpool at 8, position_mint 40, liquidity u128 72, tick_lower i32 88, tick_upper 92.
  const nfts: string[] = [];
  for (const program of [TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID]) {
    const r2 = await c.getParsedTokenAccountsByOwner(vault, { programId: program });
    for (const a of r2.value) { const i = a.account.data.parsed.info as { mint: string; tokenAmount: { amount: string; decimals: number } }; if (i.tokenAmount.amount === "1" && i.tokenAmount.decimals === 0) nfts.push(i.mint); }
  }
  if (!nfts.length) return [];
  const pdas = nfts.map((m) => PublicKey.findProgramAddressSync([Buffer.from("position"), new PublicKey(m).toBuffer()], LP_PROGRAMS.orca.id)[0]);
  const accs = await c.getMultipleAccountsInfo(pdas);
  const list = accs.flatMap((acc, i) => !acc || !acc.owner.equals(LP_PROGRAMS.orca.id) || acc.data.length < 96 ? [] : [{ data: {
    whirlpool: new PublicKey(acc.data.subarray(8, 40)).toBase58(), positionMint: nfts[i]!, liquidity: rdU64(acc.data, 72) + (rdU64(acc.data, 80) << 64n),
    tickLowerIndex: rdI32(acc.data, 88), tickUpperIndex: rdI32(acc.data, 92) } }]);
  if (!list.length) return [];
  const pools = await c.getMultipleAccountsInfo(list.map((p) => new PublicKey((p as { data: { whirlpool: string } }).data.whirlpool)));
  return Promise.all(list.map(async (p, i) => {
    const d = (p as { data: { whirlpool: string; positionMint: string; liquidity: bigint; tickLowerIndex: number; tickUpperIndex: number } }).data, pool = pools[i]?.data;
    if (!pool) throw new Error("a pool could not be read");
    // Whirlpool layout: tick_current_index i32 at 81, token_mint_a at 101, token_mint_b at 181.
    const tick = rdI32(pool, 81);
    const q = await orca.closePositionInstructions(r, kit.address(d.positionMint), { authority, whirlpoolDeployment: deployment });
    return { dex: "orca" as const, id: d.positionMint, pool: d.whirlpool, mintA: new PublicKey(pool.subarray(101, 133)).toBase58(), mintB: new PublicKey(pool.subarray(181, 213)).toBase58(),
      amountA: q.quote.tokenEstA, amountB: q.quote.tokenEstB, feeA: q.feesQuote.feeOwedA, feeB: q.feesQuote.feeOwedB, inRange: tick >= d.tickLowerIndex && tick < d.tickUpperIndex, canWithdraw: d.liquidity > 0n };
  }));
}

async function raydium(c: Connection, vault: PublicKey) {
  const sdk = await import("@raydium-io/raydium-sdk-v2");
  // Everything here is read over the member's RPC. Raydium's own API (it asks it for the chain time) would learn who is
  // looking at which pool: its address is pointed somewhere the browser refuses at once, and the SDK falls back.
  const ray = await sdk.Raydium.load({ connection: c, owner: vault, cluster: MAIN ? "mainnet" : "devnet", disableFeatureCheck: true, disableLoadToken: true, blockhashCommitment: "confirmed",
    urlConfigs: { BASE_HOST: "http://127.0.0.1:9", SWAP_HOST: "http://127.0.0.1:9" }, apiRequestTimeout: 1000 });
  return { sdk, ray, BN: (await import("bn.js")).default };
}
async function readClmm(c: Connection, _rpc: string, vault: PublicKey) {
  const { sdk, ray } = await raydium(c, vault);
  const list = await ray.clmm.getOwnerPositionInfo({ programId: LP_PROGRAMS["raydium-clmm"].id });
  if (!list.length) return [];
  const epochInfo = await ray.fetchEpochInfo();
  return Promise.all(list.map(async (p) => {
    const info = await ray.clmm.getPoolInfoFromRpc(p.poolId.toBase58());
    const a = await sdk.PoolUtils.getAmountsFromLiquidity({ epochInfo, poolInfo: info.poolInfo, tickLower: p.tickLower, tickUpper: p.tickUpper, liquidity: p.liquidity, slippage: 0, add: false });
    let feeA: bigint | null = null, feeB: bigint | null = null;
    try { // fees: the position's own owed amount plus what has grown inside its range since it was last updated
      const sp = info.computePoolInfo.tickSpacing, arrays = info.tickData[p.poolId.toBase58()]!;
      const tickAt = (t: number) => arrays[sdk.TickArrayUtil.getTickArrayStartIndex(t, sp)]!.ticks[sdk.TickArrayUtil.getTickOffsetInArray(t, sp)]!;
      const f = sdk.PositionUtils.GetPositionFees(info.computePoolInfo, p, tickAt(p.tickLower), tickAt(p.tickUpper));
      feeA = big(f.tokenFeeAmountA); feeB = big(f.tokenFeeAmountB);
    } catch { /* the tick arrays of its range are not among those read: fees stay unshown */ }
    const tick = info.computePoolInfo.tickCurrent;
    return { dex: "raydium-clmm" as const, id: p.nftMint.toBase58(), pool: p.poolId.toBase58(), mintA: info.poolInfo.mintA.address, mintB: info.poolInfo.mintB.address,
      amountA: big(a.amountA.amount), amountB: big(a.amountB.amount), feeA, feeB, inRange: tick >= p.tickLower && tick < p.tickUpper, canWithdraw: !p.liquidity.isZero() };
  }));
}
/** Locked CLMM positions: each Fee Key NFT the vault holds names a lock account (PDA of the lock program and the key's
 *  mint), which names the CLMM position. Read like a normal CLMM position; it can never be withdrawn. */
async function readClmmLocked(c: Connection, _rpc: string, vault: PublicKey) {
  const lockProgram = LP_PROGRAMS["raydium-clmm-locked"].id;
  const accs = await c.getParsedTokenAccountsByOwner(vault, { programId: TOKEN_PROGRAM_ID });
  const nfts = accs.value.map((a) => a.account.data.parsed.info as { mint: string; tokenAmount: { amount: string; decimals: number } }).filter((i) => i.tokenAmount.amount === "1" && i.tokenAmount.decimals === 0);
  if (!nfts.length) return [];
  const { sdk, ray } = await raydium(c, vault);
  const locks = nfts.map((n) => ({ mint: n.mint, pda: sdk.getPdaLockClPositionIdV2(lockProgram, new PublicKey(n.mint)).publicKey }));
  const infos = await c.getMultipleAccountsInfo(locks.map((l) => l.pda));
  const found = locks.map((l, i) => ({ ...l, acc: infos[i] })).filter((l) => l.acc?.owner.equals(lockProgram));
  if (!found.length) return [];
  const epochInfo = await ray.fetchEpochInfo();
  return Promise.all(found.map(async (l) => {
    const lock = sdk.LockClPositionLayoutV2.decode(l.acc!.data);
    if (!lock.lockNftMint.equals(new PublicKey(l.mint))) throw new Error("a lock account names another Fee Key");
    const posAcc = await c.getAccountInfo(lock.positionId); if (!posAcc) throw new Error("the locked position account is gone");
    const p = sdk.PersonalPositionLayout.decode(posAcc.data);
    const info = await ray.clmm.getPoolInfoFromRpc(lock.poolId.toBase58());
    const a = await sdk.PoolUtils.getAmountsFromLiquidity({ epochInfo, poolInfo: info.poolInfo, tickLower: p.tickLower, tickUpper: p.tickUpper, liquidity: p.liquidity, slippage: 0, add: false });
    let feeA: bigint | null = null, feeB: bigint | null = null;
    try {
      const sp = info.computePoolInfo.tickSpacing, arrays = info.tickData[lock.poolId.toBase58()]!;
      const tickAt = (t: number) => arrays[sdk.TickArrayUtil.getTickArrayStartIndex(t, sp)]!.ticks[sdk.TickArrayUtil.getTickOffsetInArray(t, sp)]!;
      const f = sdk.PositionUtils.GetPositionFees(info.computePoolInfo, p as never, tickAt(p.tickLower), tickAt(p.tickUpper));
      feeA = big(f.tokenFeeAmountA); feeB = big(f.tokenFeeAmountB);
    } catch { /* the tick arrays of its range are not among those read: fees stay unshown */ }
    const tick = info.computePoolInfo.tickCurrent;
    return { dex: "raydium-clmm-locked" as const, id: l.mint, pool: lock.poolId.toBase58(), mintA: info.poolInfo.mintA.address, mintB: info.poolInfo.mintB.address,
      amountA: big(a.amountA.amount), amountB: big(a.amountB.amount), feeA, feeB, inRange: tick >= p.tickLower && tick < p.tickUpper, canWithdraw: false,
      lockedNote: "Locked for good (Raydium Burn & Earn): its fees can be collected; the liquidity itself can never be taken out" };
  }));
}
async function readCpmm(c: Connection, _rpc: string, vault: PublicKey) {
  // A CPMM LP token is an ordinary token whose mint authority is CPMM's authority; its pool names it at offset 136.
  const accs = await c.getParsedTokenAccountsByOwner(vault, { programId: TOKEN_PROGRAM_ID });
  const held = accs.value.map((a) => a.account.data.parsed.info as { mint: string; tokenAmount: { amount: string } }).filter((i) => i.tokenAmount.amount !== "0");
  if (!held.length) return [];
  const mints = await c.getMultipleParsedAccounts(held.map((h) => new PublicKey(h.mint)));
  const lps = held.filter((_, i) => (mints.value[i]?.data as { parsed?: { info?: { mintAuthority?: string } } })?.parsed?.info?.mintAuthority === CPMM_AUTH.toBase58());
  if (!lps.length) return [];
  const { ray } = await raydium(c, vault);
  return Promise.all(lps.map(async (h) => {
    const found = await c.getProgramAccounts(LP_PROGRAMS["raydium-cpmm"].id, { dataSlice: { offset: 0, length: 0 }, filters: [{ memcmp: { offset: 136, bytes: h.mint } }] });
    if (found.length !== 1) throw new Error(`no single pool for LP token ${h.mint}`);
    const info = await ray.cpmm.getPoolInfoFromRpc(found[0]!.pubkey.toBase58()), lp = BigInt(h.tokenAmount.amount), supply = big(info.rpcData.lpAmount);
    return { dex: "raydium-cpmm" as const, id: h.mint, pool: found[0]!.pubkey.toBase58(), mintA: info.poolInfo.mintA.address, mintB: info.poolInfo.mintB.address,
      amountA: supply ? big(info.rpcData.baseReserve) * lp / supply : 0n, amountB: supply ? big(info.rpcData.quoteReserve) * lp / supply : 0n, feeA: null, feeB: null, inRange: null, canWithdraw: true, share: lp };
  }));
}
async function damm(c: Connection) { const m = await import("@meteora-ag/cp-amm-sdk"); return { m, cp: new m.CpAmm(c), BN: (await import("bn.js")).default }; }
async function readDamm(c: Connection, _rpc: string, vault: PublicKey) {
  const { m, cp } = await damm(c);
  const list = await cp.getPositionsByUser(vault);
  return Promise.all(list.map(async (p) => {
    const s = p.positionState, pool = await cp.fetchPoolState(s.pool);
    const q = cp.getWithdrawQuote({ liquidityDelta: s.unlockedLiquidity, minSqrtPrice: pool.sqrtMinPrice, maxSqrtPrice: pool.sqrtMaxPrice, sqrtPrice: pool.sqrtPrice,
      collectFeeMode: pool.collectFeeMode, tokenAAmount: pool.tokenAAmount, tokenBAmount: pool.tokenBAmount, liquidity: pool.liquidity });
    const fee = m.getUnClaimLpFee(pool, s), locked = !s.permanentLockedLiquidity.isZero() || !s.vestedLiquidity.isZero();
    return { dex: "meteora-damm" as const, id: s.nftMint.toBase58(), pool: s.pool.toBase58(), mintA: pool.tokenAMint.toBase58(), mintB: pool.tokenBMint.toBase58(),
      amountA: big(q.outAmountA), amountB: big(q.outAmountB), feeA: big(fee.feeTokenA), feeB: big(fee.feeTokenB), inRange: null, canWithdraw: !s.unlockedLiquidity.isZero(),
      lockedNote: locked ? "Part of this position is locked (permanently or vesting): its fees can be collected, its locked liquidity cannot be taken out" : undefined };
  }));
}
async function dlmmSdk() { const m = await import("@meteora-ag/dlmm"); return { DLMM: m.default, BN: (await import("bn.js")).default }; }
async function readDlmm(c: Connection, _rpc: string, vault: PublicKey) {
  const { DLMM } = await dlmmSdk();
  const map = await DLMM.getAllLbPairPositionsByUser(c, vault, { cluster: MAIN ? "mainnet-beta" : "devnet" });
  return [...map.values()].flatMap((info) => info.lbPairPositionsData.map((p) => ({
    dex: "meteora-dlmm" as const, id: p.publicKey.toBase58(), pool: info.publicKey.toBase58(), mintA: info.tokenX.publicKey.toBase58(), mintB: info.tokenY.publicKey.toBase58(),
    amountA: BigInt(p.positionData.totalXAmount.split(".")[0]!), amountB: BigInt(p.positionData.totalYAmount.split(".")[0]!), feeA: big(p.positionData.feeX), feeB: big(p.positionData.feeY),
    inRange: info.lbPair.activeId >= p.positionData.lowerBinId && info.lbPair.activeId <= p.positionData.upperBinId, canWithdraw: p.positionData.totalXAmount !== "0" || p.positionData.totalYAmount !== "0",
  })));
}

// ---- managing ----

/** The instructions for `act` on `p`, run as the vault. Nothing else may sign; compute settings are left out (a vault
 *  proposal cannot carry them; the executing device sets its own). `slippageBps`: how far the amounts taken out may
 *  fall short of what they would be now before the venue refuses (the proposal may wait hours for its approvals). */
export async function positionIxs(rpc: string, vault: PublicKey, p: Position, act: Act, slippageBps: number): Promise<TransactionInstruction[]> {
  const c = conn(rpc), all = act.kind === "withdraw" && act.bps >= 10_000;
  const min = (x: bigint) => act.kind !== "withdraw" ? 0n : x * BigInt(act.bps) / 10_000n * BigInt(10_000 - slippageBps) / 10_000n;
  let ixs: TransactionInstruction[];
  if (p.dex === "orca") {
    const { kit, orca, authority, r, deployment } = await orcaKit(rpc, vault), mint = kit.address(p.id);
    const built = act.kind === "collect" ? await orca.harvestPositionInstructions(r, mint, { authority, whirlpoolDeployment: deployment })
      : act.kind === "close" || (all && act.close) ? await orca.closePositionInstructions(r, mint, { authority, slippageToleranceBps: slippageBps, whirlpoolDeployment: deployment })
      : await orca.decreaseLiquidityInstructions(r, mint, { liquidity: await orcaLiquidity(c, p.id) * BigInt(act.bps) / 10_000n }, { authority, slippageToleranceBps: slippageBps, whirlpoolDeployment: deployment });
    ixs = built.instructions.map(fromKit);
  } else if (p.dex === "raydium-clmm") {
    const { sdk, ray, BN } = await raydium(c, vault);
    const pos = (await ray.clmm.getOwnerPositionInfo({ programId: LP_PROGRAMS["raydium-clmm"].id })).find((x) => x.nftMint.toBase58() === p.id);
    if (!pos) throw new Error("the vault no longer holds this position");
    const info = await ray.clmm.getPoolInfoFromRpc(p.pool);
    if (act.kind === "close") { const { transaction, signers } = await ray.clmm.closePosition({ poolInfo: info.poolInfo, poolKeys: info.poolKeys, ownerPosition: pos, txVersion: sdk.TxVersion.LEGACY });
      if (signers.length) throw new Error("Raydium asked for a second signature, which a vault cannot give"); return clean(transaction.instructions, vault); }
    const liquidity = act.kind === "collect" ? new BN(0) : pos.liquidity.mul(new BN(act.bps)).div(new BN(10_000));
    const { transaction, signers } = await ray.clmm.decreaseLiquidity({ poolInfo: info.poolInfo, poolKeys: info.poolKeys, ownerPosition: pos, ownerInfo: { useSOLBalance: false, closePosition: all && act.kind === "withdraw" && act.close },
      liquidity, amountMinA: new BN(min(p.amountA).toString()), amountMinB: new BN(min(p.amountB).toString()), associatedOnly: true, checkCreateATAOwner: false, txVersion: sdk.TxVersion.LEGACY });
    if (signers.length) throw new Error("Raydium asked for a second signature, which a vault cannot give");
    ixs = transaction.instructions;
  } else if (p.dex === "raydium-clmm-locked") {
    if (act.kind !== "collect") throw new Error("this position is locked for good: only its fees can be collected");
    const { sdk, ray } = await raydium(c, vault);
    const lockProgram = LP_PROGRAMS["raydium-clmm-locked"].id, pda = sdk.getPdaLockClPositionIdV2(lockProgram, new PublicKey(p.id)).publicKey;
    const la = await c.getAccountInfo(pda); if (!la?.owner.equals(lockProgram)) throw new Error("the lock account for this Fee Key is gone");
    const lockData = sdk.LockClPositionLayoutV2.decode(la.data);
    const info = await ray.clmm.getPoolInfoFromRpc(lockData.poolId.toBase58()); // pool keys from the member's RPC, never Raydium's API
    const { transaction, signers } = await ray.clmm.harvestLockPosition({ lockData, poolKeys: info.poolKeys, programId: lockProgram, ownerInfo: { useSOLBalance: false },
      associatedOnly: true, checkCreateATAOwner: false, txVersion: sdk.TxVersion.LEGACY });
    if (signers.length) throw new Error("Raydium asked for a second signature, which a vault cannot give");
    ixs = transaction.instructions;
  } else if (p.dex === "raydium-cpmm") {
    if (act.kind !== "withdraw") throw new Error("a Raydium standard pool keeps its fees inside the pool: they come out with the liquidity");
    const { sdk, ray, BN } = await raydium(c, vault);
    const info = await ray.cpmm.getPoolInfoFromRpc(p.pool);
    const { transaction, signers } = await ray.cpmm.withdrawLiquidity({ poolInfo: info.poolInfo, poolKeys: info.poolKeys, lpAmount: new BN((p.share! * BigInt(act.bps) / 10_000n).toString()),
      slippage: new sdk.Percent(slippageBps, 10_000), closeWsol: false, txVersion: sdk.TxVersion.LEGACY });
    if (signers.length) throw new Error("Raydium asked for a second signature, which a vault cannot give");
    ixs = transaction.instructions;
  } else if (p.dex === "meteora-damm") {
    const { m, cp, BN } = await damm(c);
    const it = (await cp.getPositionsByUser(vault)).find((x) => x.positionState.nftMint.toBase58() === p.id);
    if (!it) throw new Error("the vault no longer holds this position");
    const s = it.positionState, pool = await cp.fetchPoolState(s.pool);
    const base = { owner: vault, position: it.position, pool: s.pool, positionNftAccount: it.positionNftAccount, tokenAMint: pool.tokenAMint, tokenBMint: pool.tokenBMint,
      tokenAVault: pool.tokenAVault, tokenBVault: pool.tokenBVault, tokenAProgram: m.getTokenProgram(pool.tokenAFlag), tokenBProgram: m.getTokenProgram(pool.tokenBFlag) };
    let tx;
    if (act.kind === "collect") tx = await cp.claimPositionFee({ ...base, receiver: vault, feePayer: vault });
    else if (act.kind === "close") tx = await cp.closePosition({ owner: vault, pool: s.pool, position: it.position, positionNftMint: s.nftMint, positionNftAccount: it.positionNftAccount });
    else {
      const vestings = (await cp.getAllVestingsByPosition(it.position)).map((x) => ({ account: x.publicKey, vestingState: x.account }));
      const th = { tokenAAmountThreshold: new BN(min(p.amountA).toString()), tokenBAmountThreshold: new BN(min(p.amountB).toString()), vestings, currentPoint: await m.getCurrentPoint(c, pool.activationType) };
      tx = all && act.close ? await cp.removeAllLiquidityAndClosePosition({ owner: vault, position: it.position, positionNftAccount: it.positionNftAccount, poolState: pool, positionState: s, ...th })
        : all ? await cp.removeAllLiquidity({ ...base, ...th })
        : await cp.removeLiquidity({ ...base, ...th, liquidityDelta: s.unlockedLiquidity.mul(new BN(act.bps)).div(new BN(10_000)) });
    }
    ixs = tx.instructions;
  } else {
    const { DLMM, BN } = await dlmmSdk();
    const pair = await DLMM.create(c, new PublicKey(p.pool), { cluster: MAIN ? "mainnet-beta" : "devnet" });
    const pos = await pair.getPosition(new PublicKey(p.id));
    const txs = act.kind === "close" ? [await pair.closePosition({ owner: vault, position: pos })] : act.kind === "collect" ? [...await pair.claimSwapFee({ owner: vault, position: pos }), ...(pos.positionData.rewardOne.isZero() && pos.positionData.rewardTwo.isZero() ? [] : await pair.claimAllRewardsByPosition({ owner: vault, position: pos }))]
      : await pair.removeLiquidity({ user: vault, position: pos.publicKey, fromBinId: pos.positionData.lowerBinId, toBinId: pos.positionData.upperBinId, bps: new BN(act.bps), shouldClaimAndClose: all && act.close });
    ixs = txs.flatMap((t) => t.instructions);
  }
  return clean(ixs, vault);
}
async function orcaLiquidity(c: Connection, positionMint: string): Promise<bigint> {
  // Position PDA ["position", mint]; liquidity u128 at 72 (discriminator 8, whirlpool 32, position_mint 32).
  const [pda] = PublicKey.findProgramAddressSync([Buffer.from("position"), new PublicKey(positionMint).toBuffer()], LP_PROGRAMS.orca.id);
  const d = (await c.getAccountInfo(pda))?.data; if (!d) throw new Error("the position account is gone");
  return rdU64(d, 72) + (rdU64(d, 80) << 64n);
}
function fromKit(ix: { programAddress: string; accounts?: readonly { address: string; role: number }[]; data?: ArrayLike<number> }): TransactionInstruction {
  // kit AccountRole: 0 readonly, 1 writable, 2 readonly signer, 3 writable signer.
  return new TransactionInstruction({ programId: new PublicKey(ix.programAddress), data: Buffer.from(ix.data ?? []),
    keys: (ix.accounts ?? []).map((a) => ({ pubkey: new PublicKey(a.address), isSigner: a.role >= 2, isWritable: (a.role & 1) === 1 })) });
}
function clean(ixs: TransactionInstruction[], vault: PublicKey): TransactionInstruction[] {
  const out = ixs.filter((ix) => !ix.programId.equals(ComputeBudgetProgram.programId));
  const other = out.flatMap((ix) => ix.keys.filter((k) => k.isSigner && !k.pubkey.equals(vault)));
  if (other.length) throw new Error(`this needs a signature from ${other[0]!.pubkey.toBase58()}, which is not the vault`);
  if (!out.length) throw new Error("there is nothing to do for this position");
  return out;
}
/** The programs a set of instructions calls, for the vault's allowed list. */
export const programsOf = (ixs: TransactionInstruction[]) => [...new Map(ixs.map((ix) => [ix.programId.toBase58(), ix.programId])).values()];

// ---- what an approver sees ----

const anchorDisc = (s: string) => Buffer.from(sha256(new TextEncoder().encode(s)).subarray(0, 8)).toString("hex");
const WORDS: Record<string, string> = {
  collect_fees: "collect the position's trading fees", collect_fees_v2: "collect the position's trading fees", claim_fee: "collect the position's trading fees", claim_fee2: "collect the position's trading fees", claim_position_fee: "collect the position's trading fees",
  collect_reward: "collect the position's rewards", collect_reward_v2: "collect the position's rewards", claim_reward: "collect the position's rewards", claim_reward2: "collect the position's rewards",
  update_fees_and_rewards: "bring the position's fee count up to date (moves nothing)",
  collect_clmm_fees_and_rewards: "collect the locked position's trading fees and rewards (the liquidity stays locked)",
  decrease_liquidity: "take liquidity out of the position", decrease_liquidity_v2: "take liquidity out of the position", remove_liquidity: "take liquidity out of the position", remove_liquidity2: "take liquidity out of the position",
  remove_liquidity_by_range: "take liquidity out of the position", remove_liquidity_by_range2: "take liquidity out of the position", remove_all_liquidity: "take all liquidity out of the position", withdraw: "take liquidity out of the pool (burns LP tokens of the vault)",
  close_position: "close the position (its account's rent comes back)", close_position_with_token_extensions: "close the position (its account's rent comes back)", close_position2: "close the position (its account's rent comes back)", close_position_if_empty: "close the position if it is empty",
};
const BY_DISC = new Map(Object.keys(WORDS).map((n) => [anchorDisc(`global:${n}`), n]));
const POOL_DISC = new Set(["account:Whirlpool", "account:PoolState", "account:Pool", "account:LbPair"].map(anchorDisc));
/** The known LP instruction `ix` is, or null. */
export const lpIxName = (ix: TransactionInstruction) => dexOfProgram(ix.programId) ? BY_DISC.get(Buffer.from(ix.data.subarray(0, 8)).toString("hex")) ?? null : null;

type Acc = { owner: string; data: Buffer } | null;
/** The LP instructions of a proposal as lines an approver can trust: read from chain, every account each instruction
 *  writes is accounted for. Tokens may stay in the position's own pool or go to the vault; anything else is ✗.
 *  `opens`: token accounts this proposal itself opens, with their owner (they are not on chain yet). Keyed by instruction index. */
export async function lpLines(rpc: string, vault: PublicKey, ixs: TransactionInstruction[], opens: Map<string, string>): Promise<Record<number, string>> {
  const c = conn(rpc);
  return lpLinesFrom(async (keys) => (await c.getMultipleAccountsInfo(keys)).map((a) => (a ? { owner: a.owner.toBase58(), data: a.data } : null)), vault, ixs, opens);
}
/** lpLines with the accounts read by `read` (at most 100 per call, in order; null: no account there): the reader the
 *  caller already has, e.g. the v5 approval card's (lib/v5-card lpOf), or a test's own chain. */
export async function lpLinesFrom(read: (keys: PublicKey[]) => Promise<({ owner: string; data: Uint8Array } | null)[]>, vault: PublicKey, ixs: TransactionInstruction[], opens: Map<string, string>): Promise<Record<number, string>> {
  const idx = ixs.map((ix, i) => [ix, i] as const).filter(([ix]) => dexOfProgram(ix.programId));
  if (!idx.length) return {};
  const want = [...new Set(idx.flatMap(([ix]) => ix.keys.map((k) => k.pubkey.toBase58())))];
  const got = new Map<string, Acc>();
  for (let i = 0; i < want.length; i += 100) {
    const r = await read(want.slice(i, i + 100).map((a) => new PublicKey(a)));
    if (r.length !== Math.min(100, want.length - i)) throw new Error("the RPC answered for another number of accounts");
    r.forEach((a, j) => got.set(want[i + j]!, a ? { owner: a.owner, data: Buffer.from(a.data) } : null));
  }
  const out: Record<number, string> = {}, V = vault.toBase58();
  for (const [ix, i] of idx) {
    const dex = dexOfProgram(ix.programId)!, P = ix.programId.toBase58(), where = `${LP_PROGRAMS[dex].venue} ${LP_PROGRAMS[dex].kind}`;
    // The lock program acts through the CLMM program: the pool, the position and its ticks belong to CLMM, and its own lock
    // account to the lock program. Both count as the venue's state; nothing else is widened.
    const own = new Set(dex === "raydium-clmm-locked" ? [P, LP_PROGRAMS["raydium-clmm"].id.toBase58()] : [P]);
    // Locked CLMM, and only these two (read 11-17 on the treasury's Fee Key): the locked position NFT's token account, owned
    // by the lock program's authority and holding exactly that 1 NFT; and CLMM's old "protocol position" PDA for this pool
    // and this position's own ticks, which Raydium no longer creates (not on chain) but the instruction still names.
    let lockAuth: string | null = null, protocolPda: string | null = null;
    if (dex === "raydium-clmm-locked") {
      try {
        const sdk = await import("@raydium-io/raydium-sdk-v2"), clmm = LP_PROGRAMS["raydium-clmm"].id;
        lockAuth = PublicKey.findProgramAddressSync([Buffer.from("program_authority_seed")], ix.programId)[0].toBase58();
        const posAcc = got.get(ix.keys[6]?.pubkey.toBase58() ?? ""), poolKey = ix.keys[7]?.pubkey;
        if (posAcc?.owner === clmm.toBase58() && poolKey) {
          const pp = sdk.PersonalPositionLayout.decode(posAcc.data);
          if (pp.poolId.equals(poolKey)) protocolPda = sdk.getPdaProtocolPositionAddress(clmm, poolKey, pp.tickLower, pp.tickUpper).publicKey.toBase58();
        }
      } catch { /* unread: neither exception applies, and the generic checks bar what they cannot account for */ }
    }
    let name = lpIxName(ix);
    // Raydium CLMM has no collect instruction: it collects by taking out 0 liquidity (u128 right after the discriminator).
    if (dex === "raydium-clmm" && name?.startsWith("decrease_liquidity") && ix.data.length >= 24 && ix.data.subarray(8, 24).every((b) => b === 0)) name = "collect_fees";
    if (!name) { out[i] = `⚠ ${where}: an instruction this page does not know (${ix.data.length} bytes) — do not approve unless you know what it is`; continue; }
    const pools = ix.keys.filter((k) => { const a = got.get(k.pubkey.toBase58()); return !!a && own.has(a.owner) && POOL_DISC.has(a.data.subarray(0, 8).toString("hex")); }).map((k) => k.pubkey.toBase58());
    const pool = [...new Set(pools)];
    const closing = name.startsWith("close_position"); // closing names the position, not its pool: then only the vault may receive anything
    if (pool.length > 1 || (pool.length === 0 && !closing)) { out[i] = `✗ ${where}: ${name.replace(/_/g, " ")} names ${pool.length} pools, so this page cannot tell where its tokens go`; continue; }
    const poolData = pool[0] ? got.get(pool[0])!.data : Buffer.alloc(0), poolVaults = new Set<string>();
    // Venues whose pool vaults belong to one shared authority, not to the pool: the vaults must be the ones this pool names.
    if (dex === "raydium-cpmm" && pool[0]) [72, 104].forEach((o) => poolVaults.add(new PublicKey(poolData.subarray(o, o + 32)).toBase58()));
    if (dex === "meteora-damm" && pool[0]) { try { const { cpAmmCoder } = await import("@meteora-ag/cp-amm-sdk"); const s = cpAmmCoder.accounts.decode("Pool", poolData) as { token_a_vault: PublicKey; token_b_vault: PublicKey; reward_infos: { vault: PublicKey }[] }; // the coder keeps the IDL's names
      [s.token_a_vault, s.token_b_vault, ...s.reward_infos.map((r) => r.vault)].forEach((k) => poolVaults.add(k.toBase58())); } catch { /* unread: no vault passes */ } }
    const bad: string[] = [];
    for (const k of ix.keys) {
      if (!k.isWritable) continue;
      const a = k.pubkey.toBase58(), acc = got.get(a);
      if (a === V) continue;
      if (!acc && protocolPda && a === protocolPda) continue;
      if (!acc) { if (opens.get(a) !== V) bad.push(`${a} (not on chain, and not an account this proposal opens for the vault)`); continue; }
      if (own.has(acc.owner)) continue; // the venue's own state: pool, position, tick or bin arrays
      if (acc.owner === TOKEN_PROGRAM_ID.toBase58() || acc.owner === TOKEN_2022_PROGRAM_ID.toBase58()) {
        const isTokenAcc = acc.data.length === 165 || (acc.data.length > 165 && acc.data[165] === 2), isMint = acc.data.length === 82 || (acc.data.length > 165 && acc.data[165] === 1);
        if (isMint) continue; // a position NFT being burned, or LP tokens
        if (isTokenAcc) {
          const owner = new PublicKey(acc.data.subarray(32, 64)).toBase58();
          if (owner === V || (pool[0] && owner === pool[0]) || poolVaults.has(a)) continue;
          if (lockAuth && owner === lockAuth && rdU64(acc.data, 64) === 1n) continue; // the locked position NFT, held by the lock program
          bad.push(`token account ${a}, which belongs to ${owner}`); continue;
        }
      }
      if (acc.owner === SystemProgram.programId.toBase58() && (a === CPMM_AUTH.toBase58() || a === DAMM_AUTH.toBase58())) continue;
      bad.push(`${a} (owned by ${acc.owner})`);
    }
    out[i] = bad.length ? `✗ ${where}: ${WORDS[name]} — but it also writes to ${bad.join("; ")}, which is neither the vault nor this pool. Do not approve`
      : pool[0] ? `${where}: ${WORDS[name]} (pool ${pool[0].slice(0, 4)}…${pool[0].slice(-4)}). ✓ Read from chain: its tokens stay in this pool or come to the vault, nowhere else`
      : `${where}: ${WORDS[name]}. ✓ Read from chain: anything it frees comes to the vault, nowhere else`;
  }
  return out;
}

/** What the vault's token balances would be after `ixs`, simulated as the vault right now: per mint, the change. */
export async function simulateGain(rpc: string, vault: PublicKey, ixs: TransactionInstruction[]): Promise<{ ok: boolean; why?: string; delta: Map<string, bigint> }> {
  const c = conn(rpc), { TransactionMessage, VersionedTransaction } = await import("@solana/web3.js");
  const tokenAccs = [...new Set(ixs.flatMap((ix) => ix.keys.filter((k) => k.isWritable).map((k) => k.pubkey.toBase58())))];
  const before = await c.getMultipleAccountsInfo(tokenAccs.map((a) => new PublicKey(a)));
  const read = (d: Buffer | Uint8Array | null | undefined): { mint: string; amount: bigint } | null => {
    if (!d || d.length < 165 || (d.length > 165 && d[165] !== 2)) return null;
    const b = Buffer.from(d); if (new PublicKey(b.subarray(32, 64)).toBase58() !== vault.toBase58()) return null;
    return { mint: new PublicKey(b.subarray(0, 32)).toBase58(), amount: rdU64(b, 64) };
  };
  const msg = new TransactionMessage({ payerKey: vault, recentBlockhash: PublicKey.default.toBase58(), instructions: ixs }).compileToV0Message();
  const sim = (await c.simulateTransaction(new VersionedTransaction(msg), { sigVerify: false, replaceRecentBlockhash: true, commitment: "confirmed", accounts: { encoding: "base64", addresses: tokenAccs } })).value;
  const delta = new Map<string, bigint>();
  if (sim.err) return { ok: false, why: JSON.stringify(sim.err), delta };
  tokenAccs.forEach((_, i) => {
    const was = read(before[i]?.owner && [TOKEN_PROGRAM_ID.toBase58(), TOKEN_2022_PROGRAM_ID.toBase58()].includes(before[i]!.owner.toBase58()) ? before[i]!.data : null);
    const post = sim.accounts?.[i], now = post && [TOKEN_PROGRAM_ID.toBase58(), TOKEN_2022_PROGRAM_ID.toBase58()].includes(post.owner) ? read(Buffer.from(post.data[0] ?? "", "base64")) : null;
    const mint = now?.mint ?? was?.mint; if (!mint) return;
    const d = (now?.amount ?? 0n) - (was?.amount ?? 0n); if (d !== 0n) delta.set(mint, (delta.get(mint) ?? 0n) + d);
  });
  return { ok: true, delta };
}

/** "Approve anything, but never blind" (owner 2026-11-16): simulate a proposal as the vault, in the vault's own v1 format,
 *  and report what it would do to the vault. The control check is one GENERAL rule (review round 2, 11-16): wherever
 *  the vault's address sits in any account the proposal writes, look at the same place afterwards. Still the vault:
 *  fine. Cleared to nothing: a renunciation (reported). Another address: a HANDOVER (blocks Approve). This covers token
 *  owners and close rights, mint, freeze, fee, hook and pause authorities, stake and nonce authorities, position owners,
 *  without knowing each layout. On top: a delegate newly allowed, or allowed more, over a vault token account; a
 *  canonical vault token account owned by someone else; a token-hook program changed on a mint the vault controls;
 *  SOL leaving any written account other than the vault.
 *  LIMIT: what the instructions do when called directly, now. A program can behave differently when the vault program
 *  calls it, or later; only checks inside the vault program at execution could rule that out. */
export type Effects = { ok: boolean; why?: string; sol: bigint; tokens: Map<string, bigint>; control: string[]; renounce: string[]; others: string[] };
// Token-2022 extensions of an account or mint (after the 165-byte base and the account-type byte): type → data.
const tlv = (d: Buffer): Map<number, Buffer> => { const m = new Map<number, Buffer>(); if (d.length <= 166) return m;
  for (let i = 166; i + 4 <= d.length;) { const t = rdU16(d, i), len = rdU16(d, i + 2); if (i + 4 + len > d.length) break; m.set(t, d.subarray(i + 4, i + 4 + len)); i += 4 + len; } return m; };
export async function simulateEffects(rpc: string, vault: PublicKey, ixs: TransactionInstruction[], feePayer?: PublicKey): Promise<Effects> {
  const c = conn(rpc), { simulateV1Accounts } = await import("@/lib/pq-tx"), { getAssociatedTokenAddressSync } = await import("@solana/spl-token");
  const empty = (why: string): Effects => ({ ok: false, why, sol: 0n, tokens: new Map(), control: [], renounce: [], others: [] });
  const accs = [...new Set([vault.toBase58(), ...ixs.flatMap((ix) => ix.keys.filter((k) => k.isWritable).map((k) => k.pubkey.toBase58()))])];
  if (accs.length > 64) return empty(`it writes ${accs.length} accounts, more than this page can check`);
  if (feePayer && (await c.getBalance(feePayer, "confirmed").catch(() => 0)) < 100_000) feePayer = undefined; // an unfunded device: the vault pays (fee added back)
  const before = await c.getMultipleAccountsInfo(accs.map((a) => new PublicKey(a)));
  const sim = await simulateV1Accounts(rpc, (feePayer ?? vault).toBase58(), ixs, accs);
  if (sim.err) return empty(JSON.stringify(sim.err, (_, v) => (typeof v === "bigint" ? String(v) : v)));
  if (!sim.accounts || sim.accounts.length !== accs.length) return empty("the RPC did not return every account's state"); // never read a missing answer as "nothing changed"
  const out: Effects = { ok: true, sol: 0n, tokens: new Map(), control: [], renounce: [], others: [] };
  const TOKENS = [TOKEN_PROGRAM_ID.toBase58(), TOKEN_2022_PROGRAM_ID.toBase58()], V = vault.toBase58(), VB = vault.toBuffer(), SYS = "11111111111111111111111111111111";
  const short = (a: string) => `${a.slice(0, 4)}…${a.slice(-4)}`, key = (b: Buffer, i: number) => new PublicKey(b.subarray(i, i + 32)).toBase58();
  const isV = (o: string | undefined | null) => o === vault.toBase58();
  const tok = (owner: string | undefined, d: Buffer) => (!owner || !TOKENS.includes(owner) || d.length < 165 || (d.length > 165 && d[165] !== 2) ? null
    : { prog: owner, mint: key(d, 0), owner: key(d, 32), amount: rdU64(d, 64), delegate: rdU32(d, 72) === 1 ? key(d, 76) : null, delegated: rdU64(d, 121), close: rdU32(d, 129) === 1 ? key(d, 133) : null });
  // Round 6: token accounts whose balance falls and whose owner is an SPL multisig listing the vault: reported (never netted
  // into the vault's own balance: an outsider can list the vault in a multisig of theirs).
  const dropped = accs.map((a, i) => { const w = before[i], n = sim.accounts![i];
    const wt = w && TOKENS.includes(w.owner.toBase58()) && w.data.length >= 165 ? tok(w.owner.toBase58(), Buffer.from(w.data)) : null;
    const nt = n && TOKENS.includes(n.owner) && n.data.length >= 165 ? tok(n.owner, Buffer.from(n.data)) : null;
    return wt && wt.owner !== V && (nt?.amount ?? 0n) < wt.amount ? { a, owner: wt.owner, mint: wt.mint, by: wt.amount - (nt?.amount ?? 0n) } : null; }).filter((x) => !!x).slice(0, 32) as { a: string; owner: string; mint: string; by: bigint }[];
  if (dropped.length) {
    const infos = await c.getMultipleAccountsInfo(dropped.map((d) => new PublicKey(d.owner)));
    dropped.forEach((d, j) => { const m = infos[j];
      if (m && TOKENS.includes(m.owner.toBase58()) && m.data.length === 355 && Buffer.from(m.data).indexOf(VB) >= 0) out.others.push(`${d.by} units of token ${short(d.mint)} leave ${short(d.a)}, an account the vault controls through a multisig`); });
  }
  accs.forEach((a, i) => {
    const was = before[i], now = sim.accounts![i], wd = was ? Buffer.from(was.data) : Buffer.alloc(0), nd = now ? Buffer.from(now.data) : Buffer.alloc(0);
    const lamWas = BigInt(was?.lamports ?? 0), lamNow = now?.lamports ?? 0n;
    if (a === V) {
      out.sol = lamNow - lamWas + (feePayer ? 0n : 5_000n); // the simulated fee, which the executor pays for real
      if (now && now.owner !== SYS) out.control.push(`the vault account itself would be handed to program ${short(now.owner)}`);
      return;
    }
    if (feePayer && a === feePayer.toBase58()) return;
    if (lamNow < lamWas) out.others.push(`${Number(lamWas - lamNow) / 1e9} SOL leaves ${short(a)}${was?.owner.toBase58() === SYS ? "" : ` (an account of program ${short(was!.owner.toBase58())})`}`);
    // An existing account handed to another program (review round 3): the new program controls its lamports and data.
    // The site's own "create a token" (rounds 5-6): an initialized classic mint whose mint and freeze authorities are the
    // vault or none (the default flow gives up minting after issuing the supply).
    const vaultMint = now?.owner === TOKEN_PROGRAM_ID.toBase58() && nd.length === 82 && nd[45] === 1
      && (rdU32(nd, 0) === 0 || key(nd, 4) === V) && (rdU32(nd, 46) === 0 || key(nd, 50) === V);
    // ...and a canonical vault token account opened at a pre-funded address, owned by the vault, no delegate or close right (round 7).
    const vaultAta = !!now && TOKENS.includes(now.owner) && nd.length >= 165 && key(nd, 32) === V && rdU32(nd, 72) === 0 && rdU32(nd, 129) === 0
      && (() => { try { return getAssociatedTokenAddressSync(new PublicKey(nd.subarray(0, 32)), vault, true, new PublicKey(now.owner)).toBase58() === a; } catch { return false; } })();
    if (was && now && was.owner.toBase58() !== now.owner && !(was.owner.toBase58() === SYS && wd.length === 0 && (lamWas === 0n || vaultMint || vaultAta)) && lamNow > 0n) // round 4: a FUNDED empty account too
      out.control.push(`${short(a)} would be handed from program ${short(was.owner.toBase58())} to program ${short(now.owner)}`);
    // The general rule: every place the vault's address sat before.
    const known = TOKENS.includes(was?.owner.toBase58() ?? "") && TOKENS.includes(now?.owner ?? ""); // token layouts: zeros mean "no authority"
    for (let at = wd.indexOf(VB); at >= 0; at = wd.indexOf(VB, at + 1)) {
      if (!now || lamNow === 0n) break; // the account is closed: its lamports are reported above
      if (at + 32 > nd.length) { out.control.push(`a right the vault holds over ${short(a)} would be removed from it (the account is cut short or wiped), and this page cannot see who holds it then`); break; }
      const after = nd.subarray(at, at + 32);
      // An optional field (a 4-byte "is set" flag, then the address) switched off keeps the old bytes: still a renunciation.
      if (after.equals(VB)) {
        const off4 = at >= 4 && rdU32(wd, at - 4) === 1 && rdU32(nd, at - 4) === 0, off1 = at >= 1 && wd[at - 1] === 1 && nd[at - 1] === 0; // a 4-byte (token) or 1-byte (Borsh) "is set" flag switched off
        if (off4 || off1) { if (known) out.renounce.push(`the vault would give up a right it holds over ${short(a)}, for good`); else out.control.push(`a right the vault holds over ${short(a)} (program ${short(now.owner)}) would be switched off, and this page cannot see who holds it then`); }
        continue;
      }
      if (after.every((b) => b === 0)) {
        // In a token layout zeros mean "nobody": a renunciation. In any other program's layout the right may simply
        // have moved elsewhere in the account, so it is a handover this page cannot follow (review round 3).
        if (known) out.renounce.push(`the vault would give up a right it holds over ${short(a)}, for good`);
        else out.control.push(`a right the vault holds over ${short(a)} (program ${short(now.owner)}) would be cleared, and this page cannot see who holds it then`);
      } else out.control.push(`a right the vault holds over ${short(a)} would pass to ${short(new PublicKey(after).toBase58())}`);
    }
    // Token-2022: withheld transfer fees leaving (on a mint, type 1: config auth, withdraw auth, withheld u64; on an
    // account, type 2: withheld u64), and a confidential balance changing (type 5, unreadable here) (review round 3).
    // Round 5, the signer principle: when the proposal runs, the VAULT is its only signer, so any authority that changes
    // in any written token account or mint was authorised by the vault, whoever's account it is (an SPL multisig that
    // lists the vault included). An authority newly pointing at anyone but the vault is a ✗; a delegate granted or raised
    // likewise. On a newly created token ACCOUNT a non-vault owner is normal (a payment to a new recipient).
    if (now && TOKENS.includes(now.owner)) {
      const isMint = nd.length === 82 || (nd.length > 165 && nd[165] === 1), wasTok = !!was && TOKENS.includes(was.owner.toBase58());
      const tw = wasTok ? tlv(wd) : new Map<number, Buffer>(), tn = tlv(nd);
      // On a token NEWLY created here an outside authority is normal (a pool's LP token belongs to the pool) and puts nothing
      // the vault held before at risk: a ⚠ note. On a token that already existed, the vault authorised the change: a ✗.
      const freshMint = (nd.length === 82 || (nd.length > 165 && nd[165] === 1)) && !wasTok;
      const flag = (what: string, nowKey: string | null, wasKey: string | null) => { if (nowKey && nowKey !== V && nowKey !== PublicKey.default.toBase58() && nowKey !== wasKey)
        (freshMint ? out.others : out.control).push(freshMint ? `a NEW token ${short(a)} would have ${short(nowKey)} as its ${what}` : `${short(nowKey)} would become the ${what} of ${short(a)}`); };
      const opt32 = (d: Buffer, at: number) => (d.length >= at + 36 && rdU32(d, at) === 1 ? key(d, at + 4) : null);
      const ext = (m: Map<number, Buffer>, t: number, off = 0) => { const e = m.get(t); return e && e.length >= off + 32 ? new PublicKey(e.subarray(off, off + 32)).toBase58() : null; };
      if (isMint) {
        const fresh = !wasTok;
        flag("mint authority (it could mint without limit)", opt32(nd, 0), wasTok && !fresh ? opt32(wd, 0) : null); // existing mints too (round 6)
        flag("freeze authority (it could freeze holders' balances)", opt32(nd, 46), wasTok ? opt32(wd, 46) : null);
        flag("permanent delegate (it could move or burn every holder's tokens)", ext(tn, 12), ext(tw, 12));
        flag("transfer-fee withdraw authority", ext(tn, 1, 32), ext(tw, 1, 32));
        flag("transfer-fee config authority", ext(tn, 1), ext(tw, 1));
        flag("pause authority (it could stop every transfer)", ext(tn, 26), ext(tw, 26));
        flag("transfer-hook authority", ext(tn, 14), ext(tw, 14));
        const hp = ext(tn, 14, 32), hpWas = ext(tw, 14, 32);
        if (hp && hp !== PublicKey.default.toBase58() && hp !== hpWas) (freshMint ? out.others : out.control).push(`${short(hp)} would become the transfer-hook program of token ${short(a)}: that program could block or tax every transfer`);
        const wf = tw.get(1), nf = tn.get(1);
        if (wf && nf && wf.length >= 72 && nf.length >= 72 && rdU64(nf, 64) < rdU64(wf, 64)) out.others.push(`${rdU64(wf, 64) - rdU64(nf, 64)} units of withheld transfer fees leave token ${short(a)}`);
      } else if (nd.length >= 165) {
        const n2 = tok(now.owner, nd), w2 = wasTok ? tok(was!.owner.toBase58(), wd) : null;
        if (n2?.delegate && n2.delegate !== V && (n2.delegate !== w2?.delegate || n2.delegated > (w2?.delegated ?? 0n))) out.control.push(`${short(n2.delegate)} would be allowed to move up to ${n2.delegated} units from ${short(a)} later, without the members`);
        if (n2?.close && n2.close !== V && n2.close !== w2?.close && n2.close !== n2.owner) out.control.push(`${short(n2.close)} would be allowed to close ${short(a)}`);
        if (w2 && n2 && n2.owner !== w2.owner && n2.owner !== V) out.control.push(`${short(a)} would be handed to ${short(n2.owner)}`);
        // The EFFECTIVE close right is the close authority, or the owner when none is set (round 7: clearing the vault's
        // close right on someone else's account hands it to that owner, it does not renounce it).
        if (w2 && n2 && (w2.close ?? w2.owner) === V && (n2.close ?? n2.owner) !== V) out.control.push(`${short(n2.close ?? n2.owner)} would be able to close ${short(a)} and take its SOL`);
      }
    }
    if (was && (!now || lamNow === 0n) && TOKENS.includes(was.owner.toBase58())) { const w2 = tlv(wd).get(2); if (w2 && rdU64(w2, 0) > 0n) out.others.push(`${rdU64(w2, 0)} units of withheld fees leave ${short(a)}, which is closed`); }
    if (was && now && TOKENS.includes(was.owner.toBase58())) {
      const tw = tlv(wd), tn = tlv(nd);
      const wa = tw.get(2), na = tn.get(2);
      if (wa && na && rdU64(na, 0) < rdU64(wa, 0)) out.others.push(`${rdU64(wa, 0) - rdU64(na, 0)} units of withheld fees leave ${short(a)}`);
      const wc = tw.get(5), nc = tn.get(5);
      if (wc && nc && !wc.equals(nc) && key(wd, 32) === V) out.control.push(`the confidential (hidden) balance of the vault's token account ${short(a)} would change, and this page cannot read by how much`);
    }
    // Token accounts: the amount for the summary; a delegate newly allowed, or allowed more; a canonical vault account owned by someone else.
    const w = was ? tok(was.owner.toBase58(), wd) : null, n = now ? tok(now.owner, nd) : null;
    if (n && n.owner !== V) { try { if (getAssociatedTokenAddressSync(new PublicKey(n.mint), vault, true, new PublicKey(n.prog)).toBase58() === a) out.control.push(`the vault's own account for token ${short(n.mint)} (${short(a)}) would belong to ${short(n.owner)}: payments to the vault in that token would go to them`); } catch { /* not that kind */ } }
    if (isV(w?.owner) || isV(n?.owner)) {
      const mint = n?.mint ?? w?.mint;
      const d = (isV(n?.owner) ? n!.amount : 0n) - (isV(w?.owner) ? w!.amount : 0n); if (mint && d !== 0n) out.tokens.set(mint, (out.tokens.get(mint) ?? 0n) + d);
    }
  });
  return out;
}
