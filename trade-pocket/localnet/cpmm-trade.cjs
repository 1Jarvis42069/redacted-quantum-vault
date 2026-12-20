// LOCALNET ONLY (see run.sh). Trades through the trade pocket into a real Raydium CPMM program cloned from mainnet,
// and measures compute units, CPI depth and transaction size. Every key is generated here and thrown away.
// Usage: node cpmm-trade.cjs <rpc> <pocket program> <cpmm> <cpmm config> <cpmm fee acct> <pyth SOL/USD> <pyth USDC/USD>
const NM = process.env.SOLANA_NM || "/tmp/v7-r3/site/apps/web/node_modules/";
const w3 = require(NM + "@solana/web3.js");
const spl = require(NM + "@solana/spl-token");
const crypto = require("crypto");
const { PublicKey: PK, Keypair, SystemProgram, ComputeBudgetProgram, Transaction, TransactionInstruction } = w3;

const [url, pocketS, cpmmS, configS, feeS, pythSolS, pythUsdcS] = process.argv.slice(2);
const conn = new w3.Connection(url, "confirmed");
const POCKET = new PK(pocketS), CPMM = new PK(cpmmS), CONFIG = new PK(configS), FEE = new PK(feeS);
const PYTH_SOL = new PK(pythSolS), PYTH_USDC = new PK(pythUsdcS);
const TOKEN = spl.TOKEN_PROGRAM_ID, ATA = spl.ASSOCIATED_TOKEN_PROGRAM_ID;
const RENT = new PK("SysvarRent111111111111111111111111111111111");

const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const disc = (name) => crypto.createHash("sha256").update("global:" + name).digest().subarray(0, 8);
const pda = (seeds, pid) => PK.findProgramAddressSync(seeds, pid)[0];
const m = (pubkey, isSigner, isWritable) => ({ pubkey, isSigner, isWritable });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// `luts`: lookup table accounts; when given, a v0 transaction compressed with them (default: legacy).
async function send(ixs, payer, signers, label, { expectFail, luts } = {}) {
  const blockhash = (await conn.getLatestBlockhash()).blockhash;
  let tx, raw;
  if (luts) {
    const msg = new w3.TransactionMessage({ payerKey: payer.publicKey, recentBlockhash: blockhash, instructions: ixs }).compileToV0Message(luts);
    tx = new w3.VersionedTransaction(msg);
    tx.sign(signers);
    raw = Buffer.from(tx.serialize());
    tx.compileMessage = () => ({ accountKeys: msg.staticAccountKeys });
  } else {
    tx = new Transaction().add(...ixs);
    tx.feePayer = payer.publicKey;
    tx.recentBlockhash = blockhash;
    tx.sign(...signers);
    raw = tx.serialize();
  }
  let sig, err = null;
  try {
    sig = await conn.sendRawTransaction(raw, { skipPreflight: true });
    await conn.confirmTransaction(sig, "confirmed");
  } catch (e) { err = String(e); }
  const t = sig && (await conn.getTransaction(sig, { commitment: "confirmed", maxSupportedTransactionVersion: 0 }));
  const logs = t?.meta?.logMessages || [];
  const depth = Math.max(0, ...logs.map((l) => +((l.match(/ invoke \[(\d+)\]/) || [])[1] || 0)));
  // CU of the pocket's own top-level instruction (the transaction total also counts e.g. SyncNative before it).
  const own = logs.filter((l) => l.startsWith(`Program ${POCKET.toBase58()} consumed `)).pop();
  const r = { label, ok: !t?.meta?.err && !err, err: t?.meta?.err || err, cu: t?.meta?.computeUnitsConsumed,
              pocket_cu: own ? +own.split(" ")[3] : undefined, size: raw.length,
              accounts: tx.compileMessage().accountKeys.length, depth, logs };
  const show = { ...r }; delete show.logs;
  console.log(JSON.stringify(show));
  if (expectFail ? r.ok : !r.ok) {
    console.log(logs.join("\n"));
    throw new Error(`${label}: expected ${expectFail ? "failure" : "success"}`);
  }
  return r;
}

(async () => {
  const owner = Keypair.generate(), trader = Keypair.generate(); // owner stands in for the V6 vault PDA
  for (const [k, sol] of [[owner, 50], [trader, 2]]) {
    await conn.confirmTransaction(await conn.requestAirdrop(k.publicKey, sol * 1e9), "confirmed");
  }
  // Two test mints: A plays SOL (9 decimals), B plays USDC (6 decimals). Prices come from the cloned Pyth accounts.
  const mA = await spl.createMint(conn, owner, owner.publicKey, null, 9);
  const mB = await spl.createMint(conn, owner, owner.publicKey, null, 6);
  const oA = await spl.createAssociatedTokenAccount(conn, owner, mA, owner.publicKey);
  const oB = await spl.createAssociatedTokenAccount(conn, owner, mB, owner.publicKey);
  await spl.mintTo(conn, owner, mA, oA, owner, 100_000n * 10n ** 9n);
  await spl.mintTo(conn, owner, mB, oB, owner, 100_000_000n * 10n ** 6n);

  const pyth = async (pk) => {
    const d = (await conn.getAccountInfo(pk)).data;
    return { feedId: d.subarray(41, 73), price: d.readBigInt64LE(73), expo: d.readInt32LE(89), time: Number(d.readBigInt64LE(93)) };
  };
  const pSol = await pyth(PYTH_SOL), pUsdc = await pyth(PYTH_USDC);
  const fair = Number(pSol.price) / Number(pUsdc.price); // B per A
  console.log(JSON.stringify({ pyth_sol_usd: Number(pSol.price) * 10 ** pSol.expo, pyth_usdc_usd: Number(pUsdc.price) * 10 ** pUsdc.expo,
    pyth_age_s: Math.floor(Date.now() / 1000) - pSol.time }));

  // --- Raydium CPMM pools: a fair one at the oracle price (pool PDA) and one the trader could make at 1 A = 1 B
  // (a fresh keypair as pool_state: the program allows anyone to open more pools for the same pair).
  const [t0, t1] = mA.toBuffer().compare(mB.toBuffer()) < 0 ? [mA, mB] : [mB, mA];
  const cpAuth = pda([Buffer.from("vault_and_lp_mint_auth_seed")], CPMM);
  async function makePool(amountA, amountB, keypair) {
    const pool = keypair ? keypair.publicKey : pda([Buffer.from("pool"), CONFIG.toBuffer(), t0.toBuffer(), t1.toBuffer()], CPMM);
    const lp = pda([Buffer.from("pool_lp_mint"), pool.toBuffer()], CPMM);
    const v0 = pda([Buffer.from("pool_vault"), pool.toBuffer(), t0.toBuffer()], CPMM);
    const v1 = pda([Buffer.from("pool_vault"), pool.toBuffer(), t1.toBuffer()], CPMM);
    const obs = pda([Buffer.from("observation"), pool.toBuffer()], CPMM);
    const [c0, c1] = t0.equals(mA) ? [oA, oB] : [oB, oA];
    const [a0, a1] = t0.equals(mA) ? [amountA, amountB] : [amountB, amountA];
    const keys = [
      m(owner.publicKey, true, true), m(CONFIG, false, false), m(cpAuth, false, false), m(pool, !!keypair, true),
      m(t0, false, false), m(t1, false, false), m(lp, false, true), m(c0, false, true), m(c1, false, true),
      m(spl.getAssociatedTokenAddressSync(lp, owner.publicKey), false, true), m(v0, false, true), m(v1, false, true),
      m(FEE, false, true), m(obs, false, true), m(TOKEN, false, false), m(TOKEN, false, false), m(TOKEN, false, false),
      m(ATA, false, false), m(SystemProgram.programId, false, false), m(RENT, false, false),
    ];
    const ix = new TransactionInstruction({ programId: CPMM, keys, data: Buffer.concat([disc("initialize"), u64(a0), u64(a1), u64(0)]) });
    await send([ComputeBudgetProgram.setComputeUnitLimit({ units: 400_000 }), ix], owner, keypair ? [owner, keypair] : [owner],
      keypair ? "cpmm initialize (trader-made pool, 1 A = 1 B)" : "cpmm initialize (fair pool)");
    const vA = t0.equals(mA) ? v0 : v1, vB = t0.equals(mA) ? v1 : v0;
    return { pool, vA, vB, obs };
  }
  const fairPool = await makePool(1_000n * 10n ** 9n, BigInt(Math.round(1_000 * fair)) * 10n ** 6n);
  const badPool = await makePool(1_000n * 10n ** 9n, 1_000n * 10n ** 6n, Keypair.generate());

  // --- The pocket: owned by `owner`, trading key `trader`, venue list [CPMM], accounts [auth's ATA for A, for B].
  const id = crypto.randomBytes(32);
  const state = pda([Buffer.from("pocket"), owner.publicKey.toBuffer(), id], POCKET);
  const auth = pda([Buffer.from("auth"), state.toBuffer()], POCKET);
  const pA = spl.getAssociatedTokenAddressSync(mA, auth, true), pB = spl.getAssociatedTokenAddressSync(mB, auth, true);
  const pix = (keys, data) => new TransactionInstruction({ programId: POCKET, keys, data: Buffer.from(data) });
  await send([
    spl.createAssociatedTokenAccountIdempotentInstruction(owner.publicKey, pA, auth, mA),
    spl.createAssociatedTokenAccountIdempotentInstruction(owner.publicKey, pB, auth, mB),
    pix([m(state, false, true), m(owner.publicKey, true, false), m(owner.publicKey, true, true), m(auth, false, false),
         m(SystemProgram.programId, false, false), m(pA, false, false), m(pB, false, false)],
        Buffer.concat([Buffer.from([0]), id, trader.publicKey.toBuffer(), CPMM.toBuffer()])),
    pix([m(state, false, false), m(owner.publicKey, true, false), m(oA, false, true), m(pA, false, true), m(TOKEN, false, false)],
        Buffer.concat([Buffer.from([4]), u64(10n * 10n ** 9n)])),
  ], owner, [owner], "pocket create (2 ATAs + INIT + DEPOSIT 10 A)");
  const feedIx = (i, tok, mint, acct, feedId) => pix(
    [m(state, false, true), m(owner.publicKey, true, false), m(tok, false, false), m(mint, false, false)],
    Buffer.concat([Buffer.from([8, i, 1]), acct.toBuffer(), feedId]));
  // SET_RISK flags: 1 = unpriced trading allowed, 2 = no notional limit, 4 = no loss limit (all clear after INIT).
  const riskIx = (age, dev, notional, loss, flags = 0) => pix([m(state, false, true), m(owner.publicKey, true, false)],
    Buffer.concat([Buffer.from([7]), u32(age), u16(dev), u64(notional), u64(loss), Buffer.from([flags])]));
  await send([feedIx(0, pA, mA, PYTH_SOL, pSol.feedId), feedIx(1, pB, mB, PYTH_USDC, pUsdc.feedId)], owner, [owner], "SET_FEED x2");

  const bal = async (a) => BigInt((await conn.getTokenAccountBalance(a)).value.amount);
  const tradeIx = (p, amountIn, minOut, oracles) => {
    const keys = [m(state, false, true), m(trader.publicKey, true, false), m(auth, false, false), m(CPMM, false, false),
      m(pA, false, true), m(pB, false, true)];
    if (oracles) keys.push(m(PYTH_SOL, false, false), m(PYTH_USDC, false, false));
    keys.push(m(auth, false, false), m(cpAuth, false, false), m(CONFIG, false, false), m(p.pool, false, true),
      m(pA, false, true), m(pB, false, true), m(p.vA, false, true), m(p.vB, false, true), m(TOKEN, false, false),
      m(TOKEN, false, false), m(mA, false, false), m(mB, false, false), m(p.obs, false, true));
    const data = Buffer.concat([Buffer.from([6, 0, 1]), u64(amountIn), u64(minOut), disc("swap_base_input"), u64(amountIn), u64(minOut)]);
    return pix(keys, data);
  };
  await sleep(2500); // CPMM opens a new pool at block time + 1 s
  const ONE_A = 10n ** 9n;

  const results = {};
  // 0. A fresh pocket refuses to trade (Unpriced = 6024 = 0x1788) until the owner chooses.
  results.fresh = await send([tradeIx(fairPool, ONE_A, 1n, false)], trader, [trader], "TRADE on a fresh pocket (no SET_RISK)",
    { expectFail: true });
  console.log(JSON.stringify({ refusal: results.fresh.logs.find((l) => /custom program error/.test(l)) }));
  // 1. Price check off, chosen explicitly (flag 1): a fair trade.
  await send([riskIx(0, 0, 0n, 0n, 1)], owner, [owner], "SET_RISK off + unpriced trading allowed");
  let b0 = await bal(pB);
  results.off_fair = await send([tradeIx(fairPool, ONE_A, 1n, false)], trader, [trader], "TRADE 1 A -> B, fair pool, price check OFF");
  console.log(JSON.stringify({ got_B: Number((await bal(pB)) - b0) / 1e6, fair_B: fair }));
  // 2. Price check on (60 min max age: the cloned Pyth accounts are minutes old), 1% max deviation, daily limits on.
  await send([riskIx(3600, 100, 1_000_000n * 10n ** 6n, 1_000n * 10n ** 6n)], owner, [owner], "SET_RISK on");
  results.on_fair = await send([tradeIx(fairPool, ONE_A, 1n, true)], trader, [trader], "TRADE 1 A -> B, fair pool, price check ON");
  // 3. Price check on, through the trader-made pool at 1 A = 1 B: refused (PriceDeviation = 6019 = 0x1783).
  results.on_bad = await send([tradeIx(badPool, ONE_A, 1n, true)], trader, [trader], "TRADE 1 A -> B, trader-made pool, price check ON",
    { expectFail: true });
  const refusal = results.on_bad.logs.find((l) => /custom program error/.test(l));
  console.log(JSON.stringify({ refusal }));
  // 4. Price check off again: the same bad trade goes through. This is the gap the check closes.
  await send([riskIx(0, 0, 0n, 0n, 1)], owner, [owner], "SET_RISK off + unpriced trading allowed");
  b0 = await bal(pB);
  results.off_bad = await send([tradeIx(badPool, ONE_A, 1n, false)], trader, [trader], "TRADE 1 A -> B, trader-made pool, price check OFF");
  console.log(JSON.stringify({ got_B: Number((await bal(pB)) - b0) / 1e6, fair_B: fair }));
  // Direct CPMM swap by an ordinary wallet, for the pocket's overhead (same pool, same size).
  const wA = await spl.createAssociatedTokenAccount(conn, owner, mA, trader.publicKey);
  const wB = await spl.createAssociatedTokenAccount(conn, owner, mB, trader.publicKey);
  await spl.mintTo(conn, owner, mA, wA, owner, 10n * ONE_A);
  const direct = new TransactionInstruction({ programId: CPMM, data: Buffer.concat([disc("swap_base_input"), u64(ONE_A), u64(1)]), keys: [
    m(trader.publicKey, true, false), m(cpAuth, false, false), m(CONFIG, false, false), m(fairPool.pool, false, true),
    m(wA, false, true), m(wB, false, true), m(fairPool.vA, false, true), m(fairPool.vB, false, true), m(TOKEN, false, false),
    m(TOKEN, false, false), m(mA, false, false), m(mB, false, false), m(fairPool.obs, false, true)] });
  results.direct = await send([direct], trader, [trader], "direct CPMM swap 1 A -> B (no pocket)");

  // --- Wrapped SOL through the same CPMM program: pocket 2 holds auth's wSOL ATA and B ATA. A fair wSOL/B pool at the
  // oracle price, 100 SOL deep. Before each trade someone sends stray SOL straight to the wSOL account (unsynced); the
  // trader's transaction puts SyncNative (no signature needed) before TRADE. Without it the pocket refuses (6023).
  const W = spl.NATIVE_MINT;
  await conn.confirmTransaction(await conn.requestAirdrop(owner.publicKey, 200 * 1e9), "confirmed");
  const oW = spl.getAssociatedTokenAddressSync(W, owner.publicKey);
  await send([spl.createAssociatedTokenAccountIdempotentInstruction(owner.publicKey, oW, owner.publicKey, W),
    SystemProgram.transfer({ fromPubkey: owner.publicKey, toPubkey: oW, lamports: 150 * 1e9 }), spl.createSyncNativeInstruction(oW)],
    owner, [owner], "owner wraps 150 SOL");
  const [w0, w1] = W.toBuffer().compare(mB.toBuffer()) < 0 ? [W, mB] : [mB, W];
  const wPool = pda([Buffer.from("pool"), CONFIG.toBuffer(), w0.toBuffer(), w1.toBuffer()], CPMM);
  const wLp = pda([Buffer.from("pool_lp_mint"), wPool.toBuffer()], CPMM);
  const wv0 = pda([Buffer.from("pool_vault"), wPool.toBuffer(), w0.toBuffer()], CPMM);
  const wv1 = pda([Buffer.from("pool_vault"), wPool.toBuffer(), w1.toBuffer()], CPMM);
  const wObs = pda([Buffer.from("observation"), wPool.toBuffer()], CPMM);
  const SOL_DEPTH = 100n * 10n ** 9n, B_DEPTH = BigInt(Math.round(100 * fair * 1e6));
  const [wa0, wa1] = w0.equals(W) ? [SOL_DEPTH, B_DEPTH] : [B_DEPTH, SOL_DEPTH];
  await send([ComputeBudgetProgram.setComputeUnitLimit({ units: 400_000 }), new TransactionInstruction({ programId: CPMM,
    data: Buffer.concat([disc("initialize"), u64(wa0), u64(wa1), u64(0)]), keys: [
      m(owner.publicKey, true, true), m(CONFIG, false, false), m(cpAuth, false, false), m(wPool, false, true),
      m(w0, false, false), m(w1, false, false), m(wLp, false, true), m(w0.equals(W) ? oW : oB, false, true),
      m(w0.equals(W) ? oB : oW, false, true), m(spl.getAssociatedTokenAddressSync(wLp, owner.publicKey), false, true),
      m(wv0, false, true), m(wv1, false, true), m(FEE, false, true), m(wObs, false, true), m(TOKEN, false, false),
      m(TOKEN, false, false), m(TOKEN, false, false), m(ATA, false, false), m(SystemProgram.programId, false, false),
      m(RENT, false, false)] })], owner, [owner], "cpmm initialize (fair wSOL/B pool, 100 SOL)");
  const vW = w0.equals(W) ? wv0 : wv1, vB2 = w0.equals(W) ? wv1 : wv0;
  const id2 = crypto.randomBytes(32);
  const state2 = pda([Buffer.from("pocket"), owner.publicKey.toBuffer(), id2], POCKET);
  const auth2 = pda([Buffer.from("auth"), state2.toBuffer()], POCKET);
  const pW = spl.getAssociatedTokenAddressSync(W, auth2, true), pB2 = spl.getAssociatedTokenAddressSync(mB, auth2, true);
  await send([
    spl.createAssociatedTokenAccountIdempotentInstruction(owner.publicKey, pW, auth2, W),
    spl.createAssociatedTokenAccountIdempotentInstruction(owner.publicKey, pB2, auth2, mB),
    pix([m(state2, false, true), m(owner.publicKey, true, false), m(owner.publicKey, true, true), m(auth2, false, false),
         m(SystemProgram.programId, false, false), m(pW, false, false), m(pB2, false, false)],
        Buffer.concat([Buffer.from([0]), id2, trader.publicKey.toBuffer(), CPMM.toBuffer()])),
    pix([m(state2, false, false), m(owner.publicKey, true, false), m(oW, false, true), m(pW, false, true), m(TOKEN, false, false)],
        Buffer.concat([Buffer.from([4]), u64(5n * ONE_A)])),
  ], owner, [owner], "pocket 2 create (wSOL + B ATAs, INIT, DEPOSIT 5 wSOL)");
  const feed2 = (i, tok, mint, acct, feedId) => pix(
    [m(state2, false, true), m(owner.publicKey, true, false), m(tok, false, false), m(mint, false, false)],
    Buffer.concat([Buffer.from([8, i, 1]), acct.toBuffer(), feedId]));
  await send([feed2(0, pW, W, PYTH_SOL, pSol.feedId), feed2(1, pB2, mB, PYTH_USDC, pUsdc.feedId),
    pix([m(state2, false, true), m(owner.publicKey, true, false)],
      Buffer.concat([Buffer.from([7]), u32(3600), u16(100), u64(1_000_000n * 10n ** 6n), u64(1_000n * 10n ** 6n), Buffer.from([0])]))],
    owner, [owner], "pocket 2 SET_FEED x2 + SET_RISK on (1%)");
  // in/out are registered indices (0 = wSOL, 1 = B); oracles follow in (in, out) order.
  const wTrade = (iIn, amountIn) => {
    const [tIn, tOut, vIn, vOut, mIn, mOut, oIn, oOut] = iIn === 0
      ? [pW, pB2, vW, vB2, W, mB, PYTH_SOL, PYTH_USDC] : [pB2, pW, vB2, vW, mB, W, PYTH_USDC, PYTH_SOL];
    return pix([m(state2, false, true), m(trader.publicKey, true, false), m(auth2, false, false), m(CPMM, false, false),
      m(pW, false, true), m(pB2, false, true), m(oIn, false, false), m(oOut, false, false),
      m(auth2, false, false), m(cpAuth, false, false), m(CONFIG, false, false), m(wPool, false, true),
      m(tIn, false, true), m(tOut, false, true), m(vIn, false, true), m(vOut, false, true), m(TOKEN, false, false),
      m(TOKEN, false, false), m(mIn, false, false), m(mOut, false, false), m(wObs, false, true)],
      Buffer.concat([Buffer.from([6, iIn, 1 - iIn]), u64(amountIn), u64(1n), disc("swap_base_input"), u64(amountIn), u64(1n)]));
  };
  const stray = (lamports) => send([SystemProgram.transfer({ fromPubkey: owner.publicKey, toPubkey: pW, lamports })],
    owner, [owner], `stray ${lamports} lamports sent straight to pocket wSOL (unsynced)`);
  const lam = async (a) => BigInt(await conn.getBalance(a));
  await sleep(2500); // CPMM opens a new pool at block time + 1 s
  const TENTH = ONE_A / 10n;
  await stray(1_000_000);
  results.wsol_unsynced = await send([wTrade(0, TENTH)], trader, [trader], "TRADE 0.1 wSOL -> B, unsynced, no SyncNative (refused)",
    { expectFail: true });
  console.log(JSON.stringify({ refusal: results.wsol_unsynced.logs.find((l) => /custom program error/.test(l)) }));
  let l0 = await lam(pW), w0b = await bal(pW); b0 = await bal(pB2);
  results.wsol_in = await send([spl.createSyncNativeInstruction(pW), wTrade(0, TENTH)], trader, [trader],
    "SyncNative + TRADE 0.1 wSOL -> B, price check ON");
  console.log(JSON.stringify({ wsol_amount_delta: Number((await bal(pW)) - w0b), lamport_delta: Number((await lam(pW)) - l0),
    got_B: Number((await bal(pB2)) - b0) / 1e6, fair_B: fair / 10 }));
  await stray(1_000_000);
  const B_IN = await bal(pB2); // all the B the first trade bought
  l0 = await lam(pW); w0b = await bal(pW);
  results.wsol_out = await send([spl.createSyncNativeInstruction(pW), wTrade(1, B_IN)], trader, [trader],
    "SyncNative + TRADE all B (~0.1 SOL) -> wSOL, price check ON");
  console.log(JSON.stringify({ wsol_amount_delta: Number((await bal(pW)) - w0b), lamport_delta: Number((await lam(pW)) - l0),
    note: "amount delta includes the 1,000,000 synced stray lamports" }));
  // --- The maximum: all 8 accounts registered (wSOL, B and 6 more mints). One real wSOL -> B TRADE, legacy and v0 with
  // one lookup table holding every non-signer account.
  const extraMints = [];
  for (let i = 0; i < 6; i++) extraMints.push(await spl.createMint(conn, owner, owner.publicKey, null, 6));
  const id8 = crypto.randomBytes(32);
  const state8 = pda([Buffer.from("pocket"), owner.publicKey.toBuffer(), id8], POCKET);
  const auth8 = pda([Buffer.from("auth"), state8.toBuffer()], POCKET);
  const mints8 = [W, mB, ...extraMints];
  const reg8 = mints8.map((mt) => spl.getAssociatedTokenAddressSync(mt, auth8, true));
  for (const part of [[0, 4], [4, 8]]) {
    await send(mints8.slice(...part).map((mt, j) => spl.createAssociatedTokenAccountIdempotentInstruction(owner.publicKey, reg8[part[0] + j], auth8, mt)),
      owner, [owner], "4 pocket ATAs");
  }
  await send([pix([m(state8, false, true), m(owner.publicKey, true, false), m(owner.publicKey, true, true), m(auth8, false, false),
      m(SystemProgram.programId, false, false), ...reg8.map((a) => m(a, false, false))],
      Buffer.concat([Buffer.from([0]), id8, trader.publicKey.toBuffer(), CPMM.toBuffer()])),
    SystemProgram.transfer({ fromPubkey: owner.publicKey, toPubkey: reg8[0], lamports: 1e9 })], owner, [owner], "pocket 8: INIT with 8 accounts, fund 1 SOL");
  const feed8 = (i, tok, mint, acct, feedId) => pix(
    [m(state8, false, true), m(owner.publicKey, true, false), m(tok, false, false), m(mint, false, false)],
    Buffer.concat([Buffer.from([8, i, 1]), acct.toBuffer(), feedId]));
  await send([feed8(0, reg8[0], W, PYTH_SOL, pSol.feedId), feed8(1, reg8[1], mB, PYTH_USDC, pUsdc.feedId),
    pix([m(state8, false, true), m(owner.publicKey, true, false)],
      Buffer.concat([Buffer.from([7]), u32(3600), u16(100), u64(1_000_000n * 10n ** 6n), u64(1_000n * 10n ** 6n), Buffer.from([0])]))],
    owner, [owner], "pocket 8: SET_FEED x2 + SET_RISK on (1%, both limits)");
  const trade8 = (amountIn) => pix([m(state8, false, true), m(trader.publicKey, true, false), m(auth8, false, false), m(CPMM, false, false),
      ...reg8.map((a) => m(a, false, true)), m(PYTH_SOL, false, false), m(PYTH_USDC, false, false),
      m(auth8, false, false), m(cpAuth, false, false), m(CONFIG, false, false), m(wPool, false, true),
      m(reg8[0], false, true), m(reg8[1], false, true), m(vW, false, true), m(vB2, false, true), m(TOKEN, false, false),
      m(TOKEN, false, false), m(W, false, false), m(mB, false, false), m(wObs, false, true)],
    Buffer.concat([Buffer.from([6, 0, 1]), u64(amountIn), u64(1n), disc("swap_base_input"), u64(amountIn), u64(1n)]));
  const T8 = TENTH / 10n;
  results.max8_legacy = await send([spl.createSyncNativeInstruction(reg8[0]), trade8(T8)], trader, [trader],
    "8 accounts: SyncNative + TRADE 0.01 wSOL -> B, legacy");
  const recentSlot = await conn.getSlot("finalized");
  const [createLut, lutKey] = w3.AddressLookupTableProgram.createLookupTable({ authority: owner.publicKey, payer: owner.publicKey, recentSlot });
  const lutAddrs = [...new Map(trade8(T8).keys.filter((k) => !k.isSigner).map((k) => [k.pubkey.toBase58(), k.pubkey])).values()];
  await send([createLut, w3.AddressLookupTableProgram.extendLookupTable({ lookupTable: lutKey, authority: owner.publicKey,
    payer: owner.publicKey, addresses: lutAddrs })], owner, [owner], `lookup table with ${lutAddrs.length} addresses`);
  await sleep(1500); // a table's new addresses are usable from the next slot
  const lutAcc = (await conn.getAddressLookupTable(lutKey)).value;
  results.max8_lut = await send([spl.createSyncNativeInstruction(reg8[0]), trade8(T8)], trader, [trader],
    "8 accounts: SyncNative + TRADE 0.01 wSOL -> B, v0 with one lookup table", { luts: [lutAcc] });
  console.log("SUMMARY " + JSON.stringify(Object.fromEntries(Object.entries(results).map(([k, r]) =>
    [k, { ok: r.ok, cu: r.cu, pocket_cu: r.pocket_cu, size: r.size, accounts: r.accounts, depth: r.depth }]))));
  console.log("DEPTH TRACE (price check ON, fair):\n" + results.on_fair.logs.filter((l) => / invoke \[/.test(l)).join("\n"));
})().catch((e) => { console.error(e); process.exit(1); });
