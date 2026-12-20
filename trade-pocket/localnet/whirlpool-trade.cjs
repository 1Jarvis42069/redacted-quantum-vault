// LOCALNET ONLY (see run.sh). A second real venue: Orca Whirlpool cloned from mainnet (program + its mainnet config
// + the splash-pool fee tier). Opens a wSOL/B splash pool at the oracle price, a full-range position, and a trade pocket
// holding auth's wSOL and B ATAs with the price check on. Trades wSOL -> B and B -> wSOL through Whirlpool swap_v2,
// each with SyncNative before TRADE in the same transaction, and a direct swap for comparison. Checks the pocket's
// post-call rules (incl. `post-sol-outside`) accept a genuine Whirlpool swap. Every key is generated here and dropped.
// Usage: node whirlpool-trade.cjs <rpc> <pocket program> <pyth SOL/USD> <pyth USDC/USD>
const { createRequire } = require("module");
const SDK = process.env.ORCA_SDK || require("fs").readdirSync("/tmp/v7-r3/site/node_modules/.pnpm")
  .filter((d) => d.startsWith("@orca-so+whirlpools@8.0.1")).map((d) => `/tmp/v7-r3/site/node_modules/.pnpm/${d}/node_modules/@orca-so/whirlpools/`)[0];
const req = createRequire(SDK + "package.json");
const orca = req("@orca-so/whirlpools");
const kit = req("@solana/kit");
const tok = req("@solana-program/token");
const sys = req("@solana-program/system");
const alt = req("@solana-program/address-lookup-table");
const { AccountRole: R, address } = kit;

const [url, pocketS, pythSolS, pythUsdcS] = process.argv.slice(2);
const rpc = kit.createSolanaRpc(url);
const POCKET = address(pocketS), PYTH_SOL = address(pythSolS), PYTH_USDC = address(pythUsdcS);
const WHIRL = address("whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc");
const W = address("So11111111111111111111111111111111111111112");
const TOKEN = tok.TOKEN_PROGRAM_ADDRESS;
const enc = kit.getAddressEncoder();
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pda = async (seeds, programAddress) => (await kit.getProgramDerivedAddress({ programAddress, seeds }))[0];
const acc = (a, role, signer) => (signer ? { address: a, role, signer } : { address: a, role });
const pix = (accounts, data) => ({ programAddress: POCKET, accounts, data: new Uint8Array(Buffer.concat(data)) });

const topCu = (logs, program) => { const l = logs.filter((x) => x.startsWith(`Program ${program} consumed `)).pop(); return l ? +l.split(" ")[3] : undefined; };
// `legacy`: a legacy transaction (default v0 without lookup tables). `luts`: { table address: [addresses] } to compress with.
async function send(ixs, payer, label, { expectFail, legacy, luts } = {}) {
  const { value: bh } = await rpc.getLatestBlockhash().send();
  let msg = kit.pipe(kit.createTransactionMessage({ version: legacy ? "legacy" : 0 }), (m) => kit.setTransactionMessageFeePayerSigner(payer, m),
    (m) => kit.setTransactionMessageLifetimeUsingBlockhash(bh, m), (m) => kit.appendTransactionMessageInstructions(ixs, m));
  if (luts) msg = kit.compressTransactionMessageUsingAddressLookupTables(msg, luts);
  const tx = await kit.signTransactionMessageWithSigners(msg);
  const wire = kit.getBase64EncodedWireTransaction(tx);
  const sig = kit.getSignatureFromTransaction(tx);
  await rpc.sendTransaction(wire, { encoding: "base64", skipPreflight: true }).send();
  let t = null;
  for (let i = 0; i < 60 && !t; i++) {
    await sleep(500);
    t = await rpc.getTransaction(sig, { commitment: "confirmed", maxSupportedTransactionVersion: 0, encoding: "json" }).send();
  }
  const logs = t?.meta?.logMessages || [];
  const depth = Math.max(0, ...logs.map((l) => +((l.match(/ invoke \[(\d+)\]/) || [])[1] || 0)));
  const r = { label, ok: !!t && !t.meta.err, err: t ? t.meta.err : "not confirmed", cu: t ? Number(t.meta.computeUnitsConsumed) : undefined,
    pocket_cu: topCu(logs, POCKET), size: Buffer.from(wire, "base64").length, depth, logs };
  const show = { ...r }; delete show.logs;
  console.log(JSON.stringify(show, (k, v) => (typeof v === "bigint" ? Number(v) : v)));
  if (expectFail ? r.ok : !r.ok) { console.log(logs.join("\n")); throw new Error(`${label}: expected ${expectFail ? "failure" : "success"}`); }
  return r;
}

(async () => {
  const owner = await kit.generateKeyPairSigner(), trader = await kit.generateKeyPairSigner();
  for (const [k, sol] of [[owner, 300], [trader, 2]]) {
    const s = await rpc.requestAirdrop(k.address, kit.lamports(BigInt(sol) * 1_000_000_000n)).send();
    for (let i = 0; i < 60; i++) { const st = (await rpc.getSignatureStatuses([s]).send()).value[0]; if (st?.confirmationStatus === "confirmed" || st?.confirmationStatus === "finalized") break; await sleep(500); }
  }
  orca.setDefaultFunder(owner);
  orca.setNativeMintWrappingStrategy("none"); // use plain wSOL ATAs (the pocket holds auth's)

  const pyth = async (a) => {
    const d = Buffer.from((await rpc.getAccountInfo(a, { encoding: "base64" }).send()).value.data[0], "base64");
    return { feedId: d.subarray(41, 73), price: Number(d.readBigInt64LE(73)) };
  };
  const pSol = await pyth(PYTH_SOL), pUsdc = await pyth(PYTH_USDC);
  const fair = pSol.price / pUsdc.price; // B per SOL

  // Mint B (6 decimals, plays USDC); owner's wSOL and B ATAs.
  const mintB = await kit.generateKeyPairSigner();
  const ata = async (owner_, mint) => (await tok.findAssociatedTokenPda({ owner: owner_, mint, tokenProgram: TOKEN }))[0];
  const oW = await ata(owner.address, W), oB = await ata(owner.address, mintB.address);
  await send([
    sys.getCreateAccountInstruction({ payer: owner, newAccount: mintB, lamports: 1_461_600n, space: 82, programAddress: TOKEN }),
    tok.getInitializeMint2Instruction({ mint: mintB.address, decimals: 6, mintAuthority: owner.address }),
    tok.getCreateAssociatedTokenIdempotentInstruction({ payer: owner, owner: owner.address, mint: mintB.address, ata: oB }),
    tok.getCreateAssociatedTokenIdempotentInstruction({ payer: owner, owner: owner.address, mint: W, ata: oW }),
    tok.getMintToInstruction({ mint: mintB.address, token: oB, mintAuthority: owner, amount: 100_000_000n * 1_000_000n }),
    sys.getTransferSolInstruction({ source: owner, destination: oW, amount: 150n * 1_000_000_000n }),
    tok.getSyncNativeInstruction({ account: oW }),
  ], owner, "mint B, owner wSOL + B ATAs, wrap 150 SOL");

  // Splash pool (full range) at the oracle price, then a full-range position of 100 SOL.
  const [mA, mB] = orca.orderMints(W, mintB.address);
  const priceBA = mA === W ? fair : 1 / fair; // price of A in B, decimal-adjusted
  const pool = await orca.createSplashPoolInstructions(rpc, mA, mB, { initialPrice: priceBA, funder: owner });
  await send(pool.instructions, owner, "whirlpool splash pool create (wSOL/B at oracle price)");
  const SOL100 = 100n * 1_000_000_000n, B100 = BigInt(Math.round(100 * fair * 1e6));
  const pos = await orca.openFullRangePositionInstructions(rpc, pool.poolAddress,
    mA === W ? { tokenMaxA: SOL100, tokenMaxB: B100 } : { tokenMaxA: B100, tokenMaxB: SOL100 }, { funder: owner });
  await send(pos.instructions, owner, "whirlpool full-range position, up to 100 SOL + 100 SOL of B");

  // Pocket: auth's wSOL + B ATAs, venue list [Whirlpool], price check on (1 h age: cloned Pyth; 2% max deviation,
  // because the splash-pool fee tier's default fee rate is 10,000 ppm = 1%, read from mainnet 2026-12-11).
  const id = crypto.getRandomValues(new Uint8Array(32));
  const state = await pda([Buffer.from("pocket"), enc.encode(owner.address), id], POCKET);
  const auth = await pda([Buffer.from("auth"), enc.encode(state)], POCKET);
  const pW = await ata(auth, W), pB = await ata(auth, mintB.address);
  await send([
    tok.getCreateAssociatedTokenIdempotentInstruction({ payer: owner, owner: auth, mint: W, ata: pW }),
    tok.getCreateAssociatedTokenIdempotentInstruction({ payer: owner, owner: auth, mint: mintB.address, ata: pB }),
    pix([acc(state, R.WRITABLE), acc(owner.address, R.WRITABLE_SIGNER, owner), acc(owner.address, R.WRITABLE_SIGNER, owner),
      acc(auth, R.READONLY), acc(sys.SYSTEM_PROGRAM_ADDRESS, R.READONLY), acc(pW, R.READONLY), acc(pB, R.READONLY)],
      [Buffer.from([0]), Buffer.from(id), Buffer.from(enc.encode(trader.address)), Buffer.from(enc.encode(WHIRL))]),
    sys.getTransferSolInstruction({ source: owner, destination: pW, amount: 5n * 1_000_000_000n }),
    tok.getSyncNativeInstruction({ account: pW }),
    tok.getMintToInstruction({ mint: mintB.address, token: pB, mintAuthority: owner, amount: BigInt(Math.round(fair * 0.2 * 1e6)) }),
  ], owner, "pocket create (wSOL + B ATAs, INIT [Whirlpool], fund 5 SOL + ~0.2 SOL of B)");
  const feed = (i, t, mint, a, feedId) => pix([acc(state, R.WRITABLE), acc(owner.address, R.READONLY_SIGNER, owner), acc(t, R.READONLY), acc(mint, R.READONLY)],
    [Buffer.from([8, i, 1]), Buffer.from(enc.encode(a)), feedId]);
  await send([feed(0, pW, W, PYTH_SOL, pSol.feedId), feed(1, pB, mintB.address, PYTH_USDC, pUsdc.feedId),
    pix([acc(state, R.WRITABLE), acc(owner.address, R.READONLY_SIGNER, owner)],
      [Buffer.from([7]), u32(3600), u16(200), u64(1_000_000n * 1_000_000n), u64(1_000n * 1_000_000n), Buffer.from([0])])],
    owner, "pocket SET_FEED x2 + SET_RISK on (2%: the splash fee tier charges 1%)");

  // The venue instruction from the SDK, built for `auth` as token authority; the pocket's CPI makes auth sign.
  const bal = async (a) => BigInt((await rpc.getTokenAccountBalance(a).send()).value.amount);
  const lam = async (a) => BigInt((await rpc.getBalance(a).send()).value);
  const venueSwap = async (mint, amount, signer) => {
    const s = await orca.swapInstructions(rpc, { inputAmount: amount, mint }, pool.poolAddress, { slippageToleranceBps: 100, signer });
    return { ix: s.instructions.find((x) => x.programAddress === WHIRL), quote: s.quote, all: s.instructions };
  };
  const trade = async (iIn, amount) => {
    const [mint, oIn, oOut] = iIn === 0 ? [W, PYTH_SOL, PYTH_USDC] : [mintB.address, PYTH_USDC, PYTH_SOL];
    const { ix, quote } = await venueSwap(mint, amount, kit.createNoopSigner(auth));
    const venueAccs = ix.accounts.map((a) => ({ address: a.address, role: a.address === auth ? R.READONLY : a.role }));
    return pix([acc(state, R.WRITABLE), acc(trader.address, R.READONLY_SIGNER, trader), acc(auth, R.READONLY), acc(WHIRL, R.READONLY),
      acc(pW, R.WRITABLE), acc(pB, R.WRITABLE), acc(oIn, R.READONLY), acc(oOut, R.READONLY), ...venueAccs],
      [Buffer.from([6, iIn, 1 - iIn]), u64(amount), u64(quote.tokenMinOut), Buffer.from(ix.data)]);
  };
  const stray = (n) => send([sys.getTransferSolInstruction({ source: owner, destination: pW, amount: n })], owner,
    `stray ${n} lamports sent straight to pocket wSOL (unsynced)`);
  const results = {};
  const TENTH = 100_000_000n;
  await stray(1_000_000n);
  results.unsynced = await send([await trade(0, TENTH)], trader, "TRADE 0.1 wSOL -> B via Whirlpool, unsynced, no SyncNative (refused)", { expectFail: true });
  console.log(JSON.stringify({ refusal: results.unsynced.logs.find((l) => /custom program error/.test(l)) }));
  let l0 = await lam(pW), w0 = await bal(pW), b0 = await bal(pB);
  results.wsol_in = await send([tok.getSyncNativeInstruction({ account: pW }), await trade(0, TENTH)], trader,
    "SyncNative + TRADE 0.1 wSOL -> B via Whirlpool, price check ON");
  console.log(JSON.stringify({ wsol_amount_delta: Number((await bal(pW)) - w0), lamport_delta: Number((await lam(pW)) - l0),
    got_B: Number((await bal(pB)) - b0) / 1e6, fair_B: fair / 10 }));
  const bIn = BigInt(Math.round(fair * 0.1 * 1e6));
  l0 = await lam(pW); w0 = await bal(pW);
  results.wsol_out = await send([tok.getSyncNativeInstruction({ account: pW }), await trade(1, bIn)], trader,
    "SyncNative + TRADE ~0.1 SOL of B -> wSOL via Whirlpool, price check ON");
  console.log(JSON.stringify({ wsol_amount_delta: Number((await bal(pW)) - w0), lamport_delta: Number((await lam(pW)) - l0), fair_lamports: 100_000_000 }));
  // --- The maximum: all 8 accounts registered (wSOL, B and 6 more mints). One real wSOL -> B TRADE sent three ways:
  // legacy, v0 without a lookup table, v0 with one lookup table holding every non-signer account.
  const extra = [];
  for (let i = 0; i < 6; i++) extra.push(await kit.generateKeyPairSigner());
  for (const part of [extra.slice(0, 3), extra.slice(3)]) {
    await send(part.flatMap((mk) => [
      sys.getCreateAccountInstruction({ payer: owner, newAccount: mk, lamports: 1_461_600n, space: 82, programAddress: TOKEN }),
      tok.getInitializeMint2Instruction({ mint: mk.address, decimals: 6, mintAuthority: owner.address })]), owner, "3 extra mints");
  }
  const id8 = crypto.getRandomValues(new Uint8Array(32));
  const state8 = await pda([Buffer.from("pocket"), enc.encode(owner.address), id8], POCKET);
  const auth8 = await pda([Buffer.from("auth"), enc.encode(state8)], POCKET);
  const mints8 = [W, mintB.address, ...extra.map((x) => x.address)];
  const reg8 = [];
  for (const mt of mints8) reg8.push(await ata(auth8, mt));
  for (const part of [[0, 4], [4, 8]]) {
    await send(mints8.slice(...part).map((mt, j) => tok.getCreateAssociatedTokenIdempotentInstruction({ payer: owner, owner: auth8, mint: mt, ata: reg8[part[0] + j] })),
      owner, "4 pocket ATAs");
  }
  await send([pix([acc(state8, R.WRITABLE), acc(owner.address, R.WRITABLE_SIGNER, owner), acc(owner.address, R.WRITABLE_SIGNER, owner),
      acc(auth8, R.READONLY), acc(sys.SYSTEM_PROGRAM_ADDRESS, R.READONLY), ...reg8.map((a) => acc(a, R.READONLY))],
      [Buffer.from([0]), Buffer.from(id8), Buffer.from(enc.encode(trader.address)), Buffer.from(enc.encode(WHIRL))]),
    sys.getTransferSolInstruction({ source: owner, destination: reg8[0], amount: 1_000_000_000n })], owner, "pocket 8: INIT with 8 accounts, fund 1 SOL");
  await send([
    pix([acc(state8, R.WRITABLE), acc(owner.address, R.READONLY_SIGNER, owner), acc(reg8[0], R.READONLY), acc(W, R.READONLY)],
      [Buffer.from([8, 0, 1]), Buffer.from(enc.encode(PYTH_SOL)), pSol.feedId]),
    pix([acc(state8, R.WRITABLE), acc(owner.address, R.READONLY_SIGNER, owner), acc(reg8[1], R.READONLY), acc(mintB.address, R.READONLY)],
      [Buffer.from([8, 1, 1]), Buffer.from(enc.encode(PYTH_USDC)), pUsdc.feedId]),
    pix([acc(state8, R.WRITABLE), acc(owner.address, R.READONLY_SIGNER, owner)],
      [Buffer.from([7]), u32(3600), u16(200), u64(1_000_000n * 1_000_000n), u64(1_000n * 1_000_000n), Buffer.from([0])])],
    owner, "pocket 8: SET_FEED x2 + SET_RISK on (2%, both limits)");
  const trade8 = async () => {
    const { ix, quote } = await venueSwap(W, TENTH / 10n, kit.createNoopSigner(auth8));
    const venueAccs = ix.accounts.map((a) => ({ address: a.address, role: a.address === auth8 ? R.READONLY : a.role }));
    return pix([acc(state8, R.WRITABLE), acc(trader.address, R.READONLY_SIGNER, trader), acc(auth8, R.READONLY), acc(WHIRL, R.READONLY),
      ...reg8.map((a) => acc(a, R.WRITABLE)), acc(PYTH_SOL, R.READONLY), acc(PYTH_USDC, R.READONLY), ...venueAccs],
      [Buffer.from([6, 0, 1]), u64(TENTH / 10n), u64(quote.tokenMinOut), Buffer.from(ix.data)]);
  };
  const t8 = await trade8();
  results.max8_legacy = await send([tok.getSyncNativeInstruction({ account: reg8[0] }), t8], trader,
    "8 accounts: SyncNative + TRADE 0.01 wSOL -> B, legacy", { legacy: true });
  results.max8_v0 = await send([tok.getSyncNativeInstruction({ account: reg8[0] }), await trade8()], trader,
    "8 accounts: SyncNative + TRADE 0.01 wSOL -> B, v0 without lookup table");
  const recentSlot = await rpc.getSlot({ commitment: "finalized" }).send();
  const [lut] = await alt.findAddressLookupTablePda({ authority: owner.address, recentSlot });
  const lutAddrs = [...new Set(t8.accounts.map((a) => a.address))].filter((a) => a !== trader.address);
  await send([await alt.getCreateLookupTableInstructionAsync({ authority: owner, payer: owner, recentSlot }),
    alt.getExtendLookupTableInstruction({ address: lut, authority: owner, payer: owner, addresses: lutAddrs })], owner,
    `lookup table with ${lutAddrs.length} addresses`);
  await sleep(1500); // a table's new addresses are usable from the next slot
  results.max8_lut = await send([tok.getSyncNativeInstruction({ account: reg8[0] }), await trade8()], trader,
    "8 accounts: SyncNative + TRADE 0.01 wSOL -> B, v0 with one lookup table", { luts: { [lut]: lutAddrs } });

  // Direct swap by the owner's wallet, same pool and size (CU of the Whirlpool instruction alone, for the overhead).
  const d = await venueSwap(W, TENTH, owner);
  results.direct = await send(d.all, owner, "direct Whirlpool swap 0.1 wSOL -> B (no pocket)");
  results.direct.venue_cu = topCu(results.direct.logs, WHIRL);
  console.log("SUMMARY " + JSON.stringify(Object.fromEntries(Object.entries(results).map(([k, r]) =>
    [k, { ok: r.ok, cu: r.cu, pocket_cu: r.pocket_cu, venue_cu: r.venue_cu, size: r.size, depth: r.depth }]))));
  console.log("DEPTH TRACE (wSOL -> B):\n" + results.wsol_in.logs.filter((l) => / invoke \[/.test(l)).join("\n"));
})().catch((e) => { console.error(e); process.exit(1); });
