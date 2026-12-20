// V7 trading pocket tooling (trade-pocket.ts): the owner's proposals read back in words, the feed table's one-currency
// rule, the state decoder and its 24 h window, what a risk change widens, the close refusal, the Pyth account check,
// the trader's TRADE builder, and the hot-pocket refill guard's view of trading pocket steps. Fake data only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import * as sdk from "../src/index.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const program = pk(0x50), vault = pk(0x51), trader = pk(0x52), venue = pk(0x53), venue2 = pk(0x54), usdc = pk(0x60), jup = pk(0x61), eurc = pk(0x62);
const id = sdk.pocketId("desk"), ref = { program, owner: vault, id }, { state, auth } = sdk.tradePocketPdas(ref);
const accts = [sdk.pocketAta(auth, usdc), sdk.pocketAta(auth, jup)];
const hex = (b: number) => Buffer.alloc(32, b).toString("hex");
const push = (b: number) => sdk.pythPushAccount(Buffer.alloc(32, b)).toBase58(); // 8cb5d74: the only price account SET_FEED takes
const TABLE = sdk.parseFeedTable([
  { mint: usdc.toBase58(), symbol: "USDC/USD", account: push(1), feedId: hex(1) },
  { mint: jup.toBase58(), symbol: "JUP/USD", account: push(2), feedId: hex(2) },
  { mint: eurc.toBase58(), symbol: "EURC/EUR", account: push(3), feedId: hex(3) },
]);
const RISK: sdk.Risk = { maxAgeSecs: 60, maxDevBps: 100, dayNotional: 1_000_000_000n, dayLoss: 50_000_000n, flags: 0 };
const UNPRICED: sdk.Risk = { ...sdk.RISK_OFF, flags: sdk.RISK_UNPRICED_OK };
const RENT = { state: 13_000_000n, tokenAccount: 2_039_280n };

/** A state account as lib.rs lays it out. */
function stateBytes(o: { trader?: PublicKey | null; venues?: PublicKey[]; accounts?: PublicKey[]; risk?: sdk.Risk; feeds?: boolean; buckets?: [bigint, bigint, bigint][] } = {}) {
  const d = Buffer.alloc(sdk.TP_POCKET_LEN);
  d.write("TPOCKET1", 0);
  vault.toBuffer().copy(d, 8);
  if (o.trader !== null) (o.trader ?? trader).toBuffer().copy(d, 40);
  auth.toBuffer().copy(d, 72);
  const ven = o.venues ?? [venue], acc = o.accounts ?? accts;
  d[106] = ven.length; d[107] = acc.length;
  Buffer.from(id).copy(d, 108);
  ven.forEach((v, i) => v.toBuffer().copy(d, 140 + 32 * i));
  acc.forEach((a, i) => a.toBuffer().copy(d, 396 + 32 * i));
  const r = o.risk ?? sdk.RISK_OFF;
  d.writeUInt32LE(r.maxAgeSecs, 652); d.writeUInt16LE(r.maxDevBps, 656); d.writeBigUInt64LE(r.dayNotional, 658); d.writeBigUInt64LE(r.dayLoss, 666); d[674] = r.flags;
  if (o.feeds) acc.forEach((_, i) => { const f = 675 + 66 * i; d[f] = 1; d[f + 1] = 6; TABLE[i]!.account.toBuffer().copy(d, f + 2); Buffer.from(TABLE[i]!.feedId).copy(d, f + 34); });
  (o.buckets ?? []).forEach(([h, g, s], b) => { const f = 1203 + 24 * b; d.writeBigUInt64LE(h, f); d.writeBigUInt64LE(g, f + 8); d.writeBigUInt64LE(s, f + 16); });
  return new Uint8Array(d);
}
const cur = (o: Parameters<typeof stateBytes>[0] = {}) => sdk.decodeTradePocket(stateBytes(o));
const read = (p: sdk.TpProposal, o: sdk.TpReadOpts = {}) => p.ixs.map((x) => sdk.readTradePocketStep(x, program, vault, o));

test("pocket ids: a name of 1-32 bytes reads back; anything else is refused", () => {
  assert.equal(sdk.idName(sdk.pocketId("desk")), "desk");
  assert.throws(() => sdk.pocketId(""), /1 to 32/);
  assert.throws(() => sdk.pocketId("x".repeat(33)), /1 to 32/);
  assert.throws(() => sdk.pocketId("a\nb"), /printable/);
});

test("the feed table: one quote currency per pocket; a mixed pair is refused, a missing mint is refused", () => {
  assert.deepEqual(sdk.pickFeeds(TABLE, [usdc, jup]).map((r) => r.symbol), ["USDC/USD", "JUP/USD"]);
  assert.throws(() => sdk.pickFeeds(TABLE, [usdc, eurc]), /different currencies \(USDC\/USD, EURC\/EUR\)/);
  assert.throws(() => sdk.pickFeeds(TABLE, [usdc, pk(0x63)]), /no price feed/);
  assert.throws(() => sdk.proposeFeeds(vault, program, id, { accounts: [accts[0]!, pk(1)] }, [usdc, eurc], TABLE), /different currencies/);
  assert.throws(() => sdk.parseFeedTable([{ mint: usdc.toBase58(), symbol: "USDC", account: pk(1).toBase58(), feedId: hex(1) }]), /BASE\/QUOTE/);
  assert.throws(() => sdk.parseFeedTable([{ mint: usdc.toBase58(), symbol: "USDC/USD", account: pk(1).toBase58(), feedId: "ab" }]), /32 bytes/);
  assert.throws(() => sdk.parseFeedTable([TABLE, TABLE].flat().map((r) => ({ mint: r.mint.toBase58(), symbol: r.symbol, account: r.account.toBase58(), feedId: Buffer.from(r.feedId).toString("hex") }))), /listed twice/);
  assert.deepEqual(sdk.parseFeedTable(undefined), []);
});

test("create: ATAs, INIT, deposits, feeds and risk read back step by step; SOL declared = the rents; deposits declared per mint", () => {
  const p = sdk.proposeCreate(vault, { program, id, trader, venues: [venue], mints: [usdc, jup], deposits: new Map([[usdc.toBase58(), 5_000_000n]]), feeds: sdk.pickFeeds(TABLE, [usdc, jup]), risk: RISK, rent: RENT });
  assert.equal(p.declare.get(sdk.NATIVE_MINT.toBase58()), RENT.state + 2n * RENT.tokenAccount);
  assert.equal(p.declare.get(usdc.toBase58()), 5_000_000n);
  const r = read(p, { venues: new Map([[venue.toBase58(), "Raydium CPMM"]]), quote: "USD" });
  assert.deepEqual(r.map((x) => x?.op ?? null), [null, null, "INIT", "DEPOSIT", "SET_FEED", "SET_FEED", "SET_RISK"]); // the ATA steps are the payment reader's
  assert.match(r[2]!.words, /create trading pocket "desk" .*trading key .*venues Raydium CPMM/);
  assert.match(r[2]!.warnings.join(), /may trade this pocket's tokens \(never withdraw them\)/);
  assert.match(r[6]!.words, /price check ON .*60 s .*1% .*daily value traded: 1000 USD; daily loss: 50 USD/);
  // every step of the payload is readable: describeExecSteps leaves nothing "cannot read"
  const view = sdk.decodeExecPayload5(p.payload);
  const d = sdk.describeExecSteps(view, vault, { tradePocket: { program, quote: "USD" } });
  assert.equal(d.unread, 0, d.steps.join("\n"));
  // without the program in the settings, the pocket's steps are unread (the approval screen does not guess)
  assert.ok(sdk.describeExecSteps(view, vault).unread >= 4);
  // no price check without feeds; wrapped SOL and a repeated mint are refused
  assert.throws(() => sdk.proposeCreate(vault, { program, id, trader, venues: [venue], mints: [usdc], risk: RISK, rent: RENT }), /needs a feed/);
  assert.throws(() => sdk.proposeCreate(vault, { program, id, trader, venues: [venue], mints: [usdc, usdc], rent: RENT }), /twice/);
  assert.throws(() => sdk.proposeCreate(vault, { program, id, trader, venues: [program], mints: [usdc], rent: RENT }), /may not be a venue/);
});

test("the approval words flag what widens the trading key: an added venue, a new key, a raised limit, the price check off", () => {
  const now = cur({ risk: RISK, feeds: true }), o = { current: () => now, venues: new Map([[venue.toBase58(), "Raydium CPMM"]]) };
  const [v] = read(sdk.proposeVenues(vault, program, id, [venue, venue2]), o);
  assert.match(v!.warnings.join(), new RegExp(`adds venue\\(s\\) ${venue2.toBase58()}`));
  assert.match(v!.warnings.join(), /not on your known-venue list/);
  assert.deepEqual(read(sdk.proposeVenues(vault, program, id, [venue]), o)[0]!.warnings, []); // same list: nothing widens
  assert.match(read(sdk.proposeTrader(vault, program, id, pk(0x59)), o)[0]!.warnings.join(), /a new trading key .* replaces/);
  assert.deepEqual(read(sdk.proposeRisk(vault, program, id, sdk.RISK_OFF), o)[0]!.warnings, []); // 8cb5d74: off without the flag stops trading
  assert.match(read(sdk.proposeRisk(vault, program, id, sdk.RISK_OFF), o)[0]!.words, /trading is refused/);
  const unp = read(sdk.proposeRisk(vault, program, id, UNPRICED), o)[0]!;
  assert.match(unp.warnings.join("|"), /^trading without a price check: a bad trade is not stopped.*\|turns the price check OFF and lets trading go on/);
  assert.match(unp.words, /⚠ trading without a price check/);
  const noLoss = read(sdk.proposeRisk(vault, program, id, { ...RISK, dayLoss: 0n, flags: sdk.RISK_NO_LOSS_LIMIT }), o)[0]!;
  assert.match(noLoss.warnings.join("|"), /^no daily loss limit\|raises the daily loss limit/);
  assert.match(noLoss.words, /daily loss: ⚠ no daily loss limit/);
  const noVol = read(sdk.proposeRisk(vault, program, id, { ...RISK, dayNotional: 0n, flags: sdk.RISK_NO_NOTIONAL_LIMIT }), o)[0]!;
  assert.match(noVol.warnings.join("|"), /^no daily volume limit\|raises the daily value traded/);
  assert.match(noVol.words, /daily value traded: ⚠ no daily volume limit/);
  // a pocket that cannot trade (fresh, or switched off): any setting that lets it trade is named
  const fresh = { current: () => cur({ risk: sdk.RISK_OFF, feeds: true }) };
  assert.match(read(sdk.proposeRisk(vault, program, id, RISK), fresh)[0]!.warnings.join(), /lets the trading key trade again/);
  assert.deepEqual(read(sdk.proposeRisk(vault, program, id, { ...RISK, maxDevBps: 50, dayLoss: 10_000_000n }), o)[0]!.warnings, []); // tightening
  assert.deepEqual(read(sdk.proposeRevoke(vault, program, id), o)[0]!.warnings, []);
  // the pocket could not be read: every venue counts as added, a risk change cannot be compared
  assert.match(read(sdk.proposeVenues(vault, program, id, [venue]))[0]!.warnings.join(), /could not be read/);
  assert.match(read(sdk.proposeRisk(vault, program, id, RISK))[0]!.warnings.join(), /cannot say whether this raises/);
});

test("riskWidens: each widening named; tightening and keeping name nothing", () => {
  assert.deepEqual(sdk.riskWidens(RISK, RISK), []);
  assert.deepEqual(sdk.riskWidens(UNPRICED, RISK), []); // a price check where there was none tightens
  assert.deepEqual(sdk.riskWidens(sdk.RISK_OFF, RISK), ["lets the trading key trade again (it was refused: price check off)"]);
  assert.deepEqual(sdk.riskWidens(RISK, sdk.RISK_OFF), []); // trading refused: nothing widens
  assert.deepEqual(sdk.riskWidens(RISK, UNPRICED), ["turns the price check OFF and lets trading go on without it", "raises the daily value traded (1000 quote → no limit)", "raises the daily loss limit (50 quote → no limit)"]);
  assert.equal(sdk.riskWidens(RISK, { ...RISK, maxAgeSecs: 61 }).length, 1);
  assert.equal(sdk.riskWidens(RISK, { ...RISK, maxDevBps: 101 }).length, 1);
  assert.equal(sdk.riskWidens(RISK, { ...RISK, dayNotional: RISK.dayNotional + 1n }).length, 1);
  assert.equal(sdk.riskWidens(RISK, { ...RISK, dayNotional: 0n, flags: 2 }).length, 1); // 0 = no limit: wider
  assert.equal(sdk.riskWidens({ ...RISK, dayLoss: 0n, flags: 4 }, RISK).length, 0); // adding a limit tightens
  // 8cb5d74 set_risk rules: an unbounded setting needs its flag; unknown bits are refused
  assert.throws(() => sdk.checkRisk({ ...RISK, dayNotional: 0n }), /no daily volume limit must be said \(flag 2\)/);
  assert.throws(() => sdk.checkRisk({ ...RISK, dayLoss: 0n }), /no daily loss limit must be said \(flag 4\)/);
  assert.throws(() => sdk.checkRisk({ ...RISK, flags: 8 }), /risk flags/);
  sdk.checkRisk({ ...RISK, flags: 7 }); // a flag next to a limit changes nothing; the program accepts it
  assert.deepEqual(sdk.riskOpen({ ...RISK, flags: 7 }), []);
  assert.throws(() => sdk.checkRisk({ ...sdk.RISK_OFF, dayLoss: 1n }), /need the price check on/);
  assert.throws(() => sdk.checkRisk({ ...RISK, maxDevBps: 10_001 }), /10,000/);
});

test("r29 reviewer cards #5: withdraw and sweep pay the vault; to anywhere else, or a mint not read, the step is ✗ (blocked) and unapprovable", () => {
  const mintOf = (a: PublicKey) => (a.equals(accts[0]!) ? usdc : a.equals(accts[1]!) ? jup : null);
  const w = sdk.proposeWithdraw(vault, program, id, [{ mint: usdc, account: accts[0]!, amount: 7n }], RENT.tokenAccount);
  assert.deepEqual(read(w, { mintOf }).map((x) => x?.blocked ?? null), [null, []]);
  assert.match(read(w, { mintOf })[1]!.words, /\(the vault's own token account\)$/);
  assert.match(read(w)[1]!.blocked!.join(), /could not read the mint of pocket account/);
  const bad = sdk.tpWithdrawIx(ref, { source: accts[0]!, dest: pk(0x66), amount: 7n });
  assert.match(sdk.readTradePocketStep(bad, program, vault, { mintOf })!.blocked!.join(), /not the vault's own token account/);
  const dw = sdk.describeExecSteps(sdk.decodeExecPayload5(sdk.encodeExecPayload5(vault, [bad]).payload), vault, { tradePocket: { program, mintOf } });
  assert.equal(dw.unread, 1); assert.match(dw.steps[0]!, /^step 1: ✗ .* ✗ the tokens go to/);
  assert.equal(sdk.describeExecSteps(sdk.decodeExecPayload5(w.payload), vault, { tradePocket: { program, mintOf } }).unread, 0);
  assert.deepEqual(read(sdk.proposeSweep(vault, program, id))[0]!.blocked, []);
  const sw = sdk.tpSweepIx(ref, pk(0x66));
  assert.match(sdk.readTradePocketStep(sw, program, vault)!.blocked!.join(), /the SOL goes to .*, not the vault/);
  assert.equal(sdk.describeExecSteps(sdk.decodeExecPayload5(sdk.encodeExecPayload5(vault, [sw]).payload), vault, { tradePocket: { program } }).unread, 1);
  // the refill guard still sees where a blocked step pays
  assert.deepEqual(sdk.tradePocketKnownStep(program, vault)(bad)!.tokenDests.map(String), [pk(0x66).toBase58()]);
  assert.deepEqual(sdk.tradePocketKnownStep(program, vault)(sw)!.solDests.map(String), [pk(0x66).toBase58()]);
});

// r29 reviewer cards #2 (program 8cb5d74): CLOSE moves every balance to owner-named accounts; the reader names each with its
// mint, and any that is not the vault's own token account (or whose mint is unknown) blocks the step (✗)
test("close (8cb5d74): the vault's own token account per mint, then CLOSE naming each move; a move or rent elsewhere is ✗", () => {
  const mintOf = (a: PublicKey) => (a.equals(accts[0]!) ? usdc : a.equals(accts[1]!) ? jup : null);
  const outs = [sdk.ataAddress(vault, usdc, sdk.TOKEN_PROGRAM), sdk.ataAddress(vault, jup, sdk.TOKEN_PROGRAM)];
  const c = sdk.proposeClose(vault, program, id, { accounts: accts }, [{ mint: usdc }, { mint: jup }], RENT.tokenAccount);
  assert.deepEqual(read(c, { mintOf }).map((x) => x?.op ?? null), [null, null, "CLOSE"]); // the two ATA steps are the payment reader's
  assert.equal(c.declare.get(sdk.NATIVE_MINT.toBase58()), 2n * RENT.tokenAccount);
  const close = c.ixs.at(-1)!;
  assert.deepEqual(close.keys.slice(6).map((k) => k.pubkey.toBase58()), [...accts, ...outs].map(String)); // 6 + 2n
  const r = sdk.readTradePocketStep(close, program, vault, { mintOf, current: () => cur() })!;
  assert.deepEqual(r.blocked, []);
  assert.match(r.words, new RegExp(`all of ${accts[0]!.toBase58()} \\(mint ${usdc.toBase58()}\\) to ${outs[0]!.toBase58()} \\(the vault's own token account\\); all of ${accts[1]!.toBase58()} \\(mint ${jup.toBase58()}\\) to ${outs[1]!.toBase58()}`));
  assert.equal(sdk.describeExecSteps(sdk.decodeExecPayload5(c.payload), vault, { tradePocket: { program, mintOf } }).unread, 0);
  // one out account elsewhere: blocked, and every screen counts it as a step it cannot approve
  const bad = sdk.tpCloseIx(ref, vault, accts, [outs[0]!, pk(0x66)]);
  const rb = sdk.readTradePocketStep(bad, program, vault, { mintOf })!;
  assert.match(rb.blocked!.join(), new RegExp(`the tokens of ${accts[1]!.toBase58()} \\(mint ${jup.toBase58()}\\) go to ${pk(0x66).toBase58()}, not the vault's own token account`));
  const dv = sdk.describeExecSteps(sdk.decodeExecPayload5(sdk.encodeExecPayload5(vault, [bad]).payload), vault, { tradePocket: { program, mintOf } });
  assert.equal(dv.unread, 1); assert.match(dv.steps[0]!, /^step 1: ✗ .* ✗ the tokens of/);
  assert.deepEqual(sdk.tradePocketKnownStep(program, vault)(bad)!.tokenDests.map(String), [outs[0]!, pk(0x66)].map(String)); // the refill guard checks each
  // the vault's own account of the OTHER mint (swapped outs): blocked too
  assert.equal(sdk.readTradePocketStep(sdk.tpCloseIx(ref, vault, accts, [outs[1]!, outs[0]!]), program, vault, { mintOf })!.blocked!.length, 2);
  // a mint that cannot be read: cannot check, blocked
  assert.match(sdk.readTradePocketStep(close, program, vault)!.blocked!.join(), /could not read the mint/);
  // rent elsewhere: blocked
  assert.match(sdk.readTradePocketStep(sdk.tpCloseIx(ref, pk(0x66), accts, outs), program, vault, { mintOf })!.blocked!.join(), /rent goes to/);
  // the old shape (no outs) and an odd count are not read; registered accounts other than the pocket's are not read
  const old = sdk.tpCloseIx(ref, vault, accts, outs); old.keys.splice(8);
  assert.equal(sdk.readTradePocketStep(old, program, vault, { mintOf, current: () => cur() }), null); // the pocket holds 2 accounts
  assert.equal(sdk.readTradePocketStep(old, program, vault, { mintOf })!.blocked!.length, 1); // unread pocket: read as 1 account + 1 out, still ✗
  const odd = sdk.tpCloseIx(ref, vault, accts, outs); odd.keys.pop();
  assert.equal(sdk.readTradePocketStep(odd, program, vault, { mintOf }), null);
  assert.equal(sdk.readTradePocketStep(sdk.tpCloseIx(ref, vault, [accts[1]!, accts[0]!], [outs[1]!, outs[0]!]), program, vault, { mintOf, current: () => cur() }), null);
  assert.throws(() => sdk.tpCloseIx(ref, vault, accts, [outs[0]!]), /one destination/);
  // the refill guard sees every out account as a token destination (its own rule checks each)
  assert.deepEqual(sdk.tradePocketKnownStep(program, vault)(close)!.tokenDests.map(String), outs.map(String));
  // wrapped SOL: its out account is the vault's wrapped-SOL account, unwrapped into the vault after
  const W = sdk.NATIVE_MINT, wc = sdk.proposeClose(vault, program, id, { accounts: [sdk.pocketAta(auth, W)] }, [{ mint: W }], RENT.tokenAccount);
  assert.equal(wc.ixs.at(-1)!.data[0], 9);
  assert.equal(sdk.describeExecSteps(sdk.decodeExecPayload5(wc.payload), vault, { tradePocket: { program, mintOf: () => W } }).unread, 0);
});

// r29 reviewer cards #3 (program 8cb5d74): RESCUE out of an account auth owns but does not trade, named; non-vault = ✗
test("rescue (8cb5d74): into the vault's own token account for its mint (SPL or Token-2022), source and mint named; elsewhere is ✗", () => {
  const stray = pk(0x67), mint = pk(0x68);
  for (const tokenProgram of [sdk.TOKEN_PROGRAM, sdk.TOKEN_2022_PROGRAM]) {
    const p = sdk.proposeRescue(vault, program, id, { source: stray, mint, tokenProgram, amount: 42n }, RENT.tokenAccount);
    const dest = sdk.ataAddress(vault, mint, tokenProgram);
    assert.equal(p.declare.get(sdk.NATIVE_MINT.toBase58()), RENT.tokenAccount);
    const r = read(p, { current: () => cur() });
    assert.deepEqual(r.map((x) => x?.op ?? null), [null, "RESCUE"]);
    assert.deepEqual(r[1]!.blocked, []);
    assert.match(r[1]!.words, new RegExp(`rescue 42 base units of mint ${mint.toBase58()} from token account ${stray.toBase58()} .* to ${dest.toBase58()} \\(the vault's own token account\\)`));
    assert.equal(sdk.describeExecSteps(sdk.decodeExecPayload5(p.payload), vault, { tradePocket: { program } }).unread, 0);
  }
  const bad = sdk.tpRescueIx(ref, { source: stray, mint, dest: pk(0x66), tokenProgram: sdk.TOKEN_PROGRAM, amount: 1n });
  assert.match(sdk.readTradePocketStep(bad, program, vault)!.blocked!.join(), new RegExp(`go to ${pk(0x66).toBase58()}, not the vault's own token account for mint ${mint.toBase58()}`));
  assert.deepEqual(sdk.tradePocketKnownStep(program, vault)(bad)!.tokenDests.map(String), [pk(0x66).toBase58()]);
  // the vault's own account under the other token program is not its own for this one: blocked
  const wrongProg = sdk.tpRescueIx(ref, { source: stray, mint, dest: sdk.ataAddress(vault, mint, sdk.TOKEN_2022_PROGRAM), tokenProgram: sdk.TOKEN_PROGRAM, amount: 1n });
  assert.equal(sdk.readTradePocketStep(wrongProg, program, vault)!.blocked!.length, 1);
  // another token program, extra accounts, or another auth than the pocket's: not read
  assert.throws(() => sdk.tpRescueIx(ref, { source: stray, mint, dest: vault, tokenProgram: pk(0x69), amount: 1n }), /SPL Token or Token-2022/);
  const extra = sdk.tpRescueIx(ref, { source: stray, mint, dest: sdk.ataAddress(vault, mint, sdk.TOKEN_PROGRAM), tokenProgram: sdk.TOKEN_PROGRAM, amount: 1n });
  extra.keys.push({ pubkey: pk(0x6a), isSigner: false, isWritable: true });
  assert.equal(sdk.readTradePocketStep(extra, program, vault), null);
  const otherAuth = sdk.tpRescueIx(ref, { source: stray, mint, dest: sdk.ataAddress(vault, mint, sdk.TOKEN_PROGRAM), tokenProgram: sdk.TOKEN_PROGRAM, amount: 1n });
  otherAuth.keys[5] = { pubkey: pk(0x6b), isSigner: false, isWritable: false };
  assert.equal(sdk.readTradePocketStep(otherAuth, program, vault, { current: () => cur() }), null);
  // wrapped SOL rescued comes back as SOL
  assert.equal(sdk.proposeRescue(vault, program, id, { source: stray, mint: sdk.NATIVE_MINT, tokenProgram: sdk.TOKEN_PROGRAM, amount: 5n }, RENT.tokenAccount).ixs.at(-1)!.data[0], 9);
});

// program 8cb5d74: SET_RISK is 23 bytes (flags), SET_FEED takes only the push-oracle account of its feed
test("8cb5d74 shapes: SET_RISK 23 bytes with each flag in words; the 22-byte form and unknown flags are not read; SET_FEED only the push-oracle account", () => {
  const ix = sdk.tpSetRiskIx(ref, { ...RISK, dayNotional: 0n, dayLoss: 0n, flags: 6 });
  assert.equal(ix.data.length, 24); assert.equal(ix.data[23], 6);
  assert.deepEqual(sdk.readTradePocketStep(ix, program, vault)!.warnings.slice(0, 2), ["no daily volume limit", "no daily loss limit"]);
  const old = sdk.tpSetRiskIx(ref, RISK); old.data = old.data.subarray(0, 23);
  assert.equal(sdk.readTradePocketStep(old, program, vault), null);
  const longer = sdk.tpSetRiskIx(ref, RISK); longer.data = Buffer.concat([longer.data, Buffer.from([0])]);
  assert.equal(sdk.readTradePocketStep(longer, program, vault), null); // 24 bytes: the program refuses (BadData)
  const bits = sdk.tpSetRiskIx(ref, RISK); bits.data = Buffer.from(bits.data); bits.data[23] = 8;
  assert.equal(sdk.readTradePocketStep(bits, program, vault), null);
  const unsaid = sdk.tpSetRiskIx(ref, RISK); unsaid.data = Buffer.from(unsaid.data); unsaid.data.writeBigUInt64LE(0n, 15); // loss 0, no flag 4
  assert.equal(sdk.readTradePocketStep(unsaid, program, vault), null);
  assert.equal(sdk.decodeTradePocket(stateBytes({ risk: { ...RISK, dayLoss: 0n, flags: 4 } })).risk.flags, 4);
  assert.equal(sdk.TP_POCKET_LEN, 1803);
  // SET_FEED: any other price account is refused by the builder and the feed table, and not read
  const fid = Buffer.alloc(32, 1), o = { index: 0, tokenAccount: accts[0]!, mint: usdc, kind: sdk.FEED_PYTH_V2, feedId: fid };
  assert.throws(() => sdk.tpSetFeedIx(ref, { ...o, account: pk(0x70) }), /not the Pyth push-oracle account/);
  const good = sdk.tpSetFeedIx(ref, { ...o, account: sdk.pythPushAccount(fid) });
  assert.ok(sdk.readTradePocketStep(good, program, vault));
  good.data = Buffer.from(good.data); pk(0x70).toBuffer().copy(good.data, 3);
  assert.equal(sdk.readTradePocketStep(good, program, vault), null);
  assert.throws(() => sdk.parseFeedTable([{ mint: usdc.toBase58(), symbol: "USDC/USD", account: pk(0x70).toBase58(), feedId: hex(1) }]), /not the Pyth push-oracle account/);
  assert.equal(sdk.PYTH_PUSH_ORACLE.toBase58(), "pythWSnswVUd12oZpeFP8e9CVaEqJg25g1Vtc2biRsT");
});

test("the reader is strict: the trading key's own steps, another signer, another owner, or a changed shape are not read", () => {
  const s = cur({ risk: UNPRICED });
  const venueIx = new TransactionInstruction({ programId: venue, keys: [{ pubkey: auth, isSigner: false, isWritable: true }], data: Buffer.from([9]) });
  assert.equal(sdk.readTradePocketStep(sdk.tpTradeIx(program, state, s, { trader, venueIx, iIn: 0, iOut: 1, maxIn: 5n, minOut: 1n }), program, vault), null);
  assert.equal(sdk.readTradePocketStep(sdk.tpRevokeSelfIx(program, state, trader), program, vault), null);
  assert.equal(sdk.readTradePocketStep(sdk.tpRevokeIx(ref), program, pk(0x58)), null); // another owner
  const two = sdk.tpRevokeIx(ref); two.keys.push({ pubkey: pk(0x57), isSigner: true, isWritable: false });
  assert.equal(sdk.readTradePocketStep(two, program, vault), null);
  // r29 reviewer cards #4: the vault may carry a signer flag anywhere it is named; any other signer, even where the shape fits, is not read
  const stateSigns = sdk.tpCloseIx(ref, vault, accts, accts); stateSigns.keys[0] = { ...stateSigns.keys[0]!, isSigner: true };
  assert.equal(sdk.readTradePocketStep(stateSigns, program, vault), null);
  const vaultSigns = sdk.tpSweepIx(ref, vault); vaultSigns.keys[3] = { ...vaultSigns.keys[3]!, isSigner: true };
  assert.ok(sdk.readTradePocketStep(vaultSigns, program, vault));
  const long = sdk.tpRevokeIx(ref); long.data = Buffer.concat([long.data, Buffer.from([0])]);
  assert.equal(sdk.readTradePocketStep(long, program, vault), null);
  assert.equal(sdk.readTradePocketStep(sdk.tpRevokeIx(ref), pk(0x5f), vault), null); // another program id: not this tool's
});

test("decodeTradePocket: fields, revoked flag, and the 24 h window counted as the program counts it", () => {
  const H = 500_000n, nowSecs = Number(H * 3600n + 10n);
  const s = cur({ risk: RISK, feeds: true, buckets: [[H, 10n, 1n], [H - 24n, 20n, 2n], [H - 25n, 40n, 4n]] });
  assert.equal(s.name, "desk"); assert.ok(s.owner.equals(vault)); assert.ok(s.trader!.equals(trader)); assert.equal(s.revoked, false);
  assert.ok(s.auth.equals(auth)); assert.deepEqual(s.venues.map(String), [venue.toBase58()]); assert.deepEqual(s.accounts.map(String), accts.map(String));
  assert.deepEqual(s.risk, RISK); assert.equal(s.feeds[1]!.kind, sdk.FEED_PYTH_V2); assert.ok(s.feeds[1]!.account.equals(TABLE[1]!.account));
  assert.deepEqual(sdk.usedInWindow(s, nowSecs), { given: 30n, shortfall: 3n }); // hour - 24 in, hour - 25 out
  assert.equal(cur({ trader: null }).revoked, true);
  assert.throws(() => sdk.decodeTradePocket(stateBytes().slice(1)), /not a trading pocket/);
  const bad = stateBytes(); bad[106] = 9;
  assert.throws(() => sdk.decodeTradePocket(bad), /too many/);
});

test("readPythAccount: owner, discriminator, Full, feed id and a positive price are checked", () => {
  const acc = (o: { owner?: PublicKey; level?: number; feed?: number; price?: bigint } = {}) => {
    const d = Buffer.alloc(133); Buffer.from(sdk.PYTH_V2_DISC).copy(d, 0); d[40] = o.level ?? 1; Buffer.alloc(32, o.feed ?? 1).copy(d, 41);
    d.writeBigInt64LE(o.price ?? 15_000_000n, 73); d.writeBigUInt64LE(1000n, 81); d.writeInt32LE(-6, 89); d.writeBigInt64LE(1_700_000_000n, 93);
    return { data: new Uint8Array(d), owner: o.owner ?? sdk.PYTH_RECEIVER };
  };
  const fid = TABLE[0]!.feedId;
  const p = sdk.readPythAccount(acc(), fid);
  assert.equal(p.price, 15_000_000n); assert.equal(p.expo, -6); assert.equal(p.publishTime, 1_700_000_000n);
  assert.throws(() => sdk.readPythAccount(null, fid), /does not exist/);
  assert.throws(() => sdk.readPythAccount(acc({ owner: pk(1) }), fid), /not the Pyth receiver/);
  assert.throws(() => sdk.readPythAccount(acc({ level: 0 }), fid), /not fully verified/);
  assert.throws(() => sdk.readPythAccount(acc({ feed: 2 }), fid), /another feed id/);
  assert.throws(() => sdk.readPythAccount(acc({ price: 0n }), fid), /not above 0/);
  // value_micro rounding: what the pocket gives rounds up, what it gets rounds down
  assert.equal(sdk.valueMicro(1n, 15n, -1, 0, true), 1_500_000n);
  assert.equal(sdk.valueMicro(1n, 15n, -8, 0, false), 0n);
  assert.equal(sdk.valueMicro(1n, 15n, -8, 0, true), 1n);
});

test("the trader's TRADE: refused when revoked, another key, an unlisted venue, a venue asking another signer, or a missing feed", () => {
  const venueIx = new TransactionInstruction({ programId: venue, keys: [{ pubkey: auth, isSigner: true, isWritable: false }, { pubkey: accts[0]!, isSigner: false, isWritable: true }], data: Buffer.from([1, 2]) });
  const s = cur({ risk: RISK, feeds: true }), o = { trader, venueIx, iIn: 0, iOut: 1, maxIn: 100n, minOut: 1n };
  const t = sdk.tpTradeIx(program, state, s, o);
  assert.ok(t.keys.every((k) => !k.isSigner || k.pubkey.equals(trader)), "auth is never a signer of the outer instruction");
  assert.deepEqual(t.keys.slice(6, 8).map((k) => k.pubkey.toBase58()), [TABLE[0]!.account.toBase58(), TABLE[1]!.account.toBase58()]); // the two price accounts
  assert.throws(() => sdk.tpTradeIx(program, state, cur({ trader: null }), o), /revoked/);
  assert.throws(() => sdk.tpTradeIx(program, state, cur({ risk: sdk.RISK_OFF, feeds: true }), o), /price check is off and the owner has not allowed trading without it.*Unpriced/); // 8cb5d74: 6024
  sdk.tpTradeIx(program, state, cur({ risk: UNPRICED }), o);
  assert.throws(() => sdk.tpTradeIx(program, state, s, { ...o, trader: pk(0x5a) }), /not the pocket's trading key/);
  assert.throws(() => sdk.tpTradeIx(program, state, s, { ...o, venueIx: new TransactionInstruction({ programId: venue2, keys: [], data: Buffer.alloc(0) }) }), /not on the pocket's list/);
  assert.throws(() => sdk.tpTradeIx(program, state, s, { ...o, venueIx: new TransactionInstruction({ programId: venue, keys: [{ pubkey: pk(0x5b), isSigner: true, isWritable: false }], data: Buffer.alloc(0) }) }), /asks .* to sign/);
  assert.throws(() => sdk.tpTradeIx(program, state, cur({ risk: RISK }), o), /no price feed/);
  assert.throws(() => sdk.tpTradeIx(program, state, s, { ...o, iOut: 0 }), /two different/);
  assert.throws(() => sdk.tpTradeIx(program, state, s, { ...o, minOut: 0n }), /at least 1/);
});

test("the refill guard's view (tradePocketKnownStep): owner steps known, with where they can move value; the trader's steps not", () => {
  const known = sdk.tradePocketKnownStep(program, vault);
  const p = sdk.proposeCreate(vault, { program, id, trader, venues: [venue], mints: [usdc], deposits: new Map([[usdc.toBase58(), 5n]]), rent: RENT });
  assert.deepEqual(p.ixs.map((x) => { const k = known(x); return k && { t: k.tokenDests.map(String), s: k.solDests.map(String) }; }),
    [null, { t: [], s: [] }, { t: [accts[0]!.toBase58()], s: [] }]);
  assert.deepEqual(known(sdk.tpSweepIx(ref, vault))!.solDests.map(String), [vault.toBase58()]);
  const outs = accts.map((_, i) => sdk.ataAddress(vault, [usdc, jup][i]!, sdk.TOKEN_PROGRAM));
  assert.deepEqual(known(sdk.tpCloseIx(ref, vault, accts, outs))!.tokenDests.map(String), outs.map(String));
  assert.equal(known(sdk.tpRevokeSelfIx(program, state, trader)), null);
});

// Wrapped SOL (program eb872ed): in by a System transfer + SyncNative, declared as SOL; out by WITHDRAW into the vault's
// own wrapped-SOL account, then CloseAccount into the vault. Every step read; an unwrap paying elsewhere is not read.
test("wrapped SOL: create/deposit wrap the vault's SOL (declared as SOL), withdraw unwraps into the vault; all steps read", async () => {
  const W = sdk.NATIVE_MINT, wAcc = sdk.pocketAta(auth, W), wsolVault = sdk.ataAddress(vault, W, sdk.TOKEN_PROGRAM);
  const c = sdk.proposeCreate(vault, { program, id, trader, venues: [venue], mints: [W, usdc], deposits: new Map([[W.toBase58(), 7_000n]]), rent: RENT });
  assert.equal(c.declare.get(W.toBase58()), RENT.state + 2n * RENT.tokenAccount + 7_000n);
  const tail = c.ixs.slice(-2);
  assert.ok(tail[0]!.programId.equals(sdk.SYSTEM_PROGRAM) && tail[0]!.keys[1]!.pubkey.equals(wAcc));
  assert.deepEqual([...tail[1]!.data], [17]);
  const d = sdk.describeExecSteps(sdk.decodeExecPayload5(c.payload), vault, { tradePocket: { program } });
  assert.equal(d.unread, 0, d.steps.join("\n"));
  assert.match(d.steps.join("\n"), /System Transfer 7000 lamports .*\n.*sync wrapped-SOL account/);
  const dep = sdk.proposeDeposit(vault, program, id, { accounts: [wAcc, accts[0]!] }, [{ mint: W, account: wAcc, amount: 9n }]);
  assert.equal(dep.declare.get(W.toBase58()), 9n);
  assert.equal(sdk.describeExecSteps(sdk.decodeExecPayload5(dep.payload), vault, { tradePocket: { program } }).unread, 0);
  const w = sdk.proposeWithdraw(vault, program, id, [{ mint: W, account: wAcc, amount: 9n }], RENT.tokenAccount);
  const last = w.ixs.at(-1)!;
  assert.ok(last.programId.equals(sdk.TOKEN_PROGRAM) && last.data[0] === 9 && last.keys[0]!.pubkey.equals(wsolVault) && last.keys[1]!.pubkey.equals(vault));
  const wr = sdk.describeExecSteps(sdk.decodeExecPayload5(w.payload), vault, { tradePocket: { program, mintOf: (a) => (a.equals(wAcc) ? W : null) } });
  assert.equal(wr.unread, 0, wr.steps.join("\n"));
  assert.match(wr.steps.at(-1)!, /unwrap: close the vault's wrapped-SOL account .*back to the vault/);
  // an unwrap closing into someone else, or of another account, is not read
  const bad = sdk.unwrapIx(vault); bad.keys[1] = { pubkey: pk(0x66), isSigner: false, isWritable: true };
  assert.equal(sdk.readTradePocketStep(bad, program, vault), null);
  const other = sdk.unwrapIx(vault); other.keys[0] = { pubkey: wAcc, isSigner: false, isWritable: true };
  assert.equal(sdk.readTradePocketStep(other, program, vault), null);
  // the refill guard: the unwrap pays the vault; SyncNative turns SOL into tokens of its account (r29 N-1: checked by the token rule)
  const known = sdk.tradePocketKnownStep(program, vault);
  assert.deepEqual(known(sdk.unwrapIx(vault))!.solDests.map(String), [vault.toBase58()]);
  assert.deepEqual(known(sdk.syncNativeIx(wAcc))!.tokenDests.map(String), [wAcc.toBase58()]);
  assert.equal(known(bad), null);
});

// ---- r28 fixes ----
test("r28 M-3: SET_FEED reads as its table symbol; a feed the table has for another mint, one not in the table, or no table, is flagged", () => {
  const ix = (mint: PublicKey, row: sdk.FeedRow) => sdk.tpSetFeedIx(ref, { index: 0, tokenAccount: accts[0]!, mint, kind: sdk.FEED_PYTH_V2, account: row.account, feedId: row.feedId });
  const read = (t: TransactionInstruction, feeds?: sdk.FeedRow[]) => sdk.readTradePocketStep(t, program, vault, { current: () => cur({ feeds: true }), ...(feeds ? { feeds } : {}) })!;
  const ok = read(ix(usdc, TABLE[0]!), TABLE);
  assert.match(ok.words, /by USDC\/USD Pyth account/); assert.deepEqual(ok.warnings, []);
  // the JUP feed set on the USDC account (a feed swap the program would accept): flagged
  const swapped = read(ix(usdc, TABLE[1]!), TABLE);
  assert.ok(swapped.warnings.some((w) => /your feed table has this feed \(JUP\/USD\) for mint .* not for/.test(w)), swapped.warnings.join("|"));
  const f9 = Buffer.alloc(32, 9);
  assert.ok(read(ix(usdc, { ...TABLE[0]!, account: sdk.pythPushAccount(f9), feedId: f9 }), TABLE).warnings.some((w) => /not in your feed table/.test(w)));
  assert.ok(read(ix(usdc, TABLE[0]!)).warnings.some((w) => /no feed table/.test(w)));
});
test("r28 L-2: the quote currency comes from the pocket's own feeds (and the proposal's SET_FEED steps), not the table's first row", async () => {
  const table = [TABLE[2]!, ...TABLE]; // EURC/EUR first: the old code took "EUR"
  assert.equal(sdk.tpQuote(table, [cur({ feeds: true })]), "USD");
  assert.equal(sdk.tpQuote(table, []), "quote");
  const p = sdk.proposeFeeds(vault, program, id, { accounts: accts }, [usdc, jup], TABLE);
  assert.equal(sdk.tpQuote(table, [], p.ixs, program), "USD");
  const reader = async (k: PublicKey) => (k.equals(state) ? { owner: program, data: stateBytes({ feeds: true }) } : null);
  const c = await sdk.tpReadContext(sdk.proposeRisk(vault, program, id, RISK).ixs, program, reader, table);
  assert.equal(c.quote, "USD");
  assert.match(sdk.readTradePocketStep(sdk.proposeRisk(vault, program, id, RISK).ixs[0]!, program, vault, c)!.words, /daily loss: 50 USD/);
});
test("r28 I-2: DEPOSIT, WITHDRAW and INIT name each token account's mint (from chain, or an associated-account step before it)", async () => {
  const tokAcc = (mint: PublicKey) => { const d = new Uint8Array(165); d.set(mint.toBytes(), 0); return { owner: sdk.TOKEN_PROGRAM, data: d }; };
  const vaultUsdc = sdk.ataAddress(vault, usdc, sdk.TOKEN_PROGRAM);
  const reader = async (k: PublicKey) => (k.equals(state) ? { owner: program, data: stateBytes() } : k.equals(accts[0]!) ? tokAcc(usdc) : k.equals(vaultUsdc) ? tokAcc(usdc) : null);
  const dep = sdk.proposeDeposit(vault, program, id, { accounts: accts }, [{ mint: usdc, account: accts[0]!, amount: 5n }]);
  const c = await sdk.tpReadContext(dep.ixs, program, reader, TABLE);
  const w = dep.ixs.map((i) => sdk.readTradePocketStep(i, program, vault, c)).find((r) => r?.op === "DEPOSIT")!;
  assert.deepEqual(w.warnings, ["moves tokens from the vault into the trading pocket (the trading key can then trade them)"], "V7 r1 C1-M2: DEPOSIT is ⚠");
  assert.match(w.words, new RegExp(`${vaultUsdc.toBase58()} \\(mint ${usdc.toBase58()}\\) into pocket account ${accts[0]!.toBase58()} \\(mint ${usdc.toBase58()}\\)`));
  const create = sdk.proposeCreate(vault, { program, id, trader, venues: [venue], mints: [usdc, jup], rent: RENT, feeds: [TABLE[0]!, TABLE[1]!], risk: RISK } as never);
  const cc = await sdk.tpReadContext(create.ixs, program, async () => null, TABLE);
  const init = create.ixs.map((i) => sdk.readTradePocketStep(i, program, vault, cc)).find((r) => r?.op === "INIT")!;
  assert.match(init.words, new RegExp(`${accts[1]!.toBase58()} \\(mint ${jup.toBase58()}\\)`));
});
test("r28 L-6: pocket names and venue names are printable ASCII; an id with other bytes reads as hex", () => {
  for (const n of ["de‮sk", "de​sk", "café"]) assert.throws(() => sdk.pocketId(n), /printable ASCII/);
  const id2 = new Uint8Array(32); id2.set(new TextEncoder().encode("a‮b"));
  assert.match(sdk.idName(id2), /^0x/);
  assert.throws(() => sdk.parseVenueNames({ [venue.toBase58()]: "Jup‮iter" }), /printable ASCII/);
  assert.equal(sdk.parseVenueNames({ [venue.toBase58()]: "Jupiter" }).get(venue.toBase58()), "Jupiter");
});
test("r28 L-3: the comparison source names the RPC host and slot only, never its path or query", () => {
  const w = sdk.tpSourceWords("https://mainnet.example.com/v1/KEY123?api-key=SECRET", 77);
  assert.match(w, /as read from mainnet\.example\.com at slot 77, not with anything the proposal fixes/);
  assert.doesNotMatch(w, /KEY123|SECRET/);
  assert.match(sdk.tpSourceWords(undefined, null), /from the configured RPC,/);
});
test("r28 L-1: a secret that does not parse is never echoed", () => {
  const secret = "[12,34,SECRET-PREFIX";
  assert.throws(() => sdk.parseSecretJson(secret, "the key"), (e: Error) => !e.message.includes("SECRET") && !e.message.includes("12,34") && /the key is not valid JSON/.test(e.message));
  assert.throws(() => sdk.keypairFromSecretJson("[1,2,3]", "the key"), (e: Error) => !e.message.includes("1,2,3") && /not a 64-byte secret key/.test(e.message));
  try { JSON.parse(secret); } catch (e) { assert.match((e as Error).message, /SECRET|\[12,34/, "node's own message would have leaked it"); }
});

// Devnet 2026-12-17 (approve-6.txt): closing a trading pocket with wSOL failed ExecuteExec5 with error 71
// (DeclarationExceeded). Mirrors execute5.rs step_check + check_declaration for vault PDA and vault wSOL ATA:
// closing the vault's wSOL ATA drops H_TOKEN(NATIVE_MINT, value = W) to closed, adding W to L(NATIVE_MINT)
// while G(NATIVE_MINT) stays 0; ATA creation drops H_VAULT lamports by rent, adding rent to L(NATIVE_MINT).
test("wSOL unwrap declaration: proposeClose, proposeWithdraw and proposeRescue satisfy execute5 step_check/check_declaration", () => {
  type StepState = { vaultLamports: bigint; wsolAta: { lamports: bigint; amount: bigint } | null };
  function measureNativeOutflow(states: StepState[]): { l: bigint; g: bigint; out: bigint } {
    let l = 0n, g = 0n;
    for (let k = 1; k < states.length; k++) {
      const p = states[k - 1]!, n = states[k]!;
      // H_VAULT (execute.rs:514, 636-640, 760; execute5.rs:152, 156): asset = NATIVE_MINT, own_lamports = true
      if (n.vaultLamports < p.vaultLamports) l += p.vaultLamports - n.vaultLamports;
      // Vault's wSOL ATA: H_TOKEN(NATIVE_MINT, own_lamports = true) when open, None when closed (execute.rs:516, 644-657, 754-769)
      if (p.wsolAta) {
        const after = n.wsolAta ? n.wsolAta.amount : 0n;
        if (after < p.wsolAta.amount) l += p.wsolAta.amount - after;
        // execute5.rs:156-162: when closed, now_held = None, was_own = true, a.lamports() = 0 -> g += 0
      }
    }
    return { l, g, out: l > g ? l : g };
  }

  const W = sdk.NATIVE_MINT, rent = 754_475n, wsolAmt = 1_774_926n, V0 = 10_000_000n;
  const wAcc = sdk.pocketAta(auth, W), wKey = W.toBase58();

  // 1) proposeClose: exact devnet approve-6.txt scenario (TEST ATA existed, wSOL ATA created, CLOSE moves 1,774,926 wSOL, unwrap)
  const close = sdk.proposeClose(vault, program, id, { accounts: [accts[0]!, wAcc] }, [{ mint: usdc, amount: 99_900_000n }, { mint: W, amount: wsolAmt }], rent);
  const closeMeasured = measureNativeOutflow([
    { vaultLamports: V0, wsolAta: null },                                         // start
    { vaultLamports: V0, wsolAta: null },                                         // step 1: TEST ATA already existed
    { vaultLamports: V0 - rent, wsolAta: { lamports: rent, amount: 0n } },        // step 2: wSOL ATA created
    { vaultLamports: V0 + rent * 2n, wsolAta: { lamports: rent + wsolAmt, amount: wsolAmt } }, // step 3: CLOSE
    { vaultLamports: V0 + rent * 3n + wsolAmt, wsolAta: null },                   // step 4: unwrap (CloseAccount)
  ]);
  assert.equal(closeMeasured.l, rent + wsolAmt);
  assert.equal(closeMeasured.g, 0n);
  const closeDecl = sdk.decodeExecPayload5(close.payload).declaration.get(wKey) ?? 0n;
  assert.ok(closeDecl >= closeMeasured.out, `proposeClose declared ${closeDecl} < measured ${closeMeasured.out} (error 71)`);
  // Also covers worst case where BOTH ATAs are created (2 * rent + wsolAmt), while keeping vault spend limit tight at 2 * rent
  assert.equal(closeDecl, 2n * rent + wsolAmt);
  assert.equal(close.limits.get(vault.toBase58()), 2n * rent);

  // 2) proposeWithdraw with wSOL
  const wd = sdk.proposeWithdraw(vault, program, id, [{ mint: W, account: wAcc, amount: wsolAmt }], rent);
  const wdMeasured = measureNativeOutflow([
    { vaultLamports: V0, wsolAta: null },
    { vaultLamports: V0 - rent, wsolAta: { lamports: rent, amount: 0n } },
    { vaultLamports: V0 - rent, wsolAta: { lamports: rent + wsolAmt, amount: wsolAmt } },
    { vaultLamports: V0 + wsolAmt, wsolAta: null },
  ]);
  const wdDecl = sdk.decodeExecPayload5(wd.payload).declaration.get(wKey) ?? 0n;
  assert.ok(wdDecl >= wdMeasured.out, `proposeWithdraw declared ${wdDecl} < measured ${wdMeasured.out} (error 71)`);
  assert.equal(wdDecl, rent + wsolAmt);
  assert.equal(wd.limits.get(vault.toBase58()), rent);

  // 3) proposeRescue with classic SPL wSOL
  const stray = pk(0x67);
  const rescue = sdk.proposeRescue(vault, program, id, { source: stray, mint: W, tokenProgram: sdk.TOKEN_PROGRAM, amount: wsolAmt }, rent);
  const rescueDecl = sdk.decodeExecPayload5(rescue.payload).declaration.get(wKey) ?? 0n;
  assert.ok(rescueDecl >= wdMeasured.out, `proposeRescue declared ${rescueDecl} < measured ${wdMeasured.out} (error 71)`);
  assert.equal(rescueDecl, rent + wsolAmt);
  assert.equal(rescue.limits.get(vault.toBase58()), rent);
});

test("wSOL unwrap caveat 2 (pre-existing vault wSOL ATA balance) and caveat 1 (wSOL arriving before execute -> error 71)", async () => {
  const W = sdk.NATIVE_MINT, rent = 754_475n, pocketWsol = 1_774_926n, vaultWsol = 500_000n;
  const wAcc = sdk.pocketAta(auth, W), vaultWsolAta = sdk.ataAddress(vault, W, sdk.TOKEN_PROGRAM);
  const wKey = W.toBase58(), vaultWsolKey = vaultWsolAta.toBase58();

  // readVaultWsolBalance: returns 0n when absent/wrong owner/wrong mint/wrong authority, exact amount when valid
  const mkTok = (mint: PublicKey, owner: PublicKey, amount: bigint, prog = sdk.TOKEN_PROGRAM, state = 1) => {
    const d = Buffer.alloc(165); mint.toBuffer().copy(d, 0); owner.toBuffer().copy(d, 32); d.writeBigUInt64LE(amount, 64); d[108] = state;
    return { owner: prog, data: new Uint8Array(d) };
  };
  assert.equal(await sdk.readVaultWsolBalance(async () => null, vault), 0n);
  assert.equal(await sdk.readVaultWsolBalance(async () => mkTok(usdc, vault, vaultWsol), vault), 0n);
  assert.equal(await sdk.readVaultWsolBalance(async () => mkTok(W, pk(0x99), vaultWsol), vault), 0n);
  assert.equal(await sdk.readVaultWsolBalance(async () => mkTok(W, vault, vaultWsol, sdk.TOKEN_2022_PROGRAM), vault), 0n);
  assert.equal(await sdk.readVaultWsolBalance(async () => mkTok(W, vault, vaultWsol, sdk.TOKEN_PROGRAM, 0), vault), 0n);
  assert.equal(await sdk.readVaultWsolBalance(async (k) => (k.equals(vaultWsolAta) ? mkTok(W, vault, vaultWsol) : null), vault), vaultWsol);

  // Model both execute5 step_check/check_declaration (error 71) AND execute.rs check_limits (error 66)
  function checkExecute5(payload: Uint8Array, extraPocketWsol: bigint, preVaultWsol: bigint, createdAtas: bigint): "ok" | "error 66" | "error 71" {
    const ev = sdk.decodeExecPayload5(payload);
    // check_limits (execute.rs:846-871): pre-existing vault wSOL ATA holding drops from preVaultWsol to 0 on unwrap
    const wsolLimit = ev.limits.get(vaultWsolKey) ?? 0n;
    if (preVaultWsol > wsolLimit) return "error 66";
    // check_declaration (execute5.rs:149-200): L(NATIVE_MINT) = createdAtas * rent + (preVaultWsol + pocketWsol + extraPocketWsol)
    const decl = ev.declaration.get(wKey) ?? 0n;
    const measuredOut = createdAtas * rent + preVaultWsol + pocketWsol + extraPocketWsol;
    if (measuredOut > decl) return "error 71";
    return "ok";
  }

  // Caveat 2: proposeClose, proposeWithdraw, proposeRescue all declare vaultWsol AND set its spend limit
  const close = sdk.proposeClose(vault, program, id, { accounts: [accts[0]!, wAcc] }, [{ mint: usdc, amount: 99_900_000n }, { mint: W, amount: pocketWsol }], rent, vaultWsol);
  assert.equal(close.declare.get(wKey), 2n * rent + pocketWsol + vaultWsol);
  assert.equal(close.limits.get(vaultWsolKey), vaultWsol);
  assert.equal(close.limits.get(vault.toBase58()), 2n * rent);
  assert.equal(checkExecute5(close.payload, 0n, vaultWsol, 1n), "ok");
  assert.equal(checkExecute5(close.payload, 0n, vaultWsol, 2n), "ok");

  const wd = sdk.proposeWithdraw(vault, program, id, [{ mint: W, account: wAcc, amount: pocketWsol }], rent, vaultWsol);
  assert.equal(wd.declare.get(wKey), rent + pocketWsol + vaultWsol);
  assert.equal(wd.limits.get(vaultWsolKey), vaultWsol);
  assert.equal(checkExecute5(wd.payload, 0n, vaultWsol, 0n), "ok");

  const stray = pk(0x67);
  const rescue = sdk.proposeRescue(vault, program, id, { source: stray, mint: W, tokenProgram: sdk.TOKEN_PROGRAM, amount: pocketWsol }, rent, vaultWsol);
  assert.equal(rescue.declare.get(wKey), rent + pocketWsol + vaultWsol);
  assert.equal(rescue.limits.get(vaultWsolKey), vaultWsol);
  assert.equal(checkExecute5(rescue.payload, 0n, vaultWsol, 0n), "ok");

  // Non-wSOL calls never emit unwrapIx and ignore vaultWsol (no wSOL limit or extra declaration)
  const usdcClose = sdk.proposeClose(vault, program, id, { accounts: [accts[0]!] }, [{ mint: usdc, amount: 5n }], rent, vaultWsol);
  assert.equal(usdcClose.declare.get(wKey), rent);
  assert.equal(usdcClose.limits.get(vaultWsolKey), undefined);
  assert.throws(() => sdk.proposeClose(vault, program, id, { accounts: [wAcc] }, [{ mint: W, amount: pocketWsol }], rent, -1n), /at least 0/);

  // Caveat 1: extra wSOL arrives in the pocket between propose and execute -> fail closed with error 71 (DeclarationExceeded)
  const closeNoPre = sdk.proposeClose(vault, program, id, { accounts: [accts[0]!, wAcc] }, [{ mint: usdc, amount: 99_900_000n }, { mint: W, amount: pocketWsol }], rent, 0n);
  assert.equal(checkExecute5(closeNoPre.payload, 1n, 0n, 2n), "error 71");
  assert.equal(checkExecute5(close.payload, 1n, vaultWsol, 2n), "error 71");
  // Error 71 text tells the user what to do: anyone can send wrapped SOL to the pocket or the vault, so revoking the trading key does not prevent this: cancel the proposal and re-propose
  assert.match(sdk.vaultErrorText(71), /anyone can send wrapped SOL to the pocket or the vault, so revoking the trading key does not prevent this: cancel the proposal and re-propose.*\(error 71\)/);
});
