// V7 r5 (reviewer S1 M-1, L-1): the pool's other governance ops (49-52, 60-63) read in words by the reader the CLI, MCP
// and the key store use (readPoolGovStep through describeExecSteps), checked against the Config; and a fee wallet with
// no account yet (read as null) is a valid read, not "could not be read".
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import * as sdk from "../src/index.ts";
import { floatMoveIx, floatWithdrawIx, suiteIx, valueCapIx, deadlineIx, setFeeDestinationIx } from "../../pool-sdk/src/index.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const vault = pk(0x11), POOL = pk(0x70), TO = Keypair.fromSeed(new Uint8Array(32).fill(0x45)).publicKey, NOW = 1_800_000_000;
const view = (ixs: TransactionInstruction[]) => ({ ixs, fills: [] }) as unknown as sdk.ExecView;
const config = (gov: PublicKey, set: (v: DataView, c: Uint8Array) => void = () => {}) => {
  const c = new Uint8Array(256), v = new DataView(c.buffer); c[0] = 2; c.set(gov.toBytes(), 8);
  v.setBigUint64(48, 100_000_000_000n, true); c[72] = 4; c[73] = 42; v.setUint16(168, 9000, true); set(v, c);
  return { owner: POOL, data: c };
};
const pool = (gov = vault, set?: (v: DataView, c: Uint8Array) => void) => ({ pool: { program: POOL, config: config(gov, set), now: NOW } });

test("M-1: op 50 with the pool program and Config reads in words with the new cap in SOL, 0 unread", () => {
  const raise = sdk.describeExecSteps(view([valueCapIx(POOL, vault, 0, 150_000_000_000n)]), vault, pool());
  assert.equal(raise.unread, 0, raise.steps[0]);
  assert.match(raise.steps[0]!, /^step 1: Pool value cap: 100 SOL to 150 SOL, after 48 h/);
  const lower = sdk.describeExecSteps(view([valueCapIx(POOL, vault, 0, 90_000_000_000n)]), vault, pool());
  assert.match(lower.steps[0]!, /100 SOL to 90 SOL, at once/);
  assert.equal(lower.unread, 0);
});

test("M-1: every new op reads; another vault's Config, a bad shape or a mismatched activate is ✗", () => {
  for (const ix of [suiteIx(POOL, vault, 0, 3), deadlineIx(POOL, vault, 0, 4500), floatWithdrawIx(POOL, vault, 0, 5n, TO), floatMoveIx(POOL, vault, 61, 0, TO), floatMoveIx(POOL, vault, 62, 2, TO)]) {
    const r = sdk.describeExecSteps(view([ix]), vault, pool());
    assert.equal(r.unread, 0, r.steps[0]); assert.doesNotMatch(r.steps[0]!, /✗|cannot read/);
  }
  const move = sdk.describeExecSteps(view([floatWithdrawIx(POOL, vault, 0, 250_000_000n, TO)]), vault, pool());
  assert.match(move.steps[0]!, new RegExp(`Take 0.25 SOL out of the Float to ${TO.toBase58()}, after 48 h.*⚠ schedules a transfer of pool funds to ${TO.toBase58()} \\(no funds move until activated after 48 h\\)`));
  const other = sdk.describeExecSteps(view([valueCapIx(POOL, vault, 0, 1n)]), vault, pool(pk(0x71)));
  assert.equal(other.unread, 1); assert.match(other.steps[0]!, /✗ .*takes a change only from/);
  const noProgram = sdk.describeExecSteps(view([valueCapIx(POOL, vault, 0, 1n)]), vault);
  assert.equal(noProgram.unread, 1); assert.match(noProgram.steps[0]!, /✗ a pool governance step \(op 50\).*no pool program is set/);
  const bad = valueCapIx(POOL, vault, 0, 1n); bad.keys[0]!.isWritable = false;
  assert.match(sdk.describeExecSteps(view([bad]), vault, pool()).steps[0]!, /✗ .*not in its one shape/);
  const mismatch = sdk.describeExecSteps(view([valueCapIx(POOL, vault, 1, 7n)]), vault, pool());
  assert.equal(mismatch.unread, 1); assert.match(mismatch.steps[0]!, /Custom 153/);
  // An activate before the 48 h end is not refused (it executes later), but says when.
  const early = sdk.describeExecSteps(view([valueCapIx(POOL, vault, 1, 150_000_000_000n)]), vault, pool(vault, (v) => { v.setBigUint64(56, 150_000_000_000n, true); v.setBigInt64(64, BigInt(NOW + 7200), true); }));
  assert.equal(early.unread, 0); assert.match(early.steps[0]!, /⚠ its 48 h end in about 2 h/);
});

test("L-1: a fee wallet with no account yet (null) is fine; only a failed read is ✗", () => {
  const ix = setFeeDestinationIx(POOL, vault, TO);
  const fresh = sdk.describeExecSteps(view([ix]), vault, { pool: { program: POOL, config: config(vault), wallets: new Map([[TO.toBase58(), null]]) } });
  assert.equal(fresh.unread, 0, fresh.steps[0]); assert.doesNotMatch(fresh.steps[0]!, /could not be read/);
  const failed = sdk.describeExecSteps(view([ix]), vault, { pool: { program: POOL, config: config(vault), wallets: new Map([[TO.toBase58(), "unread" as const]]) } });
  assert.equal(failed.unread, 1);
  const missing = sdk.describeExecSteps(view([ix]), vault, { pool: { program: POOL, config: config(vault), wallets: new Map() } });
  assert.equal(missing.unread, 1);
  const ok = sdk.describeExecSteps(view([ix]), vault, { pool: { program: POOL, config: config(vault), wallets: new Map([[TO.toBase58(), { owner: SystemProgram.programId, data: new Uint8Array(0) }]]) } });
  assert.equal(ok.unread, 0);
});

test("reviewer S1-03: op 51 activation reads and validates Float pending amount; mismatch or missing Float is ✗", async () => {
  const ix = floatWithdrawIx(POOL, vault, 1, 500_000_000n, TO);
  const cfg = config(vault, (v, c) => { c[1] = 51; c.set(TO.toBytes(), 128); v.setBigInt64(160, BigInt(NOW - 10), true); });
  const fl = (amt: bigint, owner = POOL) => {
    const d = new Uint8Array(64);
    new DataView(d.buffer).setBigUint64(25, amt, true);
    return { owner, data: d };
  };
  // Positive: matching Float amount is readable (unread = 0)
  const good = sdk.describeExecSteps(view([ix]), vault, { pool: { program: POOL, config: cfg, float: fl(500_000_000n), now: NOW } });
  assert.equal(good.unread, 0, good.steps[0]);
  assert.match(good.steps[0]!, /Pool Float withdrawal: activate: Take 0\.5 SOL out of the Float/);
  // Refusal: changed pending amount only -> Custom 153
  const badAmt = sdk.describeExecSteps(view([ix]), vault, { pool: { program: POOL, config: cfg, float: fl(250_000_000n), now: NOW } });
  assert.equal(badAmt.unread, 1, badAmt.steps[0]);
  assert.match(badAmt.steps[0]!, /pending withdrawal is 0\.25 SOL, not 0\.5 SOL.*Custom 153/);
  // Refusal: missing or foreign-owned Float -> blocked
  const noFloat = sdk.describeExecSteps(view([ix]), vault, { pool: { program: POOL, config: cfg, now: NOW } });
  assert.equal(noFloat.unread, 1, noFloat.steps[0]);
  assert.match(noFloat.steps[0]!, /Float.*could not be read/);
  const foreignFloat = sdk.describeExecSteps(view([ix]), vault, { pool: { program: POOL, config: cfg, float: fl(500_000_000n, pk(0x99)), now: NOW } });
  assert.equal(foreignFloat.unread, 1, foreignFloat.steps[0]);
  assert.match(foreignFloat.steps[0]!, /Float.*could not be read/);
  // poolGovReadContext fetches Float for op 51
  const ctx = await sdk.poolGovReadContext([ix], POOL, async (k) => k.equals(sdk.poolConfigPda(POOL)) ? cfg : k.equals(sdk.poolFloatPda(POOL)) ? fl(500_000_000n) : null);
  assert.ok(ctx.float && ctx.float !== "unread");
});

test("reviewer S1-06: schedule vs activate wording for op 62 and immediate suite change clearing a pending schedule", () => {
  // Op 62 schedule says schedules a transfer (no funds move until activated); activate says pool funds leave
  const sched62 = sdk.describeExecSteps(view([floatMoveIx(POOL, vault, 62, 0, TO)]), vault, pool());
  assert.match(sched62.steps[0]!, /schedules a transfer of pool funds.*no funds move until activated/);
  assert.doesNotMatch(sched62.steps[0]!, /⚠ pool funds leave the pool/);
  const cfg62 = config(vault, (v, c) => { c[1] = 62; c.set(TO.toBytes(), 128); v.setBigInt64(160, BigInt(NOW - 10), true); });
  const act62 = sdk.describeExecSteps(view([floatMoveIx(POOL, vault, 62, 1, TO)]), vault, { pool: { program: POOL, config: cfg62, now: NOW } });
  assert.match(act62.steps[0]!, /⚠ pool funds leave the pool/);
  // Immediate suite change (suite 4 while suite 3 is pending) notes that it drops the pending suite change
  const cfgSuite = config(vault, (v, c) => { c[72] = 4; c[73] = 42; c[92] = 3; c[93] = 28; v.setBigInt64(96, BigInt(NOW + 3600), true); });
  const clearSuite = sdk.describeExecSteps(view([suiteIx(POOL, vault, 0, 4)]), vault, { pool: { program: POOL, config: cfgSuite, now: NOW } });
  assert.match(clearSuite.steps[0]!, /at once; it also drops the pending suite change/);
});

test("R7-S1-02: stored payload flags when vault is writable elsewhere (51/61/62 to vault, 57/50 beside transfer) read cleanly; other bad flags still refused", async () => {
  const { pauseIx } = await import("../../pool-sdk/src/pause.ts");
  const roundTrip = (ixs: TransactionInstruction[]) => sdk.decodeExecPayload5(sdk.encodeExecPayload5(vault, ixs).payload).ixs;
  const xfer = SystemProgram.transfer({ fromPubkey: vault, toPubkey: TO, lamports: 1_000_000 });
  const cases: [string, TransactionInstruction[], RegExp][] = [
    ["op 51 to vault", [floatWithdrawIx(POOL, vault, 0, 100_000_000n, vault)], /Pool Float withdrawal: Take 0\.1 SOL/],
    ["op 61 to vault", [floatMoveIx(POOL, vault, 61, 0, vault)], /Pool collected fees withdrawal:/],
    ["op 62 to vault", [floatMoveIx(POOL, vault, 62, 0, vault)], /Pool Float migration:/],
    ["op 57 beside transfer", [pauseIx(POOL, vault), xfer], /Pause pool deposits:/],
    ["op 50 beside transfer", [valueCapIx(POOL, vault, 0, 150_000_000_000n), xfer], /Pool value cap: 100 SOL to 150 SOL/],
  ];
  for (const [label, ixs, re] of cases) {
    const decoded = roundTrip(ixs);
    const r = sdk.describeExecSteps(view(decoded), vault, pool());
    assert.equal(r.unread, 0, `${label}: ${r.steps.join(" | ")}`);
    assert.match(r.steps[0]!, re, `${label}: ${r.steps[0]}`);
    assert.doesNotMatch(r.steps[0]!, /✗|not in its one shape/, `${label}: ${r.steps[0]}`);
  }
  // Keep refusing anything else: foreign signer on dest, non-signer vault, read-only Config
  const foreignSignerDest = floatMoveIx(POOL, vault, 61, 0, TO);
  foreignSignerDest.keys[3]!.isSigner = true;
  assert.match(sdk.describeExecSteps(view([foreignSignerDest]), vault, pool()).steps[0]!, /✗ .*not in its one shape/);
  const noVaultSigner = pauseIx(POOL, vault);
  noVaultSigner.keys[1]!.isSigner = false;
  assert.match(sdk.describeExecSteps(view([noVaultSigner]), vault, pool()).steps[0]!, /✗ .*not in its one shape/);
  const roConfig = valueCapIx(POOL, vault, 0, 150_000_000_000n);
  roConfig.keys[0]!.isWritable = false;
  assert.match(sdk.describeExecSteps(view([roConfig]), vault, pool()).steps[0]!, /✗ .*not in its one shape/);
});

test("R7-S1-05: op 61 activate with Float[17] == 0 predicts nothing to collect yet; 173 and 152 sentences cover empty-move cases", async () => {
  const { errorFromCustom } = await import("../../pool-sdk/src/errors.ts");
  const ix61 = floatMoveIx(POOL, vault, 61, 1, TO);
  const cfg61 = config(vault, (v, c) => { c[1] = 61; c.set(TO.toBytes(), 128); v.setBigInt64(160, BigInt(NOW - 10), true); });
  const fl = (collected: bigint) => {
    const d = new Uint8Array(64);
    new DataView(d.buffer).setBigUint64(17, collected, true);
    return { owner: POOL, data: d };
  };
  const empty = sdk.describeExecSteps(view([ix61]), vault, { pool: { program: POOL, config: cfg61, float: fl(0n), now: NOW } });
  assert.equal(empty.unread, 1, empty.steps[0]);
  assert.match(empty.steps[0]!, /nothing to collect yet.*Custom 173/);
  const ready = sdk.describeExecSteps(view([ix61]), vault, { pool: { program: POOL, config: cfg61, float: fl(100_000n), now: NOW } });
  assert.equal(ready.unread, 0, ready.steps[0]);
  assert.match(errorFromCustom(173).message, /none have been collected yet/i);
  assert.match(errorFromCustom(152).message, /nothing spare to move/i);
});

test("R7-S1-08: op 51 schedule of 0 lamports is flagged ✗ in the reader", () => {
  const ix0 = floatWithdrawIx(POOL, vault, 0, 1n, TO);
  ix0.data.writeBigUInt64LE(0n, 2);
  const r = sdk.describeExecSteps(view([ix0]), vault, pool());
  assert.equal(r.unread, 1, r.steps[0]);
  assert.match(r.steps[0]!, /more than 0 lamports.*Custom 152/);
});

test("R8-S1-03: op 61 preview distinguishes zero, reserved-zero, partial, full, and unavailable Float estimates", async () => {
  const { FLOAT_RENT_MIN, pendingLines, readGovSchedules } = await import("../../pool-sdk/src/admin.ts");
  const ix61 = floatMoveIx(POOL, vault, 61, 1, TO);
  const cfg61 = config(vault, (v, c) => { c[1] = 61; c.set(TO.toBytes(), 128); v.setBigInt64(160, BigInt(NOW - 10), true); });
  const mkFl = (collected: bigint, reserved: bigint, lamports?: bigint) => {
    const d = new Uint8Array(64), dv = new DataView(d.buffer);
    dv.setBigUint64(1, reserved, true);
    dv.setBigUint64(17, collected, true);
    return { owner: POOL, data: d, ...(lamports !== undefined ? { lamports } : {}) };
  };
  // Unavailable (Float not read): explicitly says unavailable and execution-dependent, not blocked as zero
  const unread = sdk.describeExecSteps(view([ix61]), vault, { pool: { program: POOL, config: cfg61, now: NOW } });
  assert.equal(unread.unread, 0, unread.steps[0]);
  assert.match(unread.steps[0]!, /current estimate unavailable.*Float not read.*depends on state at execution/);
  assert.match(pendingLines(readGovSchedules(cfg61.data, null), NOW)[0]!, /current estimate unavailable/);

  // Zero collected: blocked (Custom 173)
  const zero = sdk.describeExecSteps(view([ix61]), vault, { pool: { program: POOL, config: cfg61, float: mkFl(0n, 0n, FLOAT_RENT_MIN + 1_000_000n), now: NOW } });
  assert.equal(zero.unread, 1, zero.steps[0]);
  assert.match(zero.steps[0]!, /nothing to collect yet.*Custom 173/);

  // Reserved-zero (collected > 0, but balance above rent is fully reserved): blocked (Custom 173)
  const resZero = sdk.describeExecSteps(view([ix61]), vault, { pool: { program: POOL, config: cfg61, float: mkFl(500_000n, 500_000n, FLOAT_RENT_MIN + 500_000n), floatRent: FLOAT_RENT_MIN, now: NOW } });
  assert.equal(resZero.unread, 1, resZero.steps[0]);
  assert.match(resZero.steps[0]!, /0 SOL currently available of 0\.0005 SOL recorded.*open sessions.*Custom 173/);

  // Partial (collected = 0.5 SOL, unreserved above rent = 0.2 SOL): readable with partial estimate and execution-dependent label
  const partialFl = mkFl(500_000_000n, 300_000_000n, FLOAT_RENT_MIN + 500_000_000n);
  const partial = sdk.describeExecSteps(view([ix61]), vault, { pool: { program: POOL, config: cfg61, float: partialFl, floatRent: FLOAT_RENT_MIN, now: NOW } });
  assert.equal(partial.unread, 0, partial.steps[0]);
  assert.match(partial.steps[0]!, /about 0\.2 SOL of 0\.5 SOL recorded currently available.*depends on state at execution/);
  assert.match(pendingLines(readGovSchedules(cfg61.data, partialFl.data, { floatLamports: partialFl.lamports, floatRent: FLOAT_RENT_MIN }), NOW)[0]!, /about 0\.2 SOL of 0\.5 SOL recorded currently available/);
});

test("R8-S1-06 / S4-R8-03: per-op 173/152 wording and op 62 preview for active sessions, no surplus, and ready surplus", async () => {
  const { errorFromCustom } = await import("../../pool-sdk/src/errors.ts");
  const { FLOAT_RENT_MIN, POOL_RENT_MIN, POOL_TRACKED_OFF } = await import("../../pool-sdk/src/admin.ts");
  const { programError } = await import("../src/cli.ts");
  // Per-op error wording
  assert.match(errorFromCustom(173, 61).message, /No fees are available to collect/i);
  assert.match(errorFromCustom(173, 62).message, /Cannot migrate the Float while spend sessions are still active/i);
  assert.doesNotMatch(errorFromCustom(173, 62).message, /fees/i);
  assert.match(errorFromCustom(152, 62).message, /Nothing spare to move/i);
  assert.match(errorFromCustom(152, 67).message, /Governance handover data is wrong or names the current governance vault itself/i);
  assert.match(errorFromCustom(152, 51).message, /Float withdrawal data is wrong or the amount is 0 lamports/i);
  assert.match(errorFromCustom(173).message, /Open spend sessions.*no fees are available to collect/i);
  const log173 = { logs: [`Program 2v5Bpm3wuVuFfUSvxPykxEY2mWLbVmMwryaVy6JkRLYg failed: custom program error: 0xad`] };
  assert.match(programError(log173, 62), /Cannot migrate the Float while spend sessions are still active.*\(pool error 173\)/);
  assert.match(programError(log173, 61), /No fees are available to collect.*\(pool error 173\)/);

  const ix62 = floatMoveIx(POOL, vault, 62, 1, TO);
  const cfg62 = config(vault, (v, c) => { c[1] = 62; c.set(TO.toBytes(), 128); v.setBigInt64(160, BigInt(NOW - 10), true); });
  const mkFl = (reserved: bigint, outstanding: bigint, lamports: bigint) => {
    const d = new Uint8Array(64), dv = new DataView(d.buffer);
    dv.setBigUint64(1, reserved, true); dv.setBigUint64(9, outstanding, true);
    return { owner: POOL, data: d, lamports };
  };
  const mkPool = (tracked: bigint, lamports: bigint) => {
    const d = new Uint8Array(104), dv = new DataView(d.buffer);
    d[0] = 2; dv.setBigUint64(POOL_TRACKED_OFF, tracked, true);
    return { owner: POOL, data: d, lamports };
  };
  // Active sessions -> blocked (Custom 173) with structured problemCode metadata
  const active = sdk.describeExecSteps(view([ix62]), vault, { pool: { program: POOL, config: cfg62, float: mkFl(0n, 100n, FLOAT_RENT_MIN + 500_000n), pool: mkPool(0n, POOL_RENT_MIN), now: NOW } });
  assert.equal(active.unread, 1, active.steps[0]);
  assert.match(active.steps[0]!, /open spend sessions are still active.*Custom 173/);
  const activeStep = sdk.readPoolGovStep(ix62, vault, { program: POOL, config: cfg62, float: mkFl(0n, 100n, FLOAT_RENT_MIN + 500_000n), pool: mkPool(0n, POOL_RENT_MIN), floatRent: FLOAT_RENT_MIN, poolRent: POOL_RENT_MIN, now: NOW })!;
  assert.equal(activeStep.problemCode, 173);
  // No surplus -> blocked (Custom 152) with structured problemCode metadata
  const empty = sdk.describeExecSteps(view([ix62]), vault, { pool: { program: POOL, config: cfg62, float: mkFl(0n, 0n, FLOAT_RENT_MIN), pool: mkPool(1_000_000n, POOL_RENT_MIN + 1_000_000n), floatRent: FLOAT_RENT_MIN, poolRent: POOL_RENT_MIN, now: NOW } });
  assert.equal(empty.unread, 1, empty.steps[0]);
  assert.match(empty.steps[0]!, /nothing spare to move.*Custom 152/);
  const emptyStep = sdk.readPoolGovStep(ix62, vault, { program: POOL, config: cfg62, float: mkFl(0n, 0n, FLOAT_RENT_MIN), pool: mkPool(1_000_000n, POOL_RENT_MIN + 1_000_000n), floatRent: FLOAT_RENT_MIN, poolRent: POOL_RENT_MIN, now: NOW })!;
  assert.equal(emptyStep.problemCode, 152);
  // Positive surplus -> readable with estimate
  const ready = sdk.describeExecSteps(view([ix62]), vault, { pool: { program: POOL, config: cfg62, float: mkFl(0n, 0n, FLOAT_RENT_MIN + 200_000_000n), pool: mkPool(0n, POOL_RENT_MIN + 50_000_000n), floatRent: FLOAT_RENT_MIN, poolRent: POOL_RENT_MIN, now: NOW } });
  assert.equal(ready.unread, 0, ready.steps[0]);
  assert.match(ready.steps[0]!, /about 0\.25 SOL eligible surplus currently available/);
});

test("R9-S1-02: live floatRent/poolRent threaded through poolGovReadContext and readPoolGovStep", async () => {
  const { FLOAT_RENT_MIN, POOL_RENT_MIN } = await import("../../pool-sdk/src/admin.ts");
  const LOCAL_FLOAT_RENT = BigInt(128 + 64) * 6_960n; // 1,336,320
  const LOCAL_POOL_RENT = BigInt(128 + 104) * 6_960n; // 1,614,720
  const ix61 = floatMoveIx(POOL, vault, 61, 1, TO);
  const cfg61 = config(vault, (v, c) => { c[1] = 61; c.set(TO.toBytes(), 128); v.setBigInt64(160, BigInt(NOW - 10), true); });
  const flData = new Uint8Array(64);
  new DataView(flData.buffer).setBigUint64(17, 500_000n, true);
  // Balance covers 2,575 rent + 500,000 fees, but is below 6,960 local rent.
  const fl = { owner: POOL, data: flData, lamports: FLOAT_RENT_MIN + 500_000n };

  const live = sdk.readPoolGovStep(ix61, vault, { program: POOL, config: cfg61, float: fl, floatRent: FLOAT_RENT_MIN, now: NOW })!;
  assert.equal(live.blocked.length, 0, live.blocked.join("; "));
  const local = sdk.readPoolGovStep(ix61, vault, { program: POOL, config: cfg61, float: fl, floatRent: LOCAL_FLOAT_RENT, now: NOW })!;
  assert.equal(local.blocked.length, 1);
  assert.match(local.blocked[0]!, /0 SOL currently available.*Custom 173/);

  const ix62 = floatMoveIx(POOL, vault, 62, 1, TO);
  const ctx = await sdk.poolGovReadContext(
    [ix62],
    POOL,
    async (k) => k.equals(sdk.poolConfigPda(POOL)) ? cfg61 : k.equals(sdk.poolFloatPda(POOL)) ? fl : k.equals(sdk.poolAccountPda(POOL)) ? { owner: POOL, data: new Uint8Array(104), lamports: POOL_RENT_MIN } : null,
    async (bytes) => bytes === 64 ? LOCAL_FLOAT_RENT : LOCAL_POOL_RENT,
  );
  assert.equal(ctx.floatRent, LOCAL_FLOAT_RENT);
  assert.equal(ctx.poolRent, LOCAL_POOL_RENT);
});

test("RENT-7: poolGovReadContext reads floatRent when op 51 precedes op 61 or op 62", async () => {
  const { FLOAT_RENT_MIN, POOL_RENT_MIN } = await import("../../pool-sdk/src/admin.ts");
  const ix51 = floatWithdrawIx(POOL, vault, 1, 1_000_000n, TO);
  const ix61 = floatMoveIx(POOL, vault, 61, 1, TO);
  const ix62 = floatMoveIx(POOL, vault, 62, 1, TO);
  const cfg = config(vault, (v, c) => { c[1] = 61; c.set(TO.toBytes(), 128); v.setBigInt64(160, BigInt(NOW - 10), true); });
  const fl = { owner: POOL, data: new Uint8Array(64), lamports: FLOAT_RENT_MIN + 500_000n };
  const pl = { owner: POOL, data: new Uint8Array(104), lamports: POOL_RENT_MIN + 500_000n };
  const read = async (k: sdk.PublicKey) =>
    k.equals(sdk.poolConfigPda(POOL)) ? cfg : k.equals(sdk.poolFloatPda(POOL)) ? fl : k.equals(sdk.poolAccountPda(POOL)) ? pl : null;
  const rent = async (bytes: number) => (bytes === 64 ? FLOAT_RENT_MIN : POOL_RENT_MIN);

  const ctx51_61 = await sdk.poolGovReadContext([ix51, ix61], POOL, read, rent);
  assert.equal(ctx51_61.floatRent, FLOAT_RENT_MIN, "op 51 before op 61 must still read floatRent");

  const ctx51_62 = await sdk.poolGovReadContext([ix51, ix62], POOL, read, rent);
  assert.equal(ctx51_62.floatRent, FLOAT_RENT_MIN, "op 51 before op 62 must still read floatRent");
  assert.equal(ctx51_62.poolRent, POOL_RENT_MIN, "op 51 before op 62 must also read poolRent");
});
