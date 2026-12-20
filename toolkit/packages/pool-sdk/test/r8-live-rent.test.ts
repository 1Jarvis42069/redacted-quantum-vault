// Round-8 review (reviewer): live-rent floors for the op 61/62 estimates, and the actual relayed-transfer leftover.
import { test } from "node:test";
import assert from "node:assert/strict";
import { FLOAT_RENT_MIN, POOL_RENT_MIN } from "../src/admin.ts";
import { feeLines, maxRelayKLamports, relayRepayLamports } from "../src/fees.ts";

test("R8 review: Float/Pool rent floors equal live mainnet/devnet getMinimumBalanceForRentExemption(64/104)", () => {
  assert.equal(FLOAT_RENT_MIN, 494_400n); // RPC read 2026-12-15
  assert.equal(POOL_RENT_MIN, 597_400n);
});

test("R8 review: relayed fee-only transfer leftover is pub_amount - contrib - K, not the ceiling", () => {
  const rent = 414_575n, contrib = 100_000n, txCount = 10;
  const k = relayRepayLamports(rent, txCount, 96);
  const base = { kind: "transfer" as const, route: "relay" as never, networkFeeLamports: 0n, txCount, recordRentLamports: rent,
    feeOnlyRelayed: true, contributionLamports: contrib, capTx: 96 };
  // A pub_amount below the ceiling: the leftover is what the program keeps, amount - contrib - K.
  const amount = contrib + k + 7_000n;
  const lines = feeLines({ ...base, pubAmountLamports: amount });
  assert.equal(lines.breakdown.relayedTransferLeftoverLamports, "7000");
  // Without the session amount it falls back to the ceiling (an "up to" figure).
  const ceil = feeLines(base);
  assert.equal(ceil.breakdown.relayedTransferLeftoverLamports, (maxRelayKLamports(rent, 96) - k).toString());
  // An amount that only covers contrib + K leaves nothing.
  assert.equal(feeLines({ ...base, pubAmountLamports: contrib + k }).breakdown.relayedTransferLeftoverLamports, "0");
  // S2-R9-01: when pub_amount - contrib < K (e.g. gate row A=600,000, C=100,000, rent=414,575, txCount=70),
  // reimbursement is capped at A - C = 500,000, leftover is 0, and total debit equals A = 600,000.
  const clamped = feeLines({ ...base, txCount: 70, pubAmountLamports: 600_000n });
  assert.equal(clamped.cost.lamports, "500000");
  assert.equal(clamped.breakdown.networkFeeLamports, "85425");
  assert.equal(clamped.breakdown.relayedTransferLeftoverLamports, "0");
  assert.equal(clamped.breakdown.totalLamports, "600000");
  assert.equal(
    BigInt(clamped.breakdown.floatContributionLamports) + BigInt(clamped.cost.lamports) + BigInt(clamped.breakdown.relayedTransferLeftoverLamports!),
    600_000n,
  );
});

test("S4-R9-05: reviewSession passes pubAmountLamports to feeLines for relayed fee-only transfer", async () => {
  const { buildRelayPlan } = await import("../src/relay-plan.ts");
  const { reviewSession } = await import("../src/review.ts");
  const { floatPda } = await import("../src/layout.ts");
  const { PROGRAM, rig } = await import("./r1-chain.ts");
  const { cappedFiles } = await import("./capped-fixture.ts");
  const { files } = cappedFiles();
  const queries: Uint8Array[] = [];
  for (let t = 0; t < 5; t++) queries.push(files[`/q/cap/tree-${t}.bin`]!);
  for (let i = 0; i < 42; i++) queries.push(files[`/q/capped/query-${String(i).padStart(2, "0")}.bin`]!);
  const r = rig({
    plan: (p) => {
      const pub = files["/pub"]!.slice(), setupP = files["/setup"]!.slice();
      const fBytes = floatPda(PROGRAM).toBytes();
      const dv = new DataView(pub.buffer, pub.byteOffset, pub.byteLength);
      const sv = new DataView(setupP.buffer, setupP.byteOffset, setupP.byteLength);
      const put = (idx: number, v: number) => { dv.setBigUint64(idx * 8, BigInt(v), true); sv.setUint32(setupP.length - 196 + idx * 4, v, true); };
      for (let i = 0; i < 16; i++) put(18 + i, fBytes[2 * i]! | (fBytes[2 * i + 1]! << 8));
      // Clamped public amount 600,000 (< contrib 100,000 + K): leftover must be 0 and total 600,000, not ceiling!
      const clampAmt = 600_000n;
      for (let i = 0; i < 4; i++) put(44 + i, Number((clampAmt >> BigInt(16 * i)) & 0xffffn));
      return buildRelayPlan({
        programId: PROGRAM, payer: p, recipient: floatPda(PROGRAM), kind: "transfer",
        publicBin: pub, setupInput: setupP, queries,
      });
    },
  });
  const rev = await reviewSession({ connection: r.connection, session: r.session, level: "low", relay: true });
  assert.equal(rev.breakdown.relayedTransferLeftoverLamports, "0");
  assert.equal(rev.breakdown.totalLamports, "600000");
  assert.equal(rev.cost.lamports, "500000");
});

test("S4-R9-06: op61Estimate and op62Estimate return unavailable when live rent is absent instead of using a fallback number", async () => {
  const { op61Estimate, op62Estimate } = await import("../src/admin.ts");
  const LOCAL_FLOAT_RENT = 1_336_320n, LOCAL_POOL_RENT = 1_614_720n;
  const baseMove = {
    kind: 62, dest: null, eta: 0, amount: null,
    collected: 500_000n, reserved: 0n, outstanding: 0n,
    floatLamports: LOCAL_FLOAT_RENT, floatRent: null,
    poolTracked: 1_000_000n, poolLamports: LOCAL_POOL_RENT + 1_000_000n, poolRent: null,
  };
  // Without live rent: unavailable, never reports 1,859,240 lamports of false surplus
  const e62NoRent = op62Estimate(baseMove);
  assert.equal(e62NoRent.status, "unavailable");
  assert.equal(e62NoRent.surplus, null);
  assert.match(e62NoRent.text, /estimate unavailable/);
  const e61NoRent = op61Estimate(baseMove);
  assert.equal(e61NoRent.status, "unavailable");
  assert.equal(e61NoRent.available, null);
  assert.match(e61NoRent.text, /estimate unavailable.*live Float rent not read/);
  // With live local rent: exact 0 surplus
  const e62Local = op62Estimate({ ...baseMove, floatRent: LOCAL_FLOAT_RENT, poolRent: LOCAL_POOL_RENT });
  assert.equal(e62Local.status, "no_surplus");
  assert.equal(e62Local.surplus, 0n);
});
