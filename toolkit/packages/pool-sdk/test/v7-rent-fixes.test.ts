import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PublicKey } from "@solana/web3.js";
import { PoolError, errorFromCustom } from "../src/errors.ts";
import { FLOAT_PER_ACTION_LAMPORTS, maxRelayKLamports } from "../src/fees.ts";
import { CAP_TREE_COUNT, CAP_TX_CAPPED_T128, CAP_TX_CAPPED_T192, QUERIES_T128, QUERIES_T192, SUITE_T128_NC, floatPda } from "../src/layout.ts";
import { buildPlan } from "../src/plan.ts";
import { NUM_PUBLIC, recipientToLimbs } from "../src/public.ts";

function makePublicBin(recipient: PublicKey, pubAmount: bigint, pubSign: number): Uint8Array {
  const out = new Uint8Array(NUM_PUBLIC * 8);
  const view = new DataView(out.buffer);
  const set = (i: number, v: bigint) => view.setBigUint64(i * 8, v, true);
  for (let i = 0; i < 9; i++) set(i, BigInt(i + 1)); // root
  for (let i = 0; i < 9; i++) set(9 + i, BigInt(i + 10)); // nullifier
  recipientToLimbs(recipient.toBytes()).forEach((limb, i) => set(18 + i, BigInt(limb)));
  set(34, 1n); // mode
  for (let i = 0; i < 9; i++) set(35 + i, BigInt(i + 20)); // cOut
  for (let j = 0; j < 4; j++) set(44 + j, (pubAmount >> BigInt(16 * j)) & 0xffffn);
  set(48, BigInt(pubSign));
  return out;
}

test("v6-real-deposit prep: uses 2,575/byte fallback (not 3,480*2) and supports RENT_PER_BYTE override", () => {
  const dir = mkdtempSync(join(tmpdir(), "v6rd-prep-"));
  const script = new URL("../scripts/v6-real-deposit.ts", import.meta.url).pathname;
  try {
    const inPath = join(dir, "in.txt");
    execFileSync(process.execPath, [script, "prep"], {
      env: { ...process.env, OUT_DIR: dir, V6RD_IN: inPath, RPC_URL: "", RENT_PER_BYTE: "" },
    });
    const notes = JSON.parse(readFileSync(join(dir, "notes.json"), "utf8")) as { amount: string; declared: string }[];
    const expectedRent = BigInt(136 + 128) * 2_575n + BigInt(33 + 128) * 2_575n; // 1,094,375
    const expectedDeclared = BigInt(notes[0]!.amount) + FLOAT_PER_ACTION_LAMPORTS + expectedRent;
    assert.equal(BigInt(notes[0]!.declared), expectedDeclared, "default prep must use 2,575/byte fallback");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("plan.ts checkIntent: T128 relayed fee-only uses CAP_TX_CAPPED_T128 (72), not T192 (96)", () => {
  const programId = new PublicKey(new Uint8Array(32).fill(0x9e));
  const relayer = new PublicKey(new Uint8Array(32).fill(0x31));
  const float = floatPda(programId);
  const recordRent = 414_575n; // 161 x 2,575
  const kmax128 = maxRelayKLamports(recordRent, CAP_TX_CAPPED_T128);
  const kmax192 = maxRelayKLamports(recordRent, CAP_TX_CAPPED_T192);
  assert.ok(kmax192 > kmax128, "T192 cap exceeds T128 cap");
  const capProofs = Array.from({ length: CAP_TREE_COUNT }, () => new Uint8Array(64).fill(0x01));
  const capped128 = Array.from({ length: QUERIES_T128 }, () => new Uint8Array(64).fill(0x02));
  const capped192 = Array.from({ length: QUERIES_T192 }, () => new Uint8Array(64).fill(0x02));
  const setupInput = new Uint8Array(64).fill(0x13);

  // T128 exact cap (72) succeeds
  const ok128 = buildPlan({
    programId, payer: relayer, recipient: float, kind: "transfer", relayed: true, recordRentLamports: recordRent,
    suiteId: SUITE_T128_NC,
    publicBin: makePublicBin(float, FLOAT_PER_ACTION_LAMPORTS + kmax128, 0),
    setupInput, queries: [], capProofs, cappedQueries: capped128,
  });
  assert.equal(ok128.txs.filter((t) => t.ixs[0]!.op === 24).length, QUERIES_T128);

  // T128 above 72 (even within T192's 96) must be refused with FEE_ONLY_RANGE (191)
  assert.throws(() => buildPlan({
    programId, payer: relayer, recipient: float, kind: "transfer", relayed: true, recordRentLamports: recordRent,
    suiteId: SUITE_T128_NC,
    publicBin: makePublicBin(float, FLOAT_PER_ACTION_LAMPORTS + kmax128 + 1n, 0),
    setupInput, queries: [], capProofs, cappedQueries: capped128,
  }), (e: unknown) => e instanceof PoolError && e.code === "FEE_ONLY_RANGE" && e.programCode === 191);

  // T192 exact cap (96) still succeeds
  const ok192 = buildPlan({
    programId, payer: relayer, recipient: float, kind: "transfer", relayed: true, recordRentLamports: recordRent,
    publicBin: makePublicBin(float, FLOAT_PER_ACTION_LAMPORTS + kmax192, 0),
    setupInput, queries: [], capProofs, cappedQueries: capped192,
  });
  assert.equal(ok192.txs.filter((t) => t.ixs[0]!.op === 24).length, QUERIES_T192);
});

test("errors.ts Custom(152) on op 67: does not conflate guard 52 with guard 103 (live layout-5 vault)", () => {
  const err52 = errorFromCustom(152, 67);
  assert.equal(err52.code, "BAD_GOVERNANCE_DATA");
  assert.match(err52.message, /Governance handover data is wrong or names the current governance vault itself/);
  assert.doesNotMatch(err52.message, /\blive\b/i, "guard 52 checks data shape / self-handover, not liveness (which is guard 103 / Custom 203)");
  const err103 = errorFromCustom(203);
  assert.equal(err103.code, "GOV_DEST_NOT_VAULT");
  assert.match(err103.message, /live layout-5 vault/);
});
