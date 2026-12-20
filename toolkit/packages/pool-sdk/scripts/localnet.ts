#!/usr/bin/env node
/**
 * Local fixture check for the streaming plan. Does not import a Connection and does not open a socket.
 * If RUN_LOCALNET=1, exit before any work so this file cannot be pointed at a cluster.
 * reviewer runs this. The package tests do not.
 */
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import { buildPlan } from "../src/plan.ts";
import { PACKET_DATA_SIZE, QUERIES_T192, growSteps, roleSize } from "../src/layout.ts";
import { instructionFromRecord, opsOf } from "../src/session.ts";
import { serializedLength } from "../src/instructions.ts";

if (process.env.RUN_LOCALNET === "1") {
  console.error("refusing to open a socket");
  process.exit(1);
}

const programId = new PublicKey(new Uint8Array(32).fill(0x9e));
const payer = new PublicKey(new Uint8Array(32).fill(3));
const recipient = new PublicKey(new Uint8Array(32).fill(4));
const bin = new Uint8Array(49 * 8);
const view = new DataView(bin.buffer);
const set = (i: number, n: number) => view.setBigUint64(i * 8, BigInt(n), true);
const raw = recipient.toBytes();
for (let i = 0; i < 16; i++) set(18 + i, raw[i * 2]! | (raw[i * 2 + 1]! << 8));
set(34, 1);
set(44, 1);
set(48, 0);
const setupInput = new Uint8Array(64).fill(7);
const queries = Array.from({ length: QUERIES_T192 }, () => new Uint8Array([1, 2, 3, 4]));
const session = buildPlan({ programId, payer, recipient, kind: "withdraw", publicBin: bin, setupInput, queries });
const ops = opsOf(session);
const inputGrows = growSteps(roleSize("input", setupInput.length));
let at = 0;
const expect = (op: number, n: number) => {
  for (let i = 0; i < n; i++) assert.equal(ops[at++], op);
};
expect(43, growSteps(roleSize("query")) + growSteps(roleSize("session")) + inputGrows + growSteps(roleSize("progress")) + growSteps(roleSize("output")));
while (ops[at] === 46) at++;
expect(30, 1); expect(31, 1); expect(32, 1); expect(33, 1); expect(34, 1); expect(35, 1); expect(36, 1); expect(37, 1);
expect(39, 1);
expect(43, growSteps(roleSize("cache")));
for (let q = 0; q < QUERIES_T192; q++) {
  assert.ok(ops[at] === 46);
  while (ops[at] === 46) at++;
  expect(22, 1);
}
expect(40, 1); expect(41, 1); expect(42, 1);
assert.equal(at, ops.length);
for (const tx of session.txs) {
  const ixs = tx.ixs.map((row) => instructionFromRecord(programId, row));
  const n = serializedLength(ixs);
  assert.ok(n <= PACKET_DATA_SIZE, `packet ${n}`);
}
console.log(JSON.stringify({ ok: true, transactions: session.txs.length, ops: ops.length, socket: false }));
