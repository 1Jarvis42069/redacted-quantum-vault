// V7 E2a finding 1 (audit-loop/v7/e2a-v4-pause.md): reviewSession shows a PAUSED wait blocker for a deposit (op 53)
// or a top-up start (op 43) while Config[180] is set, and never for an exit. An unread pause blocks nothing (the site's
// rule, apps/web lib/pool/pause depositBlocked). The CLI and MCP plans are offline, so their help says where it shows.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { PublicKey, SystemProgram } from "@solana/web3.js";
import { rig, PROGRAM } from "./r1-chain.ts";
import { reviewSession, type Review } from "../src/review.ts";
import { sendSession } from "../src/send.ts";
import { buildDeposit, buildPlan } from "../src/plan.ts";
import { noteFromSeed } from "../src/note.ts";
import { CONFIG_PAUSED_OFF, PAUSED_NOTICE } from "../src/pause.ts";
import { PENDING_BYTES, QUERIES_T192 } from "../src/layout.ts";
import { HELP } from "../src/cli.ts";
import { tools } from "../src/mcp.ts";
import type { SessionFile } from "../src/session.ts";

const note = noteFromSeed(new Uint8Array(32).fill(0x31), 10_000_000n);
const shieldPlan = (payer: PublicKey) => buildDeposit({ programId: PROGRAM, payer, amount: 10_000_000n, pre: note.preBytes, commitment: note.commitmentBytes });

// A T192 top-up input (pub_sign 1) from the pinned pool build, made out to this payer (as r1-b.test.ts topupPlan).
function topupPlan(payer: PublicKey): SessionFile {
  const setupInput = new Uint8Array(readFileSync(resolve(import.meta.dirname, "../../../../pool/out/notetree-e2e/t192-topup/cached/setup-input.bin")));
  const publicBin = new Uint8Array(392), view = new DataView(publicBin.buffer), input = Buffer.from(setupInput);
  const raw = payer.toBytes();
  for (let i = 0; i < 16; i++) input.writeUInt32LE(raw[i * 2]! | (raw[i * 2 + 1]! << 8), input.length - 196 + (18 + i) * 4);
  for (let i = 0; i < 49; i++) view.setBigUint64(i * 8, BigInt(input.readUInt32LE(input.length - 196 + i * 4)), true);
  return buildPlan({ programId: PROGRAM, payer, recipient: payer, kind: "topup", publicBin, setupInput: new Uint8Array(input),
    queries: Array.from({ length: QUERIES_T192 }, () => new Uint8Array([9, 8, 7])) });
}

const paused = (r: Review) => r.blockers.filter((b) => b.code === "PAUSED");
const review = (c: ReturnType<typeof rig>, session = c.session) => reviewSession({ connection: c.connection, session, level: "low" });

test("a deposit (op 53 not landed) is a PAUSED wait while paused, in the site's words; open: no blocker", async () => {
  const c = rig({ plan: shieldPlan });
  assert.deepEqual((await review(c)).blockers, [], "open: nothing blocks");
  for (const b of [1, 2, 255]) {
    c.cfg[CONFIG_PAUSED_OFF] = b;
    assert.deepEqual((await review(c)).blockers, [{ kind: "wait", code: "PAUSED", message: "Deposits are paused. Withdrawals work." }], `byte ${b}`);
  }
  assert.equal(PAUSED_NOTICE, "Deposits are paused. Withdrawals work.");
});

test("sendSession on a paused deposit signs nothing and returns waiting PAUSED", async () => {
  const c = rig({ plan: shieldPlan });
  c.cfg[CONFIG_PAUSED_OFF] = 1;
  const shown = await review(c);
  const out = await sendSession({ connection: c.connection, session: c.session, shown, review: { level: "low" }, signer: { publicKey: c.kp.publicKey, signAllTransactions: async () => { throw new Error("must not sign"); } }, save: () => undefined, pollMs: 1 });
  assert.equal(out.status, "waiting");
  assert.equal((out as { code: string }).code, "PAUSED");
  assert.equal(c.sends.length, 0);
});

test("paused: a deposit whose op 53 landed may append (op 55); no PAUSED", async () => {
  const c = rig({ plan: shieldPlan });
  c.cfg[CONFIG_PAUSED_OFF] = 1;
  const op53 = c.session.txs.flatMap((t) => t.ixs).find((ix) => ix.op === 53)!;
  const p = Buffer.alloc(PENDING_BYTES); p[0] = 1; p.writeBigUInt64LE(10_000_000n, 1); c.kp.publicKey.toBuffer().copy(p, 45); p.writeBigUInt64LE(100_000n, 114);
  c.overrides.set(op53.accounts[5]!.pubkey, c.acct(p, 2_000_000));
  assert.deepEqual(paused(await review(c)), []);
});

test("paused: a withdrawal's review is unchanged (no PAUSED)", async () => {
  const c = rig();
  const open = await review(c);
  c.cfg[CONFIG_PAUSED_OFF] = 1;
  const r = await review(c);
  assert.deepEqual(paused(r), []);
  assert.deepEqual(r.blockers, open.blockers);
});

test("paused: a top-up not yet born is a PAUSED wait; a born top-up is not (its op 41 records the refusal, op 45 returns the stake)", async () => {
  const t = rig({ plan: topupPlan });
  assert.deepEqual(paused(await review(t)), [], "open");
  t.cfg[CONFIG_PAUSED_OFF] = 1;
  assert.equal(paused(await review(t)).length, 1, "paused, not born");
  t.overrides.set(t.sessionKey.toBase58(), t.acct(t.sessionAccount()));
  assert.deepEqual(paused(await review(t)), [], "paused, born");
});

test("an unread pause blocks nothing (Config not the program's, or the wrong size): same as the site", async () => {
  const c = rig({ plan: shieldPlan });
  c.cfg[CONFIG_PAUSED_OFF] = 1;
  const cfgKey = (await import("../src/layout.ts")).configPda(PROGRAM).toBase58();
  c.overrides.set(cfgKey, c.acct(c.cfg, 4e9, SystemProgram.programId));
  assert.deepEqual(paused(await review(c)), [], "not program-owned");
  c.overrides.set(cfgKey, c.acct(Buffer.concat([c.cfg, Buffer.alloc(1)])));
  assert.deepEqual(paused(await review(c)), [], "wrong size");
});

test("CLI and MCP: the deposit and top-up plans say the pause shows as the PAUSED review blocker; exits do not", () => {
  for (const cmd of ["shield", "topup", "anon-deposit"]) {
    assert.ok(HELP[cmd]!.includes(`PAUSED wait blocker "${PAUSED_NOTICE}"`), cmd);
    assert.ok(tools().find((t) => t.name === `pool_${cmd.replace(/-/g, "_")}`)!.description.includes(PAUSED_NOTICE), `MCP ${cmd}`);
  }
  for (const cmd of ["withdraw", "transfer", "anon-exit"]) assert.ok(!HELP[cmd]!.includes(PAUSED_NOTICE), cmd);
});
