import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair } from "@solana/web3.js";
import { PoolError, planDigest, readSpendRecovery, newSpendRecord, padUpload, unpadUpload, type SpendRecord } from "@redacted-usd/pool-sdk";
import { createRelayer, type RelayerOptions } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { PROGRAM } from "./fixtures.ts";
import { mockChain, publicOf, upload, freshMockUpload, type Outcome } from "./chain-mock.ts";
const temp = () => mkdtempSync(join(tmpdir(), "r9fix-reviewer-digest-"));
const verify = async () => ({ public: publicOf() });
const birthErr = (n: number) => ({ err: { InstructionError: [0, { Custom: n }] } });
const relayer = (kp: Keypair, c: ReturnType<typeof mockChain>, journal: Journal, extra: Partial<RelayerOptions> = {}) =>
  createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal, verify, pollMs: 1, retryMs: 5, ...extra });

test("R9-F1-A: failed+readmit job binds digest and refuses a delayed identical upload", async () => {
  const kp = Keypair.generate(), journal = new Journal(temp());
  let busy = true;
  const c = mockChain(kp, (op): Outcome => (op === 43 && busy ? birthErr(146) : "ok"));
  const r = await relayer(kp, c, journal, { maxQueueMs: 30, maxWaits: 2, pollRate: { perSec: 1e6, burst: 1e6 } });
  const u = upload(kp);
  try {
    const { jobId } = await r.submit(u.body);
    await r.idle(jobId);
    const st = r.status(jobId);
    assert.equal(st.state, "failed");
    const session = { ...u.session, relay: { jobId, planDigest: planDigest(u.session) } };
    const record: SpendRecord = { ...newSpendRecord({ id: "x", route: "relay", noteId: "n", changeId: "c", recipient: u.session.recipient!, pubAmount: "1", now: 1 }), state: "JOB", planDigest: planDigest(u.session), jobId };
    (c.connection as unknown as { isBlockhashValid: unknown }).isBlockhashValid = async () => ({ context: { slot: 1 }, value: false });
    const before = await readSpendRecovery({ connection: c.connection, level: "low", session, record, relayStatus: st });
    assert.equal(before.state, "unspent", "client offers Undo / reprove");
    // The first POST (reply lost, still in transit) now arrives. Same bytes, same digest.
    busy = false;
    await assert.rejects(r.submit(u.body), e => e instanceof PoolError && e.code === "RELAY_DUPLICATE" && e.details.jobId === jobId);
    assert.equal(r.status(jobId).state, "failed");
    const forged = unpadUpload(freshMockUpload(kp, 2).body);
    forged.planDigest = planDigest(u.session);
    // Keep the old claimed digest while the query bytes change the rebuilt plan.
    await assert.rejects(r.submit(padUpload(forged)), e => e instanceof PoolError && e.code === "RELAY_PLAN_MISMATCH" && !e.details.jobId);
    busy = true;
    const fresh = await r.submit(freshMockUpload(kp).body);
    await r.idle(fresh.jobId);
    await assert.rejects(r.submit(u.body), e => e instanceof PoolError && e.code === "RELAY_DUPLICATE" && e.details.jobId === jobId);
    r.close();
    const restarted = await relayer(kp, c, journal, { now: () => Date.now() + 2 * 60 * 60_000 });
    try {
      await assert.rejects(restarted.submit(u.body), e => e instanceof PoolError && e.code === "RELAY_DUPLICATE" && e.details.jobId === jobId);
    } finally { restarted.close(); }

  } finally { r.close(); rmSync(journal.dir, { recursive: true, force: true }); }
});
