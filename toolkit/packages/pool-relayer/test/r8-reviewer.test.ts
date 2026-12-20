// r8 F7 B-L11: the per-job status-read limit (service.ts status(): RELAY_SLOW_DOWN, HTTP 429 with retryAfterMs) had no test.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair, type Connection } from "@solana/web3.js";
import { PoolError, type SessionFile } from "@redacted-usd/pool-sdk";
import { createRelayer, serveRelayer } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { PROGRAM } from "./fixtures.ts";

test("B-L11: status reads past the burst get RELAY_SLOW_DOWN (429, retryAfterMs), refill with time up to the burst", async () => {
  const kp = Keypair.generate();
  // No chain is needed beyond the startup rent read: status() of a finished job reads only the job record.
  const connection = new Proxy({}, { get: (_o, k) => (k === "then" ? undefined : k === "getMinimumBalanceForRentExemption" ? async () => 1_100_000 : () => { throw new Error(`unexpected chain call ${String(k)}`); }) }) as Connection;
  let t = 1_000_000;
  // A finished job restored from the journal (no proof fixture needed: status reads only the job record).
  const journal = new Journal(mkdtempSync(join(tmpdir(), "r8-slow-"))), jobId = "ab".repeat(16);
  journal.create({ v: 1, id: jobId, digest: "cd".repeat(32), nullifierHash: "ef".repeat(32), state: "done", outlay: "0", attempts: 0, createdMs: t, endedMs: t },
    { v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), payer: kp.publicKey.toBase58(), recipient: kp.publicKey.toBase58(), denom: "SOL", protocolFeeLamports: 0, txs: [{ ixs: [], signature: null }] } as unknown as SessionFile);
  const r = await createRelayer({ connection, keypair: kp, programId: PROGRAM, journal,
    verify: async () => { throw new Error("unused"); }, pollMs: 1, retryMs: 5, pollRate: { perSec: 2, burst: 3 }, now: () => t });
  const { server, port } = await serveRelayer(r, { host: "127.0.0.1", port: 0 });
  try {
    for (let i = 0; i < 3; i++) assert.equal(r.status(jobId).state, "done", `read ${i + 1} is inside the burst`);
    assert.throws(() => r.status(jobId), (e: unknown) => e instanceof PoolError && e.code === "RELAY_SLOW_DOWN" && (e.details as { retryAfterMs?: number }).retryAfterMs === 500);
    const http = await fetch(`http://127.0.0.1:${port}/v1/jobs/${jobId}`);
    assert.equal(http.status, 429);
    assert.equal(((await http.json()) as { code: string }).code, "RELAY_SLOW_DOWN");
    t += 499;
    assert.throws(() => r.status(jobId), (e: unknown) => e instanceof PoolError && e.code === "RELAY_SLOW_DOWN", "not yet a whole token");
    t += 1;
    assert.equal(r.status(jobId).state, "done", "one token after 1/perSec");
    t += 60_000;
    for (let i = 0; i < 3; i++) r.status(jobId);
    assert.throws(() => r.status(jobId), (e: unknown) => e instanceof PoolError && e.code === "RELAY_SLOW_DOWN", "refill is capped at the burst");
    // Per job: an unknown id is RELAY_NO_JOB (404), not charged against this job's bucket.
    assert.equal((await fetch(`http://127.0.0.1:${port}/v1/jobs/${"cd".repeat(16)}`)).status, 404);
  } finally { server.close(); r.close(); }
});
