// R10-F2-L1: unknown job ids on the relayer door were free reads (RELAY_NO_JOB before any bucket). They now share one
// bucket (no client key, no IP), charged before RELAY_NO_JOB; a known job keeps its own bucket.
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

const code = (c: string) => (e: unknown) => e instanceof PoolError && e.code === c;

test("R10-F2-L1: unknown job ids past the burst get RELAY_SLOW_DOWN (429) before RELAY_NO_JOB; known jobs are not slowed", async () => {
  const kp = Keypair.generate();
  const connection = new Proxy({}, { get: (_o, k) => (k === "then" ? undefined : k === "getMinimumBalanceForRentExemption" ? async () => 1_100_000 : () => { throw new Error(`unexpected chain call ${String(k)}`); }) }) as Connection;
  let t = 1_000_000;
  const journal = new Journal(mkdtempSync(join(tmpdir(), "r10-miss-"))), jobId = "ab".repeat(16);
  journal.create({ v: 1, id: jobId, digest: "cd".repeat(32), nullifierHash: "ef".repeat(32), state: "done", outlay: "0", attempts: 0, createdMs: t, endedMs: t },
    { v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), payer: kp.publicKey.toBase58(), recipient: kp.publicKey.toBase58(), denom: "SOL", protocolFeeLamports: 0, txs: [{ ixs: [], signature: null }] } as unknown as SessionFile);
  const r = await createRelayer({ connection, keypair: kp, programId: PROGRAM, journal,
    verify: async () => { throw new Error("unused"); }, pollMs: 1, retryMs: 5, pollRate: { perSec: 2, burst: 3 }, now: () => t });
  const { server, port } = await serveRelayer(r, { host: "127.0.0.1", port: 0 });
  try {
    for (let i = 0; i < 3; i++) assert.throws(() => r.status(`${i}`.padStart(32, "c")), code("RELAY_NO_JOB"), `miss ${i + 1} is inside the burst`);
    assert.throws(() => r.status("dd".repeat(16)), (e: unknown) => code("RELAY_SLOW_DOWN")(e) && (e as PoolError).details.retryAfterMs === 500);
    const http = await fetch(`http://127.0.0.1:${port}/v1/jobs/${"ee".repeat(16)}`);
    assert.equal(http.status, 429, "the door answers 429 for an unknown id once the miss bucket is empty");
    assert.equal(((await http.json()) as { code: string }).code, "RELAY_SLOW_DOWN");
    assert.equal(r.status(jobId).state, "done", "a known job has its own bucket");
    t += 500;
    assert.throws(() => r.status("dd".repeat(16)), code("RELAY_NO_JOB"), "one token after 1/perSec");
  } finally { server.close(); r.close(); }
});
