// Round 10 reviewer fixes (relayer): reviewer L1 (R10-B) and L2 (inverted R10-A).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair } from "@solana/web3.js";
import { PoolError } from "@redacted-usd/pool-sdk";
import { createRelayer, type RelayerOptions } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { PROGRAM } from "./fixtures.ts";
import { mockChain, publicOf, upload, type Outcome } from "./chain-mock.ts";

const verify = async () => ({ public: publicOf() });
const birthErr = (n: number) => ({ err: { InstructionError: [0, { Custom: n }] } });
const relayer = (kp: Keypair, c: ReturnType<typeof mockChain>, journal: Journal, extra: Partial<RelayerOptions> = {}) =>
  createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal, verify, pollMs: 1, retryMs: 5, ...extra });
const dupId = async (p: Promise<unknown>) => {
  try { await p; }
  catch (e) { if (e instanceof PoolError && e.code === "RELAY_DUPLICATE") return e.details.jobId as string; throw e; }
  return "ADMITTED";
};

// L2 (inverted R10-A): a pruned failed+readmit job reports terminal "failed" (not "waiting / RELAY_ARCHIVED"),
// while pruned done or non-readmit failed jobs continue to report "waiting / RELAY_ARCHIVED".
test("R10-A (L2): pruned failed+readmit job reports failed with its stored code, not waiting", async () => {
  const kp = Keypair.generate(), journal = new Journal(mkdtempSync(join(tmpdir(), "r10-reviewer-a-")));
  const c = mockChain(kp, (op): Outcome => (op === 43 ? birthErr(146) : "ok"));
  const u = upload(kp);
  const r = await relayer(kp, c, journal, { maxQueueMs: 30, maxWaits: 2, pollRate: { perSec: 1e6, burst: 1e6 } });
  const { jobId } = await r.submit(u.body);
  await r.idle(jobId);
  assert.equal(r.status(jobId).state, "failed");
  r.close();
  const meta = JSON.parse(readFileSync(join(journal.dir, "jobs", jobId, "meta.json"), "utf8"));
  assert.equal(meta.readmit, true, "tombstone: nothing of this job can land");
  const t = () => Date.now() + 2 * 60 * 60_000;
  (await relayer(kp, c, journal, { now: t })).close(); // prunes files and drops in-memory job
  const later = await relayer(kp, c, journal, { now: t, pollRate: { perSec: 1e6, burst: 1e6 } });
  try {
    assert.equal(await dupId(later.submit(u.body)), jobId);
    const st = later.status(jobId);
    assert.equal(st.state, "failed");
    assert.notEqual(st.code, "RELAY_ARCHIVED");
    assert.equal(st.code, meta.code);
    assert.equal(st.retryAfterMs, undefined);

    // Negative control: a pruned failed job with readmit: false (something may have been signed/sent) stays waiting / RELAY_ARCHIVED.
    const kp2 = Keypair.generate(), journal2 = new Journal(mkdtempSync(join(tmpdir(), "r10-reviewer-a-neg-")));
    const c2 = mockChain(kp2, (op): Outcome => (op === 43 ? birthErr(146) : "ok"));
    const u2 = upload(kp2);
    const r2 = await relayer(kp2, c2, journal2, { maxQueueMs: 30, maxWaits: 2, pollRate: { perSec: 1e6, burst: 1e6 } });
    const { jobId: jobId2 } = await r2.submit(u2.body);
    await r2.idle(jobId2);
    r2.close();
    const meta2Path = join(journal2.dir, "jobs", jobId2, "meta.json");
    const meta2 = JSON.parse(readFileSync(meta2Path, "utf8"));
    writeFileSync(meta2Path, JSON.stringify({ ...meta2, readmit: false }));
    (await relayer(kp2, c2, journal2, { now: t })).close();
    const later2 = await relayer(kp2, c2, journal2, { now: t, pollRate: { perSec: 1e6, burst: 1e6 } });
    try {
      assert.equal(await dupId(later2.submit(u2.body)), jobId2);
      const st2 = later2.status(jobId2);
      assert.equal(st2.state, "waiting");
      assert.equal(st2.code, "RELAY_ARCHIVED");
    } finally {
      later2.close();
      rmSync(journal2.dir, { recursive: true, force: true });
    }
  } finally {
    later.close();
    rmSync(journal.dir, { recursive: true, force: true });
  }
});

// L1 (R10-B): byDigest keeps the newest job of a digest by createdMs, regardless of journal load order.
test("R10-B (L1): digest index names the newest job of a digest in either directory order", async () => {
  const named: string[] = [];
  for (const newId of ["0".repeat(32), "f".repeat(32)]) {
    const kp = Keypair.generate(), journal = new Journal(mkdtempSync(join(tmpdir(), "r10-reviewer-b-")));
    const c = mockChain(kp, (op): Outcome => (op === 43 ? birthErr(146) : "ok"));
    const u = upload(kp);
    const r = await relayer(kp, c, journal, { maxQueueMs: 30, maxWaits: 2, pollRate: { perSec: 1e6, burst: 1e6 } });
    const { jobId } = await r.submit(u.body);
    await r.idle(jobId);
    r.close();
    const old = JSON.parse(readFileSync(join(journal.dir, "jobs", jobId, "meta.json"), "utf8"));
    mkdirSync(join(journal.dir, "jobs", newId), { mode: 0o700 });
    writeFileSync(
      join(journal.dir, "jobs", newId, "meta.json"),
      JSON.stringify({ ...old, id: newId, state: "done", readmit: false, createdMs: old.createdMs + 1000, endedMs: old.endedMs + 2000, code: undefined, message: undefined }),
    );
    const again = await relayer(kp, c, journal);
    try {
      named.push((await dupId(again.submit(u.body))) === newId ? "newest" : "stale-failed");
    } finally {
      again.close();
      rmSync(journal.dir, { recursive: true, force: true });
    }
  }
  assert.deepEqual(named, ["newest", "newest"], `duplicate must name the newest job of the digest in either directory order, got ${named}`);
});
