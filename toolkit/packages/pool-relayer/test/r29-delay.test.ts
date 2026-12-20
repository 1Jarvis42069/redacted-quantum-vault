// r29 privacy improvement 2: a random start delay by level (none at Low, 0-2 min Medium, 0-10 High, 0-30 Ultra),
// kept across restarts, outside maxActive but capped by maxDelayed; and random pauses (0-20 s, 60 s per job) between
// waves of steps from Medium up, never once the payout (op 40 onward) has begun. Clock and RNG are injected.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair } from "@solana/web3.js";
import { PoolError, readyTxs, RELAY_START_DELAY_CODE, RELAY_START_DELAY_MAX_MS, RELAY_STEP_JITTER_BUDGET_MS, buildRelayPlan, padUpload, planDigest, unpadUpload, type PrivacyLevel } from "@redacted-usd/pool-sdk";
import { createRelayer, type RelayerOptions } from "../src/service.ts";
import { stream } from "../src/send.ts";
import { Journal } from "../src/journal.ts";
import { PROGRAM, fixture } from "./fixtures.ts";
import { mockChain, publicOf } from "./chain-mock.ts";

const leveled = (kp: Keypair, level: PrivacyLevel | undefined, user = 0) => {
  const b = fixture(user);
  const session = buildRelayPlan({ programId: PROGRAM, payer: kp.publicKey, kind: "withdraw", ...b });
  return { session, body: padUpload({ v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), recipient: b.recipient.toBase58(), relayer: kp.publicKey.toBase58(), planDigest: planDigest(session), publicBin: b.publicBin, setupInput: b.setupInput, queries: b.queries, ...(level ? { level } : {}) }) };
};
const verify = async (q: { setupInput: Uint8Array }) => ({ public: publicOf([0, 1].map((u) => fixture(u)).find((f) => Buffer.from(f.setupInput).equals(Buffer.from(q.setupInput)))!) });
const make = (kp: Keypair, c: ReturnType<typeof mockChain>, journal: Journal, extra: Partial<RelayerOptions> = {}) =>
  createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal, verify, pollMs: 1, retryMs: 5, pollRate: { perSec: 1e6, burst: 1e6 }, treeOpenerMs: 0, ...extra });
const meta = (journal: Journal, id: string) => JSON.parse(readFileSync(join(journal.dir, "jobs", id, "meta.json"), "utf8"));

test("upload level round-trips and a bad level is refused", () => {
  const kp = Keypair.generate();
  assert.equal(unpadUpload(leveled(kp, "ultra").body).level, "ultra");
  assert.equal(unpadUpload(leveled(kp, undefined).body).level, undefined);
  const body = leveled(kp, "medium").body, text = Buffer.from(body).toString("latin1").replace('"level":"medium"', '"level":"loud!!"');
  assert.throws(() => unpadUpload(new Uint8Array(Buffer.from(text, "latin1"))), /bad level/);
});

test("Medium: the job waits its random start (nothing sent), says so, and a restart after the time runs it", async () => {
  const kp = Keypair.generate(), c = mockChain(kp), journal = new Journal(mkdtempSync(join(tmpdir(), "r29-delay-")));
  let t = 1_000_000;
  const r = await make(kp, c, journal, { now: () => t, random: () => 0.5 });
  const { jobId } = await r.submit(leveled(kp, "medium").body);
  const st = r.status(jobId);
  assert.equal(st.state, "waiting");
  assert.equal(st.code, RELAY_START_DELAY_CODE);
  assert.equal(st.retryAfterMs, 30_000, "a follower reads again within 30 s");
  assert.equal(c.sends.length, 0, "nothing is signed or sent during the delay");
  const m = meta(journal, jobId);
  assert.equal(m.startAtMs, 1_000_000 + RELAY_START_DELAY_MAX_MS.medium / 2);
  assert.equal(m.jitter, true);
  t += 50_000;
  assert.equal(r.status(jobId).retryAfterMs, 10_000);
  r.close();
  t = m.startAtMs; // the delay is over while the relayer was down
  const again = await make(kp, c, journal, { now: () => t, random: () => 0 });
  await again.idle(jobId);
  assert.equal(again.status(jobId).state, "done");
  assert.ok(c.sends.length > 0);
  again.close();
});

test("Low (or no level) starts at once with no jitter; a delayed job holds no streaming slot; maxDelayed caps them", async () => {
  const kp = Keypair.generate(), c = mockChain(kp), journal = new Journal(mkdtempSync(join(tmpdir(), "r29-delay-")));
  const r = await make(kp, c, journal, { random: () => 0.999, maxActive: 1, maxDelayed: 1 });
  const ultra = await r.submit(leveled(kp, "ultra", 0).body);
  assert.equal(r.status(ultra.jobId).code, RELAY_START_DELAY_CODE);
  assert.ok(meta(journal, ultra.jobId).startAtMs - Date.now() > RELAY_START_DELAY_MAX_MS.ultra - 60_000);
  // maxActive is 1, yet a Low job is admitted next to the delayed one and runs at once.
  const low = await r.submit(leveled(kp, "low", 1).body);
  assert.equal(meta(journal, low.jobId).startAtMs, undefined);
  assert.equal(meta(journal, low.jobId).jitter, undefined);
  await r.idle(low.jobId);
  assert.equal(r.status(low.jobId).state, "done");
  r.close();
  const full = await make(kp, mockChain(kp), new Journal(mkdtempSync(join(tmpdir(), "r29-delay-"))), { random: () => 0.5, maxDelayed: 0 });
  await assert.rejects(full.submit(leveled(kp, "high").body), (e) => e instanceof PoolError && e.code === "RELAY_BUSY");
  full.close();
});

test("step jitter: one pause per new wave before the payout, none from op 40 on, within the job's budget", async () => {
  const kp = Keypair.generate(), c = mockChain(kp), { session } = leveled(kp, "medium");
  const pauses: number[] = [];
  const waves: number[][] = [];
  const readyAt: number[][] = [];
  const firstOps = (s: typeof session) => s.txs.map((tx) => tx.ixs[0]!.op);
  let s = session;
  const r = await stream({ connection: c.connection, session, keypair: kp, save: (x) => { s = x; }, closed: () => false, pollMs: 1,
    jitter: () => 7_000, sleep: async (ms) => { pauses.push(ms); readyAt.push(readyTxs(s).filter((i) => !s.txs[i]!.sent)); waves.push(s.txs.flatMap((t, i) => (!t.sent && !t.signature ? [i] : []))); } });
  assert.equal(r.end, "done");
  assert.ok(pauses.length >= 2, `pauses ${pauses.length}`);
  const ops = firstOps(session);
  // At each pause nothing from op 40 on had been sent yet.
  for (const w of waves) for (const [i, op] of ops.entries()) if ([40, 41, 42, 45].includes(op)) assert.ok(w.includes(i), `op ${op} was already sent at a pause`);
  // ...and no pause precedes a wave that holds a payout step.
  for (const ready of readyAt) for (const i of ready) assert.ok(![40, 41, 42, 45].includes(ops[i]!), `a pause came before op ${ops[i]}`);
});

test("the service's jitter per job: uniform up to 20 s per wave, all of it within the 60 s budget", async () => {
  const kp = Keypair.generate(), c = mockChain(kp), journal = new Journal(mkdtempSync(join(tmpdir(), "r29-delay-")));
  const draws = [0]; // the start delay draws 0 (runs at once); every jitter draw is the largest
  const slept: number[] = [];
  const r = await make(kp, c, journal, { random: () => draws.shift() ?? 0.999999, sleep: async (ms) => { slept.push(ms); } });
  const { jobId } = await r.submit(leveled(kp, "medium").body);
  await r.idle(jobId);
  assert.equal(r.status(jobId).state, "done");
  assert.ok(slept.length >= 2, `pauses ${slept.length}`);
  assert.ok(slept.every((ms) => ms >= 0 && ms < 20_000), slept.join(","));
  assert.equal(slept.reduce((a, b) => a + b, 0) <= RELAY_STEP_JITTER_BUDGET_MS, true);
  r.close();
});
