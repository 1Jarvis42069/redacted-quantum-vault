import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair } from "@solana/web3.js";
import { LATE_ATTACH_OFF, META_ATTACHED_OFF, PoolError, SESSION_BYTES, planDigest, decodeV1Transaction, nullifierPda, poolPda, rolePda } from "@redacted-usd/pool-sdk";
import { createRelayer, type RelayerOptions } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { PROGRAM, fixture } from "./fixtures.ts";
import { mockChain, publicOf, upload, freshMockUpload, type Outcome } from "./chain-mock.ts";

const temp = () => mkdtempSync(join(tmpdir(), "f2-r1-recovery-"));
const is = (code: string) => (e: unknown) => e instanceof PoolError && e.code === code;
const verify = async () => ({ public: publicOf() });
const birthErr = (n: number) => ({ err: { InstructionError: [0, { Custom: n }] } });

function relayer(kp: Keypair, c: ReturnType<typeof mockChain>, journal: Journal, extra: Partial<RelayerOptions> = {}) {
  return createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal, verify, pollMs: 1, retryMs: 5, ...extra });
}

// B-02 (r1): an RPC exception is not a verdict. The same signed bytes are sent again and the job finishes.
test("B-02 transport error on send: job stays streaming, same bytes resent, job completes", async () => {
  const kp = Keypair.generate(), journal = new Journal(temp());
  // The first broadcast of the first upload (op 46) throws; the RPC never saw it.
  const c = mockChain(kp, (op, n): Outcome => (op === 46 && n === 0 ? "throw" : "ok"));
  const r = await relayer(kp, c, journal);
  try {
    const { jobId } = await r.submit(upload(kp).body);
    await r.idle(jobId);
    assert.equal(r.status(jobId).state, "done");
    const first46 = c.sends.filter((s) => s.op === 46).slice(0, 2);
    assert.equal(first46[0]!.sig, first46[1]!.sig, "the resend is the same signature, not a second signing");
    assert.equal(journal.load()[0]!.steps.size, upload(kp).session.txs.length, "one saved signing per step");
  } finally { r.close(); }
});

test("B-02 restart with a born, unfinished job after RPC outage: it resumes and finishes", async () => {
  const kp = Keypair.generate(), journal = new Journal(temp());
  const c = mockChain(kp);
  // The RPC goes down right after the birth lands, and stays down until the service is restarted.
  const send = c.connection.sendRawTransaction.bind(c.connection);
  let births = 0;
  c.connection.sendRawTransaction = async (raw, opts) => { const sig = await send(raw, opts); if (c.sends.at(-1)!.ops.length === 3 && ++births === 1) c.setDown(true); return sig; };
  const first = await relayer(kp, c, journal);
  const { jobId } = await first.submit(upload(kp).body);
  await new Promise((res) => setTimeout(res, 100));
  assert.notEqual(first.status(jobId).state, "failed", "an RPC outage is not a job failure");
  first.close(); await first.idle(jobId);
  // Still down when the service starts again: the startup reconcile read throws too. It comes back 50 ms later.
  const second = await relayer(kp, c, journal);
  setTimeout(() => c.setDown(false), 50);
  try {
    await second.idle(jobId);
    assert.equal(second.status(jobId).state, "done");
    assert.equal(new Set(c.sends.filter((s) => s.ops.length === 3).map((s) => s.sig)).size, 1, "the birth is not signed again");
  } finally { second.close(); }
});

test("B-02 birth 146: job goes to waiting and retries within maxQueueMs", async () => {
  const kp = Keypair.generate(), journal = new Journal(temp());
  const c = mockChain(kp, (op, n): Outcome => (op === 43 && n === 0 ? birthErr(146) : "ok"));
  const seen: string[] = [];
  const r = await relayer(kp, c, journal, { retryMs: 30, maxQueueMs: 60_000, pollRate: { perSec: 1e6, burst: 1e6 } });
  try {
    const { jobId } = await r.submit(upload(kp).body);
    for (let i = 0; i < 400 && r.status(jobId).state !== "done"; i++) { const st = r.status(jobId); if (st.state === "waiting") seen.push(st.code ?? ""); await new Promise((res) => setTimeout(res, 2)); }
    await r.idle(jobId);
    assert.equal(r.status(jobId).state, "done");
    assert.ok(seen.includes("FLOAT_SHORT"), "the queue wait was visible as waiting/FLOAT_SHORT");
    const births = c.sends.filter((s) => s.ops.length === 3);
    assert.equal(births.length, 2); assert.notEqual(births[0]!.sig, births[1]!.sig, "the failed birth's dead signature is not kept");
  } finally { r.close(); }
});

test("B-02 birth 164: job fails ROOT_MOVED with nothing landed; the note is admitted again, also after prune and restart", async () => {
  const kp = Keypair.generate(), journal = new Journal(temp());
  const c = mockChain(kp, (op): Outcome => (op === 43 ? birthErr(164) : "ok"));
  const alerts: string[] = [];
  const r = await relayer(kp, c, journal, { onAlert: (a) => alerts.push(a.code) });
  const { body } = upload(kp);
  try {
    const { jobId } = await r.submit(body);
    await r.idle(jobId);
    const st = r.status(jobId);
    assert.equal(st.state, "failed"); assert.equal(st.code, "ROOT_MOVED");
    assert.deepEqual(alerts, [], "a moved root is the client's to fix, not the operator's");
    assert.deepEqual(c.sends.map((s) => s.ops.length), [3], "nothing after the refused birth");
    await assert.rejects(r.submit(body), is("RELAY_DUPLICATE"));
    const again = await r.submit(freshMockUpload(kp).body);
    assert.notEqual(again.jobId, jobId);
    await r.idle(again.jobId);
  } finally { r.close(); }
  // Past retention: the session files are pruned, only the tombstone remains. A fresh proof is still admitted.
  const later = await relayer(kp, c, journal, { now: () => Date.now() + 2 * 60 * 60 * 1000 });
  try {
    await assert.rejects(later.submit(body), is("RELAY_DUPLICATE"));
    const third = await later.submit(freshMockUpload(kp, 2).body);
    await later.idle(third.jobId);
    assert.equal(later.status(third.jobId).code, "ROOT_MOVED");
  } finally { later.close(); }
});

test("B-02 a job that landed its birth is still refused as a duplicate", async () => {
  const kp = Keypair.generate(), journal = new Journal(temp());
  const c = mockChain(kp);
  const r = await relayer(kp, c, journal);
  try {
    const { body, session } = upload(kp);
    const { jobId } = await r.submit(body);
    await r.idle(jobId);
    await assert.rejects(r.submit(body), (e: unknown) => {
      assert.ok(e instanceof PoolError && e.code === "RELAY_DUPLICATE");
      assert.equal(e.details.jobId, jobId); assert.equal(e.details.planDigest, planDigest(session)); return true;
    });
    const changed = fixture(); changed.queries = changed.queries.map(q => q.slice());
    const query = changed.queries[0]!; query[query.length - 1] = query[query.length - 1]! ^ 1;
    await assert.rejects(r.submit(upload(kp, changed).body), (e: unknown) => {
      assert.ok(e instanceof PoolError && e.code === "RELAY_DUPLICATE");
      assert.equal(e.details.jobId, undefined); assert.equal(e.details.planDigest, planDigest(session)); return true;
    });
  } finally { r.close(); }
});

// B-03 (r1): the relayer reads the race before every signature and owns the reclaim (op 45) of its own session.
const sessionKeyOf = (kp: Keypair) => { const s = upload(kp).session; return rolePda(PROGRAM, kp.publicKey, Buffer.from(s.digestHex, "hex"), "session").key; };
const nullifierKeyOf = (kp: Keypair) => nullifierPda(PROGRAM, poolPda(PROGRAM), Buffer.from(upload(kp).session.nullifierHashHex, "hex")).key;
const sessionAcct = (attached: boolean) => { const s = Buffer.alloc(SESSION_BYTES); s[META_ATTACHED_OFF] = attached ? 1 : 0; s[LATE_ATTACH_OFF] = 0; return s; };

test("B-03 relayer: another session pays after attach; job ends NOTE_PAID_ELSEWHERE, op 45 lands, no alert", async () => {
  const kp = Keypair.generate(), journal = new Journal(temp());
  let c!: ReturnType<typeof mockChain>;
  c = mockChain(kp, (op, n): Outcome => {
    if (op === 39) { c.overrides.set(sessionKeyOf(kp).toBase58(), c.account(sessionAcct(true))); c.overrides.set(nullifierKeyOf(kp).toBase58(), c.account(Buffer.concat([Buffer.from([2]), Keypair.generate().publicKey.toBuffer()]), 1_120_560)); }
    return op === 45 && n === 0 ? "throw" : "ok"; // the reclaim's first broadcast is lost in transport: same bytes again
  });
  const alerts: string[] = [];
  const r = await relayer(kp, c, journal, { onAlert: (a) => alerts.push(a.code) });
  try {
    const { jobId } = await r.submit(upload(kp).body);
    await r.idle(jobId);
    const st = r.status(jobId);
    assert.equal(st.state, "failed"); assert.equal(st.code, "NOTE_PAID_ELSEWHERE");
    const ops = c.sends.map((s) => s.op), at39 = ops.indexOf(39);
    assert.deepEqual(ops.slice(at39 + 1), [45, 45], "nothing of the plan is signed after attach; op 45 is resent, not re-signed");
    const r45 = c.sends.filter((s) => s.op === 45);
    assert.equal(r45[0]!.sig, r45[1]!.sig);
    assert.ok(decodeV1Transaction(r45[0]!.raw).addresses[0]!.equals(kp.publicKey), "the relayer (session payer) pays and signs the reclaim");
    assert.deepEqual(alerts, [], "the stake came back: not the operator's to fix");
    assert.equal(journal.load()[0]!.meta.cleanup?.reclaim.signature, r45[0]!.sig, "the reclaim is saved in the tombstone");
  } finally { r.close(); }
});

test("B-03 relayer: a born session that fails for good is reclaimed with the payer's signature; the unpaid note is not readmitted automatically", async () => {
  const kp = Keypair.generate(), journal = new Journal(temp());
  const c = mockChain(kp, (op): Outcome => (op === 39 ? { err: { InstructionError: [0, { Custom: 120 }] } } : "ok"));
  const alerts: string[] = [];
  const r = await relayer(kp, c, journal, { onAlert: (a) => alerts.push(a.code) });
  const { body } = upload(kp);
  try {
    const { jobId } = await r.submit(body);
    await r.idle(jobId);
    const st = r.status(jobId);
    assert.equal(st.state, "failed"); assert.notEqual(st.code, "RECLAIM_FAILED");
    assert.deepEqual(c.sends.map((s) => s.op).slice(-2), [39, 45], "op 45 follows the refused step");
    assert.equal(alerts.length, 1, "a refused step is the operator's to see");
    await assert.rejects(r.submit(body), is("RELAY_DUPLICATE"));
  } finally { r.close(); }
});
