// r3 stake fix (pool r3-fix-stake 990df24): the relayer side. Each test fails on site 106fba4.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair } from "@solana/web3.js";
import { DEADLINE_TAIL_OFF, META_OFF, SESSION_BYTES, floatPda, publicFromSetupInput, rolePda, unhex } from "@redacted-usd/pool-sdk";
import { precheck } from "../src/admission.ts";
import { createRelayer, type RelayerOptions } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { PROGRAM, fixture } from "./fixtures.ts";
import { mockChain, publicOf, upload, freshMockUpload, type Outcome } from "./chain-mock.ts";

const dirs: string[] = [];
const temp = () => { const d = mkdtempSync(join(tmpdir(), "r3-stake-")); dirs.push(d); return new Journal(d); };
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });
const is = (code: string) => (e: unknown) => (e as { code?: string }).code === code;
const custom = (n: number) => ({ err: { InstructionError: [0, { Custom: n }] } });
const relayer = (kp: Keypair, c: ReturnType<typeof mockChain>, journal: Journal, extra: Partial<RelayerOptions> = {}) =>
  createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal, verify: async () => ({ public: publicOf() }), pollMs: 1, retryMs: 5, stepMs: 200, ...extra });

/** getV1Transaction goes over fetch to the RPC: answer it with the payer's balances for op 45. */
function stakeRpc(delta: number) {
  const real = globalThis.fetch;
  globalThis.fetch = (async (_u: unknown, init?: { body?: string }) => {
    const call = JSON.parse(String(init?.body ?? "{}"));
    if (call.method !== "getTransaction") return real(_u as string, init as RequestInit);
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { meta: { err: null, preBalances: [10_000_000, 0], postBalances: [10_000_000 + delta, 0] } } }));
  }) as typeof fetch;
  return () => { globalThis.fetch = real; };
}

test("D1: op 41 records the recipient unpayable: no op 42, op 45 at once, own code, stake checked, note stays locked", async () => {
  const kp = Keypair.generate(), journal = temp(), alerts: string[] = [];
  const c = mockChain(kp, () => "ok", { payout: "record" });
  const restore = stakeRpc(47_712_760);
  const r = await relayer(kp, c, journal, { onAlert: (a) => alerts.push(a.code) });
  try {
    const { body } = upload(kp);
    const { jobId } = await r.submit(body);
    await r.idle(jobId);
    const st = r.status(jobId);
    assert.equal(st.state, "failed");
    assert.equal(st.code, "RECIPIENT_UNPAYABLE");
    const ops = c.sends.map((s) => s.op);
    assert.ok(ops.includes(41) && !ops.includes(42), "op 42 is never sent after a recording op 41");
    assert.equal(ops.filter((o) => o === 45).length, 1, "the relayer sends op 45 itself");
    assert.ok(ops.indexOf(45) > ops.indexOf(41));
    assert.deepEqual(alerts, [], "the recipient's doing: no operator alert");
    assert.equal(journal.load()[0]!.meta.readmit, false);
    await assert.rejects(r.submit(body), is("RELAY_DUPLICATE"), "D7: the lock stays for a recipient-caused ending");
  } finally { r.close(); restore(); }
});

test("V7 B2: op 41 records a pause refusal: no op 42, op 45 at once (the stake comes back), PAUSE_REFUSED", async () => {
  const kp = Keypair.generate(), journal = temp();
  const c = mockChain(kp, () => "ok", { payout: "paused" });
  const restore = stakeRpc(47_712_760);
  const r = await relayer(kp, c, journal);
  try {
    const { jobId } = await r.submit(upload(kp).body);
    await r.idle(jobId);
    const st = r.status(jobId);
    assert.equal(st.state, "failed");
    assert.equal(st.code, "PAUSE_REFUSED");
    const ops = c.sends.map((s) => s.op);
    assert.ok(ops.includes(41) && !ops.includes(42), "op 42 is never sent after a pause-recording op 41");
    assert.equal(ops.filter((o) => o === 45).length, 1, "the relayer sends op 45 itself");
    assert.ok(ops.indexOf(45) > ops.indexOf(41));
  } finally { r.close(); restore(); }
});

test("V7 round 2 (reviewer SDK F3): a pause-refused reclaim whose stake did not come back is flagged STAKE_NOT_RETURNED", async () => {
  const kp = Keypair.generate(), journal = temp(), alerts: string[] = [];
  const c = mockChain(kp, () => "ok", { payout: "paused" });
  const restore = stakeRpc(-5_000);
  const r = await relayer(kp, c, journal, { onAlert: (a) => alerts.push(a.code) });
  try {
    const { jobId } = await r.submit(upload(kp).body);
    await r.idle(jobId);
    assert.equal(r.status(jobId).code, "STAKE_NOT_RETURNED");
    assert.ok(alerts.includes("STAKE_NOT_RETURNED"));
    assert.ok(c.sends.some((s) => s.op === 45), "the reclaim landed; only the stake check failed");
  } finally { r.close(); restore(); }
});

test("V7 round 2 (reviewer SDK F2): while the pool is paused (Config[180] = 1) a relayed exit is admitted and finishes", async () => {
  const kp = Keypair.generate(), journal = temp();
  const c = mockChain(kp);
  c.cfg[180] = 1;
  const r = await relayer(kp, c, journal);
  try {
    const { jobId } = await r.submit(upload(kp).body);
    await r.idle(jobId);
    assert.equal(r.status(jobId).state, "done", `paused exit ended ${r.status(jobId).code ?? ""}`);
    const ops = c.sends.map((s) => s.op);
    assert.ok(ops.includes(41) && ops.includes(42) && !ops.includes(45), "paid out (41, 42), never reclaimed");
  } finally { r.close(); }
});

test("V7 round 2 (reviewer SDK F2): while the pool is paused a fee-only transfer passes admission, as when open", async () => {
  // No fee-only proof fixture is bound to this PROGRAM's float, so admission (precheck) gets the statement directly:
  // the proof-bound recipient is the float and the amount is fee + 1.
  const kp = Keypair.generate(), c = mockChain(kp), b = fixture();
  const session = { ...upload(kp, b).session, kind: "transfer" as const };
  const st = { ...publicFromSetupInput(b.setupInput), pubSign: 0, recipient: floatPda(PROGRAM).toBytes(), pubAmount: c.cfg.readBigUInt64LE(104) + 1n };
  for (const paused of [0, 1, 2]) {
    c.cfg[180] = paused;
    const res = await precheck(c.connection, session, st, 1_120_560n);
    assert.equal(res.kind, "FeeOnly", `Config[180] = ${paused}`);
  }
});

test("D1: a recorded-unpayable reclaim whose stake did not come back is flagged, not reported as a clean ending", async () => {
  const kp = Keypair.generate(), journal = temp(), alerts: string[] = [];
  const c = mockChain(kp, () => "ok", { payout: "record" });
  const restore = stakeRpc(-5_000);
  const r = await relayer(kp, c, journal, { onAlert: (a) => alerts.push(a.code) });
  try {
    const { jobId } = await r.submit(upload(kp).body);
    await r.idle(jobId);
    assert.equal(r.status(jobId).code, "STAKE_NOT_RETURNED");
    assert.ok(alerts.includes("STAKE_NOT_RETURNED"));
  } finally { r.close(); restore(); }
});

test("D7: a relayer-caused failure (op 41 past the deadline, 168) is readmitted once the reclaim confirmed and the note is unspent", async () => {
  const kp = Keypair.generate(), journal = temp();
  const c = mockChain(kp, (op): Outcome => (op === 41 ? custom(168) : "ok"));
  const r = await relayer(kp, c, journal);
  try {
    const { body } = upload(kp);
    const { jobId } = await r.submit(body);
    await r.idle(jobId);
    assert.equal(r.status(jobId).state, "failed");
    assert.ok(c.sends.some((s) => s.op === 45));
    assert.equal(journal.load().find((j) => j.meta.id === jobId)!.meta.readmit, true);
    await assert.rejects(r.submit(body), is("RELAY_DUPLICATE"));
    const again = await r.submit(freshMockUpload(kp).body);
    assert.notEqual(again.jobId, jobId, "a new job for the same note");
  } finally { r.close(); }
});

test("D7: a recipient-caused refusal after birth (op 41 refused, 121) keeps the lock", async () => {
  const kp = Keypair.generate(), journal = temp();
  const c = mockChain(kp, (op): Outcome => (op === 41 ? custom(121) : "ok"));
  const r = await relayer(kp, c, journal);
  try {
    const { body } = upload(kp);
    const { jobId } = await r.submit(body);
    await r.idle(jobId);
    assert.equal(journal.load()[0]!.meta.readmit, false);
    await assert.rejects(r.submit(body), is("RELAY_DUPLICATE"));
  } finally { r.close(); }
});

test("D7: a relayer-caused failure whose note was spent meanwhile is not readmitted", async () => {
  const kp = Keypair.generate(), journal = temp();
  const c = mockChain(kp, (op): Outcome => (op === 41 ? custom(168) : "ok"));
  const { body, session } = upload(kp);
  // Op 45 lands; by then another session has paid the note (status 2, someone else).
  const send = c.connection.sendRawTransaction.bind(c.connection);
  c.connection.sendRawTransaction = async (raw, opts) => {
    const sig = await send(raw, opts);
    if (c.sends.at(-1)!.op === 45) {
      const nf = (await import("@redacted-usd/pool-sdk")).nullifierPda(PROGRAM, (await import("@redacted-usd/pool-sdk")).poolPda(PROGRAM), unhex(session.nullifierHashHex)).key;
      c.overrides.set(nf.toBase58(), c.account(Buffer.concat([Buffer.from([2]), Keypair.generate().publicKey.toBuffer()]), 1_120_560));
    }
    return sig;
  };
  const r = await relayer(kp, c, journal);
  try {
    const { jobId } = await r.submit(body);
    await r.idle(jobId);
    assert.equal(journal.load()[0]!.meta.readmit, false);
    await assert.rejects(r.submit(body), is("RELAY_DUPLICATE"));
  } finally { r.close(); }
});

test("D7: a birth refused at step 0 by 195 (exit below the rent floor) or 193 (born paid) is readmitted", async () => {
  for (const code of [195, 193]) {
    const kp = Keypair.generate(), journal = temp();
    const c = mockChain(kp, (op, n): Outcome => (op === 43 && n === 0 ? custom(code) : "ok"));
    const r = await relayer(kp, c, journal);
    try {
      const { body } = upload(kp);
      const { jobId } = await r.submit(body);
      await r.idle(jobId);
      assert.equal(r.status(jobId).state, "failed");
      assert.equal(r.status(jobId).code, code === 195 ? "EXIT_BELOW_RENT" : "BORN_PAID");
      assert.ok(!c.sends.some((s) => s.op === 45), "no session, no reclaim");
      await assert.rejects(r.submit(body), is("RELAY_DUPLICATE"));
      await r.submit(freshMockUpload(kp).body);
    } finally { r.close(); }
  }
});

test("deadline: once op 40 landed, a slow op 41 is retried until the deadline instead of being reclaimed after maxWaits", async () => {
  const kp = Keypair.generate(), journal = temp();
  // Op 41's first 6 broadcasts are dropped (never land); maxWaits 2 would end the job after 2 waits.
  const c = mockChain(kp, (op, n): Outcome => (op === 41 && n < 6 ? "drop" : "ok"));
  let height = 0;
  c.connection.getBlockHeight = async () => (height += 2000);
  const r = await relayer(kp, c, journal, { maxWaits: 2, stepMs: 20 });
  try {
    const { jobId } = await r.submit(upload(kp).body);
    await r.idle(jobId);
    assert.equal(r.status(jobId).state, "done");
    assert.ok(!c.sends.some((s) => s.op === 45), "never reclaimed before op 41 landed");
  } finally { r.close(); }
});

test("deadline: finalizing with fewer than OP41_MARGIN_SLOTS left raises DEADLINE_THIN and still finalizes", async () => {
  const kp = Keypair.generate(), journal = temp(), alerts: string[] = [];
  const c = mockChain(kp);
  const { body, session } = upload(kp);
  const sess = Buffer.alloc(SESSION_BYTES); sess.writeBigUInt64LE(0n, META_OFF - 8); sess.writeUInt16LE(120, DEADLINE_TAIL_OFF);
  c.overrides.set(rolePda(PROGRAM, kp.publicKey, unhex(session.digestHex), "session").key.toBase58(), c.account(sess));
  const r = await relayer(kp, c, journal, { onAlert: (a) => alerts.push(a.code) });
  try {
    const { jobId } = await r.submit(body);
    await r.idle(jobId);
    assert.ok(alerts.includes("DEADLINE_THIN"));
    assert.ok(c.sends.some((s) => s.op === 40));
    assert.equal(r.status(jobId).state, "done");
  } finally { r.close(); }
});
