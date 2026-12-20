import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Keypair } from '@solana/web3.js';
import { PoolError, httpTransport, planDigest, submitRelayUpload } from '@redacted-usd/pool-sdk';
import { createRelayer, relayErrorStatus } from '../src/service.ts';
import { Journal } from '../src/journal.ts';
import { PROGRAM, fixture } from './fixtures.ts';
import { mockChain, publicOf, upload } from './chain-mock.ts';
const code = (c: string) => (e: unknown) => e instanceof PoolError && e.code === c;
test('F1 duplicate adoption survives CLOSED, SPEND_OFF and program changes; CLOSED is HTTP 503', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'r8-relay-')), kp = Keypair.generate(), chain = mockChain(kp), journal = new Journal(dir), u = upload(kp);
  const first = await createRelayer({ connection: chain.connection, keypair: kp, programId: PROGRAM, journal, verify: async () => ({ public: publicOf() }), pollMs: 1 });
  const { jobId } = await first.submit(u.body); await first.idle(jobId); first.close();
  const second = await createRelayer({ connection: chain.connection, keypair: kp, programId: Keypair.generate().publicKey, journal, acceptSpends: false, verify: async () => { assert.fail('no new verification'); } });
  try {
    await assert.rejects(second.submit(u.body), e => e instanceof PoolError && e.code === 'RELAY_DUPLICATE' && e.details.jobId === jobId);
    second.close();
    await assert.rejects(second.submit(u.body), e => e instanceof PoolError && e.code === 'RELAY_DUPLICATE' && e.details.jobId === jobId && e.details.planDigest === planDigest(u.session));
    const transport = httpTransport((async (_url, init) => {
      try { return Response.json(await second.submit(new Uint8Array(init!.body as Uint8Array))); }
      catch (e) { assert.ok(e instanceof PoolError); return Response.json({ code: e.code, ...e.details }, { status: relayErrorStatus(e) }); }
    }) as typeof fetch);
    await assert.rejects(transport.submit('http://local.test/', upload(Keypair.generate()).body), code('RELAY_DUPLICATE'));
    await assert.rejects(transport.submit('http://local.test/', upload(kp, fixture(1)).body), e => { assert.ok(e instanceof PoolError && e.code === 'RELAY_CLOSED'); assert.equal(e.details.httpStatus, 503, 'CLOSED must be HTTP 503'); return true; });
  } finally { second.close(); rmSync(dir, { recursive: true, force: true }); }
});
test('B-L2 concurrent same-digest admission retries into adoption, no second job', { timeout: 5000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'r8-admit-')), kp = Keypair.generate(), c = mockChain(kp), journal = new Journal(dir), u = upload(kp);
  let release!: () => void, entered!: () => void;
  const gate = new Promise<void>(r => { release = r; }), seen = new Promise<void>(r => { entered = r; }); let verifies = 0;
  const relay = await createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal, verify: async () => { verifies++; entered(); await gate; return { public: publicOf() }; }, pollMs: 1 });
  try {
    const pending = relay.submit(u.body); await seen;
    let deadline: ReturnType<typeof setTimeout> | undefined;
    try {
      await assert.rejects(Promise.race([relay.submit(u.body), new Promise<never>((_, reject) => { deadline = setTimeout(() => reject(new Error('duplicate admission blocked behind verifier')), 1000); })]), e => e instanceof PoolError && e.code === 'RELAY_DUPLICATE' && e.details.planDigest === planDigest(u.session) && e.details.jobId === undefined);
    } finally { clearTimeout(deadline); }
    const adoption = submitRelayUpload({ submit: async (_base, bytes) => relay.submit(bytes), poll: async (_base, id) => relay.status(id) }, 'unused', u.body, planDigest(u.session));
    release(); const accepted = await pending; assert.deepEqual(await adoption, accepted); assert.equal(verifies, 1); await relay.idle(accepted.jobId);
  } finally { release(); relay.close(); rmSync(dir, { recursive: true, force: true }); }
});
test('B-L2 pruned same-digest tombstone has safe recovery status after restart', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'r8-prune-')), kp = Keypair.generate(), c = mockChain(kp), journal = new Journal(dir), u = upload(kp);
  const opts = { connection: c.connection, keypair: kp, programId: PROGRAM, journal, verify: async () => ({ public: publicOf() }), pollMs: 1 };
  const first = await createRelayer(opts); const { jobId } = await first.submit(u.body); await first.idle(jobId); first.close(); journal.prune(jobId);
  const second = await createRelayer(opts);
  try {
    await assert.rejects(second.submit(u.body), e => e instanceof PoolError && e.details.jobId === jobId);
    const st = second.status(jobId); assert.equal(st.state, 'waiting'); assert.equal(st.code, 'RELAY_ARCHIVED'); assert.equal(st.steps.length, u.session.txs.length);
    assert.equal(journal.load()[0]!.session, null);
  } finally { second.close(); rmSync(dir, { recursive: true, force: true }); }
});
