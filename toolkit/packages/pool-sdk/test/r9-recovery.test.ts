import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PublicKey, SystemProgram } from '@solana/web3.js';
import { PoolError, readSpendRecovery, recoverSpend, newSpendRecord, planDigest, notetreePda } from '../src/index.ts';
import { rig, PROGRAM } from './r1-chain.ts';
const code = (c: string) => (e: unknown) => e instanceof PoolError && e.code === c;
const mk = () => {
  const c = rig();
  c.connection.isBlockhashValid = async () => ({ context: { slot: 100 }, value: false });
  const record = { ...newSpendRecord({ id: 'x', route: 'relay', noteId: 'input', changeId: 'change', recipient: c.session.recipient!, pubAmount: '100', now: 1 }), state: 'JOB' as const, planDigest: planDigest(c.session), jobId: 'job' };
  const failed = { state: 'failed' as const, steps: c.session.txs.map(() => null), code: 'RELAY_FAILED' };
  return { c, o: { connection: c.connection, session: c.session, record, level: 'low' as const, relayStatus: failed } };
};
const dust = (c: ReturnType<typeof rig>) => ({ ...c.acct(Buffer.alloc(0), 890_880), owner: SystemProgram.programId });

test('R9-F1-C: 0.00089 SOL sent to the nullifier PDA or the session PDA (system-owned, no data) cannot lock recovery', async () => {
  for (const which of ['nullifier', 'session'] as const) {
    const { c, o } = mk();
    assert.equal((await readSpendRecovery(o)).state, 'unspent', 'baseline: terminal failed job, nothing on chain');
    c.overrides.set((which === 'nullifier' ? c.nullifierKey : c.sessionKey).toBase58(), dust(c) as never);
    const st = await readSpendRecovery(o);

    assert.equal(st.state, 'unspent');
    assert.equal(st.sessionExists, false);
    c.rollRing();
    assert.equal((await readSpendRecovery(o)).state, 'unspent');
    assert.equal((await recoverSpend(o, 'undo', 2)).state, 'ABANDONED');
    assert.equal((await recoverSpend(o, 'reprove', 2)).state, 'PLANNED');
  }
});

test('R9-F1-D: a tree state OLDER than the proof root (lagging RPC node) cannot unlock a live upload', async () => {
  const { c, o } = mk();
  o.session.recoveryRootCount = 20;
  const live = { ...o, relayStatus: undefined, record: { ...o.record, state: 'SENDING' as const, jobId: undefined } };
  assert.equal((await readSpendRecovery(live)).state, 'unknown', 'root in ring: locked');
  // The same account as a node that has not yet replayed the append that created this root: only the empty-tree root.
  const old = Buffer.alloc(10240); old[0] = 1; old[1] = 20; old.writeUInt16LE(256, 2); old.writeUInt32LE(1, 12); old.fill(0x11, 784, 784 + 36);
  c.overrides.set(notetreePda(PROGRAM).toBase58(), c.acct(old));
  const st = await readSpendRecovery(live);

  assert.equal(st.state, 'unknown');
});


test('L2 root anchor: observed count, lagging count, current expired root, and legacy sessions', async () => {
  const { c, o } = mk();
  const { anchorRecoveryRoot, encodeSession, decodeSession } = await import('../src/index.ts');
  const tree = (await c.connection.getMultipleAccountsInfoAndContext([notetreePda(PROGRAM)], 'confirmed')).value[0]!;
  anchorRecoveryRoot(o.session, tree.data);
  assert.equal(decodeSession(encodeSession(o.session)).recoveryRootCount, 1);
  const live = { ...o, relayStatus: undefined };
  c.rollRing();
  assert.equal((await readSpendRecovery(live)).state, 'unspent');
  o.session.recoveryRootCount = 2;
  assert.equal((await readSpendRecovery(live)).state, 'unknown');
  delete o.session.recoveryRootCount;
  assert.equal((await readSpendRecovery(live)).state, 'unknown', 'legacy absence has no age evidence');
  assert.match((await readSpendRecovery(live)).message, /no saved proof-root observation/);
});
test('L6 failed status from a different saved job never releases input', async () => {
  const { o } = mk();
  o.session.relay = { jobId: 'another-job', planDigest: planDigest(o.session) };
  assert.equal((await readSpendRecovery(o)).state, 'unknown');
  await assert.rejects(recoverSpend(o, 'undo', 2), code('SPEND_IN_FLIGHT'));
});

test('M1 SDK follow falls back to chain truth on forgotten or unreachable jobs', async () => {
  const { relayFollow } = await import('../src/index.ts');
  for (const error of [new PoolError('RELAY_NO_JOB', 'pruned'), new TypeError('fetch failed')]) {
    const { c, o } = mk();
    c.session.relay = { jobId: 'job', planDigest: planDigest(c.session) };
    c.session.recoveryRootCount = 1;
    const follow = () => relayFollow({ config: { siteUrl: '/api/pool/relay/', relayer: new PublicKey(c.session.payer) }, session: c.session,
      connection: c.connection, level: 'low', transport: { submit: async () => { assert.fail('read only'); }, poll: async () => { throw error; } }, save: () => {} }).catch(() => assert.fail('poll failure must fall back to chain recovery'));
    assert.equal((await follow()).status, 'waiting');
    assert.equal((await readSpendRecovery({ ...o, relayStatus: undefined })).state, 'unknown');
    c.rollRing();
    assert.equal((await follow()).status, 'waiting', 'unspent still needs explicit recovery');
    const unknownRelay = { ...o, relayStatus: undefined };
    assert.equal((await recoverSpend(unknownRelay, 'undo', 2)).state, 'ABANDONED');
    assert.equal((await recoverSpend(unknownRelay, 'reprove', 2)).state, 'PLANNED');
    c.paidElsewhere();
    assert.equal((await recoverSpend(unknownRelay, 'spent-elsewhere', 2)).state, 'CONFIRMED');
    c.overrides.set(c.sessionKey.toBase58(), dust(c));
    assert.equal((await recoverSpend(unknownRelay, 'spent-elsewhere', 2)).state, 'CONFIRMED', 'dusted session does not block foreign-paid close');
    c.paidHere();
    assert.equal((await follow()).status, 'done');
  }
});

test('L2 review observes and serializes the root anchor without changing the approved digest', async () => {
  const { c } = mk();
  const { reviewSession, encodeSession, decodeSession } = await import('../src/index.ts');
  const digest = planDigest(c.session);
  await reviewSession({ connection: c.connection, session: c.session, level: 'low' });
  assert.equal(decodeSession(encodeSession(c.session)).recoveryRootCount, 1);
  assert.equal(planDigest(c.session), digest);
});
