import { test } from 'node:test';
import assert from 'node:assert/strict';
import { type PublicKey } from '@solana/web3.js';
import { readSpendRecovery, recoverSpend, newSpendRecord, planDigest, notetreePda } from '../src/index.ts';
import { rig, PROGRAM } from './r1-chain.ts';

// Real plan instruction bytes: recovery extracts the same proof root as reviewSession.
test('Amendment ring expiry: same finalized bank, absent accounts, no live signed bytes', async () => {
  const c = rig();
  c.session.recoveryRootCount = 1;
  c.connection.isBlockhashValid = async () => ({ context: { slot: 100 }, value: false });
  const record = { ...newSpendRecord({ id: 'expiry', route: 'relay', noteId: 'input', changeId: 'change', recipient: c.session.recipient!, pubAmount: '100', now: 1 }), state: 'SENDING' as const, planDigest: planDigest(c.session) };
  const o = { connection: c.connection, session: c.session, record, level: 'low' as const };
  const original = c.connection.getMultipleAccountsInfoAndContext.bind(c.connection);
  let reads = 0;
  c.connection.getMultipleAccountsInfoAndContext = (async (keys: PublicKey[], commitment: string) => {
    reads++;
    assert.equal(commitment, 'finalized');
    assert.deepEqual(keys.map(k => k.toBase58()), [c.nullifierKey, c.sessionKey, notetreePda(PROGRAM)].map(k => k.toBase58()));
    return original(keys, 'finalized');
  }) as typeof c.connection.getMultipleAccountsInfoAndContext;
  assert.equal((await readSpendRecovery(o)).state, 'unknown', 'root in ring stays locked');
  assert.equal(reads, 1);
  assert.match((await readSpendRecovery(o)).message, /unlocks after 256 newer deposits.*or when the relayer reports/);
  c.rollRing();
  assert.equal((await readSpendRecovery(o)).state, 'unspent', 'root out of ring releases absent spend');
  assert.equal((await recoverSpend(o, 'undo', 2)).state, 'ABANDONED');
  assert.equal((await recoverSpend(o, 'reprove', 2)).state, 'PLANNED');
  const signed = { ...c.session, txs: c.session.txs.map((t, i) => i ? t : { ...t, sent: { blockhash: '1'.repeat(32), rawB64: '', signature: 'test', lastValidBlockHeight: 2 } }) };
  assert.equal((await readSpendRecovery({ ...o, session: signed })).state, 'unknown', 'known signed bytes still live');
  c.setHeight(3);
  c.connection.isBlockhashValid = async () => ({ context: { slot: 100 }, value: true });
  assert.equal((await readSpendRecovery({ ...o, session: signed })).state, 'unknown', 'valid blockhash blocks expiry even past saved height');
  c.connection.isBlockhashValid = async () => ({ context: { slot: 100 }, value: false });
  assert.equal((await readSpendRecovery({ ...o, session: signed })).state, 'unspent');
  c.overrides.set(c.sessionKey.toBase58(), c.acct(Buffer.alloc(1)));
  assert.equal((await readSpendRecovery(o)).state, 'active', 'existing session keeps root pin');
  c.overrides.set(c.sessionKey.toBase58(), null);
  c.overrides.set(c.nullifierKey.toBase58(), c.acct(Buffer.from([1])));
  assert.notEqual((await readSpendRecovery(o)).state, 'unspent', 'nullifier presence blocks release');
  c.paidElsewhere();
  assert.equal((await readSpendRecovery(o)).state, 'spent-elsewhere');
  c.paidHere();
  assert.equal((await readSpendRecovery(o)).state, 'paid');
  c.overrides.set(c.nullifierKey.toBase58(), null);
  c.overrides.set(notetreePda(PROGRAM).toBase58(), null);
  assert.equal((await readSpendRecovery(o)).state, 'unknown', 'missing tree is not expiry evidence');
});
