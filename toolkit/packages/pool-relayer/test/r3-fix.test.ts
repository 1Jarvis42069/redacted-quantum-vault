// r3 fix (reviewer-B D2, case A2-drain): admission must not count a balance the recipient's holder can move away.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Keypair, PublicKey, SystemProgram } from '@solana/web3.js';
import { precheck } from '../src/admission.ts';
import { publicFromSetupInput } from '@redacted-usd/pool-sdk';
import { fixture } from './fixtures.ts';
import { mockChain, upload } from './chain-mock.ts';

const is = (code: string) => (e: any) => e.code === code;
test('B3-D2 A2-drain: a pre-funded recipient does not lift a small exit over the rent rule', async () => {
  const kp = Keypair.generate(), c = mockChain(kp), { session } = upload(kp), st = publicFromSetupInput(fixture().setupInput);
  // The minimum relayed exit (fee + K max) to a recipient holding 1,000,000 that it can drain after admission.
  c.overrides.set(new PublicKey(st.recipient).toBase58(), c.account(Buffer.alloc(0), 1_000_000, SystemProgram.programId));
  await assert.rejects(precheck(c.connection, session, { ...st, pubAmount: 1_700_560n }, 1120560n), is('DESTINATION_BELOW_RENT'));
  assert.equal(c.sends.length, 0, 'nothing is sent and no stake is posted');
});
