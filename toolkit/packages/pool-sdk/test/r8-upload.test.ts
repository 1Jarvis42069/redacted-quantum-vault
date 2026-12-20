import { test } from 'node:test';
import { SPEND_ENABLED } from "../src/anon.ts";
import assert from 'node:assert/strict';
import { Keypair } from '@solana/web3.js';
import { PoolError, submitRelayUpload, isDefinitiveUploadRefusal, emptyPlaintext, planDepositNote, confirmDeposit, planExit, abandonExit, encryptStore, decryptStore, recoveredSpendFile, newSpendRecord, runCli } from '../src/index.ts';
import { argvOf } from '../src/mcp.ts';
const code = (c: string) => (e: unknown) => e instanceof PoolError && e.code === c;
test('F1 classifier: bare/intermediary 400/403/429 and temporary 503 never prove refusal', () => {
  for (const httpStatus of [400, 403, 409, 429, 503]) assert.equal(isDefinitiveUploadRefusal(new PoolError('RELAY_HTTP', 'proxy', null, { httpStatus })), false);
  for (const c of ['RELAY_CLOSED', 'SPEND_OFF', 'RELAY_DUPLICATE']) assert.equal(isDefinitiveUploadRefusal(new PoolError(c, 'refused')), false);
  for (const c of ['FLOAT_SHORT', 'RELAY_BUSY']) assert.equal(isDefinitiveUploadRefusal(new PoolError(c, 'admission')), true);
});
test('B-L2 admission duplicate retries identical bytes into same-digest adoption; foreign digest refused', async () => {
  const bytes = new Uint8Array([1]); let posts = 0;
  assert.deepEqual(await submitRelayUpload({ submit: async (_base, sent) => {
    assert.equal(sent, bytes); posts++;
    if (posts === 1) throw new PoolError('RELAY_DUPLICATE', 'admitting', null, { planDigest: 'approved' });
    throw new PoolError('RELAY_DUPLICATE', 'adopt', null, { planDigest: 'approved', jobId: 'job' });
  }, poll: async () => { throw new Error('unused'); } }, '/api/pool/relay/', bytes, 'approved'), { jobId: 'job' });
  assert.equal(posts, 2);
  for (const jobId of [undefined, 'foreign']) await assert.rejects(submitRelayUpload({ submit: async () => { throw new PoolError('RELAY_DUPLICATE', 'other', null, { planDigest: 'other', jobId }); }, poll: async () => { throw new Error('unused'); } }, '/api/pool/relay/', bytes, 'approved'), code('RELAY_PLAN_CHANGED'));
  posts = 0;
  await assert.rejects(submitRelayUpload({ submit: async () => { posts++; throw new PoolError('RELAY_DUPLICATE', 'still admitting'); }, poll: async () => { throw new Error('unused'); } }, '/api/pool/relay/', bytes, 'approved'), code('RELAY_DUPLICATE'));
  assert.equal(posts, 3);
});
function planned() {
  const program = Keypair.generate().publicKey, payer = Keypair.generate().publicKey, recipient = Keypair.generate().publicKey;
  const dep = planDepositNote(emptyPlaintext(new Uint8Array(32)), { lamports: 1_000_000_000n, level: 'low', random: n => new Uint8Array(n).fill(7) });
  const ex = planExit(confirmDeposit(dep.plain, dep.note.id, 1), { noteId: dep.note.id, recipient, relayer: payer, toRecipient: 100_000_000n, programId: program, recordRentLamports: 414_575n, emptyAccountRentLamports: 329_600n, random: n => new Uint8Array(n).fill(8) });
  return { dep, ex };
}
test('B-L7 same saved plan abandoned on B retains encrypted change before birth and after payout', async () => {
  const { dep, ex } = planned(); const before = ex.plain.notes.find(n => n.id === ex.changeId)!;
  const reopened = await decryptStore(await encryptStore(abandonExit(ex.plain, dep.note.id, ex.changeId), 'test-only', { m: 1024, t: 1, p: 1 }), 'test-only');
  assert.ok(JSON.stringify(reopened.notes.find(n => n.id === ex.changeId)) === JSON.stringify(before), "encrypted change retained");
  assert.equal((reopened.notes.find(n => n.id === dep.note.id) as { state?: string }).state, 'change-planned');
  assert.throws(() => abandonExit(ex.plain, dep.note.id, dep.note.id), code('BAD_PROGRESS'));
  const record = newSpendRecord({ id: 'r8', route: 'relay', noteId: dep.note.id, changeId: ex.changeId, recipient: '', pubAmount: '1', now: 1 });
  const paid = recoveredSpendFile(ex.plain, record, { nullifierHashHex: ex.intent.nullifierHash } as any, 'spent-elsewhere');
  assert.ok(JSON.stringify(paid.notes.find(n => n.id === ex.changeId)) === JSON.stringify(before), "paid recovery retains output material");
  assert.equal((paid.notes.find(n => n.id === dep.note.id) as { state?: string }).state, 'spent');
});
test('B-L7 CLI and MCP anon-abandon preserve both seeds and never claim unspent', async () => {
  for (const surface of ['cli', 'mcp'] as const) {
    const { dep, ex } = planned(); let saved = await encryptStore(ex.plain, 'test-only', { m: 1024, t: 1, p: 1 }); let output = '';
    const args = { store: 'store', note: dep.note.id, change: ex.changeId, cluster: 'localnet', 'argon-m': 1024, 'argon-t': 1, 'argon-p': 1 };
    const argv = surface === 'mcp' ? argvOf('anon-abandon', args) : ['anon-abandon', ...Object.entries(args).flatMap(([k, v]) => [`--${k}`, String(v)])];
    assert.equal(await runCli(argv, { surface, stdout: s => { output = s; }, stderr: () => {}, env: { POOL_PASSPHRASE: 'test-only' }, readFile: () => saved, writeFile: (_p, b) => { saved = b; }, randomBytes: n => new Uint8Array(n) }), 0);
    assert.equal(JSON.parse(output).state, 'change-planned');
    assert.match(JSON.parse(output).message, /spend-recover/);
    assert.ok(JSON.stringify((await decryptStore(saved, 'test-only')).notes) === JSON.stringify(ex.plain.notes), 'both encrypted records retained');
  }
});

import { encodeSession, padUpload, planDigest, type SessionFile } from '../src/index.ts';
test('F1/B-L2/B-L3 CLI and MCP resubmit durably, genesis-gate POST (mainnet switch off here), and adopt same-digest admission', async (t) => {
  // Spends are ON for mainnet-beta since launch (2026-12-20). This test keeps checking the fail-closed path: switch off here, restored after.
  const wasOn = SPEND_ENABLED["mainnet-beta"]; SPEND_ENABLED["mainnet-beta"] = false; t.after(() => { SPEND_ENABLED["mainnet-beta"] = wasOn; });
  for (const surface of ['cli', 'mcp'] as const) {
    for (const mode of ['lost-then-403', 'adopt', 'mainnet', 'foreign', 'abandoned'] as const) {
      const s: SessionFile = { v: 1, kind: 'withdraw', programId: Keypair.generate().publicKey.toBase58(), payer: Keypair.generate().publicKey.toBase58(), recipient: Keypair.generate().publicKey.toBase58(), digestHex: 'ab'.repeat(32), nullifierHashHex: 'cd'.repeat(32), warnings: [], protocolFeeLamports: 0, denom: 'SOL', txs: [{ wave: 0, lane: 0, ixs: [], signature: null, sent: null, cuLimit: null, heapBytes: null }] };
      const digest = planDigest(s);
      const p = { ...newSpendRecord({ id: 'upload', route: 'relay', noteId: 'input', changeId: 'output', recipient: s.recipient, pubAmount: '1', now: 1 }), state: mode === 'abandoned' ? 'ABANDONED' : 'SENDING', planDigest: digest };
      const enc = (o: unknown) => new TextEncoder().encode(JSON.stringify(o));
      const files = new Map([['record', enc(p)], ['session', new TextEncoder().encode(encodeSession(s))], ['upload', padUpload({ v: 1, kind: s.kind, programId: s.programId, relayer: s.payer, recipient: s.recipient, planDigest: digest, publicBin: new Uint8Array(0), setupInput: new Uint8Array(0), queries: [] })]]);
      let output = '', posts = 0;
      const deps = { surface, stdout: (v: string) => { output = v; }, stderr: () => {}, env: {}, readFile: (p: string) => files.get(p)!, writeFile: (p: string, b: Uint8Array) => { files.set(p, b); }, randomBytes: (n: number) => new Uint8Array(n), spendEnv: { onionUrl: `http://${'a'.repeat(56)}.onion/`, fetchImpl: (async (url, init) => {
        if (String(url).endsWith('/v1/rpc')) {
          const req = JSON.parse(String(init?.body));
          const result = req.method === 'getGenesisHash' ? (mode === 'mainnet' ? '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d' : '11111111111111111111111111111111') : { context: { slot: 1 }, value: [null, null] };
          return Response.json({ jsonrpc: '2.0', id: req.id, result });
        }
        if (init?.method === 'GET') return Response.json({ state: 'waiting', steps: [null] });
        posts++;
        if (mode === "mainnet") assert.fail("no POST on disabled genesis");
        assert.equal(JSON.parse(new TextDecoder().decode(files.get('out')!)).state, 'SENDING', 'attempt marker saved before POST');
        if (mode === 'lost-then-403') { if (posts === 1) throw new Error('accepted but reply lost'); return new Response('proxy refused', { status: 403 }); }
        return Response.json({ code: 'RELAY_DUPLICATE', planDigest: mode === 'foreign' ? 'other' : digest, ...(posts > 1 || mode === 'foreign' ? { jobId: 'job' } : {}) }, { status: 409 });
      }) as typeof fetch } };
      const args = { 'record-file': 'record', 'session-file': 'session', 'upload-file': 'upload', 'session-out': 'saved-session', rpc: 'http://127.0.0.1:1', level: 'medium', action: 'reprove', out: 'out' };
      const argv = surface === 'mcp' ? argvOf('spend-recover', args) : ['spend-recover', ...Object.entries(args).flatMap(([k, v]) => [`--${k}`, v])];
      assert.equal(await runCli(argv, deps), 1);
      if (mode === 'abandoned') { assert.equal(posts, 0); assert.equal(JSON.parse(output).error.code, 'BAD_PROGRESS'); }
      if (mode === 'mainnet') { assert.equal(posts, 0, 'no POST on disabled genesis'); assert.equal(JSON.parse(output).error.code, 'SPEND_OFF'); }
      if (mode === 'foreign') assert.equal(JSON.parse(output).error.code, 'RELAY_PLAN_CHANGED');
      if (mode === 'adopt') { assert.equal(posts, 2); assert.equal(JSON.parse(new TextDecoder().decode(files.get('out')!)).jobId, 'job'); }
      if (mode === 'lost-then-403') {
        assert.equal(await runCli(argv, deps), 1);
        assert.equal(JSON.parse(new TextDecoder().decode(files.get('out')!)).state, 'SENDING');
        const status = argvOf('spend-status', { 'record-file': 'out', 'session-file': 'saved-session', rpc: args.rpc, level: args.level });
        assert.equal(await runCli(status, deps), 0); assert.equal(JSON.parse(output).state, 'unknown');
      }
    }
  }
});

import { relaySend } from '../src/relay.ts';
import type { Connection } from '@solana/web3.js';
test('B-L3 SDK known-job follow stays readable with the spend switch off', async () => {
  const s: SessionFile = { v: 1, kind: 'withdraw', programId: Keypair.generate().publicKey.toBase58(), payer: Keypair.generate().publicKey.toBase58(), recipient: Keypair.generate().publicKey.toBase58(), digestHex: 'ab'.repeat(32), nullifierHashHex: 'cd'.repeat(32), warnings: [], protocolFeeLamports: 0, denom: 'SOL', txs: [{ wave: 0, lane: 0, ixs: [], signature: null, sent: null, cuLimit: null, heapBytes: null }] };
  s.relay = { jobId: 'job', planDigest: planDigest(s) };
  const direct = { getGenesisHash: async () => { assert.fail('read-only follow must not gate on genesis'); } } as unknown as Connection;
  const out = await relaySend({ session: s, connection: direct, cluster: 'mainnet-beta', shown: null as never, review: { level: 'medium', spendEnv: { surface: 'site' } }, config: { siteUrl: '/api/pool/relay/', relayer: new (await import('@solana/web3.js')).PublicKey(s.payer) }, transport: { submit: async () => { assert.fail('no resubmit'); return { jobId: 'unused' }; }, poll: async () => ({ state: 'waiting', steps: [null] }) }, bundle: { publicBin: new Uint8Array(0), setupInput: new Uint8Array(0), queries: [] }, save: () => {} });
  assert.equal(out.status, 'waiting');
});

test('Amendment CLI/MCP anon-abandon releases only a matching unsent record', async () => {
  for (const surface of ['cli', 'mcp'] as const) for (const state of ['PLANNED', 'PROVED', 'REVIEWED', 'UPLOAD_SAVED', 'SENDING', 'JOB', 'STEPS', 'INVALID', 'mismatch']) {
    const { dep, ex } = planned();
    let saved = await encryptStore(ex.plain, 'test-only', { m: 1024, t: 1, p: 1 }); let output = '';
    const record = { ...newSpendRecord({ id: 'r8', route: 'relay', noteId: dep.note.id, changeId: ex.changeId, recipient: '', pubAmount: '1', now: 1 }), state, ...(state === 'mismatch' ? { noteId: 'other' } : {}) };
    const args = { store: 'store', note: dep.note.id, change: ex.changeId, 'record-file': 'record', cluster: 'localnet', 'argon-m': 1024, 'argon-t': 1, 'argon-p': 1 };
    const argv = surface === 'mcp' ? argvOf('anon-abandon', args) : ['anon-abandon', ...Object.entries(args).flatMap(([k, v]) => [`--${k}`, String(v)])];
    const safe = ['PLANNED', 'PROVED', 'REVIEWED', 'UPLOAD_SAVED'].includes(state);
    assert.equal(await runCli(argv, { surface, stdout: s => { output = s; }, stderr: () => {}, env: { POOL_PASSPHRASE: 'test-only' }, readFile: p => p === 'record' ? new TextEncoder().encode(JSON.stringify(record)) : saved, writeFile: (_p, b) => { saved = b; }, randomBytes: n => new Uint8Array(n) }), safe ? 0 : 1);
    const reopened = await decryptStore(saved, 'test-only');
    assert.equal((reopened.notes.find(n => n.id === dep.note.id) as { state?: string }).state, safe ? 'unspent' : 'change-planned');
    assert.ok(reopened.notes.find(n => n.id === ex.changeId)?.seedHex === ex.plain.notes.find(n => n.id === ex.changeId)?.seedHex, 'encrypted change retained');
    if (safe) assert.equal(JSON.parse(output).state, 'unspent');
    else if (state !== 'mismatch') assert.match(JSON.parse(output).error.message, /spend-recover/);
    else assert.equal(JSON.parse(output).error.code, 'BAD_PROGRESS');
  }
});
