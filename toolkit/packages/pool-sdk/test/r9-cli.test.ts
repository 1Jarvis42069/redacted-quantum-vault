import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PublicKey } from '@solana/web3.js';
import { runCli, newSpendRecord, planDigest, encodeSession, notetreePda, NoteTree, encodeSnapshot, emptyRootLimbs } from '../src/index.ts';
import { argvOf } from '../src/mcp.ts';
import { rig, PROGRAM } from './r1-chain.ts';

test('M1 CLI/MCP: forgotten or unreachable status falls back to finalized chain, never absence alone', async () => {
  for (const surface of ['cli', 'mcp'] as const) for (const mode of ['gone', 'down'] as const) {
    const c = rig();
    c.session.recoveryRootCount = 1;
    c.session.relay = { jobId: 'job', planDigest: planDigest(c.session) };
    const record = { ...newSpendRecord({ id: 'r9', route: 'relay', noteId: 'input', changeId: 'change', recipient: c.session.recipient, pubAmount: '1', now: 1 }), state: 'JOB', jobId: 'job', planDigest: planDigest(c.session) };
    const files = new Map<string, Uint8Array>([['record', new TextEncoder().encode(JSON.stringify(record))], ['session', new TextEncoder().encode(encodeSession(c.session))]]);
    let output = '', reads = 0;
    const deps = { surface, stdout: (s: string) => { output = s; }, stderr: () => {}, env: {},
      readFile: (p: string) => files.get(p)!, writeFile: (p: string, b: Uint8Array) => { files.set(p, b); }, randomBytes: (n: number) => new Uint8Array(n),
      spendEnv: { onionUrl: `http://${'a'.repeat(56)}.onion/`, fetchImpl: (async (url, init) => {
        if (!String(url).endsWith('/v1/rpc')) {
          if (mode === 'down') throw new TypeError('fetch failed');
          return Response.json({ code: 'RELAY_NO_JOB' }, { status: 404 });
        }
        const req = JSON.parse(String(init?.body));
        assert.equal(req.method, 'getMultipleAccounts');
        assert.equal(req.params[1].commitment, 'finalized'); reads++;
        const got = await c.connection.getMultipleAccountsInfoAndContext(req.params[0].map((s: string) => new PublicKey(s)), 'finalized');
        return Response.json({ jsonrpc: '2.0', id: req.id, result: { context: got.context, value: got.value.map(a => a && ({ ...a, owner: a.owner.toBase58(), data: [a.data.toString('base64'), 'base64'] })) } });
      }) as typeof fetch } };
    const args = { 'record-file': 'record', 'session-file': 'session', rpc: 'http://127.0.0.1:1', level: 'medium' };
    const status = argvOf('spend-status', args);
    assert.equal(await runCli(status, deps), 0);
    assert.equal(JSON.parse(output).state, 'unknown');
    c.rollRing();
    assert.equal(await runCli(status, deps), 0);
    assert.equal(JSON.parse(output).state, 'unspent');
    const recover = argvOf('spend-recover', { ...args, action: 'reprove', out: 'out' });
    assert.equal(await runCli(recover, deps), 0);
    assert.equal(JSON.parse(output).state, 'PLANNED');
    c.paidHere();
    assert.equal(await runCli(status, deps), 0);
    assert.equal(JSON.parse(output).state, 'paid');
    assert.ok(reads >= 5);
  }
});

test('L2 CLI/MCP planning persists the observed root count alongside the approved session', async () => {
  for (const surface of ['cli', 'mcp'] as const) {
    const c = rig();
    // Offline planning wiring only: replace the public root with the real empty-tree root.
    // The altered proof is never sent or represented as a valid native proof.
    const publicBin = c.f.publicBin.slice(), setupInput = c.f.setupInput.slice();
    emptyRootLimbs().forEach((v, i) => {
      new DataView(publicBin.buffer).setBigUint64(i * 8, BigInt(v), true);
      new DataView(setupInput.buffer).setUint32(setupInput.length - 196 + i * 4, v, true);
    });
    const files = new Map<string, Uint8Array>([['pub', publicBin], ['setup', setupInput]]);
    const tree = NoteTree.fromLeaves([]).encodeAccount();
    files.set('tree', tree);
    files.set('snapshot', new TextEncoder().encode(encodeSnapshot({ cluster: 'localnet', programId: PROGRAM, slot: 1, account: tree, leaves: [] })));
    c.f.queries.forEach((q, i) => files.set(i < 5 ? `q/cap/tree-${i}.bin` : `q/capped/query-${String(i - 5).padStart(2, '0')}.bin`, q));
    let output = '';
    const args = { program: PROGRAM.toBase58(), recipient: c.session.recipient, relayer: c.session.payer, level: 'medium', cluster: 'localnet',
      'public-bin': 'pub', 'setup-input': 'setup', 'queries-dir': 'q', 'snapshot-file': 'snapshot', 'notetree-file': 'tree', 'session-out': 'session', 'upload-out': 'upload' };
    assert.equal(await runCli(argvOf('withdraw', args), { surface, stdout: s => { output = s; }, stderr: () => {}, env: {},
      readFile: p => files.get(p)!, writeFile: (p, b) => { files.set(p, b); }, randomBytes: n => new Uint8Array(n) }), 0, 'offline plan succeeds');
    const session = JSON.parse(new TextDecoder().decode(files.get('session')!));
    assert.equal(session.recoveryRootCount, 1);
    assert.equal(session.recoveryRootCount, 1);
    assert.equal(planDigest(session), JSON.parse(output).planDigest);
    // A raw tree file alone has not established the root's position by replaying leaves:
    // refused on the relay route (M1), and never trusted as an anchor on the direct route.
    const { 'snapshot-file': omitted, ...rawOnly } = args;
    assert.equal(await runCli(argvOf('withdraw', rawOnly), { surface, stdout: s => { output = s; }, stderr: () => {}, env: {},
      readFile: p => files.get(p)!, writeFile: (p, b) => { files.set(p, b); }, randomBytes: n => new Uint8Array(n) }), 1);
    assert.equal(JSON.parse(output).error.code, 'NEED_ROOT_ANCHOR');
    const { relayer: _r, 'upload-out': _u, ...lowRawOnly } = rawOnly;
    assert.equal(await runCli(argvOf('withdraw', { ...lowRawOnly, level: 'low', payer: c.session.payer, capped: true, 'session-out': 'session-low' }), { surface, stdout: s => { output = s; }, stderr: () => {}, env: {},
      readFile: p => files.get(p)!, writeFile: (p, b) => { files.set(p, b); }, randomBytes: n => new Uint8Array(n) }), 0);
    assert.equal(JSON.parse(new TextDecoder().decode(files.get('session-low')!)).recoveryRootCount, undefined);
  }
});
