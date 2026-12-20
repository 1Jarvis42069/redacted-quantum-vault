import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PublicKey } from '@solana/web3.js';
import { planExitWithLiveRent } from '../scripts/localnet-exit-rent.ts';
import { argvOf, runCli, emptyPlaintext, planDepositNote, confirmDeposit, encryptStore, validateRelayRpcRequest } from '../src/index.ts';

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const program = pk(11), recipient = pk(21), relayer = pk(31);
const random = (n: number) => new Uint8Array(n).fill(7);
const dep = planDepositNote(emptyPlaintext(new Uint8Array(32).fill(8)), { lamports: 1_000_000_000n, level: 'low', random });
const plain = confirmDeposit(dep.plain, dep.note.id, 1);

for (const rate of [6960 * 2, 2575]) {
  test(`r16 lows2 [${rate}]: fault harness plans use both live exemptions`, async () => {
    const reads: number[] = [];
    const plan = await planExitWithLiveRent({ async getMinimumBalanceForRentExemption(bytes) {
      reads.push(bytes); return (128 + bytes) * rate;
    } }, plain, { noteId: dep.note.id, recipient, relayer, programId: program, toRecipient: 50_000_000n, random });
    assert.deepEqual(reads.sort((a, b) => a - b), [0, 33]);
    assert.equal(plan.split.costMax, BigInt(161 * rate) + 480_000n);
    assert.equal(plan.split.change, 1_000_000_000n - 50_000_000n - plan.split.costMax - 100_000n);
    // Every W8 call goes through this tested wrapper, including the two race plans.
    const source = readFileSync(new URL('../scripts/localnet-fault-w8.ts', import.meta.url), 'utf8');
    assert.equal((source.match(/await planExitWithLiveRent\(conn,/g) ?? []).length, 7);
    assert.doesNotMatch(source, /\bplanExit\(/);
  });

  for (const surface of ['cli', 'mcp'] as const) {
    test(`r16 lows2 [${rate}] ${surface}: anon-exit/credit rent follows level and onion transport, never direct fallback`, async () => {
      const onion = `http://${'a'.repeat(56)}.onion/`;
      const originalFetch = globalThis.fetch;
      let directReads = 0;
      // A direct network path is intercepted so this test never opens a socket.
      globalThis.fetch = (async (_url, init) => {
        directReads++;
        const req = JSON.parse(String(init?.body));
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: (128 + req.params[0]) * rate }));
      }) as typeof fetch;
      try {
        for (const cmd of ['anon-exit', 'anon-credit'] as const) {
          for (const level of ['low', 'medium', 'high', 'ultra'] as const) {
            for (const fail of [false, true]) {
              if (level === 'low' && fail) continue;
              const reads: number[] = [], writes: string[] = [];
              let output = '';
              const argv = argvOf(cmd, {
                store: '/s', note: dep.note.id, ...(cmd === 'anon-exit' ? { recipient: recipient.toBase58(), 'recipient-account-file': '/acct' } : { issuer: recipient.toBase58(), memo: 'rq1:' + 'ab'.repeat(32) }), relayer: relayer.toBase58(), lamports: '50000000',
                program: program.toBase58(), 'intent-out': '/i', rpc: 'http://127.0.0.1:18899', ...(cmd === 'anon-exit' ? { level, 'argon-m': '32', 'argon-t': '1', 'argon-p': '1' } : {}),
              });
              const levelPlain = { ...plain, notes: plain.notes.map(n => ({ ...n, level })) };
              const levelBytes = await encryptStore(levelPlain, 'pw', { m: 32, t: 1, p: 1 });
              const before = directReads;
              const lowReads: number[] = [];
              const code = await runCli(argv, {
                // deps.rpc is injected at every level (reviewer lows2 Low); only Low may use it.
                rpc: () => async (_method: string, params: unknown[]) => { lowReads.push(Number(params[0])); return (128 + Number(params[0])) * rate; },
                stdout: l => { output = l; }, stderr() {}, env: { POOL_PASSPHRASE: 'pw' }, surface,
                readFile: p => p === '/s' ? levelBytes : new TextEncoder().encode('null'),
                writeFile: p => { writes.push(p); }, randomBytes: random,
                spendEnv: { onionUrl: onion, fetchImpl: (async (url, init) => {
                  assert.equal(String(url), `${onion}v1/rpc`);
                  const req = JSON.parse(String(init?.body));
                  assert.equal(req.method, 'getMinimumBalanceForRentExemption');
                  reads.push(req.params[0]);
                  if (fail) throw new Error('Tor unavailable');
                  return new Response(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: (128 + req.params[0]) * rate }));
                }) as typeof fetch },
              });
              assert.equal(code, fail ? 1 : 0, output);
              if (level === 'low') {
                assert.deepEqual(lowReads, [33, 0]);
                assert.equal(directReads, before);
                assert.deepEqual(reads, []);
              } else {
                assert.equal(directReads, before, 'Tor-selected rent never reaches direct fetch');
                assert.deepEqual(lowReads, [], 'an injected deps.rpc is never used at Medium+');
                assert.deepEqual(reads, fail ? [33] : [33, 0]);
              }
              if (fail) assert.deepEqual(writes, []);
              else assert.equal(JSON.parse(output).split.costMax, String(161 * rate + 480_000));
            }
          }
        }
      } finally { globalThis.fetch = originalFetch; }
    });
  }
}

test('r16 lows2: rent read door bounds account sizes and config shape', () => {
  const check = (params: unknown) => validateRelayRpcRequest(JSON.stringify({ method: 'getMinimumBalanceForRentExemption', params })).ok;
  for (const size of [0, 33, 165, 10_485_760]) assert.equal(check([size, { commitment: 'confirmed' }]), true);
  for (const params of [[], [-1], [1.5], [10_485_761], ['33'], [33, null], [33, []], [33, {}, 1]]) assert.equal(check(params), false, JSON.stringify(params));
});
