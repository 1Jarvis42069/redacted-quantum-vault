// reviewer re-check 12-11 L1/L2 (fake chain reader from reviewer's own script, with the pocket's lamports tracked too):
// partial RPC data and a pocket gain the walk did not count fail closed; the walk does not end blind at its stop point.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey } from "@solana/web3.js";
import { pocketPaymentsInWindow, type HistoryReader, type RawTx } from "../src/pockets.ts";

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const enc = (b: Uint8Array) => { let n = 0n; for (const x of b) n = n * 256n + BigInt(x); let s = ""; while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; } for (const x of b) { if (x) break; s = "1" + s; } return s; };
const SYS = "11111111111111111111111111111111";
const vault = Keypair.generate().publicKey, A = Keypair.generate().publicKey, OTHER_PROG = Keypair.generate().publicKey.toBase58();
const xfer = (l: bigint) => { const d = new Uint8Array(12); d[0] = 2; new DataView(d.buffer).setBigUint64(4, l, true); return enc(d); };
const NOW = 1_800_000_000, H = 3600, S = 1_000_000_000n;
type Ev = { sig: string; time: number; lamports?: bigint; inner?: "null" | "top"; err?: boolean; deposit?: bigint;
  /** lamports the pocket gains beyond the transfer (e.g. SOL through another program); negative = it paid the fee */ extra?: bigint;
  /** the transfer goes through another program, not System */ viaOther?: boolean; /** an account index past the keys */ badIndex?: boolean };
/** Events oldest first; a consistent lamport chain for the vault and for pocket A. */
function mk(events: Ev[]) {
  let bal = 0n, pbal = 5n * S; const txs = new Map<string, RawTx>(); const sigs: { signature: string; slot: number; blockTime: number; err: unknown }[] = [];
  events.forEach((e, i) => {
    const pre = bal, ppre = pbal;
    if (!e.err) { bal += e.deposit ?? 0n; bal -= e.lamports ?? 0n; pbal += (e.lamports ?? 0n) + (e.extra ?? 0n); }
    const keys = [vault.toBase58(), A.toBase58(), SYS, OTHER_PROG];
    const ix = { programIdIndex: e.viaOther ? 3 : 2, accounts: [0, e.badIndex ? 9 : 1], data: xfer(e.lamports ?? 0n) };
    const has = !!e.lamports;
    txs.set(e.sig, { slot: 100 + i, meta: { err: e.err ? {} : null, preBalances: [Number(pre), Number(ppre), 1, 1], postBalances: [Number(bal), Number(pbal), 1, 1],
      innerInstructions: e.inner === "null" ? null : has && e.inner !== "top" ? [{ instructions: [ix] }] : [] },
      transaction: { message: { accountKeys: keys, instructions: has && e.inner === "top" ? [ix] : [] } } } as RawTx);
    sigs.unshift({ signature: e.sig, slot: 100 + i, blockTime: e.time, err: e.err ? {} : null });
  });
  const calls: (string | undefined)[] = [];
  const h: HistoryReader = { chainTime: async () => NOW,
    signatures: async (_v, before) => { calls.push(before); const i = before ? sigs.findIndex((s) => s.signature === before) + 1 : 0; return sigs.slice(i, i + 1000); },
    transaction: async (s) => txs.get(s) ?? null, balance: async () => bal };
  return { h, calls };
}
const run = (evs: Ev[]) => pocketPaymentsInWindow(mk(evs).h, vault, [A], NOW);
const fund: Ev = { sig: "d", time: NOW - 40 * H, deposit: 10n * S };

test("L1: innerInstructions null with a real 1 SOL inner transfer refuses (was used = 0)", async () => {
  await assert.rejects(run([fund, { sig: "a", time: NOW - 2 * H, lamports: S, inner: "null" }]), /no inner instruction list/);
  // the same payment with the list present is counted
  assert.equal((await run([fund, { sig: "a", time: NOW - 2 * H, lamports: S }])).used, S);
});
test("L1: an instruction account index with no key refuses (was skipped)", async () => {
  await assert.rejects(run([fund, { sig: "a", time: NOW - 2 * H, lamports: S, badIndex: true }]), /account index has no key/);
});
test("L1: balance cross-check: a pocket gain beyond the counted transfers refuses; exact or lower passes", async () => {
  // SOL through another program: the pocket gains 1 SOL, nothing is counted as a System transfer
  await assert.rejects(run([fund, { sig: "a", time: NOW - 2 * H, lamports: S, viaOther: true }]), /gained 1000000000 lamports .* more than the 0 counted/);
  // a counted transfer plus 1 lamport more from elsewhere in the same transaction
  await assert.rejects(run([fund, { sig: "a", time: NOW - 2 * H, lamports: S / 2n, extra: 1n }]), /more than the 500000000 counted/);
  // the pocket paid the fee in the same transaction (gain below the transfer): counted, no refusal
  assert.equal((await run([fund, { sig: "a", time: NOW - 2 * H, lamports: S / 2n, extra: -5000n }])).used, S / 2n);
  // before the window: not cross-checked (outside the budget)
  assert.equal((await run([fund, { sig: "a", time: NOW - 24 * H - 10, lamports: S, viaOther: true }])).used, 0n);
});
test("L2: reviewer's 3 h step: a payment listed behind a transaction 3 h older (past the stop point) refuses (was missed)", async () => {
  await assert.rejects(run([fund, { sig: "p", time: NOW - 23 * H, lamports: S }, { sig: "x", time: NOW - 26 * H, deposit: 1n }]), /block times run backwards/);
});
test("L2: the check after the stop point crosses a page boundary", async () => {
  // listing (newest first): 999 failed txs in the window, then the stop tx x as the 1,000th (last of page one), then the payment on page two
  const ev: Ev[] = [fund, { sig: "p", time: NOW - 23 * H, lamports: S }, { sig: "x", time: NOW - 26 * H, deposit: 1n }];
  for (let i = 0; i < 999; i++) ev.push({ sig: "f" + i, time: NOW - 4 * H + i, err: true });
  await assert.rejects(run(ev), /block times run backwards/);
});
test("L2: the walk still ends: at least 1,000 signatures past the stop point, then stop (no full-history read)", async () => {
  const ev: Ev[] = [];
  for (let i = 0; i < 2500; i++) ev.push({ sig: "o" + i, time: NOW - 100 * H + i, deposit: 1n }); // all far before the window
  ev.push({ sig: "p", time: NOW - 2 * H, lamports: 1000n });
  const { h, calls } = mk(ev);
  assert.equal((await pocketPaymentsInWindow(h, vault, [A], NOW)).used, 1000n);
  assert.equal(calls.length, 2); // page one holds the stop point; one more page of block times; never page three
});
