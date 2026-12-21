// V7 B3 hot pockets (owner 2026-12-11: no agent seat; refills are ordinary payment proposals, limits enforced by this
// tooling): the refill plan with its boundaries, the builder's refusals, the payment's shape (v5.rs payment_ix), the
// 24 h budget read from chain history (fail closed), open refills in the queue, and the CLI. Fake chain only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { PublicKey } from "@solana/web3.js";
import * as sdk from "../src/index.ts";
import { runCli, takeRefillLock, type AgentSettings, type CliDeps } from "../src/cli.ts";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, symlinkSync, readdirSync, readFileSync, statSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir, hostname } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";

const SOL = 1_000_000_000n, A = SOL / 2n, B = SOL, MIN = SOL / 100n, DAY = 86_400;
const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const agent = pk(0x74), pocket = pk(0x33), other = pk(0x34), config = sdk.configPda(new Uint8Array(32).fill(7)), vault = sdk.vaultPda(config);
const SYS = new PublicKey("11111111111111111111111111111111");
const NOW = 2_000_000;
/** The suggested relayer/rent numbers (docs only, owner 12-11: nobody's cap is dictated), as one pocket's own limits. */
const LIM: sdk.PocketLimits = { maxPerRefill: A, per24h: B, minRefill: MIN };
const plan = (o: Partial<sdk.RefillInput> = {}) => sdk.refillPlan({ balance: 0n, used: 0n, limits: LIM, ...o });

test("no limits are built in (owner 12-11): the SDK holds no default, only the 24 h window", () => {
  assert.equal("POCKET_LIMITS" in sdk, false);
  assert.equal(sdk.POCKET_WINDOW_SECS, DAY);
  assert.deepEqual([...sdk.POCKET_KINDS], ["relayer", "rent", "wallet", "card", "trading"]);
});

// ---- the plan ----
test("refill = min(A, budget left), whatever the pocket holds", () => {
  assert.equal(plan().amount, A);
  assert.equal(plan({ balance: SOL - SOL / 5n }).amount, A);
  assert.equal(plan({ used: B - SOL / 10n }).amount, SOL / 10n);
  assert.equal(plan({ balance: SOL / 2n, used: SOL / 2n }).amount, A);
});
// owner 2026-12-11: no balance cap. A pocket above the old 1 SOL cap still gets a refill, limited only by A and the budget.
test("a pocket above 1 SOL still gets a refill limited only by A and the 24 h budget", () => {
  for (const balance of [SOL, SOL + 1n, 5n * SOL, 1_000n * SOL]) {
    assert.equal(plan({ balance }).amount, A);
    assert.equal(plan({ balance, used: B - SOL / 10n }).amount, SOL / 10n);
    assert.equal(plan({ balance, used: B }).amount, 0n);
    assert.doesNotThrow(() => sdk.pocketRefillPayload(vault, pocket, A, { balance, used: 0n, limits: LIM }));
    assert.throws(() => sdk.pocketRefillPayload(vault, pocket, A + 1n, { balance, used: 0n, limits: LIM }), /per refill/);
    assert.throws(() => sdk.pocketRefillPayload(vault, pocket, A, { balance, used: B - A + 1n, limits: LIM }), /budget/);
  }
});
test("no refill with the budget used, or below the minimum", () => {
  assert.equal(plan({ used: B }).amount, 0n);
  assert.equal(plan({ used: B + 5n }).remaining, 0n);
  assert.equal(plan({ used: B - MIN + 1n }).amount, 0n);
});
test("budget alert at 80% used after this refill, not one lamport below", () => {
  const at = B * 4n / 5n;
  assert.deepEqual(plan({ used: at - A }).alerts, ["budget80"]);
  assert.deepEqual(plan({ used: at - A - 1n }).alerts, []);
  assert.equal(plan({ used: at - A - 1n }).alert, false);
  assert.deepEqual(plan({ balance: 2n * SOL, used: at }).alerts, ["budget80"]);
});
test("drain alert when the pocket spends faster than expected; exact pace is not an alert", () => {
  const expectedPerDay = SOL / 4n;
  assert.deepEqual(plan({ drain: { spent: expectedPerDay, overSecs: DAY, expectedPerDay } }).alerts, []);
  assert.deepEqual(plan({ drain: { spent: expectedPerDay + 1n, overSecs: DAY, expectedPerDay } }).alerts, ["drain"]);
  assert.deepEqual(plan({ drain: { spent: expectedPerDay / 24n + 1n, overSecs: 3_600, expectedPerDay } }).alerts, ["drain"]);
  assert.throws(() => plan({ drain: { spent: 1n, overSecs: 0, expectedPerDay } }), /drain/);
});
test("bad inputs throw instead of planning", () => {
  assert.throws(() => plan({ balance: -1n }));
  assert.throws(() => plan({ used: -1n }));
  assert.throws(() => plan({ limits: { ...LIM, maxPerRefill: B + 1n } }));
});
test("never above A or the budget left, over many inputs", () => {
  let x = 0x9e3779b9;
  const rnd = (n: bigint) => { x = (x * 1103515245 + 12345) >>> 0; return BigInt(x) % (n + 1n); };
  for (let i = 0; i < 5_000; i++) {
    const budget = rnd(3n * SOL) + 1n, max = rnd(budget - 1n) + 1n, used = rnd(budget + SOL), balance = rnd(3n * SOL), minRefill = rnd(SOL / 10n);
    const limits = { maxPerRefill: max, per24h: budget, minRefill };
    const p = sdk.refillPlan({ balance, used, limits });
    const left = used >= budget ? 0n : budget - used;
    const best = max < left ? max : left;
    assert.equal(p.amount, best >= minRefill && best > 0n ? best : 0n, `case ${i}`);
    if (p.amount) assert.doesNotThrow(() => sdk.pocketRefillPayload(vault, pocket, p.amount, { balance, used, limits }));
  }
});

// ---- the builder ----
test("pocketRefillPayload: one System Transfer [vault, pocket] the program's payment_ix reads, declaration and limit = amount", () => {
  const { payload } = sdk.pocketRefillPayload(vault, pocket, A, { balance: 0n, used: 0n, limits: LIM });
  const v = sdk.decodeExecPayload5(payload);
  assert.equal(v.version, 5);
  assert.equal(v.ixs.length, 1);
  const ix = v.ixs[0]!;
  assert.ok(ix.programId.equals(SYS));
  assert.deepEqual(ix.keys.map((k) => k.pubkey.toBase58()), [vault.toBase58(), pocket.toBase58()]);
  assert.equal(ix.data.length, 12);
  assert.deepEqual([...ix.data.subarray(0, 4)], [2, 0, 0, 0]);
  assert.equal(ix.data.readBigUInt64LE(4), A);
  assert.deepEqual([...v.declaration], [[sdk.NATIVE_MINT.toBase58(), A]]);
  assert.deepEqual([...v.limits], [[vault.toBase58(), A]]);
  assert.equal(v.fills.length, 0); assert.equal(v.upgrades, 0);
  assert.deepEqual(sdk.readPayStep(ix, vault), { kind: "sol", amount: A, to: pocket });
});
test("pocketRefillPayload refuses over A, over the budget left, zero, the vault as pocket; exact limits pass", () => {
  const ok = (amount: bigint, balance: bigint, used: bigint) => sdk.pocketRefillPayload(vault, pocket, amount, { balance, used, limits: LIM });
  assert.doesNotThrow(() => ok(A, 0n, B - A)); // A exactly, budget exactly
  assert.throws(() => ok(A + 1n, 0n, 0n), /per refill/);
  assert.throws(() => ok(A, 0n, B - A + 1n), /budget/);
  assert.throws(() => ok(0n, 0n, 0n), /above zero/);
  assert.throws(() => sdk.pocketRefillPayload(vault, vault, 1n, { balance: 0n, used: 0n, limits: LIM }), /the vault itself/);
});

// ---- the budget from chain history ----
type Sig = { signature: string; slot: number; blockTime?: number | null; err: unknown };
type X = { from: PublicKey; to: PublicKey; lamports: bigint; data?: Uint8Array; prog?: PublicKey };
type Tok = { owner: PublicKey | null; mint: PublicKey; amount: bigint };
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const b58 = (u: Uint8Array) => { let n = 0n; for (const x of u) n = n * 256n + BigInt(x); let s = ""; for (; n > 0n; n /= 58n) s = B58[Number(n % 58n)] + s; for (const x of u) { if (x) break; s = "1" + s; } return s; };
/** A raw getTransaction (encoding "json") with the given System transfers, top level or inner; the keys mixed between
 *  the message and the lookup-table addresses; the vault's balance before and after; a token account's gain. */
function rawTx(top: X[], inner: X[], err: unknown, pre: bigint, post: bigint, tok?: Tok): sdk.RawTx {
  const keys: string[] = [], loaded: string[] = [], at = (k: PublicKey, alt = false) => { const s = k.toBase58(); if ([...keys, ...loaded].includes(s)) return; (alt ? loaded : keys).push(s); };
  const all = [...top, ...inner];
  at(vault);
  for (const x of all) { at(x.prog ?? SYS); at(x.from); }
  for (const x of all) at(x.to, true);
  if (tok) at(pk(0x77), true); // the pocket's token account
  const list = [...keys, ...loaded], idx = (k: PublicKey) => list.indexOf(k.toBase58());
  const enc = (x: X) => { const d = x.data ?? (() => { const b = new Uint8Array(12); b[0] = 2; new DataView(b.buffer).setBigUint64(4, x.lamports, true); return b; })(); return { programIdIndex: idx(x.prog ?? SYS), accounts: [idx(x.from), idx(x.to)], data: b58(d) }; };
  const bal = (v: bigint) => list.map((k) => (k === vault.toBase58() ? Number(v) : 1));
  const tb = (amount: bigint) => tok ? [{ accountIndex: idx(pk(0x77)), mint: tok.mint.toBase58(), ...(tok.owner ? { owner: tok.owner.toBase58() } : {}), uiTokenAmount: { amount: String(amount) } }] : [];
  return { meta: { err, preBalances: bal(pre), postBalances: bal(post), preTokenBalances: tb(0n), postTokenBalances: tb(tok?.amount ?? 0n),
    innerInstructions: inner.length ? [{ instructions: inner.map(enc) }] : [], loadedAddresses: { writable: loaded, readonly: [] } },
    transaction: { message: { accountKeys: keys, instructions: top.map(enc) } } };
}
type T = { sig: string; time: number | null; err?: unknown; ixs?: X[]; inner?: X[]; unreadable?: boolean; tok?: Tok; delta?: bigint };
/** A vault's history, newest first. By default a funding payment of 100 SOL ten days ago starts it (balance 0 before);
 *  each transaction's vault balance follows from the transfers from and to the vault (none when it failed). `hide`
 *  drops transactions from the signature list only (a short history); `balanceNow` overrides the balance read. */
function history(txs0: T[], o: { fund?: boolean; hide?: string[]; balanceNow?: bigint; chainNow?: number } = {}) {
  const txs: T[] = o.fund === false ? txs0 : [...txs0, { sig: "fund", time: NOW - 10 * DAY, ixs: [xfer(pk(8), vault, 100n * SOL)] }];
  const pre = new Map<string, bigint>(), post = new Map<string, bigint>();
  let v = 0n;
  for (const t of [...txs].reverse()) {
    pre.set(t.sig, v);
    if (!t.err) v += t.delta ?? [...(t.ixs ?? []), ...(t.inner ?? [])].reduce((a, x) => a + (x.to.equals(vault) ? x.lamports : 0n) - (x.from.equals(vault) ? x.lamports : 0n), 0n);
    post.set(t.sig, v);
  }
  const sigs: Sig[] = txs.filter((t) => !o.hide?.includes(t.sig)).map((t, i) => ({ signature: t.sig, slot: 100_000 - i, blockTime: t.time, err: t.err ?? null }));
  const calls: { before?: string }[] = [], balances: number[] = [];
  const reads: string[] = [];
  const reader: sdk.HistoryReader = {
    async chainTime() { return o.chainNow ?? NOW; },
    async signatures(_a, before) { calls.push({ before }); const from = before ? sigs.findIndex((s) => s.signature === before) + 1 : 0; return sigs.slice(from, from + 1000); },
    async transaction(sig) { reads.push(sig); const t = txs.find((x) => x.sig === sig)!; return t.unreadable ? null : rawTx(t.ixs ?? [], t.inner ?? [], t.err ?? null, pre.get(sig)!, post.get(sig)!, t.tok); },
    async balance(_a, minSlot) { balances.push(minSlot); return o.balanceNow ?? v; },
  };
  return { reader, calls, balances, reads };
}
const xfer = (from: PublicKey, to: PublicKey, lamports: bigint, o: Partial<X> = {}): X => ({ from, to, lamports, ...o });

test("pocketPaymentsInWindow counts the vault's transfers to the pockets (inner or top level) in the last 24 h only", async () => {
  const { reader } = history([
    { sig: "a", time: NOW - 10, inner: [xfer(vault, pocket, A)] },
    { sig: "b", time: NOW - 20, inner: [xfer(vault, other, SOL / 10n), xfer(vault, pk(9), SOL)] }, // pk(9) is not a pocket
    { sig: "c", time: NOW - 30, ixs: [xfer(pk(8), pocket, SOL)] }, // not from the vault
    { sig: "d", time: NOW - 40, err: { InstructionError: [0, "x"] }, inner: [xfer(vault, pocket, SOL)] }, // failed
    { sig: "g", time: NOW - 50, inner: [xfer(vault, pocket, SOL, { prog: pk(5) })] }, // not the System program
    { sig: "h", time: NOW - 60, inner: [xfer(vault, pocket, SOL, { data: Uint8Array.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]) })] }, // not a Transfer
    { sig: "e", time: NOW - DAY, inner: [xfer(vault, pocket, 7n)] }, // exactly 24 h old: in
    { sig: "f", time: NOW - DAY - 1, inner: [xfer(vault, pocket, SOL)] }, // older: out
  ]);
  const r = await sdk.pocketPaymentsInWindow(reader, vault, [pocket, other], NOW);
  assert.equal(r.used, A + SOL / 10n + 7n);
  assert.deepEqual(r.payments.map((p) => p.signature), ["a", "b", "e"]);
});
test("rpcHistory: raw JSON-RPC with version-1 transactions; an HTTP or RPC error throws", async () => {
  const sent: { method: string; params: unknown[] }[] = [];
  const f = (reply: (m: string) => unknown, status = 200) => (async (_u: unknown, o: { body: string }) => { const j = JSON.parse(o.body); sent.push(j); return { ok: status === 200, status, json: async () => reply(j.method) }; }) as unknown as typeof fetch;
  const h = sdk.rpcHistory("http://x", f((m) => ({ result: m === "getTransaction" ? null : [] })));
  await h.signatures(vault, "S"); await h.transaction("T");
  assert.equal(await sdk.rpcHistory("http://x", f(() => ({ result: { context: { slot: 9 }, value: 42 } }))).balance(vault, 7), 42n);
  assert.deepEqual(sent.map((x) => x.method), ["getSignaturesForAddress", "getTransaction", "getBalance"]);
  assert.deepEqual(sent[2]!.params, [vault.toBase58(), { commitment: "confirmed", minContextSlot: 7 }]);
  assert.deepEqual(sent[0]!.params, [vault.toBase58(), { limit: 1000, commitment: "confirmed", before: "S" }]);
  assert.deepEqual(sent[1]!.params, ["T", { encoding: "json", commitment: "confirmed", maxSupportedTransactionVersion: 1 }]);
  await assert.rejects(sdk.rpcHistory("http://x", f(() => ({ error: { message: "nope" } }))).signatures(vault), /nope/);
  await assert.rejects(sdk.rpcHistory("http://x", f(() => ({}), 500)).transaction("T"), /HTTP 500/);
});
test("pocketPaymentsInWindow fails closed: a read error, an unreadable transaction, no block time, too many pages", async () => {
  const boom: sdk.HistoryReader = { chainTime: async () => NOW, signatures: async () => { throw new Error("rpc down"); }, transaction: async () => null, balance: async () => 0n };
  await assert.rejects(sdk.pocketPaymentsInWindow(boom, vault, [pocket], NOW), /rpc down/);
  await assert.rejects(sdk.pocketPaymentsInWindow(history([{ sig: "a", time: NOW, unreadable: true }]).reader, vault, [pocket], NOW), /could not be read/);
  await assert.rejects(sdk.pocketPaymentsInWindow(history([{ sig: "a", time: null }]).reader, vault, [pocket], NOW), /no block time/);
  const many = Array.from({ length: 2_500 }, (_, i) => ({ sig: `s${i}`, time: NOW - 1 }));
  await assert.rejects(sdk.pocketPaymentsInWindow(history(many).reader, vault, [pocket], NOW, DAY, 2), /cannot be counted completely/);
  const ok = history(many);
  assert.equal((await sdk.pocketPaymentsInWindow(ok.reader, vault, [pocket], NOW)).used, 0n);
  assert.equal(ok.calls.length, 3); // pages of 1,000 followed to the end
  await assert.rejects(sdk.pocketPaymentsInWindow(ok.reader, vault, [], NOW), /no pocket/);
});

test("pocketPaymentsInWindow: a failed transaction is skipped unread; one listed as successful that failed is refused", async () => {
  // listed failed and unreadable: not read at all
  assert.equal((await sdk.pocketPaymentsInWindow(history([{ sig: "a", time: NOW - 5, err: { x: 1 }, unreadable: true }]).reader, vault, [pocket], NOW)).used, 0n);
  // listed as successful, but the transaction failed: the listing and the transaction disagree
  const r = history([{ sig: "a", time: NOW - 5, err: { x: 1 } }]);
  const bad: sdk.HistoryReader = { ...r.reader, signatures: async (a, b) => (await r.reader.signatures(a, b)).map((x) => ({ ...x, err: null })) };
  await assert.rejects(sdk.pocketPaymentsInWindow(bad, vault, [pocket], NOW), /listed as successful but failed/);
});
test("short-history guard: a missing transaction, a balance that moved since, or a history that does not start at 0 fail closed", async () => {
  const txs: T[] = [{ sig: "a", time: NOW - 10, inner: [xfer(vault, pocket, A)] }, { sig: "b", time: NOW - 20, inner: [xfer(vault, other, SOL / 10n)] }, { sig: "c", time: NOW - 30, inner: [xfer(vault, pocket, SOL / 5n)] }];
  const ok = history(txs);
  assert.equal((await sdk.pocketPaymentsInWindow(ok.reader, vault, [pocket, other], NOW)).used, A + SOL / 10n + SOL / 5n);
  assert.deepEqual(ok.balances, [100_000]); // the balance is read at or after the newest listed slot
  for (const hide of ["a", "b", "c"]) await assert.rejects(sdk.pocketPaymentsInWindow(history(txs, { hide: [hide] }).reader, vault, [pocket, other], NOW), /history looks incomplete/, hide);
  await assert.rejects(sdk.pocketPaymentsInWindow(history(txs, { balanceNow: 100n * SOL - A - SOL / 10n - SOL / 5n - 1n }).reader, vault, [pocket], NOW), /history looks incomplete \(the vault holds/);
  await assert.rejects(sdk.pocketPaymentsInWindow(history(txs, { hide: ["fund"] }).reader, vault, [pocket], NOW), /not 0/);
  // a hidden transaction that did not move the vault's SOL (an approval) does not matter to the SOL count
  const withVote: T[] = [...txs.slice(0, 1), { sig: "vote", time: NOW - 15 }, ...txs.slice(1)];
  assert.equal((await sdk.pocketPaymentsInWindow(history(withVote, { hide: ["vote"] }).reader, vault, [pocket, other], NOW)).used, A + SOL / 10n + SOL / 5n);
  // an empty history: a vault that never moved holds 0
  assert.equal((await sdk.pocketPaymentsInWindow(history([], { fund: false }).reader, vault, [pocket], NOW)).used, 0n);
  await assert.rejects(sdk.pocketPaymentsInWindow(history([], { fund: false, balanceNow: 1n }).reader, vault, [pocket], NOW), /holds 1 lamports/);
});
test("a token payment (wrapped SOL or any token) to a pocket's token account in the window refuses; older than the window it does not", async () => {
  const wsol = (time: number): T => ({ sig: "w", time, delta: 0n, tok: { owner: pocket, mint: sdk.NATIVE_MINT, amount: SOL } });
  await assert.rejects(sdk.pocketPaymentsInWindow(history([wsol(NOW - 100)]).reader, vault, [pocket], NOW), /token account gained So11111111111111111111111111111111111111112/);
  await assert.rejects(sdk.pocketPaymentsInWindow(history([{ ...wsol(NOW - 100), tok: { owner: other, mint: pk(3), amount: 1n } }]).reader, vault, [pocket, other], NOW), /gained/);
  assert.equal((await sdk.pocketPaymentsInWindow(history([{ ...wsol(NOW - 100), tok: { owner: pk(9), mint: pk(3), amount: 1n } }]).reader, vault, [pocket], NOW)).used, 0n); // not a pocket
  assert.equal((await sdk.pocketPaymentsInWindow(history([wsol(NOW - DAY - 1)]).reader, vault, [pocket], NOW)).used, 0n);
});

// ---- a fake vault for the queue and the CLI ----
function configBytes(o: { last?: bigint } = {}) {
  const c = new Uint8Array(5120), v = new DataView(c.buffer);
  c[0] = 1; c[1] = 5; c[4] = 3; c[5] = 4; c[6] = 0b1111; c[1037] = 1; // 3 of 4, H 1, no agent
  c.set(vault.toBytes(), 64);
  for (let s = 0; s < 4; s++) { c[96 + s] = 2; c.set(new Uint8Array(32).fill(0x50 + s), 136 + 32 * s); }
  c[8] = 1; c.set(agent.toBytes(), 392); c[1232] = 2;
  c[9] = 1;
  v.setBigUint64(24, o.last ?? 0n, true); v.setBigUint64(1080, 1n, true);
  c.set(sdk.policyDigestOfConfig(c), 1048);
  return c;
}
type Acc = { data: Buffer; owner: PublicKey; lamports: number };
function withOpen(accounts: Map<string, Acc>, idx: bigint, payload: Uint8Array, o: { status?: number; hash?: Uint8Array } = {}) {
  const p = new Uint8Array(sdk.PROPOSAL_SPACE), dv = new DataView(p.buffer), buffer = pk(0x60 + Number(idx));
  p[sdk.P5.TYPE] = sdk.TYPE_PROPOSAL; p[sdk.P5.VERSION] = 5; p[sdk.P5.KIND] = sdk.KIND_EXEC; p[sdk.P5.STATUS] = o.status ?? sdk.STATUS_ACTIVE;
  dv.setBigUint64(sdk.P5.NONCE, idx, true); p.set(agent.toBytes(), sdk.P5.PROPOSER); p.set(o.hash ?? createHash("sha256").update(payload).digest(), sdk.P5.PAYLOAD_HASH);
  dv.setUint32(sdk.P5.BUF_LEN, payload.length, true); dv.setUint32(sdk.P5.BUF_WRITTEN, payload.length, true);
  dv.setBigInt64(sdk.P5.VALID_UNTIL, BigInt(NOW + DAY), true); p.set(buffer.toBytes(), sdk.P5.BUFFER);
  accounts.set(sdk.proposalPda(config, idx).toBase58(), { data: Buffer.from(p), owner: sdk.PROGRAM_ID, lamports: 1 });
  const b = Buffer.alloc(40 + payload.length); b.writeUInt32LE(payload.length, 4); Buffer.from(payload).copy(b, 40);
  accounts.set(buffer.toBase58(), { data: b, owner: sdk.PROGRAM_ID, lamports: 1 });
}
const reader = (accounts: Map<string, Acc>) => ({ getAccountInfo: async (k: PublicKey) => accounts.get(k.toBase58()) ?? null });
const refill = (to: PublicKey, amount: bigint) => sdk.pocketRefillPayload(vault, to, amount, { balance: 0n, used: 0n, limits: LIM }).payload;

test("pendingToPockets sums open refills to the pockets and fails closed on an unfinished upload or a changed buffer", async () => {
  let accounts = new Map<string, Acc>(); withOpen(accounts, 1n, refill(pocket, A)); withOpen(accounts, 2n, refill(pk(9), A)); withOpen(accounts, 3n, refill(other, SOL / 10n));
  const cfg = sdk.decodeConfig5(configBytes({ last: 3n }));
  assert.equal(await sdk.pendingToPockets(reader(accounts), config, cfg, [pocket, other], NOW), A + SOL / 10n);
  accounts = new Map(); withOpen(accounts, 1n, refill(pocket, A), { status: sdk.STATUS_VETOED }); withOpen(accounts, 2n, refill(pocket, SOL / 10n));
  assert.equal(await sdk.pendingToPockets(reader(accounts), config, sdk.decodeConfig5(configBytes({ last: 2n })), [pocket], NOW), SOL / 10n); // vetoed: it will not pay
  accounts = new Map(); withOpen(accounts, 1n, refill(pocket, A), { status: sdk.STATUS_UPLOADING });
  await assert.rejects(sdk.pendingToPockets(reader(accounts), config, sdk.decodeConfig5(configBytes({ last: 1n })), [pocket], NOW), /still uploading/);
  accounts = new Map(); withOpen(accounts, 1n, refill(pocket, A), { hash: new Uint8Array(32) });
  await assert.rejects(sdk.pendingToPockets(reader(accounts), config, sdk.decodeConfig5(configBytes({ last: 1n })), [pocket], NOW), /not the payload/);
  await assert.rejects(sdk.pendingToPockets({ getAccountInfo: async () => { throw new Error("rpc down"); } }, config, sdk.decodeConfig5(configBytes({ last: 1n })), [pocket], NOW), /rpc down/);
});

// reviewer r27 M2: a queued token payment is held to the same rule as an executed one (pocketTokenRule): refused to an
// ordinary pocket, wrapped SOL refused to a trading pocket, another token to a trading pocket allowed (not counted),
// a destination that cannot be resolved refused; an unreadable step that names a pocket or writes an account that does
// not exist yet is refused.
test("queued_token_payment_uses_the_history_refusal_policy", async () => {
  const mint = pk(3), M = { mint, decimals: 6, program: sdk.TOKEN_PROGRAM }, W = { mint: sdk.NATIVE_MINT, decimals: 9, program: sdk.TOKEN_PROGRAM };
  const tok = (to: PublicKey, m: sdk.MintInfo, drop = false) => { const pl = sdk.paymentPlan(vault, [{ to, amount: 5n }], m); return sdk.encodeExecPayload5(vault, drop ? pl.ixs.slice(1) : pl.ixs, { limits: pl.limits, declare: pl.declare }).payload; };
  const cfg1 = sdk.decodeConfig5(configBytes({ last: 1n })), cfg2 = sdk.decodeConfig5(configBytes({ last: 2n }));
  const one = (payload: Uint8Array, extra: [PublicKey, Acc][] = []) => { const a = new Map<string, Acc>(extra.map(([k, v]) => [k.toBase58(), v])); withOpen(a, 1n, payload); return a; };
  const run = (a: Map<string, Acc>, trading: PublicKey[] = [], cfg = cfg1) => sdk.pendingToPockets(reader(a), config, cfg, [pocket, other], NOW, trading);
  // ordinary pocket: wrapped SOL and another token (its ATA made earlier in the same payload) are refused
  await assert.rejects(run(one(tok(pocket, W))), /open proposal #1: .*a payment this tool does not count/);
  await assert.rejects(run(one(tok(pocket, M))), new RegExp(`gained ${mint.toBase58()}`));
  // trading pocket entry (the trading key's fee wallet, r28 L-4): any token to it is refused too
  await assert.rejects(run(one(tok(other, M)), [other]), new RegExp(`gained ${mint.toBase58()}`));
  await assert.rejects(run(one(tok(other, W)), [other]), /gained So111/);
  // a token account that already exists, owned by a pocket (read from chain, no ATA step): refused
  const ata = sdk.ataAddress(pocket, mint, sdk.TOKEN_PROGRAM), tokAcc = (owner: PublicKey): Acc => { const d = Buffer.alloc(165); mint.toBuffer().copy(d, 0); owner.toBuffer().copy(d, 32); return { data: d, owner: sdk.TOKEN_PROGRAM, lamports: 1 }; };
  await assert.rejects(run(one(tok(pocket, M, true), [[ata, tokAcc(pocket)]])), /gained/);
  // ... owned by someone else: fine
  assert.equal(await run(one(tok(pocket, M, true), [[ata, tokAcc(pk(9))]])), 0n);
  // unresolved destination: no such account and not made in the payload
  await assert.rejects(run(one(tok(pocket, M, true))), /whose owner cannot be established/);
  // a step that cannot be read: naming a pocket, or writing an account that does not exist yet, is refused; writing an
  // existing account that is not a token account is not
  const odd = (keys: { pubkey: PublicKey; isWritable: boolean }[]) => sdk.encodeExecPayload5(vault, [new sdk.TransactionInstruction({ programId: pk(0x55), data: Buffer.from([1]), keys: keys.map((k) => ({ ...k, isSigner: false })) })]).payload;
  await assert.rejects(run(one(odd([{ pubkey: pocket, isWritable: false }]))), /cannot read names pocket/);
  await assert.rejects(run(one(odd([{ pubkey: pk(0x56), isWritable: true }]))), /does not exist yet/);
  assert.equal(await run(one(odd([{ pubkey: pk(0x56), isWritable: true }]), [[pk(0x56), { data: Buffer.alloc(8), owner: pk(0x55), lamports: 1 }]])), 0n);
  // SOL refills are still summed beside a token payment to an account no pocket owns (a trading pocket's own)
  const a = one(tok(pk(0x66), M)); withOpen(a, 2n, refill(pocket, A));
  assert.equal(await run(a, [other], cfg2), A);
});

// ---- the CLI ----
const lockDir = mkdtempSync(join(tmpdir(), "pocket-lock-"));
/** A pocket entry as the settings file holds it (lamports as strings; null = no limit). */
const entry = (k: PublicKey, l: Partial<Record<"maxPerRefill" | "per24h" | "minRefill", bigint | null>> = {}, kind: sdk.PocketKind = "relayer") => {
  const v = { maxPerRefill: A, per24h: B, minRefill: MIN, ...l } as Record<string, bigint | null>;
  return { address: k.toBase58(), kind, label: `p${k.toBytes()[0]}`, maxPerRefill: v.maxPerRefill === null ? null : String(v.maxPerRefill), per24h: v.per24h === null ? null : String(v.per24h), minRefill: String(v.minRefill) };
};
function deps(o: { balance?: number | (() => number); owner?: PublicKey; hist?: ReturnType<typeof history>["reader"] | null; role?: AgentSettings["role"]; open?: [bigint, Uint8Array][]; lock?: string; send?: () => Promise<void>; pockets?: PublicKey[] | null; pocketsRaw?: unknown; clock?: number; settingsPath?: string; accts?: [PublicKey, Acc][]; tp?: AgentSettings["tradePocket"] } = {}) {
  const out: string[] = [], sent: unknown[] = [];
  const last = BigInt(o.open?.length ?? 0);
  const accounts = new Map<string, Acc>([[config.toBase58(), { data: Buffer.from(configBytes({ last })), owner: sdk.PROGRAM_ID, lamports: 1 }]]);
  for (const [i, p] of o.open ?? []) withOpen(accounts, i, p);
  if (o.owner) accounts.set(pocket.toBase58(), { data: Buffer.alloc(0), owner: o.owner, lamports: 1 });
  for (const [k, a] of o.accts ?? []) accounts.set(k.toBase58(), a);
  const h = o.hist === undefined ? history([]).reader : o.hist;
  const d: CliDeps = {
    conn: {
      getAccountInfo: async (k: PublicKey) => accounts.get(k.toBase58()) ?? null,
      getMinimumBalanceForRentExemption: async (n: number) => (128 + n) * 6960,
      getBalance: async (k: PublicKey) => (k.equals(pocket) ? (typeof o.balance === "function" ? o.balance() : o.balance ?? 0) : 10_000_000_000),
    },
    ...(h ? { history: h } : {}),
    settings: { role: o.role ?? "propose", config: config.toBase58(), proposer: agent.toBase58(), cluster: "devnet", ...(o.tp ? { tradePocket: o.tp } : {}), ...(o.pocketsRaw !== undefined ? { pockets: o.pocketsRaw } : o.pockets === null ? {} : { pockets: (o.pockets ?? [pocket, other]).map((k) => entry(k)) }) },
    ...(o.settingsPath ? { settingsPath: o.settingsPath } : {}),
    out: (l: string) => out.push(l),
    key: async () => ({ publicKey: agent, send: async (txs: unknown[]) => { await o.send?.(); sent.push(...txs); return txs.map((_, i) => `sig${i}`); }, sendV1: async () => { throw new Error("no v1"); } }),
    now: () => o.clock ?? NOW, refillLock: o.lock ?? join(lockDir, "default.lock"),
  };
  return { d, out, sent };
}
const args = ["pocket-refill", "--pocket", pocket.toBase58()];

test("pocket-refill: a dry run proposes A to an empty pocket and states that the limits are off-chain", async () => {
  const t = deps();
  assert.equal(await runCli(args, t.d), 0, t.out.join("\n"));
  const text = t.out.join("\n");
  assert.match(text, /refill pocket .* with 0\.500000 SOL \(500000000 lamports\)/);
  assert.match(text, /the vault program does not enforce them/);
  assert.match(text, /the vault's usual approvals \(3 of 4, at least 1 human\)/);
  assert.match(text, /Dry run/);
  assert.equal(t.sent.length, 0);
});
test("pocket-refill --yes sends the proposal; the amount counts this pocket's history and open refills", async () => {
  // paid 0.3 to this pocket in the window, 0.4 open to it (and 0.9 paid to the other pocket, not counted here): 0.3 left
  const t = deps({ hist: history([{ sig: "a", time: NOW - 100, inner: [xfer(vault, pocket, SOL * 3n / 10n), xfer(vault, other, SOL * 9n / 10n)] }]).reader, open: [[1n, refill(pocket, SOL * 4n / 10n)]], balance: Number(SOL / 10n) });
  assert.equal(await runCli([...args, "--yes"], t.d), 0, t.out.join("\n"));
  assert.match(t.out.join("\n"), /with 0\.300000 SOL/);
  assert.match(t.out.join("\n"), /ALERT: the pocket's 24 h budget is 80% or more used after this refill/);
  const d0 = Buffer.from((t.sent[0] as { data: Buffer }[])[0]!.data), len = d0.readUInt32LE(18);
  assert.equal(sdk.decodeExecPayload5(new Uint8Array(d0.subarray(23, 23 + len))).ixs[0]!.data.readBigUInt64LE(4), SOL * 3n / 10n);
});
// owner 2026-12-20 "Kind only on chain": the refill's first transaction carries "pocket:<kind> <address>" as a Memo
// instruction beside Propose5 (not a step of the proposal, which stays class PAYMENT), and readPocketTag finds it.
function rawOf(ixs: { programId: PublicKey; keys: { pubkey: PublicKey }[]; data: Buffer | Uint8Array }[], err: unknown = null): sdk.RawTx {
  const keys: string[] = [], at = (k: PublicKey) => { const s = k.toBase58(); if (!keys.includes(s)) keys.push(s); return keys.indexOf(s); };
  const instructions = ixs.map((ix) => ({ accounts: ix.keys.map((k) => at(k.pubkey)), programIdIndex: at(ix.programId), data: b58(Uint8Array.from(ix.data)) }));
  return { meta: { err, preBalances: [], postBalances: [] }, transaction: { message: { accountKeys: keys, instructions } } };
}
test("pocket-refill --yes tags its proposal with the pocket's kind (never the name); readPocketTag and chainPockets find it", async () => {
  const t = deps({});
  assert.equal(await runCli([...args, "--yes"], t.d), 0, t.out.join("\n"));
  const tx0 = t.sent[0] as { programId: PublicKey; keys: { pubkey: PublicKey }[]; data: Buffer }[];
  const memo = tx0.find((ix) => ix.programId.equals(sdk.MEMO_PROGRAM))!;
  assert.ok(memo && memo.keys.length === 0);
  const text = Buffer.from(memo.data).toString("utf8");
  assert.match(text, new RegExp(`^pocket:[a-z]+ ${pocket.toBase58()}$`));
  assert.match(t.out.join("\n"), /public tag beside it: "pocket:/);
  const cfg = new PublicKey(t.d.settings.config);
  const got = sdk.readPocketTag(rawOf(tx0), cfg, vault);
  assert.equal(got?.address, pocket.toBase58()); assert.equal(`pocket:${got?.kind} ${got?.address}`, text);
  // refused: a failed transaction; a memo with no proposal of this vault (anyone can write a memo); a tag naming an
  // address the proposal does not pay; another config; two tags
  assert.equal(sdk.readPocketTag(rawOf(tx0, { InstructionError: [0, 1] }), cfg, vault), null);
  assert.equal(sdk.readPocketTag(rawOf([memo]), cfg, vault), null);
  const wrong = sdk.pocketTagIx("card", other);
  assert.equal(sdk.readPocketTag(rawOf([...tx0.filter((ix) => ix !== memo), wrong]), cfg, vault), null);
  assert.equal(sdk.readPocketTag(rawOf(tx0), vault, vault), null);
  assert.equal(sdk.readPocketTag(rawOf([...tx0, memo]), cfg, vault), null);
  // chainPockets reads only listed memos that look like a tag, newest first, one per address
  const sigs = [{ signature: "s2", slot: 2, err: null, memo: `[${text.length}] ${text}` }, { signature: "s1", slot: 1, err: null, memo: null }, { signature: "s0", slot: 0, err: null, memo: `[${text.length}] ${text}` }];
  const asked: string[] = [];
  const list = await sdk.chainPockets({ signatures: async () => sigs, transaction: async (sig) => { asked.push(sig); return rawOf(tx0); } }, cfg, vault);
  assert.deepEqual(asked, ["s2", "s0"]);
  assert.deepEqual(list, [{ address: pocket.toBase58(), kind: got!.kind, signature: "s2" }]);
});
test("pocket-refill: a pocket holding 3 SOL is still refilled with A (no balance cap, owner 12-11)", async () => {
  const t = deps({ balance: Number(3n * SOL) });
  assert.equal(await runCli(args, t.d), 0, t.out.join("\n"));
  assert.match(t.out.join("\n"), /refill pocket .* with 0\.500000 SOL \(500000000 lamports\)/);
  assert.doesNotMatch(t.out.join("\n"), /cap/);
});
test("pocket-refill: nothing proposed with the budget used, or below the minimum", async () => {
  for (const [o, why] of [[{ hist: history([{ sig: "a", time: NOW - 5, inner: [xfer(vault, pocket, B)] }]).reader, balance: 0 }, /24 h budget is used/],
    [{ hist: history([{ sig: "a", time: NOW - 5, inner: [xfer(vault, pocket, B - MIN + 1n)] }]).reader, balance: 0 }, /below the minimum of 0\.010000/]] as const) {
    const t = deps(o);
    assert.equal(await runCli(args, t.d), 0, t.out.join("\n"));
    assert.match(t.out.join("\n"), why);
    assert.doesNotMatch(t.out.join("\n"), /Proposal #/);
  }
});
test("pocket-refill fails closed: history unreadable or missing, balance read error, non-System pocket, role execute, pocket off the settings' list, no list", async () => {
  const cases: [Parameters<typeof deps>[0], string[], RegExp][] = [
    [{ hist: { chainTime: async () => NOW, signatures: async () => { throw new Error("rpc down"); }, transaction: async () => null, balance: async () => 0n } }, args, /rpc down/],
    [{ hist: history([{ sig: "a", time: NOW, unreadable: true }]).reader }, args, /could not be read/],
    [{ hist: null }, args, /cannot read the vault's history/],
    [{ balance: () => { throw new Error("balance down"); } }, args, /balance down/],
    [{ owner: sdk.TOKEN_PROGRAM }, args, /not a plain wallet/],
    [{ role: "execute" }, args, /may not propose/],
    [{ pockets: [other] }, args, /is not on the settings' pocket list/],
    [{ pockets: null }, args, /lists no "pockets"/],
    [{ pockets: [pocket, vault] }, args, /holds the vault itself/],
    [{}, [...args, "--pockets", pocket.toBase58()], /unknown option --pockets/],
  ];
  for (const [o, a, why] of cases) {
    const t = deps(o);
    assert.equal(await runCli(a, t.d), 1, String(why));
    assert.match(t.out.join("\n"), why);
    assert.equal(t.sent.length, 0);
  }
});
test("pocket-refill: a drain ahead of the expected pace stops the refill; a fresh refill alone does not", async () => {
  // paid 0.5 two hours ago, holds 0.1: spent at least 0.4 in 2 h against 1 SOL a day
  let t = deps({ hist: history([{ sig: "a", time: NOW - 7_200, inner: [xfer(vault, pocket, A)] }]).reader, balance: Number(SOL / 10n) });
  assert.equal(await runCli([...args, "--expected-per-day", "1"], t.d), 1);
  assert.match(t.out.join("\n"), /ALERT: the pocket spent at least 0\.400000 SOL in 7200 s/);
  assert.equal(t.sent.length, 0);
  t = deps({ hist: history([{ sig: "a", time: NOW - 60, inner: [xfer(vault, pocket, A)] }]).reader, balance: Number(A) });
  assert.equal(await runCli([...args, "--expected-per-day", "0.1"], t.d), 0, t.out.join("\n"));
});

// ---- one refill at a time ----
test("lock: two --yes runs at once: the second is refused and sends nothing; the lock is gone after the first", async () => {
  const lock = join(lockDir, "two.lock");
  let go!: () => void; const gate = new Promise<void>((r) => { go = r; });
  const t1 = deps({ lock, send: () => gate }), t2 = deps({ lock });
  const first = runCli([...args, "--yes"], t1.d);
  for (let i = 0; i < 50 && !existsSync(lock); i++) await new Promise((r) => setTimeout(r, 5));
  assert.ok(existsSync(lock), "the first run holds the lock");
  assert.equal(await runCli([...args, "--yes"], t2.d), 1);
  assert.match(t2.out.join("\n"), /another pocket-refill is running .* one refill at a time; nothing proposed/);
  assert.equal(t2.sent.length, 0);
  go();
  assert.equal(await first, 0, t1.out.join("\n"));
  assert.equal(t1.sent.length > 0, true);
  assert.equal(existsSync(lock), false);
  const t3 = deps({ lock });
  assert.equal(await runCli([...args, "--yes"], t3.d), 0, t3.out.join("\n")); // free again
});
test("lock: released when the run fails; a dry run takes no lock", async () => {
  const lock = join(lockDir, "fail.lock");
  const t = deps({ lock, hist: { chainTime: async () => NOW, signatures: async () => { throw new Error("rpc down"); }, transaction: async () => null, balance: async () => 0n } });
  assert.equal(await runCli([...args, "--yes"], t.d), 1);
  assert.equal(existsSync(lock), false);
  writeFileSync(lock, JSON.stringify({ pid: process.pid, host: hostname(), at: Date.now() }));
  const dry = deps({ lock });
  assert.equal(await runCli(args, dry.d), 0, dry.out.join("\n"));
  assert.equal(readFileSync(lock, "utf8").length > 0, true); // untouched
});
test("lock: never stolen by age (reviewers MEDIUM): a live process's lock holds however old; only a dead process on this host frees it", async () => {
  const lock = join(lockDir, "stale.lock"), DAYMS = 86_400_000;
  writeFileSync(lock, JSON.stringify({ pid: process.pid, host: hostname(), at: Date.now() - DAYMS })); // a day old, its process alive
  assert.throws(() => takeRefillLock(lock), /another pocket-refill is running/);
  assert.throws(() => takeRefillLock(lock, Date.now() + DAYMS), /another pocket-refill is running/); // however late
  writeFileSync(lock, JSON.stringify({ pid: process.pid, host: hostname(), at: Date.now() }));
  assert.throws(() => takeRefillLock(lock), /another pocket-refill is running/);
  writeFileSync(lock, JSON.stringify({ pid: 2 ** 22 + 12345, host: hostname(), at: Date.now() })); // no such process
  let release = takeRefillLock(lock); release(); assert.equal(existsSync(lock), false);
  writeFileSync(lock, JSON.stringify({ pid: 2 ** 22 + 12345, host: "another-host", at: Date.now() - DAYMS })); // another host: never, however old
  assert.throws(() => takeRefillLock(lock), /another pocket-refill is running .* on another-host/);
  writeFileSync(lock, "garbage"); // unreadable: never, however old
  const old = (Date.now() - DAYMS) / 1000; utimesSync(lock, old, old);
  assert.throws(() => takeRefillLock(lock), /another pocket-refill is running/);
  writeFileSync(lock, JSON.stringify({ host: hostname(), at: Date.now() - DAYMS })); // no pid: never
  assert.throws(() => takeRefillLock(lock), /another pocket-refill is running/);
});
test("lock: a live holder process keeps its lock past any age (the child is still running when the parent tries)", async () => {
  const lock = join(lockDir, "live-old.lock");
  const holder = spawn(process.execPath, ["-e", `import(${JSON.stringify(new URL("../src/cli.ts", import.meta.url).href)}).then((m) => { m.takeRefillLock(${JSON.stringify(lock)}, Date.now() - 86400000); console.log("held"); setInterval(() => {}, 1000); })`], { stdio: ["ignore", "pipe", "inherit"] });
  await new Promise<void>((r, j) => { holder.stdout!.on("data", (b) => { if (String(b).includes("held")) r(); }); holder.on("exit", () => j(new Error("holder exited"))); });
  try {
    assert.throws(() => takeRefillLock(lock, Date.now() + 86_400_000), /another pocket-refill is running/);
    assert.equal(holder.exitCode, null, "the holder is still alive");
  } finally { holder.kill("SIGKILL"); await new Promise((r) => holder.on("exit", r)); }
  const release = takeRefillLock(lock); release(); // dead now: cleared
  assert.equal(existsSync(lock), false);
});
test("lock: two processes at once; the holder killed with SIGKILL leaves a lock the next run clears", async () => {
  const lock = join(lockDir, "procs.lock");
  const holder = spawn(process.execPath, ["-e", `import(${JSON.stringify(new URL("../src/cli.ts", import.meta.url).href)}).then((m) => { m.takeRefillLock(${JSON.stringify(lock)}); console.log("held"); setInterval(() => {}, 1000); })`], { stdio: ["ignore", "pipe", "inherit"] });
  await new Promise<void>((r, j) => { holder.stdout!.on("data", (b) => { if (String(b).includes("held")) r(); }); holder.on("exit", () => j(new Error("holder exited"))); });
  assert.throws(() => takeRefillLock(lock), /another pocket-refill is running .*pid \d+/);
  holder.kill("SIGKILL");
  await new Promise((r) => holder.on("exit", r));
  assert.ok(existsSync(lock), "SIGKILL skips the exit handler");
  const release = takeRefillLock(lock); release();
  assert.equal(existsSync(lock), false);
});

// ---- V7 r3: reviewer's sign-off findings 1, 2, 4, 5 ----
const H = 3_600;
/** Budget full: the vault paid 0.5 SOL to the pocket 23 h ago and 0.5 SOL 22 h ago (chain time NOW). */
const fullDay = (o: { chainNow?: number } = {}) => history([{ sig: "p22", time: NOW - 22 * H, inner: [xfer(vault, pocket, A)] }, { sig: "p23", time: NOW - 23 * H, inner: [xfer(vault, pocket, A)] }], o);

test("clock (reviewer): chain time is the window's now; a machine clock 2 h or 3 h fast refuses, nothing proposed", async () => {
  assert.equal((await sdk.pocketPaymentsInWindow(fullDay().reader, vault, [pocket], await sdk.chainNow(fullDay().reader, NOW))).used, B);
  for (const fast of [2 * H, 3 * H]) {
    await assert.rejects(sdk.chainNow(fullDay().reader, NOW + fast), /differs from chain time .* more than 60 s/);
    const t = deps({ hist: fullDay().reader, clock: NOW + fast });
    assert.equal(await runCli([...args, "--yes"], t.d), 1, t.out.join("\n"));
    assert.match(t.out.join("\n"), /differs from chain time/);
    assert.doesNotMatch(t.out.join("\n"), /Proposal #|refill pocket/);
    assert.equal(t.sent.length, 0);
  }
  // within 60 s the machine's clock is accepted, and the window still uses chain time: the budget is used
  for (const skew of [-60, 60]) {
    const t = deps({ hist: fullDay().reader, clock: NOW + skew });
    assert.equal(await runCli([...args, "--yes"], t.d), 0, t.out.join("\n"));
    assert.match(t.out.join("\n"), /24 h budget is used/);
    assert.equal(t.sent.length, 0);
  }
  await assert.rejects(sdk.chainNow(fullDay().reader, NOW + 61), /more than 60 s/);
  const down: sdk.HistoryReader = { ...fullDay().reader, chainTime: async () => { throw new Error("getBlockTime: slot 9 has no block time"); } };
  await assert.rejects(sdk.chainNow(down, NOW), /no block time/);
});
test("rpcHistory.chainTime: getSlot finalized, then getBlockTime of that slot; a null block time throws", async () => {
  const sent: { method: string; params: unknown[] }[] = [];
  const f = (bt: number | null) => (async (_u: unknown, o: { body: string }) => { const j = JSON.parse(o.body); sent.push(j); return { ok: true, status: 200, json: async () => ({ result: j.method === "getSlot" ? 77 : bt }) }; }) as unknown as typeof fetch;
  assert.equal(await sdk.rpcHistory("http://x", f(NOW)).chainTime(), NOW);
  assert.deepEqual(sent.map((x) => [x.method, x.params]), [["getSlot", [{ commitment: "finalized" }]], ["getBlockTime", [77]]]);
  await assert.rejects(sdk.rpcHistory("http://x", f(null)).chainTime(), /no block time/);
});
test("walk (reviewer): one old block time does not end it; an in-window payment listed after it is counted, a big step back refuses", async () => {
  // newest listed tx just before the window, an older-listed payment in the window (a small step back): counted
  const small = history([{ sig: "new", time: NOW - DAY - 5 }, { sig: "pay", time: NOW - DAY + 3, inner: [xfer(vault, pocket, A)] }]);
  const r = await sdk.pocketPaymentsInWindow(small.reader, vault, [pocket], NOW);
  assert.equal(r.used, A);
  assert.deepEqual(r.payments.map((p) => p.signature), ["pay"]);
  // reviewer's case: newest slot at now - 86400 - 1, an older slot's payment at now - 100: refused, never silently 0
  await assert.rejects(sdk.pocketPaymentsInWindow(history([{ sig: "new", time: NOW - DAY - 1 }, { sig: "pay", time: NOW - 100, inner: [xfer(vault, pocket, A)] }]).reader, vault, [pocket], NOW), /block times run backwards/);
  // the walk reads on through the slack before the window and stops at the first tx more than the slack older
  const deep = history([{ sig: "a", time: NOW - DAY - 10 }, { sig: "b", time: NOW - DAY - H }, { sig: "c", time: NOW - DAY - H - 1 }, { sig: "d", time: NOW - DAY - 2 * H }]);
  assert.equal((await sdk.pocketPaymentsInWindow(deep.reader, vault, [pocket], NOW)).used, 0n);
  assert.deepEqual(deep.reads, ["a", "b", "c"]);
});
test("per pocket (owner 12-11, was across all pockets): the budget paid to one pocket does not stop another's refill; the history is still read across all; naming another address refuses", async () => {
  // full budget paid to `pocket`: its refill proposes nothing, while `other` (its own budget untouched) gets A
  const t = deps({ hist: fullDay().reader });
  assert.equal(await runCli([...args, "--yes"], t.d), 0, t.out.join("\n"));
  assert.match(t.out.join("\n"), /24 h budget is used/);
  assert.equal(t.sent.length, 0);
  const o = deps({ hist: fullDay().reader });
  assert.equal(await runCli(["pocket-refill", "--pocket", other.toBase58(), "--yes"], o.d), 0, o.out.join("\n"));
  assert.match(o.out.join("\n"), /history read across all 2 pocket\(s\)/);
  assert.match(o.out.join("\n"), /with 0\.500000 SOL/);
  assert.ok(o.sent.length > 0);
  // an address off the list is refused before anything is read
  const u = deps({ hist: fullDay().reader });
  assert.equal(await runCli(["pocket-refill", "--pocket", pk(0x35).toBase58(), "--yes"], u.d), 1);
  assert.match(u.out.join("\n"), /not on the settings' pocket list/);
  assert.equal(u.sent.length, 0);
});
test("expiry (reviewer): an open refill counts while now <= valid_until (the program expires at t > valid_until)", async () => {
  const accounts = new Map<string, Acc>(); withOpen(accounts, 1n, refill(pocket, A)); // valid until NOW + DAY
  const cfg = sdk.decodeConfig5(configBytes({ last: 1n }));
  assert.equal(await sdk.pendingToPockets(reader(accounts), config, cfg, [pocket], NOW + DAY - 1), A);
  assert.equal(await sdk.pendingToPockets(reader(accounts), config, cfg, [pocket], NOW + DAY), A);
  assert.equal(await sdk.pendingToPockets(reader(accounts), config, cfg, [pocket], NOW + DAY + 1), 0n);
});
test("token gain with no owner (reviewer): refused, not skipped", async () => {
  await assert.rejects(sdk.pocketPaymentsInWindow(history([{ sig: "w", time: NOW - 100, delta: 0n, tok: { owner: null, mint: sdk.NATIVE_MINT, amount: SOL } }]).reader, vault, [pocket], NOW), /owner is not given/);
  // older than the window: not read for tokens
  assert.equal((await sdk.pocketPaymentsInWindow(history([{ sig: "w", time: NOW - DAY - 1, delta: 0n, tok: { owner: null, mint: sdk.NATIVE_MINT, amount: SOL } }]).reader, vault, [pocket], NOW)).used, 0n);
});

// ---- owner 2026-12-11 ~14:00 ET: each pocket's limits are its owner's setting, changeable later ----
const other2 = pk(0x36);
const tok = (owner: PublicKey, mint: PublicKey, time = NOW - 100): T => ({ sig: "t", time, delta: 0n, tok: { owner, mint, amount: 5n } });

test("parsePockets: objects with the owner's limits; the old list of plain addresses is refused with how to convert, never given assumed limits", () => {
  const ok = sdk.parsePockets([entry(pocket), entry(other, { maxPerRefill: null, per24h: null, minRefill: 0n }, "trading")]);
  assert.deepEqual(ok.map((p) => [p.kind, p.limits.maxPerRefill, p.limits.per24h, p.limits.minRefill]), [["relayer", A, B, MIN], ["trading", null, null, 0n]]);
  assert.deepEqual(sdk.parsePockets(undefined), []);
  assert.throws(() => sdk.parsePockets([pocket.toBase58()]), /old list of plain addresses.*No limits are assumed.*pocket-add --address/);
  assert.throws(() => sdk.parsePockets([entry(pocket), pocket.toBase58()]), /old list of plain addresses/);
  const bad: [unknown, RegExp][] = [
    [[{ ...entry(pocket), kind: "hot" }], /kind must be one of/],
    [[{ ...entry(pocket), perDay: "1" }], /unknown field\(s\) perDay/],
    [[(({ minRefill: _m, ...r }) => r)(entry(pocket))], /all set by the pocket's owner/],
    [[entry(pocket, { maxPerRefill: B + 1n })], /per-refill limit is above the 24 h limit/],
    [[entry(pocket, { per24h: 0n })], /above 0/],
    [[{ ...entry(pocket), maxPerRefill: "-1" }], /whole number/],
    [[{ ...entry(pocket), minRefill: null }], /whole number/],
    [[{ ...entry(pocket), per24h: String(1n << 64n) }], /below 2\^64/],
    [[{ ...entry(pocket), label: "" }], /label/],
    [[{ ...entry(pocket), label: "a\nb" }], /label/],
    [[entry(pocket), entry(pocket)], /listed twice/],
    [[{ ...entry(pocket), address: "nope" }], /not an address/],
    ["x", /not a list/],
  ];
  for (const [raw, why] of bad) assert.throws(() => sdk.parsePockets(raw), why);
  // stored back exactly
  assert.deepEqual(sdk.parsePockets(ok.map(sdk.pocketJson)), ok);
});
test("pocket-refill: the old list of plain addresses in the settings is refused, nothing read or proposed", async () => {
  const t = deps({ pocketsRaw: [pocket.toBase58(), other.toBase58()] });
  assert.equal(await runCli([...args, "--yes"], t.d), 1);
  assert.match(t.out.join("\n"), /old list of plain addresses.*delete the "pockets" line.*pocket-add/);
  assert.equal(t.sent.length, 0);
});
test("per-pocket limits are enforced separately: each pocket's own payments and open refills against its own limits", async () => {
  // pocket: 0.5 per refill / 1 per 24 h; other: 0.2 / 0.3; other2: 0.1 / none
  const raw = [entry(pocket), entry(other, { maxPerRefill: SOL / 5n, per24h: SOL * 3n / 10n }), entry(other2, { maxPerRefill: SOL / 10n, per24h: null })];
  const hist = () => history([{ sig: "a", time: NOW - 100, inner: [xfer(vault, pocket, B), xfer(vault, other, SOL / 10n), xfer(vault, other2, 50n * SOL)] }]).reader;
  const run = async (to: PublicKey, open: [bigint, Uint8Array][] = []) => { const t = deps({ pocketsRaw: raw, hist: hist(), open }); const code = await runCli(["pocket-refill", "--pocket", to.toBase58()], t.d); return { code, text: t.out.join("\n") }; };
  let r = await run(pocket);
  assert.equal(r.code, 0, r.text); assert.match(r.text, /24 h budget is used/);
  r = await run(other); // 0.3 - 0.1 = 0.2 left, 0.2 per refill
  assert.equal(r.code, 0, r.text); assert.match(r.text, /with 0\.200000 SOL/);
  r = await run(other, [[1n, refill(other, SOL / 20n)]]); // 0.05 open to it: 0.15 left
  assert.equal(r.code, 0, r.text); assert.match(r.text, /with 0\.150000 SOL/);
  r = await run(pocket, [[1n, refill(other, SOL / 10n)]]); // a refill open to another pocket does not count here
  assert.match(r.text, /open in the queue to it: 0\.000000 SOL/);
  r = await run(other2); // no 24 h limit: 50 SOL paid in the window does not stop it; its per-refill limit does
  assert.equal(r.code, 0, r.text); assert.match(r.text, /with 0\.100000 SOL/); assert.match(r.text, /left no 24 h limit/);
  assert.doesNotMatch(r.text, /ALERT/);
});
test("no limit (null) is unlimited, and still keeps every guard: amount needed, clock, history, tokens, cross-check", async () => {
  const raw = [entry(pocket, { maxPerRefill: null, per24h: null, minRefill: 0n }), entry(other)];
  const run = async (o: Parameters<typeof deps>[0], extra: string[] = []) => { const t = deps({ pocketsRaw: raw, ...o }); const code = await runCli([...args, ...extra, "--yes"], t.d); return { code, text: t.out.join("\n"), sent: t.sent.length }; };
  let r = await run({});
  assert.equal(r.code, 1); assert.match(r.text, /no per-refill and no 24 h limit: name the amount.*--amount/); assert.equal(r.sent, 0);
  r = await run({ hist: history([{ sig: "a", time: NOW - 100, inner: [xfer(vault, pocket, 40n * SOL)] }]).reader }, ["--amount", "25"]);
  assert.equal(r.code, 0, r.text); assert.match(r.text, /with 25\.000000 SOL/); assert.ok(r.sent > 0);
  const guards: [Parameters<typeof deps>[0], RegExp][] = [
    [{ clock: NOW + 2 * H }, /differs from chain time/],
    [{ hist: history([{ sig: "a", time: NOW, unreadable: true }]).reader }, /could not be read/],
    [{ hist: history([{ sig: "a", time: NOW - 5, inner: [xfer(vault, pocket, A)] }], { hide: ["a"] }).reader }, /history looks incomplete/],
    [{ hist: history([tok(pocket, pk(3))]).reader }, /pocket's token account gained/],
    [{ hist: history([tok(pocket, sdk.NATIVE_MINT)]).reader }, /pocket's token account gained/],
    [{ hist: null }, /cannot read the vault's history/],
  ];
  for (const [o, why] of guards) { r = await run(o, ["--amount", "1"]); assert.equal(r.code, 1, String(why)); assert.match(r.text, why); assert.equal(r.sent, 0); }
  // an amount asked for above a set limit is refused, not cut down silently
  const t = deps({});
  assert.equal(await runCli([...args, "--amount", "0.6"], t.d), 1); assert.match(t.out.join("\n"), /above this pocket's 500000000 per refill/);
  const u = deps({ hist: history([{ sig: "a", time: NOW - 5, inner: [xfer(vault, pocket, SOL * 7n / 10n)] }]).reader });
  assert.equal(await runCli([...args, "--amount", "0.4"], u.d), 1); assert.match(u.out.join("\n"), /above what is left of this pocket's 24 h limit/);
});
test("trading pocket (r28 L-4): its entry is the trading key's fee wallet, so any token paid to it is refused like any pocket's; a token to an account owned by someone else (the pocket's program address) is not its concern", async () => {
  const raw = [entry(pocket, {}, "trading"), entry(other)];
  let t = deps({ pocketsRaw: raw, hist: history([tok(pocket, pk(3))]).reader });
  assert.equal(await runCli(args, t.d), 1); assert.match(t.out.join("\n"), /pocket's token account gained/);
  t = deps({ pocketsRaw: raw, hist: history([tok(pk(0x66), pk(3))]).reader });
  assert.equal(await runCli(args, t.d), 0, t.out.join("\n"));
  assert.match(t.out.join("\n"), /A trading pocket: its trade limits live on chain .* SOL only/);
  t = deps({ pocketsRaw: raw, hist: history([tok(pocket, sdk.NATIVE_MINT)]).reader });
  assert.equal(await runCli(args, t.d), 1); assert.match(t.out.join("\n"), /pocket's token account gained So1/);
  t = deps({ pocketsRaw: raw, hist: history([tok(other, pk(3))]).reader });
  assert.equal(await runCli(args, t.d), 1); assert.match(t.out.join("\n"), /pocket's token account gained/);
  await assert.rejects(sdk.pocketPaymentsInWindow(history([]).reader, vault, [pocket], NOW, DAY, 10, 3600, [other]), /not on the pocket list/);
});

// ---- the settings commands ----
const settingsDir = mkdtempSync(join(tmpdir(), "pocket-settings-"));
let fileN = 0;
const settingsFile = (pockets?: unknown) => {
  const f = join(settingsDir, `s${fileN++}.json`);
  writeFileSync(f, JSON.stringify({ role: "propose", config: config.toBase58(), proposer: agent.toBase58(), cluster: "devnet", rpc: "http://127.0.0.1:1", ...(pockets === undefined ? {} : { pockets }) }));
  return f;
};
const onFile = (f: string) => JSON.parse(readFileSync(f, "utf8")) as { pockets?: Record<string, unknown>[]; rpc?: string };

test("pocket-add / pocket-list / pocket-remove edit the settings file: dry run first, --yes writes the whole file (mode 0600), other settings kept", async () => {
  const f = settingsFile();
  const add = ["pocket-add", "--address", pocket.toBase58(), "--kind", "rent", "--label", "rent wallet", "--max-per-refill", "0.5", "--per-24h", "1", "--min-refill", "0.01"];
  let t = deps({ settingsPath: f });
  assert.equal(await runCli(add, t.d), 0, t.out.join("\n"));
  assert.match(t.out.join("\n"), /Dry run: the settings file is unchanged/);
  assert.equal(onFile(f).pockets, undefined);
  t = deps({ settingsPath: f });
  assert.equal(await runCli([...add, "--yes"], t.d), 0, t.out.join("\n"));
  assert.deepEqual(onFile(f).pockets, [{ address: pocket.toBase58(), kind: "rent", label: "rent wallet", maxPerRefill: String(A), per24h: String(B), minRefill: String(MIN) }]);
  assert.equal(onFile(f).rpc, "http://127.0.0.1:1");
  assert.equal(statSync(f).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(settingsDir).filter((x) => x.endsWith(".tmp")), []);
  t = deps({ settingsPath: f });
  assert.equal(await runCli(["pocket-add", "--address", other.toBase58(), "--kind", "card", "--label", "card", "--max-per-refill", "none", "--per-24h", "none", "--keychain-account", "card-key", "--max-per-payment", "none", "--yes"], t.d), 0, t.out.join("\n"));
  assert.deepEqual(onFile(f).pockets![1], { address: other.toBase58(), kind: "card", label: "card", maxPerRefill: null, per24h: null, minRefill: "0", keychainAccount: "card-key", maxPerPayment: null, cardPer24h: null, providers: null });
  // r28 M-2: the card's 24 h limit and provider list are set with pocket-set-limits
  assert.equal(await runCli(["pocket-set-limits", "--address", other.toBase58(), "--card-per-24h", "2", "--providers", pk(0x48).toBase58(), "--yes"], t.d), 0, t.out.join("\n"));
  assert.equal(onFile(f).pockets![1]!.cardPer24h, String(2n * SOL)); assert.deepEqual(onFile(f).pockets![1]!.providers, [pk(0x48).toBase58()]);
  assert.equal(await runCli(["pocket-set-limits", "--address", other.toBase58(), "--card-per-24h", "none", "--providers", "none", "--yes"], t.d), 0);
  assert.equal(onFile(f).pockets![1]!.cardPer24h, null); assert.equal(onFile(f).pockets![1]!.providers, null);
  t = deps({ settingsPath: f });
  assert.equal(await runCli(["pocket-list"], t.d), 0);
  assert.match(t.out.join("\n"), /rent wallet \(rent\) .*: 0\.500000 SOL per refill, 1\.000000 SOL per 24 h, minimum refill 0\.010000 SOL/);
  assert.match(t.out.join("\n"), /card \(card\) .*: no per refill limit, no per 24 h limit/);
  // refusals: both limits required, kind, duplicate, per refill above 24 h, unknown address
  for (const [a, why] of [
    [["pocket-add", "--address", other2.toBase58(), "--kind", "wallet", "--label", "w", "--per-24h", "1", "--yes"], /both needed/],
    [["pocket-add", "--address", other2.toBase58(), "--kind", "hot", "--label", "w", "--max-per-refill", "1", "--per-24h", "1", "--yes"], /--kind must be one of/],
    [[...add, "--yes"], /already listed/],
    [["pocket-add", "--address", other2.toBase58(), "--kind", "wallet", "--label", "w", "--max-per-refill", "2", "--per-24h", "1", "--yes"], /per-refill limit is above the 24 h limit/],
    [["pocket-remove", "--address", other2.toBase58(), "--yes"], /not on the settings' pocket list/],
    [["pocket-set-limits", "--address", pocket.toBase58(), "--yes"], /at least one of/],
  ] as [string[], RegExp][]) {
    const before = readFileSync(f, "utf8"), u = deps({ settingsPath: f });
    assert.equal(await runCli(a, u.d), 1, String(why)); assert.match(u.out.join("\n"), why);
    assert.equal(readFileSync(f, "utf8"), before);
  }
  t = deps({ settingsPath: f });
  assert.equal(await runCli(["pocket-remove", "--address", other.toBase58(), "--yes"], t.d), 0, t.out.join("\n"));
  assert.deepEqual(onFile(f).pockets!.map((p) => p.address), [pocket.toBase58()]);
  // no path known: nothing written
  t = deps({});
  assert.equal(await runCli([...add, "--yes"], t.d), 1); assert.match(t.out.join("\n"), /path is not known/);
});
test("a settings edit refused by the pocket lock says the settings file was not changed, not 'nothing proposed'", async () => {
  const f = settingsFile(), lock = join(lockDir, "edit.lock");
  const release = takeRefillLock(lock); // a refill (this live process) holds the lock
  try {
    for (const a of [
      ["pocket-add", "--address", other2.toBase58(), "--kind", "wallet", "--label", "w", "--max-per-refill", "1", "--per-24h", "1", "--yes"],
      ["pocket-remove", "--address", pocket.toBase58(), "--yes"],
      ["pocket-set-limits", "--address", pocket.toBase58(), "--max-per-refill", "0.2", "--yes"],
    ]) {
      const before = readFileSync(f, "utf8"), t = deps({ settingsPath: f, lock });
      assert.equal(await runCli(a, t.d), 1, a[0]);
      const text = t.out.join("\n");
      assert.match(text, /another pocket-refill is running .* one refill or settings edit at a time; the settings file was not changed \(nothing written\)/, a[0]);
      assert.doesNotMatch(text, /nothing proposed/, a[0]);
      assert.equal(readFileSync(f, "utf8"), before);
    }
  } finally { release(); }
  // a refill refused by the same lock still says nothing was proposed
  assert.throws(() => { const r = takeRefillLock(lock); try { takeRefillLock(lock); } finally { r(); } }, /one refill at a time; nothing proposed/);
});
test("pocket-set-limits takes effect on the next refill, read fresh from the file (also by a process holding the old settings in memory)", async () => {
  const f = settingsFile([entry(pocket), entry(other)]);
  const refillNow = async () => { const t = deps({ settingsPath: f, pocketsRaw: [entry(pocket), entry(other)] }); const code = await runCli(args, t.d); return { code, text: t.out.join("\n") }; };
  let r = await refillNow();
  assert.match(r.text, /with 0\.500000 SOL/);
  let t = deps({ settingsPath: f });
  assert.equal(await runCli(["pocket-set-limits", "--address", pocket.toBase58(), "--max-per-refill", "0.2"], t.d), 0); // dry run
  assert.match(t.out.join("\n"), /before: .*0\.500000 SOL per refill[\s\S]*after: .*0\.200000 SOL per refill/);
  assert.match((await refillNow()).text, /with 0\.500000 SOL/);
  t = deps({ settingsPath: f });
  assert.equal(await runCli(["pocket-set-limits", "--address", pocket.toBase58(), "--max-per-refill", "0.2", "--yes"], t.d), 0, t.out.join("\n"));
  r = await refillNow();
  assert.equal(r.code, 0, r.text); assert.match(r.text, /with 0\.200000 SOL/);
  t = deps({ settingsPath: f });
  assert.equal(await runCli(["pocket-set-limits", "--address", pocket.toBase58(), "--max-per-refill", "none", "--per-24h", "none", "--yes"], t.d), 0, t.out.join("\n"));
  r = await refillNow();
  assert.equal(r.code, 1); assert.match(r.text, /name the amount/);
  assert.equal(statSync(f).mode & 0o777, 0o600);
  // an old-format file: the edit commands refuse too, the file untouched
  const old = settingsFile([pocket.toBase58()]), before = readFileSync(old, "utf8");
  for (const a of [["pocket-set-limits", "--address", pocket.toBase58(), "--per-24h", "1", "--yes"], ["pocket-list"], ["pocket-add", "--address", other.toBase58(), "--kind", "rent", "--label", "r", "--max-per-refill", "1", "--per-24h", "1", "--yes"]]) {
    t = deps({ settingsPath: old });
    assert.equal(await runCli(a, t.d), 1, a[0]); assert.match(t.out.join("\n"), /old list of plain addresses/);
  }
  assert.equal(readFileSync(old, "utf8"), before);
});

test("settings edits take the pocket lock: while another edit or a refill holds it, an edit is refused and the file unchanged; released after", async () => {
  const f = settingsFile([entry(pocket)]), lock = join(lockDir, "edit.lock");
  const edit = ["pocket-set-limits", "--address", pocket.toBase58(), "--max-per-refill", "0.2", "--yes"];
  // a live holder (this process's pid, as a concurrent edit or refill on this machine would leave it)
  writeFileSync(lock, JSON.stringify({ pid: process.pid, host: hostname(), at: Date.now() }));
  const before = readFileSync(f, "utf8");
  for (const a of [edit, ["pocket-remove", "--address", pocket.toBase58(), "--yes"], ["pocket-add", "--address", other.toBase58(), "--kind", "rent", "--label", "r", "--max-per-refill", "1", "--per-24h", "1", "--yes"]]) {
    const t = deps({ settingsPath: f, lock });
    assert.equal(await runCli(a, t.d), 1, a[0]);
    assert.match(t.out.join("\n"), /another pocket-refill is running/);
    assert.equal(readFileSync(f, "utf8"), before);
  }
  const dry = deps({ settingsPath: f, lock }); // a dry run writes nothing and takes no lock
  assert.equal(await runCli(edit.slice(0, -1), dry.d), 0, dry.out.join("\n"));
  // a refill in flight holds it: an edit started meanwhile is refused; after the refill, the edit runs and frees it
  unlinkSync(lock);
  let go!: () => void; const gate = new Promise<void>((r) => { go = r; });
  const r1 = deps({ settingsPath: f, lock, send: () => gate }), first = runCli([...args, "--yes"], r1.d);
  for (let i = 0; i < 50 && !existsSync(lock); i++) await new Promise((r) => setTimeout(r, 5));
  const mid = deps({ settingsPath: f, lock });
  assert.equal(await runCli(edit, mid.d), 1); assert.match(mid.out.join("\n"), /another pocket-refill is running/);
  go(); assert.equal(await first, 0, r1.out.join("\n"));
  const after = deps({ settingsPath: f, lock });
  assert.equal(await runCli(edit, after.d), 0, after.out.join("\n"));
  assert.equal(onFile(f).pockets![0]!.maxPerRefill, String(SOL / 5n));
  assert.equal(existsSync(lock), false);
});

// ---- V7 debit card pocket: card-pay ----
const invoice = pk(0x44), cardEntry = (max: bigint | null = SOL, x: Record<string, unknown> = {}) => ({ ...entry(pocket, {}, "card"), keychainAccount: "card-test", maxPerPayment: max === null ? null : String(max), ...x });
/** The card pocket's own history, newest first: each item a transfer out of the pocket (to, lamports) at a time. */
function cardHist(items: { sig: string; time: number; to: PublicKey; lamports: bigint; err?: unknown }[], o: { chainNow?: number } = {}): sdk.HistoryReader {
  const spentBy = (t: { lamports: bigint; err?: unknown }) => (t.err ? 5000 : Number(t.lamports) + 5000);
  const opening = (k: number) => items.slice(k + 1).reduce((a, t) => a - spentBy(t), 3e9);
  return {
    async chainTime() { return o.chainNow ?? NOW; },
    // V7 r2 C2-L1: the pocket's funding (0 -> 3 SOL, 3 days ago) ends every listing, so the balance chain starts at 0
    async signatures() { return [...items.map((t, i) => ({ signature: t.sig, slot: 100_000 - i, blockTime: t.time, err: t.err ?? null })), ...(items.length ? [{ signature: "fund", slot: 1, blockTime: NOW - 3 * 86_400, err: null }] : [])]; },
    async transaction(sig) {
      if (sig === "fund") return { meta: { err: null, preBalances: [0, 1], postBalances: [3e9, 1], innerInstructions: [], loadedAddresses: { writable: [], readonly: [] } }, transaction: { message: { accountKeys: [pocket.toBase58(), SYS.toBase58()], instructions: [] } } };
      const k = items.findIndex((x) => x.sig === sig), t = items[k]!, keys = [pocket.toBase58(), SYS.toBase58(), t.to.toBase58()], b = new Uint8Array(12);
      b[0] = 2; new DataView(b.buffer).setBigUint64(4, t.lamports, true);
      // V7 r1 C2-L1: a consistent chain (items are newest first; the oldest opens at 3 SOL; each opens where the older closed)
      const pre = opening(k), spent = spentBy(t);
      return { meta: { err: t.err ?? null, preBalances: [pre, 1, 0], postBalances: [pre - spent, 1, 0], innerInstructions: [], loadedAddresses: { writable: [], readonly: [] } },
        transaction: { message: { accountKeys: keys, instructions: [{ programIdIndex: 1, accounts: [0, 2], data: b58(b) }] } } };
    },
    async balance() { return items.length ? BigInt(opening(0) - spentBy(items[0]!)) : 0n; },
  };
}
// V7 r2 C2-L1: a hand-made card history ends with the pocket's funding (0 -> 3 SOL, 3 days ago) when it is exhausted,
// as a real one does, so its balance chain starts at 0.
const FUND_TX = { meta: { err: null, preBalances: [0, 1], postBalances: [3e9, 1], innerInstructions: [], loadedAddresses: { writable: [], readonly: [] } }, transaction: { message: { accountKeys: [pocket.toBase58(), SYS.toBase58()], instructions: [] } } } as sdk.RawTx;
const withFund = (h: sdk.HistoryReader): sdk.HistoryReader => ({ ...h,
  async signatures(a, b) { const s = await h.signatures(a, b); return s.length < 1000 ? [...s, { signature: "fund", slot: 0, blockTime: NOW - 3 * 86_400, err: null }] : s; },
  async transaction(sig) { return sig === "fund" ? FUND_TX : h.transaction(sig); } });
function cardDeps(o: { balance?: number; max?: bigint | null; keyAt?: PublicKey; fail?: boolean; card?: Record<string, unknown>; role?: AgentSettings["role"]; hist?: sdk.HistoryReader; clock?: number; send?: () => Promise<void> } = {}) {
  const t = deps({ balance: o.balance ?? 3 * Number(SOL), pocketsRaw: [cardEntry(o.max === undefined ? SOL : o.max, o.card), entry(other)], role: o.role ?? "propose-execute", ...(o.clock !== undefined ? { clock: o.clock } : {}) });
  t.d.history = o.hist ?? cardHist([]); // V7 r2 C2-L1: the card pocket's own history (the vault's does not list the pocket)
  const dir = mkdtempSync(join(tmpdir(), "card-jobs-")), paid: unknown[] = [];
  t.d.settings.cardJobsDir = join(dir, "jobs");
  t.d.pocketKey = async (account) => {
    assert.equal(account, "card-test");
    return { publicKey: o.keyAt ?? pocket, send: async (txs) => { await o.send?.(); if (o.fail) throw new Error("node down"); paid.push(...txs); return ["cardsig"]; } };
  };
  return { ...t, dir: join(dir, "jobs"), paid };
}
const jobs = (dir: string) => (existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith(".json")) : []);
const pay = (amount: string, expires: number | string, yes = false, inv = invoice) => ["card-pay", "--pocket", pocket.toBase58(), "--invoice", inv.toBase58(), "--amount", amount, "--expires", String(expires), ...(yes ? ["--yes"] : [])];

test("card-pay (r28 M-1): a second --yes for the same invoice sends nothing; --again (a person) pays; a prior payment on chain is refused; one card-pay per pocket at a time", async () => {
  const t = cardDeps();
  assert.equal(await runCli(pay("0.5", NOW + 600, true), t.d), 0, t.out.join("\n"));
  t.out.length = 0;
  assert.equal(await runCli(pay("0.5", NOW + 600, true), t.d), 1);
  assert.match(t.out.join("\n"), /a job file already names this invoice/); assert.equal(t.paid.length, 1);
  assert.equal(await runCli([...pay("0.5", NOW + 600, true), "--again"], t.d), 0, t.out.join("\n")); assert.equal(t.paid.length, 2);
  // an unreadable job file counts as naming it
  const u = cardDeps(); mkdirSync(u.dir, { recursive: true }); writeFileSync(join(u.dir, "x.json"), "{broken");
  assert.equal(await runCli(pay("0.5", NOW + 600, true), u.d), 1); assert.equal(u.paid.length, 0);
  // the pocket's own history shows a transfer to this invoice (no job file here, e.g. another machine): refused
  const c = cardDeps({ hist: cardHist([{ sig: "old", time: NOW - 3600, to: invoice, lamports: SOL / 2n }]) });
  assert.equal(await runCli(pay("0.5", NOW + 600, true), c.d), 1);
  assert.match(c.out.join("\n"), /already paid 0\.500000 SOL to this invoice address on chain within the invoice's lifetime \(old\)/); assert.equal(c.paid.length, 0);
  // a failed transfer to it does not count
  const f = cardDeps({ hist: cardHist([{ sig: "old", time: NOW - 3600, to: invoice, lamports: SOL / 2n, err: { x: 1 } }]) });
  assert.equal(await runCli(pay("0.5", NOW + 600, true), f.d), 0, f.out.join("\n"));
  // two at once (as two MCP calls would): the second is refused while the first is sending; nothing paid twice
  let go!: () => void; const gate = new Promise<void>((r) => { go = r; });
  const a = cardDeps({ send: () => gate }), first = runCli(pay("0.5", NOW + 600, true), a.d);
  const lock = join(a.dir, `${pocket.toBase58()}.lock`);
  for (let i = 0; i < 100 && !existsSync(lock); i++) await new Promise((r) => setTimeout(r, 5));
  const b: CliDeps = { ...a.d, out: (l: string) => a.out.push(l), pocketKey: async () => ({ publicKey: pocket, send: async (txs) => { a.paid.push(...txs); return ["sig2"]; } }) };
  assert.equal(await runCli(pay("0.5", NOW + 600, true, pk(0x46)), b), 1);
  assert.match(a.out.join("\n"), /another card-pay from this pocket is running/);
  go(); assert.equal(await first, 0); assert.equal(a.paid.length, 1); assert.equal(existsSync(lock), false);
});
test("card-pay (r28 M-2, L-7): execute role; 24 h card limit counted from chain; provider list; owner limits optional over MCP; expiry on chain time", async () => {
  const no = async (t: ReturnType<typeof cardDeps>, a: string[], re: RegExp) => { assert.equal(await runCli(a, t.d), 1); assert.match(t.out.join("\n"), re); assert.equal(t.paid.length, 0); };
  await no(cardDeps({ role: "propose" }), pay("0.5", NOW + 600, true), /may not execute/);
  // spent 0.6 SOL + fees today; limit 1 SOL: 0.5 more passes it, 0.3 does not
  const h = () => cardHist([{ sig: "p1", time: NOW - 100, to: pk(0x47), lamports: SOL * 6n / 10n }, { sig: "p0", time: NOW - DAY - 1, to: pk(0x47), lamports: SOL }]);
  await no(cardDeps({ hist: h(), card: { cardPer24h: String(SOL) } }), pay("0.5", NOW + 600, true), /spent 0\.600005 SOL in the last 24 h.*passes its 1\.000000 SOL card limit/);
  const ok = cardDeps({ hist: h(), card: { cardPer24h: String(SOL) } });
  assert.equal(await runCli(pay("0.3", NOW + 600, true), ok.d), 0, ok.out.join("\n"));
  // provider list
  await no(cardDeps({ card: { providers: [pk(0x48).toBase58()] } }), pay("0.5", NOW + 600, true), /not on .* provider list/);
  assert.equal(await runCli(pay("0.5", NOW + 600, true, pk(0x48)), cardDeps({ card: { providers: [pk(0x48).toBase58()] } }).d), 0);
  // Over MCP the owner may choose neither bound.
  const m = cardDeps(); m.d.viaMcp = true;
  assert.equal(await runCli(pay("0.5", NOW + 600, true), m.d), 0, m.out.join("\n"));
  assert.match(m.out.join("\n"), /may pay any address, no daily limit/);
  const m2 = cardDeps({ card: { cardPer24h: String(2n * SOL) } }); m2.d.viaMcp = true;
  assert.equal(await runCli(pay("0.5", NOW + 600, true), m2.d), 0, m2.out.join("\n"));
  // expiry against chain time: the machine's clock 50 s behind chain (within the skew allowed) does not stretch it
  await no(cardDeps({ clock: NOW - 50 }), pay("0.5", NOW + 119, true), /119 s left, under 120 s/);
  await no(cardDeps({ clock: NOW - 100_000 }), pay("0.5", NOW + 600, true), /differs from chain time/);
  // settings: cardPer24h/providers parse, and belong to a card pocket only
  assert.throws(() => sdk.parsePockets([{ ...entry(pocket), cardPer24h: "1" }]), /belong to a card pocket only/);
  assert.throws(() => sdk.parsePockets([cardEntry(SOL, { cardPer24h: String(SOL / 2n) })]), /maxPerPayment is above cardPer24h/);
  assert.throws(() => sdk.parsePockets([cardEntry(SOL, { providers: ["nope"] })]), /not an address/);
  assert.deepEqual(sdk.parsePockets([cardEntry(SOL, { providers: [pk(0x48).toBase58()] })])[0]!.card!.providers, [pk(0x48).toBase58()]);
});
test("settings edits (r28 I-4): a settings file that is a symbolic link is written where it points; the link stays", async () => {
  const target = settingsFile([entry(pocket)]), link = join(settingsDir, `link${fileN++}.json`);
  symlinkSync(target, link);
  const t = deps({ settingsPath: link });
  assert.equal(await runCli(["pocket-set-limits", "--address", pocket.toBase58(), "--max-per-refill", "0.2", "--yes"], t.d), 0, t.out.join("\n"));
  assert.ok(lstatSync(link).isSymbolicLink());
  assert.equal(onFile(target).pockets![0]!.maxPerRefill, String(SOL / 5n));
});
test("pocket labels (r28 L-6) are printable ASCII: bidi and zero-width characters are refused", () => {
  for (const l of ["a\u202eb", "a\u200bb", "caf\u00e9"]) assert.throws(() => sdk.parsePockets([{ ...entry(pocket), label: l }]), /printable ASCII/);
});

test("card-pay: a dry run by default writes and signs nothing; --yes pays from the pocket's own key and keeps one 0600 job file", async () => {
  const t = cardDeps();
  assert.equal(await runCli(pay("0.5", NOW + 600), t.d), 0, t.out.join("\n"));
  assert.match(t.out.join("\n"), /Dry run: nothing paid, nothing written/);
  assert.match(t.out.join("\n"), /pay 0\.500000 SOL/);
  assert.equal(t.paid.length, 0); assert.equal(existsSync(t.dir), false);
  assert.equal(await runCli(pay("0.5", NOW + 600, true), t.d), 0, t.out.join("\n"));
  assert.equal(t.paid.length, 1);
  const [ix] = t.paid[0] as sdk.TransactionInstruction[];
  assert.ok(ix!.programId.equals(SYS) && ix!.keys[0]!.pubkey.equals(pocket) && ix!.keys[1]!.pubkey.equals(invoice));
  assert.equal(Buffer.from(ix!.data).readBigUInt64LE(4), SOL / 2n);
  const files = readdirSync(t.dir);
  assert.equal(files.length, 1);
  assert.equal(statSync(t.dir).mode & 0o777, 0o700);
  assert.equal(statSync(join(t.dir, files[0]!)).mode & 0o777, 0o600);
  const job = JSON.parse(readFileSync(join(t.dir, files[0]!), "utf8"));
  assert.equal(job.status, "paid"); assert.equal(job.invoice, invoice.toBase58()); assert.equal(job.signature, "cardsig");
  // the invoice appears in full only in the job file: the output shows it shortened
  assert.ok(!t.out.join("\n").includes(invoice.toBase58()));
});
test("card-pay: refused when expired, under 2 minutes left, above the balance, above the per-payment limit, or not a card pocket", async () => {
  const no = async (t: ReturnType<typeof cardDeps>, a: string[], re: RegExp) => {
    assert.equal(await runCli(a, t.d), 1); assert.match(t.out.join("\n"), re); assert.equal(t.paid.length, 0); assert.equal(jobs(t.dir).length, 0);
  };
  await no(cardDeps(), pay("0.5", NOW - 1, true), /expired 1 s ago/);
  await no(cardDeps(), pay("0.5", NOW + 119, true), /119 s left, under 120 s/);
  assert.equal(await runCli(pay("0.5", NOW + 120), cardDeps().d), 0); // exactly 2 minutes: paid
  await no(cardDeps({ max: SOL / 4n }), pay("0.5", NOW + 600, true), /above this pocket's 250000000 per payment/);
  assert.equal(await runCli(pay("0.25", NOW + 600), cardDeps({ max: SOL / 4n }).d), 0); // at the limit: paid
  await no(cardDeps({ balance: Number(SOL / 2n) }), pay("0.5", NOW + 600, true), /refill it first/);
  await no(cardDeps(), pay("0.5", "2026-12-11T20:30:00", true), /with its zone/);
  await no(cardDeps({ keyAt: pk(0x45) }), pay("0.5", NOW + 600, true), /not this pocket/);
  const t = cardDeps(); t.d.settings.pockets = [entry(pocket), entry(other)];
  await no(t, pay("0.5", NOW + 600, true), /relayer pocket, not a card pocket/);
});
test("card-pay: a failed send leaves the job file marked unknown, so nobody pays twice blindly", async () => {
  const t = cardDeps({ fail: true });
  assert.equal(await runCli(pay("0.5", NOW + 600, true), t.d), 1);
  assert.match(t.out.join("\n"), /check the pocket's last transaction before paying again/);
  const files = readdirSync(t.dir).filter((f) => f.endsWith(".json"));
  assert.equal(files.length, 1);
  assert.equal(JSON.parse(readFileSync(join(t.dir, files[0]!), "utf8")).status, "unknown");
});
test("cardPayProblems: the boundaries, pure", () => {
  const base = { pocket, invoice, amount: SOL, expiresAt: NOW + 600, now: NOW, balance: 2n * SOL, maxPerPayment: null, rentExemptMin: 890_880n, invoiceOwner: null };
  assert.deepEqual(sdk.cardPayProblems(base), []);
  const edge = SOL + sdk.CARD_FEE_RESERVE + 890_880n;
  assert.deepEqual(sdk.cardPayProblems({ ...base, balance: edge }), []);
  assert.equal(sdk.cardPayProblems({ ...base, balance: edge - 1n }).length, 1);
  assert.match(sdk.cardPayProblems({ ...base, invoice: pocket }).join(), /the pocket itself/);
  assert.match(sdk.cardPayProblems({ ...base, invoiceOwner: sdk.TOKEN_PROGRAM }).join(), /not a plain SOL address/);
  assert.deepEqual(sdk.cardPayProblems({ ...base, invoiceOwner: SYS }), []);
  assert.match(sdk.cardPayProblems({ ...base, amount: 1000n }).join(), /new wallet needs/);
  assert.equal(sdk.parseExpiry("2026-12-11T20:30:00Z"), Date.UTC(2026, 11, 11, 20, 30) / 1000);
  assert.equal(sdk.parseExpiry("1765485000"), 1765485000);
});
test("card pockets: pocket-add needs the key's Keychain account and the per-payment limit; other kinds refuse them", async () => {
  const dir = mkdtempSync(join(tmpdir(), "card-set-")), path = join(dir, "settings.json");
  const t = deps({ pockets: null, settingsPath: path });
  writeFileSync(path, JSON.stringify(t.d.settings));
  const add = (x: string[]) => runCli(["pocket-add", "--address", pocket.toBase58(), "--label", "card", "--max-per-refill", "1", "--per-24h", "2", "--yes", ...x], t.d);
  assert.equal(await add(["--kind", "card"]), 1); assert.match(t.out.join("\n"), /needs --keychain-account .* and --max-per-payment/);
  assert.equal(await add(["--kind", "relayer", "--max-per-payment", "1"]), 1); assert.match(t.out.join("\n"), /card pocket only/);
  assert.equal(await add(["--kind", "card", "--keychain-account", "card-test", "--max-per-payment", "0.5"]), 0, t.out.join("\n"));
  const saved = JSON.parse(readFileSync(path, "utf8")).pockets[0];
  assert.equal(saved.keychainAccount, "card-test"); assert.equal(saved.maxPerPayment, String(SOL / 2n));
});

// ---- trading pocket and card flows against the hot-pocket refill guards ----
test("the refill guards: an open trading pocket proposal blocks no refill once the program is in the settings; a card payment is not a vault payment", async () => {
  const tp = pk(0x50), mint = pk(0x60), id = sdk.pocketId("desk");
  const create = sdk.proposeCreate(vault, { program: tp, id, trader: pk(0x52), venues: [pk(0x53)], mints: [mint], deposits: new Map([[mint.toBase58(), 5n]]), rent: { state: 13_000_000n, tokenAccount: 2_039_280n } });
  const cfg1 = sdk.decodeConfig5(configBytes({ last: 1n }));
  const a = new Map<string, Acc>(); withOpen(a, 1n, create.payload);
  // SDK: with the program known, its steps are checked, not refused; without, the INIT step writes an account that does
  // not exist yet and the guard refuses (fails closed)
  assert.equal((await sdk.pendingByPocket(reader(a), config, cfg1, [pocket, other], NOW, [], sdk.tradePocketKnownStep(tp, vault))).size, 0);
  await assert.rejects(sdk.pendingByPocket(reader(a), config, cfg1, [pocket, other], NOW), /does not exist yet|cannot read/);
  // a known step still cannot pay a hot pocket: a WITHDRAW into a pocket's token account is refused
  const auth = sdk.tradePocketPdas({ program: tp, owner: vault, id }).auth;
  const toPocket = sdk.encodeExecPayload5(vault, [sdk.ataCreateIx(vault, pocket, mint), sdk.tpWithdrawIx({ program: tp, owner: vault, id }, { source: sdk.pocketAta(auth, mint), dest: sdk.ataAddress(pocket, mint, sdk.TOKEN_PROGRAM), amount: 5n })]).payload;
  const b = new Map<string, Acc>(); withOpen(b, 1n, toPocket);
  await assert.rejects(sdk.pendingByPocket(reader(b), config, cfg1, [pocket, other], NOW, [], sdk.tradePocketKnownStep(tp, vault)), /gained/);
  // the CLI's refill: with the program in the settings the open create proposal is fine; without it, refused
  const t = deps({ open: [[1n, create.payload]] });
  t.d.settings.tradePocket = { program: tp.toBase58() };
  assert.equal(await runCli(args, t.d), 0, t.out.join("\n"));
  const u = deps({ open: [[1n, create.payload]] });
  assert.equal(await runCli(args, u.d), 1);
  // history: the pocket paying a card invoice is not the vault's payment and counts nothing; a trading pocket deposit
  // (a token gain of the pocket program's signing address, not a listed pocket) is not refused
  const h = history([{ sig: "card", time: NOW - 10, ixs: [xfer(pocket, invoice, SOL)] }, { sig: "dep", time: NOW - 20, ixs: [], tok: { mint, owner: auth, amount: 5n } }]);
  const r = await sdk.pocketPaymentsInWindow(h.reader, vault, [pocket, other], NOW);
  assert.equal(r.used, 0n);
  // a card pocket is refilled like any other pocket
  const c = deps({ pocketsRaw: [cardEntry(), entry(other)] });
  assert.equal(await runCli(args, c.d), 0, c.out.join("\n"));
  assert.match(c.out.join("\n"), /refill pocket .* with 0\.500000 SOL/);
});

// ---- r29 reviewer re-review ----
test("r29 N-1: SOL wrapped into a pocket's own wSOL account is refused: in an open proposal (with or without the trading program known), and in the vault's history", async () => {
  const tp = pk(0x50), ata = sdk.ataAddress(pocket, sdk.NATIVE_MINT, sdk.TOKEN_PROGRAM), cfg1 = sdk.decodeConfig5(configBytes({ last: 1n }));
  const open = (ixs: sdk.TransactionInstruction[], extra: [PublicKey, Acc][] = []) => { const a = new Map<string, Acc>(extra.map(([k, v]) => [k.toBase58(), v])); withOpen(a, 1n, sdk.encodeExecPayload5(vault, ixs).payload); return a; };
  const made = open([sdk.ataCreateIx(vault, pocket, sdk.NATIVE_MINT), ...sdk.wrapIxs(vault, ata, 5n * SOL)]);
  await assert.rejects(sdk.pendingByPocket(reader(made), config, cfg1, [pocket, other], NOW), /gained|cannot/);
  await assert.rejects(sdk.pendingByPocket(reader(made), config, cfg1, [pocket, other], NOW, [], sdk.tradePocketKnownStep(tp, vault)), /gained/);
  // the account already exists (no create step): the SOL step and the sync are each refused on their own
  const wsol = (owner: PublicKey): Acc => { const d = Buffer.alloc(165); sdk.NATIVE_MINT.toBuffer().copy(d, 0); owner.toBuffer().copy(d, 32); return { data: d, owner: sdk.TOKEN_PROGRAM, lamports: 1 }; };
  const [solStep, sync] = sdk.wrapIxs(vault, ata, 5n * SOL);
  await assert.rejects(sdk.pendingByPocket(reader(open([solStep!], [[ata, wsol(pocket)]])), config, cfg1, [pocket, other], NOW), /gained So111/);
  await assert.rejects(sdk.pendingByPocket(reader(open([sync!], [[ata, wsol(pocket)]])), config, cfg1, [pocket, other], NOW, [], sdk.tradePocketKnownStep(tp, vault)), /gained So111/);
  // the vault's own wSOL account: fine
  const mine = sdk.ataAddress(vault, sdk.NATIVE_MINT, sdk.TOKEN_PROGRAM);
  assert.equal((await sdk.pendingByPocket(reader(open(sdk.wrapIxs(vault, mine, SOL), [[mine, wsol(vault)]])), config, cfg1, [pocket, other], NOW, [], sdk.tradePocketKnownStep(tp, vault))).size, 0);
  // history: a System transfer from the vault into a token account a pocket owns (no token balance change shown) is refused
  const { reader: h } = history([{ sig: "w", time: NOW - 10, ixs: [xfer(vault, pk(0x77), SOL)], tok: { owner: pocket, mint: sdk.NATIVE_MINT, amount: 0n } }]);
  await assert.rejects(sdk.pocketPaymentsInWindow(h, vault, [pocket, other], NOW), /pocket's token account gained So111/);
  const { reader: h2 } = history([{ sig: "w", time: NOW - 10, ixs: [xfer(vault, pk(0x77), SOL)], tok: { owner: null, mint: sdk.NATIVE_MINT, amount: 0n } }]);
  await assert.rejects(sdk.pocketPaymentsInWindow(h2, vault, [pocket, other], NOW), /owner is not given/);
  const { reader: h3 } = history([{ sig: "w", time: NOW - 10, ixs: [xfer(vault, pk(0x77), SOL)], tok: { owner: pk(9), mint: sdk.NATIVE_MINT, amount: 0n } }]);
  assert.equal((await sdk.pocketPaymentsInWindow(h3, vault, [pocket, other], NOW)).used, 0n);
});
test("r29 N-2: an invoice is (address, amount, expiry[, invoice id]): a fixed provider address takes a new top-up over MCP; the same invoice again is refused; the chain matches the same amount within the invoice's lifetime", async () => {
  const prov = pk(0x48);
  const t = cardDeps({ card: { providers: [prov.toBase58()] }, hist: cardHist([]) }); t.d.viaMcp = true;
  assert.equal(await runCli(pay("0.5", NOW + 600, true, prov), t.d), 0, t.out.join("\n"));
  t.out.length = 0;
  assert.equal(await runCli(pay("0.5", NOW + 600, true, prov), t.d), 1, "the same invoice again"); assert.match(t.out.join("\n"), /a job file already names this invoice/);
  assert.equal(await runCli(pay("0.4", NOW + 900, true, prov), t.d), 0, "a new invoice to the same address: " + t.out.join("\n"));
  assert.equal(await runCli(pay("0.3", NOW + 900, true, prov), t.d), 0, "same address and expiry, another amount: " + t.out.join("\n"));
  assert.equal(await runCli([...pay("0.5", NOW + 600, true, prov), "--invoice-id", "INV-2"], t.d), 0, "same amount and expiry, another invoice id: " + t.out.join("\n"));
  assert.equal(await runCli([...pay("0.5", NOW + 600, true, prov), "--invoice-id", "INV-2"], t.d), 1, "that invoice id again");
  assert.equal(t.paid.length, 4);
  assert.equal(await runCli([...pay("0.5", NOW + 600, false, prov), "--invoice-id", "bad id!"], t.d), 1);
  // chain: the same amount to the address within 2 h before expiry is this invoice (another machine's payment); earlier, or another amount, is not
  const chain = (time: number, lamports: bigint) => cardDeps({ card: { providers: [prov.toBase58()] }, hist: cardHist([{ sig: "old", time, to: prov, lamports }]) });
  let c = chain(NOW + 600 - sdk.CARD_INVOICE_LIFETIME_SECS, SOL / 2n); c.d.viaMcp = true;
  assert.equal(await runCli(pay("0.5", NOW + 600, true, prov), c.d), 1); assert.match(c.out.join("\n"), /already paid 0\.500000 SOL to this invoice address on chain within the invoice's lifetime \(old\)/);
  c = chain(NOW + 600 - sdk.CARD_INVOICE_LIFETIME_SECS - 1, SOL / 2n); c.d.viaMcp = true;
  assert.equal(await runCli(pay("0.5", NOW + 600, true, prov), c.d), 0, c.out.join("\n"));
  c = chain(NOW - 60, SOL / 4n); c.d.viaMcp = true;
  assert.equal(await runCli(pay("0.5", NOW + 600, true, prov), c.d), 0, c.out.join("\n"));
});
test("r29 N-3: a payment whose send ended 'unknown' (or is not on chain yet) counts against cardPer24h until the chain shows it", async () => {
  const card = { cardPer24h: String(SOL) };
  const t = cardDeps({ card, fail: true, hist: cardHist([]) }); t.d.viaMcp = true;
  assert.equal(await runCli(pay("0.9", NOW + 600, true), t.d), 1); // status unknown: may have landed
  t.d.pocketKey = async () => ({ publicKey: pocket, send: async (txs) => { t.paid.push(...txs); return ["sig2"]; } });
  t.out.length = 0;
  assert.equal(await runCli(pay("0.9", NOW + 600, true, pk(0x49)), t.d), 1, "paid past the 24 h card limit: " + t.out.join("\n"));
  assert.match(t.out.join("\n"), /1 earlier payment\(s\) from this pocket \(0\.900505 SOL\) are not on chain yet/);
  assert.match(t.out.join("\n"), /passes its 1\.000000 SOL card limit/); assert.equal(t.paid.length, 0);
  // once the chain shows it, it is counted once (from chain), not twice
  t.d.history = cardHist([{ sig: "landed", time: NOW - 30, to: invoice, lamports: 9n * SOL / 10n }]);
  t.out.length = 0;
  assert.equal(await runCli(pay("0.05", NOW + 600, true, pk(0x49)), t.d), 0, t.out.join("\n"));
  assert.doesNotMatch(t.out.join("\n"), /not on chain yet/);
  // a paid job whose signature the chain does not list yet counts too
  t.out.length = 0;
  assert.equal(await runCli(pay("0.02", NOW + 600, true, pk(0x4a)), t.d), 0, t.out.join("\n"));
  assert.match(t.out.join("\n"), /1 earlier payment\(s\) from this pocket \(0\.050505 SOL\) are not on chain yet/);
  // an unreadable job file: the spending cannot be counted
  writeFileSync(join(t.dir, "broken.json"), "{");
  t.out.length = 0;
  assert.equal(await runCli(pay("0.01", NOW + 600, false, pk(0x4b)), t.d), 1);
  t.d.viaMcp = false; t.out.length = 0; // even for a person with --again
  assert.equal(await runCli([...pay("0.01", NOW + 600, false, pk(0x4b)), "--again"], t.d), 1); assert.match(t.out.join("\n"), /broken\.json cannot be read: what this pocket spent cannot be counted/);
});
test("r29 N-4: transactions the pocket did not sign are skipped; a flooded history refuses, and only a person may count from the job files (--ledger-only)", async () => {
  // a dust transfer into the pocket that it did not sign: skipped, nothing read as spent
  const dust: sdk.HistoryReader = { ...cardHist([]),
    async signatures() { return [{ signature: "dust", slot: 1, blockTime: NOW - 5, err: null }, { signature: "fund", slot: 0, blockTime: NOW - 3 * 86_400, err: null }]; },
    async transaction(sig) { if (sig === "fund") return FUND_TX; return { meta: { err: null, preBalances: [1, 3e9, 1], postBalances: [0, 3e9 + 1, 1], innerInstructions: null, loadedAddresses: null },
      transaction: { message: { accountKeys: [pk(0x31).toBase58(), pocket.toBase58(), SYS.toBase58()], instructions: [], header: { numRequiredSignatures: 1 } } } }; },
    async balance() { return 3_000_000_001n; } };
  assert.deepEqual(await sdk.cardHistory(dust, pocket, NOW), { spent: 0n, transfers: [], balance: await dust.balance(pocket, 0) }); // no inner list: not read, since the pocket did not sign
  const fell: sdk.HistoryReader = { ...dust, async transaction(sig) { if (sig === "fund") return FUND_TX; return { meta: { err: null, preBalances: [1, 3e9, 1], postBalances: [0, 2e9, 1], innerInstructions: [] }, transaction: { message: { accountKeys: [pk(0x31).toBase58(), pocket.toBase58(), SYS.toBase58()], instructions: [], header: { numRequiredSignatures: 1 } } } }; } };
  await assert.rejects(sdk.cardHistory(fell, pocket, NOW), /fell in a transaction it did not sign/);
  // flooded: more than 5,000 in the window
  const flood: sdk.HistoryReader = { ...dust, async balance() { return 3_000_000_000n; },
    async transaction() { return { meta: { err: null, preBalances: [1, 3e9, 1], postBalances: [0, 3e9, 1], innerInstructions: null, loadedAddresses: null }, transaction: { message: { accountKeys: [pk(0x31).toBase58(), pocket.toBase58(), SYS.toBase58()], instructions: [], header: { numRequiredSignatures: 1 } } } }; },
    async signatures(_p, before) { const n = before ? Number(before.slice(1)) : 0; return Array.from({ length: 1000 }, (_, i) => ({ signature: `s${n + i + 1}`, slot: 1, blockTime: NOW - 5, err: null })); } };
  await assert.rejects(sdk.cardHistory(flood, pocket, NOW), /more than 5000 transactions/);
  const t = cardDeps({ card: { cardPer24h: String(SOL) }, hist: flood });
  assert.equal(await runCli(pay("0.5", NOW + 600, true), t.d), 1); assert.match(t.out.join("\n"), /more than 5000 transactions.*--ledger-only/);
  t.d.viaMcp = true; t.out.length = 0;
  assert.equal(await runCli([...pay("0.5", NOW + 600, true), "--ledger-only"], t.d), 1); assert.match(t.out.join("\n"), /--ledger-only is for a person/);
  t.d.viaMcp = false; t.out.length = 0;
  assert.equal(await runCli([...pay("0.5", NOW + 600, true), "--ledger-only"], t.d), 0, t.out.join("\n"));
  assert.match(t.out.join("\n"), /⚠ --ledger-only: .* counted from this machine's job files only/);
  // the job files bound it: 0.5 + its fee reserve + 0.5 passes 1 SOL
  t.out.length = 0;
  assert.equal(await runCli([...pay("0.5", NOW + 900, true, pk(0x49)), "--ledger-only"], t.d), 1); assert.match(t.out.join("\n"), /passes its 1\.000000 SOL card limit/);
  assert.equal(t.paid.length, 1);
});
test("r29 L-coverage: cardHistory fails closed on a missing block time, an unreadable transaction, a missing balance, a missing inner list", async () => {
  const one = (sig: { blockTime?: number | null }, tx: unknown): sdk.HistoryReader => withFund({ ...cardHist([]), async signatures() { return [{ signature: "x", slot: 1, err: null, ...sig }]; }, async transaction() { return tx as sdk.RawTx; }, async balance() { return BigInt(3e9 - 5007); } });
  const ok = await cardHist([{ sig: "x", time: NOW - 5, to: invoice, lamports: 7n }]).transaction("x");
  await assert.rejects(sdk.cardHistory(one({ blockTime: null }, ok), pocket, NOW), /has no block time/);
  await assert.rejects(sdk.cardHistory(one({ blockTime: NOW - 5 }, null), pocket, NOW), /could not be read/);
  await assert.rejects(sdk.cardHistory(one({ blockTime: NOW - 5 }, { ...ok, meta: null }), pocket, NOW), /could not be read/);
  await assert.rejects(sdk.cardHistory(one({ blockTime: NOW - 5 }, { ...ok, transaction: { message: { ...ok!.transaction.message, accountKeys: [pk(0x31).toBase58(), SYS.toBase58(), invoice.toBase58()] } } }), pocket, NOW), /does not list the card pocket's balance/);
  await assert.rejects(sdk.cardHistory(one({ blockTime: NOW - 5 }, { ...ok, meta: { ...ok!.meta!, preBalances: [] } }), pocket, NOW), /does not list the card pocket's balance/);
  await assert.rejects(sdk.cardHistory(one({ blockTime: NOW - 5 }, { ...ok, meta: { ...ok!.meta!, innerInstructions: null } }), pocket, NOW), /no inner instruction list/);
  // and reads a good one: spent counts the fall, the transfer is listed
  const r = await sdk.cardHistory(one({ blockTime: NOW - 5 }, ok), pocket, NOW);
  assert.equal(r.spent, 5007n); assert.deepEqual(r.transfers, [{ signature: "x", time: NOW - 5, to: invoice.toBase58(), lamports: 7n }]);
});
test("r29 I-a: tpReadContext takes a mint from an associated-account step only for Create/CreateIdempotent of the derived address", async () => {
  const program = pk(0x50), mint = pk(0x61), owner = pk(0x62), ata = sdk.ataAddress(owner, mint, sdk.TOKEN_PROGRAM);
  const step = (addr: PublicKey, data: number[]) => new sdk.TransactionInstruction({ programId: sdk.ASSOCIATED_TOKEN_PROGRAM, data: Buffer.from(data),
    keys: [vault, addr, owner, mint, sdk.SYSTEM_PROGRAM, sdk.TOKEN_PROGRAM].map((pubkey) => ({ pubkey, isSigner: false, isWritable: false })) });
  const withdraw = new sdk.TransactionInstruction({ programId: program, data: Buffer.from([0]), keys: [pk(0x63), vault, ata, pk(0x64)].map((pubkey) => ({ pubkey, isSigner: false, isWritable: false })) });
  const mintOf = async (ixs: sdk.TransactionInstruction[]) => (await sdk.tpReadContext(ixs, program, async () => null, undefined)).mintOf;
  assert.ok((await mintOf([step(ata, [1]), withdraw]))(ata)?.equals(mint));
  assert.ok((await mintOf([step(ata, []), withdraw]))(ata)?.equals(mint));
  assert.equal((await mintOf([step(ata, [2]), withdraw]))(ata), null, "RecoverNested is not a create");
  assert.equal((await mintOf([step(pk(0x65), [1]), withdraw]))(pk(0x65)), null, "not the derived address");
});
test("r29 I-b/I-c: card-pay help says the human-only options assume no shell; pocket-set-limits help names card-per-24h and providers; the source words name the commitment", async () => {
  const { HELP } = await import("../src/cli.ts");
  assert.match(HELP["card-pay"]!, /holds only while the agent has no shell of its own/);
  assert.match(HELP["pocket-set-limits"]!, /card-per-24h .*providers/);
  assert.match(sdk.tpSourceWords("http://h:1/k?x=1", 9, "confirmed"), /from h:1 at confirmed slot 9/);
});

// ---- trading pocket commands against program 8cb5d74 (close moves balances, rescue, explicit no-limit flags) ----
{
  const tpProgram = pk(0x50), id = sdk.pocketId("desk"), { state, auth } = sdk.tradePocketPdas({ program: tpProgram, owner: vault, id });
  const usdc = pk(0x60), stray = pk(0x67), mint22 = pk(0x68), accts = [sdk.pocketAta(auth, usdc)];
  const fid = Buffer.alloc(32, 1), push = sdk.pythPushAccount(fid);
  const tp = { program: tpProgram.toBase58(), feeds: [{ mint: usdc.toBase58(), symbol: "USDC/USD", account: push.toBase58(), feedId: fid.toString("hex") }] };
  const tokAcc = (mint: PublicKey, owner: PublicKey, amount: bigint, program = sdk.TOKEN_PROGRAM): Acc => {
    const d = Buffer.alloc(program.equals(sdk.TOKEN_PROGRAM) ? 165 : 170); mint.toBuffer().copy(d, 0); owner.toBuffer().copy(d, 32); d.writeBigUInt64LE(amount, 64); d[108] = 1;
    return { data: d, owner: program, lamports: 2_039_280 };
  };
  const stateAcc = (o: { trader?: boolean } = {}): Acc => {
    const d = Buffer.alloc(sdk.TP_POCKET_LEN); d.write("TPOCKET1", 0); vault.toBuffer().copy(d, 8);
    if (o.trader !== false) pk(0x52).toBuffer().copy(d, 40);
    auth.toBuffer().copy(d, 72); d[106] = 1; d[107] = 1; Buffer.from(id).copy(d, 108); pk(0x53).toBuffer().copy(d, 140); accts[0]!.toBuffer().copy(d, 396);
    d[675] = 1; d[676] = 6; push.toBuffer().copy(d, 677); fid.copy(d, 709); // feed 0 at S_FEEDS = 675
    return { data: d, owner: tpProgram, lamports: 13_000_000 };
  };
  const tpDeps = (extra: [PublicKey, Acc][] = []) => deps({ tp, accts: [[state, stateAcc()], [accts[0]!, tokAcc(usdc, auth, 5n)], ...extra] });
  // the test config's program allowlist lacks the pocket program, so each proposal stops at "may not call" after its words
  const run = async (a: string[], extra: [PublicKey, Acc][] = []) => { const t = tpDeps(extra); const code = await runCli(a, t.d); return { code, text: t.out.join("\n"), sent: t.sent.length }; };

  test("trade-pocket-close (8cb5d74): with the key still set, each balance to the vault's own token account, named with its mint; every step read", async () => {
    const r = await run(["trade-pocket-close", "--name", "desk"]);
    assert.match(r.text, /the trading key is still set: it may trade until this runs/);
    assert.match(r.text, new RegExp(`close it: move all of ${accts[0]!.toBase58()} \\(mint ${usdc.toBase58()}\\) to ${sdk.ataAddress(vault, usdc, sdk.TOKEN_PROGRAM).toBase58()} \\(the vault's own token account\\)`));
    assert.doesNotMatch(r.text, /step \d+: ✗|cannot read/);
    assert.equal(r.sent, 0);
  });
  test("trade-pocket-close / -withdraw / -rescue with wSOL: reads pre-existing vault wSOL ATA balance, declares it, and warns on unrevoked close (error 71)", async () => {
    const W = sdk.NATIVE_MINT, wAcc = sdk.pocketAta(auth, W), vaultWsolAta = sdk.ataAddress(vault, W, sdk.TOKEN_PROGRAM);
    const pocketWsol = 1_774_926n, vaultWsol = 500_000n, rent = 2_039_280n; // (128 + 165) * 6960
    const wState = (): Acc => {
      const d = Buffer.alloc(sdk.TP_POCKET_LEN); d.write("TPOCKET1", 0); vault.toBuffer().copy(d, 8);
      pk(0x52).toBuffer().copy(d, 40); auth.toBuffer().copy(d, 72); d[106] = 1; d[107] = 1;
      Buffer.from(id).copy(d, 108); pk(0x53).toBuffer().copy(d, 140); wAcc.toBuffer().copy(d, 396);
      return { data: d, owner: tpProgram, lamports: 13_000_000 };
    };
    const runW = async (a: string[], extra: [PublicKey, Acc][] = []) => {
      const t = deps({ tp, accts: [[state, wState()], [wAcc, tokAcc(W, auth, pocketWsol)], [vaultWsolAta, tokAcc(W, vault, vaultWsol)], ...extra] });
      const code = await runCli(a, t.d);
      return { code, text: t.out.join("\n") };
    };
    const expectedDecl = rent + pocketWsol + vaultWsol;
    const cl = await runW(["trade-pocket-close", "--name", "desk"]);
    assert.match(cl.text, /error 71, DeclarationExceeded.*revoke first and re-propose/);
    assert.match(cl.text, new RegExp(`vault's own wrapped-SOL account holds ${vaultWsol} lamports`));
    assert.match(cl.text, new RegExp(`declared outflow: ${expectedDecl} of SOL \\(lamports\\)`));

    const wd = await runW(["trade-pocket-withdraw", "--name", "desk", "--mint", W.toBase58(), "--amount", "all"]);
    assert.match(wd.text, new RegExp(`vault's own wrapped-SOL account holds ${vaultWsol} lamports`));
    assert.match(wd.text, new RegExp(`declared outflow: ${expectedDecl} of SOL \\(lamports\\)`));

    const rs = await runW(["trade-pocket-rescue", "--name", "desk", "--source", stray.toBase58(), "--amount", "all"], [[stray, tokAcc(W, auth, pocketWsol)]]);
    assert.match(rs.text, new RegExp(`vault's own wrapped-SOL account holds ${vaultWsol} lamports`));
    assert.match(rs.text, new RegExp(`declared outflow: ${expectedDecl} of SOL \\(lamports\\)`));
  });
  test("trade-pocket-rescue: a stray Token-2022 account of the pocket's signing address to the vault's own account; others refused", async () => {
    const ok = await run(["trade-pocket-rescue", "--name", "desk", "--source", stray.toBase58(), "--amount", "all"], [[stray, tokAcc(mint22, auth, 9n, sdk.TOKEN_2022_PROGRAM)]]);
    assert.match(ok.text, new RegExp(`rescue 9 base units of mint ${mint22.toBase58()} from token account ${stray.toBase58()} .* to ${sdk.ataAddress(vault, mint22, sdk.TOKEN_2022_PROGRAM).toBase58()} \\(the vault's own token account\\)`));
    const notAuth = await run(["trade-pocket-rescue", "--name", "desk", "--source", stray.toBase58(), "--amount", "all"], [[stray, tokAcc(mint22, pk(0x6c), 9n)]]);
    assert.equal(notAuth.code, 1); assert.match(notAuth.text, /not owned by the pocket's signing address/);
    const own = await run(["trade-pocket-rescue", "--name", "desk", "--source", accts[0]!.toBase58(), "--amount", "1"]);
    assert.equal(own.code, 1); assert.match(own.text, /use trade-pocket-withdraw/);
    const more = await run(["trade-pocket-rescue", "--name", "desk", "--source", stray.toBase58(), "--amount", "10"], [[stray, tokAcc(mint22, auth, 9n)]]);
    assert.equal(more.code, 1); assert.match(more.text, /holds 9, less than 10/);
  });
  test("trade-pocket-risk (8cb5d74): no limit is said as none (⚠ in words); an unsaid or 0 limit is refused; off stops trading unless allow-unpriced", async () => {
    const r = (a: string[]) => run(["trade-pocket-risk", "--name", "desk", ...a]);
    const unsaid = await r(["--max-age", "60"]);
    assert.equal(unsaid.code, 1); assert.match(unsaid.text, /--day-notional: an amount in the quote currency, or none/);
    const zero = await r(["--max-age", "60", "--day-notional", "100", "--day-loss", "0"]);
    assert.equal(zero.code, 1); assert.match(zero.text, /--day-loss: 0 is not a limit/);
    const none = await r(["--max-age", "60", "--day-notional", "none", "--day-loss", "none"]);
    assert.match(none.text, /daily value traded: ⚠ no daily volume limit; daily loss: ⚠ no daily loss limit/);
    const set = await r(["--max-age", "60", "--day-notional", "1000", "--day-loss", "50"]);
    assert.match(set.text, /daily value traded: 1000 USD; daily loss: 50 USD/);
    const off = await r(["--off"]);
    assert.match(off.text, /trading is refused until the owner sets a price check/);
    const unp = await r(["--off", "--allow-unpriced"]);
    assert.match(unp.text, /⚠ trading without a price check/);
    const alone = await r(["--allow-unpriced"]);
    assert.equal(alone.code, 1); assert.match(alone.text, /--allow-unpriced goes with --off/);
  });
}

// ---- r29c (reviewer) card-pay findings ----
test("r29c M1: the same invoice from two card pockets at once sends at most once (an invoice-wide lock over the check, the job file and the send)", async () => {
  const p2 = pk(0x35), card2 = { ...entry(p2, {}, "card"), label: "card two", keychainAccount: "card-b", maxPerPayment: String(SOL) };
  const t = deps({ balance: 3 * Number(SOL), pocketsRaw: [cardEntry(SOL, { keychainAccount: "card-a" }), card2], role: "propose-execute" });
  t.d.history = { ...cardHist([]), async signatures() { return []; } };
  t.d.settings.cardJobsDir = join(mkdtempSync(join(tmpdir(), "card-jobs-")), "jobs");
  let sends = 0;
  t.d.pocketKey = async (account) => ({ publicKey: account === "card-a" ? pocket : p2, send: async () => { sends++; await new Promise((r) => setTimeout(r, 50)); return [`sig${sends}`]; } });
  const args = (from: PublicKey) => ["card-pay", "--pocket", from.toBase58(), "--invoice", invoice.toBase58(), "--amount", "0.5", "--expires", String(NOW + 600), "--yes"];
  const codes = await Promise.all([runCli(args(pocket), t.d), runCli(args(p2), t.d)]);
  assert.equal(sends, 1, t.out.join("\n"));
  assert.deepEqual([...codes].sort(), [0, 1]);
  assert.match(t.out.join("\n"), /another card-pay to this invoice address is running|a job file already names this invoice/);
});
test("r29c M2: a just-sent payment the history does not list yet reserves the 24 h budget, with its fee, for a different invoice", async () => {
  const t = cardDeps({ card: { cardPer24h: String(SOL) }, hist: cardHist([]) }); // the history never catches up
  assert.equal(await runCli(pay("0.6", NOW + 600, true), t.d), 0, t.out.join("\n"));
  t.out.length = 0;
  assert.equal(await runCli(pay("0.4", NOW + 600, true, pk(0x49)), t.d), 1, "0.6 + 0.4 + two fees against 1 SOL: " + t.out.join("\n"));
  assert.match(t.out.join("\n"), /not on chain yet and may still land: counted as spent/); assert.equal(t.paid.length, 1);
  // with room for both and their fees (0.600505 + 0.398 + 0.000505 <= 1), it pays
  t.out.length = 0;
  assert.equal(await runCli(pay("0.398", NOW + 600, true, pk(0x4a)), t.d), 0, t.out.join("\n")); assert.equal(t.paid.length, 2);
});
test("r29c L1: the candidate's own fee counts against cardPer24h: an exact-cap payment is refused, one with fee headroom is paid", async () => {
  const t = cardDeps({ max: SOL / 2n, card: { cardPer24h: String(SOL / 2n) }, hist: cardHist([]) });
  assert.equal(await runCli(pay("0.5", NOW + 600, false), t.d), 1);
  assert.match(t.out.join("\n"), /up to 0\.000505 SOL for its fee that passes its 0\.500000 SOL card limit/);
  t.out.length = 0;
  assert.equal(await runCli(pay("0.499495", NOW + 600, false), t.d), 0, t.out.join("\n"));
});
test("r29c M3: the chain search reaches every transfer inside any payable invoice's lifetime (the lifetime fits the scanned window)", () => {
  // a payable invoice has at least CARD_MIN_LEFT_SECS left, so its lifetime starts after now - (LIFETIME - MIN_LEFT),
  // and cardHistory reads back to now - 24 h - 1 h: a payment of this invoice can never fall outside the scan
  assert.ok(sdk.CARD_INVOICE_LIFETIME_SECS - sdk.CARD_MIN_LEFT_SECS <= sdk.POCKET_WINDOW_SECS);
});
test("V7 r1 C2-L1: cardHistory fails closed like pocketPaymentsInWindow: an account index with no key, a short or broken balance chain, block times running backwards", async () => {
  const h = cardHist([{ sig: "a", time: NOW - 10, to: invoice, lamports: 7n }, { sig: "b", time: NOW - 20, to: invoice, lamports: 9n }]);
  assert.equal((await sdk.cardHistory(h, pocket, NOW)).transfers.length, 2, "a consistent history reads");
  // 1. the invoice is in a lookup table the RPC does not give (loadedAddresses missing): index 3 has no key
  const alt: sdk.HistoryReader = { ...h, async transaction(sig) { const t = (await h.transaction(sig))!; return { ...t, meta: { ...t.meta!, loadedAddresses: null }, transaction: { message: { ...t.transaction.message, instructions: [{ programIdIndex: 1, accounts: [0, 3], data: t.transaction.message.instructions[0]!.data }] } } }; } };
  await assert.rejects(sdk.cardHistory(alt, pocket, NOW), /account index has no key/);
  const badInner: sdk.HistoryReader = { ...h, async transaction(sig) { const t = (await h.transaction(sig))!; return { ...t, meta: { ...t.meta!, innerInstructions: [{ index: 0 } as never] } }; } };
  await assert.rejects(sdk.cardHistory(badInner, pocket, NOW), /no inner instruction list/);
  // 2. the RPC leaves out the newest transaction: what the pocket holds now does not match
  const lagging: sdk.HistoryReader = { ...h, async signatures() { return (await h.signatures(pocket)).slice(1); } };
  await assert.rejects(sdk.cardHistory(lagging, pocket, NOW), /holds .* lamports, but .* after the newest transaction listed/);
  //    or one in the middle: the chain of balances breaks
  const three = cardHist([{ sig: "a", time: NOW - 10, to: invoice, lamports: 7n }, { sig: "m", time: NOW - 15, to: invoice, lamports: 8n }, { sig: "b", time: NOW - 20, to: invoice, lamports: 9n }]);
  const gap: sdk.HistoryReader = { ...three, async signatures() { return (await three.signatures(pocket)).filter((s) => s.signature !== "m"); } };
  await assert.rejects(sdk.cardHistory(gap, pocket, NOW), /before the next transaction listed/);
  // 3. block times run backwards: an old one listed first must not end the walk before newer ones in the window
  const back: sdk.HistoryReader = { ...h, async signatures() { const [a, b] = await h.signatures(pocket); return [{ ...b!, blockTime: NOW - 10 * 86_400 }, a!]; } };
  await assert.rejects(sdk.cardHistory(back, pocket, NOW), /block times run backwards/);
});
test("V7 r2 C2-L1 (reviewer): cardHistory refuses an empty or exhausted listing that does not reach 0, and checks block times across the stop page", async () => {
  // 1. an empty listing while the pocket holds SOL: something is missing
  await assert.rejects(sdk.cardHistory({ ...cardHist([]), async balance() { return 3_000_000_000n; } }, pocket, NOW), /holds 3000000000 lamports, but 0 after the newest/);
  // 2. a short listing whose oldest transaction (in the window) opens above 0: older payments may be missing
  const h = cardHist([{ sig: "a", time: NOW - 10, to: invoice, lamports: 7n }]);
  const noFund: sdk.HistoryReader = { ...h, async signatures() { return (await h.signatures(pocket)).filter((s) => s.signature !== "fund"); } };
  await assert.rejects(sdk.cardHistory(noFund, pocket, NOW), /oldest transaction listed starts with 3000000000 lamports in the pocket, not 0/);
  // 3. the stop transaction is the 1,000th: page two is still read for block times, and one running backwards is refused
  const page1 = [...Array.from({ length: 999 }, (_, i) => ({ signature: `n${i}`, slot: 10_000 - i, blockTime: NOW - 5, err: null })), { signature: "fund", slot: 9_000, blockTime: NOW - 2 * 86_400, err: null }];
  const page2 = [{ signature: "late", slot: 8_000, blockTime: NOW - 10, err: null }];
  const neutral = { meta: { err: null, preBalances: [3e9, 1], postBalances: [3e9, 1], innerInstructions: [], loadedAddresses: { writable: [], readonly: [] } }, transaction: { message: { accountKeys: [pocket.toBase58(), SYS.toBase58()], instructions: [] } } } as sdk.RawTx;
  const paged: sdk.HistoryReader = { ...cardHist([]), async signatures(_p, before) { return before ? page2 : page1; },
    async transaction(sig) { return sig === "fund" ? FUND_TX : neutral; }, async balance() { return 3_000_000_000n; } };
  await assert.rejects(sdk.cardHistory(paged, pocket, NOW), /block times run backwards/);
  // and the same history without the backwards one reads
  const fine: sdk.HistoryReader = { ...paged, async signatures(_p, before) { return before ? [] : page1; } };
  assert.equal((await sdk.cardHistory(fine, pocket, NOW)).spent, 0n);
});
