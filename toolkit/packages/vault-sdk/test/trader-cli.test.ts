// pq-trader (trader-cli.ts): the trading key's own tool. Dry run by default; a trade syncs every wrapped-SOL pocket
// account first (program eb872ed refuses TRADE on an unsynced one, NativeMismatch 6023); revoke-self; the key must be
// the one the settings name; program errors in words. Fake chain only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, type TransactionInstruction } from "@solana/web3.js";
import * as sdk from "../src/index.ts";
import { realTraderDeps, runTraderCli, type Simulation, type TraderDeps } from "../src/trader-cli.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const program = pk(0x50), vault = pk(0x51), trader = pk(0x52), venue = pk(0x53), usdc = pk(0x60);
const id = sdk.pocketId("desk"), { state, auth } = sdk.tradePocketPdas({ program, owner: vault, id });
const wsolAcc = sdk.pocketAta(auth, sdk.NATIVE_MINT), usdcAcc = sdk.pocketAta(auth, usdc);
type Acc = { data: Buffer; owner: PublicKey; lamports: number };

function stateAcc(o: { revoked?: boolean; accounts: PublicKey[]; risk?: { maxAge: number; notional: bigint; loss: bigint }; used?: bigint }): Acc {
  const d = Buffer.alloc(sdk.TP_POCKET_LEN);
  d.write("TPOCKET1", 0); vault.toBuffer().copy(d, 8); if (!o.revoked) trader.toBuffer().copy(d, 40); auth.toBuffer().copy(d, 72);
  d[106] = 1; d[107] = o.accounts.length; Buffer.from(id).copy(d, 108); venue.toBuffer().copy(d, 140);
  o.accounts.forEach((a, i) => a.toBuffer().copy(d, 396 + 32 * i));
  d[674] = sdk.RISK_UNPRICED_OK; // 8cb5d74: a pocket without a price check trades only with this flag
  if (o.risk) { d.writeUInt32LE(o.risk.maxAge, 652); d.writeUInt16LE(100, 656); d.writeBigUInt64LE(o.risk.notional, 658); d.writeBigUInt64LE(o.risk.loss, 666); d[674] = 0; }
  if (o.used !== undefined) { const b = 675 + 66 * 8; d.writeBigUInt64LE(555n, b); d.writeBigUInt64LE(o.used, b + 8); } // hour 555 = 2,000,000 s
  return { data: d, owner: program, lamports: 1 };
}
const tokAcc = (mint: PublicKey, amount: bigint): Acc => { const d = Buffer.alloc(165); mint.toBuffer().copy(d, 0); auth.toBuffer().copy(d, 32); d.writeBigUInt64LE(amount, 64); return { data: d, owner: sdk.TOKEN_PROGRAM, lamports: 1 }; };
const VENUE_IX = JSON.stringify({ programId: venue.toBase58(), accounts: [{ pubkey: auth.toBase58(), isSigner: false, isWritable: false }, { pubkey: wsolAcc.toBase58(), isSigner: false, isWritable: true }], data: Buffer.from([7]).toString("base64") });

function deps(o: { revoked?: boolean; accounts?: PublicKey[]; keyAt?: PublicKey; fail?: string; sim?: Simulation; risk?: { maxAge: number; notional: bigint; loss: bigint }; used?: bigint } = {}) {
  const accounts = o.accounts ?? [wsolAcc, usdcAcc];
  const chain = new Map<string, Acc>([[state.toBase58(), stateAcc({ revoked: o.revoked, accounts, risk: o.risk, used: o.used })], [wsolAcc.toBase58(), tokAcc(sdk.NATIVE_MINT, 1000n)], [usdcAcc.toBase58(), tokAcc(usdc, 5n)]]);
  const out: string[] = [], sent: TransactionInstruction[][] = [], sims: PublicKey[][] = [];
  let keyAsked = 0;
  const d: TraderDeps = {
    conn: { getAccountInfo: async (k: PublicKey) => chain.get(k.toBase58()) ?? null },
    settings: { program: program.toBase58(), owner: vault.toBase58(), name: "desk", trader: trader.toBase58(), keychainAccount: "t", rpc: "http://127.0.0.1:1" },
    out: (l) => out.push(l), now: () => 2_000_000, readFile: () => VENUE_IX,
    key: async () => { keyAsked++; return { publicKey: o.keyAt ?? trader, send: async (txs) => { if (o.fail) throw new Error(o.fail); sent.push(...txs); return ["tsig"]; } }; },
    simulate: async (_p, _ixs, _alts, watch) => { sims.push(watch ?? []); return o.sim ?? { err: null, logs: [], unitsConsumed: 30_000, accounts: [tokAcc(sdk.NATIVE_MINT, 900n).data, tokAcc(usdc, 20n).data, null] }; },
  };
  return { d, out, sent, sims, keyAsked: () => keyAsked };
}
const trade = (yes = false) => ["trade", "--in", sdk.NATIVE_MINT.toBase58(), "--out", usdc.toBase58(), "--max-in", "100", "--min-out", "1", "--venue-ix", "v.json", ...(yes ? ["--yes"] : [])];

test("trade: dry run signs nothing; --yes sends SyncNative on each wrapped-SOL pocket account, then TRADE, in one transaction", async () => {
  const t = deps();
  assert.equal(await runTraderCli(trade(), t.d), 0, t.out.join("\n"));
  assert.match(t.out.join("\n"), /1 wrapped-SOL account\(s\) synced first/);
  assert.match(t.out.join("\n"), /Dry run/); assert.equal(t.sent.length, 0);
  assert.equal(await runTraderCli(trade(true), t.d), 0, t.out.join("\n"));
  assert.equal(t.sent.length, 1);
  const [sync, tr] = t.sent[0]!;
  assert.ok(sync!.programId.equals(sdk.TOKEN_PROGRAM)); assert.deepEqual([...sync!.data], [17]);
  assert.ok(sync!.keys[0]!.pubkey.equals(wsolAcc) && sync!.keys[0]!.isWritable && !sync!.keys[0]!.isSigner);
  assert.ok(tr!.programId.equals(program)); assert.equal(tr!.data[0], sdk.TP_IX.TRADE);
  assert.equal(t.sent[0]!.length, 2);
  // no wrapped-SOL account: TRADE alone
  const u = deps({ accounts: [usdcAcc, sdk.pocketAta(auth, pk(0x61))] });
  u.d.conn = { getAccountInfo: async (k: PublicKey) => (k.equals(state) ? stateAcc({ accounts: [usdcAcc, sdk.pocketAta(auth, pk(0x61))] }) : k.equals(usdcAcc) ? tokAcc(usdc, 5n) : tokAcc(pk(0x61), 1n)) };
  assert.equal(await runTraderCli(["trade", "--in", "0", "--out", "1", "--max-in", "1", "--min-out", "1", "--venue-ix", "v", "--yes"], u.d), 0, u.out.join("\n"));
  assert.equal(u.sent[0]!.length, 1);
});
test("trade: refused when revoked, when the key is not the settings' key; a NativeMismatch is explained", async () => {
  const r = deps({ revoked: true });
  assert.equal(await runTraderCli(trade(true), r.d), 1); assert.match(r.out.join("\n"), /revoked/); assert.equal(r.sent.length, 0);
  const k = deps({ keyAt: pk(0x5a) });
  assert.equal(await runTraderCli(trade(true), k.d), 1); assert.match(k.out.join("\n"), /but the settings name/);
  const f = deps({ fail: "Transaction simulation failed: custom program error: 0x1787" });
  assert.equal(await runTraderCli(trade(true), f.d), 1);
  assert.match(f.out.join("\n"), /NativeMismatch: a wrapped-SOL pocket account is out of sync/);
  assert.equal(sdk.TP_ERRORS[0x1787], "NativeMismatch");
});
test("revoke-self: dry run first; --yes sends REVOKE_SELF signed by the trading key only; refused when already revoked", async () => {
  const t = deps();
  assert.equal(await runTraderCli(["revoke-self"], t.d), 0); assert.equal(t.sent.length, 0);
  assert.equal(await runTraderCli(["revoke-self", "--yes"], t.d), 0, t.out.join("\n"));
  const [ix] = t.sent[0]!;
  assert.equal(ix!.data[0], sdk.TP_IX.REVOKE_SELF);
  assert.deepEqual(ix!.keys.filter((x) => x.isSigner).map((x) => x.pubkey.toBase58()), [trader.toBase58()]);
  const r = deps({ revoked: true });
  assert.equal(await runTraderCli(["revoke-self", "--yes"], r.d), 1); assert.match(r.out.join("\n"), /already revoked/);
});
test("the trader tool has no command that moves value out of the pocket or widens the key", async () => {
  const t = deps();
  for (const c of ["withdraw", "sweep", "close", "set-risk", "venues"]) assert.equal(await runTraderCli([c], t.d), 1, c);
  assert.equal(await runTraderCli(["status"], t.d), 0); assert.match(t.out.join("\n"), /trading key: this key/);
});

// Trader MCP (v7-trader-mcp): every trade is simulated first, a dry run and a quote too; a trade the program would refuse
// is refused with the reason before anything is signed; the remaining daily budget is shown.
const venueFail = (code: number, who: PublicKey): Simulation => ({ err: { InstructionError: [1, { Custom: code }] }, logs: [`Program ${who.toBase58()} invoke [1]`, `Program ${who.toBase58()} failed: custom program error: 0x${code.toString(16)}`] });
test("trade: simulated first; a dry run shows the quote; a refusal the program would give is named and nothing is signed", async () => {
  const t = deps();
  assert.equal(await runTraderCli(trade(), t.d), 0, t.out.join("\n"));
  assert.match(t.out.join("\n"), /simulated: 30000 compute units[\s\S]*quote: sells 100 of account 0 .*buys 15 of account 1/);
  assert.deepEqual(t.sims[0]!.map(String), [wsolAcc, usdcAcc, state].map(String));
  assert.equal(t.keyAsked(), 0);
  const f = deps({ sim: venueFail(6021, program) });
  assert.equal(await runTraderCli(trade(true), f.d), 1);
  assert.match(f.out.join("\n"), /simulation failed: .*DailyNotional: the daily value-traded limit would be passed\. Nothing signed or sent/);
  assert.equal(f.sent.length, 0); assert.equal(f.keyAsked(), 0);
  // the venue's own error number is the venue's, never read as a pocket error
  const v = deps({ sim: { ...venueFail(6001, venue), logs: [...venueFail(6001, venue).logs, `Program ${program.toBase58()} failed: custom program error: 0x1771`] } });
  assert.equal(await runTraderCli(trade(), v.d), 1);
  assert.match(v.out.join("\n"), new RegExp(`program ${venue.toBase58()} fails: custom program error: 0x1771`)); assert.doesNotMatch(v.out.join("\n"), /NotTrader/);
  const n = deps(); n.d.simulate = undefined;
  assert.equal(await runTraderCli(trade(true), n.d), 1); assert.match(n.out.join("\n"), /cannot simulate: a trade is never sent unsimulated/); assert.equal(n.sent.length, 0);
});
test("quote: the trade simulated and never signed; a venue instruction or a Jupiter route, one of them", async () => {
  const t = deps({ risk: { maxAge: 60, notional: 20_000_000n, loss: 1_000_000n }, used: 5_000_000n });
  t.d.readFile = () => JSON.stringify({ ...JSON.parse(VENUE_IX), accounts: [] });
  assert.equal(await runTraderCli(["quote", "--in", "0", "--out", "1", "--max-in", "100", "--min-out", "1", "--venue-ix", "v"], t.d), 1, "no price feeds: refused before simulating");
  assert.match(t.out.join("\n"), /has no price feed/);
  const u = deps();
  assert.equal(await runTraderCli(["quote", "--in", "0", "--out", "1", "--max-in", "100", "--min-out", "1", "--venue-ix", "v"], u.d), 0, u.out.join("\n"));
  assert.match(u.out.join("\n"), /quote: sells 100/); assert.equal(u.sent.length, 0); assert.equal(u.keyAsked(), 0);
  assert.equal(await runTraderCli(["quote", "--in", "0", "--out", "1", "--max-in", "1", "--min-out", "1", "--venue-ix", "v", "--yes"], u.d), 1, "quote has no --yes");
  assert.equal(await runTraderCli(["quote", "--in", "0", "--out", "1", "--venue-ix", "v", "--route-file", "r"], u.d), 1);
  assert.equal(await runTraderCli(["quote", "--in", "0", "--out", "1"], u.d), 1);
  assert.equal(u.sent.length, 0);
});
test("status: limits, the 24 h used and what is left of each daily limit, and this key's SOL for fees", async () => {
  const t = deps({ risk: { maxAge: 60, notional: 20_000_000n, loss: 1_000_000n }, used: 5_000_000n });
  t.d.conn.getBalance = async () => 2_500_000_000;
  assert.equal(await runTraderCli(["status"], t.d), 0, t.out.join("\n"));
  const o = t.out.join("\n");
  assert.match(o, /daily value traded: 20 quote; daily loss: 1 quote/);
  assert.match(o, /last 24 h: traded 5 quote, lost 0 quote; left in the rolling 24 h: value traded 15 quote of 20 quote, loss 1 quote of 1 quote/);
  assert.match(o, /this key's SOL for fees: 2\.5/);
});
test("key file: mode 0600 only; the key text never appears in an error; keyFile and keychainAccount are exclusive", async () => {
  const { mkdtempSync, writeFileSync, chmodSync } = await import("node:fs"), { join } = await import("node:path"), { tmpdir } = await import("node:os");
  const kp = Keypair.generate(), dir = mkdtempSync(join(tmpdir(), "trader-key-")), f = join(dir, "k.json");
  writeFileSync(f, JSON.stringify([...kp.secretKey])); chmodSync(f, 0o644);
  const base = { program: program.toBase58(), owner: vault.toBase58(), name: "desk", trader: kp.publicKey.toBase58(), rpc: "http://127.0.0.1:9", keyFile: f };
  await assert.rejects(realTraderDeps(base, () => {}).key(), /can be read by other users \(mode 644\): chmod 600/);
  chmodSync(f, 0o600);
  assert.ok((await realTraderDeps(base, () => {}).key()).publicKey.equals(kp.publicKey));
  await assert.rejects(realTraderDeps({ ...base, keychainAccount: "x" }, () => {}).key(), /name both keyFile and keychainAccount/);
  const bad = join(dir, "bad.json"); writeFileSync(bad, JSON.stringify([...kp.secretKey.slice(0, 40)]), { mode: 0o600 });
  const e = await realTraderDeps({ ...base, keyFile: bad }, () => {}).key().then(() => null, (x: Error) => x.message);
  assert.match(e!, /its text is not shown/); assert.ok(!e!.includes(String(kp.secretKey[0]) + ","), e!);
});
