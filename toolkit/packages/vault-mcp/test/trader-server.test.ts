// The pq-trader MCP server (trader-server.ts): the trading key's CLI as tools. One test per tool, plus the key rules:
// no tool takes a key, no output shows one, a trade the program would refuse is refused before anything is signed.
// In-process with a fake chain, plus one spawn over real stdio with a key file. No network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair, PublicKey, type TransactionInstruction } from "@solana/web3.js";
import * as sdk from "../../vault-sdk/src/index.ts";
import { TRADER_OPTIONS, type Simulation, type TraderDeps } from "../../vault-sdk/src/trader-cli.ts";
import { handler } from "../src/trader-server.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const key = Keypair.generate(), trader = key.publicKey;
const program = pk(0x50), vault = pk(0x51), venue = pk(0x53), usdc = pk(0x60);
const id = sdk.pocketId("desk"), { state, auth } = sdk.tradePocketPdas({ program, owner: vault, id });
const wsolAcc = sdk.pocketAta(auth, sdk.NATIVE_MINT), usdcAcc = sdk.pocketAta(auth, usdc);
type Acc = { data: Buffer; owner: PublicKey; lamports: number };
const tokAcc = (mint: PublicKey, amount: bigint): Acc => { const d = Buffer.alloc(165); mint.toBuffer().copy(d, 0); auth.toBuffer().copy(d, 32); d.writeBigUInt64LE(amount, 64); return { data: d, owner: sdk.TOKEN_PROGRAM, lamports: 1 }; };
function stateAcc(revoked = false): Acc {
  const d = Buffer.alloc(sdk.TP_POCKET_LEN);
  d.write("TPOCKET1", 0); vault.toBuffer().copy(d, 8); if (!revoked) trader.toBuffer().copy(d, 40); auth.toBuffer().copy(d, 72);
  d[106] = 1; d[107] = 2; Buffer.from(id).copy(d, 108); venue.toBuffer().copy(d, 140);
  wsolAcc.toBuffer().copy(d, 396); usdcAcc.toBuffer().copy(d, 428);
  d[674] = sdk.RISK_UNPRICED_OK;
  return { data: d, owner: program, lamports: 1 };
}
const VENUE_IX = JSON.stringify({ programId: venue.toBase58(), accounts: [{ pubkey: wsolAcc.toBase58(), isSigner: false, isWritable: true }], data: "Bw==" });
const OK_SIM: Simulation = { err: null, logs: [], unitsConsumed: 31_000, accounts: [tokAcc(sdk.NATIVE_MINT, 900n).data, tokAcc(usdc, 20n).data, null] };

function fake(o: { revoked?: boolean; sim?: Simulation; keyFile?: string } = {}) {
  const chain = new Map<string, Acc>([[state.toBase58(), stateAcc(o.revoked)], [wsolAcc.toBase58(), tokAcc(sdk.NATIVE_MINT, 1000n)], [usdcAcc.toBase58(), tokAcc(usdc, 5n)]]);
  const sent: TransactionInstruction[][] = [], outs: string[] = [];
  let keyAsked = 0;
  const deps = (out: (l: string) => void): TraderDeps => ({
    conn: { getAccountInfo: async (k: PublicKey) => chain.get(k.toBase58()) ?? null, getBalance: async () => 1_000_000_000 },
    settings: { program: program.toBase58(), owner: vault.toBase58(), name: "desk", trader: trader.toBase58(), ...(o.keyFile ? { keyFile: o.keyFile } : { keychainAccount: "t" }), rpc: "http://127.0.0.1:1" },
    out: (l) => { outs.push(l); out(l); }, now: () => 2_000_000, readFile: () => VENUE_IX,
    key: async () => { keyAsked++; return { publicKey: trader, send: async (txs) => { sent.push(...txs); return ["tsig"]; } }; },
    simulate: async () => o.sim ?? OK_SIM,
  });
  return { handle: handler(deps), sent, keyAsked: () => keyAsked, outs };
}
const call = (name: string, args: object, id = 3) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });
type CallResult = { result: { content: { type: string; text: string }[]; isError: boolean } };
const text = (r: unknown) => (r as CallResult).result.content[0]!.text;
const isErr = (r: unknown) => (r as CallResult).result.isError;
const tradeArgs = { in: sdk.NATIVE_MINT.toBase58(), out: usdc.toBase58(), "max-in": "100", "min-out": "1", "venue-ix": "v.json" };
/** Every way the key could be written out: none may appear in any output. */
const secretForms = [Buffer.from(key.secretKey).toString("hex"), Buffer.from(key.secretKey).toString("base64"), JSON.stringify([...key.secretKey]).slice(1, 40)];

test("tools/list: one trader_<command> per trader command; no argument names a key; send and the Jupiter flag are booleans; guardrails stated", async () => {
  const { handle } = fake();
  const r = await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }) as { result: { tools: { name: string; description: string; inputSchema: { properties: Record<string, { type: string }>; additionalProperties: boolean } }[] } };
  const ts = r.result.tools;
  assert.deepEqual(ts.map((t) => t.name), ["trader_status", "trader_quote", "trader_trade", "trader_jupiter", "trader_revoke-self"]);
  assert.deepEqual(ts.map((t) => t.name), Object.keys(TRADER_OPTIONS).map((c) => `trader_${c}`));
  for (const t of ts) {
    assert.equal(t.inputSchema.additionalProperties, false);
    for (const p of Object.keys(t.inputSchema.properties)) assert.doesNotMatch(p, /key|secret|seed|keychain|signer|trader/i, `${t.name}.${p}`);
    assert.match(t.description, /never holds a vault member key, no tool takes a key, and no output shows one/);
    assert.match(t.description, /simulated first, a dry run too/);
    assert.match(t.description, /vault_trade-pocket-sweep/);
  }
  assert.equal(ts.find((t) => t.name === "trader_trade")!.inputSchema.properties.send!.type, "boolean");
  assert.equal(ts.find((t) => t.name === "trader_jupiter")!.inputSchema.properties["allow-jupiter-api"]!.type, "boolean");
  assert.equal(ts.find((t) => t.name === "trader_quote")!.inputSchema.properties.send, undefined, "quote never sends");
  assert.deepEqual(Object.keys(ts.find((t) => t.name === "trader_status")!.inputSchema.properties), []);
  const init = await handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } }) as { result: { serverInfo: { name: string } } };
  assert.equal(init.result.serverInfo.name, "pq-trader");
  assert.equal(await handle({ jsonrpc: "2.0", method: "notifications/initialized" }), null);
});

test("trader_status: the key, venues, balances, limits, what is left, SOL for fees; reads only", async () => {
  const t = fake();
  const r = await t.handle(call("trader_status", {}));
  assert.equal(isErr(r), false, text(r));
  assert.match(text(r), /trading key: this key[\s\S]*venues: [\s\S]*account 0: .* holds 1000[\s\S]*price check OFF[\s\S]*SOL for fees: 1/);
  assert.equal(t.keyAsked(), 0);
});

test("trader_quote: simulated, never signed; the quote in raw units", async () => {
  const t = fake();
  const r = await t.handle(call("trader_quote", tradeArgs));
  assert.equal(isErr(r), false, text(r));
  assert.match(text(r), /simulated: 31000 compute units[\s\S]*quote: sells 100 of account 0 .*buys 15 of account 1/);
  assert.equal(t.keyAsked(), 0); assert.equal(t.sent.length, 0);
  assert.equal(isErr(await t.handle(call("trader_quote", { ...tradeArgs, send: true }))), true, "quote has no send");
});

test("trader_trade: dry run simulates and signs nothing; send = true signs with the trading key; a refusal the program would give is refused before signing", async () => {
  const t = fake();
  const dry = await t.handle(call("trader_trade", tradeArgs));
  assert.equal(isErr(dry), false, text(dry)); assert.match(text(dry), /Dry run: nothing signed or sent/); assert.equal(t.keyAsked(), 0);
  const go = await t.handle(call("trader_trade", { ...tradeArgs, send: true }));
  assert.equal(isErr(go), false, text(go)); assert.match(text(go), /✓ sent tsig/);
  assert.equal(t.sent.length, 1); assert.equal(t.sent[0]!.at(-1)!.data[0], sdk.TP_IX.TRADE);
  for (const [code, words] of [[6021, /DailyNotional: the daily value-traded limit would be passed/], [6022, /DailyLoss: the daily loss limit would be passed/], [6019, /PriceDeviation: the trade loses more against the oracle price/], [6011, /OutputShort/]] as const) {
    const f = fake({ sim: { err: { InstructionError: [1, { Custom: code }] }, logs: [`Program ${program.toBase58()} failed: custom program error: 0x${code.toString(16)}`] } });
    const r = await f.handle(call("trader_trade", { ...tradeArgs, send: true }));
    assert.equal(isErr(r), true); assert.match(text(r), words); assert.match(text(r), /Nothing signed or sent/);
    assert.equal(f.keyAsked(), 0); assert.equal(f.sent.length, 0);
  }
  const rv = fake({ revoked: true });
  const r = await rv.handle(call("trader_trade", { ...tradeArgs, send: true }));
  assert.equal(isErr(r), true); assert.match(text(r), /revoked/); assert.equal(rv.keyAsked(), 0);
});

test("trader_jupiter: no route and no allow-jupiter-api is refused before anything reaches Jupiter; the flag is a boolean", async () => {
  const t = fake();
  const r = await t.handle(call("trader_jupiter", { in: "0", out: "1" }));
  assert.equal(isErr(r), true); assert.match(text(r), /no route: give --route-file/);
  assert.equal(isErr(await t.handle(call("trader_jupiter", { in: "0", out: "1", "allow-jupiter-api": "yes" }))), true);
  const noApi = await t.handle(call("trader_jupiter", { in: "0", out: "1", "allow-jupiter-api": true, amount: "5", "slippage-bps": "50" }));
  assert.equal(isErr(noApi), true); assert.match(text(noApi), /cannot reach Jupiter's API/); // the fake has no fetchJson
  assert.equal(t.keyAsked(), 0);
});

test("trader_revoke-self: dry run first; send = true sends REVOKE_SELF signed by the trading key only", async () => {
  const t = fake();
  assert.equal(isErr(await t.handle(call("trader_revoke-self", {}))), false); assert.equal(t.keyAsked(), 0);
  const r = await t.handle(call("trader_revoke-self", { send: true }));
  assert.equal(isErr(r), false, text(r));
  assert.deepEqual(t.sent[0]![0]!.keys.filter((k) => k.isSigner).map((k) => k.pubkey.toBase58()), [trader.toBase58()]);
});

test("arguments cannot pass a key, smuggle --yes, or reach an owner step; unknown tools are refused", async () => {
  const t = fake();
  for (const args of [{ yes: true }, { send: "true" }, { keyFile: "/tmp/k.json" }, { keychainAccount: "x" }, { secret: "[1,2]" }, { in: "--yes" }, { ...tradeArgs, "max-in": "--yes" }])
    assert.equal(isErr(await t.handle(call("trader_trade", args))), true, JSON.stringify(args));
  for (const name of ["trader_withdraw", "trader_sweep", "trader_close", "trader_set-risk", "vault_status", "trader_"])
    assert.equal(((await t.handle(call(name, {}))) as { error: { code: number } }).error.code, -32602, name);
  assert.equal(t.keyAsked(), 0); assert.equal(t.sent.length, 0);
  // a venue-ix or route-file may not name the key file (an agent could otherwise get pieces of it back in an error)
  const k = fake({ keyFile: "/tmp/../tmp/trader-key.json" });
  for (const [tool, arg] of [["trader_quote", "venue-ix"], ["trader_trade", "venue-ix"], ["trader_jupiter", "route-file"]] as const) {
    const r = await k.handle(call(tool, { in: "0", out: "1", ...(arg === "venue-ix" ? { "max-in": "1", "min-out": "1" } : {}), [arg]: "/tmp/trader-key.json" }));
    assert.equal(isErr(r), true); assert.match(text(r), /names the trading key's own file/);
  }
  // no output of any call above shows the key
  for (const f of secretForms) assert.ok(!t.outs.join("\n").includes(f));
});

test("spawned over real stdio with a key file: replies parse, stdout is JSON-RPC only, and neither stdout nor stderr shows the key", async () => {
  const dir = mkdtempSync(join(tmpdir(), "trader-mcp-")), settings = join(dir, "trader.json"), kf = join(dir, "key.json");
  writeFileSync(kf, JSON.stringify([...key.secretKey]), { mode: 0o600 });
  writeFileSync(settings, JSON.stringify({ program: program.toBase58(), owner: vault.toBase58(), name: "desk", trader: trader.toBase58(), keyFile: kf, rpc: "http://127.0.0.1:9" }));
  const p = spawn(process.execPath, [new URL("../src/trader-server.ts", import.meta.url).pathname], { env: { ...process.env, PQ_TRADER_SETTINGS: settings } });
  let out = "", err = "";
  p.stdout.on("data", (d) => { out += d; });
  p.stderr.on("data", (d) => { err += d; });
  const exited = new Promise<number | null>((r) => p.on("exit", r));
  p.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } }) + "\n");
  p.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n");
  p.stdin.write(JSON.stringify(call("trader_status", {}, 3)) + "\n");
  p.stdin.write(JSON.stringify(call("trader_revoke-self", { send: true }, 4)) + "\n"); // the RPC at :9 is closed: fails without the key in it
  p.stdin.end();
  assert.equal(await exited, 0);
  const msgs = out.split("\n").filter((l) => l !== "").map((l) => JSON.parse(l));
  assert.deepEqual(msgs.map((m) => m.id).sort(), [1, 2, 3, 4]);
  for (const m of msgs) assert.equal(m.jsonrpc, "2.0");
  assert.equal(msgs.find((m) => m.id === 2).result.tools.length, Object.keys(TRADER_OPTIONS).length);
  assert.equal(msgs.find((m) => m.id === 4).result.isError, true);
  const all = out + err, raw = JSON.stringify([...key.secretKey]);
  for (const f of [...secretForms, raw.slice(1, 30)]) assert.ok(!all.includes(f), "key material in output");
});
