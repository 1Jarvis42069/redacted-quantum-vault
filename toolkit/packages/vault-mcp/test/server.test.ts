// The MCP server: JSON-RPC in, JSON-RPC out; tools generated from the CLI's OPTIONS; a call is runCli with collected
// output. In-process with a fake chain, plus one spawn over real stdio. No network, no key.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as sdk from "../../vault-sdk/src/index.ts";
const { PublicKey } = sdk;
import { OPERATOR_ONLY, OPTIONS, SETTINGS_EDITS, TRADE_POCKET_WIDENING, type AgentSettings, type CliDeps } from "../../vault-sdk/src/cli.ts";
import { handler } from "../src/server.ts";

const agent = new PublicKey(new Uint8Array(32).fill(0x74)), config = sdk.configPda(new Uint8Array(32).fill(5)), vault = sdk.vaultPda(config);
const base: AgentSettings = { role: "propose", config: config.toBase58(), proposer: agent.toBase58(), cluster: "devnet" };

function fake(settings: AgentSettings, overrides: Partial<CliDeps> = {}) {
  const c = new Uint8Array(sdk.CONFIG5_SPACE), dv = new DataView(c.buffer);
  c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 1; c[sdk.C5.MEMBER_MASK] = 0b11; c[sdk.C5.MEMBER_COUNT] = 2; c[sdk.C5.HUMAN_FLOOR] = 1;
  c.set(vault.toBytes(), sdk.C5.VAULT);
  for (let s = 0; s < 2; s++) c[sdk.C5.SCHEME + s] = 2;
  c[sdk.C5.PROPOSER_COUNT] = 1; c.set(agent.toBytes(), sdk.C5.PROPOSERS); c[sdk.C5.PROPOSER_LIMIT] = 2; c[sdk.C5.ALLOWLIST_COUNT] = 1;
  dv.setBigUint64(sdk.C5.NEXT_EXEC, 1n, true);
  c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
  let keyAsked = 0;
  const deps = (out: (l: string) => void): CliDeps => ({
    conn: { getAccountInfo: async (k) => (k.equals(config) ? { data: c, owner: sdk.PROGRAM_ID } : null), getMinimumBalanceForRentExemption: async (n) => (128 + n) * 6960, getBalance: async () => 10_000_000_000 },
    ...overrides, settings, out, now: () => 1_000_000,
    key: async () => { keyAsked++; throw new Error("no key in tests"); },
  });
  return { handle: handler(deps), keyAsked: () => keyAsked };
}
const call = (name: string, args: object, id = 3) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });
type CallResult = { result: { content: { type: string; text: string }[]; isError: boolean } };

test("initialize: protocol version, tools capability, server info; initialized is a notification (no reply)", async () => {
  const { handle } = fake(base);
  const r = await handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } } });
  assert.deepEqual(r, { jsonrpc: "2.0", id: 1, result: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "pq-vault", version: "0.0.0" } } });
  const old = await handle({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "2024-11-05" } }) as { result: { protocolVersion: string } };
  assert.equal(old.result.protocolVersion, "2024-11-05");
  const unknown = await handle({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "1999-01-01" } }) as { result: { protocolVersion: string } };
  assert.equal(unknown.result.protocolVersion, "2025-06-18");
  assert.equal(await handle({ jsonrpc: "2.0", method: "notifications/initialized" }), null);
  assert.deepEqual(await handle({ jsonrpc: "2.0", id: 9, method: "ping" }), { jsonrpc: "2.0", id: 9, result: {} });
});

test("tools/list: one vault_<command> per CLI command, string options, send boolean, guardrails stated", async () => {
  const { handle } = fake(base);
  const r = await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }) as { result: { tools: { name: string; description: string; inputSchema: { type: string; properties: Record<string, { type: string; description: string }> } }[] } };
  const ts = r.result.tools;
  assert.deepEqual(ts.map((t) => t.name), Object.keys(OPTIONS).filter((c) => !OPERATOR_ONLY.includes(c)).map((c) => `vault_${c}`));
  assert.ok(ts.some((t) => t.name === "vault_approve") && ts.some((t) => t.name === "vault_veto"));
  const send = ts.find((t) => t.name === "vault_send")!;
  assert.equal(send.inputSchema.type, "object");
  assert.deepEqual(Object.keys(send.inputSchema.properties), ["to", "mint", "send"]);
  assert.equal(send.inputSchema.properties.to!.type, "string");
  assert.equal(send.inputSchema.properties.send!.type, "boolean");
  assert.match(send.inputSchema.properties.send!.description, /false \(default\) = dry run, nothing signed or sent; true = sign and send/);
  assert.deepEqual(ts.find((t) => t.name === "vault_status")!.inputSchema.properties, {});
  for (const t of ts) { assert.match(t.description, /role .* settings file/); assert.match(t.description, /desktop key store/); assert.match(t.description, /approvals, scopes and budgets/); }
});

test("tools/call status and a dry-run send return text, isError false, and ask for no key", async () => {
  const t = fake(base);
  const s = await t.handle(call("vault_status", {})) as CallResult;
  assert.equal(s.result.isError, false);
  assert.match(s.result.content[0]!.text, /1 of 2 members/);
  assert.match(s.result.content[0]!.text, /role: propose/);
  const d = await t.handle(call("vault_send", { to: `${new PublicKey(new Uint8Array(32).fill(9)).toBase58()}:0.5`, send: false })) as CallResult;
  assert.equal(d.result.isError, false);
  assert.equal(d.result.content[0]!.type, "text");
  assert.match(d.result.content[0]!.text, /Proposal #1[\s\S]*Dry run: nothing sent/);
  assert.equal(t.keyAsked(), 0);
});

test("a refused role is isError true; arguments cannot widen the role or smuggle --yes", async () => {
  const t = fake({ ...base, role: "execute" });
  const r = await t.handle(call("vault_send", { to: `${agent.toBase58()}:1`, send: true })) as CallResult;
  assert.equal(r.result.isError, true);
  assert.match(r.result.content[0]!.text, /role "execute" may not propose/);
  for (const args of [{ role: "propose-execute" }, { yes: true }, { idx: "--yes" }, { send: "true" }]) {
    const x = await t.handle(call("vault_cancel", args)) as CallResult;
    assert.equal(x.result.isError, true, JSON.stringify(args));
  }
  assert.equal(t.keyAsked(), 0);
  // audit r8: the duplicate-proposal override is the human's, never an AI caller's
  const y = await fake(base).handle(call("vault_send", { to: `${agent.toBase58()}:1`, again: "yes" })) as CallResult;
  assert.equal(y.result.isError, true);
});

test("unknown method → -32601; unknown tool → -32602", async () => {
  const { handle } = fake(base);
  assert.deepEqual(await handle({ jsonrpc: "2.0", id: 7, method: "resources/list" }), { jsonrpc: "2.0", id: 7, error: { code: -32601, message: "method not found: resources/list" } });
  assert.equal((await handle(call("vault_nope", {})) as { error: { code: number } }).error.code, -32602);
});

test("spawned over real stdio: initialize + tools/list replies parse, stdout carries only JSON-RPC lines", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vault-mcp-")), settings = join(dir, "settings.json");
  writeFileSync(settings, JSON.stringify({ ...base, rpc: "http://127.0.0.1:9" })); // never contacted: neither call reads the chain
  const p = spawn(process.execPath, [new URL("../src/server.ts", import.meta.url).pathname], { env: { ...process.env, PQ_VAULT_AGENT_SETTINGS: settings } });
  let out = "";
  p.stdout.on("data", (d) => { out += d; });
  p.stderr.resume();
  const exited = new Promise<number | null>((r) => p.on("exit", r));
  p.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } } }) + "\n");
  p.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
  p.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n");
  p.stdin.end();
  assert.equal(await exited, 0);
  const lines = out.split("\n").filter((l) => l !== "");
  assert.equal(lines.length, 2);
  const msgs = lines.map((l) => JSON.parse(l));
  for (const m of msgs) assert.equal(m.jsonrpc, "2.0");
  assert.equal(msgs[0].id, 1);
  assert.equal(msgs[0].result.protocolVersion, "2025-06-18");
  assert.equal(msgs[1].id, 2);
  assert.ok(msgs[1].result.tools.length === Object.keys(OPTIONS).length - OPERATOR_ONLY.length);
  assert.ok(out.endsWith("\n"));
});

// V7 B3 hot pockets: the CLI's pocket-refill is the MCP tool vault_pocket-refill (no --again for an AI caller); a call
// with no way to read the vault's history cannot count the 24 h budget, so it refuses (fail closed) and sends nothing.
// V7 r3 (reviewer): the pockets are one fixed list in the settings file; an AI caller cannot name the list, and a pocket
// off it is refused.
const pocketEntry = (address: string) => ({ address, kind: "relayer", label: "relayer", maxPerRefill: "500000000", per24h: "1000000000", minRefill: "10000000" });
test("vault_pocket-refill: listed with its options, the off-chain limit stated; refused when the history cannot be read", async () => {
  const pocket = new PublicKey(new Uint8Array(32).fill(0x33)).toBase58();
  const { handle, keyAsked } = fake({ ...base, pockets: [pocketEntry(pocket)] });
  const r = await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }) as { result: { tools: { name: string; description: string; inputSchema: { properties: Record<string, unknown> } }[] } };
  const t = r.result.tools.find((x) => x.name === "vault_pocket-refill")!;
  assert.deepEqual(Object.keys(t.inputSchema.properties), ["pocket", "amount", "expected-per-day", "send"]);
  assert.match(t.description, /The vault program does not enforce these limits/);
  assert.match(t.description, /Each pocket has its own limits, set by its owner/);
  assert.match(t.description, /Suggested for a relayer or rent pocket: 0\.5 SOL per refill, 1 SOL per 24 hours/);
  assert.match(t.description, /trade limits live on chain/);
  const res = await handle(call("vault_pocket-refill", { pocket, send: true })) as CallResult;
  assert.equal(res.result.isError, true);
  assert.match(res.result.content[0]!.text, /cannot read the vault's history/);
  assert.equal(keyAsked(), 0);
  const again = await handle(call("vault_pocket-refill", { pocket, again: "x" })) as CallResult;
  assert.equal(again.result.isError, true);
});
test("vault_pocket-refill: an AI caller cannot name an address off the settings' pocket list, nor pass a list of its own", async () => {
  const pocket = new PublicKey(new Uint8Array(32).fill(0x33)).toBase58(), stranger = new PublicKey(new Uint8Array(32).fill(0x44)).toBase58();
  const { handle, keyAsked } = fake({ ...base, pockets: [pocketEntry(pocket)] });
  const off = await handle(call("vault_pocket-refill", { pocket: stranger, send: true })) as CallResult;
  assert.equal(off.result.isError, true);
  assert.match(off.result.content[0]!.text, /is not on the settings' pocket list/);
  const own = await handle(call("vault_pocket-refill", { pocket: stranger, pockets: stranger, send: true })) as CallResult;
  assert.equal(own.result.isError, true);
  assert.match(own.result.content[0]!.text, /unknown argument: pockets/);
  const none = fake(base); // no list in the settings: refused
  const nol = await none.handle(call("vault_pocket-refill", { pocket, send: true })) as CallResult;
  assert.equal(nol.result.isError, true);
  assert.match(nol.result.content[0]!.text, /lists no "pockets"/);
  assert.equal(keyAsked() + none.keyAsked(), 0);
});

// owner 2026-12-20 ("Agents should be able to do what people want not limited by us"): the pocket list and its limits
// are tools. An agent makes a debit card pocket from plain words: new-key makes its own key in the Keychain (a dry run
// makes none), and the settings file lists it with the limits the person named.
test("pocket settings: pocket-add, pocket-set-limits, pocket-remove are tools; new-key makes a card pocket end to end", async () => {
  const { mkdtempSync, writeFileSync, readFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const pocket = new PublicKey(new Uint8Array(32).fill(0x33)).toBase58();
  const dir = mkdtempSync(join(tmpdir(), "mcp-pocket-")), path = join(dir, "settings.json");
  const settings = { ...base, pockets: [pocketEntry(pocket)] };
  writeFileSync(path, JSON.stringify(settings));
  const kept = new Map<string, string>();
  const keychain = { get: (a: string) => kept.get(a) ?? null, add: (a: string, v: string) => { kept.set(a, v); } };
  const { handle } = fake(settings, { settingsPath: path, keychain });
  const r = await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }) as { result: { tools: { name: string }[] } };
  const names = r.result.tools.map((t) => t.name);
  for (const c of ["pocket-list", ...SETTINGS_EDITS]) assert.ok(names.includes(`vault_${c}`), c);
  const args = { "new-key": "true", kind: "card", label: "Debit card", "keychain-account": "pq-card-1", "max-per-refill": "0.4", "per-24h": "0.4", "max-per-payment": "0.4" };
  const dry = await handle(call("vault_pocket-add", args)) as CallResult;
  assert.equal(dry.result.isError, false, dry.result.content[0]!.text);
  assert.match(dry.result.content[0]!.text, /only an example/);
  assert.equal(kept.size, 0);
  const sent = await handle(call("vault_pocket-add", { ...args, send: true })) as CallResult;
  assert.equal(sent.result.isError, false, sent.result.content[0]!.text);
  assert.equal(kept.size, 1);
  const made = sdk.keypairFromSecretJson(kept.get("pq-card-1")!, "k").publicKey.toBase58();
  const file = JSON.parse(readFileSync(path, "utf8")) as { pockets: { address: string; kind: string; keychainAccount?: string }[] };
  assert.deepEqual(file.pockets.map((x) => [x.address, x.kind]), [[pocket, "relayer"], [made, "card"]]);
  assert.equal(file.pockets[1]!.keychainAccount, "pq-card-1");
  const again = await handle(call("vault_pocket-add", { ...args, send: true })) as CallResult; // never replaces a key
  assert.equal(again.result.isError, true); assert.match(again.result.content[0]!.text, /already holds a key/);
  const both = await handle(call("vault_pocket-add", { ...args, address: pocket })) as CallResult;
  assert.equal(both.result.isError, true); assert.match(both.result.content[0]!.text, /not both/);
  const old = fake({ ...base, pockets: [pocket] }); // the old list of plain addresses: refused
  const bad = await old.handle(call("vault_pocket-refill", { pocket })) as CallResult;
  assert.equal(bad.result.isError, true); assert.match(bad.result.content[0]!.text, /old list of plain addresses/);
});

// Trading pockets: every proposal is a tool since 2026-12-20; only governance-init stays the operator's.
test("trading pockets: widening proposals, revoke, withdraw, sweep, close, status and card-pay are tools; governance-init is not", async () => {
  const { handle } = fake(base);
  const r = await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }) as { result: { tools: { name: string }[] } };
  const names = r.result.tools.map((t) => t.name);
  for (const c of [...TRADE_POCKET_WIDENING, "trade-pocket-status", "trade-pocket-revoke", "trade-pocket-withdraw", "trade-pocket-sweep", "trade-pocket-close", "trade-pocket-rescue", "card-pay"]) {
    assert.ok(c in OPTIONS && !OPERATOR_ONLY.includes(c), c); assert.ok(names.includes(`vault_${c}`), c);
  }
  assert.deepEqual(OPERATOR_ONLY, ["governance-init", "agent-seat"]);
  assert.ok(!names.includes("vault_agent-seat"), "an agent never gets the owner's seat switch");
  for (const t of ["vault_governance-init", "vault_agent-seat"]) {
    const res = await handle(call(t, t === "vault_agent-seat" ? { set: "full" } : { send: true })) as { error?: { code: number; message: string } };
    assert.equal(res.error?.code, -32602, t); assert.match(res.error!.message, /unknown tool/, t);
  }
});

test("trade-pocket MCP tools: wSOL close/withdraw/rescue declare pre-existing vault wSOL ATA balance and warn on error 71", async () => {
  const tpProgram = new PublicKey(new Uint8Array(32).fill(0x50)), id = sdk.pocketId("desk");
  const { state, auth } = sdk.tradePocketPdas({ program: tpProgram, owner: vault, id });
  const W = sdk.NATIVE_MINT, wAcc = sdk.pocketAta(auth, W), vaultWsolAta = sdk.ataAddress(vault, W, sdk.TOKEN_PROGRAM);
  const stray = new PublicKey(new Uint8Array(32).fill(0x67));
  const pocketWsol = 1_774_926n, vaultWsol = 500_000n, rent = 2_039_280n;
  const tok = (mint: sdk.PublicKey, owner: sdk.PublicKey, amount: bigint) => {
    const d = Buffer.alloc(165); mint.toBuffer().copy(d, 0); owner.toBuffer().copy(d, 32); d.writeBigUInt64LE(amount, 64); d[108] = 1;
    return { data: new Uint8Array(d), owner: sdk.TOKEN_PROGRAM };
  };
  const st = () => {
    const d = Buffer.alloc(sdk.TP_POCKET_LEN); d.write("TPOCKET1", 0); vault.toBuffer().copy(d, 8);
    new PublicKey(new Uint8Array(32).fill(0x52)).toBuffer().copy(d, 40); auth.toBuffer().copy(d, 72);
    d[106] = 1; d[107] = 1; Buffer.from(id).copy(d, 108); new PublicKey(new Uint8Array(32).fill(0x53)).toBuffer().copy(d, 140);
    wAcc.toBuffer().copy(d, 396);
    return { data: new Uint8Array(d), owner: tpProgram };
  };
  const c = new Uint8Array(sdk.CONFIG5_SPACE), dv = new DataView(c.buffer);
  c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 1; c[sdk.C5.MEMBER_MASK] = 0b11; c[sdk.C5.MEMBER_COUNT] = 2; c[sdk.C5.HUMAN_FLOOR] = 1;
  c.set(vault.toBytes(), sdk.C5.VAULT);
  for (let s = 0; s < 2; s++) c[sdk.C5.SCHEME + s] = 2;
  c[sdk.C5.PROPOSER_COUNT] = 1; c.set(agent.toBytes(), sdk.C5.PROPOSERS); c[sdk.C5.PROPOSER_LIMIT] = 2; c[sdk.C5.ALLOWLIST_COUNT] = 1;
  dv.setBigUint64(sdk.C5.NEXT_EXEC, 1n, true);
  c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
  const byKey = new Map<string, { data: Uint8Array; owner: sdk.PublicKey }>([
    [config.toBase58(), { data: c, owner: sdk.PROGRAM_ID }],
    [state.toBase58(), st()],
    [wAcc.toBase58(), tok(W, auth, pocketWsol)],
    [vaultWsolAta.toBase58(), tok(W, vault, vaultWsol)],
    [stray.toBase58(), tok(W, auth, pocketWsol)],
  ]);
  const t = fake({ ...base, tradePocket: { program: tpProgram.toBase58() } }, {
    conn: {
      getAccountInfo: async (k) => byKey.get(k.toBase58()) ?? null,
      getMinimumBalanceForRentExemption: async (n) => (128 + n) * 6960,
      getBalance: async () => 10_000_000_000,
    },
  });
  const listed = await t.handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }) as { result: { tools: { name: string; description: string }[] } };
  const closeDesc = listed.result.tools.find((x) => x.name === "vault_trade-pocket-close")!.description;
  assert.match(closeDesc, /error 71, DeclarationExceeded.*anyone can send wrapped SOL to the pocket or the vault, so revoking the trading key does not prevent this: cancel the proposal and re-propose/);

  const expectedDecl = rent + pocketWsol + vaultWsol;
  const cl = await t.handle(call("vault_trade-pocket-close", { name: "desk" })) as CallResult;
  assert.match(cl.result.content[0]!.text, /error 71, DeclarationExceeded.*revoke first and re-propose/);
  assert.match(cl.result.content[0]!.text, new RegExp(`declared outflow: ${expectedDecl} of SOL \\(lamports\\)`));

  const wd = await t.handle(call("vault_trade-pocket-withdraw", { name: "desk", mint: W.toBase58(), amount: "all" })) as CallResult;
  assert.match(wd.result.content[0]!.text, new RegExp(`declared outflow: ${expectedDecl} of SOL \\(lamports\\)`));

  const rs = await t.handle(call("vault_trade-pocket-rescue", { name: "desk", source: stray.toBase58(), amount: "all" })) as CallResult;
  assert.match(rs.result.content[0]!.text, new RegExp(`declared outflow: ${expectedDecl} of SOL \\(lamports\\)`));
});

test("card MCP accepts an unbounded payment with a warning and exposes destination options", async () => {
  let sends = 0;
  const cardJobsDir = mkdtempSync(join(tmpdir(), "vault-mcp-card-test-"));
  const t = fake({ ...base, role: "execute", cardJobsDir, pockets: [{ address: agent.toBase58(), kind: "card", label: "card",
    maxPerRefill: null, per24h: null, minRefill: "0", keychainAccount: "card-test", maxPerPayment: null }] },
    { history: { async chainTime() { return 1_000_000; }, async signatures() { return []; },
      async transaction() { return null; }, async balance() { return 0n; } },
      async pocketKey() { return { publicKey: agent, async send() { sends++; return ["paid-test"]; } }; } });
  const listed = await t.handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }) as
    { result: { tools: { name: string; inputSchema: { properties: Record<string, unknown> } }[] } };
  const swap = listed.result.tools.find((x) => x.name === "vault_card-swap")!;
  const pay = listed.result.tools.find((x) => x.name === "vault_card-pay")!;
  assert.deepEqual(Object.keys(swap.inputSchema.properties), ["pocket", "sol", "destination", "max-slippage-bps", "min-cash", "send"]);
  const swapArgs = { pocket: agent.toBase58(), sol: "0.5", "min-cash": "invalid", send: true };
  const badMinimum = await t.handle(call(swap.name, swapArgs)) as CallResult;
  assert.equal(badMinimum.result.isError, true);
  assert.match(badMinimum.result.content[0]!.text, /not an amount: invalid/);
  const ledgerOverride = await t.handle(call(swap.name, { ...swapArgs, "ledger-only": "true" })) as CallResult;
  assert.equal(ledgerOverride.result.isError, true);
  assert.match(ledgerOverride.result.content[0]!.text, /unknown argument: ledger-only/);
  assert.ok(pay.inputSchema.properties.token);
  assert.ok(pay.inputSchema.properties.destination);
  const args = { pocket: agent.toBase58(), invoice: vault.toBase58(), amount: "0.5", expires: "1000600" };
  const result = await t.handle(call(pay.name, args)) as CallResult;
  assert.equal(result.result.isError, false, result.result.content[0]!.text);
  assert.match(result.result.content[0]!.text, /may pay any address, no daily limit[\s\S]*checks pass/);
  assert.equal(sends, 0);
  const paid = await t.handle(call(pay.name, { ...args, send: true })) as CallResult;
  assert.equal(paid.result.isError, false, paid.result.content[0]!.text);
  assert.match(paid.result.content[0]!.text, /may pay any address, no daily limit[\s\S]*paid paid-test/);
  assert.equal(sends, 1);
  const override = await t.handle(call(pay.name, { ...args, again: "true" })) as CallResult;
  assert.equal(override.result.isError, true);
  assert.match(override.result.content[0]!.text, /unknown argument: again/);
  assert.equal(t.keyAsked(), 0);
});
