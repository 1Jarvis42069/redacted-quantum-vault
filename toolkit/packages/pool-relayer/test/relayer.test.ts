import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, appendFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Connection, Keypair, LAMPORTS_PER_SOL, PublicKey } from "@solana/web3.js";
import { PoolError, RELAY_BUCKET_BYTES, RELAY_READ_MAX_KEYS, relayReadConnection, type SessionFile } from "@redacted-usd/pool-sdk";
import { GENESIS_DEVNET, loadConfig } from "../src/config.ts";
import { Journal } from "../src/journal.ts";
import * as limits from "../src/limits.ts";
import { checkHotWallet, PER_EXIT_MAX_LAMPORTS } from "../src/limits.ts";
import { checkStatus, reportKey, signStatus } from "../src/report.ts";
import { createRelayer, serveRelayer, waitVerdict } from "../src/service.ts";

const HERE = import.meta.dirname;
const BIN = process.env.POOL_TEST_CHECKER_BIN ?? resolve(HERE, "../native/target/release/pool-relay-verify");
const programId = new PublicKey(new Uint8Array(32).fill(0x9e));
const RENT33 = 1_120_560;
const is = (code: string) => (e: unknown) => e instanceof PoolError && e.code === code;
const ONION = `http://${"a".repeat(56)}.onion/`;
const tmp = () => mkdtempSync(join(tmpdir(), "pool-relayer-test-"));

/** A connection that answers only the rent question and records every other call: any chain read or send fails. */
function fakeConnection() {
  const calls = [] as string[];
  const conn = new Proxy({}, {
    get: (_t, name: string) => {
      if (name === "then") return undefined;
      if (name === "getMinimumBalanceForRentExemption") return async () => RENT33;
      return async () => { calls.push(name); throw new Error(`no chain in this test (${name})`); };
    },
  }) as unknown as Connection;
  return { conn, calls };
}

test("hot-wallet limits: no balance cap (owner 2026-12-11), over 1 SOL per exit refused, in-flight outlay must fit", () => {
  const SOL = BigInt(LAMPORTS_PER_SOL);
  assert.ok(!("HOT_WALLET_MAX_LAMPORTS" in limits));
  assert.equal(PER_EXIT_MAX_LAMPORTS, 1n * SOL);
  for (const balance of [5n * SOL, 5n * SOL + 1n, 50n * SOL, 10_000n * SOL]) assert.equal(checkHotWallet({ balance, outlay: SOL / 10n, inFlight: 0n }), null);
  assert.equal(checkHotWallet({ balance: 100n * SOL, outlay: SOL + 1n, inFlight: 0n })?.code, "RELAY_EXIT_OVER_CAP");
  assert.equal(checkHotWallet({ balance: 100n * SOL, outlay: SOL / 2n, inFlight: 100n * SOL - SOL / 2n + 1n })?.code, "RELAY_HOT_WALLET_SHORT");
  assert.equal(checkHotWallet({ balance: 4n * SOL, outlay: SOL, inFlight: 0n }), null);
  assert.equal(checkHotWallet({ balance: 4n * SOL, outlay: SOL + 1n, inFlight: 0n })?.code, "RELAY_EXIT_OVER_CAP");
  assert.equal(checkHotWallet({ balance: SOL, outlay: SOL / 2n, inFlight: SOL / 2n }), null);
  assert.equal(checkHotWallet({ balance: SOL, outlay: SOL / 2n, inFlight: SOL / 2n + 1n })?.code, "RELAY_HOT_WALLET_SHORT");
});

test("status reports are signed by the relayer key; a changed report or another key fails", () => {
  const kp = Keypair.generate();
  const s = signStatus(reportKey(kp), kp.publicKey, "ab".repeat(16), { state: "streaming", steps: [null, { rawB64: "AAAA", landed: true }] });
  assert.equal(checkStatus(kp.publicKey, s), true);
  assert.equal(checkStatus(kp.publicKey, { ...s, state: "done" }), false);
  assert.equal(checkStatus(kp.publicKey, { ...s, steps: [null, { rawB64: "AAAA", landed: false }] }), false);
  assert.equal(checkStatus(Keypair.generate().publicKey, s), false);
});

test("journal: durable create, step log survives a torn last line, nothing names a requester", () => {
  const dir = tmp();
  const j = new Journal(dir);
  const session = { v: 1, kind: "withdraw", programId: "p", payer: "q", recipient: "r", digestHex: "00", nullifierHashHex: "11", warnings: [], protocolFeeLamports: 0, denom: "SOL", txs: [{ wave: 0, lane: 0, ixs: [], signature: null, cuLimit: null, heapBytes: null, sent: null }] } as SessionFile;
  const id = "cd".repeat(16);
  j.create({ v: 1, id, digest: "d", nullifierHash: "11", state: "queued", outlay: "5", attempts: 0, createdMs: 1, endedMs: null }, session);
  j.appendStep(id, 0, "first");
  j.appendStep(id, 0, "resigned");
  appendFileSync(join(dir, "jobs", id, "steps.jsonl"), '{"i":0,"raw":"tor');
  const [row] = j.load();
  assert.equal(row!.meta.id, id);
  assert.equal(row!.steps.get(0), "resigned");
  assert.equal(row!.session!.recipient, "r");
  j.prune(id);
  assert.equal(j.load()[0]!.session, null, "after retention only the tombstone is left");
  assert.equal(j.load()[0]!.meta.nullifierHash, "11");
});

test("the HTTP door binds 127.0.0.1 only and answers a malformed upload without a job", async () => {
  const kp = Keypair.generate();
  const { conn } = fakeConnection();
  const relayer = await createRelayer({ connection: conn, keypair: kp, programId, journal: new Journal(tmp()), verify: async () => { throw new Error("unused"); } });
  assert.throws(() => serveRelayer(relayer, { host: "0.0.0.0" }), is("RELAY_BIND"));
  const { server, port } = await serveRelayer(relayer);
  try {
    const r = await fetch(`http://127.0.0.1:${port}/v1/jobs`, { method: "POST", body: new Uint8Array(10) });
    assert.equal(r.status, 400);
    assert.equal((await r.json() as { code: string }).code, "RELAY_BAD_UPLOAD");
    const big = await fetch(`http://127.0.0.1:${port}/v1/jobs`, { method: "POST", body: new Uint8Array(RELAY_BUCKET_BYTES + 1) }).catch(() => null);
    assert.ok(!big || big.status === 413);
    const info = await (await fetch(`http://127.0.0.1:${port}/v1/info`)).json() as { relayer: string; kinds: string[] };
    assert.equal(info.relayer, kp.publicKey.toBase58());
    assert.deepEqual(info.kinds, ["withdraw"]);
    assert.equal((await fetch(`http://127.0.0.1:${port}/v1/jobs/${"0".repeat(32)}`)).status, 404);
  } finally { server.close(); relayer.close(); }
});

test("config: a throwaway key in env is refused off localnet; the journal may not live in the repo", async () => {
  const base = { RELAYER_PROGRAM_ID: programId.toBase58(), RELAYER_PORT: "28777", RELAYER_VERIFY_BIN: "/x", RELAYER_VERIFY_SHA256: "0".repeat(64), RELAYER_LOCALNET_SECRET: JSON.stringify([...Keypair.generate().secretKey]) };
  // A loopback stand-in that serves devnet's genesis hash: no test contacts a public RPC (A2-L5).
  const rpc = createServer((req, res) => { let d = ""; req.on("data", (c) => (d += c)); req.on("end", () => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ jsonrpc: "2.0", id: JSON.parse(d).id, result: GENESIS_DEVNET })); }); });
  await new Promise<void>((r) => rpc.listen(0, "127.0.0.1", r));
  try {
    await assert.rejects(loadConfig({ ...base, RELAYER_RPC_URL: `http://127.0.0.1:${(rpc.address() as AddressInfo).port}`, RELAYER_JOURNAL_DIR: tmp() }),
      (e: unknown) => e instanceof PoolError && e.code === "RELAY_CONFIG" && /local validator only/.test(e.message));
  } finally { rpc.close(); }
  await assert.rejects(loadConfig({ ...base, RELAYER_RPC_URL: "http://127.0.0.1:1", RELAYER_JOURNAL_DIR: resolve(HERE, "../.journal") }), is("RELAY_CONFIG"));
});

test("config: RELAYER_LOCALNET_SECRET may hold several keys, and they must be distinct", async () => {
  const a = [...Keypair.generate().secretKey], b = [...Keypair.generate().secretKey];
  // A stand-in local validator: only its genesis hash is read (not devnet's or mainnet's, so localnet).
  const rpc = createServer((req, res) => { let d = ""; req.on("data", (c) => (d += c)); req.on("end", () => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ jsonrpc: "2.0", id: JSON.parse(d).id, result: "LocaLGenesis1111111111111111111111111111111" })); }); });
  await new Promise<void>((r) => rpc.listen(0, "127.0.0.1", r));
  try {
    const base = { RELAYER_PROGRAM_ID: programId.toBase58(), RELAYER_PORT: "28777", RELAYER_VERIFY_BIN: BIN, RELAYER_VERIFY_SHA256: "0".repeat(64), RELAYER_RPC_URL: `http://127.0.0.1:${(rpc.address() as AddressInfo).port}`, RELAYER_JOURNAL_DIR: tmp() };
    const two = await loadConfig({ ...base, RELAYER_LOCALNET_SECRET: JSON.stringify([a, b]) });
    assert.equal(two.keypairs.length, 2);
    assert.equal(two.localnet, true);
    const one = await loadConfig({ ...base, RELAYER_LOCALNET_SECRET: JSON.stringify(a) });
    assert.equal(one.keypairs.length, 1);
    await assert.rejects(loadConfig({ ...base, RELAYER_LOCALNET_SECRET: JSON.stringify([a, a]) }), is("RELAY_CONFIG"));
  } finally { rpc.close(); }
});

test("the queue (146) waits by time, not by count; other waits still count against maxWaits", () => {
  const o = { maxWaits: 20, maxQueueMs: 15 * 60_000 };
  let w = waitVerdict({ ...o, code: "FLOAT_SHORT", attempts: 19, queuedMs: null, now: 1_000 });
  assert.deepEqual(w, { fail: false, attempts: 19, queuedMs: 1_000 }, "a queue wait is not counted");
  for (let t = 1_000; t < 1_000 + o.maxQueueMs; t += 5_000) w = waitVerdict({ ...o, code: "FLOAT_SHORT", attempts: 19, queuedMs: w.queuedMs, now: t });
  assert.equal(w.fail, false, "180 retries inside 15 minutes are fine");
  assert.equal(waitVerdict({ ...o, code: "FLOAT_SHORT", attempts: 0, queuedMs: 1_000, now: 1_000 + o.maxQueueMs }).fail, true);
  assert.deepEqual(waitVerdict({ ...o, code: "TREE_BUSY", attempts: 18, queuedMs: 5, now: 9 }), { fail: false, attempts: 19, queuedMs: null });
  assert.equal(waitVerdict({ ...o, code: "TREE_BUSY", attempts: 19, queuedMs: null, now: 9 }).fail, true);
});

test("review reads through the relayer's onion: only one capped getMultipleAccounts passes its read door", async () => {
  // A stand-in RPC that answers getMultipleAccounts and records every method it was asked.
  const asked: string[] = [];
  const upstream = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const call = JSON.parse(Buffer.concat(chunks).toString());
      asked.push(call.method);
      res.writeHead(200, { "content-type": "application/json", connection: "close" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: call.id, result: { context: { slot: 9 }, value: call.params[0].map(() => null) } }));
    });
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const up = upstream.address() as { port: number };
  const relayer = Keypair.generate();
  const real = new Connection(`http://127.0.0.1:${up.port}`);
  const door = Object.assign(Object.create(real), { getMinimumBalanceForRentExemption: async () => RENT33 }) as Connection;
  const stub = await createRelayer({ connection: door, keypair: relayer, programId, journal: new Journal(tmp()), verify: async () => { throw new Error("unused"); } });
  const { server, port } = await serveRelayer(stub);
  try {
    const viaTor: typeof fetch = (url, init) => fetch(String(url).replace(/^http:\/\/[a-z2-7]{56}\.onion\//, `http://127.0.0.1:${port}/`), init);
    const conn = relayReadConnection({ onionUrl: ONION, relayer: relayer.publicKey }, viaTor);
    assert.deepEqual((await conn.getMultipleAccountsInfo([programId, relayer.publicKey])), [null, null]);
    const call = (method: string, params: unknown[]) => viaTor(`${ONION}v1/rpc`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    const many = Array.from({ length: RELAY_READ_MAX_KEYS + 1 }, () => programId.toBase58());
    for (const [method, params] of [["getProgramAccounts", [[programId.toBase58()]]], ["sendTransaction", ["AA"]], ["getLatestBlockhash", []], ["getMultipleAccounts", [many]], ["getMultipleAccounts", [[]]]] as const) {
      const r = await call(method, [...params]);
      assert.equal(r.status, 403, method);
      assert.equal((await r.json()).code, "RELAY_RPC_METHOD");
    }
    assert.deepEqual(asked, ["getMultipleAccounts"], "refused calls never reached the RPC");
    assert.throws(() => relayReadConnection({ onionUrl: "http://rpc.example.com/", relayer: relayer.publicKey }), (e: unknown) => e instanceof PoolError && e.code === "RELAY_NOT_ONION");
  } finally { server.close(); upstream.close(); stub.close(); }
});
