// reviewer r29 relayer surface part 2: H1 (no request can crash the door), L1/L2 (main.ts prints alert lines only).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { Keypair } from "@solana/web3.js";
import { createRelayer, serveRelayer } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { ALERT_LINE } from "../src/alert.ts";
import { PROGRAM } from "./fixtures.ts";
import { mockChain, publicOf } from "./chain-mock.ts";

const raw = (port: number, text: string) => new Promise<string>((res, rej) => {
  const s = connect(port, "127.0.0.1", () => s.end(text));
  let out = ""; s.on("data", (d) => (out += d)); s.on("end", () => res(out)); s.on("error", rej);
});

test("H1: GET // (and other unparsable targets) is a 400 for that request; the door keeps serving /v1/info", async () => {
  const kp = Keypair.generate(), c = mockChain(kp, () => "ok");
  const r = await createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal: new Journal(mkdtempSync(join(tmpdir(), "h1-"))), verify: async () => ({ public: publicOf() }), treeOpenerMs: 0 });
  const { server, port } = await serveRelayer(r);
  try {
    for (const target of ["//", "//x:99999/", "http://[::1"]) {
      const got = await raw(port, `GET ${target} HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n\r\n`);
      assert.match(got, /^HTTP\/1\.1 400 /, `${target}: ${got.slice(0, 60)}`);
      assert.match(got, /RELAY_BAD_REQUEST/);
    }
    const info = await fetch(`http://127.0.0.1:${port}/v1/info`);
    assert.equal(info.status, 200);
  } finally { server.close(); r.close(); }
});

test("H1/L1/L2: main.ts prints only alert lines: a start failure is its code alone, crashes are RELAY_CRASH, console is silent", () => {
  const main = new URL("../src/main.ts", import.meta.url);
  // A start failure whose message would name a secret-bearing URL and a path prints the code only.
  const run = spawnSync(process.execPath, [main.pathname], { env: { PATH: process.env.PATH, HOME: "/nonexistent", RELAYER_RPC_URL: "http://user:SECRET123@127.0.0.1:1/?api-key=SECRET123", RELAYER_PROGRAM_ID: "not-a-key" }, encoding: "utf8", timeout: 20_000 });
  assert.notEqual(run.status, 0);
  assert.equal(run.stdout, "");
  const lines = run.stderr.split("\n").filter(Boolean);
  assert.equal(lines.length, 1, run.stderr);
  assert.match(lines[0]!, ALERT_LINE);
  assert.doesNotMatch(run.stderr, /SECRET123|127\.0\.0\.1|\//);
  const src = readFileSync(main, "utf8");
  assert.match(src, /process\.on\("uncaughtException", \(\) => \{ redx\("RELAY_CRASH"\); process\.exit\(1\); \}\);/);
  assert.match(src, /process\.on\("unhandledRejection", \(\) => \{ redx\("RELAY_CRASH"\); process\.exit\(1\); \}\);/);
  assert.match(src, /console\[k\] = \(\) => undefined/);
});

test("M2: the forwarder passes exactly the alert lines and drops everything else", async () => {
  // @ts-expect-error plain .mjs script, no declaration file
  const fwd = await import("../scripts/alert-forward.mjs") as { ALERT_LINE: RegExp; forwardable(l: string): boolean; takeLines(r: string, c: string): { lines: string[]; rest: string } };
  assert.equal(fwd.ALERT_LINE.source, ALERT_LINE.source);
  assert.equal(fwd.ALERT_LINE.flags, ALERT_LINE.flags);
  for (const ok of ["❌ pool-relayer RELAY_FAILED", "❌ pool-relayer RENT_WALLET_LOW job=0123abcd", "❌ pool-relayer RELAY_CRASH"]) assert.ok(fwd.forwardable(ok), ok);
  for (const no of ["❌ pool-relayer RELAY_FAILED job=0123abcd0123abcd0123abcd0123abcd", "❌ pool-relayer RELAY_START http://user:SECRET@host/", "❌ pool-relayer relay_failed",
    "pool-relayer up relayer=9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin keys=1 port=8899", "    at Server.<anonymous> (/Users/x/service.ts:602:17)", "ws error: connect ECONNREFUSED 127.0.0.1:8900",
    "❌ pool-relayer RELAY_FAILED\r", " ❌ pool-relayer RELAY_FAILED"]) assert.ok(!fwd.forwardable(no), no);
  assert.deepEqual(fwd.takeLines("❌ pool-", "relayer RELAY_FAILED\npartial"), { lines: ["❌ pool-relayer RELAY_FAILED"], rest: "partial" });
});

test("M2: the forwarder process follows the log and hands only alert lines to the notify command", { timeout: 30_000 }, async () => {
  const { spawn } = await import("node:child_process");
  const { appendFileSync, writeFileSync, existsSync } = await import("node:fs");
  const dir = mkdtempSync(join(tmpdir(), "m2-")), log = join(dir, "err.log"), out = join(dir, "sent.txt");
  writeFileSync(log, "❌ pool-relayer OLD_LINE\n"); // before the forwarder starts: not sent
  const p = spawn(process.execPath, [new URL("../scripts/alert-forward.mjs", import.meta.url).pathname, log, "--", "sh", "-c", `cat "$0" >> ${out}`], { stdio: "ignore" });
  try {
    await new Promise((res) => setTimeout(res, 500));
    appendFileSync(log, "noise https://x/?api-key=SECRET123\n❌ pool-relayer RELAY_FAILED job=0123abcd\n    at stack (/a/b.ts:1:1)\n❌ pool-relayer RELAY_CRASH\n");
    for (let i = 0; i < 100 && !(existsSync(out) && readFileSync(out, "utf8").includes("RELAY_CRASH")); i++) await new Promise((res) => setTimeout(res, 100));
    assert.equal(readFileSync(out, "utf8"), "❌ pool-relayer RELAY_FAILED job=0123abcd\n❌ pool-relayer RELAY_CRASH\n");
  } finally { p.kill(); }
});

test("M1: the relayer runs a private copy of the verified checker, re-hashed before each run; the build path can change under it", async () => {
  const { nativeVerifier } = await import("../src/verify.ts");
  const { createHash } = await import("node:crypto");
  const { chmodSync, readdirSync, statSync, writeFileSync } = await import("node:fs");
  const dir = mkdtempSync(join(tmpdir(), "m1-")), copies = mkdtempSync(join(tmpdir(), "m1c-")), bin = join(dir, "chk");
  const pub = JSON.stringify({ ok: true, public: Array.from({ length: 49 }, () => 0) });
  const script = `#!/bin/sh\nif [ "$1" = "--domain" ]; then echo '{"cluster":"localnet","genesis":"11111111111111111111111111111111"}'; exit 0; fi\ncat >/dev/null; echo '${pub}'\n`;
  writeFileSync(bin, script); chmodSync(bin, 0o755);
  const v = nativeVerifier({ bin, sha256: createHash("sha256").update(script).digest("hex"), cluster: "localnet", copyDir: copies });
  const args = { programId: Keypair.generate().publicKey, setupInput: new Uint8Array(1), queries: [] };
  assert.equal((await v(args)).public.length, 49);
  // A later build overwrites the build path: the running relayer still checks with the bytes it verified.
  writeFileSync(bin, `#!/bin/sh\necho '{"ok":false,"stage":"x","error":"swapped"}'; exit 1\n`);
  assert.equal((await v(args)).public.length, 49);
  const [d] = readdirSync(copies), copy = join(copies, d!, "pool-relay-verify");
  assert.equal(statSync(join(copies, d!)).mode & 0o777, 0o700);
  assert.equal(statSync(copy).mode & 0o777, 0o500);
  // Its private copy changed: refused before anything runs.
  chmodSync(copy, 0o700); writeFileSync(copy, script.replace("0", "1")); chmodSync(copy, 0o500);
  await assert.rejects(v(args), (e: unknown) => (e as { code?: string }).code === "RELAY_VERIFIER_PIN");
});

// relayer2 L3/L4: a stand-in read RPC that records what reached it.
async function readUpstream(answer: (body: string, res: import("node:http").ServerResponse) => void) {
  const { createServer } = await import("node:http");
  const seen: string[] = [];
  const server = createServer((req, res) => { let b = ""; req.on("data", (c) => { b += c; }); req.on("end", () => { seen.push(b); answer(b, res); }); });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const url = `http://127.0.0.1:${(server.address() as import("node:net").AddressInfo).port}`;
  return { url, seen, close: () => { server.closeAllConnections(); server.close(); } };
}
async function readRelayer(extra: Record<string, unknown>) {
  const { Connection } = await import("@solana/web3.js");
  const kp = Keypair.generate(), c = mockChain(kp);
  const { url } = extra as { url: string };
  return createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal: new Journal(mkdtempSync(join(tmpdir(), "l3-"))), verify: async () => ({ public: publicOf() }), treeOpenerMs: 0, readConnection: new Connection(url), ...extra });
}
const genesisCall = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getGenesisHash" });

test("L4: the read door sends the object it checked, never the raw text (duplicate keys)", async () => {
  const up = await readUpstream((_b, res) => res.end('{"jsonrpc":"2.0","id":1,"result":"x"}'));
  try {
    const r = await readRelayer({ url: up.url });
    const out = await r.rpc('{"jsonrpc":"2.0","id":1,"method":"sendTransaction","method":"getGenesisHash"}');
    assert.equal(out.status, 200);
    assert.deepEqual(up.seen, ['{"jsonrpc":"2.0","id":1,"method":"getGenesisHash"}']);
    r.close();
  } finally { up.close(); }
});

test("L3: the read door has a token bucket, a deadline, an answer cap and its own RPC endpoint", { timeout: 10_000 }, async () => {
  let t = 1_000_000;
  const up = await readUpstream((b, res) => {
    const m = (JSON.parse(b) as { id: number }).id;
    if (m === 2) return;                                   // never answers
    if (m === 3) return res.end("x".repeat(4 * 1024 * 1024 + 1));
    res.end('{"jsonrpc":"2.0","id":1,"result":"x"}');
  });
  try {
    const r = await readRelayer({ url: up.url, readRate: { perSec: 1, burst: 2 }, now: () => t, readTimeoutMs: 300 });
    assert.equal((await r.rpc(genesisCall)).status, 200);
    assert.equal(up.seen.length, 1, "the read went to readConnection, not the send connection");
    assert.equal((await r.rpc(genesisCall)).status, 200);
    const slow = await r.rpc(genesisCall);
    assert.equal(slow.status, 429);
    assert.equal(JSON.parse(slow.body).code, "RELAY_SLOW_DOWN");
    assert.equal(up.seen.length, 2, "a refused read never reaches the RPC");
    t += 5_000;
    const late = await r.rpc(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "getGenesisHash" }));
    assert.equal(late.status, 504);
    const big = await r.rpc(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "getGenesisHash" }));
    assert.equal(big.status, 502);
    assert.match(JSON.parse(big.body).message, /larger than the read door carries/);
    r.close();
  } finally { up.close(); }
});

test("L3: loadConfig refuses a read RPC equal to the send RPC or on another cluster", async () => {
  const { loadConfig } = await import("../src/config.ts");
  const gen = (g: string) => readUpstream((b, res) => res.end(JSON.stringify({ jsonrpc: "2.0", id: (JSON.parse(b) as { id: unknown }).id, result: g })));
  const local = await gen("LocaLGenesis1111111111111111111111111111111"), other = await gen("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG");
  try {
    const base = { RELAYER_RPC_URL: local.url, RELAYER_PROGRAM_ID: PROGRAM.toBase58(), RELAYER_PORT: "28780", RELAYER_JOURNAL_DIR: mkdtempSync(join(tmpdir(), "l3c-")), RELAYER_VERIFY_BIN: "/nonexistent", RELAYER_VERIFY_SHA256: "00", RELAYER_LOCALNET_SECRET: JSON.stringify([...Keypair.generate().secretKey]) };
    assert.equal((await loadConfig(base as never)).readRpcUrl, null);
    await assert.rejects(loadConfig({ ...base, RELAYER_READ_RPC_URL: local.url } as never), /another key than RELAYER_RPC_URL/);
    await assert.rejects(loadConfig({ ...base, RELAYER_READ_RPC_URL: other.url } as never), /not on the relayer's cluster/);
    assert.equal((await loadConfig({ ...base, RELAYER_READ_RPC_URL: local.url + "/" } as never)).readRpcUrl, local.url + "/");
  } finally { local.close(); other.close(); }
});

test("L7: RUNBOOK.md names PIN.json's pool commit and every cluster's checker sha", () => {
  const pin = JSON.parse(readFileSync(new URL("../native/PIN.json", import.meta.url), "utf8")) as { poolCommit: string; checkerSha256: string; clusters: Record<string, { checkerSha256: string }> };
  const book = readFileSync(new URL("../RUNBOOK.md", import.meta.url), "utf8");
  assert.ok(book.includes(pin.poolCommit), "pool commit");
  for (const sha of [pin.checkerSha256, ...Object.values(pin.clusters).map((c) => c.checkerSha256)]) assert.ok(book.includes(sha.slice(0, 8)), sha);
  assert.ok(!book.includes("cde019a"), "no stale pin");
});
