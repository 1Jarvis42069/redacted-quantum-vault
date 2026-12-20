// A-D1 relayer half (audit r2, reviewer Section A, Appendix A): the checker's cluster preflight and the genesis->cluster rule.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Keypair } from "@solana/web3.js";
import { PoolError } from "@redacted-usd/pool-sdk";
import { nativeVerifier } from "../src/verify.ts";
import { GENESIS_DEVNET, GENESIS_MAINNET, loadConfig } from "../src/config.ts";

import { BIN } from "./fixtures.ts"; // honours POOL_TEST_CHECKER_BIN
const sha = (p: string) => createHash("sha256").update(readFileSync(p)).digest("hex");
const is = (code: string, re?: RegExp) => (e: unknown) => e instanceof PoolError && e.code === code && (!re || re.test(e.message));
const stub = (body: string) => { const d = mkdtempSync(join(tmpdir(), "dom-")); const p = join(d, "chk"); writeFileSync(p, `#!/bin/sh\n${body}\n`); chmodSync(p, 0o755); return p; };

test("A-D1/M3: the real localnet checker is refused when the relayer runs devnet or mainnet", () => {
  const s = sha(BIN);
  assert.doesNotThrow(() => nativeVerifier({ bin: BIN, sha256: s, cluster: "localnet" }));
  assert.throws(() => nativeVerifier({ bin: BIN, sha256: s, cluster: "devnet" }), is("RELAY_VERIFIER_DOMAIN"));
  // r18: on mainnet-beta the unpinned checker is refused by the mainnet pin before --domain runs.
  assert.throws(() => nativeVerifier({ bin: BIN, sha256: s, cluster: "mainnet-beta" }), is("RELAY_VERIFIER_PIN"));
});

test("A-D1/M3: a checker that lies about genesis, prints junk, or fails --domain is refused", () => {
  for (const body of [
    `echo '{"cluster":"devnet","genesis":"${GENESIS_MAINNET}"}'`,
    `echo '{"cluster":"devnet"}'`,
    `echo '{"cluster":"localnet","genesis":"${GENESIS_DEVNET}"}'`,
    "echo not-json",
    "exit 3",
    `echo '{"cluster":"devnet","genesis":"${GENESIS_DEVNET}"}'; exit 3`,
  ]) {
    const p = stub(body);
    assert.throws(() => nativeVerifier({ bin: p, sha256: sha(p), cluster: "devnet" }), is("RELAY_VERIFIER_DOMAIN"), body);
  }
  const ok = stub(`echo '{"cluster":"devnet","genesis":"${GENESIS_DEVNET}"}'`);
  assert.doesNotThrow(() => nativeVerifier({ bin: ok, sha256: sha(ok), cluster: "devnet" }));
});

test("A-D1/M3c: a caller that names no cluster (or an unknown one) is refused, whatever the checker prints", () => {
  // The type makes `cluster` required; these are the untyped callers (plain node runs do not type-check).
  const s = sha(BIN);
  assert.throws(() => nativeVerifier({ bin: BIN, sha256: s } as never), is("RELAY_VERIFIER_DOMAIN", /names no known cluster/));
  for (const body of ["echo '{}'", `echo '{"cluster":"testnet"}'`, `echo '{"cluster":"toString"}'`]) {
    const p = stub(body);
    for (const cluster of [undefined, "testnet", "toString"]) {
      assert.throws(() => nativeVerifier({ bin: p, sha256: sha(p), cluster } as never), is("RELAY_VERIFIER_DOMAIN", /names no known cluster/), `${body} / ${cluster}`);
    }
  }
});

async function rpcWith(genesis: string, host: string, f: (url: string) => Promise<void>) {
  const rpc = createServer((req, res) => { let d = ""; req.on("data", (c) => (d += c)); req.on("end", () => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ jsonrpc: "2.0", id: JSON.parse(d).id, result: genesis })); }); });
  await new Promise<void>((r) => rpc.listen(0, "127.0.0.1", r));
  try { await f(`http://${host}:${(rpc.address() as AddressInfo).port}`); } finally { rpc.close(); }
}

test("A-D1: cluster comes from the RPC genesis, not from the URL", async () => {
  const base = { RELAYER_PROGRAM_ID: Keypair.generate().publicKey.toBase58(), RELAYER_PORT: "28778", RELAYER_VERIFY_BIN: BIN,
    RELAYER_VERIFY_SHA256: "0".repeat(64), RELAYER_JOURNAL_DIR: mkdtempSync(join(tmpdir(), "j-")), RELAYER_LOCALNET_SECRET: JSON.stringify([...Keypair.generate().secretKey]) };
  // loopback RPC that serves devnet / mainnet genesis: not localnet, so the env key is refused
  for (const g of [GENESIS_DEVNET, GENESIS_MAINNET]) await rpcWith(g, "127.0.0.1", (u) => assert.rejects(loadConfig({ ...base, RELAYER_RPC_URL: u }), is("RELAY_CONFIG", /local validator only/)));
  // unknown genesis on a non-loopback host name: refused outright
  await rpcWith("LocaLGenesis1111111111111111111111111111111", "localhost", (u) => assert.rejects(loadConfig({ ...base, RELAYER_RPC_URL: u }), is("RELAY_CONFIG", /Unknown RPC genesis/)));
  // unknown genesis on 127.0.0.1: localnet
  await rpcWith("LocaLGenesis1111111111111111111111111111111", "127.0.0.1", async (u) => { const c = await loadConfig({ ...base, RELAYER_RPC_URL: u }); assert.equal(c.cluster, "localnet"); });
});

test("A-D1/M3c: main.ts hands the config's cluster to the checker preflight", async () => {
  // A local validator stand-in (unknown genesis on 127.0.0.1 = localnet) and a pinned checker built for devnet: the start must fail on that pair.
  const chk = stub(`echo '{"cluster":"devnet","genesis":"${GENESIS_DEVNET}"}'`);
  await rpcWith("LocaLGenesis1111111111111111111111111111111", "127.0.0.1", async (u) => {
    const env = { RELAYER_RPC_URL: u, RELAYER_PROGRAM_ID: Keypair.generate().publicKey.toBase58(), RELAYER_PORT: "28779", RELAYER_VERIFY_BIN: chk, RELAYER_VERIFY_SHA256: sha(chk),
      RELAYER_JOURNAL_DIR: mkdtempSync(join(tmpdir(), "j-")), RELAYER_LOCALNET_SECRET: JSON.stringify([...Keypair.generate().secretKey]) };
    const r = await new Promise<{ code: number | null; stderr: string }>((done) => {
      const c = execFile(process.execPath, [resolve(import.meta.dirname, "../src/main.ts")], { env, timeout: 20_000 }, (_e, _out, stderr) => done({ code: c.exitCode, stderr }));
    });
    assert.equal(r.code, 1, r.stderr);
    // reviewer r29 relayer2 L1: the start failure is its code alone (the cluster detail is nativeVerifier's message, tested above).
    assert.equal(r.stderr, "❌ pool-relayer RELAY_VERIFIER_DOMAIN\n");
  });
});
