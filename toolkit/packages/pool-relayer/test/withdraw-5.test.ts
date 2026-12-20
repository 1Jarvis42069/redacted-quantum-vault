import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Connection, Keypair } from "@solana/web3.js";
import { createRelayer } from "../src/service.ts";
import { Journal } from "../src/journal.ts";

test("relay RPC door forwards all spend reads and refuses writes before upstream fetch", async () => {
  const dir = mkdtempSync(join(tmpdir(), "withdraw-5-relayer-"));
  const originalFetch = globalThis.fetch;
  const keypair = Keypair.generate();
  const connection = { rpcEndpoint: "http://127.0.0.1:1", getMinimumBalanceForRentExemption: async () => 1_120_560 } as unknown as Connection;
  const relayer = await createRelayer({ connection, keypair, programId: keypair.publicKey, journal: new Journal(dir), verify: async () => { throw new Error("unused"); } });
  const seen: string[] = [];
  globalThis.fetch = (async (url, init) => {
    assert.equal(String(url), connection.rpcEndpoint);
    seen.push(JSON.parse(String(init?.body)).method);
    return Response.json({ ok: true });
  }) as typeof fetch;
  try {
    const key = keypair.publicKey.toBase58();
    for (const [method, params] of [["getMultipleAccounts", [[key]]], ["getAccountInfo", [key]], ["getSignatureStatuses", [["signature"]]], ["getGenesisHash", []]] as const) {
      assert.equal((await relayer.rpc(JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }))).status, 200);
    }
    assert.deepEqual(seen, ["getMultipleAccounts", "getAccountInfo", "getSignatureStatuses", "getGenesisHash"]);
    for (const method of ["sendTransaction", "requestAirdrop", "getProgramAccounts"]) {
      assert.equal((await relayer.rpc(JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: [key] }))).status, 403);
    }
    assert.equal(seen.length, 4);
  } finally {
    globalThis.fetch = originalFetch; relayer.close(); rmSync(dir, { recursive: true, force: true });
  }
});
