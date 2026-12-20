import { test } from "node:test";
import assert from "node:assert/strict";
import { Connection, PublicKey } from "@solana/web3.js";
import { spendConnection, relayFollow, relaySend } from "../src/relay.ts";
import { reviewSession, planDigest } from "../src/review.ts";
import { loadLeavesOnChain, encodeSnapshot } from "../src/snapshot.ts";
import { NoteTree } from "../src/notetree.ts";
import { unsignedV1 } from "../src/v1.ts";
import { instructionFromRecord } from "../src/session.ts";
import { PoolError } from "../src/errors.ts";
import { rig, PROGRAM } from "./r1-chain.ts";
import { patchProofRoot } from "./capped-fixture.ts";

const SITE = { surface: "site" as const, siteOrigin: "https://site.test" };
function spyDirect(source: Connection) {
  const reads: string[] = [];
  const direct = new Proxy(source, { get(target, key) {
    const value = Reflect.get(target, key);
    if (typeof value !== "function") return value;
    return (...args: unknown[]) => { reads.push(String(key)); return value.apply(target, args); };
  } });
  return { direct, reads };
}
for (const level of ["low", "medium", "high", "ultra"] as const) {
  test(`${level}: reviewSession reads use the spend connection`, async () => {
    const c = rig(), spy = spyDirect(c.connection), methods: string[] = [];
    const fetchImpl: typeof fetch = (input, init) => {
      assert.equal(String(input), "https://site.test/api/pool/relay/v1/rpc");
      methods.push(JSON.parse(String(init?.body)).method);
      return c.spendEnv.fetchImpl!(input, init);
    };
    await reviewSession({ connection: spy.direct, spendEnv: { ...SITE, fetchImpl }, session: c.session, level });
    assert.deepEqual(spy.reads, level === "low" ? ["getMultipleAccountsInfoAndContext"] : []);
    assert.deepEqual(methods, level === "low" ? [] : ["getMultipleAccounts"]);
  });
  test(`${level}: loadLeaves live note-tree read uses the spend connection`, async () => {
    const data = NoteTree.fromLeaves([]).encodeAccount();
    const snapshot = encodeSnapshot({ cluster: "localnet", programId: PROGRAM, slot: 1, account: data, leaves: [] });
    const source = { getAccountInfo: async () => ({ owner: PROGRAM, data: Buffer.from(data), executable: false, lamports: 1, rentEpoch: 0 }) } as unknown as Connection;
    const spy = spyDirect(source), methods: string[] = [];
    const fetchImpl: typeof fetch = (async (url, init) => {
      assert.equal(String(url), "https://site.test/api/pool/relay/v1/rpc");
      const call = JSON.parse(String(init?.body)); methods.push(call.method);
      return Response.json({ jsonrpc: "2.0", id: call.id, result: { context: { slot: 1 }, value: { owner: PROGRAM.toBase58(), data: [Buffer.from(data).toString("base64"), "base64"], executable: false, lamports: 1, rentEpoch: 0 } } });
    }) as typeof fetch;
    const loaded = await loadLeavesOnChain(snapshot, level, { ...SITE, direct: spy.direct, fetchImpl });
    assert.equal(loaded.leaves.length, 0);
    assert.deepEqual(spy.reads, level === "low" ? ["getAccountInfo"] : []);
    assert.deepEqual(methods, level === "low" ? [] : ["getAccountInfo"]);
  });
  test(`${level}: relayFollow landed checks use the spend connection`, async () => {
    const c = rig();
    const row = c.session.txs[0]!;
    const unsigned = unsignedV1({ payer: c.kp.publicKey, blockhash: new PublicKey(new Uint8Array(32).fill(7)).toBase58(), ixs: row.ixs.map((ix) => instructionFromRecord(PROGRAM, ix)), cuLimit: row.cuLimit!, heapBytes: row.heapBytes });
    const [raw] = await c.v1Signer.signV1([unsigned]);
    const session = { ...c.session, relay: { jobId: "job", planDigest: planDigest(c.session) } };
    const source = { getSignatureStatuses: async (s: string[]) => ({ context: { slot: 1 }, value: s.map(() => null) }) } as unknown as Connection;
    const spy = spyDirect(source); let relayReads = 0;
    const fetchImpl: typeof fetch = (async (url, init) => {
      assert.equal(String(url), "https://site.test/api/pool/relay/v1/rpc");
      const call = JSON.parse(String(init?.body)); assert.equal(call.method, "getSignatureStatuses"); relayReads++;
      return Response.json({ jsonrpc: "2.0", id: call.id, result: { context: { slot: 1 }, value: call.params[0].map(() => null) } });
    }) as typeof fetch;
    await assert.rejects(relayFollow({ config: { siteUrl: "https://site.test/api/pool/relay/", relayer: c.kp.publicKey },
      transport: { submit: async () => ({ jobId: "job" }), poll: async () => ({ state: "streaming", steps: session.txs.map((_, i) => i === 0 ? { rawB64: Buffer.from(raw!).toString("base64"), landed: true } : null) }) },
      session, connection: spy.direct, level, spendEnv: { ...SITE, fetchImpl }, save: () => {} }),
      (e: unknown) => e instanceof PoolError && e.code === "RELAY_NOT_LANDED");
    assert.deepEqual(spy.reads, level === "low" ? ["getSignatureStatuses"] : []);
    assert.equal(relayReads, level === "low" ? 0 : 1);
  });
}
test("spendConnection: Medium+ fails closed; node defaults to onion; failed relay stays failed", async () => {
  const direct = new Connection("http://127.0.0.1:1");
  assert.equal(spendConnection("low", { direct }), direct);
  for (const surface of [undefined, "cli", "mcp"] as const) assert.throws(() => spendConnection("medium", { direct, surface }), (e: unknown) => e instanceof PoolError && e.code === "RELAY_NOT_DEPLOYED");
  const onionUrl = `http://${"a".repeat(56)}.onion/`;
  const connection = spendConnection("high", { direct, onionUrl, fetchImpl: (async (url) => { assert.equal(String(url), `${onionUrl}v1/rpc`); throw new Error("relay down"); }) as typeof fetch });
  await assert.rejects(connection.getAccountInfo(PROGRAM), /relay down/);
  assert.equal(spendConnection("ultra", { direct: connection }), connection);
});
test("relaySend routes its genesis and fresh review reads before upload", async () => {
  const c = rig();
  Object.assign(c.connection, { rpcEndpoint: "http://127.0.0.1:1", getGenesisHash: async () => "RandomLocalValidatorGenesis" });
  const spy = spyDirect(c.connection);
  c.tree.writeUInt32LE(20, 4); c.tree.writeUInt32LE(21, 12);
  const env = { ...SITE, fetchImpl: c.spendEnv.fetchImpl };
  const shown = await reviewSession({ connection: spy.direct, spendEnv: env, session: c.session, level: "medium", leafIndex: 0 });
  let submitted = false;
  const out = await relaySend({ connection: spy.direct, session: c.session, shown, review: { level: "medium", leafIndex: 0, spendEnv: env },
    config: { siteUrl: "https://site.test/api/pool/relay/", relayer: c.kp.publicKey },
    transport: { submit: async () => { submitted = true; return { jobId: "job" }; }, poll: async () => ({ state: "waiting", steps: c.session.txs.map(() => null) }) },
    bundle: c.f, save: () => {} });
  assert.equal(out.status, "waiting"); assert.equal(submitted, true); assert.deepEqual(spy.reads, []);
});

test("CLI and MCP live snapshot checks use the onion spend connection", async () => {
  const { runCli } = await import("../src/cli.ts");
  const { handler } = await import("../src/mcp.ts");
  const c = rig(), emptyTree = NoteTree.fromLeaves([]), data = emptyTree.encodeAccount();
  const patched = patchProofRoot(c.f.publicBin, c.f.setupInput, emptyTree.rootBytes());
  const files: Record<string, Uint8Array> = { "/pub": patched.publicBin, "/setup": patched.setupInput,
    "/snapshot": new TextEncoder().encode(encodeSnapshot({ cluster: "localnet", programId: PROGRAM, slot: 1, account: data, leaves: [] })) };
  c.f.queries.forEach((q, i) => { files[i < 5 ? `/q/cap/tree-${i}.bin` : `/q/capped/query-${String(i - 5).padStart(2, "0")}.bin`] = q; });
  let reads = 0;
  const onionUrl = `http://${"a".repeat(56)}.onion/`;
  const deps = { stdout: (_s: string) => {}, stderr: (_s: string) => {}, env: {}, randomBytes: (n: number) => new Uint8Array(n),
    readFile: (p: string) => files[p]!, writeFile: (p: string, d: Uint8Array) => { files[p] = d; },
    spendEnv: { onionUrl, fetchImpl: (async (url, init) => {
      assert.equal(String(url), `${onionUrl}v1/rpc`);
      const call = JSON.parse(String(init?.body)); assert.equal(call.method, "getAccountInfo"); reads++;
      return Response.json({ jsonrpc: "2.0", id: call.id, result: { context: { slot: 1 }, value: { owner: PROGRAM.toBase58(), data: [Buffer.from(data).toString("base64"), "base64"], executable: false, lamports: 1, rentEpoch: 0 } } });
    }) as typeof fetch } };
  const args = { program: PROGRAM.toBase58(), recipient: c.session.recipient, relayer: c.kp.publicKey.toBase58(), level: "medium", rpc: "http://127.0.0.1:1",
    "public-bin": "/pub", "setup-input": "/setup", "queries-dir": "/q", "session-out": "/session", "upload-out": "/upload", "snapshot-file": "/snapshot" };
  assert.equal(await runCli(["withdraw", ...Object.entries(args).flatMap(([k, v]) => [`--${k}`, v])], deps), 0);
  const mcp = handler(() => deps);
  const response = await mcp({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pool_withdraw", arguments: args } });
  assert.equal((response?.result as { isError: boolean }).isError, false);
  assert.equal(reads, 2);
});

test("Node onion reads require Tor fetch; socksFetch refuses clearnet and bad proxy configuration", async () => {
  const { socksFetch } = await import("../src/tor.ts");
  const direct = new Connection("http://127.0.0.1:1"), onionUrl = `http://${"a".repeat(56)}.onion/`;
  assert.throws(() => spendConnection("medium", { direct, onionUrl }), (e: unknown) => e instanceof PoolError && e.code === "RELAY_TOR_REQUIRED");
  assert.throws(() => socksFetch("bad"), (e: unknown) => e instanceof PoolError && e.code === "RELAY_TOR_CONFIG");
  await assert.rejects(socksFetch()("https://example.test/"), (e: unknown) => e instanceof PoolError && e.code === "RELAY_NOT_ONION");
});
