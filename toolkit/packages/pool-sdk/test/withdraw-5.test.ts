// Withdraw increment 5: site-route relay transport, unified selector, RPC allow-list, and CLI/MCP onion default.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey } from "@solana/web3.js";
import {
  PoolError,
  RELAY_READ_MAX_KEYS,
  SITE_RELAY_BASE_PATH,
  CAP_TREE_COUNT,
  QUERIES_T192,
  NoteTree,
  encodeSnapshot,
  emptyRootLimbs,
  handler,
  noteFromSeed,
  relayTransportKind,
  runCli,
  selectRelayTransport,
  siteRouteTransport,
  validateRelayRpcRequest,
} from "../src/index.ts";

const ONION = `http://${"b".repeat(56)}.onion/`;
const SITE_ORIGIN = "https://redacted-usd.xyz";
const ONION_SITE_ORIGIN = `http://${"c".repeat(56)}.onion`;

test("selectRelayTransport: CLI and MCP default to onion; site uses site route on clearnet and onion on .onion host", async () => {
  // Default (omitted surface) and explicit CLI / MCP -> onion
  assert.equal(relayTransportKind(), "onion");
  assert.equal(relayTransportKind({ surface: "cli" }), "onion");
  assert.equal(relayTransportKind({ surface: "mcp" }), "onion");
  assert.equal(relayTransportKind({ surface: "cli", siteOrigin: SITE_ORIGIN }), "onion");
  assert.equal(relayTransportKind({ surface: "mcp", siteOrigin: SITE_ORIGIN }), "onion");

  const cliSel = selectRelayTransport({ surface: "cli", onionUrl: ONION });
  assert.equal(cliSel.kind, "onion");
  assert.equal(cliSel.baseUrl, ONION);
  assert.equal(cliSel.rpcUrl, `${ONION}v1/rpc`);

  const mcpSel = selectRelayTransport({ surface: "mcp", onionUrl: ONION });
  assert.equal(mcpSel.kind, "onion");
  assert.equal(mcpSel.baseUrl, ONION);

  // Missing or non-onion URL for CLI/MCP refused
  assert.throws(() => selectRelayTransport({ surface: "cli" }), (e: unknown) => e instanceof PoolError && e.code === "RELAY_NOT_DEPLOYED");
  assert.throws(() => selectRelayTransport({ surface: "cli", onionUrl: "https://relay.example.com/" }), (e: unknown) => e instanceof PoolError && e.code === "RELAY_NOT_ONION");

  // Site on clearnet -> site route (/api/pool/relay/)
  assert.equal(relayTransportKind({ surface: "site", siteOrigin: SITE_ORIGIN }), "site");
  const seen: { url: string; init: RequestInit | undefined }[] = [];
  const fakeFetch: typeof fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    const u = String(url);
    seen.push({ url: u, init });
    if (u.endsWith("/v1/jobs")) return new Response(JSON.stringify({ jobId: "a".repeat(32) }), { status: 200 });
    return new Response(JSON.stringify({ state: "queued", steps: [] }), { status: 200 });
  }) as typeof fetch;

  const siteSel = selectRelayTransport({ surface: "site", siteOrigin: SITE_ORIGIN, fetchImpl: fakeFetch });
  assert.equal(siteSel.kind, "site");
  assert.equal(siteSel.baseUrl, `${SITE_ORIGIN}${SITE_RELAY_BASE_PATH}`);
  assert.equal(siteSel.rpcUrl, `${SITE_ORIGIN}/api/pool/relay/v1/rpc`);

  const sub = await siteSel.transport.submit(siteSel.baseUrl, new Uint8Array([1, 2, 3]));
  assert.equal(sub.jobId, "a".repeat(32));
  const st = await siteSel.transport.poll(siteSel.baseUrl, sub.jobId);
  assert.equal(st.state, "queued");
  assert.equal(seen[0]!.url, `${SITE_ORIGIN}/api/pool/relay/v1/jobs`);
  assert.equal(seen[0]!.init?.credentials, "omit");
  assert.equal(seen[0]!.init?.referrerPolicy, "no-referrer");
  assert.equal(seen[1]!.url, `${SITE_ORIGIN}/api/pool/relay/v1/jobs/${"a".repeat(32)}`);

  // Site on .onion host -> onion
  assert.equal(relayTransportKind({ surface: "site", siteOrigin: ONION_SITE_ORIGIN }), "onion");
  const onionSiteSel = selectRelayTransport({ surface: "site", siteOrigin: ONION_SITE_ORIGIN, onionUrl: ONION });
  assert.equal(onionSiteSel.kind, "onion");
  assert.equal(onionSiteSel.baseUrl, ONION);
  assert.equal(onionSiteSel.rpcUrl, `${ONION}v1/rpc`);

  // siteRouteTransport refuses non-/api/pool/relay/ paths
  const t = siteRouteTransport(fakeFetch);
  await assert.rejects(t.submit("https://evil.example/other/", new Uint8Array([1])), (e: unknown) => e instanceof PoolError && e.code === "RELAY_BAD_SITE_URL");
});

test("validateRelayRpcRequest enforces read-only allow-list and bounds", () => {
  const k = Keypair.generate().publicKey.toBase58();
  const okCases = [
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getMultipleAccounts", params: [[k]] }),
    JSON.stringify({ jsonrpc: "2.0", id: 2, method: "getAccountInfo", params: [k, { encoding: "base64" }] }),
    JSON.stringify({ jsonrpc: "2.0", id: 3, method: "getSignatureStatuses", params: [["5".repeat(64)], { searchTransactionHistory: true }] }),
    JSON.stringify({ jsonrpc: "2.0", id: 4, method: "getGenesisHash", params: [] }),
    JSON.stringify({ jsonrpc: "2.0", id: 5, method: "getTransaction", params: ["5".repeat(88), { commitment: "finalized", maxSupportedTransactionVersion: 0 }] }),
  ];
  for (const body of okCases) {
    const res = validateRelayRpcRequest(body);
    assert.equal(res.ok, true, `expected allow for ${body}`);
  }

  const badCases = [
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "sendTransaction", params: ["AA"] }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "requestAirdrop", params: [k, 1000] }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getProgramAccounts", params: [k] }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getLatestBlockhash", params: [] }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getMultipleAccounts", params: [[]] }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getMultipleAccounts", params: [Array.from({ length: RELAY_READ_MAX_KEYS + 1 }, () => k)] }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getAccountInfo", params: [] }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getSignatureStatuses", params: [[]] }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getTransaction", params: [] }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getTransaction", params: ["short"] }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getTransaction", params: [["5".repeat(88)]] }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getTransaction", params: ["5".repeat(88), null] }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getTransaction", params: ["5".repeat(88), {}, {}] }),
    JSON.stringify([{ jsonrpc: "2.0", id: 1, method: "getGenesisHash", params: [] }]),
  ];
  for (const body of badCases) {
    const res = validateRelayRpcRequest(body);
    assert.equal(res.ok, false, `expected deny for ${body}`);
    if (!res.ok) {
      assert.equal(res.status, 403);
      assert.equal(res.code, "RELAY_RPC_METHOD");
    }
  }

  const badJson = validateRelayRpcRequest("not json");
  assert.equal(badJson.ok, false);
  if (!badJson.ok) assert.equal(badJson.status, 400);
});

test("CLI and MCP withdraw default relayTransport stays onion", async () => {
  const program = new PublicKey(new Uint8Array(32).fill(0x9e));
  const relayer = Keypair.generate().publicKey;
  const fresh = Keypair.generate().publicKey;
  const note = noteFromSeed(new Uint8Array(32).fill(0x22), 1_000_000_000n);
  const pubBin = new Uint8Array(49 * 8);
  const view = new DataView(pubBin.buffer);
  emptyRootLimbs().forEach((v, i) => view.setBigUint64(i * 8, BigInt(v), true));
  for (let i = 0; i < 9; i++) view.setBigUint64((9 + i) * 8, BigInt(note.nullifier[i] ?? 0), true);
  const raw = fresh.toBytes();
  for (let i = 0; i < 16; i++) view.setBigUint64((18 + i) * 8, BigInt(raw[i * 2]! | (raw[i * 2 + 1]! << 8)), true);
  view.setBigUint64(34 * 8, 1n, true);
  let amt = 5_000_000n;
  for (let j = 0; j < 4; j++) { view.setBigUint64((44 + j) * 8, amt & 0xffffn, true); amt >>= 16n; }

  const setupHeader = [
    0xb1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0, 49, 0,
  ];
  const setupInput = new Uint8Array(setupHeader.length + 49 * 4);
  setupInput.set(setupHeader, 0);
  const setupView = new DataView(setupInput.buffer);
  for (let i = 0; i < 49; i++) {
    setupView.setUint32(setupHeader.length + i * 4, Number(view.getBigUint64(i * 8, true)), true);
  }

  const emptyTree = NoteTree.fromLeaves([]);
  const files = new Map<string, Uint8Array>([
    ["/pub.bin", pubBin],
    ["/setup.bin", setupInput],
    ["/snapshot.json", new TextEncoder().encode(encodeSnapshot({ cluster: "localnet", programId: program, slot: 1, account: emptyTree.encodeAccount(), leaves: [] }))],
  ]);
  for (let t = 0; t < CAP_TREE_COUNT; t++) files.set(`/q/cap/tree-${t}.bin`, new Uint8Array(32).fill(1));
  for (let i = 0; i < QUERIES_T192; i++) files.set(`/q/capped/query-${String(i).padStart(2, "0")}.bin`, new Uint8Array([4, 5, 6]));

  const mkDeps = (stdout: (line: string) => void) => ({
    stdout,
    stderr: () => undefined,
    env: {},
    readFile: (p: string) => { const b = files.get(p); if (!b) throw new Error(`missing ${p}`); return b; },
    writeFile: (p: string, d: Uint8Array) => { files.set(p, d); },
    randomBytes: (n: number) => new Uint8Array(n).fill(1),
  });

  // CLI
  const cliLines: string[] = [];
  const rc = await runCli([
    "withdraw", "--program", program.toBase58(), "--recipient", fresh.toBase58(),
    "--level", "medium", "--relayer", relayer.toBase58(),
    "--public-bin", "/pub.bin", "--setup-input", "/setup.bin", "--queries-dir", "/q",
    "--snapshot-file", "/snapshot.json", "--cluster", "localnet",
    "--session-out", "/sess.json", "--upload-out", "/upload.bin",
  ], mkDeps((l) => cliLines.push(l)));
  assert.equal(rc, 0, cliLines.join("\n"));
  const cliOut = JSON.parse(cliLines[0]!) as { ok: boolean; route: string; relayTransport: string };
  assert.equal(cliOut.ok, true);
  assert.equal(cliOut.route, "relay");
  assert.equal(cliOut.relayTransport, "onion");

  // MCP
  const mcp = handler(mkDeps);
  const reply = await mcp({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: {
      name: "pool_withdraw",
      arguments: {
        program: program.toBase58(),
        recipient: fresh.toBase58(),
        level: "medium",
        relayer: relayer.toBase58(),
        "public-bin": "/pub.bin",
        "setup-input": "/setup.bin",
        "queries-dir": "/q",
        "snapshot-file": "/snapshot.json",
        cluster: "localnet",
        "session-out": "/sess-mcp.json",
        "upload-out": "/upload-mcp.bin",
      },
    },
  });
  assert.ok(reply && !("error" in reply));
  const res = (reply as { result: { content: { text: string }[]; isError: boolean } }).result;
  assert.equal(res.isError, false);
  const mcpOut = JSON.parse(res.content[0]!.text) as { ok: boolean; route: string; relayTransport: string };
  assert.equal(mcpOut.ok, true);
  assert.equal(mcpOut.route, "relay");
  assert.equal(mcpOut.relayTransport, "onion");
});

test("site relay selector refuses a route on another origin", () => {
  assert.throws(() => selectRelayTransport({ surface: "site", siteOrigin: SITE_ORIGIN, siteUrl: "https://other.test/api/pool/relay/" }), (e: unknown) => e instanceof PoolError && e.code === "RELAY_BAD_SITE_URL");
});
