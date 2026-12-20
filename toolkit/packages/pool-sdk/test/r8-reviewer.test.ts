// r8 F7: the four CLI Lows (B-R8-4..7, r4-fix/DEVNET-CLI-MCP.md) and the missing-test Lows B-L1 and B-L6.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { Keypair, PublicKey, type Connection } from "@solana/web3.js";
import { runCli, HELP, type CliDeps } from "../src/cli.ts";
import { argvOf, handler, tools } from "../src/mcp.ts";
import { PoolError } from "../src/errors.ts";
import { QUERIES_T192 } from "../src/layout.ts";
import { noteFromSeed } from "../src/note.ts";
import { NoteTree } from "../src/notetree.ts";
import { buildPlan } from "../src/plan.ts";
import { relayFollow, relaySubmit, type RelayConfig, type RelayTransport } from "../src/relay.ts";
import { buildStepTx, planDigest } from "../src/review.ts";
import { readSpendRecovery, type SpendRecord } from "../src/spend-progress.ts";
import type { SessionFile } from "../src/session.ts";
import { socksFetch } from "../src/tor.ts";

const programId = new PublicKey(new Uint8Array(32).fill(0x9e));
const ONION = `http://${"a".repeat(56)}.onion/`;
const BH = new PublicKey(new Uint8Array(32).fill(7)).toBase58();
const code = (c: string) => (e: unknown) => e instanceof PoolError && e.code === c;
const enc = (x: unknown) => new TextEncoder().encode(typeof x === "string" ? x : JSON.stringify(x));

function memDeps(files: Map<string, Uint8Array>, env: Record<string, string | undefined> = {}) {
  const out: string[] = [], rpcUrls: string[] = [];
  const deps: CliDeps = {
    stdout: (s) => { out.push(s); }, stderr: () => {}, env,
    readFile: (p) => { const f = files.get(p); if (!f) throw new Error(`missing ${p}`); return f; },
    writeFile: (p, d) => { files.set(p, d); }, randomBytes: (n) => new Uint8Array(n).fill(5),
    rpc: (url) => { rpcUrls.push(url); return async () => { throw new PoolError("TEST_STOP", "stop after the url is known"); }; },
  };
  return { deps, out, rpcUrls, last: () => JSON.parse(out.at(-1)!) };
}

function publicBin(recipient: PublicKey, amount: bigint, nullifier: number[]): Uint8Array {
  const bin = new Uint8Array(49 * 8), view = new DataView(bin.buffer);
  const set = (i: number, n: number) => view.setBigUint64(i * 8, BigInt(n), true);
  for (let i = 0; i < 9; i++) set(9 + i, nullifier[i] ?? 0);
  const raw = recipient.toBytes();
  for (let i = 0; i < 16; i++) set(18 + i, raw[i * 2]! | (raw[i * 2 + 1]! << 8));
  set(34, 1);
  let left = amount;
  for (let j = 0; j < 4; j++) { set(44 + j, Number(left & 0xffffn)); left >>= 16n; }
  return bin;
}

/** A relayed withdraw plan with the relayer as fee payer (as relay.test.ts builds it). */
function relayPlan(relayer: PublicKey, recipient = new PublicKey(new Uint8Array(32).fill(4))) {
  const note = noteFromSeed(new Uint8Array(32).fill(0x11), 1_000_000_000n);
  const bundle = { publicBin: publicBin(recipient, 500_000n, note.nullifier), setupInput: new Uint8Array(64).fill(7), queries: Array.from({ length: QUERIES_T192 }, () => new Uint8Array([9, 8, 7])) };
  return { bundle, session: buildPlan({ programId, payer: relayer, recipient, kind: "withdraw", ...bundle }) };
}

// ---------------------------------------------------------------- B-R8-4: RPC URL from POOL_RPC, never a key on argv
test("B-R8-4: --rpc alone reads POOL_RPC; a keyed --rpc URL on the command line is refused before any read; MCP may pass it", async () => {
  const base = ["leaves", "--program", programId.toBase58(), "--snapshot-file", "/snap.json"];
  const keyed = "https://rpc.example/?api-key=XYZZY42";
  const env = memDeps(new Map(), { POOL_RPC: keyed });
  assert.equal(await runCli([...base, "--rpc"], env.deps), 1);
  assert.deepEqual(env.rpcUrls, [keyed], "the env URL was used");
  assert.equal(env.last().error.code, "TEST_STOP");

  const none = memDeps(new Map());
  assert.equal(await runCli([...base, "--rpc"], none.deps), 1);
  assert.equal(none.last().error.code, "MISSING_FLAG");
  assert.match(none.last().error.message, /POOL_RPC/);

  for (const url of [keyed, "https://user:pw@rpc.example/", "https://rpc.example/?x=1"]) {
    const argv = memDeps(new Map());
    assert.equal(await runCli([...base, "--rpc", url], argv.deps), 1);
    assert.equal(argv.last().error.code, "RPC_SECRET_ON_ARGV");
    assert.deepEqual(argv.rpcUrls, [], "refused before any request");
    assert.equal(JSON.stringify(argv.out).includes("XYZZY42"), false, `the key is not echoed: ${argv.out.join("\n")}`);
  }
  const plain = memDeps(new Map());
  await runCli([...base, "--rpc", "http://127.0.0.1:8899"], plain.deps);
  assert.deepEqual(plain.rpcUrls, ["http://127.0.0.1:8899"], "a keyless URL still works on argv");

  // MCP arguments arrive on stdin, not argv: a keyed URL is accepted there, and rpc: true reads POOL_RPC.
  assert.deepEqual(argvOf("leaves", { rpc: true }), ["leaves", "--rpc"]);
  const mcpDeps = memDeps(new Map(), { POOL_RPC: "http://127.0.0.1:1/env" });
  const call = handler((line) => ({ ...mcpDeps.deps, stdout: line }));
  await call({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pool_leaves", arguments: { program: programId.toBase58(), "snapshot-file": "/s", rpc: keyed } } });
  await call({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "pool_leaves", arguments: { program: programId.toBase58(), "snapshot-file": "/s", rpc: true } } });
  assert.deepEqual(mcpDeps.rpcUrls, [keyed, "http://127.0.0.1:1/env"]);
  assert.deepEqual((tools().find((t) => t.name === "pool_leaves")!.inputSchema.properties as Record<string, { type: unknown }>).rpc!.type, ["string", "boolean"]);
});

// ---------------------------------------------------------------- B-R8-5: env vars named in help, MCP and docs
test("B-R8-5: HELP and the MCP tool descriptions name POOL_RPC, POOL_RELAY_ONION and POOL_TOR_SOCKS", async () => {
  for (const c of ["spend-status", "spend-recover", "withdraw", "transfer", "leaves"]) {
    for (const v of ["POOL_RPC", "POOL_RELAY_ONION", "POOL_TOR_SOCKS"]) assert.match(HELP[c]!, new RegExp(v), `${c} help names ${v}`);
    for (const v of ["POOL_RPC", "POOL_RELAY_ONION", "POOL_TOR_SOCKS"]) assert.match(tools().find((t) => t.name === `pool_${c.replace(/-/g, "_")}`)!.description, new RegExp(v));
  }
  // The site docs text (apps/web/lib/docs-text.ts) is checked in apps/web/scripts/r8-reviewer-test.ts.
});

// ---------------------------------------------------------------- B-R8-6: Tor down is RELAY_TOR_UNAVAILABLE
async function closedPort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", () => r()));
  const port = (s.address() as { port: number }).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

test("B-R8-6: Tor down is RELAY_TOR_UNAVAILABLE on the SOCKS fetch and on CLI spend-status, with no direct request", async () => {
  const port = await closedPort();
  await assert.rejects(socksFetch(`127.0.0.1:${port}`)(`${ONION}v1/rpc`, { method: "POST", body: "{}" }), code("RELAY_TOR_UNAVAILABLE"));

  const relayer = Keypair.generate();
  const { session } = relayPlan(relayer.publicKey);
  const record: SpendRecord = { v: 1, id: "s", state: "SENDING", route: "direct", noteId: "in", changeId: "ch", recipient: session.recipient, pubAmount: "1", planDigest: planDigest(session), rev: 1, updatedAt: 1 };
  const files = new Map([["record", enc(record)], ["session", enc(session)]]);
  const m = memDeps(files, { POOL_TOR_SOCKS: `127.0.0.1:${port}`, POOL_RELAY_ONION: ONION });
  assert.equal(await runCli(["spend-status", "--record-file", "record", "--session-file", "session", "--rpc", "http://127.0.0.1:9", "--level", "medium"], m.deps), 1);
  assert.equal(m.last().error.code, "RELAY_TOR_UNAVAILABLE", JSON.stringify(m.last()));
  assert.match(m.last().error.message, /POOL_TOR_SOCKS/);
});

// ---------------------------------------------------------------- B-R8-7: default level is DEFAULT_LEVEL (low)
test("B-R8-7: anon-deposit and anon-status default to low and validate --level", async () => {
  const files = new Map<string, Uint8Array>();
  const m = memDeps(files);
  let k = 0; m.deps.randomBytes = (n) => new Uint8Array(n).fill(++k);
  const argon = ["--argon-m", "32", "--argon-t", "1", "--argon-p", "1"];
  const dep = ["anon-deposit", "--init", "--store", "/s", "--words-out", "/w", "--program", programId.toBase58(), "--payer", Keypair.generate().publicKey.toBase58(), "--lamports", "1000000000", "--session-out", "/dep", ...argon];
  assert.equal(await runCli(dep, { ...m.deps, env: { POOL_PASSPHRASE: "correct horse battery staple" } }), 0, m.out.at(-1));
  assert.equal(m.last().level, "low");
  const note = m.last().note as string;
  files.set("/tree", NoteTree.fromLeaves([noteFromSeed(new Uint8Array(32).fill(1), 1n).commitmentBytes]).encodeAccount());
  const env = { POOL_PASSPHRASE: "correct horse battery staple" };
  assert.equal(await runCli(["anon-status", "--store", "/s", "--note", note, "--notetree-file", "/tree"], { ...m.deps, env }), 0, m.out.at(-1));
  assert.equal(m.last().level, "low", "no --level: the note's own level (low by default)");
  assert.equal(await runCli(["anon-status", "--store", "/s", "--note", note, "--notetree-file", "/tree", "--level", "loud"], { ...m.deps, env }), 1);
  assert.equal(m.last().error.code, "BAD_LEVEL", "anon-status validates --level too");
  assert.equal(await runCli([...dep.filter((a) => a !== "--init" && a !== "--words-out" && a !== "/w"), "--level", "loud"], { ...m.deps, env: { POOL_PASSPHRASE: "correct horse battery staple" } }), 1);
  assert.equal(m.last().error.code, "BAD_LEVEL");
});

test("F2-L3: anon-status falls back to DEFAULT_LEVEL (low) when note.level is omitted", async () => {
  const { decryptStore, encryptStore } = await import("../src/store.ts");
  const files = new Map<string, Uint8Array>();
  const m = memDeps(files);
  let k = 0; m.deps.randomBytes = (n) => new Uint8Array(n).fill(++k);
  const env = { POOL_PASSPHRASE: "correct horse battery staple" };
  const argon = ["--argon-m", "32", "--argon-t", "1", "--argon-p", "1"];
  const dep = ["anon-deposit", "--init", "--store", "/s", "--words-out", "/w", "--program", programId.toBase58(), "--payer", Keypair.generate().publicKey.toBase58(), "--lamports", "1000000000", "--session-out", "/dep", ...argon];
  assert.equal(await runCli(dep, { ...m.deps, env }), 0);
  const noteId = m.last().note as string;
  // Strip `level` from the stored note to simulate a v1 note file without a level field.
  const plain = await decryptStore(files.get("/s")!, env.POOL_PASSPHRASE);
  delete (plain.notes.find((n) => n.id === noteId) as { level?: unknown }).level;
  files.set("/s", await encryptStore(plain, env.POOL_PASSPHRASE, { m: 32, t: 1, p: 1 }));
  files.set("/tree", NoteTree.fromLeaves([noteFromSeed(new Uint8Array(32).fill(1), 1n).commitmentBytes]).encodeAccount());
  assert.equal(await runCli(["anon-status", "--store", "/s", "--note", noteId, "--notetree-file", "/tree"], { ...m.deps, env }), 0, m.out.at(-1));
  assert.equal(m.last().level, "low", "missing note.level must fall back to low, never medium");
});

// ---------------------------------------------------------------- B-L1: a still-valid relay step keeps recovery locked
test("B-L1: a failed relay job whose signed step's blockhash is still valid stays unknown (no Undo); expired is unspent", async () => {
  const relayer = Keypair.generate();
  const { session: s0 } = relayPlan(relayer.publicKey);
  const digest = planDigest(s0);
  const session: SessionFile = { ...s0, relay: { jobId: "j1", planDigest: digest } };
  const record: SpendRecord = { v: 1, id: "s", state: "JOB", route: "relay", noteId: "in", changeId: "ch", recipient: session.recipient, pubAmount: "1", planDigest: digest, jobId: "j1", rev: 1, updatedAt: 1 };
  const tx = buildStepTx(session, 0, BH); tx.sign(relayer);
  const relayStatus = { state: "failed" as const, steps: session.txs.map((_, i) => (i === 0 ? { rawB64: Buffer.from(tx.serialize()).toString("base64"), landed: false } : null)) };
  const asked: string[] = [];
  const conn = (valid: boolean) => ({
    isBlockhashValid: async (bh: string, o: { commitment: string }) => { asked.push(`${bh}/${o.commitment}`); return { value: valid }; },
    getBlockHeight: async () => 100,
    getMultipleAccountsInfoAndContext: async () => ({ context: { slot: 1 }, value: [null, null] }),
  }) as unknown as Connection;
  const locked = await readSpendRecovery({ connection: conn(true), level: "low", record, session, relayStatus });
  assert.equal(locked.state, "unknown", "the relayer's signed step can still land");
  assert.ok(asked.includes(`${BH}/processed`));
  assert.equal((await readSpendRecovery({ connection: conn(false), level: "low", record, session, relayStatus })).state, "unspent");
});

// ---------------------------------------------------------------- B-L6: follow and CLI resubmit bind the plan digest
test("B-L6 (N32): relayFollow refuses a job saved for another plan before polling", async () => {
  const relayer = Keypair.generate();
  const { session } = relayPlan(relayer.publicKey);
  let polls = 0;
  const transport: RelayTransport = { submit: async () => ({ jobId: "x" }), poll: async () => { polls++; return { state: "failed", steps: session.txs.map(() => null) }; } };
  const config: RelayConfig = { onionUrl: ONION, relayer: relayer.publicKey };
  await assert.rejects(relayFollow({ config, transport, session: { ...session, relay: { jobId: "j1", planDigest: "ab".repeat(32) } }, save: () => {}, maxPolls: 1 }), code("RELAY_PLAN_CHANGED"));
  assert.equal(polls, 0);
  await relayFollow({ config, transport, session: { ...session, relay: { jobId: "j1", planDigest: planDigest(session) } }, save: () => {}, maxPolls: 1 }).catch(() => {});
  assert.equal(polls, 1, "control: the matching plan is polled");
});

test("B-L6 (N39): CLI/MCP spend-recover --upload-file refuses an upload for another plan before submitting", async () => {
  const relayer = Keypair.generate();
  const a = relayPlan(relayer.publicKey), b = relayPlan(relayer.publicKey, new PublicKey(new Uint8Array(32).fill(5)));
  const uploads: Record<string, Uint8Array> = {};
  for (const [name, p] of [["a", a], ["b", b]] as const) {
    await relaySubmit({ config: { onionUrl: ONION, relayer: relayer.publicKey }, session: p.session, bundle: p.bundle,
      transport: { submit: async (_u, body) => { uploads[name] = body; return { jobId: "j" }; }, poll: async () => { throw new Error("unused"); } } });
  }
  const record: SpendRecord = { v: 1, id: "s", state: "SENDING", route: "relay", noteId: "in", changeId: "ch", recipient: a.session.recipient, pubAmount: "1", planDigest: planDigest(a.session), rev: 1, updatedAt: 1 };
  const run = async (upload: Uint8Array, surface?: "mcp") => {
    const files = new Map([["record", enc(record)], ["session", enc(a.session)], ["upload", upload]]);
    const posts: string[] = [];
    const m = memDeps(files);
    m.deps.surface = surface;
    m.deps.spendEnv = { onionUrl: ONION, fetchImpl: (async (url: string) => { posts.push(String(url)); return new Response(JSON.stringify({ code: "RELAY_DOWN", message: "test stop" }), { status: 503 }); }) as typeof fetch };
    await runCli(["spend-recover", "--record-file", "record", "--session-file", "session", "--rpc", "http://127.0.0.1:9", "--level", "medium",
      "--action", "reprove", "--out", "out", "--upload-file", "upload", "--session-out", "sout"], m.deps);
    return { posts, body: m.last() };
  };
  for (const surface of [undefined, "mcp" as const]) {
    const other = await run(uploads.b!, surface);
    assert.equal(other.body.error.code, "RELAY_PLAN_CHANGED");
    assert.deepEqual(other.posts, [], "nothing was submitted");
    const same = await run(uploads.a!, surface);
    assert.equal(same.posts.length, 1, "control: the approved upload is resubmitted");
  }
});
