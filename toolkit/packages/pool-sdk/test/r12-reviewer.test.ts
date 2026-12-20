import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey, type Connection } from "@solana/web3.js";
import { floatPda, NoteTree, encodeSnapshot, PoolError, decodeSession, encodeSession, newSpendRecord, planDigest, readSpendRecovery, relayFollow, runCli } from "../src/index.ts";
import { argvOf, handler } from "../src/mcp.ts";
import { rig } from "./r1-chain.ts";
import { signedStatus } from "./signed-report.ts";

const door = (c: ReturnType<typeof rig>) => ({
  onionUrl: `http://${"a".repeat(56)}.onion/`,
  fetchImpl: (async (url: string, init?: RequestInit) => {
    if (!String(url).endsWith("/v1/rpc")) return Response.json({ code: "RELAY_NO_JOB" }, { status: 404 });
    const req = JSON.parse(String(init?.body));
    const got = await c.connection.getMultipleAccountsInfoAndContext(req.params[0].map((s: string) => new PublicKey(s)), "finalized");
    return Response.json({ jsonrpc: "2.0", id: req.id, result: { context: got.context, value: got.value.map((a) => a && ({ ...a, owner: a.owner.toBase58(), data: [a.data.toString("base64"), "base64"] })) } });
  }) as typeof fetch,
});
const recordOf = (c: ReturnType<typeof rig>) => ({
  ...newSpendRecord({ id: "r11", route: "relay", noteId: "input", changeId: "change", recipient: c.session.recipient!, pubAmount: "1", now: 1 }),
  state: "JOB" as const, jobId: "job", planDigest: planDigest(c.session),
});

test("R11-A: an unwritable --session-file still returns spend-status with an anchor-save warning", async () => {
  for (const surface of ["cli", "mcp"] as const) {
    const c = rig();
    c.session.recoveryRootCount = 1;
    c.session.relay = { jobId: "job", planDigest: planDigest(c.session) };
    c.tree.writeUInt32LE(2, 12); // one newer root; the proof root is still in the ring
    const files = new Map<string, Uint8Array>([["record", new TextEncoder().encode(JSON.stringify(recordOf(c)))], ["session", new TextEncoder().encode(encodeSession(c.session))]]);
    let output = "";
    const deps = { surface, stdout: (s: string) => { output = s; }, stderr: () => {}, env: {}, readFile: (p: string) => files.get(p)!,
      writeFile: (p: string, b: Uint8Array) => { if (p === "session") throw Object.assign(new Error("EACCES: permission denied, open 'session'"), { code: "EACCES" }); files.set(p, b); },
      randomBytes: (n: number) => new Uint8Array(n), spendEnv: door(c) };
    const rc = await runCli(argvOf("spend-status", { "record-file": "record", "session-file": "session", rpc: "http://127.0.0.1:1", level: "medium" }), deps);
    const out = JSON.parse(output);
    assert.equal(rc, 0);
    assert.equal(out.ok, true);
    assert.equal(out.state, "unknown");
    assert.equal(out.anchorSaved, false);
    assert.match(out.warning, /could not be saved/);
  }
});

test("R11-B: relayFollow chain fallback saves the late anchor through save()", async () => {
  const c = rig();
  delete c.session.recoveryRootCount;
  c.session.relay = { jobId: "job", planDigest: planDigest(c.session) };
  const saved: number[] = [];
  const r = await relayFollow({
    config: { siteUrl: "/api/pool/relay/", relayer: new PublicKey(c.session.payer) }, session: c.session, connection: c.connection, level: "low",
    transport: { submit: async () => { assert.fail("read only"); }, poll: async () => { throw new PoolError("RELAY_NO_JOB", "pruned"); } },
    save: (s) => { saved.push(s.recoveryRootCount ?? -1); },
  });
  assert.equal(r.status, "waiting");
  assert.deepEqual(saved, [1]);
  assert.equal(r.session.recoveryRootCount, 1);
  assert.equal(planDigest(r.session), c.session.relay!.planDigest);
});

test("R11-C: readSpendRecovery reports no observedRootCount from a program-owned tree that lacks the proof root", async () => {
  const c = rig();
  delete c.session.recoveryRootCount;
  c.session.relay = { jobId: "job", planDigest: planDigest(c.session) };
  const o = { connection: c.connection, level: "low" as const, session: c.session, record: recordOf(c) };
  c.rollRing(); // program-owned tree, count 1, root absent
  const without = await readSpendRecovery(o);
  assert.equal(without.observedRootCount, undefined);
  assert.equal(without.state, "unknown", "no anchor, no relay status: stays locked");
  // The same tree must not unlock a session on a second read either (a planted anchor would).
  const again = await readSpendRecovery(o);
  assert.equal(again.state, "unknown");
});

test("R11-D: CLI/MCP refuse a relay-route transfer without a root anchor file", async () => {
  for (const surface of ["cli", "mcp"] as const) {
    const c = rig();
    const files = new Map<string, Uint8Array>([["pub", c.f.publicBin], ["setup", c.f.setupInput]]);
    c.f.queries.forEach((q, i) => files.set(i < 5 ? `q/cap/tree-${i}.bin` : `q/capped/query-${String(i - 5).padStart(2, "0")}.bin`, q));
    // Planning fixture only: make the statement fee-only by naming the float in both public encodings.
    const recipient = floatPda(new PublicKey(c.session.programId));
    const recipientBytes = recipient.toBytes();
    const limbs = new DataView(recipientBytes.buffer, recipientBytes.byteOffset, recipientBytes.byteLength);
    const pub = new DataView(c.f.publicBin.buffer, c.f.publicBin.byteOffset, c.f.publicBin.byteLength);
    const setup = new DataView(c.f.setupInput.buffer, c.f.setupInput.byteOffset, c.f.setupInput.byteLength);
    for (let i = 0; i < 16; i++) {
      pub.setBigUint64((18 + i) * 8, BigInt(limbs.getUint16(i * 2, true)), true);
      setup.setUint32(c.f.setupInput.length - 196 + (18 + i) * 4, limbs.getUint16(i * 2, true), true);
    }
    let output = "";
    const io = { surface, stdout: (s: string) => { output = s; }, stderr: () => {}, env: {}, readFile: (p: string) => files.get(p)!, writeFile: (p: string, b: Uint8Array) => { files.set(p, b); }, randomBytes: (n: number) => new Uint8Array(n) };
    for (const level of ["medium", "high", "ultra"]) {
      assert.equal(await runCli(argvOf("transfer", { program: c.session.programId, recipient: recipient.toBase58(), relayer: c.session.payer, level, cluster: "localnet", "public-bin": "pub", "setup-input": "setup", "queries-dir": "q", "session-out": "session", "upload-out": "upload" }), io), 1);
      assert.equal(JSON.parse(output).error.code, "NEED_ROOT_ANCHOR", level);
      assert.match(JSON.parse(output).error.message, /require --snapshot-file/);
      assert.equal(files.has("session") || files.has("upload"), false);
      const tree = NoteTree.fromLeaves([]).encodeAccount();
      files.set("empty-snap", new TextEncoder().encode(encodeSnapshot({ cluster: "localnet", programId: new PublicKey(c.session.programId), slot: 1, account: tree, leaves: [] })));
      assert.equal(await runCli(argvOf("transfer", { program: c.session.programId, recipient: recipient.toBase58(), relayer: c.session.payer, level, cluster: "localnet", "public-bin": "pub", "setup-input": "setup", "queries-dir": "q", "session-out": "session", "upload-out": "upload", "snapshot-file": "empty-snap" }), io), 1);
      assert.equal(JSON.parse(output).error.code, "NEED_ROOT_ANCHOR");
      assert.equal(files.has("session") || files.has("upload"), false);
    }
  }
});
void decodeSession;

test("R12-L2: real CLI and MCP session writers replace atomically with private permissions", async () => {
  const { mkdtempSync, writeFileSync, readFileSync, statSync, readdirSync, rmSync, mkdirSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { spawnSync } = await import("node:child_process");
  const { atomicWriteFile } = await import("../src/cli.ts");
  const dir = mkdtempSync(join(tmpdir(), "r12-atomic-"));
  const oldUmask = process.umask(0);
  try {
    const path = join(dir, "session");
    const key = new PublicKey(new Uint8Array(32).fill(7)).toBase58();
    const args = { program: key, payer: key, lamports: "1", "session-out": path };
    for (const surface of ["cli", "mcp"]) {
      writeFileSync(path, "old", { mode: 0o644 });
      const inode = statSync(path).ino;
      const proc = spawnSync(process.execPath, surface === "cli" ? ["src/cli.ts", ...argvOf("float-topup", args)] : ["src/mcp.ts"], {
        cwd: new URL("../", import.meta.url), encoding: "utf8",
        input: surface === "mcp" ? JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pool_float_topup", arguments: args } }) + "\n" : undefined,
      });
      assert.equal(proc.status, 0, proc.stderr);
      const out = JSON.parse(proc.stdout);
      assert.equal(surface === "cli" ? out.ok : out.result.isError === false, true, proc.stdout);
      assert.notEqual(statSync(path).ino, inode, `${surface}: replaces instead of truncating the original inode`);
      assert.equal(statSync(path).mode & 0o777, 0o600);
      assert.equal(decodeSession(readFileSync(path, "utf8")).kind, "float-topup");
    }
    const blocked = join(dir, "blocked"); mkdirSync(blocked); writeFileSync(join(blocked, "keep"), "old");
    assert.throws(() => atomicWriteFile(blocked, new Uint8Array([1])));
    assert.equal(readFileSync(join(blocked, "keep"), "utf8"), "old");
    assert.deepEqual(readdirSync(dir).sort(), ["blocked", "session"]);
  } finally {
    process.umask(oldUmask);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("R12-L2: CLI/MCP save late anchors to session-out and recovery tolerates read-only session input", async () => {
  for (const surface of ["cli", "mcp"] as const) for (const readonly of [false, true]) {
    const c = rig();
    const record = recordOf(c);
    c.session.relay = { jobId: "job", planDigest: record.planDigest };
    delete c.session.recoveryRootCount;
    const files = new Map<string, Uint8Array>([["record", new TextEncoder().encode(JSON.stringify(record))], ["session", new TextEncoder().encode(encodeSession(c.session))]]);
    let output = "";
    const env = door(c), originalFetch = env.fetchImpl;
    env.fetchImpl = (async (url, init) => String(url).endsWith("/v1/rpc") ? originalFetch(url, init) : Response.json(signedStatus(c.kp, "job", { state: "failed", steps: c.session.txs.map(() => null), code: "RELAY_FAILED" }))) as typeof fetch;
    const rc = await runCli(argvOf("spend-recover", { "record-file": "record", "session-file": "session", "session-out": "session-out", out: "next", action: "reprove", rpc: "http://127.0.0.1:1", level: "medium" }), {
      surface, stdout: s => { output = s; }, stderr: () => {}, env: {}, readFile: p => files.get(p)!,
      writeFile: (p, bytes) => { if (readonly && p === "session") throw new Error("EROFS"); files.set(p, bytes); }, randomBytes: n => new Uint8Array(n), spendEnv: env,
    });
    assert.equal(rc, 0, output);
    const out = JSON.parse(output);
    assert.equal(out.state, "PLANNED");
    assert.equal(out.anchorSaved, !readonly);
    if (readonly) assert.match(out.warning, /could not be saved/);
    else for (const p of ["session", "session-out"]) {
      assert.ok(files.has(p), `${p} must be saved`);
      assert.equal(decodeSession(new TextDecoder().decode(files.get(p)!)).recoveryRootCount, 1);
    }
  }
});

test("L-R12-1: spend-recover surfaces anchorSaved:false and warning in error details when recoverSpend throws", async () => {
  for (const surface of ["cli", "mcp"] as const) {
    const c = rig();
    const record = recordOf(c);
    c.session.relay = { jobId: "job", planDigest: record.planDigest };
    c.session.recoveryRootCount = 1;
    c.tree.writeUInt32LE(2, 12); // live root still in ring -> recoverSpend throws SPEND_IN_FLIGHT
    const originalSession = new TextEncoder().encode(encodeSession(c.session));
    const files = new Map<string, Uint8Array>([["record", new TextEncoder().encode(JSON.stringify(record))], ["session", originalSession]]);
    const args = { "record-file": "record", "session-file": "session", out: "next", action: "reprove", rpc: "http://127.0.0.1:1", level: "medium" };
    const mkDeps = (stdout: (s: string) => void) => ({
      surface, stdout, stderr: () => {}, env: {}, readFile: (p: string) => files.get(p)!,
      writeFile: (p: string, bytes: Uint8Array) => { if (p === "session") throw Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" }); files.set(p, bytes); },
      randomBytes: (n: number) => new Uint8Array(n), spendEnv: door(c),
    });
    let output = "";
    if (surface === "cli") {
      const rc = await runCli(argvOf("spend-recover", args), mkDeps(s => { output = s; }));
      assert.equal(rc, 1, output);
    } else {
      const res = await handler(mkDeps)({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pool_spend_recover", arguments: args } }) as { result: { isError: boolean; content: Array<{ text: string }> } };
      assert.equal(res.result.isError, true);
      output = res.result.content[0]!.text;
    }
    assert.match(output, /could not be saved|EACCES/);
    const out = JSON.parse(output);
    assert.equal(out.ok, false);
    assert.equal(out.error.code, "SPEND_IN_FLIGHT");
    assert.equal(out.error.details.anchorSaved, false);
    assert.match(out.error.details.warning, /could not be saved/);
    assert.deepEqual(files.get("session"), originalSession);
  }
});
