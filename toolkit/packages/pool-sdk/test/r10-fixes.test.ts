// Round 10 reviewer fixes (SDK): reviewer M1, L3 (R10-2, R10-3, follow guards, history replay), L5.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, SystemProgram, type Connection } from "@solana/web3.js";
import {
  HELP,
  NoteTree,
  PoolError,
  anchorRecoveryRoot,
  decodeSession,
  encodeSession,
  encodeSnapshot,
  emptyRootLimbs,
  newSpendRecord,
  notetreePda,
  planDigest,
  relayFollow,
  runCli,
  tools,
} from "../src/index.ts";
import { argvOf } from "../src/mcp.ts";
import { rig, PROGRAM } from "./r1-chain.ts";

// M1 (inverted R10-1) Part A: CLI and MCP refuse a relay-route plan without a verified root anchor.
test("R10-1a (M1): CLI/MCP refuse relay-route withdraw without --snapshot-file or --history-file, or with a mismatched root", async () => {
  for (const surface of ["cli", "mcp"] as const) {
    const c = rig();
    const files = new Map<string, Uint8Array>([["pub", c.f.publicBin], ["setup", c.f.setupInput]]);
    c.f.queries.forEach((q, i) => files.set(i < 5 ? `q/cap/tree-${i}.bin` : `q/capped/query-${String(i - 5).padStart(2, "0")}.bin`, q));
    let output = "";
    const io = {
      surface,
      stdout: (s: string) => { output = s; },
      stderr: () => {},
      env: {},
      readFile: (p: string) => files.get(p)!,
      writeFile: (p: string, b: Uint8Array) => { files.set(p, b); },
      randomBytes: (n: number) => new Uint8Array(n),
    };
    const baseArgs = {
      program: PROGRAM.toBase58(),
      recipient: c.session.recipient,
      relayer: c.session.payer,
      level: "medium",
      cluster: "localnet",
      "public-bin": "pub",
      "setup-input": "setup",
      "queries-dir": "q",
      "session-out": "session",
      "upload-out": "upload",
    };
    assert.equal(await runCli(argvOf("withdraw", baseArgs), io), 1);
    const err = JSON.parse(output).error;
    assert.equal(err.code, "NEED_ROOT_ANCHOR");
    assert.match(err.message, /require --snapshot-file/);
    assert.match(err.message, /--history-file/);
    assert.equal(files.has("session"), false, "must not write session without anchor");
    assert.equal(files.has("upload"), false, "must not write upload without anchor");

    // A verified snapshot whose tree does not contain this proof's root is also refused.
    const emptyTree = NoteTree.fromLeaves([]).encodeAccount();
    files.set("empty-snap", new TextEncoder().encode(encodeSnapshot({ cluster: "localnet", programId: PROGRAM, slot: 1, account: emptyTree, leaves: [] })));
    assert.equal(await runCli(argvOf("withdraw", { ...baseArgs, "snapshot-file": "empty-snap" }), io), 1);
    const mismatchErr = JSON.parse(output).error;
    assert.equal(mismatchErr.code, "NEED_ROOT_ANCHOR");
    assert.match(mismatchErr.message, /does not contain this proof's root/);
    assert.equal(files.has("upload"), false);
  }
});

// M1 (inverted R10-1) Part B: spend-status saves recoveryRootCount late while the proof root is still in the finalized, owner-checked ring.
test("R10-1b (M1): CLI/MCP spend-status saves recoveryRootCount late while root is in the finalized ring, enabling later root-expiry recovery", async () => {
  for (const surface of ["cli", "mcp"] as const) {
    const c = rig();
    delete c.session.recoveryRootCount;
    const digest = planDigest(c.session);
    c.session.relay = { jobId: "job", planDigest: digest };
    const record = {
      ...newSpendRecord({ id: "r10", route: "relay", noteId: "input", changeId: "change", recipient: c.session.recipient!, pubAmount: "1", now: 1 }),
      state: "JOB" as const,
      jobId: "job",
      planDigest: digest,
    };
    const files = new Map<string, Uint8Array>([
      ["record", new TextEncoder().encode(JSON.stringify(record))],
      ["session", new TextEncoder().encode(encodeSession(c.session))],
    ]);
    let output = "";
    const deps = {
      surface,
      stdout: (s: string) => { output = s; },
      stderr: () => {},
      env: {},
      readFile: (p: string) => files.get(p)!,
      writeFile: (p: string, b: Uint8Array) => { files.set(p, b); },
      randomBytes: (n: number) => new Uint8Array(n),
      spendEnv: {
        onionUrl: `http://${"a".repeat(56)}.onion/`,
        fetchImpl: (async (url: string, init?: RequestInit) => {
          if (!String(url).endsWith("/v1/rpc")) return Response.json({ code: "RELAY_NO_JOB" }, { status: 404 });
          const req = JSON.parse(String(init?.body));
          assert.equal(req.params[1].commitment, "finalized");
          const got = await c.connection.getMultipleAccountsInfoAndContext(req.params[0].map((s: string) => new PublicKey(s)), "finalized");
          return Response.json({
            jsonrpc: "2.0",
            id: req.id,
            result: {
              context: got.context,
              value: got.value.map((a) => a && ({ ...a, owner: a.owner.toBase58(), data: [a.data.toString("base64"), "base64"] })),
            },
          });
        }) as typeof fetch,
      },
    };
    const statusArgs = argvOf("spend-status", { "record-file": "record", "session-file": "session", rpc: "http://127.0.0.1:1", level: "medium" });

    // Negative control: a non-program-owned tree account must never plant an anchor.
    const realTree = (await c.connection.getMultipleAccountsInfoAndContext([notetreePda(PROGRAM)], "finalized")).value[0]!;
    c.overrides.set(notetreePda(PROGRAM).toBase58(), { ...realTree, owner: SystemProgram.programId } as never);
    assert.equal(await runCli(statusArgs, deps), 0);
    assert.equal(decodeSession(new TextDecoder().decode(files.get("session")!)).recoveryRootCount, undefined, "wrong-owner tree cannot anchor");
    c.overrides.delete(notetreePda(PROGRAM).toBase58());

    // Live root in finalized, program-owned ring -> spend-status saves the anchor late.
    assert.equal(await runCli(statusArgs, deps), 0);
    const saved = decodeSession(new TextDecoder().decode(files.get("session")!));
    assert.equal(saved.recoveryRootCount, 1, "spend-status saved the anchor late");
    assert.equal(planDigest(saved), digest, "anchor does not change planDigest");

    // Once the root rolls out of the ring, the late-saved anchor unlocks recovery.
    c.rollRing();
    assert.equal(await runCli(statusArgs, deps), 0);
    assert.equal(JSON.parse(output).state, "unspent");
    assert.equal(await runCli(argvOf("spend-recover", { "record-file": "record", "session-file": "session", rpc: "http://127.0.0.1:1", level: "medium", action: "reprove", out: "out" }), deps), 0);
    assert.equal(JSON.parse(output).state, "PLANNED");
  }
});

// L3 (R10-2): relayFollow chain fallback at Medium never touches the direct connection.
test("R10-2 (L3): relayFollow chain fallback at Medium never touches the direct connection", async () => {
  const c = rig();
  c.session.relay = { jobId: "job", planDigest: planDigest(c.session) };
  let door = 0;
  const direct = new Proxy({}, {
    get: (_t, k) => k === "rpcEndpoint" ? "http://127.0.0.1:1" : () => { assert.fail(`direct RPC used: ${String(k)}`); },
  }) as unknown as Connection;
  const spendEnv = {
    surface: "cli" as const,
    onionUrl: `http://${"a".repeat(56)}.onion/`,
    fetchImpl: (async (_url: string, init?: RequestInit) => {
      door++;
      const req = JSON.parse(String(init?.body));
      const got = await c.connection.getMultipleAccountsInfoAndContext(req.params[0].map((s: string) => new PublicKey(s)), "finalized");
      return Response.json({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          context: got.context,
          value: got.value.map((a) => a && ({ ...a, owner: a.owner.toBase58(), data: [a.data.toString("base64"), "base64"] })),
        },
      });
    }) as typeof fetch,
  };
  const r = await relayFollow({
    config: { onionUrl: spendEnv.onionUrl, relayer: new PublicKey(c.session.payer) },
    session: c.session,
    connection: direct,
    level: "medium",
    spendEnv,
    transport: { submit: async () => { assert.fail("read only"); }, poll: async () => { throw new PoolError("RELAY_NO_JOB", "pruned"); } },
    save: () => {},
  });
  assert.equal(r.status, "waiting");
  assert.ok(door >= 1, "read went through the relay door");
});

// L3 (R10-3): anchorRecoveryRoot ignores a tree that does not hold the proof root.
test("R10-3 (L3): anchorRecoveryRoot ignores a tree that does not hold the proof root", async () => {
  const c = rig();
  const old = Buffer.alloc(10240);
  old[0] = 1;
  old[1] = 20;
  old.writeUInt16LE(256, 2);
  old.writeUInt32LE(1, 12);
  old.fill(0x11, 784, 784 + 36);
  assert.equal(anchorRecoveryRoot(c.session, old), undefined);
  assert.equal(c.session.recoveryRootCount, undefined);
  const tree = (await c.connection.getMultipleAccountsInfoAndContext([notetreePda(PROGRAM)], "confirmed")).value[0]!;
  assert.equal(anchorRecoveryRoot(c.session, tree.data), 1);
  assert.equal(c.session.recoveryRootCount, 1);
  assert.ok(encodeSession(c.session).includes("recoveryRootCount"));
});

// L3 (relay.ts:601): follow fallback never marks DONE on spent-elsewhere or when this session is still open.
test("L3: relayFollow chain fallback never returns done on spent-elsewhere or open session", async () => {
  const c = rig();
  c.session.relay = { jobId: "job", planDigest: planDigest(c.session) };
  const follow = () => relayFollow({
    config: { siteUrl: "/api/pool/relay/", relayer: new PublicKey(c.session.payer) },
    session: c.session,
    connection: c.connection,
    level: "low",
    transport: { submit: async () => { assert.fail("read only"); }, poll: async () => { throw new PoolError("RELAY_NO_JOB", "pruned"); } },
    save: () => {},
  });

  // spent-elsewhere with closed session must stay waiting/RECOVERY_REQUIRED (change was not created).
  c.paidElsewhere();
  const foreign = await follow();
  assert.equal(foreign.status, "waiting");
  assert.equal(foreign.code, "RECOVERY_REQUIRED");

  // paid by this session while the session account is STILL open must stay waiting/RECOVERY_REQUIRED.
  c.paidHere();
  c.overrides.set(c.sessionKey.toBase58(), c.acct(Buffer.alloc(16)));
  const openPaid = await follow();
  assert.equal(openPaid.status, "waiting");
  assert.equal(openPaid.code, "RECOVERY_REQUIRED");

  // Once the session is closed, paid by this session returns done.
  c.overrides.delete(c.sessionKey.toBase58());
  const closedPaid = await follow();
  assert.equal(closedPaid.status, "done");
});

// L3 (cli.ts:351): --history-file replay check is enforced on CLI/MCP withdraw.
test("L3: CLI/MCP withdraw --history-file refuses a history file that does not replay to --notetree-file", async () => {
  const c = rig();
  const publicBin = c.f.publicBin.slice(), setupInput = c.f.setupInput.slice();
  emptyRootLimbs().forEach((v, i) => {
    new DataView(publicBin.buffer).setBigUint64(i * 8, BigInt(v), true);
    new DataView(setupInput.buffer).setUint32(setupInput.length - 196 + i * 4, v, true);
  });
  const tree = NoteTree.fromLeaves([]).encodeAccount();
  // Tampered history claims a leaf that is not in the empty tree account.
  const badHistory = { v: 1, programId: PROGRAM.toBase58(), txs: [{ slot: 1, sig: "bad", tx: { meta: { err: null }, transaction: { message: { accountKeys: [], instructions: [] } } } }], leaves: ["aa".repeat(36)] };
  const files = new Map<string, Uint8Array>([
    ["pub", publicBin],
    ["setup", setupInput],
    ["tree", tree],
    ["bad-history", new TextEncoder().encode(JSON.stringify(badHistory))],
  ]);
  c.f.queries.forEach((q, i) => files.set(i < 5 ? `q/cap/tree-${i}.bin` : `q/capped/query-${String(i - 5).padStart(2, "0")}.bin`, q));
  let output = "";
  const rc = await runCli(argvOf("withdraw", {
    program: PROGRAM.toBase58(),
    recipient: c.session.recipient,
    relayer: c.session.payer,
    level: "medium",
    cluster: "localnet",
    "public-bin": "pub",
    "setup-input": "setup",
    "queries-dir": "q",
    "history-file": "bad-history",
    "notetree-file": "tree",
    "session-out": "session",
    "upload-out": "upload",
  }), {
    stdout: (s) => { output = s; },
    stderr: () => {},
    env: {},
    readFile: (p) => files.get(p)!,
    writeFile: (p, b) => { files.set(p, b); },
    randomBytes: (n) => new Uint8Array(n),
  });
  assert.equal(rc, 1, "unverified history must be refused");
  assert.equal(files.has("upload"), false);
  assert.ok(JSON.parse(output).error.code !== "NEED_ROOT_ANCHOR", "must fail history verification, not anchor check");
});

// L5: CLI and MCP help plainly document Medium+ unreachable relay behavior (no direct fallback).
test("L5: CLI and MCP help document Medium+ unreachable relay recovery (no direct fallback)", () => {
  assert.match(HELP["spend-status"]!, /no direct fallback/i);
  assert.match(HELP["spend-status"]!, /--level low/);
  assert.match(HELP["spend-recover"]!, /no direct fallback/i);
  const mcpStatus = tools().find((t) => t.name === "pool_spend_status")!.description;
  assert.match(mcpStatus, /no direct fallback/i);
  assert.match(mcpStatus, /reveals IP/i);
});
