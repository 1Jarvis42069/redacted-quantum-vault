// Round 10 reviewer fixes (SDK side): R10-F2-L2 (a held read bucket ends in RELAY_STALLED, not an endless follow) and
// R10-F2-L4 (anon-exit with no --level and a note without a level falls back to DEFAULT_LEVEL = low, on CLI and MCP).
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey } from "@solana/web3.js";
import { runCli, type CliDeps } from "../src/cli.ts";
import { argvOf } from "../src/mcp.ts";
import { decryptStore, encryptStore } from "../src/store.ts";
import { relayFollow } from "../src/relay.ts";
import { planDigest } from "../src/review.ts";
import { PoolError } from "../src/errors.ts";
import { rig } from "./r1-chain.ts";

const programId = new PublicKey(new Uint8Array(32).fill(0x9e));
const PASS = "r10-reviewer-passphrase";
const ARGON = { "argon-m": 32, "argon-t": 1, "argon-p": 1 };

test("R10-F2-L2: relayFollow on a bucket that stays held (RELAY_SLOW_DOWN every poll) returns RELAY_STALLED at the stall bound", async () => {
  const c = rig();
  const session = { ...c.session, relay: { jobId: "job", planDigest: planDigest(c.session) } };
  let polls = 0;
  const r = await relayFollow({
    config: { siteUrl: "https://site.test/api/pool/relay/", relayer: c.kp.publicKey },
    transport: {
      submit: async () => ({ jobId: "job" }),
      poll: async () => {
        polls++;
        // Guard so a regression ends the test instead of spinning: a held bucket must stop well before this.
        if (polls > 50) throw new Error("SPUN: follow kept polling a held bucket past the stall bound");
        throw new PoolError("RELAY_SLOW_DOWN", "Too many relay status reads.", null, { httpStatus: 429, retryAfterMs: 1 });
      },
    },
    session, save: () => {}, pollMs: 1, stallPolls: 5,
  });
  assert.equal(r.status, "waiting");
  assert.equal((r as { code?: string }).code, "RELAY_STALLED");
  assert.equal(polls, 5);
});

test("R11-L4: relayFollow hitting repeated 429 (e.g. unknown-id bucket on a pruned job) with a connection reaches the chain fallback, not RELAY_STALLED", async () => {
  // 1. Unpaid / in-flight on chain: reaches RECOVERY_REQUIRED and saves any observed root anchor.
  {
    const c = rig();
    c.tree.writeUInt32LE(5, 12);
    const session = { ...c.session, relay: { jobId: "job", planDigest: planDigest(c.session) } };
    const saved: Parameters<typeof relayFollow>[0]["session"][] = [];
    let polls = 0;
    const r = await relayFollow({
      config: { siteUrl: "https://site.test/api/pool/relay/", relayer: c.kp.publicKey },
      connection: c.connection,
      spendEnv: c.spendEnv,
      transport: {
        submit: async () => ({ jobId: "job" }),
        poll: async () => {
          polls++;
          throw new PoolError("RELAY_SLOW_DOWN", "Too many status reads for unknown jobs.", null, { httpStatus: 429, retryAfterMs: 1 });
        },
      },
      session, save: (s) => { saved.push(s); }, pollMs: 1, stallPolls: 3,
    });
    assert.equal(polls, 3);
    assert.equal(r.status, "waiting");
    assert.equal((r as { code?: string }).code, "RECOVERY_REQUIRED", "429 stall with connection must surface RECOVERY_REQUIRED, not RELAY_STALLED");
    assert.equal(saved.at(-1)?.recoveryRootCount, 5, "chain fallback saves observed root anchor");
  }
  // 2. Paid on chain: chain fallback completes with status done instead of stalling.
  {
    const c = rig();
    c.paidHere();
    const session = { ...c.session, relay: { jobId: "job", planDigest: planDigest(c.session) } };
    const r = await relayFollow({
      config: { siteUrl: "https://site.test/api/pool/relay/", relayer: c.kp.publicKey },
      connection: c.connection,
      spendEnv: c.spendEnv,
      transport: {
        submit: async () => ({ jobId: "job" }),
        poll: async () => {
          throw new PoolError("RELAY_SLOW_DOWN", "Too many status reads for unknown jobs.", null, { httpStatus: 429, retryAfterMs: 1 });
        },
      },
      session, save: () => {}, pollMs: 1, stallPolls: 3,
    });
    assert.equal(r.status, "done", "paid job behind unknown-id 429 must complete via chain fallback");
  }
});

test("R11-F2-L2: relayFollow with stallPolls omitted enforces the default 30 on both the 429 path and the idle-poll path", async () => {
  // 1. 429 path (relay.ts:610) with stallPolls omitted.
  {
    const c = rig();
    const session = { ...c.session, relay: { jobId: "job", planDigest: planDigest(c.session) } };
    let polls = 0;
    const r = await relayFollow({
      config: { siteUrl: "https://site.test/api/pool/relay/", relayer: c.kp.publicKey },
      transport: {
        submit: async () => ({ jobId: "job" }),
        poll: async () => {
          polls++;
          if (polls > 50) throw new Error("SPUN: default 429 stall bound exceeded 50");
          throw new PoolError("RELAY_SLOW_DOWN", "Too many relay status reads.", null, { httpStatus: 429, retryAfterMs: 1 });
        },
      },
      session, save: () => {}, pollMs: 1,
    });
    assert.equal(r.status, "waiting");
    assert.equal((r as { code?: string }).code, "RELAY_STALLED");
    assert.equal(polls, 30, "default 429 stall bound must be 30");
  }
  // 2. Idle-poll path (relay.ts:647) with stallPolls omitted.
  {
    const c = rig();
    const session = { ...c.session, relay: { jobId: "job", planDigest: planDigest(c.session) } };
    let polls = 0;
    const r = await relayFollow({
      config: { siteUrl: "https://site.test/api/pool/relay/", relayer: c.kp.publicKey },
      transport: {
        submit: async () => ({ jobId: "job" }),
        poll: async () => {
          polls++;
          if (polls > 50) throw new Error("SPUN: default idle stall bound exceeded 50");
          return { state: "streaming", steps: session.txs.map(() => null) };
        },
      },
      session, save: () => {}, pollMs: 1,
    });
    assert.equal(r.status, "waiting");
    assert.equal((r as { code?: string }).code, "RELAY_STALLED");
    assert.equal(polls, 30, "default idle stall bound must be 30");
  }
});

function cliHarness(files: Map<string, Uint8Array>, surface: "cli" | "mcp") {
  let k = 0;
  const out: string[] = [];
  const deps: CliDeps = {
    surface,
    stdout: (s) => { out.push(s); },
    stderr: () => {},
    env: { POOL_PASSPHRASE: PASS },
    readFile: (p) => { const f = files.get(p); if (!f) throw new Error(`missing ${p}`); return f; },
    writeFile: (p, d) => { files.set(p, d); },
    randomBytes: (n) => new Uint8Array(n).fill(++k),
  };
  return async (cmd: string, args: Record<string, string | number | boolean>) => {
    const argv = surface === "mcp"
      ? argvOf(cmd, args)
      : [cmd, ...Object.entries(args).flatMap(([key, v]) => (v === true ? [`--${key}`] : [`--${key}`, String(v)]))];
    const code = await runCli(argv, deps);
    return { code, body: JSON.parse(out.at(-1)!) };
  };
}

test("R10-F2-L4: anon-exit with no --level on a note without a level uses DEFAULT_LEVEL (low: direct record route), CLI and MCP", async () => {
  for (const surface of ["cli", "mcp"] as const) {
    const files = new Map<string, Uint8Array>([["/acct.json", new TextEncoder().encode("null")]]);
    const run = cliHarness(files, surface);
    const dep = await run("anon-deposit", {
      init: true, store: "/s", "words-out": "/w", program: programId.toBase58(),
      payer: Keypair.generate().publicKey.toBase58(), lamports: "1000000000", "session-out": "/dep", ...ARGON,
    });
    assert.equal(dep.code, 0, JSON.stringify(dep.body));
    const noteId = dep.body.note as string;
    assert.equal((await run("anon-confirm", { store: "/s", note: noteId, "next-index": "1", ...ARGON })).code, 0);
    // A note file written before notes carried a level.
    const plain = await decryptStore(files.get("/s")!, PASS);
    delete (plain.notes.find((n) => n.id === noteId) as { level?: unknown }).level;
    files.set("/s", await encryptStore(plain, PASS, { m: 32, t: 1, p: 1 }));
    const ex = await run("anon-exit", {
      store: "/s", note: noteId, recipient: Keypair.generate().publicKey.toBase58(), "recipient-account-file": "/acct.json",
      relayer: Keypair.generate().publicKey.toBase58(), lamports: "100000000", program: programId.toBase58(),
      "intent-out": "/intent.json", "record-out": "/record.json", cluster: "localnet", "record-rent": "414575", "empty-rent": "329600", ...ARGON,
    });
    assert.equal(ex.code, 0, JSON.stringify(ex.body));
    const rec = JSON.parse(new TextDecoder().decode(files.get("/record.json")!));
    assert.equal(rec.route, "direct", `${surface}: missing level must fall back to low (direct), never medium (relay)`);
  }
});
