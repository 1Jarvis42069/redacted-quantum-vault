// Round 9 reviewer fixes: reviewer L3 (CLI/MCP anon-exit --record-out -> anon-abandon --record-file) and reviewer L4 (plain CLI/MCP docs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey } from "@solana/web3.js";
import { HELP, runCli, type CliDeps } from "../src/cli.ts";
import { argvOf, tools } from "../src/mcp.ts";
import { decryptStore } from "../src/store.ts";

const programId = new PublicKey(new Uint8Array(32).fill(0x9e));
const PASS = "r9-reviewer-passphrase";
const ARGON = { "argon-m": 32, "argon-t": 1, "argon-p": 1 };

function makeDeps(files: Map<string, Uint8Array>, surface?: "cli" | "mcp") {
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
  const run = async (cmd: string, args: Record<string, string | number | boolean>) => {
    const argv = surface === "mcp"
      ? argvOf(cmd, args)
      : [cmd, ...Object.entries(args).flatMap(([key, v]) => (v === true ? [`--${key}`] : [`--${key}`, String(v)]))];
    const code = await runCli(argv, deps);
    return { code, body: JSON.parse(out.at(-1)!) };
  };
  return { deps, run, out };
}

test("reviewer L3: CLI and MCP anon-exit --record-out writes a PLANNED record that anon-abandon --record-file unlocks without hand-written JSON", async () => {
  // G10-L3: every surface x level; the written record's route is direct for Low, relay for Medium+.
  for (const [surface, level] of (["cli", "mcp"] as const).flatMap((sf) => (["low", "medium", "high", "ultra"] as const).map((lv) => [sf, lv] as const))) {
    const files = new Map<string, Uint8Array>([["/acct.json", new TextEncoder().encode("null")]]);
    const { run } = makeDeps(files, surface);
    const payer = Keypair.generate().publicKey.toBase58();
    const relayer = Keypair.generate().publicKey.toBase58();
    const recipient = Keypair.generate().publicKey.toBase58();

    const dep = await run("anon-deposit", {
      init: true, store: "/s", "words-out": "/w", program: programId.toBase58(),
      payer, lamports: "1000000000", "session-out": "/dep", ...ARGON,
    });
    assert.equal(dep.code, 0, JSON.stringify(dep.body));
    const noteId = dep.body.note as string;

    const conf = await run("anon-confirm", { store: "/s", note: noteId, "next-index": "1", ...ARGON });
    assert.equal(conf.code, 0, JSON.stringify(conf.body));

    const ex = await run("anon-exit", {
      store: "/s", note: noteId, recipient, "recipient-account-file": "/acct.json",
      relayer, lamports: "100000000", program: programId.toBase58(),
      "intent-out": "/intent.json", "record-out": "/record.json", cluster: "localnet", level, "record-rent": "414575", "empty-rent": "329600", ...ARGON,
    });
    assert.equal(ex.code, 0, JSON.stringify(ex.body));
    assert.equal(ex.body.recordOut, "/record.json");
    assert.ok(files.has("/record.json"), "anon-exit must write --record-out");
    const writtenRec = JSON.parse(new TextDecoder().decode(files.get("/record.json")!));
    assert.equal(writtenRec.v, 1);
    assert.equal(writtenRec.state, "PLANNED");
    assert.equal(writtenRec.route, level === "low" ? "direct" : "relay", `${surface}/${level}: record route`);
    assert.equal(writtenRec.noteId, noteId);
    assert.equal(writtenRec.changeId, ex.body.change);

    const ab = await run("anon-abandon", {
      store: "/s", note: noteId, change: ex.body.change,
      "record-file": "/record.json", "record-out": "/record-abandoned.json",
      cluster: "localnet", ...ARGON,
    });
    assert.equal(ab.code, 0, JSON.stringify(ab.body));
    assert.equal(ab.body.state, "unspent");
    const abRec = JSON.parse(new TextDecoder().decode(files.get("/record-abandoned.json")!));
    assert.equal(abRec.state, "ABANDONED");

    const reopened = await decryptStore(files.get("/s")!, PASS);
    assert.equal((reopened.notes.find((n) => n.id === noteId) as { state?: string }).state, "unspent");
    assert.ok(reopened.notes.find((n) => n.id === ex.body.change), "change seed retained");

    // Re-planning an exit on the unlocked note now succeeds.
    const ex2 = await run("anon-exit", {
      store: "/s", note: noteId, recipient: Keypair.generate().publicKey.toBase58(), "recipient-account-file": "/acct.json",
      relayer, lamports: "100000000", program: programId.toBase58(),
      "intent-out": "/intent2.json", "record-out": "/record2.json", cluster: "localnet", level, "record-rent": "414575", "empty-rent": "329600", ...ARGON,
    });
    assert.equal(ex2.code, 0, JSON.stringify(ex2.body));
  }
});

test("reviewer L4: CLI HELP and MCP descriptions state plainly that a first-POST upload refusal waits for retry or 256 newer deposits", () => {
  assert.match(HELP["spend-recover"]!, /very first upload POST.*256 newer deposits/i);
  const mcpRecover = tools().find((t) => t.name === "pool_spend_recover")!;
  assert.match(mcpRecover.description, /first upload POST.*256 newer deposits/i);
  const mcpExit = tools().find((t) => t.name === "pool_anon_exit")!;
  assert.ok("record-out" in (mcpExit.inputSchema.properties as Record<string, unknown>));
});
