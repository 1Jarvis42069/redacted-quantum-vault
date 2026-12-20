// Coordinator 12-11: CLI and MCP spend-status / spend-recover wait through the relayer's privacy start delay by
// default (one line per wait, polling at the relayer's hint); --no-wait / wait:false return at once.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import { RELAY_START_DELAY_CODE, encodeSession, newSpendRecord, planDigest, runCli } from "../src/index.ts";
import { startDelayLine } from "../src/cli.ts";
import { argvOf, tools } from "../src/mcp.ts";
import { rig } from "./r1-chain.ts";
import { signedStatus } from "./signed-report.ts";

function harness(delayedPolls: number) {
  const c = rig();
  c.session.relay = { jobId: "job", planDigest: planDigest(c.session) };
  const record = { ...newSpendRecord({ id: "r29", route: "relay", noteId: "input", changeId: "change", recipient: c.session.recipient!, pubAmount: "1", now: 1 }), state: "JOB" as const, jobId: "job", planDigest: planDigest(c.session) };
  const files = new Map<string, Uint8Array>([["record", new TextEncoder().encode(JSON.stringify(record))], ["session", new TextEncoder().encode(encodeSession(c.session))]]);
  let polls = 0;
  const err: string[] = [], slept: number[] = [];
  let output = "";
  const deps = {
    surface: "cli" as const, stdout: (s: string) => { output = s; }, stderr: (s: string) => { err.push(s); }, env: {},
    readFile: (p: string) => files.get(p)!, writeFile: (p: string, b: Uint8Array) => { files.set(p, b); }, randomBytes: (n: number) => new Uint8Array(n),
    sleep: async (ms: number) => { slept.push(ms); },
    spendEnv: {
      onionUrl: `http://${"a".repeat(56)}.onion/`,
      fetchImpl: (async (url: string, init?: RequestInit) => {
        if (String(url).endsWith("/v1/rpc")) {
          const req = JSON.parse(String(init?.body));
          const got = await c.connection.getMultipleAccountsInfoAndContext(req.params[0].map((s: string) => new PublicKey(s)), "finalized");
          return Response.json({ jsonrpc: "2.0", id: req.id, result: { context: got.context, value: got.value.map((a) => a && ({ ...a, owner: a.owner.toBase58(), data: [a.data.toString("base64"), "base64"] })) } });
        }
        polls++;
        const steps = c.session.txs.map(() => null);
        return Response.json(signedStatus(c.kp, "job", polls <= delayedPolls
          ? { state: "waiting", steps, code: RELAY_START_DELAY_CODE, message: "waiting", retryAfterMs: polls === 1 ? 30_000 : 4_200 }
          : { state: "streaming", steps }));
      }) as typeof fetch,
    },
  };
  return { deps, err, slept, polls: () => polls, out: () => JSON.parse(output) };
}
const args = { "record-file": "record", "session-file": "session", rpc: "http://127.0.0.1:1", level: "medium" };

test("spend-status waits through the start delay at the relayer's hint, one line per wait", async () => {
  const h = harness(2);
  const rc = await runCli(argvOf("spend-status", args), h.deps); assert.equal(rc, 0, JSON.stringify(h.out()));
  assert.deepEqual(h.slept, [30_000, 4_200]);
  assert.deepEqual(h.err, [startDelayLine(30_000), startDelayLine(4_200)]);
  assert.equal(h.err[1], "waiting 5 s before the first step (privacy delay)");
  assert.equal(h.polls(), 3);
  assert.equal(h.out().ok, true);
});

test("--no-wait (MCP wait:false) returns at once during the start delay", async () => {
  const h = harness(5);
  assert.deepEqual(argvOf("spend-status", { ...args, wait: false }).slice(-1), ["--no-wait"]);
  assert.equal(argvOf("spend-status", { ...args, wait: true }).includes("--no-wait"), false);
  assert.throws(() => argvOf("spend-status", { ...args, wait: "no" }), /wait must be a boolean/);
  const rc = await runCli(argvOf("spend-status", { ...args, wait: false }), h.deps); assert.equal(rc, 0, JSON.stringify(h.out()));
  assert.deepEqual(h.slept, []);
  assert.equal(h.polls(), 1);
  const tool = tools().find((t) => t.name === "pool_spend_status")!;
  assert.equal((tool.inputSchema as { properties: Record<string, { type: string }> }).properties.wait!.type, "boolean");
  assert.match(tool.description, /privacy delay/);
  assert.match(tools().find((t) => t.name === "pool_spend_recover")!.description, /--no-wait returns at once/);
});
