import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import { decodeSession, encodeSession, newSpendRecord, planDigest, runCli } from "../src/index.ts";
import { argvOf } from "../src/mcp.ts";
import { rig } from "./r1-chain.ts";

test("R13-CT-L2 / PROBE2_CLI_CONCURRENT: CLI/MCP preserve concurrent signatures, monotonic anchors and replacement plans", async () => {
  for (const surface of ["cli", "mcp"] as const) for (const scenario of ["merge", "higher", "equal", "replacement"] as const) {
    const c = rig();
    c.session.recoveryRootCount = 1;
    const digest = planDigest(c.session);
    const record = { ...newSpendRecord({ id: "r13", route: "relay", noteId: "input", changeId: "change", recipient: c.session.recipient!, pubAmount: "1", now: 1 }),
      state: "JOB", jobId: "job", planDigest: digest };
    c.tree.writeUInt32LE(2, 12);
    const latest = decodeSession(encodeSession(c.session));
    latest.txs[0]!.signature = "concurrent-confirmed-signature";
    latest.recoveryRootCount = scenario === "higher" ? 5 : scenario === "equal" ? 2 : 1;
    if (scenario === "replacement") latest.txs[0]!.cuLimit = (latest.txs[0]!.cuLimit ?? 0) + 1;
    const concurrentBytes = new TextEncoder().encode(encodeSession(latest));
    const files = new Map<string, Uint8Array>([["record", new TextEncoder().encode(JSON.stringify(record))], ["session", new TextEncoder().encode(encodeSession(c.session))]]);
    let writes = 0, output = "", replaced = false;
    const rc = await runCli([...argvOf("spend-status", { "record-file": "record", "session-file": "session", rpc: "http://127.0.0.1:1", level: "medium" }), ...(surface === "cli" ? ["--session-out", "copy"] : [])], {
      surface, stdout: s => { output = s; }, stderr: () => {}, env: {}, randomBytes: n => new Uint8Array(n),
      readFile: p => files.get(p)!, writeFile: (p, bytes) => { writes++; files.set(p, bytes); },
      spendEnv: { onionUrl: `http://${"a".repeat(56)}.onion/`, fetchImpl: (async (url, init) => {
        // A second process saves while the first awaits network reads.
        if (!replaced) { files.set("session", concurrentBytes); replaced = true; }
        if (!String(url).endsWith("/v1/rpc")) return Response.json({ code: "RELAY_NO_JOB" }, { status: 404 });
        const req = JSON.parse(String(init?.body));
        const got = await c.connection.getMultipleAccountsInfoAndContext(req.params[0].map((s: string) => new PublicKey(s)), "finalized");
        return Response.json({ jsonrpc: "2.0", id: req.id, result: { context: got.context, value: got.value.map(a => a && ({ ...a, owner: a.owner.toBase58(), data: [a.data.toString("base64"), "base64"] })) } });
      }) as typeof fetch },
    });
    assert.equal(rc, 0, output);
    assert.equal(JSON.parse(output).observedRootCount, 2);
    const saved = decodeSession(new TextDecoder().decode(files.get("session")!));
    assert.equal(saved.txs[0]!.signature, latest.txs[0]!.signature, `${surface}/${scenario}: concurrent signature survives`);
    assert.equal(saved.recoveryRootCount, scenario === "merge" ? 2 : latest.recoveryRootCount);
    assert.equal(planDigest(saved), planDigest(latest));
    assert.equal(writes, scenario === "merge" ? (surface === "cli" ? 2 : 1) : 0, `${surface}/${scenario}: skip writes unless same plan and increasing anchor`);
    if (scenario === "merge" && surface === "cli") assert.deepEqual(files.get("copy"), files.get("session"));
    if (scenario !== "merge") assert.deepEqual(files.get("session"), concurrentBytes);
  }
});
