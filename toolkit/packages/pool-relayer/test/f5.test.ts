// reviewer r29 relayer F5: resume checks, the rent/hot key split, report signatures checked by the client, the
// localnet secret parse, and the pool commit read from the pin.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair, PublicKey } from "@solana/web3.js";
import { PoolError, checkRelayReport, httpTransport, planDigest, type SessionFile } from "@redacted-usd/pool-sdk";
import { createRelayer } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { reportKey, signStatus } from "../src/report.ts";
import { loadConfig } from "../src/config.ts";
import { PROGRAM } from "./fixtures.ts";
import { mockChain, publicOf, upload } from "./chain-mock.ts";

const temp = () => mkdtempSync(join(tmpdir(), "f5-"));
const is = (code: string) => (e: unknown) => e instanceof PoolError && e.code === code;
const verify = async () => ({ public: publicOf() });

test("F5: a journal job for another program, a key this relayer lacks, another plan or another reclaim stops the start", async () => {
  const kp = Keypair.generate();
  const cases: [string, (s: SessionFile) => SessionFile, (m: Record<string, unknown>) => Record<string, unknown>][] = [
    ["program", (s) => ({ ...s, programId: Keypair.generate().publicKey.toBase58() }), (m) => m],
    ["payer", (s) => ({ ...s, payer: Keypair.generate().publicKey.toBase58() }), (m) => m],
    ["digest", (s) => s, (m) => ({ ...m, digest: "00".repeat(32) })],
    ["reclaim", (s) => s, (m) => ({ ...m, state: "waiting", cleanup: { code: "X", message: "x", quiet: false, reclaim: { wave: 0, lane: 0, ixs: [], signature: null, cuLimit: 1, heapBytes: null, txVersion: "v1", sent: null } } })],
  ];
  for (const [name, s2, m2] of cases) {
    const c = mockChain(kp, () => "ok"), journal = new Journal(temp());
    const session = s2(upload(kp).session);
    const meta = m2({ v: 1, id: "34".repeat(16), digest: planDigest(session), nullifierHash: session.nullifierHashHex, state: "queued", outlay: "100", attempts: 0, createdMs: Date.now(), endedMs: null });
    journal.create(meta as never, session);
    await assert.rejects(createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal, verify, treeOpenerMs: 0 }), is("RELAY_JOURNAL"), name);
    assert.equal(c.sends.length, 0, name);
  }
  // The same job, untouched, resumes.
  const c = mockChain(kp, () => "ok"), journal = new Journal(temp()), { session } = upload(kp);
  journal.create({ v: 1, id: "34".repeat(16), digest: planDigest(session), nullifierHash: session.nullifierHashHex, state: "queued", outlay: "100", attempts: 0, createdMs: Date.now(), endedMs: null }, session);
  (await createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal, verify, treeOpenerMs: 0 })).close();
});

test("F5: createRelayer refuses a rent wallet that is one of its hot keys", async () => {
  const kp = Keypair.generate(), c = mockChain(kp, () => "ok");
  await assert.rejects(createRelayer({ connection: c.connection, keypair: kp, rentKeypair: kp, programId: PROGRAM, journal: new Journal(temp()), verify, treeOpenerMs: 0 }), is("RELAY_CONFIG"));
});

test("F5: the client uses a status only if this job's relayer key signed it (onion and site door alike)", async () => {
  const kp = Keypair.generate(), id = "ab".repeat(16);
  const signed = signStatus(reportKey(kp), kp.publicKey, id, { state: "failed", steps: [null, { rawB64: "AAAA", landed: false }], code: "RELAY_FAILED", message: "x" });
  const wire = JSON.parse(JSON.stringify(signed)); // as it comes over HTTP
  assert.equal((await checkRelayReport(wire, id, kp.publicKey)).state, "failed");
  for (const [name, s, who, job] of [
    ["unsigned", { state: "failed", steps: [null, null] }, kp.publicKey, id],
    ["state changed", { ...wire, state: "done" }, kp.publicKey, id],
    ["other job", wire, kp.publicKey, "cd".repeat(16)],
    ["other key", wire, Keypair.generate().publicKey, id],
    ["bad sig", { ...wire, reportSig: "AAAA" }, kp.publicKey, id],
  ] as [string, unknown, PublicKey, string][]) await assert.rejects(checkRelayReport(s, job, who), is("RELAY_BAD_REPORT"), name);
  const t = httpTransport((async () => new Response(JSON.stringify({ ...wire, state: "done" }), { status: 200 })) as typeof fetch);
  await assert.rejects(t.poll("http://x.onion/", id, kp.publicKey), is("RELAY_BAD_REPORT"));
  const ok = httpTransport((async () => new Response(JSON.stringify(wire), { status: 200 })) as typeof fetch);
  assert.equal((await ok.poll("http://x.onion/", id, kp.publicKey)).code, "RELAY_FAILED");
});

test("F5: a bad RELAYER_LOCALNET_SECRET is the fixed RELAY_CONFIG message, never its text", async () => {
  const { createServer } = await import("node:http");
  const srv = createServer((req, res) => { let b = ""; req.on("data", (d) => (b += d)); req.on("end", () => { const id = JSON.parse(b).id; res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ jsonrpc: "2.0", id, result: "11111111111111111111111111111111" })); }); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  try {
    const port = (srv.address() as { port: number }).port;
    for (const secret of ["[1,2,SECRET123", "{}", "[]"]) {
      await assert.rejects(loadConfig({ RELAYER_RPC_URL: `http://127.0.0.1:${port}`, RELAYER_PROGRAM_ID: PROGRAM.toBase58(), RELAYER_PORT: "8899", RELAYER_JOURNAL_DIR: temp(), RELAYER_VERIFY_BIN: "/nonexistent", RELAYER_VERIFY_SHA256: "00", RELAYER_LOCALNET_SECRET: secret } as never),
        (e: unknown) => is("RELAY_CONFIG")(e) && !(e as Error).message.includes("SECRET123") && !(e as Error).message.includes(secret.slice(0, 5)) , secret);
    }
  } finally { srv.close(); }
});

test("F5: info().poolCommit is the pin's poolCommit", async () => {
  const kp = Keypair.generate(), c = mockChain(kp, () => "ok");
  const r = await createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal: new Journal(temp()), verify, treeOpenerMs: 0 });
  try {
    const pin = JSON.parse(readFileSync(new URL("../native/PIN.json", import.meta.url), "utf8")) as { poolCommit: string };
    assert.equal((await r.info()).poolCommit, pin.poolCommit);
  } finally { r.close(); }
});

test("F5: relayFollow over the HTTP transport refuses an unsigned status and follows a signed one", async () => {
  const { relayFollow } = await import("@redacted-usd/pool-sdk");
  const kp = Keypair.generate(), { session: s0 } = upload(kp), id = "ef".repeat(16);
  const session = { ...s0, relay: { jobId: id, planDigest: planDigest(s0) } };
  const status = { state: "streaming" as const, steps: session.txs.map(() => null) };
  const follow = (body: unknown) => relayFollow({
    config: { siteUrl: "https://site.test/api/pool/relay/", relayer: kp.publicKey },
    transport: httpTransport((async () => new Response(JSON.stringify(body), { status: 200 })) as typeof fetch),
    session, save: () => undefined, pollMs: 1, maxPolls: 1,
  });
  await assert.rejects(follow(status), is("RELAY_BAD_REPORT"));
  assert.equal((await follow(JSON.parse(JSON.stringify(signStatus(reportKey(kp), kp.publicKey, id, status))))).status, "paused");
});
