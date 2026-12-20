// r29 reviewer privacy review fixes on the relayer side: P-4 (alerts), P-5 (tombstones), improvement 2 (start delay and
// step jitter by level).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair } from "@solana/web3.js";
import { ALERT_LINE, alertLine, redact } from "../src/alert.ts";
import { createRelayer, type RelayerOptions } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { PROGRAM } from "./fixtures.ts";
import { mockChain, publicOf, upload, type Outcome } from "./chain-mock.ts";

const temp = () => mkdtempSync(join(tmpdir(), "r29-privacy-"));
const verify = async () => ({ public: publicOf() });
const relayer = (kp: Keypair, c: ReturnType<typeof mockChain>, journal: Journal, extra: Partial<RelayerOptions> = {}) =>
  createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal, verify, pollMs: 1, retryMs: 5, ...extra });

const SIG = "5".repeat(87), KEY = Keypair.generate().publicKey.toBase58(), JOB = "0123456789abcdef0123456789abcdef";
const NASTY = `RPC https://mainnet.helius-rpc.com/?api-key=SECRET123 refused ${SIG} for ${KEY} at /v1/rpc?x=1`;

/** Every code-shaped string (UPPER_SNAKE) in the relayer and SDK sources: a superset of the codes a job can end with. */
function everyCode(): string[] {
  const codes = new Set<string>();
  for (const dir of [new URL("../src/", import.meta.url), new URL("../../pool-sdk/src/", import.meta.url)]) {
    for (const f of readdirSync(dir)) {
      if (!f.endsWith(".ts")) continue;
      const src = readFileSync(new URL(f, dir), "utf8");
      for (const m of src.matchAll(/"([A-Z][A-Z0-9]*_[A-Z0-9_]+)"/g)) codes.add(m[1]!);
    }
  }
  return [...codes];
}

test("P-4: an alert line is the code and the job id only, for every code the relayer or the SDK can raise", () => {
  const codes = everyCode();
  assert.ok(codes.length > 50, `found ${codes.length} codes`);
  for (const c of ["RELAY_FAILED", "DEADLINE_THIN", "RENT_WALLET_LOW", "TREE_OPEN_FAILED", "RECLAIM_FAILED"]) assert.ok(codes.includes(c), c);
  for (const code of codes) {
    assert.equal(alertLine({ code, jobId: JOB }), `❌ pool-relayer ${code} job=${JOB.slice(0, 8)}`, code); // relayer2 I1
    assert.equal(alertLine({ code }), `❌ pool-relayer ${code}`, code);
    const out = `${alertLine({ code, jobId: JOB })} ${redact(`${code}: ${NASTY}`)}`;
    assert.doesNotMatch(out, /https?:|helius|api-key|SECRET123|\?/, code);
    assert.ok(!out.includes(SIG) && !out.includes(KEY), code);
  }
  for (const code of codes) for (const line of [alertLine({ code, jobId: JOB }), alertLine({ code })]) assert.match(line, ALERT_LINE, code);
  // Anything that is not a plain code or a job id is not printed.
  assert.equal(alertLine({ code: `X ${KEY}`, jobId: KEY }), "❌ pool-relayer RELAY_ALERT");
});

test("P-4: redact replaces URLs, query strings and base58 runs of 32+ characters, and keeps the rest", () => {
  assert.equal(redact(NASTY), "RPC [url] refused [key] for [key] at /v1/rpc[query]");
  assert.equal(redact("Opening the next note tree (op 65) failed 3 times in a row"), "Opening the next note tree (op 65) failed 3 times in a row");
  assert.equal(redact(`wallet ${KEY.slice(0, 31)}`), `wallet ${KEY.slice(0, 31)}`, "shorter runs (counts, ids) stay");
  assert.equal(redact(`ws://127.0.0.1:8900 and tcp://x`), "[url] and [url]");
});

test("P-4: a failed job's onAlert carries its code and job id; the message it gets is redacted", async () => {
  const kp = Keypair.generate(), journal = new Journal(temp());
  const c = mockChain(kp, (op): Outcome => (op === 39 ? { err: { InstructionError: [0, { Custom: 120 }] } } : "ok"));
  const alerts: { code: string; jobId?: string; message: string }[] = [];
  const r = await relayer(kp, c, journal, { onAlert: (a) => alerts.push(a) });
  try {
    const { jobId } = await r.submit(upload(kp).body);
    await r.idle(jobId);
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0]!.jobId, jobId);
    assert.equal(alerts[0]!.message, redact(alerts[0]!.message));
    assert.ok(!alerts[0]!.message.includes(kp.publicKey.toBase58()));
  } finally { r.close(); }
  // An alert whose text names a key (the rent wallet) reaches onAlert redacted.
  const rent = Keypair.generate(), seen: { code: string; message: string }[] = [];
  const c2 = mockChain(kp, (): Outcome => "ok");
  const r2 = await relayer(kp, { ...c2, connection: { ...c2.connection, getBalance: async () => 0 } as never }, new Journal(temp()), { rentKeypair: rent, treeOpenerMs: 5, onAlert: (a) => seen.push(a) });
  try {
    for (let i = 0; i < 200 && !seen.length; i++) await new Promise((res) => setTimeout(res, 5));
    assert.equal(seen[0]?.code, "RENT_WALLET_LOW");
    assert.ok(!seen[0]!.message.includes(rent.publicKey.toBase58()) && seen[0]!.message.includes("[key]"), seen[0]!.message);
  } finally { r2.close(); }
  // main.ts prints alertLine only.
  const main = readFileSync(new URL("../src/main.ts", import.meta.url), "utf8");
  assert.match(main, /onAlert: \(a\) => redx\(a\.code, a\.jobId\)/);
});

test("P-5: past retention a tombstone keeps only id, digest, nullifier hash, state, readmit and end code; de-duplication still holds", async () => {
  const { tombstoneOf } = await import("../src/journal.ts");
  const kp = Keypair.generate(), dir = temp(), journal = new Journal(dir);
  const c = mockChain(kp, (): Outcome => "ok");
  const { body } = upload(kp);
  const r = await relayer(kp, c, journal);
  let jobId: string;
  try { ({ jobId } = await r.submit(body)); await r.idle(jobId); assert.equal(r.status(jobId).state, "done"); } finally { r.close(); }
  const full = JSON.parse(readFileSync(join(dir, "jobs", jobId!, "meta.json"), "utf8"));
  assert.ok(Number(full.outlay) > 0 && full.createdMs > 0, "within retention the full meta is kept");
  const later = await relayer(kp, c, journal, { now: () => Date.now() + 2 * 60 * 60 * 1000 });
  try {
    const t = JSON.parse(readFileSync(join(dir, "jobs", jobId!, "meta.json"), "utf8"));
    assert.deepEqual(Object.keys(t).sort(), ["attempts", "createdMs", "digest", "endedMs", "id", "nullifierHash", "outlay", "readmit", "state", "v"]);
    assert.deepEqual([t.outlay, t.attempts, t.createdMs, t.endedMs, t.readmit], ["0", 0, 0, 0, false]);
    assert.deepEqual([t.id, t.digest, t.nullifierHash, t.state], [full.id, full.digest, full.nullifierHash, "done"]);
    assert.deepEqual(readdirSync(join(dir, "jobs", jobId!)), ["meta.json"]);
    await assert.rejects(later.submit(body), (e: unknown) => (e as { code?: string }).code === "RELAY_DUPLICATE", "still refused as a duplicate");
  } finally { later.close(); }
  // The cleanup's relayer-caused rule is folded into readmit.
  const base = { v: 1 as const, id: "a".repeat(32), digest: "d", nullifierHash: "n", outlay: "5", attempts: 1, createdMs: 9, endedMs: 10 };
  const reclaim = { ixs: [], signature: null, sent: null } as never;
  assert.equal(tombstoneOf({ ...base, state: "failed", readmit: true }).readmit, true);
  assert.equal(tombstoneOf({ ...base, state: "failed", readmit: true, cleanup: { code: "X_Y", message: "m", quiet: false, reclaim, relayerCaused: false } }).readmit, false);
  assert.equal(tombstoneOf({ ...base, state: "failed", readmit: true, cleanup: { code: "X_Y", message: "m", quiet: false, reclaim, relayerCaused: true } }).readmit, true);
  assert.equal(tombstoneOf({ ...base, state: "done", readmit: true }).readmit, false);
});
