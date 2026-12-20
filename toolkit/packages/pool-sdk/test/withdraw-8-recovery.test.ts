import { test } from "node:test";
import assert from "node:assert/strict";
import { Connection, Keypair, PublicKey } from "@solana/web3.js";
import { readSpendRecovery, recoverSpend, markReclaimed, canUndoSpend, type SpendRecord } from "../src/spend-progress.ts";
import { duplicateJobId, relayFollow, validateRelayRpcRequest } from "../src/relay.ts";
import { planDigest } from "../src/review.ts";
import { PoolError } from "../src/errors.ts";
import { rolePda, SESSION_BYTES, META_OFF, DEADLINE_TAIL_OFF } from "../src/layout.ts";
import { unhex } from "../src/bytes.ts";
import type { SessionFile } from "../src/session.ts";
import { tools, argvOf } from "../src/mcp.ts";
import { signedStatus } from "./signed-report.ts";

const PAYER = Keypair.generate();
export const session: SessionFile = {
  v: 1, kind: "withdraw", programId: Keypair.generate().publicKey.toBase58(), payer: PAYER.publicKey.toBase58(), recipient: Keypair.generate().publicKey.toBase58(),
  digestHex: "ab".repeat(32), nullifierHashHex: "cd".repeat(32), warnings: [], protocolFeeLamports: 0, denom: "SOL",
  txs: [{ wave: 0, lane: 0, ixs: [], signature: null, sent: null, cuLimit: null, heapBytes: null }],
};
const record: SpendRecord = { v: 1, id: "spend", state: "SENDING", route: "direct", noteId: "input", changeId: "change", recipient: session.recipient, pubAmount: "100", planDigest: planDigest(session), rev: 5, updatedAt: 1 };
const code = (s: string) => (e: unknown) => e instanceof PoolError && e.code === s;
const acct = (data: Buffer) => ({ owner: new PublicKey(session.programId), data, lamports: 1, executable: false, rentEpoch: 0 });
function options(n: ReturnType<typeof acct> | null = null, a: ReturnType<typeof acct> | null = null) {
  const connection = {
    getMultipleAccountsInfoAndContext: async (_keys: PublicKey[], commitment: string) => { assert.equal(commitment, "finalized"); return { context: { slot: 100 }, value: [n, a] }; },
    isBlockhashValid: async () => ({ value: false }),
    getBlockHeight: async () => 100,
  } as unknown as Connection;
  return { connection, session, record, level: "low" as const };
}

test("Undo requires chain absence, not a saved reclaim/recovery flag; failures stay locked", async () => {
  assert.throws(() => markReclaimed(record, 1), code("CHAIN_CHECK_REQUIRED"));
  assert.equal(canUndoSpend({ ...record, reclaimed: true, recovery: "unspent" }), false);
  const o = options();
  assert.equal((await recoverSpend(o, "undo", 2)).state, "ABANDONED");
  assert.equal((await recoverSpend(o, "reprove", 2)).state, "PLANNED");
  const exists = options(null, acct(Buffer.alloc(1)));
  await assert.rejects(recoverSpend(exists, "undo", 2), code("SPEND_IN_FLIGHT"));
  const broken = options();
  broken.connection.getMultipleAccountsInfoAndContext = async () => { throw new Error("offline"); };
  await assert.rejects(recoverSpend(broken, "undo", 2), /offline/);
});

test("foreign paid nullifier is spent elsewhere, never spendable, even after reclaim", async () => {
  const foreign = acct(Buffer.concat([Buffer.from([2]), Keypair.generate().publicKey.toBuffer()]));
  const o = options(foreign);
  assert.equal((await readSpendRecovery(o)).state, "spent-elsewhere");
  await assert.rejects(recoverSpend(o, "undo", 2), code("SPEND_IN_FLIGHT"));
  await assert.rejects(recoverSpend(o, "reprove", 2), code("SPEND_IN_FLIGHT"));
  const done = await recoverSpend(o, "spent-elsewhere", 2);
  assert.equal(done.state, "CONFIRMED"); assert.equal(done.recovery, "spent-elsewhere");
  await assert.rejects(recoverSpend(options(foreign, acct(Buffer.alloc(1))), "spent-elsewhere", 2), code("RECLAIM_FIRST"));
  const reserved = acct(Buffer.concat([Buffer.from([1]), Keypair.generate().publicKey.toBuffer()]));
  assert.equal((await readSpendRecovery(options(reserved))).state, "active");
});

test("own payout goes to file confirmation; expiry still requires reclaim", async () => {
  const sk = rolePda(new PublicKey(session.programId), new PublicKey(session.payer), unhex(session.digestHex), "session").key;
  assert.equal((await readSpendRecovery(options(acct(Buffer.concat([Buffer.from([2]), sk.toBuffer()]))))).state, "paid");
  const data = Buffer.alloc(SESSION_BYTES); data.writeBigUInt64LE(1n, META_OFF - 8); data.writeUInt16LE(10, DEADLINE_TAIL_OFF);
  const o = options(acct(Buffer.concat([Buffer.from([1]), sk.toBuffer()])), acct(data));
  assert.equal((await readSpendRecovery(o)).state, "expired");
  await assert.rejects(recoverSpend(o, "reprove", 2), code("SPEND_IN_FLIGHT"));
});

test("live signed bytes, live relay, and lost upload reply cannot authorize Undo", async () => {
  const o = options();
  o.session = { ...session, txs: session.txs.map(t => ({ ...t, sent: { blockhash: "1".repeat(32), rawB64: "", signature: "sig", lastValidBlockHeight: 2 } })) };
  o.connection.getBlockHeight = async () => 1;
  // sent/signature fields do not change the approved plan digest.
  assert.equal((await readSpendRecovery(o)).state, "unknown");
  const relay = { ...options(), record: { ...record, route: "relay" as const } };
  assert.equal((await readSpendRecovery(relay)).state, "unknown");
  assert.equal((await readSpendRecovery({ ...relay, refusedUpload: true })).state, "unknown");
  assert.equal((await readSpendRecovery({ ...relay, relayStatus: { state: "failed", steps: [null] } })).state, "unknown");
  assert.equal((await readSpendRecovery({ ...relay, relayStatus: { state: "waiting", code: "FLOAT_SHORT", steps: [null] } })).state, "unknown");
  assert.equal((await readSpendRecovery({ ...relay, record: { ...relay.record, jobId: "job" }, relayStatus: { state: "failed", steps: [null] } })).state, "unspent");
});

test("Medium recovery makes no direct RPC request, uses finalized relay read; mismatch refused", async () => {
  const o = options(); let calls = 0;
  const status = await readSpendRecovery({ ...o, level: "medium", spendEnv: { surface: "site", siteOrigin: "http://127.0.0.1", fetchImpl: (async (_u, init) => {
    calls++; const req = JSON.parse(String(init?.body)); assert.equal(req.method, "getMultipleAccounts"); assert.equal(req.params[1].commitment, "finalized");
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { context: { slot: 1 }, value: [null, null] } }));
  }) as typeof fetch }, connection: { getMultipleAccountsInfoAndContext: () => { assert.fail("DIRECT LEAK"); } } as unknown as Connection });
  assert.equal(status.state, "unspent"); assert.equal(calls, 1);
  await assert.rejects(readSpendRecovery({ ...o, record: { ...record, planDigest: "wrong" } }), code("RELAY_PLAN_CHANGED"));
});

test("a duplicate for another digest or without a digest is refused", () => {
  const e = (digest?: string) => new PoolError("RELAY_DUPLICATE", "duplicate", null, { jobId: "job", planDigest: digest });
  assert.equal(duplicateJobId(e(record.planDigest), record.planDigest!), "job");
  assert.throws(() => duplicateJobId(e("another"), record.planDigest!), code("RELAY_PLAN_CHANGED"));
  assert.throws(() => duplicateJobId(e(), record.planDigest!), code("RELAY_PLAN_CHANGED"));
});

test("stalled relay ends polling with an actionable wait, never marks DONE", async () => {
  let polls = 0;
  const out = await relayFollow({ session: { ...session, relay: { jobId: "job", planDigest: planDigest(session) } }, config: { onionUrl: `http://${"a".repeat(56)}.onion/`, relayer: new PublicKey(session.payer) },
    transport: { submit: async () => ({ jobId: "job" }), poll: async () => { polls++; return { state: "streaming", steps: [null] }; } }, save: () => {}, stallPolls: 3, maxPolls: 10, pollMs: 0 });
  assert.equal(polls, 3); assert.equal(out.status, "waiting"); assert.equal(out.status === "waiting" && out.code, "RELAY_STALLED");
});

test("CLI/MCP expose status and recovery with read routing; blockhash read is bounded", () => {
  assert.ok(tools().some(t => t.name === "pool_spend_status")); assert.ok(tools().some(t => t.name === "pool_spend_recover"));
  assert.deepEqual(argvOf("spend-status", { rpc: "http://127.0.0.1:8899", level: "medium" }), ["spend-status", "--rpc", "http://127.0.0.1:8899", "--level", "medium"]);
  assert.equal(validateRelayRpcRequest(JSON.stringify({ method: "isBlockhashValid", params: ["1".repeat(32)] })).ok, true);
  assert.equal(validateRelayRpcRequest(JSON.stringify({ method: "isBlockhashValid", params: ["bad"] })).ok, false);
});


test("CLI recovery runs live chain/terminal reads through Tor and writes the recovered record", async () => {
  const { runCli } = await import("../src/cli.ts");
  const files = new Map<string, Uint8Array>([["record", new TextEncoder().encode(JSON.stringify({ ...record, route: "relay", state: "JOB", jobId: "job" }))], ["session", new TextEncoder().encode(JSON.stringify(session))]]);
  const lines: string[] = []; let reads = 0;
  const deps = {
    stdout: (s: string) => { lines.push(s); }, stderr: () => {}, env: {},
    readFile: (p: string) => files.get(p)!, writeFile: (p: string, d: Uint8Array) => { files.set(p, d); }, randomBytes: (n: number) => new Uint8Array(n),
    spendEnv: { onionUrl: `http://${"a".repeat(56)}.onion/`, fetchImpl: (async (url, init) => {
      if (String(url).endsWith("/v1/jobs/job")) return new Response(JSON.stringify(signedStatus(PAYER, "job", { state: "failed", steps: [null] })));
      assert.ok(String(url).endsWith("/v1/rpc")); reads++;
      const req = JSON.parse(String(init?.body)); assert.equal(req.method, "getMultipleAccounts");
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { context: { slot: 1 }, value: [null, null] } }));
    }) as typeof fetch },
  };
  const args = ["--record-file", "record", "--session-file", "session", "--rpc", "http://127.0.0.1:8899", "--level", "medium"];
  assert.equal(await runCli(["spend-status", ...args], deps), 0); assert.equal(JSON.parse(lines.at(-1)!).state, "unspent");
  assert.equal(await runCli(["spend-recover", ...args, "--action", "reprove", "--out", "next"], deps), 0);
  assert.equal(JSON.parse(new TextDecoder().decode(files.get("next"))).state, "PLANNED"); assert.ok(reads >= 2);
  assert.equal(await runCli(["spend-status", "--record-file", "record", "--session-file", "session", "--rpc", "http://127.0.0.1:8899"], deps), 1);
  assert.equal(JSON.parse(lines.at(-1)!).error.code, "MISSING_FLAG");
});

test("expired reclaim reads through the privacy connection and sends with the chosen fee payer", async () => {
  const { reclaimExpiredSession } = await import("../src/race.ts");
  const signer = Keypair.generate(), data = Buffer.alloc(SESSION_BYTES);
  data.writeBigUInt64LE(1n, META_OFF - 8); data.writeUInt16LE(10, DEADLINE_TAIL_OFF);
  const readConnection = { getMultipleAccountsInfoAndContext: async () => ({ context: { slot: 100 }, value: [null, acct(data)] }) } as unknown as Connection;
  let sends = 0;
  const connection = {
    getMultipleAccountsInfoAndContext: () => { assert.fail("direct read leaked"); },
    getLatestBlockhash: async () => ({ blockhash: Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: 101 }),
    sendRawTransaction: async () => { sends++; return "reclaim-signature"; },
    confirmTransaction: async () => ({ value: { err: null } }),
  } as unknown as Connection;
  const sig = await reclaimExpiredSession({ connection, readConnection, session, signer: { publicKey: signer.publicKey, signAllTransactions: async txs => { txs.forEach(tx => tx.partialSign(signer)); return txs; } } });
  assert.equal(sig, "reclaim-signature"); assert.equal(sends, 1);
  await assert.rejects(reclaimExpiredSession({ connection, readConnection: { getMultipleAccountsInfoAndContext: async () => ({ context: { slot: 1 }, value: [null, null] }) } as unknown as Connection, session, signer: { publicKey: signer.publicKey, signAllTransactions: async txs => txs } }), code("NOT_EXPIRED"));
});
