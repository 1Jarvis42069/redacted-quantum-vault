// BRIEF10 load answers (post-freeze): queue on 146, a new proof on 164, read-only note tree in 39/40/42, tight compute,
// several relayer keys, stake and birth in one transaction.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, type Connection } from "@solana/web3.js";
import { budgetFor } from "../src/budget.ts";
import { runCli, type CliDeps } from "../src/cli.ts";
import { PoolError, QUEUE_RETRY_MS, QUEUE_TEXT, REPROVE_TEXT } from "../src/errors.ts";
import { QUERIES_T192 } from "../src/layout.ts";
import { tools } from "../src/mcp.ts";
import { noteFromSeed } from "../src/note.ts";
import { buildDeposit, buildPlan } from "../src/plan.ts";
import { pickRelayer, relayKeysOf, relaySubmit, type RelayConfig, type RelayTransport } from "../src/relay.ts";
import type { Review } from "../src/review.ts";
import { sendSpend, stepError, type SendOptions, type SendResult, type SpendProgress } from "../src/send.ts";
import type { SessionFile } from "../src/session.ts";
import { cappedFiles, patchProofRoot } from "./capped-fixture.ts";
import { NoteTree, encodeSnapshot } from "../src/index.ts";

const programId = new PublicKey(new Uint8Array(32).fill(0x9e));
const payer = new PublicKey(new Uint8Array(32).fill(0x22));
const fresh = new PublicKey(new Uint8Array(32).fill(0x33));
const ONION = `http://${"a".repeat(56)}.onion/`;

function publicBin(recipient: PublicKey, amount: bigint, nullifier: number[]): Uint8Array {
  const bin = new Uint8Array(49 * 8);
  const view = new DataView(bin.buffer);
  const set = (i: number, n: number) => view.setBigUint64(i * 8, BigInt(n), true);
  for (let i = 0; i < 9; i++) set(9 + i, nullifier[i] ?? 0);
  const raw = recipient.toBytes();
  for (let i = 0; i < 16; i++) set(18 + i, raw[i * 2]! | (raw[i * 2 + 1]! << 8));
  set(34, 1);
  let left = amount;
  for (let j = 0; j < 4; j++) { set(44 + j, Number(left & 0xffffn)); left >>= 16n; }
  return bin;
}

function bundle(seed = 0x11) {
  const note = noteFromSeed(new Uint8Array(32).fill(seed), 1_000_000_000n);
  return { publicBin: publicBin(fresh, 500_000n, note.nullifier), setupInput: new Uint8Array(64).fill(seed), queries: Array.from({ length: QUERIES_T192 }, () => new Uint8Array([9, 8, 7])) };
}
const withdraw = (p = payer, seed = 0x11) => buildPlan({ programId, payer: p, recipient: fresh, kind: "withdraw", ...bundle(seed) });
const role = (ix: SessionFile["txs"][number]["ixs"][number]) => Buffer.from(ix.dataB64, "base64")[33];

test("the stake and the session birth are one transaction, so a refused birth rolls the stake back", () => {
  const s = withdraw();
  const first = s.txs[0]!;
  assert.deepEqual(first.ixs.map((ix) => [ix.op, role(ix)]), [[43, 5], [43, 3], [43, 3]]);
  assert.equal(s.txs.filter((t) => t.ixs.some((ix) => ix.op === 43 && role(ix) === 3)).length, 1, "the birth is in no other transaction");
});

test("ops 39, 40 and 42 take the note tree read-only; only op 41 writes it", () => {
  const s = withdraw();
  const byOp = (op: number) => s.txs.flatMap((t) => t.ixs).find((ix) => ix.op === op)!;
  for (const op of [39, 40, 41, 42]) assert.equal(byOp(op).accounts[12]!.isWritable, op === 41, `op ${op}`);
});

test("compute limits are tight where measured: op 53 asks for 148k, not 1.4M", () => {
  assert.equal(budgetFor(53).cuLimit, 148_000);
  assert.equal(budgetFor(39).cuLimit, 750_000);
  assert.equal(budgetFor(40).cuLimit, 120_000);
  assert.equal(budgetFor(42).cuLimit, 100_000);
  const kp = Keypair.generate();
  const note = noteFromSeed(new Uint8Array(32).fill(1), 10_000_000n);
  const dep = buildDeposit({ programId, payer: kp.publicKey, amount: 10_000_000n, pre: note.preBytes, commitment: note.commitmentBytes });
  assert.equal(dep.txs[0]!.cuLimit, 148_000);
  const s = withdraw();
  for (const [op, cu] of [[39, 750_000], [40, 120_000], [42, 100_000]] as const) assert.equal(s.txs.find((t) => t.ixs[0]!.op === op)!.cuLimit, cu);
});

test("Custom 164 at the birth is ROOT_MOVED (prove again); 164 elsewhere stays UNKNOWN_ROOT", () => {
  const s = withdraw();
  const e = stepError({ InstructionError: [2, { Custom: 164 }] }, s.txs[0]!);
  assert.equal(e.code, "ROOT_MOVED");
  assert.equal(e.message, REPROVE_TEXT);
  assert.equal(e.programCode, 164);
  const other = stepError({ InstructionError: [0, { Custom: 164 }] }, s.txs.find((t) => t.ixs[0]!.op === 39)!);
  assert.equal(other.code, "UNKNOWN_ROOT");
});

test("sendSpend: on ROOT_MOVED it proves again (with progress), saves the new session and sends that", async () => {
  const stale = withdraw(payer, 0x11), next = withdraw(payer, 0x12);
  const shown = { planDigest: "x" } as unknown as Review;
  const sentWith: string[] = [], saved: string[] = [], progress: SpendProgress[] = [];
  let calls = 0;
  const send = async (o: SendOptions): Promise<SendResult> => {
    sentWith.push(o.session.digestHex);
    if (calls++ === 0) throw stepError({ InstructionError: [2, { Custom: 164 }] }, o.session.txs[0]!);
    return { status: "done", session: o.session };
  };
  const base = { connection: {} as Connection, shown, review: { level: "low" as const }, signer: { publicKey: payer, signAllTransactions: async <T>(t: T[]) => t } };
  const r = await sendSpend({
    ...base, session: stale, save: (s) => { saved.push(s.digestHex); },
    reprove: async (old, attempt) => { assert.equal(old.digestHex, stale.digestHex); assert.equal(attempt, 1); return { session: next, shown }; },
    onProgress: (p) => progress.push(p),
  }, send);
  assert.equal(r.status, "done");
  assert.deepEqual(sentWith, [stale.digestHex, next.digestHex]);
  assert.deepEqual(saved, [next.digestHex]);
  assert.deepEqual(progress.map((p) => p.type), ["reprove", "reproved"]);
  assert.deepEqual(progress[0], { type: "reprove", attempt: 1, of: 3, message: REPROVE_TEXT });
  // It gives up after maxReproves, with the error.
  const always = async (o: SendOptions): Promise<SendResult> => { throw stepError({ InstructionError: [2, { Custom: 164 }] }, o.session.txs[0]!); };
  let n = 0;
  await assert.rejects(sendSpend({ ...base, session: stale, save: () => {}, maxReproves: 2, reprove: async () => { n++; return { session: next, shown }; } }, always),
    (e: unknown) => e instanceof PoolError && e.code === "ROOT_MOVED");
  assert.equal(n, 2);
  // Any other error is not a new proof.
  const other = async (): Promise<SendResult> => { throw new PoolError("FLOAT_FLOOR", "x", 155); };
  await assert.rejects(sendSpend({ ...base, session: stale, save: () => {}, reprove: async () => { throw new Error("must not prove"); } }, other), (e: unknown) => e instanceof PoolError && e.code === "FLOAT_FLOOR");
});

test("sendSpend: on 146 it waits in the queue and tries again, saying only \"Pool busy, you're in the queue\"", async () => {
  assert.equal(QUEUE_TEXT, "Pool busy, you're in the queue");
  const s = withdraw();
  let calls = 0;
  const progress: SpendProgress[] = [];
  const send = async (o: SendOptions): Promise<SendResult> =>
    calls++ < 2 ? { status: "waiting", code: "FLOAT_SHORT", message: QUEUE_TEXT, retryAfterMs: 1, session: o.session } : { status: "done", session: o.session };
  const base = { connection: {} as Connection, shown: {} as Review, review: { level: "low" as const }, signer: { publicKey: payer, signAllTransactions: async <T>(t: T[]) => t }, save: () => {}, reprove: async () => { throw new Error("no proof on 146"); } };
  const r = await sendSpend({ ...base, session: s, onProgress: (p) => progress.push(p) }, send);
  assert.equal(r.status, "done");
  assert.equal(calls, 3);
  assert.deepEqual(progress.map((p) => [p.type, (p as { message?: string }).message]), [["queued", QUEUE_TEXT], ["queued", QUEUE_TEXT]]);
  // After maxQueueMs the wait goes back to the caller.
  const stuck = async (o: SendOptions): Promise<SendResult> => ({ status: "waiting", code: "FLOAT_SHORT", message: QUEUE_TEXT, retryAfterMs: 1, session: o.session });
  const w = await sendSpend({ ...base, session: s, maxQueueMs: 0 }, stuck);
  assert.equal(w.status, "waiting");
  assert.ok(QUEUE_RETRY_MS <= 3_000, "the queue retries every few seconds");
});

test("a relay config may list several fee-payer keys: the client plans with one of them, and the upload names it", async () => {
  const k1 = Keypair.generate().publicKey, k2 = Keypair.generate().publicKey, k3 = Keypair.generate().publicKey;
  const config: RelayConfig = { onionUrl: ONION, relayer: k1, relayers: [k1, k2, k3] };
  assert.deepEqual(relayKeysOf(config).map(String), [k1, k2, k3].map(String));
  assert.deepEqual(relayKeysOf({ onionUrl: ONION, relayer: k1 }).map(String), [k1.toBase58()]);
  assert.equal(pickRelayer(config, () => 2).toBase58(), k3.toBase58());
  const seen = new Set<string>();
  for (let i = 0; i < 60; i++) seen.add(pickRelayer(config).toBase58());
  assert.equal(seen.size, 3, "every key is used");
  const t: RelayTransport = { async submit() { return { jobId: "j" }; }, async poll() { throw new Error("unused"); } };
  const b = bundle();
  const s2 = buildPlan({ programId, payer: k2, recipient: fresh, kind: "withdraw", ...b });
  assert.equal((await relaySubmit({ config, transport: t, session: s2, bundle: b })).jobId, "j");
  const stranger = buildPlan({ programId, payer: Keypair.generate().publicKey, recipient: fresh, kind: "withdraw", ...b });
  await assert.rejects(relaySubmit({ config, transport: t, session: stranger, bundle: b }), (e: unknown) => e instanceof PoolError && e.code === "RELAY_PAYER");
});

test("CLI and MCP: --relayer takes the relayer's keys comma-separated and plans with one; the texts name 146 and 164", async () => {
  const k1 = Keypair.generate().publicKey, k2 = Keypair.generate().publicKey;
  // A relay spend needs a real capped bundle (Freeze 2 C2: the plan is the one the relayer rebuilds).
  const capped = cappedFiles();
  const emptyTree = NoteTree.fromLeaves([]);
  const patched = patchProofRoot(capped.files["/pub"]!, capped.files["/setup"]!, emptyTree.rootBytes());
  const files: Record<string, Uint8Array> = {
    ...capped.files,
    "/pub": patched.publicBin,
    "/setup": patched.setupInput,
    "/snapshot": new TextEncoder().encode(encodeSnapshot({ cluster: "localnet", programId, slot: 1, account: emptyTree.encodeAccount(), leaves: [] })),
  };
  const picked: string[] = [];
  for (const r of [0, 1]) {
    const out: string[] = [];
    const deps: CliDeps = { stdout: (l) => out.push(l), stderr: () => {}, env: {}, readFile: (p) => files[p]!, writeFile: (p, d) => { files[p] = d; }, randomBytes: (n) => new Uint8Array(n).fill(r) };
    const code = await runCli(["withdraw", "--program", programId.toBase58(), "--public-bin", "/pub", "--setup-input", "/setup", "--queries-dir", "/q", "--session-out", "/s", "--recipient", capped.recipient.toBase58(), "--level", "medium", "--relayer", `${k1.toBase58()},${k2.toBase58()}`, "--snapshot-file", "/snapshot", "--cluster", "localnet", "--upload-out", "/u"], deps);
    assert.equal(code, 0, out.join("\n"));
    picked.push(JSON.parse(out[0]!).relayer);
  }
  assert.deepEqual(picked, [k1.toBase58(), k2.toBase58()]);
  const d = tools().find((t) => t.name === "pool_withdraw")!.description;
  assert.ok(d.includes(QUEUE_TEXT) && d.includes(REPROVE_TEXT), d);
});
