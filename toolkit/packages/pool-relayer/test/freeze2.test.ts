import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair, PublicKey, type Connection } from "@solana/web3.js";
import { PoolError, decodeV1Transaction, padUpload, planDigest, floatPda, nullifierPda, digestBytes, publicFromSetupInput, configPda, notetreePda, poolPda } from "@redacted-usd/pool-sdk";
import { birthOk, charged, classify, txCap } from "../src/charges.ts";
import { nativeVerifier } from "../src/verify.ts";
import { buildRelayPlan, lifecycleIx as relayLifecycleIx } from "@redacted-usd/pool-sdk";
import { createRelayer } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { fixture, BIN, PROGRAM } from "./fixtures.ts";
const pin = JSON.parse(readFileSync(new URL("../native/PIN.json", import.meta.url), "utf8"));
const native = () => nativeVerifier({ bin: BIN, sha256: process.env.POOL_TEST_CHECKER_SHA256 ?? pin.checkerSha256, cluster: "localnet" });
const is = (code: string) => (e: unknown) => e instanceof PoolError && e.code === code;
const temp = () => mkdtempSync(join(tmpdir(), "f2-c2-test-"));
const upload = (kp: Keypair, b = fixture()) => {
  const session = buildRelayPlan({ programId: PROGRAM, payer: kp.publicKey, kind: "withdraw", ...b });
  return { session, body: padUpload({ v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), recipient: b.recipient.toBase58(), relayer: kp.publicKey.toBase58(), planDigest: planDigest(session), publicBin: b.publicBin, setupInput: b.setupInput, queries: b.queries }) };
};
function chain(kp: Keypair) {
  const cfg = Buffer.alloc(256); cfg[0] = 2; cfg[72] = 4; cfg[73] = 42; cfg.writeBigUInt64LE(100000n, 104);
  const tree = Buffer.alloc(10240); tree[0] = 1; tree[1] = 20; tree.writeUInt16LE(256, 2); tree.writeUInt32LE(6, 12);
  for (let i = 0; i < 6; i++) Buffer.from(digestBytes(publicFromSetupInput(fixture(i).setupInput).root)).copy(tree, 784 + i * 36);
  const pool = Buffer.alloc(104); pool[0] = 1; pool.writeBigUInt64LE(5_000_000_000n, 40);
  const account = (data: Buffer, lamports = 4e9) => ({ data, lamports, owner: PROGRAM, executable: false, rentEpoch: 0 });
  const overrides = new Map<string, ReturnType<typeof account>>();
  let sent = 0;
  const connection = {
    getMinimumBalanceForRentExemption: async (n: number) => (n + 128) * 6960,
    getMultipleAccountsInfo: async (keys: PublicKey[]) => keys.map((k) => overrides.get(k.toBase58()) ?? (k.equals(configPda(PROGRAM)) ? account(cfg) : k.equals(notetreePda(PROGRAM)) ? account(tree) : k.equals(poolPda(PROGRAM)) ? account(pool) : k.equals(floatPda(PROGRAM)) ? account(Buffer.alloc(64)) : k.equals(kp.publicKey) ? account(Buffer.alloc(0)) : null)),
    // B-03: the relayer reads the race (Connection.getMultipleAccountsInfoAndContext) before each new step.
    getMultipleAccountsInfoAndContext: async (keys: PublicKey[]) => ({ context: { slot: 0 }, value: await connection.getMultipleAccountsInfo(keys) }),
    getLatestBlockhash: async () => ({ blockhash: PublicKey.default.toBase58(), lastValidBlockHeight: 1000 }),
    getSignatureStatuses: async (sigs: string[]) => ({ value: sigs.map(() => ({ err: null, confirmationStatus: "confirmed" })) }),
    getBlockHeight: async () => 0,
    simulateTransaction: async () => ({ context: { slot: 0 }, value: { err: null, logs: [] } }),
    // As pool 990df24: a landed op 41 pays, writing the nullifier (status 2, naming this session); the relayer reads that before op 42.
    sendRawTransaction: async (raw: Uint8Array) => {
      sent++;
      const d = decodeV1Transaction(new Uint8Array(raw)), ix41 = d.instructions.find((ix) => ix.data[0] === 41);
      if (ix41) overrides.set(d.addresses[ix41.accounts[8]!]!.toBase58(), account(Buffer.concat([Buffer.from([2]), d.addresses[ix41.accounts[5]!]!.toBuffer()]), 1_120_560));
      return "mock";
    },
  } as unknown as Connection;
  return { connection, sends: () => sent, cfg, tree, overrides, account };
}

test("F1 + charged + birth_ok differential table uses actual pool program functions (1a6b3a6; unchanged since 78de2c5) (rent0 = 890,880, guard 95), including u64 overflow", () => {
  const rows = execFileSync(BIN, ["--money"], { encoding: "utf8" }).trim().split("\n");
  const p = new PublicKey(new Uint8Array(32).fill(1)), f = new PublicKey(new Uint8Array(32).fill(2)), r = new PublicKey(new Uint8Array(32).fill(3));
  for (const row of rows) {
    const [sign, ri, fee, kmax, amount, kind, cost, ok, rent0] = row.split(",");
    const recipient = [p, f, r][Number(ri)]!;
    const actual = classify(Number(sign), recipient, p, f);
    assert.equal(actual, kind, row); assert.equal(charged(actual, BigInt(fee!)).toString(), cost, row);
    assert.equal(birthOk(actual, BigInt(amount!), BigInt(fee!), BigInt(kmax!), BigInt(rent0!), recipient, p), ok === "true", row);
  }
  assert.ok(rows.length > 500); console.log(`program money table: ${rows.length} rows`);
  // Guard 95 must be inside the table: some relayed exit covers fee + kmax but not the rent, and the program refuses it.
  const rentOnly = rows.filter((row) => { const [, , fee, kmax, amount, kind, , ok, rent0] = row.split(",");
    return kind === "RelayedExit" && ok === "false" && BigInt(amount!) >= BigInt(fee!) + BigInt(kmax!) && BigInt(amount!) < BigInt(fee!) + BigInt(kmax!) + BigInt(rent0!); });
  assert.ok(rentOnly.length > 0, "no row exercises guard 95 (G_EXIT_RENT)");
  for (const [suite, mode, cap] of [[4, 2, 96], [3, 2, 72], [4, 1, 500], [3, 0, 360], [1, 2, 0], [4, 3, 0]]) assert.equal(txCap(suite!, mode!), cap);
});

test("native op23/full and op25+24/capped accept real proofs, refuse corrupt payloads and old cached wire", async () => {
  const verify = native(); let cases = 0;
  for (const full of [true, false]) {
    const b = fixture(0, full);
    assert.equal((await verify({ programId: PROGRAM, ...b })).public.length, 49); cases++;
    // Each seal and first/last bottom query; every full query is checked by the successful run.
    for (const i of full ? [0, 20, 41] : [0, 1, 2, 3, 4, 5, 25, 46]) {
      const queries = b.queries.map((q) => q.slice()); queries[i]![0]! ^= 1;
      await assert.rejects(verify({ programId: PROGRAM, ...b, queries }), is("RELAY_PROOF_INVALID")); cases++;
    }
    const queries = b.queries.map((q) => q.slice()); queries[0] = new Uint8Array([...queries[0]!, 1]);
    await assert.rejects(verify({ programId: PROGRAM, ...b, queries }), is("RELAY_PROOF_INVALID")); cases++;
  }
  const b = fixture(0, true); const dir = new URL("../../../../pool/out/conc-e2e/part-b/u0/full-packed/", import.meta.url);
  const queries = Array.from({ length: 42 }, (_, i) => new Uint8Array(readFileSync(new URL(`query-${String(i).padStart(2, "0")}.bin`, dir))));
  await assert.rejects(native()({ programId: PROGRAM, ...b, queries }), is("RELAY_PROOF_INVALID")); cases++;
  assert.throws(() => nativeVerifier({ bin: BIN, sha256: "0".repeat(64), cluster: "localnet" }), is("RELAY_VERIFIER_PIN"));
  console.log(`native wire cases: ${cases}`);
});

test("ops40/41 use read-only unused role slots; 39/42/45 retain writable role slots", () => {
  const payer = Keypair.generate().publicKey, b = fixture(), digest = createHash("sha256").update(b.setupInput).digest(), nf = new Uint8Array(32);
  for (const op of [39, 40, 41, 42, 45] as const) {
    const ix = relayLifecycleIx(PROGRAM, payer, digest, nf, b.recipient, op);
    for (const i of [2, 3, 4, 6]) assert.equal(ix.keys[i]!.isWritable, op !== 40 && op !== 41);
    for (const i of [5, 7]) assert.equal(ix.keys[i]!.isWritable, true);
    assert.equal(ix.keys[12]!.isWritable, op === 41);
  }
});

test("public.bin mismatch, shape, stale root, paid nullifier, fees and recipient fail before checker queue", async () => {
  const kp = Keypair.generate(), c = chain(kp); let checked = 0;
  const relay = await createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal: new Journal(temp()), verify: async () => { checked++; throw Error("unexpected verifier"); } });
  try {
    const b = fixture(), { body } = upload(kp, b);
    // Moved from the SDK's old stub relayer test (2026-11-28): kind, program, fee payer and plan digest.
    const wire = (x: Record<string, unknown>) => padUpload({ v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), recipient: b.recipient.toBase58(), relayer: kp.publicKey.toBase58(), planDigest: "0".repeat(64), publicBin: b.publicBin, setupInput: b.setupInput, queries: b.queries, ...x } as Parameters<typeof padUpload>[0]);
    await assert.rejects(relay.submit(wire({ kind: "topup" })), is("RELAY_KIND"));
    await assert.rejects(relay.submit(wire({ programId: Keypair.generate().publicKey.toBase58() })), is("RELAY_PROGRAM"));
    await assert.rejects(relay.submit(wire({ relayer: Keypair.generate().publicKey.toBase58() })), is("RELAY_PAYER"));
    await assert.rejects(relay.submit(wire({})), is("RELAY_PLAN_MISMATCH"));
    const publicBin = b.publicBin.slice(); publicBin[0]! ^= 1;
    // Mismatch need not have a valid plan digest: it must fail earlier than planning/queueing.
    const mismatch = padUpload({ v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), recipient: b.recipient.toBase58(), relayer: kp.publicKey.toBase58(), planDigest: "0".repeat(64), setupInput: b.setupInput, queries: b.queries, publicBin });
    await assert.rejects(relay.submit(mismatch), is("RELAY_PUBLIC_MISMATCH"));
    const old = fixture(0, true);
    const full = padUpload({ v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), recipient: b.recipient.toBase58(), relayer: kp.publicKey.toBase58(), planDigest: "0".repeat(64), publicBin: old.publicBin, setupInput: old.setupInput, queries: old.queries });
    await assert.rejects(relay.submit(full), is("RELAY_QUERY_MODE"));
    const setAmount = (amount: bigint) => {
      const x = fixture(), p = Buffer.from(x.publicBin), input = Buffer.from(x.setupInput);
      for (let j = 0; j < 4; j++) { const limb = Number((amount >> BigInt(16 * j)) & 65535n); p.writeBigUInt64LE(BigInt(limb), (44 + j) * 8); input.writeUInt32LE(limb, input.length - 196 + (44 + j) * 4); }
      return { ...x, publicBin: p, setupInput: input };
    };
    await assert.rejects(relay.submit(upload(kp, setAmount(1n)).body), is("RELAY_BIRTH"));
    const malformed = fixture(); malformed.setupInput[malformed.setupInput.length - 203] = 11;
    const mal = padUpload({ v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), recipient: b.recipient.toBase58(), relayer: kp.publicKey.toBase58(), planDigest: "0".repeat(64), publicBin: malformed.publicBin, setupInput: malformed.setupInput, queries: malformed.queries });
    await assert.rejects(relay.submit(mal), is("BAD_SETUP_INPUT"));
    const session = upload(kp, b).session;
    const nf = nullifierPda(PROGRAM, poolPda(PROGRAM), Buffer.from(session.nullifierHashHex, "hex")).key;
    const paid = Buffer.alloc(33); paid[0] = 2;
    c.overrides.set(nf.toBase58(), c.account(paid));
    await assert.rejects(relay.submit(body), is("NOTE_SPENT")); c.overrides.clear();
    c.overrides.set(b.recipient.toBase58(), c.account(Buffer.alloc(0)));
    await assert.rejects(relay.submit(body), is("RELAY_RECIPIENT")); c.overrides.clear();
    c.tree.fill(0, 784); await assert.rejects(relay.submit(body), is("ROOT_MOVED"));
    assert.equal(checked, 0); assert.equal(c.sends(), 0);
    assert.deepEqual(((await relay.info()).capacity as any).queued, 0);
    assert.equal((await relay.info()).poolCommit, pin.poolCommit, "info() names the pool commit PIN.json pins");
  } finally { relay.close(); }
});

test("parallel junk stays bounded (one checker, two queue slots) while an admitted good job progresses", async () => {
  const kp = Keypair.generate(), c = chain(kp), verify = native(); let processes = 0, peak = 0, called = 0;
  let release!: () => void; const hold = new Promise<void>((r) => { release = r; });
  const relay = await createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal: new Journal(temp()), maxQueued: 2, maxActive: 1, pollMs: 1,
    verify: async (o) => { called++; processes++; peak = Math.max(peak, processes); try { if (called === 1) await hold; return await verify(o); } finally { processes--; } } });
  try {
    const good = relay.submit(upload(kp).body);
    while (!called) await new Promise((r) => setTimeout(r, 1));
    const junk = [1, 2, 3, 4, 5].map((i) => { const b = fixture(i); b.queries[5]![0]! ^= 1; return upload(kp, b).body; });
    const attempts = Array.from({ length: 100 }, (_, i) => relay.submit(junk[i % junk.length]!).catch((e) => e));
    await new Promise((r) => setTimeout(r, 20));
    const caps = (await relay.info()).capacity as any; assert.ok(caps.queued <= 2); assert.ok(caps.prechecking <= 2); assert.equal(processes, 1);
    release(); const { jobId } = await good; const refused = await Promise.all(attempts); await relay.idle(jobId);
    assert.equal(relay.status(jobId).state, "done"); assert.ok(c.sends() > 0); assert.equal(peak, 1); assert.ok(refused.every((e) => e instanceof PoolError));
    console.log(`parallel: 100 junk, peak checker=${peak}, sampled queue=${caps.queued}, good steps=${c.sends()}`);
  } finally { release(); relay.close(); }
});

test("signed v1 step is saved before broadcast and restart resumes the same bytes", async () => {
  const kp = Keypair.generate(), c = chain(kp), journal = new Journal(temp());
  const send = c.connection.sendRawTransaction.bind(c.connection);
  let first: Awaited<ReturnType<typeof createRelayer>>;
  c.connection.sendRawTransaction = async (...args) => { first.close(); return send(...args); };
  first = await createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal, pollMs: 1, verify: native() });
  const { jobId } = await first.submit(upload(kp).body); await first.idle(jobId);
  const stopped = journal.load()[0]!; assert.ok(stopped.session!.txs[0]!.sent); assert.equal(c.sends(), 1);
  const saved = stopped.steps.get(0)!;
  c.connection.sendRawTransaction = send;
  const resumed = await createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal, pollMs: 1, verify: native() });
  try {
    await resumed.idle(jobId); assert.equal(resumed.status(jobId).state, "done");
    assert.equal(journal.load()[0]!.steps.get(0), saved);
    assert.equal(c.sends(), upload(kp).session.txs.length);
  } finally { resumed.close(); }
});

test("native verifier timeout terminates a stalled checker", async () => {
  const { writeFileSync } = await import("node:fs");
  const path = join(temp(), "stall");
  writeFileSync(path, `#!${process.execPath}\nif (process.argv[2] === "--domain") { console.log('{"cluster":"localnet","genesis":"11111111111111111111111111111111"}'); process.exit(0); }\nprocess.stdin.resume(); setInterval(() => {}, 1000);\n`, { mode: 0o700 });
  const sha256 = createHash("sha256").update(readFileSync(path)).digest("hex");
  const before = Date.now();
  await assert.rejects(nativeVerifier({ bin: path, sha256, cluster: "localnet", timeoutMs: 50 })({ programId: PROGRAM, ...fixture() }), is("RELAY_VERIFIER_DOWN"));
  assert.ok(Date.now() - before < 3000);
});

test("every planned v1 packet matches the pinned program harness serializer byte-for-byte and fits 4096 bytes", async () => {
  const { pathToFileURL } = await import("node:url");
  const { POOL } = await import("./fixtures.ts");
  const reference = await import(pathToFileURL(`${POOL}/scripts/v1tx.mjs`).href);
  const { signV1 } = await import("../src/signer.ts");
  const { instructionFromRecord } = await import("@redacted-usd/pool-sdk");
  const kp = Keypair.generate(), { session } = upload(kp); let maxBytes = 0;
  assert.deepEqual(session.txs[0]!.ixs.map((ix) => [ix.op, Buffer.from(ix.dataB64, "base64")[33]]), [[43, 5], [43, 3], [43, 3]], "atomic stake + two session grows");
  assert.ok(!session.txs.some((t) => t.ixs.some((ix) => ix.op === 22 || (ix.op === 43 && Buffer.from(ix.dataB64, "base64")[33] === 4))));
  for (const row of session.txs) {
    const ixs = row.ixs.map((ix) => instructionFromRecord(PROGRAM, ix));
    const ours = await signV1(kp, PublicKey.default.toBase58(), ixs, row.cuLimit!, row.heapBytes);
    const theirs = reference.buildV1({ payer: kp.publicKey, signers: [kp], blockhash: PublicKey.default.toBase58(), ixs, cuLimit: row.cuLimit, heap: row.heapBytes ?? undefined });
    assert.deepEqual(ours.raw, theirs.tx); assert.equal(ours.signature, theirs.sig); assert.ok(ours.raw.length <= 4096);
    maxBytes = Math.max(maxBytes, ours.raw.length);
  }
  console.log(`v1 reference: ${session.txs.length} packets, max ${maxBytes} bytes`);
});

test("old cached-path journals are refused at startup before sending", async () => {
  const kp = Keypair.generate(), c = chain(kp), journal = new Journal(temp());
  const { session } = upload(kp); session.txs.find((t) => t.ixs[0]!.op === 24)!.ixs[0]!.op = 22;
  journal.create({ v: 1, id: "12".repeat(16), digest: planDigest(session), nullifierHash: session.nullifierHashHex, state: "queued", outlay: "100", attempts: 0, createdMs: Date.now(), endedMs: null }, session);
  await assert.rejects(createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal, verify: native() }), is("RELAY_JOURNAL_ABI"));
  assert.equal(c.sends(), 0);
});
