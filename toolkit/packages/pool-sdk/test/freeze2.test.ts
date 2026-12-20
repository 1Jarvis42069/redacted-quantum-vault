// Freeze 2 G1 tests: v1 transport, route() truth table + fallbacks, F10 admission, F3b ops 40/41 RO slots,
// P3a/P3b fees & fee-only plans, tight CU limits, recipient <-> 16 limbs, session-after-approvals, IDL 9728fe8.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Keypair, PublicKey } from "@solana/web3.js";
import {
  CAP_TREE_COUNT, CAP_TX_CAPPED_T128, CAP_TX_CAPPED_T192, CAP_TX_FULL_T128, CAP_TX_FULL_T192,
  CONFIG_BYTES, CONFIG_VERSION, DEADLINE_MAX_SLOTS, DEADLINE_MIN_SLOTS, QUERIES_T192,
  QUERY_MODE_CAPPED, QUERY_MODE_FULL, QUERY_MODE_UNSET, SECURITY_LABEL, STAKE_BYTES,
  SUITE_T128_NC, SUITE_T192_NC, configPda, floatPda, txCap,
} from "../src/layout.ts";
import { DEFAULT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT, MAX_CU_LIMIT, MEASURED_MAX_CU, isComputeExceededError } from "../src/budget.ts";
import { PoolError } from "../src/errors.ts";
import { FLOAT_PER_ACTION_LAMPORTS, NULLIFIER_RENT_LAMPORTS, feeLines, maxRelayKLamports } from "../src/fees.ts";
import { appendIx, createIx, floatTopupIx, lifecycleIx, queryCappedIx, queryFullIx, sealCapIx } from "../src/instructions.ts";
import { noteFromSeed } from "../src/note.ts";
import { assertVaultApprovedBeforeSession, buildDeposit, buildFloatTopup, buildPlan } from "../src/plan.ts";
import { limbsToRecipient, recipientToLimbs } from "../src/public.ts";
import { freeFloatAfterReserve } from "../src/review.ts";
import {
  LEGACY_FALLBACK_NOTICE, V1_MAX_BYTES, assembleV1Transaction, assertIsTransactionWithinSizeLimit,
  decodeV1Transaction, encodeV1Message, fullPathAllowed, getV1Transaction, route, sendV1Raw, tryDirectV1OrFallback,
  V1_OR_RELAY_NOTICE, walletAdvertisesV1,
} from "../src/v1.ts";

const programId = new PublicKey(new Uint8Array(32).fill(0x9e));
const payer = new PublicKey(new Uint8Array(32).fill(0x22));
const fresh = new PublicKey(new Uint8Array(32).fill(0x33));
const BH = new PublicKey(new Uint8Array(32).fill(0x44)).toBase58();

function makePublicBin(recipient: PublicKey, amount: bigint, sign: number, nullifier: number[]): Uint8Array {
  const bin = new Uint8Array(49 * 8);
  const view = new DataView(bin.buffer);
  const set = (i: number, n: number) => view.setBigUint64(i * 8, BigInt(n), true);
  for (let i = 0; i < 9; i++) set(9 + i, nullifier[i] ?? 0);
  const limbs = recipientToLimbs(recipient.toBytes());
  for (let i = 0; i < 16; i++) set(18 + i, limbs[i]!);
  set(34, 1);
  let left = amount;
  for (let j = 0; j < 4; j++) { set(44 + j, Number(left & 0xffffn)); left >>= 16n; }
  set(48, sign);
  return bin;
}

test("v1 encode/decode roundtrip, size limit assert, mandatory CU and loaded-data limits, RPC flags", async () => {
  const digest = new Uint8Array(32).fill(0xab);
  const ix = queryCappedIx(programId, payer, digest, 7, new Uint8Array(3680).fill(0x5a));
  const msg = encodeV1Message({
    payer,
    blockhash: BH,
    ixs: [ix],
    config: { cuLimit: 1_112_000, loadedAccountsDataSizeLimit: DEFAULT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT, heapBytes: 256 * 1024 },
  });
  const sig = new Uint8Array(64).fill(0x11);
  const wire = assembleV1Transaction(msg.messageBytes, [sig]);
  assert.ok(wire.length <= V1_MAX_BYTES, `capped query v1 wire size ${wire.length} <= 4096`);
  assertIsTransactionWithinSizeLimit(wire);

  const dec = decodeV1Transaction(wire);
  assert.equal(dec.prefix, 0x81);
  assert.equal(dec.numSigners, 1);
  assert.equal(dec.blockhash, BH);
  assert.equal(dec.config.cuLimit, 1_112_000);
  assert.equal(dec.config.loadedAccountsDataSizeLimit, DEFAULT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT);
  assert.equal(dec.config.heapBytes, 256 * 1024);
  assert.equal(dec.instructions.length, 1);
  assert.equal(dec.instructions[0]!.data[0], 24);
  assert.equal(dec.instructions[0]!.data[1], 7);
  assert.equal(dec.instructions[0]!.data.length, 36 + 3680);

  // Oversize (>4096 B) refused
  const tooBig = new Uint8Array(V1_MAX_BYTES + 1);
  assert.throws(() => assertIsTransactionWithinSizeLimit(tooBig), (e: unknown) => e instanceof PoolError && e.code === "TX_TOO_BIG");

  // Missing/zero CU limit or loaded-data limit refused
  assert.throws(() => encodeV1Message({ payer, blockhash: BH, ixs: [ix], config: { cuLimit: 0 } }), (e: unknown) => e instanceof PoolError && e.code === "BAD_V1_CONFIG");
  assert.throws(() => encodeV1Message({ payer, blockhash: BH, ixs: [ix], config: { cuLimit: 200_000, loadedAccountsDataSizeLimit: 0 } }), (e: unknown) => e instanceof PoolError && e.code === "BAD_V1_CONFIG");

  // sendV1Raw uses skipPreflight: true; getV1Transaction uses maxSupportedTransactionVersion: 1
  const calls: { method: string; params: unknown[] }[] = [];
  const fakeFetch = (async (_url: unknown, init?: { body?: string }) => {
    const req = JSON.parse(String(init?.body ?? "{}")) as { method: string; params: unknown[] };
    calls.push(req);
    return { json: async () => ({ jsonrpc: "2.0", id: 1, result: req.method === "sendTransaction" ? "sig-v1" : { slot: 1 } }) };
  }) as unknown as typeof fetch;

  const sentSig = await sendV1Raw("http://127.0.0.1:8899", wire, fakeFetch);
  assert.equal(sentSig, "sig-v1");
  assert.equal((calls[0]!.params[1] as { skipPreflight: boolean }).skipPreflight, true);
  await getV1Transaction("http://127.0.0.1:8899", sentSig, fakeFetch);
  assert.equal((calls[1]!.params[1] as { maxSupportedTransactionVersion: number }).maxSupportedTransactionVersion, 1);
});

test("route(walletV1, walletCanFront, relayed) exhaustive truth table + empty-wallet-relayed", () => {
  const table: [boolean, boolean, boolean, string, string, string, boolean, boolean, string | null][] = [
    // walletV1, canFront, relayed -> transport, txVersion, queryMode, commitOnFirst, emptyWalletRelayed, notice
    [false, false, true,  "relayed", "v1",     "capped", false, false, null],
    [false, true,  true,  "relayed", "v1",     "capped", false, false, null],
    [true,  false, true,  "relayed", "v1",     "capped", false, false, null],
    [true,  true,  true,  "relayed", "v1",     "capped", false, false, null],
    [false, false, false, "relayed", "v1",     "capped", false, true,  null],
    [true,  false, false, "relayed", "v1",     "capped", false, true,  null],
    [true,  true,  false, "direct",  "v1",     "capped", true,  false, null],
    [false, true,  false, "direct",  "legacy", "full",   false, false, LEGACY_FALLBACK_NOTICE],
  ];
  for (const [v1, front, rel, transport, txVersion, queryMode, commit, empty, notice] of table) {
    const r = route(v1, front, rel);
    assert.deepEqual(r, { transport, txVersion, queryMode, commitOnFirstLanded: commit, emptyWalletRelayed: empty, notice }, `(${v1},${front},${rel})`);
  }
});

test("G1-14: a withdrawal to another address never takes the full path; route() and the fallback send it to the relay", async () => {
  const a = Keypair.generate().publicKey, b = Keypair.generate().publicKey;
  assert.equal(fullPathAllowed("withdraw", a, a), true);
  assert.equal(fullPathAllowed("withdraw", a, b), false);
  assert.equal(fullPathAllowed("transfer", a, b), true);
  assert.deepEqual(route(false, true, false, false), { transport: "relayed", txVersion: "v1", queryMode: "capped", commitOnFirstLanded: false, emptyWalletRelayed: false, notice: V1_OR_RELAY_NOTICE });
  assert.equal(route(true, true, false, false).transport, "direct", "a v1 wallet still goes direct capped");
  await assert.rejects(tryDirectV1OrFallback({
    sessionMode: QUERY_MODE_UNSET, readSessionMode: async () => QUERY_MODE_UNSET, fullPathOk: false,
    tryV1: async () => { throw new Error("wallet rejected v1"); },
    runFullFallback: async () => { assert.fail("the full path is refused on chain for this session"); },
  }), (e: unknown) => e instanceof PoolError && e.code === "RELAY_NEEDED");
  assert.equal(walletAdvertisesV1({ features: { "solana:signTransaction": { supportedTransactionVersions: ["legacy", 0, 1], signTransaction: async () => [] } } }), true);
  assert.equal(walletAdvertisesV1({ features: { "solana:signTransaction": { supportedTransactionVersions: ["legacy", 0], signTransaction: async () => [] } } }), false);
  assert.equal(walletAdvertisesV1({ features: {} }), false);
  assert.equal(walletAdvertisesV1(undefined), false);
});

test("v1 fallback: false advertisement before birth and direct mode 0 after birth fall back cleanly to full path", async () => {
  // 1. False v1 advertisement (signing fails) before birth (mode 0) -> falls back to full
  let fullRan = 0;
  const r1 = await tryDirectV1OrFallback({
    sessionMode: QUERY_MODE_UNSET,
    readSessionMode: async () => QUERY_MODE_UNSET,
    tryV1: async () => { throw new Error("wallet rejected v1 signing"); },
    runFullFallback: async () => { fullRan++; },
  });
  assert.equal(fullRan, 1);
  assert.equal(r1.fellBack, true);
  assert.equal(r1.queryMode, "full");
  assert.equal(r1.txVersion, "legacy");
  assert.equal(r1.sessionMode, QUERY_MODE_FULL);
  assert.equal(r1.notice, LEGACY_FALLBACK_NOTICE);

  // 2. After birth, direct session in mode 0 whose first v1 seal fails -> falls back to full (op 23)
  let sealFailed = 0, op23Ran = 0;
  const r2 = await tryDirectV1OrFallback({
    sessionMode: QUERY_MODE_UNSET,
    readSessionMode: async () => QUERY_MODE_UNSET,
    tryV1: async () => { sealFailed++; throw new Error("RPC dropped v1 seal"); },
    runFullFallback: async () => { op23Ran++; },
  });
  assert.equal(sealFailed, 1);
  assert.equal(op23Ran, 1);
  assert.equal(r2.fellBack, true);
  assert.equal(r2.sessionMode, QUERY_MODE_FULL);

  // 3. Once mode 2 (capped) is already committed on chain, cannot switch to full path
  await assert.rejects(
    tryDirectV1OrFallback({
      sessionMode: QUERY_MODE_CAPPED,
      readSessionMode: async () => QUERY_MODE_CAPPED,
      tryV1: async () => { throw new Error("transient error"); },
      runFullFallback: async () => { assert.fail("must not fall back once mode 2 committed"); },
    }),
    /transient error/,
  );

  // 4. Review G1-2: the caller saw mode 0, but a v1 step landed and committed mode 2 before the failure.
  await assert.rejects(
    tryDirectV1OrFallback({
      sessionMode: QUERY_MODE_UNSET,
      readSessionMode: async () => QUERY_MODE_CAPPED,
      tryV1: async () => { throw new Error("later v1 step failed"); },
      runFullFallback: async () => { assert.fail("must not fall back after mode 2 landed"); },
    }),
    /later v1 step failed/,
  );
});

test("lifecycle role slots: 40/41 send slots 2,3,4,6 read-only; 39/42/45 keep all six writable (lifecycle.rs check 5)", () => {
  const program = new PublicKey(new Uint8Array(32).fill(0x9e)), payer = new PublicKey(new Uint8Array(32).fill(7));
  for (const op of [39, 40, 41, 42, 45] as const) {
    const ix = lifecycleIx(program, payer, new Uint8Array(32).fill(1), new Uint8Array(32).fill(2), new PublicKey(new Uint8Array(32).fill(3)), op);
    for (const i of [2, 3, 4, 6]) assert.equal(ix.keys[i]!.isWritable, op !== 40 && op !== 41, `op ${op} slot ${i}`);
    for (const i of [5, 7]) assert.equal(ix.keys[i]!.isWritable, true);
  }
});

test("admission F10: freeFloatAfterReserve subtracts rent floor and reserved lamports", () => {
  const floor = 1_336_320n;
  const need = 397_555_200n;
  // Total float looks big enough (500M), but 200M is reserved -> free is ~298.6M < need
  const free1 = freeFloatAfterReserve(500_000_000n, floor, 200_000_000n);
  assert.equal(free1, 500_000_000n - floor - 200_000_000n);
  assert.ok(free1 < need, "must block when reserved eats free float");
  // With 100M reserved -> free is ~398.6M >= need
  const free2 = freeFloatAfterReserve(500_000_000n, floor, 100_000_000n);
  assert.ok(free2 >= need, "admitted when free float >= need");
  // Saturates at 0 on underflow
  assert.equal(freeFloatAfterReserve(1_000_000n, floor, 0n), 0n);
  assert.equal(freeFloatAfterReserve(2_000_000n, floor, 5_000_000n), 0n);
});

test("ops 40/41 role slots 2,3,4,6 read-only, session(5)/stake(7) writable, NoteTree(12) writable only on 41", () => {
  const digest = new Uint8Array(32).fill(1);
  const nfhash = new Uint8Array(32).fill(2);
  for (const op of [40, 41] as const) {
    const ix = lifecycleIx(programId, payer, digest, nfhash, fresh, op);
    for (const roSlot of [2, 3, 4, 6]) {
      assert.equal(ix.keys[roSlot]!.isWritable, false, `op ${op} slot ${roSlot} must be read-only`);
    }
    assert.equal(ix.keys[5]!.isWritable, true, `op ${op} session slot 5 writable`);
    assert.equal(ix.keys[7]!.isWritable, true, `op ${op} stake slot 7 writable`);
    assert.equal(ix.keys[12]!.isWritable, op === 41, `op ${op} notetree slot 12`);
  }
  // Op 39/42 keep NoteTree read-only
  for (const op of [39, 42] as const) {
    const ix = lifecycleIx(programId, payer, digest, nfhash, fresh, op);
    assert.equal(ix.keys[12]!.isWritable, false, `op ${op} notetree read-only`);
  }
  // Role 4 (cache) refused at createIx
  assert.throws(() => createIx(programId, payer, digest, "cache", 0), (e: unknown) => e instanceof PoolError && e.programCode === 127);
});

test("plans for every action: op 55 5th account, fee-only direct/relayed, top-up fee, op 48 free, capped v1 plan, tight CU", () => {
  const kp = Keypair.generate();
  const note = noteFromSeed(new Uint8Array(32).fill(0x55), 10_000_000n);
  // 1. Self-paid deposit: op 55 has 7 accounts (V7 7.7, r28): float PDA as 5th (the fee sink), Config 6th, float 7th
  const dep = buildDeposit({ programId, payer: kp.publicKey, amount: 10_000_000n, pre: note.preBytes, commitment: note.commitmentBytes });
  assert.equal(dep.txs[1]!.ixs[0]!.op, 55);
  assert.equal(dep.txs[1]!.ixs[0]!.accounts.length, 7);
  assert.equal(dep.txs[1]!.ixs[0]!.accounts[5]!.pubkey, configPda(programId).toBase58());
  assert.equal(dep.txs[1]!.ixs[0]!.accounts[6]!.pubkey, floatPda(programId).toBase58());
  assert.equal(dep.txs[1]!.ixs[0]!.accounts[4]!.pubkey, floatPda(programId).toBase58());
  assert.equal(dep.txs[1]!.ixs[0]!.accounts[4]!.isWritable, true);

  // Relayed deposit: op 55 has 9 accounts
  const relayer = Keypair.generate().publicKey;
  const depRel = buildDeposit({ programId, payer: kp.publicKey, amount: 10_000_000n, pre: note.preBytes, relayer });
  assert.equal(depRel.txs[1]!.ixs[0]!.accounts.length, 9);

  // 2. Float top-up (op 48): free, 3 accounts [payer, float, system]
  const ftop = buildFloatTopup({ programId, payer: kp.publicKey, amount: 500_000_000n });
  assert.equal(ftop.kind, "float-topup");
  assert.equal(ftop.txs[0]!.ixs[0]!.op, 48);
  assert.equal(ftop.txs[0]!.ixs[0]!.accounts.length, 3);
  assert.equal(feeLines({ kind: "float-topup", route: "direct", networkFeeLamports: 5_000n, recordRentLamports: 0n, txCount: 1 }).floatContribution.lamports, "0");

  // 3. Fee-only private transfer (direct + relayed) and capped v1 plan
  const float = floatPda(programId);
  const capProofs = Array.from({ length: CAP_TREE_COUNT }, () => new Uint8Array(64).fill(0xaa));
  const cappedQueries = Array.from({ length: QUERIES_T192 }, () => new Uint8Array(128).fill(0xbb));
  const xferDirect = buildPlan({
    programId, payer, recipient: float, kind: "transfer",
    publicBin: makePublicBin(float, FLOAT_PER_ACTION_LAMPORTS, 0, note.nullifier),
    setupInput: new Uint8Array(64).fill(0x12),
    queries: [],
    capProofs,
    cappedQueries,
  });
  const sealTxs = xferDirect.txs.filter((t) => t.ixs[0]!.op === 25);
  const capTxs = xferDirect.txs.filter((t) => t.ixs[0]!.op === 24);
  assert.equal(sealTxs.length, 5);
  assert.equal(capTxs.length, 42);
  assert.ok(sealTxs.every((t) => t.txVersion === "v1" && t.loadedAccountsDataSizeLimit === DEFAULT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT));
  assert.ok(capTxs.every((t) => t.txVersion === "v1" && t.loadedAccountsDataSizeLimit === DEFAULT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT));

  // Relayed fee-only: amount = contrib + kmax at both {6,960, 2.0} and {2,575, 1.0} rents
  for (const [recordRent, expectedKmax] of [[1_120_560n, 1_600_560n], [414_575n, 894_575n]] as const) {
    const kmax = maxRelayKLamports(recordRent, CAP_TX_CAPPED_T192);
    assert.equal(kmax, expectedKmax);
    const xferRelayed = buildPlan({
      programId, payer: relayer, recipient: float, kind: "transfer", relayed: true, recordRentLamports: recordRent,
      publicBin: makePublicBin(float, FLOAT_PER_ACTION_LAMPORTS + kmax, 0, note.nullifier),
      setupInput: new Uint8Array(64).fill(0x13),
      queries: [],
      capProofs,
      cappedQueries,
    });
    assert.equal(xferRelayed.kind, "transfer");

    // Out-of-range fee-only refused (G91), zero spend refused (G92)
    assert.throws(() => buildPlan({
      programId, payer: relayer, recipient: float, kind: "transfer", relayed: true, recordRentLamports: recordRent,
      publicBin: makePublicBin(float, FLOAT_PER_ACTION_LAMPORTS + kmax + 1n, 0, note.nullifier),
      setupInput: new Uint8Array(64).fill(0x13), queries: [], capProofs, cappedQueries,
    }), (e: unknown) => e instanceof PoolError && e.programCode === 191);
  }
  assert.throws(() => buildPlan({
    programId, payer, recipient: float, kind: "transfer",
    publicBin: makePublicBin(float, 0n, 0, note.nullifier),
    setupInput: new Uint8Array(64).fill(0x13), queries: [], capProofs, cappedQueries,
  }), (e: unknown) => e instanceof PoolError && e.programCode === 192);

  // 4. Every planned tx has an explicit CU limit >= measured max
  for (const tx of xferDirect.txs) {
    assert.ok(tx.cuLimit !== null && tx.cuLimit > 0, "explicit CU limit on every tx");
    for (const ix of tx.ixs) {
      const m = MEASURED_MAX_CU[ix.op];
      if (m !== undefined) assert.ok(tx.cuLimit >= m, `op ${ix.op}: limit ${tx.cuLimit} >= measured ${m}`);
    }
  }
  assert.equal(isComputeExceededError("Program failed to complete: exceeded CUs meter"), true);
  assert.equal(isComputeExceededError({ InstructionError: [0, "ComputationalBudgetExceeded"] }), true);
  assert.equal(isComputeExceededError("InsufficientFunds"), false);
  assert.equal(MAX_CU_LIMIT, 1_400_000);
});

test("recipient bytes <-> 16 limbs round-trip, txCap table, and session-after-approvals (DESIGN §6, §12)", () => {
  for (const fill of [0x00, 0xff, 0x5a]) {
    const raw = new Uint8Array(32).fill(fill);
    const limbs = recipientToLimbs(raw);
    assert.equal(limbs.length, 16);
    assert.deepEqual(limbsToRecipient(limbs), raw);
  }
  const key = Keypair.generate().publicKey.toBytes();
  assert.deepEqual(limbsToRecipient(recipientToLimbs(key)), key);
  assert.throws(() => limbsToRecipient(new Array(16).fill(65536)), (e: unknown) => e instanceof PoolError && e.programCode === 158);

  assert.equal(txCap(SUITE_T192_NC, QUERY_MODE_CAPPED), CAP_TX_CAPPED_T192);
  assert.equal(txCap(SUITE_T128_NC, QUERY_MODE_CAPPED), CAP_TX_CAPPED_T128);
  assert.equal(txCap(SUITE_T192_NC, QUERY_MODE_FULL), CAP_TX_FULL_T192);
  assert.equal(txCap(SUITE_T128_NC, QUERY_MODE_FULL), CAP_TX_FULL_T128);
  assert.equal(CONFIG_BYTES, 256);
  assert.equal(CONFIG_VERSION, 2);
  assert.equal(DEADLINE_MIN_SLOTS, 750);
  assert.equal(DEADLINE_MAX_SLOTS, 9000);
  assert.equal(STAKE_BYTES, 6728);
  assert.equal(SECURITY_LABEL, "192-bit proof math, 128-bit hash limit (SHA-256)");

  // session-after-approvals
  assert.throws(() => assertVaultApprovedBeforeSession(1, 2), (e: unknown) => e instanceof PoolError && e.code === "VAULT_APPROVALS_INCOMPLETE");
  assert.doesNotThrow(() => assertVaultApprovedBeforeSession(2, 2));
});

test("IDL matches 9728fe8 program (ops 23/24/25/63, op 55 5th acct, ops 40/41 RO slots, errors 187..192)", () => {
  const idlPath = new URL("../idl/redacted-pq-pool.codama.json", import.meta.url);
  const idl = JSON.parse(readFileSync(idlPath, "utf8")) as {
    program: {
      version: string;
      instructions: { name: string; accounts: { name: string; isWritable: boolean }[] }[];
      errors: { code: number; name: string }[];
    };
  };
  const ixMap = new Map(idl.program.instructions.map((ix) => [ix.name, ix]));
  assert.equal(ixMap.has("checkProofQuery"), false, "retired cached op 22 removed");
  for (const name of ["queryFull", "queryCapped", "sealCap", "setSessionDeadline"]) {
    assert.equal(ixMap.has(name), true, `${name} present in IDL`);
  }
  const append = ixMap.get("appendDeposit")!;
  assert.ok(append.accounts.some((a) => a.name === "float" && a.isWritable), "op 55 includes writable float");
  for (const name of ["finalizeSession", "payout"]) {
    const ix = ixMap.get(name)!;
    for (const slot of [2, 3, 4, 6]) assert.equal(ix.accounts[slot]!.isWritable, false, `${name} slot ${slot} RO`);
  }
  assert.equal(ixMap.get("attachProof")!.accounts[12]!.isWritable, false);
  assert.equal(ixMap.get("finalizeSession")!.accounts[12]!.isWritable, false);
  assert.equal(ixMap.get("payout")!.accounts[12]!.isWritable, true);
  assert.equal(ixMap.get("closeSession")!.accounts[12]!.isWritable, false);
  const codes = new Set(idl.program.errors.map((e) => e.code));
  for (const code of [187, 188, 189, 190, 191, 192]) assert.equal(codes.has(code), true, `error ${code} in IDL`);
});
