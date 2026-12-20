import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import {
  CAP_TX_CAPPED_T192,
  DESTINATION_BELOW_RENT_TEXT,
  DISPLAY_EMPTY_ACCOUNT_RENT_LAMPORTS,
  DISPLAY_EXIT_COST_MAX_LAMPORTS,
  DISPLAY_MIN_RELAYED_EXIT_LAMPORTS,
  DISPLAY_NULLIFIER_RENT_LAMPORTS,
  FLOAT_FEE_LAMPORTS,
  FLOAT_PER_ACTION_LAMPORTS,
  PoolError,
  argvOf,
  buildPlan,
  checkExitIntent,
  checkRecipient,
  confirmDeposit,
  emptyPlaintext,
  encryptStore,
  exitCostMaxLamports,
  floatPda,
  maxRelayKLamports,
  minRelayedExitLamports,
  noteFromSeed,
  planDepositNote,
  planExit,
  recipientToLimbs,
  runCli,
  splitExit,
} from "../src/index.ts";

const RENTS = [
  { name: "6960x2", rent0: 1_781_760n, rent33: 2_241_120n, kmax: 2_721_120n, minExit: 4_602_880n },
  { name: "6960x1", rent0: 890_880n, rent33: 1_120_560n, kmax: 1_600_560n, minExit: 2_591_440n },
  { name: "2575x1", rent0: 329_600n, rent33: 414_575n, kmax: 894_575n, minExit: 1_324_175n },
] as const;

const SOL = 1_000_000_000n;
const prog = new PublicKey(new Uint8Array(32).fill(11));
const wallet = new PublicKey(new Uint8Array(32).fill(21));
const vault = new PublicKey(new Uint8Array(32).fill(31));
const relayer = new PublicKey(new Uint8Array(32).fill(41));
const random = (n: number) => new Uint8Array(n).fill(7);

function makePublicBin(recipient: PublicKey, pubAmount: bigint, pubSign: number, nullifier: readonly (number | bigint)[]): Uint8Array {
  const bin = new Uint8Array(49 * 8);
  const view = new DataView(bin.buffer);
  const set = (i: number, n: number | bigint) => view.setBigUint64(i * 8, BigInt(n), true);
  for (let i = 0; i < 9; i++) set(9 + i, nullifier[i] ?? 0);
  const limbs = recipientToLimbs(recipient.toBytes());
  for (let i = 0; i < 16; i++) set(18 + i, limbs[i]!);
  set(34, 1);
  let left = pubAmount;
  for (let j = 0; j < 4; j++) { set(44 + j, Number(left & 0xffffn)); left >>= 16n; }
  set(48, pubSign);
  return bin;
}

test("r16 L1: display fallbacks use 2,575 x 1.0 formula and error text describes formula without old numbers", () => {
  assert.equal(DISPLAY_EMPTY_ACCOUNT_RENT_LAMPORTS, 329_600n);
  assert.equal(DISPLAY_NULLIFIER_RENT_LAMPORTS, 414_575n);
  assert.equal(DISPLAY_EXIT_COST_MAX_LAMPORTS, 894_575n);
  assert.equal(DISPLAY_MIN_RELAYED_EXIT_LAMPORTS, 1_324_175n);
  assert.doesNotMatch(DESTINATION_BELOW_RENT_TEXT, /0\.00089088|2,591,440|0\.00160056/);
});

for (const r of RENTS) {
  test(`r16 L1 [${r.name}]: fees, splitExit, checkRecipient, planExit, checkExitIntent honor live rent`, () => {
    assert.equal(maxRelayKLamports(r.rent33, CAP_TX_CAPPED_T192), r.kmax);
    assert.equal(exitCostMaxLamports(r.rent33), r.kmax);
    assert.equal(minRelayedExitLamports(FLOAT_PER_ACTION_LAMPORTS, { recordRentLamports: r.rent33, emptyAccountRentLamports: r.rent0 }), r.minExit);

    // splitExit: rejects below live rent(0), accepts at live rent(0), uses live kmax
    assert.throws(
      () => splitExit(SOL, r.rent0 - 1n, { recordRentLamports: r.rent33, emptyAccountRentLamports: r.rent0 }),
      (e: unknown) => e instanceof PoolError && e.code === "DESTINATION_BELOW_RENT",
    );
    const s = splitExit(SOL, r.rent0, { recordRentLamports: r.rent33, emptyAccountRentLamports: r.rent0 });
    assert.equal(s.costMax, r.kmax);
    assert.equal(s.pubAmount, r.rent0 + r.kmax + FLOAT_FEE_LAMPORTS);
    assert.equal(s.pubAmount, r.minExit);
    assert.equal(s.change, SOL - r.minExit);

    // checkRecipient: enforces live rent(0) floor
    assert.throws(
      () => checkRecipient(vault, { programId: prog, toRecipient: r.rent0 - 1n, emptyAccountRentLamports: r.rent0 }),
      (e: unknown) => e instanceof PoolError && e.code === "DESTINATION_BELOW_RENT",
    );
    checkRecipient(vault, { programId: prog, toRecipient: r.rent0, emptyAccountRentLamports: r.rent0 });

    // planExit + checkExitIntent: live rent(33) and rent(0)
    const dep = planDepositNote(emptyPlaintext(new Uint8Array(32).fill(3)), { lamports: SOL, level: "low", depositWallet: wallet, random });
    const plain = confirmDeposit(dep.plain, dep.note.id, 1);
    const ex = planExit(plain, {
      noteId: dep.note.id, recipient: vault, relayer, toRecipient: r.rent0, programId: prog, random,
      recordRentLamports: r.rent33, emptyAccountRentLamports: r.rent0,
    });
    assert.equal(ex.split.costMax, r.kmax);
    assert.equal(ex.intent.costMax, r.kmax.toString());
    checkExitIntent(ex.intent, relayer, { programId: prog, recordRentLamports: r.rent33, emptyAccountRentLamports: r.rent0 });
    // Mismatched rent(33) is refused by checkExitIntent
    const otherRent33 = r.rent33 === 414_575n ? 1_120_560n : 414_575n;
    assert.throws(
      () => checkExitIntent(ex.intent, relayer, { programId: prog, recordRentLamports: otherRent33, emptyAccountRentLamports: r.rent0 }),
      (e: unknown) => e instanceof PoolError && e.code === "BAD_INTENT",
    );
  });

  test(`r16 L1 [${r.name}]: buildPlan fee-only relayed transfer upper bound uses live rent(33)`, () => {
    const float = floatPda(prog);
    const note = noteFromSeed(new Uint8Array(32).fill(5), SOL);
    const capProofs = Array.from({ length: 5 }, () => new Uint8Array(32).fill(1));
    const cappedQueries = Array.from({ length: 42 }, () => new Uint8Array(64).fill(2));
    const maxAllowed = FLOAT_PER_ACTION_LAMPORTS + r.kmax;
    const ok = buildPlan({
      programId: prog, payer: relayer, recipient: float, kind: "transfer", relayed: true,
      recordRentLamports: r.rent33,
      publicBin: makePublicBin(float, maxAllowed, 0, note.nullifier),
      setupInput: new Uint8Array(64).fill(0x21),
      queries: [], capProofs, cappedQueries,
    });
    assert.equal(ok.kind, "transfer");
    assert.throws(() => buildPlan({
      programId: prog, payer: relayer, recipient: float, kind: "transfer", relayed: true,
      recordRentLamports: r.rent33,
      publicBin: makePublicBin(float, maxAllowed + 1n, 0, note.nullifier),
      setupInput: new Uint8Array(64).fill(0x21),
      queries: [], capProofs, cappedQueries,
    }), (e: unknown) => e instanceof PoolError && e.code === "FEE_ONLY_RANGE");
  });

  test(`r16 L1 [${r.name}]: CLI and MCP anon-exit honor --record-rent and --empty-rent`, async () => {
    const dep = planDepositNote(emptyPlaintext(new Uint8Array(32).fill(6)), { lamports: SOL, level: "low", depositWallet: wallet, random });
    const plain = confirmDeposit(dep.plain, dep.note.id, 1);
    const files: Record<string, Uint8Array> = {
      "/s": await encryptStore(plain, "pw", { m: 32, t: 1, p: 1 }),
      "/acct": new TextEncoder().encode("null"),
    };
    const run = async (argv: string[]) => {
      let out = "";
      const code = await runCli(argv, {
        stdout: (l) => { out = l; }, stderr: () => {}, env: { POOL_PASSPHRASE: "pw" },
        readFile: (p) => { if (!files[p]) throw new Error(`missing ${p}`); return files[p]!; },
        writeFile: (p, d) => { files[p] = d; },
        randomBytes: random,
      });
      return { code, body: JSON.parse(out) };
    };
    // Via MCP argvOf -> runCli: below live rent(0) refused
    const badArgv = argvOf("anon-exit", {
      store: "/s", note: dep.note.id, recipient: vault.toBase58(), "recipient-account-file": "/acct",
      relayer: relayer.toBase58(), lamports: (r.rent0 - 1n).toString(), program: prog.toBase58(),
      "intent-out": "/i", "record-rent": r.rent33.toString(), "empty-rent": r.rent0.toString(),
    });
    const bad = await run(badArgv);
    assert.equal(bad.code, 1);
    assert.equal(bad.body.error.code, "DESTINATION_BELOW_RENT");

    // At live rent(0) accepted with live kmax
    const okArgv = argvOf("anon-exit", {
      store: "/s", note: dep.note.id, recipient: vault.toBase58(), "recipient-account-file": "/acct",
      relayer: relayer.toBase58(), lamports: r.rent0.toString(), program: prog.toBase58(),
      "intent-out": "/i", "record-rent": r.rent33.toString(), "empty-rent": r.rent0.toString(),
    });
    const ok = await run(okArgv);
    assert.equal(ok.code, 0, JSON.stringify(ok.body));
    assert.equal(ok.body.split.costMax, r.kmax.toString());
    assert.equal(ok.body.split.change, (SOL - r.minExit).toString());
  });

  test(`r16 L1 [${r.name}]: CLI and MCP anon-exit/anon-credit read live rent from --rpc and refuse when both flags and --rpc are omitted`, async () => {
    const dep = planDepositNote(emptyPlaintext(new Uint8Array(32).fill(8)), { lamports: SOL, level: "low", depositWallet: wallet, random });
    const plain = confirmDeposit(dep.plain, dep.note.id, 1);
    const storeBytes = await encryptStore(plain, "pw", { m: 32, t: 1, p: 1 });
    const runWith = async (argv: string[], rpcMap?: Record<number, number>) => {
      const files: Record<string, Uint8Array> = {
        "/s": storeBytes,
        "/acct": new TextEncoder().encode("null"),
      };
      const writes: string[] = [];
      let out = "";
      const code = await runCli(argv, {
        stdout: (l) => { out = l; }, stderr: () => {}, env: { POOL_PASSPHRASE: "pw" },
        readFile: (p) => { if (!files[p]) throw new Error(`missing ${p}`); return files[p]!; },
        writeFile: (p, d) => { writes.push(p); files[p] = d; },
        randomBytes: random,
        ...(rpcMap ? {
          rpc: () => async (method: string, params: unknown[]) => {
            if (method === "getMinimumBalanceForRentExemption") return rpcMap[Number(params[0])];
            throw new Error(`unexpected ${method}`);
          },
        } : {}),
      });
      return { code, body: JSON.parse(out), writes };
    };

    // Omitting both flags and --rpc is refused with NEED_RENT and 0 writes
    const noRent = await runWith(argvOf("anon-exit", {
      store: "/s", note: dep.note.id, recipient: vault.toBase58(), "recipient-account-file": "/acct",
      relayer: relayer.toBase58(), lamports: r.rent0.toString(), program: prog.toBase58(),
      "intent-out": "/i",
    }));
    assert.equal(noRent.code, 1);
    assert.equal(noRent.body.error.code, "NEED_RENT");
    assert.equal(noRent.writes.length, 0);

    // Passing --rpc reads live rent(33) and rent(0) from RPC via MCP argvOf -> runCli
    const viaRpc = await runWith(argvOf("anon-exit", {
      store: "/s", note: dep.note.id, recipient: vault.toBase58(), "recipient-account-file": "/acct",
      relayer: relayer.toBase58(), lamports: r.rent0.toString(), program: prog.toBase58(),
      "intent-out": "/i", rpc: "http://127.0.0.1:8899",
    }), { 0: Number(r.rent0), 33: Number(r.rent33) });
    assert.equal(viaRpc.code, 0, JSON.stringify(viaRpc.body));
    assert.equal(viaRpc.body.split.costMax, r.kmax.toString());
    assert.equal(viaRpc.body.split.change, (SOL - r.minExit).toString());

    // Passing --rpc that returns 0 is refused with NEED_RENT and 0 writes
    const zeroRpc = await runWith(argvOf("anon-exit", {
      store: "/s", note: dep.note.id, recipient: vault.toBase58(), "recipient-account-file": "/acct",
      relayer: relayer.toBase58(), lamports: r.rent0.toString(), program: prog.toBase58(),
      "intent-out": "/i", rpc: "http://127.0.0.1:8899",
    }), { 0: 0, 33: 0 });
    assert.equal(zeroRpc.code, 1);
    assert.equal(zeroRpc.body.error.code, "NEED_RENT");
    assert.equal(zeroRpc.writes.length, 0);

    // anon-credit via --rpc also reads live rent
    const credRpc = await runWith(argvOf("anon-credit", {
      store: "/s", note: dep.note.id, issuer: vault.toBase58(), relayer: relayer.toBase58(),
      lamports: r.rent0.toString(), memo: `rq1:${"ab".repeat(32)}`, program: prog.toBase58(),
      "intent-out": "/c", rpc: "http://127.0.0.1:8899",
    }), { 0: Number(r.rent0), 33: Number(r.rent33) });
    assert.equal(credRpc.code, 0, JSON.stringify(credRpc.body));
    assert.equal(credRpc.body.split.costMax, r.kmax.toString());
  });
}

test("r16 L1: omitted or non-positive rent is refused on all money-deciding pool-sdk functions", () => {
  const isNeedRent = (e: unknown) => e instanceof PoolError && e.code === "NEED_RENT";
  assert.throws(() => splitExit(SOL, 500_000_000n), isNeedRent);
  assert.throws(() => splitExit(SOL, 500_000_000n, { recordRentLamports: 414_575n }), isNeedRent);
  assert.throws(() => splitExit(SOL, 500_000_000n, { emptyAccountRentLamports: 329_600n }), isNeedRent);
  assert.throws(() => splitExit(SOL, 500_000_000n, { recordRentLamports: 0n, emptyAccountRentLamports: 329_600n }), isNeedRent);
  assert.throws(() => checkRecipient(vault, { programId: prog, toRecipient: 500_000_000n }), isNeedRent);
  assert.throws(() => checkRecipient(vault, { programId: prog, toRecipient: 500_000_000n, emptyAccountRentLamports: 0n }), isNeedRent);

  const dep = planDepositNote(emptyPlaintext(new Uint8Array(32).fill(9)), { lamports: SOL, level: "low", depositWallet: wallet, random });
  const plain = confirmDeposit(dep.plain, dep.note.id, 1);
  assert.throws(() => planExit(plain, { noteId: dep.note.id, recipient: vault, relayer, toRecipient: 500_000_000n, programId: prog, random }), isNeedRent);

  const ex = planExit(plain, {
    noteId: dep.note.id, recipient: vault, relayer, toRecipient: 500_000_000n, programId: prog, random,
    recordRentLamports: 2_241_120n, emptyAccountRentLamports: 1_781_760n,
  });
  assert.throws(() => checkExitIntent(ex.intent, relayer, { programId: prog }), isNeedRent);
  assert.throws(() => checkExitIntent(ex.intent, relayer, { programId: prog, recordRentLamports: 2_241_120n }), isNeedRent);
  assert.throws(() => checkExitIntent(ex.intent, relayer, { programId: prog, emptyAccountRentLamports: 1_781_760n }), isNeedRent);

  const float = floatPda(prog);
  const note = noteFromSeed(new Uint8Array(32).fill(5), SOL);
  const capProofs = Array.from({ length: 5 }, () => new Uint8Array(32).fill(1));
  const cappedQueries = Array.from({ length: 42 }, () => new Uint8Array(64).fill(2));
  assert.throws(() => buildPlan({
    programId: prog, payer: relayer, recipient: float, kind: "transfer", relayed: true,
    publicBin: makePublicBin(float, FLOAT_PER_ACTION_LAMPORTS + 1_000_000n, 0, note.nullifier),
    setupInput: new Uint8Array(64).fill(0x21),
    queries: [], capProofs, cappedQueries,
  }), isNeedRent);
});
