import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import {
  CROWD_UNIT, EXIT_COST_MAX_LAMPORTS, FLOAT_FEE_LAMPORTS, SPEND_ENABLED, spendEnabled, abandonExit, checkExitIntent, confirmDeposit, confirmExit,
  crowdFor, noteById, planCreditFromNote, planDepositNote, planExit, spendable, splitExit,
} from "../src/anon.ts";
import { hex, unhex } from "../src/bytes.ts";
import { DESTINATION_BELOW_RENT_TEXT, PoolError } from "../src/errors.ts";
import { EMPTY_ACCOUNT_RENT_LAMPORTS } from "../src/fees.ts";
import { depositLeaf } from "../src/instructions.ts";
import { nullifierPda, poolPda } from "../src/layout.ts";
import { noteFromSeed } from "../src/note.ts";
import { DESTINATION_IS_NULLIFIER_TEXT, DESTINATION_RESERVED_TEXT } from "../src/reserved.ts";
import { decryptStore, emptyPlaintext, encryptStore } from "../src/store.ts";

const wallet = new PublicKey(new Uint8Array(32).fill(1));
const relayer = new PublicKey(new Uint8Array(32).fill(2));
const vault = new PublicKey(new Uint8Array(32).fill(3));
const issuer = new PublicKey(new Uint8Array(32).fill(4));
const prog = new PublicKey(new Uint8Array(32).fill(7));
let counter = 0;
const random = (n: number) => new Uint8Array(n).fill(++counter);
const SOL = 1_000_000_000n;
const isCode = (code: string) => (e: unknown) => e instanceof PoolError && e.code === code;

test("spend switch: mainnet-beta, localnet and devnet true (mainnet since 2026-12-20), unknown fails closed", () => {
  assert.equal(SPEND_ENABLED["mainnet-beta"], true);
  assert.equal(SPEND_ENABLED.localnet, true);
  assert.equal(SPEND_ENABLED.devnet, true);
  assert.equal(spendEnabled("mainnet-beta"), true);
  assert.equal(spendEnabled("localnet"), true);
  assert.equal(spendEnabled("devnet"), true);
  assert.equal(spendEnabled(null), false);
  assert.equal(spendEnabled(undefined), false);
  assert.equal(spendEnabled("testnet"), false);
  assert.equal(FLOAT_FEE_LAMPORTS, 100_000n);
  assert.equal(CROWD_UNIT, "later notes");
});

const RENT = { recordRentLamports: 414_575n, emptyAccountRentLamports: 329_600n } as const;

test("split keeps change and refuses an exit the note cannot cover", () => {
  const s = splitExit(SOL, SOL / 2n, RENT);
  assert.equal(s.pubAmount, SOL / 2n + EXIT_COST_MAX_LAMPORTS + FLOAT_FEE_LAMPORTS);
  assert.equal(s.change + s.pubAmount, SOL);
  assert.equal(splitExit(SOL, SOL - 100_000n - EXIT_COST_MAX_LAMPORTS, RENT).change, 0n);
  assert.throws(() => splitExit(SOL, SOL, RENT), isCode("EXIT_TOO_BIG"));
  assert.throws(() => splitExit(SOL, 0n, RENT), isCode("BAD_EXIT"));
  assert.throws(
    () => splitExit(SOL, EMPTY_ACCOUNT_RENT_LAMPORTS - 1n, RENT),
    (e: unknown) => e instanceof PoolError && e.code === "DESTINATION_BELOW_RENT" && e.message === DESTINATION_BELOW_RENT_TEXT,
  );
  assert.equal(splitExit(SOL, EMPTY_ACCOUNT_RENT_LAMPORTS, RENT).toRecipient, EMPTY_ACCOUNT_RENT_LAMPORTS);
});

test("deposit note is in the file before any deposit, and its pre gives the op 53 leaf", async () => {
  const plain0 = emptyPlaintext(new Uint8Array(32).fill(9));
  const planned = planDepositNote(plain0, { lamports: SOL, level: "high", depositWallet: wallet, random });
  assert.equal(planned.plain.notes.length, 1);
  assert.equal(planned.note.state, "deposit-planned");
  assert.deepEqual(depositLeaf(planned.pre, SOL), planned.commitment);
  assert.throws(() => planDepositNote(plain0, { lamports: 9_999_999n, level: "low" }), isCode("MIN_DEPOSIT"));
  // The extra fields survive the encrypted file.
  const file = await encryptStore(planned.plain, "pw", { m: 32, t: 1, p: 1 });
  const back = await decryptStore(file, "pw");
  assert.equal(noteById(back, planned.note.id).level, "high");
  assert.deepEqual(noteById(back, planned.note.id).avoid, [hex(wallet.toBytes())]);
  assert.equal(spendable(back).length, 0);
});

test("crowd counts later notes from the confirmed index, with no ETA before two samples", () => {
  const p = planDepositNote(emptyPlaintext(new Uint8Array(32)), { lamports: SOL, level: "medium", random });
  const before = crowdFor(p.note, "medium", 40, []);
  assert.equal(before.since, null);
  const plain = confirmDeposit(p.plain, p.note.id, 30);
  assert.throws(() => confirmDeposit(plain, p.note.id, 31), isCode("BAD_NOTE_STATE"));
  const n = noteById(plain, p.note.id);
  const c = crowdFor(n, "medium", 36, [{ count: 30n, timeMs: 0 }]);
  assert.equal(c.since, 6n);
  assert.equal(c.status.remaining, 4n);
  assert.equal(c.status.etaMs, null);
  const r = crowdFor(n, "medium", 36, [{ count: 32n, timeMs: 0 }, { count: 36n, timeMs: 4000 }]);
  assert.equal(r.status.etaMs, 4000);
  assert.equal(crowdFor(n, "low", 30, []).status.met, true);
});

test("exit plans change first, pays the vault, and a relay can check the intent", () => {
  const p = planDepositNote(emptyPlaintext(new Uint8Array(32)), { lamports: SOL, level: "low", depositWallet: wallet, random });
  const plain = confirmDeposit(p.plain, p.note.id, 1);
  assert.throws(() => planExit(plain, { noteId: p.note.id, recipient: wallet, relayer, toRecipient: 1n, programId: prog }), isCode("RECIPIENT_IS_DEPOSITOR"));
  assert.throws(() => planExit(plain, { noteId: p.note.id, recipient: relayer, relayer, toRecipient: 1n, programId: prog }), isCode("RECIPIENT_IS_PAYER"));
  const ex = planExit(plain, { noteId: p.note.id, recipient: vault, relayer, toRecipient: SOL / 4n, programId: prog, random, ...RENT });
  assert.equal(noteById(ex.plain, p.note.id).state, "change-planned");
  const change = noteById(ex.plain, ex.changeId);
  // kmax at T192 capped (Freeze 2 P1b, lifecycle.rs): rent(33) + 5,000 x 96. Fallback uses 2,575 x 1.0 (414,575).
  assert.equal(EXIT_COST_MAX_LAMPORTS, 414_575n + 5_000n * 96n);
  assert.equal(BigInt(change.value), SOL - SOL / 4n - EXIT_COST_MAX_LAMPORTS - FLOAT_FEE_LAMPORTS);
  assert.equal(ex.intent.recipient, vault.toBase58());
  assert.deepEqual(ex.preOut, noteFromSeed(Uint8Array.from(Buffer.from(change.seedHex, "hex")), BigInt(change.value)).preBytes);
  assert.equal(JSON.stringify(ex.intent).includes(change.seedHex), false);
  assert.equal(JSON.stringify(ex.intent).includes(p.note.seedHex), false);
  checkExitIntent(ex.intent, relayer, { programId: prog, ...RENT });
  const belowRent = EMPTY_ACCOUNT_RENT_LAMPORTS - 1n;
  assert.throws(
    () => checkExitIntent({ ...ex.intent, toRecipient: belowRent.toString(), pubAmount: (belowRent + EXIT_COST_MAX_LAMPORTS + FLOAT_FEE_LAMPORTS).toString() }, relayer, { programId: prog, ...RENT }),
    (e: unknown) => e instanceof PoolError && e.code === "DESTINATION_BELOW_RENT" && e.message === DESTINATION_BELOW_RENT_TEXT,
  );
  checkExitIntent({ ...ex.intent, toRecipient: EMPTY_ACCOUNT_RENT_LAMPORTS.toString(), pubAmount: (EMPTY_ACCOUNT_RENT_LAMPORTS + EXIT_COST_MAX_LAMPORTS + FLOAT_FEE_LAMPORTS).toString() }, relayer, { programId: prog, ...RENT });
  assert.throws(() => checkExitIntent({ ...ex.intent, costMax: "1" }, relayer, { programId: prog, ...RENT }), isCode("BAD_INTENT"));
  assert.throws(() => checkExitIntent({ ...ex.intent, toRecipient: String(SOL / 4n + 1n) }, relayer, { programId: prog, ...RENT }), isCode("BAD_INTENT"));
  assert.throws(() => checkExitIntent({ ...ex.intent, recipient: "nope" }, relayer, { programId: prog, ...RENT }), isCode("BAD_INTENT"));
  assert.throws(() => checkExitIntent(ex.intent, issuer, { programId: prog, ...RENT }), isCode("BAD_INTENT"));
  assert.throws(() => planExit(ex.plain, { noteId: p.note.id, recipient: vault, relayer, toRecipient: 1n, programId: prog, ...RENT }), isCode("BAD_NOTE_STATE"));
  const done = confirmExit(ex.plain, p.note.id, ex.changeId, 5);
  assert.deepEqual(spendable(done).map((n) => n.id), [ex.changeId]);
  const undone = abandonExit(ex.plain, p.note.id, ex.changeId);
  assert.deepEqual(spendable(undone).map((n) => n.id), []);
  assert.ok(undone.notes.find(n => n.id === ex.changeId)?.seedHex === ex.plain.notes.find(n => n.id === ex.changeId)?.seedHex, "change retained");
});

test("a credit from a note is planned but not accepted yet", () => {
  const p = planDepositNote(emptyPlaintext(new Uint8Array(32)), { lamports: SOL, level: "low", random });
  const plain = confirmDeposit(p.plain, p.note.id, 1);
  const memo = `rq1:${"ab".repeat(32)}`;
  const c = planCreditFromNote(plain, { noteId: p.note.id, issuer, relayer, quoteLamports: 50_000_000n, memo, programId: prog, random, ...RENT });
  assert.equal(c.accepted, false);
  assert.equal(c.intent.memo, memo);
  assert.equal(c.intent.recipient, issuer.toBase58());
  assert.throws(() => planCreditFromNote(plain, { noteId: p.note.id, issuer, relayer, quoteLamports: 1n, memo: "rq1:xyz", programId: prog }), isCode("BAD_MEMO"));
});

test("B5-L3: planExit and checkExitIntent refuse reserved keys and the note's own nullifier PDA before proving", () => {
  const programId = new PublicKey(new Uint8Array(32).fill(7));
  const p = planDepositNote(emptyPlaintext(new Uint8Array(32)), { lamports: SOL, level: "low", depositWallet: wallet, random });
  const plain = confirmDeposit(p.plain, p.note.id, 1);
  const opened = noteFromSeed(unhex(p.note.seedHex), SOL);
  const ownNullifier = nullifierPda(programId, poolPda(programId), opened.nullifierHash).key;
  const reserved = new PublicKey("Sysvar1111111111111111111111111111111111111");
  const stakeConfig = new PublicKey("StakeConfig11111111111111111111111111111111");

  for (const bad of [reserved, stakeConfig]) {
    assert.throws(
      () => planExit(plain, { noteId: p.note.id, recipient: bad, relayer, toRecipient: SOL / 4n, programId, random }),
      (e: unknown) => e instanceof PoolError && e.code === "DESTINATION_RESERVED" && e.message === DESTINATION_RESERVED_TEXT,
    );
  }
  assert.throws(
    () => planExit(plain, { noteId: p.note.id, recipient: ownNullifier, relayer, toRecipient: SOL / 4n, programId, random }),
    (e: unknown) => e instanceof PoolError && e.code === "DESTINATION_IS_NULLIFIER" && e.message === DESTINATION_IS_NULLIFIER_TEXT,
  );

  // Normal exit with programId succeeds.
  const ex = planExit(plain, { noteId: p.note.id, recipient: vault, relayer, toRecipient: SOL / 4n, programId, random, ...RENT });
  checkExitIntent(ex.intent, relayer, { programId, nullifierHash: opened.nullifierHash, ...RENT });

  // checkExitIntent refuses reserved keys and own nullifier PDA.
  assert.throws(
    () => checkExitIntent({ ...ex.intent, recipient: reserved.toBase58() }, relayer, { programId, ...RENT }),
    (e: unknown) => e instanceof PoolError && e.code === "DESTINATION_RESERVED" && e.message === DESTINATION_RESERVED_TEXT,
  );
  assert.throws(
    () => checkExitIntent({ ...ex.intent, recipient: ownNullifier.toBase58() }, relayer, { programId, nullifierHash: opened.nullifierHash, ...RENT }),
    (e: unknown) => e instanceof PoolError && e.code === "DESTINATION_IS_NULLIFIER" && e.message === DESTINATION_IS_NULLIFIER_TEXT,
  );
});

test("D5-1: shared checkRecipient covers reserved key, pool program, own nullifier PDA, and rent floor across checkFresh, planExit, checkExitIntent, and CLI", async () => {
  const sdk = (await import("../src/index.ts")) as Record<string, any>;
  assert.equal(typeof sdk.checkRecipient, "function", "checkRecipient must be exported from pool-sdk");
  const programId = new PublicKey(new Uint8Array(32).fill(7));
  const p = planDepositNote(emptyPlaintext(new Uint8Array(32)), { lamports: SOL, level: "low", depositWallet: wallet, random });
  const plain = confirmDeposit(p.plain, p.note.id, 1);
  const note = noteById(plain, p.note.id);
  const opened = noteFromSeed(unhex(p.note.seedHex), SOL);
  const ownNullifier = nullifierPda(programId, poolPda(programId), opened.nullifierHash).key;
  const sysvarRent = new PublicKey("SysvarRent111111111111111111111111111111111");

  // Direct checkRecipient checks all four conditions.
  assert.throws(() => sdk.checkRecipient(sysvarRent, { programId }), isCode("DESTINATION_RESERVED"));
  assert.throws(() => sdk.checkRecipient(programId, { programId }), isCode("DESTINATION_IS_PROGRAM"));
  assert.throws(() => sdk.checkRecipient(ownNullifier, { programId, nullifierHash: opened.nullifierHash }), isCode("DESTINATION_IS_NULLIFIER"));
  assert.throws(() => sdk.checkRecipient(vault, { programId, toRecipient: EMPTY_ACCOUNT_RENT_LAMPORTS - 1n, emptyAccountRentLamports: RENT.emptyAccountRentLamports }), isCode("DESTINATION_BELOW_RENT"));
  sdk.checkRecipient(vault, { programId, nullifierHash: opened.nullifierHash, toRecipient: EMPTY_ACCOUNT_RENT_LAMPORTS, emptyAccountRentLamports: RENT.emptyAccountRentLamports });

  // checkFresh calls checkRecipient (reserved, pool program, own nullifier, rent floor).
  assert.throws(() => sdk.checkFresh(note, sysvarRent, relayer, { programId }), isCode("DESTINATION_RESERVED"));
  assert.throws(() => sdk.checkFresh(note, programId, relayer, { programId }), isCode("DESTINATION_IS_PROGRAM"));
  assert.throws(() => sdk.checkFresh(note, ownNullifier, relayer, { programId }), isCode("DESTINATION_IS_NULLIFIER"));
  assert.throws(() => sdk.checkFresh(note, vault, relayer, { programId, toRecipient: EMPTY_ACCOUNT_RENT_LAMPORTS - 1n, emptyAccountRentLamports: RENT.emptyAccountRentLamports }), isCode("DESTINATION_BELOW_RENT"));

  // planExit refuses pool program as well as reserved, own nullifier, and below-rent.
  assert.throws(() => planExit(plain, { noteId: p.note.id, recipient: programId, relayer, toRecipient: SOL / 4n, programId, random, ...RENT }), isCode("DESTINATION_IS_PROGRAM"));

  // checkExitIntent refuses pool program as well.
  const ex = planExit(plain, { noteId: p.note.id, recipient: vault, relayer, toRecipient: SOL / 4n, programId, random, ...RENT });
  assert.throws(() => checkExitIntent({ ...ex.intent, recipient: programId.toBase58() }, relayer, { programId, ...RENT }), isCode("DESTINATION_IS_PROGRAM"));

  // CLI anon-exit refuses reserved, pool program, own nullifier, and below-rent BEFORE writing store or intent.
  const files = new Map<string, Uint8Array>();
  const storeBytes = await encryptStore(plain, "pw", { m: 32, t: 1, p: 1 });
  files.set("/store", storeBytes);
  const writes: string[] = [];
  for (const [badRecipient, amt, code] of [
    [sysvarRent.toBase58(), String(SOL / 4n), "DESTINATION_RESERVED"],
    [programId.toBase58(), String(SOL / 4n), "DESTINATION_IS_PROGRAM"],
    [ownNullifier.toBase58(), String(SOL / 4n), "DESTINATION_IS_NULLIFIER"],
    [vault.toBase58(), String(EMPTY_ACCOUNT_RENT_LAMPORTS - 1n), "DESTINATION_BELOW_RENT"],
  ] as const) {
    const out: string[] = [];
    const deps = {
      stdout: (line: string) => out.push(line),
      stderr: (line: string) => out.push(line),
      readFile: (f: string) => { const b = files.get(f); if (!b) throw new Error("ENOENT"); return b; },
      writeFile: (f: string, b: Uint8Array) => { writes.push(f); files.set(f, b); },
      env: { POOL_PASSPHRASE: "pw" },
      randomBytes: random,
    };
    const rc = await sdk.runCli([
      "anon-exit", "--store", "/store", "--note", p.note.id, "--recipient", badRecipient,
      "--relayer", relayer.toBase58(), "--lamports", amt, "--program", programId.toBase58(),
      "--intent-out", "/intent", "--argon-m", "32", "--argon-t", "1", "--argon-p", "1",
      "--record-rent", "414575", "--empty-rent", "329600",
    ], deps);
    assert.equal(rc, 1, `CLI must fail with exit code 1 for ${code}`);
    const parsed = JSON.parse(out[0] ?? "{}") as { ok?: boolean; error?: { code?: string } };
    assert.equal(parsed.ok, false);
    assert.equal(parsed.error?.code, code);
  }
  assert.equal(writes.length, 0, "CLI must not write store or intent when recipient check refuses");
});

test("A6-L2 / D6-1 / B6-L1: programId is required everywhere checkRecipient runs, ExitIntent carries nullifierHash, and MCP forwards program", async () => {
  const sdk = (await import("../src/index.ts")) as Record<string, any>;
  const { argvOf, handler } = await import("../src/mcp.ts");
  const programId = new PublicKey(new Uint8Array(32).fill(7));
  const p = planDepositNote(emptyPlaintext(new Uint8Array(32)), { lamports: SOL, level: "low", depositWallet: wallet, random });
  const plain = confirmDeposit(p.plain, p.note.id, 1);
  const note = noteById(plain, p.note.id);
  const opened = noteFromSeed(unhex(p.note.seedHex), SOL);
  const ownNullifier = nullifierPda(programId, poolPda(programId), opened.nullifierHash).key;
  const memo = `rq1:${"ab".repeat(32)}`;

  // 1. Missing programId must throw CONFIG across checkRecipient, checkFresh, planExit, planCreditFromNote, checkExitIntent.
  assert.throws(() => sdk.checkRecipient(vault, {} as any), isCode("CONFIG"));
  assert.throws(() => sdk.checkRecipient(vault), isCode("CONFIG"));
  assert.throws(() => sdk.checkFresh(note, vault, relayer, {} as any), isCode("CONFIG"));
  assert.throws(() => planExit(plain, { noteId: p.note.id, recipient: vault, relayer, toRecipient: SOL / 4n, random } as any), isCode("CONFIG"));
  assert.throws(() => planCreditFromNote(plain, { noteId: p.note.id, issuer, relayer, quoteLamports: 50_000_000n, memo, random } as any), isCode("CONFIG"));
  // planCreditFromNote with programId refuses pool program and own nullifier PDA (D6-5 survivor #4).
  assert.throws(() => planCreditFromNote(plain, { noteId: p.note.id, issuer: programId, relayer, quoteLamports: 50_000_000n, memo, programId, random }), isCode("DESTINATION_IS_PROGRAM"));
  assert.throws(() => planCreditFromNote(plain, { noteId: p.note.id, issuer: ownNullifier, relayer, quoteLamports: 50_000_000n, memo, programId, random }), isCode("DESTINATION_IS_NULLIFIER"));

  // 2. ExitIntent carries nullifierHash; checkExitIntent requires programId and checks own-nullifier from intent itself.
  const ex = planExit(plain, { noteId: p.note.id, recipient: vault, relayer, toRecipient: SOL / 4n, programId, random, ...RENT });
  assert.equal((ex.intent as any).nullifierHash, hex(opened.nullifierHash));
  assert.throws(() => checkExitIntent(ex.intent, relayer, {} as any), isCode("CONFIG"));
  assert.throws(
    () => checkExitIntent({ ...ex.intent, recipient: ownNullifier.toBase58() }, relayer, { programId, ...RENT }),
    isCode("DESTINATION_IS_NULLIFIER"),
  );
  assert.throws(
    () => checkExitIntent({ ...ex.intent, nullifierHash: "" } as any, relayer, { programId, ...RENT }),
    isCode("BAD_INTENT"),
  );

  // 3. CLI anon-exit and anon-credit refuse when --program and env are both unset, with 0 writes.
  const files = new Map<string, Uint8Array>();
  files.set("/store", await encryptStore(plain, "pw", { m: 32, t: 1, p: 1 }));
  const writes: string[] = [];
  const mkDeps = (out: string[], env: Record<string, string> = { POOL_PASSPHRASE: "pw" }) => ({
    stdout: (line: string) => out.push(line),
    stderr: (line: string) => out.push(line),
    readFile: (f: string) => { const b = files.get(f); if (!b) throw new Error("ENOENT"); return b; },
    writeFile: (f: string, b: Uint8Array) => { writes.push(f); files.set(f, b); },
    env,
    randomBytes: random,
  });

  const outExitNoProg: string[] = [];
  const rcExitNoProg = await sdk.runCli([
    "anon-exit", "--store", "/store", "--note", p.note.id, "--recipient", programId.toBase58(),
    "--relayer", relayer.toBase58(), "--lamports", String(SOL / 4n), "--intent-out", "/intent",
    "--argon-m", "32", "--argon-t", "1", "--argon-p", "1",
  ], mkDeps(outExitNoProg));
  assert.equal(rcExitNoProg, 1);
  assert.equal(JSON.parse(outExitNoProg[0] ?? "{}").error?.code, "CONFIG");

  const outCredNoProg: string[] = [];
  const rcCredNoProg = await sdk.runCli([
    "anon-credit", "--store", "/store", "--note", p.note.id, "--issuer", programId.toBase58(),
    "--relayer", relayer.toBase58(), "--lamports", "50000000", "--memo", memo, "--intent-out", "/intent",
  ], mkDeps(outCredNoProg));
  assert.equal(rcCredNoProg, 1);
  assert.equal(JSON.parse(outCredNoProg[0] ?? "{}").error?.code, "CONFIG");

  // CLI anon-credit with --program refuses pool program and own nullifier PDA (D6-5 survivor #4).
  for (const [badIssuer, code] of [[programId.toBase58(), "DESTINATION_IS_PROGRAM"], [ownNullifier.toBase58(), "DESTINATION_IS_NULLIFIER"]] as const) {
    const outCredBad: string[] = [];
    const rc = await sdk.runCli([
      "anon-credit", "--store", "/store", "--note", p.note.id, "--issuer", badIssuer,
      "--relayer", relayer.toBase58(), "--lamports", "50000000", "--memo", memo,
      "--program", programId.toBase58(), "--intent-out", "/intent",
      "--record-rent", "414575", "--empty-rent", "329600",
    ], mkDeps(outCredBad));
    assert.equal(rc, 1);
    assert.equal(JSON.parse(outCredBad[0] ?? "{}").error?.code, code);
  }

  // 4. MCP argvOf forwards --program for both anon-exit and anon-credit, and handler refuses pool program with 0 writes.
  assert.ok(argvOf("anon-exit", { program: programId.toBase58() }).includes("--program"));
  assert.ok(argvOf("anon-credit", { program: programId.toBase58() }).includes("--program"));
  const h = handler((stdout) => ({
    stdout,
    stderr: () => {},
    readFile: (f: string) => { const b = files.get(f); if (!b) throw new Error("ENOENT"); return b; },
    writeFile: (f: string, b: Uint8Array) => { writes.push(f); files.set(f, b); },
    env: { POOL_PASSPHRASE: "pw" },
    randomBytes: random,
  }));
  const mcpRes = await h({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: {
      name: "pool_anon_exit",
      arguments: {
        store: "/store", note: p.note.id, recipient: programId.toBase58(), relayer: relayer.toBase58(),
        lamports: String(SOL / 4n), program: programId.toBase58(), "intent-out": "/intent",
        "argon-m": "32", "argon-t": "1", "argon-p": "1",
        "record-rent": "414575", "empty-rent": "329600",
      },
    },
  }) as any;
  assert.equal(mcpRes.result.isError, true);
  assert.equal(JSON.parse(mcpRes.result.content[0].text).error?.code, "DESTINATION_IS_PROGRAM");
  assert.equal(writes.length, 0, "neither CLI nor MCP may write store or intent on refusal");
});

test("noteFileBalance excludes on-chain spends and locally unavailable notes", async () => {
  const { noteFileBalance } = await import("../src/anon.ts");
  const seed = (byte: number) => new Uint8Array(32).fill(byte);
  const note = (byte: number, value: bigint, state?: "deposit-planned" | "change-planned" | "spent") => ({
    id: String(byte), seedHex: hex(seed(byte)), value: value.toString(), birthCount: "1", state,
  });
  const plain = { ...emptyPlaintext(seed(9)), notes: [
    note(1, 1n), note(2, 50n), note(3, 3n, "deposit-planned"),
    note(4, 4n, "change-planned"), note(5, 5n, "spent"), note(6, 0n), note(7, 8n),
  ] };
  const before = structuredClone(plain);
  const expectedHashes = [noteFromSeed(seed(1), 1n), noteFromSeed(seed(2), 50n), noteFromSeed(seed(7), 8n)]
    .map(({ nullifierHash }) => hex(nullifierHash));
  const reads: string[] = [];
  const balance = await noteFileBalance(plain, { isSpent: async (hash) => {
    reads.push(hex(hash));
    return hex(hash) === expectedHashes[1];
  } });
  assert.deepEqual(reads, expectedHashes);
  assert.deepEqual(balance, { lamports: 9n, notes: 2, spentOnChain: 1 });
  assert.deepEqual(plain, before);
  await assert.rejects(noteFileBalance(plain, { isSpent: async () => { throw new Error("offline"); } }), /offline/);
  assert.deepEqual(await noteFileBalance(emptyPlaintext(seed(9)), { isSpent: async () => assert.fail("unexpected read") }),
    { lamports: 0n, notes: 0, spentOnChain: 0 });
});

test("pool balance and pool_balance open the file locally and return the same relay-checked summary", async () => {
  const { runCli } = await import("../src/cli.ts");
  const { handler, tools } = await import("../src/mcp.ts");
  const enc = new TextEncoder();
  const file = "dust.poolnote1", passPath = "pass.txt", password = "test passphrase";
  const seeds = [new Uint8Array(32).fill(1), new Uint8Array(32).fill(2)];
  const plain = { ...emptyPlaintext(new Uint8Array(32).fill(9)), notes: seeds.map((seed, i) =>
    ({ id: String(i), seedHex: hex(seed), value: String(i + 1), birthCount: "1" })) };
  const sealed = await encryptStore(plain, password, { m: 32, t: 1, p: 1 });
  const keys = seeds.map((seed, i) => nullifierPda(prog, poolPda(prog), noteFromSeed(seed, BigInt(i + 1)).nullifierHash).key.toBase58());
  const onionUrl = `http://${"a".repeat(56)}.onion/`;
  const reads: string[] = [];
  let offline = false;
  const deps = {
    readFile: (p: string) => p === file ? sealed : p === passPath ? enc.encode(password) : assert.fail("unexpected file"),
    writeFile: () => assert.fail("balance must not write"), randomBytes: random, stderr: () => {},
    env: { POOL_RPC: "http://127.0.0.1:8899", POOL_PROGRAM: prog.toBase58() },
    spendEnv: { onionUrl, fetchImpl: (async (url, init) => {
      assert.equal(String(url), `${onionUrl}v1/rpc`);
      const call = JSON.parse(String(init?.body));
      assert.equal(call.method, "getAccountInfo");
      assert.equal(call.params[1].commitment, "finalized");
      assert.ok(keys.includes(call.params[0]));
      reads.push(call.params[0]);
      if (offline) return new Response(null, { status: 503 });
      const value = call.params[0] === keys[1] ? {
        owner: prog.toBase58(), executable: false, lamports: 1, data: [Buffer.from([2, ...new Uint8Array(32)]).toString("base64"), "base64"], rentEpoch: 0,
      } : null;
      return Response.json({ jsonrpc: "2.0", id: call.id, result: { context: { slot: 1 }, value } });
    }) as typeof fetch },
  };
  const expected = { lamports: "1", notes: 1, spentOnChain: 1 };
  let output = "";
  const cli = { ...deps, stdout: (line: string) => { output = line; } };
  const args = ["balance", "--file", file, "--passphrase-file", passPath];
  assert.equal(await runCli(args, cli), 0);
  assert.deepEqual(JSON.parse(output), expected);
  assert.ok(tools().some(({ name }) => name === "pool_balance"));
  const call = handler((stdout) => ({ ...deps, stdout }));
  const reply = await call({ jsonrpc: "2.0", id: 1, method: "tools/call", params: {
    name: "pool_balance", arguments: { file, program: prog.toBase58(), "passphrase-file": passPath, rpc: true },
  } });
  const result = reply?.result as { isError: boolean; content: { text: string }[] };
  assert.equal(result.isError, false);
  assert.deepEqual(JSON.parse(result.content[0]!.text), expected);
  assert.deepEqual(reads, [...keys, ...keys]);

  offline = true;
  assert.equal(await runCli(args, cli), 1);
  assert.equal(JSON.parse(output).error.code, "BALANCE_UNREAD");
  assert.equal(JSON.parse(output).lamports, undefined);
});
