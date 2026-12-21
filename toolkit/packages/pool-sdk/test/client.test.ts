import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PublicKey } from "@solana/web3.js";
import { argon2id } from "../src/argon2.ts";
import { digestBytes, hex, redact, sha256Bytes, unhex } from "../src/bytes.ts";
import { uploadStatement } from "../src/relay-plan.ts";
import { runCli, type CliDeps } from "../src/cli.ts";
import { errorFromCustom, errorFromProgram, PoolError } from "../src/errors.ts";
import { frameQuery, serializedLength } from "../src/instructions.ts";
import { LATE_ATTACH_OFF, META_ATTACHED_OFF, PACKET_DATA_SIZE, QUERIES_T192, SESSION_BYTES, SESSION_IX_BYTES, TX_COUNT_OFF, floatPda, growSteps, nullifierPda, poolPda, rolePda, roleSize } from "../src/layout.ts";
import { LOST_RACE_TEXT, lostRaceError, lostRaceOf, reclaimIxFor } from "../src/race.ts";
import { ACK_KEY, ACK_TEXT, argvOf, handler, tools } from "../src/mcp.ts";
import { mnemonicToSeed, seedToMnemonic } from "../src/mnemonic.ts";
import { noteFromSeed } from "../src/note.ts";
import { NoteTree } from "../src/notetree.ts";
import { buildDeposit, buildPlan } from "../src/plan.ts";
import { LOW_LEVEL_TEXT, depositsSince, privacyStatus, readNoteCount } from "../src/privacy.ts";
import { PIECE_LAMPORTS, PIECE_TEXT, splitPieces } from "../src/pieces.ts";
import { LIVE_ROOT_SUPPORTED, POOL_SPEND_PROVER_SHA256, encodeProveRequest, loadWasmFromBytes, proveInWorker, proveNode, proveWithExports, proverSha256 } from "../src/prover.ts";
import { confirmTx, decodeSession, encodeSession, instructionFromRecord, opsOf, readyTxs } from "../src/session.ts";
import { addNote, decryptStore, emptyPlaintext, encryptStore } from "../src/store.ts";
import { RELAY_BUCKET_BYTES, unpadUpload } from "../src/relay.ts";
import { planDigest } from "../src/review.ts";
import { cappedFiles, patchProofRoot } from "./capped-fixture.ts";
import { encodeSnapshot } from "../src/index.ts";

const programId = new PublicKey(new Uint8Array(32).fill(0x9e));
const payer = new PublicKey(new Uint8Array(32).fill(3));
const fresh = new PublicKey(new Uint8Array(32).fill(4));

function publicBin(recipient: PublicKey, amount: bigint, sign: number, nullifier: number[]): Uint8Array {
  const bin = new Uint8Array(49 * 8);
  const view = new DataView(bin.buffer);
  const set = (i: number, n: number) => view.setBigUint64(i * 8, BigInt(n), true);
  for (let i = 0; i < 9; i++) set(9 + i, nullifier[i] ?? 0);
  const raw = recipient.toBytes();
  for (let i = 0; i < 16; i++) set(18 + i, raw[i * 2]! | (raw[i * 2 + 1]! << 8));
  set(34, 1);
  let left = amount;
  for (let j = 0; j < 4; j++) { set(44 + j, Number(left & 0xffffn)); left >>= 16n; }
  set(48, sign);
  return bin;
}

function fixture(kind: "shield" | "withdraw" | "topup" | "transfer", recipient: PublicKey, amount: bigint, sign: number) {
  const note = noteFromSeed(new Uint8Array(32).fill(0x11), 1_000_000_000n);
  return {
    note,
    input: {
      programId, payer, recipient, kind,
      publicBin: publicBin(recipient, amount, sign, note.nullifier),
      setupInput: new Uint8Array(64).fill(7),
      queries: Array.from({ length: QUERIES_T192 }, () => new Uint8Array([9, 8, 7])),
      noteNullifierHash: note.nullifierHash,
    },
  };
}

test("argon2id matches the RFC 9106 section 5.3 tag", () => {
  const tag = argon2id(new Uint8Array(32).fill(1), new Uint8Array(16).fill(2), { m: 32, t: 3, p: 4, tagLength: 32 }, new Uint8Array(8).fill(3), new Uint8Array(12).fill(4));
  assert.equal(hex(tag), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
});

test("mnemonic roundtrip does not depend on a wallet key", () => {
  const seed = new Uint8Array(32).fill(0x11);
  const back = mnemonicToSeed(seedToMnemonic(seed));
  if (hex(back) !== hex(seed)) throw new Error("mnemonic roundtrip failed");
  assert.throws(() => mnemonicToSeed("not-a-word " + seedToMnemonic(seed).split(" ").slice(1).join(" ")), /English list/);
});

test("redact hides a word run and a 32-byte hex", () => {
  assert.equal(redact("alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima"), "[redacted-phrase]");
  assert.equal(redact("ab".repeat(32)), "[redacted-32]");
});

test("custom 146 is the short float, and 1, 20, 30, 144, 158 stay distinct", () => {
  const short = errorFromCustom(146);
  assert.equal(short.code, "FLOAT_SHORT");
  assert.match(short.message, /few minutes/);
  assert.equal(short.toJSON().programCode, 146);
  assert.equal(errorFromCustom(1).code, "VERIFY_REJECT");
  assert.equal(errorFromCustom(20).code, "QUERY_REJECT");
  assert.equal(errorFromCustom(30).code, "SETUP_REJECT");
  assert.match(errorFromCustom(144).message, /guard 44/);
  assert.match(errorFromCustom(144).message, /create_program_address/);
  assert.equal(errorFromCustom(158).code, "BAD_PUB_AMOUNT");
  assert.equal(errorFromCustom(159).code, "TOPUP_RECIPIENT");
  assert.equal(errorFromCustom(160).code, "BAD_DEPOSIT");
  assert.equal(errorFromCustom(161).code, "BAD_NOTETREE");
  assert.equal(errorFromCustom(162).code, "VALUE_CAP");
  assert.equal(errorFromCustom(163).code, "TREE_FULL");
  assert.equal(errorFromCustom(164).code, "UNKNOWN_ROOT");
  assert.equal(errorFromCustom(169).code, "NOT_FINALIZED", "guard 69 has its own words since round 5 (reviewer S2 L1)");
  assert.equal(errorFromCustom(187).code, "SEALED");
  assert.equal(errorFromCustom(190).code, "FEE_ONLY_ACCOUNT");
  assert.equal(errorFromCustom(192).code, "ZERO_SPEND");
  assert.equal(errorFromCustom(193).code, "BORN_PAID");
  assert.equal(errorFromCustom(195).code, "EXIT_BELOW_RENT");
  assert.equal(errorFromCustom(183).code, "RETIRED_GUARD", "guard 83 was removed in pool 990df24 (named retired since round 5)");
  assert.equal(errorFromCustom(194).code, "NEXT_TREE_MISSING", "guard 94 is back in V7 7.8 (c0551f4): the next tree must be open");
  assert.equal(errorFromCustom(196).code, "PAUSED");
  assert.equal(errorFromCustom(197).code, "PAUSE_REFUSED");
  assert.equal(errorFromCustom(198).code, "FEE_DEST");
  assert.equal(errorFromProgram({ InstructionError: [3, { Custom: 146 }] }).code, "FLOAT_SHORT");
  assert.equal(errorFromProgram("InsufficientFunds").code, "INSUFFICIENT_FUNDS");
});

test("privacy ETA is null until two increasing snapshots", () => {
  const pool = new Uint8Array(96);
  new DataView(pool.buffer).setBigUint64(84, 25n, true);
  assert.equal(readNoteCount(pool), 25n);
  const one = privacyStatus("medium", 4n, [{ count: 25n, timeMs: 1_000 }]);
  assert.equal(one.etaMs, null);
  assert.equal(one.remaining, 6n);
  const flat = privacyStatus("high", 0n, [{ count: 25n, timeMs: 1_000 }, { count: 25n, timeMs: 2_000 }]);
  assert.equal(flat.etaMs, null);
  const moving = privacyStatus("low", 0n, [{ count: 10n, timeMs: 0 }, { count: 12n, timeMs: 1_000 }]);
  assert.equal(moving.threshold, 0);
  assert.equal(moving.etaMs, 0);
  const ultra = privacyStatus("ultra", 0n, [{ count: 0n, timeMs: 0 }, { count: 1n, timeMs: 1_000 }]);
  assert.equal(ultra.remaining, 200n);
  assert.equal(ultra.etaMs, 200_000);
  assert.throws(() => depositsSince(readNoteCount(pool), 30n), (e: unknown) => e instanceof PoolError && e.code === "NOTE_COUNT_REGRESSED");
});

test("depositsSince refuses a regressed counter", () => {
  assert.throws(() => readNoteCount(new Uint8Array(10)), (e: unknown) => e instanceof PoolError && e.code === "BAD_POOL_STATE");
});

test("plan follows the harness order, fits in a packet, and warns", () => {
  const withdraw = buildPlan(fixture("withdraw", fresh, 500_000n, 0).input);
  assert.equal(withdraw.protocolFeeLamports, 0);
  assert.equal(withdraw.warnings.length, 0);
  const ops = opsOf(withdraw);
  let at = 0;
  const take = (op: number, n: number) => { for (let i = 0; i < n; i++) assert.equal(ops[at++], op); };
  const createsBefore = growSteps(roleSize("query")) + growSteps(roleSize("session")) + growSteps(64) + growSteps(roleSize("progress")) + growSteps(roleSize("output"));
  take(43, createsBefore);
  while (ops[at] === 46) at++;
  for (let stage = 0; stage < 8; stage++) take(30 + stage, 1);
  take(39, 1);
  // Freeze 2 P1a: no cache role (role 4 is retired); full-path uses op 23.
  for (let q = 0; q < QUERIES_T192; q++) {
    assert.equal(ops[at], 46);
    while (ops[at] === 46) at++;
    take(23, 1);
  }
  take(40, 1); take(41, 1); take(42, 1);
  assert.equal(at, ops.length);
  const byOp = (op: number) => withdraw.txs.flatMap((tx) => tx.ixs).find((ix) => ix.op === op)!;
  assert.equal(byOp(40).accounts.length, 15, "14 accounts and the instructions sysvar (be7608c note_tx)");
  assert.equal(byOp(40).accounts[12]!.isWritable, false);
  assert.equal(byOp(41).accounts[12]!.isWritable, true);
  assert.equal(byOp(41).accounts[13]!.isWritable, false);
  // Freeze 2 F3b: ops 40/41 send unused role slots 2, 3, 4, 6 read-only; session (5) and stake (7) writable.
  for (const op of [40, 41]) {
    const ix = byOp(op);
    for (const slot of [2, 3, 4, 6]) assert.equal(ix.accounts[slot]!.isWritable, false, `op ${op} slot ${slot} RO`);
    for (const slot of [5, 7]) assert.equal(ix.accounts[slot]!.isWritable, true, `op ${op} slot ${slot} W`);
  }
  assert.ok(!ops.includes(48));
  for (const tx of withdraw.txs) {
    const ixs = tx.ixs.map((row) => instructionFromRecord(programId, row));
    assert.ok(serializedLength(ixs) <= PACKET_DATA_SIZE);
  }
  const wave2 = withdraw.txs.filter((tx) => tx.wave === 2).map((tx) => tx.lane);
  assert.deepEqual([...new Set(wave2)].sort(), [0, 1, 2]);
  assert.throws(() => buildPlan(fixture("withdraw", payer, 500_000n, 0).input), (e: unknown) => e instanceof PoolError && e.code === "RECIPIENT_IS_PAYER");
  const forced = buildPlan({ ...fixture("withdraw", payer, 500_000n, 0).input, allowPayerRecipient: true });
  assert.equal(forced.warnings[0]!.code, "RECIPIENT_IS_PAYER");
  const top = buildPlan(fixture("topup", payer, 5n, 1).input);
  assert.equal(top.warnings[0]!.code, "TOPUP_RECIPIENT_IS_PAYER");
  assert.throws(() => buildPlan(fixture("shield", fresh, 5n, 1).input), (e: unknown) => e instanceof PoolError && e.code === "SHIELD_IS_DEPOSIT");
  const float = floatPda(programId);
  const transfer = buildPlan(fixture("transfer", float, 100_000n, 0).input);
  assert.equal(transfer.warnings[0]!.code, "PRIVATE_TRANSFER_RECIPIENT_PUBLIC");
  assert.throws(() => buildPlan(fixture("transfer", fresh, 0n, 0).input), (e: unknown) => e instanceof PoolError && e.code === "FEE_ONLY_ACCOUNT");
  assert.throws(() => buildPlan({ ...fixture("withdraw", fresh, 500_000n, 0).input, noteNullifierHash: new Uint8Array(32).fill(1) }), (e: unknown) => e instanceof PoolError && e.code === "PROOF_NULLIFIER_MISMATCH");
  const frame = frameQuery(new Uint8Array([1, 2]));
  assert.equal(frame.length, 4804);
  assert.equal(new DataView(frame.buffer).getUint32(0, true), 2);
});

test("op 43 session birth declares the nullifier (G17): 145 bytes, the nullifier PDA as account 8, every grow the same", () => {
  const { input, note } = fixture("withdraw", fresh, 500_000n, 0);
  const plan = buildPlan(input);
  const births = plan.txs.flatMap((tx) => tx.ixs).filter((ix) => ix.op === 43 && Buffer.from(ix.dataB64, "base64")[33] === 3);
  assert.equal(births.length, growSteps(SESSION_BYTES));
  assert.equal(SESSION_IX_BYTES, 145);
  const nfKey = nullifierPda(programId, poolPda(programId), note.nullifierHash).key.toBase58();
  for (const ix of births) {
    const d = Buffer.from(ix.dataB64, "base64");
    assert.equal(d.length, 145);
    assert.equal(hex(d.subarray(113, 145)), hex(note.nullifierHash), "the nfhash is data[33..65] of ops 39-45");
    assert.equal(ix.accounts.length, 10, "9 accounts plus the instructions sysvar");
    assert.deepEqual(ix.accounts[8], { pubkey: nfKey, isSigner: false, isWritable: false });
    assert.equal(ix.accounts[9]!.pubkey, "Sysvar1nstructions1111111111111111111111111");
    assert.equal(ix.dataB64, births[0]!.dataB64);
  }
  assert.equal(LATE_ATTACH_OFF, TX_COUNT_OFF + 2);
});

test("lost race (G17-G19): a note paid by another session: attach first, then op 45 with the session's own hash returns the stake", () => {
  const { input, note } = fixture("withdraw", fresh, 500_000n, 0);
  const plan = buildPlan(input);
  const mine = rolePda(programId, payer, unhex(plan.digestHex), "session").key;
  const tomb = (status: number, who: PublicKey) => ({ owner: programId, data: Buffer.concat([Buffer.from([status]), who.toBuffer()]) });
  const session = (late: number, attached = 0, size = SESSION_BYTES) => { const d = Buffer.alloc(size); if (size === SESSION_BYTES) { d[LATE_ATTACH_OFF] = late; d[META_ATTACHED_OFF] = attached; } return { owner: programId, data: d }; };
  assert.equal(lostRaceOf(plan, null, session(0)), null, "no tombstone");
  assert.equal(lostRaceOf(plan, tomb(2, mine), session(0)), null, "this session paid it");
  assert.equal(lostRaceOf(plan, { ...tomb(2, fresh), owner: fresh }, session(0)), null, "not the program's account");
  assert.deepEqual(lostRaceOf(plan, tomb(2, fresh), session(0)), { born: true, attached: false, stakeBack: true }, "attach first, then reclaim");
  assert.deepEqual(lostRaceOf(plan, tomb(2, fresh), session(0, 1)), { born: true, attached: true, stakeBack: true });
  assert.deepEqual(lostRaceOf(plan, tomb(2, fresh), session(1)), { born: true, attached: false, stakeBack: false }, "born after the payout");
  assert.deepEqual(lostRaceOf(plan, tomb(2, fresh), session(0, 0, 10240)), { born: true, attached: false, stakeBack: false }, "partial session");
  assert.deepEqual(lostRaceOf(plan, tomb(2, fresh), null), { born: false, attached: false, stakeBack: false });
  const paid = { ...plan, txs: plan.txs.map((t) => t.ixs.some((ix) => ix.op === 41) ? { ...t, signature: "s" } : t) };
  assert.equal(lostRaceOf(paid, tomb(2, fresh), session(0)), null, "after our payout landed there is no race");
  for (const attached of [false, true]) {
    const e = lostRaceError({ born: true, attached, stakeBack: true });
    assert.equal(e.code, "NOTE_PAID_ELSEWHERE");
    assert.ok(e.message.includes(LOST_RACE_TEXT));
  }
  assert.match(lostRaceError({ born: true, attached: false, stakeBack: true }).message, /attach \(op 39\) before the deadline.*then send the reclaim.*Do not reclaim before attaching/);
  assert.equal(LOST_RACE_TEXT, "If someone else pays your note first, your stake comes back.");
  assert.equal(lostRaceError({ born: false, attached: false, stakeBack: false }).code, "NOTE_SPENT");
  const ix = reclaimIxFor(plan);
  assert.equal(ix.data[0], 45);
  assert.equal(hex(ix.data.subarray(33, 65)), hex(note.nullifierHash));
  assert.equal(ix.keys[1]!.isSigner, false, "after attach anyone may send it");
  assert.ok(ix.keys[8]!.pubkey.equals(nullifierPda(programId, poolPda(programId), note.nullifierHash).key), "G19: account 8 is the declared nullifier");
  assert.equal(errorFromCustom(185).code, "BIRTH_NULLIFIER");
  assert.equal(errorFromCustom(186).code, "RECLAIM_DECLARED");
  assert.equal(errorFromCustom(181).code, "RECLAIM_EARLY");
  assert.equal(errorFromCustom(180).code, "DECLARE_MISMATCH");
});

test("resume stores the same instruction bytes and skips confirmed steps", () => {
  const session = buildPlan(fixture("withdraw", fresh, 500_000n, 0).input);
  const again = buildPlan(fixture("withdraw", fresh, 500_000n, 0).input);
  assert.equal(encodeSession(session), encodeSession(again));
  assert.equal(JSON.stringify(session).includes("witness"), false);
  const first = confirmTx(session, 0, "sig-1");
  const same = confirmTx(first, 0, "sig-1");
  assert.equal(same, first);
  assert.throws(() => confirmTx(first, 0, "sig-2"), (e: unknown) => e instanceof PoolError && e.code === "SIGNATURE_MISMATCH");
  assert.throws(() => confirmTx(session, 0, ""), (e: unknown) => e instanceof PoolError && e.code === "EMPTY_SIGNATURE");
  const ready = readyTxs(first);
  assert.ok(!ready.includes(0));
  assert.ok(ready.includes(1));
  const loaded = decodeSession(encodeSession(first));
  const rebuilt = instructionFromRecord(programId, loaded.txs[3]!.ixs[0]!);
  assert.equal(Buffer.from(rebuilt.data).toString("base64"), session.txs[3]!.ixs[0]!.dataB64);
});

test("encrypted store roundtrip hides the seed", async () => {
  const master = new Uint8Array(32).fill(0x11);
  const params = { m: 32, t: 1, p: 1 };
  const plain = addNote(emptyPlaintext(master), { id: "n1", seedHex: hex(new Uint8Array(32).fill(0x42)), value: "1", birthCount: "4" });
  const file = await encryptStore(plain, "correct horse", params, new Uint8Array(16).fill(2), new Uint8Array(12).fill(5));
  assert.equal(new TextDecoder().decode(file.subarray(0, 9)), "POOLNOTE1");
  assert.equal(new TextDecoder().decode(file).includes(hex(master)), false);
  const opened = await decryptStore(file, "correct horse");
  assert.equal(opened.notes.length, 1);
  assert.equal(opened.masterSeedHex, hex(master));
  await assert.rejects(decryptStore(file, "wrong"), (e: unknown) => e instanceof PoolError && e.code === "BAD_PASSPHRASE");
});

function oneLeaf(seed: Uint8Array, value: bigint) {
  const note = noteFromSeed(seed, value);
  const tree = NoteTree.empty();
  tree.append(note.commitmentBytes);
  return {
    note,
    noteTree: tree.encodeAccount(),
    leaves: [note.commitmentBytes],
    leafIndex: 0,
  };
}

test("prover wrapper does not fetch and does not return the witness", async () => {
  assert.equal(LIVE_ROOT_SUPPORTED, true);
  const seed = new Uint8Array(32).fill(0x11);
  const path = oneLeaf(seed, 10n);
  const fullExit = { witnessSeed: seed, osRand: new Uint8Array(32).fill(2), recipient: fresh.toBytes(), vIn: 10n, pubAmount: 10n, pubSign: 0 as const, ...path };
  const partialNoPre = { ...fullExit, pubAmount: 1n };
  assert.throws(() => encodeProveRequest(partialNoPre), (e: unknown) => e instanceof PoolError && e.code === "PROVE_PRE_OUT");
  assert.throws(() => encodeProveRequest({ ...fullExit, pubAmount: 1n, pubSign: 1 as const }), (e: unknown) => e instanceof PoolError && e.code === "PROVE_PRE_OUT");
  const encoded = encodeProveRequest(fullExit);
  assert.equal(encoded.length, 839);
  assert.equal(new DataView(encoded.buffer).getUint32(115, true), 0);
  const withPre = encodeProveRequest({ ...partialNoPre, preOut: new Uint8Array(36) });
  assert.equal(withPre.length, 875);
  const req = fullExit;
  const wasm = new Uint8Array(readFileSync(new URL("../../../apps/web/public/prover/pool-spend-localnet.wasm", import.meta.url)));
  const opts = { expectedSha256: POOL_SPEND_PROVER_SHA256.localnet!, domain: { programId, cluster: "localnet" as const } };
  const fetched: string[] = [];
  const previous = globalThis.fetch;
  globalThis.fetch = ((...args: unknown[]) => { fetched.push(String(args[0])); throw new Error("fetch"); }) as typeof fetch;
  try {
    const exp = await loadWasmFromBytes(wasm, opts);
    const split = proveWithExports(exp, req, opts);
    assert.equal(fetched.length, 0);
    assert.equal(JSON.stringify(split).includes(hex(seed)), false);
    assert.equal(split.queries.length, 42);
    assert.equal(split.capProofs.length, 5);
    assert.equal(split.cappedQueries.length, 42);
    assert.throws(() => proveWithExports(exp, { witnessSeed: seed, osRand: req.osRand, recipient: req.recipient, vIn: 10n, pubAmount: 1n, pubSign: 0 }, opts), (e: unknown) => e instanceof PoolError && e.code === "NEED_MERKLE_PATH");
  } finally {
    globalThis.fetch = previous;
  }
});

test("worker reply drops the witness and refuses unpinned wasm before postMessage", async () => {
  const seed = new Uint8Array(32).fill(0x7e);
  let posted = "";
  let postCount = 0;
  const worker = {
    onmessage: null as ((ev: { data: unknown }) => void) | null,
    postMessage(message: unknown) {
      postCount++;
      posted = String((message as { request: { witnessSeed: Uint8Array } }).request.witnessSeed[0]);
      this.onmessage?.({ data: { ok: true, bundle: { proof: new Uint8Array(), publicBin: new Uint8Array(), setupInput: new Uint8Array(), streamSetup: new Uint8Array(), queries: [] } } });
    },
  };
  const path = oneLeaf(seed, 1n);
  const wasm = new Uint8Array([0, 97, 115, 109]);
  const req = { witnessSeed: seed, osRand: new Uint8Array(32), recipient: new Uint8Array(32), vIn: 1n, pubAmount: 0n, pubSign: 1 as const, preOut: new Uint8Array(36), ...path };
  await assert.rejects(
    proveInWorker(worker, wasm, req, { expectedSha256: "00".repeat(32), domain: null }),
    (e: unknown) => e instanceof PoolError && e.code === "PROVER_WASM_PIN",
  );
  await assert.rejects(
    proveInWorker(worker, wasm, req, { expectedSha256: "not-a-sha", domain: null }),
    (e: unknown) => e instanceof PoolError && e.code === "PROVER_WASM_PIN",
  );
  assert.equal(postCount, 0, "witness must not reach worker on pin mismatch");
  await assert.rejects(
    proveNode(wasm, req, { expectedSha256: "00".repeat(32), domain: null }),
    (e: unknown) => e instanceof PoolError && e.code === "PROVER_WASM_PIN",
  );
  // domain: null is for the pinned credit prover only (A2-L3), so the accepted case uses that file with mode 2.
  const pinned = new Uint8Array(readFileSync(new URL("../../../apps/web/public/prover/pool-prover.wasm", import.meta.url)));
  const bundle = await proveInWorker(worker, pinned, { ...req, mode: 2 }, { expectedSha256: proverSha256(pinned), domain: null });
  assert.equal(JSON.stringify(bundle).includes(hex(seed)), false);
  assert.equal(posted, "126");
  assert.equal(postCount, 1);
});

function memDeps(files: Record<string, Uint8Array>, random = new Uint8Array(32).fill(5)): { deps: CliDeps; out: string[] } {
  const out: string[] = [];
  const deps: CliDeps = {
    stdout: (line) => out.push(line),
    stderr: () => {},
    env: { POOL_PASSPHRASE: "pw" },
    readFile: (path) => {
      const hit = files[path];
      if (!hit) throw new Error(`missing ${path}`);
      return hit;
    },
    writeFile: (path, data) => { files[path] = data; },
    randomBytes: () => random,
  };
  return { deps, out };
}

test("cli and mcp stay dry-run and repeat the human warnings", async () => {
  const { note, input } = fixture("withdraw", fresh, 500_000n, 0);
  const files: Record<string, Uint8Array> = {
    "/pub": input.publicBin,
    "/setup": input.setupInput,
  };
  for (let i = 0; i < QUERIES_T192; i++) files[`/q/query-${String(i).padStart(2, "0")}.bin`] = input.queries[i]!;
  const base = ["--program", programId.toBase58(), "--payer", payer.toBase58(), "--public-bin", "/pub", "--setup-input", "/setup", "--queries-dir", "/q", "--session-out", "/session", "--lamports", "500000", "--note-nullifier", hex(note.nullifierHash), "--level", "low"];
  const withdraw = memDeps(files);
  assert.equal(await runCli(["withdraw", ...base, "--recipient", fresh.toBase58()], withdraw.deps), 0);
  const body = JSON.parse(withdraw.out[0]!) as { sent: boolean; warnings: { code: string }[] };
  assert.equal(body.sent, false);
  assert.equal(body.warnings.length, 0);
  assert.ok(files["/session"]!.byteLength > 10);
  const refused = memDeps(files);
  assert.equal(await runCli(["withdraw", ...base, "--recipient", payer.toBase58()], refused.deps), 1);
  assert.equal(JSON.parse(refused.out[0]!).error.code, "RECIPIENT_IS_PAYER");
  const topFiles = { ...files, "/pub": fixture("topup", payer, 5n, 1).input.publicBin };
  const top = memDeps(topFiles);
  const topArgv = ["topup", "--program", programId.toBase58(), "--payer", payer.toBase58(), "--public-bin", "/pub", "--setup-input", "/setup", "--queries-dir", "/q", "--session-out", "/session", "--lamports", "5", "--note-nullifier", hex(note.nullifierHash)];
  assert.equal(await runCli(topArgv, top.deps), 0);
  assert.equal(JSON.parse(top.out[0]!).warnings[0].code, "TOPUP_RECIPIENT_IS_PAYER");
  const transferFiles = { ...files, "/pub": fixture("transfer", floatPda(programId), 100_000n, 0).input.publicBin };
  const transfer = memDeps(transferFiles);
  const transferArgv = ["transfer", "--program", programId.toBase58(), "--payer", payer.toBase58(), "--recipient", floatPda(programId).toBase58(), "--public-bin", "/pub", "--setup-input", "/setup", "--queries-dir", "/q", "--session-out", "/session", "--level", "low"];
  assert.equal(await runCli(transferArgv, transfer.deps), 0);
  assert.equal(JSON.parse(transfer.out[0]!).warnings[0].code, "PRIVATE_TRANSFER_RECIPIENT_PUBLIC");
  const rpc = memDeps(files);
  assert.equal(await runCli(["status", "--rpc", "http://127.0.0.1:8899"], rpc.deps), 1);
  assert.equal(JSON.parse(rpc.out[0]!).error.code, "NO_RPC");
  const unread = memDeps(files);
  const noLevel = memDeps(files);
  assert.equal(await runCli(["status"], noLevel.deps), 0);
  assert.equal(JSON.parse(noLevel.out[0]!).level, "low");
  assert.equal(JSON.parse(noLevel.out[0]!).levelDefaulted, true);
  const badLevel = memDeps(files);
  assert.equal(await runCli(["status", "--level", "max"], badLevel.deps), 1);
  assert.equal(JSON.parse(badLevel.out[0]!).error.code, "BAD_LEVEL");
  assert.equal(await runCli(["status", "--level", "low"], unread.deps), 0);
  assert.equal(JSON.parse(unread.out[0]!).chain, "unread");
  assert.equal(JSON.parse(unread.out[0]!).etaMs, null);
  const pool = new Uint8Array(96);
  files["/pool"] = pool;
  const quiet = memDeps(files);
  assert.equal(await runCli(["status", "--pool-file", "/pool", "--birth", "0", "--level", "ultra", "--samples", "/missing"], quiet.deps), 1);
  files["/samples"] = new TextEncoder().encode(JSON.stringify([{ count: "0", timeMs: 0 }]));
  const eta = memDeps(files);
  assert.equal(await runCli(["status", "--pool-file", "/pool", "--birth", "0", "--level", "medium", "--samples", "/samples"], eta.deps), 0);
  assert.equal(JSON.parse(eta.out[0]!).etaMs, null);
  const storeFiles: Record<string, Uint8Array> = {};
  const backup = memDeps(storeFiles);
  assert.equal(await runCli(["backup", "--init", "--store", "/notes", "--argon-m", "32", "--argon-t", "1", "--argon-p", "1"], backup.deps), 0);
  const saved = JSON.parse(backup.out[0]!) as { words: string };
  const words = saved.words;
  if (mnemonicToSeed(words).length !== 32) throw new Error("backup words did not restore");
  storeFiles["/words"] = new TextEncoder().encode(words);
  const restored = memDeps(storeFiles);
  assert.equal(await runCli(["restore", "--words-file", "/words", "--out", "/restored", "--argon-m", "32", "--argon-t", "1", "--argon-p", "1"], restored.deps), 0);
  assert.equal(JSON.parse(restored.out[0]!).code, "RESTORED_MASTER_ONLY");
  const names = tools().map((tool) => tool.name);
  const depNote = noteFromSeed(new Uint8Array(32).fill(9), 10_000_000n);
  const commitment = depNote.commitmentBytes;
  const shield = memDeps(files);
  assert.equal(await runCli(["shield", "--program", programId.toBase58(), "--payer", payer.toBase58(), "--lamports", "10000000", "--pre", hex(depNote.preBytes), "--commitment", hex(commitment), "--session-out", "/deposit"], shield.deps), 0);
  const shieldBody = JSON.parse(shield.out[0]!) as { sent: boolean; op: number; warnings: { code: string }[] };
  assert.equal(shieldBody.sent, false);
  assert.equal(shieldBody.op, 53);
  assert.equal(shieldBody.warnings[0]!.code, "DEPOSIT_LINKS_WALLET");
  const deposited = JSON.parse(new TextDecoder().decode(files["/deposit"]!)) as { txs: { ixs: { op: number }[] }[]; nullifierHashHex: string };
  assert.equal(deposited.txs[0]!.ixs[0]!.op, 53);
  assert.equal(deposited.nullifierHashHex, "0".repeat(64));
  const built = buildDeposit({ programId, payer, amount: 10_000_000n, pre: depNote.preBytes, commitment });
  assert.equal(built.recipient, payer.toBase58());
  assert.deepEqual(names, ["pool_spend_status", "pool_spend_recover", "pool_verify_backup", "pool_shield", "pool_topup", "pool_withdraw", "pool_transfer", "pool_float_topup", "pool_balance", "pool_status", "pool_backup", "pool_restore", "pool_credit_new", "pool_credit_check", "pool_credit_prove",
    "pool_anon_deposit", "pool_anon_confirm", "pool_anon_status", "pool_anon_exit", "pool_anon_abandon", "pool_anon_credit", "pool_reclaim", "pool_pause_status", "pool_pause_ix", "pool_tree_status", "pool_open_next_tree", "pool_refund_ix", "pool_fee_destination", "pool_fee_destination_ix", "pool_float_target_ix", "pool_value_cap_ix", "pool_suite_ix", "pool_contribution_ix", "pool_deadline_ix", "pool_float_withdraw_ix", "pool_fees_withdraw_ix", "pool_float_migrate_ix", "pool_gov_pending", "pool_leaves", "pool_prover_check", "pool_pieces", "pool_prove"]);
  assert.match(tools().map((tool) => tool.description).join("\n"), /fresh address/);
  assert.throws(() => argvOf("withdraw", { send: true }), /does not send/);
  assert.throws(() => argvOf("withdraw", { "allow-payer-recipient": true }), /not accepted here/);
  assert.throws(() => argvOf("withdraw", { [ACK_KEY]: true }), /must equal exactly/);
  assert.throws(() => argvOf("withdraw", { [ACK_KEY]: "yes" }), /must equal exactly/);
  assert.deepEqual(argvOf("withdraw", { [ACK_KEY]: ACK_TEXT }), ["withdraw", "--allow-payer-recipient"]);
  const handle = handler(() => withdraw.deps);
  const listed = await handle({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  assert.equal((listed as { result: { tools: unknown[] } }).result.tools.length, 42);
});

test("cli and mcp plan a Medium+ spend for the relay by default: relayer pays, one padded upload, wallet unused", async () => {
  const { note, input } = fixture("withdraw", fresh, 500_000n, 0);
  const relayer = new PublicKey(new Uint8Array(32).fill(5));
  const files: Record<string, Uint8Array> = { "/pub": input.publicBin, "/setup": input.setupInput };
  for (let i = 0; i < QUERIES_T192; i++) files[`/q/query-${String(i).padStart(2, "0")}.bin`] = input.queries[i]!;
  const base = ["--program", programId.toBase58(), "--public-bin", "/pub", "--setup-input", "/setup", "--queries-dir", "/q", "--session-out", "/session", "--note-nullifier", hex(note.nullifierHash), "--recipient", fresh.toBase58()];
  // No level: low (owner 11-27, for now), so direct from --payer.
  const dflt = memDeps(files);
  assert.equal(await runCli(["withdraw", ...base, "--payer", payer.toBase58()], dflt.deps), 0);
  const d = JSON.parse(dflt.out[0]!);
  assert.equal(d.level, "low"); assert.equal(d.levelDefaulted, true); assert.equal(d.route, "direct");
  assert.equal(d.security, "192-bit proof math, 128-bit hash limit (SHA-256)");
  assert.equal(d.lowLevel, LOW_LEVEL_TEXT, "owner 12-11: a Low plan says what the RPC provider sees");
  // Medium: the relay. Without a relayer key nothing is written.
  const noRelayer = memDeps(files);
  assert.equal(await runCli(["withdraw", ...base, "--level", "medium", "--payer", payer.toBase58()], noRelayer.deps), 1);
  assert.equal(JSON.parse(noRelayer.out[0]!).error.code, "MISSING_FLAG");
  assert.match(JSON.parse(noRelayer.out[0]!).error.message, /--relayer/);
  // The relay plan is the capped one the relayer rebuilds, so it needs a real capped bundle (Freeze 2 C2).
  const capped = cappedFiles();
  const emptyTree = NoteTree.fromLeaves([]);
  const patched = patchProofRoot(capped.files["/pub"]!, capped.files["/setup"]!, emptyTree.rootBytes());
  // The relay planner checks the note's nullifier against the proof (round 5, reviewer S2-L3), so the relay spend names the
  // capped bundle's own nullifier, not the direct fixture's.
  const cappedNf = sha256Bytes(digestBytes(uploadStatement(patched.publicBin, patched.setupInput).nullifier));
  const relayBase = [...base.slice(0, -4), "--note-nullifier", hex(cappedNf), "--recipient", capped.recipient.toBase58()];
  const relayFiles: Record<string, Uint8Array> = {
    ...capped.files,
    "/pub": patched.publicBin,
    "/setup": patched.setupInput,
    "/snapshot": new TextEncoder().encode(encodeSnapshot({ cluster: "localnet", programId, slot: 1, account: emptyTree.encodeAccount(), leaves: [] })),
  };
  const ok = memDeps(relayFiles);
  assert.equal(await runCli(["withdraw", ...relayBase, "--level", "medium", "--relayer", relayer.toBase58(), "--snapshot-file", "/snapshot", "--cluster", "localnet", "--upload-out", "/upload"], ok.deps), 0);
  const body = JSON.parse(ok.out[0]!);
  assert.equal(body.route, "relay"); assert.equal(body.level, "medium"); assert.equal(body.levelDefaulted, false); assert.equal(body.sent, false);
  assert.equal(body.lowLevel, undefined, "no Low line on a Medium plan");
  const session = decodeSession(new TextDecoder().decode(relayFiles["/session"]!));
  assert.equal(session.payer, relayer.toBase58(), "the relayer is the plan's fee payer");
  assert.ok(session.txs.every((t) => t.txVersion === "v1") && session.txs.length <= 96, "the capped v1 relay plan");
  const up = unpadUpload(relayFiles["/upload"]!);
  assert.equal(up.queries.length, 47, "five cap proofs then 42 bottom queries");
  assert.equal(relayFiles["/upload"]!.length, RELAY_BUCKET_BYTES);
  assert.equal(up.planDigest, body.planDigest);
  assert.equal(up.planDigest, planDigest(session));
  // The wallet as recipient is still refused on the relay route.
  const back = memDeps(files);
  assert.equal(await runCli(["withdraw", ...base.slice(0, -2), "--recipient", payer.toBase58(), "--payer", payer.toBase58(), "--level", "medium", "--relayer", relayer.toBase58(), "--upload-out", "/upload"], back.deps), 1);
  assert.equal(JSON.parse(back.out[0]!).error.code, "RECIPIENT_IS_PAYER");
  // Low: direct, from the wallet.
  const low = memDeps(files);
  assert.equal(await runCli(["withdraw", ...base, "--payer", payer.toBase58(), "--level", "low"], low.deps), 0);
  assert.equal(JSON.parse(low.out[0]!).route, "direct");
  // MCP: the same options, and the description says the default.
  assert.deepEqual(argvOf("withdraw", { level: "high", relayer: relayer.toBase58(), "upload-out": "/u" }), ["withdraw", "--level", "high", "--relayer", relayer.toBase58(), "--upload-out", "/u"]);
  assert.match(tools().find((t) => t.name === "pool_withdraw")!.description, /defaults to low/);
  assert.match(tools().find((t) => t.name === "pool_withdraw")!.description, /192-bit proof math, 128-bit hash limit \(SHA-256\)/);
});

test("anonymous setup runs headless end to end as a dry run", async () => {
  const files: Record<string, Uint8Array> = {};
  let k = 0;
  const { deps, out } = memDeps(files);
  deps.randomBytes = (n) => new Uint8Array(n).fill(++k);
  const argon = ["--argon-m", "32", "--argon-t", "1", "--argon-p", "1"];
  const run = async (argv: string[]) => { const code = await runCli([...argv, ...(argv[0] === "anon-status" || argv[0] === "anon-credit" ? [] : argon)], deps); return { code, body: JSON.parse(out[out.length - 1]!) }; };
  const dep = await run(["anon-deposit", "--init", "--store", "/s", "--words-out", "/w", "--program", programId.toBase58(), "--payer", payer.toBase58(), "--lamports", "1000000000", "--level", "medium", "--session-out", "/dep"]);
  assert.equal(dep.code, 0, JSON.stringify(dep.body));
  assert.equal(dep.body.sent, false);
  assert.equal(dep.body.sendEnabled, false);
  assert.deepEqual(dep.body.ops, [53, 55]);
  const words = new TextDecoder().decode(files["/w"]!).trim();
  assert.equal(words.split(" ").length, 24);
  assert.equal(out.join("\n").includes(words.split(" ")[0]! + " " + words.split(" ")[1]!), false);
  const sess = JSON.parse(new TextDecoder().decode(files["/dep"]!)) as { txs: { ixs: { op: number }[] }[] };
  assert.deepEqual(sess.txs.map((t) => t.ixs[0]!.op), [53, 55]);
  const note = dep.body.note as string;
  const tree = NoteTree.fromLeaves(Array.from({ length: 12 }, (_, i) => noteFromSeed(new Uint8Array(32).fill(i + 1), 1n).commitmentBytes));
  files["/tree"] = tree.encodeAccount();
  const early = await run(["anon-status", "--store", "/s", "--note", note, "--notetree-file", "/tree"]);
  assert.equal(early.body.since, null);
  assert.equal((await run(["anon-confirm", "--store", "/s", "--note", note, "--next-index", "3"])).code, 0);
  const st = await run(["anon-status", "--store", "/s", "--note", note, "--notetree-file", "/tree"]);
  assert.equal(st.body.since, "9");
  assert.equal(st.body.remaining, "1");
  assert.equal(st.body.unit, "later notes");
  assert.equal(st.body.etaMs, null);
  const rentFlags = ["--record-rent", "414575", "--empty-rent", "329600"];
  const back = await run(["anon-exit", "--store", "/s", "--note", note, "--recipient", payer.toBase58(), "--relayer", fresh.toBase58(), "--lamports", "1", "--program", programId.toBase58(), "--intent-out", "/i", ...rentFlags]);
  assert.equal(back.body.error.code, "RECIPIENT_IS_DEPOSITOR");
  const vault = new PublicKey(new Uint8Array(32).fill(0x55));
  // D7-3: the exit refuses a program or pool-owned recipient before writing, from the recipient's account file.
  const sentinel = files["/s"];
  for (const [acct, why] of [[{ executable: true, owner: "BPFLoaderUpgradeab1e11111111111111111111111" }, /program account/], [{ value: { executable: false, owner: programId.toBase58() } }, /owned by the pool program/]] as const) {
    files["/acct"] = new TextEncoder().encode(JSON.stringify(acct));
    delete files["/i"];
    const bad = await run(["anon-exit", "--store", "/s", "--note", note, "--recipient", vault.toBase58(), "--recipient-account-file", "/acct", "--relayer", fresh.toBase58(), "--lamports", "400000000", "--program", programId.toBase58(), "--intent-out", "/i", ...rentFlags]);
    assert.equal(bad.body.error.code, "DESTINATION_ACCOUNT");
    assert.match(bad.body.error.message, why);
    assert.equal(files["/s"], sentinel, "store unchanged");
    assert.equal(files["/i"], undefined, "no intent written");
  }
  const noFile = await run(["anon-exit", "--store", "/s", "--note", note, "--recipient", vault.toBase58(), "--relayer", fresh.toBase58(), "--lamports", "400000000", "--program", programId.toBase58(), "--intent-out", "/i", ...rentFlags]);
  assert.equal(noFile.code, 1, "the account file is required");
  files["/acct"] = new TextEncoder().encode("null");
  const ex = await run(["anon-exit", "--store", "/s", "--note", note, "--recipient", vault.toBase58(), "--recipient-account-file", "/acct", "--relayer", fresh.toBase58(), "--lamports", "400000000", "--program", programId.toBase58(), "--intent-out", "/i", ...rentFlags]);
  assert.equal(ex.code, 0, JSON.stringify(ex.body));
  assert.equal(ex.body.split.change, String(1_000_000_000 - 400_000_000 - 894_575 - 100_000));
  assert.equal(ex.body.split.costMax, "894575");
  assert.equal(ex.body.provingEnabled, false);
  assert.equal(ex.body.lowLevel, undefined, "a Medium note's exit has no Low line");
  const intent = new TextDecoder().decode(files["/i"]!);
  assert.equal(intent.includes("seed"), false);
  assert.equal((await run(["anon-abandon", "--store", "/s", "--note", note, "--change", ex.body.change])).code, 0);
  files["/s"] = sentinel!;
  // Owner 12-11: without --lamports the exit pays one 0.5 SOL piece; at Low it carries the Low line.
  const piece = await run(["anon-exit", "--store", "/s", "--note", note, "--recipient", vault.toBase58(), "--recipient-account-file", "/acct", "--relayer", fresh.toBase58(), "--level", "low", "--program", programId.toBase58(), "--intent-out", "/i", ...rentFlags]);
  assert.equal(piece.code, 0, JSON.stringify(piece.body));
  assert.equal(piece.body.split.toRecipient, String(PIECE_LAMPORTS));
  assert.equal(piece.body.lowLevel, LOW_LEVEL_TEXT);
  assert.equal((await run(["anon-abandon", "--store", "/s", "--note", note, "--change", piece.body.change])).code, 0);
  files["/s"] = sentinel!; // The independent credit check starts from the original confirmed note.
  const credit = await run(["anon-credit", "--store", "/s", "--note", note, "--issuer", vault.toBase58(), "--relayer", fresh.toBase58(), "--lamports", "50000000", "--memo", `rq1:${"cd".repeat(32)}`, "--program", programId.toBase58(), "--intent-out", "/c", ...rentFlags]);
  assert.equal(credit.body.accepted, false);
  assert.equal(credit.body.storeChanged, false);
  assert.throws(() => argvOf("anon-exit", { send: true }), /does not send/);
});

test("owner 12-11: 0.5 SOL pieces are the default deposit; pieces splits an amount; CLI and MCP say why", async () => {
  assert.deepEqual(splitPieces(1_300_000_000n), { piece: PIECE_LAMPORTS, count: 2n, rest: 300_000_000n });
  assert.deepEqual(splitPieces(400_000_000n), { piece: PIECE_LAMPORTS, count: 0n, rest: 400_000_000n });
  assert.throws(() => splitPieces(0n), /more than 0/);
  const files: Record<string, Uint8Array> = {};
  const { deps, out } = memDeps(files);
  const argon = ["--argon-m", "32", "--argon-t", "1", "--argon-p", "1"];
  assert.equal(await runCli(["anon-deposit", "--init", "--store", "/s", "--words-out", "/w", "--program", programId.toBase58(), "--payer", payer.toBase58(), "--session-out", "/dep", ...argon], deps), 0, out.at(-1));
  assert.equal(JSON.parse(out.at(-1)!).lamports, String(PIECE_LAMPORTS));
  assert.equal(await runCli(["pieces", "--lamports", "1300000000"], deps), 0);
  assert.deepEqual(JSON.parse(out.at(-1)!), { ok: true, sent: false, piece: "500000000", count: "2", rest: "300000000", why: PIECE_TEXT });
  for (const t of ["pool_anon_deposit", "pool_anon_exit", "pool_pieces"]) assert.ok(tools().find((x) => x.name === t)!.description.includes(PIECE_TEXT), t);
  for (const t of ["pool_withdraw", "pool_transfer", "pool_anon_exit"]) assert.ok(tools().find((x) => x.name === t)!.description.includes(LOW_LEVEL_TEXT), t);
  assert.deepEqual(argvOf("pieces", { lamports: "1300000000" }), ["pieces", "--lamports", "1300000000"]);
});
