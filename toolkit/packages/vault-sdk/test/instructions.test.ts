// Every v5 instruction: tag, data layout and account list as ONE-PUSH-DESIGN-v4.md 1.8 and ONE-PUSH-NOTES.md
// (increments 3 to 12, item 34) and the program's handlers (src/instructions/*5.rs, lane5.rs) give them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey, SystemProgram } from "@solana/web3.js";
import * as sdk from "../src/index.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const config = pk(0x11), payer = pk(0x22), vault = pk(0x33);
const u32 = (v: number) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); return [...b]; };
const u64 = (v: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, v, true); return [...b]; };
const i64 = u64;
const metas = (ix: { keys: { pubkey: PublicKey; isSigner: boolean; isWritable: boolean }[] }) => ix.keys.map((k) => [k.pubkey.toBase58(), k.isSigner, k.isWritable]);
const sig = new Uint8Array(sdk.WOTS_SIG_LEN).fill(0xab), next = new Uint8Array(32).fill(0xcd);

test("tags are the program's (lib.rs ix)", () => {
  assert.deepEqual(sdk.IX5, { PROPOSE5: 21, APPEND5: 22, FINALIZE5: 23, APPROVE5: 24, VETO5: 25, OPEN_CONFIG5: 26, EXECUTE_EXEC5: 27, EXECUTE_CONFIG5: 28,
    EXECUTE_INTENT5: 29, CANCEL5: 30, RETIRE5: 31, ADVANCE5: 32, CREATE_MULTISIG5: 33, DRAFT_WRITE5: 34, DRAFT_CLOSE5: 35 });
  assert.equal(sdk.WOTS_SIG_LEN, 2144);
  assert.equal(sdk.PROGRAM_ID.toBase58(), "71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK");
});

test("Propose5: kind ‖ idx ‖ valid_until ‖ payload_len ‖ flags ‖ inline; proposer, config, proposal, buffer, system", () => {
  const ix = sdk.propose5Ix({ kind: sdk.KIND_EXEC, proposer: payer, config, idx: 4n, validUntil: 99n, payloadLen: 3, inline: Uint8Array.of(7, 8, 9), finalize: true });
  assert.deepEqual([...ix.data], [21, 0, ...u64(4n), ...i64(99n), ...u32(3), 1, 7, 8, 9]);
  assert.deepEqual(metas(ix), [[payer.toBase58(), true, true], [config.toBase58(), false, true], [sdk.proposalPda(config, 4n).toBase58(), false, true],
    [sdk.bufferPda(config, 4n).toBase58(), false, true], [SystemProgram.programId.toBase58(), false, false]]);
  assert.throws(() => sdk.propose5Ix({ kind: sdk.KIND_CONFIG, proposer: payer, config, idx: 4n, validUntil: 99n, payloadLen: 1, inline: Uint8Array.of(1), finalize: true }), /EXEC or INTENT/);
  assert.throws(() => sdk.propose5Ix({ kind: sdk.KIND_EXEC, proposer: payer, config, idx: sdk.LANE_BIT | 1n, validUntil: 99n, payloadLen: 1, inline: Uint8Array.of(1), finalize: true }), /lane/);
});

test("Append5 / Finalize5 and the split into transactions", () => {
  const a = sdk.append5Ix({ proposer: payer, config, idx: 4n, offset: 2800, chunk: Uint8Array.of(1, 2), finalize: false });
  assert.deepEqual([...a.data], [22, 0, ...u32(2800), 1, 2]);
  assert.deepEqual(metas(a).map((m) => m.slice(1)), [[true, false], [false, false], [false, true], [false, true]]);
  const f = sdk.finalize5Ix({ proposer: payer, config, idx: 4n });
  assert.deepEqual([...f.data], [23]);
  assert.deepEqual(metas(f).map((m) => m.slice(1)), [[true, false], [false, false], [false, true], [false, false]]);
  const txs = sdk.propose5Txs({ kind: sdk.KIND_EXEC, proposer: payer, config, idx: 4n, validUntil: 99n, payload: new Uint8Array(7000) });
  assert.equal(txs.length, 3);
  assert.equal(txs[0]![0]!.data[0], 21); assert.equal(txs[0]![0]!.data[21], 0);
  assert.equal(txs[2]![0]!.data[0], 22); assert.equal(txs[2]![0]!.data[1], 1); // the last piece finalizes
});

test("Approve5 / Veto5: seat ‖ next ‖ sig; config w, proposal w", () => {
  for (const [fn, tag] of [[sdk.approve5Ix, 24], [sdk.veto5Ix, 25]] as const) {
    const ix = fn({ config, idx: 3n, seat: 2, next, signature: sig });
    assert.equal(ix.data.length, 1 + 33 + 2144);
    assert.deepEqual([...ix.data.subarray(0, 2)], [tag, 2]);
    assert.deepEqual([...ix.data.subarray(2, 34)], [...next]);
    assert.deepEqual(metas(ix), [[config.toBase58(), false, true], [sdk.proposalPda(config, 3n).toBase58(), false, true]]);
  }
  assert.throws(() => sdk.approve5Ix({ config, idx: 3n, seat: 8, next, signature: sig }), /seat/);
  assert.throws(() => sdk.approve5Ix({ config, idx: 3n, seat: 0, next, signature: sig.subarray(1) }), /2144/);
});

test("ExecuteExec5: idx ‖ fills; config, proposal, buffer, vault, recipient, committed keys", () => {
  const keys = [{ pubkey: vault, isWritable: true, isSigner: true }, { pubkey: pk(0x44), isWritable: true, isSigner: false }, { pubkey: SystemProgram.programId, isWritable: false, isSigner: false }];
  const ix = sdk.executeExec5Ix({ config, vault, idx: 6n, recipient: payer, keys });
  assert.deepEqual([...ix.data], [27, ...u64(6n)]);
  assert.deepEqual(metas(ix), [[config.toBase58(), false, true], [sdk.proposalPda(config, 6n).toBase58(), false, true], [sdk.bufferPda(config, 6n).toBase58(), false, true],
    [vault.toBase58(), false, false], [payer.toBase58(), false, true], [vault.toBase58(), false, true], [pk(0x44).toBase58(), false, true], [SystemProgram.programId.toBase58(), false, false]]);
});

test("ExecuteIntent5: as tag 18 (idx ‖ exec_min_out ‖ route) with 14 fixed accounts", () => {
  const route = [new sdk.TransactionInstruction({ programId: pk(0x66), keys: [{ pubkey: sdk.swapAuthorityPda(config, 6n), isSigner: true, isWritable: false }, { pubkey: pk(0x67), isSigner: false, isWritable: true }], data: Buffer.from([5, 5]) })];
  const ix = sdk.executeIntent5Ix({ config, vault, idx: 6n, recipient: payer, execMinOut: 9n, vaultIn: pk(1), vaultOut: pk(2), escrowIn: pk(3), escrowOut: pk(4),
    inMint: pk(5), outMint: pk(6), inTokenProgram: sdk.TOKEN_PROGRAM, outTokenProgram: sdk.TOKEN_PROGRAM, route });
  assert.deepEqual([...ix.data], [29, ...u64(6n), ...u64(9n), 1, 2, 2, 0, 1, ...u32(2), 5, 5]);
  assert.equal(ix.keys.length, 14 + 3);
  assert.equal(ix.keys[5]!.pubkey.toBase58(), sdk.swapAuthorityPda(config, 6n).toBase58());
  assert.ok(ix.keys.every((k) => !k.isSigner));
  const bad = [new sdk.TransactionInstruction({ programId: pk(0x66), keys: [{ pubkey: pk(0x68), isSigner: true, isWritable: false }], data: Buffer.from([]) })];
  assert.throws(() => sdk.executeIntent5Ix({ config, vault, idx: 6n, recipient: payer, execMinOut: 9n, vaultIn: pk(1), vaultOut: pk(2), escrowIn: pk(3), escrowOut: pk(4),
    inMint: pk(5), outMint: pk(6), inTokenProgram: sdk.TOKEN_PROGRAM, outTokenProgram: sdk.TOKEN_PROGRAM, route: bad }), /swap's own authority/);
});

test("V7 B1b: a swap route never names the loader or the vault program's own ProgramData (program LoaderDenied 32)", () => {
  const own = sdk.programDataPda(sdk.PROGRAM_ID);
  assert.equal(own.toBase58(), "ButLCsEjBtwL4n9ji6Uf4YzhZkfzTnNhrdz5pWt1hEbf", "the program's OWN_PROGRAM_DATA (state.rs)");
  const auth = sdk.swapAuthorityPda(config, 6n);
  const step = (programId: PublicKey, extra: PublicKey) => new sdk.TransactionInstruction({ programId, data: Buffer.from([5]),
    keys: [{ pubkey: auth, isSigner: true, isWritable: false }, { pubkey: extra, isSigner: false, isWritable: true }] });
  const args = (route: InstanceType<typeof sdk.TransactionInstruction>[]) => ({ config, vault, idx: 6n, recipient: payer, execMinOut: 9n, vaultIn: pk(1), vaultOut: pk(2),
    escrowIn: pk(3), escrowOut: pk(4), inMint: pk(5), outMint: pk(6), inTokenProgram: sdk.TOKEN_PROGRAM, outTokenProgram: sdk.TOKEN_PROGRAM, route });
  for (const k of [sdk.LOADER_UPGRADEABLE, own]) {
    assert.throws(() => sdk.executeIntent5Ix(args([step(pk(0x66), k)])), /cannot name/, `${k.toBase58()} as a route account`);
    assert.throws(() => sdk.executeIntent5Ix(args([step(k, pk(0x67))])), /cannot name/, `${k.toBase58()} as a route program`);
  }
  // Control: another program's ProgramData address is only a key to the SDK (the program refuses it by its owner).
  const ok = sdk.executeIntent5Ix(args([step(pk(0x66), sdk.programDataPda(pk(0x66)))]));
  assert.equal(ok.keys.length, 14 + 3);
});

test("Cancel5: idx; config, proposal, buffer, recipient, optional proposer signer. Advance5: config + 1..20 witnesses", () => {
  const c = sdk.cancel5Ix({ config, idx: 5n, recipient: payer });
  assert.deepEqual([...c.data], [30, ...u64(5n)]);
  assert.equal(c.keys.length, 4);
  const c2 = sdk.cancel5Ix({ config, idx: 5n, recipient: payer, signer: pk(0x77) });
  assert.deepEqual(metas(c2)[4], [pk(0x77).toBase58(), true, false]);
  // A lane proposal's buffer is its bound draft.
  const draft = sdk.draftPda(config, payer, 1);
  const c3 = sdk.cancel5Ix({ config, idx: sdk.LANE_BIT | 1n, recipient: payer, buffer: draft });
  assert.equal(c3.keys[2]!.pubkey.toBase58(), draft.toBase58());
  const a = sdk.advance5Ix({ config, head: 3n, count: 2 });
  assert.deepEqual([...a.data], [32]);
  assert.deepEqual(metas(a), [[config.toBase58(), false, true], [sdk.proposalPda(config, 3n).toBase58(), false, false], [sdk.proposalPda(config, 4n).toBase58(), false, false]]);
  assert.throws(() => sdk.advance5Ix({ config, head: 3n, count: 21 }), /1 to 20/);
});

test("Retire5: seat ‖ sig ‖ msg (245 or 211); config w, optional witness", () => {
  const msg = new Uint8Array(245);
  const r = sdk.retire5Ix({ config, seat: 1, signature: sig, message: msg, witness: sdk.proposalPda(config, 2n) });
  assert.equal(r.data.length, 1 + 1 + 2144 + 245);
  assert.deepEqual([...r.data.subarray(0, 2)], [31, 1]);
  assert.equal(r.keys.length, 2);
  assert.equal(sdk.retire5Ix({ config, seat: 1, signature: sig, message: new Uint8Array(211) }).keys.length, 1);
  assert.throws(() => sdk.retire5Ix({ config, seat: 1, signature: sig, message: new Uint8Array(100) }), /245 or 211/);
});

test("the lane: DraftWrite5, DraftClose5, OpenConfig5, ExecuteConfig5", () => {
  const draft = sdk.draftPda(config, payer, 9);
  assert.equal(draft.toBase58(), PublicKey.findProgramAddressSync([config.toBuffer(), Buffer.from("draft"), payer.toBuffer(), Buffer.from(u32(9))], sdk.PROGRAM_ID)[0].toBase58());
  const w = sdk.draftWrite5Ix({ payer, config, draftId: 9, offset: 0, totalLen: 3, chunk: Uint8Array.of(1, 2, 3) });
  assert.deepEqual([...w.data], [34, ...u32(9), ...u32(0), ...u32(3), 1, 2, 3]);
  assert.deepEqual(metas(w), [[payer.toBase58(), true, true], [config.toBase58(), false, false], [draft.toBase58(), false, true], [SystemProgram.programId.toBase58(), false, false]]);
  assert.equal(sdk.draftWriteTxs({ payer, config, draftId: 9, bytes: new Uint8Array(2448) }).length, 1);
  const cl = sdk.draftClose5Ix({ payer, config, draftId: 9 });
  assert.deepEqual([...cl.data], [35, ...u32(9)]);
  assert.deepEqual(metas(cl), [[payer.toBase58(), true, true], [config.toBase58(), false, false], [draft.toBase58(), false, true]]);
  const o = sdk.openConfig5Ix({ payer, config, lastLane: 4n, draftId: 9, seat: 0, next, signature: sig, validUntil: 1234n });
  assert.equal(o.data.length, 1 + 2189);
  assert.deepEqual([...o.data.subarray(o.data.length - 12)], [...i64(1234n), ...u32(9)]);
  assert.deepEqual(metas(o), [[payer.toBase58(), true, true], [config.toBase58(), false, true], [sdk.proposalPda(config, sdk.LANE_BIT | 5n).toBase58(), false, true],
    [draft.toBase58(), false, true], [SystemProgram.programId.toBase58(), false, false]]);
  const e = sdk.executeConfig5Ix({ config, idx: sdk.LANE_BIT | 5n, draft, recipient: payer });
  assert.deepEqual([...e.data], [28, ...u64(sdk.LANE_BIT | 5n)]);
  assert.deepEqual(metas(e).map((m) => m[2]), [true, true, true, true]);
  assert.throws(() => sdk.executeConfig5Ix({ config, idx: 5n, draft, recipient: payer }), /lane/);
});

test("CreateMultisig5: id ‖ salt ‖ policy; id = sha256(ID_TAG ‖ payer ‖ salt)", () => {
  const salt = new Uint8Array(32).fill(0x60);
  const policy = Uint8Array.of(3, 0x7f);
  const ix = sdk.createMultisig5Ix({ payer, salt, policy });
  const id = sdk.vaultId(payer, salt);
  assert.deepEqual([...ix.data], [33, ...id, ...salt, 3, 0x7f]);
  assert.deepEqual(metas(ix), [[payer.toBase58(), true, true], [sdk.configPda(id).toBase58(), false, true], [SystemProgram.programId.toBase58(), false, false]]);
  // The program's own fixture: creator [0xA1; 32] with salt [0x60; 32] is the test governance config (state.rs).
  const gov = sdk.configPda(sdk.vaultId(new PublicKey(new Uint8Array(32).fill(0xa1)), salt));
  assert.deepEqual([...gov.toBytes()], [17, 31, 25, 99, 179, 103, 176, 252, 43, 109, 168, 104, 135, 163, 9, 162, 226, 102, 37, 226, 168, 247, 2, 124, 1, 185, 22, 61, 80, 161, 205, 236]);
});

// audit round 1, C1-03: the retired Rings pool is gone from the SDK, and private swap sides are no longer built
test("c1_03_no_rings_pool_and_no_private_sides", () => {
  const RINGS = "ring1GaLCuJnkUMVkX2JeZLTTX17wKsV4fZmPVzXANW";
  assert.equal((sdk as Record<string, unknown>).RINGS_POOL, undefined);
  const route = [new sdk.TransactionInstruction({ programId: pk(0x66), keys: [{ pubkey: sdk.swapAuthorityPda(config, 6n), isSigner: true, isWritable: false }, { pubkey: pk(0x67), isSigner: false, isWritable: true }], data: Buffer.from([5, 5]) })];
  const args = { config, vault, idx: 6n, recipient: payer, execMinOut: 9n, vaultIn: pk(1), vaultOut: pk(2), escrowIn: pk(3), escrowOut: pk(4),
    inMint: pk(5), outMint: pk(6), inTokenProgram: sdk.TOKEN_PROGRAM, outTokenProgram: sdk.TOKEN_PROGRAM, route };
  const v1 = sdk.executeIntent5Ix(args), v2 = sdk.executeIntent5Ix({ ...args, v2: { fill: new Uint8Array(), preKeys: [], templateKeys: [] } });
  assert.ok(v2.keys.every((k) => k.pubkey.toBase58() !== RINGS), "no retired pool account on a v2 swap execute");
  assert.equal(v2.keys.length, v1.keys.length + 1, "a v2 execute adds the System program only");
  assert.equal(v2.keys.at(-1)!.pubkey.toBase58(), sdk.SYSTEM_PROGRAM.toBase58());
  const terms = { inMint: sdk.NATIVE_MINT, outMint: pk(6), inTokenProgram: sdk.TOKEN_PROGRAM, outTokenProgram: sdk.TOKEN_PROGRAM, amountIn: 1n, minOut: 1n, routers: [sdk.JUPITER] };
  const pre = new Uint8Array([2, 0, 0, 0, 0]), template = { keys: [], data: new Uint8Array([1]) };
  assert.throws(() => sdk.encodeIntentV2({ ...terms, flags: sdk.IN_PRIVATE, pre }), /private swap side is retired/);
  assert.throws(() => sdk.encodeIntentV2({ ...terms, flags: sdk.OUT_PRIVATE, template }), /private swap side is retired/);
  assert.throws(() => sdk.encodeIntentV2({ ...terms, flags: sdk.IN_NATIVE | sdk.IN_PRIVATE | sdk.OUT_PRIVATE, pre, template }), /private swap side is retired/);
  assert.equal(sdk.decodeIntent(sdk.encodeIntentV2({ ...terms, flags: sdk.IN_NATIVE })).flags, sdk.IN_NATIVE, "a public swap builds as before");
});
