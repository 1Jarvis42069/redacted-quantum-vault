// V7 7.7 fee wallet and 7.8 note-tree rollover on the SDK, CLI and MCP surfaces (pool c0551f4 + 5e178b9,
// lifecycle.rs). The program side is tested on the ELF by the pool harness; these tests pin the client to the same
// bytes and account lists.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, Transaction, TransactionInstruction } from "@solana/web3.js";
import {
  CONFIG_BYTES, CONFIG_FEE_DEST_OFF, CONFIG_GOVERNANCE_OFF, IX_SYSVAR, NOTETREE_BYTES, NOTETREE_RENT_LAMPORTS, NT_CAP_OFF, NT_ID_OFF, NT_SEALED_SLOT_OFF,
  NT_STANDBY_OFF, NT_STATE_OFF, OP_OPEN_NEXT_TREE, OP_SET_FEE_DESTINATION, POOL_ACTIVE_OFF, SYSTEM_PROGRAM, TREE_CAPACITY,
  appendIx, appendTarget, configPda, depositIx, errorFromCustom, floatPda, leavesFromHistory, lifecycleIx, mayOpenNextTree, noteFromSeed,
  notetreePda, openNextTreeIx, padUpload, poolInstructions, poolPda, readFeeDestination, readNoteTree, readPool, refundIx, refundOpen,
  checkFeeWallet, readFeeWalletCheck, routingRecord, sessionRouting, setFeeDestinationIx, treeStatusFrom, unpadUpload, uploadRouting, uploadRoutingOf,
  type ChainTx, type PoolError, type RelayUpload,
} from "../src/index.ts";
import { emptyTreeAlarmState, readTreeCount, treeAlarmStep } from "../src/tree-alarm.ts";
import { HELP, runCli } from "../src/cli.ts";
import { argvOf, handler, tools } from "../src/mcp.ts";
import { reviewSession } from "../src/review.ts";
import { buildDeposit } from "../src/plan.ts";
import { rig, PROGRAM as RIG_PROGRAM } from "./r1-chain.ts";

const PROGRAM = new PublicKey(new Uint8Array(32).fill(0x21));
const GOV = new PublicKey(new Uint8Array(32).fill(0x77));
const FEE = Keypair.fromSeed(new Uint8Array(32).fill(0x44)).publicKey; // a key-backed wallet (op 66 r28: on the curve)

function treeAcct(o: { id?: number; next?: number; cap?: number; standby?: boolean; sealed?: boolean; pending?: number } = {}): Uint8Array {
  const t = new Uint8Array(NOTETREE_BYTES), v = new DataView(t.buffer);
  t[0] = 1; t[1] = 20; v.setUint16(2, 256, true);
  v.setUint32(4, o.next ?? 0, true); v.setUint32(16, o.pending ?? 0, true);
  v.setUint32(NT_ID_OFF, o.id ?? 0, true); v.setUint32(NT_CAP_OFF, o.cap ?? 0, true);
  t[NT_STANDBY_OFF] = o.standby ? 1 : 0; t[NT_STATE_OFF] = o.sealed ? 1 : 0;
  return t;
}
function poolAcct(active: number, notes = 0n): Uint8Array {
  const p = new Uint8Array(104), v = new DataView(p.buffer);
  p[0] = 1; v.setUint32(POOL_ACTIVE_OFF, active, true); v.setBigUint64(84, notes, true);
  return p;
}
function configAcct(fee: PublicKey | null): Uint8Array {
  const c = new Uint8Array(CONFIG_BYTES);
  c[0] = 2; c.set(GOV.toBytes(), CONFIG_GOVERNANCE_OFF);
  if (fee) c.set(fee.toBytes(), CONFIG_FEE_DEST_OFF);
  return c;
}

test("layout matches lifecycle.rs: tree header, Pool.active, Config fee wallet, ops 56/65/66", () => {
  assert.deepEqual([NT_ID_OFF, NT_STATE_OFF, NT_STANDBY_OFF, NT_SEALED_SLOT_OFF, NT_CAP_OFF, POOL_ACTIVE_OFF, CONFIG_FEE_DEST_OFF, OP_OPEN_NEXT_TREE, OP_SET_FEE_DESTINATION],
    [20, 25, 27, 28, 36, 100, 181, 65, 66]);
  // Tree 0 keeps its legacy seed; tree k >= 1 adds k as a u32 LE.
  assert.ok(notetreePda(PROGRAM, 0).equals(PublicKey.findProgramAddressSync([Buffer.from("notetree-r4")], PROGRAM)[0]));
  const k = Buffer.alloc(4); k.writeUInt32LE(3);
  assert.ok(notetreePda(PROGRAM, 3).equals(PublicKey.findProgramAddressSync([Buffer.from("notetree-r4"), k], PROGRAM)[0]));
  assert.throws(() => notetreePda(PROGRAM, -1)); assert.throws(() => notetreePda(PROGRAM, 2 ** 32));
  const v = readNoteTree(treeAcct({ id: 2, next: 7, cap: 16, standby: true }));
  assert.deepEqual([v.id, v.nextIndex, v.capacity, v.standbyReady, v.sealed], [2, 7, 16, true, false]);
  assert.equal(readNoteTree(treeAcct()).capacity, TREE_CAPACITY, "cap 0 is 2^20");
  assert.equal(readNoteTree(treeAcct({ sealed: true })).sealed, true);
  assert.deepEqual(readPool(poolAcct(4, 9n)), { activeTree: 4, noteCount: 9n });
  assert.throws(() => readPool(new Uint8Array(104)), /BAD_POOL_STATE|version-1/);
  assert.equal(readFeeDestination(configAcct(null)), null);
  assert.ok(readFeeDestination(configAcct(FEE))!.equals(FEE));
});

test("may_open from 60% with no standby; refund_open only at the last slot with no standby", () => {
  assert.equal(mayOpenNextTree({ nextIndex: 5, capacity: 10, standbyReady: false, sealed: false }), false);
  assert.equal(mayOpenNextTree({ nextIndex: 6, capacity: 10, standbyReady: false, sealed: false }), true);
  assert.equal(mayOpenNextTree({ nextIndex: 9, capacity: 10, standbyReady: true, sealed: false }), false);
  assert.equal(refundOpen({ nextIndex: 9, capacity: 10, standbyReady: false }), true);
  assert.equal(refundOpen({ nextIndex: 8, capacity: 10, standbyReady: false }), false);
  assert.equal(refundOpen({ nextIndex: 9, capacity: 10, standbyReady: true }), false);
  const s = treeStatusFrom(poolAcct(1), treeAcct({ id: 1, next: 3 }), configAcct(FEE));
  assert.equal(s.activeTree, 1); assert.ok(s.feeWallet!.equals(FEE));
  assert.throws(() => treeStatusFrom(poolAcct(1), treeAcct({ id: 0 }), configAcct(null)), /NOT_ACTIVE_TREE|active tree is 1/);
});

test("op 41 names the active tree at a[12] and the fee wallet at a[14]; op 40 names the note's tree", () => {
  const payer = Keypair.generate().publicKey, d = new Uint8Array(32).fill(1), nf = new Uint8Array(32).fill(2), to = Keypair.generate().publicKey;
  const legacy = lifecycleIx(PROGRAM, payer, d, nf, to, 41);
  assert.equal(legacy.keys.length, 15); assert.ok(legacy.keys[12]!.pubkey.equals(notetreePda(PROGRAM))); assert.ok(legacy.keys[14]!.pubkey.equals(IX_SYSVAR));
  const routed = lifecycleIx(PROGRAM, payer, d, nf, to, 41, { noteTree: 0, activeTree: 2, feeWallet: FEE });
  assert.equal(routed.keys.length, 16);
  assert.ok(routed.keys[12]!.pubkey.equals(notetreePda(PROGRAM, 2))); assert.equal(routed.keys[12]!.isWritable, true);
  assert.ok(routed.keys[14]!.pubkey.equals(FEE)); assert.equal(routed.keys[14]!.isWritable, true);
  assert.ok(routed.keys[15]!.pubkey.equals(IX_SYSVAR));
  const finalize = lifecycleIx(PROGRAM, payer, d, nf, to, 40, { noteTree: 1, activeTree: 2, feeWallet: FEE });
  assert.ok(finalize.keys[12]!.pubkey.equals(notetreePda(PROGRAM, 1)));
  assert.ok(!finalize.keys.some((k) => k.pubkey.equals(FEE)), "only op 41 passes the fee wallet");
});

test("op 55 (r28): 7 / 9 accounts, the fee sink is the fee wallet or the Float, then Config and the Float, the active tree trailing; op 56", () => {
  const dep = Keypair.generate().publicKey, relayer = Keypair.generate().publicKey;
  const leaf = noteFromSeed(new Uint8Array(32).fill(3), 10_000_000n).commitmentBytes;
  const self = appendIx(PROGRAM, dep, leaf);
  const shape = (ix: TransactionInstruction) => ix.keys.map((k) => [k.pubkey.toBase58(), k.isSigner, k.isWritable]);
  const [P, T0, C, F, D] = [poolPda(PROGRAM), notetreePda(PROGRAM), configPda(PROGRAM), floatPda(PROGRAM), dep].map((k) => k.toBase58());
  const pend = self.keys[0]!.pubkey.toBase58();
  // the program's lists (pool a181cd7 append_pending): self-paid 7, the Float passed twice while no fee wallet is set
  assert.deepEqual(shape(self), [[pend, false, true], [P, false, true], [T0, false, true], [D, false, true], [F, false, true], [C, false, false], [F, false, true]]);
  const routed = appendIx(PROGRAM, dep, leaf, undefined, { activeTree: 3, feeWallet: FEE });
  assert.deepEqual(shape(routed), [[pend, false, true], [P, false, true], [T0, false, true], [D, false, true], [FEE.toBase58(), false, true], [C, false, false], [F, false, true], [notetreePda(PROGRAM, 3).toBase58(), false, true]]);
  const rel = appendIx(PROGRAM, dep, leaf, relayer, { activeTree: 3, feeWallet: FEE });
  assert.deepEqual(shape(rel), [[pend, false, true], [P, false, true], [T0, false, true], [D, false, true], [relayer.toBase58(), true, true], [FEE.toBase58(), false, true], [C, false, false], [F, false, true], [IX_SYSVAR.toBase58(), false, false], [notetreePda(PROGRAM, 3).toBase58(), false, true]]);
  assert.equal(appendIx(PROGRAM, dep, leaf, relayer).keys.length, 9, "relayed, tree 0 active");
  const r = refundIx(PROGRAM, dep, leaf, undefined, { activeTree: 2 });
  assert.deepEqual([...r.data], [56]); assert.equal(r.keys.length, 5);
  assert.equal(r.keys[3]!.isSigner, true); assert.ok(r.keys[4]!.pubkey.equals(notetreePda(PROGRAM, 2))); assert.equal(r.keys[4]!.isWritable, false);
  assert.equal(refundIx(PROGRAM, dep, leaf, relayer).keys.length, 5, "relayed, tree 0 active");
});

test("op 65 opens tree active+1; op 66 (r28) is a governance proposal payload naming the wallet, which must be a key-backed wallet", async () => {
  const payer = Keypair.generate().publicKey;
  const o = openNextTreeIx(PROGRAM, payer, 4);
  assert.deepEqual([...o.data], [65]);
  assert.deepEqual(o.keys.map((k) => [k.pubkey.toBase58(), k.isSigner, k.isWritable]), [
    [payer.toBase58(), true, true], [poolPda(PROGRAM).toBase58(), false, false], [notetreePda(PROGRAM, 4).toBase58(), false, true],
    [notetreePda(PROGRAM, 5).toBase58(), false, true], [SYSTEM_PROGRAM.toBase58(), false, false],
  ]);
  const f = setFeeDestinationIx(PROGRAM, GOV, FEE);
  assert.equal(f.data[0], 66); assert.deepEqual([...f.data.subarray(1)], [...FEE.toBytes()]);
  assert.deepEqual(f.keys.map((k) => [k.pubkey.toBase58(), k.isSigner, k.isWritable]), [[configPda(PROGRAM).toBase58(), false, true], [GOV.toBase58(), true, false], [FEE.toBase58(), false, false]]);
  const z = setFeeDestinationIx(PROGRAM, GOV, null);
  assert.deepEqual([...z.data], [66, ...new Array(32).fill(0)], "null clears it");
  assert.deepEqual(z.keys.map((k) => [k.pubkey.toBase58(), k.isSigner, k.isWritable]), [[configPda(PROGRAM).toBase58(), false, true], [GOV.toBase58(), true, false]], "zero: two accounts");
  // every PDA is off the curve: the r27 list (pool, Config, Float, tree 0) and what r28 adds (tree k, sessions, pending)
  for (const bad of [poolPda(PROGRAM), configPda(PROGRAM), floatPda(PROGRAM), notetreePda(PROGRAM), notetreePda(PROGRAM, 1), notetreePda(PROGRAM, 2), new PublicKey(new Uint8Array(32).fill(0x44))]) {
    assert.throws(() => setFeeDestinationIx(PROGRAM, GOV, bad), (e: PoolError) => e.code === "FEE_DEST" && e.programCode === 198);
  }
  // the chain half: System-owned and data-less; no account yet (0 lamports) is fine
  checkFeeWallet(FEE, null);
  checkFeeWallet(FEE, { owner: SYSTEM_PROGRAM, data: new Uint8Array(0) });
  assert.throws(() => checkFeeWallet(FEE, { owner: PROGRAM, data: new Uint8Array(0) }), /not the System program/);
  assert.throws(() => checkFeeWallet(FEE, { owner: SYSTEM_PROGRAM.toBase58(), data: new Uint8Array(1) }), /holds data/);
  const conn = (a: unknown) => ({ getAccountInfo: async () => a }) as never;
  await readFeeWalletCheck(conn(null), FEE);
  await assert.rejects(readFeeWalletCheck(conn({ owner: PROGRAM, data: Buffer.alloc(0) }), FEE), /FEE_DEST|System program/);
});

test("errors 176, 194, 198-202 have their own names and texts", () => {
  const want: [number, string][] = [[176, "REFUND_CLOSED"], [194, "NEXT_TREE_MISSING"], [198, "FEE_DEST"], [199, "NOT_ACTIVE_TREE"], [200, "OPEN_TREE"], [201, "BAD_NEW_TREE"], [202, "WRONG_PROGRAM"]];
  for (const [c, code] of want) {
    const e = errorFromCustom(c);
    assert.equal(e.code, code, String(c)); assert.equal(e.programCode, c);
    assert.doesNotMatch(e.message, /guard \d+ failed|unknown/i, String(c));
  }
  assert.match(errorFromCustom(194).message, /op 65|next (note )?tree/i);
});

test("per-tree indexer: an append counts only in the tree it names; prior trees give pending deposits and paid nullifiers", () => {
  const BH = new PublicKey(new Uint8Array(32).fill(9)).toBase58();
  let n = 0;
  const tx = (payer: PublicKey, ixs: TransactionInstruction[]): ChainTx => {
    const t = new Transaction({ feePayer: payer, recentBlockhash: BH }).add(...ixs);
    return { signature: `t${++n}`, slot: n, wire: t.serialize({ requireAllSignatures: false, verifySignatures: false }), err: null, inner: [] };
  };
  const payer = Keypair.generate().publicKey;
  const a = noteFromSeed(new Uint8Array(32).fill(1), 20_000_000n), b = noteFromSeed(new Uint8Array(32).fill(2), 30_000_000n);
  const depA = depositIx(PROGRAM, payer, 20_000_000n, a.preBytes), depB = depositIx(PROGRAM, payer, 30_000_000n, b.preBytes);
  const leafA = depA.data.subarray(45, 81), leafB = depB.data.subarray(45, 81);
  const appA = tx(payer, [appendIx(PROGRAM, payer, leafA)]);
  const appB = tx(payer, [appendIx(PROGRAM, payer, leafB, undefined, { activeTree: 1 })]);
  assert.ok(appendTarget(poolInstructions(PROGRAM, appA)[0]!)!.equals(notetreePda(PROGRAM, 0)));
  assert.ok(appendTarget(poolInstructions(PROGRAM, appB)[0]!)!.equals(notetreePda(PROGRAM, 1)));
  const relayed = tx(payer, [appendIx(PROGRAM, payer, leafB, Keypair.generate().publicKey)]);
  assert.ok(appendTarget(poolInstructions(PROGRAM, relayed)[0]!)!.equals(notetreePda(PROGRAM, 0)), "relayed, 9 accounts ending in the sysvar: tree 0");
  const relayed2 = tx(payer, [appendIx(PROGRAM, payer, leafB, Keypair.generate().publicKey, { activeTree: 2 })]);
  assert.ok(appendTarget(poolInstructions(PROGRAM, relayed2)[0]!)!.equals(notetreePda(PROGRAM, 2)), "relayed, 10: the trailing tree");
  const fee2 = tx(payer, [appendIx(PROGRAM, payer, leafB, undefined, { feeWallet: FEE })]);
  assert.ok(appendTarget(poolInstructions(PROGRAM, fee2)[0]!)!.equals(notetreePda(PROGRAM, 0)), "self-paid, 7 ending in the Float: tree 0");
  const none = () => [];
  // Tree 0's history holds both appends (op 55 always writes tree 0's pending counter); only A lands in it.
  const tree0 = [tx(payer, [depA]), appA, tx(payer, [depB]), appB];
  assert.deepEqual(leavesFromHistory(PROGRAM, tree0, none).map((l) => Buffer.from(l).toString("hex")), [Buffer.from(leafA).toString("hex")]);
  // Tree 1's own history has only B's append; its op 53 comes from the earlier trees.
  assert.deepEqual(leavesFromHistory(PROGRAM, [appB], none, { tree: 1, prior: tree0 }).map((l) => Buffer.from(l).toString("hex")), [Buffer.from(leafB).toString("hex")]);
  assert.throws(() => leavesFromHistory(PROGRAM, [appB], none, { tree: 1 }), /INDEX_GAP|op 53/);
});

test("session and upload carry the routing; the relayer rebuilds the same routing from the upload header", () => {
  const r = { noteTree: 1, activeTree: 2, feeWallet: FEE };
  const rec = routingRecord(r);
  assert.deepEqual(rec, { note: 1, active: 2, feeWallet: FEE.toBase58() });
  const back = sessionRouting({ tree: rec });
  assert.equal(back.noteTree, 1); assert.equal(back.activeTree, 2); assert.ok(back.feeWallet!.equals(FEE));
  assert.deepEqual(sessionRouting({}), { noteTree: 0, activeTree: 0, feeWallet: null });
  const u: RelayUpload = { v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), recipient: GOV.toBase58(), relayer: GOV.toBase58(), planDigest: "00".repeat(32),
    publicBin: new Uint8Array(392), setupInput: new Uint8Array(10), queries: [new Uint8Array(3)], ...uploadRoutingOf({ tree: rec }) };
  const round = unpadUpload(padUpload(u));
  assert.deepEqual([round.tree, round.active, round.feeWallet], [1, 2, FEE.toBase58()]);
  const rr = uploadRouting(round);
  assert.equal(rr.activeTree, 2); assert.ok(rr.feeWallet!.equals(FEE));
  const legacy = unpadUpload(padUpload({ ...u, tree: undefined, active: undefined, feeWallet: undefined }));
  assert.deepEqual(uploadRouting(legacy), { noteTree: 0, activeTree: 0, feeWallet: null });
});

test("review: an unsigned op 55 planned for another active tree or fee wallet is TREE_ROUTING_STALE", async () => {
  const note = noteFromSeed(new Uint8Array(32).fill(0x31), 10_000_000n);
  const plan = (routing?: { activeTree: number; feeWallet: PublicKey | null }) => (payer: PublicKey) =>
    buildDeposit({ programId: RIG_PROGRAM, payer, amount: 10_000_000n, pre: note.preBytes, commitment: note.commitmentBytes, ...(routing ? { routing } : {}) });
  const stale = async (c: ReturnType<typeof rig>) => (await reviewSession({ connection: c.connection, session: c.session, level: "low" })).blockers.filter((b) => b.code === "TREE_ROUTING_STALE");
  const c = rig({ plan: plan() });
  assert.deepEqual(await stale(c), []);
  c.pool.writeUInt32LE(1, POOL_ACTIVE_OFF);
  assert.equal((await stale(c)).length, 1, "rolled over after planning");
  const f = rig({ plan: plan({ activeTree: 0, feeWallet: FEE }) });
  assert.equal((await stale(f)).length, 1, "planned for a fee wallet Config does not name");
  FEE.toBuffer().copy(f.cfg, CONFIG_FEE_DEST_OFF);
  assert.deepEqual(await stale(f), []);
});

test("review (r28): an op 55 in the refused r27 form (no Float after Config) or with another account there is a REVIEW_MISMATCH", async () => {
  const note = noteFromSeed(new Uint8Array(32).fill(0x32), 10_000_000n);
  const c = rig({ plan: (payer) => buildDeposit({ programId: RIG_PROGRAM, payer, amount: 10_000_000n, pre: note.preBytes, commitment: note.commitmentBytes }) });
  await reviewSession({ connection: c.connection, session: c.session, level: "low" });
  const op55 = c.session.txs[1]!.ixs[0]!;
  const r27 = { ...c.session, txs: [c.session.txs[0]!, { ...c.session.txs[1]!, ixs: [{ ...op55, accounts: op55.accounts.slice(0, 6) }] }] };
  await assert.rejects(reviewSession({ connection: c.connection, session: r27, level: "low" }), /REVIEW_MISMATCH|7 \(self-paid\)/);
  const swapped = { ...c.session, txs: [c.session.txs[0]!, { ...c.session.txs[1]!, ixs: [{ ...op55, accounts: op55.accounts.map((a, i) => i === 6 ? { ...a, pubkey: Keypair.generate().publicKey.toBase58() } : a) }] }] };
  await assert.rejects(reviewSession({ connection: c.connection, session: swapped, level: "low" }), /float PDA, after it/);
});

test("tree alarm: once per tree at 80% with no standby; the count walks sealed trees to the active one", async () => {
  const s0 = emptyTreeAlarmState();
  const r = { ok: true as const, leaves: 900, pending: 0, slot: 10, activeTree: 1, activeNext: 850, capacity: 1000, standbyReady: false };
  const a = treeAlarmStep(s0, r, 1);
  assert.equal(a.messages.length, 1); assert.match(a.messages[0]!, /tree 1 is 850 of 1,000 with tree 2 not open/);
  assert.deepEqual(treeAlarmStep(a.state, { ...r, slot: 11 }, 2).messages, [], "once per tree");
  assert.deepEqual(treeAlarmStep(s0, { ...r, standbyReady: true }, 1).messages, []);
  assert.deepEqual(treeAlarmStep(s0, { ...r, activeNext: 700 }, 1).messages, []);
  const accts = new Map([[notetreePda(PROGRAM, 0).toBase58(), treeAcct({ id: 0, next: 1000, cap: 1000, sealed: true, pending: 2 })], [notetreePda(PROGRAM, 1).toBase58(), treeAcct({ id: 1, next: 5, cap: 1000 })]]);
  const rpc = async (_m: string, p: unknown[]) => {
    const d = accts.get(p[0] as string);
    return { context: { slot: 50 }, value: d ? { data: [Buffer.from(d).toString("base64"), "base64"], owner: PROGRAM.toBase58() } : null };
  };
  const got = await readTreeCount(rpc as never, PROGRAM);
  assert.deepEqual(got, { ok: true, leaves: 1005, pending: 2, slot: 50, activeTree: 1, activeNext: 5, capacity: 1000, standbyReady: false });
  accts.delete(notetreePda(PROGRAM, 1).toBase58());
  assert.match((await readTreeCount(rpc as never, PROGRAM) as { error: string }).error, /tree 0 is sealed but tree 1 does not exist/);
});

const mem = () => {
  const files = new Map<string, Uint8Array>(), out: string[] = [];
  return {
    files, out,
    deps: {
      stdout: (l: string) => out.push(l), stderr: (l: string) => out.push(l), env: {} as Record<string, string>,
      readFile: (p: string) => { const f = files.get(p); if (!f) throw new Error("no file"); return f; },
      writeFile: (p: string, d: Uint8Array) => { files.set(p, d); }, randomBytes: (k: number) => new Uint8Array(k),
    },
  };
};

test("CLI tree-status, open-next-tree, fee-destination, fee-destination-ix: offline, unsigned, never sent", async () => {
  const m = mem();
  m.files.set("pool", poolAcct(1, 1700n)); m.files.set("tree", treeAcct({ id: 1, next: 600, cap: 1000 })); m.files.set("cfg", configAcct(FEE));
  assert.equal(await runCli(["tree-status", "--pool-file", "pool", "--notetree-file", "tree", "--config-file", "cfg"], m.deps), 0);
  const s = JSON.parse(m.out.at(-1)!);
  assert.deepEqual([s.activeTree, s.nextIndex, s.capacity, s.mayOpenNextTree, s.nextTreeOpen, s.feeWallet, s.noteCount], [1, 600, 1000, true, false, FEE.toBase58(), "1700"]);
  const payer = Keypair.generate().publicKey;
  const open = ["open-next-tree", "--program", PROGRAM.toBase58(), "--payer", payer.toBase58(), "--pool-file", "pool", "--notetree-file", "tree", "--out", "ix"];
  assert.equal(await runCli(open, m.deps), 0);
  const o = JSON.parse(m.out.at(-1)!), f = JSON.parse(new TextDecoder().decode(m.files.get("ix")!));
  assert.equal(NOTETREE_RENT_LAMPORTS, 26_697_600n, "R9-S1-01: mainnet/devnet tree rent at 2,575 lamports/byte");
  assert.equal(o.sent, false); assert.equal(o.newTree, 2); assert.equal(o.rentLamports, "26697600");
  assert.match(o.rentSource, /2,575/);
  assert.match(HELP["open-next-tree"]!, /about 0\.027 SOL/);
  assert.equal(f.ix.op, 65); assert.equal(f.ix.accounts[3].pubkey, notetreePda(PROGRAM, 2).toBase58());
  m.files.set("tree", treeAcct({ id: 1, next: 599, cap: 1000 }));
  assert.equal(await runCli(open, m.deps), 1); assert.match(m.out.at(-1)!, /OPEN_TREE/);
  m.files.set("tree", treeAcct({ id: 0, next: 900, cap: 1000 }));
  assert.equal(await runCli(open, m.deps), 1); assert.match(m.out.at(-1)!, /NOT_ACTIVE_TREE/);
  assert.equal(await runCli(["fee-destination", "--config-file", "cfg"], m.deps), 0);
  assert.equal(JSON.parse(m.out.at(-1)!).feeWallet, FEE.toBase58());
  m.files.set("cfg", configAcct(null));
  assert.equal(await runCli(["fee-destination", "--config-file", "cfg"], m.deps), 0);
  assert.equal(JSON.parse(m.out.at(-1)!).feeWallet, null);
  const ixBase = ["fee-destination-ix", "--program", PROGRAM.toBase58(), "--signer", GOV.toBase58(), "--out", "ix"];
  assert.equal(await runCli([...ixBase, "--destination", FEE.toBase58()], m.deps), 0);
  const p = JSON.parse(new TextDecoder().decode(m.files.get("ix")!));
  assert.equal(Buffer.from(p[0].data, "base64")[0], 66); assert.equal(p[0].programId, PROGRAM.toBase58());
  assert.deepEqual(p[0].keys.map((a: { isSigner: boolean; pubkey: string }) => [a.pubkey, a.isSigner]), [[configPda(PROGRAM).toBase58(), false], [GOV.toBase58(), true], [FEE.toBase58(), false]], "r28: the wallet is the third account");
  assert.equal(await runCli([...ixBase, "--destination", "float"], m.deps), 0);
  assert.equal(JSON.parse(m.out.at(-1)!).destination, null);
  assert.equal(await runCli([...ixBase, "--destination", floatPda(PROGRAM).toBase58()], m.deps), 1);
  assert.match(m.out.at(-1)!, /FEE_DEST/);
  assert.equal(await runCli([...ixBase, "--destination", FEE.toBase58(), "--send"], m.deps), 1);
  for (const c of ["tree-status", "open-next-tree", "fee-destination", "fee-destination-ix"]) assert.ok(HELP[c], c);
});

test("MCP: the four tree and fee-wallet tools exist and run through the CLI", async () => {
  for (const name of ["pool_tree_status", "pool_open_next_tree", "pool_fee_destination", "pool_fee_destination_ix"]) assert.ok(tools().some((t) => t.name === name), name);
  assert.throws(() => argvOf("fee-destination-ix", { destination: "float", rpc: "http://x" }), /does not send|unknown argument/);
  const m = mem();
  m.files.set("cfg", configAcct(FEE));
  const h = handler((stdout) => ({ ...m.deps, stdout }));
  const r = await h({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pool_fee_destination", arguments: { "config-file": "cfg" } } }) as { result: { isError: boolean; content: { text: string }[] } };
  assert.equal(r.result.isError, false);
  assert.equal(JSON.parse(r.result.content[0]!.text).feeWallet, FEE.toBase58());
});

// V7 r1 surface parity (scripts/surface-parity.ts): op 56 had an SDK builder but no CLI or MCP command.
test("CLI refund-ix and MCP pool_refund_ix: op 56 only at the last slot with no next tree, offline and unsigned", async () => {
  const m = mem(), dep = Keypair.generate().publicKey, relayer = Keypair.generate().publicKey;
  const leaf = noteFromSeed(new Uint8Array(32).fill(3), 10_000_000n).commitmentBytes;
  m.files.set("pool", poolAcct(2)); m.files.set("tree", treeAcct({ id: 2, next: 999, cap: 1000 }));
  const base = ["refund-ix", "--program", PROGRAM.toBase58(), "--payer", dep.toBase58(), "--commitment", Buffer.from(leaf).toString("hex"), "--pool-file", "pool", "--notetree-file", "tree", "--out", "ix"];
  assert.equal(await runCli(base, m.deps), 0);
  const o = JSON.parse(m.out.at(-1)!), f = JSON.parse(new TextDecoder().decode(m.files.get("ix")!));
  assert.equal(o.sent, false); assert.equal(o.op, 56);
  const want = refundIx(PROGRAM, dep, leaf, undefined, { activeTree: 2 });
  assert.deepEqual(f.ix.accounts, want.keys.map((k) => ({ pubkey: k.pubkey.toBase58(), isSigner: k.isSigner, isWritable: k.isWritable })));
  assert.equal(f.ix.dataB64, Buffer.from(want.data).toString("base64"));
  assert.equal(await runCli([...base, "--relayer", relayer.toBase58()], m.deps), 0);
  assert.equal(JSON.parse(new TextDecoder().decode(m.files.get("ix")!)).ix.accounts[4].pubkey, relayer.toBase58());
  m.files.set("tree", treeAcct({ id: 2, next: 998, cap: 1000 }));
  assert.equal(await runCli(base, m.deps), 1); assert.match(m.out.at(-1)!, /REFUND_CLOSED/);
  m.files.set("tree", treeAcct({ id: 2, next: 999, cap: 1000, standby: true }));
  assert.equal(await runCli(base, m.deps), 1); assert.match(m.out.at(-1)!, /REFUND_CLOSED/);
  m.files.set("tree", treeAcct({ id: 1, next: 999, cap: 1000 }));
  assert.equal(await runCli(base, m.deps), 1); assert.match(m.out.at(-1)!, /NOT_ACTIVE_TREE/);
  assert.equal(await runCli([...base, "--send"], m.deps), 1);
  assert.ok(tools().some((t) => t.name === "pool_refund_ix"));
  assert.throws(() => argvOf("refund-ix", { payer: dep.toBase58(), rpc: "http://x" }), /does not send|unknown argument/);
});
