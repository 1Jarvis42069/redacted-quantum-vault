// B-08 (r1): the leaf indexer rebuilds every note-tree leaf from chain history and fails closed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, Transaction, TransactionInstruction } from "@solana/web3.js";
import { base58, bytesEq, digestBytes, sha256Bytes } from "../src/bytes.ts";
import { createIx, depositIx, appendIx, lifecycleIx, uploadIx } from "../src/instructions.ts";
import { indexNoteTree, leavesFromHistory, verifyLeaves, type ChainTx } from "../src/indexer.ts";
import { notetreePda, rolePda } from "../src/layout.ts";
import { noteFromSeed } from "../src/note.ts";
import { NoteTree } from "../src/notetree.ts";
import { publicFromSetupInput } from "../src/public.ts";
import { unsignedV1 } from "../src/v1.ts";
import { cappedFiles } from "./capped-fixture.ts";
import { allocates } from "./payout-fixture.ts";
import { runCli } from "../src/cli.ts";
import { handler, tools } from "../src/mcp.ts";

const PROGRAM = new PublicKey(new Uint8Array(32).fill(0x9e));
const VAULT = new PublicKey(new Uint8Array(32).fill(0x71));
const BH = "11111111111111111111111111111111";
let n = 0;
const legacy = (payer: PublicKey, ixs: TransactionInstruction[], err: unknown = null): ChainTx => {
  const t = new Transaction({ feePayer: payer, recentBlockhash: BH }).add(...ixs);
  return { signature: `s${++n}`, slot: n, wire: t.serialize({ requireAllSignatures: false, verifySignatures: false }), err, inner: [] };
};
const v1 = (payer: PublicKey, ix: TransactionInstruction): ChainTx =>
  ({ signature: `s${++n}`, slot: n, wire: unsignedV1({ payer, blockhash: BH, ixs: [ix], cuLimit: 200_000, heapBytes: null }), err: null, inner: [] });
/** A vault-style outer call whose only effect is the pool instructions it invokes (inner instructions). */
const cpi = (payer: PublicKey, inner: TransactionInstruction[]): ChainTx => {
  const keys = inner.flatMap((ix) => [{ pubkey: ix.programId, isSigner: false, isWritable: false }, ...ix.keys.map((k) => ({ ...k, isSigner: k.pubkey.equals(payer) }))]);
  const tx = legacy(payer, [new TransactionInstruction({ programId: VAULT, keys, data: Buffer.from([1]) })]);
  const m = Transaction.from(tx.wire).compileMessage();
  const at = (k: PublicKey) => m.accountKeys.findIndex((x) => x.equals(k));
  tx.inner = [{ index: 0, instructions: inner.map((ix) => ({ programIdIndex: at(ix.programId), accounts: ix.keys.map((k) => at(k.pubkey)), data: new Uint8Array(ix.data) })) }];
  return tx;
};

function world() {
  const payer = Keypair.generate().publicKey;
  const a = noteFromSeed(new Uint8Array(32).fill(1), 20_000_000n), b = noteFromSeed(new Uint8Array(32).fill(2), 30_000_000n);
  const depA = depositIx(PROGRAM, payer, 20_000_000n, a.preBytes), depB = depositIx(PROGRAM, payer, 30_000_000n, b.preBytes);
  const leafA = depA.data.subarray(45, 81), leafB = depB.data.subarray(45, 81);
  const input = cappedFiles(0).files["/setup"]!;
  const digest = sha256Bytes(input);
  const nf = new Uint8Array(32).fill(0x33);
  const cOut = digestBytes(publicFromSetupInput(input).cOut);
  const recipient = Keypair.generate().publicKey;
  // Input uploads: the create (twice, as createGrows sends it), legacy parts, the last part in a v1 transaction.
  const uploads: ChainTx[] = [legacy(payer, [createIx(PROGRAM, payer, digest, "input", input.length)]), legacy(payer, [createIx(PROGRAM, payer, digest, "input", input.length)])];
  const step = 700;
  for (let off = 0; off < input.length; off += step) {
    const ix = uploadIx(PROGRAM, payer, digest, "input", off, input.subarray(off, Math.min(input.length, off + step)));
    uploads.push(off + step >= input.length ? v1(payer, ix) : legacy(payer, [ix]));
  }
  const pay = lifecycleIx(PROGRAM, payer, digest, nf, recipient, 41);
  const history: ChainTx[] = [
    legacy(payer, [depA]),
    legacy(payer, [appendIx(PROGRAM, payer, leafA)], { InstructionError: [0, { Custom: 1 }] }), // failed: no append
    legacy(payer, [appendIx(PROGRAM, payer, leafA)]),
    cpi(payer, [depB, appendIx(PROGRAM, payer, leafB)]), // vault deposit: both steps by CPI
    allocates(v1(payer, pay), pay.keys[8]!.pubkey, PROGRAM), // the payout creates the nullifier (V7 r1 B-M1)
    legacy(payer, [pay]), // repeated op 41 on a paid nullifier: no append
  ];
  const inputKey = rolePda(PROGRAM, payer, digest, "input").key;
  const uploadsOf = (k: PublicKey) => (k.equals(inputKey) ? uploads : []);
  return { payer, history, uploads, uploadsOf, inputKey, expected: [leafA, leafB, cOut], recipient, pay, digest, nf };
}

test("B-08 indexer: top-level and CPI deposits, a v1 payout with v1 uploads, a repeated op 41: leaves replay to the account", () => {
  const w = world();
  const leaves = leavesFromHistory(PROGRAM, w.history, w.uploadsOf);
  assert.equal(leaves.length, 3, "two deposits and one change note; the failed and repeated calls add nothing");
  w.expected.forEach((l, i) => assert.ok(bytesEq(leaves[i]!, l), `leaf ${i}`));
  verifyLeaves(NoteTree.fromLeaves(w.expected).encodeAccount(), leaves);
});

test("B-08 indexer: a hole, a bad upload, or an account with more leaves fails closed", () => {
  const w = world();
  assert.throws(() => leavesFromHistory(PROGRAM, w.history.slice(1), w.uploadsOf), (e: { code?: string }) => e.code === "INDEX_GAP");
  const bad = w.uploads.slice(0, -1); // the last input part is missing
  assert.throws(() => leavesFromHistory(PROGRAM, w.history, (k) => (k.equals(w.inputKey) ? bad : [])), (e: { code?: string }) => e.code === "INDEX_NO_INPUT");
  const leaves = leavesFromHistory(PROGRAM, w.history, w.uploadsOf);
  const more = NoteTree.fromLeaves([...w.expected, w.expected[0]!]).encodeAccount();
  assert.throws(() => verifyLeaves(more, leaves), (e: { code?: string }) => e.code === "TREE_MISMATCH");
  const other = NoteTree.fromLeaves([w.expected[1]!, w.expected[0]!, w.expected[2]!]).encodeAccount();
  assert.throws(() => verifyLeaves(other, leaves), (e: { code?: string }) => e.code === "TREE_MISMATCH", "same count, other order");
});

/** A node: newest-first signature pages, base64 transactions (any version), base58 inner data, the account at `slot`. */
function node(byAddr: Map<string, ChainTx[]>, account: Uint8Array, slot: number) {
  const all = new Map([...byAddr.values()].flat().map((t) => [t.signature, t]));
  const calls = { pages: 0 };
  const rpc = async (method: string, params: unknown[]): Promise<unknown> => {
    if (method === "getSignaturesForAddress") {
      calls.pages++;
      const [addr, o] = params as [string, { limit: number; before?: string }];
      const newest = [...(byAddr.get(addr) ?? [])].reverse();
      const from = o.before ? newest.findIndex((t) => t.signature === o.before) + 1 : 0;
      return newest.slice(from, from + o.limit).map((t) => ({ signature: t.signature, err: t.err, slot: t.slot }));
    }
    if (method === "getTransaction") {
      const t = all.get(params[0] as string)!;
      return { slot: t.slot, transaction: [Buffer.from(t.wire).toString("base64"), "base64"],
        meta: { err: t.err, innerInstructions: t.inner.map((g) => ({ index: g.index, instructions: g.instructions.map((ix) => ({ ...ix, data: base58(ix.data) })) })) } };
    }
    if (method === "getAccountInfo") return { context: { slot }, value: { data: [Buffer.from(account).toString("base64"), "base64"] } };
    throw new Error(method);
  };
  return { rpc, calls };
}

test("B-08 indexer over RPC: v1 and CPI history; an append after the anchored slot is left out and the result verifies", async () => {
  const w = world();
  const anchor = w.history.at(-1)!.slot;
  const late = noteFromSeed(new Uint8Array(32).fill(9), 40_000_000n);
  const dep = depositIx(PROGRAM, w.payer, 40_000_000n, late.preBytes);
  const after = [legacy(w.payer, [dep]), legacy(w.payer, [appendIx(PROGRAM, w.payer, dep.data.subarray(45, 81))])];
  const tree = notetreePda(PROGRAM);
  const { rpc } = node(new Map([[tree.toBase58(), [...w.history, ...after]], [w.inputKey.toBase58(), w.uploads]]), NoteTree.fromLeaves(w.expected).encodeAccount(), anchor);
  const r = await indexNoteTree({ rpc, programId: PROGRAM });
  assert.equal(r.nextIndex, 3);
  assert.equal(r.slot, anchor);
  w.expected.forEach((l, i) => assert.ok(bytesEq(r.leaves[i]!, l), `leaf ${i}`));
});

test("B-08 indexer over RPC: 2,500 tree signatures across three pages replay to the account", { timeout: 120_000 }, async () => {
  const payer = Keypair.generate().publicKey;
  const history: ChainTx[] = [], leaves: Uint8Array[] = [];
  for (let i = 0; i < 1250; i++) {
    const seed = new Uint8Array(32); new DataView(seed.buffer).setUint32(0, i + 1, true);
    const dep = depositIx(PROGRAM, payer, 10_000_000n, noteFromSeed(seed, 10_000_000n).preBytes);
    const leaf = dep.data.subarray(45, 81);
    history.push(legacy(payer, [dep]), legacy(payer, [appendIx(PROGRAM, payer, leaf)]));
    leaves.push(leaf);
  }
  const { rpc, calls } = node(new Map([[notetreePda(PROGRAM).toBase58(), history]]), NoteTree.fromLeaves(leaves).encodeAccount(), history.at(-1)!.slot);
  const r = await indexNoteTree({ rpc, programId: PROGRAM });
  assert.equal(calls.pages, 3);
  assert.equal(r.nextIndex, 1250);
});

test("B-08 CLI and MCP: leaves from a history file match the account; a file with a gap is refused", async () => {
  const w = world();
  const raw = (t: ChainTx) => ({ signature: t.signature, slot: t.slot, transaction: [Buffer.from(t.wire).toString("base64"), "base64"],
    meta: { err: t.err, innerInstructions: t.inner.map((g) => ({ index: g.index, instructions: g.instructions.map((ix) => ({ ...ix, data: base58(ix.data) })) })) } });
  const good = { tree: w.history.map(raw), inputs: { [w.inputKey.toBase58()]: w.uploads.map(raw) } };
  const files: Record<string, Uint8Array> = {
    "/h": new TextEncoder().encode(JSON.stringify(good)),
    "/gap": new TextEncoder().encode(JSON.stringify({ ...good, tree: good.tree.slice(1) })),
    "/t": NoteTree.fromLeaves(w.expected).encodeAccount(),
  };
  const out: string[] = [];
  const deps = { stdout: (l: string) => out.push(l), stderr: () => undefined, env: {}, readFile: (p: string) => files[p]!, writeFile: (p: string, d: Uint8Array) => { files[p] = d; }, randomBytes: (k: number) => new Uint8Array(k) };
  assert.equal(await runCli(["leaves", "--program", PROGRAM.toBase58(), "--history-file", "/h", "--notetree-file", "/t", "--out", "/o"], deps), 0, out.at(-1));
  assert.deepEqual(JSON.parse(new TextDecoder().decode(files["/o"])), w.expected.map((l) => Buffer.from(l).toString("hex")));
  assert.equal(await runCli(["leaves", "--program", PROGRAM.toBase58(), "--history-file", "/gap", "--notetree-file", "/t", "--out", "/o2"], deps), 1);
  assert.equal(JSON.parse(out.at(-1)!).error.code, "INDEX_GAP");
  const h = handler(() => deps);
  const r = await h({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pool_leaves", arguments: { program: PROGRAM.toBase58(), "history-file": "/h", "notetree-file": "/t", out: "/o3" } } }) as { result: { isError: boolean } };
  assert.equal(r.result.isError, false);
  assert.ok(tools().some((t) => t.name === "pool_leaves"));
});

// V7 r1 B-M1 (reviewer B): op 41 returns Ok WITHOUT paying when it records a refusal: a top-up born before a pause
// (PAUSE_REFUSED_BIT) or a recipient the program owns (UNPAYABLE_BIT). Neither creates the nullifier nor appends, and
// on the wire the two look the same: a successful op 41 with no inner instruction. They must add no leaf and must not
// mark the nullifier paid, so a later real payment of that note still indexes.
test("V7-B: successful no-append op 41 does not invent a change leaf (top level, v1, CPI, over RPC)", async () => {
  const w = world();
  const deposits = w.history.slice(0, 4);
  const two = NoteTree.fromLeaves(w.expected.slice(0, 2)).encodeAccount();
  for (const refusal of [legacy(w.payer, [w.pay]), v1(w.payer, w.pay), cpi(w.payer, [w.pay])]) {
    const leaves = leavesFromHistory(PROGRAM, [...deposits, refusal], w.uploadsOf);
    assert.equal(leaves.length, 2, "a recorded refusal appends nothing");
    verifyLeaves(two, leaves);
  }
  const tree = notetreePda(PROGRAM);
  const hist = [...deposits, legacy(w.payer, [w.pay])];
  const { rpc } = node(new Map([[tree.toBase58(), hist], [w.inputKey.toBase58(), w.uploads]]), two, hist.at(-1)!.slot);
  assert.equal((await indexNoteTree({ rpc, programId: PROGRAM })).nextIndex, 2, "over RPC");
});

test("V7-B: a recorded refusal leaves the nullifier unpaid: the later real payout still appends, once", () => {
  const w = world();
  const deposits = w.history.slice(0, 4);
  const paid = allocates(v1(w.payer, w.pay), w.pay.keys[8]!.pubkey, PROGRAM);
  const leaves = leavesFromHistory(PROGRAM, [...deposits, legacy(w.payer, [w.pay]), paid, legacy(w.payer, [w.pay])], w.uploadsOf);
  assert.equal(leaves.length, 3, "refusal, payout, repeat: one change leaf");
  verifyLeaves(NoteTree.fromLeaves(w.expected).encodeAccount(), leaves);
  const viaCpi = leavesFromHistory(PROGRAM, [...deposits, cpi(w.payer, [w.pay]), allocates(cpi(w.payer, [w.pay]), w.pay.keys[8]!.pubkey, PROGRAM)], w.uploadsOf);
  assert.equal(viaCpi.length, 3, "the same by CPI");
});

test("V7-B: refused in tree 0, then paid into tree 1: tree 1's index counts the real payment", () => {
  const w = world();
  const deposits = w.history.slice(0, 4);
  const refusedIn0 = legacy(w.payer, [w.pay]); // names tree 0 at a[12], records a refusal
  const pay1 = lifecycleIx(PROGRAM, w.payer, w.digest, w.nf, w.recipient, 41, { activeTree: 1 });
  const paidIn1 = allocates(legacy(w.payer, [pay1]), pay1.keys[8]!.pubkey, PROGRAM);
  const leaves = leavesFromHistory(PROGRAM, [paidIn1], w.uploadsOf, { tree: 1, prior: [...deposits, refusedIn0] });
  assert.deepEqual(leaves.map((l) => Buffer.from(l).toString("hex")), [Buffer.from(w.expected[2]!).toString("hex")]);
  // And a real payout in tree 0 still marks it paid: a repeat naming tree 1 appends nothing there.
  const paidIn0 = allocates(legacy(w.payer, [w.pay]), w.pay.keys[8]!.pubkey, PROGRAM);
  assert.equal(leavesFromHistory(PROGRAM, [legacy(w.payer, [pay1])], w.uploadsOf, { tree: 1, prior: [...deposits, paidIn0] }).length, 0);
});

// V7 r2 F-1 (reviewer B, High): System Assign to the current owner needs no signature, so anyone can put
// Assign(nullifier -> System) next to a refused op 41. The round-1 rule counted it as the payout's nullifier creation and
// the tree never replayed again (TREE_MISMATCH forever). Evidence must be an Allocate / CreateAccount that the op 41
// itself issued.
const SYSTEM_ID = new PublicKey(new Uint8Array(32));
const assignToSystem = (k: PublicKey) => new TransactionInstruction({ programId: SYSTEM_ID, keys: [{ pubkey: k, isSigner: false, isWritable: true }], data: Buffer.concat([Buffer.from([1, 0, 0, 0]), SYSTEM_ID.toBuffer()]) });

test("V7 r2 F-1: refusal + unsigned Assign of the nullifier adds no leaf (top level and by CPI)", () => {
  const w = world();
  const deposits = w.history.slice(0, 4);
  const two = NoteTree.fromLeaves(w.expected.slice(0, 2)).encodeAccount();
  for (const poison of [legacy(w.payer, [assignToSystem(w.pay.keys[8]!.pubkey), w.pay]), legacy(w.payer, [w.pay, assignToSystem(w.pay.keys[8]!.pubkey)]),
    cpi(w.payer, [w.pay, assignToSystem(w.pay.keys[8]!.pubkey)])]) {
    const leaves = leavesFromHistory(PROGRAM, [...deposits, poison], w.uploadsOf);
    assert.equal(leaves.length, 2, "a refused op 41 next to a free Assign appends nothing");
    verifyLeaves(two, leaves);
  }
});

test("V7 r2 F-1: the same poison in a prior tree does not mark the note paid; tree 1 keeps its real change leaf", () => {
  const w = world();
  const deposits = w.history.slice(0, 4);
  const poisonIn0 = legacy(w.payer, [assignToSystem(w.pay.keys[8]!.pubkey), w.pay]);
  const pay1 = lifecycleIx(PROGRAM, w.payer, w.digest, w.nf, w.recipient, 41, { activeTree: 1 });
  const paidIn1 = allocates(legacy(w.payer, [pay1]), pay1.keys[8]!.pubkey, PROGRAM);
  const leaves = leavesFromHistory(PROGRAM, [paidIn1], w.uploadsOf, { tree: 1, prior: [...deposits, poisonIn0] });
  assert.deepEqual(leaves.map((l) => Buffer.from(l).toString("hex")), [Buffer.from(w.expected[2]!).toString("hex")]);
});

test("V7 r2 F-1: refusal by session B then payout by session A in one transaction: A's change leaf counts", () => {
  const w = world();
  const deposits = w.history.slice(0, 4);
  const payB = lifecycleIx(PROGRAM, w.payer, new Uint8Array(32).fill(0xb2), w.nf, w.recipient, 41); // same note, other session, refused
  // Top level: A's Allocate + Assign sit under top-level index 1 (A), B's group 0 is empty.
  const top = allocates(legacy(w.payer, [payB, w.pay]), w.pay.keys[8]!.pubkey, PROGRAM, 1);
  // By CPI: one vault call invokes B, then A, then A's own System calls.
  const viaCpi = allocates(cpi(w.payer, [payB, w.pay]), w.pay.keys[8]!.pubkey, PROGRAM, 0);
  for (const tx of [top, viaCpi]) {
    const leaves = leavesFromHistory(PROGRAM, [...deposits, tx], w.uploadsOf);
    assert.equal(leaves.length, 3);
    verifyLeaves(NoteTree.fromLeaves(w.expected).encodeAccount(), leaves);
  }
});

test("V7 r1 F-3 (strengthened in r2): a refusal by one session, then the real payout by another: the payout's leaf, not the refusal's", () => {
  // Round-1 source counted every successful op 41; with two sessions of different change notes it would pick B's.
  const w = world();
  const deposits = w.history.slice(0, 4);
  const inputB = cappedFiles(1).files["/setup"]!, digestB = sha256Bytes(inputB);
  const uploadsB = [legacy(w.payer, [createIx(PROGRAM, w.payer, digestB, "input", inputB.length)])];
  for (let off = 0; off < inputB.length; off += 700) uploadsB.push(legacy(w.payer, [uploadIx(PROGRAM, w.payer, digestB, "input", off, inputB.subarray(off, Math.min(inputB.length, off + 700)))]));
  const keyB = rolePda(PROGRAM, w.payer, digestB, "input").key;
  assert.notEqual(Buffer.from(digestBytes(publicFromSetupInput(inputB).cOut)).toString("hex"), Buffer.from(w.expected[2]!).toString("hex"), "fixture: the two sessions have different change notes");
  const uploadsOf = (k: PublicKey) => (k.equals(keyB) ? uploadsB : w.uploadsOf(k));
  const refusedB = legacy(w.payer, [lifecycleIx(PROGRAM, w.payer, digestB, w.nf, w.recipient, 41)]);
  const paidA = allocates(v1(w.payer, w.pay), w.pay.keys[8]!.pubkey, PROGRAM);
  const leaves = leavesFromHistory(PROGRAM, [...deposits, refusedB, paidA, legacy(w.payer, [w.pay])], uploadsOf);
  verifyLeaves(NoteTree.fromLeaves(w.expected).encodeAccount(), leaves);
});
