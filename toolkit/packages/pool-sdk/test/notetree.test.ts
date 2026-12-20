import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import { bytesEq, hex, sha256Bytes } from "../src/bytes.ts";
import { PoolError } from "../src/errors.ts";
import { appendIx, depositIx, serializedLength } from "../src/instructions.ts";
import { noteFromSeed } from "../src/note.ts";
import { MIN_DEPOSIT_LAMPORTS, NOTETREE_BYTES, PACKET_DATA_SIZE, FRONTIER_OFF, RING_OFF, IX_SYSVAR, configPda, floatPda, pendingPda, seenPda } from "../src/layout.ts";
import { P } from "../src/field.ts";
import { emptyRootBytes, emptyRootLimbs, pathForNote, readNoteTree, rootInRing, NoteTree } from "../src/notetree.ts";
import { buildDeposit } from "../src/plan.ts";

/** `ZERO[20]` from pool-ref/pool/stmt/src/notetree.rs. */
const EMPTY_ROOT_LIMBS = [161128268, 1471288321, 635774934, 362968931, 338092530, 705258175, 1205794646, 256721004, 145002421];

/**
 * Bytes from `cargo run --example dump_notetree -p pool-stmt` (pool-ref 6d80a80, 2026-11-27).
 * Five leaves, limb i of leaf k is k*100+i+1. Proof is leaf index 2.
 */
const RUST = {
  empty: "4c9f9a090114b257d627e5256377a215f2e12614bf62092a56f7de476c404d0fb58fa408",
  roots: [
    "7e80f53aadf4f7074a98c131a3713a1a57eb073994eff12e2f93ee52829e3d1e4ed82b13",
    "ce7a742b3cf73f2a91e12f390911c13e23fb802aadac760685093622800259464af7ec29",
    "0b99b70aed953b1740fd303a73a92e3045da352cae57f70c91b0c73ff3ce874b20f3c446",
    "d89f3a77748498598af5246c2d5209172688c968796c6d39f299d766f0f58c75760f1a21",
    "d93e6d37105e4f1b42fb5e60c36863742f1d6e1f7de2a21a2495925b5b07721018455408",
  ],
  proof2: [
    "2d0100002e0100002f010000300100003101000032010000330100003401000035010000",
    "eb6f857426e01d61a5a290335d06d75a92e53033be33627124742e55388ce33593a89a10",
    "385e024233006e5d3a36fd3c222d2d035065de50bb8a3502ecf2b407b7453751d198201a",
    "30f19f3da328cf3704ab87577e8b5817f60aba1db4f5ee340981ab6e3d308d2f63103e14",
    "6a162902a40ec22989470c2adb01b72b3419c93910911c5af3c4a6657f88522febdcee4d",
    "3cb02e349a8c8a734db59b7694438912cf0c7a32533b770ce1906f4ad44e75211601a22e",
    "abcbc713cd4a0c1365ff7752bc01a06a2e739975b9e96b79474aa22e0162a217d2765c58",
    "2c187213fa3d6814c6e7b624a11751644c335d3f90617c6b51a2da581c6531571a45c618",
    "7d37ea5d3e863a0fa6912a4f505b3f5a400d806d454bd6208b7afc0148b68a2235e8cf6e",
    "c153d6760e3c643f7ad5a76b30ca4b7bbdfa6b79d1401d7c021919203ea74008cd0e1400",
    "3dd4320a8cfbd6397e24ac5d590e7063847d05593d21ad5635a3aa3a35272c1da837b43d",
    "bc0893134b0f16279d886769ab7ae5505154675066cbc606a12e2a4fbf17a67005258a15",
    "0152b40e07f4c6425b8001514075585af2e04c70cbfb8f6ce153f86e4891663f3aa87739",
    "f0dbf35f656f521d91b9b7518549ee10ef32031afaab8f36c7bb431cfd37452d59894d15",
    "0af0941ee113a7071d7c244674720c6ff43e4b686c68ac459dcfad2e3d995d0566993d47",
    "20959a0ec29e4c6e59f2cb19276de541bd79750ce9e77c3ce44fe758c325bb76edbf7a36",
    "79eaef1325b3ec68ee7066324d03e91ce987c44a1b3adf5ce40a6a5ed522e20f4940c654",
    "87466c757be38d75031944362c44f219649a1e3efb99b13f84369d098936c7366fdc2a6c",
    "a2655e6625ec6069f6bdb33253f2ed7dacab354ff48a52031403d40293e3b7351f887673",
    "c49bd87afe92d55d22b3990d5e7b813cd7108805a5b4875867924d7e87dc8e419e831324",
  ],
  proof0Sib0: "65000000660000006700000068000000690000006a0000006b0000006c0000006d000000",
};

function leaf(k: number): Uint8Array {
  const out = new Uint8Array(36);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 9; i++) view.setUint32(i * 4, k * 100 + i + 1, true);
  return out;
}

test("empty root matches the rust zero table", () => {
  assert.deepEqual(emptyRootLimbs(), EMPTY_ROOT_LIMBS);
  assert.equal(hex(emptyRootBytes()), RUST.empty);
});

test("roots after five inserts and the path for leaf 2 match the rust dump", () => {
  const leaves = [0, 1, 2, 3, 4].map(leaf);
  const tree = NoteTree.empty();
  const roots: string[] = [];
  for (const row of leaves) {
    tree.append(row);
    roots.push(hex(tree.rootBytes()));
  }
  assert.deepEqual(roots, RUST.roots);
  const proof = tree.proof(2);
  assert.equal(hex(proof.root), RUST.roots[4]);
  assert.equal(proof.siblings.length, 20 * 36);
  for (let i = 0; i < 20; i++) {
    assert.equal(hex(proof.siblings.subarray(i * 36, (i + 1) * 36)), RUST.proof2[i]);
  }
  const first = NoteTree.fromLeaves(leaves).proof(0);
  assert.equal(hex(first.siblings.subarray(0, 36)), RUST.proof0Sib0);
});

test("account layout matches init, and a path opens only for the caller's leaves", () => {
  const tree = NoteTree.empty();
  const account = tree.encodeAccount();
  assert.equal(account.length, NOTETREE_BYTES);
  assert.equal(account[0], 1);
  assert.equal(account[1], 20);
  assert.equal(account[2], 0);
  assert.equal(account[3], 1);
  const view = readNoteTree(account);
  assert.equal(view.nextIndex, 0);
  assert.equal(view.ringHead, 0);
  assert.equal(view.rootCount, 1);
  assert.ok(bytesEq(account.subarray(RING_OFF, RING_OFF + 36), emptyRootBytes()));
  assert.ok(rootInRing(view, emptyRootBytes()));
  assert.equal(rootInRing(view, leaf(0)), false);

  const leaves = [0, 1, 2, 3, 4].map(leaf);
  for (const row of leaves) tree.append(row);
  const filled = tree.encodeAccount();
  const filledView = readNoteTree(filled);
  assert.equal(filledView.nextIndex, 5);
  assert.equal(filledView.ringHead, 5);
  assert.equal(filledView.rootCount, 6);
  assert.equal(FRONTIER_OFF, 64);
  const path = pathForNote(filled, leaves, 2);
  assert.equal(path.siblings.length, 720);
  assert.ok(bytesEq(path.root, tree.rootBytes()));
  assert.ok(rootInRing(filledView, path.root));
  const opened = NoteTree.fromLeaves(leaves).proof(2);
  assert.ok(bytesEq(opened.siblings, path.siblings));

  const bad = filled.slice();
  bad[FRONTIER_OFF] = (bad[FRONTIER_OFF] ?? 0) ^ 1;
  assert.throws(() => pathForNote(bad, leaves, 2), (e: unknown) => e instanceof PoolError && e.code === "TREE_MISMATCH");
  assert.throws(() => pathForNote(filled, leaves, 9), (e: unknown) => e instanceof PoolError && e.code === "BAD_LEAF_INDEX");
  assert.throws(() => readNoteTree(new Uint8Array(10)), (e: unknown) => e instanceof PoolError && e.code === "BAD_NOTETREE");
  const odd = leaf(0);
  new DataView(odd.buffer).setUint32(0, P, true);
  assert.throws(() => tree.append(odd), (e: unknown) => e instanceof PoolError && e.code === "BAD_DEPOSIT");
});

test("deposit is op 53 then op 55, and each fits in a packet", () => {
  const programId = new PublicKey(new Uint8Array(32).fill(7));
  const payer = new PublicKey(new Uint8Array(32).fill(8));
  const note = noteFromSeed(new Uint8Array(32).fill(5), 20_000_000n);
  const ix = depositIx(programId, payer, 20_000_000n, note.preBytes);
  assert.equal(ix.data[0], 53);
  assert.equal(ix.data.length, 81);
  assert.equal(hex(ix.data.subarray(9, 45)), hex(note.preBytes));
  assert.equal(hex(ix.data.subarray(45, 81)), hex(note.commitmentBytes));
  assert.equal(ix.keys.length, 7, "be7608c: pending and seen PDAs");
  assert.equal(ix.keys[0]!.isSigner, true);
  assert.equal(ix.keys[2]!.isWritable, true);
  assert.equal(ix.keys[3]!.isWritable, false);
  assert.ok(ix.keys[5]!.pubkey.equals(pendingPda(programId, note.commitmentBytes)));
  assert.equal(ix.keys[5]!.isWritable, true);
  assert.ok(ix.keys[6]!.pubkey.equals(seenPda(programId, note.commitmentBytes)));
  assert.equal(ix.keys[6]!.isWritable, true);
  assert.ok(serializedLength([ix]) <= PACKET_DATA_SIZE);
  // Sponsored: the relayer signs op 53 as an 8th account, and op 55 (V7 7.7) adds the relayer, then float, Config and the
  // instructions sysvar.
  const relayer = new PublicKey(new Uint8Array(32).fill(9));
  const six = depositIx(programId, payer, 20_000_000n, note.preBytes, relayer);
  assert.equal(six.keys.length, 8); assert.ok(six.keys[7]!.pubkey.equals(relayer)); assert.equal(six.keys[7]!.isSigner, true);
  const relayedAppend = appendIx(programId, payer, note.commitmentBytes, relayer);
  assert.equal(relayedAppend.keys.length, 9); assert.equal(relayedAppend.keys[4]!.isSigner, true);
  assert.ok(relayedAppend.keys[5]!.pubkey.equals(floatPda(programId))); assert.ok(relayedAppend.keys[6]!.pubkey.equals(configPda(programId)));
  assert.ok(relayedAppend.keys[7]!.pubkey.equals(floatPda(programId))); assert.ok(relayedAppend.keys[8]!.pubkey.equals(IX_SYSVAR));
  const append = appendIx(programId, payer, note.commitmentBytes);
  assert.deepEqual([...append.data], [55]);
  assert.ok(append.keys[0]!.pubkey.equals(ix.keys[5]!.pubkey));
  assert.ok(append.keys[3]!.pubkey.equals(payer));
  assert.ok(append.keys.every((k) => !k.isSigner));
  const session = buildDeposit({ programId, payer, amount: 20_000_000n, pre: note.preBytes, commitment: note.commitmentBytes });
  assert.equal(session.kind, "shield");
  assert.equal(session.nullifierHashHex, "0".repeat(64));
  assert.equal(session.digestHex, hex(sha256Bytes(note.commitmentBytes)));
  assert.equal(session.warnings[0]!.code, "DEPOSIT_LINKS_WALLET");
  assert.deepEqual(session.txs.map((t) => t.ixs[0]!.op), [53, 55]);
  assert.throws(() => depositIx(programId, payer, MIN_DEPOSIT_LAMPORTS - 1n, note.preBytes), (e: unknown) => e instanceof PoolError && e.code === "MIN_DEPOSIT");
  const other = noteFromSeed(new Uint8Array(32).fill(5), 30_000_000n).commitmentBytes;
  assert.throws(() => buildDeposit({ programId, payer, amount: 20_000_000n, pre: note.preBytes, commitment: other }), (e: unknown) => e instanceof PoolError && e.code === "DEPOSIT_BIND");
  const odd = new Uint8Array(36).fill(0xff);
  assert.throws(() => depositIx(programId, payer, 20_000_000n, odd), (e: unknown) => e instanceof PoolError && e.code === "BAD_DEPOSIT");
});
