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
  return { payer, history, uploads, uploadsOf, inputKey, expected: [leafA, leafB, cOut], recipient };
}

test('B2-F2 foreign same-digest upload leaves the honest tree unchanged',()=>{
 const w=world();
 const setup=cappedFiles(0).files['/setup']!;const digest=sha256Bytes(setup);
 const attacker=Keypair.generate().publicKey;
 const poison=uploadIx(PROGRAM,attacker,digest,'input',0,new Uint8Array([setup[0]!^1]));
 // The honest input is a legal extra readonly account, hence this tx is in its history.
 poison.keys.push({pubkey:w.inputKey,isSigner:false,isWritable:false});
 const tx=legacy(attacker,[poison]);
 assert.notEqual(poison.keys[1]!.pubkey.toBase58(),w.inputKey.toBase58());
 const original=leavesFromHistory(PROGRAM,w.history,w.uploadsOf);
 assert.equal(original.length,3);
 assert.deepEqual(leavesFromHistory(PROGRAM,w.history,k=>k.equals(w.inputKey)?[...w.uploads,tx]:[]), original);

});

test('B2-F2 foreign same-digest create cannot reset honest input length',()=>{
 const w=world(),setup=cappedFiles(0).files['/setup']!,digest=sha256Bytes(setup),attacker=Keypair.generate().publicKey;
 const poison=createIx(PROGRAM,attacker,digest,'input',1);
 poison.keys.push({pubkey:w.inputKey,isSigner:false,isWritable:false});
 const tx=legacy(attacker,[poison]);
 assert.deepEqual(leavesFromHistory(PROGRAM,w.history,k=>k.equals(w.inputKey)?[...w.uploads,tx]:[]),leavesFromHistory(PROGRAM,w.history,w.uploadsOf));
});
