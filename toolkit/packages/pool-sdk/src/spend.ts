// Withdraw increment 4: prove a spend only from the note file the user already saved.
// planExit (anon.ts) writes the change note into the file first. Everything the prover needs (witness seed, value,
// pre-output of the change) is read back out of that saved ciphertext here, so a proof can never pay out to a change
// note that is not in the saved file. After proving, the public statement is checked against the saved change note,
// the recipient, the amount, the input nullifier and the proof root before any file is written or anything is sent.
import { bytesEq, digestBytes, hex, unhex } from "./bytes.ts";
import { PoolError } from "./errors.ts";
import { noteFromSeed } from "./note.ts";
import { parsePublicBin, publicFromSetupInput, type PublicStatement } from "./public.ts";
import { noteById } from "./anon.ts";
import { proveNode, type ProveOptions, type ProveRequest, type SplitBundle } from "./prover.ts";
import { decryptStore } from "./store.ts";
import { CAP_TREE_COUNT, QUERIES_T192 } from "./layout.ts";

export interface SpendFromSavedInput {
  /** The encrypted note file exactly as saved after planExit. Not the in-memory plaintext. */
  savedStore: Uint8Array;
  passphrase: string;
  noteId: string;
  changeId: string;
  /** 32-byte address the proof binds (the exit recipient). */
  recipient: Uint8Array;
  pubAmount: bigint;
  /** Verified leaves (snapshot.ts loadLeaves / loadLeavesOnChain) and the note tree account they open to. */
  noteTree: Uint8Array;
  leaves: Uint8Array[];
  /** The root the leaves were verified against (LoadedLeaves.root). The proof must use it. */
  root: Uint8Array;
  osRand: Uint8Array;
}

export interface SpendRequest {
  req: ProveRequest;
  leafIndex: number;
  changeCommitment: Uint8Array;
  /** 36-byte Poseidon nullifier of the input note (public.bin carries this, not its SHA-256). */
  nullifier: Uint8Array;
  root: Uint8Array;
}

export async function spendRequestFromSaved(input: SpendFromSavedInput): Promise<SpendRequest> {
  if (input.recipient.length !== 32) throw new PoolError("BAD_PROVE_REQUEST", "The recipient is 32 bytes.");
  if (input.pubAmount <= 0n) throw new PoolError("BAD_PROVE_REQUEST", "Pay out a positive amount.");
  const plain = await decryptStore(input.savedStore, input.passphrase).catch((e: unknown) => {
    if (e instanceof PoolError) throw e;
    throw new PoolError("BAD_STORE", "The opened note file is malformed.");
  });
  const note = noteById(plain, input.noteId);
  const change = (() => {
    try { return noteById(plain, input.changeId); } catch { throw new PoolError("CHANGE_NOT_SAVED", "The change note is not in the saved file. Plan the exit and save the file first."); }
  })();
  if (note.state !== "change-planned") throw new PoolError("CHANGE_NOT_SAVED", "This note has no saved exit plan. Plan the exit and save the file first.");
  if (change.state !== "change-planned" || change.parent !== note.id) {
    throw new PoolError("CHANGE_NOT_SAVED", "The saved change note does not belong to this note.");
  }
  if (change.exitRecipientHex !== hex(input.recipient)) {
    throw new PoolError("CHANGE_NOT_SAVED", "The saved exit plan does not name this recipient. Abandon the exit and plan it again.");
  }
  // Validate before BigInt: native conversion errors echo their input, which came from secret plaintext.
  for (const n of [note, change]) {
    if (typeof n.value !== "string" || !/^(0|[1-9][0-9]{0,19})$/.test(n.value) || BigInt(n.value) > 0xffffffffffffffffn
      || typeof n.seedHex !== "string" || !/^[0-9a-fA-F]{64}$/.test(n.seedHex)) {
      throw new PoolError("BAD_STORE", "The saved note has an invalid value or seed.");
    }
  }
  const vIn = BigInt(note.value);
  if (input.pubAmount > vIn) throw new PoolError("PROVE_AMOUNT", "An exit cannot pay more than the note.", -2);
  if (BigInt(change.value) !== vIn - input.pubAmount) {
    throw new PoolError("CHANGE_NOT_SAVED", "The saved change does not equal the note minus this amount.", null, { change: change.value, want: (vIn - input.pubAmount).toString() });
  }
  const witnessSeed = unhex(note.seedHex);
  const opened = noteFromSeed(witnessSeed, vIn);
  const out = noteFromSeed(unhex(change.seedHex), BigInt(change.value));
  const hits: number[] = [];
  input.leaves.forEach((l, i) => { if (bytesEq(l, opened.commitmentBytes)) hits.push(i); });
  if (hits.length === 0) throw new PoolError("NOTE_NOT_IN_LEAVES", "This note is not in the leaves yet. Wait for its deposit to land, then fetch a new snapshot.");
  if (hits.length > 1) throw new PoolError("NOTE_NOT_IN_LEAVES", "This note appears twice in the leaves.", null, { indexes: hits });
  return {
    leafIndex: hits[0]!,
    changeCommitment: out.commitmentBytes,
    nullifier: opened.nullifierBytes,
    root: input.root,
    req: {
      witnessSeed, osRand: input.osRand, recipient: input.recipient, vIn, pubAmount: input.pubAmount, pubSign: 0,
      mode: 1, includeBundle: true, preOut: out.preBytes, noteTree: input.noteTree, leaves: input.leaves, leafIndex: hits[0]!,
    },
  };
}

/** The proof's public statement must open to the saved change note and pay exactly what was planned. */
export function checkSpendOutput(publicBin: Uint8Array, want: Pick<SpendRequest, "changeCommitment" | "nullifier" | "root"> & { recipient: Uint8Array; pubAmount: bigint }): void {
  checkSpendStatement(parsePublicBin(publicBin), want);
}

function checkSpendStatement(st: PublicStatement, want: Parameters<typeof checkSpendOutput>[1]): void {
  if (!bytesEq(digestBytes(st.cOut), want.changeCommitment)) throw new PoolError("OUTPUT_NOTE_MISMATCH", "The proof's new note is not the saved change note. Nothing was written or sent.");
  if (!bytesEq(st.recipient, want.recipient)) throw new PoolError("OUTPUT_NOTE_MISMATCH", "The proof pays another address.");
  if (st.pubSign !== 0 || st.pubAmount !== want.pubAmount) throw new PoolError("OUTPUT_NOTE_MISMATCH", "The proof pays another amount.");
  if (!bytesEq(digestBytes(st.nullifier), want.nullifier)) throw new PoolError("OUTPUT_NOTE_MISMATCH", "The proof spends another note.");
  if (!bytesEq(digestBytes(st.root), want.root)) throw new PoolError("OUTPUT_NOTE_MISMATCH", "The proof uses another root than the verified leaves.");
}

/** Saved file → request → prove (pinned wasm, domain checked) → output checked. Returns no seed. */
export async function proveSpend(wasm: Uint8Array, input: SpendFromSavedInput, opts: ProveOptions, prove: typeof proveNode = proveNode): Promise<{ bundle: SplitBundle; leafIndex: number; changeCommitment: Uint8Array }> {
  if (!opts.domain) throw new PoolError("PROVER_DOMAIN_MISMATCH", "A spend needs the pool deployment domain.");
  const r = await spendRequestFromSaved(input);
  const bundle = await prove(wasm, r.req, opts);
  const want = { ...r, recipient: input.recipient, pubAmount: input.pubAmount };
  checkSpendOutput(bundle.publicBin, want);
  checkSpendStatement(publicFromSetupInput(bundle.setupInput), want);
  return { bundle, leafIndex: r.leafIndex, changeCommitment: r.changeCommitment };
}

/** File layout `withdraw` reads: public.bin, setup-input.bin, proof.bin, query-NN.bin, cap/tree-T.bin, capped/query-NN.bin. */
export function spendBundleFiles(b: SplitBundle): Record<string, Uint8Array> {
  if (b.queries.length !== QUERIES_T192 || b.capProofs.length !== CAP_TREE_COUNT || b.cappedQueries.length !== QUERIES_T192) {
    throw new PoolError("PROVE_BUNDLE", "The prover bundle does not have the expected parts.");
  }
  const files: Record<string, Uint8Array> = { "public.bin": b.publicBin, "setup-input.bin": b.setupInput, "proof.bin": b.proof };
  const nn = (i: number) => String(i).padStart(2, "0");
  b.queries.forEach((q, i) => { files[`query-${nn(i)}.bin`] = q; });
  b.capProofs.forEach((q, t) => { files[`cap/tree-${t}.bin`] = q; });
  b.cappedQueries.forEach((q, i) => { files[`capped/query-${nn(i)}.bin`] = q; });
  return files;
}
