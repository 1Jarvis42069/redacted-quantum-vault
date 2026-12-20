// B-08 (r1): the leaf indexer. Rebuilds every note-tree leaf, in append order, from the program's own transactions,
// then checks the result against the note-tree account and refuses (fails closed) on any gap or mismatch.
//
// What appends a leaf (lifecycle.rs notetree_append has exactly these callers):
// - op 55 appends the leaf op 53 stored in its pending PDA (op 53 account 5 / data[45..81]; op 55 account 0);
// - op 41 appends the session's change note c_out, only when the nullifier (account 8) goes from status 1 to 2. A
//   repeated op 41 on a paid nullifier is a successful no-op, so only the first successful op 41 per nullifier counts.
//   V7 r1 B-M1: op 41 also succeeds WITHOUT paying when it records a refusal (a top-up while paused, or a recipient
//   the program owns: lifecycle.rs PAUSE_REFUSED_BIT / UNPAYABLE_BIT). Success alone is not a payment. The payout
//   creates the nullifier PDA in the same instruction (System Allocate + Assign signed by the pool; CreateAccount on
//   older builds), and nothing else can, so an op 41 counts as paid only when IT allocated account 8.
//   V7 r2 F-1 (reviewer B): only Allocate (8) and CreateAccount (0) count, both need the target's signature, which for a
//   nullifier PDA only the pool program can give. Assign (1) to the current owner needs no signature, so anyone can
//   add one. And the evidence belongs to one instruction, not the transaction: an Allocate is credited to the nearest
//   pool instruction before it in the same top-level group (the pool never calls itself, so that is the instruction
//   that signed for it), which keeps a refused op 41 from borrowing the Allocate of a real payout next to it.
// Both may run top level or by CPI (a vault calling op 53/55, inner instructions), in legacy, v0 or v1 transactions.
// c_out is not in the op-41 transaction: it is in the public values of the session's setup input, which ops 43
// (input create, data[33] = 0: its length) and 46 (data[33] = 0: offset + bytes) uploaded. The rebuilt input must
// hash to the session digest.
//
// V7 7.8 rollover: leaves live in tree k (tree 0 = the legacy PDA). Op 55 always names tree 0 (the pending counter)
// and, while Pool.active is not 0, the target tree as a trailing account; op 41 names its target as account 12. The
// index of tree k counts only the appends whose target is tree k. Op 53 always touches tree 0, so for k >= 1 the
// pending leaves (and the nullifiers already paid in an earlier tree) come from the histories of trees 0..k-1.
import { PublicKey, VersionedTransaction } from "@solana/web3.js";
import { bytesEq, digestBytes, sha256Bytes } from "./bytes.ts";
import { PoolError } from "./errors.ts";
import { notetreePda, rolePda } from "./layout.ts";
import { NoteTree, frontierOf, readNoteTree, ringSlot } from "./notetree.ts";
import { publicFromSetupInput } from "./public.ts";
import { decodeV1Transaction } from "./v1.ts";

/** One landed transaction as `getTransaction` (encoding base64, maxSupportedTransactionVersion 1) returns it. */
export interface ChainTx {
  signature: string;
  slot: number;
  /** The wire bytes: legacy, v0, or v1 (0x81 prefix). */
  wire: Uint8Array;
  err: unknown;
  /** meta.innerInstructions: per top-level index, the instructions it invoked (accounts are key indexes). */
  inner: { index: number; instructions: { programIdIndex: number; accounts: number[]; data: Uint8Array }[] }[];
  /** meta.loadedAddresses (v0 lookup tables), appended after the static keys: writable, then readonly. */
  loaded?: { writable: string[]; readonly: string[] };
}

export interface PoolIx {
  op: number; data: Uint8Array; accounts: PublicKey[];
  /** V7 r2 F-1: the accounts a System Allocate (8) or CreateAccount (0) that THIS instruction issued gave space to. */
  created: Set<string>;
}

type RawIx = { programIdIndex: number; accounts: number[]; data: Uint8Array };

/** The transaction's account keys and its instructions in execution order (top level, then its inner instructions).
 *  `group[j]` is the top-level index ixs[j] runs under. */
function executed(tx: ChainTx): { key: (i: number) => PublicKey; ixs: RawIx[]; group: number[] } {
  let keys: PublicKey[];
  let top: { programIdIndex: number; accounts: number[]; data: Uint8Array }[];
  if (tx.wire[0] === 0x81) {
    const d = decodeV1Transaction(tx.wire);
    keys = d.addresses;
    top = d.instructions.map((ix) => ({ programIdIndex: ix.programIndex, accounts: ix.accounts, data: ix.data }));
  } else {
    const m = VersionedTransaction.deserialize(tx.wire).message;
    keys = [...m.staticAccountKeys, ...(tx.loaded?.writable ?? []).map((k) => new PublicKey(k)), ...(tx.loaded?.readonly ?? []).map((k) => new PublicKey(k))];
    top = m.compiledInstructions.map((ix) => ({ programIdIndex: ix.programIdIndex, accounts: ix.accountKeyIndexes, data: ix.data }));
  }
  const key = (i: number) => {
    const k = keys[i];
    if (!k) throw new PoolError("INDEX_BAD_TX", `Transaction ${tx.signature} names an account it does not list.`);
    return k;
  };
  const ixs: RawIx[] = [], group: number[] = [];
  top.forEach((ix, i) => {
    ixs.push(ix); group.push(i);
    for (const g of tx.inner) if (g.index === i) for (const x of g.instructions) { ixs.push(x); group.push(i); }
  });
  return { key, ixs, group };
}

const SYSTEM = new PublicKey(new Uint8Array(32));
/** The account a System CreateAccount (0, account 1) or Allocate (8, account 0) gives space to; null for any other.
 *  Both need that account's signature. Assign (1) is left out: Assign to the current owner needs none (V7 r2 F-1). */
function allocTarget(key: (i: number) => PublicKey, ix: RawIx): PublicKey | null {
  if (!key(ix.programIdIndex).equals(SYSTEM) || ix.data.length < 4) return null;
  const kind = new DataView(ix.data.buffer, ix.data.byteOffset, 4).getUint32(0, true);
  const t = kind === 0 ? ix.accounts[1] : kind === 8 ? ix.accounts[0] : undefined;
  return t === undefined ? null : key(t);
}

/** Every pool instruction a transaction executed, in execution order (top level, then its inner instructions). Each
 *  carries what it allocated: an Allocate / CreateAccount belongs to the nearest pool instruction before it in the
 *  same top-level group (none when there is no such instruction). */
export function poolInstructions(programId: PublicKey, tx: ChainTx): PoolIx[] {
  const { key, ixs, group } = executed(tx);
  const out: PoolIx[] = [];
  let last: PoolIx | null = null;
  ixs.forEach((ix, j) => {
    if (j > 0 && group[j] !== group[j - 1]) last = null;
    if (key(ix.programIdIndex).equals(programId)) {
      if (ix.data.length === 0) { last = null; return; }
      last = { op: ix.data[0]!, data: ix.data, accounts: ix.accounts.map(key), created: new Set() };
      out.push(last);
      return;
    }
    const t = allocTarget(key, ix);
    if (t && last) last.created.add(t.toBase58());
  });
  return out;
}

/** V7 r1 B-M1 / r2 F-1: the accounts a System CreateAccount (0) or Allocate (8) in this transaction gave space to.
 *  Kept for reports (the localnet B-R1-03 script); the indexer uses each instruction's own `created`. */
export function allocatedIn(tx: ChainTx): Set<string> {
  const { key, ixs } = executed(tx);
  const out = new Set<string>();
  for (const ix of ixs) { const t = allocTarget(key, ix); if (t) out.add(t.toBase58()); }
  return out;
}

/** V7 r1 B-M1 / r2 F-1: this op 41 paid (and appended) only if it created the nullifier, account 8, itself. */
function paidHere(ix: PoolIx): boolean {
  return ix.created.has(ix.accounts[8]!.toBase58());
}

/** Rebuild a session's setup input from its op-41-derived `input` PDA's history and return c_out.
 * A history entry mentioning the PDA is insufficient: the create/upload itself must target that PDA. */
export function changeLeafFrom(programId: PublicKey, digest: Uint8Array, uploads: readonly ChainTx[], input: PublicKey): Uint8Array {
  let buf: Uint8Array | null = null;
  const parts: [number, Uint8Array][] = [];
  for (const tx of uploads) {
    if (tx.err) continue;
    for (const ix of poolInstructions(programId, tx)) {
      if (!bytesEq(ix.data.subarray(1, 33), digest) || ix.data[33] !== 0) continue;
      if (ix.op === 43 && !ix.accounts[2]?.equals(input)) continue;
      if (ix.op === 46 && !ix.accounts[1]?.equals(input)) continue;
      const v = new DataView(ix.data.buffer, ix.data.byteOffset, ix.data.byteLength);
      if (ix.op === 43) buf = new Uint8Array(v.getUint16(34, true));
      else if (ix.op === 46) parts.push([v.getUint32(34, true), ix.data.subarray(38)]);
    }
  }
  if (!buf) throw new PoolError("INDEX_NO_INPUT", "No input create (op 43) found for a paid session.");
  for (const [off, b] of parts) {
    if (off + b.length > buf.length) throw new PoolError("INDEX_NO_INPUT", "An input upload writes past the input's length.");
    buf.set(b, off);
  }
  if (!bytesEq(sha256Bytes(buf), digest)) throw new PoolError("INDEX_NO_INPUT", "The rebuilt input does not hash to the session digest.");
  return digestBytes(publicFromSetupInput(buf).cOut);
}

/** The input PDA whose uploads hold the change note of an op 41 (account 1 is the payer, data[1..33] the digest). */
export function inputOfPayout(programId: PublicKey, ix: PoolIx): { input: PublicKey; digest: Uint8Array } {
  const digest = ix.data.subarray(1, 33);
  return { input: rolePda(programId, ix.accounts[1]!, digest, "input").key, digest };
}

/** The tree an append writes: op 41 account 12; op 55 its trailing tree (r28: 8 accounts self-paid or 10 relayed),
 *  else account 2 (tree 0). Null for any other op. */
export function appendTarget(ix: PoolIx): PublicKey | null {
  if (ix.op === 41) return ix.accounts[12] ?? null;
  if (ix.op !== 55) return null;
  const n = ix.accounts.length, last = ix.accounts[n - 1];
  if ((n === 8 || n === 10) && last) return last;
  return ix.accounts[2] ?? null;
}

export interface TreeScope {
  /** The tree being indexed (default 0). */
  tree?: number;
  /** For tree k >= 1: the landed transactions of trees 0..k-1 (any order). Their op 53s give the pending leaves, and
   *  their first op 41 per nullifier marks it paid, so a repeat op 41 that names tree k appends nothing. */
  prior?: readonly ChainTx[];
}

/**
 * Pure core: the leaves `history` appended to one tree, oldest first. `history` is every landed transaction that
 * touched that note tree, oldest first; `uploadsOf(input)` returns the history of one input PDA. Fails closed on any
 * op 55 without its op 53, and on any change note it cannot rebuild.
 */
export function leavesFromHistory(programId: PublicKey, history: readonly ChainTx[], uploadsOf: (input: PublicKey) => readonly ChainTx[], scope: TreeScope = {}): Uint8Array[] {
  const target = notetreePda(programId, scope.tree ?? 0);
  const pending = new Map<string, Uint8Array>();
  const paid = new Set<string>();
  for (const tx of scope.prior ?? []) {
    if (tx.err) continue;
    for (const ix of poolInstructions(programId, tx)) {
      if (ix.op === 53 && ix.data.length === 81) pending.set(ix.accounts[5]!.toBase58(), ix.data.slice(45, 81));
      else if (ix.op === 41 && paidHere(ix) && !appendTarget(ix)?.equals(target)) paid.add(ix.accounts[8]!.toBase58());
    }
  }
  const out: Uint8Array[] = [];
  for (const tx of history) {
    if (tx.err) continue;
    for (const ix of poolInstructions(programId, tx)) {
      if (ix.op === 53 && ix.data.length === 81) pending.set(ix.accounts[5]!.toBase58(), ix.data.slice(45, 81));
      else if (ix.op === 55) {
        const leaf = pending.get(ix.accounts[0]!.toBase58());
        if (!leaf) throw new PoolError("INDEX_GAP", `Op 55 in ${tx.signature} appends a pending deposit whose op 53 is not in this history.`);
        pending.delete(ix.accounts[0]!.toBase58());
        if (appendTarget(ix)!.equals(target)) out.push(leaf);
      } else if (ix.op === 41) {
        const nf = ix.accounts[8]!.toBase58();
        if (paid.has(nf)) continue; // repeated op 41 on a paid nullifier: no append
        if (!paidHere(ix)) continue; // a recorded refusal (paused top-up, unpayable recipient): no append
        paid.add(nf);
        if (!appendTarget(ix)?.equals(target)) continue; // paid into another tree
        const { input, digest } = inputOfPayout(programId, ix);
        out.push(changeLeafFrom(programId, digest, uploadsOf(input), input));
      }
    }
  }
  return out;
}

/** Fail closed unless `leaves` replay exactly to the note-tree account: count, head, root count, frontier, root. */
export function verifyLeaves(account: Uint8Array, leaves: readonly Uint8Array[]): void {
  const view = readNoteTree(account);
  const tree = NoteTree.fromLeaves(leaves);
  const same = view.nextIndex === tree.len() && view.ringHead === tree.head && view.rootCount === tree.rootCount
    && bytesEq(frontierOf(view), tree.frontierBytes()) && bytesEq(ringSlot(view, view.ringHead), tree.rootBytes());
  if (!same) {
    throw new PoolError("TREE_MISMATCH", `The rebuilt leaves (${tree.len()}) do not replay to the note tree account (next index ${view.nextIndex}). Nothing is trusted from this index.`);
  }
}

/** Minimal JSON-RPC reader. `rpc(method, params)` returns `result`. */
export type Rpc = (method: string, params: unknown[]) => Promise<unknown>;

export type RawTx = { slot: number; transaction: [string, string]; meta: { err: unknown; innerInstructions?: { index: number; instructions: { programIdIndex: number; accounts: number[]; data: string }[] }[]; loadedAddresses?: { writable: string[]; readonly: string[] } } };

/** One transaction by signature, any version (legacy, v0, v1). Null when the node does not have it. */
export async function fetchChainTx(rpc: Rpc, signature: string): Promise<ChainTx | null> {
  const r = await rpc("getTransaction", [signature, { commitment: "finalized", encoding: "base64", maxSupportedTransactionVersion: 1 }]) as RawTx | null;
  return r ? chainTxOf(signature, r) : null;
}

/** A `getTransaction` result (encoding base64) as a ChainTx. */
export function chainTxOf(signature: string, r: RawTx): ChainTx {
  return {
    signature, slot: r.slot, wire: new Uint8Array(Buffer.from(r.transaction[0], "base64")), err: r.meta.err,
    inner: (r.meta.innerInstructions ?? []).map((g) => ({ index: g.index, instructions: g.instructions.map((ix) => ({ programIdIndex: ix.programIdIndex, accounts: ix.accounts, data: base58Decode(ix.data) })) })),
    loaded: r.meta.loadedAddresses,
  };
}

/**
 * Offline form for agents and the CLI (which open no connection): `tree` is every `getTransaction` result for the
 * note tree address, oldest first, each with its `signature`; `inputs` maps an input PDA to its own history.
 */
export interface HistoryFile {
  tree: (RawTx & { signature: string })[];
  inputs: Record<string, (RawTx & { signature: string })[]>;
  /** V7 rollover, for a tree k >= 1: the histories of trees 0..k-1 (op 53 leaves, nullifiers paid there). */
  prior?: (RawTx & { signature: string })[];
}

/** The tree id comes from the account's own header (0 on a legacy tree). */
export function leavesFromFile(programId: PublicKey, file: HistoryFile, account: Uint8Array): Uint8Array[] {
  const conv = (rows: (RawTx & { signature: string })[]) => rows.map((r) => chainTxOf(r.signature, r));
  const inputs = new Map(Object.entries(file.inputs ?? {}).map(([k, rows]) => [k, conv(rows)]));
  const tree = readNoteTree(account).id;
  const leaves = leavesFromHistory(programId, conv(file.tree), (input) => inputs.get(input.toBase58()) ?? [], { tree, prior: conv(file.prior ?? []) });
  verifyLeaves(account, leaves);
  return leaves;
}

/** Every finalized transaction that touched `address`, oldest first (all pages). Fails closed on an unreadable one. */
export async function fetchHistory(rpc: Rpc, address: PublicKey): Promise<ChainTx[]> {
  const sigs: { signature: string; err: unknown }[] = [];
  for (let before: string | undefined; ;) {
    const page = await rpc("getSignaturesForAddress", [address.toBase58(), { limit: 1000, commitment: "finalized", ...(before ? { before } : {}) }]) as { signature: string; err: unknown }[];
    sigs.push(...page);
    if (page.length < 1000) break;
    before = page.at(-1)!.signature;
  }
  const out: ChainTx[] = [];
  for (const { signature, err } of sigs.reverse()) {
    if (err) continue;
    const tx = await fetchChainTx(rpc, signature);
    if (!tx) throw new PoolError("INDEX_GAP", `The node does not return transaction ${signature}; the index would have a hole.`);
    out.push(tx);
  }
  return out;
}

/**
 * Read the whole note tree from the chain and return its leaves. The account is read first at finalized commitment;
 * its context slot anchors the scan: transactions in later slots are left out, so an append that lands mid-scan
 * cannot make the replay disagree. The leaves are verified against that account before they are returned.
 */
export async function indexNoteTree(o: { rpc: Rpc; programId: PublicKey; tree?: number }): Promise<{ leaves: Uint8Array[]; nextIndex: number; slot: number; account: Uint8Array; tree: number }> {
  const treeId = o.tree ?? 0;
  const tree = notetreePda(o.programId, treeId);
  const info = await o.rpc("getAccountInfo", [tree.toBase58(), { commitment: "finalized", encoding: "base64" }]) as { context: { slot: number }; value: { data: [string, string] } | null };
  if (!info?.value) throw new PoolError("POOL_NOT_FOUND", "The note tree account is not on this chain.");
  const slot = info.context.slot;
  const account = new Uint8Array(Buffer.from(info.value.data[0], "base64"));
  if (readNoteTree(account).id !== treeId) throw new PoolError("TREE_MISMATCH", `The account at tree ${treeId}'s address says it is tree ${readNoteTree(account).id}.`);
  const history = (await fetchHistory(o.rpc, tree)).filter((t) => t.slot <= slot);
  const prior: ChainTx[] = [];
  for (let k = 0; k < treeId; k++) prior.push(...(await fetchHistory(o.rpc, notetreePda(o.programId, k))).filter((t) => t.slot <= slot));
  const uploads = new Map<string, readonly ChainTx[]>();
  // Pre-fetch the inputs of every session paid into this tree (the pure core is synchronous).
  for (const tx of history) {
    if (tx.err) continue;
    for (const ix of poolInstructions(o.programId, tx)) {
      if (ix.op !== 41 || !appendTarget(ix)?.equals(tree)) continue;
      const k = inputOfPayout(o.programId, ix).input;
      if (!uploads.has(k.toBase58())) uploads.set(k.toBase58(), await fetchHistory(o.rpc, k));
    }
  }
  const leaves = leavesFromHistory(o.programId, history, (input) => uploads.get(input.toBase58()) ?? [], { tree: treeId, prior });
  verifyLeaves(account, leaves);
  return { leaves, nextIndex: leaves.length, slot, account, tree: treeId };
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58Decode(s: string): Uint8Array {
  let n = 0n;
  for (const c of s) { const v = B58.indexOf(c); if (v < 0) throw new PoolError("INDEX_BAD_TX", "Bad base58 in inner instruction data."); n = n * 58n + BigInt(v); }
  const bytes: number[] = [];
  while (n > 0n) { bytes.push(Number(n & 0xffn)); n >>= 8n; }
  for (const c of s) { if (c !== "1") break; bytes.push(0); }
  return new Uint8Array(bytes.reverse());
}
