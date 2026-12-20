import { Keypair, PublicKey, Transaction, TransactionInstruction, type AccountMeta } from "@solana/web3.js";
import { budgetIxs } from "./budget.ts";
import { u64le } from "./bytes.ts";
import { PoolError } from "./errors.ts";
import { canonicalDigest, limbsOf } from "./notetree.ts";
import { digestBytes } from "./bytes.ts";
import { commitPre } from "./poseidon.ts";
import type { TreeRouting } from "./tree.ts";
import {
  CAP_TREE_COUNT, IX_SYSVAR, MIN_DEPOSIT_LAMPORTS, OP_DEPOSIT, OP_DEPOSIT_APPEND, OP_FLOAT_TOPUP, OP_QUERY_CAPPED, OP_QUERY_FULL, OP_SEAL_CAP, PACKET_DATA_SIZE, QUERY_FRAME, SESSION_IX_BYTES, SYSTEM_PROGRAM, configPda, floatPda, growSteps,
  OP_REFUND_PENDING, notetreePda, nullifierPda, pendingPda, poolPda, rolePda, roleSize, seenPda,
  type RoleName,
} from "./layout.ts";

/** Thrown away after measuring a legacy packet. Never signed onto a network. */
const SIZE_PAYER = Keypair.fromSeed(new Uint8Array(32));
const SIZE_BLOCKHASH = PublicKey.default.toBase58();

export function serializedLength(ixs: TransactionInstruction[]): number {
  try {
    const tx = new Transaction({ feePayer: SIZE_PAYER.publicKey, recentBlockhash: SIZE_BLOCKHASH });
    for (const ix of ixs) tx.add(ix);
    return tx.serialize({ requireAllSignatures: false, verifySignatures: false }).length;
  } catch (e) {
    // web3.js allocates a buffer of PACKET_DATA_SIZE and throws Error (or RangeError) instead of returning the length.
    const message = e instanceof Error ? e.message : "";
    const reported = Number(/^Transaction too large: (\d+) >/.exec(message)?.[1]);
    if (Number.isFinite(reported)) return reported;
    if (e instanceof RangeError) return PACKET_DATA_SIZE + 1;
    throw e;
  }
}

export function assertFits(ixs: TransactionInstruction[]): void {
  const n = serializedLength(ixs);
  if (n > PACKET_DATA_SIZE) {
    throw new PoolError("TX_TOO_BIG", `A legacy transaction is ${n} bytes. The packet limit is ${PACKET_DATA_SIZE}.`, null, { bytes: n });
  }
}

/** u32 length, payload, zero pad. Matches `wire::encode` for the 4804-byte query frame. */
export function frameQuery(payload: Uint8Array): Uint8Array {
  if (payload.length > QUERY_FRAME - 4) {
    throw new PoolError("QUERY_TOO_BIG", `A query payload is ${payload.length} bytes. The frame holds ${QUERY_FRAME - 4}.`);
  }
  const frame = new Uint8Array(QUERY_FRAME);
  new DataView(frame.buffer).setUint32(0, payload.length, true);
  frame.set(payload, 4);
  return frame;
}

function dataIx(programId: PublicKey, data: Uint8Array, keys: AccountMeta[]): TransactionInstruction {
  return new TransactionInstruction({ programId, keys, data: Buffer.from(data) });
}

/** Session steps end with the instructions sysvar: the program counts the session's transactions with it (note_tx). */
const ixSysvar: AccountMeta = { pubkey: IX_SYSVAR, isSigner: false, isWritable: false };

/** What op 43 pins at session birth: the proof's root, sign, recipient, public amount and nullifier hash
 *  (lifecycle.rs create). Birth reads that nullifier's tombstone once to decide the late flag (G17). */
export interface SessionDeclaration { root: Uint8Array; pubSign: number; recipient: PublicKey; pubAmount: bigint; nfhash: Uint8Array }

export function createData(digest: Uint8Array, role: number, inputLength: number, declared?: SessionDeclaration): Uint8Array {
  const d = new Uint8Array(role === 3 ? SESSION_IX_BYTES : 36);
  d[0] = 43;
  d.set(digest, 1);
  d[33] = role;
  new DataView(d.buffer).setUint16(34, role === 0 ? inputLength : 0, true);
  if (role === 3) {
    if (!declared || declared.root.length !== 36 || declared.nfhash?.length !== 32) {
      throw new PoolError("BAD_SESSION", "A session birth carries the proof's 36-byte root, recipient, amount and 32-byte nullifier hash.");
    }
    d.set(declared.root, 36);
    d[72] = declared.pubSign;
    d.set(declared.recipient.toBytes(), 73);
    d.set(u64le(declared.pubAmount), 105);
    d.set(declared.nfhash, 113);
  }
  return d;
}

export function createIx(programId: PublicKey, payer: PublicKey, digest: Uint8Array, role: RoleName, inputLength: number, declared?: SessionDeclaration, routing: TreeRouting = {}): TransactionInstruction {
  if (role === "cache") {
    throw new PoolError("BAD_ROLE_ID", "Role 4 (cache) is retired in Freeze 2 no-cache suites (guard 27).", 127, { guard: 27 });
  }
  const roleId = role === "input" ? 0 : role === "progress" ? 1 : role === "output" ? 2 : role === "session" ? 3 : 5;
  const data = createData(digest, roleId, inputLength, declared);
  const preName: RoleName = role === "query" ? "query" : role === "session" ? "query" : "session";
  const target = rolePda(programId, payer, digest, role).key;
  const pre = rolePda(programId, payer, digest, preName).key;
  const keys: AccountMeta[] = [
    { pubkey: floatPda(programId), isSigner: false, isWritable: true },
    { pubkey: payer, isSigner: true, isWritable: true },
    { pubkey: target, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM, isSigner: false, isWritable: false },
    // Roles 0, 1, 2 spend the session's promise, so the session is writable for them.
    { pubkey: pre, isSigner: false, isWritable: roleId === 0 || roleId === 1 || roleId === 2 },
    { pubkey: configPda(programId), isSigner: false, isWritable: false },
  ];
  if (roleId === 3) {
    keys.push({ pubkey: poolPda(programId), isSigner: false, isWritable: false });
    // V7 rollover: the tree the spent note was born in; birth checks the proof root in that tree's ring.
    keys.push({ pubkey: notetreePda(programId, routing.noteTree ?? 0), isSigner: false, isWritable: false });
    // G17: birth pins this address (Custom 185) and reads the tombstone there to decide the late flag.
    keys.push({ pubkey: nullifierPda(programId, poolPda(programId), declared!.nfhash).key, isSigner: false, isWritable: false });
  }
  keys.push(ixSysvar);
  return dataIx(programId, data, keys);
}

export function uploadData(digest: Uint8Array, role: number, offset: number, bytes: Uint8Array): Uint8Array {
  const d = new Uint8Array(38 + bytes.length);
  d[0] = 46;
  d.set(digest, 1);
  d[33] = role;
  new DataView(d.buffer).setUint32(34, offset, true);
  d.set(bytes, 38);
  return d;
}

export function uploadIx(programId: PublicKey, payer: PublicKey, digest: Uint8Array, role: RoleName, offset: number, bytes: Uint8Array): TransactionInstruction {
  const roleId = role === "input" ? 0 : 5;
  return dataIx(programId, uploadData(digest, roleId, offset, bytes), [
    { pubkey: payer, isSigner: true, isWritable: true },
    { pubkey: rolePda(programId, payer, digest, role).key, isSigner: false, isWritable: true },
    { pubkey: rolePda(programId, payer, digest, "progress").key, isSigner: false, isWritable: false },
    { pubkey: rolePda(programId, payer, digest, "session").key, isSigner: false, isWritable: true },
    ixSysvar,
  ]);
}

export function setupIx(programId: PublicKey, payer: PublicKey, digest: Uint8Array, stage: number): TransactionInstruction {
  if (stage < 0 || stage > 7) throw new PoolError("BAD_SETUP_STAGE", "Setup stages are 0 through 7.");
  const d = new Uint8Array(33);
  d[0] = 30 + stage;
  d.set(digest, 1);
  return dataIx(programId, d, [
    { pubkey: rolePda(programId, payer, digest, "input").key, isSigner: false, isWritable: false },
    { pubkey: rolePda(programId, payer, digest, "progress").key, isSigner: false, isWritable: true },
    { pubkey: rolePda(programId, payer, digest, "output").key, isSigner: false, isWritable: true },
    { pubkey: payer, isSigner: true, isWritable: false },
    { pubkey: rolePda(programId, payer, digest, "session").key, isSigner: false, isWritable: true },
    ixSysvar,
  ]);
}

/** Op 23 (P1a): full-path no-cache query. Payload is buffer frame ++ tail. */
export function queryFullIx(programId: PublicKey, payer: PublicKey, digest: Uint8Array, q: number, tail: Uint8Array = new Uint8Array(0)): TransactionInstruction {
  if (q < 0 || q > 255) throw new PoolError("BAD_QUERY", "Query index does not fit in one byte.");
  const session = rolePda(programId, payer, digest, "session");
  const query = rolePda(programId, payer, digest, "query");
  const d = new Uint8Array(36 + tail.length);
  d[0] = OP_QUERY_FULL;
  d[1] = q;
  d.set(digest, 2);
  d[34] = session.bump;
  d[35] = query.bump;
  if (tail.length > 0) d.set(tail, 36);
  return dataIx(programId, d, [
    { pubkey: session.key, isSigner: false, isWritable: true },
    { pubkey: query.key, isSigner: false, isWritable: false },
    { pubkey: payer, isSigner: true, isWritable: false },
    ixSysvar,
  ]);
}

/** Op 25 (P1b): seal one Merkle cap tree (t in 0..5) into the stake/query buffer. Sent as a v1 tx. */
export function sealCapIx(programId: PublicKey, payer: PublicKey, digest: Uint8Array, tree: number, capProof: Uint8Array): TransactionInstruction {
  if (tree < 0 || tree >= CAP_TREE_COUNT) throw new PoolError("BAD_QUERY", `Cap tree index must be 0..${CAP_TREE_COUNT - 1}.`);
  if (capProof.length % 32 !== 0) throw new PoolError("BAD_QUERY", "Cap proof bytes must be a multiple of 32.");
  const session = rolePda(programId, payer, digest, "session");
  const query = rolePda(programId, payer, digest, "query");
  const d = new Uint8Array(36 + capProof.length);
  d[0] = OP_SEAL_CAP;
  d[1] = tree;
  d.set(digest, 2);
  d[34] = session.bump;
  d[35] = query.bump;
  d.set(capProof, 36);
  return dataIx(programId, d, [
    { pubkey: session.key, isSigner: false, isWritable: true },
    { pubkey: query.key, isSigner: false, isWritable: true },
    { pubkey: payer, isSigner: true, isWritable: false },
    ixSysvar,
  ]);
}

/** Op 24 (P1b): verify one capped query q against the 5 sealed cap trees in the buffer. Sent as a v1 tx. */
export function queryCappedIx(programId: PublicKey, payer: PublicKey, digest: Uint8Array, q: number, cappedQuery: Uint8Array): TransactionInstruction {
  if (q < 0 || q > 255) throw new PoolError("BAD_QUERY", "Query index does not fit in one byte.");
  const session = rolePda(programId, payer, digest, "session");
  const query = rolePda(programId, payer, digest, "query");
  const d = new Uint8Array(36 + cappedQuery.length);
  d[0] = OP_QUERY_CAPPED;
  d[1] = q;
  d.set(digest, 2);
  d[34] = session.bump;
  d[35] = query.bump;
  d.set(cappedQuery, 36);
  return dataIx(programId, d, [
    { pubkey: session.key, isSigner: false, isWritable: true },
    { pubkey: query.key, isSigner: false, isWritable: false },
    { pubkey: payer, isSigner: true, isWritable: false },
    ixSysvar,
  ]);
}

/** Alias for op 23 full-path query (cached op 22 is retired in Freeze 2). */
export function queryIx(programId: PublicKey, payer: PublicKey, digest: Uint8Array, q: number, tail?: Uint8Array): TransactionInstruction {
  return queryFullIx(programId, payer, digest, q, tail);
}

/** Op 48: permissionless float top-up. Never pays the 0.0001 SOL contribution fee. */
export function floatTopupIx(programId: PublicKey, payer: PublicKey, amount: bigint): TransactionInstruction {
  if (amount <= 0n || amount > 0xffffffffffffffffn) {
    throw new PoolError("BAD_FLOAT_TOPUP", "Float top-up amount must be a positive u64.", 150, { guard: 50 });
  }
  const d = new Uint8Array(9);
  d[0] = OP_FLOAT_TOPUP;
  d.set(u64le(amount), 1);
  return dataIx(programId, d, [
    { pubkey: payer, isSigner: true, isWritable: true },
    { pubkey: floatPda(programId), isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM, isSigner: false, isWritable: false },
  ]);
}

/**
 * Ops 39 attach, 40 finalize, 41 payout, 42 close, 45 reclaim. Data is op || digest || nullifier hash.
 * Freeze 2 P4 / F3b (DESIGN §7):
 * - NoteTree (slot 12) is writable only on op 41, read-only on 39/40/42/45.
 * - Ops 40 and 41 only pin session (slot 5) and stake (slot 7); unused role slots 2, 3, 4, 6 are sent read-only.
 * - Ops 39, 42 and 45 check all six role slots writable (lifecycle.rs check 5), the cache slot included.
 * V7 7.7 / 7.8 (`routing`): op 41 names the ACTIVE tree at slot 12 (the change goes there; Custom 199 otherwise) and,
 * while Config has a fee wallet, that wallet as slot 14 before the instructions sysvar (Custom 198 if it is missing or
 * another address). Op 40 names the note's own tree. Ops 39, 42 and 45 keep tree 0 (they do not read slot 12's id).
 */
export function lifecycleIx(programId: PublicKey, payer: PublicKey, digest: Uint8Array, nfhash: Uint8Array, recipient: PublicKey, op: 39 | 40 | 41 | 42 | 45, routing: TreeRouting = {}): TransactionInstruction {
  if (digest.length !== 32 || nfhash.length !== 32) throw new PoolError("BAD_DIGEST", "Digest and nullifier hash are 32 bytes.");
  const d = new Uint8Array(65);
  d[0] = op;
  d.set(digest, 1);
  d.set(nfhash, 33);
  const pool = poolPda(programId);
  const role = (name: RoleName) => rolePda(programId, payer, digest, name).key;
  const signer = op !== 45;
  const unusedRoleWritable = op !== 40 && op !== 41;
  return dataIx(programId, d, [
    { pubkey: pool, isSigner: false, isWritable: true },
    { pubkey: payer, isSigner: signer, isWritable: true },
    { pubkey: role("input"), isSigner: false, isWritable: unusedRoleWritable },
    { pubkey: role("progress"), isSigner: false, isWritable: unusedRoleWritable },
    { pubkey: role("output"), isSigner: false, isWritable: unusedRoleWritable },
    { pubkey: role("session"), isSigner: false, isWritable: true },
    { pubkey: role("cache"), isSigner: false, isWritable: unusedRoleWritable },
    { pubkey: role("query"), isSigner: false, isWritable: true },
    { pubkey: nullifierPda(programId, pool, nfhash).key, isSigner: false, isWritable: true },
    { pubkey: recipient, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM, isSigner: false, isWritable: false },
    { pubkey: floatPda(programId), isSigner: false, isWritable: true },
    { pubkey: notetreePda(programId, op === 41 ? routing.activeTree ?? 0 : op === 40 ? routing.noteTree ?? 0 : 0), isSigner: false, isWritable: op === 41 },
    { pubkey: configPda(programId), isSigner: false, isWritable: false },
    ...(op === 41 && routing.feeWallet ? [{ pubkey: routing.feeWallet, isSigner: false, isWritable: true }] : []),
    ixSysvar,
  ]);
}

/** The leaf op 53 will compute for `pre` and `amount`. */
export function depositLeaf(pre: Uint8Array, amount: bigint): Uint8Array {
  if (!canonicalDigest(pre)) throw new PoolError("BAD_DEPOSIT", "pre is not a canonical 36-byte digest.", 160, { guard: 60 });
  return digestBytes(commitPre(limbsOf(pre), amount));
}

/**
 * Op 53, step one of a deposit. Data is 53 || amount u64 LE || pre (36 B) || claimed leaf (36 B).
 * The program recomputes the leaf from `pre` and the lamports it moves (guard 65), and opens the pending PDA and
 * the permanent seen marker. With `relayer` (an eighth account, a second signer) the deposit is sponsored: the
 * relayer pays both rents, and the depositor escrows the contribution and the repay ceiling in the pending PDA.
 */
export function depositIx(programId: PublicKey, payer: PublicKey, amount: bigint, pre: Uint8Array, relayer?: PublicKey): TransactionInstruction {
  if (amount < MIN_DEPOSIT_LAMPORTS || amount > 0xffffffffffffffffn) {
    throw new PoolError("MIN_DEPOSIT", "A deposit is at least 0.01 SOL.", 166, { guard: 66 });
  }
  const leaf = depositLeaf(pre, amount);
  const data = new Uint8Array(81);
  data[0] = OP_DEPOSIT;
  data.set(u64le(amount), 1);
  data.set(pre, 9);
  data.set(leaf, 45);
  return dataIx(programId, data, [
    { pubkey: payer, isSigner: true, isWritable: true },
    { pubkey: poolPda(programId), isSigner: false, isWritable: true },
    { pubkey: notetreePda(programId), isSigner: false, isWritable: true },
    { pubkey: configPda(programId), isSigner: false, isWritable: false },
    { pubkey: SYSTEM_PROGRAM, isSigner: false, isWritable: false },
    { pubkey: pendingPda(programId, leaf), isSigner: false, isWritable: true },
    { pubkey: seenPda(programId, leaf), isSigner: false, isWritable: true },
    ...(relayer ? [{ pubkey: relayer, isSigner: true, isWritable: true }] : []),
  ]);
}

/**
 * Op 55, step two (V7 7.7 / 7.8, r28 form). Anyone may send a self-paid one. The leaf comes from the pending PDA; its
 * rent goes back to `depositor` and the escrowed 0.0001 SOL goes to the fee sink: the Float while Config has no fee
 * wallet (the Float is then passed twice), else exactly that wallet (any other: Custom 198); a fee that would leave the
 * wallet under its rent minimum goes to the Float instead, so the Float always follows Config. Self-paid: [pending,
 * pool, tree 0, depositor, fee sink, config, float] (7). A sponsored (relayed) pending needs its relayer to sign:
 * [pending, pool, tree 0, depositor, relayer, fee sink, config, float, instructions sysvar] (9). The r27 6/8-account
 * forms are refused. Tree 0 always holds the pending counter; while Pool.active is not 0 the active tree follows as
 * one more trailing account and the leaf goes there (Custom 199 if it is missing or wrong).
 */
export function appendIx(programId: PublicKey, depositor: PublicKey, leaf: Uint8Array, relayer?: PublicKey, routing: TreeRouting = {}): TransactionInstruction {
  if (!canonicalDigest(leaf)) throw new PoolError("BAD_DEPOSIT", "A leaf is a canonical 36-byte digest.", 160, { guard: 60 });
  const active = routing.activeTree ?? 0;
  const sink = { pubkey: routing.feeWallet ?? floatPda(programId), isSigner: false, isWritable: true };
  const config = { pubkey: configPda(programId), isSigner: false, isWritable: false };
  const float = { pubkey: floatPda(programId), isSigner: false, isWritable: true };
  return dataIx(programId, Uint8Array.of(OP_DEPOSIT_APPEND), [
    { pubkey: pendingPda(programId, leaf), isSigner: false, isWritable: true },
    { pubkey: poolPda(programId), isSigner: false, isWritable: true },
    { pubkey: notetreePda(programId), isSigner: false, isWritable: true },
    { pubkey: depositor, isSigner: false, isWritable: true },
    ...(relayer ? [{ pubkey: relayer, isSigner: true, isWritable: true }, sink, config, float, ixSysvar] : [sink, config, float]),
    ...(active !== 0 ? [{ pubkey: notetreePda(programId, active), isSigner: false, isWritable: true }] : []),
  ]);
}

/**
 * Op 56: the depositor (signing) takes a pending deposit back. Allowed only while the active tree is at its last slot
 * with no next tree open (Custom 176). Accounts [pending w, pool w, tree 0 w, depositor s/w] (+ relayer w for a
 * sponsored pending), then the active tree read-only when Pool.active is not 0.
 */
export function refundIx(programId: PublicKey, depositor: PublicKey, leaf: Uint8Array, relayer?: PublicKey, routing: TreeRouting = {}): TransactionInstruction {
  if (!canonicalDigest(leaf)) throw new PoolError("BAD_DEPOSIT", "A leaf is a canonical 36-byte digest.", 160, { guard: 60 });
  const active = routing.activeTree ?? 0;
  return dataIx(programId, Uint8Array.of(OP_REFUND_PENDING), [
    { pubkey: pendingPda(programId, leaf), isSigner: false, isWritable: true },
    { pubkey: poolPda(programId), isSigner: false, isWritable: true },
    { pubkey: notetreePda(programId), isSigner: false, isWritable: true },
    { pubkey: depositor, isSigner: true, isWritable: true },
    ...(relayer ? [{ pubkey: relayer, isSigner: false, isWritable: true }] : []),
    ...(active !== 0 ? [{ pubkey: notetreePda(programId, active), isSigner: false, isWritable: false }] : []),
  ]);
}

/** Largest prefix of `payload` whose upload instruction (plus explicit CU budget ix) fits in a legacy packet. */
export function maxUploadChunk(programId: PublicKey, payer: PublicKey, digest: Uint8Array, role: RoleName, payload: Uint8Array): number {
  const budget = budgetIxs(148_000, null);
  let lo = 1;
  let hi = payload.length;
  let best = 0;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const n = serializedLength([...budget, uploadIx(programId, payer, digest, role, 0, payload.subarray(0, mid))]);
    if (n <= PACKET_DATA_SIZE) { best = mid; lo = mid + 1; }
    else hi = mid - 1;
  }
  if (best < 1) throw new PoolError("TX_TOO_BIG", "Even a one-byte upload exceeds the packet limit.");
  return best;
}

export function uploadAll(programId: PublicKey, payer: PublicKey, digest: Uint8Array, role: RoleName, payload: Uint8Array): TransactionInstruction[] {
  const step = maxUploadChunk(programId, payer, digest, role, payload);
  const out: TransactionInstruction[] = [];
  for (let off = 0; off < payload.length; off += step) {
    out.push(uploadIx(programId, payer, digest, role, off, payload.subarray(off, Math.min(payload.length, off + step))));
  }
  return out;
}

export function createGrows(programId: PublicKey, payer: PublicKey, digest: Uint8Array, role: RoleName, inputLength: number, declared?: SessionDeclaration, routing: TreeRouting = {}): TransactionInstruction[] {
  const n = growSteps(roleSize(role, inputLength));
  const one = createIx(programId, payer, digest, role, inputLength, declared, routing);
  return Array.from({ length: n }, () => one);
}

/** Pack an ordered lane into as few legacy transactions as fit (accounting for the explicit CU budget ix). */
export function packLane(ixs: TransactionInstruction[]): TransactionInstruction[][] {
  const budget = budgetIxs(200_000, null);
  const txs: TransactionInstruction[][] = [];
  let cur: TransactionInstruction[] = [];
  for (const item of ixs) {
    const trial = cur.concat(item);
    if (cur.length > 0 && serializedLength([...budget, ...trial]) > PACKET_DATA_SIZE) {
      txs.push(cur);
      cur = [item];
    } else cur = trial;
  }
  if (cur.length) txs.push(cur);
  for (const tx of txs) assertFits([...budget, ...tx]);
  return txs;
}
