import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { PoolError } from "./errors.ts";

export interface Warning {
  code: string;
  message: string;
}

export interface SessionIx {
  name: string;
  op: number;
  dataB64: string;
  accounts: { pubkey: string; isSigner: boolean; isWritable: boolean }[];
}

/**
 * A signed transaction saved before it is broadcast, so a closed tab can resend the exact bytes
 * (same signature) instead of signing a second copy. Cleared when it confirms, fails, or its blockhash expires unlanded.
 */
export interface SentTx {
  rawB64: string;
  signature: string;
  blockhash: string;
  lastValidBlockHeight: number;
}

/** One planned transaction (legacy or SIMD-0385 v1). `signature` is set only after the cluster has confirmed it. */
export interface SessionTx {
  wave: number;
  lane: number;
  ixs: SessionIx[];
  signature: string | null;
  /** Compute budget put in front of `ixs`. Explicit on every Freeze-2 planned tx. Part of the reviewed bytes. */
  cuLimit: number | null;
  heapBytes: number | null;
  /** Transaction wire version ("legacy" default, or "v1" for capped ops 24/25). */
  txVersion?: "legacy" | "v1";
  /** Loaded accounts data size limit for v1 transactions (default 64 MiB). */
  loadedAccountsDataSizeLimit?: number | null;
  sent: SentTx | null;
}

/** V7 7.7 / 7.8: the routing a spend was planned with. The tree addresses and the fee wallet are also inside the
 *  planned instructions (so inside the plan digest); this record keeps the ids so recovery and the relay upload need
 *  no account lookups. Absent on a legacy plan: tree 0, Pool.active 0, no fee wallet. */
export interface SessionTreeRouting { note: number; active: number; feeWallet: string | null }

export interface SessionFile {
  v: 1;
  kind: "shield" | "withdraw" | "topup" | "transfer" | "float-topup";
  programId: string;
  payer: string;
  recipient: string;
  digestHex: string;
  nullifierHashHex: string;
  warnings: Warning[];
  /** An extra protocol fee on top of the program's own charge: always 0. The 0.0001 SOL per note action (Config
   *  contrib) is not this field: the program charges it inside op 41 / op 53 and sends it to the fee wallet or the
   *  Float; reviewSession shows it as the contribution. */
  protocolFeeLamports: 0;
  denom: "SOL";
  txs: SessionTx[];
  /** Root-ring count observed with this proof root present. Root expiry without this anchor fails closed. */
  recoveryRootCount?: number;
  /** Saved BEFORE the first proof upload attempt (relay.ts). A known job is followed instead of uploaded again.
   *  `jobId` null: an upload may have reached the relayer without an acknowledged reply; a resume sends the same
   *  bytes again and takes the job id the relayer names. Not part of the plan digest. */
  relay?: { jobId: string | null; planDigest: string } | null;
  tree?: SessionTreeRouting;
  /** Mid-job rollover (tree.ts rerouteSession): the active tree and fee wallet the unlanded op 41 rows name now, after
   *  the pool rolled to a new tree or the fee wallet changed. `tree` keeps the reviewed routing; planDigest still
   *  gives the reviewed digest while those rows are exactly the reviewed ones rebuilt for this routing. */
  reroute?: { active: number; feeWallet: string | null };
}

export function encodeSession(session: SessionFile): string {
  return JSON.stringify(session);
}

export function decodeSession(text: string): SessionFile {
  const parsed = JSON.parse(text) as SessionFile;
  if (parsed.v !== 1 || !Array.isArray(parsed.txs)) throw new PoolError("BAD_SESSION", "The session file is not version 1.");
  if (parsed.protocolFeeLamports !== 0 || parsed.denom !== "SOL") throw new PoolError("BAD_SESSION", "A session must be SOL with no extra protocol fee (protocolFeeLamports 0). The 0.0001 SOL per note action is charged by the program itself, not through this field.");
  for (const tx of parsed.txs) {
    tx.cuLimit ??= null;
    tx.heapBytes ??= null;
    tx.sent ??= null;
  }
  return parsed;
}

export function instructionFromRecord(programId: PublicKey, row: SessionIx): TransactionInstruction {
  const data = Buffer.from(row.dataB64, "base64");
  if (data[0] !== row.op) throw new PoolError("BAD_SESSION", "Stored instruction opcode does not match its record.");
  return new TransactionInstruction({
    programId,
    data,
    keys: row.accounts.map((a) => ({ pubkey: new PublicKey(a.pubkey), isSigner: a.isSigner, isWritable: a.isWritable })),
  });
}

export function recordIx(name: string, ix: TransactionInstruction): SessionIx {
  return {
    name,
    op: ix.data[0]!,
    dataB64: Buffer.from(ix.data).toString("base64"),
    accounts: ix.keys.map((k) => ({ pubkey: k.pubkey.toBase58(), isSigner: k.isSigner, isWritable: k.isWritable })),
  };
}

/**
 * Mark a planned transaction confirmed. The same signature twice is a no-op.
 * A different signature is refused. Empty signatures are refused, so a dropped RPC cannot look confirmed.
 */
export function confirmTx(session: SessionFile, index: number, signature: string): SessionFile {
  if (signature.length === 0) throw new PoolError("EMPTY_SIGNATURE", "A step is saved only with the signature the cluster returned.");
  const tx = session.txs[index];
  if (!tx) throw new PoolError("BAD_STEP", "That session step does not exist.", null, { index });
  if (tx.signature === signature) return session;
  if (tx.signature) throw new PoolError("SIGNATURE_MISMATCH", "This step was already confirmed with a different signature.");
  for (let i = 0; i < index; i++) {
    const prev = session.txs[i]!;
    if (prev.signature) continue;
    if (prev.wave < tx.wave || (prev.wave === tx.wave && prev.lane === tx.lane)) {
      throw new PoolError("STEP_OUT_OF_ORDER", "Confirm the earlier transaction in this lane before this one.", null, { index, blockedBy: i });
    }
  }
  const txs = session.txs.map((row, i) => i === index ? { ...row, signature, sent: null } : row);
  return { ...session, txs };
}

/** Transactions whose earlier waves (and earlier txs in the same lane) are already confirmed. */
export function readyTxs(session: SessionFile): number[] {
  const out: number[] = [];
  for (let i = 0; i < session.txs.length; i++) {
    const tx = session.txs[i]!;
    if (tx.signature) continue;
    let blocked = false;
    for (let j = 0; j < i; j++) {
      const prev = session.txs[j]!;
      if (prev.signature) continue;
      if (prev.wave < tx.wave || (prev.wave === tx.wave && prev.lane === tx.lane)) { blocked = true; break; }
    }
    if (!blocked) out.push(i);
  }
  return out;
}

export function opsOf(session: SessionFile): number[] {
  const ops: number[] = [];
  for (const tx of session.txs) for (const ix of tx.ixs) ops.push(ix.op);
  return ops;
}
