// V7 r1 B-M1: a paying op 41 creates its nullifier PDA in the same instruction (lifecycle.rs alloc_and_assign:
// System Allocate + Assign signed by the pool), so the landed transaction's inner instructions carry both. A recorded
// refusal (paused top-up, program-owned recipient) succeeds with no inner instruction. Fixtures of a real payout add them.
import { PublicKey, VersionedTransaction } from "@solana/web3.js";
import type { ChainTx } from "../src/indexer.ts";
import { decodeV1Transaction } from "../src/v1.ts";

const SYSTEM = new PublicKey(new Uint8Array(32));

/** `tx` with the inner System Allocate (33 bytes) + Assign (to `programId`) of `nullifier` under top-level index `at`. */
export function allocates(tx: ChainTx, nullifier: PublicKey, programId: PublicKey, at = 0): ChainTx {
  const keys = tx.wire[0] === 0x81 ? decodeV1Transaction(tx.wire).addresses : VersionedTransaction.deserialize(tx.wire).message.staticAccountKeys;
  const idx = (k: PublicKey) => { const i = keys.findIndex((x) => x.equals(k)); if (i < 0) throw new Error(`fixture: ${k.toBase58()} not in the transaction`); return i; };
  const allocate = new Uint8Array(12); new DataView(allocate.buffer).setUint32(0, 8, true); new DataView(allocate.buffer).setBigUint64(4, 33n, true);
  const assign = new Uint8Array(36); new DataView(assign.buffer).setUint32(0, 1, true); assign.set(programId.toBytes(), 4);
  const ixs = [{ programIdIndex: idx(SYSTEM), accounts: [idx(nullifier)], data: allocate }, { programIdIndex: idx(SYSTEM), accounts: [idx(nullifier)], data: assign }];
  const inner = tx.inner.map((g) => ({ ...g, instructions: [...g.instructions] }));
  const g = inner.find((x) => x.index === at);
  if (g) g.instructions.push(...ixs); else inner.push({ index: at, instructions: ixs });
  return { ...tx, inner };
}
