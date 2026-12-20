// Which transaction format carries a set of instructions (the CLI's rule, shared with the site's execute screen):
// legacy where it fits (1,232 B), else v1 (4,096 B), else it cannot be sent at all.
import { ComputeBudgetProgram, type PublicKey, type TransactionInstruction } from "@solana/web3.js";

export const LEGACY_MAX = 1_232;
export const V1_MAX = 4_096;
const CU = 1_200_000;
const shortvec = (n: number) => (n < 0x80 ? 1 : n < 0x4000 ? 2 : 3);

/** Bytes of `ixs` as one legacy transaction paid by `payer`, with a compute-unit limit and price in front (the CLI's
 *  sendLegacy sets both; audit r4, reviewer client L: counting the limit alone chose legacy for 1,230 B that sent as 1,242). */
export function legacySize(payer: PublicKey, ixs: TransactionInstruction[]): number {
  const all = [ComputeBudgetProgram.setComputeUnitLimit({ units: CU }), ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 1 }), ...ixs], keys = new Set([payer.toBase58()]), signers = new Set([payer.toBase58()]);
  for (const ix of all) { for (const m of ix.keys) { keys.add(m.pubkey.toBase58()); if (m.isSigner) signers.add(m.pubkey.toBase58()); } keys.add(ix.programId.toBase58()); }
  let n = shortvec(signers.size) + 64 * signers.size + 3 + shortvec(keys.size) + 32 * keys.size + 32 + shortvec(all.length);
  for (const ix of all) n += 1 + shortvec(ix.keys.length) + ix.keys.length + shortvec(ix.data.length) + ix.data.length;
  return n;
}

export type TxForm = { v1: boolean; bytes: number } | { refused: string };
/** The rule on sizes already measured: `legacy` bytes, and `v1()` asked only when legacy does not fit. */
export function txForm(legacy: number, v1: () => number): TxForm {
  if (legacy <= LEGACY_MAX) return { v1: false, bytes: legacy };
  const b = v1();
  if (b > V1_MAX) return { refused: `a transaction of it is ${b} bytes; at most ${V1_MAX} fit (v1), so it cannot be sent` };
  return { v1: true, bytes: b };
}
