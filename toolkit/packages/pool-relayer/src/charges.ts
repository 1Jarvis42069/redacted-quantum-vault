import { PublicKey } from "@solana/web3.js";
import { CAP_TX_CAPPED_T192, FLOAT_PER_ACTION_LAMPORTS, maxRelayKLamports, relayRepayLamports } from "@redacted-usd/pool-sdk";

export type Kind = "TopUp" | "DirectExit" | "RelayedExit" | "FeeOnly";
const U64_MAX = (1n << 64n) - 1n;
export function classify(sign: number, recipient: PublicKey, payer: PublicKey, float: PublicKey): Kind {
  return sign === 1 ? "TopUp" : recipient.equals(float) ? "FeeOnly" : recipient.equals(payer) ? "DirectExit" : "RelayedExit";
}
export const charged = (_kind: Kind, contribution: bigint) => contribution;
/** Matches pool birth_ok (78de2c5, unchanged at V7 1a6b3a6): checked u64 additions fail closed. `rent0` is the rent-exempt minimum of an empty
 * account; a relayed exit must also cover it (guard 95, G_EXIT_RENT). */
export function birthOk(kind: Kind, amount: bigint, fee: bigint, kmax: bigint, rent0: bigint, recipient: PublicKey, payer: PublicKey): boolean {
  if ([amount, fee, kmax, rent0].some((n) => n < 0n || n > U64_MAX)) return false;
  if (kind === "TopUp") return recipient.equals(payer) && amount + fee <= U64_MAX && amount + fee > 0n;
  if (amount === 0n) return false;
  if (kind === "DirectExit") return amount >= fee;
  if (fee + kmax > U64_MAX) return false;
  if (kind === "FeeOnly") return amount >= fee && amount <= fee + kmax;
  if (amount < fee + kmax) return false;
  return kmax + rent0 + fee <= U64_MAX && amount >= kmax + rent0 + fee;
}
export const txCap = (suite: number, mode: number) => suite === 4 ? (mode === 2 ? 96 : mode === 0 || mode === 1 ? 500 : 0) : suite === 3 ? (mode === 2 ? 72 : mode === 0 || mode === 1 ? 360 : 0) : 0;
export const PROGRAM_CHARGES = {
  programCharges: true,
  floatPerExitLamports: FLOAT_PER_ACTION_LAMPORTS,
  /** The program's K at payout, counting the close in advance (CLOSE_SIGS), capped at 96 (review C2-1). */
  k: (rent: bigint, count: number) => relayRepayLamports(rent, count, CAP_TX_CAPPED_T192),
} as const;
export function minExitLamports(rent: bigint, _count = 0): bigint {
  return maxRelayKLamports(rent, CAP_TX_CAPPED_T192) + PROGRAM_CHARGES.floatPerExitLamports;
}
