// Owner decision 12-11: 0.5 SOL pieces are the default deposit and withdraw size (site, SDK, CLI, MCP). Any amount
// is still allowed; the default and the split helper use this piece.
import { PoolError } from "./errors.ts";
import { FLOAT_PER_ACTION_LAMPORTS, SIGNATURE_FEE_LAMPORTS, maxRelayKLamports } from "./fees.ts";
import { CAP_TX_T192, MAX_DEPOSIT_TX } from "./layout.ts";

export const PIECE_LAMPORTS = 500_000_000n;
/** The few words every surface shows next to the default. */
export const PIECE_TEXT = "Same-size pieces are harder to link.";

/** `total` as whole 0.5 SOL pieces plus what is left (its own, odd-size deposit or withdraw if not 0). */
export function splitPieces(total: bigint): { piece: bigint; count: bigint; rest: bigint } {
  if (total <= 0n) throw new PoolError("BAD_AMOUNT", "The amount must be more than 0.");
  return { piece: PIECE_LAMPORTS, count: total / PIECE_LAMPORTS, rest: total % PIECE_LAMPORTS };
}

// owner 2026-12-20 ("fees should be on top of the .5"): one Move = one deposit whose note holds n pieces, each piece
// 0.5 SOL plus the most one relayed exit can take from the note (kmax + the note action fee). Each later exit of
// 0.5 SOL then pays out 0.5 SOL plus that exit's unused reserve (the program sends unused K to the recipient,
// fees.ts RELAYED_TRANSFER_LEFTOVER_TEXT), never less than 0.5.

/** The exit costs carried on top of each 0.5 SOL piece: live rent(33) + 5,000 * cap, plus the Config note fee. */
export const pieceReserveLamports = (recordRentLamports: bigint, contribLamports: bigint = FLOAT_PER_ACTION_LAMPORTS) =>
  maxRelayKLamports(recordRentLamports, CAP_TX_T192) + contribLamports; // = anon.ts exitCostMaxLamports + fee, what splitExit holds back

/** What the note holds for `pieces` pieces (the deposit amount). */
export function pieceNoteLamports(pieces: number, recordRentLamports: bigint, contribLamports: bigint = FLOAT_PER_ACTION_LAMPORTS): bigint {
  if (!Number.isInteger(pieces) || pieces < 1) throw new PoolError("BAD_AMOUNT", "Choose at least one piece.");
  return BigInt(pieces) * (PIECE_LAMPORTS + pieceReserveLamports(recordRentLamports, contribLamports));
}

/** What the wallet must hold beyond the note for the deposit (review.ts PAYER_SHORT): the note fee, the seen marker's
 *  rent, the pending deposit's rent (paid at op 53, refunded at op 55), 5,000 per transaction (at most MAX_DEPOSIT_TX),
 *  and rent(0) kept back so the wallet stays rent-exempt. All rents live from the cluster. An upper bound. */
export interface DepositRent { recordRentLamports: bigint; pendingRentLamports: bigint; emptyRentLamports: bigint }
export const depositCostCeilingLamports = (r: DepositRent, contribLamports: bigint = FLOAT_PER_ACTION_LAMPORTS) =>
  contribLamports + r.recordRentLamports + r.pendingRentLamports + r.emptyRentLamports + SIGNATURE_FEE_LAMPORTS * BigInt(MAX_DEPOSIT_TX);

/** The most whole pieces one Move can make private: what the wallet can pay (note + deposit ceiling), and, when
 *  known, the room left under the pool's value cap (cap + pool rent - pool lamports). 0 when not even one fits. */
export function maxPieces(o: DepositRent & { walletLamports: bigint; contribLamports?: bigint; capRoomLamports?: bigint | null }): number {
  const contrib = o.contribLamports ?? FLOAT_PER_ACTION_LAMPORTS;
  const per = PIECE_LAMPORTS + pieceReserveLamports(o.recordRentLamports, contrib);
  const byWallet = o.walletLamports - depositCostCeilingLamports(o, contrib);
  const byCap = o.capRoomLamports ?? null;
  const room = byCap !== null && byCap < byWallet ? byCap : byWallet;
  return room <= 0n ? 0 : Number(room / per);
}
