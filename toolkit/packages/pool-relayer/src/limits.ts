import { LAMPORTS_PER_SOL } from "@solana/web3.js";

/**
 * The relayer vault is a hot wallet: the relayer key itself. owner 2026-11-27: at most 1 SOL fronted per exit.
 * owner 2026-12-11: no cap on the key's balance ("the size of the amount of transactions that can happen at one time is
 * always growing with every transaction"); the only temporary cap is the pool's on-chain value_cap. Enforced here, in
 * code, before a job is accepted:
 *  - a job's outlay (fees + refundable stake + spent-note rent, what the relayer pays before anything comes back;
 *    plus the exit amount once a front instruction exists) must not exceed PER_EXIT_MAX;
 *  - the outlay of every job in flight together must fit in the balance.
 */
export const PER_EXIT_MAX_LAMPORTS = 1n * BigInt(LAMPORTS_PER_SOL);

export type LimitRefusal = { code: "RELAY_EXIT_OVER_CAP" | "RELAY_HOT_WALLET_SHORT"; message: string };

export function checkHotWallet(o: { balance: bigint; outlay: bigint; inFlight: bigint }): LimitRefusal | null {
  if (o.outlay > PER_EXIT_MAX_LAMPORTS) {
    return { code: "RELAY_EXIT_OVER_CAP", message: "This exit would need the relayer to put up more than 1 SOL. Send it directly or split it." };
  }
  if (o.inFlight + o.outlay > o.balance) {
    return { code: "RELAY_HOT_WALLET_SHORT", message: "The relayer cannot cover this job alongside the jobs it is already streaming. Try again in a few minutes; nothing was sent." };
  }
  return null;
}
