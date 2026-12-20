import type { Connection } from "@solana/web3.js";
import { planExit } from "../src/anon.ts";

/** Fault-harness plans use the same live exemptions as the connected local validator. */
export async function planExitWithLiveRent(
  connection: Pick<Connection, "getMinimumBalanceForRentExemption">,
  plain: Parameters<typeof planExit>[0],
  opts: Omit<Parameters<typeof planExit>[1], "recordRentLamports" | "emptyAccountRentLamports">,
) {
  const [rent33, rent0] = await Promise.all([
    connection.getMinimumBalanceForRentExemption(33, "confirmed"),
    connection.getMinimumBalanceForRentExemption(0, "confirmed"),
  ]);
  return planExit(plain, { ...opts, recordRentLamports: BigInt(rent33), emptyAccountRentLamports: BigInt(rent0) });
}
