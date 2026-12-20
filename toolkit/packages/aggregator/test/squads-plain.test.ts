import test from "node:test";
import assert from "node:assert/strict";
import { PublicKey, type Connection } from "@solana/web3.js";
import { SquadsPlainBackend } from "../src/backends/squads-plain.ts";
import type { SetupMultisigIntent } from "../src/types.ts";

test("SquadsPlainBackend.estimateCost: uses live rent from conn, falls back to 2,575/byte", async () => {
  const backend = new SquadsPlainBackend();
  const intent: SetupMultisigIntent = {
    type: "setup_multisig",
    members: [PublicKey.default, PublicKey.default, PublicKey.default],
    threshold: 2,
    createKey: PublicKey.default,
  };
  const expectedSize = 200 + 3 * 32; // 296

  // 1. Live cluster rent is used when RPC succeeds.
  const seenSizes: number[] = [];
  const liveConn = {
    getMinimumBalanceForRentExemption: async (n: number) => {
      seenSizes.push(n);
      return 1_234_567;
    },
  } as unknown as Connection;
  assert.equal(await backend.estimateCost(intent, liveConn), 1_234_567);
  assert.deepEqual(seenSizes, [expectedSize]);

  // 2. Fallback uses (sizeBytes + 128) * 2,575 (not 6,960 * 2).
  const failingConn = {
    getMinimumBalanceForRentExemption: async () => {
      throw new Error("rpc unavailable");
    },
  } as unknown as Connection;
  assert.equal(await backend.estimateCost(intent, failingConn), (expectedSize + 128) * 2575);
});
