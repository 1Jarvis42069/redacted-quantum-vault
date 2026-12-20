import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey } from "@solana/web3.js";
import { buildRelayPlan } from "../src/relay-plan.ts";
import { canSign, reviewSession } from "../src/review.ts";
import { recipientToLimbs } from "../src/public.ts";
import { PROGRAM, bundle, rig } from "./r1-chain.ts";

function bundleWithRecipient(recipient: PublicKey) {
  const b = bundle();
  const publicBin = Buffer.from(b.publicBin);
  const setupInput = Buffer.from(b.setupInput);
  const limbs = recipientToLimbs(recipient.toBytes());
  for (let i = 0; i < 16; i++) {
    publicBin.writeBigUInt64LE(BigInt(limbs[i]!), (18 + i) * 8);
    setupInput.writeUInt32LE(limbs[i]!, setupInput.length - 196 + (18 + i) * 4);
  }
  return { ...b, recipient, publicBin, setupInput };
}

async function withLifecycleBumps<T>(
  bumps: { session: number; stake: number; nullifier: number },
  fn: () => Promise<T>,
): Promise<T> {
  const orig = PublicKey.findProgramAddressSync;
  (PublicKey as any).findProgramAddressSync = (seeds: Array<Buffer | Uint8Array>, programId: PublicKey) => {
    const [key, realBump] = orig.call(PublicKey, seeds, programId);
    const s0 = Buffer.from(seeds[0] ?? []).toString("utf8");
    const s3 = seeds.length >= 4 ? Buffer.from(seeds[3]!).toString("utf8") : "";
    if (s0 === "r4" && s3 === "session") return [key, bumps.session];
    if (s0 === "r4" && s3 === "query") return [key, bumps.stake];
    if (s0 === "nullifier") return [key, bumps.nullifier];
    return [key, realBump];
  };
  try {
    return await fn();
  } finally {
    (PublicKey as any).findProgramAddressSync = orig;
  }
}

test("B5-M1: SDK review blocks sessions whose session+stake+nullifier PDA bump extra tries exceed 40 and allows 40 and normal inputs", async () => {
  const c = rig();
  const b = bundleWithRecipient(Keypair.generate().publicKey);
  const session = buildRelayPlan({ programId: PROGRAM, payer: c.kp.publicKey, kind: "withdraw", ...b });

  // Normal inputs pass without RELAY_CU_BUDGET.
  const normal = await reviewSession({ connection: c.connection, session, level: "low" });
  assert.ok(!normal.blockers.some((bl) => bl.code === "RELAY_CU_BUDGET"));

  // Boundary: 40 extra tries -> allowed.
  await withLifecycleBumps({ session: 255 - 29, stake: 255 - 1, nullifier: 255 - 10 }, async () => {
    const at40 = await reviewSession({ connection: c.connection, session, level: "low" });
    assert.ok(!at40.blockers.some((bl) => bl.code === "RELAY_CU_BUDGET"), "40 extra tries should be allowed");
  });

  // Over budget: 41 extra tries -> blocked with RELAY_CU_BUDGET.
  await withLifecycleBumps({ session: 255 - 29, stake: 255 - 1, nullifier: 255 - 11 }, async () => {
    const at41 = await reviewSession({ connection: c.connection, session, level: "low" });
    assert.ok(at41.blockers.some((bl) => bl.code === "RELAY_CU_BUDGET"), "41 extra tries must produce RELAY_CU_BUDGET blocker");
    assert.equal(canSign(at41), false);
  });
});

// Frozen program-measured corpus row, using real derivations (no bump mocks).
test("A6-L1: SDK extra tries match the real e-exit payer #439762 d0-matrix row", async () => {
  const { readFileSync } = await import("node:fs");
  const { lifecyclePdaExtraTries } = await import("../src/layout.ts");
  const f = JSON.parse(readFileSync(new URL("./fixtures/d0-row.json", import.meta.url), "utf8"));
  const counts = lifecyclePdaExtraTries(new PublicKey(f.program), new PublicKey(Buffer.from(f.payerHex,"hex")), Buffer.from(f.digestHex,"hex"), Buffer.from(f.nullifierHashHex,"hex"));
  assert.deepEqual(counts, { session: f.row.session_tries-1, stake: f.row.stake_tries-1, nullifier: f.row.nullifier_tries-1, total: 28 });
  assert.equal(counts.total * 1500, f.row.cu - f.row.d0);
});
