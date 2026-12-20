import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey } from "@solana/web3.js";
import { buildRelayPlan } from "../src/relay-plan.ts";
import { canSign, reviewSession } from "../src/review.ts";
import { nullifierPda, poolPda } from "../src/layout.ts";
import { RESERVED_ACCOUNT_KEYS, isReservedAccountKey } from "../src/reserved.ts";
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

const RESERVED_CASES = [
  { name: "Sysvar owner (absent)", key: new PublicKey("Sysvar1111111111111111111111111111111111111") },
  { name: "NativeLoader (absent)", key: new PublicKey("NativeLoader1111111111111111111111111111111") },
  { name: "LoaderV4 (absent)", key: new PublicKey("LoaderV411111111111111111111111111111111111") },
  { name: "StakeConfig (non-executable Config-owned)", key: new PublicKey("StakeConfig11111111111111111111111111111111"), configOwned: true },
  { name: "SysvarRent (absent)", key: new PublicKey("SysvarRent111111111111111111111111111111111") },
  { name: "Secp256r1 precompile (absent)", key: new PublicKey("Secp256r1SigVerify1111111111111111111111111") },
];

test("E1: SDK review blocks reserved-address destinations and allows ordinary + PDA destinations", async () => {
  const c = rig();

  for (const tc of RESERVED_CASES) {
    c.overrides.clear();
    if (tc.configOwned) {
      c.overrides.set(tc.key.toBase58(), { ...c.acct(Buffer.alloc(32), 1_000_000), owner: new PublicKey("Config1111111111111111111111111111111111111") });
    }
    const b = bundleWithRecipient(tc.key);
    const session = buildRelayPlan({ programId: PROGRAM, payer: c.kp.publicKey, kind: "withdraw", ...b });
    const r = await reviewSession({ connection: c.connection, session, level: "low" });
    assert.ok(r.blockers.some((bl) => bl.code === "DESTINATION_RESERVED"), `${tc.name} must produce DESTINATION_RESERVED blocker`);
    assert.equal(canSign(r), false);
  }

  c.overrides.clear();
  const [pda] = PublicKey.findProgramAddressSync([Buffer.from("v6-vault")], Keypair.generate().publicKey);
  for (const okRecipient of [Keypair.generate().publicKey, pda]) {
    const b = bundleWithRecipient(okRecipient);
    const session = buildRelayPlan({ programId: PROGRAM, payer: c.kp.publicKey, kind: "withdraw", ...b });
    const r = await reviewSession({ connection: c.connection, session, level: "low" });
    assert.ok(!r.blockers.some((bl) => bl.code === "DESTINATION_RESERVED" || bl.code === "DESTINATION_IS_NULLIFIER"));
  }
});

test("A-L2: SDK review blocks recipient equal to the note's own nullifier PDA", async () => {
  const c = rig();
  const ownNullifier = nullifierPda(PROGRAM, poolPda(PROGRAM), Buffer.from(c.session.nullifierHashHex, "hex")).key;
  const b = bundleWithRecipient(ownNullifier);
  const session = buildRelayPlan({ programId: PROGRAM, payer: c.kp.publicKey, kind: "withdraw", ...b });
  const r = await reviewSession({ connection: c.connection, session, level: "low" });
  assert.ok(r.blockers.some((bl) => bl.code === "DESTINATION_IS_NULLIFIER"), "own nullifier PDA must produce DESTINATION_IS_NULLIFIER blocker");
  assert.equal(canSign(r), false);
});

test("E1: SDK review blocks pool program address as destination (tx-context demotion)", async () => {
  const c = rig();
  const b = bundleWithRecipient(PROGRAM);
  const session = buildRelayPlan({ programId: PROGRAM, payer: c.kp.publicKey, kind: "withdraw", ...b });
  const r = await reviewSession({ connection: c.connection, session, level: "low" });
  assert.ok(r.blockers.some((bl) => bl.code === "DESTINATION_IS_PROGRAM"), "pool program address must produce DESTINATION_IS_PROGRAM blocker");
  assert.equal(canSign(r), false);
});

test("E1: every entry in RESERVED_ACCOUNT_KEYS is a valid canonical Solana PublicKey", () => {
  assert.equal(RESERVED_ACCOUNT_KEYS.size, 31);
  for (const addr of RESERVED_ACCOUNT_KEYS) {
    const pk = new PublicKey(addr);
    assert.equal(pk.toBase58(), addr);
    assert.equal(isReservedAccountKey(pk), true);
  }
});
