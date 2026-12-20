import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair, PublicKey } from "@solana/web3.js";
import { createRelayer } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { precheck } from "../src/admission.ts";
import { nullifierPda, poolPda, publicFromSetupInput, recipientToLimbs } from "@redacted-usd/pool-sdk";
import { fixture, PROGRAM } from "./fixtures.ts";
import { mockChain, upload, publicOf } from "./chain-mock.ts";

const tempDirs: string[] = [];
const temp = () => {
  const dir = mkdtempSync(join(tmpdir(), "r4-e1-"));
  tempDirs.push(dir);
  return new Journal(dir);
};
after(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
});

const is = (code: string) => (e: any) => e?.code === code;

function withRecipient(recipient: PublicKey) {
  const b = fixture();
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

test("E1: reserved-address recipients are refused before any stake is posted; ordinary and PDA controls pass", async () => {
  const kp = Keypair.generate();
  const c = mockChain(kp);
  (c.connection as any).simulateTransaction = async () => ({ context: { slot: 1 }, value: { err: null, logs: [] } });

  for (const tc of RESERVED_CASES) {
    c.overrides.clear();
    if (tc.configOwned) {
      c.overrides.set(tc.key.toBase58(), c.account(Buffer.alloc(32), 1_000_000, new PublicKey("Config1111111111111111111111111111111111111")));
    }
    const b = withRecipient(tc.key);
    const { body, session } = upload(kp, b);
    const st = publicFromSetupInput(b.setupInput);
    await assert.rejects(precheck(c.connection, session, st, 1120560n), is("DESTINATION_RESERVED"), `${tc.name} must be refused by precheck`);
    const r = await createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal: temp(), verify: async () => ({ public: publicOf(b) }), pollMs: 1 });
    try {
      await assert.rejects(r.submit(body), is("DESTINATION_RESERVED"), `${tc.name} must be refused by service.submit`);
      assert.equal(c.sends.length, 0, `${tc.name} must not post any stake`);
    } finally {
      r.close();
    }
  }

  // Controls: ordinary absent Keypair and off-curve V6 vault PDA must still pass.
  c.overrides.clear();
  const [pda] = PublicKey.findProgramAddressSync([Buffer.from("v6-vault")], Keypair.generate().publicKey);
  for (const okRecipient of [Keypair.generate().publicKey, pda]) {
    const b = withRecipient(okRecipient);
    const { session } = upload(kp, b);
    await precheck(c.connection, session, publicFromSetupInput(b.setupInput), 1120560n);
  }
});

test("E1: admission simulated transfer probe refuses unwritable recipients and allows payer insufficient-funds", async () => {
  const kp = Keypair.generate();
  const c = mockChain(kp);
  const b = withRecipient(Keypair.generate().publicKey);
  const { body, session } = upload(kp, b);
  const st = publicFromSetupInput(b.setupInput);

  let simCalls = 0;
  let lastConfig: Record<string, unknown> | undefined;
  let simResult: { err: unknown; logs?: string[] } = {
    err: { InstructionError: [0, "ReadonlyLamportChange"] },
    logs: ["Program 11111111111111111111111111111111 invoke [1]", "instruction changed the balance of a read-only account"],
  };
  (c.connection as any).simulateTransaction = async (_tx: unknown, config?: Record<string, unknown>) => {
    simCalls++;
    lastConfig = config;
    return { context: { slot: 1 }, value: simResult };
  };

  await assert.rejects(precheck(c.connection, session, st, 1120560n), is("DESTINATION_UNWRITABLE"));
  assert.ok(simCalls >= 1, "simulateTransaction must be called");
  assert.equal(lastConfig?.replaceRecentBlockhash, true, "probe must use replaceRecentBlockhash");
  assert.equal(lastConfig?.sigVerify, false, "probe must not require signature verification");

  const r = await createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal: temp(), verify: async () => ({ public: publicOf(b) }), pollMs: 1 });
  try {
    await assert.rejects(r.submit(body), is("DESTINATION_UNWRITABLE"));
    assert.equal(c.sends.length, 0, "unwritable probe failure must not post stake");
  } finally {
    r.close();
  }

  // ExecutableLamportChange, unknown simulation errors, and non-payer variants of rent/custom errors fail closed (B5-L1: kills A8-A11).
  for (const row of [
    { err: { InstructionError: [0, "ExecutableLamportChange"] }, logs: [] },
    { err: "InvalidAccountForFee", logs: [] },
    { err: { InsufficientFundsForRent: { account_index: 1 } }, logs: [] },
    { err: { InstructionError: [0, { Custom: 2 }] }, logs: ["Transfer: insufficient lamports 0, need 890880"] },
    { err: { InstructionError: [1, { Custom: 1 }] }, logs: ["Transfer: insufficient lamports 0, need 890880"] },
    { err: { InstructionError: [0, { Custom: 1 }] }, logs: ["Program 11111111111111111111111111111111 failed: custom program error: 0x1"] },
  ]) {
    simResult = row;
    await assert.rejects(precheck(c.connection, session, st, 1120560n), is("DESTINATION_UNWRITABLE"));
  }

  // Payer insufficient funds errors do NOT refuse the recipient.
  for (const payerErr of [
    "AccountNotFound",
    "InsufficientFundsForFee",
    { InsufficientFundsForRent: { account_index: 0 } },
    { InstructionError: [0, { Custom: 1 }] },
  ]) {
    simResult = { err: payerErr, logs: ["Transfer: insufficient lamports 0, need 890880"] };
    await precheck(c.connection, session, st, 1120560n);
  }
});

test("E1: pool program address itself is refused as recipient (tx-context demotion)", async () => {
  const kp = Keypair.generate();
  const c = mockChain(kp);
  (c.connection as any).simulateTransaction = async () => ({ context: { slot: 1 }, value: { err: null, logs: [] } });
  const b = withRecipient(PROGRAM);
  const { session } = upload(kp, b);
  await assert.rejects(precheck(c.connection, session, publicFromSetupInput(b.setupInput), 1120560n), is("RELAY_RECIPIENT"));
});

test("A-L2: recipient equal to the note's own nullifier PDA is refused before any stake is posted", async () => {
  const kp = Keypair.generate();
  const c = mockChain(kp);
  (c.connection as any).simulateTransaction = async () => ({ context: { slot: 1 }, value: { err: null, logs: [] } });
  const base = fixture();
  const baseSession = upload(kp, base).session;
  const ownNullifier = nullifierPda(PROGRAM, poolPda(PROGRAM), Buffer.from(baseSession.nullifierHashHex, "hex")).key;
  const b = withRecipient(ownNullifier);
  const { body, session } = upload(kp, b);
  const st = publicFromSetupInput(b.setupInput);

  await assert.rejects(precheck(c.connection, session, st, 1120560n), is("DESTINATION_IS_NULLIFIER"));
  const r = await createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM, journal: temp(), verify: async () => ({ public: publicOf(b) }), pollMs: 1 });
  try {
    await assert.rejects(r.submit(body), is("DESTINATION_IS_NULLIFIER"));
    assert.equal(c.sends.length, 0);
  } finally {
    r.close();
  }
});
