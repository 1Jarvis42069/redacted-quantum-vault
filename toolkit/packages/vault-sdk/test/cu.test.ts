// V7 r4 (12-13): a transaction's compute limit comes from a simulation (cu.ts; CLI legacyCu and sendLegacy; the
// site's pq-tx cuFor), not a fixed 1,200,000: the pool upgrade by governance used 1,292,458 CU (localnet/v7-handover).
// The execute carries the governance pointer when its payload calls the loader (instructions.ts execGovTail).
// Fake connections only; no network, no key file.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ComputeBudgetProgram, Keypair, PublicKey, SystemProgram, Transaction } from "@solana/web3.js";
import * as sdk from "../src/index.ts";
import { base58, legacyCu, sendLegacy } from "../src/cli.ts";

test("cuLimit: +10% of what the simulation used, at least 1,200,000, at most 1,400,000; refused in words above", () => {
  assert.equal(sdk.cuLimit(null), 1_200_000, "no simulation: the floor");
  assert.equal(sdk.cuLimit(30_000), 1_200_000, "never below the floor");
  assert.equal(sdk.cuLimit(1_106_202), 1_216_823, "the vault program's self-upgrade (localnet): +10%");
  assert.equal(sdk.cuLimit(1_292_458), 1_400_000, "the pool upgrade by governance (localnet): +10% capped at the maximum");
  assert.equal(sdk.cuLimit(1_400_000), 1_400_000);
  assert.throws(() => sdk.cuLimit(1_400_001), /needs more than 1,400,000 compute units, the most Solana allows in one transaction, so it cannot be sent; nothing was signed or sent/);
  assert.throws(() => sdk.cuLimit(Number.NaN), /reported NaN/);
});

test("cuFromSimulation: out of compute at the maximum is refused in words; another failure gives the floor", () => {
  assert.throws(() => sdk.cuFromSimulation({ err: { InstructionError: [0, "ComputationalBudgetExceeded"] }, unitsConsumed: 1_400_000 }), (e: Error & { notBroadcast?: boolean }) => /cannot be sent/.test(e.message) && e.notBroadcast === true);
  assert.equal(sdk.cuFromSimulation({ err: { InstructionError: [0, { Custom: 84 }] }, unitsConsumed: 20_000 }), 1_200_000);
  assert.throws(() => sdk.cuFromSimulation({ err: { InstructionError: [0n, "ComputationalBudgetExceeded"] }, unitsConsumed: 1_400_000n }), /cannot be sent/, "kit's bigint error");
  assert.equal(sdk.cuFromSimulation({ err: null, unitsConsumed: 1_292_458n }), 1_400_000);
  assert.equal(sdk.cuFromSimulation({ err: null, unitsConsumed: null }), 1_200_000);
});

const kp = Keypair.fromSeed(new Uint8Array(32).fill(9));
const ix = SystemProgram.transfer({ fromPubkey: kp.publicKey, toPubkey: kp.publicKey, lamports: 1 });
const limitOf = (b: Buffer) => Transaction.from(b).instructions.filter((i) => i.programId.equals(ComputeBudgetProgram.programId) && i.data[0] === 2).map((i) => i.data.readUInt32LE(1));

test("CLI sendLegacy: the limit from a simulation at the maximum; refused before signing when the maximum is not enough", async () => {
  const sim = (units: number, err: unknown = null) => {
    const asked: number[] = [];
    return { asked, simulateTransaction: async (tx: { message: { compiledInstructions: { data: Uint8Array }[] } }) => {
      const cb = tx.message.compiledInstructions.find((i) => i.data[0] === 2 && i.data.length === 5)!;
      asked.push(Buffer.from(cb.data).readUInt32LE(1));
      return { context: { slot: 1 }, value: { err, unitsConsumed: units, logs: [] } };
    } };
  };
  const sent: Buffer[] = [];
  const base = { getLatestBlockhash: async () => ({ blockhash: "11111111111111111111111111111111", lastValidBlockHeight: 1 }),
    sendRawTransaction: async (b: Buffer) => { sent.push(b); return base58(Transaction.from(b).signature!); },
    confirmTransaction: async () => ({ context: { slot: 1 }, value: { err: null } }), getSignatureStatuses: async () => ({ value: [null] }) } as any;
  const s1 = sim(1_292_458);
  await sendLegacy({ ...base, ...s1 }, kp, [[ix]]);
  assert.deepEqual([s1.asked, limitOf(sent.at(-1)!)], [[1_400_000], [1_400_000]], "simulated at the maximum, sent at 1.29M +10% capped");
  await sendLegacy({ ...base, ...sim(30_000) }, kp, [[ix]]);
  assert.deepEqual(limitOf(sent.at(-1)!), [1_200_000], "a small transaction asks for the floor");
  const n = sent.length;
  await assert.rejects(sendLegacy({ ...base, ...sim(1_400_000, { InstructionError: [0, "ComputationalBudgetExceeded"] }) }, kp, [[ix]]), /cannot be sent; nothing was signed or sent/);
  assert.equal(sent.length, n, "nothing sent");
  await sendLegacy(base, kp, [[ix]]);
  assert.deepEqual(limitOf(sent.at(-1)!), [1_200_000], "a connection that cannot simulate: the floor");
  assert.equal(await legacyCu({ simulateTransaction: async () => { throw new Error("rpc down"); } } as any, kp.publicKey, [ix]), 1_200_000, "a simulation that cannot run: the floor");
});

test("execute: the governance pointer after the keys of a payload that calls the loader, and only then", () => {
  const cfg = Keypair.generate().publicKey, vault = sdk.vaultPda(cfg), R = (pubkey: PublicKey, w = false) => ({ pubkey, isSigner: false, isWritable: w, isSignerInPayload: false }) as any;
  const loaderKeys = [R(sdk.programDataPda(sdk.PROGRAM_ID), true), R(vault), R(Keypair.generate().publicKey), R(Keypair.generate().publicKey), R(sdk.LOADER_UPGRADEABLE)];
  const ixL = sdk.executeExec5Ix({ config: cfg, vault, idx: 3n, recipient: kp.publicKey, keys: loaderKeys });
  assert.equal(ixL.keys.length, 5 + loaderKeys.length + 1);
  assert.deepEqual([ixL.keys.at(-1)!.pubkey.toBase58(), ixL.keys.at(-1)!.isWritable, ixL.keys.at(-1)!.isSigner], [sdk.GOV_POINTER.toBase58(), false, false]);
  const plain = sdk.executeExec5Ix({ config: cfg, vault, idx: 3n, recipient: kp.publicKey, keys: [R(vault, true), R(kp.publicKey, true), R(SystemProgram.programId)] });
  assert.equal(plain.keys.length, 8, "no loader: no pointer");
  const withPtr = sdk.executeExec5Ix({ config: cfg, vault, idx: 3n, recipient: kp.publicKey, keys: [R(sdk.GOV_POINTER, true), ...loaderKeys] });
  assert.equal(withPtr.keys.filter((k) => k.pubkey.equals(sdk.GOV_POINTER)).length, 1, "a payload that already commits the pointer: not twice");
});

// V7 r4b (reviewer H-F4): the site's every send (the device's own key, use-v4-vault sendOwn; a wallet's, sendVaultTx) takes
// its limit from pq-tx cuFor: a fake RPC answers the simulation.
test("site cuFor (device and wallet sends): low, missing and over-budget simulations; a one-time signature unsimulated", async () => {
  const { createServer } = await import("node:http");
  let answer: unknown = null, calls = 0;
  const srv = createServer((req, res) => { let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => { calls++; const id = JSON.parse(b).id;
    res.setHeader("content-type", "application/json"); res.end(JSON.stringify(answer === "down" ? { jsonrpc: "2.0", id, error: { code: -32000, message: "down" } } : { jsonrpc: "2.0", id, result: { context: { slot: 1 }, value: answer } })); }); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${(srv.address() as { port: number }).port}`;
  try {
    const { cuFor } = await import("../../../apps/web/lib/pq-tx.ts");
    const val = (units: number | null, err: unknown = null) => ({ err, unitsConsumed: units, logs: [], accounts: null, returnData: null });
    const payer = kp.publicKey.toBase58();
    answer = val(30_000); assert.equal(await cuFor(url, payer, [ix]), 1_200_000, "low: the floor");
    answer = val(1_292_458); assert.equal(await cuFor(url, payer, [ix]), 1_400_000, "the pool upgrade: +10% capped");
    answer = val(1_106_202); assert.equal(await cuFor(url, payer, [ix]), 1_216_823, "+10%");
    answer = val(null); assert.equal(await cuFor(url, payer, [ix]), 1_200_000, "no units reported: the floor");
    answer = "down"; assert.equal(await cuFor(url, payer, [ix]), 1_200_000, "simulation unavailable: the floor");
    answer = val(1_400_000, { InstructionError: [0, "ComputationalBudgetExceeded"] });
    await assert.rejects(cuFor(url, payer, [ix]), /cannot be sent; nothing was signed or sent/);
    const approve = new sdk.TransactionInstruction({ programId: sdk.PROGRAM_ID, keys: [], data: Buffer.from([sdk.IX5.APPROVE5]) }), n = calls;
    assert.equal(await cuFor(url, payer, [approve], 300_000), 300_000, "a one-time signature: the device's SIGNED_CU, not simulated");
    assert.equal(await cuFor(url, payer, [approve]), 1_200_000);
    assert.equal(calls, n);
  } finally { srv.close(); }
});
