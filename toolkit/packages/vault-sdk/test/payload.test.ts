// Exec payload version 5 (ONE-PUSH-NOTES.md increment 5; program src/payload.rs parse_up_to) and swap intents.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey, SystemProgram } from "@solana/web3.js";
import { encodeExecPayload5, decodeExecPayload5, encodeIntentV1, encodeIntentV2, paymentPlan, NATIVE_MINT, TOKEN_PROGRAM, IN_NATIVE } from "../src/index.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const u32 = (v: number) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); return [...b]; };
const u64 = (v: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, v, true); return [...b]; };
const vault = pk(7), to = pk(9);

test("one SOL transfer: version 5 with empty fills, the vault's limit, no upgrade, the declaration", () => {
  const ix = SystemProgram.transfer({ fromPubkey: vault, toPubkey: to, lamports: 1000n });
  const { payload, keys } = encodeExecPayload5(vault, [ix], { limits: new Map([[vault.toBase58(), 1000n]]), declare: new Map([[NATIVE_MINT.toBase58(), 1000n]]) });
  const want = [5, 3, ...vault.toBytes(), ...to.toBytes(), ...SystemProgram.programId.toBytes(), 0b11, 0b01, 0b00,
    1, 2, 2, 0, 1, ...u32(12), 2, 0, 0, 0, ...u64(1000n),
    0, 0, 0, // n_fill, annex_len u16
    1, 0, ...u64(1000n), // limits: key 0 (the vault)
    0, // n_upgrade
    1, ...NATIVE_MINT.toBytes(), ...u64(1000n)]; // declaration
  assert.deepEqual([...payload], want);
  assert.deepEqual(keys.map((k) => [k.pubkey.toBase58(), k.isWritable, k.isSigner]), [[vault.toBase58(), true, true], [to.toBase58(), true, false], [SystemProgram.programId.toBase58(), false, false]]);
  const d = decodeExecPayload5(payload);
  assert.equal(d.ixs.length, 1);
  assert.deepEqual([...d.declaration], [[NATIVE_MINT.toBase58(), 1000n]]);
  assert.deepEqual([...d.limits], [[vault.toBase58(), 1000n]]);
});

test("declaration assets are written strictly ascending; at most 4; only the vault signs", () => {
  const ix = SystemProgram.transfer({ fromPubkey: vault, toPubkey: to, lamports: 1n });
  const hi = pk(0xf0), lo = pk(0x01);
  const { payload } = encodeExecPayload5(vault, [ix], { limits: new Map([[vault.toBase58(), 1n]]), declare: new Map([[hi.toBase58(), 1n], [lo.toBase58(), 2n]]) });
  const d = decodeExecPayload5(payload);
  assert.deepEqual([...d.declaration.keys()], [lo.toBase58(), hi.toBase58()]);
  assert.throws(() => encodeExecPayload5(vault, [ix], { declare: new Map([1, 2, 3, 4, 5].map((v) => [pk(v).toBase58(), 1n])) }), /at most 4/);
  assert.throws(() => encodeExecPayload5(vault, [SystemProgram.transfer({ fromPubkey: to, toPubkey: vault, lamports: 1n })], {}), /only the vault/);
});

test("audit r4 (reviewer client L): the decoder reads a declaration as the program does: at most 4, strictly ascending", () => {
  const ix = SystemProgram.transfer({ fromPubkey: vault, toPubkey: to, lamports: 1n });
  const { payload } = encodeExecPayload5(vault, [ix], { declare: new Map([[pk(0x01).toBase58(), 1000n], [pk(0xf0).toBase58(), 1n]]) });
  const dup = Uint8Array.from(payload); dup.set(payload.subarray(payload.length - 80, payload.length - 48), payload.length - 40);
  assert.throws(() => decodeExecPayload5(dup), /not strictly ascending/, "one asset twice: the second would have replaced the first");
  const five = Uint8Array.from(payload); five[payload.length - 81] = 5;
  assert.throws(() => decodeExecPayload5(five), /more than 4/);
  assert.equal(decodeExecPayload5(payload).declaration.size, 2);
});

test("paymentPlan: SOL and token payments as PAYMENT-class instructions with exact limits and declaration", () => {
  const usdc = pk(0x55);
  const p = paymentPlan(vault, [{ to, amount: 5n }], null);
  assert.equal(p.ixs.length, 1);
  assert.deepEqual([...p.limits], [[vault.toBase58(), 5n]]);
  assert.deepEqual([...p.declare], [[NATIVE_MINT.toBase58(), 5n]]);
  const t = paymentPlan(vault, [{ to, amount: 7n }, { to: pk(10), amount: 3n }], { mint: usdc, decimals: 6, program: TOKEN_PROGRAM });
  assert.equal(t.ixs.length, 4); // CreateIdempotent + TransferChecked per recipient
  assert.deepEqual(t.ixs.map((i) => i.data[0]), [1, 12, 1, 12]);
  assert.equal(t.declare.get(usdc.toBase58()), 10n);
  // The vault's SOL pays the two recipient accounts' rent at most (165-byte token accounts; 2,575 x 1.0 fallback = 754,475).
  assert.equal(t.declare.get(NATIVE_MINT.toBase58()), 2n * 754_475n);
  assert.equal(t.limits.get(vault.toBase58()), 2n * 754_475n);
  // Both live rents explicitly passed: {6,960, 2.0} (2,039,280) and {2,575, 1.0} (754,475)
  for (const liveRent of [2_039_280n, 754_475n]) {
    const tl = paymentPlan(vault, [{ to, amount: 7n }, { to: pk(10), amount: 3n }], { mint: usdc, decimals: 6, program: TOKEN_PROGRAM }, liveRent);
    assert.equal(tl.declare.get(NATIVE_MINT.toBase58()), 2n * liveRent);
    assert.equal(tl.limits.get(vault.toBase58()), 2n * liveRent);
  }
  // And the vault's own token account may lose exactly what is sent.
  const source = t.ixs[1]!.keys[0]!.pubkey.toBase58();
  assert.equal(t.limits.get(source), 10n);
  assert.equal(t.limits.size, 2);
});

test("swap intent version 1 and 2 bytes", () => {
  const a = pk(1), b = pk(2), r = pk(3);
  const v1 = encodeIntentV1({ inMint: a, outMint: b, inTokenProgram: TOKEN_PROGRAM, outTokenProgram: TOKEN_PROGRAM, amountIn: 10n, minOut: 9n, routers: [r] });
  assert.deepEqual([...v1], [1, ...a.toBytes(), ...b.toBytes(), ...TOKEN_PROGRAM.toBytes(), ...TOKEN_PROGRAM.toBytes(), ...u64(10n), ...u64(9n), 1, ...r.toBytes()]);
  const v2 = encodeIntentV2({ flags: IN_NATIVE, inMint: NATIVE_MINT, outMint: b, inTokenProgram: TOKEN_PROGRAM, outTokenProgram: TOKEN_PROGRAM, amountIn: 10n, minOut: 9n, routers: [r] });
  assert.deepEqual([...v2], [2, IN_NATIVE, ...NATIVE_MINT.toBytes(), ...b.toBytes(), ...TOKEN_PROGRAM.toBytes(), ...TOKEN_PROGRAM.toBytes(), ...u64(10n), ...u64(9n), 1, ...r.toBytes()]);
  assert.throws(() => encodeIntentV1({ inMint: a, outMint: b, inTokenProgram: TOKEN_PROGRAM, outTokenProgram: TOKEN_PROGRAM, amountIn: 10n, minOut: 9n, routers: [] }), /1-4 routers/);
});
