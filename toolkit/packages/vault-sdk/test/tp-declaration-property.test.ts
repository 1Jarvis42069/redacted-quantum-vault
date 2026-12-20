// reviewer2-18 devnet review: a stated property for the trade-pocket close/withdraw declaration (V3-LIST line 148).
// The vault charges a close's SOL outflow L = rent x (vault ATAs actually created) + wSOL unwrapped + wSOL already in
// the vault's wSOL ATA; every destination is the vault, so the gain side G is 0. The SDK must declare at least L for any
// mix of pre-existing ATAs, and never more than one rent per pocket account above it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import * as sdk from "../src/index.ts";

let seed = 0x1218;
const rnd = (n: number) => { seed = (seed * 1103515245 + 12345) % 2 ** 31; return seed % n; };
const key = () => new PublicKey(Uint8Array.from({ length: 32 }, () => rnd(256)));
const RENT = 2_039_280n;

test("close declaration: declared SOL >= real outflow for any pre-existing ATAs, slack <= one rent per account", () => {
  const vault = key(), program = key(), id = new Uint8Array(32).fill(7), W = sdk.NATIVE_MINT;
  for (let i = 0; i < 500; i++) {
    const n = 1 + rnd(5), withWsol = rnd(2) === 1;
    const mints = Array.from({ length: n }, (_, j) => (withWsol && j === 0 ? W : key()));
    const unwrap = withWsol ? BigInt(rnd(10_000_000)) : 0n, vaultWsol = withWsol ? BigInt(rnd(3_000_000)) : 0n;
    const held = mints.map((mint) => ({ mint, amount: mint.equals(W) ? unwrap : 0n }));
    const p = sdk.proposeClose(vault, program, id, { accounts: mints.map(() => key()) }, held, RENT, vaultWsol);
    const declared = p.declare.get(W.toBase58()) ?? 0n;
    for (let pre = 0; pre <= n; pre++) {
      const L = RENT * BigInt(n - pre) + unwrap + vaultWsol;
      assert.ok(declared >= L, `case ${i}: declared ${declared} < outflow ${L} with ${pre} of ${n} ATAs already there`);
      assert.ok(declared - L <= RENT * BigInt(n), `case ${i}: slack ${declared - L} above ${n} rents`);
    }
    assert.ok((p.limits.get(vault.toBase58()) ?? 0n) <= RENT * BigInt(n), `case ${i}: vault spend limit above rent x accounts`);
    assert.equal([...p.declare.keys()].filter((m) => m !== W.toBase58()).length, 0, `case ${i}: a close declares only SOL`);
  }
});
