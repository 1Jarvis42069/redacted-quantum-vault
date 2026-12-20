import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { PublicKey } from "@solana/web3.js";
import { publicFromSetupInput } from "@redacted-usd/pool-sdk";
export const POOL = resolve(import.meta.dirname, "../../../../pool");
export const BIN = process.env.POOL_TEST_CHECKER_BIN ?? resolve(import.meta.dirname, "../native/target/release/pool-relay-verify");
export const PROGRAM = new PublicKey(new Uint8Array(32).fill(0x9e));
export function fixture(user = 0, full = false) {
  const dir = `${POOL}/out/conc-e2e/part-b/u${user}`;
  const read = (s: string) => new Uint8Array(readFileSync(`${dir}/${s}`));
  const setupInput = read("cached/setup-input.bin"), st = publicFromSetupInput(setupInput);
  // Binwire Input ends in u16 public count, then 49 u32 canonical fields.
  const publicBin = new Uint8Array(392), view = new DataView(publicBin.buffer), input = Buffer.from(setupInput);
  for (let i = 0; i < 49; i++) view.setBigUint64(i * 8, BigInt(input.readUInt32LE(input.length - 196 + i * 4)), true);
  const q = Array.from({ length: 42 }, (_, i) => read(`${full ? "full" : "capped"}/query-${String(i).padStart(2, "0")}.bin`));
  return { recipient: new PublicKey(st.recipient), publicBin, setupInput, queries: full ? q : [...Array.from({ length: 5 }, (_, i) => read(`cap/tree-${i}.bin`)), ...q] };
}
