// A real capped T192 bundle from the pinned pool build (the same files the relayer tests read), laid out as the CLI
// reads a relay spend: /pub, /setup, /q/cap/tree-<t>.bin, /q/capped/query-<q>.bin.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { PublicKey } from "@solana/web3.js";
import { publicFromSetupInput } from "../src/public.ts";

export function cappedFiles(user = 0): { files: Record<string, Uint8Array>; recipient: PublicKey } {
  const dir = process.env.POOL_CAPPED_FIXTURES ? resolve(process.env.POOL_CAPPED_FIXTURES, `u${user}`) : resolve(import.meta.dirname, `../../../../pool/out/conc-e2e/part-b/u${user}`);
  const read = (s: string) => new Uint8Array(readFileSync(`${dir}/${s}`));
  const setupInput = read("cached/setup-input.bin");
  const publicBin = new Uint8Array(392), view = new DataView(publicBin.buffer), input = Buffer.from(setupInput);
  for (let i = 0; i < 49; i++) view.setBigUint64(i * 8, BigInt(input.readUInt32LE(input.length - 196 + i * 4)), true);
  const files: Record<string, Uint8Array> = { "/pub": publicBin, "/setup": setupInput };
  for (let t = 0; t < 5; t++) files[`/q/cap/tree-${t}.bin`] = read(`cap/tree-${t}.bin`);
  for (let q = 0; q < 42; q++) files[`/q/capped/query-${String(q).padStart(2, "0")}.bin`] = read(`capped/query-${String(q).padStart(2, "0")}.bin`);
  return { files, recipient: new PublicKey(publicFromSetupInput(setupInput).recipient) };
}

export function patchProofRoot(publicBin: Uint8Array, setupInput: Uint8Array, root: Uint8Array): { publicBin: Uint8Array; setupInput: Uint8Array } {
  const pub = publicBin.slice(), setup = setupInput.slice();
  const rv = new DataView(root.buffer, root.byteOffset, root.byteLength);
  const pv = new DataView(pub.buffer, pub.byteOffset, pub.byteLength);
  const sv = new DataView(setup.buffer, setup.byteOffset, setup.byteLength);
  for (let i = 0; i < 9; i++) {
    const v = rv.getUint32(i * 4, true);
    pv.setBigUint64(i * 8, BigInt(v), true);
    sv.setUint32(setup.length - 196 + i * 4, v, true);
  }
  return { publicBin: pub, setupInput: setup };
}
