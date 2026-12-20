// Test-only speed shim: web3.js re-encodes the same 32-byte keys to base58 hundreds of thousands of times per fault
// case: compileMessage base58-encodes every instruction's data (1 KB uploads, O(n^2)) and serialize decodes it again,
// for every step of every plan digest. This memoizes bs58 encode/decode by content. It is a
// pure cache of a pure function: same inputs, same outputs, no change to what any test observes.
import { createRequire } from "node:module";
const req = createRequire(createRequire(import.meta.url).resolve("@solana/web3.js"));
const bs58 = req("bs58") as { default?: Codec } & Codec;
type Codec = { encode(b: Uint8Array): string; decode(s: string): Uint8Array; decodeUnsafe?(s: string): Uint8Array | undefined };
const codec: Codec = bs58.default ?? bs58;
const enc = codec.encode.bind(codec), dec = codec.decode.bind(codec);
const e = new Map<string, string>(), d = new Map<string, Uint8Array>();
codec.encode = (b: Uint8Array) => {
  const k = Buffer.from(b).toString("latin1");
  let v = e.get(k); if (v === undefined) { v = enc(b); if (e.size < 200_000) e.set(k, v); } return v;
};
codec.decode = (s: string) => {
  let v = d.get(s); if (v === undefined) { v = dec(s); if (d.size < 200_000) d.set(s, v); } return new Uint8Array(v);
};
