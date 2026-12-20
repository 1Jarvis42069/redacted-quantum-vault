// Little-endian byte helpers.
import { PublicKey } from "@solana/web3.js";

export type Key = PublicKey | Uint8Array;
export const kb = (k: Key): Uint8Array => {
  // Not instanceof: an app with a second copy of @solana/web3.js passes PublicKeys that are not this copy's.
  const b = k instanceof Uint8Array ? k : (k as PublicKey).toBytes();
  if (b.length !== 32) throw new Error(`a key is 32 bytes, not ${b.length}`);
  return b;
};
export const u8 = (v: number) => {
  if (!Number.isInteger(v) || v < 0 || v > 255) throw new Error(`not a byte: ${v}`);
  return Uint8Array.of(v);
};
export const u16 = (v: number) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v, true); return b; };
export const u32 = (v: number) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); return b; };
export const u64 = (v: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, v, true); return b; };
export const i64 = (v: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigInt64(0, v, true); return b; };
export const cat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
export const dv = (d: Uint8Array) => new DataView(d.buffer, d.byteOffset, d.byteLength);
/** Byte-wise comparison, as Rust compares [u8; 32]. */
export const cmpBytes = (a: Uint8Array, b: Uint8Array) => {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
};
export const eqBytes = (a: Uint8Array, b: Uint8Array) => cmpBytes(a, b) === 0;
export const popcount = (m: number) => { let n = 0; for (let x = m; x; x >>= 1) n += x & 1; return n; };
