import { sha256 } from "@noble/hashes/sha256";

export function hex(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

export function unhex(s: string): Uint8Array {
  if (!/^[0-9a-fA-F]*$/.test(s) || s.length % 2 !== 0) throw new Error("expected even-length hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function u32le(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}

export function u64le(n: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
}

export function readU32(b: Uint8Array, o: number): number {
  return new DataView(b.buffer, b.byteOffset + o, 4).getUint32(0, true);
}

export function readU64(b: Uint8Array, o: number): bigint {
  return new DataView(b.buffer, b.byteOffset + o, 8).getBigUint64(0, true);
}

export function sha256Bytes(data: Uint8Array): Uint8Array {
  return sha256(data);
}

export function bytesEq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

/** Encode 9 canonical field elements as 36 little-endian bytes. */
export function digestBytes(elems: readonly number[]): Uint8Array {
  if (elems.length !== 9) throw new Error("a digest is 9 field elements");
  const out = new Uint8Array(36);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 9; i++) view.setUint32(i * 4, elems[i]!, true);
  return out;
}

/** Replace 32-byte hex and long lowercase word runs so a log line cannot carry a seed. */
export function redact(text: string): string {
  return text
    .replace(/\b(?:[a-z]{3,8} ){11,23}[a-z]{3,8}\b/g, "[redacted-phrase]")
    .replace(/\b[0-9a-fA-F]{64}\b/g, "[redacted-32]");
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** Base58 (Bitcoin alphabet), for a transaction signature before it is broadcast. */
export function base58(bytes: Uint8Array): string {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = "";
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  for (const b of bytes) { if (b !== 0) break; out = "1" + out; }
  return out;
}

/** Decode Base58 (Bitcoin alphabet) to bytes. */
export function fromBase58(text: string): Uint8Array {
  if (text.length === 0) return new Uint8Array(0);
  let n = 0n;
  for (let i = 0; i < text.length; i++) {
    const idx = B58.indexOf(text[i]!);
    if (idx < 0) throw new Error(`invalid base58 character: ${text[i]}`);
    n = n * 58n + BigInt(idx);
  }
  const rev: number[] = [];
  while (n > 0n) {
    rev.push(Number(n & 0xffn));
    n >>= 8n;
  }
  let zeros = 0;
  while (zeros < text.length && text[zeros] === "1") zeros++;
  const out = new Uint8Array(zeros + rev.length);
  for (let i = 0; i < rev.length; i++) out[zeros + i] = rev[rev.length - 1 - i]!;
  return out;
}
