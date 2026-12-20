import { blake2b } from "@noble/hashes/blake2b";

const BLOCK = 1024;
const WORDS = 128;
const SL = 4;

export interface Argon2idParams {
  /** Memory in kibibytes. */
  m: number;
  /** Passes. */
  t: number;
  /** Lanes. */
  p: number;
  /** Tag length in bytes. */
  tagLength?: number;
}

/** RFC 9106 Argon2id, version 0x13. A block is 128 little-endian u64 words. */
export function argon2id(password: Uint8Array, salt: Uint8Array, params: Argon2idParams, secret = new Uint8Array(), ad = new Uint8Array()): Uint8Array {
  const t = params.t, p = params.p, m = params.m, tagLen = params.tagLength ?? 32;
  if (t < 1 || p < 1 || p > 0xffffff || m < 8 * p || tagLen < 4) throw new Error("argon2id parameters are out of range");
  const h0 = blake2b(concat([
    le32(p), le32(tagLen), le32(m), le32(t), le32(0x13), le32(2),
    le32(password.length), password, le32(salt.length), salt,
    le32(secret.length), secret, le32(ad.length), ad,
  ]), { dkLen: 64 });
  const mPrime = 4 * p * Math.floor(m / (4 * p));
  const q = mPrime / p;
  const segment = q / SL;
  const blocks: BigUint64Array[] = [];
  for (let lane = 0; lane < p; lane++) {
    blocks.push(blockFrom(hPrime(concat([h0, le32(0), le32(lane)]), BLOCK)));
    blocks.push(blockFrom(hPrime(concat([h0, le32(1), le32(lane)]), BLOCK)));
    for (let j = 2; j < q; j++) blocks.push(new BigUint64Array(WORDS));
  }
  const at = (lane: number, col: number) => blocks[lane * q + col]!;
  for (let pass = 0; pass < t; pass++) {
    for (let slice = 0; slice < SL; slice++) {
      for (let lane = 0; lane < p; lane++) {
        const addresses = (pass === 0 && slice < 2) ? addressBlocks(pass, lane, slice, mPrime, t, segment) : null;
        let addrI = 0;
        for (let index = 0; index < segment; index++) {
          const col = slice * segment + index;
          const prev = at(lane, (col === 0 ? q : col) - 1);
          let j1 = 0, j2 = 0;
          if (addresses) {
            const word = addresses[Math.floor(addrI / WORDS)]![addrI % WORDS]!;
            addrI++;
            // Pass 0 slice 0 skips the first two columns. Their address words are still consumed, matching phc-winner-argon2 fill_segment.
            if (pass === 0 && col < 2) continue;
            j1 = Number(word & 0xffffffffn);
            j2 = Number(word >> 32n);
          } else {
            // Argon2d: J1 and J2 are the first and second 32-bit groups of the previous block.
            const word = prev[0]!;
            j1 = Number(word & 0xffffffffn);
            j2 = Number(word >> 32n);
          }
          const refLane = pass === 0 && slice === 0 ? lane : j2 % p;
          const z = indexAlpha(pass, slice, index, segment, q, refLane === lane, j1 >>> 0);
          const next = compressG(prev, at(refLane, z));
          if (pass === 0) blocks[lane * q + col] = next;
          else xorInto(blocks[lane * q + col]!, next);
        }
      }
    }
  }
  const c = new BigUint64Array(WORDS);
  for (let lane = 0; lane < p; lane++) xorInto(c, at(lane, q - 1));
  return hPrime(bytesOf(c), tagLen);
}

function addressBlocks(pass: number, lane: number, slice: number, mPrime: number, t: number, segment: number): bigint[][] {
  const n = Math.ceil(segment / WORDS);
  const out: bigint[][] = [];
  const input = new BigUint64Array(WORDS);
  input[0] = BigInt(pass); input[1] = BigInt(lane); input[2] = BigInt(slice);
  input[3] = BigInt(mPrime); input[4] = BigInt(t); input[5] = 2n;
  const zero = new BigUint64Array(WORDS);
  for (let i = 1; i <= n; i++) {
    input[6] = BigInt(i);
    out.push(Array.from(compressG(zero, compressG(zero, input))));
  }
  return out;
}

function indexAlpha(pass: number, slice: number, index: number, segment: number, laneLength: number, sameLane: boolean, pseudo: number): number {
  let area: number;
  if (pass === 0) {
    if (slice === 0) area = index - 1;
    else if (sameLane) area = slice * segment + index - 1;
    else area = (slice * segment + (index === 0 ? 0xffffffff : 0)) >>> 0;
  } else if (sameLane) area = laneLength - segment + index - 1;
  else area = (laneLength - segment + (index === 0 ? 0xffffffff : 0)) >>> 0;
  const p64 = BigInt(pseudo >>> 0);
  const x = (p64 * p64) >> 32n;
  const areaB = BigInt(area >>> 0);
  const y = (areaB * x) >> 32n;
  const zz = (areaB - 1n - y) & 0xffffffffffffffffn;
  const start = pass === 0 ? 0 : ((slice === SL - 1) ? 0 : (slice + 1) * segment);
  return Number((BigInt(start) + zz) % BigInt(laneLength));
}

function compressG(x: BigUint64Array, y: BigUint64Array): BigUint64Array {
  const r = new BigUint64Array(WORDS);
  for (let i = 0; i < WORDS; i++) r[i] = x[i]! ^ y[i]!;
  const z = r.slice();
  for (let row = 0; row < 8; row++) blakeRound(z, row * 16);
  for (let col = 0; col < 8; col++) {
    const idx = Array.from({ length: 8 }, (_, row) => row * 16 + col * 2);
    const gathered = new BigUint64Array(16);
    for (let row = 0; row < 8; row++) { gathered[row * 2] = z[idx[row]!]!; gathered[row * 2 + 1] = z[idx[row]! + 1]!; }
    blakeRound(gathered, 0);
    for (let row = 0; row < 8; row++) { z[idx[row]!] = gathered[row * 2]!; z[idx[row]! + 1] = gathered[row * 2 + 1]!; }
  }
  for (let i = 0; i < WORDS; i++) z[i] = z[i]! ^ r[i]!;
  return z;
}

function blakeRound(v: BigUint64Array, off: number): void {
  const g = (a: number, b: number, c: number, d: number) => {
    const M = (1n << 64n) - 1n;
    const mix = (x: bigint, y: bigint) => (x + y + 2n * (x & 0xffffffffn) * (y & 0xffffffffn)) & M;
    const rotr = (x: bigint, n: number) => ((x >> BigInt(n)) | (x << BigInt(64 - n))) & M;
    const A = off + a, B = off + b, C = off + c, D = off + d;
    v[A] = mix(v[A]!, v[B]!); v[D] = rotr(v[D]! ^ v[A]!, 32);
    v[C] = mix(v[C]!, v[D]!); v[B] = rotr(v[B]! ^ v[C]!, 24);
    v[A] = mix(v[A]!, v[B]!); v[D] = rotr(v[D]! ^ v[A]!, 16);
    v[C] = mix(v[C]!, v[D]!); v[B] = rotr(v[B]! ^ v[C]!, 63);
  };
  g(0, 4, 8, 12); g(1, 5, 9, 13); g(2, 6, 10, 14); g(3, 7, 11, 15);
  g(0, 5, 10, 15); g(1, 6, 11, 12); g(2, 7, 8, 13); g(3, 4, 9, 14);
}

function hPrime(input: Uint8Array, outLen: number): Uint8Array {
  if (outLen <= 64) return blake2b(concat([le32(outLen), input]), { dkLen: outLen });
  const r = Math.ceil(outLen / 32) - 2;
  let v = blake2b(concat([le32(outLen), input]), { dkLen: 64 });
  const parts: Uint8Array[] = [v.slice(0, 32)];
  for (let i = 1; i < r; i++) {
    v = blake2b(v, { dkLen: 64 });
    parts.push(v.slice(0, 32));
  }
  parts.push(blake2b(v, { dkLen: outLen - 32 * r }));
  return concat(parts);
}

function xorInto(dst: BigUint64Array, src: BigUint64Array): void {
  for (let i = 0; i < dst.length; i++) dst[i] = dst[i]! ^ src[i]!;
}

function blockFrom(bytes: Uint8Array): BigUint64Array {
  const copy = new Uint8Array(BLOCK);
  copy.set(bytes);
  return new BigUint64Array(copy.buffer);
}

function bytesOf(src: BigUint64Array): Uint8Array {
  const copy = new BigUint64Array(src);
  return new Uint8Array(copy.buffer);
}

function le32(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
