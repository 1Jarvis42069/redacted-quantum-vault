import { P, montyReduce } from "./field.ts";

const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

function rotl(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

function quarter(s: Uint32Array, a: number, b: number, c: number, d: number): void {
  s[a] = (s[a]! + s[b]!) >>> 0;
  s[d] = rotl(s[d]! ^ s[a]!, 16);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotl(s[b]! ^ s[c]!, 12);
  s[a] = (s[a]! + s[b]!) >>> 0;
  s[d] = rotl(s[d]! ^ s[a]!, 8);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotl(s[b]! ^ s[c]!, 7);
}

/**
 * rand 0.10 `StdRng`: ChaCha12, legacy 64-bit counter, 64-bit nonce, both zero.
 * `BlockRng` pulls four 16-word blocks per refill. `next_u64` is two little-endian words.
 */
export class StdRng {
  private readonly key = new Uint32Array(8);
  private counter = 0;
  private readonly buf = new Uint32Array(64);
  private idx = 64;

  constructor(seed: Uint8Array) {
    if (seed.length !== 32) throw new Error("StdRng seed must be 32 bytes");
    const view = new DataView(seed.buffer, seed.byteOffset, 32);
    for (let i = 0; i < 8; i++) this.key[i] = view.getUint32(i * 4, true);
  }

  private block(counter: number): Uint32Array {
    const s = new Uint32Array(16);
    s[0] = SIGMA[0]!; s[1] = SIGMA[1]!; s[2] = SIGMA[2]!; s[3] = SIGMA[3]!;
    for (let i = 0; i < 8; i++) s[4 + i] = this.key[i]!;
    s[12] = counter >>> 0;
    s[13] = Math.floor(counter / 2 ** 32) >>> 0;
    const orig = s.slice();
    for (let i = 0; i < 6; i++) {
      quarter(s, 0, 4, 8, 12); quarter(s, 1, 5, 9, 13); quarter(s, 2, 6, 10, 14); quarter(s, 3, 7, 11, 15);
      quarter(s, 0, 5, 10, 15); quarter(s, 1, 6, 11, 12); quarter(s, 2, 7, 8, 13); quarter(s, 3, 4, 9, 14);
    }
    for (let i = 0; i < 16; i++) s[i] = (s[i]! + orig[i]!) >>> 0;
    return s;
  }

  private refill(): void {
    for (let b = 0; b < 4; b++) this.buf.set(this.block(this.counter + b), b * 16);
    this.counter += 4;
    this.idx = 0;
  }

  nextU32(): number {
    if (this.idx >= 64) this.refill();
    return this.buf[this.idx++]!;
  }

  nextU64(): bigint {
    const lo = BigInt(this.nextU32());
    const hi = BigInt(this.nextU32());
    return lo | (hi << 32n);
  }
}

/** `StandardUniform` for KoalaBear: reject (u32>>1) >= p, then `from_monty` that limb. */
export function randomField(rng: StdRng): number {
  for (;;) {
    const limb = rng.nextU32() >>> 1;
    if (limb < P) return montyReduce(BigInt(limb));
  }
}
