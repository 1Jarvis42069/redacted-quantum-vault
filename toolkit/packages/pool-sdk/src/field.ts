/** KoalaBear prime p = 2^31 - 2^24 + 1. Arithmetic stays in canonical integers 0..p-1. */
export const P = 0x7f000001;
const PBI = BigInt(P);
const MU = 0x81000001n;
const MASK32 = 0xffffffffn;
const MASK64 = 0xffffffffffffffffn;

/**
 * Montgomery reduction used by Plonky3 `monty_reduce` (MONTY_BITS = 32).
 * `rng.random::<KoalaBear>()` stores the sampled u31 as a Montgomery limb;
 * the canonical value is this reduction of that limb.
 */
export function montyReduce(x: bigint): number {
  const t = (x * MU) & MASK32;
  const u = t * PBI;
  const x64 = x & MASK64;
  const u64 = u & MASK64;
  const over = x64 < u64;
  const sub = (x64 - u64) & MASK64;
  let hi = Number(sub >> 32n);
  if (over) hi = (hi + P) >>> 0;
  return hi >>> 0;
}

export function add(a: number, b: number): number {
  const s = a + b;
  return s >= P ? s - P : s;
}

export function sub(a: number, b: number): number {
  return a >= b ? a - b : a + P - b;
}

export function mul(a: number, b: number): number {
  return Number((BigInt(a) * BigInt(b)) % PBI);
}

/** `halve_u32`: even x>>1, odd (x>>1)+((p+1)>>1). */
export function halve(x: number): number {
  const shr = x >>> 1;
  return (x & 1) === 0 ? shr : (shr + ((P + 1) >>> 1)) >>> 0;
}

export function div2exp(x: number, exp: number): number {
  let y = x;
  for (let i = 0; i < exp; i++) y = halve(y);
  return y;
}

export function cube(x: number): number {
  return mul(mul(x, x), x);
}
