// Checksummed Winternitz one-time signatures with 4-bit digits: the v4 vault's signature. Browser port of the
// on-chain `wots::w16` module (byte-checked: master=[1;32] / msg="redacted-pq-vault wots16 vector" -> leaf
// 78ab6165…0a256316, keccak(sig) ef2652c6…f49d5ced; scripts/pq-wots16-test.ts). 67 chains of 15 steps, 2144-byte
// signatures. lib/pq-wots.ts (8-bit digits) stays for the older vault.
import { keccak_256 } from "@noble/hashes/sha3";

const N = 32;
const MSG_CHAINS = 64; // one per 4-bit digit of keccak(message), high half of each byte first
const CHAINS = 67; // + 3 checksum digits (max checksum 64*15 = 960 < 16^3)
const STEPS = 15;
export const SIG_LEN = N * CHAINS; // 2144

function chain(v: Uint8Array, times: number): Uint8Array {
  let x: Uint8Array = v;
  for (let i = 0; i < times; i++) x = keccak_256(x);
  return x;
}

function digits(message: Uint8Array): number[] {
  const d = keccak_256(message);
  const out = new Array<number>(CHAINS);
  let csum = 0;
  for (let i = 0; i < 32; i++) {
    const b = d[i]!; // keccak_256 output is always 32 bytes
    out[2 * i] = b >> 4;
    out[2 * i + 1] = b & 15;
    csum += 2 * STEPS - (b >> 4) - (b & 15);
  }
  out[MSG_CHAINS] = csum >> 8;
  out[MSG_CHAINS + 1] = (csum >> 4) & 15;
  out[MSG_CHAINS + 2] = csum & 15;
  return out;
}

// The 16 keeps these seeds apart from the 8-bit-digit ones for the same master.
function seed(master: Uint8Array, i: number): Uint8Array {
  const b = new Uint8Array(34);
  b.set(master, 0);
  b[32] = 16;
  b[33] = i;
  return keccak_256(b);
}

/** The member's leaf (32 bytes) for a 32-byte master secret. */
export function pubkeyLeaf(master: Uint8Array): Uint8Array {
  const pc = new Uint8Array(SIG_LEN);
  for (let i = 0; i < CHAINS; i++) pc.set(chain(seed(master, i), STEPS), i * N);
  return keccak_256(pc);
}

/** Sign `message` with a 32-byte master. ONE-TIME — never sign twice with one key. */
export function sign(master: Uint8Array, message: Uint8Array): Uint8Array {
  const dg = digits(message);
  const sig = new Uint8Array(SIG_LEN);
  for (let i = 0; i < CHAINS; i++) sig.set(chain(seed(master, i), STEPS - dg[i]!), i * N);
  return sig;
}

/** True if any of the 67 parts of `sig` is a value on `master`'s own chains: something signed with this key is in
 *  it. Only the key's holder can tell (the chain values are secret until a signature shows them). */
export function madeWith(master: Uint8Array, sig: Uint8Array): boolean {
  if (sig.length !== SIG_LEN) return false;
  for (let i = 0; i < CHAINS; i++) {
    const part = sig.subarray(i * N, (i + 1) * N);
    let x = seed(master, i);
    for (let k = 0; k <= STEPS; k++) { if (x.every((b, j) => b === part[j])) return true; x = keccak_256(x); }
  }
  return false;
}

/** Recover the signer's leaf from a signature (matches the on-chain verifier). */
export function recoverLeaf(sig: Uint8Array, message: Uint8Array): Uint8Array {
  const dg = digits(message);
  const pc = new Uint8Array(SIG_LEN);
  for (let i = 0; i < CHAINS; i++) pc.set(chain(sig.slice(i * N, (i + 1) * N), dg[i]!), i * N);
  return keccak_256(pc);
}

/** Sign, then check the signature against this key's own leaf before it is released: a fault while signing never
 *  leaves the device as a bad (yet key-revealing) signature. Deterministic: the same key and message give the same
 *  bytes, so a retry resends exactly what was signed before. */
export function signChecked(master: Uint8Array, message: Uint8Array): Uint8Array {
  const sig = sign(master, message), leaf = pubkeyLeaf(master), got = recoverLeaf(sig, message);
  if (got.length !== leaf.length || got.some((b, i) => b !== leaf[i])) throw new Error("the one-time signature did not verify against its own key: nothing was released");
  return sig;
}
