import { digestBytes, sha256Bytes } from "./bytes.ts";
import { commitPre, notePre, nullifier as nullifierElems } from "./poseidon.ts";
import { randomField, StdRng } from "./rng.ts";

export const DIGEST_BYTES = 36;

export interface DepositNote {
  /** Spending key, 9 KoalaBear elements, canonical. */
  sk: number[];
  /** Nullifier key. */
  nk: number[];
  /** Blinding. */
  r: number[];
  value: bigint;
  /** Value-free pre-image. Op 53 takes these 36 bytes and computes the leaf from the lamports it receives. */
  pre: number[];
  preBytes: Uint8Array;
  /** Note commitment C = leaf(sk, nk, r, value). */
  commitment: number[];
  commitmentBytes: Uint8Array;
  /** Poseidon nullifier, 36 bytes. On-chain key is SHA-256 of these bytes. */
  nullifier: number[];
  nullifierBytes: Uint8Array;
  nullifierHash: Uint8Array;
}

/**
 * One 32-byte seed, one note. Matches `make_deposit_note`: StdRng(seed) then 27 field samples
 * (sk, nk, r). No index is mixed in. A second note is a new seed from the CSPRNG, not a KDF of this one,
 * and never a derivation of a wallet key.
 */
export function noteFromSeed(seed: Uint8Array, value: bigint): DepositNote {
  if (seed.length !== 32) throw new Error("a note seed is 32 bytes");
  if (value < 0n || value > 0xffffffffffffffffn) throw new Error("value does not fit in u64");
  const rng = new StdRng(seed);
  const limb = () => randomField(rng);
  const wide = () => Array.from({ length: 9 }, limb);
  const sk = wide();
  const nk = wide();
  const r = wide();
  const pre = notePre(sk, nk, r);
  const commitment = commitPre(pre, value);
  const nf = nullifierElems(nk);
  const nullifierBytes = digestBytes(nf);
  return {
    sk, nk, r, value,
    pre,
    preBytes: digestBytes(pre),
    commitment,
    commitmentBytes: digestBytes(commitment),
    nullifier: nf,
    nullifierBytes,
    nullifierHash: sha256Bytes(nullifierBytes),
  };
}

export function freshSeed(random: (n: number) => Uint8Array = cryptoRandom): Uint8Array {
  return random(32);
}

function cryptoRandom(n: number): Uint8Array {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}
