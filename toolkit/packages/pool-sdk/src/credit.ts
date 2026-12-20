// Anonymous start credits as hash notes (docs/ANONYMOUS-RELAY-CREDITS.md). The blind RSA credits were removed on 2026-11-27.
//
// A credit is a pool-style note of value 1. Its commitment C rides in the payment's memo (`nt1:<C>`); the server adds C
// to its credit tree only after it has read that payment at finalized. To redeem, a fresh device proves with the pool's
// own circuit (same AIR, Poseidon2, depth-20 tree) that some leaf of that tree opens to a note it holds, and reveals
// only the note's nullifier N. The device address is a public input bound into the proof's Fiat-Shamir transcript, so
// a proof made for one device fails for any other. Mode 2 keeps credit proofs apart from pool spends (mode 1).
// Nothing here is a key: soundness rests on hashes only (SHA-256 and Poseidon2), and there is no issuer secret.
import { bytesEq, digestBytes, hex, readU64, sha256Bytes, unhex } from "./bytes.ts";
import { PoolError } from "./errors.ts";
import { P } from "./field.ts";
import { noteFromSeed, type DepositNote } from "./note.ts";
import { NoteTree, canonicalDigest } from "./notetree.ts";
import { NUM_PUBLIC } from "./public.ts";
import type { ProveRequest } from "./prover.ts";

export const CREDIT_MODE = 2;
/** Every credit note holds 1 and a redeem spends exactly 1: the statement says "one credit", nothing else. */
export const CREDIT_VALUE = 1n;
export const CREDIT_MEMO_PREFIX = "nt1:";
export const CREDIT_CODE_PREFIX = "nt1.";
/** sha256 of the prover/verifier build both sides load (apps/web/public/prover/pool-prover.wasm). A different file is
 *  refused: the verifier's domain (program id, cluster genesis) is compiled into it. freeze-r8: built by the prover repo's
 *  scripts/build-wasm-pinned.sh localnet 9e..9e (prover 7fdc313, pool 78de2c5); it deliberately stays on this localnet domain on mainnet too (reviewer2-19): credits are verified only by our server, against
 *  its own ledger's roots and nullifiers, and the separate domain keeps a credit proof from ever verifying as a mainnet pool spend.
 *  Same bytes as POOL_SPEND_PROVER_SHA256.localnet (one program, one domain). */
export const CREDIT_PROVER_SHA256 = "3cb6600073dfccf0098ab93a2c3e3f650449ad593f4547fc29faeb6aba0e7233";

export interface Credit {
  note: DepositNote;
  /** 72 lowercase hex characters: the 36-byte commitment. Public (it is in the payment's memo). */
  commitmentHex: string;
  memo: string;
  /** 72 lowercase hex characters: the 36-byte nullifier the redeem reveals. */
  nullifierHex: string;
}

/** One credit from a 32-byte seed. The seed must come from the CSPRNG (never from a wallet key); whoever holds it can
 *  redeem the credit, so it is kept like the code it is. */
export function creditFromSeed(seed: Uint8Array): Credit {
  const note = noteFromSeed(seed, CREDIT_VALUE);
  const commitmentHex = hex(note.commitmentBytes);
  return { note, commitmentHex, memo: CREDIT_MEMO_PREFIX + commitmentHex, nullifierHex: hex(note.nullifierBytes) };
}

export function newCreditSeed(random: (n: number) => Uint8Array = (n) => crypto.getRandomValues(new Uint8Array(n))): Uint8Array {
  const s = random(32);
  if (s.length !== 32) throw new PoolError("BAD_CREDIT_SEED", "A credit seed is 32 bytes.");
  return s;
}

/** The code the buyer saves: `nt1.` + the seed in hex. */
export const encodeCreditCode = (seed: Uint8Array): string => CREDIT_CODE_PREFIX + hex(seed);
export function parseCreditCode(code: string): Uint8Array {
  const m = code.trim().match(/^nt1\.([0-9a-f]{64})$/);
  if (!m) throw new PoolError("BAD_CREDIT_CODE", "That is not an anonymous start code (nt1. followed by 64 hex characters).");
  return unhex(m[1]!);
}

/** A 36-byte digest from exactly 72 lowercase hex characters, every limb canonical; else null. */
export function digestFromHex(h: unknown): Uint8Array | null {
  if (typeof h !== "string" || !/^[0-9a-f]{72}$/.test(h)) return null;
  const b = unhex(h);
  return canonicalDigest(b) ? b : null;
}

/** The commitment a memo names, or null: exactly `nt1:` + 72 lowercase hex characters of a canonical digest. */
export const commitmentFromMemo = (memo: string): Uint8Array | null =>
  memo.startsWith(CREDIT_MEMO_PREFIX) ? digestFromHex(memo.slice(CREDIT_MEMO_PREFIX.length)) : null;

/** The tree of credit leaves, in the order the server added them, and the root after each one. Any of those roots
 *  is one the server accepts; a root of a tree with a leaf it never sold is not among them. */
export function creditRoots(leaves: readonly Uint8Array[]): string[] {
  const t = NoteTree.empty(), roots: string[] = [];
  for (const l of leaves) { t.append(l); roots.push(hex(t.rootBytes())); }
  return roots;
}

/** The prove request for redeeming `seed`'s credit to `recipient` against the tree of `leaves` (its newest root).
 *  `osRand` is 32 fresh CSPRNG bytes (the prover's salts and masks, bound to the statement). */
export function creditProveRequest(seed: Uint8Array, leaves: readonly Uint8Array[], recipient: Uint8Array, osRand: Uint8Array): ProveRequest {
  const c = creditFromSeed(seed);
  const leafIndex = leaves.findIndex((l) => bytesEq(l, c.note.commitmentBytes));
  if (leafIndex < 0) throw new PoolError("CREDIT_NOT_IN_TREE", "This credit is not in the server's credit tree yet. If its payment was finalized, finish the purchase first.");
  if (recipient.length !== 32) throw new PoolError("BAD_PROVE_REQUEST", "The recipient is a 32-byte address.");
  return {
    witnessSeed: seed, osRand, recipient, vIn: CREDIT_VALUE, pubAmount: CREDIT_VALUE, pubSign: 0, mode: CREDIT_MODE,
    includeBundle: false, noteTree: NoteTree.fromLeaves(leaves).encodeAccount(), leaves: [...leaves], leafIndex,
  };
}

export interface CreditStatement {
  rootHex: string;
  nullifierHex: string;
  recipient: Uint8Array;
}

/** public.bin of a credit redeem: 49 canonical u64 LE values (root | N | recipient limbs | mode | C_out | amount | sign).
 *  Refuses anything that is not mode 2, amount 1, sign 0. */
export function parseCreditPublic(bin: Uint8Array): CreditStatement {
  if (bin.length !== NUM_PUBLIC * 8) throw new PoolError("BAD_PUBLIC_BIN", `public.bin must be ${NUM_PUBLIC * 8} bytes.`);
  const v: number[] = [];
  for (let i = 0; i < NUM_PUBLIC; i++) {
    const x = readU64(bin, i * 8);
    if (x >= BigInt(P)) throw new PoolError("BAD_PUBLIC_BIN", `Public value ${i} is not a canonical field element.`);
    v.push(Number(x));
  }
  const recipient = new Uint8Array(32), view = new DataView(recipient.buffer);
  for (let i = 0; i < 16; i++) {
    const limb = v[18 + i]!;
    if (limb > 65535) throw new PoolError("BAD_PUBLIC_BIN", "A recipient limb is above 65535.");
    view.setUint16(i * 2, limb, true);
  }
  let amount = 0n;
  for (let j = 0; j < 4; j++) {
    const limb = v[44 + j]!;
    if (limb > 65535) throw new PoolError("BAD_PUBLIC_BIN", "An amount limb is above 65535.");
    amount |= BigInt(limb) << BigInt(16 * j);
  }
  if (v[34] !== CREDIT_MODE) throw new PoolError("CREDIT_MODE", "This proof is not a credit redeem (mode 2).");
  if (amount !== CREDIT_VALUE || v[48] !== 0) throw new PoolError("CREDIT_AMOUNT", "A credit redeem spends exactly one credit.");
  return { rootHex: hex(digestBytes(v.slice(0, 9))), nullifierHex: hex(digestBytes(v.slice(9, 18))), recipient };
}

/** sha256 of the prover bytes, lowercase hex. */
export const proverDigest = (wasm: Uint8Array): string => hex(sha256Bytes(wasm));
export function checkProverBytes(wasm: Uint8Array): void {
  if (proverDigest(wasm) !== CREDIT_PROVER_SHA256) throw new PoolError("PROVER_WASM_PIN", "These prover bytes are not the pinned build. Nothing was proved.");
}

/** The parts of a finalized payment a leaf check reads (from getParsedTransaction). */
export interface LeafPayment { failed: boolean; lamportsToRelayer: bigint; memos: string[] }
/** A served leaf is real only if its payment was finalized without error, paid the relayer at least `minLamports`
 *  and carries exactly this leaf's memo. A server cannot pad the tree with leaves nobody paid for. */
export function leafPaymentOk(p: LeafPayment | null, commitmentHex: string, minLamports: bigint): boolean {
  return !!p && !p.failed && p.lamportsToRelayer >= minLamports && p.memos.includes(CREDIT_MEMO_PREFIX + commitmentHex);
}
