// The verify half of the w=16 WOTS signature (the on-chain `wots::w16` verifier; the signer is the key store's,
// apps/web/lib/pq-wots16.ts). The SDK never holds a key; it checks what a VoteSigner returns against the seat's link
// on chain before the signature goes into an instruction (test/accounts-signer.test.ts cross-checks the two).
import { keccak_256 } from "@noble/hashes/sha3";
import { sha256 } from "@noble/hashes/sha256";
import { cat, eqBytes } from "./bytes.ts";
import { WOTS_SIG_LEN } from "./constants.ts";

const N = 32, CHAINS = 67, STEPS = 15;

function digits(message: Uint8Array): number[] {
  const d = keccak_256(message), out = new Array<number>(CHAINS);
  let csum = 0;
  for (let i = 0; i < 32; i++) { out[2 * i] = d[i]! >> 4; out[2 * i + 1] = d[i]! & 15; csum += 2 * STEPS - (d[i]! >> 4) - (d[i]! & 15); }
  out[64] = csum >> 8; out[65] = (csum >> 4) & 15; out[66] = csum & 15;
  return out;
}

/** The leaf a signature over `message` opens to. */
export function recoverLeaf16(sig: Uint8Array, message: Uint8Array): Uint8Array {
  const dg = digits(message), pc = new Uint8Array(N * CHAINS);
  for (let i = 0; i < CHAINS; i++) {
    let x: Uint8Array = sig.slice(i * N, (i + 1) * N);
    for (let k = 0; k < dg[i]!; k++) x = keccak_256(x);
    pc.set(x, i * N);
  }
  return keccak_256(pc);
}

/** True when `sig` over `message` is the key whose link, with `next`, is the seat's link on chain (as the program checks). */
export function voteSignatureOk(sig: Uint8Array, message: Uint8Array, next: Uint8Array, link: Uint8Array): boolean {
  return sig.length === WOTS_SIG_LEN && eqBytes(sha256(cat(recoverLeaf16(sig, message), next)), link);
}
