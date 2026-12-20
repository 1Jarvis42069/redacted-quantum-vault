// owner 12-12 (question sheet default): the key reserve. A member's seat holds a fixed chain of one-time keys; with fewer
// than KEY_RESERVE left after a signature, the site and the key store (vault-keyd) sign only the two ways out: moving
// everything to a new vault, or renewing that member's own keys. Site and key store only: the vault program does not
// know this rule, so a member's own code can still sign anything. Vetoes and burns are not held back (a veto only stops
// a proposal). Shared here so the two read it the same way.
import { PublicKey, SystemProgram, type TransactionInstruction } from "@solana/web3.js";
import { ASSOCIATED_TOKEN_PROGRAM, TOKEN_2022_PROGRAM, TOKEN_PROGRAM } from "./constants.ts";
import { decodeConfigChange } from "./policy.ts";
import { ataAddress } from "./payload.ts";

export const KEY_RESERVE = 10;
/** True when a signature with `left` keys left (before it) would leave fewer than KEY_RESERVE. */
export const underReserve = (left: number) => left >= 1 && left - 1 < KEY_RESERVE;
export const reserveRefusal = (left: number) =>
  `only ${left} one-time keys left on this member's seat: below ${KEY_RESERVE} it signs nothing but a move of everything to a new vault or the renewal of this member's keys. Move to a new vault, or renew this member's keys (a settings change that seats the member anew).`;

/** A settings change that removes `seat` and seats it anew: the member's own renewal. */
export function renewsSeat(change: Uint8Array, seat: number): boolean {
  try { const m = decodeConfigChange(change).members; return !!m && ((m.remove >> seat) & 1) === 1 && m.add.some((a) => a.seat === seat); } catch { return false; }
}

const isToken = (p: PublicKey) => p.equals(TOKEN_PROGRAM) || p.equals(TOKEN_2022_PROGRAM);
const u64 = (d: Uint8Array, o: number) => new DataView(d.buffer, d.byteOffset, d.byteLength).getBigUint64(o, true);
/** The destination when `ixs` moves everything out of the vault, else null. Every step is one of: the destination's
 *  token account made (vault pays), a TransferChecked from a vault-owned account into the destination's account of that
 *  mint, a vault token account closed back to the vault, a System transfer from the vault to the destination; one
 *  destination, not the vault; and the SOL sent covers the vault's balance plus what the closes return, less the rent of
 *  the accounts it makes, so the vault ends with nothing. `lamports(k)`: an account's lamports now (null = unread,
 *  refused; a vault read as empty is refused too: a missing account must never make any transfer "everything"). `ataRent`: the rent of one token account made here.
 *  Not checked: that the destination is a vault, and token accounts the proposal leaves open (they keep their tokens);
 *  stake accounts and DeFi positions stay where they are. */
export function fullMoveTo(vault: PublicKey, ixs: TransactionInstruction[], lamports: (k: PublicKey) => bigint | null, ataRent: bigint): PublicKey | null {
  let dest: PublicKey | null = null, sent = 0n, made = 0n, back = 0n;
  const to = (k: PublicKey) => { if (k.equals(vault)) return false; if (!dest) dest = k; return dest.equals(k); };
  for (const ix of ixs) {
    const d = new Uint8Array(ix.data), k = ix.keys.map((x) => x.pubkey);
    if (ix.programId.equals(SystemProgram.programId) && d.length === 12 && d[0] === 2 && d[1] === 0 && d[2] === 0 && d[3] === 0 && k.length === 2 && k[0]!.equals(vault)) {
      if (!to(k[1]!)) return null; sent += u64(d, 4); continue;
    }
    if (ix.programId.equals(ASSOCIATED_TOKEN_PROGRAM) && d.length <= 1 && (d[0] ?? 0) <= 1 && k.length === 6 && k[0]!.equals(vault) && isToken(k[5]!) && k[1]!.equals(ataAddress(k[2]!, k[3]!, k[5]!))) {
      if (!to(k[2]!)) return null; made += 1n; continue;
    }
    if (isToken(ix.programId) && d[0] === 12 && d.length === 10 && k.length >= 4 && k[3]!.equals(vault)) {
      if (!dest || !k[2]!.equals(ataAddress(dest, k[1]!, ix.programId))) return null; continue; // after the destination is named
    }
    if (isToken(ix.programId) && d[0] === 9 && d.length === 1 && k.length >= 3 && k[1]!.equals(vault) && k[2]!.equals(vault)) {
      const l = lamports(k[0]!); if (l === null) return null; back += l; continue;
    }
    return null;
  }
  const v = lamports(vault);
  if (!dest || v === null || v <= 0n || sent + made * ataRent < v + back) return null;
  return dest;
}
