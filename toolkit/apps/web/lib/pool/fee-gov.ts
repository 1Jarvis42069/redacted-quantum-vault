// V7 7.7 (pool r28 L1): the governance vault's side of the pool fee wallet (pool op 66), like lib/pool/pause-gov for the
// pause. feeIxFor and feeBody5 build the proposal; feeStepLine is how every approval card (v4 and v5, lib/v4-approve-gate
// stepLine) reads the step. The pool takes op 66 only from the governance vault its Config names (Config[8..40]), and a
// nonzero fee wallet only when it is an ordinary wallet: on the ed25519 curve (never a PDA), System-owned and holding no
// data (Custom 198 otherwise). The card checks both against chain before Approve, so the approvals are never spent on a
// proposal the pool would refuse.
import { PublicKey, type TransactionInstruction } from "@solana/web3.js";
import { OP_SET_FEE_DESTINATION, SYSTEM_PROGRAM, configPda, readFeeDestination, setFeeDestinationIx } from "@redacted-usd/pool-sdk";
import { knownPockets, pocketWords } from "@/lib/known-pockets";
import { KIND_EXEC, encodeExecPayload5 } from "@redacted-usd/vault-sdk";
import type { ChainAccount } from "@/lib/v5-loader";
import type { Body5 } from "@/lib/v5-propose";
import type { PoolGov } from "@/lib/pool/pause";

/** The card title: a fee wallet, or fees back to the pool Float (null). */
export const feeCard = (dest: PublicKey | null) => (dest ? "Set the pool fee wallet" : "Send pool fees to the Float");

/** Op 66 with `vault` as the signer (the vault PDA signs it by CPI when the proposal executes). */
export const feeIxFor = (program: PublicKey, vault: PublicKey, dest: PublicKey | null) => setFeeDestinationIx(program, vault, dest);

/** A v5 exec proposal of that one step. It declares nothing and has no spend limits: nothing may leave the vault. */
export function feeBody5(program: PublicKey, vault: PublicKey, dest: PublicKey | null): Body5 {
  return { kind: KIND_EXEC, payload: encodeExecPayload5(vault, [feeIxFor(program, vault, dest)]).payload, programs: [program], klass: "none", what: feeCard(dest) };
}

/** Why a proposed fee wallet would be refused (Custom 198), from its address and its account as read from chain
 *  (null: no account yet, which is fine), or null when it is an ordinary wallet. */
export function walletProblem(dest: PublicKey, account: ChainAccount): string | null {
  if (!PublicKey.isOnCurve(dest.toBytes())) return `${dest.toBase58()} is a program-derived address, not a wallet`;
  if (!account) return null;
  if (account.owner !== SYSTEM_PROGRAM.toBase58()) return `${dest.toBase58()} is owned by ${account.owner}, not the System program`;
  if (account.data.length) return `${dest.toBase58()} holds data`;
  return null;
}

/** The approval card's line for a pool fee wallet step, or null when `ix` is not one (`program`: this site's pool
 *  program). `gov`: the governance vault the pool's Config names (readPoolGov); `wallet`: the proposed wallet's account
 *  as read from chain (undefined while not read, "unread" when the read failed). The clean line only when the step is
 *  in its one shape, this vault is the governance and the wallet is an ordinary wallet; while a read is out, "… checking". */
export function feeStepLine(ix: TransactionInstruction, vault: PublicKey, program: PublicKey | null, gov: () => PoolGov = () => undefined,
  wallet: (address: string) => ChainAccount | "unread" | undefined = () => undefined): string | null {
  if (!program || !ix.programId.equals(program)) return null;
  const d = new Uint8Array(ix.data);
  if (d[0] !== OP_SET_FEE_DESTINATION) return null;
  const config = configPda(program), k = ix.keys;
  const raw = d.length === 33 ? d.subarray(1, 33) : null, dest = raw && raw.some((b) => b !== 0) ? new PublicKey(raw) : null;
  const shape = !!raw && k.length === (dest ? 3 : 2) && k[0]!.pubkey.equals(config) && k[0]!.isWritable && !k[0]!.isSigner
    && k[1]!.pubkey.equals(vault) && k[1]!.isSigner
    && (!dest || (k[2]!.pubkey.equals(dest) && !k[2]!.isSigner && !k[2]!.isWritable));
  if (!shape) return "✗ A pool fee wallet step not in its one shape (Config writable, the vault signing, the address in the data and, for a wallet, that wallet read-only) — do not approve";
  const g = gov();
  if (g === undefined) return `… checking which vault the pool's Config ${config.toBase58()} takes a fee wallet change from`;
  if (g === "unread") return `✗ The pool's Config ${config.toBase58()} could not be read from chain, so this card cannot tell whether the pool takes this change from this vault — do not approve until it can`;
  if (g === null) return `✗ There is no Config of this pool at ${config.toBase58()}, so the pool refuses this change — do not approve`;
  if (g !== vault.toBase58()) return `✗ The pool takes a fee wallet change only from ${g} (the governance its Config names), not from this vault: it would fail after the approvals are spent — do not approve`;
  if (dest) {
    const offCurve = walletProblem(dest, null);
    if (offCurve) return `✗ The pool refuses this fee wallet: ${offCurve}. Fees can go only to an ordinary wallet — do not approve`;
    const w = wallet(dest.toBase58());
    if (w === undefined) return `… checking the proposed fee wallet ${dest.toBase58()} on chain`;
    if (w === "unread") return `✗ The proposed fee wallet ${dest.toBase58()} could not be read from chain, so this card cannot tell whether the pool takes it — do not approve until it can`;
    const why = walletProblem(dest, w);
    if (why) return `✗ The pool refuses this fee wallet: ${why}. Fees can go only to an ordinary wallet — do not approve`;
  }
  // r29 reviewer cards 6: the fee wallet the pool uses now, read from the same Config (through `wallet`, as the proposed
  // wallet is), beside the new one; and whether the new one is a pocket on this device's list.
  const c = wallet(config.toBase58());
  if (c === undefined) return `… checking the pool's current fee wallet in its Config ${config.toBase58()}`;
  let now: PublicKey | null | "unread";
  try { now = c && c !== "unread" && c.owner === program.toBase58() ? readFeeDestination(c.data) : "unread"; } catch { now = "unread"; }
  const was = now === "unread" ? "the current fee wallet could not be read from the Config" : now ? `now they go to ${now.toBase58()}${pocketWords(now.toBase58())}` : "now they go to the pool Float";
  if (dest ? now !== "unread" && !!now && now.equals(dest) : now === null) return `⚠ ${feeCard(dest)}: ${dest ? `${dest.toBase58()} is already the fee wallet` : "the fees already go to the pool Float"}, so this changes nothing (pool program ${program.toBase58()}, Config ${config.toBase58()})`;
  const pocket = dest && knownPockets().length ? `; ${dest.toBase58()}${pocketWords(dest.toBase58()).replace(/^ \((.*)\)$/, " is $1")}` : "";
  const line = dest
    ? `${feeCard(dest)}: each note action's fee (0.0001 SOL at launch) goes to ${dest.toBase58()} from when this lands; ${was}${pocket} (pool program ${program.toBase58()}, Config ${config.toBase58()})`
    : `${feeCard(dest)}: each note action's fee (0.0001 SOL at launch) goes to the pool Float again from when this lands; ${was} (pool program ${program.toBase58()}, Config ${config.toBase58()})`;
  // V7 r5 (reviewer S1 note, D4-L2): the Config read above names this vault, so the pool takes it; after a handover (op 67)
  // that is the new vault while the network pointer may still name the old one, and no ⚠ belongs here.
  return line;
}
