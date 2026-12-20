// V7 D1: the governance vault's side of the pool pause (split out of lib/pool/pause so the pool pages do not load the
// vault modules). The governance vault (the one the governance pointer names, lib/v5-loader): pauseIxFor and
// pauseBody5 build the proposal; pauseStepLine is how every approval card (v4 and v5, lib/v4-approve-gate stepLine)
// reads the step, against the governance vault the pool's Config names (readPoolGov; reviewer v7 site L1: the pool takes
// 57/58 only from Config[8..40], so a step from any other vault fails with Custom 151 after the one-time keys are spent).
import type { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { OP_PAUSE, OP_UNPAUSE, configPda, pauseIx, unpauseIx } from "@redacted-usd/pool-sdk";
import { KIND_EXEC, encodeExecPayload5 } from "@redacted-usd/vault-sdk";
import type { Body5 } from "@/lib/v5-propose";
import type { PauseRead, PoolGov } from "@/lib/pool/pause";

export type PauseAction = "pause" | "unpause";
export const BUTTON: Record<PauseAction, string> = { pause: "Pause deposits", unpause: "Resume deposits" };
export const CARD: Record<PauseAction, string> = { pause: "Pause pool deposits", unpause: "Resume pool deposits" };

/** Op 57 or 58 with `vault` as the signer: the vault PDA signs it by CPI when the proposal executes. */
export const pauseIxFor = (action: PauseAction, program: PublicKey, vault: PublicKey) => (action === "pause" ? pauseIx : unpauseIx)(program, vault);

/** A v5 exec proposal of that one step. It declares nothing and has no spend limits: nothing may leave the vault. */
export function pauseBody5(action: PauseAction, program: PublicKey, vault: PublicKey): Body5 {
  return { kind: KIND_EXEC, payload: encodeExecPayload5(vault, [pauseIxFor(action, program, vault)]).payload, programs: [program], klass: "none", what: CARD[action] };
}

/** Why `vault` cannot pause or unpause now, or null. */
export function pauseBlocked(p: PauseRead, vault: PublicKey): string | null {
  if (!p) return "The pool's settings could not be read.";
  if (p.governance !== vault.toBase58()) return `The pool takes this only from ${p.governance}, not this vault.`;
  return null;
}

/** The approval card's line for a pool pause step, or null when `ix` is not one (`program`: this site's pool program).
 *  `gov`: the governance vault the pool's Config names (readPoolGov), asked only for a step in its one shape. The clean
 *  line only when it is this vault: while not read, "… checking" (Approve waits); unread, no Config, or another vault: ✗. */
export function pauseStepLine(ix: TransactionInstruction, vault: PublicKey, program: PublicKey | null, gov: () => PoolGov = () => undefined): string | null {
  if (!program || !ix.programId.equals(program)) return null;
  const d = new Uint8Array(ix.data), op = d[0];
  if (op !== OP_PAUSE && op !== OP_UNPAUSE) return null;
  const title = CARD[op === OP_PAUSE ? "pause" : "unpause"], config = configPda(program), k = ix.keys;
  const shape = d.length === 1 && k.length === 2 && k[0]!.pubkey.equals(config) && k[0]!.isWritable && !k[0]!.isSigner
    && k[1]!.pubkey.equals(vault) && k[1]!.isSigner;
  if (!shape) return `✗ A pool ${op === OP_PAUSE ? "pause" : "resume"} step not in its one shape (Config writable, the vault signing, one data byte) — do not approve`;
  const what = op === OP_PAUSE ? "pause" : "resume", g = gov();
  if (g === undefined) return `… checking which vault the pool's Config ${config.toBase58()} takes a ${what} from`;
  if (g === "unread") return `✗ The pool's Config ${config.toBase58()} could not be read from chain, so this card cannot tell whether the pool takes a ${what} from this vault — do not approve until it can`;
  if (g === null) return `✗ There is no Config of this pool at ${config.toBase58()}, so the pool refuses this ${what} — do not approve`;
  if (g !== vault.toBase58()) return `✗ The pool takes a ${what} only from ${g} (the governance its Config names), not from this vault: it would fail after the approvals are spent — do not approve`;
  const line = `${title}: pool program ${program.toBase58()}, Config ${config.toBase58()}`;
  // V7 r5 (reviewer S1 note, D4-L2): the Config read above names this vault, so the pool takes it; after a handover (op 67)
  // that is the new vault while the network pointer may still name the old one, and no ⚠ belongs here.
  return line;
}
