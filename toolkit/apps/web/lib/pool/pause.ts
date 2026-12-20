// V7 D1: the pool's entry pause on the site (pool ops 57/58, pool-sdk pause.ts; b2-pool-pause.md). While Config[180]
// is set the pool refuses new deposits (op 53) and top-up births (op 43), and a top-up's payment (op 41) records a final
// refusal whose stake op 45 returns. Every exit keeps working. No React and nothing of the browser here:
// scripts/pool-pause-test.ts runs it offline.
//   - the pool pages: readPause, depositBlocked (only a deposit not yet landed waits; its append still runs), poolErrorText
//   - readPoolGov, for the approval cards' pause line (lib/pool/pause-gov pauseStepLine)
// The governance vault's side (building and reading the 57/58 proposal) is lib/pool/pause-gov: it needs the vault
// modules (v5-loader -> pq-vault-v4, which reads window.location at load), which the pool pages must not load.
import type { PublicKey } from "@solana/web3.js";
import { type PoolError, configPda, decodePauseState } from "@redacted-usd/pool-sdk";

export const PAUSED_NOTICE = "Deposits are paused. Withdrawals work.";
/** The pool's pause as read from its Config account; null: not read (no program set, no account, or a failed read). */
export type PauseRead = { paused: boolean; governance: string } | null;

/** Read Config (configPda) through `read`; only an account the pool program owns counts. */
export async function readPause(read: (k: PublicKey) => Promise<{ owner: string; data: Uint8Array } | null>, program: PublicKey | null): Promise<PauseRead> {
  if (!program) return null;
  try {
    const a = await read(configPda(program));
    return a && a.owner === program.toBase58() ? decodePauseState(a.data) : null;
  } catch { return null; }
}

/** The vault the pool's Config names as its governance (Config[8..40]), for the approval card: undefined while not read
 *  yet, null when there is no Config the pool program owns (or no pool program), "unread" when the read failed. */
export type PoolGov = string | null | "unread" | undefined;
export async function readPoolGov(read: (k: PublicKey) => Promise<{ owner: string; data: Uint8Array } | null>, program: PublicKey | null): Promise<Exclude<PoolGov, undefined>> {
  if (!program) return null;
  try {
    const a = await read(configPda(program));
    return a && a.owner === program.toBase58() ? decodePauseState(a.data).governance : null;
  } catch { return "unread"; }
}

/** A deposit session's first step (op 53) is refused while paused; once it has landed, the append (op 55) still runs. */
export const depositBlocked = (p: PauseRead, session?: { txs: { signature: string | null }[] } | null) => !!p?.paused && !session?.txs[0]?.signature;

/** A pool error in the page's words: the pause errors (196, 197) as their plain message, others with their code. */
export const poolErrorText = (e: PoolError) => (e.code === "PAUSED" || e.code === "PAUSE_REFUSED" ? e.message : `${e.code}: ${e.message}`);

