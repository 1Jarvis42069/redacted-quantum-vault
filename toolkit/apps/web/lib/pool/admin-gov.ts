// V7 r5 (reviewer S1 M-1): the approval card's line for the pool's other governance ops (49-52, 60-63: Float target,
// value cap, Float withdrawal, proof suite, fee per note action, collected fees, migration, session deadline). The
// words are the SDK reader's (vault-sdk readPoolGovStep, as the CLI, MCP and key store read them), against the pool's
// Config read with the card's accounts (the same reader as the fee wallet's current value): the change, from what, and
// whether at once or after 48 h; ✗ when the Config names another vault or the pool would refuse it; a Float move ⚠.
import { PublicKey, type TransactionInstruction } from "@solana/web3.js";
import { POOL_ADMIN_OPS, configPda, decodePauseState, floatPda, pendingLines, poolPda, readGovSchedules, type GovSchedules } from "@redacted-usd/pool-sdk";
import { readPoolGovStep } from "@redacted-usd/vault-sdk";
import type { ChainAccount } from "@/lib/v5-loader";
import type { PauseRead } from "@/lib/pool/pause";

const DONT = "do not approve";

export type PoolRentFloors = { floatRent?: number | bigint | null; poolRent?: number | bigint | null };

/** The card's line, or null when `ix` is not one of these ops of `program`. `wallet(address)`: an account as read from
 *  chain (undefined while not read: "… checking", Approve waits). `now`: unix seconds. */
export function adminStepLine(ix: TransactionInstruction, vault: PublicKey, program: PublicKey | null,
  wallet: (address: string) => ChainAccount | "unread" | undefined = () => undefined, now = Math.floor(Date.now() / 1000), rents?: PoolRentFloors): string | null {
  if (!program || !ix.programId.equals(program) || !(POOL_ADMIN_OPS as readonly number[]).includes(ix.data[0] ?? -1)) return null;
  const config = configPda(program), c = wallet(config.toBase58());
  if (c === undefined) return `… checking the pool's Config ${config.toBase58()} for this change`;
  let float: ChainAccount | "unread" | undefined;
  let poolAcc: ChainAccount | "unread" | undefined;
  if ((ix.data[0] === 51 || ix.data[0] === 61 || ix.data[0] === 62) && ix.data[1] === 1) {
    const fp = floatPda(program);
    float = wallet(fp.toBase58());
    if (float === undefined) return `… checking the pool's Float ${fp.toBase58()} for this withdrawal`;
  }
  if (ix.data[0] === 62 && ix.data[1] === 1) {
    const pp = poolPda(program);
    poolAcc = wallet(pp.toBase58());
    if (poolAcc === undefined) return `… checking the pool account ${pp.toBase58()} for this migration`;
  }
  const r = readPoolGovStep(ix, vault, {
    program,
    config: c === "unread" ? "unread" : c ? { owner: new PublicKey(c.owner), data: c.data, ...(c.lamports !== undefined ? { lamports: c.lamports } : {}) } : null,
    ...(float !== undefined ? { float: float === "unread" ? "unread" : float ? { owner: new PublicKey(float.owner), data: float.data, ...(float.lamports !== undefined ? { lamports: float.lamports } : {}) } : null } : {}),
    ...(poolAcc !== undefined ? { pool: poolAcc === "unread" ? "unread" : poolAcc ? { owner: new PublicKey(poolAcc.owner), data: poolAcc.data, ...(poolAcc.lamports !== undefined ? { lamports: poolAcc.lamports } : {}) } : null } : {}),
    ...(rents?.floatRent !== undefined ? { floatRent: rents.floatRent } : {}),
    ...(rents?.poolRent !== undefined ? { poolRent: rents.poolRent } : {}),
    now,
  });
  if (!r) return null;
  const plain = (s: string) => s.replace(/\s*\(Custom \d+\)/g, "").replace(/;\s*Custom \d+\)/g, ")");
  if (r.blocked.length) return `✗ ${r.words} — ${r.blocked.map((b) => plain(b.replace(/ — do not approve.*$/, ""))).join("; ")} — ${DONT}`;
  return `${r.warnings.length ? "⚠ " : ""}${r.words}${r.warnings.map((w) => `; ${plain(w)}`).join("")}`;
}

/** The vault page's "Pending pool changes" line from the Config (and Float) as read; null when nothing is pending. */
export function pendingPoolLine(config: Uint8Array, float: Uint8Array | null, now = Math.floor(Date.now() / 1000)): string | null {
  let lines: string[];
  try { lines = pendingLines(readGovSchedules(config, float), now); } catch { return "The pool's pending changes could not be read."; }
  return lines.length ? `Pending pool changes: ${lines.join("; ")}.` : null;
}

/** reviewer S1-02: decode pause state and pending schedules from one validated (Config, Float, Pool) snapshot; ignores foreign-owned accounts. */
export function readPoolGovSnapshot(
  config: { owner: string; data: Uint8Array } | null | undefined,
  float: { owner: string; data: Uint8Array; lamports?: number } | null | undefined,
  program: PublicKey,
  rents?: PoolRentFloors,
  pool?: { owner: string; data: Uint8Array; lamports?: number } | null | undefined,
): { pause: PauseRead; schedules: GovSchedules | null; error: boolean } {
  const prog = program.toBase58();
  if (!config || config.owner !== prog) return { pause: null, schedules: null, error: false };
  const floatOk = float && float.owner === prog ? float : null;
  const poolOk = pool && pool.owner === prog ? pool : null;
  try {
    return {
      pause: decodePauseState(config.data),
      schedules: readGovSchedules(config.data, floatOk?.data ?? null, {
        floatLamports: floatOk?.lamports,
        floatRent: rents?.floatRent,
        pool: poolOk?.data ?? null,
        poolLamports: poolOk?.lamports,
        poolRent: rents?.poolRent,
      }),
      error: false,
    };
  } catch {
    return { pause: null, schedules: null, error: true };
  }
}

export function formatPendingPoolLine(
  schedules: GovSchedules | null,
  error: boolean,
  now = Math.floor(Date.now() / 1000),
  opts?: { viewingVault?: PublicKey | string; governance?: string | null; plain?: boolean },
): string | null {
  if (error) return "The pool's pending changes could not be read.";
  if (!schedules) return null;
  const lines = pendingLines(schedules, now, opts?.plain ? { plain: true } : undefined);
  if (!lines.length) return null;
  const viewing = typeof opts?.viewingVault === "string" ? opts.viewingVault : opts?.viewingVault?.toBase58();
  const qualifier = opts?.governance && viewing && opts.governance !== viewing ? ` (only ${opts.governance} can activate or cancel)` : "";
  return `Pending pool changes${qualifier}: ${lines.join("; ")}.`;
}
