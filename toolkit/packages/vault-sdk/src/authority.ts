// D2 guard (V6 program, reviewer-v6 ce03cfb; owner 11-27: "for us yes, for any other vault creator it is their choice"):
// a layout-5 vault's creator may set a guard (v5.rs C_AUTH_MIN, 0 = off, at most 14 days). With it on, a settings
// change and an exec that can move an authority wait max(lock, guard) after quorum (propose5.rs, lane5.rs), except a
// GUARD-only change that only raises it, which waits the lock. With it off, and on every layout-4 vault (no guard),
// nothing waits longer than the lock: the rules before D2. Every client (CLI, MCP, site, scripts) picks its validity
// here, so no path drifts.
import { PublicKey } from "@solana/web3.js";
import { AUTH_T22_EXEMPT, KIND_CONFIG, KIND_EXEC, MAX_VALIDITY_SECS, MIN_EXEC_WINDOW_SECS, PROGRAM_ID, TOKEN_2022_PROGRAM, TOKEN_PROGRAM, UPGRADEABLE_LOADER5 } from "./constants.ts";
import { decodeExecPayload5 } from "./payload.ts";

export const AUTH_MIN_LOCK_SECS = 86_400;
/** The guard OUR vaults (LP, relayer, rent, program key) are created with. Other creators choose; the site offers it off. */
export const DEFAULT_AUTH_MIN_WAIT_SECS = AUTH_MIN_LOCK_SECS;
const STAKE_PROGRAM = "Stake11111111111111111111111111111111111111";
/** A day to gather the approvals before the wait starts (the wait runs from quorum). */
const APPROVAL_DAY_SECS = 86_400;

/** The vault's guard (0 = off), from its layout-5 config view. */
export const authMinWaitOf = (cfg: { authMinWaitSecs?: number }) => cfg.authMinWaitSecs ?? 0;
/** Whether Token-2022 extension instructions count as authority moves on this vault (they do unless exempted). */
export const t22CountsOf = (cfg: { authFlags?: number }) => ((cfg.authFlags ?? 0) & AUTH_T22_EXEMPT) === 0;

/** The wait the program applies to an authority move or a settings change: the lock, or the vault's minimum if longer. */
export const authLockSecs = (timeLockSecs: number, minWaitSecs: number) => Math.max(timeLockSecs, minWaitSecs);

/** The vault's issuer PDA (execute.rs issuer_address): a step it signs counts as an authority move. */
export const issuerPda = (vault: PublicKey, programId = PROGRAM_ID) => PublicKey.findProgramAddressSync([Buffer.from("issuer"), vault.toBuffer()], programId)[0];

/** As propose5.rs moves_authority: the upgradeable loader; a token program's SetAuthority (6) or, unless the vault
 *  exempts them (`t22` false), any instruction from 25 up (Token-2022 extensions); stake Authorize, AuthorizeWithSeed, AuthorizeChecked, AuthorizeCheckedWithSeed
 *  (1, 8, 10, 11); or any key the issuer PDA signs. A payload that does not decode counts (only a longer validity). */
export function movesAuthority(payload: Uint8Array, vault: PublicKey, programId = PROGRAM_ID, t22 = true): boolean {
  let view;
  try { view = decodeExecPayload5(payload); } catch { return true; }
  const issuer = issuerPda(vault, programId);
  if (view.keys.some((k) => k.isSigner && k.pubkey.equals(issuer))) return true;
  return view.ixs.some((ix) => {
    const prog = ix.programId.toBase58(), tag = ix.data[0];
    return prog === UPGRADEABLE_LOADER5
      || ((ix.programId.equals(TOKEN_PROGRAM) || ix.programId.equals(TOKEN_2022_PROGRAM)) && tag !== undefined && (tag === 6 || (t22 && tag >= 25)))
      || (prog === STAKE_PROGRAM && tag !== undefined && [1, 8, 10, 11].includes(tag))
      || (ix.programId.equals(programId) && tag === 37); // SetGovernance (DESIGN-HANDOVER-SIMPLE.md); a key move (tag 4) is a loader step above
  });
}

/** True when, with the guard on, this proposal waits max(lock, guard): a settings change, or an exec that moves an authority. */
export function waitsAuthorityLock(kind: number, payload: Uint8Array, vault: PublicKey, programId = PROGRAM_ID, t22 = true): boolean {
  return kind === KIND_CONFIG || (kind === KIND_EXEC && movesAuthority(payload, vault, programId, t22));
}

/** True when `payload` contains a V1 universal hatch instruction: BPF Upgradeable Loader SetAuthorityChecked (tag 7),
 *  which waits the 24 h floor (propose5.rs finalize has_tag7). A handover step (SetGovernance 37, or a key move to a
 *  vault, tag 4) has no floor: it waits the vault's own lock and guard (owner 12-13, DESIGN-HANDOVER-SIMPLE.md). */
export function hasTag7Hatch(payload: Uint8Array): boolean {
  try {
    const view = decodeExecPayload5(payload);
    return view.ixs.some((ix) => ix.programId.toBase58() === UPGRADEABLE_LOADER5 && ix.data.length >= 4 && ix.data[0] === 7 && ix.data[1] === 0 && ix.data[2] === 0 && ix.data[3] === 0);
  } catch {
    return false;
  }
}

/** Effective post-quorum wait in seconds (C-03 + V1):
 *  - Tag-7 hatch on any v5 vault: max(timeLockSecs, guardSecs, 24 h), even when guard is 0.
 *  - Authority move or config change: max(timeLockSecs, guardSecs).
 *  - Plain payment/exec: timeLockSecs. */
export function effectiveLockSecs(timeLockSecs: number, authority: boolean, guardSecs: number, hatchTag7 = false): number {
  if (hatchTag7) return Math.max(timeLockSecs, guardSecs, AUTH_MIN_LOCK_SECS);
  return authority ? authLockSecs(timeLockSecs, guardSecs) : timeLockSecs;
}

function fmtWaitHours(secs: number): string {
  if (secs % 3600 === 0) return `${secs / 3600} h`;
  if (secs % 60 === 0) return `${secs / 60} min`;
  return `${secs} s`;
}

/** Human-readable wait summary (C-03, DESIGN §10): e.g. "24 h wait + 24 h to approve = 48 h". */
export function waitSummary(timeLockSecs: number, guardSecs = 0, authority = false, hatchTag7 = false): string {
  const eff = effectiveLockSecs(timeLockSecs, authority, guardSecs, hatchTag7);
  if (eff <= 0) return "no wait (24 h to approve)";
  return `${fmtWaitHours(eff)} wait + 24 h to approve = ${fmtWaitHours(eff + APPROVAL_DAY_SECS)}`;
}

/** The validity of an authority move or a settings change on a vault whose guard is on (or a V1 tag-7 hatch):
 *  now + a day to gather the approvals + effectiveLock + MIN_EXEC_WINDOW_SECS to carry it out, at most MAX_VALIDITY_SECS.
 *  Null when neither guard nor tag-7 hatch applies. */
export function guardValidUntil(now: number, timeLockSecs: number, authority: boolean, guardSecs: number, hatchTag7 = false): bigint | null {
  if (!hatchTag7 && (!authority || guardSecs === 0)) return null;
  const eff = effectiveLockSecs(timeLockSecs, authority, guardSecs, hatchTag7);
  return BigInt(Math.floor(now) + Math.min(APPROVAL_DAY_SECS + eff + MIN_EXEC_WINDOW_SECS, MAX_VALIDITY_SECS));
}

/** C-03 (DESIGN §10): uses effectiveLock = authority ? authLockSecs(...) : timeLockSecs (and 24 h floor for V1 tag-7
 *  hatch) and adds the 24 h approval day whenever effectiveLock > 0, capped at MAX_VALIDITY_SECS. */
export function proposalValidUntil(now: number, timeLockSecs: number, authority: boolean, guardSecs: number, hatchTag7 = false): bigint {
  const eff = effectiveLockSecs(timeLockSecs, authority, guardSecs, hatchTag7);
  const windowSecs = eff > 0
    ? Math.min(APPROVAL_DAY_SECS + eff + MIN_EXEC_WINDOW_SECS, MAX_VALIDITY_SECS)
    : APPROVAL_DAY_SECS;
  return BigInt(Math.floor(now) + windowSecs);
}

/** The later of a guard validity (null when the guard does not apply) and the normal one. */
export const longer = (guard: bigint | null, normal: bigint): bigint => (guard !== null && guard > normal ? guard : normal);

/** The last time (unix seconds) an OpenConfig5 of a settings change valid until `validUntil` can still land: lane5.rs
 *  wants max(lock, guard) plus MIN_EXEC_WINDOW_SECS left (a guard-only raise needs only the lock: this is the safe side).
 *  NOT the retire check: retire5.rs counts an opening alive while even a raise could open, so v5-keys passes guard 0. */
export const openingDeadline = (validUntil: bigint, timeLockSecs: number, minWaitSecs: number) => validUntil - BigInt(authLockSecs(timeLockSecs, minWaitSecs) + MIN_EXEC_WINDOW_SECS);
