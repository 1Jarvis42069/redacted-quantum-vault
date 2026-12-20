import { readU64 } from "./bytes.ts";
import { PoolError } from "./errors.ts";
import { NOTE_COUNT_OFFSET } from "./layout.ts";

export const PRIVACY_LEVELS = { low: 0, medium: 10, high: 50, ultra: 200 } as const;
export type PrivacyLevel = keyof typeof PRIVACY_LEVELS;

/** The level used when none is chosen: site drafts, CLI and MCP (owner 2026-11-27: Low for now, Medium later). The one
 *  place to change it. Low sends directly from the wallet; Medium and up go through the relay. */
export const DEFAULT_LEVEL: PrivacyLevel = "low";
/** Owner decision 12-11: the one line shown wherever a Low spend is sent (site send screen, CLI and MCP output, docs). */
export const LOW_LEVEL_TEXT = "On Low, the RPC provider can see your IP together with the recipient. Medium sends through our relay.";
/** Owner decision 12-15 (S2-03): immediate relayed spend at Low (0 later notes required, no crowd wait enforced). */
export const IMMEDIATE_RELAY_TEXT = "Low privacy (0 later notes required), sent through the relayer: your IP is not tied to the spend steps, but no crowd wait was enforced.";

export interface CountSample {
  count: bigint;
  timeMs: number;
}

/** Note counter at pool offset 84. It counts payouts: exits and top-ups. */
export function readNoteCount(poolData: Uint8Array): bigint {
  if (poolData.length < NOTE_COUNT_OFFSET + 8) {
    throw new PoolError("BAD_POOL_STATE", "The pool account is shorter than the note counter.", null, { length: poolData.length });
  }
  return readU64(poolData, NOTE_COUNT_OFFSET);
}

/**
 * Deposits since this note was inserted. `birthCount` is the counter after the user's own payout,
 * so it already includes their note. The result is other payouts after that.
 */
export function depositsSince(current: bigint, birthCount: bigint): bigint {
  if (current < birthCount) {
    throw new PoolError("NOTE_COUNT_REGRESSED", "The pool note counter is below this note's birth count.", null, {
      current: current.toString(), birth: birthCount.toString(),
    });
  }
  return current - birthCount;
}

export interface PrivacyStatus {
  level: PrivacyLevel;
  threshold: number;
  depositsSince: bigint;
  remaining: bigint;
  met: boolean;
  /** Milliseconds, from the last two snapshots. Null when those snapshots show no increase. */
  etaMs: number | null;
  etaReason: string;
}

/**
 * ETA uses only the last two snapshots. One snapshot, a zero gap, or a counter that did not rise
 * yields null. No rate is invented.
 */
export function privacyStatus(level: PrivacyLevel, since: bigint, samples: readonly CountSample[]): PrivacyStatus {
  const threshold = PRIVACY_LEVELS[level];
  const remaining = since >= BigInt(threshold) ? 0n : BigInt(threshold) - since;
  const base = { level, threshold, depositsSince: since, remaining, met: remaining === 0n };
  if (samples.length < 2) {
    return { ...base, etaMs: remaining === 0n ? 0 : null, etaReason: remaining === 0n ? "threshold already met" : "need two pool snapshots" };
  }
  const a = samples[samples.length - 2]!;
  const b = samples[samples.length - 1]!;
  const dt = b.timeMs - a.timeMs;
  const dc = b.count - a.count;
  if (dt <= 0 || dc <= 0n) {
    return { ...base, etaMs: remaining === 0n ? 0 : null, etaReason: remaining === 0n ? "threshold already met" : "the note counter did not increase between the last two snapshots" };
  }
  if (remaining === 0n) return { ...base, etaMs: 0, etaReason: "threshold already met" };
  const ms = (remaining * BigInt(dt) + dc - 1n) / dc;
  if (ms > BigInt(Number.MAX_SAFE_INTEGER)) {
    return { ...base, etaMs: null, etaReason: "the observed rate puts the wait past a safe integer" };
  }
  return { ...base, etaMs: Number(ms), etaReason: "ceil of remaining divided by the rate of the last two snapshots" };
}
