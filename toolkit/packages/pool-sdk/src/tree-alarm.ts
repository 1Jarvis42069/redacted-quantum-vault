// Note-tree size alarm (r8 F2 / B11). Operator-side only: an alarm fires at 65,536 and 131,072 leaves (QUESTIONS-FOR-
// owner notes B11, MAINNET-LAUNCH-PLAN.md milestone 10). V7 7.8 built the rollover (op 65 opens tree k+1, the append that
// fills a tree moves the pool to it), so the leaf count is now the sum over trees 0..active, and a second alarm watches
// the rollover itself: the relayer's tree opener (pool-relayer tree-opener) opens the next tree from 60% fill, so an
// active tree at 80% with no next tree open means the opener is not working; once its last slot is reached, appends
// fail (Custom 194) until someone sends op 65.
// Silent while healthy and below both thresholds. Each threshold alerts once (state on disk, so a restart neither
// repeats nor loses it). A check that cannot read the tree (RPC down, wrong account, a slot that stops moving)
// alerts too, so a dead alarm is never mistaken for a quiet tree. The state is saved only after every message was
// delivered, so a failed delivery is retried on the next run.
import { PublicKey } from "@solana/web3.js";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { notetreePda, TREE_CAPACITY } from "./layout.ts";
import { readNoteTree } from "./notetree.ts";
import type { Rpc } from "./indexer.ts";

export const TREE_ALARM_LEAVES = [65_536, 131_072] as const;
/** A finalized slot that has not moved for this long means the RPC is stuck: the reading is stale. */
export const TREE_ALARM_STALE_MS = 15 * 60_000;
/** Failures shorter than this stay silent (one dropped RPC call is not an alarm). */
export const TREE_ALARM_FAIL_GRACE_MS = 30 * 60_000;
/** While the check keeps failing, repeat the failure alarm this often. */
export const TREE_ALARM_FAIL_REPEAT_MS = 24 * 60 * 60_000;

export interface TreeAlarmState {
  v: 1;
  /** Pool program id this state file belongs to; changing it re-arms alerts. */
  programId?: string;
  /** Thresholds already reported. */
  alerted: number[];
  lastLeaves: number | null;
  lastSlot: number | null;
  /** When the slot last moved forward (a good reading). */
  lastOkAt: number | null;
  failingSince: number | null;
  failAlertedAt: number | null;
  /** Latest lower finalized reading; a later advancing reading with MORE leaves confirms a same-PDA reset and re-arms. */
  shrinkPending?: { leaves: number; slot: number } | null;
  /** V7 rollover: active tree ids already reported as 80% full with no next tree open. */
  standbyAlerted?: number[];
}

/** The rollover alarm: an active tree this full (80%) with no next tree open means the tree opener is not working. */
export const TREE_ALARM_STANDBY_FILL = 0.8;

/** `leaves` counts every tree (trees 0..active); the optional fields describe the active tree (V7 rollover). */
export type TreeReading = {
  ok: true; leaves: number; pending: number; slot: number;
  activeTree?: number; activeNext?: number; capacity?: number; standbyReady?: boolean;
} | { ok: false; error: string };

export function emptyTreeAlarmState(programId?: string): TreeAlarmState {
  return {
    v: 1,
    ...(programId ? { programId } : {}),
    alerted: [],
    lastLeaves: null,
    lastSlot: null,
    lastOkAt: null,
    failingSince: null,
    failAlertedAt: null,
    shrinkPending: null,
  };
}

const n = (x: number) => x.toLocaleString("en-US");

/** Pure transition: the previous state and one reading give the next state and the messages to deliver. */
export function treeAlarmStep(prev: TreeAlarmState, reading: TreeReading, now: number): { state: TreeAlarmState; messages: string[] } {
  const state: TreeAlarmState = { ...prev, alerted: [...prev.alerted] };
  const messages: string[] = [];
  let error = reading.ok ? null : reading.error;
  let immediate = false; // a shrinking tree is never a passing RPC glitch: report it on the first run
  if (reading.ok) {
    const count = reading.leaves + reading.pending;
    if (prev.lastLeaves !== null && reading.leaves < prev.lastLeaves) {
      const pending = prev.shrinkPending ?? null;
      if (pending && reading.slot > pending.slot && reading.leaves > pending.leaves) {
        // A later finalized reading that GREW past the previous lower one confirms a same-PDA nextIndex reset (a live
        // reset tree takes new leaves): re-arm alerts. A flat repeat is not enough: a wrong but well-formed account
        // (other cluster or program) whose slot advances repeats its own count, and must not silence the alarms (R10-F2-M1).
        state.alerted = [];
        state.lastLeaves = reading.leaves;
        state.lastSlot = reading.slot;
        state.lastOkAt = now;
        state.shrinkPending = null;
        messages.push(`Pool note tree alarm: confirmed leaf count reset from ${n(prev.lastLeaves)} to ${n(reading.leaves)}; re-armed 65,536 / 131,072 alerts.`);
      } else {
        state.shrinkPending = { leaves: reading.leaves, slot: reading.slot };
        error = `the leaf count went down from ${n(prev.lastLeaves)} to ${n(reading.leaves)} (wrong program id, cluster or RPC?)`;
        immediate = true;
      }
    } else if (prev.lastSlot !== null && reading.slot <= prev.lastSlot) {
      if (prev.lastOkAt !== null && now - prev.lastOkAt >= TREE_ALARM_STALE_MS) {
        error = `stale: the RPC's finalized slot has not moved past ${prev.lastSlot} since ${new Date(prev.lastOkAt).toISOString()}`;
      }
    } else {
      state.lastSlot = reading.slot;
      state.lastOkAt = now;
      state.shrinkPending = null;
    }
    if (error === null) {
      state.lastLeaves = reading.leaves;
      for (const t of TREE_ALARM_LEAVES) {
        if (count >= t && !state.alerted.includes(t)) {
          state.alerted.push(t);
          messages.push(`Pool note tree alarm: ${n(reading.leaves)} leaves (+${n(reading.pending)} pending deposits) reached ${n(t)}. `
            + `Active tree ${reading.activeTree ?? 0}; each tree holds ${n(TREE_CAPACITY)} and the next one is opened from 60% fill (op 65).`);
        }
      }
      state.failingSince = null;
      state.failAlertedAt = null;
      const { activeTree, activeNext, capacity, standbyReady } = reading;
      if (activeTree !== undefined && activeNext !== undefined && capacity && standbyReady === false
        && activeNext >= TREE_ALARM_STANDBY_FILL * capacity && !(state.standbyAlerted ?? []).includes(activeTree)) {
        state.standbyAlerted = [...(state.standbyAlerted ?? []), activeTree];
        messages.push(`Pool note tree alarm: tree ${activeTree} is ${n(activeNext)} of ${n(capacity)} with tree ${activeTree + 1} not open. `
          + "The relayer's tree opener should have opened it from 60%: check its rent wallet and its op 65 failures. "
          + `At the last slot every append fails (Custom 194) until op 65 lands (anyone may send it; it costs the new tree's rent).`);
      }
    }
  }
  if (error !== null) {
    state.failingSince ??= now;
    const due = state.failAlertedAt === null
      ? immediate || now - state.failingSince >= TREE_ALARM_FAIL_GRACE_MS
      : now - state.failAlertedAt >= TREE_ALARM_FAIL_REPEAT_MS;
    if (due) {
      state.failAlertedAt = now;
      messages.push(`Pool note tree alarm check is failing since ${new Date(state.failingSince).toISOString()}: ${error}. `
        + "The 65,536 / 131,072 leaf alarm cannot see the tree until this is fixed.");
    }
  }
  return { state, messages };
}

/** Finalized reads of the note trees from tree 0 up to the first one not sealed (the active tree: a seal moves the pool
 *  to the next tree). leaves = the sum of their next indexes, pending = op-53 deposits awaiting op 55 (tree 0). */
export async function readTreeCount(rpc: Rpc, programId: PublicKey): Promise<TreeReading> {
  try {
    let leaves = 0, pending = 0, slot = Number.MAX_SAFE_INTEGER;
    for (let k = 0; ; k++) {
      const info = await rpc("getAccountInfo", [notetreePda(programId, k).toBase58(), { commitment: "finalized", encoding: "base64" }]) as
        { context?: { slot?: number }; value: { data: [string, string]; owner: string } | null } | null;
      const at = info?.context?.slot;
      if (typeof at !== "number") return { ok: false, error: "the RPC answer has no slot" };
      if (!info!.value) return { ok: false, error: k === 0 ? "the note tree account does not exist on this RPC (wrong program id or cluster?)" : `tree ${k - 1} is sealed but tree ${k} does not exist` };
      if (info!.value.owner !== programId.toBase58()) return { ok: false, error: "the note tree account is not owned by the pool program" };
      const view = readNoteTree(new Uint8Array(Buffer.from(info!.value.data[0], "base64")));
      if (view.id !== k) return { ok: false, error: `the account at tree ${k}'s address says it is tree ${view.id}` };
      slot = Math.min(slot, at);
      leaves += view.nextIndex;
      if (k === 0) pending = view.pending;
      if (!view.sealed) return { ok: true, leaves, pending, slot, activeTree: k, activeNext: view.nextIndex, capacity: view.capacity, standbyReady: view.standbyReady };
    }
  } catch (e) {
    return { ok: false, error: `RPC read failed: ${e instanceof Error ? e.message : String(e)}` };
  }
}

export interface TreeAlarmRun {
  rpc: Rpc;
  programId: PublicKey;
  statePath: string;
  /** Deliver one message (the operator's alert channel in production). Throwing keeps the state unsaved so the next run retries. */
  notify(message: string): Promise<void>;
  now?: number;
}

/** One scheduled run. Returns the messages it delivered. Throws if delivery or the state write fails. */
export async function runTreeAlarm(o: TreeAlarmRun): Promise<string[]> {
  const now = o.now ?? Date.now();
  const programKey = o.programId.toBase58();
  let prev = emptyTreeAlarmState(programKey);
  const extra: string[] = [];
  let raw: string | null = null;
  try { raw = readFileSync(o.statePath, "utf8"); } catch { /* first run: no state yet */ }
  if (raw !== null) {
    try {
      const s = JSON.parse(raw) as TreeAlarmState;
      if (s?.v !== 1 || !Array.isArray(s.alerted)) throw new Error("bad state");
      if (!s.programId) {
        // R10-F2-L5: a state file from before programId was stored cannot show it belongs to this program: re-arm.
        extra.push(`Pool note tree alarm: the state file had no program id; re-armed alerts for ${programKey}.`);
      } else if (s.programId !== programKey) {
        extra.push(`Pool note tree alarm: program id changed from ${s.programId} to ${programKey}; re-armed alerts.`);
      } else {
        prev = { ...s, programId: programKey };
      }
    } catch {
      // Fail toward alerting: a lost state re-reports thresholds already passed rather than staying silent.
      extra.push(`Pool note tree alarm: the state file ${o.statePath} was unreadable; started fresh.`);
    }
  }
  const { state, messages } = treeAlarmStep(prev, await readTreeCount(o.rpc, o.programId), now);
  state.programId = programKey;
  const all = [...extra, ...messages];
  for (const m of all) await o.notify(m);
  const tmp = `${o.statePath}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(state));
  renameSync(tmp, o.statePath);
  return all;
}
