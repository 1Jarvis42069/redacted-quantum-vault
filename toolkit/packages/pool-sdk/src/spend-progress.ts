// Withdraw increment 7 (state machine): the saved progress record of one spend, so a reload, a lost reply or a second
// tab never loses funds or spends twice. The site keeps the record in IndexedDB, an agent in a file.
// The record holds no seed and no passphrase. Proof files and the session live next to it, keyed by `id`.
//
// PLANNED      change note saved in the note file and the backup verified (planExit + verifyStoreBackup)
// PROVED       proof made from the saved file (proveSpend) and its files saved
// REVIEWED     the user saw the review (reviewSession) and its digest is saved
// UPLOAD_SAVED the session (direct) or the padded upload (relay) is saved before anything is sent
// SENDING      saved BEFORE the upload is posted or the first step is signed: from here a lost reply may still
//              have moved funds, so Undo is refused (it would drop the change seed)
// JOB          relay: the relayer accepted the upload (job id saved). Direct: skipped.
// STEPS        at least one step was signed or sent; funds may move from here on
// DONE         the payout landed on chain
// CONFIRMED    file saved after own payout, or recovery=spent-elsewhere (no change created)
// ABANDONED    nothing was sent (or the session was reclaimed): the note file was updated with abandonExit
import { Connection, PublicKey, Transaction } from "@solana/web3.js";
import { PoolError } from "./errors.ts";
import { abandonExit, noteById } from "./anon.ts";
import { noteFromSeed } from "./note.ts";
import type { NotePlaintext } from "./store.ts";
import { hex, unhex } from "./bytes.ts";
import { notetreePda, nullifierPda, poolPda, rolePda } from "./layout.ts";
import { readRouting, sessionRouting } from "./tree.ts";
import { noteSpent, paidBySession, sessionSlotsLeft } from "./race.ts";
import { checkRelayStepOrRerouted, spendConnection, type RelayStatus, type SpendConnectionEnv } from "./relay.ts";
import { decodeV1Transaction } from "./v1.ts";
import { readNoteTree, rootInRing } from "./notetree.ts";
import { intentOf, planDigest } from "./review.ts";
import type { SessionFile } from "./session.ts";
import type { PrivacyLevel } from "./privacy.ts";

export const SPEND_STATES = ["PLANNED", "PROVED", "REVIEWED", "UPLOAD_SAVED", "SENDING", "JOB", "STEPS", "DONE", "CONFIRMED", "ABANDONED"] as const;
export type SpendState = (typeof SPEND_STATES)[number];
export type SpendRoute = "direct" | "relay";

export interface SpendRecord {
  v: 1;
  id: string;
  state: SpendState;
  route: SpendRoute;
  noteId: string;
  changeId: string;
  recipient: string;
  pubAmount: string;
  /** Set at REVIEWED: the plan digest the user approved. */
  planDigest?: string;
  /** Set at JOB: the relayer's job id. */
  jobId?: string;
  /** Legacy hint only. Reclaim alone never authorizes abandoning a sent spend. */
  reclaimed?: boolean;
  /** Informational only: Undo/reprove must re-read the chain, never authorize from this saved hint. */
  recovery?: "unspent" | "spent-elsewhere";
  /** Monotonic: a stale tab's write (lower rev) is refused. */
  rev: number;
  updatedAt: number;
}

const NEXT: Record<SpendState, readonly SpendState[]> = {
  PLANNED: ["PROVED", "ABANDONED"],
  // A proof can be remade (164 / STALE_ROOT) without leaving PROVED.
  PROVED: ["PROVED", "REVIEWED", "ABANDONED"],
  REVIEWED: ["PROVED", "UPLOAD_SAVED", "ABANDONED"],
  // Nothing has left the device yet: still abandonable.
  UPLOAD_SAVED: ["SENDING", "ABANDONED"],
  SENDING: ["JOB", "STEPS", "DONE"],
  JOB: ["STEPS", "DONE"],
  STEPS: ["DONE"],
  DONE: ["CONFIRMED"],
  CONFIRMED: [],
  ABANDONED: [],
};

/** States where nothing can have reached the relayer or the chain, so the note may be made spendable again. */
const NOTHING_SENT: readonly SpendState[] = ["PLANNED", "PROVED", "REVIEWED", "UPLOAD_SAVED"];

export function newSpendRecord(input: { id: string; route: SpendRoute; noteId: string; changeId: string; recipient: string; pubAmount: string; now: number }): SpendRecord {
  if (!input.id || !input.noteId || !input.changeId) throw new PoolError("BAD_PROGRESS", "A spend record needs its id, note and change.");
  return { v: 1, id: input.id, state: "PLANNED", route: input.route, noteId: input.noteId, changeId: input.changeId, recipient: input.recipient, pubAmount: input.pubAmount, rev: 1, updatedAt: input.now };
}

export function advanceSpend(p: SpendRecord, to: SpendState, now: number, set: Partial<Pick<SpendRecord, "planDigest" | "jobId" | "reclaimed">> = {}): SpendRecord {
  if (to === "ABANDONED" && !NOTHING_SENT.includes(p.state)) {
    throw new PoolError("SPEND_IN_FLIGHT", "This spend may already have been sent. Finish it or reclaim it; it cannot be undone here.", null, { state: p.state });
  }
  if (!NEXT[p.state].includes(to)) throw new PoolError("BAD_PROGRESS", `A spend cannot go from ${p.state} to ${to}.`, null, { from: p.state, to });
  if (to === "JOB" && p.route !== "relay") throw new PoolError("BAD_PROGRESS", "Only a relayed spend has a relay job.");
  if (to === "JOB" && !set.jobId) throw new PoolError("BAD_PROGRESS", "A relay job needs its id.");
  if (to === "REVIEWED" && !set.planDigest) throw new PoolError("BAD_PROGRESS", "A review needs the approved plan digest.");
  if (to === "PROVED") return { ...p, state: to, planDigest: undefined, rev: p.rev + 1, updatedAt: now };
  return { ...p, ...set, state: to, rev: p.rev + 1, updatedAt: now };
}

/** Restart before anything left the device; proving must reload the same saved file with fresh leaves. */
export function reproveUnsentSpend(p: SpendRecord, now: number): SpendRecord {
  if (!NOTHING_SENT.includes(p.state)) throw new PoolError("CHAIN_CHECK_REQUIRED", "Check the chain before restarting a sent spend.");
  return { ...p, state: "PLANNED", planDigest: undefined, jobId: undefined, rev: p.rev + 1, updatedAt: now };
}

/** @deprecated A reclaim receipt does not prove the input unspent. Use readSpendRecovery. */
export function markReclaimed(_p: SpendRecord, _now: number): SpendRecord {
  throw new PoolError("CHAIN_CHECK_REQUIRED", "Reclaim alone cannot make a note spendable. Check the nullifier and session on chain.");
}

export interface SpendRecoveryOptions {
  connection: Connection;
  level: PrivacyLevel;
  spendEnv?: Omit<SpendConnectionEnv, "direct">;
  session: SessionFile;
  record: SpendRecord;
  /** A terminal status fetched now from this known job. A request refusal is not job status. */
  relayStatus?: RelayStatus;
  /** @deprecated A request refusal cannot settle previous uploads; ignored for recovery. */
  refusedUpload?: boolean;
}
export interface SpendRecovery {
  state: "unspent" | "paid" | "spent-elsewhere" | "active" | "expired" | "unknown";
  message: string;
  sessionExists: boolean;
  /** Finalized, owner-checked root count observed while this proof's root is still in the ring. */
  observedRootCount?: number;
}

/** One finalized account snapshot. Absence alone cannot rule out an outstanding transaction or a live relay job.
 * Before root expiry, the relay's terminal response is a liveness trust assumption.
 * A spent nullifier identifies a winning session, never ownership of that session's change seed. */
export async function readSpendRecovery(o: SpendRecoveryOptions): Promise<SpendRecovery> {
  const { session: s, record: p } = o;
  if (!p.planDigest || p.planDigest !== planDigest(s) || p.recipient !== s.recipient
    || (s.relay && s.relay.planDigest !== p.planDigest)) throw new PoolError("RELAY_PLAN_CHANGED", "Recovery session does not match the saved approved plan.");
  const c = spendConnection(o.level, { ...o.spendEnv, direct: o.connection });
  const program = new PublicKey(s.programId);
  const sk = rolePda(program, new PublicKey(s.payer), unhex(s.digestHex), "session").key;
  const nf = nullifierPda(program, poolPda(program), unhex(s.nullifierHashHex)).key;
  // First establish that known signed bytes can no longer land. A live proof still needs a terminal job.
  let quiet = p.route === "direct";
  let signedLive = false;
  if (p.route === "relay") {
    const st = o.relayStatus;
    // A response to this request cannot settle an earlier upload (including another surface).
    // Legacy records have no attempt history, so they must fail closed too.
    quiet = false;
    if (st) {
      if (!Array.isArray(st.steps) || st.steps.length !== s.txs.length) throw new PoolError("RELAY_BAD_STATUS", "Recovery status has the wrong plan size.");
      quiet = st.state === "failed" && !!p.jobId && (!s.relay?.jobId || s.relay.jobId === p.jobId);
      for (const [i, step] of st.steps.entries()) {
        if (!step) continue;
        // reviewer r29 F3: a dead re-planned payout is evidence too. V7 r1 B-M2: up to the live active tree, not tree 4.
        await checkRelayStepOrRerouted(s, i, step, async () => (await readRouting(c, program)).activeTree);
        const raw = Buffer.from(step.rawB64, "base64");
        const bh = s.txs[i]!.txVersion === "v1" ? decodeV1Transaction(raw).blockhash : Transaction.from(raw).recentBlockhash!;
        if ((await c.isBlockhashValid(bh, { commitment: "processed" })).value
          || (await c.isBlockhashValid(bh, { commitment: "finalized" })).value) signedLive = true;
      }
    }
  }
  for (const t of s.txs) {
    if (t.sent && (await c.getBlockHeight("finalized") <= t.sent.lastValidBlockHeight
      || (await c.isBlockhashValid(t.sent.blockhash, { commitment: "processed" })).value
      || (await c.isBlockhashValid(t.sent.blockhash, { commitment: "finalized" })).value)) signedLive = true;
  }
  // V7 rollover: the proof root is in the note's own tree (the one the plan's birth names), read that tree's ring.
  const { context, value: [n, a, tree] } = await c.getMultipleAccountsInfoAndContext([nf, sk, notetreePda(program, sessionRouting(s).noteTree ?? 0)], "finalized");
  const exists = !!a && a.owner.equals(program);
  let observedRootCount: number | undefined;
  let treeView: ReturnType<typeof readNoteTree> | null = null;
  let proofRoot: Uint8Array | null = null;
  if (tree && tree.owner.equals(program)) {
    proofRoot = intentOf(s).root;
    treeView = readNoteTree(tree.data);
    if (proofRoot && rootInRing(treeView, proofRoot)) {
      observedRootCount = Math.max(s.recoveryRootCount ?? 0, treeView.rootCount);
    }
  }
  const result = (state: SpendRecovery["state"], message: string): SpendRecovery => ({
    state,
    message,
    sessionExists: exists,
    ...(observedRootCount !== undefined ? { observedRootCount } : {}),
  });
  if (paidBySession(program, sk, n)) return result("paid", exists ? "Payout landed. Follow to close the session, then save the confirmed note file." : "Payout landed. Save the confirmed note file.");
  if (noteSpent(program, n)) return result("spent-elsewhere", exists
    ? "Spent elsewhere. Reclaim this session's stake before closing this record. Its planned change was not created."
    : "Spent elsewhere. This file cannot recover the winning session's change.");
  if (exists) {
    const left = sessionSlotsLeft(program, a, context.slot);
    return result(left !== null && left < 0 ? "expired" : "active", left !== null && left < 0
      ? "Session expired. Reclaim it (stake may be forfeited), then check recovery again. Keep the saved file."
      : "Session still exists. Follow it or reclaim after expiry, then check again.");
  }
  if (n && n.owner.equals(program)) return result("active", "The note is reserved or its chain state is unknown. Keep the saved file; follow or reclaim first.");
  // Birth checks the root ring for every spend kind. Read all three accounts in one finalized
  // bank: an existing session can keep its pinned root after it leaves the ring.
  // Signed-byte expiry checks precede this snapshot; expired blockhashes cannot become valid again.
  if (!quiet && treeView) {
    const anchor = s.recoveryRootCount;
    if (proofRoot && Number.isSafeInteger(anchor) && anchor! > 0 && treeView.rootCount >= anchor!
      && !rootInRing(treeView, proofRoot)) quiet = true;
  }
  if (!quiet || signedLive) {
    const effectiveAnchor = observedRootCount ?? s.recoveryRootCount;
    const expiry = Number.isSafeInteger(effectiveAnchor) && effectiveAnchor! > 0
      ? "This unlocks after 256 newer deposits move the tree past this proof, or when the relayer reports a terminal failure, once signed transactions expire. "
      : "This session has no saved proof-root observation, so root expiry cannot unlock it. A terminal relay failure is required, once signed transactions expire. ";
    return result("unknown", "Nothing landed yet, but a job or signed transaction may still land. " + expiry + "Keep the saved file.");
  }
  return result("unspent", "Nothing landed. You can Undo or make a fresh proof from the saved file.");
}

/** Chain-checked recovery is consumed immediately; no durable boolean authorizes Undo. */
export async function recoverSpend(o: SpendRecoveryOptions, action: "undo" | "reprove" | "spent-elsewhere", now: number): Promise<SpendRecord> {
  if (!["SENDING", "JOB", "STEPS"].includes(o.record.state)) throw new PoolError("BAD_PROGRESS", "Only an in-flight spend needs recovery.");
  const status = await readSpendRecovery(o);
  if (action === "spent-elsewhere") {
    if (status.state !== "spent-elsewhere" || status.sessionExists) throw new PoolError("RECLAIM_FIRST", status.message);
    return { ...o.record, state: "CONFIRMED", recovery: "spent-elsewhere", reclaimed: undefined, rev: o.record.rev + 1, updatedAt: now };
  }
  if (status.state !== "unspent") throw new PoolError("SPEND_IN_FLIGHT", status.message);
  return { ...o.record, state: action === "undo" ? "ABANDONED" : "PLANNED", recovery: undefined, reclaimed: undefined,
    planDigest: undefined, jobId: undefined, rev: o.record.rev + 1, updatedAt: now };
}

/** Two tabs: keep the stored record unless the incoming write is the direct successor of it. */
export function acceptWrite(stored: SpendRecord | null, incoming: SpendRecord): SpendRecord {
  if (!stored) {
    if (incoming.rev !== 1 || incoming.state !== "PLANNED") throw new PoolError("STALE_PROGRESS", "This spend record is not the first one.");
    return incoming;
  }
  if (stored.id !== incoming.id) throw new PoolError("STALE_PROGRESS", "Another spend is in progress. Finish it first.");
  if (incoming.rev !== stored.rev + 1) throw new PoolError("STALE_PROGRESS", "This spend changed in another tab. Reload.", null, { stored: stored.rev, incoming: incoming.rev });
  return incoming;
}

/** What a reopened page must do next. Never "plan again" once anything may have been sent. */
export type SpendNext = "prove" | "review" | "save-upload" | "send" | "follow" | "confirm-file" | "finished" | "abandoned";

export function nextSpendAction(p: SpendRecord): SpendNext {
  switch (p.state) {
    case "PLANNED": return "prove";
    case "PROVED": return "review";
    case "REVIEWED": return "save-upload";
    case "UPLOAD_SAVED": return "send";
    case "SENDING": case "JOB": case "STEPS": return "follow";
    case "DONE": return "confirm-file";
    case "CONFIRMED": return "finished";
    case "ABANDONED": return "abandoned";
  }
}

/** Undo is offered only while nothing has been sent. */
export const canUndoSpend = (p: SpendRecord): boolean => NOTHING_SENT.includes(p.state);

/** File mutation shared by site/CLI/MCP. Preserve output secrets even when another session paid. */
export function recoveredSpendFile(plain: NotePlaintext, p: SpendRecord, s: SessionFile, action: "undo" | "spent-elsewhere"): NotePlaintext {
  const note = noteById(plain, p.noteId), change = noteById(plain, p.changeId);
  if (!/^[0-9a-fA-F]{64}$/.test(note.seedHex) || !/^(0|[1-9][0-9]{0,19})$/.test(note.value) || BigInt(note.value) > 0xffffffffffffffffn
    || note.state !== "change-planned" || change.parent !== note.id || change.state !== "change-planned"
    || hex(noteFromSeed(unhex(note.seedHex), BigInt(note.value)).nullifierHash) !== s.nullifierHashHex) {
    throw new PoolError("BAD_PROGRESS", "This saved file does not match the recovering spend.");
  }
  if (action === "undo") {
    const retained = abandonExit(plain, p.noteId, p.changeId);
    return { ...retained, notes: retained.notes.map(n => n.id === p.noteId ? { ...n, state: "unspent" as const } : n) };
  }
  return { ...plain, notes: plain.notes.map(n => n.id === p.noteId ? { ...n, state: "spent" as const } : n) };
}

/** A durable pre-SENDING record proves this local plan never submitted or signed. Keep its output seed inert. */
export function abandonUnsentSpend(plain: NotePlaintext, p: SpendRecord): NotePlaintext {
  if (!canUndoSpend(p) || p.jobId) throw new PoolError("SPEND_IN_FLIGHT", "This record cannot prove nothing was sent. Use spend-recover.");
  const retained = abandonExit(plain, p.noteId, p.changeId);
  return { ...retained, notes: retained.notes.map(n => n.id === p.noteId ? { ...n, state: "unspent" as const } : n) };
}
