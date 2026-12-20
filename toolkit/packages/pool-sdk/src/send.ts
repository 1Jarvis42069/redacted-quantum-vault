import { Connection, PublicKey, Transaction } from "@solana/web3.js";
import { assertSpendEnabled } from "./anon.ts";
import { base58 } from "./bytes.ts";
import { MAX_CU_LIMIT, isComputeExceededError } from "./budget.ts";
import { PoolError, QUEUE_RETRY_MS, QUEUE_TEXT, REPROVE_TEXT, errorFromProgram } from "./errors.ts";
import type { PoolCluster } from "./prover.ts";
import { assertSameReview, assertStepTx, buildStepTx, reviewSession, type Review, type ReviewOptions } from "./review.ts";
import { lostRaceError, raceAllowed, readLostRace } from "./race.ts";
import { routeFor } from "./relay.ts";
import { confirmTx, readyTxs, type SessionFile } from "./session.ts";
import { ROUTING_MOVED_TEXT, readRouting, rerouteSession, routingMoved } from "./tree.ts";

/** Wallet-adapter shape. A Ledger, a browser wallet, or a test keypair. */
export interface PoolSigner {
  publicKey: PublicKey;
  signAllTransactions<T extends Transaction>(txs: T[]): Promise<T[]>;
}

export type SendEvent =
  | { type: "signed"; indices: number[] }
  | { type: "sent" | "resent" | "confirmed"; index: number; signature: string }
  | { type: "expired"; index: number; signature: string; message: string }
  | { type: "failed"; index: number; signature: string; code: string; programCode: number | null }
  /** Mid-job rollover: the payout step was re-planned for the pool's new tree or fee wallet (ROUTING_MOVED_TEXT). */
  | { type: "rerouted"; index: number; message: string };

/** How many times one row may be re-planned after 198/199 (a second rollover during the same job is allowed once). */
export const MAX_REROUTES_PER_STEP = 2;

/**
 * V7 mid-job rollover: a payout (op 41) refused with Custom 199 (the pool rolled to a new tree) or 198 (the fee wallet
 * changed) changed nothing. Read Pool.active and Config's fee wallet again and re-plan the unlanded op 41 rows
 * (rerouteSession), at most MAX_REROUTES_PER_STEP times per row. Null when this refusal is not that, or nothing moved.
 */
/** A reopened session whose review says TREE_ROUTING_STALE (the pool rolled or the fee wallet changed while the job
 *  waited): the unlanded payout re-planned for the routing read now, with the row index for the event. Null otherwise. */
export async function rerouteStale(connection: Pick<Connection, "getMultipleAccountsInfo">, session: SessionFile, review: Pick<Review, "blockers">): Promise<{ session: SessionFile; index: number } | null> {
  if (!review.blockers.some((b) => b.code === "TREE_ROUTING_STALE")) return null;
  const next = rerouteSession(session, await readRouting(connection, new PublicKey(session.programId)));
  return next ? { session: next, index: next.txs.findIndex((t) => !t.signature && t.ixs.some((ix) => ix.op === 41)) } : null;
}

export async function rerouteAfterRefusal(connection: Pick<Connection, "getMultipleAccountsInfo">, session: SessionFile, index: number, programCode: number | null, counts: Map<number, number>, refusedSlot?: number): Promise<SessionFile | null> {
  const row = session.txs[index];
  if (!row || !routingMoved(programCode, row) || (counts.get(index) ?? 0) >= MAX_REROUTES_PER_STEP) return null;
  // The routing is read from a bank no older than the refusal (reviewer r29 F1): a lagging view would show nothing moved.
  const next = rerouteSession(session, await readRouting(connection, new PublicKey(session.programId), refusedSlot));
  if (next) counts.set(index, (counts.get(index) ?? 0) + 1);
  return next;
}

export interface SendOptions {
  connection: Connection;
  session: SessionFile;
  /** The review the person saw and accepted. Re-read at click time and compared. */
  shown: Review;
  review: Omit<ReviewOptions, "connection" | "session">;
  signer: PoolSigner;
  /** Called after every change. The session file is what makes a closed tab resumable. */
  save(session: SessionFile): void | Promise<void>;
  /** Transactions per wallet prompt. */
  maxBatch?: number;
  pollMs?: number;
  onEvent?(e: SendEvent): void;
  /** Stop (as a closed tab would) after this many confirmations. */
  stopAfterConfirmed?: number;
  /** Stop right after the signed batch is saved and before it is broadcast. */
  stopBeforeBroadcast?: boolean;
  /** Expiries in a row on one step before reporting that the tree is busy. */
  maxExpiries?: number;
  /** Optional target cluster. Checked against SPEND_ENABLED and the connection's genesis hash. */
  cluster?: PoolCluster;
  /**
   * A spend at Medium or above goes through the relay (relay.ts), not from this client. Only a caller that names
   * this exception sends it directly, and then this client's IP is tied to every step.
   */
  directAcknowledged?: boolean;
}

export type SendResult =
  | { status: "done"; session: SessionFile }
  | { status: "paused"; session: SessionFile }
  | { status: "waiting"; code: string; message: string; retryAfterMs: number; session: SessionFile };

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function rawOf(tx: Transaction): string {
  return Buffer.from(tx.serialize()).toString("base64");
}

/** The PoolError for a step the program refused. Exported for tests. */
export function stepError(err: unknown, t: SessionFile["txs"][number]): PoolError {
  const e = errorFromProgram(err);
  if (typeof e.details.index === "number") e.details.index = (e.details.index as number) - budgetCount(t);
  // 164 at the session's birth: the proof's root left the ring while it was made. Nothing landed (the stake shares the
  // birth's transaction); the caller proves again against the newest root (sendSpend).
  if (e.programCode === 164 && t.ixs.some((ix) => ix.op === 43 && Buffer.from(ix.dataB64, "base64")[33] === 3)) {
    return new PoolError("ROOT_MOVED", REPROVE_TEXT, 164, { ...e.details, birth: true });
  }
  return e;
}

/**
 * Have the wallet sign `built` and accept only what was built: the same count, each message byte-identical, every
 * signature valid. Shared by every legacy signing path (sendSession, reclaimLostRace; B-01).
 */
export async function signChecked(signer: PoolSigner, built: Transaction[], index: number[] = built.map((_, k) => k)): Promise<Transaction[]> {
  const messages = built.map((tx) => Buffer.from(tx.serializeMessage()));
  const signed = await signer.signAllTransactions(built);
  if (signed.length !== built.length) throw new PoolError("WALLET_ALTERED_TX", "The wallet returned a different number of transactions. Nothing was sent.");
  for (let k = 0; k < signed.length; k++) {
    const tx = signed[k]!;
    if (!Buffer.from(tx.serializeMessage()).equals(messages[k]!) || !tx.verifySignatures()) {
      throw new PoolError("WALLET_ALTERED_TX", "The wallet changed a transaction or did not sign it. Nothing was sent.", null, { index: index[k] });
    }
  }
  return signed;
}

export const queued = (session: SessionFile): SendResult => ({ status: "waiting", code: "FLOAT_SHORT", message: QUEUE_TEXT, retryAfterMs: QUEUE_RETRY_MS, session });

/** Simulation (preflight) errors carry the instruction error in the message or the logs. */
function preflightError(e: unknown): unknown {
  const anyE = e as { message?: string; transactionError?: { err?: unknown } };
  if (anyE?.transactionError?.err) return anyE.transactionError.err;
  const m = /custom program error: 0x([0-9a-f]+)/i.exec(String(anyE?.message ?? ""));
  if (m) return { Custom: Number.parseInt(m[1]!, 16) };
  return null;
}

/**
 * Sign and send the unconfirmed steps of `session`. Before anything is signed the chain is read again and
 * must bind the same values as `shown`; every built transaction must be exactly the reviewed step; a wallet
 * that returns a changed message is refused. Signed bytes are saved before broadcast, so a resume resends
 * the same signature. A step whose blockhash expired without landing is signed again (it can no longer land).
 */
export async function sendSession(o: SendOptions): Promise<SendResult> {
  const { connection, signer } = o;
  let session = o.session;
  if (!signer.publicKey.equals(new PublicKey(session.payer))) throw new PoolError("WRONG_SIGNER", "The wallet is not this session's payer.");
  await assertSpendEnabled(connection, o.cluster);
  if (routeFor(o.review.level, session.kind, { directAcknowledged: o.directAcknowledged }) === "relay") {
    throw new PoolError("RELAY_REQUIRED", `At the ${o.review.level} level a spend is sent through the relay, so about 100 steps are not tied to this device's IP. Nothing was signed.`);
  }
  let fresh = await reviewSession({ ...o.review, connection, session });
  const stale = await rerouteStale(connection, session, fresh);
  if (stale) {
    session = stale.session; await o.save(session);
    o.onEvent?.({ type: "rerouted", index: stale.index, message: ROUTING_MOVED_TEXT });
    fresh = await reviewSession({ ...o.review, connection, session });
  }
  assertSameReview(o.shown, fresh);
  const block = fresh.blockers.find((b) => b.kind === "block");
  if (block) throw new PoolError(block.code, block.message);
  const wait = fresh.blockers.find((b) => b.kind === "wait");
  if (wait) return wait.code === "FLOAT_SHORT" ? queued(session) : { status: "waiting", code: wait.code, message: wait.message, retryAfterMs: 30_000, session };
  // B3-D4 (R3-S1): op 55 already landed (seen marker, no pending deposit). Steps in flight are confirmed from their
  // saved signatures below; nothing is signed again.
  const complete = fresh.warnings.some((w) => w.code === "SHIELD_COMPLETE");

  const pollMs = o.pollMs ?? 400;
  const maxBatch = o.maxBatch ?? 16;
  const maxExpiries = o.maxExpiries ?? 3;
  const expiries = new Map<number, number>();
  const cuRetried = new Set<number>();
  const rerouted = new Map<number, number>();
  let confirmed = 0;
  const save = async (next: SessionFile) => { session = next; await o.save(session); };
  const setSent = (i: number, sent: SessionFile["txs"][number]["sent"]) =>
    ({ ...session, txs: session.txs.map((t, k) => (k === i ? { ...t, sent } : t)) });
  const bumpCuLimit = (i: number) =>
    ({ ...session, txs: session.txs.map((t, k) => (k === i ? { ...t, cuLimit: MAX_CU_LIMIT, sent: null } : t)) });

  for (;;) {
    const pending = session.txs.map((t, i) => ({ t, i })).filter(({ t }) => t.sent && !t.signature);
    if (pending.length > 0) {
      // History search: after a long-closed tab the status cache no longer holds a landed signature,
      // and signing a step again that already landed would run it twice.
      // Height first: if it is already past a step's last valid height, any landing came before the status read.
      const height = await connection.getBlockHeight("confirmed");
      const statuses = (await connection.getSignatureStatuses(pending.map(({ t }) => t.sent!.signature), { searchTransactionHistory: true })).value;
      for (let k = 0; k < pending.length; k++) {
        const { t, i } = pending[k]!;
        const st = statuses[k];
        const sent = t.sent!;
        if (st && (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized")) {
          if (st.err && complete) { await save(setSent(i, null)); continue; } // another op 55 appended it first
          if (st.err) {
            if (isComputeExceededError(st.err) && !cuRetried.has(i) && (t.cuLimit ?? 0) < MAX_CU_LIMIT) {
              cuRetried.add(i);
              await save(bumpCuLimit(i));
              continue;
            }
            const err = stepError(st.err, t);
            o.onEvent?.({ type: "failed", index: i, signature: sent.signature, code: err.code, programCode: err.programCode });
            await save(setSent(i, null));
            if (err.programCode === 146) return queued(session);
            const moved = await rerouteAfterRefusal(connection, session, i, err.programCode, rerouted, st.slot);
            if (moved) { await save(moved); o.onEvent?.({ type: "rerouted", index: i, message: ROUTING_MOVED_TEXT }); continue; }
            throw err;
          }
          await save(confirmTx(session, i, sent.signature));
          o.onEvent?.({ type: "confirmed", index: i, signature: sent.signature });
          expiries.delete(i);
          confirmed++;
          if (o.stopAfterConfirmed !== undefined && confirmed >= o.stopAfterConfirmed) return { status: "paused", session };
        } else if (!st && height > sent.lastValidBlockHeight) {
          const n = (expiries.get(i) ?? 0) + 1;
          expiries.set(i, n);
          const message = "This step did not land before its blockhash expired. The note tree or the network was busy. It can no longer land, so it is signed again.";
          o.onEvent?.({ type: "expired", index: i, signature: sent.signature, message });
          await save(setSent(i, null));
          if (n >= maxExpiries) return { status: "waiting", code: "TREE_BUSY", message: "The network is busy and this step keeps expiring. Try again in a minute; nothing was lost.", retryAfterMs: 60_000, session };
        } else if (!st) {
          await connection.sendRawTransaction(Buffer.from(sent.rawB64, "base64"), { skipPreflight: true, maxRetries: 0 }).catch(() => undefined);
          o.onEvent?.({ type: "resent", index: i, signature: sent.signature });
        }
      }
    }

    const ready = readyTxs(session).filter((i) => !session.txs[i]!.sent);
    const stillPending = session.txs.some((t) => t.sent && !t.signature);
    if (ready.length === 0 && !stillPending) {
      if (session.txs.every((t) => t.signature)) return { status: "done", session };
      throw new PoolError("STUCK", "No step is ready and none is in flight.");
    }
    if (ready.length > 0 && complete) {
      if (!stillPending) return { status: "done", session };
    } else if (ready.length > 0) {
      // G17-G19: a note paid by another session during setup is a lost race. A session born before that payout
      // keeps going only up to attach (op 39), then stops; op 45 with its own hash (race.ts reclaimLostRace)
      // returns the stake. Any other case stops now.
      const race = await readLostRace(connection, session);
      const allowed = raceAllowed(session, race, ready);
      if (allowed === null || (allowed.length === 0 && !stillPending)) throw lostRaceError(race!);
      const batch = allowed.slice(0, maxBatch);
      if (batch.length === 0) { await sleep(pollMs); continue; } // attach is in flight; the poll above confirms it
      const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash("confirmed");
      const built = batch.map((i) => {
        const tx = buildStepTx(session, i, blockhash);
        assertStepTx(session, i, tx);
        return tx;
      });
      const signed = await signChecked(signer, built, batch);
      let next = session;
      batch.forEach((i, k) => {
        const tx = signed[k]!;
        next = { ...next, txs: next.txs.map((t, j) => j === i ? { ...t, sent: { rawB64: rawOf(tx), signature: base58(tx.signature!), blockhash, lastValidBlockHeight } } : t) };
      });
      await save(next);
      o.onEvent?.({ type: "signed", indices: batch });
      if (o.stopBeforeBroadcast) return { status: "paused", session };
      const errors: { i: number; err: PoolError }[] = [];
      await Promise.all(batch.map(async (i) => {
        const t = session.txs[i]!;
        const sent = t.sent!;
        try {
          await connection.sendRawTransaction(Buffer.from(sent.rawB64, "base64"), { skipPreflight: false, preflightCommitment: "confirmed", maxRetries: 0 });
          o.onEvent?.({ type: "sent", index: i, signature: sent.signature });
        } catch (e) {
          if (isComputeExceededError(e) && !cuRetried.has(i) && (t.cuLimit ?? 0) < MAX_CU_LIMIT) {
            cuRetried.add(i);
            await save(bumpCuLimit(i));
            return;
          }
          const raw = preflightError(e);
          if (raw === null) return; // transport error: the poll resends the same bytes, or expires them
          const err = stepError(raw, t);
          o.onEvent?.({ type: "failed", index: i, signature: sent.signature, code: err.code, programCode: err.programCode });
          errors.push({ i, err });
        }
      }));
      if (errors.length > 0) {
        // Preflight refused these, so the RPC did not forward them and their signatures cannot land.
        let next2 = session;
        for (const { i } of errors) next2 = { ...next2, txs: next2.txs.map((x, j) => (j === i ? { ...x, sent: null } : x)) };
        await save(next2);
        if (errors.some((e) => e.err.programCode === 146)) return queued(session);
        const stands = [];
        for (const { i, err } of errors) {
          const moved = await rerouteAfterRefusal(connection, session, i, err.programCode, rerouted);
          if (moved) { await save(moved); o.onEvent?.({ type: "rerouted", index: i, message: ROUTING_MOVED_TEXT }); } else stands.push(err);
        }
        if (stands.length > 0) throw stands[0]!;
      }
    }
    await sleep(pollMs);
  }
}

/**
 * r3 D3-2: confirm, from the chain, the steps whose signed bytes were saved (`sent`) but whose confirmation was never
 * recorded (a lost reply, a closed tab). Only a step the cluster shows confirmed or finalized without an error is
 * marked; nothing is signed or sent. A reopened page calls this before it shows status or a review.
 */
export async function confirmSentSteps(connection: Connection, session: SessionFile): Promise<SessionFile> {
  const pending = session.txs.map((t, i) => ({ t, i })).filter(({ t }) => t.sent && !t.signature);
  if (pending.length === 0) return session;
  const statuses = (await connection.getSignatureStatuses(pending.map(({ t }) => t.sent!.signature), { searchTransactionHistory: true })).value;
  let next = session;
  pending.forEach(({ t, i }, k) => {
    const st = statuses[k];
    if (!st || st.err || (st.confirmationStatus !== "confirmed" && st.confirmationStatus !== "finalized")) return;
    try { next = confirmTx(next, i, t.sent!.signature); } catch { /* an earlier step in its lane is unconfirmed: leave it */ }
  });
  return next;
}

function budgetCount(t: SessionFile["txs"][number]): number {
  // A v1 transaction carries its budget in the message config, not as instructions.
  if (t.txVersion === "v1") return 0;
  return Number(t.cuLimit !== null) + Number(t.heapBytes !== null);
}

export type SpendProgress =
  | { type: "queued"; message: string; waitedMs: number }
  | { type: "reprove"; attempt: number; of: number; message: string }
  | { type: "reproved"; attempt: number; session: SessionFile };

export interface SpendOptions extends SendOptions {
  /**
   * Custom 164 at birth: read the newest root from the note tree, rebuild the Merkle path, prove again, plan and
   * review again. This is a full proof (tens of seconds), so the caller shows `onProgress`. Returns the new session
   * and the review the person sees.
   */
  reprove(stale: SessionFile, attempt: number): Promise<{ session: SessionFile; shown: Review }>;
  /** New proofs before giving up (default 3). */
  maxReproves?: number;
  /** Time in the queue (Custom 146 at birth) before returning the wait to the caller (default 15 min). */
  maxQueueMs?: number;
  onProgress?(p: SpendProgress): void;
}

/**
 * A direct spend with the two load answers (BRIEF10): on 146 at birth it waits in the queue and tries again; on 164 at
 * birth it proves again against the newest root and sends the new session. Everything else is sendSession's result.
 */
export async function sendSpend(o: SpendOptions, send: (o: SendOptions) => Promise<SendResult> = sendSession): Promise<SendResult> {
  const maxReproves = o.maxReproves ?? 3, maxQueueMs = o.maxQueueMs ?? 15 * 60_000;
  let session = o.session, shown = o.shown, reproves = 0, queuedAt: number | null = null;
  for (;;) {
    let r: SendResult;
    try {
      r = await send({ ...o, session, shown });
    } catch (e) {
      if (!(e instanceof PoolError && e.code === "ROOT_MOVED") || reproves >= maxReproves) throw e;
      reproves++;
      o.onProgress?.({ type: "reprove", attempt: reproves, of: maxReproves, message: REPROVE_TEXT });
      ({ session, shown } = await o.reprove(session, reproves));
      await o.save(session);
      o.onProgress?.({ type: "reproved", attempt: reproves, session });
      continue;
    }
    if (r.status !== "waiting" || r.code !== "FLOAT_SHORT") return r;
    session = r.session;
    queuedAt ??= Date.now();
    const waitedMs = Date.now() - queuedAt;
    if (waitedMs >= maxQueueMs) return r;
    o.onProgress?.({ type: "queued", message: QUEUE_TEXT, waitedMs });
    await sleep(r.retryAfterMs + Math.floor(Math.random() * 500));
  }
}
