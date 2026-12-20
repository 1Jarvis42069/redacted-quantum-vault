import { Connection, Keypair, PublicKey } from "@solana/web3.js";
import { PoolError, instructionFromRecord, confirmTx, raceAllowed, readLostRace, readyTxs, rerouteAfterRefusal, stepError, type LostRace, type SessionFile } from "@redacted-usd/pool-sdk";
import { signV1 } from "./signer.ts";

/** How a stream run ended. A wait or an exception from the RPC is never a verdict on the job (B-02). */
export type StreamResult =
  | { session: SessionFile; end: "done" | "closed" }
  | { session: SessionFile; end: "wait"; code: string; message: string }
  /** B-03: another session took the note; nothing more of this plan may be signed. */
  | { session: SessionFile; end: "lost"; race: LostRace }
  /** r3 D1 (pool 990df24): op 41 recorded the recipient as unpayable; nothing was paid, op 42 must not be sent. */
  | { session: SessionFile; end: "unpayable" };

/** An RPC call that threw (network, rate limit, node restart): not an answer from the chain. */
const isTransport = (e: unknown) => !(e instanceof PoolError);

/**
 * Every raw transaction is durably saved before sending. Poll by signature, preserving bytes across restarts.
 * P-01: the plan's waves are honoured: every ready row (earlier waves confirmed, readyTxs) is in flight at once, up
 * to `maxInFlight`, and no row of a later wave is signed before the whole earlier wave is confirmed. A transport
 * error resends the same saved bytes; when no row confirms within `stepMs` the run returns a wait (the job keeps its
 * bytes and resumes). A landed refusal is decoded with the SDK's birth-aware classifier: 146 returns the queue wait,
 * anything else throws, so no later wave is signed. A refused row's dead signature is cleared, and an expired row is
 * re-signed only once the chain has no status for it and its blockhash is past, so a birth refused at 146/164
 * leaves nothing that can still land.
 */
/** reviewer r29 F1: op 41 refusals that change nothing and clear once the routing settles (rollover, fee wallet). */
export const PAYOUT_WAIT_CODES = new Set([194, 198, 199]);
/** r29 improvement 2: no jitter pause before or after these ops (finalize, payout, close; reclaim). */
const JITTER_FREE_OPS = new Set([40, 41, 42, 45]);

export async function stream(o: { connection: Connection; session: SessionFile; keypair: Keypair; save(s: SessionFile): void; closed(): boolean; pollMs?: number; stepMs?: number; noRaceCheck?: boolean; maxInFlight?: number; gate?(s: SessionFile, fresh: number[]): Promise<StreamResult | null>; openNextTree?(): Promise<unknown>; reroute?: boolean; jitter?(): number; sleep?(ms: number): Promise<void> }): Promise<StreamResult> {
  let s = o.session;
  const pollMs = o.pollMs ?? 400, maxInFlight = o.maxInFlight ?? 16;
  const clear = (i: number, patch: Partial<SessionFile["txs"][number]> = {}) => { s = { ...s, txs: s.txs.map((t, j) => j === i ? { ...t, sent: null, ...patch } : t) }; o.save(s); };
  const retriedCU = new Set<number>();
  // V7 7.8: a payout that met the active tree's last slot with no next tree (Custom 194) changed nothing; open the next
  // tree (op 65, the rent wallet) and send the same step once more.
  const retried194 = new Set<number>();
  // V7 mid-job rollover: a payout refused with 199 (the pool rolled) or 198 (the fee wallet changed) changed nothing; with
  // `reroute` the unlanded op 41 is re-planned for the routing read now and signed again (SDK rerouteAfterRefusal).
  const rerouted = new Map<number, number>();
  let rpcUnavailable = false;
  const paused = new Set<number>(); // rows a jitter pause already preceded
  let deadline = Date.now() + (o.stepMs ?? 120_000);
  for (;;) {
    if (o.closed()) return { session: s, end: "closed" };
    const ready = readyTxs(s);
    if (ready.length === 0) return { session: s, end: "done" };
    if (Date.now() >= deadline) return { session: s, end: "wait", code: rpcUnavailable ? "RELAY_RPC" : "RELAY_SEND_TIMEOUT", message: "A step did not confirm in time; its saved signed bytes are resent when the job resumes." };
    // Rows already in flight first, then new ones up to the cap.
    const rows = [...ready.filter((i) => s.txs[i]!.sent), ...ready.filter((i) => !s.txs[i]!.sent)].slice(0, maxInFlight);
    try {
      const inFlight = rows.filter((i) => s.txs[i]!.sent);
      if (inFlight.length) {
        const statuses = (await o.connection.getSignatureStatuses(inFlight.map((i) => s.txs[i]!.sent!.signature), { searchTransactionHistory: true })).value;
        let height: number | null = null;
        for (let k = 0; k < inFlight.length; k++) {
          const i = inFlight[k]!, tx = s.txs[i]!, status = statuses[k];
          // reviewer r29 F2: a refusal is acted on only once it is confirmed (a processed one may be on a dropped fork).
          if (status?.err && (status.confirmationStatus === "confirmed" || status.confirmationStatus === "finalized")) {
            if (!retriedCU.has(i) && JSON.stringify(status.err).includes("ComputationalBudgetExceeded") && tx.cuLimit !== 1_400_000) {
              retriedCU.add(i); clear(i, { cuLimit: 1_400_000 }); continue;
            }
            const err = stepError(status.err, tx);
            clear(i);
            if (err.programCode === 194 && o.openNextTree && !retried194.has(i)) {
              retried194.add(i);
              try { await o.openNextTree(); continue; } catch { /* fall through: the refusal stands */ }
            }
            if (err.programCode === 146) return { session: s, end: "wait", code: "FLOAT_SHORT", message: err.message };
            if (o.reroute) {
              let moved: SessionFile | null = null;
              try { moved = await rerouteAfterRefusal(o.connection, s, i, err.programCode, rerouted, status.slot); } catch { /* the routing read failed or lags: wait below */ }
              if (moved) { s = moved; o.save(s); continue; }
            }
            // reviewer r29 F1: a payout refused for its routing (194 no next tree, 198 fee wallet, 199 tree) changed nothing
            // and op 40 has landed: wait and send it again, never end the job (a reclaim now forfeits the stake).
            if (PAYOUT_WAIT_CODES.has(err.programCode ?? -1) && tx.ixs.some((ix) => ix.op === 41)) return { session: s, end: "wait", code: err.code, message: err.message };
            throw new PoolError(err.code, `Program refused step ${i}: ${err.message}`, err.programCode, { ...err.details, step: i });
          }
          if (status && (status.confirmationStatus === "confirmed" || status.confirmationStatus === "finalized")) {
            s = confirmTx(s, i, tx.sent!.signature); o.save(s); deadline = Date.now() + (o.stepMs ?? 120_000); continue;
          }
          // Rebuild only when the chain has no status for these bytes: a "processed" one may still confirm (review C2-2).
          if (!status) {
            height ??= await o.connection.getBlockHeight("confirmed");
            if (height > tx.sent!.lastValidBlockHeight) clear(i);
          }
        }
      }
      let fresh = rows.filter((i) => !s.txs[i]!.sent && !s.txs[i]!.signature);
      // r29 improvement 2: a random pause before a new wave of steps (service.ts: Medium up, per-job budget), never once
      // the payout has begun (ops 40, 41, 42, or the reclaim 45), so op 41's deadline margin is untouched.
      const payout = (i: number) => s.txs[i]!.ixs.some((ix) => JITTER_FREE_OPS.has(ix.op));
      if (fresh.some((i) => !paused.has(i)) && o.jitter && !s.txs.some((t, i) => payout(i) && (t.sent || t.signature)) && !fresh.some(payout)) {
        for (const i of fresh) paused.add(i);
        const ms = o.jitter();
        if (ms > 0) {
          await (o.sleep ?? ((t: number) => new Promise<void>((r) => setTimeout(r, t))))(ms);
          deadline = Date.now() + (o.stepMs ?? 120_000);
          continue;
        }
      }
      if (fresh.length) {
        // B-03: the race is read before every new signature, with the senders' shared rule (race.ts raceAllowed).
        if (!o.noRaceCheck) {
          const race = await readLostRace(o.connection, s);
          const allowed = raceAllowed(s, race, fresh);
          if (allowed === null || allowed.length === 0) return { session: s, end: "lost", race: race! };
          fresh = allowed;
        }
        // The caller's last word before these rows are signed (service.ts: payout evidence before op 42, deadline before op 40).
        if (o.gate) { const g = await o.gate(s, fresh); if (g) return g; }
        const bh = await o.connection.getLatestBlockhash("confirmed");
        for (const i of fresh) {
          const tx = s.txs[i]!;
          const built = await signV1(o.keypair, bh.blockhash, tx.ixs.map((ix) => instructionFromRecord(new PublicKey(s.programId), ix)), tx.cuLimit!, tx.heapBytes);
          s = { ...s, txs: s.txs.map((t, j) => j === i ? { ...t, sent: { rawB64: built.raw.toString("base64"), signature: built.signature, ...bh } } : t) };
          o.save(s);
        }
      }
      for (const i of rows) {
        const sent = s.txs[i]!.sent;
        if (sent && !s.txs[i]!.signature) await o.connection.sendRawTransaction(Buffer.from(sent.rawB64, "base64"), { skipPreflight: true, maxRetries: 0 });
      }
      rpcUnavailable = false;
    } catch (e) {
      if (!isTransport(e)) throw e;
      rpcUnavailable = true;
      // Saved bytes stay saved; the next pass reads their status and resends the same signature.
    }
    await new Promise((r) => setTimeout(r, pollMs));
  }
}
