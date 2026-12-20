import { PublicKey } from "@solana/web3.js";
import { assertSpendEnabled } from "./anon.ts";
import { MAX_CU_LIMIT, isComputeExceededError } from "./budget.ts";
import { PoolError } from "./errors.ts";
import { lostRaceError, raceAllowed, readLostRace } from "./race.ts";
import { routeFor } from "./relay.ts";
import { assertSameReview, reviewSession } from "./review.ts";
import { confirmTx, instructionFromRecord, readyTxs, type SessionFile } from "./session.ts";
import { queued, rerouteAfterRefusal, rerouteStale, stepError, type SendOptions, type SendResult } from "./send.ts";
import { ROUTING_MOVED_TEXT } from "./tree.ts";
import { checkSignedV1, unsignedV1, walletStandardV1, type WalletStandardLike } from "./v1.ts";

/** A wallet that signs v1 (SIMD-0385) transactions: unsigned wire bytes in, signed wire bytes out. */
export interface V1Signer {
  publicKey: PublicKey;
  signV1(unsigned: Uint8Array[]): Promise<Uint8Array[]>;
}

/** A V1Signer from a Wallet Standard wallet, or null when it does not advertise version 1 (route() then decides). */
export function v1SignerFromWallet(wallet: WalletStandardLike | null | undefined, publicKey: PublicKey, chain?: string): V1Signer | null {
  const sign = walletStandardV1(wallet, { address: publicKey.toBase58(), publicKey: publicKey.toBytes() }, chain);
  return sign ? { publicKey, signV1: sign } : null;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Review G1-10, DESIGN §10: the direct capped route. Signs and sends a capped plan (buildRelayPlan rows, payer = this
 * wallet) as v1 transactions with the wallet's own v1 signer. The same checks as sendSession: the chain is read again
 * and must match `shown`, a Medium+ spend goes to the relay, a wallet that changes a message is refused, signed bytes
 * are saved before broadcast. Sends use skipPreflight; status reads use the signature cache (v1 rows confirm there).
 * A full-path plan (op 23) is refused here: it is legacy-only (sendSession).
 * B-03 (r1): the same transitions as sendSession: the race is read before every wave (raceAllowed), only a confirmed
 * status is acted on, a refusal is decoded by stepError (164 at birth = ROOT_MOVED), 146 returns the queue wait, and
 * `maxExpiries` expiries of one step return TREE_BUSY. V7: a payout refused with 199/198 is re-planned for the pool's
 * new tree or fee wallet and signed again (rerouteAfterRefusal).
 */
export async function sendV1Session(o: Omit<SendOptions, "signer" | "stopBeforeBroadcast"> & { signer: V1Signer }): Promise<SendResult> {
  const { connection, signer } = o;
  let session = o.session;
  if (!signer.publicKey.equals(new PublicKey(session.payer))) throw new PoolError("WRONG_SIGNER", "The wallet is not this session's payer.");
  if (session.txs.some((t) => t.ixs.some((ix) => ix.op === 23))) throw new PoolError("V1_FULL_PATH", "The full path runs on legacy transactions. Nothing was signed.");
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

  const programId = new PublicKey(session.programId);
  const pollMs = o.pollMs ?? 400, maxBatch = o.maxBatch ?? 16;
  const maxExpiries = o.maxExpiries ?? 3;
  const expiries = new Map<number, number>();
  const cuRetried = new Set<number>();
  const rerouted = new Map<number, number>();
  let confirmed = 0;
  const save = async (next: SessionFile) => { session = next; await o.save(session); };
  const setTx = (i: number, patch: Partial<SessionFile["txs"][number]>) => ({ ...session, txs: session.txs.map((t, k) => (k === i ? { ...t, ...patch } : t)) });

  for (;;) {
    const pending = session.txs.map((t, i) => ({ t, i })).filter(({ t }) => t.sent && !t.signature);
    if (pending.length > 0) {
      const height = await connection.getBlockHeight("confirmed");
      const statuses = (await connection.getSignatureStatuses(pending.map(({ t }) => t.sent!.signature), { searchTransactionHistory: true })).value;
      for (let k = 0; k < pending.length; k++) {
        const { t, i } = pending[k]!, st = statuses[k], sent = t.sent!;
        const final = !!st && (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized");
        if (final && st!.err) {
          if (isComputeExceededError(st!.err) && !cuRetried.has(i) && (t.cuLimit ?? 0) < MAX_CU_LIMIT) { cuRetried.add(i); await save(setTx(i, { cuLimit: MAX_CU_LIMIT, sent: null })); continue; }
          const err = stepError(st!.err, t);
          o.onEvent?.({ type: "failed", index: i, signature: sent.signature, code: err.code, programCode: err.programCode });
          await save(setTx(i, { sent: null }));
          if (err.programCode === 146) return queued(session);
          const moved = await rerouteAfterRefusal(connection, session, i, err.programCode, rerouted, st!.slot);
          if (moved) { await save(moved); o.onEvent?.({ type: "rerouted", index: i, message: ROUTING_MOVED_TEXT }); continue; }
          throw err;
        }
        if (final) {
          await save(confirmTx(session, i, sent.signature));
          o.onEvent?.({ type: "confirmed", index: i, signature: sent.signature });
          expiries.delete(i);
          if (o.stopAfterConfirmed !== undefined && ++confirmed >= o.stopAfterConfirmed) return { status: "paused", session };
        } else if (!st && height > sent.lastValidBlockHeight) {
          const n = (expiries.get(i) ?? 0) + 1;
          expiries.set(i, n);
          o.onEvent?.({ type: "expired", index: i, signature: sent.signature, message: "This step did not land before its blockhash expired, so it is signed again." });
          await save(setTx(i, { sent: null }));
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
    if (ready.length > 0) {
      const race = await readLostRace(connection, session);
      const allowed = raceAllowed(session, race, ready);
      if (allowed === null || (allowed.length === 0 && !stillPending)) throw lostRaceError(race!);
      const batch = allowed.slice(0, maxBatch);
      if (batch.length === 0) { await sleep(pollMs); continue; } // attach is in flight; the poll above confirms it
      const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash("confirmed");
      const unsigned = batch.map((i) => {
        const t = session.txs[i]!;
        if (t.cuLimit === null) throw new PoolError("V1_NO_CU", "A v1 step must carry its compute limit.");
        return unsignedV1({ payer: signer.publicKey, blockhash, ixs: t.ixs.map((ix) => instructionFromRecord(programId, ix)), cuLimit: t.cuLimit, heapBytes: t.heapBytes });
      });
      const signed = await signer.signV1(unsigned);
      if (signed.length !== unsigned.length) throw new PoolError("WALLET_ALTERED_TX", "The wallet returned a different number of transactions. Nothing was sent.");
      const sigs = await Promise.all(signed.map((s, k) => checkSignedV1(unsigned[k]!, s, signer.publicKey)));
      let next = session;
      batch.forEach((i, k) => { next = { ...next, txs: next.txs.map((t, j) => (j === i ? { ...t, sent: { rawB64: Buffer.from(signed[k]!).toString("base64"), signature: sigs[k]!, blockhash, lastValidBlockHeight } } : t)) }; });
      await save(next);
      o.onEvent?.({ type: "signed", indices: batch });
      await Promise.all(batch.map(async (i) => {
        const sent = session.txs[i]!.sent!;
        await connection.sendRawTransaction(Buffer.from(sent.rawB64, "base64"), { skipPreflight: true, maxRetries: 0 }).catch(() => undefined);
        o.onEvent?.({ type: "sent", index: i, signature: sent.signature });
      }));
    }
    await sleep(pollMs);
  }
}
