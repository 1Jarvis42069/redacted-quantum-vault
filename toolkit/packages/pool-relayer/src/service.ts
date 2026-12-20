import { redact } from "./alert.ts";
import { randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { Connection, Keypair, PublicKey } from "@solana/web3.js";
import {
  CONFIG_BYTES, CONFIG_CONTRIB_OFF, PoolError, RELAY_BUCKET_BYTES, RELAY_CU, RELAY_RPC_MAX_BYTES, RELAY_START_DELAY_CODE, RELAY_START_DELAY_MAX_MS, RELAY_STEP_JITTER_BUDGET_MS, RELAY_STEP_JITTER_MAX_MS, buildRelayPlan, configPda, confirmTx, getV1Transaction, lostRaceError, planDigest, readPayoutState, reclaimIxFor, recordIx, unpadUpload, uploadRouting, uploadStatement, validateRelayRpcRequest,
  type PoolCluster, type PoolSigner, type RelayStatus, type SessionFile,
} from "@redacted-usd/pool-sdk";
import { PROGRAM_CHARGES } from "./charges.ts";
import { Journal, RETENTION_MS, tombstoneOf, type JobMeta } from "./journal.ts";
import { checkHotWallet, PER_EXIT_MAX_LAMPORTS } from "./limits.ts";
import { reportKey, signStatus, type SignedStatus } from "./report.ts";

import { precheck } from "./admission.ts";
import { stream } from "./send.ts";
import { readFileSync } from "node:fs";
/** reviewer r29 F5: info().poolCommit is read from the pin, not a second copy of the hash. */
const PIN_POOL_COMMIT = (JSON.parse(readFileSync(new URL("../native/PIN.json", import.meta.url), "utf8")) as { poolCommit: string }).poolCommit;
import { TREE_OPENER_MS, createTreeOpener } from "./tree-opener.ts";
import type { ProofVerifier } from "./verify.ts";

/** Bounded global admission and verification, followed by durable resumable v1 streaming.
 * No requester addresses or headers are read. Job tokens identify polling/resume only. */
/** relayer2 L3: the largest RPC answer the read door passes on (16 pool accounts are a few hundred KiB as base64). */
export const RELAY_READ_ANSWER_MAX_BYTES = 4 * 1024 * 1024;

export interface RelayerOptions {
  connection: Connection;
  /** The fee-payer key, or `keypairs`: several, so the traffic is spread (BRIEF10: one key signed up to 96
   *  transactions in one slot). A job is paid and signed by the one key its client planned with. */
  keypair?: Keypair;
  keypairs?: Keypair[];
  programId: PublicKey;
  journal: Journal;
  verify: ProofVerifier;
  pollMs?: number;
  /** Jobs streaming at once, all requesters together. */
  maxActive?: number;
  /** Uploads waiting for the proof check, all requesters together. */
  maxQueued?: number;
  /** Status reads per job: tokens per second and burst. */
  pollRate?: { perSec: number; burst: number };
  /** Honest waits (tree busy) a job may sit out before it is failed. */
  maxWaits?: number;
  /** Time a job may wait in the queue (Custom 146 at birth: the float is fully reserved) before it is failed. */
  maxQueueMs?: number;
  /** Delay before a waiting job runs again (default 30 s, 5 s in the queue). */
  retryMs?: number;
  /** Time one step may take to confirm before the job waits and resumes (default 120 s). */
  stepMs?: number;
  /** Timeout for the admission simulate probe (B5-L2, default 10 s). */
  probeTimeoutMs?: number;
  /** Enable proof-bound F1 fee-only transfers (charged <= amount <= charged + kmax). */
  allowTransfers?: boolean;
  /** Cluster detected from RPC genesis. On mainnet-beta new jobs are refused unless acceptSpends is true. */
  cluster?: PoolCluster;
  /** Whether new spend jobs are accepted. Defaults to `cluster !== "mainnet-beta"`. */
  acceptSpends?: boolean;
  /** Red-X failures only: a job failed, or the service refused to start one for a reason the operator must fix. */
  onAlert?(a: { code: string; jobId?: string; message: string }): void;
  /** V7 7.8: the tree opener's rent wallet (config.ts RELAYER_RENT_KEYCHAIN_ACCOUNT), apart from the hot keys. Null or
   *  absent: no op 65 is sent; admission then refuses a job near a full tree, and the timer alerts once a tree needs one. */
  rentKeypair?: Keypair | null;
  /** Tree opener timer (default TREE_OPENER_MS, 5 minutes); 0 turns the timer off (tests). */
  treeOpenerMs?: number;
  /** Minimum interval between live rent(33) re-reads (default 10 minutes, RENT_REFRESH_MS). */
  rentRefreshMs?: number;
  /** Bound a stalled rent refresh; retain the last positive rent and retry next call. */
  rentReadTimeoutMs?: number;
  now?: () => number;
  /** relayer2 L3: the read door's own RPC endpoint (a second provider key), so reads and sends never share one key.
   *  Without it the read door uses `connection` (localnet and tests). */
  readConnection?: Connection;
  /** relayer2 L3: the read door's process-wide token bucket (the onion carries no client address). Default 10/s, burst 60. */
  readRate?: { perSec: number; burst: number };
  /** r29 improvement 2: uniform [0, 1) for the start delay and step jitter (tests inject one). Default: crypto. */
  random?: () => number;
  /** The step-jitter pause (tests inject one). Default: a timer. */
  sleep?: (ms: number) => Promise<void>;
  /** Jobs sitting out their start delay at once, apart from maxActive (default 32). */
  maxDelayed?: number;
  /** relayer2 L3: a read that has no full answer in this time is a 504. Default 10 s. */
  readTimeoutMs?: number;
}

/** Re-read 33-byte record rent from RPC at most every 10 minutes so rent phases take effect without restart. */
export const RENT_REFRESH_MS = 10 * 60_000;

interface Job {
  meta: JobMeta;
  session: SessionFile;
  raws: (string | null)[];
  running: boolean;
  bucket: { tokens: number; at: number };
  retry: NodeJS.Timeout | null;
  run: Promise<void> | null;
  /** When the job first waited in the queue (146), in this run of the service. */
  queuedMs?: number | null;
  archived?: boolean;
  archivedUntil?: number;
}

export interface Relayer {
  submit(body: Uint8Array): Promise<{ jobId: string }>;
  status(jobId: string): SignedStatus;
  info(): Promise<Record<string, unknown>>;
  /** Resolves when the job's current run ends (tests). */
  idle(jobId: string): Promise<void>;
  /** Stop scheduling. Running sends finish their current await; the journal is already durable. */
  close(): void;
  inFlightLamports(): bigint;
  /** The read door (moved here from the SDK's old stub, 2026-11-28): one JSON-RPC call, passed to this relayer's own
   *  RPC only if it is getMultipleAccounts with 1 to RELAY_READ_MAX_KEYS keys. Reviews over Tor use it. */
  rpc(body: string): Promise<{ status: number; body: string }>;
}

const TERMINAL = new Set(["done", "failed"]);

/** r3 D1 (pool 990df24): the job's own code when op 41 recorded the recipient as unpayable. */
export const RECIPIENT_UNPAYABLE_TEXT = "The recipient account cannot receive a payout (it is owned by the pool program). Nothing was paid and the note is unspent. The relayer took its stake back; this relayer will not try this note again.";

/**
 * Slots op 40 should leave op 41 before the session deadline (created slot + Config deadline; 750..9000, 9000 today).
 * 300 = two blockhash lifetimes (151 blocks each): one full send-and-re-sign window for op 40 and one for op 41. Below
 * it the relayer still finalizes (not finalizing forfeits the stake just the same, and leaves the note unspent just the
 * same, so trying is never worse) but raises DEADLINE_THIN. Once op 40 has landed, a waiting op 41 is retried until the
 * deadline instead of counting against maxWaits: a reclaim before op 41 lands forfeits the stake (pool 990df24).
 */
export const OP41_MARGIN_SLOTS = 300;

/** r29 improvement 2: the wait code while a job sits out its random start delay (no step signed yet). */
export const START_DELAY_CODE = RELAY_START_DELAY_CODE;
export const START_DELAY_TEXT = "Waiting a random time before the first step, so the payout is harder to link by its timing. Nothing is signed yet.";

/** Wait codes and refusals that are the relayer's own doing (not the recipient's): after its reclaim confirms and the
 *  nullifier is unspent, the same note may be uploaded again (r3 D7). */
const RELAYER_CAUSED = new Set(["RELAY_SEND_TIMEOUT", "RELAY_RPC", "FLOAT_SHORT", "PIN_EXPIRED", "NEXT_TREE_MISSING", "FEE_DEST", "NOT_ACTIVE_TREE"]); // reviewer r29 F1: payout routing waits

type StreamWait = { code: string; message: string };
function refuse(code: string, message: string, details: Record<string, unknown> = {}): never {
  throw new PoolError(code, message, null, details);
}

function publicValues(bin: Uint8Array): number[] {
  const v = new DataView(bin.buffer, bin.byteOffset, bin.byteLength);
  return Array.from({ length: 49 }, (_, i) => Number(v.getBigUint64(i * 8, true)));
}

/** A job's honest wait. In the queue (146, the float is fully reserved) it waits by time, from its first queued wait,
 *  up to maxQueueMs; transport uncertainty does not count; other waits count against maxWaits. */
export function waitVerdict(o: { code: string; attempts: number; queuedMs: number | null; now: number; maxWaits: number; maxQueueMs: number }) {
  // An unavailable RPC is uncertainty, including during reclaim; it never spends the refusal budget.
  if (o.code === "RELAY_RPC") return { fail: false, attempts: o.attempts, queuedMs: o.queuedMs };
  if (o.code === "FLOAT_SHORT") {
    const queuedMs = o.queuedMs ?? o.now;
    return { fail: o.now - queuedMs >= o.maxQueueMs, attempts: o.attempts, queuedMs };
  }
  return { fail: o.attempts + 1 >= o.maxWaits, attempts: o.attempts + 1, queuedMs: null };
}

export async function createRelayer(o: RelayerOptions): Promise<Relayer> {
  const { connection, journal } = o;
  const keypairs = o.keypairs?.length ? o.keypairs : o.keypair ? [o.keypair] : [];
  if (keypairs.length === 0) throw new PoolError("RELAY_CONFIG", "The relayer needs at least one fee-payer key.");
  // reviewer r29 F5: the rent wallet is never a hot key (config.ts checks this too; createRelayer may be called directly).
  if (o.rentKeypair && keypairs.some((k) => k.publicKey.equals(o.rentKeypair!.publicKey))) throw new PoolError("RELAY_CONFIG", "The rent wallet must be its own key, not one of the relayer hot keys.");
  const payer = keypairs[0]!.publicKey;
  const keys = new Map(keypairs.map((kp) => [kp.publicKey.toBase58(), {
    publicKey: kp.publicKey,
    report: reportKey(kp),
    signer: { publicKey: kp.publicKey, async signAllTransactions(txs) { for (const tx of txs) tx.partialSign(kp); return txs; } } as PoolSigner,
  }]));
  const keyOf = (session: SessionFile) => {
    const k = keys.get(session.payer);
    if (!k) throw new PoolError("RELAY_PAYER", "This job's fee payer is not one of this relayer's keys.");
    return k;
  };
  const now = o.now ?? Date.now;
  const maxActive = o.maxActive ?? 4;
  const maxDelayed = o.maxDelayed ?? 32;
  const random = o.random ?? (() => randomBytes(4).readUInt32BE(0) / 2 ** 32);
  const jitterLeft = new Map<string, number>(); // per job: what is left of RELAY_STEP_JITTER_BUDGET_MS
  const maxQueued = o.maxQueued ?? 4;
  const pollRate = o.pollRate ?? { perSec: 2, burst: 10 };
  if (![maxActive, maxQueued].every((n) => Number.isInteger(n) && n > 0)) throw new PoolError("RELAY_CONFIG", "Queue and concurrency limits must be positive integers.");
  // r29 reviewer P-4: whatever consumes onAlert gets the message redacted (no URL, query string or base58 key/signature).
  const alert = (a: { code: string; jobId?: string; message: string }) => o.onAlert?.({ ...a, message: redact(a.message) });
  // V7 7.8: open the next note tree from 60% fill, on a timer and before each admission.
  const treeOpener = createTreeOpener({ connection, programId: o.programId, rentKeypair: o.rentKeypair ?? null, onAlert: (a) => alert(a) });
  const treeOpenerMs = o.treeOpenerMs ?? TREE_OPENER_MS;
  const treeTimer = treeOpenerMs > 0 ? setInterval(() => { void treeOpener.crank(); }, treeOpenerMs) : null;
  treeTimer?.unref();
  const maxWaits = o.maxWaits ?? 10;
  const maxQueueMs = o.maxQueueMs ?? 15 * 60_000;
  const acceptSpends = o.acceptSpends ?? (o.cluster !== "mainnet-beta");
  const rentRefreshMs = o.rentRefreshMs ?? RENT_REFRESH_MS;
  const rentReadTimeoutMs = o.rentReadTimeoutMs ?? 5_000;
  if (!Number.isSafeInteger(rentReadTimeoutMs) || rentReadTimeoutMs <= 0) throw new PoolError("RELAY_CONFIG", "Rent read timeout must be a positive integer.");
  const initialRentRaw = await connection.getMinimumBalanceForRentExemption(33, "confirmed");
  if (typeof initialRentRaw !== "number" || !Number.isSafeInteger(initialRentRaw) || initialRentRaw <= 0) {
    throw new PoolError("RELAY_RPC", `Invalid initial record rent exemption: ${String(initialRentRaw)}`);
  }
  let recordRent = BigInt(initialRentRaw);
  let recordRentAt = now();
  let rentRefreshInFlight: Promise<bigint> | null = null;
  const getRecordRent = async (): Promise<bigint> => {
    if (now() - recordRentAt < rentRefreshMs) return recordRent;
    if (!rentRefreshInFlight) {
      rentRefreshInFlight = (async () => {
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          const v = await Promise.race([
            Promise.resolve().then(() => connection.getMinimumBalanceForRentExemption(33, "confirmed")),
            new Promise<null>((resolve) => { timer = setTimeout(() => resolve(null), rentReadTimeoutMs); }),
          ]);
          if (typeof v !== "number" || !Number.isSafeInteger(v) || v <= 0) return recordRent;
          recordRent = BigInt(v);
          recordRentAt = now();
          return recordRent;
        } catch {
          return recordRent;
        } finally {
          clearTimeout(timer);
          rentRefreshInFlight = null;
        }
      })();
    }
    return rentRefreshInFlight;
  };

  let contribution: bigint = PROGRAM_CHARGES.floatPerExitLamports;
  let contributionAt = 0;
  let contributionInFlight: Promise<{ lamports: bigint; fresh: boolean }> | null = null;
  const configKey = configPda(o.programId);
  const isContributionFresh = () => contributionAt > 0 && now() - contributionAt < rentRefreshMs;
  const getContribution = async (): Promise<{ lamports: bigint; fresh: boolean }> => {
    if (isContributionFresh()) return { lamports: contribution, fresh: true };
    if (typeof connection.getAccountInfo !== "function") return { lamports: contribution, fresh: false };
    if (!contributionInFlight) {
      contributionInFlight = (async () => {
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          const info = await Promise.race([
            Promise.resolve().then(() => connection.getAccountInfo(configKey, "confirmed")),
            new Promise<null>((resolve) => { timer = setTimeout(() => resolve(null), rentReadTimeoutMs); }),
          ]);
          if (info && info.owner.equals(o.programId) && info.data.length === CONFIG_BYTES && info.data[0] === 2) {
            contribution = new DataView(info.data.buffer, info.data.byteOffset, info.data.byteLength).getBigUint64(CONFIG_CONTRIB_OFF, true);
            contributionAt = now();
          }
          return { lamports: contribution, fresh: isContributionFresh() };
        } catch {
          return { lamports: contribution, fresh: isContributionFresh() };
        } finally {
          clearTimeout(timer);
          contributionInFlight = null;
        }
      })();
    }
    return contributionInFlight;
  };

  const jobs = new Map<string, Job>();
  /** Tombstones: the last job per nullifier. Kept after prune and across restarts (meta.json). */
  const byNullifier = new Map<string, JobMeta>();
  const byDigest = new Map<string, JobMeta>();
  // The journal loads in directory order: the newest job of a digest or nullifier decides. A pruned tombstone has no
  // time (createdMs 0, r29 reviewer P-5): against one, the job that keeps the note locked (no readmit) decides.
  const wins = (meta: JobMeta, old: JobMeta) => old.id === meta.id
    || (meta.createdMs === 0 || old.createdMs === 0 ? meta.readmit !== true || old.readmit === true : meta.createdMs >= old.createdMs);
  const tomb = (meta: JobMeta) => {
    const oldD = byDigest.get(meta.digest);
    if (!oldD || wins(meta, oldD)) byDigest.set(meta.digest, meta);
    const oldN = byNullifier.get(meta.nullifierHash);
    if (!oldN || wins(meta, oldN)) byNullifier.set(meta.nullifierHash, meta);
  };
  const admitting = new Map<string, string>();
  let queued = 0;
  let prechecking = 0;
  let verifying = 0;
  let closed = false;
  let gate: Promise<unknown> = Promise.resolve();
  const serial = <T>(f: () => Promise<T>): Promise<T> => { const p = gate.then(f); gate = p.catch(() => undefined); return p; };

  const active = () => [...jobs.values()].filter((j) => !TERMINAL.has(j.meta.state));
  const isDelayed = (j: Job) => j.meta.state === "waiting" && j.meta.code === START_DELAY_CODE;
  /** Jobs that hold a streaming slot: every live job except those still sitting out their start delay. */
  const busy = () => active().filter((j) => !isDelayed(j));
  const inFlight = (payerKey?: string) => active().filter((j) => payerKey === undefined || j.session.payer === payerKey).reduce((n, j) => n + BigInt(j.meta.outlay), 0n);

  const setMeta = (job: Job, patch: Partial<JobMeta>) => { job.meta = { ...job.meta, ...patch }; journal.saveMeta(job.meta); };

  const save = (job: Job) => (s: SessionFile) => {
    if (s.txs.some((t, i) => t.signature && !job.session.txs[i]?.signature)) setMeta(job, { attempts: 0 });
    journal.saveSession(job.meta.id, s);
    s.txs.forEach((t, i) => {
      if (t.sent && job.raws[i] !== t.sent.rawB64) { journal.appendStep(job.meta.id, i, t.sent.rawB64); job.raws[i] = t.sent.rawB64; }
    });
    job.session = s;
  };

  /** Steps that were broadcast and landed while the service was down: record them before reviewing again. */
  const reconcile = async (job: Job) => {
    const pending = job.session.txs.map((t, i) => ({ t, i })).filter(({ t }) => t.sent && !t.signature);
    if (pending.length === 0) return;
    const st = (await connection.getSignatureStatuses(pending.map(({ t }) => t.sent!.signature), { searchTransactionHistory: true })).value;
    let s = job.session;
    pending.forEach(({ t, i }, k) => {
      const x = st[k];
      if (x && !x.err && (x.confirmationStatus === "confirmed" || x.confirmationStatus === "finalized")) s = confirmTx(s, i, t.sent!.signature);
    });
    if (s !== job.session) save(job)(s);
  };

  const end = (job: Job, state: "done" | "failed", code?: string, message?: string, quiet = false, readmitAfterReclaim = false) => {
    // B-02: a failed job whose every step is unsigned and unsent left nothing that can land; the same note may be
    // uploaded again (a new proof after 164, or after the queue wait ran out; also a birth refused at step 0 by 193/195,
    // whose dead signature stream() cleared). Stored, so it survives prune and restart.
    // r3 D7: also a born job that failed by the relayer's own doing, once its reclaim confirmed and the nullifier is
    // unspent (runCleanup decides, from the code and the chain; never from "op 45 landed"). A recipient-caused ending
    // (recorded unpayable, any other program refusal) keeps the lock: the recipient is bound into the proof.
    const readmit = state === "failed" && (readmitAfterReclaim || job.session.txs.every((t) => !t.signature && !t.sent));
    setMeta(job, { state, endedMs: now(), readmit, ...(code ? { code } : {}), ...(message ? { message } : {}) });
    tomb(job.meta);
    // ROOT_MOVED is not the operator's to fix: the client proves again and uploads again.
    if (state === "failed" && code !== "ROOT_MOVED" && !quiet) alert({ code: code ?? "RELAY_FAILED", jobId: job.meta.id, message: message ?? "job failed" });
  };

  /** B-03: the relayer owns the reclaim of its own sessions. Op 45 is planned once and saved in the tombstone, then
   *  streamed like any step (same bytes on resume, transport errors retried). Only a born session gets one: before
   *  birth there is no stake and nothing fronted. */
  const born = (job: Job) => job.session.txs[0]!.signature !== null;
  const signedOp = (job: Job, op: number) => job.session.txs.some((t) => t.signature && t.ixs.some((ix) => ix.op === op));
  /** Paid by this session: nullifier status 2 naming this session (r3 D1). A confirmed op 41 is not this evidence any
   *  more: a recording op 41 confirms and pays nothing. Null when the chain could not be read. */
  const paid = async (job: Job): Promise<boolean | null> => {
    if (!signedOp(job, 41)) return false;
    try { return (await readPayoutState(connection, job.session)).paid; } catch { return null; }
  };
  const startCleanup = async (job: Job, code: string, message: string, quiet = false, relayerCaused = false) => {
    // A paid session closes with op 42 (op 45 is refused on it, guard 35). When the read failed the reclaim is planned
    // anyway: on a paid session the program refuses it and runCleanup ends the job, with nothing lost.
    if (!born(job) || (await paid(job)) === true) return end(job, "failed", code, message, quiet);
    const reclaim = { wave: 0, lane: 0, ixs: [recordIx("reclaim", reclaimIxFor(job.session))], signature: null, cuLimit: RELAY_CU[45]!, heapBytes: null, txVersion: "v1" as const, sent: null };
    setMeta(job, { attempts: 0, cleanup: { code, message, quiet, reclaim, relayerCaused } });
  };
  /** After a recorded-unpayable reclaim: the stake came back to the payer if the payer gained lamports in op 45
   *  (the stake, ~0.0477 SOL, less the 5,000 fee). Null when the transaction could not be read. */
  const stakeCameBack = async (signature: string, payerKey: string): Promise<boolean | null> => {
    try {
      const tx = await getV1Transaction(connection.rpcEndpoint, signature) as { meta?: { preBalances?: number[]; postBalances?: number[] }; transaction?: unknown } | null;
      const pre = tx?.meta?.preBalances?.[0], post = tx?.meta?.postBalances?.[0];
      void payerKey; // the fee payer is account 0, and the relayer's key pays its own reclaims
      return typeof pre === "number" && typeof post === "number" ? post > pre : null;
    } catch { return null; }
  };
  const runCleanup = async (job: Job): Promise<StreamWait | null> => {
    const c = job.meta.cleanup!;
    const one: SessionFile = { ...job.session, txs: [c.reclaim] };
    let r: Awaited<ReturnType<typeof stream>>;
    try {
      r = await stream({ connection, session: one, keypair: keypairs.find((k) => k.publicKey.toBase58() === job.session.payer)!, noRaceCheck: true,
        save: (s) => setMeta(job, { cleanup: { ...c, reclaim: s.txs[0]! } }), closed: () => closed, pollMs: o.pollMs, stepMs: o.stepMs });
    } catch (e) {
      if (!(e instanceof PoolError)) return { code: "RELAY_RPC", message: "The relayer's RPC did not answer; the reclaim resumes." };
      end(job, "failed", "RECLAIM_FAILED", `${c.code}: ${c.message} The reclaim (op 45) was refused: ${e.message}`);
      return null;
    }
    if (r.end === "done") {
      const sig = r.session.txs[0]!.signature!;
      // Both recorded endings return the stake at op 45 (lifecycle.rs stake_fate): check that it came back.
      if (c.code === "RECIPIENT_UNPAYABLE" || c.code === "PAUSE_REFUSED") {
        const back = await stakeCameBack(sig, job.session.payer);
        if (back !== true) {
          end(job, "failed", "STAKE_NOT_RETURNED", `${c.message} The reclaim landed (${sig}) but ${back === false ? "the stake did not come back to the relayer" : "its balances could not be read"}; check it by hand.`);
          return null;
        }
      }
      let again = false;
      if (c.relayerCaused) { try { again = !(await readPayoutState(connection, job.session)).spent; } catch { again = false; } }
      end(job, "failed", c.code, c.message, c.quiet, again);
    }
    return r.end === "wait" ? r : null;
  };

  /** Op 40 landed and op 41 has not, and the deadline has not passed (unreadable chain: assume open; the program refuses a
   *  late op 41 with PIN_EXPIRED, which ends the wait). */
  const payoutWindowOpen = async (job: Job) => {
    if (!signedOp(job, 40) || signedOp(job, 41)) return false;
    try { const left = (await readPayoutState(connection, job.session)).slotsLeft; return left === null || left > 0; } catch { return true; }
  };
  /** Checked by stream() before it signs new rows. Before op 42: the note must be paid by this session; a recorded
   *  unpayable ends the stream (no op 42; op 45 at once). Before op 40: warn when the deadline leaves op 41 too little. */
  const signGate = (job: Job) => async (s: SessionFile, fresh: number[]) => {
    const ops = new Set(fresh.flatMap((i) => s.txs[i]!.ixs.map((ix) => ix.op)));
    if (!ops.has(40) && !ops.has(42)) return null;
    const st = await readPayoutState(connection, s);
    if (ops.has(42) && !st.paid) {
      if (st.unpayable) return { session: s, end: "unpayable" as const };
      // V7 B2: the entry pause refused this top-up at op 41 (final); the cleanup's op 45 returns the stake.
      if (st.pauseRefused) throw new PoolError("PAUSE_REFUSED", "The pool was paused when this top-up's payment (op 41) ran: nothing was paid and this session can never pay. Nothing more is signed and the stake is reclaimed to the payer.");
      throw new PoolError("NOT_PAID_HERE", "The payout (op 41) confirmed but this session did not pay the note; nothing more is signed and the stake is reclaimed.");
    }
    if (ops.has(40) && st.slotsLeft !== null && st.slotsLeft < OP41_MARGIN_SLOTS) {
      alert({ code: "DEADLINE_THIN", jobId: job.meta.id, message: `Finalizing (op 40) with ${st.slotsLeft} slots before the session deadline (margin ${OP41_MARGIN_SLOTS}); op 41 may not land in time.` });
    }
    return null;
  };

  /** Step jitter for one job: uniform 0..RELAY_STEP_JITTER_MAX_MS per wave, all of it within RELAY_STEP_JITTER_BUDGET_MS. */
  const jitterOf = (id: string) => () => {
    const left = jitterLeft.get(id) ?? RELAY_STEP_JITTER_BUDGET_MS;
    const ms = Math.min(left, Math.floor(random() * RELAY_STEP_JITTER_MAX_MS));
    jitterLeft.set(id, left - ms);
    return ms;
  };
  const run = (job: Job) => {
    if (job.running || closed || TERMINAL.has(job.meta.state)) return;
    // r29 improvement 2: a job sitting out its start delay runs when the delay is over (also after a restart).
    if (job.meta.startAtMs !== undefined && now() < job.meta.startAtMs) {
      if (!job.retry) job.retry = setTimeout(() => { job.retry = null; run(job); }, job.meta.startAtMs - now());
      return;
    }
    if (isDelayed(job)) setMeta(job, { state: "queued", code: undefined, message: undefined });
    if ([...jobs.values()].filter((j) => j.running).length >= maxActive) return;
    job.running = true;
    job.retry = null;
    setMeta(job, { state: "streaming" });
    job.run = (async () => {
      let again: number | null = null;
      const wait = (w: StreamWait) => {
        const v = waitVerdict({ code: w.code, attempts: job.meta.attempts, queuedMs: job.queuedMs ?? null, now: now(), maxWaits, maxQueueMs });
        job.queuedMs = v.queuedMs;
        if (v.fail) return false;
        setMeta(job, { state: "waiting", attempts: v.attempts, code: w.code, message: w.message });
        again = o.retryMs ?? (w.code === "FLOAT_SHORT" ? 5_000 : 30_000);
        return true;
      };
      try {
        if (job.meta.cleanup) {
          const w = await runCleanup(job);
          if (w && !wait(w)) end(job, "failed", "RECLAIM_FAILED", `${job.meta.cleanup.code}: the reclaim (op 45) did not land: ${w.message}`);
          return;
        }
        let r: Awaited<ReturnType<typeof stream>>;
        try {
          await reconcile(job);
          r = await stream({ connection, session: job.session, keypair: keypairs.find((k) => k.publicKey.toBase58() === job.session.payer)!, save: save(job), closed: () => closed, pollMs: o.pollMs, stepMs: o.stepMs, gate: signGate(job), openNextTree: () => treeOpener.ensure(), reroute: true, ...(job.meta.jitter ? { jitter: jitterOf(job.meta.id), ...(o.sleep ? { sleep: o.sleep } : {}) } : {}) });
        } catch (e) {
          if (e instanceof PoolError) throw e;
          // B-02: the RPC threw outside a step (reconcile). Not a verdict: wait and resume the same bytes.
          r = { session: job.session, end: "wait", code: "RELAY_RPC", message: "The relayer's RPC did not answer; the job resumes." };
        }
        job.session = r.session;
        if (r.end === "done") end(job, "done");
        else if (r.end === "wait") {
          if (await payoutWindowOpen(job)) {
            // Op 40 landed, op 41 has not: retry it until the deadline (OP41_MARGIN_SLOTS); a reclaim now forfeits.
            setMeta(job, { state: "waiting", code: r.code, message: r.message });
            again = o.retryMs ?? 30_000;
          } else if (!wait(r)) await startCleanup(job, r.code, r.message, false, true);
        } else if (r.end === "lost") {
          const e = lostRaceError(r.race);
          // An attached loser born before the payout gets its stake back: not the operator's to fix.
          await startCleanup(job, e.code, e.message, r.race.stakeBack);
        } else if (r.end === "unpayable") {
          // r3 D1: the recipient's doing, not the operator's: no alert, and the lock on this note stays (D7).
          await startCleanup(job, "RECIPIENT_UNPAYABLE", RECIPIENT_UNPAYABLE_TEXT, true);
        }
      } catch (e) {
        const code = e instanceof PoolError ? e.code : "RELAY_FAILED";
        await startCleanup(job, code, e instanceof Error ? e.message : "The relayer stopped this job.", false, RELAYER_CAUSED.has(code));
      } finally {
        job.running = false;
        if (again !== null && !closed) job.retry = setTimeout(() => { job.retry = null; run(job); }, again);
        // A waiting job runs when its timer has fired (retry null), also if it found every slot busy then; a cleanup
        // just planned (meta.cleanup, retry null) runs here at once.
        if (!closed) for (const next of jobs.values()) if (!TERMINAL.has(next.meta.state) && next.retry === null) run(next);
      }
    })();
  };

  const register = (meta: JobMeta, session: SessionFile, raws: (string | null)[]): Job => {
    const job: Job = { meta, session, raws, running: false, bucket: { tokens: pollRate.burst, at: now() }, retry: null, run: null };
    jobs.set(meta.id, job);
    tomb(meta);
    return job;
  };

  // Resume from the journal: every acknowledged job that has not ended runs again from its saved signed steps.
  for (const loaded of journal.load()) {
    const { session, steps } = loaded;
    let meta = loaded.meta;
    // Recover frozen journals terminalized solely by unavailable RPC / unconfirmed cleanup.
    // A landed reclaim refusal has its dead `sent` cleared and is not retried here.
    if (meta.state === "failed" && session && session.txs.some((t) => t.sent || t.signature)
      && (meta.code === "RELAY_RPC" || (meta.code === "RECLAIM_FAILED" && meta.cleanup && !meta.cleanup.reclaim.signature
        && (meta.cleanup.reclaim.sent || meta.message?.includes("did not land:"))))) {
      meta = { ...meta, state: "waiting", attempts: 0, endedMs: null, readmit: false };
      journal.saveMeta(meta);
    }
    if (TERMINAL.has(meta.state)) {
      if (meta.endedMs !== null && now() - meta.endedMs > RETENTION_MS) { journal.prune(meta.id); meta = tombstoneOf(meta); }
      tomb(meta);
      if (session) register(meta, session, session.txs.map((_, i) => steps.get(i) ?? null));
      continue;
    }
    if (!session) { tomb(meta); continue; }
    const stored = session.txs.flatMap((tx) => tx.ixs);
    if (stored.filter((ix) => ix.op === 24).length !== 42 || stored.filter((ix) => ix.op === 25).length !== 5 || stored.some((ix) => ![24, 25, 30, 31, 32, 33, 34, 35, 36, 37, 39, 40, 41, 42, 43, 46].includes(ix.op) || (ix.op === 43 && Buffer.from(ix.dataB64, "base64")[33] === 4))) {
      throw new PoolError("RELAY_JOURNAL_ABI", "This journal contains an incompatible plan; no jobs were started. Use a fresh Freeze 2 journal.");
    }
    // reviewer r29 F5: a resumed job is this relayer's, for this program, and its saved plan and reclaim are the ones it
    // admitted; anything else stops the start (a job whose payer key is gone would retry forever).
    const reclaimOk = !meta.cleanup || JSON.stringify(meta.cleanup.reclaim.ixs) === JSON.stringify([recordIx("reclaim", reclaimIxFor(session))]);
    if (session.programId !== o.programId.toBase58() || !keys.has(session.payer) || planDigest(session) !== meta.digest || !reclaimOk) {
      throw new PoolError("RELAY_JOURNAL", `Job ${meta.id.slice(0, 8)} in the journal is not for this program, this relayer's keys or its admitted plan; no jobs were started.`);
    }
    register(meta, session, session.txs.map((_, i) => steps.get(i) ?? null));
  }
  for (const job of jobs.values()) run(job);

  // Drop the recipient-naming files of ended jobs after RETENTION_MS; keep the tombstone for de-duplication.
  const pruner = setInterval(() => {
    for (const j of jobs.values()) {
      if (TERMINAL.has(j.meta.state) && j.meta.endedMs !== null && now() - j.meta.endedMs > RETENTION_MS && (!j.archivedUntil || now() >= j.archivedUntil)) { journal.prune(j.meta.id); jobs.delete(j.meta.id); tomb(tombstoneOf(j.meta)); }
    }
  }, 5 * 60_000);
  pruner.unref();

  const submit = async (body: Uint8Array): Promise<{ jobId: string }> => {
    const u = unpadUpload(body);
    // Rebuild and identify the exact logical upload before mutable operator admission settings.
    const session = buildRelayPlan({
      programId: new PublicKey(u.programId), payer: new PublicKey(u.relayer), recipient: new PublicKey(u.recipient), kind: u.kind,
      publicBin: u.publicBin, setupInput: u.setupInput, queries: u.queries, routing: uploadRouting(u),
    });
    const digestMatches = planDigest(session) === u.planDigest;
    const nf = session.nullifierHashHex;
    const prior = byDigest.get(u.planDigest) ?? byNullifier.get(nf);
    const known = prior && !(prior.state === "failed" && prior.readmit === true && (!prior.cleanup || prior.cleanup.relayerCaused === true) && prior.digest !== u.planDigest) ? prior : undefined;
    if (digestMatches && known !== undefined) {
      const same = known.digest === u.planDigest;
      // A pruned tombstone can be followed again without persisting recipient data past retention.
      if (same && !jobs.has(known.id)) {
        const restored = register(known, session, session.txs.map(() => null));
        restored.archived = true;
        restored.archivedUntil = now() + RETENTION_MS;
      }
      refuse("RELAY_DUPLICATE", "This note already has a job at this relayer. Nothing new was started.", same ? { jobId: known.id, planDigest: u.planDigest } : { planDigest: known.digest });
    }
    if (digestMatches && admitting.has(nf)) refuse("RELAY_DUPLICATE", "Admission is pending; retry the identical upload.", { planDigest: admitting.get(nf), retryAfterMs: 100 });
    if (closed) refuse("RELAY_CLOSED", "The relayer is shutting down. Try again shortly.");
    if (!acceptSpends) refuse("SPEND_OFF", "Spends are off on this cluster.");
    if (u.kind === "transfer" && !o.allowTransfers) refuse("RELAY_KIND", "Fee-only transfers are disabled by this operator.");
    if (u.kind !== "withdraw" && u.kind !== "transfer") refuse("RELAY_KIND", "The relayer streams withdraws and private transfers only.");
    if (u.programId !== o.programId.toBase58()) refuse("RELAY_PROGRAM", "This relayer serves another pool program.");
    if (!keys.has(u.relayer)) refuse("RELAY_PAYER", "The plan names another relayer as fee payer.");
    if (!digestMatches) refuse("RELAY_PLAN_MISMATCH", "The upload does not rebuild into the plan the client reviewed.");
    const statement = uploadStatement(u.publicBin, u.setupInput);
    if (busy().length >= maxActive) refuse("RELAY_BUSY", "The relayer is streaming as many jobs as it runs at once. Try again in a minute; nothing was sent.", { retryAfterMs: 60_000 });
    if (queued >= maxQueued) refuse("RELAY_BUSY", "The relayer is checking other proofs. Try again in a minute; nothing was sent.", { retryAfterMs: 60_000 });
    if (prechecking >= maxQueued) refuse("RELAY_BUSY", "Admission checks are busy; retry shortly.");
    admitting.set(nf, u.planDigest);
    prechecking++;
    try { await precheck(connection, session, statement, await getRecordRent(), { ...(o.probeTimeoutMs !== undefined ? { probeTimeoutMs: o.probeTimeoutMs } : {}), openNextTree: () => treeOpener.ensure() }); }
    catch (e) { admitting.delete(nf); throw e; }
    finally { prechecking--; }
    // Recheck after asynchronous prechecks: concurrent arrivals cannot overfill the global queue.
    if (queued >= maxQueued) { admitting.delete(nf); refuse("RELAY_BUSY", "Verifier queue is full; retry shortly."); }
    queued++;
    let job: Job;
    try {
      job = await serial(async () => {
        verifying++;
        let checked;
        try { checked = await o.verify({ programId: o.programId, setupInput: u.setupInput, queries: u.queries }); }
        finally { verifying--; }
        const claimed = publicValues(u.publicBin);
        if (checked.public.length !== 49 || checked.public.some((v, i) => v !== claimed[i])) refuse("RELAY_PUBLIC_MISMATCH", "The proof's public values are not the ones in the upload.");
        // Chain state can change while queued; check again before any funds are committed.
        const review = await precheck(connection, session, statement, await getRecordRent(), { ...(o.probeTimeoutMs !== undefined ? { probeTimeoutMs: o.probeTimeoutMs } : {}), openNextTree: () => treeOpener.ensure() });
        const outlay = review.outlay;
        const lim = checkHotWallet({ balance: review.balance, outlay, inFlight: inFlight(session.payer) });
        if (lim) refuse(lim.code, lim.message);
        if (busy().length >= maxActive) refuse("RELAY_BUSY", "The relayer is streaming as many jobs as it runs at once. Try again in a minute; nothing was sent.", { retryAfterMs: 60_000 });
        const level = u.level ?? "low";
        const delayMs = Math.floor(random() * RELAY_START_DELAY_MAX_MS[level]);
        if (delayMs > 0 && active().filter(isDelayed).length >= maxDelayed) refuse("RELAY_BUSY", "The relayer is holding as many delayed starts as it keeps at once. Try again in a few minutes; nothing was sent.", { retryAfterMs: 60_000 });
        const meta: JobMeta = {
          v: 1, id: randomBytes(16).toString("hex"), digest: u.planDigest, nullifierHash: nf, state: delayMs > 0 ? "waiting" : "queued",
          outlay: outlay.toString(), attempts: 0, createdMs: now(), endedMs: null,
          ...(delayMs > 0 ? { startAtMs: now() + delayMs, code: START_DELAY_CODE, message: START_DELAY_TEXT } : {}),
          ...(level !== "low" ? { jitter: true } : {}),
        };
        journal.create(meta, session);
        return register(meta, session, session.txs.map(() => null));
      });
    } finally { admitting.delete(nf); queued--; }
    run(job);
    return { jobId: job.meta.id };
  };

  // R10-F2-L1: unknown ids share one bucket (no per-caller key: no IP is ever read), charged before RELAY_NO_JOB, so
  // misses are never free reads. Known jobs keep their own bucket and are not slowed by misses.
  const missBucket = { tokens: pollRate.burst, at: now() };
  const take = (b: { tokens: number; at: number }, what: string) => {
    const t = now();
    b.tokens = Math.min(pollRate.burst, b.tokens + ((t - b.at) / 1000) * pollRate.perSec);
    b.at = t;
    if (b.tokens < 1) refuse("RELAY_SLOW_DOWN", `Too many status reads for ${what}.`, { retryAfterMs: Math.ceil(1000 / pollRate.perSec) });
    b.tokens -= 1;
  };
  const status = (jobId: string): SignedStatus => {
    const job = jobs.get(jobId);
    if (!job) {
      take(missBucket, "unknown jobs");
      refuse("RELAY_NO_JOB", "The relayer has no such job.");
    }
    take(job.bucket, "this job");
    const m = job.meta;
    const archivedFailed = Boolean(job.archived && m.state === "failed" && m.readmit === true);
    const st: RelayStatus = {
      state: job.archived ? (archivedFailed ? "failed" : "waiting") : m.state,
      steps: job.session.txs.map((tx, i) => (job.raws[i] ? { rawB64: job.raws[i]!, landed: tx.signature !== null } : null)),
      ...(m.state === "waiting" || m.state === "failed" ? { ...(m.code ? { code: m.code } : {}), ...(m.message ? { message: m.message } : {}) } : {}),
      ...(m.state === "waiting" ? { retryAfterMs: m.code === "FLOAT_SHORT" ? 5_000 : m.code === START_DELAY_CODE && m.startAtMs !== undefined ? Math.min(30_000, Math.max(1_000, m.startAtMs - now())) : 30_000 } : {}),
      ...(job.archived && !archivedFailed ? { code: "RELAY_ARCHIVED", message: "The terminal job was pruned. Check finalized spend recovery with the saved file.", retryAfterMs: 30_000 } : {}),
    };
    const k = keyOf(job.session);
    return signStatus(k.report, k.publicKey, jobId, st);
  };

  // relayer2 L3: one token bucket for the whole read door, a deadline, a cap on the answer and its own RPC key.
  const readRate = o.readRate ?? { perSec: 10, burst: 60 };
  const readNow = o.now ?? Date.now;
  let readTokens = readRate.burst, readAt = readNow();
  const readEndpoint = (o.readConnection ?? connection).rpcEndpoint;
  const rpcReply = (status: number, code: string, message: string, extra: Record<string, unknown> = {}) => ({ status, body: JSON.stringify({ code, message, ...extra }) });
  const rpc = async (body: string) => {
    const t = readNow();
    readTokens = Math.min(readRate.burst, readTokens + ((t - readAt) / 1000) * readRate.perSec);
    readAt = t;
    if (readTokens < 1) return rpcReply(429, "RELAY_SLOW_DOWN", "Too many relay RPC reads. Try again shortly.", { retryAfterMs: Math.ceil(((1 - readTokens) / readRate.perSec) * 1000) });
    readTokens -= 1;
    const check = validateRelayRpcRequest(body);
    if (!check.ok) return rpcReply(check.status, check.code, check.message);
    // relayer2 L4: send the object that was checked (JSON.parse keeps the last of duplicate keys), never the raw text.
    const checked = JSON.stringify(JSON.parse(body));
    try {
      const r = await fetch(readEndpoint, { method: "POST", headers: { "content-type": "application/json" }, body: checked, redirect: "error", signal: AbortSignal.timeout(o.readTimeoutMs ?? 10_000) });
      const reader = r.body?.getReader();
      const parts: Uint8Array[] = [];
      let n = 0;
      for (;;) {
        const { done, value } = reader ? await reader.read() : { done: true, value: undefined };
        if (done || !value) break;
        n += value.length;
        if (n > RELAY_READ_ANSWER_MAX_BYTES) { await reader!.cancel(); return rpcReply(502, "RELAY_RPC", "The read answer is larger than the read door carries."); }
        parts.push(value);
      }
      return { status: r.status, body: Buffer.concat(parts).toString("utf8") };
    } catch (e) {
      return (e as { name?: string }).name === "TimeoutError" ? rpcReply(504, "RELAY_RPC", "The read did not finish in time.") : rpcReply(502, "RELAY_RPC", "The read could not be made.");
    }
  };

  return {
    submit, status, rpc,
    info: async () => {
      const [liveRent, liveContrib] = await Promise.all([getRecordRent(), getContribution()]);
      return {
        relayer: payer.toBase58(), relayers: [...keys.keys()], programId: o.programId.toBase58(), kinds: o.allowTransfers ? ["withdraw", "transfer"] : ["withdraw"],
        acceptSpends,
        recordRentLamports: liveRent.toString(),
        floatPerExitLamports: liveContrib.lamports.toString(),
        floatPerExitFresh: liveContrib.fresh, programCharges: PROGRAM_CHARGES.programCharges,
        perExitMaxLamports: PER_EXIT_MAX_LAMPORTS.toString(),
        queryMode: "capped", uploadParts: 47, poolCommit: PIN_POOL_COMMIT,
        capacity: { queued, verifying, prechecking, streaming: [...jobs.values()].filter((j) => j.running).length, maxQueued, maxActive },
      };
    },
    idle: async (jobId) => { for (;;) { const j = jobs.get(jobId); if (!j) return; await j.run; if (closed || TERMINAL.has(j.meta.state)) return; await new Promise((r) => setTimeout(r, 50)); } },
    close: () => { closed = true; clearInterval(pruner); if (treeTimer) clearInterval(treeTimer); for (const j of jobs.values()) if (j.retry) clearTimeout(j.retry); },
    inFlightLamports: inFlight,
  };
}

/** HTTP admission errors shared by the daemon door and in-process transport tests. */
export function relayErrorStatus(e: unknown): number {
  const code = e instanceof PoolError ? e.code : "RELAY_BAD_REQUEST";
  return code === "RELAY_NO_JOB" ? 404 : code === "RELAY_SLOW_DOWN" ? 429
    : code === "RELAY_BUSY" || code === "RELAY_RPC" || code === "SPEND_OFF" || code === "RELAY_CLOSED" ? 503
    : code === "RELAY_DUPLICATE" ? 409 : e instanceof PoolError ? 400 : 500;
}

/**
 * The HTTP door: POST /v1/jobs (the bucket), GET /v1/jobs/<id>, GET /v1/info, POST /v1/rpc (the read door). 127.0.0.1 only; the onion service
 * forwards to it. It never reads the peer address or any forwarding header, writes no request log, and closes
 * every connection after one reply.
 */
export function serveRelayer(relayer: Relayer, o: { host?: string; port?: number } = {}): Promise<{ server: Server; port: number }> {
  const host = o.host ?? "127.0.0.1";
  if (host !== "127.0.0.1") throw new PoolError("RELAY_BIND", "The relayer binds 127.0.0.1 only. The onion service fronts it.");
  const server = createServer((req, res) => {
    // reviewer r29 relayer2 H1: whatever a request carries (a `GET //` makes new URL throw), it ends as a 400 for that
    // request, never an exception that takes the relayer down.
    try { handle(req, res); } catch {
      try { if (!res.headersSent) res.writeHead(400, { "content-type": "application/json", "cache-control": "no-store", connection: "close", "referrer-policy": "no-referrer" }); res.end(JSON.stringify({ code: "RELAY_BAD_REQUEST", message: "bad request" })); } catch { res.destroy(); }
    }
  });
  function handle(req: IncomingMessage, res: ServerResponse): void {
    const reply = (code: number, body: unknown) => {
      res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store", connection: "close", "referrer-policy": "no-referrer" });
      res.end(JSON.stringify(body));
    };
    const fail = (e: unknown) => {
      const code = e instanceof PoolError ? e.code : "RELAY_BAD_REQUEST";
      const http = relayErrorStatus(e);
      const details = e instanceof PoolError ? e.details : {};
      reply(http, { code, message: e instanceof PoolError ? e.message : "bad request", ...(typeof details.jobId === "string" ? { jobId: details.jobId } : {}), ...(typeof details.planDigest === "string" ? { planDigest: details.planDigest } : {}), ...(typeof details.retryAfterMs === "number" ? { retryAfterMs: details.retryAfterMs } : {}), ...(typeof details.minExitLamports === "string" ? { minExitLamports: details.minExitLamports } : {}) });
    };
    const url = new URL(req.url ?? "/", "http://relay.invalid");
    if (req.method === "POST" && url.pathname === "/v1/jobs") {
      const chunks: Buffer[] = [];
      let n = 0;
      let over = false;
      req.on("data", (c: Buffer) => { n += c.length; if (n > RELAY_BUCKET_BYTES) { over = true; return; } chunks.push(c); });
      req.on("end", () => {
        if (over) return reply(413, { code: "RELAY_BAD_UPLOAD", message: "The upload is larger than one relay bucket." });
        relayer.submit(new Uint8Array(Buffer.concat(chunks))).then((r) => reply(200, r), fail);
      });
      return;
    }
    if (req.method === "GET" && url.pathname === "/v1/info") { relayer.info().then((r) => reply(200, r), fail); return; }
    if (req.method === "POST" && url.pathname === "/v1/rpc") {
      const chunks: Buffer[] = [];
      let n = 0;
      let over = false;
      req.on("data", (c: Buffer) => { n += c.length; if (n > RELAY_RPC_MAX_BYTES) { over = true; return; } chunks.push(c); });
      req.on("end", () => {
        if (over) return reply(413, { code: "RELAY_BAD_REQUEST", message: "A read is at most 64 KiB." });
        relayer.rpc(Buffer.concat(chunks).toString("utf8")).then((r) => {
          res.writeHead(r.status, { "content-type": "application/json", "cache-control": "no-store", connection: "close", "referrer-policy": "no-referrer" });
          res.end(r.body);
        }, fail);
      });
      return;
    }
    const m = /^\/v1\/jobs\/([0-9a-f]{32})$/.exec(url.pathname);
    if (req.method === "GET" && m) { try { reply(200, relayer.status(m[1]!)); } catch (e) { fail(e); } return; }
    reply(404, { code: "RELAY_NOT_FOUND", message: "not found" });
  }
  server.headersTimeout = 10_000;
  server.requestTimeout = 60_000;
  server.maxHeadersCount = 32;
  server.maxConnections = 32;
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(o.port ?? 0, host, () => {
      const a = server.address();
      resolve({ server, port: typeof a === "object" && a ? a.port : (o.port ?? 0) });
    });
  });
}
