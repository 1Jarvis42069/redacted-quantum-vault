import { Connection, PublicKey, SystemProgram, TransactionMessage, VersionedTransaction } from "@solana/web3.js";
import {
  PoolError, DESTINATION_BELOW_RENT_TEXT, DESTINATION_IS_NULLIFIER_TEXT, DESTINATION_RESERVED_TEXT, DESTINATION_UNWRITABLE_TEXT,
  MAX_LIFECYCLE_PDA_EXTRA_TRIES, RELAY_CU_BUDGET_TEXT,
  isReservedAccountKey, lifecyclePdaExtraTries, poolPda, configPda, floatPda, notetreePda, nullifierPda, readNoteTree, rootInRing, digestBytes,
  readFeeDestination, readPool, sessionRouting,
  type PublicStatement, type SessionFile,
} from "@redacted-usd/pool-sdk";
import { birthOk, charged, classify, txCap } from "./charges.ts";

const SYSVAR_OWNER = new PublicKey("Sysvar1111111111111111111111111111111111111");

/** B5-L2: timeout for the admission simulate probe so a hung RPC cannot stall admission or `serial`. */
export const PROBE_TIMEOUT_MS = 10_000;
export const RELAY_RPC_TEXT = "The relayer's RPC check timed out or failed; nothing was sent, try again.";

export interface PrecheckOptions {
  probeTimeoutMs?: number;
  /** V7 7.8: open the next note tree (tree-opener.ts) when the active tree is at 60% or more with none open, so this
   *  job's op 41 never meets the last slot without one (Custom 194). */
  openNextTree?(): Promise<unknown>;
}

/** Slots kept free for appends that land while an admitted job streams (other jobs' payouts, deposits). */
export const TREE_WAIT_MARGIN = 64;
export const TREE_WAIT_TEXT = "The pool's note tree is full and the next one is not open yet; nothing was sent. Try again in a few minutes.";

/** True only when a simulated System transfer failed because the simulated payer lacked lamports. */
function isPayerInsufficientFunds(err: unknown, logs?: string[] | null): boolean {
  if (err === "AccountNotFound" || err === "InsufficientFundsForFee") return true;
  if (err && typeof err === "object") {
    const obj = err as Record<string, unknown>;
    if (obj.InsufficientFundsForRent && typeof obj.InsufficientFundsForRent === "object") {
      return (obj.InsufficientFundsForRent as Record<string, unknown>).account_index === 0;
    }
    if (Array.isArray(obj.InstructionError) && obj.InstructionError.length === 2 && obj.InstructionError[0] === 0) {
      const inner = obj.InstructionError[1];
      if (inner && typeof inner === "object" && (inner as Record<string, unknown>).Custom === 1) {
        return !logs || logs.length === 0 || logs.some((l) => l.includes("insufficient lamports"));
      }
    }
  }
  return false;
}

/**
 * Dynamic writability probe (no send): simulates a System transfer from the relayer payer to the recipient
 * with `replaceRecentBlockhash: true`. Catches runtime-reserved or otherwise unwritable keys not yet in the
 * pinned list. Uses 1 lamport when the recipient already exists, or `rent0` when absent so a fresh writable
 * destination does not trip post-tx `InsufficientFundsForRent` on account_index 1.
 */
async function probeRecipientWritable(
  connection: Connection,
  payer: PublicKey,
  recipient: PublicKey,
  lamports: number,
  timeoutMs = PROBE_TIMEOUT_MS,
): Promise<void> {
  const msg = new TransactionMessage({
    payerKey: payer,
    recentBlockhash: PublicKey.default.toBase58(),
    instructions: [SystemProgram.transfer({ fromPubkey: payer, toPubkey: recipient, lamports })],
  }).compileToLegacyMessage();
  let timer: NodeJS.Timeout | undefined;
  let sim;
  try {
    const simP = connection.simulateTransaction(new VersionedTransaction(msg), {
      sigVerify: false,
      replaceRecentBlockhash: true,
      commitment: "confirmed",
    });
    simP.catch(() => {});
    const timeoutP = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new PoolError("RELAY_RPC", RELAY_RPC_TEXT)), timeoutMs);
    });
    sim = await Promise.race([simP, timeoutP]);
  } catch (e) {
    if (e instanceof PoolError) throw e;
    throw new PoolError("RELAY_RPC", RELAY_RPC_TEXT);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
  if (sim.value.err !== null && !isPayerInsufficientFunds(sim.value.err, sim.value.logs)) {
    throw new PoolError("DESTINATION_UNWRITABLE", DESTINATION_UNWRITABLE_TEXT, null, { err: sim.value.err });
  }
}

/** Bounded, read-only chain check. Values come from the setup input; no verifier process or queue entry yet. */
export async function precheck(connection: Connection, session: SessionFile, st: PublicStatement, rent33: bigint, opts?: PrecheckOptions) {
  const program = new PublicKey(session.programId), payer = new PublicKey(session.payer), recipient = new PublicKey(st.recipient);
  const pool = poolPda(program), float = floatPda(program);
  const digest = Buffer.from(session.digestHex, "hex");
  const nfhash = Buffer.from(session.nullifierHashHex, "hex");
  const nullifierKey = nullifierPda(program, pool, nfhash).key;
  const no = (code: string, message: string): never => { throw new PoolError(code, message); };
  // B5-M1: op 41 derives session, stake ("query"), and nullifier PDAs via find_program_address (1,500 CU/try).
  // Gate r5 worst D0 is 1,329,748 CU vs 1,400,000 CU ceiling (70,252 CU spare = 46 tries); cap at 40 tries (1,389,748 CU).
  const pdaTries = lifecyclePdaExtraTries(program, payer, digest, nfhash);
  if (pdaTries.total > MAX_LIFECYCLE_PDA_EXTRA_TRIES) {
    no("RELAY_CU_BUDGET", RELAY_CU_BUDGET_TEXT);
  }
  // V7 7.7 / 7.8: the plan names the note's own tree (birth, finalize), Pool.active (payout) and Config's fee wallet.
  const routing = sessionRouting(session);
  const noteTree = routing.noteTree ?? 0, planActive = routing.activeTree ?? 0;
  const [cfg, tree, nf, dest, poolInfo, floatInfo, payerInfo, activeInfo] = await connection.getMultipleAccountsInfo([
    configPda(program), notetreePda(program, noteTree), nullifierKey, recipient, pool, float, payer, notetreePda(program, planActive),
  ], "confirmed");
  if (!cfg || !tree || !poolInfo || !floatInfo || !activeInfo || ![cfg, tree, poolInfo, floatInfo, activeInfo].every((a) => a.owner.equals(program))) no("POOL_NOT_FOUND", "Pool accounts missing or have the wrong owner.");
  if (cfg!.data.length !== 256 || cfg!.data[0] !== 2 || cfg!.data[72] !== 4 || cfg!.data[73] !== 42 || cfg!.data.readUInt16LE(74) !== 0) no("RELAY_SUITE", "Expected Config v2, suite 4, 42 queries, no cache.");
  const noteView = readNoteTree(tree!.data);
  if (noteView.id !== noteTree) no("POOL_NOT_FOUND", `The account at note tree ${noteTree}'s address says it is tree ${noteView.id}.`);
  if (!rootInRing(noteView, digestBytes(st.root))) no("ROOT_MOVED", "The proof root is no longer in the ring.");
  const liveActive = readPool(new Uint8Array(poolInfo!.data)).activeTree, liveFee = readFeeDestination(new Uint8Array(cfg!.data));
  const planFee = routing.feeWallet ?? null;
  if (liveActive !== planActive || (liveFee === null) !== (planFee === null) || (liveFee && !liveFee.equals(planFee!))) {
    no("TREE_ROUTING_STALE", `The pool's active tree is ${liveActive} and its fee wallet is ${liveFee?.toBase58() ?? "none"}; the plan names tree ${planActive} and ${planFee?.toBase58() ?? "none"}. Plan again with the current pool; nothing was sent.`);
  }
  // The payout (op 41) appends the change into the active tree: make sure it will not meet a last slot with no next tree.
  const active = readNoteTree(activeInfo!.data);
  if (active.sealed) no("TREE_ROUTING_STALE", `Note tree ${planActive} is sealed; plan again with the current pool; nothing was sent.`);
  if (!active.standbyReady && 5 * active.nextIndex >= 3 * active.capacity) {
    let opened = false;
    if (opts?.openNextTree) { try { await opts.openNextTree(); opened = true; } catch { /* counted and alerted by the opener */ } }
    // Within the last slots a job must not start without the next tree: its op 41 would fail with 194 after the stake.
    if (!opened && active.nextIndex + TREE_WAIT_MARGIN >= active.capacity) no("TREE_ROLLOVER_WAIT", TREE_WAIT_TEXT);
  }
  if (nf?.owner.equals(program) && nf.data.length === 33 && nf.data[0] === 2) no("NOTE_SPENT", "The nullifier is already paid.");
  const kind = classify(st.pubSign, recipient, payer, float), fee = charged(kind, cfg!.data.readBigUInt64LE(104));
  const kmax = rent33 + BigInt(txCap(4, 2)) * 5000n;
  // The rent clause (guard 95) is checked below as DESTINATION_BELOW_RENT, with its own message, after the recipient checks.
  if (!birthOk(kind, st.pubAmount, fee, kmax, 0n, recipient, payer)) no("RELAY_BIRTH", "The spend fails the program's birth bounds.");
  if (kind !== "RelayedExit" && kind !== "FeeOnly") no("RELAY_KIND", "Only relayed exits and fee-only transfers are served.");
  if ((session.kind === "transfer") !== (kind === "FeeOnly")) no("RELAY_KIND", "The upload kind must match the proof-bound F1 classification.");
  if (kind === "FeeOnly" && st.pubAmount === fee) no("RELAY_KIND", "A fee-only relay must include room for reimbursement.");
  if (kind !== "FeeOnly") {
    // E1: runtime write-lock demotion is by address (reserved keys) and tx-context (invoked program IDs), not only owner.
    if (isReservedAccountKey(recipient)) no("DESTINATION_RESERVED", DESTINATION_RESERVED_TEXT);
    // A-L2: paying the note's own nullifier PDA strands the exit in the permanent tombstone.
    if (recipient.equals(nullifierKey)) no("DESTINATION_IS_NULLIFIER", DESTINATION_IS_NULLIFIER_TEXT);
    if (recipient.equals(program)) no("RELAY_RECIPIENT", "Recipient is the pool program.");
  }
  if (dest?.executable || (kind !== "FeeOnly" && dest?.owner.equals(program))) no("RELAY_RECIPIENT", "Recipient is executable or pool-owned.");
  // B2-F1: the runtime demotes a sysvar's write lock, so the payout fails after birth and op 45 forfeits the stake.
  if (dest?.owner.equals(SYSVAR_OWNER)) no("RELAY_RECIPIENT", "Recipient is a sysvar.");
  // Use maximum program reimbursement, including any retries, before committing the stake.
  // B3-D2: the net payout alone must make an empty account rent-exempt. The recipient's current balance does not count:
  // its holder can move it away after admission, and op 41 then fails on rent and op 45 forfeits the stake.
  let rent0 = 0n;
  if (kind === "RelayedExit") {
    rent0 = BigInt(await connection.getMinimumBalanceForRentExemption(0));
    if (!birthOk(kind, st.pubAmount, fee, kmax, rent0, recipient, payer)) no("DESTINATION_BELOW_RENT", DESTINATION_BELOW_RENT_TEXT);
  }
  if (st.pubAmount > poolInfo!.data.readBigUInt64LE(40)) no("VALUE_CAP", "Exit exceeds the pool public amount cap.");
  // The full phase-1 promise is fronted by the float, not the relayer. Preserve its rent + existing reservations.
  const rentFloat = BigInt(await connection.getMinimumBalanceForRentExemption(64));
  const phase1 = await Promise.all([14496, 12800, 16384, 12928].map((size) => connection.getMinimumBalanceForRentExemption(size)));
  const needed = phase1.reduce((n, r) => n + BigInt(r), rentFloat);
  const reserved = floatInfo!.data.readBigUInt64LE(1);
  if (BigInt(floatInfo!.lamports) < needed + reserved) no("FLOAT_SHORT", "The float is fully reserved; try again later.");
  const poolRent = BigInt(await connection.getMinimumBalanceForRentExemption(104));
  if (BigInt(poolInfo!.lamports) < st.pubAmount + poolRent) no("POOL_SHORT", "Pool cannot pay and remain rent-exempt.");
  if (kind === "RelayedExit") {
    await probeRecipientWritable(connection, payer, recipient, dest ? 1 : Math.max(1, Number(rent0)), opts?.probeTimeoutMs);
  }
  const stakeRent = BigInt(await connection.getMinimumBalanceForRentExemption(6728));
  return { fee, kind, outlay: stakeRent + rent33 + BigInt(session.txs.length) * 5000n, balance: BigInt(payerInfo?.lamports ?? 0) };
}
