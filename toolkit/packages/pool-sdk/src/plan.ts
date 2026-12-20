import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { bytesEq, digestBytes, hex, sha256Bytes } from "./bytes.ts";
import { PoolError } from "./errors.ts";
import { CAP_TREE_COUNT, MAX_INPUT_BYTES, QUERIES_T128, QUERIES_T192, QUERY_MODE_CAPPED, SUITE_T128_NC, SUITE_T192_NC, floatPda, txCap } from "./layout.ts";
import {
  appendIx, assertFits, createGrows, depositIx, depositLeaf, floatTopupIx, frameQuery, lifecycleIx, packLane,
  queryCappedIx, queryFullIx, sealCapIx, setupIx, uploadAll,
} from "./instructions.ts";
import { DEFAULT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT, budgetForOps, budgetIxs, isHeavy } from "./budget.ts";
import { FLOAT_PER_ACTION_LAMPORTS, assertLiveRent, maxRelayKLamports } from "./fees.ts";
import { parsePublicBin } from "./public.ts";
import { routingRecord, type TreeRouting } from "./tree.ts";
import { opsOf, recordIx, type SessionFile, type SessionTx, type Warning } from "./session.ts";
import { assertIsTransactionWithinSizeLimit, encodeV1Message } from "./v1.ts";

/** An EXTRA protocol fee on top of the pool's own charge: there is none. This is not the 0.0001 SOL each note action
 *  pays (Config contrib, FLOAT_PER_ACTION_LAMPORTS / contributionLamports): the program takes that itself and sends it
 *  to Config's fee wallet, or to the Float while none is set (V7 7.7). Reviews show it as the contribution. */
export const PROTOCOL_FEE_LAMPORTS = 0 as const;

export const WARNING_TEXT = {
  RECIPIENT_IS_PAYER: "This withdraw pays the connected wallet. That links the exit to the wallet that funded the note. Use a fresh address, or pass allowPayerRecipient to override this refusal.",
  TOPUP_RECIPIENT_IS_PAYER: "A top-up must name the connected wallet as the recipient. The program rejects anything else (Custom 159). This payment is linkable to that wallet.",
  PRIVATE_TRANSFER_RECIPIENT_PUBLIC: "A private transfer sends the fee-only amount to the pool float PDA. The new note value stays private.",
  TRANSFER_TO_SELF: "This private transfer names the connected wallet as recipient. The address is still a public input.",
  DEPOSIT_LINKS_WALLET: "This deposit publishes the funding wallet, the amount, and the new commitment. Spending the note is a later proof.",
} as const;

export interface PlanInput {
  programId: PublicKey;
  payer: PublicKey;
  recipient: PublicKey;
  kind: SessionFile["kind"];
  publicBin: Uint8Array;
  setupInput: Uint8Array;
  /** 42 raw full query payloads (legacy op 23 path). Optional if `capProofs` + `cappedQueries` are provided. */
  queries: Uint8Array[];
  /** Optional Freeze 2 P1b capped mode (v1): 5 Merkle cap proofs (op 25) and 42 capped queries (op 24). */
  capProofs?: Uint8Array[];
  cappedQueries?: Uint8Array[];
  allowPayerRecipient?: boolean;
  /** SHA-256 of the 36-byte Poseidon nullifier, when the caller still holds the note. */
  noteNullifierHash?: Uint8Array;
  /** Live Config `contrib` (default 100,000 lamports = 0.0001 SOL). */
  contributionLamports?: bigint;
  /** Live 33-byte nullifier rent from getMinimumBalanceForRentExemption(33), used for relayed fee-only upper bound. */
  recordRentLamports?: bigint;
  /** True for a relayed fee-only private transfer (P3b): pubAmount in [contrib, contrib + kmax]. */
  relayed?: boolean;
  /** Security suite ID matching Config[72] (SUITE_T128_NC = 3 or SUITE_T192_NC = 4); inferred from query count when omitted. */
  suiteId?: number;
  /** Vault approvals check (DESIGN §6): if provided, session birth refuses until approvals >= threshold. */
  vaultApprovals?: { approved: number; threshold: number };
  /** V7 7.7 / 7.8 (tree.ts): the note's own tree (birth, finalize), Pool.active (payout) and Config's fee wallet
   *  (payout a[14]). Omitted = the legacy pool (tree 0, no fee wallet). Read them live (tree-status) before planning. */
  routing?: TreeRouting;
}

/** Client rule (DESIGN §6): a pool session may open only after all required vault approvals are collected. */
export function assertVaultApprovedBeforeSession(approved: number, threshold: number): void {
  if (!Number.isInteger(approved) || !Number.isInteger(threshold) || threshold < 1 || approved < threshold) {
    throw new PoolError(
      "VAULT_APPROVALS_INCOMPLETE",
      `Pool sessions open only after all vault approvals (${approved}/${threshold}).`,
      null,
      { approved, threshold },
    );
  }
}

function warn(code: keyof typeof WARNING_TEXT): Warning {
  return { code, message: WARNING_TEXT[code] };
}

function checkIntent(input: PlanInput, pubSign: number, pubAmount: bigint, recipient: Uint8Array, suiteId: number): Warning[] {
  const contrib = input.contributionLamports ?? FLOAT_PER_ACTION_LAMPORTS;
  const same = input.recipient.equals(input.payer);
  // Refuse a withdraw back to the payer before other proof checks, so the linkability warning is the error a caller sees.
  if (input.kind === "withdraw" && same && !input.allowPayerRecipient) {
    throw new PoolError("RECIPIENT_IS_PAYER", WARNING_TEXT.RECIPIENT_IS_PAYER);
  }
  if (!bytesEq(recipient, input.recipient.toBytes())) {
    throw new PoolError("PROOF_INTENT_MISMATCH", "The recipient in public.bin is not the recipient account.");
  }
  const warnings: Warning[] = [];
  if (input.kind === "topup") {
    if (pubSign !== 1) throw new PoolError("PROOF_INTENT_MISMATCH", "A top-up proof must have pub_sign 1.");
    if (!same) throw new PoolError("TOPUP_RECIPIENT", WARNING_TEXT.TOPUP_RECIPIENT_IS_PAYER, 159);
    if (pubAmount + contrib === 0n) {
      throw new PoolError("ZERO_SPEND", "A zero top-up when the contribution fee is 0 is refused.", 192, { guard: 92 });
    }
    warnings.push(warn("TOPUP_RECIPIENT_IS_PAYER"));
    return warnings;
  }
  if (pubSign !== 0) throw new PoolError("PROOF_INTENT_MISMATCH", "A withdraw or private transfer proof must have pub_sign 0.");
  if (input.kind === "withdraw") {
    if (pubAmount === 0n) throw new PoolError("ZERO_SPEND", "A withdraw moves a positive number of lamports.", 192, { guard: 92 });
    if (pubAmount < contrib) throw new PoolError("BELOW_MIN_EXIT", `A withdraw must be at least the ${contrib} lamport contribution.`, 174, { guard: 74 });
    if (same) warnings.push(warn("RECIPIENT_IS_PAYER"));
    return warnings;
  }
  // Freeze 2 P3a/P3b F1 fee-only private transfer: recipient must be the float PDA, amount > 0 in [contrib, contrib + kmax].
  const float = floatPda(input.programId);
  if (!input.recipient.equals(float)) {
    throw new PoolError("FEE_ONLY_ACCOUNT", "A private transfer must name the pool float PDA as recipient (F1).", 190, { guard: 90 });
  }
  if (pubAmount === 0n) {
    throw new PoolError("ZERO_SPEND", "Zero-amount private transfers are refused (PJ-4).", 192, { guard: 92 });
  }
  const capTx = txCap(suiteId, QUERY_MODE_CAPPED);
  const maxAllowed = input.relayed
    ? contrib + maxRelayKLamports(assertLiveRent(input.recordRentLamports, "record rent (rent(33))"), capTx)
    : contrib;
  if (pubAmount < contrib || pubAmount > maxAllowed) {
    throw new PoolError("FEE_ONLY_RANGE", `Fee-only transfer amount ${pubAmount} is outside [${contrib}, ${maxAllowed}].`, 191, { guard: 91 });
  }
  warnings.push(warn("PRIVATE_TRANSFER_RECIPIENT_PUBLIC"));
  return warnings;
}

type Named = { name: string; ix: TransactionInstruction };

function row(wave: number, lane: number, named: Named[], txVersion: "legacy" | "v1" = "legacy"): SessionTx {
  const ops = named.map((n) => n.ix.data[0]!);
  const heavy = ops.find(isHeavy);
  const { cuLimit, heapBytes } = budgetForOps(ops);
  if (heavy !== undefined && named.length !== 1) throw new PoolError("BAD_PLAN", "A verifier step runs alone in its transaction.");
  if (txVersion === "v1") {
    const payer = named[0]!.ix.keys.find((k) => k.isSigner)?.pubkey ?? PublicKey.default;
    const compiled = encodeV1Message({
      payer,
      blockhash: PublicKey.default.toBase58(),
      ixs: named.map((n) => n.ix),
      config: { cuLimit, loadedAccountsDataSizeLimit: DEFAULT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT, heapBytes },
    });
    assertIsTransactionWithinSizeLimit(new Uint8Array(compiled.messageBytes.length + compiled.numSigners * 64));
    return {
      wave,
      lane,
      ixs: named.map((n) => recordIx(n.name, n.ix)),
      signature: null,
      cuLimit,
      heapBytes,
      txVersion: "v1",
      loadedAccountsDataSizeLimit: DEFAULT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT,
      sent: null,
    };
  }
  assertFits([...budgetIxs(cuLimit, heapBytes), ...named.map((n) => n.ix)]);
  return { wave, lane, ixs: named.map((n) => recordIx(n.name, n.ix)), signature: null, cuLimit, heapBytes, txVersion: "legacy", sent: null };
}

/** One lane, in order. Verifier steps (setup, query, attach, finalize, payout, close, deposit) get a transaction each. */
function pushLane(txs: SessionTx[], wave: number, lane: number, named: Named[]): void {
  if (named.some((n) => isHeavy(n.ix.data[0]!))) {
    for (const n of named) txs.push(row(wave, lane, [n]));
    return;
  }
  const groups = packLane(named.map((n) => n.ix));
  let at = 0;
  for (const group of groups) txs.push(row(wave, lane, group.map(() => named[at++]!)));
}

/** Upload chunks write disjoint ranges, so each transaction is its own lane and the wave can go out at once. */
function pushParallel(txs: SessionTx[], wave: number, named: Named[]): void {
  const groups = packLane(named.map((n) => n.ix));
  let at = 0;
  groups.forEach((group, lane) => txs.push(row(wave, lane, group.map(() => named[at++]!))));
}

/**
 * The harness order: stake and session (one transaction), then input/progress/output, input upload, setup 0..7,
 * attach, cache, then per query its upload chunks (parallel lanes) and the query, finalize, payout, close.
 * Lanes that share a wave may be sent together. Waves are ordered. Each note action pays the program's fixed 0.0001 SOL fee (V7 r2 F-6).
 */
export interface DepositInput {
  programId: PublicKey;
  payer: PublicKey;
  amount: bigint;
  /** The note's value-free pre-image (`DepositNote.preBytes`). */
  pre: Uint8Array;
  /** Optional cross-check: the note's commitment at `amount`. */
  commitment?: Uint8Array;
  /** A sponsor that pays the pending and seen rent and signs both steps (op 53 with 8 accounts, relayed op 55). */
  relayer?: PublicKey;
  /** V7: Pool.active (op 55's trailing tree) and Config's fee wallet (op 55's fee sink). Omitted = the legacy pool. */
  routing?: TreeRouting;
}

/** Ops 53 then 55. A first shield is this deposit. It does not run the 42-query lifecycle. */
export function buildDeposit(input: DepositInput): SessionFile {
  const ix = depositIx(input.programId, input.payer, input.amount, input.pre, input.relayer);
  const leaf = depositLeaf(input.pre, input.amount);
  if (input.commitment && !bytesEq(leaf, input.commitment)) {
    throw new PoolError("DEPOSIT_BIND", "This note's commitment is not the leaf op 53 computes for this amount.", 165, { guard: 65 });
  }
  const append = appendIx(input.programId, input.payer, leaf, input.relayer, input.routing);
  const session: SessionFile = {
    v: 1,
    kind: "shield",
    programId: input.programId.toBase58(),
    payer: input.payer.toBase58(),
    recipient: input.payer.toBase58(),
    digestHex: hex(sha256Bytes(leaf)),
    nullifierHashHex: "0".repeat(64),
    warnings: [warn("DEPOSIT_LINKS_WALLET")],
    protocolFeeLamports: PROTOCOL_FEE_LAMPORTS,
    denom: "SOL",
    txs: [
      row(0, 0, [{ name: "deposit", ix }]),
      row(1, 0, [{ name: "append", ix: append }]),
    ],
    ...(input.routing ? { tree: routingRecord(input.routing) } : {}),
  };
  return session;
}

export interface FloatTopupInput {
  programId: PublicKey;
  payer: PublicKey;
  amount: bigint;
}

/** Op 48: permissionless float top-up. Always free (zero contribution fee). */
export function buildFloatTopup(input: FloatTopupInput): SessionFile {
  const ix = floatTopupIx(input.programId, input.payer, input.amount);
  const float = floatPda(input.programId);
  return {
    v: 1,
    kind: "float-topup",
    programId: input.programId.toBase58(),
    payer: input.payer.toBase58(),
    recipient: float.toBase58(),
    digestHex: hex(sha256Bytes(ix.data)),
    nullifierHashHex: "0".repeat(64),
    warnings: [],
    protocolFeeLamports: PROTOCOL_FEE_LAMPORTS,
    denom: "SOL",
    txs: [row(0, 0, [{ name: "float-topup", ix }])],
  };
}

export function buildPlan(input: PlanInput): SessionFile {
  if (input.kind === "shield") {
    throw new PoolError("SHIELD_IS_DEPOSIT", "A first shield is a deposit (op 53). Call buildDeposit. A shield of a note that already exists is a top-up.");
  }
  if (input.kind === "float-topup") {
    throw new PoolError("BAD_PLAN", "A float top-up is op 48. Call buildFloatTopup.");
  }
  if (input.vaultApprovals) {
    assertVaultApprovedBeforeSession(input.vaultApprovals.approved, input.vaultApprovals.threshold);
  }
  if (input.setupInput.length < 1 || input.setupInput.length > MAX_INPUT_BYTES) {
    throw new PoolError("BAD_INPUT_LEN", `Setup input must be 1..=${MAX_INPUT_BYTES} bytes.`, null, { length: input.setupInput.length });
  }
  const useCapped = Array.isArray(input.capProofs) && Array.isArray(input.cappedQueries);
  const queryLen = useCapped ? input.cappedQueries!.length : input.queries.length;
  const suiteId = input.suiteId ?? (queryLen === QUERIES_T128 ? SUITE_T128_NC : SUITE_T192_NC);
  if (suiteId !== SUITE_T128_NC && suiteId !== SUITE_T192_NC) {
    throw new PoolError("BAD_SUITE", "Unsupported security suite id (expected SUITE_T128_NC=3 or SUITE_T192_NC=4).", 157, { suiteId });
  }
  const expectedQueries = suiteId === SUITE_T128_NC ? QUERIES_T128 : QUERIES_T192;
  const suiteLabel = suiteId === SUITE_T128_NC ? "T128" : "T192";
  if (useCapped) {
    if (input.capProofs!.length !== CAP_TREE_COUNT) {
      throw new PoolError("BAD_QUERY", `Capped mode requires ${CAP_TREE_COUNT} cap proofs.`, null, { length: input.capProofs!.length });
    }
    if (input.cappedQueries!.length !== expectedQueries) {
      throw new PoolError("BAD_QUERY", `${suiteLabel} capped streams ${expectedQueries} queries.`, null, { length: input.cappedQueries!.length });
    }
  } else if (input.queries.length !== expectedQueries) {
    throw new PoolError("BAD_QUERY", `${suiteLabel} streams ${expectedQueries} queries.`, null, { length: input.queries.length });
  }
  const statement = parsePublicBin(input.publicBin);
  const warnings = checkIntent(input, statement.pubSign, statement.pubAmount, statement.recipient, suiteId);
  const nfBytes = digestBytes(statement.nullifier);
  const nfhash = sha256Bytes(nfBytes);
  if (input.noteNullifierHash && !bytesEq(input.noteNullifierHash, nfhash)) {
    throw new PoolError("PROOF_NULLIFIER_MISMATCH", "The note's nullifier hash is not the nullifier in this proof.");
  }
  const digest = sha256Bytes(input.setupInput);
  const programId = input.programId;
  const payer = input.payer;
  const txs: SessionTx[] = [];
  const named = (name: string, ixs: TransactionInstruction[]) => ixs.map((ix) => ({ name, ix }));
  const routing = input.routing ?? {};
  const declared = { root: digestBytes(statement.root), pubSign: statement.pubSign, recipient: input.recipient, pubAmount: statement.pubAmount, nfhash };
  // The stake (query buffer) and the birth go in one transaction (as the pool's aba7dfd intends): a birth refused
  // with 164 (stale root) or 146 (float reserved) rolls the stake back too, so a retry or a new proof loses nothing.
  pushLane(txs, 0, 0, [...named("create-query", createGrows(programId, payer, digest, "query", 0)), ...named("create-session", createGrows(programId, payer, digest, "session", 0, declared, routing))]);
  if (txs.length !== 1) throw new PoolError("BAD_PLAN", "The stake and the session birth must fit in one transaction.");
  pushLane(txs, 2, 0, named("create-input", createGrows(programId, payer, digest, "input", input.setupInput.length)));
  pushLane(txs, 2, 1, named("create-progress", createGrows(programId, payer, digest, "progress", 0)));
  pushLane(txs, 2, 2, named("create-output", createGrows(programId, payer, digest, "output", 0)));
  pushParallel(txs, 3, named("upload-input", uploadAll(programId, payer, digest, "input", input.setupInput)));
  const setups: { name: string; ix: TransactionInstruction }[] = [];
  for (let stage = 0; stage < 8; stage++) setups.push({ name: `setup-${stage}`, ix: setupIx(programId, payer, digest, stage) });
  pushLane(txs, 4, 0, setups);
  pushLane(txs, 5, 0, named("attach", [lifecycleIx(programId, payer, digest, nfhash, input.recipient, 39)]));
  // Freeze 2 P1a/P1b: no cache account (role 4 is dead).
  let base: number;
  if (useCapped) {
    // Capped v1 path: 5 seal-cap txs (op 25), then 42 capped-query txs (op 24), all v1.
    for (let t = 0; t < CAP_TREE_COUNT; t++) {
      txs.push(row(6, t, [{ name: `seal-${t}`, ix: sealCapIx(programId, payer, digest, t, input.capProofs![t]!) }], "v1"));
    }
    for (let q = 0; q < expectedQueries; q++) {
      txs.push(row(7, q, [{ name: `query-capped-${q}`, ix: queryCappedIx(programId, payer, digest, q, input.cappedQueries![q]!) }], "v1"));
    }
    base = 8;
  } else {
    // Full-path legacy fallback (op 23): upload query frame chunks, then op 23 per query.
    for (let q = 0; q < expectedQueries; q++) {
      const frame = frameQuery(input.queries[q]!);
      pushParallel(txs, 6 + 2 * q, named("upload-query", uploadAll(programId, payer, digest, "query", frame)));
      pushLane(txs, 7 + 2 * q, 0, [{ name: `query-${q}`, ix: queryFullIx(programId, payer, digest, q) }]);
    }
    base = 6 + 2 * expectedQueries;
  }
  pushLane(txs, base, 0, named("finalize", [lifecycleIx(programId, payer, digest, nfhash, input.recipient, 40, routing)]));
  pushLane(txs, base + 1, 0, named("payout", [lifecycleIx(programId, payer, digest, nfhash, input.recipient, 41, routing)]));
  pushLane(txs, base + 2, 0, named("close", [lifecycleIx(programId, payer, digest, nfhash, input.recipient, 42)]));
  const session: SessionFile = {
    v: 1,
    kind: input.kind,
    programId: programId.toBase58(),
    payer: payer.toBase58(),
    recipient: input.recipient.toBase58(),
    digestHex: hex(digest),
    nullifierHashHex: hex(nfhash),
    warnings,
    protocolFeeLamports: PROTOCOL_FEE_LAMPORTS,
    denom: "SOL",
    txs,
    ...(input.routing ? { tree: routingRecord(input.routing) } : {}),
  };
  for (const op of opsOf(session)) {
    if (op === 48) throw new PoolError("BAD_PLAN", "Op 48 tops up float rent. It is not part of a note.");
  }
  return session;
}
