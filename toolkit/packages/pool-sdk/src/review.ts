import { Connection, PublicKey, SYSVAR_RENT_PUBKEY, Transaction, type TransactionInstruction } from "@solana/web3.js";
import { bytesEq, digestBytes, hex, readU32, readU64, sha256Bytes } from "./bytes.ts";
import { budgetIxs } from "./budget.ts";
import { PoolError, QUEUE_TEXT, DESTINATION_BELOW_RENT_TEXT, SHIELD_COMPLETE_TEXT } from "./errors.ts";
import {
  CAP_TX_CAPPED_T128, CAP_TX_CAPPED_T192, CAP_TX_FULL_T128, CAP_TX_FULL_T192, CONFIG_BYTES, CONFIG_CONTRIB_OFF, CONFIG_VERSION,
  FLOAT_BYTES, FLOAT_RESERVED_OFF, MAX_INPUT_BYTES, MAX_LIFECYCLE_PDA_EXTRA_TRIES, PENDING_BYTES, POOL_BYTES, PROGRESS_BYTES, QUERIES_T192, RELAY_CU_BUDGET_TEXT, ROOT_RING_LEN,
  DEADLINE_TAIL_OFF, LAYOUT_OFF, META_OFF, SESSION_BYTES, SESSION_IX_BYTES, SESSION_LAYOUT, SETUP_FRAME_BYTES, STAKE_BYTES,
  SEEN_BYTES, CONFIG_FEE_DEST_OFF, POOL_ACTIVE_OFF, configPda, floatPda, notetreePda, nullifierPda, poolPda, rolePda,
} from "./layout.ts";
import { noteFromSeed } from "./note.ts";
import { readNoteTree, ringSlot, rootInRing } from "./notetree.ts";
import { reviewedRows, sessionRouting } from "./tree.ts";
import { depositsSince, privacyStatus, type PrivacyLevel } from "./privacy.ts";
import { publicFromSetupInput } from "./public.ts";
import { lostRaceError, lostRaceOf } from "./race.ts";
import { instructionFromRecord, type SessionFile } from "./session.ts";
import { SIGNATURE_FEE_LAMPORTS, maxRelayKLamports, feeLines, programSignatureUnits, type FeeLines } from "./fees.ts";
import { defaultSpendEnv, spendConnection, type SpendConnectionEnv, routeFor } from "./relay.ts";
import { DESTINATION_IS_NULLIFIER_TEXT, DESTINATION_RESERVED_TEXT, isReservedAccountKey } from "./reserved.ts";
import { PAUSED_NOTICE, decodePauseState } from "./pause.ts";

const SYSVAR_OWNER = new PublicKey("Sysvar1111111111111111111111111111111111111");



export interface Blocker {
  /** "wait": try again later, nothing is wrong with the plan. "block": this plan cannot be signed. */
  kind: "wait" | "block";
  code: string;
  message: string;
}

/** What the person is shown before any signature. Lamports are decimal strings. */
export interface Review {
  v: 1;
  kind: SessionFile["kind"];
  asset: "SOL";
  programId: string;
  payer: string;
  /** Lamports that move: the deposit, the public exit, or the top-up. Zero for a private transfer. */
  amountLamports: string;
  /** Where the amount goes. Shield: the pool account. Withdraw: the recipient. Transfer: the new private note. */
  destination: string;
  destinationLabel: string;
  /** Private transfer and change: the new note commitment the proof appends (hex). Null for a shield. */
  newNoteCommitment: string | null;
  /** Set when the caller passed its change note and it opens to that commitment. */
  changeLamports: string | null;
  changeChecked: "matches" | "not-checked";
  networkFeeLamports: string;
  transactions: number;
  /** Rent the payer puts down and gets back on close (the query buffer). */
  refundableRentLamports: string;
  /** Rent the payer leaves behind for good (the 33-byte spent marker). */
  permanentRentLamports: string;
  payerNeedsLamports: string;
  payerLamports: string;
  protocolFeeLamports: "0";
  floatContribution: FeeLines["floatContribution"];
  cost: FeeLines["cost"];
  breakdown: FeeLines["breakdown"];
  feeLine: string;
  /**
   * The crowd is counted only up to the root the proof uses: notes added after that root are not in this
   * spend's anonymity set, so waiting does not grow it. A proof made early must be made again (Low excepted).
   * `crowd` = leaves in the tree at the proof's root; `since` = other notes after the spent note, at that root.
   */
  privacy: { level: PrivacyLevel; crowd: string | null; since: string | null; threshold: number; met: boolean; remaining: string | null; countedAt: "proof-root" | "none" };
  chain: {
    slot: number;
    readAtMs: number;
    poolLamports: string;
    maxPubAmount: string;
    valueCap: string;
    floatLamports: string;
    floatReserved: string;
    freeFloatLamports: string;
    floatNeeded: string | null;
    rootLive: boolean | null;
    rootsLeft: number | null;
    nullifierStatus: number | null;
    destinationExists: boolean | null;
    destinationLamports: string | null;
  };
  warnings: { code: string; message: string }[];
  blockers: Blocker[];
  /** Observed on-chain note-tree root count while this proof's root is live in the ring. Outside bindingDigest. */
  recoveryRootCount?: number | null;
  /** SHA-256 of every instruction byte, account and compute budget in the session. */
  planDigest: string;
  /** SHA-256 of what the person confirms: kind, asset, amount, destination, fees, payer, program, planDigest. */
  bindingDigest: string;
}

export interface ReviewOptions {
  connection: Connection;
  spendEnv?: Omit<SpendConnectionEnv, "direct">;
  session: SessionFile;
  level: PrivacyLevel;
  /** True when sending a Low-privacy spend through the relayer (immediate relayed withdrawal, 0 later notes). */
  relay?: boolean;
  /** Leaf index of the note being spent. The crowd is counted from it to the proof's root. Null when unknown. */
  leafIndex?: number | null;
  /** The change (or transfer) note the caller holds. The proof's output commitment must open to it. */
  outputNote?: { seed: Uint8Array; value: bigint } | null;
  now?: () => number;
}

interface Intent {
  amount: bigint;
  pubSign: 0 | 1;
  destination: PublicKey;
  destinationLabel: string;
  newNote: Uint8Array | null;
  root: Uint8Array | null;
  nfhash: Uint8Array | null;
}

function ixsOf(session: SessionFile, index: number): TransactionInstruction[] {
  const tx = session.txs[index]!;
  const programId = new PublicKey(session.programId);
  return [...budgetIxs(tx.cuLimit, tx.heapBytes), ...tx.ixs.map((row) => instructionFromRecord(programId, row))];
}

/** The exact transaction for step `index`. The same bytes the review digests. */
/** Rent-exempt minimum from the Rent sysvar's bytes (lamports_per_byte_year u64, exemption_threshold f64), as the
 *  runtime computes it: floor((128 + size) * lamports_per_byte_year * threshold). */
export function rentExempt(sysvar: Uint8Array, size: number): bigint {
  const v = new DataView(sysvar.buffer, sysvar.byteOffset, sysvar.byteLength);
  return BigInt(Math.floor(Number((128n + BigInt(size)) * v.getBigUint64(0, true)) * v.getFloat64(8, true)));
}

/** A step's network fee: 5,000 lamports per required signature. No step sets a compute-unit price (budget.ts adds
 *  only the limit and the heap), so there is no priority fee; priority fees are never reimbursed anyway. */
export function stepFeeLamports(session: SessionFile, index: number): bigint {
  const sigs = buildStepTx(session, index, PublicKey.default.toBase58()).compileMessage().header.numRequiredSignatures;
  return SIGNATURE_FEE_LAMPORTS * BigInt(sigs);
}

export function buildStepTx(session: SessionFile, index: number, blockhash: string): Transaction {
  const tx = new Transaction({ feePayer: new PublicKey(session.payer), recentBlockhash: blockhash });
  for (const ix of ixsOf(session, index)) tx.add(ix);
  return tx;
}

/** The reviewed plan's fingerprint. A mid-job reroute (tree.ts rerouteSession) keeps it: only op 41's tree and fee
 *  wallet accounts moved, to what the chain holds (reviewedRows). */
export function planDigest(session: SessionFile): string {
  const canon = JSON.stringify([
    session.programId, session.payer, session.kind,
    reviewedRows(session).map((tx) => [tx.wave, tx.lane, tx.cuLimit, tx.heapBytes, tx.ixs.map((ix) => [ix.op, ix.dataB64, ix.accounts.map((a) => [a.pubkey, a.isSigner, a.isWritable])])]),
  ]);
  return hex(sha256Bytes(new TextEncoder().encode(canon)));
}

/** Save this plan's root observation from a trusted RPC or a tree verified by replaying its leaves.
 * Recovery metadata is outside the signed plan digest; callers persist it with the session. */
export function anchorRecoveryRoot(session: SessionFile, account: Uint8Array): number | undefined {
  const root = intentOf(session).root;
  const view = readNoteTree(account);
  if (root && rootInRing(view, root)) {
    session.recoveryRootCount = Math.max(session.recoveryRootCount ?? 0, view.rootCount);
    return session.recoveryRootCount;
  }
  return undefined;
}

function mismatch(message: string): PoolError {
  return new PoolError("REVIEW_MISMATCH", message);
}

/** Pure admission helper (reviewer F10, DESIGN §10): free float after rent floor and active session reservations. */
export function freeFloatAfterReserve(floatLamports: bigint, floatRentFloor: bigint, reserved: bigint): bigint {
  const afterFloor = floatLamports > floatRentFloor ? floatLamports - floatRentFloor : 0n;
  return afterFloor > reserved ? afterFloor - reserved : 0n;
}

/**
 * Read amount, destination and the new note from the instruction bytes that will be signed.
 * A spend's public values come from the uploaded setup input, which is what the program reads.
 */
export function intentOf(session: SessionFile): Intent {
  const programId = new PublicKey(session.programId);
  const payer = new PublicKey(session.payer);
  const float = floatPda(programId);
  const all = session.txs.flatMap((tx) => tx.ixs);
  for (const ix of all) {
    // Op 55 (append) has no payer signer: anyone may crank it, and its rent goes back to the depositor at [3].
    if (ix.op === 55) {
      if (ix.accounts[3]?.pubkey !== session.payer) throw mismatch(`A ${ix.name} instruction does not return the deposit's rent to the session payer.`);
      // V7 7.7 / 7.8, r28 form: [pending, pool, tree 0, depositor, (relayer,) fee sink, config, float, (ix sysvar)]
      // (7 self-paid, 9 relayed), plus the active tree as one trailing account while Pool.active is not 0. The fee sink is
      // the Float, or the fee wallet this plan was made for (SessionFile.tree); the program checks it against Config
      // (Custom 198). The Float after Config takes the fee when the wallet could not stay rent-exempt with it.
      const n = ix.accounts.length;
      if (n < 7 || n > 10) throw mismatch(`A ${ix.name} instruction must have 7 (self-paid) or 9 (relayed) accounts, plus the active tree while it is not tree 0.`);
      const relayed = n >= 9, si = relayed ? 5 : 4, sink = ix.accounts[si]?.pubkey;
      const planned = session.tree?.feeWallet ?? float.toBase58();
      if (sink !== planned || ix.accounts[si + 1]?.pubkey !== configPda(programId).toBase58() || ix.accounts[si + 2]?.pubkey !== float.toBase58()) {
        throw mismatch(`A ${ix.name} instruction must pay its fee to ${session.tree?.feeWallet ? "the planned fee wallet" : "the float PDA"} and name Config, then the float PDA, after it.`);
      }
      continue;
    }
    const payerAt = (ix.op === 23 || ix.op === 24 || ix.op === 25) ? 2 : (ix.op >= 30 && ix.op <= 37) ? 3 : (ix.op === 46 || ix.op === 48 || ix.op === 53) ? 0 : 1;
    if (ix.accounts[payerAt]?.pubkey !== session.payer || !ix.accounts[payerAt]?.isSigner) throw mismatch(`A ${ix.name} instruction does not name the session payer as its signer.`);
  }
  if (session.kind === "float-topup") {
    if (all.length !== 1 || all[0]!.op !== 48) throw mismatch("A float top-up is one op-48 instruction.");
    const data = Buffer.from(all[0]!.dataB64, "base64");
    if (all[0]!.accounts[1]?.pubkey !== float.toBase58()) throw mismatch("Op 48 must pay the float PDA.");
    return {
      amount: readU64(data, 1), pubSign: 1, destination: float, destinationLabel: "The pool float account (free, no fee).",
      newNote: null, root: null, nfhash: null,
    };
  }
  if (session.kind === "shield") {
    // Two steps (reviewer-poolfix 6268491): op 53 deposits, then op 55 appends the same pending leaf.
    if (all.length !== 2 || all[0]!.op !== 53 || all[1]!.op !== 55) throw mismatch("A shield is one deposit instruction, then its append.");
    if (all[1]!.accounts[0]!.pubkey !== all[0]!.accounts[5]!.pubkey) throw mismatch("The append names a different pending deposit.");
    const data = Buffer.from(all[0]!.dataB64, "base64");
    const pool = poolPda(programId);
    if (all[0]!.accounts[1]!.pubkey !== pool.toBase58()) throw mismatch("The deposit does not pay the pool account.");
    return {
      amount: readU64(data, 1), pubSign: 1, destination: pool, destinationLabel: "The pool account. Your note is the receipt.",
      // Op 53 data: 53 || amount || pre (9..45) || leaf (45..81). The leaf is the new note; the program recomputes it (guard 65).
      newNote: new Uint8Array(data.subarray(45, 81)), root: null, nfhash: null,
    };
  }
  const digest = Buffer.from(session.digestHex, "hex");
  const creates = all.filter((ix) => ix.op === 43 && Buffer.from(ix.dataB64, "base64")[33] === 0);
  if (creates.length === 0) throw mismatch("The plan never creates the input account.");
  const inputLen = Buffer.from(creates[0]!.dataB64, "base64").readUInt16LE(34);
  if (inputLen < 1 || inputLen > MAX_INPUT_BYTES) throw mismatch("The input length is out of range.");
  const input = new Uint8Array(inputLen);
  const filled = new Uint8Array(inputLen);
  for (const ix of all) {
    const d = Buffer.from(ix.dataB64, "base64");
    const at = (ix.op === 23 || ix.op === 24 || ix.op === 25) ? 2 : 1;
    if (!d.subarray(at, at + 32).equals(digest)) {
      throw mismatch(`A ${ix.name} instruction carries a different input digest.`);
    }
    if (ix.op !== 46 || d[33] !== 0) continue;
    const off = d.readUInt32LE(34);
    const bytes = d.subarray(38);
    if (off + bytes.length > inputLen) throw mismatch("An input upload runs past the input account.");
    for (let i = 0; i < bytes.length; i++) {
      if (filled[off + i] && input[off + i] !== bytes[i]) throw mismatch("Two input uploads write different bytes to the same place.");
      input[off + i] = bytes[i]!;
      filled[off + i] = 1;
    }
  }
  if (!filled.every((b) => b === 1)) throw mismatch("The input uploads leave a gap.");
  if (!bytesEq(sha256Bytes(input), digest)) throw mismatch("The uploaded input does not hash to the session digest.");
  const st = publicFromSetupInput(input);
  const recipient = new PublicKey(st.recipient);
  const nfhash = sha256Bytes(digestBytes(st.nullifier));
  if (hex(nfhash) !== session.nullifierHashHex) throw mismatch("The nullifier in the uploaded input is not the session's.");
  for (const ix of all) {
    if (ix.op < 39 || ix.op > 42) continue;
    const d = Buffer.from(ix.dataB64, "base64");
    if (!bytesEq(new Uint8Array(d.subarray(33, 65)), nfhash)) throw mismatch(`The ${ix.name} instruction names another nullifier.`);
    if (ix.accounts[9]!.pubkey !== recipient.toBase58()) throw mismatch(`The ${ix.name} instruction pays an account that is not the proof's recipient.`);
  }
  // G17: the session birth declares the nullifier and passes its account; op 39 refuses any other (Custom 180).
  const nfKey = nullifierPda(programId, poolPda(programId), nfhash).key.toBase58();
  for (const ix of all) {
    if (ix.op !== 43) continue;
    const d = Buffer.from(ix.dataB64, "base64");
    if (d[33] !== 3) continue;
    if (d.length !== SESSION_IX_BYTES || !bytesEq(new Uint8Array(d.subarray(113, 145)), nfhash) || ix.accounts[8]?.pubkey !== nfKey) {
      throw mismatch(`The ${ix.name} instruction declares another nullifier.`);
    }
  }
  if (recipient.toBase58() !== session.recipient) throw mismatch("The session recipient is not the proof's recipient.");
  if (session.kind === "withdraw" && !(st.pubSign === 0 && st.pubAmount > 0n)) throw mismatch("A withdraw proof must pay out a positive amount.");
  if (session.kind === "transfer" && !(st.pubSign === 0 && st.pubAmount > 0n && recipient.equals(float))) {
    throw mismatch("A private transfer proof must be F1 fee-only (pub_sign 0, positive fee amount, recipient = float PDA).");
  }
  if (session.kind === "topup" && st.pubSign !== 1) throw mismatch("A top-up proof must have pub_sign 1.");
  return {
    amount: st.pubAmount,
    pubSign: st.pubSign as 0 | 1,
    destination: recipient,
    destinationLabel: session.kind === "withdraw"
      ? "This address receives the SOL. It is public."
      : session.kind === "transfer"
        ? "Fee-only transfer to the pool float PDA. The new note value stays private."
        : "Your wallet pays the top-up into your note (plus the note action fee).",
    newNote: digestBytes(st.cOut),
    root: digestBytes(st.root),
    nfhash,
  };
}

function bindingOf(r: Omit<Review, "bindingDigest">): string {
  const canon = JSON.stringify([
    r.kind, r.asset, r.programId, r.payer, r.amountLamports, r.destination, r.newNoteCommitment, r.changeLamports,
    r.networkFeeLamports, r.transactions, r.refundableRentLamports, r.permanentRentLamports,
    r.floatContribution.lamports, r.cost.lamports, r.planDigest, r.privacy.level, r.privacy.crowd, r.privacy.countedAt,
  ]);
  return hex(sha256Bytes(new TextEncoder().encode(canon)));
}

/**
 * B-04 (r1): this spend's own session account as the program reads it. `pinned`: born with this proof root copied in
 * (full size: meta [4..40] and flag [150]; still growing: header [8..44] and flag [44], lifecycle.rs G_ROOT_PIN), so
 * the program checks the pin, not the ring, from here on. `expired`: a full-size session past its snapshotted
 * deadline (created slot just before the meta), which finalize refuses (G_PIN_EXPIRED); only op 45 is left.
 */
function sessionStateOf(programId: PublicKey, root: Uint8Array, acc: { owner: PublicKey; data: Uint8Array | Buffer } | null | undefined, slot: number) {
  if (!acc || !acc.owner.equals(programId)) return { born: false, pinned: false, expired: false };
  const d = new Uint8Array(acc.data);
  if (d.length === SESSION_BYTES) {
    const pinned = d[LAYOUT_OFF] === SESSION_LAYOUT && d[META_OFF + 150] === 1 && bytesEq(d.subarray(META_OFF + 4, META_OFF + 40), root);
    const created = readU64(d, META_OFF - 8), deadline = BigInt(d[DEADLINE_TAIL_OFF]! | (d[DEADLINE_TAIL_OFF + 1]! << 8));
    return { born: true, pinned, expired: BigInt(slot) > created + deadline };
  }
  return { born: true, pinned: d.length > 44 && d[44] === 1 && bytesEq(d.subarray(8, 44), root), expired: false };
}

/** Read the chain now and build the review for the unconfirmed steps of `session`. Signs nothing. */
export async function reviewSession(o: ReviewOptions): Promise<Review> {
  const { session } = o;
  const connection = spendConnection(o.level, { ...defaultSpendEnv(o.connection), ...o.spendEnv, direct: o.connection });
  const now = o.now ?? Date.now;
  const intent = intentOf(session);
  const programId = new PublicKey(session.programId);
  const payer = new PublicKey(session.payer);
  const digest = Buffer.from(session.digestHex, "hex");
  const pool = poolPda(programId);
  // V7 rollover: the root lives in the note's own tree (the one birth names), not always tree 0.
  const routed = sessionRouting(session);
  const notetree = notetreePda(programId, routed.noteTree ?? 0);
  const float = floatPda(programId);
  const config = configPda(programId);
  const spend = session.kind !== "shield" && session.kind !== "float-topup";
  const nullifierP = spend ? nullifierPda(programId, pool, intent.nfhash!) : null;
  const sessionP = spend ? rolePda(programId, payer, digest, "session") : null;
  const queryP = spend ? rolePda(programId, payer, digest, "query") : null;
  const nullifier = nullifierP?.key ?? null;
  const sessionAcc = sessionP?.key ?? null;
  const queryAcc = queryP?.key ?? null;
  // ONE read per review (owner 11-27: Tor reviews only if the site stays fast): every account once, the Rent sysvar
  // with them; rent and the network fee are computed here, not asked for.
  // B-06: a shield's pending deposit (op 53 account 5) is read with the rest; it says whether op 53 landed.
  // B3-D4 (R3-S1): and its permanent seen marker (op 53 account 6), which outlives op 55.
  const op53 = session.kind === "shield" ? session.txs.flatMap((t) => t.ixs).find((ix) => ix.op === 53)! : null;
  const pending = op53 ? new PublicKey(op53.accounts[5]!.pubkey) : null;
  const seen = op53 ? new PublicKey(op53.accounts[6]!.pubkey) : null;
  const keys = [SYSVAR_RENT_PUBKEY, pool, notetree, float, config, payer, intent.destination, ...(spend ? [nullifier!, sessionAcc!, queryAcc!] : pending ? [pending, seen!] : [])];
  const ctx = await connection.getMultipleAccountsInfoAndContext(keys, "confirmed");
  const [rentInfo, poolInfo, treeInfo, floatInfo, configInfo, payerInfo, destInfo, nfInfo, sessInfo, queryInfo] = ctx.value;
  const pendingInfo = pending ? nfInfo : null;
  const seenInfo = seen ? sessInfo : null;
  // Op 53 landed for this payer: the pending PDA is the program's, full size, and names this depositor ([45..77]).
  // Chain state only, never the local confirmed flag. Op 55 then needs no principal, rent or contribution again.
  const deposited = !!pendingInfo && pendingInfo.owner.equals(programId) && pendingInfo.data.length === PENDING_BYTES
    && Buffer.from(pendingInfo.data.subarray(45, 77)).equals(payer.toBuffer());
  // B3-D4 (R3-S1): op 55 landed. It closed the pending deposit, and op 53's seen marker stays for good, so a seen marker
  // with no pending deposit is a finished shield: the note is in the tree and nothing is left to pay or sign.
  const appended = !!seenInfo && !deposited && seenInfo.owner.equals(programId) && seenInfo.data.length === SEEN_BYTES
    && !(pendingInfo && pendingInfo.owner.equals(programId));
  if (!rentInfo) throw new PoolError("RENT_UNREAD", "The cluster did not return its rent settings.");
  if (!poolInfo || !treeInfo || !floatInfo || !configInfo) throw new PoolError("POOL_NOT_FOUND", "The pool accounts are not on this chain.");
  const poolData = new Uint8Array(poolInfo.data);
  const floatData = new Uint8Array(floatInfo.data);
  const configData = new Uint8Array(configInfo.data);
  if (configData.length >= CONFIG_BYTES && configData[0] !== CONFIG_VERSION) {
    throw new PoolError("BAD_CONFIG", `Config version must be ${CONFIG_VERSION} (got ${configData[0]}).`, 148, { guard: 48 });
  }
  const rent = async (n: number) => rentExempt(new Uint8Array(rentInfo.data), n);
  const sizes = [STAKE_BYTES, 33, SESSION_BYTES, MAX_INPUT_BYTES, PROGRESS_BYTES, SETUP_FRAME_BYTES, FLOAT_BYTES, POOL_BYTES] as const;
  const [rQuery, rNull, rSession, rInput, rProgress, rOutput, rFloat, rPool] = await Promise.all(sizes.map(rent)) as [bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint];

  // The sponsored-deposit marker: op 53 with an eighth account, the relayer signer (lifecycle.rs deposit).
  const sponsored = session.kind === "shield" && session.txs.some((tx) => tx.ixs.some((ix) => ix.op === 53 && ix.accounts.length === 8));
  const signatureUnits = session.txs.reduce((n, tx) => n + new Set(tx.ixs.flatMap((ix) => ix.accounts.filter((k) => k.isSigner).map((k) => k.pubkey))).size, 0);
  const nfLamports = BigInt(nfInfo?.lamports ?? 0);
  const unsent = session.txs.map((tx, i) => ({ tx, i })).filter(({ tx }) => !tx.signature);
  let fee = 0n;
  if (!appended) for (const { i } of unsent) fee += stepFeeLamports(session, i);

  const warnings: { code: string; message: string }[] = [...session.warnings];
  if (appended) warnings.push({ code: "SHIELD_COMPLETE", message: SHIELD_COMPLETE_TEXT });
  const blockers: Blocker[] = [];
  const poolLamports = BigInt(poolInfo.lamports);
  const maxPub = readU64(poolData, 40);
  const valueCap = readU64(configData, 48);
  // B-05: existing work pays the fee the program snapshotted (session meta [160..168], growing header [86..94],
  // pending deposit [114..122]); Config's current fee is only for work not yet on chain.
  const sd = spend && sessInfo && sessInfo.owner.equals(programId) ? new Uint8Array(sessInfo.data) : null;
  const contrib = deposited ? readU64(new Uint8Array(pendingInfo!.data), 114)
    : sd && sd.length === SESSION_BYTES ? readU64(sd, META_OFF + 160)
    : sd && sd.length >= 94 ? readU64(sd, 86)
    : readU64(configData, CONFIG_CONTRIB_OFF);
  const floatLamports = BigInt(floatInfo.lamports);
  const floatReserved = floatData.length >= FLOAT_RESERVED_OFF + 8 ? readU64(floatData, FLOAT_RESERVED_OFF) : 0n;
  const freeFloat = freeFloatAfterReserve(floatLamports, rFloat, floatReserved);
  const payerLamports = BigInt(payerInfo?.lamports ?? 0);

  let refundable = 0n;
  let permanent = 0n;
  let floatNeeded: bigint | null = null;
  let rootLive: boolean | null = null;
  let rootsLeft: number | null = null;
  let leavesAtRoot: number | null = null;
  let nfStatus: number | null = null;
  let recoveryRootCount: number | null = session.recoveryRootCount ?? null;
  let paidHere = false;
  let own = { born: false, pinned: false, expired: false };
  // V7 7.7 / 7.8: an unsigned payout (op 41) or append (op 55) names Pool.active and Config's fee wallet as they were
  // at planning. If either moved (a rollover, an op 66), the program would refuse it (199 / 198): plan again first.
  // A payout whose signed bytes were sent (`sent`, no recorded confirmation) is not stale here (reviewer r29b M5): it may
  // have landed, so the sender reconciles it by its signature first, and re-plans only after a landed refusal or expiry.
  const rawFee = configData.length >= CONFIG_FEE_DEST_OFF + 32 ? configData.subarray(CONFIG_FEE_DEST_OFF, CONFIG_FEE_DEST_OFF + 32) : new Uint8Array(32);
  const liveFee = rawFee.every((b) => b === 0) ? null : new PublicKey(rawFee).toBase58();
  if (session.txs.some((tx) => !tx.signature && tx.ixs.some((ix) => ix.op === 55 || (ix.op === 41 && !tx.sent)))) {
    const liveActive = poolData.length >= POOL_ACTIVE_OFF + 4 ? readU32(poolData, POOL_ACTIVE_OFF) : 0;
    if (liveActive !== (routed.activeTree ?? 0) || liveFee !== (routed.feeWallet ? routed.feeWallet.toBase58() : null)) {
      blockers.push({ kind: "block", code: "TREE_ROUTING_STALE", message: `The pool's active tree is ${liveActive} and its fee wallet is ${liveFee ?? "none (the Float)"}; this plan names tree ${routed.activeTree ?? 0} and ${routed.feeWallet ? routed.feeWallet.toBase58() : "the Float"}. Plan again with the current pool and config. Nothing will be signed.` });
    }
  }
  if (session.kind === "shield" && !sponsored && !deposited && !appended) {
    // Op 53 opens the pending deposit (its rent comes back at op 55) and the permanent 33-byte seen marker.
    refundable = await rent(PENDING_BYTES);
    permanent = rNull;
  }
  if (spend) {
    nfStatus = nfInfo ? new Uint8Array(nfInfo.data)[0] ?? null : 0;
    if (!nfInfo || nfInfo.data.length === 0) permanent = rNull;
    // G17-G19: a note another session paid. Before birth: spent, sign nothing. Born before that payout and not yet
    // attached: the plan is signed up to attach (op 39) only, then op 45 returns the stake (send.ts, race.ts).
    // Born late, or already attached: nothing more of this plan is signed.
    const race = lostRaceOf(session, nfInfo, sessInfo);
    // B-04: after the payout (the tombstone names this session) only the close is left; it needs no live root.
    paidHere = !!nfInfo && nfInfo.owner.equals(programId) && nfInfo.data.length === 33 && nfInfo.data[0] === 2
      && Buffer.from(nfInfo.data.subarray(1, 33)).equals(sessionAcc!.toBuffer());
    own = sessionStateOf(programId, intent.root!, sessInfo, ctx.context.slot);
    // B-06: the query account is opened for the queries; after the payout only the close (op 42) is left, which opens none.
    if (!queryInfo && !paidHere) refundable = rQuery;
    if (race && race.born && race.stakeBack && !race.attached) {
      warnings.push({ code: "NOTE_PAID_ELSEWHERE", message: lostRaceError(race).message });
    } else if (race) {
      const e = lostRaceError(race);
      blockers.push({ kind: "block", code: e.code, message: e.message });
    } else if (nfStatus === 2 && !paidHere && !session.txs.some((tx) => tx.ixs.some((ix) => ix.op === 41) && tx.signature)) {
      blockers.push({ kind: "block", code: "NOTE_SPENT", message: "This note was already spent. Nothing will be signed." });
    }
    if (!sessInfo || sessInfo.data.length < SESSION_BYTES) {
      // Freeze 2 P1a/P1b + reviewer F10: compare free float after rent floor and reservations against no-cache phase-1 need.
      floatNeeded = rSession + rInput + rProgress + rOutput;
      if (freeFloat < floatNeeded) {
        blockers.push({ kind: "wait", code: "FLOAT_SHORT", message: QUEUE_TEXT });
      }
    }
    const view = readNoteTree(new Uint8Array(treeInfo.data));
    const n = Math.min(view.rootCount, ROOT_RING_LEN);
    for (let age = 0; age < n; age++) {
      if (bytesEq(ringSlot(view, (view.ringHead + ROOT_RING_LEN - age) % ROOT_RING_LEN), intent.root!)) {
        rootsLeft = ROOT_RING_LEN - 1 - age;
        // One root per inserted leaf (the empty root is count 1), so the root `age` back holds nextIndex - age leaves.
        if (view.rootCount === view.nextIndex + 1) leavesAtRoot = view.nextIndex - age;
        break;
      }
    }
    rootLive = rootsLeft !== null;
    if (rootLive && treeInfo.owner.equals(programId)) {
      const anchored = anchorRecoveryRoot(session, treeInfo.data);
      if (anchored !== undefined) recoveryRootCount = Math.max(recoveryRootCount ?? 0, anchored);
    }
    // The ring is read at first birth only (lifecycle.rs); a born session answers to its pin and deadline.
    const admitted = paidHere || own.pinned;
    if (!rootLive && !admitted) blockers.push({ kind: "block", code: "STALE_ROOT", message: "The proof's tree root has rolled out of the last 256 roots. Make a new proof; nothing was signed." });
    else if (!admitted && rootsLeft! < 32) warnings.push({ code: "ROOT_AGING", message: `Only ${rootsLeft} more deposits or payouts before this proof expires. Send now or prove again.` });
    if (own.expired && !paidHere) blockers.push({ kind: "block", code: "SESSION_EXPIRED", message: "This session passed its deadline, so the program will not pay it. Only the reclaim (op 45) is left; nothing was signed." });
    if (intent.pubSign === 0 && intent.amount > 0n && !paidHere) {
      if (intent.amount > maxPub) blockers.push({ kind: "block", code: "VALUE_CAP", message: "The amount is above the pool's per-exit cap (Custom 158)." });
      if (poolLamports - intent.amount < rPool) blockers.push({ kind: "block", code: "POOL_SHORT", message: "The pool cannot pay this amount and stay rent-exempt." });
    }
  }
  // V7 E2a finding 1: while Config[180] is set the program refuses a deposit (op 53) and a top-up's birth (op 43) with
  // 196; every exit keeps working. Same rule as the site (lib/pool/pause depositBlocked): only a start not yet on chain
  // waits (a landed op 53's append still runs), and a pause that cannot be read blocks nothing.
  const starts = session.kind === "shield" ? !deposited && !appended : session.kind === "topup" && !own.born;
  if (starts && pausedNow(programId, configInfo)) blockers.push({ kind: "wait", code: "PAUSED", message: PAUSED_NOTICE });
  // Review G1-14: the program (9728fe8 lifecycle.rs born_relayed) births every withdrawal whose recipient is not the
  // payer in capped mode 2, where op 23 is refused (Custom 23) and the note waits for reclaim. Sign none of it.
  if (session.kind === "withdraw" && session.recipient !== session.payer && session.txs.some((tx) => tx.ixs.some((ix) => ix.op === 23))) {
    blockers.push({ kind: "block", code: "FULL_PATH_NEEDS_SELF", message: "A withdrawal to another address goes the capped way: the relay, or a wallet that signs the faster format (sendV1Session). The full path only pays back to the wallet that sends it. Nothing was signed." });
  }
  // After op 53 (shield) or the payout (top-up) the amount is already in the pool: nothing is owed or capped again.
  const amountOwed = intent.pubSign === 1 && !deposited && !appended && !paidHere ? intent.amount : 0n;
  if (session.kind !== "float-topup" && amountOwed > 0n && poolLamports + amountOwed > valueCap + rPool) {
    blockers.push({ kind: "wait", code: "VALUE_CAP", message: "The pool is at its value cap (Custom 162). Try a smaller amount, or wait for exits." });
  }
  const walletContrib = !deposited && !appended && !paidHere && (session.kind === "topup" || (session.kind === "shield" && !sponsored)) ? contrib : 0n;
  // B3-D5 (R3-S2): the wallet is a system account and must stay rent-exempt after each step, or the runtime refuses
  // the transaction (InsufficientFundsForRent, account 0). So whatever it pays, it also keeps rent(0) back.
  const spends = fee + refundable + permanent + walletContrib + amountOwed;
  const payerNeeds = spends > 0n ? spends + await rent(0) : 0n;
  if (payerLamports < payerNeeds) blockers.push({ kind: "block", code: "PAYER_SHORT", message: "The wallet does not hold enough SOL for this amount and the fees." });
  if (session.kind === "withdraw" && intent.pubSign === 0 && !paidHere) {
    // B3-D2 (same rule as pool-relayer admission.ts): paid to another address, the net payout alone must make an empty
    // account rent-exempt. That address's balance does not count: its holder can move it away before op 41, and the
    // payer's stake is then forfeit. A wallet paying itself keeps its own balance in the sum.
    const self = session.recipient === session.payer;
    const repayment = self ? 0n : maxRelayKLamports(rNull);
    const destRent = self ? await rent(destInfo?.data.length ?? 0) : await rent(0);
    if ((self ? BigInt(destInfo?.lamports ?? 0) : 0n) + intent.amount - contrib - repayment < destRent) {
      blockers.push({ kind: "block", code: "DESTINATION_BELOW_RENT", message: DESTINATION_BELOW_RENT_TEXT });
    }
  }
  if (spend && !paidHere) {
    // B5-M1: op 41 derives session, stake ("query"), and nullifier PDAs via find_program_address (1,500 CU/try).
    // Gate r5 worst D0 is 1,329,748 CU vs 1,400,000 CU ceiling (70,252 CU spare = 46 tries); cap at 40 tries (1,389,748 CU).
    const pdaExtraTries = (255 - sessionP!.bump) + (255 - queryP!.bump) + (255 - nullifierP!.bump);
    if (pdaExtraTries > MAX_LIFECYCLE_PDA_EXTRA_TRIES) {
      blockers.push({ kind: "block", code: "RELAY_CU_BUDGET", message: RELAY_CU_BUDGET_TEXT });
    }
  }
  if (isReservedAccountKey(intent.destination)) {
    blockers.push({ kind: "block", code: "DESTINATION_RESERVED", message: DESTINATION_RESERVED_TEXT });
  }
  if (nullifier && intent.destination.equals(nullifier)) {
    blockers.push({ kind: "block", code: "DESTINATION_IS_NULLIFIER", message: DESTINATION_IS_NULLIFIER_TEXT });
  }
  if (destInfo?.executable || intent.destination.equals(programId)) blockers.push({ kind: "block", code: "DESTINATION_IS_PROGRAM", message: "The destination is a program account." });
  if (destInfo?.owner.equals(SYSVAR_OWNER)) blockers.push({ kind: "block", code: "DESTINATION_IS_SYSVAR", message: "The destination is a sysvar; a payout to it cannot land." });

  let changeLamports: bigint | null = null;
  let changeChecked: Review["changeChecked"] = "not-checked";
  if (o.outputNote && intent.newNote) {
    const mine = noteFromSeed(o.outputNote.seed, o.outputNote.value).commitmentBytes;
    if (!bytesEq(mine, intent.newNote)) {
      blockers.push({ kind: "block", code: "OUTPUT_NOTE_MISMATCH", message: "The proof's new note is not the note you hold. Signing would lose that value." });
    } else { changeLamports = o.outputNote.value; changeChecked = "matches"; }
  } else if (spend && session.kind === "withdraw") {
    warnings.push({ code: "CHANGE_NOT_CHECKED", message: "Change was not checked against a note you hold." });
  }

  const leafIndex = o.leafIndex ?? null;
  const since = !spend || leafIndex === null || leavesAtRoot === null ? null
    : depositsSince(BigInt(leavesAtRoot), BigInt(leafIndex + 1));
  const ps = privacyStatus(o.level, since ?? 0n, []);
  if (spend && since === null && o.level !== "low" && (own.born || paidHere)) {
    // The crowd was counted before birth; a born proof's count cannot change by waiting, and a wait here forfeits the stake.
    warnings.push({ code: "PRIVACY_UNKNOWN", message: "This session's proof root left the ring, so its crowd is not counted again. It was checked before the session opened." });
  } else if (spend && since === null && o.level !== "low") {
    blockers.push({ kind: "wait", code: "PRIVACY_UNKNOWN", message: "The crowd at this proof's root cannot be counted (the note's place in the tree is unknown), so the privacy level cannot be checked." });
  } else if (spend && !ps.met) {
    blockers.push({ kind: "wait", code: "PRIVACY_WAIT", message: `This proof was made when ${since} other notes followed yours; ${o.level} needs ${ps.threshold}. Notes added since do not count for this proof. Make a new proof after ${ps.remaining} more notes.` });
  }

  const topupSol = (l: bigint) => `${(Number(l) / 1e9).toFixed(9).replace(/0+$/, "").replace(/\.$/, "")} SOL`;
  const destinationLabel = session.kind === "topup"
    ? (contrib > 0n
      ? `Your wallet pays the top-up into your note (plus ${topupSol(contrib)} to ${liveFee ? "the pool fee wallet" : "the float"}).`
      : "Your wallet pays the top-up into your note (0 SOL note action fee).")
    : intent.destinationLabel;
  const partial: Omit<Review, "bindingDigest"> = {
    v: 1,
    kind: session.kind,
    asset: "SOL",
    programId: session.programId,
    payer: session.payer,
    amountLamports: intent.amount.toString(),
    destination: intent.destination.toBase58(),
    destinationLabel,
    newNoteCommitment: intent.newNote ? hex(intent.newNote) : null,
    changeLamports: changeLamports?.toString() ?? null,
    changeChecked,
    networkFeeLamports: fee.toString(),
    transactions: unsent.length,
    refundableRentLamports: refundable.toString(),
    permanentRentLamports: permanent.toString(),
    payerNeedsLamports: payerNeeds.toString(),
    payerLamports: payerLamports.toString(),
    protocolFeeLamports: "0",
    ...feeLines({ kind: session.kind, route: routeFor(o.level, session.kind, { relay: o.relay }), networkFeeLamports: fee, txCount: sponsored ? signatureUnits : programSignatureUnits(session),
      // Spend: the nullifier record rent the payer still has to fund (the program's K counts only that shortfall).
      // Shield: the seen marker's rent (33 B, the same size), permanent, or repaid to a sponsor.
      recordRentLamports: session.kind === "float-topup" ? 0n : spend ? (rNull > nfLamports ? rNull - nfLamports : 0n) : rNull,
      sponsored,
      payerIsRecipient: intent.destination.equals(payer),
      feeOnlyRelayed: session.kind === "transfer" && intent.amount > contrib,
      contributionLamports: contrib,
      pubAmountLamports: intent.amount,
      capTx: (() => {
        const isCapped = session.txs.some((tx) => tx.ixs.some((ix) => ix.op === 24 || ix.op === 25));
        const is192 = (configData[73] ?? QUERIES_T192) === QUERIES_T192;
        return isCapped ? (is192 ? CAP_TX_CAPPED_T192 : CAP_TX_CAPPED_T128) : (is192 ? CAP_TX_FULL_T192 : CAP_TX_FULL_T128);
      })() }),
    privacy: {
      level: o.level, crowd: spend && leavesAtRoot !== null ? String(leavesAtRoot) : null, since: since?.toString() ?? null,
      threshold: ps.threshold, met: spend ? ps.met : true, remaining: since === null ? null : ps.remaining.toString(),
      countedAt: spend && leavesAtRoot !== null ? "proof-root" : "none",
    },
    chain: {
      slot: ctx.context.slot,
      readAtMs: now(),
      poolLamports: poolLamports.toString(),
      maxPubAmount: maxPub.toString(),
      valueCap: valueCap.toString(),
      floatLamports: floatLamports.toString(),
      floatReserved: floatReserved.toString(),
      freeFloatLamports: freeFloat.toString(),
      floatNeeded: floatNeeded?.toString() ?? null,
      rootLive,
      rootsLeft,
      nullifierStatus: nfStatus,
      destinationExists: destInfo !== null,
      destinationLamports: destInfo ? String(destInfo.lamports) : null,
    },
    warnings,
    blockers,
    ...(recoveryRootCount !== null ? { recoveryRootCount } : {}),
    planDigest: planDigest(session),
  };
  return { ...partial, bindingDigest: bindingOf(partial) };
}

/** The pool's pause from a Config account the program owns; false when it is not one or cannot be decoded. */
function pausedNow(programId: PublicKey, config: { owner: PublicKey; data: Uint8Array | Buffer }): boolean {
  if (!config.owner.equals(programId)) return false;
  try { return decodePauseState(new Uint8Array(config.data)).paused; } catch { return false; }
}

/** Signing is allowed only when nothing blocks or waits. */
export function canSign(review: Review | null): boolean {
  return review !== null && review.blockers.length === 0;
}

/** The review shown and the review read at click time must bind the same values. */
export function assertSameReview(shown: Review, fresh: Review): void {
  if (shown.bindingDigest === fresh.bindingDigest && bindingOf(shown) === shown.bindingDigest) return;
  const fields = (["kind", "amountLamports", "destination", "newNoteCommitment", "changeLamports", "networkFeeLamports", "transactions", "refundableRentLamports", "permanentRentLamports", "planDigest"] as const)
    .filter((k) => shown[k] !== fresh[k]);
  if (shown.floatContribution.lamports !== fresh.floatContribution.lamports || shown.cost.lamports !== fresh.cost.lamports) fields.push("fees" as never);
  if (shown.privacy.level !== fresh.privacy.level || shown.privacy.crowd !== fresh.privacy.crowd) fields.push("privacy" as never);
  throw new PoolError("REVIEW_MISMATCH", "What was shown is not what would be signed now. Review again.", null, { fields });
}

/**
 * The built transaction must be exactly the reviewed step: same fee payer, same program instructions,
 * same accounts and data, same compute budget. Anything else blocks signing.
 */
export function assertStepTx(session: SessionFile, index: number, tx: Transaction): void {
  const want = ixsOf(session, index);
  const okPayer = tx.feePayer?.toBase58() === session.payer;
  const same = okPayer && tx.instructions.length === want.length && tx.instructions.every((ix, k) => {
    const w = want[k]!;
    return ix.programId.equals(w.programId) && Buffer.from(ix.data).equals(Buffer.from(w.data)) && ix.keys.length === w.keys.length &&
      ix.keys.every((a, j) => a.pubkey.equals(w.keys[j]!.pubkey) && a.isSigner === w.keys[j]!.isSigner && a.isWritable === w.keys[j]!.isWritable);
  });
  if (!same) throw new PoolError("REVIEW_MISMATCH", "A built transaction is not the reviewed step. Nothing was signed.", null, { index });
}

