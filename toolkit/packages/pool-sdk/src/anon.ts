// Anonymous vault setup on our pool: deposit from any wallet, keep the note, wait for a crowd, then exit from a fresh
// browser to the new vault and its device, with change kept. Pure functions: no RPC, no signing, no fetch.
// Spec: reviewer-anonvault/DESIGN.md and REVIEWER-REVIEW-2026-11-27.md (follow-up, section 3). The program parts that are
// not built yet are named by the constants below and stay off until the program has them.
import { Connection, PublicKey } from "@solana/web3.js";
import { hex, unhex } from "./bytes.ts";
import { DESTINATION_BELOW_RENT_TEXT, PoolError } from "./errors.ts";
import { DISPLAY_NULLIFIER_RENT_LAMPORTS, assertLiveRent, maxRelayKLamports } from "./fees.ts";
import { CAP_TX_T192, MIN_DEPOSIT_LAMPORTS } from "./layout.ts";
import { noteFromSeed } from "./note.ts";
import { PRIVACY_LEVELS, depositsSince, privacyStatus, type CountSample, type PrivacyLevel, type PrivacyStatus } from "./privacy.ts";
import { clusterFromGenesis, type PoolCluster } from "./prover.ts";
import { checkRecipient } from "./reserved.ts";
import { addNote, type NotePlaintext, type NoteRecord } from "./store.ts";

/** Owner 2026-11-27: a fixed 0.0001 SOL to the float on every exit. Not ours: the float pays rent for sessions. */
export const FLOAT_FEE_LAMPORTS = 100_000n;
/** A deposit-only counter in the pool account does not exist yet. Until it does the crowd is "later notes". */
export const DEPOSIT_COUNT_OFFSET: number | null = null;
/** One spend switch per cluster. mainnet-beta ON at launch (pool day step 7, 2026-12-20, RUNBOOK 6.5: flipped last, on purpose). */
export const SPEND_ENABLED: Record<PoolCluster, boolean> = {
  localnet: true,
  devnet: true,
  "mainnet-beta": true,
};

/** True only when `cluster` is a known PoolCluster whose switch in SPEND_ENABLED is true. Fails closed otherwise. */
export function spendEnabled(cluster: PoolCluster | string | null | undefined): boolean {
  if (cluster === "localnet" || cluster === "devnet" || cluster === "mainnet-beta") {
    return SPEND_ENABLED[cluster] === true;
  }
  return false;
}

/**
 * Enforce SPEND_ENABLED against the RPC's genesis hash (and optional caller-declared cluster).
 * Refuses with PoolError("SPEND_OFF") whenever the cluster is off, unknown, mismatched, or unreadable.
 */
export async function assertSpendEnabled(
  connection: Pick<Connection, "getGenesisHash"> & { rpcEndpoint?: string },
  cluster?: PoolCluster,
): Promise<PoolCluster> {
  if (cluster !== undefined && !spendEnabled(cluster)) {
    throw new PoolError("SPEND_OFF", `Spends are off on ${cluster}. Nothing was signed or sent.`, null, { cluster });
  }
  let genesis: string;
  try {
    genesis = await connection.getGenesisHash();
  } catch {
    throw new PoolError("SPEND_OFF", "Could not read the cluster genesis hash. Nothing was signed or sent.", null, { cluster: cluster ?? null });
  }
  const detected = clusterFromGenesis(genesis, connection.rpcEndpoint);
  if (!detected || !spendEnabled(detected)) {
    throw new PoolError("SPEND_OFF", `Spends are off on ${detected ?? "this cluster"}. Nothing was signed or sent.`, null, { cluster: detected, genesis });
  }
  if (cluster !== undefined && detected !== cluster) {
    throw new PoolError("SPEND_OFF", `The RPC cluster (${detected}) does not match ${cluster}. Nothing was signed or sent.`, null, { cluster, detected, genesis });
  }
  return detected;
}
/** The site does not accept a note-paid credit yet: the issuer only reads a top-level System transfer. */
export const NOTE_PAID_CREDIT_ACCEPTED = false;
/** Display fallback rent rate (2,575 lamports/byte x 1.0). Read live getMinimumBalanceForRentExemption before quoting. */
export const DISPLAY_LAMPORTS_PER_BYTE = 2_575n;
/** @deprecated Display fallback only — read live rent from the cluster. */
export const ESTIMATE_LAMPORTS_PER_BYTE = DISPLAY_LAMPORTS_PER_BYTE;

export const CROWD_UNIT = DEPOSIT_COUNT_OFFSET === null ? "later notes" : "later deposits";

const cryptoRandom = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));

/**
 * The most the relay's costs can take from an exit (the final fee rule, owner 2026-11-27): the program's K, repaid from
 * the note to whoever paid the session, is at most the spent-note record's rent + 5,000 x the T192 cap (96). The
 * program refuses a relayed exit whose amount is below this plus the contribution at session birth (G_EXIT_COST,
 * lifecycle.rs: kmax = rent(33) + 5,000 x cap). There is no relay fee to set: the program fixes K, and the review
 * shows it exactly (fees.ts programSignatureUnits) before anything is signed.
 */
export const exitCostMaxLamports = (recordRentLamports: bigint = DISPLAY_NULLIFIER_RENT_LAMPORTS): bigint =>
  maxRelayKLamports(recordRentLamports, CAP_TX_T192);
/** Display fallback for exitCostMaxLamports() at 2,575 x 1.0; pass live rent(33) via exitCostMaxLamports(rent33). */
export const DISPLAY_EXIT_COST_MAX_LAMPORTS = exitCostMaxLamports();
/** @deprecated Display fallback only — use exitCostMaxLamports(liveRent33). */
export const EXIT_COST_MAX_LAMPORTS = DISPLAY_EXIT_COST_MAX_LAMPORTS;

export interface ExitRent {
  /** Live 33-byte nullifier rent from getMinimumBalanceForRentExemption(33). */
  recordRentLamports?: bigint;
  /** Live 0-byte account rent from getMinimumBalanceForRentExemption(0). */
  emptyAccountRentLamports?: bigint;
  /** Round 5 (reviewer S2-L4): the pool's note action fee as Config holds it (op 60 may change it); default 0.0001 SOL. */
  contributionLamports?: bigint;
}

export interface ExitSplit {
  noteValue: bigint;
  /** The least the recipient gets. It gets this plus whatever of costMax the program's K does not use. */
  toRecipient: bigint;
  /** Held for the program's K (exitCostMaxLamports(rent33)); the unused part goes to the recipient, never to the relay. */
  costMax: bigint;
  floatFee: bigint;
  /** What the proof moves out of the pool: toRecipient + costMax + floatFee. */
  pubAmount: bigint;
  /** What stays in the new change note. */
  change: bigint;
}

/** Any amount, change kept. Refuses an exit that pays nothing or that the note cannot cover. */
export function splitExit(noteValue: bigint, toRecipient: bigint, rent?: ExitRent): ExitSplit {
  if (toRecipient <= 0n) throw new PoolError("BAD_EXIT", "Pay out a positive amount.");
  const emptyRent = assertLiveRent(rent?.emptyAccountRentLamports, "empty account rent (rent(0))");
  if (toRecipient < emptyRent) {
    throw new PoolError("DESTINATION_BELOW_RENT", DESTINATION_BELOW_RENT_TEXT, null, {
      toRecipient: toRecipient.toString(), min: emptyRent.toString(),
    });
  }
  const recordRent = assertLiveRent(rent?.recordRentLamports, "record rent (rent(33))");
  const costMax = exitCostMaxLamports(recordRent);
  const floatFee = rent?.contributionLamports ?? FLOAT_FEE_LAMPORTS;
  const pubAmount = toRecipient + costMax + floatFee;
  if (pubAmount > noteValue) {
    throw new PoolError("EXIT_TOO_BIG", "The note does not hold this amount plus the network cost.", null, {
      note: noteValue.toString(), need: pubAmount.toString(),
    });
  }
  return { noteValue, toRecipient, costMax, floatFee, pubAmount, change: noteValue - pubAmount };
}

/** Local record of a note in the encrypted file. Extra fields are optional so version-1 files still open. */
export interface AnonNote extends NoteRecord {
  state?: "deposit-planned" | "unspent" | "change-planned" | "spent";
  level?: PrivacyLevel;
  /** Hex of wallets this note must never pay: the deposit wallet. Encrypted with the note, never sent. */
  avoid?: string[];
  /** The note this one is change of. */
  parent?: string;
  /** Recipient bound to this saved change plan. Missing on older plans: abandon and plan again. */
  exitRecipientHex?: string;
  /** V7 rollover: the note tree this note was appended to (the pool's active tree then). Missing = tree 0. A spend
   *  proves against this tree's leaves and names it at birth (op 43) and finalize (op 40). */
  tree?: number;
}

/** The note tree a saved note lives in (0 for notes saved before the rollover). */
export function noteTreeOf(note: AnonNote): number {
  return note.tree ?? 0;
}

function rid(random: (n: number) => Uint8Array): string {
  return hex(random(8));
}

/** A new deposit note. Saved into the plaintext BEFORE any deposit is built, so the seed is never only in memory. */
export function planDepositNote(plain: NotePlaintext, input: {
  lamports: bigint; level: PrivacyLevel; depositWallet?: PublicKey; random?: (n: number) => Uint8Array;
}): { plain: NotePlaintext; note: AnonNote; pre: Uint8Array; commitment: Uint8Array } {
  if (input.lamports < MIN_DEPOSIT_LAMPORTS) throw new PoolError("MIN_DEPOSIT", "A deposit is at least 0.01 SOL.", 166, { guard: 66 });
  if (!(input.level in PRIVACY_LEVELS)) throw new PoolError("BAD_LEVEL", "Level is low, medium, high, or ultra.");
  const random = input.random ?? cryptoRandom;
  const seed = random(32);
  const opened = noteFromSeed(seed, input.lamports);
  const note: AnonNote = {
    id: rid(random), seedHex: hex(seed), value: input.lamports.toString(), birthCount: null,
    state: "deposit-planned", level: input.level,
    avoid: input.depositWallet ? [hex(input.depositWallet.toBytes())] : [],
  };
  return { plain: addNote(plain, note), note, pre: opened.preBytes, commitment: opened.commitmentBytes };
}

/** After op 55 lands: the tree's next index read then. It can only be at or past this leaf, so the count never runs ahead. */
/** `nextIndexAfterAppend`: the pool's note count after the append (every tree); `tree`: the tree it went into. */
export function confirmDeposit(plain: NotePlaintext, id: string, nextIndexAfterAppend: number, tree?: number): NotePlaintext {
  return updateNote(plain, id, (n) => {
    if (n.state !== "deposit-planned" && n.state !== undefined) throw new PoolError("BAD_NOTE_STATE", "This note's deposit is already confirmed.");
    return { ...n, state: "unspent", birthCount: String(nextIndexAfterAppend), ...(tree ? { tree } : {}) };
  });
}

export function noteById(plain: NotePlaintext, id: string): AnonNote {
  const n = plain.notes.find((x) => x.id === id) as AnonNote | undefined;
  if (!n) throw new PoolError("NO_NOTE", "That note is not in this file.");
  return n;
}

function updateNote(plain: NotePlaintext, id: string, f: (n: AnonNote) => AnonNote): NotePlaintext {
  noteById(plain, id);
  return { ...plain, notes: plain.notes.map((n) => n.id === id ? f(n as AnonNote) : n) };
}

/** Notes that can be spent: confirmed, not spent, not planned elsewhere. */
export function spendable(plain: NotePlaintext): AnonNote[] {
  return (plain.notes as AnonNote[]).filter((n) => (n.state ?? "unspent") === "unspent" && BigInt(n.value) > 0n);
}

/** Sum locally spendable notes whose nullifier record is absent. A failed read leaves the balance unknown. */
export async function noteFileBalance(
  plain: NotePlaintext,
  { isSpent }: { isSpent: (nullifierHash: Uint8Array) => Promise<boolean> },
): Promise<{ lamports: bigint; notes: number; spentOnChain: number }> {
  let lamports = 0n, notes = 0, spentOnChain = 0;
  for (const note of spendable(plain)) {
    const value = BigInt(note.value);
    const { nullifierHash } = noteFromSeed(unhex(note.seedHex), value);
    if (await isSpent(nullifierHash)) {
      spentOnChain++;
    } else {
      lamports += value;
      notes++;
    }
  }
  return { lamports, notes, spentOnChain };
}

export interface CrowdRead {
  unit: typeof CROWD_UNIT;
  status: PrivacyStatus;
  /** Null when the note's deposit was not confirmed, so there is nothing to count from. */
  since: bigint | null;
}

/** Crowd for one note: tree appends after its birth. `samples` are tree next-index readings for the rate. */
export function crowdFor(note: AnonNote, level: PrivacyLevel, nextIndex: number, samples: readonly CountSample[]): CrowdRead {
  if (note.birthCount === null) {
    return { unit: CROWD_UNIT, since: null, status: { ...privacyStatus(level, 0n, []), etaMs: null, etaReason: "the deposit is not confirmed yet" } };
  }
  const since = depositsSince(BigInt(nextIndex), BigInt(note.birthCount));
  return { unit: CROWD_UNIT, since, status: privacyStatus(level, since, samples) };
}

/** Refuse a payout to a wallet this note came from, the relayer, or an unpayable recipient (D5-1, A6-L2, D6-1). */
export function checkFresh(
  note: AnonNote,
  recipient: PublicKey,
  relayer: PublicKey,
  opts: { programId: PublicKey; toRecipient?: bigint | null; emptyAccountRentLamports?: bigint },
): void {
  if (!opts?.programId) {
    throw new PoolError("CONFIG", "The pool program id is required to check a recipient.");
  }
  const r = hex(recipient.toBytes());
  if ((note.avoid ?? []).includes(r)) throw new PoolError("RECIPIENT_IS_DEPOSITOR", "This address paid the deposit. Paying it back links the two.");
  if (recipient.equals(relayer)) throw new PoolError("RECIPIENT_IS_PAYER", "The relay pays the session. Pay out to the vault or its device.");
  const nullifierHash = noteFromSeed(unhex(note.seedHex), BigInt(note.value)).nullifierHash;
  checkRecipient(recipient, {
    programId: opts.programId,
    nullifierHash,
    toRecipient: opts.toRecipient,
    emptyAccountRentLamports: opts.emptyAccountRentLamports,
  });
}

export interface ExitIntent {
  /** 2: the proof binds the recipient's address itself (the program pays it; no relay fee, no last slot). */
  v: 2;
  /** Public. Everything here is what the relay and the chain see anyway. No seed, no leaf index, no note value. */
  recipient: string;
  toRecipient: string;
  costMax: string;
  floatFee: string;
  pubAmount: string;
  relayer: string;
  /** Public nullifier hash (64 hex chars) of the spent note, so checkExitIntent and the relay route verify own-nullifier PDA directly. */
  nullifierHash: string;
  memo?: string;
}

export interface PlannedExit {
  plain: NotePlaintext;
  intent: ExitIntent;
  split: ExitSplit;
  /** Change note id, already in `plain` as "change-planned". Save `plain` before anything is proved or sent. */
  changeId: string;
  /** 36-byte pre-output for the prover. It opens to the change note, so the change is never lost. */
  preOut: Uint8Array;
  witnessSeed: Uint8Array;
}

/**
 * One exit from `noteId`: the change note is created and put into the file first, then the public intent is built.
 * The caller saves `plain` (encrypted), then proves with `witnessSeed`, `preOut`, recipient = the recipient's address
 * and pubAmount = split.pubAmount, then hands the bundle and `intent` to the relay. The relay builds the session; its
 * review shows the exact K before anything is signed.
 */
export function planExit(plain: NotePlaintext, input: {
  noteId: string; recipient: PublicKey; relayer: PublicKey; toRecipient: bigint;
  programId: PublicKey; memo?: string; random?: (n: number) => Uint8Array;
  recordRentLamports?: bigint; emptyAccountRentLamports?: bigint; contributionLamports?: bigint;
}): PlannedExit {
  const note = noteById(plain, input.noteId);
  if ((note.state ?? "unspent") !== "unspent") throw new PoolError("BAD_NOTE_STATE", "This note is not ready to spend.", null, { state: note.state });
  checkFresh(note, input.recipient, input.relayer, {
    programId: input.programId,
    toRecipient: input.toRecipient > 0n ? input.toRecipient : undefined,
    emptyAccountRentLamports: input.emptyAccountRentLamports,
  });
  const split = splitExit(BigInt(note.value), input.toRecipient, {
    recordRentLamports: input.recordRentLamports,
    emptyAccountRentLamports: input.emptyAccountRentLamports,
    contributionLamports: input.contributionLamports,
  });
  const random = input.random ?? cryptoRandom;
  const changeSeed = random(32);
  const change: AnonNote = {
    id: rid(random), seedHex: hex(changeSeed), value: split.change.toString(), birthCount: null,
    state: "change-planned", level: note.level, avoid: note.avoid, parent: note.id,
    exitRecipientHex: hex(input.recipient.toBytes()),
  };
  const next = addNote(updateNote(plain, note.id, (n) => ({ ...n, state: "change-planned" })), change);
  const out = noteFromSeed(changeSeed, split.change);
  const witnessSeed = unhex(note.seedHex);
  const nullifierHash = hex(noteFromSeed(witnessSeed, BigInt(note.value)).nullifierHash);
  return {
    plain: next,
    split,
    changeId: change.id,
    preOut: out.preBytes,
    witnessSeed,
    intent: {
      v: 2,
      recipient: input.recipient.toBase58(),
      toRecipient: split.toRecipient.toString(),
      costMax: split.costMax.toString(),
      floatFee: split.floatFee.toString(),
      pubAmount: split.pubAmount.toString(),
      relayer: input.relayer.toBase58(),
      nullifierHash,
      ...(input.memo ? { memo: input.memo } : {}),
    },
  };
}

/** After payout lands: the input is spent and the change counts from the tree index read then. */
/** The change went into the pool's active tree at payout (`tree`), whichever tree the spent note came from. */
export function confirmExit(plain: NotePlaintext, spentId: string, changeId: string, nextIndexAfterPayout: number, tree?: number): NotePlaintext {
  const a = updateNote(plain, spentId, (n) => ({ ...n, state: "spent" }));
  return updateNote(a, changeId, (n) => ({ ...n, state: "unspent", birthCount: String(nextIndexAfterPayout), ...(tree ? { tree } : {}) }));
}

/** Cancel this local plan without claiming the input spendable or deleting its possible change. */
export function abandonExit(plain: NotePlaintext, spentId: string, changeId: string): NotePlaintext {
  const note = noteById(plain, spentId), change = noteById(plain, changeId);
  if (spentId === changeId || change.parent !== note.id || change.state !== "change-planned" || note.state !== "change-planned") {
    throw new PoolError("BAD_PROGRESS", "The saved input and change do not form a planned exit.");
  }
  // Local cancellation cannot revoke a proof on another surface. Keep both seeds and the input locked.
  return plain;
}

/** What a relay checks before it signs anything: its own name, a recipient address, and sums that hold the program's
 *  largest K and the fixed contribution (the program refuses less at session birth). */
export function checkExitIntent(
  intent: ExitIntent,
  relayer: PublicKey,
  opts: { programId: PublicKey; nullifierHash?: Uint8Array; recordRentLamports?: bigint; emptyAccountRentLamports?: bigint; contributionLamports?: bigint },
): void {
  if (!opts?.programId) {
    throw new PoolError("CONFIG", "The pool program id is required to check an exit intent.");
  }
  if (intent.v !== 2) throw new PoolError("BAD_INTENT", "Unknown intent version.");
  if (intent.relayer !== relayer.toBase58()) throw new PoolError("BAD_INTENT", "This intent names another relay.");
  let recipientKey: PublicKey;
  try { recipientKey = new PublicKey(intent.recipient); } catch { throw new PoolError("BAD_INTENT", "The recipient is not an address."); }
  if (typeof intent.nullifierHash !== "string" || !/^[0-9a-f]{64}$/i.test(intent.nullifierHash)) {
    throw new PoolError("BAD_INTENT", "The intent must carry a 64-hex nullifier hash.");
  }
  const intentNullifierHash = unhex(intent.nullifierHash);
  const to = BigInt(intent.toRecipient), cost = BigInt(intent.costMax), fee = BigInt(intent.floatFee);
  const contrib = opts.contributionLamports ?? FLOAT_FEE_LAMPORTS;
  if (fee !== contrib) throw new PoolError("BAD_INTENT", `The note action fee is the pool's ${contrib} lamports.`);
  const recordRent = assertLiveRent(opts.recordRentLamports, "record rent (rent(33))");
  const emptyRent = assertLiveRent(opts.emptyAccountRentLamports, "empty account rent (rent(0))");
  if (cost !== exitCostMaxLamports(recordRent)) throw new PoolError("BAD_INTENT", "The network cost held is not the program's largest K.");
  if (to <= 0n || to + cost + fee !== BigInt(intent.pubAmount)) throw new PoolError("BAD_INTENT", "The amounts do not add up to the public amount.");
  checkRecipient(recipientKey, {
    programId: opts.programId,
    nullifierHash: opts.nullifierHash ?? intentNullifierHash,
    toRecipient: to,
    emptyAccountRentLamports: emptyRent,
  });
}

/**
 * A setup credit paid from a note (DESIGN.md section 3, option 1). The exit pays the signed quote to the issuer's
 * address and the payout transaction carries the memo `rq1:<sha256(blinded)>`. The issuer must read a pool payout
 * for that; today it reads only a System transfer, so `accepted` is false and nothing should be proved for it.
 */
export function planCreditFromNote(plain: NotePlaintext, input: {
  noteId: string; issuer: PublicKey; relayer: PublicKey; quoteLamports: bigint; memo: string;
  programId: PublicKey; random?: (n: number) => Uint8Array;
  recordRentLamports?: bigint; emptyAccountRentLamports?: bigint;
}): PlannedExit & { accepted: boolean; reason: string } {
  if (!/^rq1:[0-9a-f]{64}$/.test(input.memo)) throw new PoolError("BAD_MEMO", "The memo is rq1: and 64 hex characters.");
  const exit = planExit(plain, {
    noteId: input.noteId, recipient: input.issuer, relayer: input.relayer, toRecipient: input.quoteLamports,
    programId: input.programId,
    memo: input.memo, random: input.random,
    recordRentLamports: input.recordRentLamports,
    emptyAccountRentLamports: input.emptyAccountRentLamports,
  });
  return {
    ...exit,
    accepted: NOTE_PAID_CREDIT_ACCEPTED,
    reason: "The issuer accepts only a wallet payment today. A pool payout to it is not read as a purchase.",
  };
}

/** The destination's account as getAccountInfo returns it (null: the address holds nothing yet). */
export interface ExitAccountInfo { executable: boolean; owner: PublicKey }

/** D6-2 / D7-3: refuse a program account, or an account the pool program owns, before a plan is saved. One rule for
 *  the exit page, the CLI and the MCP. */
export function checkExitAccount(info: ExitAccountInfo | null | undefined, programId: PublicKey): { ok: boolean; error: string | null } {
  if (info?.executable) return { ok: false, error: "The destination is a program account." };
  if (info?.owner.equals(programId)) return { ok: false, error: "The destination is owned by the pool program and cannot receive a payout." };
  return { ok: true, error: null };
}

/** Read --recipient-account-file: the JSON getAccountInfo result for the recipient (`null`, `{value: null}`, or an
 *  object with `executable` and base58 `owner`, bare or under `value`). Anything else is refused. */
export function readExitAccount(bytes: Uint8Array): ExitAccountInfo | null {
  let j: unknown;
  try { j = JSON.parse(new TextDecoder().decode(bytes)); } catch { throw new PoolError("BAD_ACCOUNT_FILE", "The recipient account file is not JSON."); }
  if (j && typeof j === "object" && "value" in j) j = (j as { value: unknown }).value;
  if (j === null) return null;
  const o = j as { executable?: unknown; owner?: unknown };
  if (typeof o?.executable !== "boolean" || typeof o.owner !== "string") throw new PoolError("BAD_ACCOUNT_FILE", "The recipient account file needs executable and owner, or null.");
  try { return { executable: o.executable, owner: new PublicKey(o.owner) }; } catch { throw new PoolError("BAD_ACCOUNT_FILE", "The recipient account file has a bad owner address."); }
}
