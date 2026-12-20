import { Connection, PublicKey, Transaction, type TransactionInstruction } from "@solana/web3.js";
import { unhex } from "./bytes.ts";
import { PoolError } from "./errors.ts";
import { lifecycleIx } from "./instructions.ts";
import { DEADLINE_TAIL_OFF, LATE_ATTACH_OFF, META_ATTACHED_OFF, META_OFF, SESSION_BYTES, nullifierPda, poolPda, rolePda } from "./layout.ts";
import { signChecked, type PoolSigner } from "./send.ts";
import type { SessionFile } from "./session.ts";

/** The sentence every surface uses for a lost race (G17). */
export const LOST_RACE_TEXT = "If someone else pays your note first, your stake comes back.";

/** Another session paid (or holds) the note this session spends. */
export interface LostRace {
  /** This payer's session account exists, so op 45 has something to close. */
  born: boolean;
  /** Op 39 landed (meta byte 0). Only an attached session gets a lost-race refund (G18/G19). */
  attached: boolean;
  /** The stake comes back once the session is attached: it is full size and was born before the payout (late 0). */
  stakeBack: boolean;
}

type Acct = { owner: PublicKey; data: Uint8Array | Buffer } | null | undefined;

function payoutDone(session: SessionFile): boolean {
  return session.txs.some((t) => t.signature && t.ixs.some((ix) => ix.op === 41));
}

/** Pure: decide from the nullifier account and this session's account. Null when the note is not taken by another. */
export function lostRaceOf(session: SessionFile, nullifier: Acct, sessionAcc: Acct): LostRace | null {
  if (session.kind === "shield" || payoutDone(session)) return null;
  const programId = new PublicKey(session.programId);
  if (!nullifier || !nullifier.owner.equals(programId) || nullifier.data.length !== 33) return null;
  const status = nullifier.data[0];
  if (status !== 1 && status !== 2) return null;
  const sKey = rolePda(programId, new PublicKey(session.payer), unhex(session.digestHex), "session").key;
  if (Buffer.from(nullifier.data.subarray(1, 33)).equals(sKey.toBuffer())) return null;
  const born = !!sessionAcc && sessionAcc.owner.equals(programId);
  const full = born && sessionAcc!.data.length === SESSION_BYTES;
  const attached = full && sessionAcc!.data[META_ATTACHED_OFF] === 1;
  // Pool 990df24: the late byte is a flags byte (bit 0 late attach, bit 1 recorded unpayable). Only bit 0 decides here.
  const stakeBack = full && (sessionAcc!.data[LATE_ATTACH_OFF]! & LATE_BIT) === 0;
  return { born, attached, stakeBack };
}

/** Session flags byte (LATE_ATTACH_OFF), pool 990df24: bit 0 born after a payout, bit 1 op 41 recorded an unpayable recipient;
 *  V7 B2: bit 2 op 41 recorded that the entry pause refused this top-up's payment. */
export const LATE_BIT = 1;
export const UNPAYABLE_BIT = 2;
export const PAUSE_REFUSED_BIT = 4;

/** r3 D1 (pool 990df24): op 41 found the bound recipient owned by the pool, paid nothing and set UNPAYABLE_BIT. Full size,
 *  finalized here (meta byte 159), bit set. On such a session op 45 returns the stake to the payer (unless it paid). */
export function recordedUnpayable(programId: PublicKey, sessionAcc: Acct): boolean {
  return !!sessionAcc && sessionAcc.owner.equals(programId) && sessionAcc.data.length === SESSION_BYTES
    && sessionAcc.data[META_OFF + 159] === 1 && (sessionAcc.data[LATE_ATTACH_OFF]! & UNPAYABLE_BIT) !== 0;
}

/** V7 B2: op 41 found the pool paused on a top-up, paid nothing and set PAUSE_REFUSED_BIT (final: a later op 41 fails
 *  with 197). Full size, finalized here, bit set. On such a session op 45 returns the stake to the payer. */
export function recordedPauseRefused(programId: PublicKey, sessionAcc: Acct): boolean {
  return !!sessionAcc && sessionAcc.owner.equals(programId) && sessionAcc.data.length === SESSION_BYTES
    && sessionAcc.data[META_OFF + 159] === 1 && (sessionAcc.data[LATE_ATTACH_OFF]! & PAUSE_REFUSED_BIT) !== 0;
}

/** Paid by this session: the nullifier is a 33-byte pool account with status 2 naming this session. A confirmed op 41
 *  is not this evidence any more (a recording op 41 confirms and pays nothing). */
export function paidBySession(programId: PublicKey, sessionKey: PublicKey, nullifier: Acct): boolean {
  return !!nullifier && nullifier.owner.equals(programId) && nullifier.data.length === 33 && nullifier.data[0] === 2
    && Buffer.from(nullifier.data.subarray(1, 33)).equals(sessionKey.toBuffer());
}

/** Note spent by anyone (nullifier status 2). */
export function noteSpent(programId: PublicKey, nullifier: Acct): boolean {
  return !!nullifier && nullifier.owner.equals(programId) && nullifier.data.length === 33 && nullifier.data[0] === 2;
}

/** Slots left before a full session's deadline (created slot + Config deadline snapshotted at birth; the program accepts
 *  op 40/41 while slot <= created + deadline). Null when the account is not a full session. */
export function sessionSlotsLeft(programId: PublicKey, sessionAcc: Acct, slot: number): number | null {
  if (!sessionAcc || !sessionAcc.owner.equals(programId) || sessionAcc.data.length !== SESSION_BYTES) return null;
  const d = Buffer.from(sessionAcc.data);
  return Number(d.readBigUInt64LE(META_OFF - 8) + BigInt(d.readUInt16LE(DEADLINE_TAIL_OFF)) - BigInt(slot));
}

export interface PayoutState { paid: boolean; spent: boolean; unpayable: boolean; pauseRefused: boolean; slotsLeft: number | null }

/** One read of this session's nullifier and session account, plus the slot: what op 41 did, and the time left. */
export async function readPayoutState(connection: Connection, session: SessionFile): Promise<PayoutState> {
  const programId = new PublicKey(session.programId);
  const nf = nullifierPda(programId, poolPda(programId), unhex(session.nullifierHashHex)).key;
  const sKey = rolePda(programId, new PublicKey(session.payer), unhex(session.digestHex), "session").key;
  const { context, value } = await connection.getMultipleAccountsInfoAndContext([nf, sKey], "confirmed");
  return { paid: paidBySession(programId, sKey, value[0]), spent: noteSpent(programId, value[0]), unpayable: recordedUnpayable(programId, value[1]), pauseRefused: recordedPauseRefused(programId, value[1]), slotsLeft: sessionSlotsLeft(programId, value[1], context.slot) };
}

/** Read the nullifier and session accounts now (one call). */
export async function readLostRace(connection: Connection, session: SessionFile): Promise<LostRace | null> {
  if (session.kind === "shield" || payoutDone(session)) return null;
  const programId = new PublicKey(session.programId);
  const nf = nullifierPda(programId, poolPda(programId), unhex(session.nullifierHashHex)).key;
  const sKey = rolePda(programId, new PublicKey(session.payer), unhex(session.digestHex), "session").key;
  const { value } = await connection.getMultipleAccountsInfoAndContext([nf, sKey], "confirmed");
  return lostRaceOf(session, value[0], value[1]);
}

/**
 * G17-G19, the one rule every sender applies before it signs a wave (legacy, v1, relayer): which `ready` steps may
 * still be signed. No race: all of them. Born before the payout and not attached: only steps up to attach (op 39),
 * so the stake can come back by op 45. Anything else: none (null), stop and reclaim.
 */
export function raceAllowed(session: SessionFile, race: LostRace | null, ready: number[]): number[] | null {
  if (!race) return ready;
  if (!race.born || !race.stakeBack || race.attached) return null;
  const attachWave = session.txs.find((t) => t.ixs.some((ix) => ix.op === 39))?.wave ?? -1;
  return ready.filter((i) => session.txs[i]!.wave <= attachWave);
}

export function lostRaceError(r: LostRace): PoolError {
  if (!r.born) return new PoolError("NOTE_SPENT", "This note was already spent. Nothing more will be signed.", null, { ...r });
  if (r.stakeBack && r.attached) {
    return new PoolError("NOTE_PAID_ELSEWHERE",
      `Another session paid this note first. This session is attached, so nothing more is signed for it: send the reclaim (op 45). ${LOST_RACE_TEXT}`, null, { ...r });
  }
  if (r.stakeBack) {
    return new PoolError("NOTE_PAID_ELSEWHERE",
      `Another session paid this note first. Finish setup and attach (op 39) before the deadline (about 1 h after the session opened), then send the reclaim (op 45). Do not reclaim before attaching: an unattached session loses its stake. ${LOST_RACE_TEXT}`, null, { ...r });
  }
  return new PoolError("NOTE_PAID_ELSEWHERE",
    "This note was already paid when this session opened, so the stake does not come back. The payer can sign the reclaim (op 45) to free the pool's float reservation now; anyone can after the deadline.", null, { ...r });
}

/** Op 45 for this session with the nullifier hash it declared at birth (data[33..65] and account 8; any other hash is
 *  Custom 186, partial sessions included). After attach on a lost race anyone may send it; an unattached
 *  session needs the payer's signature before the deadline (a payer who is also the fee payer signs it). */
export function reclaimIxFor(session: SessionFile): TransactionInstruction {
  if (session.kind === "shield") throw new PoolError("BAD_SESSION", "A shield has no session to reclaim.");
  const programId = new PublicKey(session.programId);
  return lifecycleIx(programId, new PublicKey(session.payer), unhex(session.digestHex), unhex(session.nullifierHashHex), new PublicKey(session.recipient), 45);
}

/** Send op 45 for a session that lost the race, with `signer` as fee payer. Returns the confirmed signature. */
export async function reclaimLostRace(o: { connection: Connection; readConnection?: Connection; session: SessionFile; signer: PoolSigner }): Promise<string> {
  const race = await readLostRace(o.readConnection ?? o.connection, o.session);
  if (!race || !race.born) throw new PoolError("NOT_LOST_RACE", "The note is not paid by another session, or this session does not exist. Nothing was signed.");
  if (race.stakeBack && !race.attached) throw new PoolError("ATTACH_FIRST", `Attach this session (op 39) before the reclaim. ${LOST_RACE_TEXT}`);
  // lifecycle.rs reclaim: an unattached session reclaims before its deadline only with its payer's signature (G18).
  if (!race.attached && !o.signer.publicKey.equals(new PublicKey(o.session.payer))) {
    throw new PoolError("RECLAIM_NEEDS_PAYER", "This session is not attached, so only its payer may sign this reclaim (after the deadline anyone may send op 45: see the reclaim command). Nothing was signed.");
  }
  return sendReclaim(o);
}

/** Deadline reclaim for a stalled/expired session. Paid sessions close with op 42, never op 45. */
export async function reclaimExpiredSession(o: { connection: Connection; readConnection?: Connection; session: SessionFile; signer: PoolSigner }): Promise<string> {
  const st = await readPayoutState(o.readConnection ?? o.connection, o.session);
  if (st.paid || st.slotsLeft === null || st.slotsLeft >= 0) throw new PoolError("NOT_EXPIRED", "Only an unpaid, expired session can be reclaimed here. Keep following otherwise.");
  return sendReclaim(o);
}

async function sendReclaim(o: { connection: Connection; session: SessionFile; signer: PoolSigner }): Promise<string> {
  const { blockhash, lastValidBlockHeight } = await o.connection.getLatestBlockhash("confirmed");
  const tx = new Transaction({ feePayer: o.signer.publicKey, blockhash, lastValidBlockHeight }).add(reclaimIxFor(o.session));
  const [signed] = await signChecked(o.signer, [tx]);
  const sig = await o.connection.sendRawTransaction(signed!.serialize(), { preflightCommitment: "confirmed" });
  const res = await o.connection.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, "confirmed");
  if (res.value.err) throw new PoolError("RECLAIM_FAILED", "The reclaim (op 45) did not land.", null, { err: JSON.stringify(res.value.err) });
  return sig;
}
