// V7 r5 (reviewer S1 M-1): the pool's other governance ops, signed by the governance vault its Config names (Config[8..40],
// check_governance), each proposed by that vault like the pause (pause.ts) and the fee wallet (tree.ts). Byte layouts and
// accounts are lifecycle.rs's (set_float_target :1153, update_value_cap :1196, withdraw_float :1243, set_contribution
// :1292, set_session_deadline :1332, move_float :1490, set_security_suite :1561). Action 0 sets (or schedules), 1
// activates a scheduled change after its 48 h, 2 cancels it. What waits 48 h and what applies at once:
//   49 Float target  : a higher or equal target at once; a lower one waits.      Config [40] now, [76] pending, [84] eta.
//   50 value cap     : a lower or equal cap at once; a raise waits.              Config [48] now, [56] pending, [64] eta.
//   52 proof suite   : more queries at once; fewer queries wait.                 Config [72..76] now, [92..96] pending, [96] eta.
//   60 contribution  : a lower or equal fee at once; a raise waits (max 0.001 SOL). Config [104] now, [112] pending, [120] eta.
//   63 deadline      : every change waits.                                       Config [168] now (u16 slots), [170] pending, [172] eta.
//   51 / 61 / 62 Float moves: always wait; one move at a time in the move slot: Config [1] kind, [128..160] destination,
//      [160] eta (51 also keeps its amount in Float [25]; after a handover, op 67, that amount can outlive the slot, so the
//      slot, never Float [25] alone, says whether a withdrawal is pending).
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { PoolError } from "./errors.ts";
import { CONFIG_BYTES, CONFIG_CONTRIB_OFF, CONFIG_DEADLINE_OFF, CONFIG_PENDING_DEADLINE_ETA_OFF, CONFIG_PENDING_DEADLINE_OFF, CONFIG_VERSION,
  DEADLINE_MAX_SLOTS, DEADLINE_MIN_SLOTS, FLOAT_BYTES, FLOAT_CONTRIB_OFF, FLOAT_OUTSTANDING_OFF, FLOAT_RESERVED_OFF, OP_SET_DEADLINE, POOL_BYTES, QUERIES_T128, QUERIES_T192, SUITE_T128_NC, SUITE_T192_NC, configPda, floatPda, poolPda } from "./layout.ts";

export const OP_SET_FLOAT_TARGET = 49;
export const OP_UPDATE_VALUE_CAP = 50;
export const OP_WITHDRAW_FLOAT = 51;
export const OP_SET_SECURITY_SUITE = 52;
export const OP_SET_CONTRIBUTION = 60;
export const OP_WITHDRAW_CONTRIBUTIONS = 61;
export const OP_MIGRATE_FLOAT = 62;
/** Every pool op only the governance vault may send (57/58 pause.ts, 66 tree.ts, 67 pause.ts handover). */
export const POOL_ADMIN_OPS = [OP_SET_FLOAT_TARGET, OP_UPDATE_VALUE_CAP, OP_WITHDRAW_FLOAT, OP_SET_SECURITY_SUITE, OP_SET_CONTRIBUTION, OP_WITHDRAW_CONTRIBUTIONS, OP_MIGRATE_FLOAT, OP_SET_DEADLINE] as const;
export const GOV_SET = 0, GOV_ACTIVATE = 1, GOV_CANCEL = 2;
export type GovAction = 0 | 1 | 2;
/** lifecycle.rs CAP_TIMELOCK_SECS. */
export const GOV_WAIT_SECS = 48 * 3600;
/** lifecycle.rs MAX_CONTRIB_LAMPORTS: op 60 above this is Custom 175. */
export const MAX_CONTRIBUTION_LAMPORTS = 1_000_000n;
export const CONFIG_FLOAT_TARGET_OFF = 40, CONFIG_PENDING_FLOAT_TARGET_OFF = 76, CONFIG_PENDING_FLOAT_TARGET_ETA_OFF = 84;
export const CONFIG_VALUE_CAP_OFF = 48, CONFIG_PENDING_VALUE_CAP_OFF = 56, CONFIG_PENDING_VALUE_CAP_ETA_OFF = 64;
export const CONFIG_SUITE_OFF = 72, CONFIG_PENDING_SUITE_OFF = 92, CONFIG_PENDING_SUITE_ETA_OFF = 96;
export const CONFIG_PENDING_CONTRIB_OFF = 112, CONFIG_PENDING_CONTRIB_ETA_OFF = 120;
export const CONFIG_MOVE_KIND_OFF = 1, CONFIG_MOVE_DEST_OFF = 128, CONFIG_MOVE_ETA_OFF = 160;
export const FLOAT_WITHDRAW_OFF = 25;
/** lifecycle.rs POOL_TRACKED_OFF = 92. Rent minimums for Float (64 B) and Pool (104 B) at the mainnet/devnet rate of
 *  2,575 lamports/byte (getMinimumBalanceForRentExemption read 2026-12-15; the same fallback rate as fees.ts). Callers
 *  that can read the chain pass live floatRent / poolRent; a local test validator charges 6,960/byte. */
export const POOL_TRACKED_OFF = 92;
export const RENT_LAMPORTS_PER_BYTE = 2_575n;
export const FLOAT_RENT_MIN = BigInt(128 + FLOAT_BYTES) * RENT_LAMPORTS_PER_BYTE;
export const POOL_RENT_MIN = BigInt(128 + POOL_BYTES) * RENT_LAMPORTS_PER_BYTE;

/** "set" / "schedule" (0), "activate" (1), "cancel" (2). */
export function govAction(word: string): GovAction {
  if (word === "set" || word === "schedule") return GOV_SET;
  if (word === "activate") return GOV_ACTIVATE;
  if (word === "cancel") return GOV_CANCEL;
  throw new PoolError("BAD_ACTION", "Action is set (or schedule), activate or cancel.");
}

const u64le = (v: bigint) => { if (v < 0n || v >= 1n << 64n) throw new PoolError("BAD_AMOUNT", "The value is not a u64."); const b = Buffer.alloc(8); b.writeBigUInt64LE(v); return b; };
const head2 = (programId: PublicKey, gov: PublicKey) => [
  { pubkey: configPda(programId), isSigner: false, isWritable: true },
  { pubkey: gov, isSigner: true, isWritable: false },
];
const valueIx = (op: number, programId: PublicKey, gov: PublicKey, action: GovAction, v: bigint) =>
  new TransactionInstruction({ programId, keys: head2(programId, gov), data: Buffer.concat([Buffer.from([op, action]), u64le(v)]) });

/** Op 49: the Float target (lamports). Activate and cancel name the pending value (cancel ignores it). */
export const floatTargetIx = (programId: PublicKey, gov: PublicKey, action: GovAction, lamports: bigint) => valueIx(OP_SET_FLOAT_TARGET, programId, gov, action, lamports);
/** Op 50: the pool value cap (lamports). */
export const valueCapIx = (programId: PublicKey, gov: PublicKey, action: GovAction, lamports: bigint) => valueIx(OP_UPDATE_VALUE_CAP, programId, gov, action, lamports);
/** Op 60: the fee per note action (lamports, at most 1,000,000 = 0.001 SOL: Custom 175 above). */
export function contributionIx(programId: PublicKey, gov: PublicKey, action: GovAction, lamports: bigint): TransactionInstruction {
  if (lamports > MAX_CONTRIBUTION_LAMPORTS) throw new PoolError("CONTRIB_CAP", `The fee per note action is at most ${MAX_CONTRIBUTION_LAMPORTS} lamports (0.001 SOL).`, 175);
  return valueIx(OP_SET_CONTRIBUTION, programId, gov, action, lamports);
}
/** Op 63: the session deadline in slots (750..9,000; a cancel sends 0). */
export function deadlineIx(programId: PublicKey, gov: PublicKey, action: GovAction, slots: number): TransactionInstruction {
  if (action !== GOV_CANCEL && !(Number.isInteger(slots) && slots >= DEADLINE_MIN_SLOTS && slots <= DEADLINE_MAX_SLOTS))
    throw new PoolError("BAD_DEADLINE", `The session deadline is ${DEADLINE_MIN_SLOTS} to ${DEADLINE_MAX_SLOTS} slots.`, 188);
  const d = Buffer.alloc(4); d[0] = OP_SET_DEADLINE; d[1] = action; d.writeUInt16LE(action === GOV_CANCEL ? 0 : slots, 2);
  return new TransactionInstruction({ programId, keys: head2(programId, gov), data: d });
}
/** The two no-cache proof suites the program takes (lifecycle.rs valid_suite). */
export const SUITES: Record<number, { minQueries: number; name: string }> = {
  [SUITE_T128_NC]: { minQueries: QUERIES_T128, name: "128-bit proofs (suite 3, 28 queries)" },
  [SUITE_T192_NC]: { minQueries: QUERIES_T192, name: "192-bit proofs (suite 4, 42 queries)" },
};
/** Op 52: the proof suite (3 or 4; its query count follows, no cache). A cancel sends zeros. */
export function suiteIx(programId: PublicKey, gov: PublicKey, action: GovAction, suiteId: number): TransactionInstruction {
  const s = SUITES[suiteId];
  if (action !== GOV_CANCEL && !s) throw new PoolError("BAD_SUITE", "The proof suite is 3 (128-bit) or 4 (192-bit).", 157);
  const d = Buffer.alloc(6); d[0] = OP_SET_SECURITY_SUITE; d[1] = action;
  if (action !== GOV_CANCEL) { d[2] = suiteId; d[3] = s!.minQueries; }
  return new TransactionInstruction({ programId, keys: head2(programId, gov), data: d });
}
const moveKeys = (programId: PublicKey, gov: PublicKey, dest: PublicKey, withPool: boolean) => {
  const float = floatPda(programId), pool = poolPda(programId);
  if (dest.equals(float) || (withPool && dest.equals(pool))) throw new PoolError("BAD_GOVERNANCE_DATA", "The destination may not be the pool's own Float or pool account.", 152);
  return [
    { pubkey: configPda(programId), isSigner: false, isWritable: true },
    { pubkey: float, isSigner: false, isWritable: true },
    { pubkey: gov, isSigner: true, isWritable: false },
    { pubkey: dest, isSigner: false, isWritable: true },
    ...(withPool ? [{ pubkey: pool, isSigner: false, isWritable: true }] : []),
  ];
};
/** Op 51: take `lamports` of seeded principal out of the Float to `recipient`, after 48 h. Activate names the same
 *  amount and recipient; cancel any recipient (its account is only checked to be writable and not the Float). */
export function floatWithdrawIx(programId: PublicKey, gov: PublicKey, action: GovAction, lamports: bigint, recipient: PublicKey): TransactionInstruction {
  if (action === GOV_SET && lamports <= 0n) throw new PoolError("BAD_GOVERNANCE_DATA", "A Float withdrawal is more than 0 lamports.", 152);
  return new TransactionInstruction({ programId, keys: moveKeys(programId, gov, recipient, false), data: Buffer.concat([Buffer.from([OP_WITHDRAW_FLOAT, action]), u64le(lamports)]) });
}
/** Op 61 (the contributions collected in the Float) or 62 (everything spare in the Float and the pool, once no session
 *  is open) to `dest`, after 48 h. */
export function floatMoveIx(programId: PublicKey, gov: PublicKey, kind: 61 | 62, action: GovAction, dest: PublicKey): TransactionInstruction {
  return new TransactionInstruction({ programId, keys: moveKeys(programId, gov, dest, kind === OP_MIGRATE_FLOAT), data: Buffer.from([kind, action]) });
}

const rdU64 = (b: Uint8Array, o: number) => Buffer.from(b.buffer, b.byteOffset, b.byteLength).readBigUInt64LE(o);
const rdI64 = (b: Uint8Array, o: number) => Number(Buffer.from(b.buffer, b.byteOffset, b.byteLength).readBigInt64LE(o));
const rdU16 = (b: Uint8Array, o: number) => Buffer.from(b.buffer, b.byteOffset, b.byteLength).readUInt16LE(o);

/** Exact SOL from lamports ("1.5 SOL"). */
export const solWords = (l: bigint) => { const f = (l % 1_000_000_000n).toString().padStart(9, "0").replace(/0+$/, ""); return `${l / 1_000_000_000n}${f ? `.${f}` : ""} SOL`; };

export interface GovSchedules {
  floatTarget: { now: bigint; pending: bigint; eta: number };
  valueCap: { now: bigint; pending: bigint; eta: number };
  contribution: { now: bigint; pending: bigint; eta: number };
  deadline: { now: number; pending: number; eta: number };
  suite: { now: { id: number; minQueries: number; cacheSlots: number }; pending: { id: number; minQueries: number; cacheSlots: number }; eta: number };
  /** The move slot (ops 51, 61, 62): kind 0 = none. `amount` only for 51 and `collected`/Float fields when Float was given. */
  move: {
    kind: number;
    dest: PublicKey | null;
    eta: number;
    amount: bigint | null;
    collected?: bigint | null;
    reserved?: bigint | null;
    outstanding?: bigint | null;
    floatLamports?: bigint | null;
    floatRent?: bigint | null;
    poolTracked?: bigint | null;
    poolLamports?: bigint | null;
    poolRent?: bigint | null;
  };
}

export interface GovScheduleExtra {
  floatLamports?: number | bigint | null;
  floatRent?: number | bigint | null;
  pool?: Uint8Array | null;
  poolLamports?: number | bigint | null;
  poolRent?: number | bigint | null;
}

const optBig = (v: number | bigint | null | undefined): bigint | null => v == null ? null : BigInt(v);

/** The Config's current values and pending schedules. Refuses (BAD_CONFIG_STATE) anything not a 256-byte version-2 Config. */
export function readGovSchedules(config: Uint8Array, float?: Uint8Array | null, extra?: GovScheduleExtra): GovSchedules {
  if (config.length !== CONFIG_BYTES || config[0] !== CONFIG_VERSION) throw new PoolError("BAD_CONFIG_STATE", `The config account is not a ${CONFIG_BYTES}-byte version-${CONFIG_VERSION} Config.`);
  const kind = config[CONFIG_MOVE_KIND_OFF]!, destRaw = config.subarray(CONFIG_MOVE_DEST_OFF, CONFIG_MOVE_DEST_OFF + 32);
  const suiteAt = (o: number) => ({ id: config[o]!, minQueries: config[o + 1]!, cacheSlots: rdU16(config, o + 2) });
  const hasFloat = !!(float && float.length === FLOAT_BYTES);
  const hasPool = !!(extra?.pool && extra.pool.length === POOL_BYTES);
  return {
    floatTarget: { now: rdU64(config, CONFIG_FLOAT_TARGET_OFF), pending: rdU64(config, CONFIG_PENDING_FLOAT_TARGET_OFF), eta: rdI64(config, CONFIG_PENDING_FLOAT_TARGET_ETA_OFF) },
    valueCap: { now: rdU64(config, CONFIG_VALUE_CAP_OFF), pending: rdU64(config, CONFIG_PENDING_VALUE_CAP_OFF), eta: rdI64(config, CONFIG_PENDING_VALUE_CAP_ETA_OFF) },
    contribution: { now: rdU64(config, CONFIG_CONTRIB_OFF), pending: rdU64(config, CONFIG_PENDING_CONTRIB_OFF), eta: rdI64(config, CONFIG_PENDING_CONTRIB_ETA_OFF) },
    deadline: { now: rdU16(config, CONFIG_DEADLINE_OFF), pending: rdU16(config, CONFIG_PENDING_DEADLINE_OFF), eta: rdI64(config, CONFIG_PENDING_DEADLINE_ETA_OFF) },
    suite: { now: suiteAt(CONFIG_SUITE_OFF), pending: suiteAt(CONFIG_PENDING_SUITE_OFF), eta: rdI64(config, CONFIG_PENDING_SUITE_ETA_OFF) },
    move: {
      kind, dest: kind ? new PublicKey(destRaw) : null, eta: kind ? rdI64(config, CONFIG_MOVE_ETA_OFF) : 0,
      amount: kind === OP_WITHDRAW_FLOAT && hasFloat ? rdU64(float!, FLOAT_WITHDRAW_OFF) : null,
      collected: hasFloat ? rdU64(float!, FLOAT_CONTRIB_OFF) : null,
      reserved: hasFloat ? rdU64(float!, FLOAT_RESERVED_OFF) : null,
      outstanding: hasFloat ? rdU64(float!, FLOAT_OUTSTANDING_OFF) : null,
      floatLamports: optBig(extra?.floatLamports),
      floatRent: optBig(extra?.floatRent),
      poolTracked: hasPool ? rdU64(extra!.pool!, POOL_TRACKED_OFF) : null,
      poolLamports: optBig(extra?.poolLamports),
      poolRent: optBig(extra?.poolRent),
    },
  };
}

/** R8-S1-03: current op 61 fee payout estimate matching lifecycle.rs `gov_float_amount(61, ...)`. */
export function op61Estimate(move: GovSchedules["move"]): { status: "unavailable" | "zero" | "reserved" | "partial" | "full" | "recorded"; available: bigint | null; collected: bigint | null; text: string } {
  const collected = move.collected ?? null;
  if (collected === null) return { status: "unavailable", available: null, collected: null, text: "current estimate unavailable — Float not read; actual payout depends on state at execution" };
  if (collected === 0n) return { status: "zero", available: 0n, collected: 0n, text: "0 SOL collected (nothing to collect yet)" };
  if (move.floatLamports != null && move.floatRent != null) {
    const floor = move.floatRent;
    const res = move.reserved ?? 0n;
    const unreserved = move.floatLamports > floor + res ? move.floatLamports - (floor + res) : 0n;
    const take = collected < unreserved ? collected : unreserved;
    if (take === 0n) return { status: "reserved", available: 0n, collected, text: `0 SOL currently available of ${solWords(collected)} recorded (open sessions have the Float balance reserved)` };
    if (take < collected) return { status: "partial", available: take, collected, text: `about ${solWords(take)} of ${solWords(collected)} recorded currently available (rest reserved by open sessions; actual payout depends on state at execution)` };
    return { status: "full", available: take, collected, text: `about ${solWords(take)} currently available (actual payout depends on state at execution)` };
  }
  if (move.floatLamports != null) {
    return { status: "unavailable", available: null, collected, text: `current estimate unavailable — live Float rent not read (${solWords(collected)} recorded; actual payout depends on state at execution)` };
  }
  return { status: "recorded", available: null, collected, text: `about ${solWords(collected)} currently recorded (Float balance not read; actual payout depends on balance at execution)` };
}

/** R8-S1-06: current op 62 migration readiness estimate matching lifecycle.rs `gov_float_amount(62, ...)` + `pool_surplus`. */
export function op62Estimate(move: GovSchedules["move"]): { status: "sessions_active" | "no_surplus" | "ready" | "unavailable"; surplus: bigint | null; text: string } {
  if (move.reserved != null && move.outstanding != null && (move.reserved > 0n || move.outstanding > 0n)) {
    return { status: "sessions_active", surplus: null, text: "open spend sessions are still active in the Float (reserved or outstanding lamports are nonzero): wait for them to finish or expire, then try again" };
  }
  if (move.floatLamports != null && move.poolLamports != null && move.poolTracked != null && move.floatRent != null && move.poolRent != null) {
    const floatFloor = move.floatRent;
    const poolFloor = move.poolRent;
    const floatSurplus = move.floatLamports > floatFloor ? move.floatLamports - floatFloor : 0n;
    const poolExtra = move.poolLamports > poolFloor + move.poolTracked ? move.poolLamports - (poolFloor + move.poolTracked) : 0n;
    const total = floatSurplus + poolExtra;
    if (total === 0n) return { status: "no_surplus", surplus: 0n, text: "neither the Float nor the pool has surplus above rent and tracked deposits (nothing spare to move)" };
    return { status: "ready", surplus: total, text: `about ${solWords(total)} eligible surplus currently available (actual payout depends on state at execution)` };
  }
  return { status: "unavailable", surplus: null, text: "current surplus estimate unavailable — Float, pool balance, or live rent not read; actual payout depends on state at execution" };
}

/** Exact UTC timestamp for a Unix-seconds ETA ("2027-01-15T08:00:00Z"). */
export const etaUtcWords = (eta: number): string => new Date(eta * 1000).toISOString().replace(".000Z", "Z");

/** Approximate time left, rounded up to the minute so waiting the shown duration never lands early:
 *  "in about 1 day 3 h 1 min", "in about 2 h", "in about 1 min", or "now". */
export function timeLeftWords(eta: number, nowSecs: number): string {
  const s = eta - nowSecs;
  if (s <= 0) return "now";
  const totalMin = Math.ceil(s / 60);
  const d = Math.floor(totalMin / 1440);
  const h = Math.floor((totalMin % 1440) / 60);
  const m = totalMin % 60;
  const parts: string[] = [];
  if (d) parts.push(`${d} day${d > 1 ? "s" : ""}`);
  if (h) parts.push(`${h} h`);
  if (m) parts.push(`${m} min`);
  return `in about ${parts.join(" ")}`;
}

/** Machine-readable Unix + UTC ETAs for every pending schedule in `s`. */
export function pendingEtas(s: GovSchedules): { op: number; eta: number; etaUtc: string }[] {
  const out: { op: number; eta: number; etaUtc: string }[] = [];
  const add = (op: number, eta: number) => out.push({ op, eta, etaUtc: etaUtcWords(eta) });
  if (s.floatTarget.eta > 0) add(49, s.floatTarget.eta);
  if (s.valueCap.eta > 0) add(50, s.valueCap.eta);
  if (s.suite.eta > 0) add(52, s.suite.eta);
  if (s.contribution.eta > 0) add(60, s.contribution.eta);
  if (s.deadline.eta > 0 && s.deadline.pending) add(63, s.deadline.eta);
  if (s.move.kind) add(s.move.kind, s.move.eta);
  return out;
}
const suiteWords = (s: { id: number; minQueries: number }) => SUITES[s.id]?.name ?? `suite ${s.id} (${s.minQueries} queries)`;
const moveWhat = (kind: number, amount: bigint | null) => kind === OP_WITHDRAW_FLOAT ? `Take ${amount === null ? "an amount (read the Float to see it)" : solWords(amount)} out of the Float`
  : kind === OP_WITHDRAW_CONTRIBUTIONS ? "Take the collected fees out of the Float" : kind === OP_MIGRATE_FLOAT ? "Move everything spare in the Float and the pool out" : `A Float move of unknown kind ${kind}`;

/** One plain line per pending pool change, with when it may be activated (`nowSecs`: unix seconds). Empty: none. */
export function pendingLines(s: GovSchedules, nowSecs: number, opts?: { plain?: boolean }): string[] {
  const out: string[] = [];
  const when = (eta: number, op: number) => {
    const t = timeLeftWords(eta, nowSecs);
    return t === "now"
      ? (opts?.plain ? "waiting period ended" : `waiting period ended (op ${op}, action activate)`)
      : (opts?.plain ? `can be activated ${t} (at ${etaUtcWords(eta)})` : `can be activated ${t} (at ${etaUtcWords(eta)}, unix ${eta})`);
  };
  if (s.floatTarget.eta > 0) out.push(`Float target lower to ${solWords(s.floatTarget.pending)} (now ${solWords(s.floatTarget.now)}): ${when(s.floatTarget.eta, 49)}`);
  if (s.valueCap.eta > 0) out.push(`Value cap raise to ${solWords(s.valueCap.pending)} (now ${solWords(s.valueCap.now)}): ${when(s.valueCap.eta, 50)}`);
  if (s.suite.eta > 0) out.push(`Proof suite change to ${suiteWords(s.suite.pending)} (now ${suiteWords(s.suite.now)}): ${when(s.suite.eta, 52)}`);
  if (s.contribution.eta > 0) out.push(`Fee per note action raise to ${solWords(s.contribution.pending)} (now ${solWords(s.contribution.now)}): ${when(s.contribution.eta, 60)}`);
  if (s.deadline.eta > 0 && s.deadline.pending) out.push(`Session deadline change to ${s.deadline.pending} slots (now ${s.deadline.now}): ${when(s.deadline.eta, 63)}`);
  if (s.move.kind) {
    const moveEst = s.move.kind === OP_WITHDRAW_CONTRIBUTIONS ? ` (${op61Estimate(s.move).text})`
      : s.move.kind === OP_MIGRATE_FLOAT ? ` (${op62Estimate(s.move).text})` : "";
    out.push(`${moveWhat(s.move.kind, s.move.amount)} to ${s.move.dest!.toBase58()}${moveEst}: ${when(s.move.eta, s.move.kind)}`);
  }
  return out;
}

/** A governance step of ops 49-52, 60-63 read from its bytes, or null when it is not one in its one shape. */
export type AdminStep =
  | { op: 49 | 50 | 60; action: number; lamports: bigint }
  | { op: 63; action: number; slots: number }
  | { op: 52; action: number; suite: number; minQueries: number; cacheSlots: number }
  | { op: 51; action: number; lamports: bigint; dest: PublicKey }
  | { op: 61 | 62; action: number; dest: PublicKey };
/** `ix` as one of those ops, checked against the accounts the program takes (`gov` signing, the Config, Float and pool
 *  PDAs of `ix.programId`); "shape" when its op is one of them but its accounts or data are not; null otherwise. */
export function readAdminStep(ix: TransactionInstruction, gov: PublicKey): AdminStep | "shape" | null {
  const d = new Uint8Array(ix.data), op = d[0]!, k = ix.keys, p = ix.programId;
  if (!(POOL_ADMIN_OPS as readonly number[]).includes(op)) return null;
  const at = (i: number, key: PublicKey, w: boolean, s: boolean) => !!k[i] && k[i]!.pubkey.equals(key) && k[i]!.isWritable === w && k[i]!.isSigner === s;
  const action = d[1] ?? 255;
  if (action > 2) return "shape";
  if (op === 49 || op === 50 || op === 60 || op === 63 || op === 52) {
    if (!(k.length === 2 && at(0, configPda(p), true, false) && k[1]!.pubkey.equals(gov) && k[1]!.isSigner)) return "shape";
    if (op === 63) return d.length === 4 ? { op, action, slots: rdU16(d, 2) } : "shape";
    if (op === 52) return d.length === 6 ? { op, action, suite: d[2]!, minQueries: d[3]!, cacheSlots: rdU16(d, 4) } : "shape";
    return d.length === 10 ? { op, action, lamports: rdU64(d, 2) } : "shape";
  }
  const n = op === 62 ? 5 : 4;
  if (!(k.length === n && at(0, configPda(p), true, false) && at(1, floatPda(p), true, false) && k[2]!.pubkey.equals(gov) && k[2]!.isSigner
    && k[3]!.isWritable && (!k[3]!.isSigner || k[3]!.pubkey.equals(gov))
    && !k[3]!.pubkey.equals(floatPda(p)) && (op !== 62 || (at(4, poolPda(p), true, false) && !k[3]!.pubkey.equals(poolPda(p)))))) return "shape";
  if (op === 51) return d.length === 10 ? { op, action, lamports: rdU64(d, 2), dest: k[3]!.pubkey } : "shape";
  return d.length === 2 ? { op: op as 61 | 62, action, dest: k[3]!.pubkey } : "shape";
}

const TITLE: Record<number, string> = { 49: "Pool Float target", 50: "Pool value cap", 51: "Pool Float withdrawal", 52: "Pool proof suite", 60: "Pool fee per note action", 61: "Pool collected fees withdrawal", 62: "Pool Float migration", 63: "Pool session deadline" };

/** The step in plain words against the Config as read now (`s`; null when not read): what changes, from what, and
 *  whether at once or after 48 h. `problem`: why the pool would refuse it, when this can tell. */
export function adminStepWords(st: AdminStep, s: GovSchedules | null, nowSecs: number): { words: string; problem: string | null; note: string | null; problemCode?: number } {
  let note: string | null = null;
  const r = adminStepWords0(st, s, nowSecs, (n) => { note = n; });
  const m = r.problem?.match(/Custom (\d+)/);
  return { ...r, note, ...(m ? { problemCode: Number(m[1]) } : {}) };
}
/** `note`: said beside the words, not a refusal (an activate proposed before its 48 h end may be executed after it). */
function adminStepWords0(st: AdminStep, s: GovSchedules | null, nowSecs: number, later: (n: string) => void): { words: string; problem: string | null } {
  const title = TITLE[st.op]!, wait = "after 48 h (a second proposal, action activate, then applies it)";
  if (st.action === GOV_CANCEL) {
    const has = !s ? null : st.op === 49 ? s.floatTarget.eta > 0 : st.op === 50 ? s.valueCap.eta > 0 : st.op === 60 ? s.contribution.eta > 0 : st.op === 63 ? s.deadline.eta > 0 : st.op === 52 ? s.suite.eta > 0 : s.move.kind === st.op;
    const other = s && (st.op === 51 || st.op === 61 || st.op === 62) && s.move.kind && s.move.kind !== st.op;
    return { words: `${title}: cancel the pending change${has === false ? " (none is pending: this changes nothing)" : ""}`, problem: other ? `the pending Float move is op ${s!.move.kind}, not op ${st.op}: the pool refuses this cancel (Custom 153)` : null };
  }
  const act = st.action === GOV_ACTIVATE;
  const due = (eta: number) => { if (!s) return null; if (eta <= 0) return "nothing of this is pending: the pool refuses it (Custom 153)"; if (nowSecs < eta) later(`its 48 h end ${timeLeftWords(eta, nowSecs)}: execute it after that, or the pool refuses it (Custom 154)`); return null; };
  if (st.op === 49 || st.op === 50 || st.op === 60) {
    const cur = !s ? null : st.op === 49 ? s.floatTarget : st.op === 50 ? s.valueCap : s.contribution;
    if (st.op === 60 && st.lamports > MAX_CONTRIBUTION_LAMPORTS) return { words: `${title}: set to ${solWords(st.lamports)}`, problem: `above the most the pool takes, ${solWords(MAX_CONTRIBUTION_LAMPORTS)} (Custom 175)` };
    if (act) return { words: `${title}: activate the pending change to ${solWords(st.lamports)}${cur ? ` (now ${solWords(cur.now)})` : ""}`, problem: !cur ? null : cur.eta <= 0 || cur.pending !== st.lamports ? `the pending value is ${cur.eta > 0 ? solWords(cur.pending) : "none"}, not ${solWords(st.lamports)}: the pool refuses it (Custom 153)` : due(cur.eta) };
    if (!cur) return { words: `${title}: set to ${solWords(st.lamports)} (the current value could not be read, so this cannot say whether at once or after 48 h)`, problem: null };
    const atOnce = st.op === 49 ? st.lamports >= cur.now : st.lamports <= cur.now;
    return { words: `${title}: ${solWords(cur.now)} to ${solWords(st.lamports)}, ${atOnce ? "at once" : wait}${atOnce && cur.eta > 0 ? "; it also drops the pending change" : !atOnce && cur.eta > 0 ? "; it replaces the pending change" : ""}`, problem: null };
  }
  if (st.op === 63) {
    const bad = st.slots < DEADLINE_MIN_SLOTS || st.slots > DEADLINE_MAX_SLOTS;
    if (act) return { words: `${title}: activate the pending change to ${st.slots} slots${s ? ` (now ${s.deadline.now})` : ""}`, problem: !s ? null : s.deadline.eta <= 0 || s.deadline.pending !== st.slots ? `the pending deadline is ${s.deadline.eta > 0 ? `${s.deadline.pending} slots` : "none"}, not ${st.slots}: the pool refuses it (Custom 153)` : due(s.deadline.eta) };
    return { words: `${title}: ${s ? `${s.deadline.now} slots` : "now unread"} to ${st.slots} slots, ${wait}`, problem: bad ? `the deadline must be ${DEADLINE_MIN_SLOTS} to ${DEADLINE_MAX_SLOTS} slots (Custom 188)` : null };
  }
  if (st.op === 52) {
    const known = SUITES[st.suite], ok = !!known && known.minQueries === st.minQueries && st.cacheSlots === 0;
    if (!ok) return { words: `${title}: suite ${st.suite}, ${st.minQueries} queries, ${st.cacheSlots} cache slots`, problem: "not a suite the pool takes (suite 3 with 28 queries or suite 4 with 42, no cache; Custom 157)" };
    if (act) return { words: `${title}: activate the pending change to ${known.name}`, problem: !s ? null : s.suite.eta <= 0 || s.suite.pending.id !== st.suite ? "that suite is not the pending change: the pool refuses it (Custom 153)" : due(s.suite.eta) };
    if (!s) return { words: `${title}: set to ${known.name} (the current suite could not be read, so this cannot say whether at once or after 48 h)`, problem: null };
    const atOnce = st.minQueries >= s.suite.now.minQueries;
    return { words: `${title}: ${suiteWords(s.suite.now)} to ${known.name}, ${atOnce ? "at once" : `${wait}; fewer queries means weaker proofs`}${atOnce && s.suite.eta > 0 ? "; it also drops the pending suite change" : !atOnce && s.suite.eta > 0 ? "; it replaces the pending suite change" : ""}`, problem: null };
  }
  const mv = st as Extract<AdminStep, { dest: PublicKey }>;
  const what = moveWhat(mv.op, mv.op === 51 ? mv.lamports : null), dest = mv.dest.toBase58();
  if (act) {
    const est61 = mv.op === 61 && s ? op61Estimate(s.move) : null;
    const est62 = mv.op === 62 && s ? op62Estimate(s.move) : null;
    const problem = !s ? null : s.move.kind !== mv.op ? `the pending Float move is ${s.move.kind ? `op ${s.move.kind}` : "none"}: the pool refuses it (Custom 153)`
      : !s.move.dest!.equals(mv.dest) ? `the pending move goes to ${s.move.dest!.toBase58()}, not ${dest}: the pool refuses it (Custom 153)`
      : mv.op === 51 && s.move.amount === null ? "the pending withdrawal amount in the Float was not read, so it cannot be verified (Custom 153)"
      : mv.op === 51 && s.move.amount !== mv.lamports ? `the pending withdrawal is ${solWords(s.move.amount!)}, not ${solWords(mv.lamports)}: the pool refuses it (Custom 153)`
      : est61?.status === "zero" ? "no fees have been collected in the Float yet (nothing to collect yet): the pool refuses it (Custom 173)"
      : est61?.status === "reserved" ? `no fees are currently available to collect (${est61.text}): wait for open sessions to finish or expire, or the pool refuses it (Custom 173)`
      : est62?.status === "sessions_active" ? `${est62.text}: the pool refuses it (Custom 173)`
      : est62?.status === "no_surplus" ? `${est62.text}: the pool refuses it (Custom 152)`
      : due(s.move.eta);
    const estSuffix = est61 && est61.status !== "zero" && est61.status !== "reserved" ? ` (${est61.text})`
      : est62 && (est62.status === "ready" || est62.status === "unavailable") ? ` (${est62.text})` : "";
    return { words: `${title}: activate: ${what} to ${dest} now${estSuffix}`, problem };
  }
  return {
    words: `${title}: ${what} to ${dest}, ${wait}`,
    problem: mv.op === 51 && mv.lamports === 0n ? "a Float withdrawal must be more than 0 lamports: the pool refuses it (Custom 152)"
      : s && s.move.kind ? `another Float move (op ${s.move.kind}) is pending; cancel it first: the pool refuses this (Custom 153)` : null,
  };
}

/** The vault's propose-ixs input for `ixs` (vault-sdk defi.ts parseIxsJson): [{ programId, keys, data (base64) }]. */
export const proposeIxsJson = (ixs: TransactionInstruction[]) => JSON.stringify(ixs.map((ix) => ({ programId: ix.programId.toBase58(),
  keys: ix.keys.map((k) => ({ pubkey: k.pubkey.toBase58(), isSigner: k.isSigner, isWritable: k.isWritable })), data: Buffer.from(ix.data).toString("base64") })));
