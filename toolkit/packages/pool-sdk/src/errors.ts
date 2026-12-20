/** Machine-readable pool error. `programCode` is the Solana `Custom(n)` value when the program returned one. */

/** B3-D4: a resumed shield whose second step (op 55) already landed. */
export const SHIELD_COMPLETE_TEXT = "This shield is complete on chain: the note is in the pool. Nothing more will be signed or paid.";
export const DESTINATION_BELOW_RENT_TEXT = "The payout after fees must reach the rent minimum of an empty account on its own (rent(0)); the recipient's current balance does not count, because it can be moved away before the payout. Withdraw at least kmax + fee + rent(0) to an address other than the payer: the relay cost ceiling kmax (rent(33) + 5,000 * cap), the current note action fee, and that empty-account rent minimum.";

export class PoolError extends Error {
  readonly code: string;
  readonly programCode: number | null;
  readonly details: Record<string, unknown>;

  constructor(code: string, message: string, programCode: number | null = null, details: Record<string, unknown> = {}) {
    super(message);
    this.name = "PoolError";
    this.code = code;
    this.programCode = programCode;
    this.details = details;
  }

  toJSON(): { code: string; programCode: number | null; message: string; details: Record<string, unknown> } {
    return { code: this.code, programCode: this.programCode, message: this.message, details: this.details };
  }
}

/** UI text, fewest words. Custom 146 at birth: the float is fully reserved, so the spend waits and retries. */
export const QUEUE_TEXT = "Pool busy, you're in the queue";
/** Custom 164 at birth: the proof's root left the 256-root ring, so the client proves again against the newest root. */
export const REPROVE_TEXT = "Pool moved on. Making a new proof";
/** How long a queued birth waits before it is tried again (the localnet load test retried every 1.5-2.5 s). */
export const QUEUE_RETRY_MS = 2_000;

/** Guards whose `check(id)` becomes `Custom(100 + id)`. Messages follow the program's check sites. */
const GUARDS: Record<number, { code: string; message: string }> = {
  1: { code: "BAD_INSTRUCTION", message: "Lifecycle data must be 65 bytes and the account list must have 14 accounts (15 for a payout naming the fee wallet), plus an optional instructions sysvar." },
  2: { code: "PAYER_MUST_SIGN", message: "The payer must sign this instruction." },
  3: { code: "BAD_POOL", message: "Account 0 is not the pool PDA." },
  4: { code: "BAD_NULLIFIER", message: "Account 8 is not the nullifier PDA for this hash." },
  5: { code: "BAD_ROLE", message: "A role account is not this payer's PDA for this input digest." },
  6: { code: "NULLIFIER_MISSING", message: "Close needs the paid nullifier account (33 bytes, owned by the program)." },
  7: { code: "NULLIFIER_NOT_PAID", message: "Close needs nullifier status 2 for this session. A paid session is closed with op 42." },
  8: { code: "BAD_OWNER", message: "An account to sweep is not owned by the pool program." },
  9: { code: "BAD_OWNER", message: "A required account is not owned by the pool program." },
  10: { code: "INPUT_HASH", message: "The input account's bytes do not hash to the digest in the instruction." },
  11: { code: "SETUP_INCOMPLETE", message: "Setup progress is not phase 8, so attach cannot run." },
  12: { code: "OUTPUT_HASH", message: "The setup output does not match the progress digest." },
  13: { code: "BAD_SESSION_LEN", message: "The session account is not the full session size." },
  14: { code: "BAD_SESSION_META", message: "Session meta, the nullifier hash, or the setup region does not match this resume." },
  15: { code: "QUERIES_INCOMPLETE", message: "The session is not attached, or a query receipt is still empty." },
  17: { code: "BAD_PUBLIC_LEN", message: "The statement must have 49 public values." },
  18: { code: "NULLIFIER_HASH", message: "SHA-256 of the 36-byte nullifier does not match the instruction." },
  19: { code: "BAD_POOL_STATE", message: "The pool account is the wrong size or version, or its root does not match the session." },
  20: { code: "BAD_RECIPIENT_LIMBS", message: "Recipient limbs must be at most 65535 and the mode must be 1." },
  21: { code: "BAD_RECIPIENT", message: "The recipient account does not match the public recipient, or it is the pool." },
  22: { code: "BAD_SYSTEM_PROGRAM", message: "The system program account is missing." },
  23: { code: "BAD_NULLIFIER_ACCOUNT", message: "The nullifier account is not a 33-byte program account." },
  24: { code: "NULLIFIER_SESSION", message: "The nullifier was reserved by a different session." },
  25: { code: "NULLIFIER_STATUS", message: "The nullifier status is neither reserved (1) nor paid (2)." },
  26: { code: "BAD_CREATE_DATA", message: "Create data is the wrong length or has the wrong account count: a session birth is the full declaration with 9 accounts, any other role 36 bytes with 6 accounts (each plus an optional instructions sysvar)." },
  27: { code: "BAD_ROLE_ID", message: "The role byte is not 0..5, or it is the retired role 4." },
  28: { code: "BAD_INPUT_LEN", message: "The input length must be 1..=12800 bytes." },
  29: { code: "BAD_CREATE_TARGET", message: "The target account is not the role PDA." },
  30: { code: "ACCOUNT_TOO_BIG", message: "The account is already larger than the size this role allows." },
  31: { code: "ACCOUNT_NOT_FRESH", message: "A new role account must be an empty system-owned address." },
  32: { code: "RETIRED_GUARD", message: "This pool program never returns guard 32; the transaction went to another program or an older build. Check the program id." },
  33: { code: "RECLAIM_PAYER", message: "With no session, only the signing payer may take the stake back." },
  36: { code: "BAD_PREREQUISITE", message: "The prerequisite account is missing or not full size. Stake, then session, then the other roles." },
  37: { code: "BAD_UPLOAD", message: "Upload data must be longer than 38 bytes and the account list must have 4 accounts (plus an optional instructions sysvar)." },
  38: { code: "BAD_UPLOAD_ROLE", message: "Upload writes the input (role 0) or the query buffer (role 5) only." },
  39: { code: "BAD_UPLOAD_TARGET", message: "The upload target is not the role PDA." },
  40: { code: "BAD_PROGRESS", message: "The progress account is not this digest's progress PDA." },
  41: { code: "UPLOAD_RANGE", message: "The upload offset plus length runs past the account." },
  42: { code: "INPUT_FROZEN", message: "Setup has started. The input can only be resent with the same bytes." },
  43: { code: "UPLOAD_OVERLAP", message: "That input range is not empty and does not already equal these bytes." },
  44: { code: "BAD_PDA_OR_BUMP", message: "Custom 144 is both guard 44 (these accounts are not this payer's PDAs for this digest) and the code create_program_address returns for a bad bump. The number alone does not say which." },
  45: { code: "PAYER_MUST_SIGN", message: "The payer did not sign." },
  46: { code: "FLOAT_SHORT", message: "The float cannot cover this session's rent. Try again in a few minutes. This is not the pool value cap: a raise still inside the 48 hour timelock is Custom 154, and a public amount above the cap is Custom 158." },
  47: { code: "BAD_FLOAT", message: "The float PDA is missing or not owned by the program." },
  48: { code: "BAD_CONFIG", message: "The config PDA is missing or not owned by the program." },
  49: { code: "BAD_INIT", message: "Config and float init data is wrong." },
  50: { code: "BAD_FLOAT_TOPUP", message: "The float top-up amount is not a positive u64. Op 48 funds rent. It is not a note top-up." },
  51: { code: "NOT_GOVERNANCE", message: "That instruction must be signed by the pool's governance vault (the one its Config names): propose it from that vault." },
  52: { code: "BAD_GOVERNANCE_DATA", message: "Governance instruction data is wrong (or a handover names the governance vault itself, or op 62 has nothing spare to move): check the pool state or build it again with the SDK." },
  53: { code: "NO_PENDING_CHANGE", message: "There is no matching scheduled change to apply or cancel (or one is already scheduled): read the pool's pending changes, then schedule, apply or cancel the one shown." },
  54: { code: "CAP_TIMELOCK", message: "This scheduled pool change is still inside its 48-hour timelock (172800 seconds): wait until the scheduled time passes, then activate it." },
  55: { code: "FLOAT_FLOOR", message: "Withdrawing that much would drop the float under its rent floor." },
  56: { code: "PHASE_ORDER", message: "That role cannot be created in this phase. Cache waits until after attach. Input, progress, and output wait until the session is full and not yet attached." },
  57: { code: "BAD_SUITE", message: "The suite id, minimum queries, and cache slots are not a known no-cache pair (T128 suite 3: 28/0 or T192 suite 4: 42/0)." },
  58: { code: "BAD_PUB_AMOUNT", message: "A public-amount limb is above 65535, the sign is not 0 or 1, or the public amount is above the pool cap at offset 40." },
  59: { code: "TOPUP_RECIPIENT", message: "A top-up (pub_sign 1) must name the payer as the recipient account." },
  60: { code: "BAD_DEPOSIT", message: "Op 53 data must be 81 bytes (amount, pre, leaf) with 7 accounts (8 relayed), or op 55 must name pending, pool, note tree 0, depositor, (the relayer and the instructions sysvar when relayed), the fee sink, Config and the Float (7 self-paid, 9 relayed; one more, the active tree, while the active tree is not 0)." },
  61: { code: "BAD_NOTETREE", message: "The note tree account is missing, the wrong size, or not version 1 with depth 20 and a ring of 256." },
  62: { code: "VALUE_CAP", message: "The deposit or top-up would put the pool lamports above the value cap plus the pool rent minimum." },
  63: { code: "TREE_FULL", message: "The note tree is full. The next index is 2^20." },
  64: { code: "UNKNOWN_ROOT", message: "The proof root is not in the note tree root ring." },
  65: { code: "DEPOSIT_BIND", message: "The claimed leaf is not commit_note(pre, the lamports transferred)." },
  66: { code: "MIN_DEPOSIT", message: "A deposit is at least 0.01 SOL." },
  67: { code: "ROOT_PIN", message: "The proof root is not the root pinned when the session reached full size." },
  68: { code: "PIN_EXPIRED", message: "The session is past its deadline (the pool's setting when it opened, 750 to 9,000 slots; about one hour by default). Reclaim and start a new session." },
  // Round 5 (reviewer S2-L1, reviewer S4-10, reviewer L-2): every live guard of lifecycle.rs has words.
  69: { code: "NOT_FINALIZED", message: "The payout (op 41) ran before finalize (op 40). Send finalize first, then the payout." },
  70: { code: "NOT_UPGRADE_AUTH", message: "Only the pool program's upgrade authority may initialise the pool (an immutable program cannot)." },
  71: { code: "RETIRED_GUARD", message: "This pool program never returns guard 71; the transaction went to another program or an older build. Check the program id." },
  72: { code: "CONTRIB_LOCKED", message: "That withdrawal would spend fee contributions. Only the contribution withdrawal (op 61), after its 48 hour wait, may move them." },
  73: { code: "SESSIONS_ACTIVE", message: "Open spend sessions are still active in the Float, or no fees are available to collect (for op 61, none have been collected yet or open sessions have them reserved; for op 62, wait for open sessions to finish or expire, then try again)." },
  74: { code: "BELOW_MIN_EXIT", message: "A withdraw must be at least the pool's note action fee (0.0001 SOL at launch)." },
  75: { code: "CONTRIB_CAP", message: "That fee is above the pool's maximum of 0.001 SOL per note action." },
  77: { code: "RETIRED_GUARD", message: "This pool program never returns guard 77; the transaction went to another program or an older build. Check the program id." },
  78: { code: "EXIT_COST", message: "This withdraw cannot cover the relayer's largest repayment plus the note action fee. Withdraw more, or withdraw directly from a wallet." },
  79: { code: "DEPOSIT_RELAY", message: "A sponsored deposit must be appended or refunded with its relayer, who paid the rent. Use the relayer's append." },
  82: { code: "CLOSE_UNBOUND", message: "Close (op 42) needs an attached session and the nullifier hash it bound. Attach first (op 39), or pass the session's own nullifier hash." },
  83: { code: "RETIRED_GUARD", message: "This pool program never returns guard 83 (an unpayable recipient is recorded, not refused); the transaction went to another program or an older build." },
  84: { code: "DEPOSIT_SIGS", message: "The append (op 55) carries too many signatures for the deposit's repayment budget. Send it again with fewer signers (one fee payer)." },
  80: { code: "DECLARE_MISMATCH", message: "The proof's sign, recipient, amount or nullifier is not the one declared when the session opened (op 43), or a grow repeated a different declaration." },
  85: { code: "BIRTH_NULLIFIER", message: "The session birth (op 43) did not pass the nullifier account of the nullifier hash it declares." },
  81: { code: "RECLAIM_EARLY", message: "Op 45 before the deadline needs the payer's signature. If another session paid this note, attach first (op 39), then reclaim, or wait for the deadline." },
  86: { code: "RECLAIM_DECLARED", message: "Op 45 must name the nullifier hash this session declared at birth (op 43)." },
  87: { code: "SEALED", message: "Op 46 cannot write the stake/query buffer after a Merkle cap tree has been sealed." },
  88: { code: "BAD_DEADLINE", message: "Session deadline must be between 750 and 9000 slots." },
  89: { code: "SESSION_LAYOUT", message: "Session tail has an unknown layout version or query mode." },
  90: { code: "FEE_ONLY_ACCOUNT", message: "A fee-only private transfer must pass the float PDA as recipient (account 9)." },
  91: { code: "FEE_ONLY_RANGE", message: "Fee-only spend amount is outside [contrib, contrib + kmax]." },
  92: { code: "ZERO_SPEND", message: "Zero-amount spends (and zero top-ups at fee 0) are refused." },
  // Pool r3-fix-stake 990df24 & S4-R6-7: retired guards (cached suites / old reclaim / unpayable recipient) share one retired marker.
  16: { code: "RETIRED_GUARD", message: "This pool program never returns guard 16 (Custom 116); check the program id." },
  34: { code: "RETIRED_GUARD", message: "This pool program never returns guard 34 (Custom 134); check the program id." },
  35: { code: "RETIRED_GUARD", message: "This pool program never returns guard 35 (Custom 135); check the program id." },
  93: { code: "BORN_PAID", message: "The note was already paid when the session opened (op 43). No session was created and no stake was taken; only this transaction's fee was spent." },
  // V7 B2 (DESIGN-V7 3.2): the entry pause.
  96: { code: "PAUSED", message: "New deposits and top-ups are paused by the pool's governance vault until it unpauses. Withdrawals and private transfers still work. Nothing was taken by this transaction." },
  // V7 B2 (coordinator 12-10): a paused op 41 on a top-up lands, pays nothing and records the refusal; that record is final.
  97: { code: "PAUSE_REFUSED", message: "A pause already refused this top-up's payment, so this session can never pay in, even after the unpause. Reclaim it (op 45): the stake comes back to the payer. Start a new top-up when deposits are open. Nothing was taken by this transaction." },
  // V7 7.7 fee wallet and 7.8 note-tree rollover (pool 5e178b9, c0551f4, ac4a6e6).
  76: { code: "REFUND_CLOSED", message: "Op 56 refunds a pending deposit only while the active note tree is at its last slot with no next tree open. Append it instead (op 55)." },
  94: { code: "NEXT_TREE_MISSING", message: "This append would take the active note tree's last slot, and the next tree is not open yet. Nothing changed: open it (op 65, anyone may), then send the same append again." },
  98: { code: "FEE_DEST", message: "The fee wallet is wrong: op 41 or op 55 did not pass Config's fee wallet (writable), or op 66 named a wallet the pool refuses: it must be an ordinary wallet (on the ed25519 curve, owned by the System program, holding no data)." },
  99: { code: "NOT_ACTIVE_TREE", message: "The note tree passed is not the pool's active tree, or it is sealed. Read Pool.active (pool[100..104]) and build again." },
  100: { code: "OPEN_TREE", message: "Op 65 cannot open the next note tree: the active tree is below 60% full, or the next tree is already open." },
  101: { code: "BAD_NEW_TREE", message: "Op 65's new tree account is not the PDA of the next tree id, or not an empty writable System account (someone may have opened it already)." },
  102: { code: "WRONG_PROGRAM", message: "This program id is not the one the pool was built for (its singleton accounts are compiled per cluster)." },
  // V7 governance pointer (pool lifecycle.rs hand_over_governance, op 67).
  103: { code: "GOV_DEST_NOT_VAULT", message: "The handover's third account is not the settings of a live layout-5 vault of the vault program naming the new vault with its reserved bytes zero (the vault program refuses it otherwise): make the new vault first, like any vault, and pass its settings." },
  95: { code: "EXIT_BELOW_RENT", message: "A withdraw to an address other than the payer must cover the relay cost plus the rent of an empty account: at least kmax + fee + rent(0) at the current cluster rent and fee. No session was created." },
};

const SPECIAL: Record<number, { code: string; message: string }> = {
  1: { code: "VERIFY_REJECT", message: "A lab build's proof check failed (Custom 1). The production pool never returns it: check the program id. This is not guard 1." },
  20: { code: "QUERY_REJECT", message: "A query was rejected (Custom 20). This is not guard 20." },
  23: { code: "QUERY_FULL_REJECT", message: "Full-path query (op 23) rejected: wrong phase, suite, or query mode (Custom 23)." },
  24: { code: "QUERY_CAPPED_REJECT", message: "Capped query (op 24) rejected: wrong phase, mode, or missing cap seal bits (Custom 24)." },
  25: { code: "SEAL_CAP_REJECT", message: "Cap seal (op 25) rejected: invalid cap proof, wrong mode, or tree already sealed (Custom 25)." },
  30: { code: "SETUP_REJECT", message: "A setup stage failed (Custom 30). This is not guard 30." },
};

const NAMED: Record<string, { code: string; message: string }> = {
  InsufficientFunds: { code: "INSUFFICIENT_FUNDS", message: "The pool cannot pay this exit and stay rent-exempt, or the payer cannot fund the top-up." },
  ArithmeticOverflow: { code: "ARITHMETIC_OVERFLOW", message: "A lamport or counter addition overflowed." },
  InvalidAccountData: { code: "INVALID_ACCOUNT_DATA", message: "An account's bytes could not be decoded." },
  NotEnoughAccountKeys: { code: "NOT_ENOUGH_ACCOUNTS", message: "The instruction is missing accounts." },
  InvalidInstructionData: { code: "INVALID_INSTRUCTION_DATA", message: "The instruction data is the wrong shape." },
  InvalidArgument: { code: "INVALID_ARGUMENT", message: "The program rejected an argument." },
  IncorrectProgramId: { code: "INCORRECT_PROGRAM_ID", message: "An account is owned by the wrong program." },
  UnsupportedSysvar: { code: "UNSUPPORTED_SYSVAR", message: "Rebuild the transaction with the instructions sysvar." },
};

/** Guard 53 is shared by every scheduled governance change; with the op that failed, say which schedule. */
const PENDING_BY_OP: Record<number, string> = {
  49: "Float target change", 50: "value cap raise", 51: "Float withdrawal", 52: "security suite change",
  60: "note action fee raise", 61: "contribution withdrawal", 62: "Float move", 63: "session deadline change",
};

/** `op`: the pool instruction that returned the code, when known (guard 53 then names its schedule). */
export function errorFromCustom(programCode: number, op?: number): PoolError {
  const special = SPECIAL[programCode];
  if (special) return new PoolError(special.code, special.message, programCode);
  if (programCode === 153 && op !== undefined && PENDING_BY_OP[op]) {
    const what = PENDING_BY_OP[op]!;
    return new PoolError("NO_PENDING_CHANGE", `No ${what} is scheduled that matches this one (or one is already scheduled): read the pool's pending changes, then schedule, apply or cancel the ${what} shown.`, programCode, { guard: 53, op });
  }
  if (programCode === 154 && op !== undefined && PENDING_BY_OP[op]) {
    const what = PENDING_BY_OP[op]!;
    return new PoolError("CAP_TIMELOCK", `The scheduled ${what} is still inside its 48-hour timelock (172800 seconds): wait until the scheduled time passes, then activate it.`, programCode, { guard: 54, op });
  }
  if (programCode === 173 && op === 61) {
    return new PoolError("SESSIONS_ACTIVE", "No fees are available to collect from the Float (either none have been collected yet, or open spend sessions still have those lamports reserved — wait for them to finish or expire, then try again).", programCode, { guard: 73, op: 61 });
  }
  if (programCode === 173 && op === 62) {
    return new PoolError("SESSIONS_ACTIVE", "Cannot migrate the Float while spend sessions are still active (reserved or outstanding lamports are nonzero): wait for open sessions to finish or expire, then try again.", programCode, { guard: 73, op: 62 });
  }
  if (programCode === 152 && op === 62) {
    return new PoolError("BAD_GOVERNANCE_DATA", "Nothing spare to move: neither the Float nor the pool has surplus above rent and tracked deposits (or the op 62 accounts/data are wrong).", programCode, { guard: 52, op: 62 });
  }
  if (programCode === 152 && op === 67) {
    return new PoolError("BAD_GOVERNANCE_DATA", "Governance handover data is wrong or names the current governance vault itself: choose a different destination vault and rebuild with the SDK.", programCode, { guard: 52, op: 67 });
  }
  if (programCode === 152 && op === 51) {
    return new PoolError("BAD_GOVERNANCE_DATA", "Float withdrawal data is wrong or the amount is 0 lamports: withdraw more than 0 lamports and rebuild with the SDK.", programCode, { guard: 52, op: 51 });
  }
  if (programCode >= 100 && programCode <= 204) {
    const id = programCode - 100;
    const guard = GUARDS[id];
    if (guard) return new PoolError(guard.code, guard.message, programCode, { guard: id });
    return new PoolError("PROGRAM_GUARD", `The program returned Custom(${programCode}), guard ${id}.`, programCode, { guard: id });
  }
  return new PoolError("PROGRAM_CUSTOM", `The program returned Custom(${programCode}).`, programCode);
}

/** Read a Solana instruction error object. Accepts a custom number, `{Custom:n}`, or `{InstructionError:[i, ...]}`. */
export function errorFromProgram(raw: unknown): PoolError {
  if (typeof raw === "number") return errorFromCustom(raw);
  if (typeof raw === "string") {
    const named = NAMED[raw];
    if (named) return new PoolError(named.code, named.message, null);
    return new PoolError("PROGRAM_ERROR", raw, null);
  }
  if (raw && typeof raw === "object") {
    const obj = raw as Record<string, unknown>;
    if (typeof obj.Custom === "number") return errorFromCustom(obj.Custom);
    if (Array.isArray(obj.InstructionError) && obj.InstructionError.length === 2) {
      const index = obj.InstructionError[0];
      const inner = errorFromProgram(obj.InstructionError[1]);
      inner.details.index = index;
      return inner;
    }
  }
  return new PoolError("PROGRAM_ERROR", "Unrecognised program error.", null, { raw: typeof raw });
}

export type PoolErrorEntry = { code: number | string; name: string; message: string };
/** Round 7 (reviewer S4-F10): canonical pool error registry (special proof codes, lifecycle guards 101..203, named Solana errors). */
export function poolErrorRegistry(): PoolErrorEntry[] {
  const out: PoolErrorEntry[] = [];
  for (const [k, v] of Object.entries(SPECIAL)) out.push({ code: Number(k), name: v.code, message: v.message });
  for (const [k, v] of Object.entries(GUARDS)) out.push({ code: 100 + Number(k), name: v.code, message: v.message });
  for (const [k, v] of Object.entries(NAMED)) out.push({ code: k, name: v.code, message: v.message });
  return out;
}
