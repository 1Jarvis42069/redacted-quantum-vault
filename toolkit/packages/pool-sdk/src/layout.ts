import { PublicKey, SystemProgram } from "@solana/web3.js";

/** Sizes from pool/program/src/lifecycle.rs (Freeze 2, 9728fe8). SOL only. */
export const POOL_BYTES = 104;
export const FLOAT_BYTES = 64;
/** Float PDA offsets (lifecycle.rs): [0] version | [1..9] reserved | [9..17] outstanding | [17..25] contributions. */
export const FLOAT_RESERVED_OFF = 1;
export const FLOAT_OUTSTANDING_OFF = 9;
export const FLOAT_CONTRIB_OFF = 17;
export const CONFIG_BYTES = 256;
export const CONFIG_VERSION = 2;
/** Config offset of the per-action float contribution (u64 LE, default 100,000). */
export const CONFIG_CONTRIB_OFF = 104;
export const CONFIG_DEADLINE_OFF = 168;
export const CONFIG_PENDING_DEADLINE_OFF = 170;
export const CONFIG_PENDING_DEADLINE_ETA_OFF = 172;
export const DEADLINE_MIN_SLOTS = 750;
export const DEADLINE_MAX_SLOTS = 9000;
export const PROGRESS_BYTES = 16384;
export const SETUP_FRAME_BYTES = 12928;
export const QUERY_FRAME = 4804;
export const MAX_INPUT_BYTES = 12800;
export const GROW = 10240;
export const TIMEOUT_SLOTS = 9000;
export const QUERIES_T128 = 28;
export const QUERIES_T192 = 42;
/** No-cache security suite IDs (P1a: cached suites 1/2 retired). */
export const SUITE_T128_NC = 3;
export const SUITE_T192_NC = 4;
/** Merkle cap depth and tree count (P1b). */
export const CAP_DEPTH = 7;
export const CAP_TREE_COUNT = 5;
/** P1b: stake/query buffer holds either QUERY_FRAME (4,804 B) or 5 sealed cap trees (8 + 5 * 42 * 32 = 6,728 B). */
export const STAKE_BYTES = Math.max(QUERY_FRAME, 8 + CAP_TREE_COUNT * QUERIES_T192 * 32);
/** What the T192 suite gives, in the words every surface uses (owner 2026-11-27): the proof's math is 192-bit, and its
 *  SHA-256 hashing caps the whole at 128 bits. */
export const SECURITY_LABEL = "192-bit proof math, 128-bit hash limit (SHA-256)";
export const CACHE_SLOTS_T192 = 0;
export const CACHE_BYTES_T192 = 0;
export const SESSION_BYTES = 14496;
/** Session tail: the program's transaction count for this session (u16 LE), after the 168-byte meta. */
export const TX_COUNT_OFF = 14280 + 168;
/** Session tail byte (lifecycle.rs LATE_ATTACH_OFF, G14/G17): 1 when the declared note was already paid when this
 *  session was born, so a lost race returns no stake. 0 for a session born before the payout, whenever it attaches. */
export const LATE_ATTACH_OFF = TX_COUNT_OFF + 2;
/** Session tail +3: 5 cap bits (P1b). */
export const CAP_BITS_OFF = TX_COUNT_OFF + 3;
/** Session tail +4: query mode (0 unset, 1 full path, 2 capped). */
export const MODE_OFF = TX_COUNT_OFF + 4;
export const QUERY_MODE_UNSET = 0;
export const QUERY_MODE_FULL = 1;
export const QUERY_MODE_CAPPED = 2;
/** Session tail +5..+7: snapshotted session deadline in slots (u16 LE). */
export const DEADLINE_TAIL_OFF = TX_COUNT_OFF + 5;
/** Session tail +7: session layout version (= 2). */
export const LAYOUT_OFF = TX_COUNT_OFF + 7;
export const SESSION_LAYOUT = 2;
/** Session tail +8..+48: five u64 fronted amounts. */
export const FRONTED_OFF = TX_COUNT_OFF + 8;
/** Reimbursed signature-unit caps per suite and query mode (P1a full path / P1b capped). */
export const CAP_TX_FULL_T192 = 500;
export const CAP_TX_FULL_T128 = 360;
export const CAP_TX_CAPPED_T192 = 96;
export const CAP_TX_CAPPED_T128 = 72;
export const CAP_TX_T192 = CAP_TX_CAPPED_T192;
export const CAP_TX_T128 = CAP_TX_CAPPED_T128;

/** Pure tx cap lookup matching lifecycle.rs `tx_cap(suite, mode)`. */
export function txCap(suiteId: number, mode: number): number {
  const is192 = suiteId === SUITE_T192_NC || suiteId === QUERIES_T192;
  if (mode === QUERY_MODE_CAPPED) return is192 ? CAP_TX_CAPPED_T192 : CAP_TX_CAPPED_T128;
  return is192 ? CAP_TX_FULL_T192 : CAP_TX_FULL_T128;
}
export const NOTE_COUNT_OFFSET = 84;
export const POOL_ROOT_OFFSET = 4;
/** Note tree account. Seed `notetree-r4`. Frontier at 64, root ring at 784, 256 roots. */
export const NOTETREE_BYTES = 10240;
export const TREE_DEPTH = 20;
export const TREE_CAPACITY = 1 << 20;
export const ROOT_RING_LEN = 256;
export const FRONTIER_OFF = 64;
export const RING_OFF = 784;
export const POOL_CAP_OFFSET = 40;
export const META_OFF = 14280;
/** Meta byte 0: 1 once op 39 attached. Read this for "attached", not the nullifier hash below. */
export const META_ATTACHED_OFF = META_OFF;
/** Meta [40..72]: the nullifier hash declared at birth (G17). Non-zero from full size on, before attach. */
export const META_NFHASH_OFF = META_OFF + 40;
/** Partial-session header (session still short of SESSION_BYTES): declared nullifier hash at [96..128], late flag at
 *  [128], snapshotted deadline at [129..131]; the header ends at 131, where the fronted amount sits. */
export const HDR_NF = 96;
export const HDR_LATE = 128;
export const HDR_DEADLINE = 129;
export const HDR_END = 131;
export const PARTIAL_FRONTED = HDR_END;
export const PACKET_DATA_SIZE = 1232;
/** No-cache query ops (P1a full path 23; P1b capped query 24 and cap seal 25). */
export const OP_QUERY_FULL = 23;
export const OP_QUERY_CAPPED = 24;
export const OP_SEAL_CAP = 25;
/** Free float top-up (op 48). Never pays the contribution fee. */
export const OP_FLOAT_TOPUP = 48;
/** Two-step deposit (reviewer-poolfix 6268491). Op 53 takes SOL and `pre`, computes the leaf, and opens the pending PDA. */
export const OP_DEPOSIT = 53;
/** Op 55: anyone appends the pending leaf and returns the PDA's rent to the depositor. Self-paid takes 7 accounts, relayed 9 (instructions.ts appendIx). */
export const OP_DEPOSIT_APPEND = 55;
/** Op 63: governance sets session deadline (750..=9,000 slots, 48h timelock). */
export const OP_SET_DEADLINE = 63;
export const PENDING_BYTES = 136;
/** Permanent seen marker opened by op 53 (`seen-r4`, 33 B). Its rent stays in the account. */
export const SEEN_BYTES = 33;
/** Signature units a relayed deposit repays (lifecycle.rs MAX_DEPOSIT_TX). */
export const MAX_DEPOSIT_TX = 4;
/** Op 43 session-birth data: prefix (36) || root (36) || sign (1) || recipient (32) || amount (8) || nfhash (32) (G17).
 *  The session role passes 9 accounts: the nullifier PDA of that hash, read-only, is account 8. Every grow sends the same. */
export const SESSION_IX_BYTES = 145;
/** Notetree header: step-1 deposits not yet appended. */
export const NT_PENDING_OFF = 16;
/** V7 7.8 rollover header (lifecycle.rs): [20..24] tree id, [24] suite, [25] state (1 = sealed full), [26] bump,
 *  [27] standby_ready (the next tree is open), [28..36] sealed slot, [36..40] capacity (0 = 2^20). All zero on a
 *  legacy tree 0. */
export const NT_ID_OFF = 20;
export const NT_SUITE_OFF = 24;
export const NT_STATE_OFF = 25;
export const NT_BUMP_OFF = 26;
export const NT_STANDBY_OFF = 27;
export const NT_SEALED_SLOT_OFF = 28;
export const NT_CAP_OFF = 36;
export const NT_SEALED_FULL = 1;
/** Pool [100..104]: the active note tree id (appends go there). Pool [84..92] note_count counts every tree. */
export const POOL_ACTIVE_OFF = 100;
/** Config [181..213] (V7 7.7): the fee wallet; all zero = fees go to the Float. */
export const CONFIG_FEE_DEST_OFF = 181;
/** Op 56: refund a pending deposit, only while the active tree is at its last slot with no next tree open (Custom 176). */
export const OP_REFUND_PENDING = 56;
/** Op 65 (V7 7.8): anyone opens note tree active+1 from 60% fill; the payer pays its rent. No fee. */
export const OP_OPEN_NEXT_TREE = 65;
/** Op 66 (V7 7.7): the governance vault sets Config's fee wallet (zero = the Float). */
export const OP_SET_FEE_DESTINATION = 66;
/** Guard 66 below this (reviewer-poolfix 5b11707). */
export const MIN_DEPOSIT_LAMPORTS = 10_000_000n;

export const ROLES = ["input", "progress", "output", "session", "cache", "query"] as const;
export type RoleName = (typeof ROLES)[number];
export const ROLE_INDEX: Record<RoleName, number> = { input: 0, progress: 1, output: 2, session: 3, cache: 4, query: 5 };

/** Full size of a role. Input length is chosen by the creator. */
export function roleSize(role: RoleName, inputLength = 0): number {
  switch (role) {
    case "input": return inputLength;
    case "progress": return PROGRESS_BYTES;
    case "output": return SETUP_FRAME_BYTES;
    case "session": return SESSION_BYTES;
    case "cache": return CACHE_BYTES_T192;
    case "query": return STAKE_BYTES;
  }
}

/** How many op-43 calls grow this account. The first allocate is also capped at GROW. */
export function growSteps(size: number): number {
  if (size <= 0) return 0;
  return Math.ceil(size / GROW);
}

export const SYSTEM_PROGRAM = SystemProgram.programId;
/** The program counts a session's transactions through the instructions sysvar (lifecycle.rs note_tx). */
export const IX_SYSVAR = new PublicKey("Sysvar1nstructions1111111111111111111111111");

function seed(text: string): Buffer {
  return Buffer.from(text);
}

export function poolPda(programId: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([seed("pool-r4")], programId)[0];
}

/** Note tree `k`. Tree 0 is the legacy PDA [b"notetree-r4"]; tree k >= 1 (V7 rollover, op 65) is
 *  [b"notetree-r4", k u32 LE] (lifecycle.rs open_next_tree). */
export function notetreePda(programId: PublicKey, k = 0): PublicKey {
  if (!Number.isInteger(k) || k < 0 || k > 0xffffffff) throw new RangeError("A note tree id is a u32.");
  if (k === 0) return PublicKey.findProgramAddressSync([seed("notetree-r4")], programId)[0];
  const id = Buffer.alloc(4);
  id.writeUInt32LE(k, 0);
  return PublicKey.findProgramAddressSync([seed("notetree-r4"), id], programId)[0];
}

export function floatPda(programId: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([seed("float-r4")], programId)[0];
}

export function configPda(programId: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([seed("config-r4")], programId)[0];
}

export function rolePda(programId: PublicKey, payer: PublicKey, digest: Uint8Array, role: RoleName): { key: PublicKey; bump: number } {
  const [key, bump] = PublicKey.findProgramAddressSync(
    [seed("r4"), payer.toBuffer(), Buffer.from(digest), seed(role)],
    programId,
  );
  return { key, bump };
}

/** Seeds `[b"pend-r4", leaf[..32], leaf[32..36]]`. */
export function pendingPda(programId: PublicKey, leaf: Uint8Array): PublicKey {
  return PublicKey.findProgramAddressSync([seed("pend-r4"), Buffer.from(leaf.subarray(0, 32)), Buffer.from(leaf.subarray(32, 36))], programId)[0];
}

/** Seeds `[b"seen-r4", leaf[..32], leaf[32..36]]`. */
export function seenPda(programId: PublicKey, leaf: Uint8Array): PublicKey {
  return PublicKey.findProgramAddressSync([seed("seen-r4"), Buffer.from(leaf.subarray(0, 32)), Buffer.from(leaf.subarray(32, 36))], programId)[0];
}

export function nullifierPda(programId: PublicKey, pool: PublicKey, nfhash: Uint8Array): { key: PublicKey; bump: number } {
  const [key, bump] = PublicKey.findProgramAddressSync(
    [seed("nullifier"), pool.toBuffer(), Buffer.from(nfhash)],
    programId,
  );
  return { key, bump };
}

/**
 * B5-M1: lifecycle ops (including op 41) derive session, stake ("query"), and nullifier PDAs via
 * `find_program_address` (1,500 CU per failed bump try = 255 - bump). Gate r5 worst D0 is 1,329,748 CU
 * against the 1,400,000 CU transaction ceiling (70,252 CU spare = 46 extra tries). Capping total extra
 * tries at 40 keeps op 41 at or below 1,389,748 CU (1,329,748 + 40 * 1,500).
 */
export const MAX_LIFECYCLE_PDA_EXTRA_TRIES = 40;
export const RELAY_CU_BUDGET_TEXT =
  "This session's PDA bump search exceeds the op 41 compute budget (more than 40 extra tries); make a new proof or use another relayer.";

export function lifecyclePdaExtraTries(
  programId: PublicKey,
  payer: PublicKey,
  digest: Uint8Array,
  nfhash: Uint8Array,
): { total: number; session: number; stake: number; nullifier: number } {
  const pool = poolPda(programId);
  const session = 255 - rolePda(programId, payer, digest, "session").bump;
  const stake = 255 - rolePda(programId, payer, digest, "query").bump;
  const nullifier = 255 - nullifierPda(programId, pool, nfhash).bump;
  return { total: session + stake + nullifier, session, stake, nullifier };
}
