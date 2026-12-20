// The governance vault's loader steps (ONE-PUSH-DESIGN-v4.md 1.17; program payload.rs loader_shape, check_upgrade_buffer):
// the upgradeable loader's account layouts, the two payloads the governance vault may carry (SetAuthorityChecked out to
// the hatch wallet, Upgrade by the vault), and the two hashes of a buffer's program bytes. Moved here from
// apps/web/scripts/pq-v5-devnet-hatch.ts (govPayload), so that script and the site's hatch screens build the same bytes.
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { sha256 } from "@noble/hashes/sha256";
import { cat, dv, eqBytes, u16, u32, u64, u8 } from "./bytes.ts";
import { AUTH_MIN_LOCK_SECS, waitSummary } from "./authority.ts";
import { ASSOCIATED_TOKEN_PROGRAM, NATIVE_MINT, PROGRAM_ID, SYSTEM_PROGRAM, TOKEN_2022_PROGRAM, TOKEN_PROGRAM } from "./constants.ts";
import { UNBOUNDED_SOL, decodeExecPayload5, readPayStep, unbounded, type ExecView, type PayloadKey } from "./payload.ts";
import { executeExec5Ix } from "./instructions.ts";
import { readTradePocketStep, type TpReadOpts } from "./trade-pocket.ts";
import { readPoolGovStep, type PoolGovRead, type PoolGovStepWords } from "./pool-gov.ts";
import { govStepWords, keyMoveWords, poolHandoverWords, receiverLine, type ReceiverReads } from "./governance.ts";

export const LOADER_UPGRADEABLE = new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111");
export const SYSVAR_RENT = new PublicKey("SysvarRent111111111111111111111111111111111");
export const SYSVAR_CLOCK = new PublicKey("SysvarC1ock11111111111111111111111111111111");
/** UpgradeableLoaderState sizes: Buffer { authority: Option<Pubkey> } = 4 + 1 + 32; ProgramData { slot, authority } = 4 + 8 + 1 + 32. */
export const LOADER_BUFFER_META = 37;
export const LOADER_PROGRAMDATA_META = 45;
/** The loader refuses a top-level ExtendProgram of fewer bytes (PROGRESS-v4 item 10, Agave 4.2.2 and 4.4.1). */
export const MIN_EXTEND_BYTES = 10_240;
/** Loader instruction tags (u32 LE at the start of the data). */
export const LOADER_IX = { UPGRADE: 3, SET_AUTHORITY: 4, CLOSE: 5, EXTEND: 6, SET_AUTHORITY_CHECKED: 7 } as const;

export const programDataPda = (program: PublicKey) => PublicKey.findProgramAddressSync([program.toBuffer()], LOADER_UPGRADEABLE)[0];

export type LoaderAccount =
  | { kind: "uninitialized" }
  | { kind: "buffer"; authority: PublicKey | null; bytes: Uint8Array }
  | { kind: "program"; programData: PublicKey }
  | { kind: "programdata"; slot: bigint; authority: PublicKey | null; bytes: Uint8Array };
/** An account of the upgradeable loader, by its state tag; throws on bytes that are none. */
export function decodeLoaderAccount(d: Uint8Array): LoaderAccount {
  if (d.length < 4) throw new Error("not a loader account: under 4 bytes");
  const tag = dv(d).getUint32(0, true);
  const opt = (at: number) => (d[at] === 1 ? new PublicKey(d.slice(at + 1, at + 33)) : d[at] === 0 ? null : (() => { throw new Error("not a loader account: bad option byte"); })());
  if (tag === 0) return { kind: "uninitialized" };
  if (tag === 1 && d.length >= LOADER_BUFFER_META) return { kind: "buffer", authority: opt(4), bytes: d.subarray(LOADER_BUFFER_META) };
  if (tag === 2 && d.length >= 36) return { kind: "program", programData: new PublicKey(d.slice(4, 36)) };
  if (tag === 3 && d.length >= LOADER_PROGRAMDATA_META) return { kind: "programdata", slot: dv(d).getBigUint64(4, true), authority: opt(12), bytes: d.subarray(LOADER_PROGRAMDATA_META) };
  throw new Error(`not a loader account: state ${tag}, ${d.length} bytes`);
}

/** The two hashes of a buffer account's program bytes (everything after the 37-byte loader header):
 *  - `full`: sha256 of ALL of them, zero padding included: what the vault program compares with the upgrade table
 *    (payload.rs check_upgrade_buffer, "hash ALL remaining bytes, including padding");
 *  - `verify`: sha256 with the trailing zero bytes removed: what `solana-verify get-buffer-hash` prints
 *    (Ellipsis-Labs/solana-verifiable-build src/main.rs: get_buffer_hash slices the account data at
 *    UpgradeableLoaderState::size_of_buffer_metadata() and hands it to get_binary_hash, which drops trailing zero
 *    bytes (rev, skip_while(x == 0), rev) and returns sha256::digest, lowercase hex). The same function hashes a local
 *    .so for `get-executable-hash`, so a verified build's hash compares with `verify`.
 *  They differ exactly when the buffer ends in zero bytes (a buffer made with --max-len, or a binary that ends in zeros). */
export function bufferHashes(accountData: Uint8Array): { full: Uint8Array; verify: Uint8Array; length: number; trailingZeros: number } {
  if (accountData.length < LOADER_BUFFER_META) throw new Error("a buffer account is at least 37 bytes");
  const b = accountData.subarray(LOADER_BUFFER_META);
  let end = b.length;
  while (end > 0 && b[end - 1] === 0) end--;
  return { full: sha256(b), verify: sha256(b.subarray(0, end)), length: b.length, trailingZeros: b.length - end };
}

/** An exec payload version 5 for the governance vault (the program's layout, payload.rs parse_up_to): one instruction,
 *  any signer flags (the hatch target signs), no fills, annex, limits or declaration, and at most one upgrade-table
 *  entry (the buffer's key index and the sha256 of its program bytes, `full` above). encodeExecPayload5 refuses both
 *  (only the vault may sign there and its table is empty), as an agent never builds these. */
export function encodeGovPayload5(keys: PayloadKey[], program: number, accs: number[], data: Uint8Array, upgrade?: { buffer: number; hash: Uint8Array }, declareSol?: bigint): Uint8Array {
  if (upgrade && upgrade.hash.length !== 32) throw new Error("an upgrade-table hash is 32 bytes");
  // Audit r21 C3 (program F6): unbounded SOL only on a lone Upgrade (this payload is always one instruction)
  if (declareSol !== undefined && declareSol >= UNBOUNDED_SOL && !(keys[program]?.pubkey.equals(LOADER_UPGRADEABLE) && data.length >= 4 && dv(data).getUint32(0, true) === LOADER_IX.UPGRADE))
    throw new Error("a declaration of unbounded SOL is accepted only on a lone program upgrade");
  return cat(u8(5), u8(keys.length), ...keys.map((k) => k.pubkey.toBytes()), Uint8Array.from(keys.map((k) => (k.isWritable ? 1 : 0) | (k.isSigner ? 2 : 0))),
    u8(1), u8(program), u8(accs.length), Uint8Array.from(accs), u32(data.length), data,
    u8(0), u16(0), u8(0), // fills, annex, limits
    ...(upgrade ? [u8(1), u8(upgrade.buffer), upgrade.hash] : [u8(0)]),
    ...(declareSol !== undefined ? [u8(1), NATIVE_MINT.toBytes(), u64(declareSol)] : [u8(0)])); // declaration
}
/** What an Upgrade declares (owner 11-22, P5: what is not declared may not leave): SOL, unbounded, as the program's own
 *  test (tests_v5.rs vault_upgrade_payload). The loader sends the buffer's lamports, and any ProgramData lamports above
 *  its rent, to the spill account the approvers saw. An exact amount read at propose time would let anyone stop the
 *  upgrade by sending a lamport to the buffer or the ProgramData during the time lock; the loader alone bounds it, and
 *  nothing else in the step can move SOL (the vault signs but is not writable). */
export const UPGRADE_DECLARED_SOL = (1n << 64n) - 1n;

/** Audit r21 C3 (program F6): whether steps are exactly one loader Upgrade, the only payload on which the program
 *  accepts UPGRADE_DECLARED_SOL. */
export const loneUpgrade = (ixs: { programId: PublicKey; data: Uint8Array | Buffer }[]) =>
  ixs.length === 1 && ixs[0]!.programId.equals(LOADER_UPGRADEABLE) && ixs[0]!.data.length >= 4 && dv(new Uint8Array(ixs[0]!.data)).getUint32(0, true) === LOADER_IX.UPGRADE;
/** A declared amount that bounds nothing (payload.ts unbounded: SOL at UNBOUNDED_SOL or more, a token at u64::MAX) in
 *  words, never as a number: SOL reads as an upgrade's spill
 *  when the steps are a lone Upgrade (`lone`: true, false, or null when the steps were not read), else as a refusal. */
export function unboundedWords(asset: PublicKey, name: string, lone: boolean | null): string {
  if (!asset.equals(NATIVE_MINT)) return `any amount of ${name} (the declaration does not bound it: only the steps and the spend limits do)`;
  return lone === true ? "any amount of SOL (a lone program upgrade: only the loader's own SOL, to the spill account it names)"
    : lone === false ? "unbounded SOL, which the vault program accepts only on a lone program upgrade: this proposal fails at execute"
    : "any amount of SOL (the vault program accepts that only on a lone program upgrade)";
}
/** Collapsed v5 row and CLI vote, for an unbounded SOL declaration. `lone` is true only when the payload was read,
 *  matches the proposal's hash, and is a real lone upgrade; null when it could not be checked. */
export function loneUpgradeWords(lone: boolean | null): string {
  if (lone === true) return "upgrade (any amount of SOL is allowed only for a lone upgrade)";
  if (lone === null) return "cannot check the payload; this fails unless it is a lone upgrade";
  return "unbounded SOL, which the vault program accepts only on a lone program upgrade: this proposal fails at execute";
}
/** null when the bytes are missing, do not match `hash`, or do not decode; otherwise whether they are a lone upgrade. */
export function matchedLoneUpgrade(payload: Uint8Array | null | undefined, hash: Uint8Array): boolean | null {
  if (!payload) return null;
  try {
    if (!eqBytes(sha256(payload), hash)) return null;
    return loneUpgrade(decodeExecPayload5(payload).ixs);
  } catch { return null; }
}
/** A rough bound (known only at propose time, `Limits.rough`): a token at u64::MAX is not shown as that number; a SOL
 *  amount keeps its figure and carries the same phrase beside it. */
export const ROUGH_BOUND_PHRASE = "any amount (rough bound, far above what it moves)";
export function roughBoundWords(asset: PublicKey, amount: bigint, name: string): string {
  if (!asset.equals(NATIVE_MINT) && unbounded(asset, amount)) return `${ROUGH_BOUND_PHRASE} of ${name}`;
  const n = amount.toLocaleString("en-US");
  return asset.equals(NATIVE_MINT) ? `${n} of ${name} ${ROUGH_BOUND_PHRASE}` : `${n} of ${name}`;
}
const key = (pubkey: PublicKey, isWritable: boolean, isSigner: boolean): PayloadKey => ({ pubkey, isWritable, isSigner });
/** Hatch out (V1, DESIGN §9): SetAuthorityChecked (tag 7) on `programData`, current authority the vault, new authority
 *  `target` (who must sign execute). Allowed on ANY v5 vault (except V6's own ProgramData) after max(lock, guard, 24 h),
 *  vetoable. Returns `waitSecs` and `waitSummary` ("24 h wait + 24 h to approve = 48 h" at default 24 h floor). */
export function hatchOutPayload5(o: {
  programData: PublicKey;
  vault: PublicKey;
  target: PublicKey;
  timeLockSecs?: number;
  guardSecs?: number;
}): { payload: Uint8Array; keys: PayloadKey[]; waitSecs: number; waitSummary: string } {
  if (o.target.equals(o.vault)) throw new Error("the hatch target is the vault itself");
  const keys = [key(o.programData, true, false), key(o.vault, false, true), key(o.target, false, true), key(LOADER_UPGRADEABLE, false, false)];
  const waitSecs = Math.max(o.timeLockSecs ?? 0, o.guardSecs ?? 0, AUTH_MIN_LOCK_SECS);
  // Declares nothing (P5: nothing may leave): SetAuthorityChecked moves no lamports or tokens, and the only writable key
  // is the ProgramData (as the program's test loader_rules_on_the_v5_path / hatch_round_trip, empty declaration).
  return {
    payload: encodeGovPayload5(keys, 3, [0, 1, 2], Uint8Array.of(LOADER_IX.SET_AUTHORITY_CHECKED, 0, 0, 0)),
    keys,
    waitSecs,
    waitSummary: waitSummary(o.timeLockSecs ?? 0, o.guardSecs ?? 0, true, true),
  };
}

/** The steps of an exec payload in words, for the CLI and MCP before approve, veto and execute (C-04; strict since
 *  audit round 1, C1-01c). A payment is read by readPayStep (exact shape, the vault pays, no extra account); a loader
 *  step only in the exact shape the SDK builds (4 data bytes, the tag as a u32, the vault as authority). Anything else,
 *  and a step whose bytes are filled in at execution, is marked "cannot read" and counted in `unread`: it is named,
 *  never described. */
export function describeExecSteps(
  view: ExecView,
  vault: PublicKey,
  opts?: { tokenRentLamports?: bigint | ((tokenProgram: PublicKey) => bigint);
    /** V7: the trading pocket program (a setting) and what to read its steps against (trade-pocket.ts). Its owner steps
     *  are then read in words, with ⚠ on what widens the trading key's powers, instead of "cannot read". */
    tradePocket?: TpReadOpts & { program: PublicKey };
    /** V7 r2 (reviewer C): the pool program (a setting) and its Config and proposed fee wallets as read now (pool-gov.ts):
     *  pause, resume and fee wallet steps are then read in the approval card's words. A step in that shape with no pool
     *  program set is named and counted as unread (✗). */
    pool?: PoolGovRead;
    /** The cluster's pool program: its governance handover steps (op 67) are then read in words (falls back to pool.program). */
    poolProgram?: PublicKey | null;
    /** V7 r4b (reviewer H-F3): the receiving vaults' settings as read (readReceivers). With it, each handover step carries
     *  the receiving vault's approvals and lock (or ✗, counted unread, when they are missing or not a live vault). */
    receivers?: ReceiverReads;
    /** V7 r6 (reviewer S3-L1): false when the governance pointer is read and does not name this vault. */
    isGovernance?: boolean },
): {
  steps: string[];
  transfers: { recipient: string; amount: string; asset: string }[];
  unread: number;
  upgrades: { program: PublicKey; buffer: PublicKey; spill: PublicKey; hash: Uint8Array }[];
} {
  const steps: string[] = [];
  const transfers: { recipient: string; amount: string; asset: string }[] = [];
  const upgrades: { program: PublicKey; buffer: PublicKey; spill: PublicKey; hash: Uint8Array }[] = [];
  let unread = 0;
  // Audit round 2, C2-01: the hash an Upgrade's buffer must have is the upgrade-table entry naming that buffer's key.
  const committed = (buffer: PublicKey) => (view.upgradeTable ?? []).find((e) => view.keys[e.key]?.pubkey.equals(buffer))?.hash;
  const filled = new Set((view.fills ?? []).map((f) => f.ix));
  const rentFor = (ix: TransactionInstruction): bigint | undefined => {
    const opt = opts?.tokenRentLamports;
    if (typeof opt === "bigint") return opt;
    if (typeof opt === "function" && ix.keys[5]) return opt(ix.keys[5].pubkey);
    return undefined;
  };
  const parsed = view.ixs.map((ix, i) => (filled.has(i) ? null : readPayStep(ix, vault, rentFor(ix))));
  let tp: ReturnType<typeof readTradePocketStep> = null, pg: PoolGovStepWords | null = null;
  let gw: string | null = null;
  view.ixs.forEach((ix, i) => {
    const d = ix.data, k = ix.keys, n = `step ${i + 1}:`;
    const pay = parsed[i] ?? null;
    const loader = !filled.has(i) && ix.programId.equals(LOADER_UPGRADEABLE) && d.length === 4 ? new DataView(d.buffer, d.byteOffset, d.byteLength).getUint32(0, true) : null;
    if (pay?.kind === "sol") {
      transfers.push({ recipient: pay.to.toBase58(), amount: pay.amount.toString(), asset: "SOL" });
      steps.push(`${n} System Transfer ${pay.amount} lamports of SOL to ${pay.to.toBase58()}`);
    } else if (pay?.kind === "token") {
      transfers.push({ recipient: pay.to.toBase58(), amount: pay.amount.toString(), asset: pay.mint.toBase58() });
      steps.push(`${n} Token TransferChecked ${pay.amount} base units of ${pay.mint.toBase58()} to token account ${pay.to.toBase58()}`);
    } else if (pay?.kind === "ata") {
      // A SOL cap also covers unread/filled steps; it cannot establish per-ATA rent.
      const rentText = opts?.tokenRentLamports !== undefined
        ? `rent ${pay.rent} lamports from the vault`
        : "rent read from chain, paid by the vault";
      steps.push(`${n} Create ATA for ${pay.owner.toBase58()} (mint ${pay.mint.toBase58()}), ${rentText}`);
    } else if (loader === LOADER_IX.SET_AUTHORITY_CHECKED && k.length === 3 && k[1]!.pubkey.equals(vault)) {
      steps.push(`${n} Upgradeable Loader SetAuthorityChecked (tag 7 hatch) on ProgramData ${k[0]!.pubkey.toBase58()} -> new authority ${k[2]!.pubkey.toBase58()} (waits at least 24 h after approval; the new authority signs the execute)`);
    } else if (loader === LOADER_IX.UPGRADE && k.length === 7 && k[6]!.pubkey.equals(vault) && committed(k[2]!.pubkey)) {
      const u = { program: k[1]!.pubkey, buffer: k[2]!.pubkey, spill: k[3]!.pubkey, hash: committed(k[2]!.pubkey)! };
      upgrades.push(u);
      const notGov = opts?.isGovernance === false ? " ✗ this vault is not the governance vault: it would fail after the approvals are spent (it stays queued and runs if this vault receives governance while the proposal is valid) — do not approve" : "";
      if (notGov) unread++;
      steps.push(`${n} Upgradeable Loader Upgrade (tag 3) on program ${u.program.toBase58()} from buffer ${u.buffer.toBase58()} (ProgramData ${k[0]!.pubkey.toBase58()}), whose program bytes must hash to ${Buffer.from(u.hash).toString("hex")} (sha256 of all bytes after the 37-byte header, zero padding included); the buffer's SOL, and the ProgramData's above its rent, go to spill account ${u.spill.toBase58()} (the new code is not read here)${notGov}`);
    } else if (!filled.has(i) && (gw = govStepWords(ix, vault) ?? keyMoveWords(ix, vault) ?? poolHandoverWords(ix, vault, opts?.poolProgram ?? opts?.pool?.program))) {
      if (gw.startsWith("✗")) unread++;
      const rl = opts?.receivers && !gw.startsWith("✗") ? receiverLine(ix, vault, opts?.poolProgram ?? opts?.pool?.program, opts.receivers) : null;
      if (rl && !rl.ok) unread++;
      let staleNote = "";
      if (!gw.startsWith("✗")) {
        const is37 = ix.programId.equals(PROGRAM_ID) && d[0] === 37;
        const isOwnKey = ix.programId.equals(LOADER_UPGRADEABLE) && d[0] === 4 && !!k[0]?.pubkey.equals(programDataPda(PROGRAM_ID));
        const pp = opts?.poolProgram ?? opts?.pool?.program;
        const is67 = !!pp && ix.programId.equals(pp) && d[0] === 67;
        if ((is37 || isOwnKey) && opts?.isGovernance === false) {
          unread++;
          staleNote = " ✗ this vault is not the governance vault: it would fail after the approvals are spent (it stays queued and runs if this vault receives governance while the proposal is valid) — do not approve";
        } else if (is67 && opts?.pool?.config && opts.pool.config !== "unread" && opts.pool.config.owner.equals(pp!) && opts.pool.config.data.length === 256 && opts.pool.config.data[0] === 2) {
          const cfgGov = new PublicKey(opts.pool.config.data.subarray(8, 40));
          if (!cfgGov.equals(vault)) {
            unread++;
            staleNote = ` ✗ the pool's Config names ${cfgGov.toBase58()} as governance, not this vault: it would fail after the approvals are spent (it stays queued and runs if this vault receives the pool's governance while the proposal is valid) — do not approve`;
          }
        }
      }
      steps.push(`${n} ${gw}${rl ? ` | ${rl.words}` : ""}${staleNote}`);
    } else if (!filled.has(i) && opts?.tradePocket && (tp = readTradePocketStep(ix, opts.tradePocket.program, vault, opts.tradePocket))) {
      // r29 reviewer cards #2/#3: a blocked step is read in words but counted as one the screen cannot approve (✗)
      if (tp.blocked?.length) unread++;
      steps.push(`${n} ${tp.blocked?.length ? "✗ " : ""}${tp.words}${tp.warnings.map((w) => ` ⚠ ${w}`).join(";")}${(tp.blocked ?? []).map((w) => ` ✗ ${w}`).join(";")}`);
    } else if (!filled.has(i) && (pg = readPoolGovStep(ix, vault, opts?.pool ?? { program: null }))) {
      if (pg.blocked.length) unread++;
      steps.push(`${n} ${pg.blocked.length ? "✗ " : ""}${pg.words}${pg.warnings.map((w) => ` ⚠ ${w}`).join(";")}${pg.blocked.map((w) => ` ✗ ${w}`).join(";")}`);
    } else {
      unread++;
      steps.push(`${n} ⚠ cannot read: program ${ix.programId.toBase58()} (${k.length} accounts, ${d.length} bytes${filled.has(i) ? ", bytes filled in at execution" : ""})`);
    }
  });
  // V7 r4b (reviewer H-F1, owner 12-13 "one at a time"): the vault program refuses a proposal with more than one handover
  // step (any loader step, SetGovernance 37, the pool's op 67 by its shape: OneHandoverStep 86); so does the card.
  const handovers = view.ixs.filter((ix) => ix.programId.equals(LOADER_UPGRADEABLE) || !!govStepWords(ix, vault)
    || (ix.data.length === 33 && ix.data[0] === 67 && ix.keys.length === 3 && ix.keys[1]!.pubkey.equals(vault) && ix.keys[1]!.isSigner)).length;
  if (handovers > 1) {
    unread++;
    steps.push(`✗ ${handovers} handover steps (program upgrades, key moves, the governance pointer, the pool's governance) in one proposal: the vault program refuses it (one at a time, OneHandoverStep 86); propose each on its own`);
  }
  return { steps, transfers, unread, upgrades };
}
/** Audit round 2, C2-01: the buffer an Upgrade names, read now and checked as the program checks it at execute
 *  (payload.rs check_upgrade_buffer): owned by the loader, a buffer whose authority is the vault, its program bytes
 *  hashing (`full`) to the committed hash. `verify`: the hash `solana-verify get-buffer-hash` prints, to compare with a
 *  verified build. */
export function checkUpgradeBuffer(acc: { data: Uint8Array; owner: PublicKey } | null, vault: PublicKey, committed: Uint8Array): { ok: true; verify: Uint8Array } | { ok: false; why: string } {
  if (!acc) return { ok: false, why: "the upgrade's buffer could not be read" };
  let a: LoaderAccount;
  try { a = decodeLoaderAccount(acc.data); } catch { a = { kind: "uninitialized" }; }
  if (!acc.owner.equals(LOADER_UPGRADEABLE) || a.kind !== "buffer" || !a.authority?.equals(vault)) return { ok: false, why: "the upgrade's buffer is not a loader buffer whose authority is the vault" };
  const h = bufferHashes(acc.data);
  if (!eqBytes(h.full, committed)) return { ok: false, why: `the upgrade's buffer now hashes to ${Buffer.from(h.full).toString("hex")}, not the committed ${Buffer.from(committed).toString("hex")}` };
  return { ok: true, verify: h.verify };
}
/** Upgrade by the vault (tag 3): ProgramData, program, buffer, spill (gets the buffer's lamports), Rent, Clock, the
 *  vault as authority; the upgrade table commits `bufferHash` (bufferHashes(...).full of the buffer as written). */
export function vaultUpgradePayload5(o: { programData: PublicKey; program: PublicKey; buffer: PublicKey; spill: PublicKey; vault: PublicKey; bufferHash: Uint8Array }): { payload: Uint8Array; keys: PayloadKey[] } {
  if (!programDataPda(o.program).equals(o.programData)) throw new Error("that ProgramData is not the program's");
  // SIMD-0433 S-0433-1 fix 2: the spill account gets the buffer's SOL and, as a ProgramData shrinks to its code, the
  // rent above it: the proposer's wallet by default (the site: this device), or another named account. Never the vault:
  // the vault program refuses an Upgrade whose spill is the vault (payload.rs loader_shape, SIMD-0433 report F-4).
  if (o.spill.equals(o.vault)) throw new Error("the spill account cannot be the vault itself: the vault program refuses an Upgrade whose spill is the vault (it would be refused at Propose). Name the proposer's wallet or another account");
  const keys = [o.programData, o.program, o.buffer, o.spill].map((k) => key(k, true, false))
    .concat([key(SYSVAR_RENT, false, false), key(SYSVAR_CLOCK, false, false), key(o.vault, false, true), key(LOADER_UPGRADEABLE, false, false)]);
  return { payload: encodeGovPayload5(keys, 7, [0, 1, 2, 3, 4, 5, 6], Uint8Array.of(LOADER_IX.UPGRADE, 0, 0, 0), { buffer: 2, hash: o.bufferHash }, UPGRADE_DECLARED_SOL), keys };
}

// ---- SIMD-0433 (active on devnet and mainnet; not in the 4.2.2 localnet): an Upgrade sets ProgramData to 45 + the
// new code's length. A vault's Upgrade is a CPI, so the account may grow by at most 10,240 bytes in it (MAX_PERMITTED_DATA_INCREASE);
// more needs a permissionless top-level ExtendProgram first, in an EARLIER slot (the loader refuses an upgrade in the
// slot of the last extend). audit-loop/v7/SIMD-0433-IMPACT.md S-0433-1 fix 1.
/** Account growth one instruction may make inside a CPI. */
export const CPI_GROWTH_LIMIT = 10_240;
/** The cluster's Rent sysvar (lamports_per_byte_year u64, exemption_threshold f64; burn_percent is not needed here).
 *  Mainnet and devnet today: 2,575 × 1.0. A fresh agave genesis: 3,480 × 2.0. Never assume one (SIMD-0433 report F-2). */
export type Rent = { lamportsPerByteYear: bigint; exemptionThreshold: number };
/** The Rent sysvar account's bytes, decoded. */
export function decodeRent(data: Uint8Array): Rent {
  if (data.length < 16) throw new Error("not a Rent sysvar account");
  const v = new DataView(data.buffer, data.byteOffset, data.byteLength);
  return { lamportsPerByteYear: v.getBigUint64(0, true), exemptionThreshold: v.getFloat64(8, true) };
}
/** The cluster's Rent, read from its Rent sysvar now. A failed read throws. */
export async function fetchRent(read: { getAccountInfo(k: PublicKey): Promise<{ data: Uint8Array } | null> }): Promise<Rent> {
  const a = await read.getAccountInfo(SYSVAR_RENT);
  if (!a) throw new Error("the Rent sysvar could not be read");
  return decodeRent(a.data);
}
/** Rent-exempt lamports for `bytes` of account data, as the runtime computes it (= getMinimumBalanceForRentExemption):
 *  floor((128 + bytes) × lamports_per_byte_year × exemption_threshold). */
export const rentExempt = (bytes: number, rent: Rent) => BigInt(Math.floor(Number(BigInt(bytes + 128) * rent.lamportsPerByteYear) * rent.exemptionThreshold));
export type UpgradePlan = {
  /** The new code's length (the buffer's bytes after its 37-byte header; trailing zero bytes count) and the code space now. */
  newCode: number; codeNow: number;
  /** newCode − codeNow (negative: the ProgramData shrinks). */
  growth: number;
  /** Bytes of top-level ExtendProgram to land first (0: none needed), and the rent its sender pays. */
  extend: number; extendRent: bigint;
  /** Rent the growth costs (taken from the buffer's SOL inside the upgrade), or 0n. */
  growthRent: bigint;
  /** About what the spill account gets: the buffer's SOL and the ProgramData's above its rent after the upgrade. */
  spillGets: bigint;
};
/** The upgrade's size and SOL, from the ProgramData and buffer accounts as read (lamports when known, else their rent)
 *  and the cluster's `rent` (fetchRent).
 *  `cpi`: the upgrade runs inside a vault execute (always, for a governance upgrade). `simd0433`: the feature is
 *  active on the cluster (false only on a 4.2.2 localnet: there the ProgramData never resizes and any growth needs the extend). */
export function upgradePlan(o: { programDataLen: number; bufferLen: number; programDataLamports?: bigint; bufferLamports?: bigint; cpi: boolean; simd0433: boolean; rent: Rent }): UpgradePlan {
  const re = (n: number) => rentExempt(n, o.rent);
  if (o.programDataLen < LOADER_PROGRAMDATA_META || o.bufferLen < LOADER_BUFFER_META) throw new Error("not a ProgramData and a buffer");
  const newCode = o.bufferLen - LOADER_BUFFER_META, codeNow = o.programDataLen - LOADER_PROGRAMDATA_META, growth = newCode - codeNow;
  const needs = o.simd0433 ? o.cpi && growth > CPI_GROWTH_LIMIT : growth > 0;
  const extend = needs ? Math.max(growth, MIN_EXTEND_BYTES) : 0;
  const pdAfterExtend = o.programDataLen + extend, extendRent = re(pdAfterExtend) - re(o.programDataLen), pdLamports = (o.programDataLamports ?? re(o.programDataLen)) + extendRent;
  const finalLen = o.simd0433 ? LOADER_PROGRAMDATA_META + newCode : pdAfterExtend;
  const buf = o.bufferLamports ?? re(o.bufferLen), left = buf + pdLamports - re(finalLen);
  return { newCode, codeNow, growth, extend, extendRent, growthRent: growth > 0 && !extend ? re(finalLen) - re(o.programDataLen) : 0n, spillGets: left > 0n ? left : 0n };
}
/** The SIMD-0433 feature account (agave-feature-set 4.4.1) and its owner. */
export const SIMD_0433_FEATURE = new PublicKey("EhisBfVtGvEA8bVCVN5VMaYEaX6iTfoUrmcDi8LY7Kxy");
export const FEATURE_PROGRAM = new PublicKey("Feature111111111111111111111111111111111111");
/** Whether SIMD-0433 is active on the cluster `read` asks: its feature account, owned by the feature program, holding
 *  Some(activation slot) (bincode: 1, then the slot). No account (a 4.2.2 localnet) or None: not active. A failed read throws. */
export async function simd0433Active(read: { getAccountInfo(k: PublicKey): Promise<{ data: Uint8Array; owner: PublicKey } | null> }): Promise<boolean> {
  const a = await read.getAccountInfo(SIMD_0433_FEATURE);
  return !!a && a.owner.equals(FEATURE_PROGRAM) && a.data.length >= 9 && a.data[0] === 1;
}
/** The permissionless top-level ExtendProgram (loader tag 6): `payer` pays the rent of `bytes` more ProgramData. */
export function extendProgramIx(program: PublicKey, payer: PublicKey, bytes: number): TransactionInstruction {
  if (!Number.isInteger(bytes) || bytes < MIN_EXTEND_BYTES || bytes > 0xffffffff) throw new Error(`an ExtendProgram adds at least ${MIN_EXTEND_BYTES} bytes`);
  return new TransactionInstruction({ programId: LOADER_UPGRADEABLE, data: Buffer.from(cat(u32(LOADER_IX.EXTEND), u32(bytes))), keys: [
    { pubkey: programDataPda(program), isSigner: false, isWritable: true }, { pubkey: program, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM, isSigner: false, isWritable: false }, { pubkey: payer, isSigner: true, isWritable: true },
  ] });
}
/** The pre-steps an upgrade needs, each its own transaction, landed before the execute (empty: none). */
export const preExtendIxs = (program: PublicKey, payer: PublicKey, plan: UpgradePlan): TransactionInstruction[] => (plan.extend ? [extendProgramIx(program, payer, plan.extend)] : []);
/** One line on an upgrade's size and SOL, for a CLI or a card. */
export function upgradePlanWords(plan: UpgradePlan, sol: (l: bigint) => string): string {
  const size = plan.growth > 0 ? `grows the program's code space by ${plan.growth.toLocaleString("en-US")} bytes (${plan.codeNow.toLocaleString("en-US")} → ${plan.newCode.toLocaleString("en-US")})`
    : plan.growth < 0 ? `shrinks the program's code space by ${(-plan.growth).toLocaleString("en-US")} bytes (${plan.codeNow.toLocaleString("en-US")} → ${plan.newCode.toLocaleString("en-US")}), its rent above that refunded`
    : `keeps the program's code space at ${plan.codeNow.toLocaleString("en-US")} bytes`;
  const cost = plan.extend ? `; first a top-level ExtendProgram of ${plan.extend.toLocaleString("en-US")} bytes must land in an earlier block (its sender pays ${sol(plan.extendRent)} of rent), or the execute fails`
    : plan.growthRent ? `; the growth's rent, ${sol(plan.growthRent)}, comes out of the buffer's SOL` : "";
  return `The upgrade ${size}${cost}; the spill account gets about ${sol(plan.spillGets)}`;
}

/** ExecuteExec5 of a hatch-out proposal: as any execute, except that the new authority (the one committed signer that is
 *  not the vault) signs the transaction (1.17 rule 5). `keys`: the payload's keys as committed (decodeExecPayload5). */
export function hatchOutExecuteIx(o: { config: PublicKey; vault: PublicKey; idx: bigint; recipient: PublicKey; keys: PayloadKey[] }) {
  const t = o.keys.findIndex((k) => k.isSigner && !k.pubkey.equals(o.vault));
  if (t < 0 || o.keys.some((k, i) => i !== t && k.isSigner && !k.pubkey.equals(o.vault))) throw new Error("a hatch-out payload has exactly one signer besides the vault");
  const ix = executeExec5Ix(o);
  ix.keys[5 + t]!.isSigner = true;
  return { ix, target: o.keys[t]!.pubkey };
}
