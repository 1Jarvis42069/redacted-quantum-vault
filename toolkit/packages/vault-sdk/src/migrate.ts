// Migration of a v4 vault to config layout 5 (ONE-PUSH-DESIGN-v4.md 1.16; program src/instructions/execute.rs
// process_config + migrate, src/payload.rs is_migration; PROGRESS-v4.md items 62 to 64 and 74).
// It is a legacy (v4) settings proposal whose payload is exactly the byte 0x80: proposed, approved by M members and
// executed on the legacy path, under the v4 rules (current threshold and time lock). The execute takes six accounts:
// the legacy four, then a funded signer that pays the rent for growing the config to 5,120 bytes, then the System
// program (the program moves the payer's lamports with a System transfer).
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { ASSET_LEN, AUTH_T22_EXEMPT, C5, CONFIG5_SPACE, DENIED_PROGRAMS5, FLAG_OPEN_MODE, MAX_ALLOWLIST, MAX_MEMBERS, MAX_PROPOSERS5,
  MAX_TIME_LOCK_SECS, MIN_PERIOD_SECS, PROGRAM_ID, SCHEME_WOTS_K256_W16, SCOPE_LEN, SCOPE_PAYMENT, SCOPE_SWAP, SYSTEM_PROGRAM, TYPE_CONFIG, UPGRADEABLE_LOADER5 } from "./constants.ts";
import { cat, cmpBytes, dv, eqBytes, u64, u8 } from "./bytes.ts";
import { bufferPda, proposalPda } from "./instructions.ts";
import { policyDigestOfConfig } from "./policy.ts";

/** The migration payload: exactly one byte. 0x80 followed by anything is refused by the program (TrailingBytes). */
export const MIGRATE_PAYLOAD = Uint8Array.of(0x80);
/** A v4 config's size (layout 4). */
export const CONFIG4_SPACE = 1_088;
/** The legacy ExecuteConfig tag, which carries the migration. */
export const LEGACY_EXECUTE_CONFIG = 16;

/** "migration": exactly 0x80. "malformed": starts with 0x80 but is not exactly it (the program refuses it). "other":
 *  any other settings payload (a v4 ConfigChange starts with 1). */
export const migrationPayload = (p: Uint8Array): "migration" | "malformed" | "other" =>
  p[0] !== 0x80 ? "other" : p.length === 1 ? "migration" : "malformed";

/** Legacy ExecuteConfig (16) of the migration proposal `nonce`: tag ‖ nonce u64; config, proposal, buffer, recipient
 *  (gets the proposal's and buffer's rent back: their proposer), payer (signs, pays the growth's rent), System. */
export function migrateExecuteIx(o: { config: PublicKey; nonce: bigint; recipient: PublicKey; payer: PublicKey }): TransactionInstruction {
  const W = (pubkey: PublicKey) => ({ pubkey, isSigner: false, isWritable: true });
  return new TransactionInstruction({ programId: PROGRAM_ID, data: Buffer.from(cat(u8(LEGACY_EXECUTE_CONFIG), u64(o.nonce))), keys: [
    W(o.config), W(proposalPda(o.config, o.nonce)), W(bufferPda(o.config, o.nonce)), W(o.recipient),
    { pubkey: o.payer, isSigner: true, isWritable: true }, { pubkey: SYSTEM_PROGRAM, isSigner: false, isWritable: false },
  ] });
}

/** The layout 5 config the program writes when it migrates the v4 config `v4` at unix time `now` (program migrate):
 *  the account grows to 5,120 bytes (new bytes zero); every byte from 1036 on is zeroed (1036..1088 were never written
 *  by v4); version 5; the open number 0 (the migration proposal closes in the same instruction); H = 1; V 0, no
 *  agents, no shared seats, no extras, no scopes; each listed proposer a member device with limit 1 (unused entries
 *  limit 0); head = last + 1, head since = now, last lane 0; settings epoch + 1; the policy digest. Members, threshold,
 *  flags, time lock, last number, id, vault, schemes, seat epochs, links and proposer keys are unchanged; the allowlist
 *  is the same set, sorted.
 *  `v4` must be the config as it stands just before the execute (the migration proposal is its open one). */
export function migratedConfig5(v4: Uint8Array, now: bigint): Uint8Array {
  if (v4.length !== CONFIG4_SPACE || v4[C5.TYPE] !== TYPE_CONFIG || v4[C5.VERSION] !== 4) throw new Error("not a v4 config (1,088 bytes, version 4)");
  const d = new Uint8Array(CONFIG5_SPACE), v = dv(d);
  d.set(v4);
  d.fill(0, C5.SETTINGS_EPOCH + 4);
  d[C5.VERSION] = 5;
  v.setBigUint64(C5.OPEN_NONCE, 0n, true);
  d[C5.HUMAN_FLOOR] = 1;
  const n = d[C5.PROPOSER_COUNT]!;
  if (n > 4) throw new Error("a v4 config lists at most 4 proposers");
  d[C5.MEMBER_DEVICE_MASK] = (1 << n) - 1;
  d.fill(1, C5.PROPOSER_LIMIT, C5.PROPOSER_LIMIT + n);
  // Checked like the program's checked_add: a counter at its maximum refuses the migration, never wraps (audit r1).
  const last = v.getBigUint64(C5.LAST_NONCE, true), epoch = v.getUint32(C5.SETTINGS_EPOCH, true);
  if (last === 0xffff_ffff_ffff_ffffn || epoch === 0xffff_ffff) throw new Error("the v4 config's last number or settings epoch is at its maximum: the program refuses this migration");
  v.setBigUint64(C5.NEXT_EXEC, last + 1n, true);
  v.setBigInt64(C5.HEAD_SINCE, now, true);
  v.setUint32(C5.SETTINGS_EPOCH, epoch + 1, true);
  // The program sorts the allowlist (v4: distinct entries; v5: ascending), the same set (audit r1).
  const ac = Math.min(d[C5.ALLOWLIST_COUNT]!, 16), keys = Array.from({ length: ac }, (_, i) => d.slice(C5.ALLOWLIST + 32 * i, C5.ALLOWLIST + 32 * (i + 1)));
  keys.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))).forEach((k, i) => d.set(k, C5.ALLOWLIST + 32 * i));
  d.set(policyDigestOfConfig(d), C5.POLICY_DIGEST);
  return d;
}

// ---- Before proposing the move (reviewer sign-off 2026-12-10 H1): the program runs validate5 on the migrated config
// only at the legacy ExecuteConfig, after M members have spent one-time keys approving it. The same checks here, on
// the SDK's copy of the migration, refuse to build a move the program would refuse. ----

const days = (s: number) => `${+(s / 86_400).toFixed(2)} days`;
const rd32 = (d: Uint8Array, o: number) => dv(d).getUint32(o, true);
const zero32 = (d: Uint8Array, o: number) => d.subarray(o, o + 32).every((b) => b === 0);
const keyAt = (d: Uint8Array, o: number) => new PublicKey(d.subarray(o, o + 32)).toBase58();
const proposerAt = (j: number) => j < 4 ? C5.PROPOSERS + 32 * j : C5.PROPOSERS_HI + 32 * (j - 4);
const bits = (x: number) => { let n = 0; for (; x; x &= x - 1) n++; return n; };

/** v5.rs check_scope on an agent seat's scope record (SCOPE_LEN bytes at C5.AGENT_SCOPE + SCOPE_LEN * seat): every
 *  reason the program would refuse it, in plain words (the program stops at the first, InvalidScope). Kinds PAYMENT
 *  and/or SWAP; 1 to 4 assets; no extras mask; a window of at least MIN_PERIOD_SECS; each listed asset 0 < max <= budget
 *  and strictly ascending; every unused asset entry all zero. The window state (start, used) is not checked. */
export function scopeProblems(r: Uint8Array): string[] {
  const out: string[] = [], v = dv(r), kinds = r[0]!, n = r[1]!;
  if (kinds === 0 || kinds & ~(SCOPE_PAYMENT | SCOPE_SWAP) || n === 0 || n > 4) out.push(`kinds ${kinds} with ${n} assets: the kinds are payment (1), swap (2) or both, with 1 to 4 assets`);
  if (v.getUint16(2, true) !== 0) out.push("it names an extra action, and none exists");
  if (v.getUint32(4, true) < MIN_PERIOD_SECS) out.push(`its budget window of ${v.getUint32(4, true).toLocaleString("en-US")} s is shorter than ${MIN_PERIOD_SECS.toLocaleString("en-US")} s`);
  for (let k = 0; k < 4; k++) {
    const at = 16 + ASSET_LEN * k, e = r.subarray(at, at + ASSET_LEN);
    if (k >= n) { if (e.some((b) => b !== 0)) out.push(`the unused asset entry ${k + 1} is not empty`); continue; }
    const max = v.getBigUint64(at + 32, true), budget = v.getBigUint64(at + 40, true);
    if (max === 0n || budget === 0n || max > budget) out.push(`asset ${k + 1} needs 0 < max per proposal <= budget per window`);
    if (k > 0 && cmpBytes(r.subarray(at - ASSET_LEN, at - ASSET_LEN + 32), e.subarray(0, 32)) >= 0) out.push(`the assets are not distinct and sorted at entry ${k + 1}`);
  }
  return out;
}

/** v5.rs validate5 on a layout 5 config's bytes: every reason the program would refuse it, in plain words (the
 *  program stops at the first). Any vault may list the upgradeable loader (GOV-POINTER.md: listing grants nothing). */
export function validate5Problems(cfg: Uint8Array): string[] {
  const out: string[] = [];
  if (cfg.length !== CONFIG5_SPACE) return [`the settings are ${cfg.length} bytes, not ${CONFIG5_SPACE}`];
  const occ = cfg[C5.MEMBER_MASK]!, m = cfg[C5.THRESHOLD]!, h = cfg[C5.HUMAN_FLOOR]!, v = cfg[C5.VETO_THRESHOLD]!, n = bits(occ);
  if (m === 0) out.push("the number of approvals needed is 0");
  else if (n < m || n - m < 1) out.push(`${m} of ${n} members leaves no spare member: the program needs at least one member more than the approvals needed`);
  for (let i = 0; i < MAX_MEMBERS; i++) {
    const at = C5.LEAVES + 32 * i, scheme = cfg[C5.SCHEME + i]!;
    if (occ & (1 << i)) {
      if (zero32(cfg, at)) out.push(`member ${i + 1} has no key`);
      if (scheme !== SCHEME_WOTS_K256_W16) out.push(`member ${i + 1}'s key scheme ${scheme} is not supported`);
      for (let j = 0; j < i; j++) if (occ & (1 << j) && eqBytes(cfg.subarray(C5.LEAVES + 32 * j, C5.LEAVES + 32 * j + 32), cfg.subarray(at, at + 32))) out.push(`members ${j + 1} and ${i + 1} have the same key`);
    } else if (!zero32(cfg, at) || scheme !== 0) out.push(`the empty seat ${i + 1} is not empty`);
  }
  if (h === 0 || h > m) out.push(`at least ${h} person must approve, which does not fit ${m} approvals`);
  const agents = cfg[C5.AGENT_MASK]!, humans = occ & ~agents;
  if (agents & ~occ || cfg[C5.AGENT_VETO_MASK]! & ~agents || cfg[C5.SHARED_SEAT_MASK]! & ~humans) out.push("an agent, agent veto or shared seat mark names a seat that is not one");
  if (agents && bits(humans) < m + 1) out.push("with an agent, the people alone must be at least one more than the approvals needed");
  if (v > bits(humans | cfg[C5.AGENT_VETO_MASK]!)) out.push(`a veto by ${v} members cannot be met`);
  for (let s = 0; s < MAX_MEMBERS; s++) {
    const r = cfg.subarray(C5.AGENT_SCOPE + SCOPE_LEN * s, C5.AGENT_SCOPE + SCOPE_LEN * (s + 1));
    if (agents & (1 << s)) out.push(...scopeProblems(r).map((p) => `agent seat ${s + 1}'s scope: ${p}`));
    else if (r.some((b) => b !== 0)) out.push(`seat ${s + 1} is not an agent but has an agent scope`);
  }
  const pc = cfg[C5.PROPOSER_COUNT]!;
  if (pc > MAX_PROPOSERS5) out.push(`${pc} proposers listed, at most ${MAX_PROPOSERS5}`);
  for (let j = 0; j < MAX_PROPOSERS5; j++) {
    const k = proposerAt(j);
    if (j < pc) {
      if (zero32(cfg, k) || cfg[C5.PROPOSER_LIMIT + j] === 0 || Array.from({ length: j }, (_, i) => i).some((i) => eqBytes(cfg.subarray(proposerAt(i), proposerAt(i) + 32), cfg.subarray(k, k + 32))))
        out.push(`proposer ${j + 1} is empty, listed twice, or has no limit`);
    } else if (!zero32(cfg, k) || cfg[C5.PROPOSER_LIMIT + j] !== 0 || rd32(cfg, C5.PROPOSER_OPEN + 4 * j) !== 0) out.push(`the unused proposer entry ${j + 1} is not empty`);
  }
  if (cfg[C5.MEMBER_DEVICE_MASK]! >> pc) out.push("a member-device mark names an unlisted proposer");
  const ac = cfg[C5.ALLOWLIST_COUNT]!;
  if (ac > MAX_ALLOWLIST) out.push(`${ac} programs allowed, at most ${MAX_ALLOWLIST}`);
  for (let i = 0; i < MAX_ALLOWLIST; i++) {
    const at = C5.ALLOWLIST + 32 * i;
    if (i >= ac) { if (!zero32(cfg, at)) out.push(`the unused allowlist entry ${i + 1} is not empty`); continue; }
    if (i > 0 && Buffer.compare(Buffer.from(cfg.subarray(at - 32, at)), Buffer.from(cfg.subarray(at, at + 32))) >= 0) out.push(`the allowed programs are not distinct and sorted at entry ${i + 1}`);
    const k = keyAt(cfg, at);
    if (k !== UPGRADEABLE_LOADER5 && DENIED_PROGRAMS5.includes(k)) out.push(`the vault may never call ${k}: take it off the allowed programs first`);
  }
  const flags = cfg[C5.FLAGS]!, lock = rd32(cfg, C5.TIME_LOCK), guard = rd32(cfg, C5.AUTH_MIN), gflags = cfg[C5.AUTH_FLAGS]!;
  if (flags & ~FLAG_OPEN_MODE) out.push(`unknown settings flags ${flags}`);
  if (lock > MAX_TIME_LOCK_SECS) out.push(`a time lock of ${days(lock)} is longer than the most, 14 days`);
  if (guard > MAX_TIME_LOCK_SECS || gflags & ~AUTH_T22_EXEMPT || (guard === 0 && gflags !== 0)) out.push("the wait for key and settings changes is out of range");
  if (v > 0 && lock === 0 && guard === 0) out.push("a veto needs a time lock or a wait for key changes");
  if (cfg[C5.EXTRA_COUNT] !== 0 || cfg.subarray(C5.EXTRAS, C5.AGENT_SCOPE).some((b) => b !== 0)) out.push("the extra-key area is not empty");
  return out;
}

/** Every reason the vault program would refuse to move the v4 config `v4` (its bytes as read now) to layout 5, in plain
 *  words, or none. Since V7 the governance vault has no settings rule of its own (owner 2026-12-10), and since the
 *  governance pointer (GOV-POINTER.md) any vault may list the loader, so the address does not matter. */
export function migrationProblems(v4: Uint8Array): string[] {
  let d: Uint8Array;
  try { d = migratedConfig5(v4, 0n); } catch (e) { return [e instanceof Error ? e.message : String(e)]; }
  return validate5Problems(d);
}

/** What the v4 config `v4` needs before the vault program will move it to layout 5, in plain words, when it is the
 *  governance vault the on-chain pointer names (`governance`: readGovernance, isGovernanceConfig). Empty for any other
 *  vault. Only a layout-5 vault can run the handover steps (SetGovernance, a key move to a vault), so it moves before any handover. Since V7 (owner 2026-12-10: the program vault is designed like any vault) the governance vault keeps its own
 *  time lock and open mode: nothing is needed before the move, which waits only its own time lock. Also: with open mode
 *  off and the upgradeable loader not on its list, the vault cannot Upgrade a program it holds until a settings change
 *  lists it; and the SDK builds upgrades and key hand-outs for layout 5 only, so the move comes first. Reads bytes only. */
export function governanceNeeds(v4: Uint8Array, governance: boolean): string[] {
  if (!governance || v4.length !== CONFIG4_SPACE || v4[C5.VERSION] !== 4) return [];
  const lock = rd32(v4, C5.TIME_LOCK), open = (v4[C5.FLAGS]! & FLAG_OPEN_MODE) !== 0, m = v4[C5.THRESHOLD]!, keys = (k: number) => `${k} one-time key${k === 1 ? "" : "s"}`;
  const ac = Math.min(v4[C5.ALLOWLIST_COUNT]!, MAX_ALLOWLIST), allow = Array.from({ length: ac }, (_, i) => keyAt(v4, C5.ALLOWLIST + 32 * i));
  const out = [`Nothing is needed before the move: the governance vault keeps its time lock (${days(lock)}) and open mode (${open ? "on" : "off"}). The move (payload 0x80): ${m} approvals (${keys(m)}); it can be executed after the time lock (${days(lock)}).`];
  if (!open && !allow.includes(UPGRADEABLE_LOADER5)) out.push(`With open mode off the vault may call only its allowed programs (${allow.join(", ") || "none"}). The upgradeable loader (${UPGRADEABLE_LOADER5}) is not one of them, so the vault cannot upgrade a program it holds until a settings change adds the loader${ac >= MAX_ALLOWLIST ? ` (the list is full at ${MAX_ALLOWLIST}, so one entry must go)` : ""}.`);
  out.push("Program upgrades, key hand-outs and a governance handover: the SDK builds them for layout 5 only (vaultUpgradePayload5, hatchOutPayload5, moveUpgradeKeyIx, setGovernanceIx). Move first, then use them.");
  return out;
}

/** Throws, in plain words, when the move of `v4` would be refused (migrationProblems). Call it before building the
 *  0x80 proposal: nothing is signed or sent. */
export function assertMigratable(v4: Uint8Array): void {
  const p = migrationProblems(v4);
  if (p.length) throw new Error(`The move to the new program would be refused: ${p.join(" ")} Nothing was proposed.`);
}
