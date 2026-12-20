// The policy: digest (ONE-PUSH-DESIGN-v4.md 1.5, program v5.rs policy_digest) and the settings wire format
// ConfigChange v3 (1.15, program v5.rs apply_policy), used by CreateMultisig5 (all sections) and the lane (a change).
import { sha256 } from "@noble/hashes/sha256";
import { ASSET_LEN, AUTH_T22_EXEMPT, C5, MAX_TIME_LOCK_SECS, CONFIG5_SPACE, EXTRA_SLOT, MAX_ALLOWLIST, MAX_MEMBERS, MAX_PROPOSERS5, MIN_PERIOD_SECS, POLICY_DOMAIN, SCHEME_WOTS_K256_W16, SCOPE_LEN, SCOPE_PAYMENT, SCOPE_SWAP } from "./constants.ts";
import { cat, cmpBytes, dv, kb, u16, u32, u64, u8, type Key } from "./bytes.ts";

export type ScopeAsset = { asset: Key; maxPerProposal: bigint; budgetPerPeriod: bigint };
/** An agent seat's scope (1.4) without its window state. kinds: bit 0 PAYMENT, bit 1 SWAP. */
export type ScopeRecord = { kinds: number; extrasMask: number; periodSecs: number; assets: ScopeAsset[] };
export type ProposerEntry = { key: Key; memberDevice: boolean; limit: number };
/** Every input of the policy digest (1.5). */
export type PolicyFields = {
  threshold: number; occupied: number; flags: number; timeLockSecs: number; schemes: number[];
  proposers: ProposerEntry[]; allowlist: Key[]; vetoThreshold: number; humanFloor: number; agentMask: number;
  agentVetoMask: number; sharedSeatMask: number; extras: Uint8Array[]; scopes: ScopeRecord[];
  /** D2 guard (V6 ce03cfb, C_AUTH_MIN / C_AUTH_FLAGS): absent or secs 0 = off. In the digest only when on. */
  guard?: Guard;
};
/** The vault creator's D2 guard: the least wait after quorum for an authority move or a settings change (0 = off). */
export type Guard = { secs: number; flags: number };

export const proposerAt = (j: number) => (j < 4 ? C5.PROPOSERS + 32 * j : C5.PROPOSERS_HI + 32 * (j - 4));

/** C_POLICY_DIGEST of a config's bytes: the program's 79 slices, in 1.5's order. */
export function policyDigestOfConfig(cfg: Uint8Array): Uint8Array {
  if (cfg.length !== CONFIG5_SPACE) throw new Error(`a layout 5 config is ${CONFIG5_SPACE} bytes`);
  const s = (a: number, b: number) => cfg.subarray(a, b);
  const parts: Uint8Array[] = [
    POLICY_DOMAIN, s(C5.THRESHOLD, C5.THRESHOLD + 1), s(C5.MEMBER_MASK, C5.FLAGS + 1), s(C5.TIME_LOCK, C5.TIME_LOCK + 4),
    s(C5.SCHEME, C5.SCHEME + 8), s(C5.PROPOSER_COUNT, C5.PROPOSER_COUNT + 1), s(C5.PROPOSERS, C5.PROPOSERS + 128),
    s(C5.PROPOSERS_HI, C5.PROPOSER_LIMIT + 8), s(C5.MEMBER_DEVICE_MASK, C5.MEMBER_DEVICE_MASK + 1),
    s(C5.ALLOWLIST_COUNT, C5.ALLOWLIST_COUNT + 1), s(C5.ALLOWLIST, C5.ALLOWLIST + 32 * MAX_ALLOWLIST),
    s(C5.VETO_THRESHOLD, C5.AGENT_VETO_MASK + 1), s(C5.SHARED_SEAT_MASK, C5.SHARED_SEAT_MASK + 1),
    s(C5.EXTRA_COUNT, C5.EXTRA_COUNT + 1), s(C5.EXTRAS, C5.EXTRAS + EXTRA_SLOT * 16),
  ];
  for (let seat = 0; seat < MAX_MEMBERS; seat++) {
    const r = C5.AGENT_SCOPE + SCOPE_LEN * seat;
    parts.push(s(r, r + 1), s(r + 2, r + 4), s(r + 1, r + 2), s(r + 4, r + 8)); // kinds, extras_mask, n_assets, period
    for (let a = 0; a < 4; a++) { const o = r + 16 + ASSET_LEN * a; parts.push(s(o, o + 48)); } // not window_used
  }
  // D2 guard: its 5 bytes only when on, so a guard-off vault keeps its digest (goldens A, B; v5.rs policy_digest).
  if (dv(cfg).getUint32(C5.AUTH_MIN, true) !== 0) parts.push(s(C5.AUTH_MIN, C5.AUTH_MIN + 5));
  return sha256(cat(...parts));
}

/** The policy digest of field values (what a vault with this policy will carry). */
export const policyDigest = (f: PolicyFields): Uint8Array => policyDigestOfConfig(writePolicy(new Uint8Array(CONFIG5_SPACE), f));

/** Write the digest inputs into config bytes at their 1.3 / 1.4 offsets (unused entries zero). */
export function writePolicy(c: Uint8Array, f: PolicyFields): Uint8Array {
  const v = dv(c);
  if (f.proposers.length > MAX_PROPOSERS5 || f.allowlist.length > MAX_ALLOWLIST || f.extras.length > 16 || f.scopes.length > MAX_MEMBERS) throw new Error("too many entries for layout 5");
  c[C5.THRESHOLD] = f.threshold; c[C5.MEMBER_MASK] = f.occupied; c[C5.FLAGS] = f.flags;
  v.setUint32(C5.TIME_LOCK, f.timeLockSecs, true);
  for (let i = 0; i < 8; i++) c[C5.SCHEME + i] = f.schemes[i] ?? 0;
  c[C5.PROPOSER_COUNT] = f.proposers.length;
  let device = 0;
  for (let j = 0; j < MAX_PROPOSERS5; j++) {
    const p = f.proposers[j];
    c.set(p ? kb(p.key) : new Uint8Array(32), proposerAt(j));
    c[C5.PROPOSER_LIMIT + j] = p?.limit ?? 0;
    if (p?.memberDevice) device |= 1 << j;
  }
  c[C5.MEMBER_DEVICE_MASK] = device;
  c[C5.ALLOWLIST_COUNT] = f.allowlist.length;
  for (let i = 0; i < MAX_ALLOWLIST; i++) c.set(f.allowlist[i] ? kb(f.allowlist[i]!) : new Uint8Array(32), C5.ALLOWLIST + 32 * i);
  c[C5.VETO_THRESHOLD] = f.vetoThreshold; c[C5.HUMAN_FLOOR] = f.humanFloor; c[C5.AGENT_MASK] = f.agentMask;
  c[C5.AGENT_VETO_MASK] = f.agentVetoMask; c[C5.SHARED_SEAT_MASK] = f.sharedSeatMask;
  c[C5.EXTRA_COUNT] = f.extras.length;
  v.setUint32(C5.AUTH_MIN, f.guard?.secs ?? 0, true); c[C5.AUTH_FLAGS] = f.guard?.flags ?? 0;
  for (let i = 0; i < 16; i++) c.set(f.extras[i] ?? new Uint8Array(EXTRA_SLOT), C5.EXTRAS + EXTRA_SLOT * i);
  for (let s = 0; s < MAX_MEMBERS; s++) {
    const r = C5.AGENT_SCOPE + SCOPE_LEN * s, sc = f.scopes[s];
    const window = c.slice(r + 8, r + 16);
    c.fill(0, r, r + SCOPE_LEN);
    c.set(window, r + 8);
    if (!sc) continue;
    c[r] = sc.kinds; c[r + 1] = sc.assets.length; v.setUint16(r + 2, sc.extrasMask, true); v.setUint32(r + 4, sc.periodSecs, true);
    sc.assets.forEach((a, k) => { const o = r + 16 + ASSET_LEN * k; c.set(kb(a.asset), o); v.setBigUint64(o + 32, a.maxPerProposal, true); v.setBigUint64(o + 40, a.budgetPerPeriod, true); });
  }
  return c;
}

// ---- ConfigChange v3 ----
export const SEC = { MEMBERS: 1, RULES: 2, VETO: 4, PROPOSERS: 8, ALLOWLIST: 16, EXTRAS: 32, ROLES: 64, GUARD: 128 } as const;
export type Role = "human" | "agent";
export type MemberAdd = { seat: number; link: Uint8Array; role: Role; shared: boolean; scope?: ScopeRecord };
export type RoleChange = { seat: number; role: Role; shared: boolean; scope?: ScopeRecord };
export type Rules = { threshold: number; humanFloor: number; openMode: boolean; timeLockSecs: number };
/** A section is present when its property is defined (an empty list is a present section with count 0). */
export type ConfigChange = {
  members?: { remove: number; add: MemberAdd[] }; rules?: Rules; veto?: { vetoThreshold: number; agentVetoMask: number };
  proposers?: ProposerEntry[]; allowlist?: Key[]; extras?: Uint8Array[]; roles?: RoleChange[]; guard?: Guard;
};

/** As validate5: the guard at most 14 days, AUTH_T22_EXEMPT the only flag, no flag while the guard is off. */
export function checkGuard(g: Guard): Guard {
  if (!Number.isInteger(g.secs) || g.secs < 0 || g.secs > MAX_TIME_LOCK_SECS) throw new Error("the guard is 0 (off) to 14 days, in seconds");
  if (!Number.isInteger(g.flags) || g.flags & ~AUTH_T22_EXEMPT) throw new Error("the guard's only flag is AUTH_T22_EXEMPT (1)");
  if (g.secs === 0 && g.flags !== 0) throw new Error("no guard flag while the guard is off");
  return g;
}

/** SCOPE (1.15) with the checks validate5 makes (invariant 38), so a bad scope never costs rent. */
export function encodeScope(s: ScopeRecord): Uint8Array {
  if (s.kinds === 0 || s.kinds & ~(SCOPE_PAYMENT | SCOPE_SWAP)) throw new Error("scope kinds: PAYMENT (1), SWAP (2) or both");
  if (s.assets.length < 1 || s.assets.length > 4) throw new Error("a scope has 1 to 4 assets");
  if (s.extrasMask !== 0) throw new Error("no extra-action entry exists in this upgrade: extras_mask must be 0");
  if (s.periodSecs < MIN_PERIOD_SECS) throw new Error("a budget window is at least 3,600 seconds");
  const assets = [...s.assets].sort((a, b) => cmpBytes(kb(a.asset), kb(b.asset)));
  for (let i = 0; i < assets.length; i++) {
    const a = assets[i]!;
    if (a.maxPerProposal <= 0n || a.budgetPerPeriod <= 0n || a.maxPerProposal > a.budgetPerPeriod) throw new Error("each scope asset needs 0 < max per proposal ≤ budget per period");
    if (i > 0 && cmpBytes(kb(assets[i - 1]!.asset), kb(a.asset)) === 0) throw new Error("a scope names an asset twice");
  }
  return cat(u8(s.kinds), u8(assets.length), u16(s.extrasMask), u32(s.periodSecs),
    ...assets.map((a) => cat(kb(a.asset), u64(a.maxPerProposal), u64(a.budgetPerPeriod))));
}

function roleBytes(r: { role: Role; shared: boolean; scope?: ScopeRecord }): Uint8Array[] {
  if (r.role === "agent" && r.shared) throw new Error("an agent seat cannot be shared (shared is for a human seat only)");
  if (r.role === "agent" && !r.scope) throw new Error("an agent seat needs a scope");
  if (r.role === "human" && r.scope) throw new Error("a human seat has no scope");
  return [u8(r.role === "agent" ? 1 : 0), u8(r.shared ? 1 : 0), ...(r.scope ? [encodeScope(r.scope)] : [])];
}
const seatOk = (s: number) => { if (!Number.isInteger(s) || s < 0 || s >= MAX_MEMBERS) throw new Error(`seat ${s} is not 0..7`); return s; };

export function encodeConfigChange(c: ConfigChange): Uint8Array {
  const out: Uint8Array[] = [];
  let mask = 0;
  if (c.members) {
    mask |= SEC.MEMBERS;
    const add = [...c.members.add].sort((a, b) => a.seat - b.seat);
    let addMask = 0;
    for (const a of add) { if (addMask & (1 << seatOk(a.seat))) throw new Error(`seat ${a.seat} added twice`); addMask |= 1 << a.seat; }
    out.push(u8(c.members.remove), u8(addMask));
    for (const a of add) {
      if (a.link.length !== 32 || a.link.every((b) => b === 0)) throw new Error("a seat's link is 32 bytes, not all zero");
      out.push(a.link, u8(SCHEME_WOTS_K256_W16), ...roleBytes(a));
    }
  }
  if (c.rules) {
    mask |= SEC.RULES;
    out.push(u8(c.rules.threshold), u8(c.rules.humanFloor), u8(c.rules.openMode ? 1 : 0), u32(c.rules.timeLockSecs));
  }
  if (c.veto) { mask |= SEC.VETO; out.push(u8(c.veto.vetoThreshold), u8(c.veto.agentVetoMask)); }
  if (c.proposers) {
    mask |= SEC.PROPOSERS;
    if (c.proposers.length > MAX_PROPOSERS5) throw new Error("at most 8 proposers");
    // The program refuses a listed proposer with limit 0 (v5.rs validate5, audit r1): 1 to 255 open proposals.
    if (c.proposers.some((p) => !Number.isInteger(p.limit) || p.limit < 1 || p.limit > 255)) throw new Error("a proposer's limit is 1 to 255 open proposals");
    out.push(u8(c.proposers.length), ...c.proposers.map((p) => cat(kb(p.key), u8(p.memberDevice ? 1 : 0), u8(p.limit))));
  }
  if (c.allowlist) {
    mask |= SEC.ALLOWLIST;
    if (c.allowlist.length > MAX_ALLOWLIST) throw new Error("at most 16 allowed programs");
    const list = c.allowlist.map(kb).sort(cmpBytes);
    for (let i = 1; i < list.length; i++) if (cmpBytes(list[i - 1]!, list[i]!) === 0) throw new Error("a program is allowed twice");
    out.push(u8(list.length), ...list);
  }
  if (c.extras) {
    mask |= SEC.EXTRAS;
    if (c.extras.length) throw new Error("no extra-action entry may be added in this upgrade (owner decision (a) = A1)");
    out.push(u8(0));
  }
  if (c.roles) {
    mask |= SEC.ROLES;
    const roles = [...c.roles].sort((a, b) => a.seat - b.seat);
    let seats = 0;
    for (const r of roles) { if (seats & (1 << seatOk(r.seat))) throw new Error(`seat ${r.seat} named twice in ROLES`); seats |= 1 << r.seat; }
    if (c.members && seats & (c.members.remove | c.members.add.reduce((m, a) => m | (1 << a.seat), 0))) throw new Error("a seat in ROLES may not also be removed or added");
    out.push(u8(seats), ...roles.flatMap(roleBytes));
  }
  if (c.guard) { mask |= SEC.GUARD; const g = checkGuard(c.guard); out.push(u32(g.secs), u8(g.flags)); }
  if (!mask) throw new Error("a settings change needs at least one section (no section given)");
  if (c.members && c.members.remove !== 0 && mask !== SEC.MEMBERS) throw new Error("a removal is membership-only: no other section may come with it");
  return cat(u8(3), u8(mask), ...out);
}

/** Read a ConfigChange v3 back (what a member approves on a lane), the way the program's apply_policy reads it: sections
 *  in mask order, members' links and scopes by seat order, nothing left over. Structural only: a byte the program
 *  would refuse outright (an unknown section, role or proposer kind, a flag other than open mode, a seat key of another
 *  scheme, extras) is an Error here too, so a reader never shows a guess. Rules the program checks against the vault's
 *  settings (seats free, M ≤ N, budgets) are not checked here: the change is shown as it is. */
export function decodeConfigChange(p: Uint8Array): ConfigChange {
  const v = dv(p);
  let o = 0;
  const need = (n: number) => { if (o + n > p.length) throw new Error("a settings change cut short"); const at = o; o += n; return at; };
  const byte = () => p[need(1)]!;
  const role = (): { role: Role; shared: boolean; scope?: ScopeRecord } => {
    const r = byte(), sh = byte();
    if (r > 1 || sh > 1 || (r === 1 && sh === 1)) throw new Error("a seat's role bytes are not person / agent");
    if (r === 0) return { role: "human", shared: sh === 1 };
    const h = need(8), n = p[h + 1]!;
    if (n < 1 || n > 4) throw new Error("a scope has 1 to 4 assets");
    const a0 = need(48 * n);
    return { role: "agent", shared: false, scope: { kinds: p[h]!, extrasMask: v.getUint16(h + 2, true), periodSecs: v.getUint32(h + 4, true),
      assets: Array.from({ length: n }, (_, k) => { const a = a0 + 48 * k; return { asset: p.slice(a, a + 32), maxPerProposal: v.getBigUint64(a + 32, true), budgetPerPeriod: v.getBigUint64(a + 40, true) }; }) } };
  };
  const seats = (mask: number) => Array.from({ length: MAX_MEMBERS }, (_, s) => s).filter((s) => (mask >> s) & 1);
  if (byte() !== 3) throw new Error("not a settings change of version 3");
  const mask = byte();
  // Stricter than the program on purpose (audit r1, reviewer): apply_policy accepts the empty change [3, 0], which changes
  // nothing but the settings epoch, so it ends every live proposal. This decoder refuses it, so no card describes it as
  // harmless; structural decoding only: the state-dependent checks (validate5) stay the program's.
  if (mask === 0) throw new Error("a settings change with no section");
  const c: ConfigChange = {};
  if (mask & SEC.MEMBERS) {
    const remove = byte(), addMask = byte();
    c.members = { remove, add: seats(addMask).map((seat) => {
      const link = p.slice(need(32), o);
      if (byte() !== SCHEME_WOTS_K256_W16) throw new Error("a seat key of a scheme this vault does not use");
      return { seat, link, ...role() };
    }) };
  }
  if (mask & SEC.RULES) {
    const r = need(7);
    if (p[r + 2]! > 1) throw new Error("a rules flag other than open mode");
    c.rules = { threshold: p[r]!, humanFloor: p[r + 1]!, openMode: p[r + 2] === 1, timeLockSecs: v.getUint32(r + 3, true) };
  }
  if (mask & SEC.VETO) { const r = need(2); c.veto = { vetoThreshold: p[r]!, agentVetoMask: p[r + 1]! }; }
  if (mask & SEC.PROPOSERS) {
    const n = byte();
    if (n > MAX_PROPOSERS5) throw new Error("at most 8 proposers");
    c.proposers = Array.from({ length: n }, () => {
      const e = need(34);
      if (p[e + 32]! > 1) throw new Error("a proposer kind other than member device / proposer only");
      // the program refuses limit 0 (validate5): a change carrying it never decodes as approvable (audit r3, reviewer client M)
      if (p[e + 33] === 0) throw new Error("a proposer's limit is 1 to 255 open proposals: the program refuses 0");
      return { key: p.slice(e, e + 32), memberDevice: p[e + 32] === 1, limit: p[e + 33]! };
    });
  }
  if (mask & SEC.ALLOWLIST) {
    const n = byte();
    if (n > MAX_ALLOWLIST) throw new Error("at most 16 allowed programs");
    c.allowlist = Array.from({ length: n }, () => p.slice(need(32), o));
  }
  if (mask & SEC.EXTRAS) { if (byte() !== 0) throw new Error("an extra-action entry, which this upgrade does not have"); c.extras = []; }
  if (mask & SEC.ROLES) c.roles = seats(byte()).map((seat) => ({ seat, ...role() }));
  if (mask & SEC.GUARD) { const r = need(5); c.guard = checkGuard({ secs: v.getUint32(r, true), flags: p[r + 4]! }); }
  if (o !== p.length) throw new Error("a settings change with bytes left over");
  return c;
}

/** CreateMultisig5's policy: every section, no seat staying (ROLES empty), no extras. */
export type CreatePolicy = {
  members: MemberAdd[]; threshold: number; humanFloor: number; openMode: boolean; timeLockSecs: number;
  vetoThreshold: number; agentVetoMask: number; proposers: ProposerEntry[]; allowlist: Key[];
  /** D2 guard: absent = off (mask 0x7F); given = the GUARD section too (mask 0xFF). */
  guard?: Guard;
};
export function encodeCreatePolicy(p: CreatePolicy): Uint8Array {
  return encodeConfigChange({ members: { remove: 0, add: p.members }, rules: { threshold: p.threshold, humanFloor: p.humanFloor, openMode: p.openMode, timeLockSecs: p.timeLockSecs },
    veto: { vetoThreshold: p.vetoThreshold, agentVetoMask: p.agentVetoMask }, proposers: p.proposers, allowlist: p.allowlist, extras: [], roles: [], ...(p.guard ? { guard: p.guard } : {}) });
}
