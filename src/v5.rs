//! Config layout 5 (ONE-PUSH-DESIGN-v4.md 1.3, 1.4), the canonical settings wire format ConfigChange v3 (1.15) and
//! the policy digest (1.5). Zero-copy throughout: the policy is parsed from the instruction or draft bytes and written
//! straight into the config bytes; nothing the size of the settings is copied into a stack frame (section 6).
use pinocchio::error::ProgramError;

use crate::error::VaultError;
use crate::state::*;

pub const LAYOUT_V5: u8 = 5;
pub const CONFIG5_SPACE: usize = 5120;
pub const MAX_PROPOSERS5: usize = 8;
/// Proposer entries 4..7 (entries 0..3 stay at C_PROPOSERS = 392).
pub const C_PROPOSERS_HI: usize = 1104;
pub const C_VETO_THRESHOLD: usize = 1036;
pub const C_HUMAN_FLOOR: usize = 1037;
pub const C_AGENT_MASK: usize = 1038;
pub const C_AGENT_VETO_MASK: usize = 1039;
pub const C_LANE_BITS: usize = 1040;
pub const C_EXTRA_COUNT: usize = 1041;
pub const C_MEMBER_DEVICE_MASK: usize = 1042;
pub const C_SHARED_SEAT_MASK: usize = 1043;
pub const C_RESERVED5: usize = 1044; // 4 bytes, zero
pub const C_POLICY_DIGEST: usize = 1048;
pub const C_NEXT_EXEC: usize = 1080; // u64, head
pub const C_HEAD_SINCE: usize = 1088; // i64
pub const C_LAST_LANE: usize = 1096; // u64
pub const C_PROPOSER_LIMIT: usize = 1232; // u8 x 8
pub const C_PROPOSER_OPEN: usize = 1240; // u32 x 8
pub const C_EXTRAS: usize = 1272;
pub const EXTRA_SLOT: usize = 96;
pub const MAX_EXTRAS: usize = 16;
pub const C_AGENT_SCOPE: usize = 2808;
pub const SCOPE_LEN: usize = 240;
/// D2, the creator's choice (owner 11-27: "for us yes, for any other vault creator it is their choice"): the least wait
/// after quorum, in seconds, for a step that can move an authority and for every settings change; 0 = off, the rules
/// before D2. Set at creation or by a settings change (SEC_GUARD); lowering it waits the current value (lane5.rs).
/// These bytes were tail (zero) in every config before, so every existing v5 vault and every migrated v4 vault reads off.
pub const C_AUTH_MIN: usize = 4728; // u32
/// Bit AUTH_T22_EXEMPT: Token-2022 extension instructions (tags 25 and up) do not count as authority moves. Clear by
/// default, so they count whenever the guard is on; zero while the guard is off.
pub const C_AUTH_FLAGS: usize = 4732;
pub const AUTH_T22_EXEMPT: u8 = 1;
pub const C_TAIL: usize = 4736;

// Agent scope record (1.4), offsets inside one 240-byte record.
pub const S_KINDS: usize = 0;
pub const S_N_ASSETS: usize = 1;
pub const S_EXTRAS_MASK: usize = 2;
pub const S_PERIOD: usize = 4;
pub const S_WINDOW_START: usize = 8;
pub const S_ASSETS: usize = 16;
pub const ASSET_LEN: usize = 56; // asset [32] | max u64 | budget u64 | window_used u64
/// Scope kinds (1.4): bit 0 PAYMENT, bit 1 SWAP; the proposal classes 1 and 2 (1.10) are these bits' positions + 1.
pub const SCOPE_PAYMENT: u8 = 1;
pub const SCOPE_SWAP: u8 = 2;
/// Shortest budget window (1.4).
pub const MIN_PERIOD_SECS: u32 = 3_600;

pub const POLICY_DOMAIN: &[u8; 27] = b"redacted-pq-vault:policy:v6";

/// Where proposer entry `j` (0..8) stands.
pub const fn proposer_at(j: usize) -> usize {
    if j < 4 { C_PROPOSERS + 32 * j } else { C_PROPOSERS_HI + 32 * (j - 4) }
}

/// Type, version, length and the reserved-zero rule (1.3): every v5 handler that reads a config calls this.
/// C_OPEN_NONCE is deprecated and always 0 in v5.
pub fn check_config5(owner: &[u8; 32], d: &[u8]) -> Result<(), ProgramError> {
    if owner != &crate::ID {
        return Err(VaultError::InvalidAccountOwner.into());
    }
    if d.len() != CONFIG5_SPACE || d[C_TYPE] != TYPE_CONFIG || d[C_VERSION] != LAYOUT_V5 {
        return Err(VaultError::InvalidAccountType.into());
    }
    let zero = |r: core::ops::Range<usize>| d[r].iter().all(|b| *b == 0);
    if !zero(C_OPEN_NONCE..C_OPEN_NONCE + 8) || !zero(C_RESERVED5..C_RESERVED5 + 4) || !zero(C_TAIL..CONFIG5_SPACE) {
        return Err(VaultError::InvalidAccountType.into());
    }
    Ok(())
}

/// C_POLICY_DIGEST (1.5) of the policy in `cfg`: one sha256 over 79 slices of the config, in 1.5's order, no copy.
#[inline(never)]
pub fn policy_digest(cfg: &[u8]) -> [u8; 32] {
    let mut v: [&[u8]; 80] = [&[]; 80];
    let fixed: [&[u8]; 15] = [
        POLICY_DOMAIN,
        &cfg[C_THRESHOLD..C_THRESHOLD + 1],
        &cfg[C_MEMBER_MASK..C_FLAGS + 1], // occupied, flags
        &cfg[C_TIME_LOCK..C_TIME_LOCK + 4],
        &cfg[C_SCHEME..C_SCHEME + 8],
        &cfg[C_PROPOSER_COUNT..C_PROPOSER_COUNT + 1],
        &cfg[C_PROPOSERS..C_PROPOSERS + 128],
        &cfg[C_PROPOSERS_HI..C_PROPOSER_LIMIT + 8], // proposers 4..7, then the limits
        &cfg[C_MEMBER_DEVICE_MASK..C_MEMBER_DEVICE_MASK + 1],
        &cfg[C_ALLOWLIST_COUNT..C_ALLOWLIST_COUNT + 1],
        &cfg[C_ALLOWLIST..C_ALLOWLIST + 32 * MAX_ALLOWLIST],
        &cfg[C_VETO_THRESHOLD..C_AGENT_VETO_MASK + 1], // V, H, agent mask, agent veto mask
        &cfg[C_SHARED_SEAT_MASK..C_SHARED_SEAT_MASK + 1],
        &cfg[C_EXTRA_COUNT..C_EXTRA_COUNT + 1],
        &cfg[C_EXTRAS..C_EXTRAS + EXTRA_SLOT * MAX_EXTRAS],
    ];
    v[..15].copy_from_slice(&fixed);
    let mut n = 15;
    for s in 0..MAX_MEMBERS {
        let r = C_AGENT_SCOPE + SCOPE_LEN * s;
        v[n] = &cfg[r + S_KINDS..r + S_KINDS + 1];
        v[n + 1] = &cfg[r + S_EXTRAS_MASK..r + S_EXTRAS_MASK + 2];
        v[n + 2] = &cfg[r + S_N_ASSETS..r + S_N_ASSETS + 1];
        v[n + 3] = &cfg[r + S_PERIOD..r + S_PERIOD + 4];
        n += 4;
        for a in 0..4 {
            let o = r + S_ASSETS + ASSET_LEN * a;
            v[n] = &cfg[o..o + 48]; // asset, max_per_proposal, budget_per_period (not window_used)
            n += 1;
        }
    }
    // D2 guard: in the digest only when on, so a vault with it off keeps the digest it had before (golden A, B).
    // Every other input has a fixed length, so 5 more bytes can never read as another policy.
    if auth_min(cfg) != 0 {
        v[79] = &cfg[C_AUTH_MIN..C_AUTH_MIN + 5];
        return sha256v(&v);
    }
    sha256v(&v[..79])
}

/// D2: the vault's guard, 0 = off.
#[inline(always)]
pub fn auth_min(cfg: &[u8]) -> u32 {
    rd_u32(cfg, C_AUTH_MIN)
}

/// D2, guard on: `change` (already applied to `before`, giving `after`) only makes the guard stronger: a GUARD-only
/// change that does not shorten the wait and does not newly exempt Token-2022 extensions. Such a change waits only the
/// vault's lock (owner 11-27: "raising it is immediate"); every other one waits the current guard. (With the guard off,
/// lane5.rs never asks: every change waits the lock, as before D2.)
pub fn only_raises_guard(before: &[u8], after: &[u8], change: &[u8]) -> bool {
    let newly_exempt = after[C_AUTH_FLAGS] & !before[C_AUTH_FLAGS] & AUTH_T22_EXEMPT != 0;
    change.get(1) == Some(&SEC_GUARD) && auth_min(after) >= auth_min(before) && !newly_exempt
}

/// Reads a ConfigChange v3 (1.15) front to back. Truncation is MalformedData.
struct Cur<'a> {
    p: &'a [u8],
    at: usize,
}
impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProgramError> {
        let end = self.at.checked_add(n).ok_or(VaultError::MalformedData)?;
        if end > self.p.len() {
            return Err(VaultError::MalformedData.into());
        }
        let s = &self.p[self.at..end];
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, ProgramError> {
        Ok(self.take(1)?[0])
    }
}

pub const SEC_MEMBERS: u8 = 1 << 0;
pub const SEC_RULES: u8 = 1 << 1;
pub const SEC_VETO: u8 = 1 << 2;
pub const SEC_PROPOSERS: u8 = 1 << 3;
pub const SEC_ALLOWLIST: u8 = 1 << 4;
pub const SEC_EXTRAS: u8 = 1 << 5;
pub const SEC_ROLES: u8 = 1 << 6;
pub const SEC_ALL: u8 = 0x7F;
/// D2 guard (C_AUTH_MIN u32, C_AUTH_FLAGS u8), after ROLES. Optional at creation too: without it the guard is off.
pub const SEC_GUARD: u8 = 1 << 7;

/// Apply a ConfigChange v3 (1.15) to `cfg` in place, then validate the whole result (invariant 38) and recompute the
/// policy digest. `create`: CreateMultisig5, which needs every section and starts from an empty vault. The caller's
/// transaction fails on any error, so a partly written config never persists. Returns agent_target_mask (1.15).
#[inline(never)]
pub fn apply_policy(cfg: &mut [u8], p: &[u8], config_key: &[u8; 32], create: bool) -> Result<u8, ProgramError> {
    let mut c = Cur { p, at: 0 };
    if c.u8()? != 3 {
        return Err(VaultError::MalformedData.into());
    }
    let mask = c.u8()?;
    // Every bit of the mask names a section (SEC_ALL | SEC_GUARD = 0xFF); creation needs SEC_ALL, the guard optional.
    if create && mask & SEC_ALL != SEC_ALL {
        return Err(VaultError::MalformedData.into());
    }
    let mut targets = 0u8;
    let (mut remove, mut add) = (0u8, 0u8);
    if mask & SEC_MEMBERS != 0 {
        (remove, add) = (c.u8()?, c.u8()?);
        let occupied = cfg[C_MEMBER_MASK];
        if remove & !occupied != 0 || add & (occupied & !remove) != 0 {
            return Err(VaultError::InvalidMemberSet.into());
        }
        // Membership-only form (decision 6 A): a removal carries no other section.
        if remove != 0 && mask != SEC_MEMBERS {
            return Err(VaultError::InvalidMemberSet.into());
        }
        targets |= remove & cfg[C_AGENT_MASK];
        // Audit r3 (reviewer M): freshness is checked against the links as they were before this change removes any
        // seat, or a seat removed and added again in the same change could take back its own link (no LeafNotFresh,
        // and ExecuteConfig5, seeing the same link, would not step its key count).
        let mut before = [0u8; 32 * MAX_MEMBERS];
        before.copy_from_slice(&cfg[C_LEAVES..C_LEAVES + 32 * MAX_MEMBERS]);
        for s in 0..MAX_MEMBERS {
            if remove & (1 << s) != 0 {
                clear_seat(cfg, s);
            }
        }
        for s in 0..MAX_MEMBERS {
            if add & (1 << s) == 0 {
                continue;
            }
            let link = c.take(32)?;
            let (scheme, role, shared) = (c.u8()?, c.u8()?, c.u8()?);
            if role > 1 || shared > 1 || (role == 1 && shared == 1) {
                return Err(VaultError::MalformedData.into());
            }
            // Fresh: never a link the vault carries now (zero links are refused by validate5).
            let stale = (0..MAX_MEMBERS).any(|j| occupied & (1 << j) != 0 && &before[32 * j..32 * j + 32] == link);
            if stale && !is_zero32(link) {
                return Err(VaultError::LeafNotFresh.into());
            }
            cfg[C_LEAVES + 32 * s..C_LEAVES + 32 * s + 32].copy_from_slice(link);
            cfg[C_SCHEME + s] = scheme;
            cfg[C_MEMBER_MASK] |= 1 << s;
            cfg[C_SHARED_SEAT_MASK] |= shared << s;
            if role == 1 {
                cfg[C_AGENT_MASK] |= 1 << s; // a new agent: its record starts with zero window state
                write_scope(cfg, s, &mut c, false)?;
            }
        }
    }
    if mask & SEC_RULES != 0 {
        let r = c.take(7)?;
        cfg[C_THRESHOLD] = r[0];
        cfg[C_HUMAN_FLOOR] = r[1];
        cfg[C_FLAGS] = r[2];
        cfg[C_TIME_LOCK..C_TIME_LOCK + 4].copy_from_slice(&r[3..7]);
    }
    if mask & SEC_VETO != 0 {
        let r = c.take(2)?;
        // an agent whose veto right this takes away (its bit cleared, or vetoes switched off) is a target: its veto of
        // this change never counts (audit r17, reviewer program L: it could veto its own revocation)
        let keeps = if r[0] == 0 { 0 } else { r[1] };
        targets |= cfg[C_AGENT_VETO_MASK] & !keeps & cfg[C_AGENT_MASK];
        cfg[C_VETO_THRESHOLD] = r[0];
        cfg[C_AGENT_VETO_MASK] = r[1];
    }
    if mask & SEC_PROPOSERS != 0 {
        apply_proposers(cfg, &mut c)?;
    }
    if mask & SEC_ALLOWLIST != 0 {
        let n = c.u8()? as usize;
        if n > MAX_ALLOWLIST {
            return Err(VaultError::InvalidAllowlist.into());
        }
        let list = c.take(32 * n)?;
        for i in 1..n {
            if list[32 * (i - 1)..32 * i] >= list[32 * i..32 * i + 32] {
                return Err(VaultError::InvalidAllowlist.into()); // strictly ascending, so distinct
            }
        }
        cfg[C_ALLOWLIST_COUNT] = n as u8;
        cfg[C_ALLOWLIST..C_ALLOWLIST + 32 * MAX_ALLOWLIST].fill(0);
        cfg[C_ALLOWLIST..C_ALLOWLIST + 32 * n].copy_from_slice(list);
    }
    if mask & SEC_EXTRAS != 0 && c.u8()? != 0 {
        return Err(VaultError::MalformedData.into()); // owner decision (a) = A1: no entry in this upgrade
    }
    if mask & SEC_ROLES != 0 {
        let seats = c.u8()?;
        if seats & !cfg[C_MEMBER_MASK] != 0 || seats & (remove | add) != 0 {
            return Err(VaultError::InvalidMemberSet.into());
        }
        for s in 0..MAX_MEMBERS {
            if seats & (1 << s) == 0 {
                continue;
            }
            let (role, shared) = (c.u8()?, c.u8()?);
            if role > 1 || shared > 1 || (role == 1 && shared == 1) {
                return Err(VaultError::MalformedData.into());
            }
            let was_agent = cfg[C_AGENT_MASK] & (1 << s) != 0;
            if was_agent {
                targets |= 1 << s; // an agent whose role or scope changes (1.15)
            }
            if role == 1 {
                // 1.13: a staying agent keeps its window and its usage by asset; a human made an agent starts fresh.
                cfg[C_AGENT_MASK] |= 1 << s;
                write_scope(cfg, s, &mut c, was_agent)?;
            } else if was_agent {
                // An agent made human: its record goes.
                cfg[C_AGENT_MASK] &= !(1 << s);
                cfg[C_AGENT_VETO_MASK] &= !(1 << s);
                cfg[C_AGENT_SCOPE + SCOPE_LEN * s..C_AGENT_SCOPE + SCOPE_LEN * (s + 1)].fill(0);
            }
            cfg[C_SHARED_SEAT_MASK] = (cfg[C_SHARED_SEAT_MASK] & !(1 << s)) | shared << s;
        }
    }
    if mask & SEC_GUARD != 0 {
        let r = c.take(5)?;
        cfg[C_AUTH_MIN..C_AUTH_MIN + 5].copy_from_slice(r); // values checked by validate5
    }
    if c.at != p.len() {
        return Err(VaultError::TrailingBytes.into());
    }
    cfg[C_MEMBER_COUNT] = cfg[C_MEMBER_MASK].count_ones() as u8;
    validate5(cfg, config_key)?;
    let d = policy_digest(cfg);
    cfg[C_POLICY_DIGEST..C_POLICY_DIGEST + 32].copy_from_slice(&d);
    Ok(targets)
}

/// SCOPE (1.15) into seat `s`'s record (1.4). `carry`: the seat stays the same agent (1.13), so window_start stays and
/// each asset that remains keeps its window_used, matched by asset (M14), never by position; a new asset starts at 0
/// and a removed asset's usage is dropped. Otherwise the window state is zero. Values are checked by validate5.
#[inline(never)]
fn write_scope(cfg: &mut [u8], s: usize, c: &mut Cur, carry: bool) -> Result<(), ProgramError> {
    let head = c.take(8)?;
    let n = head[S_N_ASSETS] as usize;
    if n == 0 || n > 4 {
        return Err(VaultError::InvalidScope.into());
    }
    let assets = c.take(48 * n)?;
    let r = C_AGENT_SCOPE + SCOPE_LEN * s;
    let mut old = [0u8; SCOPE_LEN];
    if carry {
        old.copy_from_slice(&cfg[r..r + SCOPE_LEN]);
    }
    cfg[r..r + SCOPE_LEN].fill(0);
    cfg[r..r + 8].copy_from_slice(head);
    cfg[r + S_WINDOW_START..r + S_WINDOW_START + 8].copy_from_slice(&old[S_WINDOW_START..S_WINDOW_START + 8]);
    let old_n = (old[S_N_ASSETS] as usize).min(4);
    for k in 0..n {
        let a = &assets[48 * k..48 * k + 48];
        let o = r + S_ASSETS + ASSET_LEN * k;
        cfg[o..o + 48].copy_from_slice(a);
        if let Some(j) = (0..old_n).find(|j| old[S_ASSETS + ASSET_LEN * j..S_ASSETS + ASSET_LEN * j + 32] == a[..32]) {
            let u = S_ASSETS + ASSET_LEN * j + 48;
            cfg[o + 48..o + 56].copy_from_slice(&old[u..u + 8]);
        }
    }
    Ok(())
}

/// Invariant 38 for agent seat `s`'s scope record (1.4).
fn check_scope(r: &[u8]) -> Result<(), ProgramError> {
    let (kinds, n) = (r[S_KINDS], r[S_N_ASSETS] as usize);
    if kinds == 0 || kinds & !(SCOPE_PAYMENT | SCOPE_SWAP) != 0 || n == 0 || n > 4 {
        return Err(VaultError::InvalidScope.into());
    }
    // No extra-action entry exists in this upgrade (decision (a) = A1), so no agent may name one.
    if rd_u16(r, S_EXTRAS_MASK) != 0 || rd_u32(r, S_PERIOD) < MIN_PERIOD_SECS {
        return Err(VaultError::InvalidScope.into());
    }
    for k in 0..4 {
        let e = &r[S_ASSETS + ASSET_LEN * k..S_ASSETS + ASSET_LEN * (k + 1)];
        if k >= n {
            if e.iter().any(|b| *b != 0) {
                return Err(VaultError::InvalidScope.into());
            }
            continue;
        }
        let (max, budget) = (rd_u64(e, 32), rd_u64(e, 40));
        if max == 0 || budget == 0 || max > budget {
            return Err(VaultError::InvalidScope.into());
        }
        if k > 0 && r[S_ASSETS + ASSET_LEN * (k - 1)..S_ASSETS + ASSET_LEN * (k - 1) + 32] >= e[..32] {
            return Err(VaultError::InvalidScope.into()); // strictly ascending, so distinct (M14)
        }
    }
    Ok(())
}

/// A removed seat (1.15, invariant 39): link, scheme, role bits, shared bit, lane bit and scope record cleared.
fn clear_seat(cfg: &mut [u8], s: usize) {
    cfg[C_LEAVES + 32 * s..C_LEAVES + 32 * s + 32].fill(0);
    cfg[C_SCHEME + s] = SCHEME_NONE;
    let keep = !(1u8 << s);
    for o in [C_MEMBER_MASK, C_AGENT_MASK, C_AGENT_VETO_MASK, C_SHARED_SEAT_MASK, C_LANE_BITS] {
        cfg[o] &= keep;
    }
    cfg[C_AGENT_SCOPE + SCOPE_LEN * s..C_AGENT_SCOPE + SCOPE_LEN * (s + 1)].fill(0);
}

/// PROPOSERS (1.15): the list replaces the old one; an entry whose key was listed before keeps its open counter.
#[inline(never)]
fn apply_proposers(cfg: &mut [u8], c: &mut Cur) -> Result<(), ProgramError> {
    let n = c.u8()? as usize;
    if n > MAX_PROPOSERS5 {
        return Err(VaultError::InvalidProposers.into());
    }
    let list = c.take(34 * n)?;
    let mut old_keys = [[0u8; 32]; MAX_PROPOSERS5];
    let mut old_open = [0u32; MAX_PROPOSERS5];
    let old_n = (cfg[C_PROPOSER_COUNT] as usize).min(MAX_PROPOSERS5);
    for j in 0..old_n {
        old_keys[j] = *key_at(cfg, proposer_at(j));
        old_open[j] = rd_u32(cfg, C_PROPOSER_OPEN + 4 * j);
    }
    let mut device = 0u8;
    for j in 0..MAX_PROPOSERS5 {
        let (key, kind, limit) = if j < n {
            let e = &list[34 * j..34 * j + 34];
            (&e[..32], e[32], e[33])
        } else {
            (&[0u8; 32][..], 0, 0)
        };
        if kind > 1 {
            return Err(VaultError::MalformedData.into());
        }
        device |= kind << j;
        let open = if j < n { (0..old_n).find(|k| &old_keys[*k][..] == key).map_or(0, |k| old_open[k]) } else { 0 };
        cfg[proposer_at(j)..proposer_at(j) + 32].copy_from_slice(key);
        cfg[C_PROPOSER_LIMIT + j] = limit;
        wr_u32(cfg, C_PROPOSER_OPEN + 4 * j, open);
    }
    cfg[C_PROPOSER_COUNT] = n as u8;
    cfg[C_MEMBER_DEVICE_MASK] = device;
    Ok(())
}

/// Invariant 38 on the whole result, read from the config bytes (zero copy).
#[inline(never)]
pub fn validate5(cfg: &[u8], _config_key: &[u8; 32]) -> Result<(), ProgramError> {
    let occupied = cfg[C_MEMBER_MASK];
    let (m, h, v) = (cfg[C_THRESHOLD], cfg[C_HUMAN_FLOOR], cfg[C_VETO_THRESHOLD]);
    let n = occupied.count_ones() as u8;
    if m == 0 {
        return Err(VaultError::InvalidThreshold.into());
    }
    if n < m || n - m < 1 {
        return Err(VaultError::NoMargin.into());
    }
    for i in 0..MAX_MEMBERS {
        let link = &cfg[C_LEAVES + 32 * i..C_LEAVES + 32 * i + 32];
        if occupied & (1 << i) != 0 {
            if is_zero32(link) {
                return Err(VaultError::InvalidMemberSet.into());
            }
            if cfg[C_SCHEME + i] != SCHEME_WOTS_K256_W16 {
                return Err(VaultError::UnsupportedScheme.into());
            }
            if (0..i).any(|j| occupied & (1 << j) != 0 && &cfg[C_LEAVES + 32 * j..C_LEAVES + 32 * j + 32] == link) {
                return Err(VaultError::DuplicateLeaf.into());
            }
        } else if !is_zero32(link) || cfg[C_SCHEME + i] != SCHEME_NONE {
            return Err(VaultError::InvalidMemberSet.into());
        }
    }
    if h == 0 || h > m {
        return Err(VaultError::InvalidThreshold.into());
    }
    let agents = cfg[C_AGENT_MASK];
    let humans = occupied & !agents;
    if agents & !occupied != 0 || cfg[C_AGENT_VETO_MASK] & !agents != 0 || cfg[C_SHARED_SEAT_MASK] & !humans != 0 {
        return Err(VaultError::InvalidMemberSet.into());
    }
    // Invariant 30 (N1 A): with an agent, the human seats alone exceed M, so agents never reach quorum without
    // humans and a lost human still leaves M.
    if agents != 0 && humans.count_ones() < m as u32 + 1 {
        return Err(VaultError::InvalidMemberSet.into());
    }
    let vetoers = (humans | cfg[C_AGENT_VETO_MASK]).count_ones() as u8;
    if v > vetoers {
        return Err(VaultError::InvalidThreshold.into());
    }
    for s in 0..MAX_MEMBERS {
        let r = &cfg[C_AGENT_SCOPE + SCOPE_LEN * s..C_AGENT_SCOPE + SCOPE_LEN * (s + 1)];
        if agents & (1 << s) != 0 {
            check_scope(r)?;
        } else if !r.iter().all(|b| *b == 0) {
            return Err(VaultError::InvalidMemberSet.into()); // scope records zero for non-agents
        }
    }
    let pc = cfg[C_PROPOSER_COUNT] as usize;
    if pc > MAX_PROPOSERS5 {
        return Err(VaultError::InvalidProposers.into());
    }
    for j in 0..MAX_PROPOSERS5 {
        let k = key_at(cfg, proposer_at(j));
        if j < pc {
            // A limit of 0 would be no limit on open proposals (propose5.rs): every listed entry has one (audit r1).
            if is_zero32(k) || cfg[C_PROPOSER_LIMIT + j] == 0 || (0..j).any(|i| key_at(cfg, proposer_at(i)) == k) {
                return Err(VaultError::InvalidProposers.into());
            }
        } else if !is_zero32(k) || cfg[C_PROPOSER_LIMIT + j] != 0 || rd_u32(cfg, C_PROPOSER_OPEN + 4 * j) != 0 {
            return Err(VaultError::InvalidProposers.into());
        }
    }
    if cfg[C_MEMBER_DEVICE_MASK] as u16 >> pc != 0 {
        return Err(VaultError::InvalidProposers.into());
    }
    let ac = cfg[C_ALLOWLIST_COUNT] as usize;
    if ac > MAX_ALLOWLIST {
        return Err(VaultError::InvalidAllowlist.into());
    }
    for i in 0..MAX_ALLOWLIST {
        let k = key_at(cfg, C_ALLOWLIST + 32 * i);
        if i >= ac {
            if !is_zero32(k) {
                return Err(VaultError::InvalidAllowlist.into());
            }
            continue;
        }
        if i > 0 && key_at(cfg, C_ALLOWLIST + 32 * (i - 1)) >= k {
            return Err(VaultError::InvalidAllowlist.into());
        }
        // GOV-POINTER.md: any vault may list the loader. Listing it grants nothing (P11 still lets only the governance
        // vault call it, payload.rs); and a vault that hands governance on keeps a valid config.
        if k != &BPF_LOADER_UPGRADEABLE && is_denied_program(k) {
            return Err(VaultError::DeniedProgram.into());
        }
    }
    let (flags, lock) = (cfg[C_FLAGS], rd_u32(cfg, C_TIME_LOCK));
    if flags & !FLAG_OPEN_MODE != 0 {
        return Err(VaultError::InvalidFlags.into());
    }
    if lock > MAX_TIME_LOCK_SECS {
        return Err(VaultError::TimeLockOutOfRange.into());
    }
    let (guard, gflags) = (auth_min(cfg), cfg[C_AUTH_FLAGS]);
    if guard > MAX_TIME_LOCK_SECS || gflags & !AUTH_T22_EXEMPT != 0 || (guard == 0 && gflags != 0) {
        return Err(VaultError::TimeLockOutOfRange.into());
    }
    // A veto lands only inside [quorum, quorum + the proposal's lock) (veto5.rs): with no lock and no guard, a veto
    // threshold could never be met (audit r1). With the guard on, authority moves and settings changes wait it, and
    // can be vetoed for all of that wait (owner 11-27 item 18).
    if cfg[C_VETO_THRESHOLD] > 0 && lock == 0 && guard == 0 {
        return Err(VaultError::TimeLockOutOfRange.into());
    }
    // V7 (owner 12-10): no governance-only lock floor or open-mode ban; the loader rule above is all that differs.
    if cfg[C_EXTRA_COUNT] != 0 || !cfg[C_EXTRAS..C_AGENT_SCOPE].iter().all(|b| *b == 0) {
        return Err(VaultError::MalformedData.into());
    }
    Ok(())
}

// ---- Proposal, version 5 (1.6): 512 bytes, PDA [config, idx_le8]; 0..160 and 192..224 keep their v4 meaning ----
pub const PROPOSAL_V5: u8 = 5;
pub const STATUS_VETOED: u8 = 2;
pub const P5_VERSION: usize = 160;
pub const P5_ADMISSION: usize = 161; // 1 queue, 2 lane
pub const P5_ADMISSION_SLOT: usize = 162; // proposer entry or seat
pub const P5_VETOES: usize = 163;
pub const P5_AGENT_TARGETS: usize = 164;
pub const P5_CLASS: usize = 165;
pub const P5_EXTRAS_USED: usize = 166; // u16
pub const P5_EPOCH: usize = 168; // u32
pub const P5_N_DECL: usize = 172;
pub const P5_VETOED_AT: usize = 176; // i64
pub const P5_DECL: usize = 224; // 4 x (asset [32] | amount u64)
pub const ADMISSION_QUEUE: u8 = 1;
pub const ADMISSION_LANE: u8 = 2;
pub const LANE_BIT: u64 = 1 << 63;

/// Invariant 34: the counting vetoers for proposal `p` are every human seat (its own removal or replacement
/// included, 1 A) plus the agents the creator allowed to veto (N4 A) that `p` does not target.
pub fn counting_vetoer(cfg: &[u8], p: &[u8], seat: usize) -> bool {
    let bit = 1u8 << seat;
    let humans = cfg[C_MEMBER_MASK] & !cfg[C_AGENT_MASK];
    humans & bit != 0 || cfg[C_AGENT_VETO_MASK] & !p[P5_AGENT_TARGETS] & bit != 0
}

/// A v5 proposal of this config, admitted under the config's current settings epoch (invariant 18: when the epoch
/// moves every open proposal is dead). Queue proposals are many at once, so there is no open-number check as in v4.
pub fn check_proposal5(config_key: &[u8; 32], cfg: &[u8], owner: &[u8; 32], p: &[u8]) -> Result<(), ProgramError> {
    if owner != &crate::ID {
        return Err(VaultError::InvalidAccountOwner.into());
    }
    if p.len() != PROPOSAL_SPACE || p[P_TYPE] != TYPE_PROPOSAL || p[P5_VERSION] != PROPOSAL_V5 {
        return Err(VaultError::InvalidAccountType.into());
    }
    if key_at(p, P_CONFIG) != config_key {
        return Err(VaultError::InvalidPda.into());
    }
    if rd_u32(p, P5_EPOCH) != rd_u32(cfg, C_SETTINGS_EPOCH) {
        return Err(VaultError::StaleEpoch.into());
    }
    Ok(())
}

// ---- 1.10 the agent recognizer and 1.12 the approval check ----
pub const CLASS_PAYMENT: u8 = 1;
pub const CLASS_SWAP: u8 = 2;

fn put_decl(p: &mut [u8], k: usize, asset: &[u8; 32], amount: u64) {
    let o = P5_DECL + 40 * k;
    p[o..o + 32].copy_from_slice(asset);
    wr_u64(p, o + 32, amount);
}

/// 1.10, at Finalize5 on a validated payload: write class, extras_used (always 0, decision (a) = A1) and the
/// declaration into the proposal. A pure function of the frozen bytes.
#[inline(never)]
pub fn recognize(kind: u8, payload: &[u8], vault: &[u8; 32], p: &mut [u8]) -> Result<(), ProgramError> {
    p[P5_CLASS] = 0;
    p[P5_EXTRAS_USED..P5_EXTRAS_USED + 2].fill(0);
    p[P5_N_DECL] = 0;
    p[P5_DECL..P5_DECL + 160].fill(0);
    if kind == KIND_EXEC {
        let v = crate::payload::ExecView::parse5(payload)?;
        for k in 0..v.n_decl {
            let (a, m) = v.decl(k);
            put_decl(p, k, a, m);
        }
        p[P5_N_DECL] = v.n_decl as u8;
        if !crate::instructions::execute::uses_issuer(&v, vault) && is_payment(&v, vault)? {
            p[P5_CLASS] = CLASS_PAYMENT;
        }
    } else if kind == KIND_INTENT {
        // A parse that succeeds is a native swap. Retired flag bits 4 and 8 return PrivateInRetired /
        // PrivateOutRetired from parse, so they are not stored as class 0.
        let it = crate::intent::Intent::parse(payload)?;
        p[P5_CLASS] = CLASS_SWAP;
        p[P5_N_DECL] = 2;
        put_decl(p, 0, it.in_mint(), it.amount_in());
        put_decl(p, 1, it.out_mint(), 0);
    }
    Ok(())
}

/// The asset and amount one instruction of the PAYMENT list moves, `Some(None)` for ATA CreateIdempotent (its rent is
/// measured at execute), `None` when the instruction is not on the list.
fn payment_ix(v: &crate::payload::ExecView, ix: &crate::payload::Ix, vault: &[u8; 32]) -> Option<Option<([u8; 32], u64)>> {
    let (prog, d, a) = (v.key(ix.prog_idx), ix.data, ix.accs);
    let acc = |i: usize| v.key(a[i] as usize);
    if prog == &SYSTEM_PROGRAM {
        // Transfer: [2,0,0,0] ‖ lamports, accounts [vault, recipient].
        return (d.len() == 12 && d[..4] == [2, 0, 0, 0] && a.len() == 2 && acc(0) == vault).then(|| Some((NATIVE_MINT, rd_u64(d, 4))));
    }
    if crate::intent::is_token_prog(prog) {
        // TransferChecked: [12] ‖ amount ‖ decimals, accounts [source, mint, destination, vault].
        return (d.len() == 10 && d[0] == 12 && a.len() == 4 && acc(3) == vault).then(|| Some((*acc(1), rd_u64(d, 1))));
    }
    if prog == &ASSOCIATED_TOKEN_PROGRAM {
        // CreateIdempotent: [1], accounts [payer = vault, ata, wallet, mint, system, token program].
        return (d == [1] && a.len() == 6 && acc(0) == vault).then_some(None);
    }
    // Rings deposits (tag 0x0f to the old pool) are not payments. Tag 15 on a token program stays BurnChecked above.
    None
}

/// PAYMENT (1.10): version 5 with a declaration, no fill, no upgrade, every instruction on the list, and static
/// consistency: parsed amounts per asset within the declaration, every parsed asset declared. A payload that fails
/// static consistency is class 0, not refused (PROGRESS-v4.md 50); its execute fails on the declaration anyway.
fn is_payment(v: &crate::payload::ExecView, vault: &[u8; 32]) -> Result<bool, ProgramError> {
    if v.n_decl == 0 || v.n_fill != 0 || v.n_upgrade != 0 {
        return Ok(false);
    }
    let mut listed = true;
    let mut undeclared = false;
    let mut sums = [0u64; 4];
    v.for_each_ix(|ix| {
        match payment_ix(v, &ix, vault) {
            None => listed = false,
            Some(None) => {}
            Some(Some((asset, amount))) => match (0..v.n_decl).find(|k| v.decl(*k).0 == &asset) {
                Some(k) => match sums[k].checked_add(amount) {
                    Some(x) => sums[k] = x,
                    None => undeclared = true, // above any u64 declaration
                },
                None => undeclared = true,
            },
        }
        Ok(())
    })?;
    if !listed {
        return Ok(false);
    }
    Ok(!undeclared && (0..v.n_decl).all(|k| sums[k] <= v.decl(k).1))
}

/// Agent seat `s`'s scope record entry for `asset`: the offset of (asset, max, budget, window_used) in `r`.
pub fn scope_asset(r: &[u8], asset: &[u8]) -> Option<usize> {
    (0..(r[S_N_ASSETS] as usize).min(4)).map(|k| S_ASSETS + ASSET_LEN * k).find(|o| &r[*o..*o + 32] == asset)
}

/// Invariant 26 (1.12), at Approve5 by agent seat `s`: class in kinds, extras_used ⊆ extras_mask, every declared
/// asset one of the agent's within max_per_proposal. Otherwise AgentOutOfScope.
pub fn agent_in_scope(cfg: &[u8], p: &[u8], s: usize) -> Result<(), ProgramError> {
    let r = &cfg[C_AGENT_SCOPE + SCOPE_LEN * s..C_AGENT_SCOPE + SCOPE_LEN * (s + 1)];
    let class = p[P5_CLASS];
    let out = || -> Result<(), ProgramError> { Err(VaultError::AgentOutOfScope.into()) };
    if class == 0 || class > CLASS_SWAP || r[S_KINDS] & (1 << (class - 1)) == 0 {
        return out();
    }
    if rd_u16(p, P5_EXTRAS_USED) & !rd_u16(r, S_EXTRAS_MASK) != 0 {
        return out();
    }
    for k in 0..(p[P5_N_DECL] as usize).min(4) {
        let o = P5_DECL + 40 * k;
        match scope_asset(r, &p[o..o + 32]) {
            Some(e) if rd_u64(p, o + 32) <= rd_u64(r, e + 32) => {}
            _ => return out(),
        }
    }
    Ok(())
}
