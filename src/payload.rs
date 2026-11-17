//! Canonical payload encodings (V4-DESIGN.md §3.1 / §3.2), the Finalize rules (§2.6) and the vault-settings
//! validation shared by CreateMultisig, config-change Finalize and ExecuteConfig (invariant I4 + §2.1 rules).
//! Zero-copy over the buffer bytes; no allocation.
use pinocchio::{program_error::ProgramError, pubkey::Pubkey};

use crate::error::VaultError;
use crate::state::*;

// ======================= exec payload (kind 0) =======================

pub struct ExecView<'a> {
    p: &'a [u8],
    pub n_keys: usize,
    keys_off: usize,
    flags_off: usize,
    pub n_ix: usize,
    ix_off: usize,
    /// Version 2 only: bytes of instruction data left open at approval and supplied at ExecuteExec (§3.1a).
    pub n_fill: usize,
    fills_off: usize,
    /// Version 3 only: the spend limits the members approved, `n_lim` × (key index u8, most it may lose u64), sorted
    /// by index. A writable vault holding with no entry may not lose anything (execute.rs `check_limits`).
    pub n_lim: usize,
    lim_off: usize,
}

/// One open range, resolved: `off` is a position in the payload.
#[derive(Clone, Copy, Default)]
pub struct Fill {
    pub off: usize,
    pub len: usize,
    pub prog_idx: usize,
}

pub struct Ix<'a> {
    pub prog_idx: usize,
    pub accs: &'a [u8],
    pub data: &'a [u8],
}

pub const F_WRITABLE: u8 = 1;
pub const F_SIGNER: u8 = 2;

fn bad() -> ProgramError {
    VaultError::MalformedPayload.into()
}

impl<'a> ExecView<'a> {
    /// Structural parse: version, counts, bounds (P1, P2, P7 shape, P13, P14). Policy rules live in `validate`.
    pub fn parse(p: &'a [u8]) -> Result<Self, ProgramError> {
        if p.len() < 2 || !(1..=3).contains(&p[0]) {
            return Err(bad()); // P1
        }
        let n_keys = p[1] as usize;
        if n_keys == 0 || n_keys > MAX_KEYS {
            return Err(VaultError::KeyCountExceeded.into()); // P2
        }
        let keys_off = 2;
        let flags_off = keys_off + 32 * n_keys;
        let n_ix_off = flags_off + n_keys;
        if p.len() < n_ix_off + 1 {
            return Err(bad());
        }
        let n_ix = p[n_ix_off] as usize;
        if n_ix == 0 || n_ix > MAX_IX {
            return Err(bad()); // P7
        }
        let mut v = ExecView { p, n_keys, keys_off, flags_off, n_ix, ix_off: n_ix_off + 1, n_fill: 0, fills_off: 0, n_lim: 0, lim_off: 0 };
        // Walk once to prove every instruction is in bounds and the cursor ends exactly at the end (P7, P13).
        let mut cur = v.ix_off;
        for _ in 0..n_ix {
            let (_, next) = v.ix_at(cur)?;
            cur = next;
        }
        if p[0] >= 2 {
            // Trailer: n_fill | n_fill × (ix u8, offset u16, len u16) | annex_len u16 | annex. The annex is never read here.
            if cur + 1 > p.len() {
                return Err(bad());
            }
            v.n_fill = p[cur] as usize;
            if v.n_fill > MAX_FILLS {
                return Err(VaultError::BadFill.into()); // P14
            }
            v.fills_off = cur + 1;
            cur = v.fills_off + 5 * v.n_fill;
            if cur + 2 > p.len() {
                return Err(bad());
            }
            let annex = rd_u16(p, cur) as usize;
            cur += 2;
            if annex > p.len() - cur {
                return Err(bad());
            }
            cur += annex;
            v.fills()?; // P14
        }
        if p[0] == 3 {
            // Spend limits: n_lim | n_lim × (key index u8, max u64), indices strictly ascending and in range (P15).
            if cur + 1 > p.len() {
                return Err(bad());
            }
            v.n_lim = p[cur] as usize;
            v.lim_off = cur + 1;
            cur = v.lim_off + 9 * v.n_lim;
            if v.n_lim > n_keys || cur > p.len() {
                return Err(VaultError::BadLimit.into());
            }
            for k in 0..v.n_lim {
                let i = p[v.lim_off + 9 * k] as usize;
                if i >= n_keys || (k > 0 && i <= p[v.lim_off + 9 * (k - 1)] as usize) {
                    return Err(VaultError::BadLimit.into());
                }
            }
        }
        if cur != p.len() {
            return Err(VaultError::TrailingBytes.into()); // P13
        }
        Ok(v)
    }

    /// The open ranges in table order and their total length. P14: each lies inside the data of its instruction,
    /// is not empty, and they are sorted (instruction, then offset) without overlap; at most MAX_FILL_BYTES in all.
    pub fn fills(&self) -> Result<([Fill; MAX_FILLS], usize), ProgramError> {
        let p = self.p;
        let mut out = [Fill::default(); MAX_FILLS];
        let (mut k, mut total) = (0, 0);
        let mut cur = self.ix_off;
        for i in 0..self.n_ix {
            let (ix, next) = self.ix_at(cur)?;
            let mut end = 0;
            while k < self.n_fill && p[self.fills_off + 5 * k] as usize == i {
                let e = self.fills_off + 5 * k;
                let (off, len) = (rd_u16(p, e + 1) as usize, rd_u16(p, e + 3) as usize);
                if len == 0 || off < end || off + len > ix.data.len() {
                    return Err(VaultError::BadFill.into());
                }
                end = off + len;
                total += len;
                out[k] = Fill { off: next - ix.data.len() + off, len, prog_idx: ix.prog_idx };
                k += 1;
            }
            cur = next;
        }
        if k != self.n_fill || total > MAX_FILL_BYTES {
            return Err(VaultError::BadFill.into()); // an entry out of order or naming no instruction is never reached
        }
        Ok((out, total))
    }

    /// The most committed key `i` may lose in this execution (0 when the members set no limit for it).
    pub fn limit(&self, i: usize) -> u64 {
        (0..self.n_lim).find(|k| self.p[self.lim_off + 9 * k] as usize == i).map_or(0, |k| rd_u64(self.p, self.lim_off + 9 * k + 1))
    }

    #[inline(always)]
    pub fn key(&self, i: usize) -> &'a [u8; 32] {
        self.p[self.keys_off + 32 * i..self.keys_off + 32 * i + 32].try_into().unwrap()
    }
    #[inline(always)]
    pub fn flags(&self, i: usize) -> u8 {
        self.p[self.flags_off + i]
    }

    fn ix_at(&self, cur: usize) -> Result<(Ix<'a>, usize), ProgramError> {
        let p = self.p;
        if cur + 2 > p.len() {
            return Err(bad());
        }
        let prog_idx = p[cur] as usize;
        let n_acc = p[cur + 1] as usize;
        if prog_idx >= self.n_keys || n_acc > MAX_IX_ACCOUNTS {
            return Err(bad());
        }
        let accs_off = cur + 2;
        let len_off = accs_off + n_acc;
        if len_off + 4 > p.len() {
            return Err(bad());
        }
        let accs = &p[accs_off..len_off];
        if accs.iter().any(|a| (*a as usize) >= self.n_keys) {
            return Err(bad());
        }
        let data_len = rd_u32(p, len_off) as usize;
        let data_off = len_off + 4;
        if data_len > p.len() - data_off {
            return Err(bad());
        }
        Ok((Ix { prog_idx, accs, data: &p[data_off..data_off + data_len] }, data_off + data_len))
    }

    /// Instructions in order. Only call on a view returned by `parse` (bounds already proven).
    pub fn for_each_ix<F: FnMut(Ix<'a>) -> Result<(), ProgramError>>(&self, mut f: F) -> Result<(), ProgramError> {
        let mut cur = self.ix_off;
        for _ in 0..self.n_ix {
            let (ix, next) = self.ix_at(cur)?;
            f(ix)?;
            cur = next;
        }
        Ok(())
    }

    /// Finalize policy rules P3–P12, P15, P16 against this config.
    pub fn validate(&self, config_key: &Pubkey, cfg: &[u8], proposal_key: &Pubkey, buffer_key: &Pubkey) -> Result<(), ProgramError> {
        let vault = key_at(cfg, C_VAULT);
        for i in 0..self.n_keys {
            let k = self.key(i);
            for j in 0..i {
                if self.key(j) == k {
                    return Err(VaultError::DuplicateKey.into()); // P3
                }
            }
            if k == config_key || k == proposal_key || k == buffer_key || k == &crate::ID {
                return Err(VaultError::ForbiddenKey.into()); // P4
            }
            let f = self.flags(i);
            if f & !(F_WRITABLE | F_SIGNER) != 0 {
                return Err(bad()); // P5
            }
            if f & F_SIGNER != 0 && k != vault {
                return Err(VaultError::ForbiddenSigner.into()); // P6
            }
        }
        let open_mode = cfg[C_FLAGS] & FLAG_OPEN_MODE != 0;
        let allow_n = cfg[C_ALLOWLIST_COUNT] as usize;
        let mut used: u64 = 0;
        self.for_each_ix(|ix| {
            used |= 1u64 << ix.prog_idx;
            for a in ix.accs {
                used |= 1u64 << *a;
            }
            let prog = self.key(ix.prog_idx);
            if self.flags(ix.prog_idx) & F_WRITABLE != 0 {
                return Err(VaultError::WritableProgram.into()); // P8
            }
            if prog == &BPF_LOADER_UPGRADEABLE {
                // P11: governance vault only, long time lock, and only these loader instructions.
                if !is_governance(config_key) || rd_u32(cfg, C_TIME_LOCK) < GOV_MIN_TIME_LOCK_SECS || ix.data.len() < 4 {
                    return Err(VaultError::LoaderDenied.into());
                }
                let tag = rd_u32(ix.data, 0);
                if !matches!(tag, 3 | 4 | 6 | 7) {
                    return Err(VaultError::LoaderDenied.into()); // VERIFY-10: Upgrade/SetAuthority/ExtendProgram/SetAuthorityChecked
                }
            } else if is_denied_program(prog) {
                return Err(VaultError::DeniedProgram.into()); // P9
            }
            if !open_mode && !(0..allow_n).any(|j| key_at(cfg, C_ALLOWLIST + 32 * j) == prog) {
                return Err(VaultError::NotAllowlisted.into()); // P10
            }
            // P16 (security review 2026-11-14), whatever the allowed list says and in open mode too: a Token-2022
            // transfer hands every account after its first four to the mint's hook program, code on no list that no
            // member saw. Whether a signer flag goes with them is Token-2022's choice, and Token-2022 can be upgraded.
            // The build tested passes none on (tests.rs, token_2022_hands_no_signature_to_a_hook_program); the
            // vault's signature is not left to that. Where the vault is in such a transfer at all, it is the authority
            // (account 3), which the hook is by design given without signature: never a further account behind another
            // authority (a Token-2022 multisig that lists the vault).
            let hooked = matches!(ix.data, [12, ..] | [26, 1, ..]); // TransferChecked · TransferCheckedWithFee
            if prog == &TOKEN_2022_PROGRAM && hooked && ix.accs.iter().any(|a| self.key(*a as usize) == vault)
                && ix.accs.get(3).map(|a| self.key(*a as usize)) != Some(vault) {
                return Err(VaultError::ForbiddenSigner.into());
            }
            Ok(())
        })?;
        let all = if self.n_keys == 64 { u64::MAX } else { (1u64 << self.n_keys) - 1 };
        if used != all {
            return Err(VaultError::UnusedKey.into()); // P12
        }
        // P15: only an instruction to the Helius Rings pool may have open bytes (its proof), and they are zero in
        // what the members approve, so one spend has one payload hash.
        let (fills, _) = self.fills()?;
        for f in &fills[..self.n_fill] {
            if self.key(f.prog_idx) != &RINGS_POOL {
                return Err(VaultError::FillDenied.into());
            }
            if self.p[f.off..f.off + f.len].iter().any(|b| *b != 0) {
                return Err(VaultError::BadFill.into());
            }
        }
        Ok(())
    }
}

// ======================= vault settings (I4 + §2.1) =======================

pub struct Settings {
    pub threshold: u8,
    pub mask: u8,
    pub flags: u8,
    pub time_lock: u32,
    pub schemes: [u8; MAX_MEMBERS],
    pub leaves: [[u8; 32]; MAX_MEMBERS],
    pub proposer_count: u8,
    pub proposers: [[u8; 32]; MAX_PROPOSERS],
    pub allowlist_count: u8,
    pub allowlist: [[u8; 32]; MAX_ALLOWLIST],
}

impl Settings {
    pub fn from_config(cfg: &[u8]) -> Self {
        let mut s = Settings {
            threshold: cfg[C_THRESHOLD],
            mask: cfg[C_MEMBER_MASK],
            flags: cfg[C_FLAGS],
            time_lock: rd_u32(cfg, C_TIME_LOCK),
            schemes: cfg[C_SCHEME..C_SCHEME + 8].try_into().unwrap(),
            leaves: [[0u8; 32]; MAX_MEMBERS],
            proposer_count: cfg[C_PROPOSER_COUNT],
            proposers: [[0u8; 32]; MAX_PROPOSERS],
            allowlist_count: cfg[C_ALLOWLIST_COUNT],
            allowlist: [[0u8; 32]; MAX_ALLOWLIST],
        };
        for i in 0..MAX_MEMBERS {
            s.leaves[i] = *key_at(cfg, C_LEAVES + 32 * i);
        }
        for i in 0..MAX_PROPOSERS {
            s.proposers[i] = *key_at(cfg, C_PROPOSERS + 32 * i);
        }
        for i in 0..MAX_ALLOWLIST {
            s.allowlist[i] = *key_at(cfg, C_ALLOWLIST + 32 * i);
        }
        s
    }

    /// Write everything except identity fields (type, version, bumps, id, vault, nonces, epochs).
    pub fn write(&self, cfg: &mut [u8]) {
        cfg[C_THRESHOLD] = self.threshold;
        cfg[C_MEMBER_MASK] = self.mask;
        cfg[C_MEMBER_COUNT] = self.mask.count_ones() as u8;
        cfg[C_FLAGS] = self.flags;
        wr_u32(cfg, C_TIME_LOCK, self.time_lock);
        cfg[C_SCHEME..C_SCHEME + 8].copy_from_slice(&self.schemes);
        for i in 0..MAX_MEMBERS {
            cfg[C_LEAVES + 32 * i..C_LEAVES + 32 * i + 32].copy_from_slice(&self.leaves[i]);
        }
        cfg[C_PROPOSER_COUNT] = self.proposer_count;
        for i in 0..MAX_PROPOSERS {
            cfg[C_PROPOSERS + 32 * i..C_PROPOSERS + 32 * i + 32].copy_from_slice(&self.proposers[i]);
        }
        cfg[C_ALLOWLIST_COUNT] = self.allowlist_count;
        for i in 0..MAX_ALLOWLIST {
            cfg[C_ALLOWLIST + 32 * i..C_ALLOWLIST + 32 * i + 32].copy_from_slice(&self.allowlist[i]);
        }
    }

    pub fn validate(&self, config_key: &Pubkey) -> Result<(), ProgramError> {
        let n = self.mask.count_ones() as u8;
        if self.threshold == 0 || n as usize > MAX_MEMBERS {
            return Err(VaultError::InvalidThreshold.into());
        }
        if n < self.threshold || n - self.threshold < 1 {
            return Err(VaultError::NoMargin.into()); // one spare key: a lost device never freezes the vault
        }
        for i in 0..MAX_MEMBERS {
            let occupied = self.mask & (1 << i) != 0;
            let zero = is_zero32(&self.leaves[i]);
            if occupied {
                if zero {
                    return Err(VaultError::InvalidMemberSet.into());
                }
                if self.schemes[i] != SCHEME_WOTS_K256_W16 {
                    return Err(VaultError::UnsupportedScheme.into());
                }
                for j in 0..i {
                    if self.mask & (1 << j) != 0 && self.leaves[j] == self.leaves[i] {
                        return Err(VaultError::DuplicateLeaf.into());
                    }
                }
            } else if !zero || self.schemes[i] != SCHEME_NONE {
                return Err(VaultError::InvalidMemberSet.into());
            }
        }
        let pc = self.proposer_count as usize;
        if pc == 0 || pc > MAX_PROPOSERS {
            return Err(VaultError::InvalidProposers.into());
        }
        for i in 0..MAX_PROPOSERS {
            let zero = is_zero32(&self.proposers[i]);
            if (i < pc) == zero || (i < pc && (0..i).any(|j| self.proposers[j] == self.proposers[i])) {
                return Err(VaultError::InvalidProposers.into());
            }
        }
        let ac = self.allowlist_count as usize;
        if ac > MAX_ALLOWLIST {
            return Err(VaultError::InvalidAllowlist.into());
        }
        let gov = is_governance(config_key);
        for i in 0..MAX_ALLOWLIST {
            let k = &self.allowlist[i];
            let zero = is_zero32(k);
            if i >= ac {
                if !zero {
                    return Err(VaultError::InvalidAllowlist.into());
                }
                continue;
            }
            // An all-zero entry inside the count is the System program (a real program), never "empty".
            if (0..i).any(|j| &self.allowlist[j] == k) {
                return Err(VaultError::InvalidAllowlist.into());
            }
            if k == &BPF_LOADER_UPGRADEABLE {
                if !gov {
                    return Err(VaultError::DeniedProgram.into());
                }
            } else if is_denied_program(k) {
                return Err(VaultError::DeniedProgram.into());
            }
        }
        if self.flags & !FLAG_OPEN_MODE != 0 {
            return Err(VaultError::InvalidFlags.into());
        }
        if self.time_lock > MAX_TIME_LOCK_SECS {
            return Err(VaultError::TimeLockOutOfRange.into());
        }
        if gov {
            if self.time_lock < GOV_MIN_TIME_LOCK_SECS {
                return Err(VaultError::TimeLockOutOfRange.into());
            }
            if self.flags & FLAG_OPEN_MODE != 0 {
                return Err(VaultError::InvalidFlags.into());
            }
        }
        Ok(())
    }
}

// ======================= config-change payload (kind 1) =======================

pub struct ConfigChange {
    pub new_threshold: u8,
    pub remove_mask: u8,
    pub add_mask: u8,
    pub add_leaves: [[u8; 32]; MAX_MEMBERS], // by slot
    pub add_scheme: [u8; MAX_MEMBERS],       // by slot
    pub time_lock: u32,
    pub flags: u8,
    pub proposer_count: u8,
    pub proposers: [[u8; 32]; MAX_PROPOSERS],
    pub allowlist_count: u8,
    pub allowlist: [[u8; 32]; MAX_ALLOWLIST],
}

impl ConfigChange {
    pub fn parse(p: &[u8]) -> Result<Self, ProgramError> {
        let take = |cur: &mut usize, n: usize| -> Result<usize, ProgramError> {
            let at = *cur;
            if p.len() < at + n {
                return Err(bad());
            }
            *cur += n;
            Ok(at)
        };
        let mut cur = 0usize;
        let h = take(&mut cur, 4)?;
        if p[h] != 1 {
            return Err(bad());
        }
        let (new_threshold, remove_mask, add_mask) = (p[h + 1], p[h + 2], p[h + 3]);
        let mut c = ConfigChange {
            new_threshold, remove_mask, add_mask,
            add_leaves: [[0u8; 32]; MAX_MEMBERS], add_scheme: [0u8; MAX_MEMBERS],
            time_lock: 0, flags: 0, proposer_count: 0, proposers: [[0u8; 32]; MAX_PROPOSERS],
            allowlist_count: 0, allowlist: [[0u8; 32]; MAX_ALLOWLIST],
        };
        for i in 0..MAX_MEMBERS {
            if add_mask & (1 << i) != 0 {
                let o = take(&mut cur, 32)?;
                c.add_leaves[i].copy_from_slice(&p[o..o + 32]);
            }
        }
        for i in 0..MAX_MEMBERS {
            if add_mask & (1 << i) != 0 {
                let o = take(&mut cur, 1)?;
                c.add_scheme[i] = p[o];
            }
        }
        let o = take(&mut cur, 5)?;
        c.time_lock = rd_u32(p, o);
        c.flags = p[o + 4];
        let o = take(&mut cur, 1)?;
        c.proposer_count = p[o];
        if c.proposer_count as usize > MAX_PROPOSERS {
            return Err(VaultError::InvalidProposers.into());
        }
        for i in 0..c.proposer_count as usize {
            let o = take(&mut cur, 32)?;
            c.proposers[i].copy_from_slice(&p[o..o + 32]);
        }
        let o = take(&mut cur, 1)?;
        c.allowlist_count = p[o];
        if c.allowlist_count as usize > MAX_ALLOWLIST {
            return Err(VaultError::InvalidAllowlist.into());
        }
        for i in 0..c.allowlist_count as usize {
            let o = take(&mut cur, 32)?;
            c.allowlist[i].copy_from_slice(&p[o..o + 32]);
        }
        if cur != p.len() {
            return Err(VaultError::TrailingBytes.into());
        }
        Ok(c)
    }

    /// The vault settings after: remove, add (§2.8 order). Members who stay keep the key they carry.
    /// Checks the change itself (masks, fresh add leaves) and then the whole resulting state.
    pub fn apply(&self, config_key: &Pubkey, cfg: &[u8]) -> Result<Settings, ProgramError> {
        let mut s = Settings::from_config(cfg);
        let mask = s.mask;
        if self.remove_mask & !mask != 0 || self.add_mask & (mask & !self.remove_mask) != 0 {
            return Err(VaultError::InvalidMemberSet.into());
        }
        for i in 0..MAX_MEMBERS {
            if self.remove_mask & (1 << i) != 0 {
                s.leaves[i] = [0u8; 32];
                s.schemes[i] = SCHEME_NONE;
                s.mask &= !(1 << i);
            }
        }
        for i in 0..MAX_MEMBERS {
            if self.add_mask & (1 << i) != 0 {
                let leaf = &self.add_leaves[i];
                // Fresh: never a key the vault carries now.
                let stale = (0..MAX_MEMBERS).any(|j| key_at(cfg, C_LEAVES + 32 * j) == leaf);
                if is_zero32(leaf) || stale {
                    return Err(VaultError::LeafNotFresh.into());
                }
                s.leaves[i] = *leaf;
                s.schemes[i] = self.add_scheme[i];
                s.mask |= 1 << i;
            }
        }
        s.threshold = self.new_threshold;
        s.time_lock = self.time_lock;
        s.flags = self.flags;
        s.proposer_count = self.proposer_count;
        s.proposers = self.proposers;
        s.allowlist_count = self.allowlist_count;
        s.allowlist = self.allowlist;
        s.validate(config_key)?;
        Ok(s)
    }
}
