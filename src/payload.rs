//! Canonical payload encodings (V4-DESIGN.md §3.1 / §3.2), the Finalize rules (§2.6) and the vault-settings
//! validation shared by CreateMultisig, config-change Finalize and ExecuteConfig (invariant I4 + §2.1 rules).
//! Zero-copy over the buffer bytes; no allocation.
use crate::compat::Pubkey;
use pinocchio::error::ProgramError;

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
    /// Version 4: sorted (buffer key index u8, SHA-256 of loader buffer program bytes).
    pub n_upgrade: usize,
    upgrades_off: usize,
    /// Version 5 (ONE-PUSH-DESIGN-v4.md 1.11): the outflow declaration, `n_decl` × (asset [32], max_out u64),
    /// assets strictly ascending. Only the v5 tags parse version 5 (`parse5`).
    pub n_decl: usize,
    decl_off: usize,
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
        Self::parse_up_to(p, 4)
    }
    /// The v5 tags: versions 1 to 5. The v4 tags never take a declaration they would not enforce.
    pub fn parse5(p: &'a [u8]) -> Result<Self, ProgramError> {
        Self::parse_up_to(p, 5)
    }
    fn parse_up_to(p: &'a [u8], max: u8) -> Result<Self, ProgramError> {
        if p.len() < 2 || !(1..=max).contains(&p[0]) {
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
        let mut v = ExecView { p, n_keys, keys_off, flags_off, n_ix, ix_off: n_ix_off + 1, n_fill: 0, fills_off: 0, n_lim: 0, lim_off: 0, n_upgrade: 0, upgrades_off: 0, n_decl: 0, decl_off: 0 };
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
        if p[0] >= 3 {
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
        if p[0] >= 4 {
            if cur >= p.len() { return Err(bad()); }
            v.n_upgrade = p[cur] as usize;
            v.upgrades_off = cur + 1;
            cur = v.upgrades_off + 33 * v.n_upgrade;
            if v.n_upgrade > n_keys || cur > p.len() { return Err(bad()); }
            let mut committed = 0u64;
            for k in 0..v.n_upgrade {
                let i = p[v.upgrades_off + 33 * k] as usize;
                if i >= n_keys || (k > 0 && i <= p[v.upgrades_off + 33 * (k - 1)] as usize) {
                    return Err(bad());
                }
                committed |= 1u64 << i;
            }
            let mut needed = 0u64;
            v.for_each_ix(|ix| {
                if v.is_upgrade(&ix) {
                    if ix.data != [3, 0, 0, 0] || ix.accs.len() != 7 { return Err(bad()); }
                    needed |= 1u64 << ix.accs[2];
                }
                Ok(())
            })?;
            if needed != committed { return Err(VaultError::UpgradeBufferHash.into()); }
        }
        if p[0] == 5 {
            if cur >= p.len() { return Err(bad()); }
            v.n_decl = p[cur] as usize;
            v.decl_off = cur + 1;
            cur = v.decl_off + 40 * v.n_decl;
            if v.n_decl > 4 || cur > p.len() { return Err(bad()); }
            for k in 1..v.n_decl {
                if v.decl(k).0 <= v.decl(k - 1).0 { return Err(bad()); }
            }
        }
        if cur != p.len() {
            return Err(VaultError::TrailingBytes.into()); // P13
        }
        Ok(v)
    }

    /// v4 1.17 rule 6, for committed key `i` after execute (`owner`, `d`: the account as it is then): a ProgramData
    /// has as upgrade authority the vault, or a target that an approved tag 7 named for this very ProgramData, or the
    /// vault an approved tag 4 named for it (DESIGN-HANDOVER-SIMPLE.md); never none, never anyone else. Anything that is
    /// not a ProgramData passes.
    pub(crate) fn loader_outcome(&self, i: usize, owner: &Pubkey, d: &[u8], vault: &Pubkey) -> Result<(), ProgramError> {
        if owner != &BPF_LOADER_UPGRADEABLE || d.len() < PROGRAMDATA_META || rd_u32(d, 0) != 3 {
            return Ok(());
        }
        if d[12] == 1 {
            let auth = key_at(d, 13);
            if auth == vault {
                return Ok(());
            }
            let mut named = false;
            self.for_each_ix(|ix| {
                if matches!(self.loader_shape(&ix, vault), Some(4 | 7)) && ix.accs[0] as usize == i && self.key(ix.accs[2] as usize) == auth {
                    named = true;
                }
                Ok(())
            })?;
            if named {
                return Ok(());
            }
        }
        Err(VaultError::LoaderDenied.into())
    }

    /// v4 1.17 rules 1, 3, 5: the only loader instructions a payload may hold, in their exact shape. Some(3):
    /// Upgrade = ProgramData, Program, Buffer, spill (writable, distinct, not the vault), rent and clock sysvars
    /// (read-only), the vault (signer). Some(7): SetAuthorityChecked = ProgramData (writable), the vault (current
    /// authority, signer), the new authority (signer, read-only, not the vault). Some(4) (V7 r4,
    /// DESIGN-HANDOVER-SIMPLE.md): SetAuthority to another vault = ProgramData (writable), the vault (current authority,
    /// signer), the new vault (not a signer, not this vault), that vault's config (not a signer; the loader ignores it,
    /// execute.rs check_loader_accounts proves it a live layout-5 config whose vault is account 2). Always four accounts,
    /// so never "no authority" (immutable). None: anything else.
    pub(crate) fn loader_shape(&self, ix: &Ix, vault: &Pubkey) -> Option<u32> {
        if self.key(ix.prog_idx) != &BPF_LOADER_UPGRADEABLE {
            return None;
        }
        let (a, k, f) = (ix.accs, |j: usize| self.key(ix.accs[j] as usize), |j: usize| self.flags(ix.accs[j] as usize));
        if ix.data == [3, 0, 0, 0] && a.len() == 7 {
            let distinct = (0..4).all(|x| (0..x).all(|y| a[x] != a[y]) && k(x) != vault);
            let ok = distinct && (0..4).all(|j| f(j) == F_WRITABLE)
                && k(4) == &SYSVAR_RENT && f(4) == 0 && k(5) == &SYSVAR_CLOCK && f(5) == 0
                && k(6) == vault && f(6) & F_SIGNER != 0;
            return ok.then_some(3);
        }
        if ix.data == [4, 0, 0, 0] && a.len() == 4 {
            let ok = f(0) == F_WRITABLE && k(0) != vault
                && k(1) == vault && f(1) & F_SIGNER != 0
                && k(2) != vault && f(2) & F_SIGNER == 0 && k(3) != vault && f(3) & F_SIGNER == 0
                && a[2] != a[0] && a[3] != a[0] && a[3] != a[2];
            return ok.then_some(4);
        }
        if ix.data == [7, 0, 0, 0] && a.len() == 3 {
            let ok = f(0) == F_WRITABLE && k(0) != vault
                && k(1) == vault && f(1) & F_SIGNER != 0
                && k(2) != vault && f(2) == F_SIGNER && a[2] != a[0];
            return ok.then_some(7);
        }
        None
    }

    /// Committed keys by role in the loader instructions (bit i = key i): those at loader-owned positions (tag 3:
    /// ProgramData, Program, Buffer; tags 4 and 7: ProgramData), tag 7 targets, and every key used as an account anywhere.
    pub(crate) fn loader_masks(&self, vault: &Pubkey) -> Result<(u64, u64, u64), ProgramError> {
        let (mut owned, mut targets, mut accounts) = (0u64, 0u64, 0u64);
        self.for_each_ix(|ix| {
            for a in ix.accs {
                accounts |= 1u64 << *a;
            }
            match self.loader_shape(&ix, vault) {
                Some(3) => owned |= (1u64 << ix.accs[0]) | (1u64 << ix.accs[1]) | (1u64 << ix.accs[2]),
                Some(7) => {
                    owned |= 1u64 << ix.accs[0];
                    targets |= 1u64 << ix.accs[2];
                }
                Some(4) => owned |= 1u64 << ix.accs[0],
                _ => {}
            }
            Ok(())
        })?;
        Ok((owned, targets, accounts))
    }

    /// v4 1.17 rule 3 for one account position: may key `a` stand at `position` of `ix`?
    fn loader_position_ok(&self, ix: &Ix, position: usize, owned: u64, targets: u64, vault: &Pubkey) -> Result<(), ProgramError> {
        let a = ix.accs[position] as usize;
        let shape = self.loader_shape(ix, vault);
        if self.key(a) == &BPF_LOADER_UPGRADEABLE {
            return Err(VaultError::LoaderDenied.into()); // the loader id is never an account
        }
        if owned & (1u64 << a) != 0 && !matches!((shape, position), (Some(3), 0..=2) | (Some(4) | Some(7), 0)) {
            return Err(VaultError::LoaderDenied.into());
        }
        if targets & (1u64 << a) != 0 && !matches!((shape, position), (Some(7), 2)) {
            return Err(VaultError::ForbiddenSigner.into());
        }
        if shape.is_some() && self.key(a) == vault && !matches!((shape, position), (Some(3), 6) | (Some(4) | Some(7), 1)) {
            return Err(VaultError::LoaderDenied.into());
        }
        Ok(())
    }

    pub(crate) fn is_upgrade(&self, ix: &Ix) -> bool {
        self.key(ix.prog_idx) == &BPF_LOADER_UPGRADEABLE && ix.data.len() >= 4 && rd_u32(ix.data, 0) == 3
    }

    fn upgrade_hash(&self, i: usize) -> Result<&[u8; 32], ProgramError> {
        (0..self.n_upgrade).find(|k| self.p[self.upgrades_off + 33 * k] as usize == i)
            .map(|k| key_at(self.p, self.upgrades_off + 33 * k + 1))
            .ok_or_else(|| VaultError::UpgradeBufferHash.into())
    }

    /// The hash is part of the frozen payload signed by members, never executor-supplied.
    /// Loader metadata occupies 37 bytes; hash ALL remaining bytes, including padding.
    pub(crate) fn check_upgrade_buffer(&self, ix: &Ix, owner: &Pubkey, d: &[u8], vault: &Pubkey) -> Result<(), ProgramError> {
        if owner != &BPF_LOADER_UPGRADEABLE || d.len() < 37 || rd_u32(d, 0) != 1 || d[4] != 1 || key_at(d, 5) != vault {
            return Err(VaultError::UpgradeBufferAuthority.into());
        }
        let b = *ix.accs.get(2).ok_or(VaultError::UpgradeBufferAuthority)? as usize;
        if self.upgrade_hash(b)? != &crate::state::sha256(&d[37..]) { // the syscall on chain (state.rs), as every other hash (audit r1, reviewer)
            return Err(VaultError::UpgradeBufferHash.into());
        }
        Ok(())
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

    /// P15, also checked before execution so previously finalized unsafe ranges
    /// cannot survive an upgrade. Call only on the zeroed, approved payload.
    /// reviewer follow-up 5 (dust griefing on handoff): also permits a single 8-byte amount fill (offset 1, len 8)
    /// on SPL Token / Token-2022 Burn (tag 8, len 9) or BurnChecked (tag 15, len 10) so an executor can burn
    /// unknown timelock dust before SetAuthority without being able to divert tokens (capped by signed limits/decl).
    pub(crate) fn validate_fills(&self) -> Result<(), ProgramError> {
        let (fills, _) = self.fills()?;
        for f in &fills[..self.n_fill] {
            // Rings open ranges are retired. A fill is accepted only on a token program, and only as a burn below.
            if !crate::intent::is_token_prog(self.key(f.prog_idx)) {
                return Err(VaultError::FillDenied.into());
            }
            if self.p[f.off..f.off + f.len].iter().any(|b| *b != 0) {
                return Err(VaultError::BadFill.into());
            }
        }
        let mut k = 0;
        let mut cur = self.ix_off;
        for i in 0..self.n_ix {
            let (ix, next) = self.ix_at(cur)?;
            if k < self.n_fill && self.p[self.fills_off + 5 * k] as usize == i
                && crate::intent::is_token_prog(self.key(ix.prog_idx))
            {
                let is_burn = (ix.data.len() == 9 && ix.data[0] == 8) || (ix.data.len() == 10 && ix.data[0] == 15);
                if !is_burn {
                    return Err(VaultError::FillDenied.into());
                }
                let e = self.fills_off + 5 * k;
                if self.p[e] as usize != i || rd_u16(self.p, e + 1) != 1 || rd_u16(self.p, e + 3) != 8 {
                    return Err(VaultError::FillDenied.into());
                }
                k += 1;
                if k < self.n_fill && self.p[self.fills_off + 5 * k] as usize == i {
                    return Err(VaultError::FillDenied.into());
                }
            }
            cur = next;
        }
        Ok(())
    }

    /// Whether instruction `i` (table order) has an open range.
    pub(crate) fn is_filled(&self, i: usize) -> bool {
        (0..self.n_fill).any(|k| self.p[self.fills_off + 5 * k] as usize == i)
    }

    /// Declaration entry k: (asset, max_out). Only for k < n_decl.
    pub fn decl(&self, k: usize) -> (&'a [u8; 32], u64) {
        let o = self.decl_off + 40 * k;
        (self.p[o..o + 32].try_into().unwrap(), rd_u64(self.p, o + 32))
    }

    /// Audit r21 (reviewer F6), widened at the fix check (reviewer L1, reviewer L): SOL declared at UNBOUNDED_SOL or more (above
    /// all the SOL there is) caps nothing, so only a payload that is exactly one loader Upgrade may declare it; else 71.
    /// Checked at Finalize5 (validate, before the queue) and again at ExecuteExec5 (check_declaration).
    pub(crate) fn check_unbounded_sol(&self) -> Result<(), ProgramError> {
        if (0..self.n_decl).any(|k| matches!(self.decl(k), (a, m) if a == &NATIVE_MINT && m >= UNBOUNDED_SOL)) {
            let mut lone = self.n_ix == 1;
            self.for_each_ix(|ix| {
                lone &= self.is_upgrade(&ix);
                Ok(())
            })?;
            if !lone {
                return Err(VaultError::DeclarationExceeded.into());
            }
        }
        Ok(())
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

    /// Finalize policy rules P3–P12, P15, P16 against this config. `governance`: the config is the one the governance
    /// pointer names (instructions/gov.rs `is_governance`, from the pointer passed to the finalizing instruction).
    pub fn validate(&self, config_key: &Pubkey, cfg: &[u8], proposal_key: &Pubkey, buffer_key: &Pubkey, governance: bool) -> Result<(), ProgramError> {
        self.validate_policy(config_key, cfg, proposal_key, buffer_key, governance)
    }

    /// DESIGN-HANDOVER-SIMPLE.md (V7 r4): the one governance step, a call into this program the vault signs:
    /// SetGovernance (37) with the pointer writable, the vault signing and the new config unsigned (not this program;
    /// gov.rs proves it a live layout-5 config). Nothing else of this program is ever called (InitGovernance is top
    /// level only).
    pub(crate) fn gov_op(&self, ix: &Ix, vault: &Pubkey) -> bool {
        if self.key(ix.prog_idx) != &crate::ID || ix.accs.len() < 2 {
            return false;
        }
        let (a, k, f) = (ix.accs, |j: usize| self.key(ix.accs[j] as usize), |j: usize| self.flags(ix.accs[j] as usize));
        let base = k(0) == &GOV_POINTER && f(0) == F_WRITABLE && k(1) == vault && f(1) & F_SIGNER != 0;
        base && ix.data == [crate::ix::SET_GOVERNANCE] && a.len() == 3 && k(2) != vault && k(2) != &crate::ID && f(2) & F_SIGNER == 0
    }

    /// The pool's governance handover by its shape (op 67: data 67 || new vault, accounts [Config, `vault` signing, the
    /// new vault's config]). The vault program does not know the pool's address, so any program's instruction of this
    /// shape counts: over-inclusive on purpose (it then only waits the guard, or must be its proposal's one handover step).
    pub(crate) fn pool_handover_shape(&self, ix: &Ix, vault: &Pubkey) -> bool {
        ix.data.len() == 33 && ix.data[0] == 67 && ix.accs.len() == 3
            && self.key(ix.accs[1] as usize) == vault && self.flags(ix.accs[1] as usize) & F_SIGNER != 0
    }

    /// V7 r4b (reviewer H-F1): a handover or governance step: SetGovernance (37), any loader step, op 67's shape.
    pub(crate) fn handover_step(&self, ix: &Ix, vault: &Pubkey) -> bool {
        self.key(ix.prog_idx) == &BPF_LOADER_UPGRADEABLE || self.gov_op(ix, vault) || self.pool_handover_shape(ix, vault)
    }

    fn validate_policy(&self, config_key: &Pubkey, cfg: &[u8], proposal_key: &Pubkey, buffer_key: &Pubkey, governance: bool) -> Result<(), ProgramError> {
        let vault = key_at(cfg, C_VAULT);
        let issuer = crate::instructions::execute::issuer_address(vault).0;
        let (owned, targets, _) = self.loader_masks(vault)?;
        // reviewer F5: the universal hatch is for layout-5 configs only (their Finalize sets the 24 h floor, Veto5 applies).
        // So is SetGovernance (37, DESIGN-HANDOVER-SIMPLE.md).
        let v5 = cfg.len() == crate::v5::CONFIG5_SPACE && cfg[C_VERSION] == crate::v5::LAYOUT_V5;
        let mut gov_steps = false;
        let mut handover = 0u32;
        self.for_each_ix(|ix| {
            gov_steps |= v5 && self.gov_op(&ix, vault);
            handover += self.handover_step(&ix, vault) as u32;
            Ok(())
        })?;
        // V7 r4b (reviewer H-F1, owner 12-13 "send the keys ... one at a time"): one handover step per proposal, so no
        // step of a batch can run on a governance decision an earlier step of the same batch has changed.
        if handover > 1 {
            return Err(VaultError::OneHandoverStep.into());
        }
        for i in 0..self.n_keys {
            let k = self.key(i);
            for j in 0..i {
                if self.key(j) == k {
                    return Err(VaultError::DuplicateKey.into()); // P3
                }
            }
            if k == config_key || k == proposal_key || k == buffer_key
                || (k == &crate::ID && !governance && !gov_steps) {
                return Err(VaultError::ForbiddenKey.into()); // P4
            }
            let f = self.flags(i);
            if f & !(F_WRITABLE | F_SIGNER) != 0 {
                return Err(bad()); // P5
            }
            // P6, with v4 1.17 rule 5's one exception: a tag 7 target signs (its positions are checked below).
            if f & F_SIGNER != 0 && k != vault && k != &issuer && targets & (1u64 << i) == 0 {
                return Err(VaultError::ForbiddenSigner.into()); // P6
            }
        }
        let open_mode = cfg[C_FLAGS] & FLAG_OPEN_MODE != 0;
        let allow_n = cfg[C_ALLOWLIST_COUNT] as usize;
        let mut used: u64 = 0;
        self.for_each_ix(|ix| {
            issuer_step(self, &ix, &issuer)?;
            used |= 1u64 << ix.prog_idx;
            for a in ix.accs {
                used |= 1u64 << *a;
            }
            let prog = self.key(ix.prog_idx);
            // P4: only a canonical Upgrade may use our address, at account 1 (the Program), and only SetGovernance
            // (37, on a layout-5 config) may call it. Check EVERY use, including later instructions in a batch.
            let gov_step = v5 && self.gov_op(&ix, vault);
            if prog == &crate::ID && !gov_step {
                return Err(VaultError::ForbiddenKey.into());
            }
            let shape = self.loader_shape(&ix, vault);
            for (position, a) in ix.accs.iter().enumerate() {
                if self.key(*a as usize) == &crate::ID && (position != 1 || shape != Some(3)) {
                    return Err(VaultError::ForbiddenKey.into());
                }
                self.loader_position_ok(&ix, position, owned, targets, vault)?; // v4 1.17 rule 3
            }
            if self.flags(ix.prog_idx) & F_WRITABLE != 0 {
                return Err(VaultError::WritableProgram.into()); // P8
            }
            let programdata = ix.accs.first().map(|a| self.key(*a as usize));
            let hatch = crate::hatch::is_hatch(shape, programdata, v5);
            if prog == &BPF_LOADER_UPGRADEABLE {
                // P11: governance vault only (any time lock, V7 12-10), and only these loader instructions. Freeze 2 V1-a: one
                // exception, SetAuthorityChecked on any ProgramData but V6's own hands an upgrade key out of ANY v5
                // vault (it waits 24 h at least, propose5.rs); V7 r4 (DESIGN-HANDOVER-SIMPLE.md): so does SetAuthority
                // to a live vault (tag 4, the vault's own lock). Upgrade (3) and V6's own ProgramData stay governance-only.
                if !crate::hatch::tag7_allowed(shape, programdata, governance, v5) || ix.data.len() < 4 {
                    return Err(VaultError::LoaderDenied.into());
                }
                // v4 1.17 rule 1: Upgrade (3), SetAuthority to a live vault (4, always with a new authority, so never
                // immutable) and SetAuthorityChecked (7) only, in their exact shape. Close, ExtendProgram and tag 9 are
                // refused: mainnet's loader has no ExtendProgramChecked (increment 0, ONE-PUSH-NOTES.md).
                if shape.is_none() {
                    return Err(VaultError::LoaderDenied.into());
                }
                if shape == Some(3) {
                    self.upgrade_hash(*ix.accs.get(2).ok_or(VaultError::UpgradeBufferAuthority)? as usize)?;
                }
            } else if !gov_step && is_denied_program(prog) {
                return Err(VaultError::DeniedProgram.into()); // P9
            }
            // P10. V1-a: the hatch is exempt, so a closed-mode vault whose list has no loader can still hand a key
            // out; the loader itself stays forbidden in a non-governance list (v5.rs).
            if !open_mode && !hatch && !gov_step && !(0..allow_n).any(|j| key_at(cfg, C_ALLOWLIST + 32 * j) == prog) {
                return Err(VaultError::NotAllowlisted.into()); // P10
            }
            // P16 (security review 2026-11-14), whatever the allowed list says and in open mode too: a Token-2022
            // transfer hands every account after its first four to the mint's hook program, code on no list that no
            // member saw. Whether a signer flag goes with them is Token-2022's choice, and Token-2022 can be upgraded.
            // The build tested passes none on (tests.rs, token_2022_hands_no_signature_to_a_hook_program); the
            // vault's signature is not left to that. Where the vault is in such a transfer at all, it is the authority
            // (account 3), which the hook is by design given without signature: never a further account behind another
            // authority (a Token-2022 multisig that lists the vault).
            no_token_batch(prog, ix.data)?; // audit r5 (reviewer program M)
            let hooked = matches!(ix.data, [12, ..] | [26, 1, ..]); // TransferChecked · TransferCheckedWithFee
            // Audit r3 (reviewer program L): the vault at account 3 only, never also repeated among the hook's accounts.
            if prog == &TOKEN_2022_PROGRAM && hooked && ix.accs.iter().enumerate().any(|(pos, a)| pos != 3 && self.key(*a as usize) == vault) {
                return Err(VaultError::ForbiddenSigner.into());
            }
            Ok(())
        })?;
        let all = if self.n_keys == 64 { u64::MAX } else { (1u64 << self.n_keys) - 1 };
        if used != all {
            return Err(VaultError::UnusedKey.into()); // P12
        }
        self.validate_fills()?;
        self.check_unbounded_sol()?; // version 5 only (n_decl is 0 before)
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

    pub fn validate(&self, _config_key: &Pubkey) -> Result<(), ProgramError> {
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
            // GOV-POINTER.md: any vault may list the loader (v5.rs validate5).
            if k != &BPF_LOADER_UPGRADEABLE && is_denied_program(k) {
                return Err(VaultError::DeniedProgram.into());
            }
        }
        if self.flags & !FLAG_OPEN_MODE != 0 {
            return Err(VaultError::InvalidFlags.into());
        }
        if self.time_lock > MAX_TIME_LOCK_SECS {
            return Err(VaultError::TimeLockOutOfRange.into());
        }
        // V7 (owner 12-10): the governance vault has the same lock (0-14 d) and open-mode choices as any vault.
        Ok(())
    }
}

// ======================= config-change payload (kind 1) =======================

/// The migration payload (ONE-PUSH-DESIGN-v4.md 1.16): exactly the one byte 0x80, a legacy settings payload that
/// legacy Finalize and legacy ExecuteConfig accept on a v4 config. There is no 0x81 (owner decision (b)).
pub const MIGRATE_PAYLOAD: u8 = 0x80;
/// True for the migration payload; a payload that starts with 0x80 and has more bytes is TrailingBytes.
pub fn is_migration(p: &[u8]) -> Result<bool, ProgramError> {
    match p {
        [MIGRATE_PAYLOAD] => Ok(true),
        [MIGRATE_PAYLOAD, ..] => Err(VaultError::TrailingBytes.into()),
        _ => Ok(false),
    }
}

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

#[cfg(test)]
mod upgrade_tests {
    use super::*;
    use solana_loader_v3_interface::instruction as bpf_loader_upgradeable;
    use solana_pubkey::Pubkey as SdkKey;

    fn fixture() -> (Vec<u8>, Vec<(Pubkey, u8)>, Vec<u8>, Vec<u8>) {
        // Use the SDK's canonical Upgrade account order and bytes, not a hand-made ABI.
        let ix = bpf_loader_upgradeable::upgrade(
            &SdkKey::new_from_array(crate::ID), &SdkKey::new_from_array([21; 32]),
            &SdkKey::new_from_array([22; 32]), &SdkKey::new_from_array([23; 32]),
        );
        let mut cfg = vec![0; CONFIG_SPACE];
        cfg[C_VAULT..C_VAULT + 32].copy_from_slice(&[22; 32]);
        wr_u32(&mut cfg, C_TIME_LOCK, GOV_MIN_TIME_LOCK_SECS);
        cfg[C_ALLOWLIST_COUNT] = 1;
        cfg[C_ALLOWLIST..C_ALLOWLIST + 32].copy_from_slice(&BPF_LOADER_UPGRADEABLE);
        let mut keys: Vec<_> = ix.accounts.iter().map(|a| (a.pubkey.to_bytes(),
            if a.is_writable { F_WRITABLE } else { 0 } | if a.is_signer { F_SIGNER } else { 0 })).collect();
        keys.push((BPF_LOADER_UPGRADEABLE, 0));
        let accs = (0..ix.accounts.len() as u8).collect();
        (cfg, keys, accs, ix.data)
    }

    fn payload(keys: &[(Pubkey, u8)], ixs: &[(u8, Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut p = vec![1, keys.len() as u8];
        for (k, _) in keys { p.extend_from_slice(k); }
        for (_, f) in keys { p.push(*f); }
        p.push(ixs.len() as u8);
        for (prog, accs, data) in ixs {
            p.extend_from_slice(&[*prog, accs.len() as u8]);
            p.extend_from_slice(accs);
            p.extend_from_slice(&(data.len() as u32).to_le_bytes());
            p.extend_from_slice(data);
        }
        p
    }

    fn validate(p: &[u8], cfg: &[u8], gov: bool) -> Result<(), ProgramError> {
        ExecView::parse(p)?.validate_policy(&[31; 32], cfg, &[32; 32], &[33; 32], gov)
    }

    fn bound_payload(keys: &[(Pubkey, u8)], ixs: &[(u8, Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut p = payload(keys, ixs);
        p[0] = 4;
        p.extend_from_slice(&[0, 0, 0, 0]); // fills, annex length, spend limits
        let mut buffers = std::collections::BTreeSet::new();
        for (prog, accs, data) in ixs {
            if keys[*prog as usize].0 == BPF_LOADER_UPGRADEABLE && data.starts_with(&[3, 0, 0, 0]) && accs.len() >= 3 {
                buffers.insert(accs[2]);
            }
        }
        p.push(buffers.len() as u8);
        for b in buffers {
            p.push(b);
            p.extend_from_slice(&solana_nostd_sha256::hash(b"approved program bytes"));
        }
        p
    }

    /// The SDK's SetAuthorityChecked (tag 7) on a throwaway program's ProgramData: vault [22] hands it to [41].
    /// Keys: ProgramData, vault, target, loader; cfg as fixture() (governance, 7-day lock, the loader allowed).
    fn hatch_fixture() -> (Vec<u8>, Vec<(Pubkey, u8)>, Vec<u8>, Vec<u8>) {
        let (cfg, _, _, _) = fixture();
        let ix = bpf_loader_upgradeable::set_upgrade_authority_checked(
            &SdkKey::new_from_array([45; 32]), &SdkKey::new_from_array([22; 32]), &SdkKey::new_from_array([41; 32]));
        let mut keys: Vec<_> = ix.accounts.iter().map(|a| (a.pubkey.to_bytes(),
            if a.is_writable { F_WRITABLE } else { 0 } | if a.is_signer { F_SIGNER } else { 0 })).collect();
        keys.push((BPF_LOADER_UPGRADEABLE, 0));
        (cfg, keys, vec![0, 1, 2], ix.data)
    }
    /// The same config head in a layout-5 account (the V1 hatch is v5-only).
    fn v5cfg(cfg: &[u8]) -> Vec<u8> {
        let mut c = vec![0; crate::v5::CONFIG5_SPACE];
        c[..cfg.len()].copy_from_slice(cfg);
        c[C_VERSION] = crate::v5::LAYOUT_V5;
        c
    }
    fn v4(keys: &[(Pubkey, u8)], ixs: &[(u8, Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        bound_payload(keys, ixs)
    }

    /// Freeze 2 V1 rows at the policy layer: `v1-tag3-gov-only` (an Upgrade stays governance-only with the 7-day lock),
    /// `v1-tag4-refused` (tag 4 refused on every vault), `v1-self-programdata` (tag 7 on V6's own ProgramData is
    /// governance-only), `v1-closed-mode` (the hatch needs no loader on the allowlist: P10 exempt).
    #[test]
    fn v1_policy_rows() {
        let denied: Result<(), ProgramError> = Err(VaultError::LoaderDenied.into());
        let (cfg, keys, accs, data) = fixture();
        // An Upgrade of V6 itself: outside governance, P4 refuses it (our address as an account).
        let up = bound_payload(&keys, &[(7, accs.clone(), data.clone())]);
        assert_eq!(validate(&up, &cfg, true), Ok(()), "governance Upgrade");
        assert_eq!(validate(&up, &cfg, false), Err(VaultError::ForbiddenKey.into()), "v1-tag3-gov-only: V6 itself");
        // An Upgrade of any other program the vault holds: still governance-only (P11).
        let ix = bpf_loader_upgradeable::upgrade(&SdkKey::new_from_array([60; 32]), &SdkKey::new_from_array([21; 32]),
            &SdkKey::new_from_array([22; 32]), &SdkKey::new_from_array([23; 32]));
        let mut other: Vec<_> = ix.accounts.iter().map(|a| (a.pubkey.to_bytes(),
            if a.is_writable { F_WRITABLE } else { 0 } | if a.is_signer { F_SIGNER } else { 0 })).collect();
        other.push((BPF_LOADER_UPGRADEABLE, 0));
        let up = bound_payload(&other, &[(7, accs.clone(), ix.data.clone())]);
        assert_eq!(validate(&up, &v5cfg(&cfg), false), denied, "v1-tag3-gov-only");
        let mut short = cfg.clone();
        wr_u32(&mut short, C_TIME_LOCK, GOV_MIN_TIME_LOCK_SECS - 1);
        assert_eq!(validate(&up, &short, true), Ok(()), "V7: governance at any lock");
        let (cfg4, keys, accs, data) = hatch_fixture();
        let cfg = v5cfg(&cfg4);
        // Tag 4 (SetAuthority: the new authority need not sign, so the target carries no signer flag).
        let mut tag4 = data.clone();
        tag4[0] = 4;
        let mut k4 = keys.clone();
        k4[2].1 = 0;
        for gov in [false, true] {
            assert_eq!(validate(&v4(&k4, &[(3, accs.clone(), tag4.clone())]), &cfg, gov), denied, "v1-tag4-refused {gov}");
        }
        let mut own = keys.clone();
        own[0].0 = OWN_PROGRAM_DATA;
        assert_eq!(validate(&v4(&own, &[(3, accs.clone(), data.clone())]), &cfg, false), denied, "v1-self-programdata");
        let mut closed = cfg.clone();
        closed[C_ALLOWLIST..C_ALLOWLIST + 32].copy_from_slice(&SYSTEM_PROGRAM);
        assert_eq!(validate(&v4(&keys, &[(3, accs.clone(), data.clone())]), &closed, false), Ok(()), "v1-closed-mode");
        assert_eq!(validate(&v4(&own, &[(3, accs.clone(), data.clone())]), &closed, true), Err(VaultError::NotAllowlisted.into()),
            "governance's own-ProgramData path keeps P10");
        // v1-v4-legacy (reviewer F5): on a layout-4 config, tag 7 stays governance-only at the 7-day lock and keeps P10.
        assert_eq!(validate(&v4(&keys, &[(3, accs.clone(), data.clone())]), &cfg4, false), denied, "v1-v4-legacy");
        let mut closed4 = cfg4.clone();
        closed4[C_ALLOWLIST..C_ALLOWLIST + 32].copy_from_slice(&SYSTEM_PROGRAM);
        assert_eq!(validate(&v4(&keys, &[(3, accs, data)]), &closed4, true), Err(VaultError::NotAllowlisted.into()),
            "v1-v4-legacy keeps P10");
    }

    #[test]
    fn sysvar_ids_match_the_sdk() {
        assert_eq!(SYSVAR_RENT, solana_sdk_ids::sysvar::rent::id().to_bytes());
        assert_eq!(SYSVAR_CLOCK, solana_sdk_ids::sysvar::clock::id().to_bytes());
    }

    /// 1.17 rule 1 (invariant 44): tags 3 and 7 only. Tag 4 (with and without a new authority, the latter making the
    /// program immutable), Close (5), ExtendProgram (6), ExtendProgramChecked (9) and every other tag are refused,
    /// for the governance vault too.
    #[test]
    fn loader_tags_other_than_3_and_7_refused_on_v4_path() {
        let (cfg, keys, accs, data) = hatch_fixture();
        assert_eq!(data, vec![7, 0, 0, 0]);
        assert_eq!(validate(&v4(&keys, &[(3, accs.clone(), data.clone())]), &cfg, true), Ok(()), "tag 7, exact shape");
        let denied: Result<(), ProgramError> = Err(VaultError::LoaderDenied.into());
        let pd = SdkKey::new_from_array(keys[0].0);
        let program = SdkKey::new_from_array([45; 32]);
        let (vault, target) = (SdkKey::new_from_array([22; 32]), SdkKey::new_from_array([41; 32]));
        let as_payload = |ix: solana_instruction::Instruction| {
            let mut ks: Vec<(Pubkey, u8)> = std::vec::Vec::new();
            let mut accs = std::vec::Vec::new();
            for a in &ix.accounts {
                let k = a.pubkey.to_bytes();
                let f = if a.is_writable { F_WRITABLE } else { 0 } | if a.is_signer { F_SIGNER } else { 0 };
                let i = match ks.iter().position(|(x, _)| *x == k) { Some(i) => { ks[i].1 |= f; i } None => { ks.push((k, f)); ks.len() - 1 } };
                accs.push(i as u8);
            }
            ks.push((BPF_LOADER_UPGRADEABLE, 0));
            let prog = (ks.len() - 1) as u8;
            v4(&ks, &[(prog, accs, ix.data)])
        };
        let set_some = bpf_loader_upgradeable::set_upgrade_authority(&program, &vault, Some(&target));
        let set_none = bpf_loader_upgradeable::set_upgrade_authority(&program, &vault, None);
        let close = bpf_loader_upgradeable::close_any(&pd, &vault, Some(&vault), Some(&program));
        let extend = bpf_loader_upgradeable::extend_program(&program, Some(&vault), 4096);
        for (name, ix) in [("tag 4 to a new authority", set_some), ("tag 4 to none", set_none), ("close", close), ("extend", extend)] {
            assert_eq!(validate(&as_payload(ix), &cfg, true), denied, "{name}");
        }
        let mut checked_extend = 9u32.to_le_bytes().to_vec();
        checked_extend.extend_from_slice(&4096u32.to_le_bytes());
        for d in [checked_extend, 0u32.to_le_bytes().to_vec(), 1u32.to_le_bytes().to_vec(), 2u32.to_le_bytes().to_vec(),
                  4u32.to_le_bytes().to_vec(), 5u32.to_le_bytes().to_vec(), 6u32.to_le_bytes().to_vec(), 8u32.to_le_bytes().to_vec(),
                  9u32.to_le_bytes().to_vec(), 10u32.to_le_bytes().to_vec(), vec![7, 0, 0, 0, 0], vec![7, 0, 0], vec![]] {
            // (The target's signer flag cleared: without a valid tag 7 it would trip P6 before the loader rule.)
            let mut nosig = keys.clone();
            nosig[2].1 = 0;
            assert_eq!(validate(&v4(&nosig, &[(3, accs.clone(), d.clone())]), &cfg, true), denied, "data {d:?}");
        }
    }

    /// 1.17 rules 3 and 5: tag 7's exact shape, the loader id never an account, ProgramData and the target only
    /// in their positions, the vault only as the current authority.
    #[test]
    fn tag_7_shape_and_positions_are_exact() {
        let (mut cfg, keys, accs, data) = hatch_fixture();
        // One more allowed program, to try handing things to it.
        cfg[C_ALLOWLIST_COUNT] = 2;
        cfg[C_ALLOWLIST + 32..C_ALLOWLIST + 64].copy_from_slice(&[50; 32]);
        let tag7 = (3u8, accs.clone(), data.clone());
        let mut with_other = keys.clone();
        with_other.push(([50; 32], 0));
        assert_eq!(validate(&v4(&with_other, &[tag7.clone(), (4, vec![1], vec![1])]), &cfg, true), Ok(()), "the vault may sign elsewhere");
        let pos: Result<(), ProgramError> = Err(VaultError::LoaderDenied.into());
        let signer: Result<(), ProgramError> = Err(VaultError::ForbiddenSigner.into());
        assert_eq!(validate(&v4(&with_other, &[tag7.clone(), (4, vec![0], vec![1])]), &cfg, true), pos, "ProgramData to another callee");
        assert_eq!(validate(&v4(&with_other, &[tag7.clone(), (4, vec![3], vec![1])]), &cfg, true), pos, "the loader id as an account");
        let plain = vec![([22; 32], F_SIGNER), (BPF_LOADER_UPGRADEABLE, 0), ([50; 32], 0)];
        assert_eq!(validate(&v4(&plain, &[(2, vec![1, 0], vec![1])]), &cfg, true), pos, "the loader id as an account, no loader instruction");
        assert_eq!(validate(&v4(&with_other, &[tag7.clone(), (4, vec![2], vec![1])]), &cfg, true), signer, "the target's signature to another callee");
        // Shape: flags.
        for (i, f) in [(0, 0), (0, F_WRITABLE | F_SIGNER), (1, 0), (2, 0), (2, F_SIGNER | F_WRITABLE)] {
            let mut k = keys.clone();
            k[i].1 = f;
            assert!(validate(&v4(&k, &[tag7.clone()]), &cfg, true).is_err(), "key {i} flags {f}");
        }
        // Shape: order, count, the vault as the current authority, a target other than the vault.
        for a in [vec![1, 0, 2], vec![0, 2, 1], vec![0, 1], vec![0, 1, 2, 2], vec![0, 1, 1]] {
            assert!(validate(&v4(&keys, &[(3, a.clone(), data.clone())]), &cfg, true).is_err(), "accounts {a:?}");
        }
        let mut other_auth = keys.clone();
        other_auth[1].0 = [46; 32];
        assert!(validate(&v4(&other_auth, &[tag7.clone()]), &cfg, true).is_err(), "current authority not the vault");
        // A legacy v4 config keeps the old rule: governance only, now at any lock (V7; reviewer F5: its Finalize has no 24 h floor).
        let mut short = cfg.clone();
        wr_u32(&mut short, C_TIME_LOCK, GOV_MIN_TIME_LOCK_SECS - 1);
        assert_eq!(validate(&v4(&keys, &[tag7.clone()]), &cfg, false), pos, "v4: not governance");
        assert_eq!(validate(&v4(&keys, &[tag7.clone()]), &short, true), Ok(()), "V7 v4: governance at any lock");
        // Freeze 2 V1-a on a v5 config: tag 7 on a ProgramData other than V6's own passes on any vault, at any lock (the
        // 24 h wait is set at Finalize). On V6's own ProgramData it stays governance-only (any lock since V7).
        let (c5, short5) = (v5cfg(&cfg), v5cfg(&short));
        assert_eq!(validate(&v4(&keys, &[tag7.clone()]), &c5, false), Ok(()), "V1-a: any vault");
        assert_eq!(validate(&v4(&keys, &[tag7.clone()]), &short5, true), Ok(()), "V1-a: any lock");
        let mut own = keys.clone();
        own[0].0 = OWN_PROGRAM_DATA;
        assert_eq!(validate(&v4(&own, &[tag7.clone()]), &c5, false), pos, "V1-a: own ProgramData, not governance");
        assert_eq!(validate(&v4(&own, &[tag7.clone()]), &short5, true), Ok(()), "V7: own ProgramData, governance at any lock");
        assert_eq!(validate(&v4(&own, &[tag7.clone()]), &c5, true), Ok(()), "V1-a: own ProgramData, governance");
        // A signer flag on anything but the vault or a tag 7 target stays refused (P6).
        let mut stray = with_other.clone();
        stray[4].1 = F_SIGNER;
        assert!(validate(&v4(&stray, &[tag7.clone(), (4, vec![1], vec![1])]), &cfg, true).is_err());
        // In an Upgrade the vault is the authority only (position 6), never e.g. the spill account.
        let (ucfg, ukeys, mut uaccs, udata) = fixture();
        assert_eq!(validate(&v4(&ukeys, &[(7, uaccs.clone(), udata.clone())]), &ucfg, true), Ok(()));
        uaccs[3] = 6;
        // (The fixture upgrades this program, so the broken shape is refused first at our own address, P4.)
        assert_eq!(validate(&v4(&ukeys, &[(7, uaccs.clone(), udata.clone())]), &ucfg, true), Err(VaultError::ForbiddenKey.into()), "vault as spill");
        let mut other = ukeys.clone();
        other[1].0 = [45; 32]; // another program the vault controls: the shape rule itself refuses
        assert_eq!(validate(&v4(&other, &[(7, uaccs.clone(), udata.clone())]), &ucfg, true), pos, "vault as spill, other program");
    }

    /// 1.17 rule 6: after execute every ProgramData among the committed keys has as upgrade authority the vault or
    /// the target an approved tag 7 named for it; never none, never anyone else.
    #[test]
    fn programdata_authority_after_execute_is_vault_or_approved_target() {
        let (_, keys, accs, data) = hatch_fixture();
        let p = v4(&keys, &[(3, accs, data)]);
        let view = ExecView::parse(&p).unwrap();
        let pd = |auth: Option<[u8; 32]>| {
            let mut d = vec![3, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0];
            match auth { Some(a) => { d.push(1); d.extend_from_slice(&a); } None => { d.push(0); d.extend_from_slice(&[0; 32]); } }
            d.extend_from_slice(&[0; 16]);
            d
        };
        let ok = |i: usize, d: &[u8]| view.loader_outcome(i, &BPF_LOADER_UPGRADEABLE, d, &[22; 32]);
        let bad: Result<(), ProgramError> = Err(VaultError::LoaderDenied.into());
        assert_eq!(ok(0, &pd(Some([22; 32]))), Ok(()), "still the vault's");
        assert_eq!(ok(0, &pd(Some([41; 32]))), Ok(()), "the approved target");
        assert_eq!(ok(0, &pd(None)), bad, "never none");
        assert_eq!(ok(0, &pd(Some([46; 32]))), bad, "never anyone else");
        // A ProgramData that no tag 7 names may only be the vault's.
        assert_eq!(ok(1, &pd(Some([41; 32]))), bad);
        // Other accounts and owners are not ProgramData.
        assert_eq!(view.loader_outcome(0, &SYSTEM_PROGRAM, &pd(None), &[22; 32]), Ok(()));
        assert_eq!(ok(0, &[2, 0, 0, 0]), Ok(()), "a Program account");
    }

    #[test]
    fn upgrade_buffer_changes_are_rejected() {
        let (cfg, keys, accs, data) = fixture();
        let p = bound_payload(&keys, &[(7, accs.clone(), data.clone())]);
        assert_eq!(validate(&p, &cfg, true), Ok(()));
        let view = ExecView::parse(&p).unwrap();
        let mut buffer = vec![0; 37];
        wr_u32(&mut buffer, 0, 1);
        buffer[4] = 1;
        buffer[5..37].copy_from_slice(&[22; 32]);
        buffer.extend_from_slice(b"approved program bytes");
        let check = |bytes: &[u8], owner: &Pubkey| view.for_each_ix(|ix|
            view.check_upgrade_buffer(&ix, owner, bytes, &[22; 32]));
        assert_eq!(check(&buffer, &BPF_LOADER_UPGRADEABLE), Ok(()));
        let mismatch = Err(VaultError::UpgradeBufferHash.into());
        for offset in 37..buffer.len() {
            let mut changed = buffer.clone(); changed[offset] ^= 1;
            assert_eq!(check(&changed, &BPF_LOADER_UPGRADEABLE), mismatch);
        }
        let mut appended = buffer.clone(); appended.push(0);
        assert_eq!(check(&appended, &BPF_LOADER_UPGRADEABLE), mismatch);
        assert_eq!(check(&buffer[..buffer.len() - 1], &BPF_LOADER_UPGRADEABLE), mismatch);
        let authority = Err(VaultError::UpgradeBufferAuthority.into());
        assert_eq!(check(&buffer, &SYSTEM_PROGRAM), authority);
        for (off, value) in [(0, 2), (4, 0), (5, 99)] {
            let mut wrong = buffer.clone(); wrong[off] = value;
            assert_eq!(check(&wrong, &BPF_LOADER_UPGRADEABLE), authority);
        }
        for len in 0..37 { assert_eq!(check(&buffer[..len], &BPF_LOADER_UPGRADEABLE), authority); }
        // Even a previously finalized legacy upgrade cannot execute after this change.
        let legacy = payload(&keys, &[(7, accs, data)]);
        let old = ExecView::parse(&legacy).unwrap();
        assert_eq!(old.for_each_ix(|ix| old.check_upgrade_buffer(&ix, &BPF_LOADER_UPGRADEABLE, &buffer, &[22; 32])), mismatch);
    }

    #[test]
    fn upgrade_is_rechecked_immediately_before_cpi() {
        use crate::instructions::execute::{check_keys, invoke_view};
        use pinocchio::{AccountView as AccountInfo, entrypoint::deserialize};
        use std::mem::MaybeUninit;
        let (_, keys, accs, data) = fixture();
        let p = bound_payload(&keys, &[(7, accs, data)]);
        let view = ExecView::parse(&p).unwrap();
        // Standard Solana entrypoint serialization, with aligned backing storage
        // kept alive until all AccountInfos and their borrows have been dropped.
        let mut serialized = (keys.len() as u64).to_le_bytes().to_vec();
        for (i, (key, flags)) in keys.iter().enumerate() {
            serialized.extend_from_slice(&[255, 0, flags & F_WRITABLE, 0, 0, 0, 0, 0]);
            serialized.extend_from_slice(key);
            serialized.extend_from_slice(&BPF_LOADER_UPGRADEABLE);
            serialized.extend_from_slice(&1u64.to_le_bytes());
            let mut bytes = Vec::new();
            if i == 2 {
                bytes.extend_from_slice(&1u32.to_le_bytes()); bytes.push(1);
                bytes.extend_from_slice(&[22; 32]); bytes.extend_from_slice(b"approved program bytes");
            }
            serialized.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            serialized.extend_from_slice(&bytes);
            serialized.resize(serialized.len() + 10_240, 0);
            while serialized.len() % 8 != 0 { serialized.push(0); }
            serialized.extend_from_slice(&0u64.to_le_bytes());
        }
        serialized.extend_from_slice(&0u64.to_le_bytes());
        serialized.extend_from_slice(&crate::ID);
        let mut storage = vec![0u64; (serialized.len() + 7) / 8];
        let mut slots: [MaybeUninit<AccountInfo>; 8] = std::array::from_fn(|_| MaybeUninit::uninit());
        let accounts = unsafe {
            std::ptr::copy_nonoverlapping(serialized.as_ptr(), storage.as_mut_ptr().cast::<u8>(), serialized.len());
            let (_, n, _) = deserialize::<8>(storage.as_mut_ptr().cast(), &mut slots);
            assert_eq!(n, 8);
            slots.map(|a| a.assume_init())
        };
        assert_eq!(check_keys(&view, &accounts, &[22; 32]), Ok(()));
        // Model a preceding CPI changing the buffer after preflight succeeded.
        accounts[2].try_borrow_mut().unwrap()[37] ^= 1;
        let mismatch = Err(VaultError::UpgradeBufferHash.into());
        assert_eq!(invoke_view(&view, &accounts, &[]), mismatch);
        assert_eq!(check_keys(&view, &accounts, &[22; 32]), mismatch);
    }

    /// Real AccountInfos (entrypoint serialization) for (key, owner, lamports, data, writable); the storage is returned
    /// with them and must outlive them.
    fn infos<const N: usize>(accs: &[([u8; 32], [u8; 32], u64, Vec<u8>, bool)]) -> (Vec<u64>, [pinocchio::AccountView; N]) {
        use pinocchio::{AccountView as AccountInfo, entrypoint::deserialize};
        use std::mem::MaybeUninit;
        assert_eq!(accs.len(), N);
        let mut ser = (N as u64).to_le_bytes().to_vec();
        for (key, owner, lamports, data, w) in accs {
            ser.extend_from_slice(&[255, 0, *w as u8, 0, 0, 0, 0, 0]);
            ser.extend_from_slice(key);
            ser.extend_from_slice(owner);
            ser.extend_from_slice(&lamports.to_le_bytes());
            ser.extend_from_slice(&(data.len() as u64).to_le_bytes());
            ser.extend_from_slice(data);
            ser.resize(ser.len() + 10_240, 0);
            while ser.len() % 8 != 0 { ser.push(0); }
            ser.extend_from_slice(&0u64.to_le_bytes());
        }
        ser.extend_from_slice(&0u64.to_le_bytes());
        ser.extend_from_slice(&crate::ID);
        let mut storage = vec![0u64; (ser.len() + 7) / 8];
        let mut slots: [MaybeUninit<AccountInfo>; N] = std::array::from_fn(|_| MaybeUninit::uninit());
        let a = unsafe {
            std::ptr::copy_nonoverlapping(ser.as_ptr(), storage.as_mut_ptr().cast::<u8>(), ser.len());
            let (_, n, _) = deserialize::<N>(storage.as_mut_ptr().cast(), &mut slots);
            assert_eq!(n, N);
            slots.map(|x| x.assume_init())
        };
        (storage, a)
    }
    /// A Token-2022 mint: mint authority, supply, freeze authority (None = zero key), extensions as (type, value).
    fn t22_mint(auth: Option<[u8; 32]>, supply: u64, freeze: Option<[u8; 32]>, exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut d = vec![0u8; 82];
        if let Some(k) = auth { d[0] = 1; d[4..36].copy_from_slice(&k); }
        d[36..44].copy_from_slice(&supply.to_le_bytes());
        d[44] = 6;
        d[45] = 1;
        if let Some(k) = freeze { d[46] = 1; d[50..82].copy_from_slice(&k); }
        if !exts.is_empty() {
            d.resize(165, 0);
            d.push(1);
            for (t, v) in exts { d.extend(t.to_le_bytes()); d.extend((v.len() as u16).to_le_bytes()); d.extend(v); }
        }
        d
    }

    /// Audit r5 (reviewers): a mint closed between steps, or no longer a mint there, loses the "another
    /// key's before" exemptions, so its re-created successor at the same address may not bring a new foreign freeze
    /// authority or fixed hook; without the close the old exemption stands (the known one-bit residual).
    #[test]
    fn a_recreated_mint_has_no_exemptions_of_the_old_one() {
        use crate::instructions::execute::{lower_supply, post_check, snapshot};
        let (vault, mint, t22) = ([22u8; 32], [40u8; 32], TOKEN_2022_PROGRAM);
        let (f1, f2) = ([41u8; 32], [42u8; 32]);
        let old = t22_mint(Some(vault), 0, Some(f1), &[]);
        let new = t22_mint(Some(vault), 0, Some(f2), &[]);
        let tl = |d: &Vec<u8>| (mint, t22, 1_000_000u64, d.clone(), true);
        let refused = Err(VaultError::TokenAuthorityChanged.into());
        // the hook: a fixed hook before, a different fixed hook after
        let hook = |prog: u8| t22_mint(Some(vault), 0, None, &[(14, [vec![0; 32], vec![prog; 32]].concat())]);
        // and (audit r6, reviewers program M) the vault's own hook authority before, a fixed hook after
        let vault_hook = t22_mint(Some(vault), 0, None, &[(14, [vault.to_vec(), vec![1; 32]].concat())]);
        for (before, after) in [(old.clone(), new.clone()), (hook(1), hook(2)), (vault_hook, hook(2))] {
            let (_s0, [a0]) = infos::<1>(&[tl(&before)]);
            let pre = snapshot(&a0, &vault).unwrap();
            let (_s1, [a1]) = infos::<1>(&[tl(&after)]);
            assert_eq!(post_check(&a1, pre, &vault, true), Ok(()), "no close: the old exemption stands");
            // between steps: closed (no lamports, system-owned), or not a mint at all
            let (_s2, [closed]) = infos::<1>(&[(mint, [0u8; 32], 0, vec![], true)]);
            let (_s3, [other]) = infos::<1>(&[(mint, t22, 1_000_000, vec![0u8; 165], true)]);
            for gap in [&closed, &other] {
                let mut p = pre;
                lower_supply(gap, &mut p, &vault).unwrap();
                assert_eq!(post_check(&a1, p, &vault, true), refused, "re-created");
            }
        }
    }

    /// Audit r7 (reviewer L, a regression of the r6 fix): the vault's hook authority is not handed on by a close and
    /// re-create either (the r6 fix had cleared the bit that forbids it).
    #[test]
    fn hook_authority_not_handed_on_by_a_recreate() {
        use crate::instructions::execute::{lower_supply, post_check, snapshot};
        let (vault, mint, other, thief) = ([22u8; 32], [40u8; 32], [45u8; 32], [43u8; 32]);
        let m = |hook_auth: [u8; 32], prog: u8| (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(other), 0, None, &[(14, [hook_auth.to_vec(), vec![prog; 32]].concat())]), true);
        let (_s0, [a0]) = infos::<1>(&[m(vault, 1)]);
        let pre = snapshot(&a0, &vault).unwrap();
        let (_s1, [a1]) = infos::<1>(&[m(thief, 2)]);
        let refused = Err(VaultError::TokenAuthorityChanged.into());
        assert_eq!(post_check(&a1, pre, &vault, true), refused, "no close");
        let (_s2, [closed]) = infos::<1>(&[(mint, [0u8; 32], 0, vec![], true)]);
        let mut p = pre;
        lower_supply(&closed, &mut p, &vault).unwrap();
        assert_eq!(post_check(&a1, p, &vault, true), refused, "closed and re-created");
        let (_s3, [a3]) = infos::<1>(&[m(vault, 2)]);
        assert_eq!(post_check(&a3, p, &vault, true), Ok(()), "the vault keeps it");
    }

    /// Audit r7 (reviewer program L2): a mint whose supply rose may not end with another key's mint authority unless it had
    /// one before (one step: made with the vault as authority, minted, handed on).
    #[test]
    fn minted_mint_authority_rules() {
        use crate::instructions::execute::{lower_supply, post_check, snapshot};
        let (vault, mint, thief) = ([22u8; 32], [40u8; 32], [43u8; 32]);
        let m = |auth: [u8; 32], supply: u64| (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(auth), supply, None, &[]), true);
        let (_su, [uninit]) = infos::<1>(&[(mint, TOKEN_2022_PROGRAM, 1_000_000, vec![0u8; 82], true)]);
        let mut fresh = snapshot(&uninit, &vault).unwrap();
        lower_supply(&uninit, &mut fresh, &vault).unwrap();
        let (_s0, [theirs]) = infos::<1>(&[m(thief, 0)]);
        let before_theirs = snapshot(&theirs, &vault).unwrap();
        // Audit r8 (reviewer M, reviewers L): a mint made in the step under another key's authority and minted (a pool's
        // own LP mint, minted to the vault) passes; the vault's own mint authority at the start is still never handed on.
        let (_sv, [ours]) = infos::<1>(&[m(vault, 0)]);
        let before_ours = snapshot(&ours, &vault).unwrap();
        for (pre, auth, supply, want) in [
            (fresh, thief, 1_000, Ok(())),
            (before_ours, thief, 1_000, Err(VaultError::TokenAuthorityChanged.into())),
            (before_ours, thief, 0, Err(VaultError::TokenAuthorityChanged.into())),
            (fresh, thief, 0, Ok(())), // nothing minted
            (fresh, vault, 1_000, Ok(())),
            (before_theirs, thief, 1_000, Ok(())), // a third party's mint, as before
        ] {
            let (_s1, [a1]) = infos::<1>(&[m(auth, supply)]);
            assert_eq!(post_check(&a1, pre, &vault, true), want, "auth {} supply {supply}", auth[0]);
        }
    }

    /// Audit r9 (reviewers; corrects r8): a step to another program that carries a signer may not also
    /// carry a Token-2022 mint with confidential transfer fees whose transfer-fee WITHDRAW authority is that signer.
    /// A token step, another withdraw authority, a mint without either extension, or no signer in the step passes.
    #[test]
    fn confidential_fee_withdrawal_needs_no_other_program() {
        use crate::instructions::execute::no_confidential_fee_withdrawal;
        let (vault, mint, other, prog) = ([22u8; 32], [40u8; 32], [45u8; 32], [60u8; 32]);
        // TransferFeeConfig: config authority 32, withdraw authority 32, withheld 8, two fees 18 + 18
        let fee = |w: [u8; 32]| (1u16, [other.to_vec(), w.to_vec(), vec![0u8; 44]].concat());
        let conf = (16u16, [other.to_vec(), vec![7u8; 32], vec![0u8; 65]].concat());
        let run = |exts: &[(u16, Vec<u8>)], step_prog: [u8; 32], vault_signs: bool| {
            let keys = vec![(vault, F_WRITABLE | if vault_signs { F_SIGNER } else { 0 }), (mint, F_WRITABLE), (step_prog, 0)];
            let p = bound_payload(&keys, &[(2, vec![0, 1], vec![1])]);
            let view = ExecView::parse(&p).unwrap();
            let (_s, a) = infos::<3>(&[(vault, [0; 32], 1, vec![], true), (mint, TOKEN_2022_PROGRAM, 1, t22_mint(Some(other), 0, None, exts), false), (step_prog, [2; 32], 1, vec![], false)]);
            view.for_each_ix(|ix| no_confidential_fee_withdrawal(&view, &ix, &a))
        };
        let refused = Err(VaultError::ConfidentialUnsupported.into());
        assert_eq!(run(&[fee(vault), conf.clone()], prog, true), refused);
        assert_eq!(run(&[fee(vault), conf.clone()], TOKEN_2022_PROGRAM, true), Ok(()), "a token step");
        assert_eq!(run(&[fee(vault), conf.clone()], crate::state::ASSOCIATED_TOKEN_PROGRAM, true), Ok(()), "an ATA create (audit r10)");
        assert_eq!(run(&[fee(vault), conf.clone()], prog, false), Ok(()), "the vault does not sign this step");
        assert_eq!(run(&[fee(other), conf.clone()], prog, true), Ok(()), "another withdraw authority");
        assert_eq!(run(&[fee(vault)], prog, true), Ok(()), "no confidential fees");
        assert_eq!(run(&[(16, [vault.to_vec(), vec![7u8; 32], vec![0u8; 65]].concat())], prog, true), Ok(()), "type 16 authority only: not a withdraw power");
    }

    /// Audit r8 (reviewer program M), widened by owner 11-22 item 10: where the vault held the hook authority at the start, the
    /// hook program stays the start one (giving up the authority keeps it); another program is refused whether the hook
    /// is then fixed or still the vault's (this test allowed the latter before item 10).
    #[test]
    fn fixed_hook_keeps_the_start_program() {
        use crate::instructions::execute::{check_hooks, snapshot_hooks};
        let (vault, mint, other) = ([22u8; 32], [40u8; 32], [45u8; 32]);
        let m = |hook_auth: [u8; 32], prog: u8| (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(other), 0, None, &[(14, [hook_auth.to_vec(), vec![prog; 32]].concat())]), true);
        let (_s0, [a0]) = infos::<1>(&[m(vault, 1)]);
        let start = snapshot_hooks(1, core::slice::from_ref(&a0), &vault).unwrap();
        assert_eq!(start.len(), 1);
        let refused = Err(VaultError::TokenAuthorityChanged.into());
        for (auth, prog, want) in [([0u8; 32], 1, Ok(())), ([0u8; 32], 2, refused.clone()), (vault, 2, refused.clone()), (vault, 1, Ok(()))] {
            let (_s1, [a1]) = infos::<1>(&[m(auth, prog)]);
            let mut hooks = start.clone();
            assert_eq!(check_hooks(1, core::slice::from_ref(&a1), &mut hooks, &vault), want, "auth {} prog {prog}", auth[0]);
        }
        // another key's hook authority at the start: nothing pinned, its own changes are not the vault's
        let (_s2, [theirs]) = infos::<1>(&[m(other, 1)]);
        let mut hooks = snapshot_hooks(1, core::slice::from_ref(&theirs), &vault).unwrap();
        assert_eq!(hooks[0].2, None);
        let (_s5, [theirs2]) = infos::<1>(&[m(other, 2)]);
        assert_eq!(check_hooks(1, core::slice::from_ref(&theirs2), &mut hooks, &vault), Ok(()));
        // audit r9 (reviewer L, reviewer M, reviewer L): a hook already fixed at the start keeps its program too
        let (_s3, [fixed]) = infos::<1>(&[m([0u8; 32], 1)]);
        let mut hooks = snapshot_hooks(1, core::slice::from_ref(&fixed), &vault).unwrap();
        assert_eq!(hooks.len(), 1);
        let (_s4, [swapped]) = infos::<1>(&[m([0u8; 32], 2)]);
        assert_eq!(check_hooks(1, core::slice::from_ref(&swapped), &mut hooks, &vault), refused.clone());
    }

    /// owner 11-22 item 10: the vault never changes a transfer-hook program, at any step boundary. A mint created with the
    /// vault as hook authority (any program) passes and is pinned from then on; an authority handed to the vault together
    /// with a new program is a change; a program changed and changed back is refused at the boundary between; a pinned
    /// address re-created without its hook is refused; a step where the mint is closed is skipped.
    #[test]
    fn hook_program_never_changes() {
        use crate::instructions::execute::{check_hooks, snapshot_hooks};
        let (vault, mint, other) = ([22u8; 32], [40u8; 32], [45u8; 32]);
        let refused = Err(VaultError::TokenAuthorityChanged.into());
        let m = |hook_auth: [u8; 32], prog: u8| (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(other), 0, None, &[(14, [hook_auth.to_vec(), vec![prog; 32]].concat())]), true);
        let bare = (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(other), 0, None, &[]), true);
        let gone = (mint, [0u8; 32], 0u64, vec![], true);
        let uninit = (mint, [0u8; 32], 0u64, vec![], true);
        // run the boundaries in order from the start state; the result of the last one
        let run = |start: ([u8; 32], [u8; 32], u64, Vec<u8>, bool), steps: Vec<([u8; 32], [u8; 32], u64, Vec<u8>, bool)>| {
            let (_s, [a0]) = infos::<1>(&[start]);
            let mut hooks = snapshot_hooks(1, core::slice::from_ref(&a0), &vault).unwrap();
            let mut r = Ok(());
            for st in steps {
                let (_s1, [a]) = infos::<1>(&[st]);
                r = check_hooks(1, core::slice::from_ref(&a), &mut hooks, &vault);
                if r.is_err() { break; }
            }
            r
        };
        assert_eq!(run(uninit.clone(), vec![m(vault, 7)]), Ok(()), "created with a hook");
        assert_eq!(run(uninit.clone(), vec![m(vault, 7), m(vault, 8)]), refused.clone(), "then changed");
        assert_eq!(run(uninit.clone(), vec![m(vault, 7), m([0u8; 32], 7)]), Ok(()), "then given up, the program kept");
        assert_eq!(run(m(other, 1), vec![m(vault, 2)]), refused.clone(), "handed to the vault with a new program");
        assert_eq!(run(m(other, 1), vec![m(vault, 1), m(vault, 2)]), refused.clone(), "handed to the vault, then changed");
        assert_eq!(run(m(other, 1), vec![m(vault, 1)]), Ok(()), "handed to the vault, the program kept");
        assert_eq!(run(m(vault, 1), vec![m(vault, 2), m(vault, 1)]), refused.clone(), "changed and changed back");
        assert_eq!(run(m(vault, 1), vec![gone.clone(), m(vault, 1)]), Ok(()), "closed between steps, re-created with the same program");
        assert_eq!(run(m(vault, 1), vec![gone.clone(), m(vault, 2)]), refused.clone(), "closed, re-created with another program");
        assert_eq!(run(m(vault, 1), vec![gone.clone(), bare]), refused.clone(), "re-created without its hook");
        // audit r21 (reviewer L, reviewer F3): a program of none is pinned like any other
        assert_eq!(run(m(vault, 0), vec![m(vault, 0)]), Ok(()), "none kept");
        assert_eq!(run(m(vault, 0), vec![m(vault, 3)]), refused.clone(), "none, the vault's authority: gains a program");
        assert_eq!(run(m(other, 0), vec![m(vault, 3)]), refused.clone(), "none, handed to the vault with a program");
        assert_eq!(run(m([0u8; 32], 0), vec![gone.clone(), m(vault, 3)]), refused.clone(), "none fixed, closed, re-created with a program");
        // audit r21 (reviewer F3, reviewer F3), fail-closed and documented: a re-created mint is held to the old address's program
        assert_eq!(run(m(other, 1), vec![gone, m(vault, 2)]), refused.clone(), "another key's hook, closed, re-created as the vault's");
    }

    /// owner 11-22 item 16: no transfer fee above 10% (1,000 bps, older or newer) on a mint made in this execute or whose
    /// transfer-fee config authority the vault holds; the config authority the vault gains is not handed on later.
    #[test]
    fn transfer_fee_capped_at_ten_percent() {
        use crate::instructions::execute::{lower_supply, post_check, snapshot};
        let (vault, mint, other) = ([22u8; 32], [40u8; 32], [45u8; 32]);
        // TransferFeeConfig: config authority, withdraw authority, withheld, older {epoch, max, bps}, newer {epoch, max, bps}
        let fee = |cfg: [u8; 32], older: u16, newer: u16| {
            let mut v = [cfg.to_vec(), other.to_vec(), vec![0u8; 44]].concat();
            v[88..90].copy_from_slice(&older.to_le_bytes());
            v[106..108].copy_from_slice(&newer.to_le_bytes());
            (1u16, v)
        };
        let m = |cfg: [u8; 32], older: u16, newer: u16| (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(other), 0, None, &[fee(cfg, older, newer)]), true);
        let capped = Err(VaultError::UnsafeMint.into());
        let (_su, [uninit]) = infos::<1>(&[(mint, [0u8; 32], 0, vec![], true)]);
        let new_mint = snapshot(&uninit, &vault).unwrap();
        let (_so, [theirs]) = infos::<1>(&[m(other, 5_000, 5_000)]);
        let theirs_pre = snapshot(&theirs, &vault).unwrap();
        let (_sv, [ours]) = infos::<1>(&[m(vault, 100, 100)]);
        let ours_pre = snapshot(&ours, &vault).unwrap();
        for (pre, after, want, what) in [
            (new_mint, m(other, 1_000, 1_000), Ok(()), "made here at 10%"),
            (new_mint, m(other, 0, 1_001), capped.clone(), "made here, newer above 10%"),
            (new_mint, m(other, 1_001, 0), capped.clone(), "made here, older above 10%"),
            (theirs_pre, m(other, 5_000, 5_000), Ok(()), "another key's mint, as it was"),
            // inherited above 10% (lead review of 400999f): kept as it was; a rise is check_fees' (next test)
            (theirs_pre, m(vault, 5_000, 5_000), Ok(()), "its config authority now the vault's, fee as it was"),
            (ours_pre, m(vault, 100, 1_001), capped.clone(), "the vault's config authority"),
            (ours_pre, m([0u8; 32], 100, 1_001), capped.clone(), "the vault's at the start, given up"),
            (ours_pre, m(vault, 1_000, 1_000), Ok(()), "the vault's, at 10%"),
        ] {
            let (_s1, [a1]) = infos::<1>(&[after]);
            assert_eq!(post_check(&a1, pre, &vault, true), want, "{what}");
        }
        // a config authority the vault gains at a step boundary is not handed to another key later; given up, fine
        let mut pre = theirs_pre;
        let (_s2, [gained]) = infos::<1>(&[m(vault, 0, 0)]);
        lower_supply(&gained, &mut pre, &vault).unwrap();
        let (_s3, [handed]) = infos::<1>(&[m([46u8; 32], 0, 0)]);
        assert_eq!(post_check(&handed, pre, &vault, true), Err(VaultError::TokenAuthorityChanged.into()));
        let (_s4, [given_up]) = infos::<1>(&[m([0u8; 32], 0, 0)]);
        assert_eq!(post_check(&given_up, pre, &vault, true), Ok(()));
    }

    /// owner 11-22 item 16 (lead review of 400999f): a fee above 10% a mint already had at the start may stay or be lowered,
    /// never raised; a mint closed at a step boundary and re-created is held to 10%.
    #[test]
    fn inherited_fee_may_stay_or_fall_never_rise() {
        use crate::instructions::execute::{check_fees, lower_supply, post_check, snapshot, snapshot_fees, Pre};
        let (vault, mint, other) = ([22u8; 32], [40u8; 32], [45u8; 32]);
        let m = |cfg: [u8; 32], older: u16, newer: u16| {
            let mut v = [cfg.to_vec(), vec![0u8; 32], vec![0u8; 44]].concat();
            v[88..90].copy_from_slice(&older.to_le_bytes());
            v[106..108].copy_from_slice(&newer.to_le_bytes());
            (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(other), 0, None, &[(1u16, v)]), true)
        };
        // one step: the post-check and supply record at the boundary, then check_fees, as every execute path runs them
        let run = |start: ([u8; 32], [u8; 32], u64, Vec<u8>, bool), steps: Vec<([u8; 32], [u8; 32], u64, Vec<u8>, bool)>| {
            let (_s0, [a0]) = infos::<1>(&[start]);
            let mut pre = [0 as Pre; crate::state::MAX_KEYS];
            pre[0] = snapshot(&a0, &vault).unwrap();
            let fees = snapshot_fees(1, std::slice::from_ref(&a0)).unwrap();
            for after in steps {
                let (_s1, [a1]) = infos::<1>(&[after]);
                post_check(&a1, pre[0], &vault, true)?;
                lower_supply(&a1, &mut pre[0], &vault)?;
                check_fees(&fees, std::slice::from_ref(&a1), &pre)?;
            }
            Ok::<(), ProgramError>(())
        };
        let capped = Err(VaultError::UnsafeMint.into());
        let gone = (mint, [0u8; 32], 0u64, vec![], true);
        for (start, steps, want, what) in [
            (m(vault, 5_000, 5_000), vec![m(vault, 5_000, 500)], Ok(()), "inherited 50%, lowered to 5%"),
            (m(vault, 5_000, 5_000), vec![m(vault, 5_000, 5_000)], Ok(()), "inherited 50%, as it was"),
            (m(vault, 5_000, 5_000), vec![m(vault, 5_000, 6_000)], capped.clone(), "inherited 50%, newer raised to 60%"),
            (m(vault, 5_000, 5_000), vec![m(vault, 6_000, 500)], capped.clone(), "inherited 50%, older raised to 60%"),
            (m(vault, 0, 5_000), vec![m(vault, 5_000, 500)], Ok(()), "the start's newer became the older (its epoch arrived)"),
            (m(vault, 0, 5_000), vec![m(vault, 5_000, 6_000)], capped.clone(), "newer above 10% only, raised"),
            (m(vault, 5_000, 500), vec![m(vault, 5_000, 400)], Ok(()), "older above 10%, newer lowered further"),
            (m(vault, 5_000, 500), vec![m(vault, 5_000, 1_001)], capped.clone(), "older above 10%, newer raised above 10%"),
            (m(vault, 1_000, 1_000), vec![m(vault, 1_000, 1_001)], capped.clone(), "10% raised to 10.01%"),
            (m(other, 5_000, 5_000), vec![m(other, 9_000, 9_000)], Ok(()), "another key's mint and config authority"),
            (m(vault, 5_000, 5_000), vec![m([0u8; 32], 5_000, 6_000)], capped.clone(), "the vault's at the start, given up, raised"),
            (m(other, 5_000, 5_000), vec![m(vault, 5_000, 5_000), m([0u8; 32], 5_000, 6_000)], capped.clone(), "gained at a boundary, given up, raised"),
            (m(vault, 5_000, 5_000), vec![gone, m(vault, 5_000, 5_000)], capped.clone(), "closed at a boundary, re-created at 50%"),
        ] {
            assert_eq!(run(start, steps), want, "{what}");
        }
    }

    /// Audit r21 (reviewer F2, reviewer L, reviewer): an inherited fee above 10% may not raise its maximum fee either, the older
    /// against the start's older or newer (each pair whole), the newer against the start's newer.
    #[test]
    fn inherited_fee_maximum_never_rises() {
        use crate::instructions::execute::{check_fees, lower_supply, snapshot, snapshot_fees, Pre};
        let (vault, mint) = ([22u8; 32], [40u8; 32]);
        let m = |(ob, om): (u16, u64), (nb, nm): (u16, u64)| {
            let mut v = [vault.to_vec(), vec![0u8; 32], vec![0u8; 44]].concat();
            v[80..88].copy_from_slice(&om.to_le_bytes());
            v[88..90].copy_from_slice(&ob.to_le_bytes());
            v[98..106].copy_from_slice(&nm.to_le_bytes());
            v[106..108].copy_from_slice(&nb.to_le_bytes());
            (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(vault), 0, None, &[(1u16, v)]), true)
        };
        let run = |start, after| {
            let (_s0, [a0]) = infos::<1>(&[start]);
            let mut pre = [0 as Pre; crate::state::MAX_KEYS];
            pre[0] = snapshot(&a0, &vault).unwrap();
            let fees = snapshot_fees(1, std::slice::from_ref(&a0)).unwrap();
            let (_s1, [a1]) = infos::<1>(&[after]);
            lower_supply(&a1, &mut pre[0], &vault)?;
            check_fees(&fees, std::slice::from_ref(&a1), &pre)
        };
        let capped = Err(VaultError::UnsafeMint.into());
        for (start, after, want, what) in [
            (m((5_000, 100), (5_000, 100)), m((5_000, 100), (5_000, 100)), Ok(()), "as it was"),
            (m((5_000, 100), (5_000, 100)), m((5_000, 99), (5_000, 50)), Ok(()), "both maxima lowered"),
            (m((5_000, 100), (5_000, 100)), m((5_000, 100), (5_000, 101)), capped.clone(), "the newer's maximum raised"),
            (m((5_000, 100), (5_000, 100)), m((5_000, u64::MAX), (5_000, 100)), capped.clone(), "the older's maximum raised"),
            (m((5_000, 100), (5_000, 100)), m((5_000, 100), (1_000, u64::MAX)), Ok(()), "the newer at 10%, any maximum"),
            (m((0, 0), (5_000, 100)), m((5_000, 100), (500, 7)), Ok(()), "the start's newer became the older"),
            (m((5_000, 100), (500, 900)), m((5_000, 900), (500, 900)), capped.clone(), "the older's bps with the newer's maximum"),
            (m((5_000, 100), (2_000, 900)), m((2_000, 900), (2_000, 900)), Ok(()), "the start's newer, whole, as the older"),
        ] {
            assert_eq!(run(start, after), want, "{what}");
        }
    }

    /// owner 11-22 F1 (replaces item 27): with confidential transfers (extension 4) on a mint whose mint authority and
    /// permanent delegate are both the vault's (now, at the start or at an earlier step boundary), a step to a program
    /// other than a token program may not name the mint, writable or not, changed or not. Token-program steps may, and
    /// post_check no longer refuses such a mint.
    #[test]
    fn confidential_mint_named_only_by_token_steps() {
        use crate::instructions::execute::{check_confidential, lower_supply, post_check, snapshot, Pre};
        let (vault, mint, other, prog) = ([22u8; 32], [40u8; 32], [45u8; 32], [60u8; 32]);
        let conf = (4u16, vec![0u8; 65]);
        let m = |auth: Option<[u8; 32]>, pd: [u8; 32], c: bool| {
            let mut exts = vec![(12u16, pd.to_vec())];
            if c { exts.push(conf.clone()); }
            (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(auth, 0, None, &exts), true)
        };
        let refused = Err(VaultError::ConfidentialUnsupported.into());
        let pre_of = |a: ([u8; 32], [u8; 32], u64, Vec<u8>, bool)| { let (_s, [x]) = infos::<1>(&[a]); snapshot(&x, &vault).unwrap() };
        // one step of `p` naming the mint (key 1, writable or not) after which the mint is `after`; `pre` its latch
        let step_data = |p: [u8; 32], data: Vec<u8>, flag: u8, pre: Pre, after: ([u8; 32], [u8; 32], u64, Vec<u8>, bool)| {
            let keys = vec![(vault, F_WRITABLE | F_SIGNER), (mint, flag), (p, 0)];
            let pl = bound_payload(&keys, &[(2, vec![1, 0], data)]);
            let view = ExecView::parse(&pl).unwrap();
            let (_s, ai) = infos::<3>(&[(vault, [0u8; 32], 1_000_000, vec![], true), after, (p, [0u8; 32], 1, vec![], false)]);
            let mut pres = [0 as Pre; MAX_KEYS];
            pres[1] = pre;
            let mut r = Ok(());
            view.for_each_ix(|ix| { r = check_confidential(&view, &ix, &ai, &pres, &vault); Ok(()) }).unwrap();
            r
        };
        let step = |p: [u8; 32], flag: u8, pre: Pre, after: ([u8; 32], [u8; 32], u64, Vec<u8>, bool)| step_data(p, vec![0], flag, pre, after);
        let both = pre_of(m(Some(vault), vault, true));
        // owner 11-22: the Associated Token program's Create ([] or [0]) and CreateIdempotent ([1]) may name it; its
        // RecoverNested ([2]), any other data, and the same data to another program may not.
        let ata = crate::state::ASSOCIATED_TOKEN_PROGRAM;
        for (p, data, want, what) in [
            (ata, vec![], Ok(()), "ATA Create, empty data"),
            (ata, vec![0u8], Ok(()), "ATA Create [0]"),
            (ata, vec![1u8], Ok(()), "ATA CreateIdempotent [1]"),
            (ata, vec![2u8], refused.clone(), "ATA RecoverNested [2]"),
            (ata, vec![3u8], refused.clone(), "ATA, an unknown tag"),
            (ata, vec![1u8, 0], refused.clone(), "ATA, [1] with a trailing byte"),
            (prog, vec![], refused.clone(), "another program, empty data"),
            (prog, vec![1u8], refused.clone(), "another program, [1]"),
        ] {
            for flag in [F_WRITABLE, 0] {
                assert_eq!(step_data(p, data.clone(), flag, both, m(Some(vault), vault, true)), want, "{what}");
            }
        }
        let none = pre_of(m(Some(other), [0u8; 32], true));
        let auth_only = pre_of(m(Some(vault), [0u8; 32], true));
        let pd_only = pre_of(m(Some(other), vault, true));
        for (p, pre, after, want, what) in [
            (prog, both, m(Some(vault), vault, true), refused.clone(), "both, now and before"),
            (TOKEN_2022_PROGRAM, both, m(Some(vault), vault, true), Ok(()), "a token-program step"),
            (TOKEN_PROGRAM, both, m(Some(vault), vault, true), Ok(()), "a classic token-program step"),
            (prog, both, m(Some(vault), vault, false), Ok(()), "no confidential transfers"),
            (prog, auth_only, m(Some(vault), [0u8; 32], true), Ok(()), "mint authority only"),
            (prog, pd_only, m(Some(other), vault, true), Ok(()), "permanent delegate only"),
            (prog, auth_only, m(None, vault, true), refused.clone(), "mint authority before, the delegate now"),
            (prog, pd_only, m(Some(vault), [0u8; 32], true), refused.clone(), "the delegate before, mint authority now"),
            (prog, none, m(Some(vault), vault, true), refused.clone(), "both now"),
            (prog, both, m(None, [0u8; 32], true), refused.clone(), "both before, given up now"),
            (prog, both, ([40u8; 32], [0u8; 32], 0, vec![], true), Ok(()), "closed"),
        ] {
            assert_eq!(step(p, F_WRITABLE, pre, after), want, "{what}");
        }
        assert_eq!(step(prog, 0, 0, m(Some(vault), vault, true)), refused.clone(), "read-only: no latch, the mint now");
        assert_eq!(step(prog, 0, 0, m(Some(other), vault, true)), Ok(()), "read-only, the delegate only");
        let (_s0, [a0]) = infos::<1>(&[m(Some(vault), vault, true)]);
        assert_eq!(post_check(&a0, both, &vault, true), Ok(()), "post_check no longer refuses it");
        // Audit r21 (reviewer M): the powers held at two different step boundaries are both latched by lower_supply
        let mut pre = none;
        let (_s2, [a2]) = infos::<1>(&[m(Some(vault), [0u8; 32], true)]);
        lower_supply(&a2, &mut pre, &vault).unwrap();
        let (_s3, [a3]) = infos::<1>(&[m(None, vault, true)]);
        lower_supply(&a3, &mut pre, &vault).unwrap();
        assert_ne!(pre & 1 << 12, 0, "the delegate latched");
        assert_eq!(step(prog, F_WRITABLE, pre, m(None, [0u8; 32], true)), refused.clone(), "both latched, neither now");
        // and the latched delegate may not then be handed to another key
        assert_eq!(post_check(&a3, pre, &vault, true), Ok(()));
        let (_s4, [a4]) = infos::<1>(&[m(None, other, true)]);
        assert_eq!(post_check(&a4, pre, &vault, true), Err(VaultError::TokenAuthorityChanged.into()), "the latched delegate handed on");
    }

    /// owner 11-22 item 20 (dust): SOL above rent on a vault token account or mint may leave it on a close or
    /// WithdrawExcessLamports to the vault, when every step naming the account is a token step of the allowed kinds.
    #[test]
    fn dust_leaves_only_to_the_vault() {
        use crate::instructions::execute::{dust_to_vault, holding, loss};
        let (vault, acct, mint, thief, prog) = ([22u8; 32], [41u8; 32], [40u8; 32], [43u8; 32], [60u8; 32]);
        let tp = TOKEN_PROGRAM;
        let rent = crate::compat::Rent { lamports_per_byte_year: 3480, exemption_threshold: 2.0, burn_percent: 50 };
        let mut ta = vec![0u8; 165];
        ta[0..32].copy_from_slice(&mint);
        ta[32..64].copy_from_slice(&vault);
        ta[108] = 1;
        let (_sh, [ah]) = infos::<1>(&[(acct, tp, rent.minimum_balance(165), ta.clone(), true)]);
        let held = holding(&ah, &vault, &[]).unwrap().unwrap();
        let dust = |accs: Vec<u8>, data: Vec<u8>, p: [u8; 32], h: &crate::instructions::execute::Held| {
            let keys = vec![(vault, F_WRITABLE | F_SIGNER), (acct, F_WRITABLE), (thief, F_WRITABLE), (p, 0)];
            let pl = bound_payload(&keys, &[(3, accs, data)]);
            dust_to_vault(&ExecView::parse(&pl).unwrap(), 1, h, &vault).unwrap()
        };
        let ok = |accs: Vec<u8>, data: Vec<u8>, p: [u8; 32]| dust(accs, data, p, &held);
        assert!(ok(vec![1, 0, 0], vec![9], tp), "CloseAccount to the vault");
        assert!(ok(vec![1, 0, 0], vec![38], TOKEN_2022_PROGRAM), "WithdrawExcessLamports to the vault");
        assert!(!ok(vec![1, 2, 0], vec![9], tp), "CloseAccount to another key");
        assert!(!ok(vec![1, 2, 0], vec![38], TOKEN_2022_PROGRAM), "WithdrawExcessLamports to another key");
        assert!(ok(vec![1, 2, 0], vec![3, 0, 0, 0, 0, 0, 0, 0, 0], tp), "a transfer moves no SOL");
        assert!(!ok(vec![1, 2, 0], vec![6, 2, 0], tp), "another token instruction with the account first");
        assert!(ok(vec![2, 1, 0], vec![9], tp), "the account named but not first");
        assert!(!ok(vec![1, 0, 0], vec![9], prog), "another program");
        // Audit r21 (reviewer F4): a Token-2022 wrapped-SOL account's transfer moves SOL, so it is no dust step, and the SOL
        // it moved (counted only as that mint's tokens) is a loss beyond its rent.
        let mut n22 = ta.clone();
        n22[0..32].copy_from_slice(&NATIVE_MINT_2022);
        n22[64..72].copy_from_slice(&5_000_000u64.to_le_bytes());
        n22[109] = 1; // is_native Some
        let rent22 = rent.minimum_balance(165);
        let (_s22, [a22]) = infos::<1>(&[(acct, TOKEN_2022_PROGRAM, rent22 + 5_000_000, n22.clone(), true)]);
        let h22 = holding(&a22, &vault, &[]).unwrap().unwrap();
        for op in [3u8, 12] {
            assert!(!dust(vec![1, 2, 0], vec![op, 0, 0, 0, 0, 0, 0, 0, 0], TOKEN_2022_PROGRAM, &h22), "2022 wrapped SOL {op}");
        }
        assert!(dust(vec![1, 0, 0], vec![9], TOKEN_2022_PROGRAM, &h22), "its close to the vault still is");
        assert!(dust(vec![1, 2, 0], vec![3, 0, 0, 0, 0, 0, 0, 0, 0], TOKEN_2022_PROGRAM, &held), "a plain account's transfer is");
        let mut wsol = ta.clone();
        wsol[0..32].copy_from_slice(&NATIVE_MINT);
        wsol[109] = 1;
        let (_sw, [aw]) = infos::<1>(&[(acct, tp, rent22 + 5_000_000, wsol, true)]);
        let hw = holding(&aw, &vault, &[]).unwrap().unwrap();
        assert!(dust(vec![1, 2, 0], vec![3, 0, 0, 0, 0, 0, 0, 0, 0], tp, &hw), "a classic wrapped-SOL transfer is (its amount is SOL)");
        n22[64..72].copy_from_slice(&0u64.to_le_bytes());
        let (_s23, [moved]) = infos::<1>(&[(acct, TOKEN_2022_PROGRAM, rent22, n22, true)]);
        assert_eq!(loss(&moved, &h22, &vault, &[], &rent, false), Err(VaultError::SpendLimitExceeded.into()), "5,000,000 lamports out, more than its rent");
        // loss: a token account and a mint, each with 1 lamport above rent, closed
        let mint_d = t22_mint(Some(vault), 0, None, &[]);
        for (key, owner, d) in [(acct, tp, ta), (mint, TOKEN_2022_PROGRAM, mint_d)] {
            let l = rent.minimum_balance(d.len()) + 1;
            let (_s0, [a0]) = infos::<1>(&[(key, owner, l, d, true)]);
            let h = holding(&a0, &vault, &[]).unwrap().unwrap();
            let (_s1, [shut]) = infos::<1>(&[(key, [0u8; 32], 0, vec![], true)]);
            assert_eq!(loss(&shut, &h, &vault, &[], &rent, false), Err(VaultError::SpendLimitExceeded.into()), "without dust_to_vault");
            assert_eq!(loss(&shut, &h, &vault, &[], &rent, true), Ok(0), "with dust_to_vault");
        }
    }

    /// Audit r7 (reviewer H, reviewer M, reviewer L, reviewer L): Token-2022's confidential fee withdrawals are refused.
    #[test]
    fn confidential_fee_withdrawals_refused() {
        let refused = Err(VaultError::ConfidentialUnsupported.into());
        assert_eq!(no_token_batch(&TOKEN_2022_PROGRAM, &[37, 1, 0]), refused);
        assert_eq!(no_token_batch(&TOKEN_2022_PROGRAM, &[37, 2, 0]), refused);
        assert_eq!(no_token_batch(&TOKEN_2022_PROGRAM, &[37, 3]), Ok(())); // harvest into the mint moves nothing out
        assert_eq!(no_token_batch(&TOKEN_2022_PROGRAM, &[26, 1]), Ok(()));
        assert_eq!(no_token_batch(&[9u8; 32], &[37, 1]), Ok(()));
    }

    /// Audit r7 (reviewers program M): minting is counted at every step boundary, so a burn does not hide it.
    #[test]
    fn minting_counted_per_step() {
        use crate::instructions::execute::{count_minting, holding, loss, minting, with_minting};
        let (vault, mint) = ([22u8; 32], [40u8; 32]);
        let m = |supply: u64| (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(vault), supply, None, &[]), true);
        let rent = crate::compat::Rent { lamports_per_byte_year: 3480, exemption_threshold: 2.0, burn_percent: 50 };
        let (_s0, [a0]) = infos::<1>(&[m(1_000)]);
        let held = vec![holding(&a0, &vault, &[]).unwrap()];
        for (steps, want) in [(vec![600, 1_000], 400), (vec![1_400, 1_000], 400), (vec![1_300], 300), (vec![600], 0), (vec![1_200, 900, 1_300], 600)] {
            let mut mm = minting(&held);
            let mut last = None;
            for s in &steps {
                let (st, [a]) = infos::<1>(&[m(*s)]);
                count_minting(std::slice::from_ref(&a), &held, &mut mm).unwrap();
                last = Some((st, a));
            }
            let (_st, a) = last.unwrap();
            let l = loss(&a, held[0].as_ref().unwrap(), &vault, &[], &rent, false).unwrap();
            assert_eq!(with_minting(l, held[0].as_ref().unwrap(), mm[0]), want, "{steps:?}");
        }
    }

    /// Audit r5 (reviewer program L): PermissionedBurn's authority (extension 28) is one the vault does not hand on.
    #[test]
    fn permissioned_burn_authority_is_not_handed_on() {
        use crate::instructions::execute::{post_check, snapshot};
        let (vault, mint) = ([22u8; 32], [40u8; 32]);
        let m = |k: [u8; 32]| (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(vault), 5, None, &[(28, k.to_vec())]), true);
        let (_s0, [a0]) = infos::<1>(&[m(vault)]);
        let pre = snapshot(&a0, &vault).unwrap();
        let (_s1, [a1]) = infos::<1>(&[m([43; 32])]);
        assert_eq!(post_check(&a1, pre, &vault, true), Err(VaultError::TokenAuthorityChanged.into()));
        let (_s2, [a2]) = infos::<1>(&[m([0; 32])]);
        assert_eq!(post_check(&a2, pre, &vault, true), Ok(()), "given up");
    }

    /// Audit r6 (reviewer program L, reviewer program L): confidential minting is refused where the vault is mint authority,
    /// not on a third party's mint whose supply rose (a receipt minted to the vault).
    #[test]
    fn confidential_rule_is_the_vaults_mint_authority() {
        use crate::instructions::execute::{post_check, snapshot};
        let (vault, mint, other) = ([22u8; 32], [40u8; 32], [43u8; 32]);
        let m = |auth: [u8; 32], supply: u64| (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(auth), supply, None, &[(24, vec![0; 64])]), true);
        for (auth, want) in [(other, Ok(())), (vault, Err(VaultError::ConfidentialUnsupported.into()))] {
            let (_s0, [a0]) = infos::<1>(&[m(auth, 0)]);
            let pre = snapshot(&a0, &vault).unwrap();
            let (_s1, [a1]) = infos::<1>(&[m(auth, 1_000)]);
            assert_eq!(post_check(&a1, pre, &vault, true), want);
        }
    }

    /// Audit r6 (reviewer program M): on a mint whose mint and fee-withdraw authorities are the vault's, a burn does not
    /// cancel fees taken.
    #[test]
    fn mint_holding_burn_does_not_cancel_fees_taken() {
        use crate::instructions::execute::{holding, loss};
        let (vault, mint) = ([22u8; 32], [40u8; 32]);
        let fee = |withheld: u64| { let mut v = vec![0u8; 108]; v[32..64].copy_from_slice(&vault); v[64..72].copy_from_slice(&withheld.to_le_bytes()); v };
        let m = |supply: u64, w: u64| (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(vault), supply, None, &[(1, fee(w))]), true);
        let rent = crate::compat::Rent { lamports_per_byte_year: 3480, exemption_threshold: 2.0, burn_percent: 50 };
        let (_s0, [a0]) = infos::<1>(&[m(1_000, 500)]);
        let pre = holding(&a0, &vault, &[]).unwrap().unwrap();
        for (supply, w, want) in [(600, 100, 400), (1_000, 500, 0), (1_300, 500, 300), (1_000, 100, 400)] {
            let (_s1, [a1]) = infos::<1>(&[m(supply, w)]);
            assert_eq!(loss(&a1, &pre, &vault, &[], &rent, false), Ok(want), "supply {supply}, withheld {w}");
        }
    }

    /// Audit r10 (reviewer P1, reviewer H): the fee-withdraw authority is checked at every step boundary, so it cannot be lent
    /// to another key for one step and handed back before the end.
    #[test]
    fn fee_authority_kept_at_every_step() {
        use crate::instructions::execute::{lower_supply, snapshot};
        let (vault, mint, other) = ([22u8; 32], [40u8; 32], [45u8; 32]);
        let fee = |w: [u8; 32]| (1u16, [vec![0u8; 32], w.to_vec(), vec![0u8; 44]].concat());
        let m = |w: [u8; 32]| (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(other), 0, None, &[fee(w)]), true);
        let (_s0, [a0]) = infos::<1>(&[m(vault)]);
        let mut pre = snapshot(&a0, &vault).unwrap();
        assert_eq!(lower_supply(&a0, &mut pre, &vault), Ok(()), "still the vault's");
        let (_s1, [a1]) = infos::<1>(&[m(other)]);
        assert_eq!(lower_supply(&a1, &mut pre, &vault), Err(VaultError::TokenAuthorityChanged.into()));
        let mut pre2 = snapshot(&a1, &vault).unwrap();
        assert_eq!(lower_supply(&a1, &mut pre2, &vault), Ok(()), "another key's from the start");
    }

    /// Audit r10 (reviewer H, reviewer H, reviewer M): a token multisig is refused in any step that carries a signature, not only
    /// in a token step (a called program could pass the vault on as its member).
    #[test]
    fn token_multisig_refused_in_any_signed_step() {
        use crate::instructions::execute::invoke_view;
        let prog = [60u8; 32];
        let keys = vec![([22u8; 32], F_WRITABLE | F_SIGNER), ([44u8; 32], 0), (prog, 0)];
        let p = bound_payload(&keys, &[(2, vec![0, 1], vec![1])]);
        let view = ExecView::parse(&p).unwrap();
        let (_s, a) = infos::<3>(&[([22; 32], [0; 32], 1, vec![], true), ([44; 32], TOKEN_2022_PROGRAM, 1, vec![0; 355], false), (prog, [2; 32], 1, vec![], false)]);
        assert_eq!(invoke_view(&view, &a, &[]), Err(VaultError::TokenMultisig.into()));
    }

    /// Audit r10 (reviewer M, reviewer L): v5's end-of-execute minting sum counts room only: not fees, not another kind.
    #[test]
    fn minted_part_is_room_only() {
        use crate::instructions::execute::{holding, minted_part};
        let (vault, mint) = ([22u8; 32], [40u8; 32]);
        let fee = |withheld: u64| { let mut v = vec![0u8; 108]; v[32..64].copy_from_slice(&vault); v[64..72].copy_from_slice(&withheld.to_le_bytes()); v };
        let m = |supply: u64, w: u64| (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(vault), supply, None, &[(1, fee(w))]), true);
        let (_s0, [a0]) = infos::<1>(&[m(1_000, 500)]);
        let pre = holding(&a0, &vault, &[]).unwrap().unwrap();
        for (supply, w, want) in [(1_300, 500, 300), (1_000, 100, 0), (600, 500, 0), (1_300, 0, 300)] {
            let (_s1, [a1]) = infos::<1>(&[m(supply, w)]);
            assert_eq!(minted_part(&a1, &pre), Ok(want), "supply {supply}, withheld {w}");
        }
        let (_s2, [a2]) = infos::<1>(&[(mint, TOKEN_2022_PROGRAM, 1_000_000, vec![0u8; 165], true)]);
        assert_eq!(minted_part(&a2, &pre), Ok(0), "no longer a mint");
        // audit r11 (reviewer L): re-created at the same address under the classic Token program, minting still counts
        let mut classic = vec![0u8; 82];
        classic[..4].copy_from_slice(&1u32.to_le_bytes());
        classic[4..36].copy_from_slice(&vault);
        classic[36..44].copy_from_slice(&1_300u64.to_le_bytes());
        classic[45] = 1;
        let (_s3, [a3]) = infos::<1>(&[(mint, crate::state::TOKEN_PROGRAM, 1_000_000, classic, true)]);
        assert_eq!(minted_part(&a3, &pre), Ok(300), "the other token program");
        // and the step-boundary count (count_minting) the same way
        use crate::instructions::execute::{count_minting, minting};
        let held = [Some(pre)];
        let mut mt = minting(&held);
        count_minting(&[a3], &held, &mut mt).unwrap();
        assert_eq!(mt[0], (1_300, 300), "counted under the other token program");
    }

    /// Audit r11 (reviewer L): v4 and the swap pre block run every authority rule at every step boundary (lower_supplies),
    /// so a freeze authority lent to another key for one step is refused there, not only at the end.
    #[test]
    fn v4_authorities_checked_at_every_step() {
        use crate::instructions::execute::{lower_supplies, snapshot};
        let (vault, mint, other, prog) = ([22u8; 32], [40u8; 32], [45u8; 32], [60u8; 32]);
        let keys = vec![(vault, F_WRITABLE | F_SIGNER), (mint, F_WRITABLE), (prog, 0)];
        let p = bound_payload(&keys, &[(2, vec![0, 1], vec![1])]);
        let view = ExecView::parse(&p).unwrap();
        let m = |f: [u8; 32]| (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(other), 0, Some(f), &[]), true);
        let (_s0, a0) = infos::<3>(&[(vault, [0; 32], 1, vec![], true), m(vault), (prog, [2; 32], 1, vec![], false)]);
        let mut pre = [0 as crate::instructions::execute::Pre; crate::state::MAX_KEYS];
        pre[1] = snapshot(&a0[1], &vault).unwrap();
        assert_eq!(lower_supplies(&view, &a0, &mut pre, &vault, &[], true), Ok(()));
        let (_s1, a1) = infos::<3>(&[(vault, [0; 32], 1, vec![], true), m(other), (prog, [2; 32], 1, vec![], false)]);
        assert_eq!(lower_supplies(&view, &a1, &mut pre, &vault, &[], true), Err(VaultError::TokenAuthorityChanged.into()));
    }

    /// Audit r12 (reviewer L): a token account that becomes the vault's during an execute keeps its owner from then on.
    #[test]
    fn token_owner_gained_is_kept() {
        use crate::instructions::execute::lower_supplies;
        let (vault, mint, other, acct, prog) = ([22u8; 32], [40u8; 32], [45u8; 32], [71u8; 32], [60u8; 32]);
        let tok = |owner: [u8; 32]| { let mut d = vec![0u8; 165]; d[..32].copy_from_slice(&mint); d[32..64].copy_from_slice(&owner); d[108] = 1; d };
        let keys = vec![(vault, F_WRITABLE | F_SIGNER), (acct, F_WRITABLE), (prog, 0)];
        let p = bound_payload(&keys, &[(2, vec![0, 1], vec![1])]);
        let view = ExecView::parse(&p).unwrap();
        let mut pre = [0 as crate::instructions::execute::Pre; crate::state::MAX_KEYS]; // not the vault's at the start
        let (_s1, a1) = infos::<3>(&[(vault, [0; 32], 1, vec![], true), (acct, TOKEN_2022_PROGRAM, 1_000_000, tok(vault), true), (prog, [2; 32], 1, vec![], false)]);
        assert_eq!(lower_supplies(&view, &a1, &mut pre, &vault, &[], true), Ok(()));
        let (_s2, a2) = infos::<3>(&[(vault, [0; 32], 1, vec![], true), (acct, TOKEN_2022_PROGRAM, 1_000_000, tok(other), true), (prog, [2; 32], 1, vec![], false)]);
        assert_eq!(lower_supplies(&view, &a2, &mut pre, &vault, &[], true), Err(VaultError::TokenAuthorityChanged.into()));
    }

    /// Audit r11 (reviewer M): a fee-withdraw authority the vault gains during an execute is kept to the end as well.
    #[test]
    fn fee_authority_gained_is_kept() {
        use crate::instructions::execute::{lower_supply, snapshot};
        let (vault, mint, other) = ([22u8; 32], [40u8; 32], [45u8; 32]);
        let fee = |w: [u8; 32]| (1u16, [vec![0u8; 32], w.to_vec(), vec![0u8; 44]].concat());
        let m = |w: [u8; 32]| (mint, TOKEN_2022_PROGRAM, 1_000_000u64, t22_mint(Some(other), 0, None, &[fee(w)]), true);
        let (_s0, [a0]) = infos::<1>(&[m(other)]);
        let mut pre = snapshot(&a0, &vault).unwrap();
        let (_s1, [a1]) = infos::<1>(&[m(vault)]);
        assert_eq!(lower_supply(&a1, &mut pre, &vault), Ok(()), "gained");
        assert_eq!(lower_supply(&a0, &mut pre, &vault), Err(VaultError::TokenAuthorityChanged.into()), "then lost");
    }

    /// Audit r11 (reviewer L, reviewer SDK L): the System and Associated Token programs may name a token multisig (a payment to
    /// a wallet that is one) in a signed step; any other program may not.
    #[test]
    fn multisig_allowed_for_system_and_ata() {
        use crate::instructions::execute::invoke_view;
        for prog in [SYSTEM_PROGRAM, crate::state::ASSOCIATED_TOKEN_PROGRAM] {
            let keys = vec![([22u8; 32], F_WRITABLE | F_SIGNER), ([44u8; 32], 0), (prog, 0)];
            let p = bound_payload(&keys, &[(2, vec![0, 1], vec![1])]);
            let view = ExecView::parse(&p).unwrap();
            let (_s, a) = infos::<3>(&[([22; 32], [0; 32], 1, vec![], true), ([44; 32], TOKEN_2022_PROGRAM, 1, vec![0; 355], false), (prog, [2; 32], 1, vec![], false)]);
            assert_ne!(invoke_view(&view, &a, &[]), Err(VaultError::TokenMultisig.into()));
        }
    }

    /// Audit r6 (reviewer program M, reviewer M, reviewer program M): no token multisig in a token step.
    #[test]
    fn token_multisig_refused_at_execute() {
        use crate::instructions::execute::invoke_view;
        for prog in [TOKEN_PROGRAM, TOKEN_2022_PROGRAM] {
            let keys = vec![([22u8; 32], F_WRITABLE), ([44u8; 32], 0), (prog, 0)];
            let p = bound_payload(&keys, &[(2, vec![0, 1], vec![7, 1, 0, 0, 0, 0, 0, 0, 0])]);
            let view = ExecView::parse(&p).unwrap();
            let (_s, a) = infos::<3>(&[([22; 32], [0; 32], 1, vec![], true), ([44; 32], prog, 1, vec![0; 355], false), (prog, [2; 32], 1, vec![], false)]);
            assert_eq!(invoke_view(&view, &a, &[]), Err(VaultError::TokenMultisig.into()));
        }
    }

    /// Audit r5 (reviewer program M): a token program's Batch is refused at execute too (a payload made before this rule).
    #[test]
    fn token_batch_refused_at_execute() {
        use crate::instructions::execute::invoke_view;
        for prog in [TOKEN_PROGRAM, TOKEN_2022_PROGRAM] {
            let keys = vec![([22u8; 32], F_WRITABLE), (prog, 0)];
            let p = bound_payload(&keys, &[(1, vec![0], vec![255, 7, 0])]);
            let view = ExecView::parse(&p).unwrap();
            let (_s, a) = infos::<2>(&[([22; 32], [0; 32], 1, vec![], true), (prog, [2; 32], 1, vec![], false)]);
            assert_eq!(invoke_view(&view, &a, &[]), Err(VaultError::TokenBatch.into()));
        }
    }

    #[test]
    fn upgrade_commitment_table_is_exact_and_canonical() {
        let (cfg, keys, accs, data) = fixture();
        let good = bound_payload(&keys, &[(7, accs.clone(), data.clone())]);
        for end in 0..good.len() { assert!(ExecView::parse(&good[..end]).is_err()); }
        let mut trailing = good.clone(); trailing.push(0);
        assert!(ExecView::parse(&trailing).is_err());
        let table = good.len() - 34;
        for index in [0, 1, 3, 7, 8, 255] {
            let mut wrong = good.clone(); wrong[table + 1] = index;
            assert!(ExecView::parse(&wrong).is_err());
        }
        let mut missing = good[..table].to_vec(); missing.push(0);
        assert!(ExecView::parse(&missing).is_err());
        let mut duplicate = good.clone(); duplicate[table] = 2;
        duplicate.extend_from_slice(&good[table + 1..]);
        assert!(ExecView::parse(&duplicate).is_err());
        // Every upgrade buffer in a batch needs its own commitment.
        let mut two_keys = keys.clone(); two_keys.push(([44; 32], F_WRITABLE));
        let mut second = accs.clone(); second[2] = 8;
        let two = bound_payload(&two_keys, &[(7, accs.clone(), data.clone()), (7, second, data.clone())]);
        // V7 r4b (reviewer H-F1): two loader steps never share a proposal (OneHandoverStep); the table rules still parse.
        assert_eq!(validate(&two, &cfg, true), Err(VaultError::OneHandoverStep.into()));
        let mut incomplete = two[..two.len() - 33].to_vec();
        let count = two.len() - 67; incomplete[count] = 1;
        assert!(ExecView::parse(&incomplete).is_err());
        let mut unsorted = two.clone(); unsorted[count + 1] = 8; unsorted[count + 34] = 2;
        assert!(ExecView::parse(&unsorted).is_err());
        // Repeated uses of one buffer share one commitment, checked at every call.
        let repeated = bound_payload(&keys, &[(7, accs.clone(), data.clone()), (7, accs, data)]);
        assert!(ExecView::parse(&repeated).is_ok());
        assert_eq!(validate(&repeated, &cfg, true), Err(VaultError::OneHandoverStep.into()));
    }

    #[test]
    fn upgrade_requires_approved_buffer_contents() {
        let (cfg, keys, accs, data) = fixture();
        let legacy = payload(&keys, &[(7, accs, data)]);
        assert!(validate(&legacy, &cfg, true).is_err(),
            "an upgrade with only a buffer address must never be approvable");
    }

    #[test]
    fn governance_can_extend_only_its_own_program() {
        let (cfg, _, _, _) = fixture();
        // The installed SDK predates tag 9. ExtendProgramChecked adds the signing
        // upgrade authority at account 2 to ExtendProgram's program pair.
        let program_data = SdkKey::find_program_address(&[&SdkKey::new_from_array(crate::ID).as_ref()], &solana_sdk_ids::bpf_loader_upgradeable::id()).0.to_bytes();
        assert_eq!(OWN_PROGRAM_DATA, program_data);
        let keys = vec![(program_data, F_WRITABLE), (crate::ID, F_WRITABLE),
            ([22; 32], F_SIGNER | F_WRITABLE), (SYSTEM_PROGRAM, 0), (BPF_LOADER_UPGRADEABLE, 0)];
        let mut data = 9u32.to_le_bytes().to_vec();
        data.extend_from_slice(&4096u32.to_le_bytes());
        let accs = vec![0, 1, 2, 3, 2]; // vault is both authority and rent payer
        let good = payload(&keys, &[(4, accs.clone(), data.clone())]);
        // v4 1.17 rule 1 (increment 2): tag 9 is refused. Mainnet's Agave 4.4 loader has no ExtendProgramChecked
        // and its feature (ExtendProgCheckedWi11BeDe1eted...) is inactive (increment 0, ONE-PUSH-NOTES.md).
        // Refused already at our own address: it may stand only as the Program of an Upgrade (P4).
        assert_eq!(validate(&good, &cfg, true), Err(VaultError::ForbiddenKey.into()));
        assert!(validate(&good, &cfg, false).is_err());
        assert!(ExecView::parse(&good).unwrap().validate(&[31; 32], &cfg, &[32; 32], &[33; 32], false).is_err());
        let mut short = cfg.clone(); wr_u32(&mut short, C_TIME_LOCK, GOV_MIN_TIME_LOCK_SECS - 1);
        assert!(validate(&good, &short, true).is_err());
        let mut no_allow = cfg.clone(); no_allow[C_ALLOWLIST_COUNT] = 0;
        assert!(validate(&good, &no_allow, true).is_err());
        for (slot, key) in [(0, [44; 32]), (1, [45; 32]), (2, [46; 32]), (3, [47; 32])] {
            let mut wrong = keys.clone(); wrong[slot].0 = key;
            assert!(validate(&payload(&wrong, &[(4, accs.clone(), data.clone())]), &cfg, true).is_err());
        }
        // An internally consistent other-program pair must also fail P11,
        // even though it contains no occurrence of our address for P4 to catch.
        let mut other = keys.clone(); other[1].0 = [45; 32];
        other[0].0 = SdkKey::find_program_address(&[&SdkKey::new_from_array([45; 32]).as_ref()], &solana_sdk_ids::bpf_loader_upgradeable::id()).0.to_bytes();
        assert!(validate(&payload(&other, &[(4, accs.clone(), data.clone())]), &cfg, true).is_err());
        for (slot, flags) in [(0, 0), (1, 0), (2, F_WRITABLE)] {
            let mut wrong = keys.clone(); wrong[slot].1 = flags;
            assert!(validate(&payload(&wrong, &[(4, accs.clone(), data.clone())]), &cfg, true).is_err());
        }
        for len in 0..data.len() {
            assert!(validate(&payload(&keys, &[(4, accs.clone(), data[..len].to_vec())]), &cfg, true).is_err());
        }
        let mut trailing = data.clone(); trailing.push(0);
        assert!(validate(&payload(&keys, &[(4, accs.clone(), trailing)]), &cfg, true).is_err());
        for slot in [0, 2, 3, 4] {
            let mut wrong = accs.clone(); wrong.swap(1, slot);
            assert!(validate(&payload(&keys, &[(4, wrong, data.clone())]), &cfg, true).is_err());
        }
        let mut extra = accs.clone(); extra.push(1);
        assert!(validate(&payload(&keys, &[(4, extra, data.clone())]), &cfg, true).is_err());
        assert!(validate(&payload(&keys, &[(4, accs[..4].to_vec(), data.clone())]), &cfg, true).is_err());
        // Prefunded ProgramData needs neither System Program nor a rent payer.
        let minimal = vec![keys[0], keys[1], ([22; 32], F_SIGNER), keys[4]];
        assert_eq!(validate(&payload(&minimal, &[(3, vec![0, 1, 2], data.clone())]), &cfg, true), Err(VaultError::ForbiddenKey.into()));
        // Also reject another authority without relying on the general P6 signer rule.
        let mut wrong_authority = minimal.clone(); wrong_authority[2] = ([46; 32], 0);
        assert!(validate(&payload(&wrong_authority, &[(3, vec![0, 1, 2], data.clone())]), &cfg, true).is_err());
        for (prog, accounts) in [(1, vec![0, 1, 2]), (4, vec![1])] {
            assert!(validate(&payload(&keys, &[(4, accs.clone(), data.clone()), (prog, accounts, data.clone())]), &cfg, true).is_err());
        }
    }

    #[test]
    fn governance_can_upgrade_self_only_through_loader_upgrade() {
        let (cfg, keys, accs, data) = fixture();
        let p = bound_payload(&keys, &[(7, accs, data)]);
        assert_eq!(validate(&p, &cfg, true), Ok(()));
    }

    #[test]
    fn self_upgrade_exception_preserves_policy_boundaries() {
        let (cfg, keys, accs, data) = fixture();
        let good = bound_payload(&keys, &[(7, accs.clone(), data.clone())]);
        assert!(validate(&good, &cfg, false).is_err());
        // The production entry point (governance = the compiled-in address) refuses it for any other config key.
        assert!(ExecView::parse(&good).unwrap().validate(&[31; 32], &cfg, &[32; 32], &[33; 32], false).is_err());
        let mut short_lock = cfg.clone();
        wr_u32(&mut short_lock, C_TIME_LOCK, 0);
        assert_eq!(validate(&good, &short_lock, true), Ok(()), "V7: governance upgrades at lock 0");
        let mut no_allow = cfg.clone();
        no_allow[C_ALLOWLIST_COUNT] = 0;
        assert!(validate(&good, &no_allow, true).is_err());
        for tag in [0u32, 1, 2, 4, 5, 6, 7, 8] {
            assert!(validate(&bound_payload(&keys, &[(7, accs.clone(), tag.to_le_bytes().to_vec())]), &cfg, true).is_err());
        }
        let mut trailing = data.clone(); trailing.push(0);
        assert!(validate(&bound_payload(&keys, &[(7, accs.clone(), trailing)]), &cfg, true).is_err());
        for slot in 0..accs.len() {
            if slot == 1 { continue; }
            let mut wrong = accs.clone(); wrong.swap(1, slot);
            assert!(validate(&bound_payload(&keys, &[(7, wrong, data.clone())]), &cfg, true).is_err());
        }
        let mut duplicate = accs.clone(); duplicate[3] = 1;
        assert!(validate(&bound_payload(&keys, &[(7, duplicate, data.clone())]), &cfg, true).is_err());
        let mut extra = accs.clone(); extra.push(1);
        assert!(validate(&bound_payload(&keys, &[(7, extra, data.clone())]), &cfg, true).is_err());
        assert!(validate(&bound_payload(&keys, &[(7, accs[..6].to_vec(), data.clone())]), &cfg, true).is_err());
        // One valid upgrade never licenses another use of our address (including self-CPI).
        for prog in [1, 7] {
            assert!(validate(&bound_payload(&keys, &[(7, accs.clone(), data.clone()), (prog, vec![1], vec![3, 0, 0, 0])]), &cfg, true).is_err());
        }
        for forbidden in [[31; 32], [32; 32], [33; 32]] {
            let mut bad = keys.clone(); bad[2].0 = forbidden;
            assert!(validate(&bound_payload(&bad, &[(7, accs.clone(), data.clone())]), &cfg, true).is_err());
        }
    }

    #[test]
    fn issuer_v6_all_mint_authorities_are_contained() {
        use crate::instructions::execute::{snapshot, post_check, lower_supply, holding};
        let vault = [22; 32];
        let issuer = crate::instructions::execute::issuer_address(&vault).0;
        let other = [45; 32];
        let exts = [1u16, 3, 4, 10, 12, 14, 16, 18, 19, 20, 21, 22, 25, 26, 28];
        for k in 0..18 {
            let data = |who: [u8;32]| {
                let mut d = t22_mint(if k == 0 {Some(who)} else {None}, 10, if k == 1 {Some(who)} else {None},
                    &if k >= 2 { vec![(if k == 2 {1} else {exts[k-3]}, {
                        let mut v = vec![0; 108]; let off = if k == 2 {32} else {0}; v[off..off+32].copy_from_slice(&who); v
                    })] } else { vec![] });
                // No transfer-hook program change in this authority-only unit fixture.
                if d.len() > 355 { d.truncate(355); }
                d
            };
            let item = |who| ([40;32], TOKEN_2022_PROGRAM, 1_000_000, data(who), true);
            let (_s0, [before]) = infos::<1>(&[item(vault)]);
            let mut pre = snapshot(&before, &vault).unwrap();
            let (_s1, [moved]) = infos::<1>(&[item(issuer)]);
            assert_eq!(post_check(&moved, pre, &vault, true), Ok(()), "migration {k}");
            lower_supply(&moved, &mut pre, &vault).unwrap();
            assert_eq!(post_check(&before, pre, &vault, true), Err(VaultError::TokenAuthorityChanged.into()), "return {k}");
            let (_s2, [leaked]) = infos::<1>(&[item(other)]);
            assert_eq!(post_check(&leaked, pre, &vault, true), Err(VaultError::TokenAuthorityChanged.into()), "leak {k}");
            if k == 0 { assert!(holding(&moved, &vault, &[]).unwrap().unwrap().auth); }
        }
    }

    /// s2-03: each of the 18 powers, held by the vault or by its issuer, may end with a peer vault's issuer signer (one
    /// peer_issuers proved), at a step boundary and at the end; without that proof, or to any other key, it may not.
    #[test]
    fn issuer_v6_all_powers_move_to_a_proven_peer_only() {
        use crate::instructions::execute::{snapshot, post_check, post_check_to, lower_supply_to};
        let vault = [22; 32];
        let issuer = crate::instructions::execute::issuer_address(&vault).0;
        let peer = crate::instructions::execute::issuer_address(&[33; 32]).0;
        let other = [45; 32];
        let exts = [1u16, 3, 4, 10, 12, 14, 16, 18, 19, 20, 21, 22, 25, 26, 28];
        let refused = Err(VaultError::TokenAuthorityChanged.into());
        for holder in [vault, issuer] {
            for k in 0..18 {
                let data = |who: [u8;32]| {
                    let mut d = t22_mint(if k == 0 {Some(who)} else {None}, 10, if k == 1 {Some(who)} else {None},
                        &if k >= 2 { vec![(if k == 2 {1} else {exts[k-3]}, {
                            let mut v = vec![0; 108]; let off = if k == 2 {32} else {0}; v[off..off+32].copy_from_slice(&who); v
                        })] } else { vec![] });
                    if d.len() > 355 { d.truncate(355); }
                    d
                };
                let item = |who| ([40;32], TOKEN_2022_PROGRAM, 1_000_000, data(who), true);
                let (_s0, [before]) = infos::<1>(&[item(holder)]);
                let pre = snapshot(&before, &vault).unwrap();
                let (_s1, [moved]) = infos::<1>(&[item(peer)]);
                assert_eq!(post_check_to(&moved, pre, &vault, &[peer], true, &[]), Ok(()), "to the peer {k}");
                assert_eq!(post_check(&moved, pre, &vault, true), refused, "no proof {k}");
                let mut p = pre;
                assert_eq!(lower_supply_to(&moved, &mut p, &vault, &[peer]), Ok(()), "step boundary {k}");
                assert_eq!(post_check_to(&moved, p, &vault, &[peer], true, &[]), Ok(()), "after the boundary {k}");
                let (_s2, [leaked]) = infos::<1>(&[item(other)]);
                assert_eq!(post_check_to(&leaked, pre, &vault, &[peer], true, &[]), refused, "another key {k}");
            }
        }
    }

    #[test]
    fn issuer_v6_step_guard_and_swap_access() {
        use crate::instructions::execute::check_issuer_access;
        let vault = [22;32];
        let issuer = crate::instructions::execute::issuer_address(&vault).0;
        for (prog, data, accs, allowed, want) in [
            (TOKEN_PROGRAM, vec![7], vec![1,0], true, Ok(())),
            (TOKEN_2022_PROGRAM, vec![12], vec![1,1,1,0], true, Ok(())),
            (TOKEN_2022_PROGRAM, vec![12], vec![1,1,1,0,0], true, Err(VaultError::ForbiddenSigner.into())),
            (TOKEN_2022_PROGRAM, vec![26,1], vec![1,1,1,0,0], true, Err(VaultError::ForbiddenSigner.into())),
            (SYSTEM_PROGRAM, vec![2], vec![0,1], true, Err(VaultError::ForbiddenSigner.into())),
            (TOKEN_PROGRAM, vec![7], vec![1,0], false, Err(VaultError::ForbiddenSigner.into())),
        ] {
            let payload = bound_payload(&[(issuer, F_SIGNER), ([40;32], F_WRITABLE), (prog,0)], &[(2,accs,data)]);
            let view = ExecView::parse(&payload).unwrap();
            assert_eq!(check_issuer_access(&view, &vault, allowed), want);
        }
    }

}

/// A token program's Batch (tag 255) runs several token instructions in one call: refused as a step, at propose and again
/// at execute (audit r5, reviewer program M). Every rule here and between steps reads one token instruction per step.
pub(crate) fn no_token_batch(prog: &[u8; 32], data: &[u8]) -> Result<(), ProgramError> {
    if (prog == &TOKEN_PROGRAM || prog == &TOKEN_2022_PROGRAM) && data.first() == Some(&255) {
        return Err(VaultError::TokenBatch.into());
    }
    // Audit r7 (reviewer H, reviewer M, reviewers L): Token-2022's confidential withheld-fee withdrawals (37/1 from the
    // mint, 37/2 from accounts) move an encrypted amount no holding can measure: spend limits and declarations saw 0.
    if prog == &TOKEN_2022_PROGRAM && data.first() == Some(&37) && matches!(data.get(1), Some(1 | 2)) {
        return Err(VaultError::ConfidentialUnsupported.into());
    }
    Ok(())
}

/// The issuer signature is confined to token programs and their authority position on hook-capable transfers.
pub(crate) fn issuer_step(view: &ExecView, ix: &Ix, issuer: &[u8; 32]) -> Result<(), ProgramError> {
    let token = crate::instructions::execute::is_token_program(view.key(ix.prog_idx));
    let hooked = view.key(ix.prog_idx) == &TOKEN_2022_PROGRAM && matches!(ix.data, [12, ..] | [26, 1, ..]);
    if !token && ix.accs.iter().any(|a| view.key(*a as usize) == issuer && view.flags(*a as usize) & F_SIGNER != 0) {
        return Err(VaultError::ForbiddenSigner.into());
    }
    if hooked && ix.accs.iter().enumerate().any(|(pos, a)| pos != 3 && view.key(*a as usize) == issuer) {
        return Err(VaultError::ForbiddenSigner.into());
    }
    Ok(())
}
