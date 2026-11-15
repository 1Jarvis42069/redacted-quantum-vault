//! Swap intents: members approve TERMS, not a route.
//! No aggregator route survives an hours-long M-of-N approval (Jupiter routes expire with the blockhash), so members WOTS-sign:
//! sell up to `amount_in` of `in_mint` for at least `min_out` of `out_mint`, before valid_until, only through these routers.
//! At execute time anyone supplies a fresh route (ExecuteIntent); the program enforces the terms.
//!
//! Payload (kind 2), version 1, fixed layout, 146 + 32·n bytes:
//!   0 version=1 · 1 in_mint · 33 out_mint · 65 in_token_program · 97 out_token_program · 129 amount_in u64 · 137 min_out u64
//!   · 145 n_routers (1..=4) · 146 routers[n]
//!
//! Version 2 (launch-plan/SWAP-V2.md, decided 2026-11-12: one proposal = one swap, native SOL and private
//! balances on either side):
//!   0 version=2 · 1 flags (IN_NATIVE 1 · OUT_NATIVE 2 · IN_PRIVATE 4 · OUT_PRIVATE 8) · 2 in_mint · 34 out_mint
//!   · 66 in_token_program · 98 out_token_program · 130 amount_in u64 · 138 min_out u64 · 146 n_routers · 147 routers[n]
//!   · iff IN_PRIVATE: pre_len u16 · pre (an exec payload version 2, run as the vault before the swap)
//!   · iff OUT_PRIVATE: dep_len u16 · dep (the Rings deposit template: n_acc u8 · n_acc × (key 32, flags u8) · data_len u16 · data)
//!   and nothing after.
//!   A side's token program may be Token-2022 (2026-11-12), never
//!   on a native side; ExecuteIntent then refuses the mint unless its extensions pass check_mint_2022.
use pinocchio::{program_error::ProgramError, pubkey::Pubkey};

use crate::error::VaultError;
use crate::payload::ExecView;
use crate::state::*;

pub const MAX_ROUTERS: usize = 4;

pub const IN_NATIVE: u8 = 1;
pub const OUT_NATIVE: u8 = 2;
pub const IN_PRIVATE: u8 = 4;
pub const OUT_PRIVATE: u8 = 8;
const ALL_FLAGS: u8 = IN_NATIVE | OUT_NATIVE | IN_PRIVATE | OUT_PRIVATE;

/// The fixed accounts of ExecuteIntent.
pub const FIXED_ACCOUNTS: usize = 14;
/// Fixed accounts + pre keys + template keys may not exceed one transaction's account-lock limit; the route needs
/// room on top of that, which the client measures (SWAP-V2.md "Limits").
pub const MAX_INTENT_ACCOUNTS: usize = 64;
pub const MAX_TEMPLATE_KEYS: usize = 16;

/// Template flags.
pub const T_SIGNER: u8 = 1;
pub const T_WRITABLE: u8 = 2;

/// Rings deposit (pool instruction 15) with one asset, one deposit and no memo, as the Rings SDK encodes it
/// (`@heliuslabs/spr` interface/codecs writeDepositData): tag · assetsLen · asset (kind, + splInterfaceBump for SPL)
/// · depositsLen · assetIndex · viewTag 32 · recipientOwnerHash 32 · amount u64 · memo option.
pub const DEPOSIT_TAG: u8 = 0x0f;
pub const DEP_SOL_LEN: usize = 78;
pub const DEP_SPL_LEN: usize = 79;

pub struct Intent<'a> {
    p: &'a [u8],
    pub n_routers: usize,
    pub version: u8,
    pub flags: u8,
    /// Offset of in_mint: 1 for version 1, 2 for version 2.
    b: usize,
    /// (offset, len) of the pre block / deposit template inside the payload; len 0 when absent.
    pub pre: (usize, usize),
    pub dep: (usize, usize),
}

fn bad() -> ProgramError {
    VaultError::BadIntent.into()
}

/// One length-prefixed section at `cur`: (offset, len, end). Present means non-empty.
fn section(p: &[u8], cur: usize) -> Result<(usize, usize, usize), ProgramError> {
    if cur + 2 > p.len() {
        return Err(bad());
    }
    let len = rd_u16(p, cur) as usize;
    let off = cur + 2;
    if len == 0 || len > p.len() - off {
        return Err(bad());
    }
    Ok((off, len, off + len))
}

impl<'a> Intent<'a> {
    pub fn parse(p: &'a [u8]) -> Result<Self, ProgramError> {
        if p.is_empty() {
            return Err(bad());
        }
        if p[0] == 1 {
            if p.len() < 146 {
                return Err(bad());
            }
            let n = p[145] as usize;
            if n == 0 || n > MAX_ROUTERS || p.len() != 146 + 32 * n {
                return Err(bad());
            }
            return Ok(Intent { p, n_routers: n, version: 1, flags: 0, b: 1, pre: (0, 0), dep: (0, 0) });
        }
        if p[0] != 2 || p.len() < 147 {
            return Err(bad());
        }
        let flags = p[1];
        if flags & !ALL_FLAGS != 0 {
            return Err(bad());
        }
        let n = p[146] as usize;
        if n == 0 || n > MAX_ROUTERS || p.len() < 147 + 32 * n {
            return Err(bad());
        }
        let mut cur = 147 + 32 * n;
        let mut it = Intent { p, n_routers: n, version: 2, flags, b: 2, pre: (0, 0), dep: (0, 0) };
        if flags & IN_PRIVATE != 0 {
            let (o, l, e) = section(p, cur)?;
            it.pre = (o, l);
            cur = e;
        }
        if flags & OUT_PRIVATE != 0 {
            let (o, l, e) = section(p, cur)?;
            it.dep = (o, l);
            cur = e;
        }
        if cur != p.len() {
            return Err(VaultError::TrailingBytes.into());
        }
        Ok(it)
    }
    pub fn in_mint(&self) -> &'a [u8; 32] { key_at(self.p, self.b) }
    pub fn out_mint(&self) -> &'a [u8; 32] { key_at(self.p, self.b + 32) }
    pub fn in_token_program(&self) -> &'a [u8; 32] { key_at(self.p, self.b + 64) }
    pub fn out_token_program(&self) -> &'a [u8; 32] { key_at(self.p, self.b + 96) }
    pub fn amount_in(&self) -> u64 { rd_u64(self.p, self.b + 128) }
    pub fn min_out(&self) -> u64 { rd_u64(self.p, self.b + 136) }
    pub fn router(&self, i: usize) -> &'a [u8; 32] { key_at(self.p, self.b + 145 + 32 * i) }
    pub fn is_router(&self, k: &[u8; 32]) -> bool { (0..self.n_routers).any(|i| self.router(i) == k) }
    pub fn has(&self, f: u8) -> bool { self.flags & f != 0 }
    /// The pre block (exec payload) and the deposit template; empty slices when absent.
    pub fn pre_bytes(&self) -> &'a [u8] { &self.p[self.pre.0..self.pre.0 + self.pre.1] }
    pub fn dep_bytes(&self) -> &'a [u8] { &self.p[self.dep.0..self.dep.0 + self.dep.1] }
    pub fn pre_view(&self) -> Result<Option<ExecView<'a>>, ProgramError> {
        if !self.has(IN_PRIVATE) {
            return Ok(None);
        }
        let pre = self.pre_bytes();
        if pre[0] != 2 {
            return Err(bad()); // the pre block is an exec payload version 2 (SWAP-V2.md)
        }
        Ok(Some(ExecView::parse(pre)?))
    }
    pub fn template(&self) -> Result<Option<Template<'a>>, ProgramError> {
        if !self.has(OUT_PRIVATE) {
            return Ok(None);
        }
        Ok(Some(Template::parse(self.dep_bytes())?))
    }

    /// Finalize rules: sane terms, real token programs, routers distinct, never denied, allowlisted unless open mode;
    /// for version 2 also the native sides, the pre block (the same rules as any exec payload) and the deposit template.
    pub fn validate(&self, config_key: &Pubkey, cfg: &[u8], proposal_key: &Pubkey, buffer_key: &Pubkey) -> Result<(), ProgramError> {
        // Version 1: classic Token program only. ExecuteIntent checks the minimum on the escrow and then forwards it to
        // the vault, so a Token-2022 mint with a transfer fee would deliver less than the members' minimum.
        // Version 2 may name Token-2022 for a side: Finalize cannot read the mint, so ExecuteIntent refuses any
        // Token-2022 mint whose extensions break the escrow model (check_mint_2022, on the actual mint account).
        let tok = |k: &[u8; 32]| if self.version == 1 { k == &TOKEN_PROGRAM } else { is_token_prog(k) };
        if self.in_mint() == self.out_mint() || self.amount_in() == 0 || self.min_out() == 0
            || !tok(self.in_token_program()) || !tok(self.out_token_program()) {
            return Err(bad());
        }
        let open_mode = cfg[C_FLAGS] & FLAG_OPEN_MODE != 0;
        let allow_n = cfg[C_ALLOWLIST_COUNT] as usize;
        let allowed = |k: &[u8; 32]| open_mode || (0..allow_n).any(|j| key_at(cfg, C_ALLOWLIST + 32 * j) == k);
        for i in 0..self.n_routers {
            let r = self.router(i);
            if (0..i).any(|j| self.router(j) == r) {
                return Err(bad());
            }
            if is_denied_program(r) || r == &BPF_LOADER_UPGRADEABLE {
                return Err(VaultError::DeniedProgram.into());
            }
            if !allowed(r) {
                return Err(VaultError::NotAllowlisted.into());
            }
        }
        if self.version == 1 {
            return Ok(());
        }
        // A native side is wrapped SOL of the classic Token program (the native mint and SyncNative are classic).
        let native_ok = |m: &[u8; 32], p: &[u8; 32]| m == &NATIVE_MINT && p == &TOKEN_PROGRAM;
        if (self.has(IN_NATIVE) && !native_ok(self.in_mint(), self.in_token_program()))
            || (self.has(OUT_NATIVE) && !native_ok(self.out_mint(), self.out_token_program())) {
            return Err(bad());
        }
        let mut keys = FIXED_ACCOUNTS;
        if let Some(view) = self.pre_view()? {
            // Exactly the checks an exec payload gets at Finalize (P3–P12, P15, P16).
            view.validate(config_key, cfg, proposal_key, buffer_key)?;
            keys += view.n_keys;
        }
        if let Some(t) = self.template()? {
            t.validate(config_key, cfg, proposal_key, buffer_key, self.has(OUT_NATIVE))?;
            if !allowed(&RINGS_POOL) {
                return Err(VaultError::NotAllowlisted.into());
            }
            keys += t.n_acc;
        }
        if keys > MAX_INTENT_ACCOUNTS {
            return Err(VaultError::KeyCountExceeded.into());
        }
        Ok(())
    }
}

/// The Rings deposit an OUT_PRIVATE intent makes with its whole output. Program id: always RINGS_POOL.
pub struct Template<'a> {
    p: &'a [u8],
    pub n_acc: usize,
    data_off: usize,
}

impl<'a> Template<'a> {
    pub fn parse(p: &'a [u8]) -> Result<Self, ProgramError> {
        if p.is_empty() {
            return Err(bad());
        }
        let n = p[0] as usize;
        if n == 0 || n > MAX_TEMPLATE_KEYS {
            return Err(bad());
        }
        let len_off = 1 + 33 * n;
        if len_off + 2 > p.len() {
            return Err(bad());
        }
        let data_off = len_off + 2;
        if data_off + rd_u16(p, len_off) as usize != p.len() {
            return Err(bad());
        }
        Ok(Template { p, n_acc: n, data_off })
    }
    pub fn key(&self, i: usize) -> &'a [u8; 32] { key_at(self.p, 1 + 33 * i) }
    pub fn flags(&self, i: usize) -> u8 { self.p[1 + 33 * i + 32] }
    pub fn data(&self) -> &'a [u8] { &self.p[self.data_off..] }

    /// Where the amount sits: SOL deposits have no interface bump byte, SPL deposits do.
    pub fn amount_off(native: bool) -> usize {
        if native { 69 } else { 70 }
    }

    fn validate(&self, config_key: &Pubkey, cfg: &[u8], proposal_key: &Pubkey, buffer_key: &Pubkey, native: bool) -> Result<(), ProgramError> {
        let vault = key_at(cfg, C_VAULT);
        for i in 0..self.n_acc {
            let (k, f) = (self.key(i), self.flags(i));
            if f & !(T_SIGNER | T_WRITABLE) != 0 {
                return Err(bad());
            }
            if f & T_SIGNER != 0 && k != vault {
                return Err(VaultError::ForbiddenSigner.into());
            }
            if k == config_key || k == proposal_key || k == buffer_key || k == &crate::ID {
                return Err(VaultError::ForbiddenKey.into()); // I5: config, proposal and buffer never reach a CPI
            }
        }
        let d = self.data();
        // tag · assetsLen=1 · kind (0 SOL / 1 SPL + bump) · depositsLen=1 · assetIndex=0 · viewTag · ownerHash · amount · memo=None
        let (len, kind, at) = if native { (DEP_SOL_LEN, 0u8, 3) } else { (DEP_SPL_LEN, 1u8, 4) };
        if d.len() != len || d[0] != DEPOSIT_TAG || d[1] != 1 || d[2] != kind || d[at] != 1 || d[at + 1] != 0 || d[len - 1] != 0 {
            return Err(bad());
        }
        // The view tag is the recipient's Solana address: the vault's own. (The owner hash after it cannot be checked
        // here: it binds the vault's nullifier key, which the program never sees. The approver's screen checks it.)
        if key_at(d, at + 2) != vault {
            return Err(bad());
        }
        // The amount is written at execute (the whole output); what the members approve has zeros there.
        let a = Self::amount_off(native);
        if d[a..a + 8].iter().any(|b| *b != 0) {
            return Err(bad());
        }
        Ok(())
    }
}

/// The per-intent swap authority: the ONLY signer a router ever sees. [config, nonce_le8, "swap"] = 44 B of seeds
/// (32 + 8 + 4; distinct from the 32/37/40/46 B totals of the other PDAs, invariant I13).
pub const SWAP_SEED: &[u8] = b"swap";

pub fn is_token_prog(k: &Pubkey) -> bool {
    k == &TOKEN_PROGRAM || k == &TOKEN_2022_PROGRAM
}

/// Token-2022 mint extension types (u16 LE in each TLV entry). Numbers from the on-chain encoding: the extension
/// union of @solana-program/token-2022 0.9.0 (u16 discriminator = position) and the hand-numbered ExtensionType of
/// @solana/spl-token 0.4.14, which agree. (The standalone ExtensionType enum of @solana-program/token-2022 0.9.0
/// numbers everything from 18 up differently and is NOT the on-chain encoding.)
pub mod ext {
    pub const UNINITIALIZED: u16 = 0;
    pub const TRANSFER_FEE_CONFIG: u16 = 1;
    pub const MINT_CLOSE_AUTHORITY: u16 = 3;
    pub const CONFIDENTIAL_TRANSFER_MINT: u16 = 4;
    pub const DEFAULT_ACCOUNT_STATE: u16 = 6;
    pub const NON_TRANSFERABLE: u16 = 9;
    pub const INTEREST_BEARING_CONFIG: u16 = 10;
    pub const PERMANENT_DELEGATE: u16 = 12;
    pub const TRANSFER_HOOK: u16 = 14;
    pub const CONFIDENTIAL_TRANSFER_FEE_CONFIG: u16 = 16;
    pub const METADATA_POINTER: u16 = 18;
    pub const TOKEN_METADATA: u16 = 19;
    pub const GROUP_POINTER: u16 = 20;
    pub const TOKEN_GROUP: u16 = 21;
    pub const GROUP_MEMBER_POINTER: u16 = 22;
    pub const TOKEN_GROUP_MEMBER: u16 = 23;
    pub const CONFIDENTIAL_MINT_BURN: u16 = 24;
    pub const SCALED_UI_AMOUNT: u16 = 25;
    pub const PAUSABLE: u16 = 26;
}

/// A Token-2022 mint ExecuteIntent can swap: the escrow model (only amount_in leaves, the minimum is measured on the
/// escrow and forwarded 1:1, the escrows close empty) holds for it. An ALLOWLIST of mint extensions; anything else,
/// including account-side types, unknown or future types and malformed data, is refused.
///   Refused: TransferFeeConfig (forwarding loses the fee: less than the minimum arrives, and the escrows cannot close
///   with withheld fees) · ConfidentialTransferMint, ConfidentialTransferFeeConfig, ConfidentialMintBurn (balances
///   the program cannot see) · NonTransferable (nothing can be delivered) · TransferHook with a program set (code the
///   members never saw runs inside every transfer) · PermanentDelegate when the delegate is this swap's authority
///   (the route signs as that authority, so it could move ANY of the vault's balances of the mint, not only amount_in)
///   · on the OUTPUT mint (`output`) any PermanentDelegate at all (security review 2026-11-14: that key could move
///   what the vault just bought, with no proposal; the swap must not be how the vault comes to hold such a token).
///   Allowed (issuer powers the vault already accepts by holding the token; at worst the swap reverts, nothing is
///   lost): on the INPUT mint a PermanentDelegate other than the swap authority (refusing it would trap a vault that
///   holds the token) · DefaultAccountState (frozen new escrows: reverts) · Pausable (paused: reverts) · TransferHook
///   with no program · MintCloseAuthority (closable only at supply 0) · InterestBearingConfig, ScaledUiAmount (display
///   only, raw amounts unchanged) · metadata and group pointers/data.
/// Layout: mint 82 B, then (iff extended) zero padding to 165, account type 1 at 165, TLV entries from 166
/// (type u16, length u16, value), ending where Token-2022 itself stops reading: fewer than 2 bytes left or type 0.
pub fn check_mint_2022(d: &[u8], swap_auth: &[u8; 32], output: bool) -> Result<(), ProgramError> {
    let unsafe_mint = || -> ProgramError { VaultError::UnsafeMint.into() };
    if d.len() == 82 {
        return Ok(());
    }
    if d.len() <= 165 || d[82..165].iter().any(|b| *b != 0) || d[165] != 1 {
        return Err(unsafe_mint());
    }
    let mut i = 166;
    while d.len() - i >= 2 {
        let ty = rd_u16(d, i);
        if ty == ext::UNINITIALIZED {
            break;
        }
        if d.len() - i < 4 {
            return Err(unsafe_mint());
        }
        let len = rd_u16(d, i + 2) as usize;
        let v = i + 4;
        if len > d.len() - v {
            return Err(unsafe_mint());
        }
        let ok = match ty {
            // The value is one key; all zero = no delegate (the issuer gave the power up).
            ext::PERMANENT_DELEGATE => len == 32 && if output { is_zero32(&d[v..v + 32]) } else { key_at(d, v) != swap_auth },
            ext::TRANSFER_HOOK => len == 64 && key_at(d, v + 32) == &[0u8; 32], // authority 32 · program_id 32 (0 = none)
            ext::MINT_CLOSE_AUTHORITY | ext::DEFAULT_ACCOUNT_STATE | ext::INTEREST_BEARING_CONFIG | ext::METADATA_POINTER
            | ext::TOKEN_METADATA | ext::GROUP_POINTER | ext::TOKEN_GROUP | ext::GROUP_MEMBER_POINTER
            | ext::TOKEN_GROUP_MEMBER | ext::SCALED_UI_AMOUNT | ext::PAUSABLE => true,
            _ => false,
        };
        if !ok {
            return Err(unsafe_mint());
        }
        i = v + len;
    }
    Ok(())
}
