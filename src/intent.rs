//! Swap intents: members approve TERMS, not a route.
//! No aggregator route survives an hours-long M-of-N approval (Jupiter routes expire with the blockhash), so members WOTS-sign:
//! sell up to `amount_in` of `in_mint` for at least `min_out` of `out_mint`, before valid_until, only through these routers.
//! At execute time anyone supplies a fresh route (ExecuteIntent); the program enforces the terms.
//!
//! Payload (kind 2), version 1, fixed layout, 146 + 32·n bytes:
//!   0 version=1 · 1 in_mint · 33 out_mint · 65 in_token_program · 97 out_token_program · 129 amount_in u64 · 137 min_out u64
//!   · 145 n_routers (1..=4) · 146 routers[n]
//!
//! Version 2 (launch-plan/SWAP-V2.md, decided 2026-11-12: one proposal = one swap, native SOL on either side).
//! Flag bits 4 and 8 were the Helius Rings sides; they are retired and rejected.
//!   0 version=2 · 1 flags (IN_NATIVE 1 · OUT_NATIVE 2; bit 4 IN_PRIVATE and bit 8 OUT_PRIVATE retired) · 2 in_mint
//!   · 34 out_mint · 66 in_token_program · 98 out_token_program · 130 amount_in u64 · 138 min_out u64
//!   · 146 n_routers · 147 routers[n] and nothing after.
//!   A side's token program may be Token-2022 (2026-11-12), never
//!   on a native side; ExecuteIntent then refuses the mint unless its extensions pass check_mint_2022.
use crate::compat::Pubkey;
use pinocchio::error::ProgramError;

use crate::error::VaultError;
use crate::state::*;

pub const MAX_ROUTERS: usize = 4;

pub const IN_NATIVE: u8 = 1;
pub const OUT_NATIVE: u8 = 2;
/// Retired Rings unshield side. `Intent::parse` returns `PrivateInRetired` when this bit is set.
pub const IN_PRIVATE: u8 = 4;
/// Retired Rings deposit side. `Intent::parse` returns `PrivateOutRetired` when this bit is set and bit 4 is not.
pub const OUT_PRIVATE: u8 = 8;
const ALL_FLAGS: u8 = IN_NATIVE | OUT_NATIVE;

/// The fixed accounts of ExecuteIntent.
pub const FIXED_ACCOUNTS: usize = 14;

pub struct Intent<'a> {
    p: &'a [u8],
    pub n_routers: usize,
    pub version: u8,
    pub flags: u8,
    /// Offset of in_mint: 1 for version 1, 2 for version 2.
    b: usize,
}

fn bad() -> ProgramError {
    VaultError::BadIntent.into()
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
            return Ok(Intent { p, n_routers: n, version: 1, flags: 0, b: 1 });
        }
        if p[0] != 2 || p.len() < 147 {
            return Err(bad());
        }
        let flags = p[1];
        // Retired Rings bits, before the unknown-bit check, so they are not BadIntent.
        // Bit 4 wins when both are set.
        if flags & IN_PRIVATE != 0 {
            return Err(VaultError::PrivateInRetired.into());
        }
        if flags & OUT_PRIVATE != 0 {
            return Err(VaultError::PrivateOutRetired.into());
        }
        if flags & !ALL_FLAGS != 0 {
            return Err(bad());
        }
        let n = p[146] as usize;
        if n == 0 || n > MAX_ROUTERS || p.len() != 147 + 32 * n {
            return Err(if p.len() < 147 + 32 * n { bad() } else { VaultError::TrailingBytes.into() });
        }
        Ok(Intent { p, n_routers: n, version: 2, flags, b: 2 })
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

    /// Finalize rules: sane terms, real token programs, routers distinct, never denied, allowlisted unless open mode;
    /// for version 2 also the native sides. Flag bits 4 and 8 never reach here: parse rejects them.
    pub fn validate(&self, _config_key: &Pubkey, cfg: &[u8], _proposal_key: &Pubkey, _buffer_key: &Pubkey) -> Result<(), ProgramError> {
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
