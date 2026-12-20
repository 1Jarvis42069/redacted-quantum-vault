//! ExecuteExec (14) and ExecuteConfig (16), V4-DESIGN.md §2.7–§2.8. Permissionless.
//!
//! ExecuteExec replays the frozen instruction set as the vault PDA. Order (I9): every check, then release the lock,
//! then the CPIs, then the post-checks (§6.2), then close. Any failure reverts the whole transaction. No member key
//! changes here: a key is replaced the moment its signature counts (Approve) or is shown unused (Retire).
//! Issuer signing is isolated to human-authorized, direct token-program steps.
use crate::compat::{AccountInfoExt, Rent, sol_log_data};
use pinocchio::{
    AccountView as AccountInfo,
    instruction::{InstructionAccount as AccountMeta, InstructionView as Instruction},
    cpi::{Seed, Signer},
    cpi::invoke_signed_with_slice as slice_invoke_signed,
    error::ProgramError,
    sysvars::Sysvar,
    ProgramResult,
};

use crate::{
    error::VaultError,
    payload::{ConfigChange, ExecView, Fill, F_SIGNER, F_WRITABLE},
    state::*,
    util::{close_to, now},
};

/// Checks 1–6 shared by both executes (and 8: the rent goes back to whoever fronted it).
pub(crate) fn ready(cfg: &[u8], p: &[u8], kind: u8, nonce: u64, recipient: &AccountInfo, t: i64) -> ProgramResult {
    if p[P_KIND] != kind {
        return Err(VaultError::WrongKind.into());
    }
    if rd_u64(p, P_NONCE) != nonce {
        return Err(VaultError::NonceMismatch.into());
    }
    if p[P_STATUS] != STATUS_ACTIVE {
        return Err(VaultError::NotFinalized.into());
    }
    let reached = rd_i64(p, P_THRESHOLD_AT);
    if p[P_COUNT] < cfg[C_THRESHOLD] || reached == 0 {
        return Err(VaultError::BelowThreshold.into());
    }
    // Same as veto5: a threshold time near i64::MAX plus the lock must not wrap into the past.
    let unlock = reached.checked_add(rd_u32(p, P_TIME_LOCK) as i64).ok_or(ProgramError::ArithmeticOverflow)?;
    if t < unlock {
        return Err(VaultError::TimeLocked.into());
    }
    if t > rd_i64(p, P_VALID_UNTIL) {
        return Err(VaultError::Expired.into());
    }
    if recipient.address().as_array() != key_at(p, P_PROPOSER) {
        return Err(VaultError::WrongRentRecipient.into());
    }
    Ok(())
}

fn nonce_of(data: &[u8]) -> Result<u64, ProgramError> {
    if data.len() != 8 {
        return Err(VaultError::MalformedData.into());
    }
    Ok(rd_u64(data, 0))
}

// ---- §6.2 post-check snapshots ----
/// What snapshot() records of a key before an execute, as bits.
pub(crate) type Pre = u128; // bits 0-45 as below; bits 64-127 an initialized mint's supply (audit r4)
const PRE_TOKEN_OWNER: Pre = 1; // token account owned by the vault
const PRE_MINT_AUTH: Pre = 2; // mint whose mint authority is the vault
const PRE_FREEZE_AUTH: Pre = 4; // mint whose freeze authority is the vault
const PRE_STAKE: Pre = 8; // stake account whose staker or withdrawer is the vault
const PRE_FEE_AUTH: Pre = 16; // Token-2022 mint whose transfer-fee withdraw authority is the vault (review 2026-11-16 round 2)
const PRE_FREEZE_FOREIGN: Pre = 64; // initialized mint whose freeze authority was another key's (audit r4, reviewer M)
const PRE_FEE_FOREIGN: Pre = 32; // initialized mint whose transfer-fee withdraw authority was another key's (audit r4, reviewer program H)
const PRE_HOOK_FIXED: Pre = 1 << 48; // initialized mint with a transfer-hook program and no hook authority (audit r4, reviewer program M)
const PRE_MINTED: Pre = 1 << 49; // the supply rose at some step boundary of this execute (audit r5: mint then burn)
const PRE_RECREATED: Pre = 1 << 50; // not an initialized mint at the start or at some step boundary: what is a mint later is a new one (audit r7; the start: owner 11-22 item 16)
const PRE_FEE_HIGH: Pre = 1 << 51; // initialized mint with a transfer fee setting above 10% at the start: bounded by check_fees instead (owner 11-22 item 16)
pub(crate) fn is_token_program(k: &[u8; 32]) -> bool {
    k == &TOKEN_PROGRAM || k == &TOKEN_2022_PROGRAM
}
pub(crate) fn is_token_account(d: &[u8]) -> bool {
    d.len() == 165 || (d.len() > 165 && d[165] == 2)
}
fn is_mint(d: &[u8]) -> bool {
    d.len() == 82 || (d.len() > 165 && d[165] == 1)
}
/// COption<Pubkey> at `o`: u32 tag (0 None, 1 Some) then the key. VERIFY-11 offsets.
fn coption_is(d: &[u8], o: usize, who: &[u8; 32]) -> bool {
    rd_u32(d, o) == 1 && key_at(d, o + 4) == who
}
/// Canonical, stateless signer for this vault's issuer powers.
pub(crate) fn issuer_address(vault: &[u8; 32]) -> ([u8; 32], u8) {
    crate::compat::find_program_address(&[b"issuer", vault], &crate::ID)
}

// Lazily derive only when a non-vault, nonzero authority needs classification.
struct MintKeys<'a> {
    vault: &'a [u8; 32],
    issuer: core::cell::OnceCell<[u8; 32]>,
    peers: &'a [[u8; 32]], // other vaults' issuer signers this execution may move powers to (peer_issuers)
}
impl<'a> MintKeys<'a> {
    fn new(vault: &'a [u8; 32]) -> Self { Self::with_peers(vault, &[]) }
    fn with_peers(vault: &'a [u8; 32], peers: &'a [[u8; 32]]) -> Self { Self { vault, issuer: core::cell::OnceCell::new(), peers } }
    fn issuer(&self, a: &[u8; 32]) -> bool {
        a != self.vault && a != &[0; 32] && a == self.issuer.get_or_init(|| issuer_address(self.vault).0)
    }
    fn owns(&self, a: &[u8; 32]) -> bool { a == self.vault || self.issuer(a) }
    /// Owns it, or it is a peer vault's issuer signer: where a controlled power may end up.
    fn keeps(&self, a: &[u8; 32]) -> bool { self.owns(a) || self.peers.contains(a) }
    // Creation rules are strict: a proven peer is still foreign until we hand it a power we held.
    fn foreign(&self, a: &[u8; 32]) -> bool { a != &[0; 32] && !self.owns(a) }
    fn option(&self, d: &[u8], off: usize) -> bool { rd_u32(d, off) == 1 && self.owns(key_at(d, off + 4)) }
}

// The 18 issuer powers fit in previously unused Pre bits (23..31 and 54..62).
fn issuer_bit(k: usize) -> Pre { 1 << if k < 9 { 23 + k } else { 54 + k - 9 } }
const PRE_ISSUER: Pre = (0x1ff << 23) | (0x1ff << 54);
const PRE_VAULT_MINT: Pre = 1 << 7;
const PRE_VAULT_DELEGATE: Pre = 1 << 63;
fn mint_power(d: &[u8], k: usize) -> Option<&[u8; 32]> {
    match k {
        0 => (rd_u32(d, 0) == 1).then(|| key_at(d, 4)),
        1 => (rd_u32(d, 46) == 1).then(|| key_at(d, 50)),
        2 => fee_authority(d),
        _ => ext_auth(d, &EXT_AUTHS[k - 3]),
    }
}
fn latch_mint_signers(d: &[u8], pre: &mut Pre, keys: &MintKeys) {
    if coption_is(d, 0, keys.vault) { *pre |= PRE_VAULT_MINT; }
    if ext_auth(d, &EXT_AUTHS[4]) == Some(keys.vault) { *pre |= PRE_VAULT_DELEGATE; }
    for k in 0..18 {
        if mint_power(d, k).is_some_and(|a| keys.issuer(a)) { *pre |= issuer_bit(k); }
    }
}
fn check_issuer_powers(d: &[u8], pre: Pre, keys: &MintKeys) -> ProgramResult {
    if pre & PRE_ISSUER == 0 { return Ok(()); }
    for k in 0..18 {
        let now = mint_power(d, k).filter(|a| *a != &[0; 32]);
        // Once isolated, a power never returns to the vault or another key, only to a peer vault's issuer signer
        // (peer_issuers, s2-03). Fee-withdraw cannot be renounced.
        if pre & issuer_bit(k) != 0 && !now.map_or(k != 2, |a| keys.issuer(a) || keys.peers.contains(a)) {
            return Err(VaultError::TokenAuthorityChanged.into());
        }
    }
    Ok(())
}
fn coption_none(d: &[u8], o: usize) -> bool {
    rd_u32(d, o) == 0
}
fn closed(a: &AccountInfo) -> bool {
    a.lamports() == 0 || a.owner_bytes() == &SYSTEM_PROGRAM
}

pub(crate) fn snapshot(a: &AccountInfo, vault: &[u8; 32]) -> Result<Pre, ProgramError> {
    let keys = MintKeys::new(vault);
    let mut s: Pre = 0;
    if is_token_program(a.owner_bytes()) {
        let d = a.try_borrow()?;
        if is_token_account(&d) && key_at(&d, 32) == vault {
            s |= PRE_TOKEN_OWNER;
        } else if is_mint(&d) && d[45] != 0 {
            // Initialized only (audit r4, reviewer program H): Token-2022 lets anyone add extensions to a mint account not
            // yet initialized, with no signature, so what an uninitialized account names counts for nothing here. (The
            // current Token-2022 writes no account type before InitializeMint, so such an account is no mint at all
            // here today; this keeps that true if it ever does.)
            if keys.option(&d, 0) {
                s |= PRE_MINT_AUTH;
            }
            if keys.option(&d, 46) {
                s |= PRE_FREEZE_AUTH;
            }
            if fee_authority(&d).is_some_and(|a| keys.owns(a)) {
                s |= PRE_FEE_AUTH;
            }
            if fee_authority(&d).is_some_and(|a| keys.foreign(a)) {
                s |= PRE_FEE_FOREIGN;
            }
            if rd_u32(&d, 46) == 1 && keys.foreign(key_at(&d, 50)) {
                s |= PRE_FREEZE_FOREIGN;
            }
            if hook_fixed(&d) {
                s |= PRE_HOOK_FIXED;
            }
            if fee_over_cap(&d) {
                s |= PRE_FEE_HIGH;
            }
            s |= (rd_u64(&d, 36) as Pre) << 64;
            for (k, slot) in EXT_AUTHS.iter().enumerate() {
                if ext_auth(&d, slot).is_some_and(|a| keys.owns(a)) {
                    s |= 1 << (PRE_EXT_SHIFT + k as u32);
                }
                if ext_auth(&d, slot).is_some_and(|a| keys.foreign(a)) {
                    s |= 1 << (PRE_EXT_FOREIGN_SHIFT + k as u32);
                }
            }
            latch_mint_signers(&d, &mut s, &keys);
            return Ok(s);
        }
    } else if a.owner_bytes() == &STAKE_PROGRAM {
        let d = a.try_borrow()?;
        if d.len() >= 76 && (key_at(&d, 12) == vault || key_at(&d, 44) == vault) {
            s |= PRE_STAKE;
        }
    }
    // owner 11-22 item 16: not an initialized mint at the start, so a mint here later is made in this execute.
    Ok(s | PRE_RECREATED)
}

/// At each step boundary (audit r4 reviewer H1, r5): the supply recorded for a mint is the lowest seen so far in this
/// execute, so a burn and then a mint count as minting; a rise is remembered (PRE_MINTED), so a mint and then a burn do
/// too. An account that is not an initialized mint there (closed, re-owned, not yet initialized) has no supply and loses
/// every "another key's before" exemption: what is a mint later is a new one. While the vault is its mint authority,
/// that is recorded as if it had been before, so it is not handed on later (a freeze authority handed on after minting
/// is already refused: foreign afterwards, not before) (audit r5, reviewer program M, reviewer
/// M: made here, minted, mint authority given to another key). Only between steps: what one CPI does inside itself is
/// seen at its end (and a token program's Batch is refused, error 79).
pub(crate) fn latch_token_owner(a: &AccountInfo, pre: &mut Pre, vault: &[u8; 32]) -> ProgramResult {
    if !closed(a) && is_token_program(a.owner_bytes()) && { let d = a.try_borrow()?; is_token_account(&d) && key_at(&d, 32) == vault } {
        *pre |= PRE_TOKEN_OWNER;
    }
    Ok(())
}

#[cfg(test)] // the program calls lower_supply_to
pub(crate) fn lower_supply(a: &AccountInfo, pre: &mut Pre, vault: &[u8; 32]) -> ProgramResult {
    lower_supply_to(a, pre, vault, &[])
}
pub(crate) fn lower_supply_to(a: &AccountInfo, pre: &mut Pre, vault: &[u8; 32], peers: &[[u8; 32]]) -> ProgramResult {
    let keys = MintKeys::with_peers(vault, peers);
    let mint = !closed(a) && is_token_program(a.owner_bytes()) && {
        let d = a.try_borrow()?;
        is_mint(&d) && d[45] != 0
    };
    let now: Pre = if mint {
        let d = a.try_borrow()?;
        if keys.option(&d, 0) {
            *pre |= PRE_MINT_AUTH;
        }
        // Freeze, hook and pause acquired mid-execute must also stay in the balance-guard history (N2).
        if keys.option(&d, 46) {
            *pre |= PRE_FREEZE_AUTH;
        }
        for k in [EXT_HOOK, EXT_PAUSE] {
            if ext_auth(&d, &EXT_AUTHS[k as usize]).is_some_and(|a| keys.owns(a)) {
                *pre |= 1 << (PRE_EXT_SHIFT + k);
            }
        }
        // Audit r10 (reviewer P1, reviewer H): the fee-withdraw authority stays with the vault at every step boundary, not only
        // at the end (v4 and the swap pre block post-check once): lent to another key for one step, it could withdraw
        // the confidential withheld fees there and be handed back before the end.
        // Audit r11 (reviewer M): an authority the vault gains during the execute is remembered too, so it is not given up
        // or lent out later in the same execute.
        if fee_authority(&d).is_some_and(|a| keys.owns(a)) {
            *pre |= PRE_FEE_AUTH;
        } else if *pre & PRE_FEE_AUTH != 0 && !fee_authority(&d).is_some_and(|a| keys.peers.contains(a)) {
            return Err(VaultError::TokenAuthorityChanged.into());
        }
        // owner 11-22 item 16: a transfer-fee config authority the vault gains is remembered too, so it is not handed to
        // another key later in the same execute (post_check; giving it up stays allowed).
        if ext_auth(&d, &EXT_AUTHS[0]).is_some_and(|a| keys.owns(a)) {
            *pre |= 1 << PRE_EXT_SHIFT;
        }
        // Audit r21 (reviewer M): and a permanent delegate the vault gains, for check_confidential.
        if ext_auth(&d, &EXT_AUTHS[4]).is_some_and(|a| keys.owns(a)) {
            *pre |= 1 << (PRE_EXT_SHIFT + 4);
        }
        latch_mint_signers(&d, pre, &keys);
        rd_u64(&d, 36) as Pre
    } else {
        // The vault's own authority bits stay (they forbid handing those authorities on: audit r7, reviewer L, a hook
        // authority handed on by a close and re-create); PRE_RECREATED takes away the exemption the vault's hook
        // authority gives to a fixed hook (audit r6, reviewers program M: a fixed hook on the re-created mint).
        *pre = (*pre & !PRE_FOREIGN) | PRE_RECREATED;
        0
    };
    if now > *pre >> 64 {
        *pre |= PRE_MINTED;
    }
    if now < *pre >> 64 {
        *pre = (*pre & u64::MAX as Pre) | (now << 64);
    }
    Ok(())
}
pub(crate) fn lower_supplies(view: &ExecView, keys_ai: &[AccountInfo], pre: &mut [Pre; MAX_KEYS], vault: &[u8; 32], peers: &[[u8; 32]], human: bool) -> ProgramResult {
    for i in 0..view.n_keys {
        if view.flags(i) & F_WRITABLE != 0 {
            // Every authority rule at every step boundary, as v5 does (audit r11, reviewer L: v4 and the swap pre block
            // checked them only at the end, so a freeze, delegate or hook authority could be lent out for one step).
            post_check_to(&keys_ai[i], pre[i], vault, peers, human, keys_ai)?;
            lower_supply_to(&keys_ai[i], &mut pre[i], vault, peers)?;
            // v4 and the swap pre block (v5 measures what such an account takes out, an empty declaration as all zero:
            // tests_v5, owner 11-22 item 34): a token account that comes to be the vault's mid-execute keeps its owner from
            // then on (audit r12, reviewer L).
            latch_token_owner(&keys_ai[i], &mut pre[i], vault)?;
        }
    }
    Ok(())
}

/// Unchanged mints whose authority rules depend on balances in other committed accounts (N1/N3).
/// Every other unchanged account has already passed its self-contained authority checks.
pub(crate) fn balance_sensitive(pre: Pre) -> bool {
    // T18 (reviewer): the transfer-fee config authority (EXT_AUTHS[0]) joins the handoff gate below, so it is listed
    // with the other balance-sensitive powers (defence in depth: a mint whose config moved has changed bytes anyway).
    pre & (PRE_FREEZE_AUTH | (1 << PRE_EXT_SHIFT) | (1 << (PRE_EXT_SHIFT + 4)) | (1 << (PRE_EXT_SHIFT + EXT_HOOK)) | (1 << (PRE_EXT_SHIFT + EXT_PAUSE)) | (1 << (PRE_EXT_FOREIGN_SHIFT + 4))) != 0
}

pub(crate) fn post_check(a: &AccountInfo, pre: Pre, vault: &[u8; 32], human: bool) -> ProgramResult {
    post_check_to(a, pre, vault, &[], human, &[])
}
/// post_check with `peers` (peer_issuers): a mint power the vault or its issuer held may also end with one of them.
pub(crate) fn post_check_to(a: &AccountInfo, pre: Pre, vault: &[u8; 32], peers: &[[u8; 32]], human: bool, keys_ai: &[AccountInfo]) -> ProgramResult {
    let keys = MintKeys::with_peers(vault, peers);
    if pre & PRE_STAKE != 0 && !closed(a) && a.owner_bytes() != &STAKE_PROGRAM {
        return Err(VaultError::StakeAuthorityChanged.into()); // a stake account the vault controlled is now something else (review 2026-11-16)
    }
    if is_token_program(a.owner_bytes()) && a.lamports() > 0 {
        let d = a.try_borrow()?;
        if is_token_account(&d) {
            let ours = key_at(&d, 32) == vault;
            if pre & PRE_TOKEN_OWNER != 0 && !ours {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
            // Any vault-owned token account (including one created during this execute) carries no delegate and
            // no foreign close authority: either would be a classical-key path to the vault's funds.
            if ours && (!coption_none(&d, 72) || !(coption_none(&d, 129) || coption_is(&d, 129, vault))) {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
        } else if is_mint(&d) {
            check_issuer_powers(&d, pre, &keys)?;
            // A held mint/freeze authority stays ours, moves to a proven peer, or is renounced by full humans only.
            if pre & PRE_MINT_AUTH != 0 && !((human && coption_none(&d, 0)) || (rd_u32(&d, 0) == 1 && keys.keeps(key_at(&d, 4)))) {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
            if pre & PRE_FREEZE_AUTH != 0 && !((human && coption_none(&d, 46)) || (rd_u32(&d, 46) == 1 && keys.keeps(key_at(&d, 50)))) {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
            // Fee-withdraw may move to a proven peer (fees count as lost), but cannot be renounced:
            // None strands fees even on accounts this proposal does not name.
            if pre & PRE_FEE_AUTH != 0 && !fee_authority(&d).is_some_and(|a| keys.keeps(a)) {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
            // Rounds 4/5: a peer must not gain the ability to seize or lock committed vault balances.
            // Empty those accounts before handing over the power; this also covers read-only committed accounts.
            // A confidential balance cannot be proven empty, even when its public amount is zero.
            let peer = |a: &[u8; 32]| !keys.owns(a) && keys.peers.contains(a);
            // N4: a power acquired on a mint created/recreated here is not a pre-existing handoff,
            // even when another authority controls minting and no supply rises in this execution.
            let created_handoff = pre & PRE_RECREATED != 0 && (
                (pre & PRE_FEE_AUTH != 0 && fee_authority(&d).is_some_and(peer)) ||
                (pre & PRE_FREEZE_AUTH != 0 && mint_power(&d, 1).is_some_and(peer)) ||
                EXT_AUTHS.iter().enumerate().any(|(k, slot)| pre & (1 << (PRE_EXT_SHIFT + k as u32)) != 0 && ext_auth(&d, slot).is_some_and(peer)));
            if created_handoff {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
            let freeze_moved = pre & PRE_FREEZE_AUTH != 0 && mint_power(&d, 1).is_some_and(peer);
            let delegate_moved = pre & (1 << (PRE_EXT_SHIFT + 4)) != 0 && ext_auth(&d, &EXT_AUTHS[4]).is_some_and(peer);
            let hook_moved = pre & (1 << (PRE_EXT_SHIFT + EXT_HOOK)) != 0 && ext_auth(&d, &EXT_AUTHS[EXT_HOOK as usize]).is_some_and(peer);
            let pause_moved = pre & (1 << (PRE_EXT_SHIFT + EXT_PAUSE)) != 0 && ext_auth(&d, &EXT_AUTHS[EXT_PAUSE as usize]).is_some_and(peer);
            // T18 (reviewer, r5 I-1): the transfer-fee config authority at a peer can raise the fee on every later
            // transfer out of A's committed accounts (up to the 10% cap B's own executions keep), so it is a handoff too.
            let fee_config_moved = pre & (1 << PRE_EXT_SHIFT) != 0 && ext_auth(&d, &EXT_AUTHS[0]).is_some_and(peer);
            let minted = pre & PRE_MINTED != 0 || rd_u64(&d, 36) as Pre > pre >> 64;
            // A pre-existing foreign delegate may accompany third-party minting, but not balances retained by A.
            let foreign_delegate_minted = minted && ext_auth(&d, &EXT_AUTHS[4]).is_some_and(|a| keys.foreign(a));
            // T18 (r5 R3, the N3 remainder): when A itself mints (A or its issuer holds or held the mint authority),
            // a grandfathered foreign freeze, hook or pause authority must not end up over balances A retains either.
            // Restricted to A-minted supply so a third party's LP/receipt mint with a foreign freeze still pays A.
            let a_mints = pre & PRE_MINT_AUTH != 0 || keys.option(&d, 0);
            let foreign_power_minted = minted && a_mints && (
                (rd_u32(&d, 46) == 1 && keys.foreign(key_at(&d, 50))) ||
                ext_auth(&d, &EXT_AUTHS[EXT_HOOK as usize]).is_some_and(|a| keys.foreign(a)) ||
                ext_auth(&d, &EXT_AUTHS[EXT_PAUSE as usize]).is_some_and(|a| keys.foreign(a)));
            if freeze_moved || delegate_moved || hook_moved || pause_moved || fee_config_moved || foreign_delegate_minted || foreign_power_minted {
                for t in keys_ai {
                    if t.owner_bytes() == a.owner_bytes() && !closed(t) {
                        let td = t.try_borrow()?;
                        // T18 (r5 R2): owned by the vault or by A's issuer PDA (keys.owns), as everywhere else.
                        if is_token_account(&td) && key_at(&td, 0) == a.address().as_array()
                            && keys.owns(key_at(&td, 32)) && (rd_u64(&td, 64) != 0 || ext(&td, 5).is_some()) {
                            return Err(VaultError::TokenAuthorityChanged.into());
                        }
                    }
                }
            }
            // Audit r3 (reviewer program H) and r4 (reviewer program H): on a mint the vault mints (before or after), no authority
            // is another key's afterwards unless it was another key's before: not on a mint made here (a permanent
            // delegate named at creation would take every token the vault mints, past the declaration and the limits),
            // not by extensions planted on the account before it was initialized, not by a close and re-create.
            // Audit r4 (reviewer H2): and a mint whose supply rose in this execute (made here, minted, then renounced: its
            // authority before and after is no longer the vault's, yet the vault minted on it).
            let vault_mints = pre & PRE_MINT_AUTH != 0 || keys.option(&d, 0) || minted;
            if vault_mints && pre & (PRE_FEE_FOREIGN | PRE_FEE_AUTH) == 0 && fee_authority(&d).is_some_and(|now| keys.foreign(now)) {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
            // Audit r4 (reviewer program M, reviewer M): tokens minted in this execute, by whatever authority (the vault, a token
            // multisig listing it, a mint made here and renounced after), gain no new foreign permanent delegate.
            // Round 4 L2: an already foreign delegate is grandfathered, as for freeze and fees; a held power may move
            // under the handoff checks above. A new mint has neither exemption.
            if minted && pre & ((1 << (PRE_EXT_FOREIGN_SHIFT + 4)) | (1 << (PRE_EXT_SHIFT + 4))) == 0 && ext_auth(&d, &(12, 0)).is_some_and(|now| keys.foreign(now)) {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
            // Nor a freeze authority of another key, which could freeze every account of the vault's token (reviewer r4).
            if vault_mints && pre & (PRE_FREEZE_FOREIGN | PRE_FREEZE_AUTH) == 0 && rd_u32(&d, 46) == 1 && keys.foreign(key_at(&d, 50)) {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
            // A mint authority of another key afterwards is refused above only where the vault held it at the start or at
            // a step boundary (PRE_MINT_AUTH). The audit r7 rule for any supply rise is gone (audit r8, reviewer M, reviewer and
            // reviewer L): it refused a pool program's own LP mint made and minted to the vault in one step; a mint made
            // with the vault as authority and handed on inside one CPI is the single-CPI residual.
            // Nor a transfer-hook program nobody can change (no hook authority): it runs on every transfer of the token and
            // could refuse them all, for good (audit r4, reviewer program M: planted on the account before InitializeMint, or
            // named at creation). The loop below sees only the authority, and a zero one is not foreign.
            // Giving up the vault's own hook authority is the members' choice, like renouncing the mint (audit r5, reviewer
            // and reviewer program L).
            let own_hook = pre & 1 << (PRE_EXT_SHIFT + EXT_HOOK) != 0 && pre & PRE_RECREATED == 0;
            if vault_mints && pre & PRE_HOOK_FIXED == 0 && !own_hook && hook_fixed(&d) {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
            // owner 11-22 item 16: no transfer fee above 10% (older or newer setting) on a mint made in this execute or whose
            // transfer-fee config authority the vault holds or held (at the start or a step boundary). A fee above 10% the
            // mint already had at the start may stay or be lowered, never raised: check_fees (lead review of 400999f).
            if (pre & PRE_RECREATED != 0 || pre & 1 << PRE_EXT_SHIFT != 0 || ext_auth(&d, &EXT_AUTHS[0]).is_some_and(|a| keys.owns(a))) && pre & PRE_FEE_HIGH == 0 && fee_over_cap(&d) {
                return Err(VaultError::UnsafeMint.into());
            }
            // Nor confidential minting (audit r5, reviewers program L): it raises an encrypted supply, so neither the
            // spend limits nor `minted` would see it. Only where the vault is (or was) mint authority: a third party's
            // receipt token minted to the vault is not the vault minting (audit r6, reviewer program L, reviewer program L).
            if (pre & PRE_MINT_AUTH != 0 || keys.option(&d, 0)) && ext(&d, 24).is_some() {
                return Err(VaultError::ConfidentialUnsupported.into());
            }
            // (Confidential transfers on a mint whose mint authority and permanent delegate are both the vault's:
            // check_confidential, per step; owner 11-22 F1 replaced item 27's refusal here.)
            // Held extension powers may stay ours, move to a proven peer, or be renounced by full humans only.
            // Creation rules below still treat every peer as foreign.
            for (k, slot) in EXT_AUTHS.iter().enumerate() {
                let foreign = ext_auth(&d, slot).is_some_and(|now| keys.foreign(now));
                let held = pre & (1 << (PRE_EXT_SHIFT + k as u32)) != 0;
                let now = ext_auth(&d, slot).filter(|a| *a != &[0; 32]);
                if held && !now.map_or(human, |a| keys.keeps(a)) {
                    return Err(VaultError::TokenAuthorityChanged.into());
                }
                // Audit r2 (reviewer): nor does the vault's mint authority create one for another key. Metadata and group
                // extensions can be added to a live mint with the mint authority's signature, naming any update authority.
                if vault_mints && !held && pre & (1 << (PRE_EXT_FOREIGN_SHIFT + k as u32)) == 0 && foreign {
                    return Err(VaultError::TokenAuthorityChanged.into());
                }
            }
        }
        return Ok(());
    }
    if pre & PRE_STAKE != 0 && !closed(a) {
        let d = a.try_borrow()?;
        if a.owner_bytes() != &STAKE_PROGRAM || d.len() < 76 || key_at(&d, 12) != vault || key_at(&d, 44) != vault {
            return Err(VaultError::StakeAuthorityChanged.into());
        }
        return Ok(());
    }
    if pre & PRE_TOKEN_OWNER != 0 && !closed(a) {
        return Err(VaultError::TokenAuthorityChanged.into());
    }
    Ok(())
}

// ---- spend limits (exec payload version 3, owner 2026-11-16) ----
// The approval screen simulates a proposal, but a called program can act differently when the vault program calls it.
// So the members approve, inside the payload, the most each vault holding may lose; the program measures every
// writable holding before and after the instructions and refuses the whole execution if one lost more (review
// 2026-11-16 round 1: each holding records WHAT it is, so a recreated account of another asset counts as a loss).
//   vault PDA: its lamports.
//   token account the vault owns: amount + withheld transfer fees (Token-2022 type 2); its lamports may drop by at most
//     the rent of its size, plus, for wrapped SOL, the amount it lost. A confidential balance (type 5) is refused.
//   stake account the vault controls: its lamports.
//   mint whose mint authority or transfer-fee withdraw authority is the vault: what it may still mint (u64::MAX - supply,
//     so minting counts as a loss the members must allow) + the fees withheld on it.

const H_VAULT: u8 = 1;
pub(crate) const H_TOKEN: u8 = 2;
const H_STAKE: u8 = 3;
pub(crate) const H_MINT: u8 = 4;
const H_FEES: u8 = 5; // fees withheld on someone else's token account, under a mint whose fee-withdraw authority is the vault

#[derive(Clone, Copy)]
pub(crate) struct Held {
    pub(crate) kind: u8,
    prog: [u8; 32], // the token program (token accounts and mints)
    mint: [u8; 32], // the token account's mint
    value: u64,
    fees: u64, // mints and vault token accounts: the withheld part of `value`
    room: u64, // mints: u64::MAX - supply while the vault is mint authority (the other part of `value`)
    pub(crate) auth: bool, // mints: the vault was its mint authority
    fee_auth: bool, // mints: the vault was its transfer-fee withdraw authority
    lamports: u64,
    len: usize,
    /// Its SOL is the vault's: the vault itself, a vault token account only the vault can close, a stake account the
    /// vault withdraws. SOL arriving anywhere else has left the vault, even at a holding counted for its tokens or its
    /// mint capacity (audit r1, reviewer: an empty token account's rent closed into a mint someone else can close).
    pub(crate) own_lamports: bool,
    /// A Token-2022 wrapped-SOL account (is_native set): its Transfer moves SOL, which counts only as that mint's
    /// tokens (only classic wrapped SOL is SOL: round 15; audit r21 reviewer F4).
    native2022: bool,
}
impl Held {
    /// An unchanged account can still lose fees when its mint changes withdrawal authority.
    pub(crate) fn fee_sensitive(&self) -> bool {
        self.prog == TOKEN_2022_PROGRAM && (self.kind == H_FEES || (self.kind == H_TOKEN && self.fees != 0))
    }
    /// A token account the vault owns or a stake account it controls (never a swap route account).
    pub(crate) fn is_account(&self) -> bool {
        self.kind == H_TOKEN || self.kind == H_STAKE
    }
    /// The asset this holding is counted in (ONE-PUSH-DESIGN-v4.md 1.11): SOL as NATIVE_MINT for the vault and stake
    /// accounts, the mint for token accounts and withheld fees, the mint itself for a mint's capacity.
    pub(crate) fn asset(&self, key: &[u8; 32]) -> [u8; 32] {
        match self.kind {
            H_VAULT | H_STAKE => NATIVE_MINT,
            H_MINT => *key,
            _ => self.mint,
        }
    }
}

/// The value of Token-2022 extension `ty` in `d` (account or mint, TLV from byte 166), or None.
fn ext(d: &[u8], ty: u16) -> Option<&[u8]> {
    if d.len() <= 166 {
        return None;
    }
    let mut i = 166;
    while d.len() - i >= 4 {
        let (t, len) = (rd_u16(d, i), rd_u16(d, i + 2) as usize);
        if t == 0 || len > d.len() - i - 4 {
            return None;
        }
        if t == ty {
            return Some(&d[i + 4..i + 4 + len]);
        }
        i += 4 + len;
    }
    None
}
/// The Token-2022 mint extension authorities besides mint, freeze and fee-withdraw: (extension type, offset of the
/// 32-byte authority in it), from spl-token-2022-interface 2.1.0 (ExtensionType order; each authority is an
/// OptionalNonZeroPubkey, all zeros = none): TransferFeeConfig's config authority, MintCloseAuthority,
/// ConfidentialTransferMint, InterestBearingConfig, PermanentDelegate, TransferHook, ConfidentialTransferFeeConfig,
/// MetadataPointer, TokenMetadata (update authority), GroupPointer, TokenGroup (update authority), GroupMemberPointer,
/// ScaledUiAmount, Pausable.
// (28, 0): PermissionedBurn's authority (audit r5, reviewer program L: in the deployed Token-2022, missing here before).
const EXT_AUTHS: [(u16, usize); 15] = [(1, 0), (3, 0), (4, 0), (10, 0), (12, 0), (14, 0), (16, 0), (18, 0), (19, 0), (20, 0), (21, 0), (22, 0), (25, 0), (26, 0), (28, 0)];
const EXT_HOOK: u32 = 5; // EXT_AUTHS[5] = (14, 0), the transfer-hook authority
const EXT_PAUSE: u32 = 13; // EXT_AUTHS[13] = (26, 0), the pause authority
const _: () = assert!(EXT_AUTHS[0].0 == 1 && EXT_AUTHS[2].0 == 4 && EXT_AUTHS[4].0 == 12);
const PRE_EXT_SHIFT: u32 = 8; // bit 8 + k: the vault held EXT_AUTHS[k]
const PRE_EXT_FOREIGN_SHIFT: u32 = 32; // bit 32 + k: EXT_AUTHS[k] was another key's on the initialized mint (32..46)
/// Every "held by another key before" bit: what a mint that is closed or stops being one between steps loses (audit r5,
/// reviewers: a re-created mint is a new mint, not the old one's exemptions).
const PRE_FOREIGN: Pre = PRE_FEE_FOREIGN | PRE_FREEZE_FOREIGN | PRE_HOOK_FIXED | PRE_FEE_HIGH | ((((1 as Pre) << EXT_AUTHS.len()) - 1) << PRE_EXT_FOREIGN_SHIFT);
const _: () = assert!(PRE_EXT_FOREIGN_SHIFT as usize + EXT_AUTHS.len() <= 48 && PRE_EXT_SHIFT as usize + EXT_AUTHS.len() <= 32);
fn ext_auth<'a>(d: &'a [u8], (ty, at): &(u16, usize)) -> Option<&'a [u8; 32]> {
    ext(d, *ty).filter(|v| v.len() >= at + 32).map(|v| key_at(v, *at))
}
/// A transfer hook (type 14: authority 32 · program id 32) with a program and no authority to change it.
fn hook_fixed(d: &[u8]) -> bool {
    ext(d, 14).is_some_and(|v| v.len() >= 64 && v[..32] == [0u8; 32] && v[32..64] != [0u8; 32])
}
/// A Token-2022 mint's transfer-fee withdraw authority (type 1, bytes 32..64), when it has that extension.
fn fee_authority(d: &[u8]) -> Option<&[u8; 32]> {
    ext(d, 1).filter(|v| v.len() >= 72).map(|v| key_at(v, 32))
}
/// owner 11-22 item 16: either transfer fee setting of a TransferFeeConfig (older at 72, newer at 90: epoch 8, maximum fee
/// 8, basis points 2) above 10% (1,000 basis points).
fn fee_over_cap(d: &[u8]) -> bool {
    ext(d, 1).filter(|v| v.len() >= 108).is_some_and(|v| rd_u16(v, 88) > 1_000 || rd_u16(v, 106) > 1_000)
}
/// A live mint's transfer fee settings (older bps, older maximum fee, newer bps, newer maximum fee).
fn fee_setting(a: &AccountInfo) -> Result<Option<(u16, u64, u16, u64)>, ProgramError> {
    if closed(a) || !is_token_program(a.owner_bytes()) {
        return Ok(None);
    }
    let d = a.try_borrow()?;
    if !is_mint(&d) || d[45] == 0 {
        return Ok(None);
    }
    Ok(ext(&d, 1).filter(|v| v.len() >= 108).map(|v| (rd_u16(v, 88), rd_u64(v, 80), rd_u16(v, 106), rd_u64(v, 98))))
}
/// owner 11-22 item 16 (lead review of 400999f): per mint with a fee setting above 10% at the start, that start (older bps,
/// older maximum fee, newer bps, newer maximum fee). At a step boundary each setting above 10% is no higher than one
/// the start had: the older than the start's older or its newer (Token-2022 moves the newer to the older once its epoch
/// arrives), the newer than the start's newer. "No higher": neither its basis points nor its maximum fee rose (audit
/// r21, reviewer F2, reviewers L: Token-2022 charges min(bps x amount, maximum fee), so a 50% fee capped at 1 raised to
/// u64::MAX is a rise; and the pair is compared whole, never the bps of one with the maximum of the other).
pub(crate) type Fees = std::vec::Vec<(usize, (u16, u64), (u16, u64))>;
pub(crate) fn snapshot_fees(n: usize, keys_ai: &[AccountInfo]) -> Result<Fees, ProgramError> {
    let mut f = Fees::new();
    for i in 0..n {
        if let Some((older, older_max, newer, newer_max)) = fee_setting(&keys_ai[i])? {
            if older > 1_000 || newer > 1_000 {
                f.push((i, (older, older_max), (newer, newer_max)));
            }
        }
    }
    Ok(f)
}
/// A fee setting at or under 10%, or no higher than `start` in both its basis points and its maximum fee.
fn fee_within((bps, max): (u16, u64), start: (u16, u64)) -> bool {
    bps <= 1_000 || (bps <= start.0 && max <= start.1)
}
/// At every step boundary, after lower_supply (which records a fee-config authority the vault holds there): an
/// inherited fee above 10% is never raised where the vault holds or held that authority. (A mint closed at a boundary
/// loses PRE_FEE_HIGH and post_check holds it to 10%.)
pub(crate) fn check_fees(fees: &Fees, keys_ai: &[AccountInfo], pre: &[Pre; MAX_KEYS]) -> ProgramResult {
    for &(i, start_older, start_newer) in fees {
        let Some((older, older_max, newer, newer_max)) = fee_setting(&keys_ai[i])? else { continue };
        let older_ok = fee_within((older, older_max), start_older) || fee_within((older, older_max), start_newer);
        if pre[i] & 1 << PRE_EXT_SHIFT != 0 && !(older_ok && fee_within((newer, newer_max), start_newer)) {
            return Err(VaultError::UnsafeMint.into());
        }
    }
    Ok(())
}
fn withheld(d: &[u8], ty: u16, at: usize) -> u64 {
    ext(d, ty).filter(|v| v.len() >= at + 8).map_or(0, |v| rd_u64(v, at))
}

/// What a holding is now, or None when the account is not one of the vault's holdings.
/// Whether the mint `mint` is among the committed keys and has the vault as its transfer-fee withdraw authority.
fn vault_fees(mint: &[u8; 32], keys_ai: &[AccountInfo], vault: &[u8; 32]) -> Result<bool, ProgramError> {
    for m in keys_ai {
        if m.address().as_array() == mint && m.owner_bytes() == &TOKEN_2022_PROGRAM {
            return Ok(fee_authority(&m.try_borrow()?).is_some_and(|a| MintKeys::new(vault).owns(a)));
        }
    }
    Ok(false)
}

pub(crate) fn holding(a: &AccountInfo, vault: &[u8; 32], keys_ai: &[AccountInfo]) -> Result<Option<Held>, ProgramError> {
    let keys = MintKeys::new(vault);
    let mut h = Held { kind: 0, prog: *a.owner_bytes(), mint: [0; 32], value: 0, fees: 0, room: 0, auth: false, fee_auth: false, lamports: a.lamports(), len: a.data_len(), own_lamports: false, native2022: false };
    if a.address().as_array() == vault {
        h.kind = H_VAULT;
        h.value = a.lamports();
        h.own_lamports = true;
        return Ok(Some(h));
    }
    if is_token_program(a.owner_bytes()) {
        let d = a.try_borrow()?;
        if is_token_account(&d) && key_at(&d, 32) == vault {
            if ext(&d, 5).is_some() {
                return Err(VaultError::ConfidentialUnsupported.into()); // a hidden balance cannot be measured
            }
            h.kind = H_TOKEN;
            h.mint = *key_at(&d, 0);
            h.own_lamports = coption_none(&d, 129) || coption_is(&d, 129, vault);
            h.native2022 = a.owner_bytes() == &TOKEN_2022_PROGRAM && rd_u32(&d, 109) == 1;
            // Withheld fees count only when the vault controls their withdrawal (review round 3: fees someone else can
            // withdraw are not the vault's, and swapping spendable tokens for them must show as a loss).
            let fees = if a.owner_bytes() == &TOKEN_2022_PROGRAM && vault_fees(&h.mint, keys_ai, vault)? { withheld(&d, 2, 0) } else { 0 };
            h.fees = fees;
            h.value = rd_u64(&d, 64).checked_add(fees).ok_or(ProgramError::ArithmeticOverflow)?;
            return Ok(Some(h));
        }
        if is_mint(&d) && d[45] != 0 { // initialized, as snapshot (audit r8, reviewer program L)
            let auth = keys.option(&d, 0);
            let fee_auth = fee_authority(&d).is_some_and(|a| keys.owns(a));
            if auth || fee_auth {
                h.kind = H_MINT;
                (h.auth, h.fee_auth) = (auth, fee_auth);
                h.fees = if fee_auth { withheld(&d, 1, 64) } else { 0 };
                h.room = if auth { u64::MAX - rd_u64(&d, 36) } else { 0 };
                h.value = h.room.saturating_add(h.fees);
                return Ok(Some(h));
            }
        }
    } else if a.owner_bytes() == &STAKE_PROGRAM {
        let d = a.try_borrow()?;
        if d.len() >= 76 && (key_at(&d, 12) == vault || key_at(&d, 44) == vault) {
            h.kind = H_STAKE;
            h.value = a.lamports();
            h.own_lamports = key_at(&d, 44) == vault;
            return Ok(Some(h));
        }
    }
    Ok(None)
}

/// The minting part of what a vault mint holding lost (its room, not its fees), for v5's end-of-execute minting sum
/// (audit r10, reviewer M, reviewer L: other assets' and fee losses at the same index must not offset minting).
pub(crate) fn minted_part(a: &AccountInfo, pre: &Held) -> Result<u64, ProgramError> {
    // either token program: a mint closed and re-created under the other one still counts (audit r11, reviewer L)
    if pre.kind != H_MINT || !pre.auth || closed(a) || !is_token_program(a.owner_bytes()) {
        return Ok(0);
    }
    let d = a.try_borrow()?;
    if !is_mint(&d) || d[45] == 0 {
        return Ok(0);
    }
    Ok(pre.room.saturating_sub(u64::MAX - rd_u64(&d, 36)))
}

/// owner 11-22 item 20 (audit r7 reviewer program M, dust): SOL above rent on a vault token account or mint may leave it
/// only to the vault. True when every committed instruction that names account `i` is a token-program one and, where
/// `i` is its first account, a transfer or burn (3, 8, 12, 15: no SOL out but a classic wrapped-SOL amount, counted as
/// such; never on a Token-2022 wrapped-SOL account `h`, whose transfer moves SOL: audit r21 reviewer F4) or a CloseAccount or
/// WithdrawExcessLamports (9, 38) whose destination is the vault.
pub(crate) fn dust_to_vault(view: &ExecView, i: usize, h: &Held, vault: &[u8; 32]) -> Result<bool, ProgramError> {
    let mut ok = true;
    view.for_each_ix(|ix| {
        if ix.accs.iter().any(|a| *a as usize == i) {
            let to_vault = ix.accs.get(1).is_some_and(|a| view.key(*a as usize) == vault);
            ok &= is_token_program(view.key(ix.prog_idx))
                && (ix.accs[0] as usize != i || match ix.data.first() {
                    Some(3 | 8 | 12 | 15) => !h.native2022,
                    Some(9 | 38) => to_vault,
                    _ => false,
                });
        }
        Ok(())
    })?;
    Ok(ok)
}

/// What a holding lost, refusing outright a token account whose SOL fell by more than its rent (plus, for wrapped
/// SOL, the amount it lost). Anything that is no longer the same kind of holding of the same asset is worth nothing.
/// `dust`: dust_to_vault for this account, so the SOL above rent it had (at the start of the measured span) may go too.
pub(crate) fn loss(a: &AccountInfo, pre: &Held, vault: &[u8; 32], keys_ai: &[AccountInfo], rent: &Rent, dust: bool) -> Result<u64, ProgramError> {
    let extra = if dust { pre.lamports.saturating_sub(rent.minimum_balance(pre.len)) } else { 0 };
    if pre.kind == H_MINT || pre.kind == H_TOKEN {
        // SOL on a vault token account or vault-controlled mint may fall by at most the rent of its size (plus, for
        // wrapped SOL, the amount it lost: checked below); review rounds 1-2.
        let after_l = if closed(a) { 0 } else { a.lamports() };
        let drop = pre.lamports.saturating_sub(after_l);
        if pre.kind == H_MINT && drop > rent.minimum_balance(pre.len).saturating_add(extra) {
            return Err(VaultError::SpendLimitExceeded.into());
        }
    }
    if pre.kind == H_FEES {
        let after = if !vault_fees(&pre.mint, keys_ai, vault)? || closed(a) || a.owner_bytes() != &pre.prog { 0 } else { let d = a.try_borrow()?; if is_token_account(&d) && key_at(&d, 0) == &pre.mint { withheld(&d, 2, 0) } else { 0 } };
        return Ok(pre.value.saturating_sub(after));
    }
    if pre.kind == H_MINT {
        // Mint capacity measures supply changes even after an authorized handoff or renounce.
        // Withheld fees remain ours only while we control withdrawal; a peer handoff loses them.
        // Closing a mint with no supply loses its withheld fees, without counting extra minting.
        if closed(a) {
            return Ok(pre.fees);
        }
        let d = a.try_borrow()?;
        if a.owner_bytes() != &pre.prog || !is_mint(&d) || d[45] == 0 {
            return Ok(pre.value);
        }
        // Minting and fees withdrawn are counted apart: a burn (more room) must not cancel fees taken (audit r6,
        // reviewer program M).
        let room = if pre.auth { u64::MAX - rd_u64(&d, 36) } else { 0 };
        let fees = if pre.fee_auth && fee_authority(&d).is_some_and(|a| MintKeys::new(vault).owns(a)) { withheld(&d, 1, 64) } else { 0 };
        return pre.room.saturating_sub(room).checked_add(pre.fees.saturating_sub(fees)).ok_or(ProgramError::ArithmeticOverflow);
    }
    let now = if closed(a) && pre.kind != H_VAULT { None } else { holding(a, vault, keys_ai)? };
    let same = now.filter(|n| n.kind == pre.kind && n.prog == pre.prog && n.mint == pre.mint);
    let after = match (pre.kind, same) {
        (_, Some(n)) => n.value,
        _ => 0,
    };
    let lost = pre.value.saturating_sub(after);
    if pre.kind == H_TOKEN {
        let native = pre.mint == NATIVE_MINT && pre.prog == TOKEN_PROGRAM;
        let may = rent.minimum_balance(pre.len).saturating_add(if native { lost } else { 0 }).saturating_add(extra);
        let after_l = if closed(a) { 0 } else { a.lamports() };
        if pre.lamports.saturating_sub(after_l) > may {
            return Err(VaultError::SpendLimitExceeded.into());
        }
    }
    Ok(lost)
}
/// Someone else's Token-2022 account with withheld fees, whose mint (among the committed keys: a fee withdrawal must
/// name it) has the vault as fee-withdraw authority: those fees are the vault's to withdraw (review round 2).
pub(crate) fn fees_held(a: &AccountInfo, keys_ai: &[AccountInfo], vault: &[u8; 32]) -> Result<Option<Held>, ProgramError> {
    if a.owner_bytes() != &TOKEN_2022_PROGRAM {
        return Ok(None);
    }
    let d = a.try_borrow()?;
    if !is_token_account(&d) {
        return Ok(None);
    }
    let fees = withheld(&d, 2, 0);
    if fees == 0 {
        return Ok(None);
    }
    let mint = *key_at(&d, 0);
    if vault_fees(&mint, keys_ai, vault)? {
        return Ok(Some(Held { kind: H_FEES, prog: TOKEN_2022_PROGRAM, mint, value: fees, fees: 0, room: 0, auth: false, fee_auth: false, lamports: a.lamports(), len: d.len(), own_lamports: false, native2022: false }));
    }
    Ok(None)
}

/// On the heap: 56 snapshots do not fit in an SBF stack frame (4 KB).
pub(crate) fn snapshot_holdings(view: &ExecView, keys_ai: &[AccountInfo], vault: &[u8; 32]) -> Result<std::vec::Vec<Option<Held>>, ProgramError> {
    let mut pre = std::vec::Vec::with_capacity(view.n_keys);
    for i in 0..view.n_keys {
        let mut h = if view.flags(i) & F_WRITABLE != 0 { holding(&keys_ai[i], vault, keys_ai)? } else { None };
        if h.is_none() && view.flags(i) & F_WRITABLE != 0 {
            h = fees_held(&keys_ai[i], keys_ai, vault)?;
        }
        pre.push(h);
    }
    Ok(pre)
}

/// Per vault mint authority held at the start: (supply at the last step boundary, everything minted so far).
pub(crate) type Minting = std::vec::Vec<(u64, u64)>;
pub(crate) fn minting(held: &[Option<Held>]) -> Minting {
    held.iter().map(|h| (h.as_ref().map_or(0, |h| u64::MAX - h.room), 0)).collect()
}
/// At every step boundary (audit r7, reviewers program M): each rise in a vault mint's supply counts, so a burn
/// (of tokens the vault may burn as permanent delegate) does not hide minting from the end-state spend limit.
pub(crate) fn count_minting(keys_ai: &[AccountInfo], held: &[Option<Held>], m: &mut Minting) -> ProgramResult {
    for i in 0..held.len() {
        let Some(_h) = held[i].as_ref().filter(|h| h.kind == H_MINT && h.auth) else { continue };
        let a = &keys_ai[i];
        let now = if !closed(a) && is_token_program(a.owner_bytes()) { // either token program (audit r11, reviewer L)
            let d = a.try_borrow()?;
            if is_mint(&d) && d[45] != 0 { rd_u64(&d, 36) } else { 0 }
        } else {
            0
        };
        m[i] = (now, m[i].1.saturating_add(now.saturating_sub(m[i].0)));
    }
    Ok(())
}

/// loss() counts a vault mint's net rise from the start to the end; add what was minted beyond it.
pub(crate) fn with_minting(l: u64, h: &Held, (last, gross): (u64, u64)) -> u64 {
    if h.kind != H_MINT || !h.auth {
        return l;
    }
    l.saturating_add(gross.saturating_sub(last.saturating_sub(u64::MAX - h.room)))
}

/// The SOL above its rent that account `a` released to the vault (a close or a WithdrawExcessLamports: what left from
/// above the rent floor), less the amount for wrapped SOL of either token program (counted at the account already:
/// classic as SOL, Token-2022 as its tokens; audit r21 fix check, reviewer L2: Token-2022's was counted twice).
fn dust_released(a: &AccountInfo, h: &Held, rent: &Rent, lost: u64) -> u64 {
    let after_l = if closed(a) { 0 } else { a.lamports() };
    let native = h.kind == H_TOKEN && (h.mint == NATIVE_MINT && h.prog == TOKEN_PROGRAM || h.native2022);
    h.lamports.saturating_sub(after_l.max(rent.minimum_balance(h.len))).saturating_sub(if native { lost } else { 0 })
}

/// The signed spend limit of every holding. Audit r21 (reviewer M): the dust a vault token account or mint released to
/// the vault counts against the vault's own limit (its start balance plus that dust), so a later step cannot pass it on.
pub(crate) fn check_limits(view: &ExecView, keys_ai: &[AccountInfo], pre: &[Option<Held>], m: &Minting, vault: &[u8; 32]) -> ProgramResult {
    let rent = Rent::get()?;
    let (mut dust_in, mut at_vault) = (0u64, None);
    for i in 0..view.n_keys {
        if let Some(h) = &pre[i] {
            if h.kind == H_VAULT {
                at_vault = Some((i, h.value));
                continue;
            }
            let dust = dust_to_vault(view, i, h, vault)?;
            let l = with_minting(loss(&keys_ai[i], h, vault, keys_ai, &rent, dust)?, h, m[i]);
            if l > view.limit(i) {
                return Err(VaultError::SpendLimitExceeded.into());
            }
            if dust {
                dust_in = dust_in.saturating_add(dust_released(&keys_ai[i], h, &rent, l));
            }
        }
    }
    if let Some((i, start)) = at_vault {
        if start.saturating_add(dust_in).saturating_sub(keys_ai[i].lamports()) > view.limit(i) {
            return Err(VaultError::SpendLimitExceeded.into());
        }
    }
    Ok(())
}

// ---- the exec-block steps, shared by ExecuteExec and the pre block of a version 2 swap intent (swap.rs) ----

/// Checks 9–11: the accounts passed are exactly the committed keys, in order, writable where committed so, and a
/// loader Upgrade only consumes a buffer the vault already controls.
pub(crate) fn check_keys(view: &ExecView, keys_ai: &[AccountInfo], vault: &[u8; 32]) -> ProgramResult {
    if keys_ai.len() != view.n_keys {
        return Err(VaultError::KeyMismatch.into());
    }
    for i in 0..view.n_keys {
        if keys_ai[i].address().as_array() != view.key(i) {
            return Err(VaultError::KeyMismatch.into());
        }
        if view.flags(i) & F_WRITABLE != 0 && !keys_ai[i].is_writable() {
            return Err(VaultError::WritableMismatch.into());
        }
    }
    // (Confidential withheld fees: no_confidential_fee_withdrawal, per step in invoke_one; audit r9, r10.)
    // Check 11: a loader Upgrade may only consume a buffer the vault already controls.
    view.for_each_ix(|ix| {
        if view.is_upgrade(&ix) {
            let b = ix.accs.get(2).ok_or(VaultError::UpgradeBufferAuthority)?;
            let d = keys_ai[*b as usize].try_borrow()?;
            view.check_upgrade_buffer(&ix, keys_ai[*b as usize].owner_bytes(), &d, vault)?;
        }
        Ok(())
    })
}

/// Audit r9 (reviewers): Token-2022 confidential withheld-fee withdrawals (37/1, 37/2; refused in a
/// token step) are signed by the mint's transfer-fee withdraw authority (type 1, bytes 32..64), not by the type 16
/// authority. So a step to any other program that carries a signer of this step may not also carry a Token-2022 mint
/// with confidential transfer fees whose withdraw authority is that signer: the called program could withdraw the
/// encrypted fees with the signature, unmeasured. Checked before each such step, so an authority gained in an earlier
/// step counts; token steps (transfers, SetAuthority, renouncing) still work on such a mint.
pub(crate) fn no_confidential_fee_withdrawal(view: &ExecView, ix: &crate::payload::Ix, keys_ai: &[AccountInfo]) -> ProgramResult {
    // The Associated Token program too (audit r10, reviewer P3, reviewer F2, reviewer L): its Create, which the SDK's payments
    // make with the vault paying, names the mint and only creates and initializes an account.
    if is_token_program(view.key(ix.prog_idx)) || view.key(ix.prog_idx) == &crate::state::ASSOCIATED_TOKEN_PROGRAM {
        return Ok(());
    }
    let signers = || ix.accs.iter().map(|a| *a as usize).filter(|&i| view.flags(i) & F_SIGNER != 0);
    if signers().next().is_none() {
        return Ok(());
    }
    for a in ix.accs {
        let ai = &keys_ai[*a as usize];
        if ai.owner_bytes() != &TOKEN_2022_PROGRAM {
            continue;
        }
        let d = ai.try_borrow()?;
        if is_mint(&d) && ext(&d, 16).is_some() {
            if let Some(w) = fee_authority(&d) {
                if signers().any(|i| view.key(i) == w) {
                    return Err(VaultError::ConfidentialUnsupported.into());
                }
            }
        }
    }
    Ok(())
}

/// v4 1.17 rules 3 to 5 at execute, before any CPI. A committed account the upgradeable loader owns is handed to a
/// callee only in a validated loader position; the ProgramData of every tag 3 and tag 7 is one whose upgrade
/// authority is the vault now; every tag 7 target signs this transaction.
/// Narrower than 1.17 as written (PROGRESS-v4.md, increment 2): executable Program accounts are left out of the
/// positional rule. Token-2022 and every upgradeable program are such accounts, and payloads pass them as plain
/// accounts (a Rings deposit names its token program); a Program account alone can drive no loader instruction
/// (each needs a ProgramData or a Buffer, both still positional, and the loader id is never an account).
/// `governance`: the executing config is the one the pointer names NOW (gov.rs `exec_keys` + `is_governance`). V7 r4
/// (coordinator item 2): a step only the governance vault may take (P11: an Upgrade, or tag 4 / tag 7 on this
/// program's own ProgramData, and every loader step of a v4 config) is refused at execute when the pointer has moved
/// since the proposal was finalized (NotGovernance), so a stale proposal of the old vault cannot run.
pub(crate) fn check_loader_accounts(view: &ExecView, keys_ai: &[AccountInfo], vault: &[u8; 32], governance: bool, v5: bool) -> ProgramResult {
    let (owned, targets, accounts) = view.loader_masks(vault)?;
    for i in 0..view.n_keys {
        let bit = 1u64 << i;
        if accounts & bit != 0 && owned & bit == 0 && keys_ai[i].owner_bytes() == &BPF_LOADER_UPGRADEABLE && !keys_ai[i].executable() {
            return Err(VaultError::LoaderDenied.into());
        }
        if targets & bit != 0 && !keys_ai[i].is_signer() {
            return Err(VaultError::MissingSignature.into());
        }
    }
    view.for_each_ix(|ix| {
        let shape = view.loader_shape(&ix, vault);
        if shape.is_some() && !governance && !crate::hatch::is_hatch(shape, Some(view.key(ix.accs[0] as usize)), v5) {
            return Err(VaultError::NotGovernance.into());
        }
        if shape.is_some() {
            let pd = &keys_ai[ix.accs[0] as usize];
            let d = pd.try_borrow()?;
            if pd.owner_bytes() != &BPF_LOADER_UPGRADEABLE || d.len() < PROGRAMDATA_META || rd_u32(&d, 0) != 3 || d[12] != 1 || key_at(&d, 13) != vault {
                return Err(VaultError::LoaderDenied.into());
            }
        }
        // DESIGN-HANDOVER-SIMPLE.md (V7 r4): a tag 4 hands the key only to a live layout-5 vault of this program: its
        // account 3 is that vault's config (owner, length, type, version, both PDAs) and its account 2 that vault.
        if shape == Some(4) {
            let (to, _) = crate::instructions::gov::config_vault(&keys_ai[ix.accs[3] as usize], false)?;
            if &to != view.key(ix.accs[2] as usize) {
                return Err(VaultError::InvalidPda.into());
            }
        }
        Ok(())
    })
}

/// v4 1.17 rule 6, after the CPIs: every committed ProgramData is the vault's, an approved tag 7 target's, or the vault an
/// approved tag 4 named.
pub(crate) fn check_loader_outcome(view: &ExecView, keys_ai: &[AccountInfo], vault: &[u8; 32]) -> ProgramResult {
    for i in 0..view.n_keys {
        if keys_ai[i].owner_bytes() == &BPF_LOADER_UPGRADEABLE {
            view.loader_outcome(i, keys_ai[i].owner_bytes(), &keys_ai[i].try_borrow()?, vault)?;
        }
    }
    Ok(())
}

/// §2.7 step 7a: the executor's bytes into the open ranges. `base`: where the exec block starts in the buffer account.
/// reviewer V6 audit 11-27 (D1): a filled burn's amount is chosen by whoever executes. Only a vault token account may be its
/// source (account 0), where the signed spend limit and the declaration bound it; from any other account (the vault as a
/// holder's delegate or permanent delegate) nothing measures it. Checked before any CPI (validate_fills cannot read accounts).
pub(crate) fn check_fill_sources(view: &ExecView, keys_ai: &[AccountInfo], vault: &[u8; 32]) -> ProgramResult {
    let mut i = 0;
    view.for_each_ix(|ix| {
        let filled = view.is_filled(i);
        i += 1;
        if !filled {
            return Ok(());
        }
        let src = ix.accs.first().map(|a| &keys_ai[*a as usize]).ok_or(VaultError::FillDenied)?;
        let d = src.try_borrow()?;
        if !is_token_program(src.owner_bytes()) || !is_token_account(&d) || key_at(&d, 32) != vault {
            return Err(VaultError::FillDenied.into());
        }
        Ok(())
    })
}

/// The caller has checked that `fill` is exactly as long as the ranges together.
pub(crate) fn write_fills(buffer: &AccountInfo, base: usize, fills: &[Fill], fill: &[u8]) -> ProgramResult {
    if fills.is_empty() {
        return Ok(());
    }
    let mut b = buffer.try_borrow_mut()?;
    let mut at = 0;
    for f in fills {
        b[base + f.off..base + f.off + f.len].copy_from_slice(&fill[at..at + f.len]);
        at += f.len;
    }
    Ok(())
}

/// Direct token steps may operate on confidential-transfer mints (extension 4). Outside programs may name a mint
/// whose dangerous powers are isolated on the issuer signer, which never signs to them. Keep the legacy refusal
/// whenever the vault itself holds or held both mint authority and permanent delegate (including different step
/// boundaries). The separate vault-only history must not use the group-controlled authority bits. Read-only keys
/// use current authorities. Migration then an outside call in the same execution remains refused if both vault
/// powers were latched: use a later proposal. ATA Create ([]/[0]) and CreateIdempotent ([1]) retain their exception.
/// Run after every step, including unchanged accounts. Rings deposit keeps its existing template restrictions and
/// receives no issuer seeds.
pub(crate) fn check_confidential(view: &ExecView, ix: &crate::payload::Ix, keys_ai: &[AccountInfo], pre: &[Pre; MAX_KEYS], vault: &[u8; 32]) -> ProgramResult {
    let ata_create = view.key(ix.prog_idx) == &crate::state::ASSOCIATED_TOKEN_PROGRAM && matches!(ix.data, [] | [0] | [1]);
    if is_token_program(view.key(ix.prog_idx)) || ata_create {
        return Ok(());
    }
    for a in ix.accs {
        let (ai, p) = (&keys_ai[*a as usize], pre[*a as usize]);
        if closed(ai) || ai.owner_bytes() != &TOKEN_2022_PROGRAM {
            continue;
        }
        let d = ai.try_borrow()?;
        if is_mint(&d) && d[45] != 0 && ext(&d, 4).is_some()
            && (p & PRE_VAULT_MINT != 0 || coption_is(&d, 0, vault))
            && (p & PRE_VAULT_DELEGATE != 0 || ext_auth(&d, &EXT_AUTHS[4]) == Some(vault))
        {
            return Err(VaultError::ConfidentialUnsupported.into());
        }
    }
    Ok(())
}

/// §6.2 pre-snapshot of every writable committed key.
pub(crate) fn snapshot_keys(view: &ExecView, keys_ai: &[AccountInfo], vault: &[u8; 32]) -> Result<[Pre; MAX_KEYS], ProgramError> {
    let mut pre: [Pre; MAX_KEYS] = [0; MAX_KEYS];
    for i in 0..view.n_keys {
        if view.flags(i) & F_WRITABLE != 0 {
            pre[i] = snapshot(&keys_ai[i], vault)?;
        }
    }
    Ok(pre)
}

/// The committed instructions, in order, as the vault (the only signer privilege they get, I5). The handlers now run
/// them one by one (audit r4: the supply low-water mark between steps); kept for the payload tests.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn invoke_view(view: &ExecView, keys_ai: &[AccountInfo], signer: &[Signer]) -> ProgramResult {
    view.for_each_ix(|ix| invoke_one(view, &ix, keys_ai, signer))
}

/// Validate before CPI, independently of proposal finalization and stored agent classification.
pub(crate) fn check_issuer_access(view: &ExecView, vault: &[u8; 32], allowed: bool) -> ProgramResult {
    let issuer = issuer_address(vault).0;
    if (0..view.n_keys).any(|i| view.flags(i) & F_SIGNER != 0 && view.key(i) == &issuer) && !allowed {
        return Err(VaultError::ForbiddenSigner.into());
    }
    view.for_each_ix(|ix| crate::payload::issuer_step(view, &ix, &issuer))
}
/// Owner decision 2026-11-25 (s2-03): issuer powers may move to another vault's issuer signer, and on from there (back,
/// or to a fresh vault), never to a plain key. A vault is proven by its config, a committed key of this payload that this
/// program owns: its issuer signer is derived from the vault the config names, which only this program wrote. Only on a
/// full human quorum of a class-zero execution (`human`, as check_issuer_access); otherwise none is proven. Moving a
/// power the issuer holds needs the issuer's signature anyway; this also keeps the vault's own powers from moving out on
/// an agent-counted execution.
pub(crate) fn peer_issuers(keys_ai: &[AccountInfo], human: bool) -> Result<std::vec::Vec<[u8; 32]>, ProgramError> {
    let mut peers = std::vec::Vec::new();
    if !human {
        return Ok(peers);
    }
    for a in keys_ai {
        if a.owner_bytes() != &crate::ID {
            continue;
        }
        let d = a.try_borrow()?;
        let layout = (d.len() == CONFIG_SPACE && d[C_VERSION] == LAYOUT_VERSION) || (d.len() == crate::v5::CONFIG5_SPACE && d[C_VERSION] == crate::v5::LAYOUT_V5);
        // Defence in depth (reviewer review of 93ff453): the config is the PDA of the id it stores, and the vault it names
        // is the PDA of that config, as CreateMultisig5 (and the v4 create) wrote them.
        if layout && d[C_TYPE] == TYPE_CONFIG && pda_is(&[&d[C_MULTISIG_ID..C_MULTISIG_ID + 32]], d[C_BUMP], a.address().as_array())
            && pda_is(&[a.address().as_array(), VAULT_SEED], d[C_VAULT_BUMP], key_at(&d, C_VAULT)) {
            peers.push(issuer_address(key_at(&d, C_VAULT)).0);
        }
    }
    Ok(peers)
}
/// `address` is the program address of `seeds` with `bump` under this program (one sha256; the address it is compared
/// with is an existing account's or a written field, so no curve check is needed).
pub(crate) fn pda_is(seeds: &[&[u8]], bump: u8, address: &[u8; 32]) -> bool {
    let mut v: [&[u8]; 5] = [&[]; 5];
    v[..seeds.len()].copy_from_slice(seeds);
    let b = [bump];
    v[seeds.len()] = &b;
    v[seeds.len() + 1] = &crate::ID;
    v[seeds.len() + 2] = b"ProgramDerivedAddress";
    &sha256v(&v[..seeds.len() + 3]) == address
}
pub(crate) fn uses_issuer(view: &ExecView, vault: &[u8; 32]) -> bool {
    let issuer = issuer_address(vault).0;
    (0..view.n_keys).any(|i| view.flags(i) & F_SIGNER != 0 && view.key(i) == &issuer)
}

pub(crate) fn invoke_with_issuer(view: &ExecView, ix: &crate::payload::Ix, keys_ai: &[AccountInfo], signer: &[Signer], vault: &[u8; 32]) -> ProgramResult {
    // Existing vault-only steps need neither issuer derivation nor another seed list.
    if !ix.accs.iter().any(|a| view.flags(*a as usize) & F_SIGNER != 0 && view.key(*a as usize) != vault) {
        return invoke_one(view, ix, keys_ai, signer);
    }
    let (issuer, bump) = issuer_address(vault);
    crate::payload::issuer_step(view, ix, &issuer)?;
    if ix.accs.iter().any(|a| view.key(*a as usize) == &issuer && view.flags(*a as usize) & F_SIGNER != 0) {
        let bump = [bump];
        let seeds = [Seed::from(b"issuer"), Seed::from(vault), Seed::from(&bump)];
        // issuer_step permits this branch only for a token program; no outside program receives these seeds.
        let mut all = std::vec::Vec::with_capacity(signer.len() + 1);
        all.extend_from_slice(signer);
        all.push(Signer::from(&seeds));
        invoke_one(view, ix, keys_ai, &all)
    } else {
        invoke_one(view, ix, keys_ai, signer)
    }
}

/// One committed instruction, as the vault.
pub(crate) fn invoke_one(view: &ExecView, ix: &crate::payload::Ix, keys_ai: &[AccountInfo], signer: &[Signer]) -> ProgramResult {
    crate::payload::no_token_batch(view.key(ix.prog_idx), ix.data)?; // also at propose; here for payloads made before
    no_confidential_fee_withdrawal(view, ix, keys_ai)?;
    // No token multisig (exactly 355 bytes; Token-2022 never sizes a mint or token account so) in a token step: the
    // vault would sign as a member of it (audit r6); nor in any step that carries a signature (audit r10, reviewer H,
    // reviewer H, reviewer M, reviewer P2): a called program could pass the vault on as that multisig's member.
    // The System and Associated Token programs pass no signature on (audit r11, reviewer L, reviewer SDK L: a payment to a
    // wallet that is itself a token multisig).
    let passes_on = !(view.key(ix.prog_idx) == &SYSTEM_PROGRAM || view.key(ix.prog_idx) == &crate::state::ASSOCIATED_TOKEN_PROGRAM);
    if is_token_program(view.key(ix.prog_idx)) || (passes_on && ix.accs.iter().any(|a| view.flags(*a as usize) & F_SIGNER != 0)) {
        for a in ix.accs {
            let ai = &keys_ai[*a as usize];
            if is_token_program(ai.owner_bytes()) && ai.data_len() == 355 {
                return Err(VaultError::TokenMultisig.into());
            }
        }
    }
    {
        // Recheck immediately before EACH Upgrade: a preceding CPI may have changed
        // a buffer after check_keys. Failure rolls back all earlier CPIs as well.
        if view.is_upgrade(ix) {
            let b = *ix.accs.get(2).ok_or(VaultError::UpgradeBufferAuthority)? as usize;
            let authority = *ix.accs.get(6).ok_or(VaultError::UpgradeBufferAuthority)? as usize;
            let d = keys_ai[b].try_borrow()?;
            view.check_upgrade_buffer(ix, keys_ai[b].owner_bytes(), &d, view.key(authority))?;
        }
        let mut metas = std::vec::Vec::with_capacity(ix.accs.len());
        let mut infos = std::vec::Vec::with_capacity(ix.accs.len());
        for a in ix.accs {
            let i = *a as usize;
            let f = view.flags(i);
            metas.push(AccountMeta::new(crate::compat::address_ref(view.key(i)), f & F_WRITABLE != 0, f & F_SIGNER != 0));
            infos.push(&keys_ai[i]);
        }
        let instruction = Instruction { program_id: crate::compat::address_ref(view.key(ix.prog_idx)), accounts: &metas, data: ix.data };
        slice_invoke_signed(&instruction, &infos, signer)
    }
}

/// owner 11-22 item 10 (widens audit r8 reviewer program M, r9): the vault never changes a transfer-hook program. Per address
/// among the keys that is, or at a step boundary becomes, a live mint with a transfer hook: (index, its hook program at
/// the start or at the last boundary at which it was a live mint, the program pinned for it). The rule is check_hooks':
/// an authority handed to the vault together with a new program is a change; a hook fixed at the start (no authority)
/// is pinned too (audit r9: a close and re-create inside one CPI). A mint may be created with a hook; giving up the hook
/// authority stays allowed.
pub(crate) type Hooks = std::vec::Vec<(usize, Option<[u8; 32]>, Option<[u8; 32]>)>;
/// A live mint's transfer hook as (authority, program); None when the account is not a live mint, Some(None) without one.
fn hook_of(a: &AccountInfo) -> Result<Option<Option<([u8; 32], [u8; 32])>>, ProgramError> {
    if closed(a) || !is_token_program(a.owner_bytes()) {
        return Ok(None);
    }
    let d = a.try_borrow()?;
    if !is_mint(&d) || d[45] == 0 {
        return Ok(None);
    }
    Ok(Some(ext(&d, 14).filter(|v| v.len() >= 64).map(|v| (*key_at(v, 0), *key_at(v, 32)))))
}
pub(crate) fn snapshot_hooks(n: usize, keys_ai: &[AccountInfo], vault: &[u8; 32]) -> Result<Hooks, ProgramError> {
    let mut h = Hooks::new();
    for i in 0..n {
        if let Some(Some((auth, prog))) = hook_of(&keys_ai[i])? {
            let pin = MintKeys::new(vault).owns(&auth) || (auth == [0u8; 32] && prog != [0u8; 32]);
            h.push((i, Some(prog), pin.then_some(prog)));
        }
    }
    Ok(h)
}
/// owner 11-22 item 10, at every step boundary (the last one is the end). Per address, `hooks` holds (the hook program it
/// had at the start or at the last boundary at which it was a live mint, its pin). An address is pinned:
/// - at the start, when it is a live mint with a TransferHook whose authority is the vault, or none with a program
///   set: to its program then. A program of none (all zeros) is a value like any other: with the vault as authority it
///   is pinned and the mint cannot gain one (audit r21 reviewer L, reviewer F3). (Authority none and program none can never
///   change. A live mint without the extension cannot gain it: Token-2022 adds extensions only before InitializeMint.)
/// - at a boundary at which it is a live mint whose hook authority is the vault, if not yet pinned: to the program
///   recorded for it, or, with none recorded (a mint first seen with a hook at this boundary, such as one created in
///   this execute), to its program now.
/// A pin is never released. At every boundary at which a pinned address is a live mint, its hook program is the pin; no
/// TransferHook extension at all counts as a different program (45). A boundary at which it is not a live mint (closed,
/// or not yet initialized) is skipped and keeps both. So a mint closed and re-created at the same address within one
/// execute is held to the old pin, or pinned to the old program, even under a new hook authority and program: refused,
/// fail-closed (audit r21 reviewer F3, reviewer F3).
pub(crate) fn check_hooks(n: usize, keys_ai: &[AccountInfo], hooks: &mut Hooks, vault: &[u8; 32]) -> ProgramResult {
    for i in 0..n {
        let Some(now) = hook_of(&keys_ai[i])? else { continue };
        let k = match hooks.iter().position(|e| e.0 == i) {
            Some(k) => k,
            None if now.is_some() => {
                hooks.push((i, None, None));
                hooks.len() - 1
            }
            None => continue,
        };
        let e = &mut hooks[k];
        if let Some((auth, prog)) = now {
            if MintKeys::new(vault).owns(&auth) && e.2.is_none() {
                e.2 = Some(e.1.unwrap_or(prog));
            }
        }
        let prog = now.map(|(_, p)| p);
        if e.2.is_some_and(|pin| prog != Some(pin)) {
            return Err(VaultError::TokenAuthorityChanged.into());
        }
        e.1 = prog;
    }
    Ok(())
}

/// §6.2 post-checks of every writable committed key against its snapshot.
pub(crate) fn post_check_keys(view: &ExecView, keys_ai: &[AccountInfo], pre: &[Pre; MAX_KEYS], vault: &[u8; 32], peers: &[[u8; 32]], human: bool) -> ProgramResult {
    for i in 0..view.n_keys {
        if view.flags(i) & F_WRITABLE != 0 {
            post_check_to(&keys_ai[i], pre[i], vault, peers, human, keys_ai)?;
        }
    }
    Ok(())
}

pub fn process_exec(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    if accounts.len() < 5 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (config, proposal, buffer, vault_ai, recipient) = (&accounts[0], &accounts[1], &accounts[2], &accounts[3], &accounts[4]);
    let all = &accounts[5..];
    // nonce, then the bytes the payload left open (version 2; none for version 1).
    if data.len() < 8 {
        return Err(VaultError::MalformedData.into());
    }
    let (nonce, fill) = (rd_u64(data, 0), &data[8..]);
    let t = now()?;

    let buf = buffer.try_borrow()?;
    let (vault, vault_bump, nonce_le, hash, fills, n_fill, keys_ai) = {
        let mut cfg = config.try_borrow_mut()?;
        check_config(config.address().as_array(), config.owner_bytes(), &cfg)?;
        let p = proposal.try_borrow()?;
        check_proposal(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
        check_buffer(proposal.address().as_array(), &p, buffer.address().as_array(), buffer.owner_bytes(), &buf)?;
        ready(&cfg, &p, KIND_EXEC, nonce, recipient, t)?;
        let vault = *key_at(&cfg, C_VAULT);
        if vault_ai.address().as_array() != &vault {
            return Err(VaultError::InvalidPda.into());
        }
        let view = ExecView::parse(&buf[BUFFER_HEADER..])?;
        view.validate_fills()?;
        let (fills, total) = view.fills()?;
        if fill.len() != total {
            return Err(VaultError::MalformedData.into());
        }
        check_issuer_access(&view, &vault, true)?;
        let (keys_ai, ptr) = crate::instructions::gov::exec_keys(all, view.n_keys);
        check_keys(&view, keys_ai, &vault)?;
        check_fill_sources(&view, keys_ai, &vault)?;
        let governance = crate::instructions::gov::is_governance(config.address().as_array(), ptr)?;
        check_loader_accounts(&view, keys_ai, &vault, governance, false)?;
        // State before any CPI (I9): release the lock. (Every key that signed was replaced when it signed.)
        wr_u64(&mut cfg, C_OPEN_NONCE, 0);
        (vault, cfg[C_VAULT_BUMP], nonce.to_le_bytes(), *key_at(&p, P_PAYLOAD_HASH), fills, view.n_fill, keys_ai)
    }; // config + proposal borrows dropped here

    // §2.7 step 7a: write the executor's bytes into the open ranges the members approved. Everything else in the
    // payload, every account included, stays as approved; the called program decides whether the bytes are good.
    drop(buf);
    write_fills(buffer, BUFFER_HEADER, &fills[..n_fill], fill)?;
    let buf = buffer.try_borrow()?;
    let view = ExecView::parse(&buf[BUFFER_HEADER..])?;
    let mut pre = snapshot_keys(&view, keys_ai, &vault)?;
    let mut hooks = snapshot_hooks(view.n_keys, keys_ai, &vault)?;
    let fees = snapshot_fees(view.n_keys, keys_ai)?;
    let held = snapshot_holdings(&view, keys_ai, &vault)?;
    let mut mint_m = minting(&held);
    // v4 vaults have no agents: every legacy execute is a full human quorum.
    let peers = peer_issuers(keys_ai, true)?;

    let vb = [vault_bump];
    let seeds = [Seed::from(config.address().as_array()), Seed::from(VAULT_SEED), Seed::from(&vb)];
    let signer = [Signer::from(&seeds)];
    view.for_each_ix(|ix| {
        invoke_with_issuer(&view, &ix, keys_ai, &signer, &vault)?;
        lower_supplies(&view, keys_ai, &mut pre, &vault, &peers, true)?;
        check_confidential(&view, &ix, keys_ai, &pre, &vault)?; // owner 11-22 F1
        check_hooks(view.n_keys, keys_ai, &mut hooks, &vault)?; // owner 11-22 item 10: at every step boundary
        check_fees(&fees, keys_ai, &pre)?; // owner 11-22 item 16
        count_minting(keys_ai, &held, &mut mint_m)
    })?;

    // §6.2 post-checks.
    if vault_ai.owner_bytes() != &SYSTEM_PROGRAM || vault_ai.data_len() != 0 {
        return Err(VaultError::VaultTampered.into());
    }
    if config.lamports() < Rent::get()?.minimum_balance(CONFIG_SPACE) {
        return Err(VaultError::ConfigRentViolation.into());
    }
    post_check_keys(&view, keys_ai, &pre, &vault, &peers, true)?;
    check_loader_outcome(&view, keys_ai, &vault)?;
    check_limits(&view, keys_ai, &held, &mint_m, &vault)?;
    let mask = { config.try_borrow()?[C_MEMBER_MASK] };
    drop(buf);
    close_to(proposal, recipient)?;
    close_to(buffer, recipient)?;
    sol_log_data(&[b"PQ4", &[0x05], &nonce_le, &[KIND_EXEC], &hash, &[mask]]);
    Ok(())
}

pub fn process_config(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let [config, proposal, buffer, recipient, rest @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let nonce = nonce_of(data)?;
    let t = now()?;
    let old_mask;
    let migrating;
    {
        let mut cfg = config.try_borrow_mut()?;
        check_config(config.address().as_array(), config.owner_bytes(), &cfg)?;
        let p = proposal.try_borrow()?;
        check_proposal(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
        let b = buffer.try_borrow()?;
        check_buffer(proposal.address().as_array(), &p, buffer.address().as_array(), buffer.owner_bytes(), &b)?;
        ready(&cfg, &p, KIND_CONFIG, nonce, recipient, t)?;
        old_mask = cfg[C_MEMBER_MASK];
        migrating = crate::payload::is_migration(&b[BUFFER_HEADER..])?;
        if migrating != (rest.len() == 2) {
            return Err(ProgramError::NotEnoughAccountKeys); // a change takes exactly 4 accounts, the migration 6
        }
    }
    if migrating {
        migrate(config, &rest[0], t)?;
    } else {
        let mut cfg = config.try_borrow_mut()?;
        let b = buffer.try_borrow()?;
        // Re-parse and re-validate on the final state (defence in depth; Finalize already did it).
        let change = ConfigChange::parse(&b[BUFFER_HEADER..])?;
        let s = change.apply(config.address().as_array(), &cfg)?;
        for i in 0..MAX_MEMBERS {
            let bit = 1u8 << i;
            // One step in the seat's key count for each seat that is filled anew.
            if change.add_mask & bit != 0 {
                bump_seat_epoch(&mut cfg, i)?;
            }
        }
        s.write(&mut cfg);
        // One more settings change carried out: every opening signed for the settings as they were is past (message.rs).
        let n = rd_u32(&cfg, C_SETTINGS_EPOCH).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?; // never comes back to a count it had
        wr_u32(&mut cfg, C_SETTINGS_EPOCH, n);
        wr_u64(&mut cfg, C_OPEN_NONCE, 0);
    }
    close_to(proposal, recipient)?;
    close_to(buffer, recipient)?;
    sol_log_data(&[b"PQ4", &[0x06], &nonce.to_le_bytes(), &[KIND_CONFIG], &[old_mask]]);
    if migrating {
        sol_log_data(&[b"PQ5", &[MIGRATED_EVENT], config.address().as_array()]);
    }
    Ok(())
}

/// Migration (1.16, payload 0x80) of a v4 config to layout 5, after the legacy checks (M approvals, current lock).
/// `payer` (signer) tops the config up to rent for 5,120 bytes; accounts 5 and 6 are the payer and the System program.
/// Changes no member, threshold, lock, link, seat epoch, proposer key, allowlist or last.
/// Event `PQ5 ‖ 0x10 ‖ config` after the legacy `PQ4 ‖ 0x06` event of the migration's ExecuteConfig.
const MIGRATED_EVENT: u8 = 0x10;
fn migrate(config: &AccountInfo, payer: &AccountInfo, t: i64) -> ProgramResult {
    use crate::v5::*;
    if !payer.is_signer() {
        return Err(VaultError::MissingSignature.into());
    }
    let need = Rent::get()?.minimum_balance(CONFIG5_SPACE);
    let have = config.lamports();
    if have < need {
        pinocchio_system::instructions::Transfer { from: payer, to: config, lamports: need - have }.invoke()?;
    }
    config.resize(CONFIG5_SPACE)?;
    if config.lamports() < need {
        return Err(VaultError::ConfigRentViolation.into());
    }
    let mut d = config.try_borrow_mut()?;
    d[C_SETTINGS_EPOCH + 4..].fill(0); // every v5 field from 1036, the reserved bytes and the tail
    d[C_VERSION] = LAYOUT_V5;
    wr_u64(&mut d, C_OPEN_NONCE, 0); // the migration proposal was the open one; it closes in this instruction
    d[C_HUMAN_FLOOR] = 1;
    let n = d[C_PROPOSER_COUNT] as usize; // at most 4 on v4
    d[C_MEMBER_DEVICE_MASK] = ((1u16 << n) - 1) as u8;
    d[C_PROPOSER_LIMIT..C_PROPOSER_LIMIT + n].fill(1);
    let head = rd_u64(&d, C_LAST_NONCE).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    wr_u64(&mut d, C_NEXT_EXEC, head);
    wr_i64(&mut d, C_HEAD_SINCE, t);
    let e = rd_u32(&d, C_SETTINGS_EPOCH).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    wr_u32(&mut d, C_SETTINGS_EPOCH, e);
    // v4 asked only for distinct allowlist entries, v5 for ascending ones (validate5): sort them, the same set, so the
    // first settings change after the migration does not fail on an allowlist it never touched (audit r1).
    let ac = (d[C_ALLOWLIST_COUNT] as usize).min(crate::state::MAX_ALLOWLIST);
    for i in 1..ac {
        let mut j = i;
        while j > 0 && d[C_ALLOWLIST + 32 * (j - 1)..C_ALLOWLIST + 32 * j] > d[C_ALLOWLIST + 32 * j..C_ALLOWLIST + 32 * (j + 1)] {
            let (a, b) = d[C_ALLOWLIST + 32 * (j - 1)..C_ALLOWLIST + 32 * (j + 1)].split_at_mut(32);
            a.swap_with_slice(b);
            j -= 1;
        }
    }
    let digest = policy_digest(&d);
    d[C_POLICY_DIGEST..C_POLICY_DIGEST + 32].copy_from_slice(&digest);
    // The migrated config meets every v5 rule, or the migration is refused and the vault stays v4 (audit r2).
    validate5(&d, config.address().as_array())?;
    Ok(())
}
