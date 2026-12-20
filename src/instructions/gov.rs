//! The governance pointer (audit-loop/v7/GOV-POINTER.md, owner 12-12: "governance is not in the program code").
//! One account, PDA ["governance"] (GOV_POINTER), names the governance vault: the one vault whose proposals may call
//! the upgradeable loader for an Upgrade, or for SetAuthority (to a live vault) or SetAuthorityChecked on this program's
//! own ProgramData (rule P11).
//! No vault address is compiled in.
//!
//! - InitGovernance (36), once: signed by the upgrade authority recorded in this program's ProgramData.
//! - SetGovernance (37), V7 r4 (owner 12-13: "Handover should be simple. We just send the keys from one address to
//!   another ... we could do it one at a time"; audit-loop/v7-r4/DESIGN-HANDOVER-SIMPLE.md): one step of the
//!   governance vault's own proposal (a call from ExecuteExec5 into this program, signed by the vault; payload.rs
//!   `gov_op`) that makes the pointer name another live layout-5 vault. The upgrade keys move by their own ordinary
//!   loader SetAuthority steps (payload.rs loader_shape Some(4)), the pool's governance by the pool's op 67, the assets
//!   by ordinary transfers: one at a time, each waiting the vault's own time lock. Tags 38, 39 and 40 are retired.
use crate::compat::{find_program_address, sol_log_data, AccountInfoExt, Pubkey};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    AccountView as AccountInfo, ProgramResult,
};

use crate::{error::VaultError, state::*, util::create_pda, v5::*};

/// The pointer, when `a` is it: this address, this program's, type 5, full length.
fn check_pointer(a: &AccountInfo, d: &[u8]) -> ProgramResult {
    if a.address().as_array() != &GOV_POINTER || a.owner_bytes() != &crate::ID || d.len() != GOV_SPACE || d[G_TYPE] != TYPE_GOV {
        return Err(VaultError::GovPointer.into());
    }
    Ok(())
}

/// The governance pointer passed as the last account of an instruction that may finalize a proposal, split off.
/// Recognised by its address only; `is_governance` checks the rest.
pub fn split_gov(accounts: &[AccountInfo]) -> (&[AccountInfo], Option<&AccountInfo>) {
    match accounts.split_last() {
        Some((last, rest)) if last.address().as_array() == &GOV_POINTER => (rest, Some(last)),
        _ => (accounts, None),
    }
}

/// An execute's committed keys and the governance pointer (V7 r4, coordinator item 2: a governance-only step is
/// re-checked at execute against the pointer as it is then, not only at finalize). The pointer is an optional account
/// after the `n` committed keys, or one of them (step 37 commits it). Recognised by its address; `is_governance`
/// checks the rest.
pub fn exec_keys(all: &[AccountInfo], n: usize) -> (&[AccountInfo], Option<&AccountInfo>) {
    if all.len() == n + 1 && all[n].address().as_array() == &GOV_POINTER {
        return (&all[..n], Some(&all[n]));
    }
    (all, all.iter().find(|a| a.address().as_array() == &GOV_POINTER))
}

/// Is `config` the governance vault's config the pointer names now? No pointer passed, or none made yet (before
/// InitGovernance only this program can own that address): no.
pub fn is_governance(config: &Pubkey, ptr: Option<&AccountInfo>) -> Result<bool, ProgramError> {
    let Some(a) = ptr else { return Ok(false) };
    if a.owner_bytes() != &crate::ID {
        return Ok(false);
    }
    let d = a.try_borrow()?;
    check_pointer(a, &d)?;
    Ok(key_at(&d, G_CONFIG) == config)
}

/// A config of this program (layout 5, or also layout 4 when `v4_ok`) and the vault it names, both proven as
/// `peer_issuers` proves them: the config is the PDA of the id it stores, the vault the PDA of the config.
pub(crate) fn config_vault(c: &AccountInfo, v4_ok: bool) -> Result<(Pubkey, u8), ProgramError> {
    if c.owner_bytes() != &crate::ID {
        return Err(VaultError::InvalidAccountOwner.into());
    }
    let d = c.try_borrow()?;
    let v5 = d.len() == CONFIG5_SPACE && d[C_VERSION] == LAYOUT_V5;
    let v4 = v4_ok && d.len() == CONFIG_SPACE && d[C_VERSION] == LAYOUT_VERSION;
    if !(v5 || v4) || d[C_TYPE] != TYPE_CONFIG {
        return Err(VaultError::InvalidAccountType.into());
    }
    if v5 {
        check_config5(c.owner_bytes(), &d)?;
    }
    let id = &d[C_MULTISIG_ID..C_MULTISIG_ID + 32];
    let ok = crate::instructions::execute::pda_is(&[id], d[C_BUMP], c.address().as_array())
        && crate::instructions::execute::pda_is(&[c.address().as_array(), VAULT_SEED], d[C_VAULT_BUMP], key_at(&d, C_VAULT));
    if !ok {
        return Err(VaultError::InvalidPda.into());
    }
    Ok((*key_at(&d, C_VAULT), d[C_VAULT_BUMP]))
}

/// InitGovernance (36). Accounts: [upgrade authority (signer, writable: pays the rent), pointer (writable),
/// this program's ProgramData, the governance config, System program]. No data. Once only: the pointer must not exist.
pub fn process_init(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let [authority, pointer, programdata, config, _system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !data.is_empty() {
        return Err(VaultError::MalformedData.into());
    }
    {
        let d = programdata.try_borrow()?;
        let is_authority = programdata.address().as_array() == &OWN_PROGRAM_DATA && programdata.owner_bytes() == &BPF_LOADER_UPGRADEABLE
            && d.len() >= PROGRAMDATA_META && rd_u32(&d, 0) == 3 && d[12] == 1 && key_at(&d, 13) == authority.address().as_array();
        if !authority.is_signer() || !is_authority {
            return Err(VaultError::NotGovernance.into());
        }
    }
    let (vault, _) = config_vault(config, true)?;
    let (pda, bump) = find_program_address(&[GOV_SEED], &crate::ID);
    if pointer.address().as_array() != &pda || pda != GOV_POINTER {
        return Err(VaultError::InvalidPda.into());
    }
    let bb = [bump];
    let seeds = [Seed::from(GOV_SEED), Seed::from(&bb)];
    create_pda(authority, pointer, GOV_SPACE, &[Signer::from(&seeds)])?; // AlreadyInitialized on a second init
    let mut d = pointer.try_borrow_mut()?;
    d[G_TYPE] = TYPE_GOV;
    d[G_BUMP] = bump;
    d[G_CONFIG..G_CONFIG + 32].copy_from_slice(config.address().as_array());
    d[G_VAULT..G_VAULT + 32].copy_from_slice(&vault);
    sol_log_data(&[b"GOV", &[0], config.address().as_array()]);
    Ok(())
}

/// SetGovernance (37), V7 r4 (DESIGN-HANDOVER-SIMPLE.md). Accounts: [pointer (writable), governance vault (signer),
/// new config]. No data. One step of the governance vault's own proposal (its threshold, lock, guard and veto): the
/// pointer names the vault of the new config. Refused unless: the signer is the vault the pointer names
/// (NotGovernance); the new config is a live, initialized layout-5 config of this program (`config_vault`, so the
/// pointer can never name a dead address); it is not the current one (HandoverToSelf). Then the pointer names the new
/// (config, vault) and everything after its first pair ([2..4), [68..GOV_SPACE)) is zeroed. No key moves here: each
/// upgrade key moves by its own loader SetAuthority step (payload.rs loader_shape Some(4)).
pub fn process_set_governance(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let [pointer, vault, new_cfg] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !vault.is_signer() || !pointer.is_writable() {
        return Err(VaultError::NotGovernance.into());
    }
    if !data.is_empty() {
        return Err(VaultError::MalformedData.into());
    }
    // The destination: a live, initialized layout-5 vault of this program (config, and the vault PDA it names).
    let (to_vault, _) = config_vault(new_cfg, false)?;
    let mut d = pointer.try_borrow_mut()?;
    check_pointer(pointer, &d)?;
    if key_at(&d, G_VAULT) != vault.address().as_array() {
        return Err(VaultError::NotGovernance.into());
    }
    if key_at(&d, G_CONFIG) == new_cfg.address().as_array() {
        return Err(VaultError::HandoverToSelf.into());
    }
    d[G_CONFIG..G_CONFIG + 32].copy_from_slice(new_cfg.address().as_array());
    d[G_VAULT..G_VAULT + 32].copy_from_slice(&to_vault);
    d[G_RESERVED_A..G_CONFIG].fill(0);
    d[G_RESERVED_B..GOV_SPACE].fill(0);
    sol_log_data(&[b"GOV", &[1], new_cfg.address().as_array()]);
    Ok(())
}
