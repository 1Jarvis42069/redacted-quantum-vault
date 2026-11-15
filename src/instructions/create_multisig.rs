//! CreateMultisig (3), V4-DESIGN.md §2.1. Pure WOTS only: a non-zero ed25519 co-signer is rejected (hybrid mode
//! removed, launch check 4). Every vault keeps at least one spare key (member_count − threshold ≥ 1).
//!
//! Who may create a vault under an id: only the device the id was made for. A vault's address comes from its id
//! alone, the members agree on the id before the vault exists (it is in their invite links, and the invite relay
//! sees it), and whoever creates the account decides everything in it. Without a tie, anyone who knew the id could
//! create the account first, with the members' real keys and proposers, a time lock or a seat order of their own,
//! and the members' own create would fail. So an id is sha256(ID_TAG ‖ the creating device's address ‖ a salt),
//! the salt comes with the create, and the device signs the transaction: nobody else can create under that id.
use pinocchio::{
    account_info::AccountInfo,
    instruction::{Seed, Signer},
    log::sol_log_data,
    program_error::ProgramError,
    pubkey::find_program_address,
    ProgramResult,
};

use crate::{error::VaultError, payload::Settings, state::*, util::create_pda};

pub fn process(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let [payer, config, _system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(VaultError::MissingSignature.into());
    }
    if data.len() < 465 {
        return Err(VaultError::MalformedData.into());
    }
    let allowlist_count = data[464] as usize;
    if allowlist_count > MAX_ALLOWLIST || data.len() != 465 + 32 * allowlist_count + 32 {
        return Err(VaultError::MalformedData.into());
    }
    let multisig_id: [u8; 32] = data[0..32].try_into().unwrap();
    // The last 32 bytes: the salt. The id must be the one made for this payer (see the top of this file).
    let mut bound = [0u8; ID_TAG.len() + 64];
    bound[..ID_TAG.len()].copy_from_slice(ID_TAG);
    bound[ID_TAG.len()..ID_TAG.len() + 32].copy_from_slice(payer.key());
    bound[ID_TAG.len() + 32..].copy_from_slice(&data[data.len() - 32..]);
    if sha256(&bound) != multisig_id {
        return Err(VaultError::NotCreator.into());
    }
    let (threshold, member_count, flags, proposer_count) = (data[32], data[33], data[34], data[35]);
    let time_lock = rd_u32(data, 36);
    if !is_zero32(&data[40..72]) {
        return Err(VaultError::HybridRemoved.into());
    }
    if member_count as usize > MAX_MEMBERS {
        return Err(VaultError::InvalidThreshold.into());
    }
    let mut s = Settings {
        threshold,
        mask: ((1u16 << member_count) - 1) as u8, // initial slots 0..n
        flags,
        time_lock,
        schemes: data[72..80].try_into().unwrap(),
        leaves: [[0u8; 32]; MAX_MEMBERS],
        proposer_count,
        proposers: [[0u8; 32]; MAX_PROPOSERS],
        allowlist_count: allowlist_count as u8,
        allowlist: [[0u8; 32]; MAX_ALLOWLIST],
    };
    for i in 0..MAX_MEMBERS {
        s.leaves[i].copy_from_slice(&data[80 + 32 * i..112 + 32 * i]);
    }
    for i in 0..MAX_PROPOSERS {
        s.proposers[i].copy_from_slice(&data[336 + 32 * i..368 + 32 * i]);
    }
    for i in 0..allowlist_count {
        s.allowlist[i].copy_from_slice(&data[465 + 32 * i..497 + 32 * i]);
    }
    s.validate(config.key())?;

    let (pda, bump) = find_program_address(&[&multisig_id], &crate::ID);
    if &pda != config.key() {
        return Err(VaultError::InvalidPda.into());
    }
    let (vault, vault_bump) = find_program_address(&[config.key(), VAULT_SEED], &crate::ID);

    let bump_arr = [bump];
    let seeds = [Seed::from(&multisig_id), Seed::from(&bump_arr)];
    create_pda(payer, config, CONFIG_SPACE, &[Signer::from(&seeds)])?;

    let mut d = config.try_borrow_mut_data()?;
    d[C_TYPE] = TYPE_CONFIG;
    d[C_VERSION] = LAYOUT_VERSION;
    d[C_BUMP] = bump;
    d[C_VAULT_BUMP] = vault_bump;
    d[C_MULTISIG_ID..C_MULTISIG_ID + 32].copy_from_slice(&multisig_id);
    d[C_VAULT..C_VAULT + 32].copy_from_slice(&vault);
    s.write(&mut d);
    // open_nonce, last_nonce, slot_epoch and the count of settings changes (C_SETTINGS_EPOCH) stay zero from allocation.
    sol_log_data(&[b"PQ4", &[0x01], config.key(), &vault]);
    Ok(())
}
