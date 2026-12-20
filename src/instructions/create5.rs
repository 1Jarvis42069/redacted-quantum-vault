//! CreateMultisig5 (33), ONE-PUSH-DESIGN-v4.md 1.8: a new vault at config layout 5. Data: multisig_id [32] ‖ salt [32]
//! ‖ the full policy as a ConfigChange v3 with every section present (1.15), the same encoding ExecuteConfig5 applies,
//! so creation and change express exactly the same policies (M22). The id stays bound to the creating device and its
//! salt, as it was for the retired tag 3: an id is sha256(ID_TAG ‖ the creating device's address ‖ a salt) and the
//! device signs, so nobody else can create the account first under that id with settings of their own. Agent seats (role 1) carry a SCOPE record (1.4, 1.15).
use crate::compat::{find_program_address, sol_log_data};
use pinocchio::{
    AccountView as AccountInfo,
    cpi::{Seed, Signer},
    error::ProgramError,
    ProgramResult,
};

use crate::{error::VaultError, state::*, util::{create_pda, now}, v5::*};

pub fn process(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let [payer, config, _system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(VaultError::MissingSignature.into());
    }
    if data.len() < 64 {
        return Err(VaultError::MalformedData.into());
    }
    let multisig_id: [u8; 32] = data[0..32].try_into().unwrap();
    let mut bound = [0u8; ID_TAG.len() + 64];
    bound[..ID_TAG.len()].copy_from_slice(ID_TAG);
    bound[ID_TAG.len()..ID_TAG.len() + 32].copy_from_slice(payer.address().as_array());
    bound[ID_TAG.len() + 32..].copy_from_slice(&data[32..64]);
    if sha256(&bound) != multisig_id {
        return Err(VaultError::NotCreator.into());
    }
    let (pda, bump) = find_program_address(&[&multisig_id], &crate::ID);
    if &pda != config.address().as_array() {
        return Err(VaultError::InvalidPda.into());
    }
    let (vault, vault_bump) = find_program_address(&[config.address().as_array(), VAULT_SEED], &crate::ID);
    let bump_arr = [bump];
    let seeds = [Seed::from(&multisig_id), Seed::from(&bump_arr)];
    create_pda(payer, config, CONFIG5_SPACE, &[Signer::from(&seeds)])?;

    let t = now()?;
    let mut d = config.try_borrow_mut()?;
    d[C_TYPE] = TYPE_CONFIG;
    d[C_VERSION] = LAYOUT_V5;
    d[C_BUMP] = bump;
    d[C_VAULT_BUMP] = vault_bump;
    d[C_MULTISIG_ID..C_MULTISIG_ID + 32].copy_from_slice(&multisig_id);
    d[C_VAULT..C_VAULT + 32].copy_from_slice(&vault);
    // last = 0, last_lane = 0, epoch 0, counters, lane bits, reserved bytes and tail stay zero from allocation.
    wr_u64(&mut d, C_NEXT_EXEC, 1); // head = last + 1
    wr_i64(&mut d, C_HEAD_SINCE, t);
    apply_policy(&mut d, &data[64..], config.address().as_array(), true)?;
    sol_log_data(&[b"PQ5", &[0x01], config.address().as_array(), &vault]);
    Ok(())
}
