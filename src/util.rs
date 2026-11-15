//! Account creation / closing helpers shared by the v4 handlers.
use pinocchio::{
    account_info::AccountInfo,
    instruction::Signer,
    program_error::ProgramError,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};

use crate::error::VaultError;

pub fn now() -> Result<i64, ProgramError> {
    Ok(Clock::get()?.unix_timestamp)
}

/// Create a program-owned PDA. Must be uninitialised (System-owned, no data). Prefund-safe: anyone can predict
/// the next nonce and send lamports to the address so a plain `create_account` fails; then top up, allocate and
/// assign instead, all signed with the PDA seeds (§2 "Prefunded PDAs").
pub fn create_pda(payer: &AccountInfo, target: &AccountInfo, space: usize, signer: &[Signer]) -> ProgramResult {
    if target.owner() != &crate::state::SYSTEM_PROGRAM || target.data_len() != 0 {
        return Err(VaultError::AlreadyInitialized.into());
    }
    let need = Rent::get()?.minimum_balance(space);
    let have = target.lamports();
    if have == 0 {
        return CreateAccount { from: payer, to: target, lamports: need, space: space as u64, owner: &crate::ID }.invoke_signed(signer);
    }
    if have < need {
        Transfer { from: payer, to: target, lamports: need - have }.invoke()?;
    }
    Allocate { account: target, space: space as u64 }.invoke_signed(signer)?;
    Assign { account: target, owner: &crate::ID }.invoke_signed(signer)
}

/// Close a program-owned account to `recipient`: zero the data, move every lamport, then resize to 0 and hand it
/// back to the System program so it can't be revived in the same transaction (I12).
pub fn close_to(account: &AccountInfo, recipient: &AccountInfo) -> ProgramResult {
    {
        let mut d = account.try_borrow_mut_data()?;
        d.fill(0);
    }
    let l = account.lamports();
    *recipient.try_borrow_mut_lamports()? = recipient.lamports().checked_add(l).ok_or(ProgramError::ArithmeticOverflow)?;
    *account.try_borrow_mut_lamports()? = 0;
    account.close()
}
