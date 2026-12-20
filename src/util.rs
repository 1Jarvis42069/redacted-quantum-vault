//! Account creation / closing helpers shared by the v4 handlers.
use crate::compat::{AccountInfoExt, Rent};
use pinocchio::{
    AccountView as AccountInfo,
    cpi::Signer,
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};

use crate::{error::VaultError, state::SYSTEM_PROGRAM};

pub fn now() -> Result<i64, ProgramError> {
    // Preserve pinocchio 0.7's syscall error mapping (0.10 folds errors into UnsupportedSysvar).
    let mut clock = Clock { slot: 0, epoch_start_timestamp: 0, epoch: 0, leader_schedule_epoch: 0, unix_timestamp: 0 };
    let address = &mut clock as *mut Clock as *mut u8;
    #[cfg(target_os = "solana")]
    #[allow(deprecated)]
    let result = unsafe { pinocchio::syscalls::sol_get_clock_sysvar(address) };
    #[cfg(not(target_os = "solana"))]
    let result = core::hint::black_box(address as *const _ as u64);
    match result {
        pinocchio::SUCCESS => Ok(clock.unix_timestamp),
        error => Err(error.into()),
    }
}

/// Create a program-owned PDA. Must be uninitialised (System-owned, no data). Prefund-safe: anyone can predict
/// the next nonce and send lamports to the address so a plain `create_account` fails; then top up, allocate and
/// assign instead, all signed with the PDA seeds (§2 "Prefunded PDAs").
pub fn create_pda(payer: &AccountInfo, target: &AccountInfo, space: usize, signer: &[Signer]) -> ProgramResult {
    if target.owner_bytes() != &crate::state::SYSTEM_PROGRAM || target.data_len() != 0 {
        return Err(VaultError::AlreadyInitialized.into());
    }
    let need = Rent::get()?.minimum_balance(space);
    let have = target.lamports();
    if have == 0 {
        return CreateAccount { from: payer, to: target, lamports: need, space: space as u64, owner: crate::compat::address_ref(&crate::ID) }.invoke_signed(signer);
    }
    if have < need {
        Transfer { from: payer, to: target, lamports: need - have }.invoke()?;
    }
    Allocate { account: target, space: space as u64 }.invoke_signed(signer)?;
    Assign { account: target, owner: crate::compat::address_ref(&crate::ID) }.invoke_signed(signer)
}

/// Close a program-owned account to `recipient`: zero the data, move every lamport, then resize to 0 and hand it
/// back to the System program so it can't be revived in the same transaction (I12).
pub fn close_to(account: &AccountInfo, recipient: &AccountInfo) -> ProgramResult {
    {
        let mut d = account.try_borrow_mut()?;
        d.fill(0);
    }
    let l = account.lamports();
    recipient.set_lamports(recipient.lamports().checked_add(l).ok_or(ProgramError::ArithmeticOverflow)?);
    account.set_lamports(0);
    account.close()?;
    // Retain the explicit System assignment: this also covered pinocchio 0.7's partial owner clearing.
    unsafe { account.assign(crate::compat::address_ref(&SYSTEM_PROGRAM)) };
    Ok(())
}
