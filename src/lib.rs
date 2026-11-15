// pinocchio's entrypoint macro references cfg(custom-heap)/cfg(custom-panic),
// which aren't declared features of this crate — harmless, silenced here.
#![allow(unexpected_cfgs)]

//! Redacted PQ vault, program v4 (launch-plan/V4-DESIGN.md): an M-of-N multisig whose members sign with
//! checksummed WOTS one-time keys, executing ANY committed instruction set as a system-owned vault PDA.
pub mod error;
pub mod instructions;
pub mod intent;
pub mod message;
pub mod payload;
pub mod state;
pub mod util;

#[cfg(test)]
pub mod tests;

use pinocchio::{account_info::AccountInfo, entrypoint, program_error::ProgramError, pubkey::Pubkey, ProgramResult};

use error::VaultError;
use instructions::*;
use state::{KIND_CONFIG, KIND_EXEC, KIND_INTENT};

// 71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK  (v4 program id; v3 EnByiohh… is a separate program,
// its funds move out via a v3 Execute).
pub const ID: Pubkey = [
    0x59, 0x4b, 0x17, 0x00, 0x36, 0xb5, 0xe9, 0xb0, 0x5b, 0x94, 0xdf, 0xc6, 0xa0, 0xe1, 0xc0, 0x0b,
    0x3f, 0x9c, 0x66, 0x60, 0xc2, 0x40, 0xcd, 0x6b, 0x3f, 0x56, 0x4a, 0x69, 0x9e, 0x78, 0x15, 0xe2,
];

pub mod ix {
    pub const CREATE_MULTISIG: u8 = 3;
    pub const APPROVE: u8 = 5;
    pub const CANCEL: u8 = 8;
    pub const PROPOSE_EXEC: u8 = 11;
    pub const APPEND_CHUNK: u8 = 12;
    pub const FINALIZE: u8 = 13;
    pub const EXECUTE_EXEC: u8 = 14;
    pub const PROPOSE_CONFIG: u8 = 15;
    pub const EXECUTE_CONFIG: u8 = 16;
    pub const PROPOSE_INTENT: u8 = 17;
    pub const EXECUTE_INTENT: u8 = 18;
    pub const RETIRE: u8 = 19;
    pub const PROPOSE_CONFIG_AS_MEMBER: u8 = 20;
}

entrypoint!(process_instruction);

fn process_instruction(_program_id: &Pubkey, accounts: &[AccountInfo], instruction_data: &[u8]) -> ProgramResult {
    let (d, data) = instruction_data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match *d {
        ix::CREATE_MULTISIG => create(data, accounts),
        ix::PROPOSE_EXEC => propose::process_propose(KIND_EXEC, data, accounts, false),
        ix::PROPOSE_CONFIG => propose::process_propose(KIND_CONFIG, data, accounts, false),
        ix::PROPOSE_CONFIG_AS_MEMBER => propose_config_as_member(data, accounts),
        ix::APPEND_CHUNK => propose::process_append(data, accounts),
        ix::FINALIZE => propose::process_finalize(accounts),
        ix::APPROVE => approve_ix(data, accounts),
        ix::EXECUTE_EXEC => execute_exec(data, accounts),
        ix::EXECUTE_CONFIG => execute::process_config(data, accounts),
        ix::PROPOSE_INTENT => propose::process_propose(KIND_INTENT, data, accounts, false),
        ix::EXECUTE_INTENT => execute_intent(data, accounts),
        ix::CANCEL => cancel::process(data, accounts),
        ix::RETIRE => retire_ix(data, accounts),
        // 4, 6, 7 (v3 single transfer) and 9, 10 (v3 recovery) are retired, as is anything undefined.
        _ => Err(VaultError::RetiredInstruction.into()),
    }
}

// Large frames (2,144-byte signatures, 256-byte leaf regions, settings arrays) stay out of the entrypoint's
// 4 KB SBF stack budget.
#[inline(never)]
fn create(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    create_multisig::process(data, accounts)
}
#[inline(never)]
fn approve_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    approve::process(data, accounts, false)
}
/// ProposeConfigAsMember (20), V4-DESIGN.md §11: a vault whose listed devices are all lost is not locked. Data:
/// an Approve's data (`slot ‖ next link ‖ signature`) followed by a ProposeConfig's data; accounts as ProposeConfig,
/// the first being any fee payer. It opens the settings change and counts the member's approval of it in one step.
/// Without a member's valid one-time signature over exactly this change nothing is opened; a payment or a swap
/// cannot be opened this way at all.
/// Nor is a vault locked by a listed device that is stolen and keeps the one slot taken. With three more accounts
/// (the open proposal, its buffer, the device that paid for them: all writable) the member's change takes the place
/// of an open proposal that nobody has approved (propose.rs, release_unapproved). It is still one instruction: no
/// valid signature, nothing replaced. With a free slot the three are ignored.
/// What the member signs names no proposal number but the vault's count of settings changes (approve.rs, `opening`):
/// the proposal's number is whatever comes next when the opening lands, so the same signature can be sent again
/// after a listed device has moved the number, and it cannot be retired while it can still open (retire.rs).
#[inline(never)]
fn propose_config_as_member(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    const APPROVAL: usize = 33 + state::WOTS_SIG_LEN;
    if data.len() < APPROVAL || (accounts.len() != 5 && accounts.len() != 8) {
        return Err(VaultError::MalformedData.into());
    }
    propose::process_propose(KIND_CONFIG, &data[APPROVAL..], accounts, true)?;
    approve::process(&data[..APPROVAL], &accounts[1..3], true)
}
#[inline(never)]
fn retire_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    retire::process(data, accounts)
}
#[inline(never)]
fn execute_intent(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    swap::process(data, accounts)
}
#[inline(never)]
fn execute_exec(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    execute::process_exec(data, accounts)
}
