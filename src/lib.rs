// pinocchio's entrypoint macro references cfg(custom-heap)/cfg(custom-panic),
// which aren't declared features of this crate — harmless, silenced here.
#![allow(unexpected_cfgs)]

//! Redacted PQ vault, program v4 (launch-plan/V4-DESIGN.md): an M-of-N multisig whose members sign with
//! checksummed WOTS one-time keys, executing ANY committed instruction set as a system-owned vault PDA.
mod compat;
pub mod hatch;
pub mod error;
pub mod instructions;
pub mod intent;
pub mod message;
pub mod payload;
pub mod state;
pub mod util;
pub mod v5;

#[cfg(test)]
mod core_spec;
#[cfg(test)]
pub mod tests;

use crate::compat::Pubkey;
use pinocchio::{AccountView as AccountInfo, entrypoint, error::ProgramError, ProgramResult};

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
    /// CreateMultisig: retired by v5 (ONE-PUSH-DESIGN-v4.md 1.1, 1.8); new vaults are created with tag 33.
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
    // v5 (ONE-PUSH-DESIGN-v4.md 1.8)
    pub const PROPOSE5: u8 = 21;
    pub const APPEND5: u8 = 22;
    pub const FINALIZE5: u8 = 23;
    pub const APPROVE5: u8 = 24;
    pub const VETO5: u8 = 25;
    pub const EXECUTE_INTENT5: u8 = 29;
    pub const OPEN_CONFIG5: u8 = 26;
    pub const EXECUTE_EXEC5: u8 = 27;
    pub const EXECUTE_CONFIG5: u8 = 28;
    pub const CANCEL5: u8 = 30;
    pub const RETIRE5: u8 = 31;
    pub const ADVANCE5: u8 = 32;
    pub const CREATE_MULTISIG5: u8 = 33;
    pub const DRAFT_WRITE5: u8 = 34;
    pub const DRAFT_CLOSE5: u8 = 35;
    // GOV-POINTER.md (instructions/gov.rs)
    pub const INIT_GOVERNANCE: u8 = 36;
    /// V7 r4 (DESIGN-HANDOVER-SIMPLE.md): the pointer names a new vault, one step of the governance vault's own
    /// proposal. 38 (CancelOffer), 39 (AcceptGovernance) and 40 (ClaimUpgradeAuthority) are retired: RetiredInstruction.
    pub const SET_GOVERNANCE: u8 = 37;
}

entrypoint!(process_instruction);

fn process_instruction(_program_id: &pinocchio::Address, accounts: &[AccountInfo], instruction_data: &[u8]) -> ProgramResult {
    let (d, data) = instruction_data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match *d {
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
        ix::PROPOSE5 => propose5_ix(data, accounts),
        ix::APPEND5 => append5_ix(data, accounts),
        ix::FINALIZE5 => finalize5_ix(accounts),
        ix::APPROVE5 => approve5_ix(data, accounts),
        ix::VETO5 => veto5_ix(data, accounts),
        ix::EXECUTE_EXEC5 => execute5_ix(data, accounts),
        ix::EXECUTE_INTENT5 => execute_intent5(data, accounts),
        ix::CREATE_MULTISIG5 => create5_ix(data, accounts),
        ix::CANCEL5 => cancel5_ix(data, accounts),
        ix::OPEN_CONFIG5 => open_config5_ix(data, accounts),
        ix::RETIRE5 => retire5_ix(data, accounts),
        ix::EXECUTE_CONFIG5 => execute_config5_ix(data, accounts),
        ix::DRAFT_WRITE5 => draft_write5_ix(data, accounts),
        ix::DRAFT_CLOSE5 => draft_close5_ix(data, accounts),
        ix::ADVANCE5 => advance5_ix(data, accounts),
        ix::INIT_GOVERNANCE => gov::process_init(data, accounts),
        ix::SET_GOVERNANCE => gov::process_set_governance(data, accounts),
        // 3 (CreateMultisig, v4 layout: new vaults are v5, tag 33), 4, 6, 7 (v3 single transfer), 9, 10 (v3
        // recovery) and 38, 39, 40 (the V7 r3 governance offer, accept and claim) are retired, as is anything undefined.
        _ => Err(VaultError::RetiredInstruction.into()),
    }
}

// Large frames (2,144-byte signatures, 256-byte leaf regions, settings arrays) stay out of the entrypoint's
// 4 KB SBF stack budget.
#[inline(never)]
fn create5_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    create5::process(data, accounts)
}
#[inline(never)]
fn propose5_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    propose5::process_propose(data, accounts)
}
#[inline(never)]
fn append5_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    propose5::process_append(data, accounts)
}
#[inline(never)]
fn finalize5_ix(accounts: &[AccountInfo]) -> ProgramResult {
    propose5::process_finalize(accounts)
}
#[inline(never)]
fn execute5_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    execute5::process(data, accounts)
}
#[inline(never)]
fn retire5_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    retire5::process(data, accounts)
}
#[inline(never)]
fn open_config5_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    lane5::process_open(data, accounts)
}
#[inline(never)]
fn execute_config5_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    lane5::process_execute_config(data, accounts)
}
#[inline(never)]
fn draft_write5_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    lane5::process_draft_write(data, accounts)
}
#[inline(never)]
fn draft_close5_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    lane5::process_draft_close(data, accounts)
}
#[inline(never)]
fn cancel5_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    cancel5::process_cancel(data, accounts)
}
#[inline(never)]
fn advance5_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    cancel5::process_advance(data, accounts)
}
#[inline(never)]
fn veto5_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    veto5::process(data, accounts)
}
#[inline(never)]
fn approve5_ix(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    approve5::process(data, accounts)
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
fn execute_intent5(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    swap::process5(data, accounts)
}
#[inline(never)]
fn execute_exec(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    execute::process_exec(data, accounts)
}
