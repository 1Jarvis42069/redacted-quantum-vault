//! Cancel (8), V4-DESIGN.md §2.9. Four cases:
//!   E expired           — permissionless, any time after valid_until (the lock can always be released, I10)
//!   U upload abandoned  — permissionless, once an upload is UPLOAD_WINDOW old and still not finalized
//!   Z no approvals yet  — a listed proposer, once the proposal is COUNT0_CANCEL_MIN_AGE (120 s) old: a device that
//!                         cancels and re-opens moves the vault's next number at most once in that time
//!   S some approvals    — a listed proposer, after CANCEL_DELAY past the time lock / last approval, so a cancel
//!                         never beats an execute
//! A fifth way out of the slot is not an instruction of its own: R, a member's own settings change takes the place
//! of a proposal nobody approved (propose.rs, release_unapproved). It logs this file's event with that letter.
//! A cancel changes no member key: every key that signed was replaced when its approval was counted (approve.rs),
//! and a signature that was never counted is dealt with by Retire.
use crate::compat::{AccountInfoExt, sol_log_data};
use pinocchio::{AccountView as AccountInfo, error::ProgramError, ProgramResult};

use crate::{
    error::VaultError,
    state::*,
    util::{close_to, now},
};

pub fn process(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    if accounts.len() < 4 || accounts.len() > 5 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (config, proposal, buffer, recipient) = (&accounts[0], &accounts[1], &accounts[2], &accounts[3]);
    if data.len() != 8 {
        return Err(VaultError::MalformedData.into());
    }
    let nonce = rd_u64(data, 0);
    let t = now()?;
    let (case, approved) = {
        let mut cfg = config.try_borrow_mut()?;
        check_config(config.address().as_array(), config.owner_bytes(), &cfg)?;
        let p = proposal.try_borrow()?;
        check_proposal(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
        let b = buffer.try_borrow()?;
        check_buffer(proposal.address().as_array(), &p, buffer.address().as_array(), buffer.owner_bytes(), &b)?;
        if rd_u64(&p, P_NONCE) != nonce {
            return Err(VaultError::NonceMismatch.into());
        }
        if recipient.address().as_array() != key_at(&p, P_PROPOSER) {
            return Err(VaultError::WrongRentRecipient.into());
        }
        let count = p[P_COUNT];
        let case = if t > rd_i64(&p, P_VALID_UNTIL) {
            b'E'
        } else if p[P_STATUS] == STATUS_UPLOADING && t > rd_i64(&p, P_CREATED_AT) + UPLOAD_WINDOW_SECS {
            b'U'
        } else {
            let who = accounts.get(4).ok_or(VaultError::NotProposer)?;
            let listed = (0..cfg[C_PROPOSER_COUNT] as usize).any(|i| key_at(&cfg, C_PROPOSERS + 32 * i) == who.address().as_array());
            if !who.is_signer() || !listed {
                return Err(VaultError::NotProposer.into());
            }
            if count == 0 {
                if t < rd_i64(&p, P_CREATED_AT) + COUNT0_CANCEL_MIN_AGE_SECS {
                    return Err(VaultError::CancelTooEarly.into());
                }
                b'Z'
            } else {
                let reached = rd_i64(&p, P_THRESHOLD_AT);
                let anchor = if reached != 0 { reached + rd_u32(&p, P_TIME_LOCK) as i64 } else { rd_i64(&p, P_LAST_APPROVAL) };
                if t < anchor + CANCEL_DELAY_SECS {
                    return Err(VaultError::CancelTooEarly.into());
                }
                b'S'
            }
        };
        wr_u64(&mut cfg, C_OPEN_NONCE, 0);
        (case, p[P_BITMAP])
    };
    close_to(proposal, recipient)?;
    close_to(buffer, recipient)?;
    sol_log_data(&[b"PQ4", &[0x07], &nonce.to_le_bytes(), &[case], &[approved]]);
    Ok(())
}
