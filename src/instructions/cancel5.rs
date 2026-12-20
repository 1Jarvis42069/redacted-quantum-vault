//! Cancel5 (30) and Advance5 (32), ONE-PUSH-DESIGN-v4.md 1.8, 1.9 and 2.1; invariants 6, 8, 11, 13, 14, 16, 41, 46 (a, b).
//!
//! Cancel5 cases (1.9), the first that applies:
//!   E anyone, queue or lane: now > valid_until
//!   O anyone, queue or lane: e(p) ≠ e (stale after a settings change)
//!   U anyone, queue: still uploading, older than UPLOAD_WINDOW_SECS
//!   Z listed proposer, queue: no approvals, age ≥ COUNT0_CANCEL_MIN_AGE_SECS
//!   S listed proposer, queue: approvals but no quorum: now ≥ last_approval + CANCEL_DELAY_SECS; quorum reached (q set):
//!     idx = head and now ≥ max(unlock, head_since) + CANCEL_DELAY_SECS (the head grace, invariant 11)
//!   A proposer-only entry (its member-device bit clear) cancels by Z or S only its own proposals (invariant 14).
//!   T anyone, queue or lane: status VETOED (Veto5).
//! Every case refunds P_PROPOSER and changes no link. A proposal still counted (e(p) = e and not VETOED) releases its
//! open counter (queue) or its lane bit (lane) once, here. A queue proposal at idx = head moves head by one.
//!
//! Advance5: permissionless; witness k is the PDA [config, head + k]. Moves head past each resolved index in order,
//! stopping at the first unresolved one or at last + 1; sets head_since. Refused when it would move nothing.
use crate::compat::{AccountInfoExt, find_program_address, sol_log_data};
use pinocchio::{AccountView as AccountInfo, error::ProgramError, ProgramResult};

use crate::{
    error::VaultError,
    state::*,
    util::{close_to, now},
    v5::*,
};

/// Witnesses one Advance5 may take (1.8: up to 20).
pub const MAX_ADVANCE: usize = 20;

/// A v5 proposal of this config, whatever its epoch (Cancel5 and Advance5 accept stale proposals, invariant 18).
pub(crate) fn check_any5(config_key: &[u8; 32], owner: &[u8; 32], p: &[u8]) -> ProgramResult {
    if owner != &crate::ID {
        return Err(VaultError::InvalidAccountOwner.into());
    }
    if p.len() != PROPOSAL_SPACE || p[P_TYPE] != TYPE_PROPOSAL || p[P5_VERSION] != PROPOSAL_V5 {
        return Err(VaultError::InvalidAccountType.into());
    }
    if key_at(p, P_CONFIG) != config_key {
        return Err(VaultError::InvalidPda.into());
    }
    Ok(())
}

pub fn process_cancel(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    if accounts.len() < 4 || accounts.len() > 5 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (config, proposal, buffer, recipient) = (&accounts[0], &accounts[1], &accounts[2], &accounts[3]);
    if data.len() != 8 {
        return Err(VaultError::MalformedData.into());
    }
    let idx = rd_u64(data, 0);
    let t = now()?;
    let case = {
        let mut cfg = config.try_borrow_mut()?;
        check_config5(config.owner_bytes(), &cfg)?;
        let p = proposal.try_borrow()?;
        check_any5(config.address().as_array(), proposal.owner_bytes(), &p)?;
        if rd_u64(&p, P_NONCE) != idx {
            return Err(VaultError::NonceMismatch.into());
        }
        let b = buffer.try_borrow()?;
        check_buffer(proposal.address().as_array(), &p, buffer.address().as_array(), buffer.owner_bytes(), &b)?;
        if recipient.address().as_array() != key_at(&p, P_PROPOSER) {
            return Err(VaultError::WrongRentRecipient.into());
        }
        let lane = p[P5_ADMISSION] == ADMISSION_LANE;
        let current = rd_u32(&p, P5_EPOCH) == rd_u32(&cfg, C_SETTINGS_EPOCH);
        let head = rd_u64(&cfg, C_NEXT_EXEC);
        let case = if t > rd_i64(&p, P_VALID_UNTIL) {
            b'E'
        } else if p[P_STATUS] == STATUS_VETOED {
            b'T'
        } else if !current {
            b'O'
        } else if lane {
            // Decision 3 B (invariant 16): no device cancels a member recovery; it leaves by execute, E, T or O.
            return Err(VaultError::WrongKind.into());
        } else if p[P_STATUS] == STATUS_UPLOADING && t > rd_i64(&p, P_CREATED_AT) + UPLOAD_WINDOW_SECS {
            b'U'
        } else {
            let who = accounts.get(4).ok_or(VaultError::NotProposer)?;
            let n = (cfg[C_PROPOSER_COUNT] as usize).min(MAX_PROPOSERS5);
            let j = (0..n).find(|j| key_at(&cfg, proposer_at(*j)) == who.address().as_array()).ok_or(VaultError::NotProposer)?;
            if !who.is_signer() {
                return Err(VaultError::NotProposer.into());
            }
            // Invariant 14: a proposer-only entry cancels only what it opened; the limit never widens this.
            if cfg[C_MEMBER_DEVICE_MASK] & (1 << j) == 0 && p[P5_ADMISSION_SLOT] as usize != j {
                return Err(VaultError::NotProposer.into());
            }
            if p[P_COUNT] == 0 {
                if t < rd_i64(&p, P_CREATED_AT) + COUNT0_CANCEL_MIN_AGE_SECS {
                    return Err(VaultError::CancelTooEarly.into());
                }
                b'Z'
            } else {
                let q = rd_i64(&p, P_THRESHOLD_AT);
                let anchor = if q == 0 {
                    rd_i64(&p, P_LAST_APPROVAL)
                } else {
                    // The head grace (invariant 11): only at the head, and an executor gets CANCEL_DELAY there.
                    if idx != head {
                        return Err(VaultError::NotHead.into());
                    }
                    let unlock = q.checked_add(rd_u32(&p, P_TIME_LOCK) as i64).ok_or(ProgramError::ArithmeticOverflow)?;
                    unlock.max(rd_i64(&cfg, C_HEAD_SINCE))
                };
                if t < anchor.checked_add(CANCEL_DELAY_SECS).ok_or(ProgramError::ArithmeticOverflow)? {
                    return Err(VaultError::CancelTooEarly.into());
                }
                b'S'
            }
        };
        // Counters (invariant 13): released once, only while the proposal still counts.
        if current && p[P_STATUS] != STATUS_VETOED {
            let slot = p[P5_ADMISSION_SLOT] as usize;
            if lane {
                cfg[C_LANE_BITS] &= !(1u8 << slot);
            } else {
                let o = C_PROPOSER_OPEN + 4 * slot;
                let open = rd_u32(&cfg, o).checked_sub(1).ok_or(ProgramError::ArithmeticOverflow)?;
                wr_u32(&mut cfg, o, open);
            }
        }
        // Invariant 41: head moves only when idx = head.
        if !lane && idx == head {
            wr_u64(&mut cfg, C_NEXT_EXEC, head + 1);
            wr_i64(&mut cfg, C_HEAD_SINCE, t);
        }
        case
    };
    close_to(proposal, recipient)?;
    close_to(buffer, recipient)?;
    sol_log_data(&[b"PQ5", &[0x07], &idx.to_le_bytes(), &[case]]);
    Ok(())
}

/// resolved(i) (1.2) for witness `w` of queue index `i`: the PDA is closed (System owner, zero data), or it holds a
/// v5 proposal that is VETOED, stale (e(p) ≠ e) or expired.
fn resolved(config: &AccountInfo, i: u64, w: &AccountInfo, e: u32, t: i64) -> Result<bool, ProgramError> {
    let (pda, _) = find_program_address(&[config.address().as_array(), &i.to_le_bytes()], &crate::ID);
    if w.address().as_array() != &pda {
        return Err(VaultError::InvalidPda.into());
    }
    if w.owner_bytes() == &SYSTEM_PROGRAM && w.data_len() == 0 {
        return Ok(true);
    }
    let p = w.try_borrow()?;
    check_any5(config.address().as_array(), w.owner_bytes(), &p)?;
    Ok(p[P_STATUS] == STATUS_VETOED || rd_u32(&p, P5_EPOCH) != e || t > rd_i64(&p, P_VALID_UNTIL))
}

pub fn process_advance(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let Some((config, witnesses)) = accounts.split_first() else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !data.is_empty() {
        return Err(VaultError::TrailingBytes.into());
    }
    if witnesses.is_empty() || witnesses.len() > MAX_ADVANCE {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let t = now()?;
    let mut cfg = config.try_borrow_mut()?;
    check_config5(config.owner_bytes(), &cfg)?;
    let (from, last, e) = (rd_u64(&cfg, C_NEXT_EXEC), rd_u64(&cfg, C_LAST_NONCE), rd_u32(&cfg, C_SETTINGS_EPOCH));
    let mut head = from;
    for w in witnesses {
        if head > last || !resolved(config, head, w, e, t)? {
            break;
        }
        head += 1;
    }
    if head == from {
        return Err(VaultError::NotResolved.into());
    }
    wr_u64(&mut cfg, C_NEXT_EXEC, head);
    wr_i64(&mut cfg, C_HEAD_SINCE, t);
    sol_log_data(&[b"PQ5", &[0x09], &from.to_le_bytes(), &head.to_le_bytes()]);
    Ok(())
}
