//! Veto5 (25), ONE-PUSH-DESIGN-v4.md 1.8, 2.4; invariants 33 to 35. The creator chooses V for every vault, the
//! governance vault included (owner decision (b)); V = 0 is veto off.
//!
//! A veto counts only inside the window q ≤ now < unlock, from a counting vetoer (every human seat, its own removal or
//! replacement included (1 A); an agent only if the creator allowed it and the proposal does not target it, N4 A).
//! The V-th veto makes the proposal VETOED (terminal) and releases its open counter or lane bit, once. The v6
//! message is rebuilt from config and proposal as for Approve5; the submitter supplies only seat, next and signature.
use crate::compat::{AccountInfoExt, sol_log_data};
use pinocchio::{AccountView as AccountInfo, error::ProgramError, ProgramResult};

use crate::{
    error::VaultError,
    message::{vote_message, ACTION_VETO},
    state::*,
    util::now,
    v5::*,
};

pub fn process(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let [config, proposal] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != 33 + WOTS_SIG_LEN {
        return Err(VaultError::MalformedData.into());
    }
    let seat = data[0] as usize;
    let next: &[u8; 32] = data[1..33].try_into().unwrap();
    let sig: &[u8; WOTS_SIG_LEN] = data[33..].try_into().unwrap();
    let t = now()?;

    let mut cfg = config.try_borrow_mut()?;
    check_config5(config.owner_bytes(), &cfg)?;
    let mut p = proposal.try_borrow_mut()?;
    check_proposal5(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
    if p[P_STATUS] != STATUS_ACTIVE {
        return Err(VaultError::NotFinalized.into()); // uploading, or VETOED already (terminal)
    }
    let v = cfg[C_VETO_THRESHOLD];
    if v == 0 {
        return Err(VaultError::VetoClosed.into());
    }
    if seat >= MAX_MEMBERS || cfg[C_MEMBER_MASK] & (1 << seat) == 0 {
        return Err(VaultError::BadSlot.into());
    }
    if cfg[C_SCHEME + seat] != SCHEME_WOTS_K256_W16 {
        return Err(VaultError::UnsupportedScheme.into());
    }
    if !counting_vetoer(&cfg, &p, seat) {
        return Err(VaultError::NotVetoer.into());
    }
    if p[P5_VETOES] & (1 << seat) != 0 {
        return Err(VaultError::AlreadyApproved.into());
    }
    if t > rd_i64(&p, P_VALID_UNTIL) {
        return Err(VaultError::Expired.into());
    }
    // Invariant 33: q ≤ now < unlock. No veto before quorum, at or after unlock, or with lock 0.
    let q = rd_i64(&p, P_THRESHOLD_AT);
    let unlock = q.checked_add(rd_u32(&p, P_TIME_LOCK) as i64).ok_or(ProgramError::ArithmeticOverflow)?;
    if q == 0 || t < q || t >= unlock {
        return Err(VaultError::VetoClosed.into());
    }
    let msg = vote_message(ACTION_VETO, &crate::ID, config.address().as_array(), key_at(&cfg, C_VAULT), CLUSTER, rd_u32(&cfg, C_SETTINGS_EPOCH),
        key_at(&cfg, C_POLICY_DIGEST), rd_u64(&p, P_NONCE), p[P_KIND], key_at(&p, P_PAYLOAD_HASH), rd_i64(&p, P_VALID_UNTIL), seat as u8,
        rd_u32(&cfg, C_SLOT_EPOCH + 4 * seat), next);
    advance_seat(&mut cfg, seat, &wots::w16::recover_leaf(sig, &msg), next)?;
    p[P5_VETOES] |= 1 << seat;
    let x = p[P5_VETOES].count_ones() as u8;
    if x >= v {
        // Invariant 35: terminal, and the proposal's counter or lane bit is released here, once (e(p) = e holds:
        // check_proposal5). Cancel5 T later releases nothing.
        p[P_STATUS] = STATUS_VETOED;
        wr_i64(&mut p, P5_VETOED_AT, t);
        let slot = p[P5_ADMISSION_SLOT] as usize;
        if p[P5_ADMISSION] == ADMISSION_LANE {
            cfg[C_LANE_BITS] &= !(1u8 << slot);
        } else {
            let j = C_PROPOSER_OPEN + 4 * slot;
            let open = rd_u32(&cfg, j).checked_sub(1).ok_or(ProgramError::ArithmeticOverflow)?;
            wr_u32(&mut cfg, j, open);
        }
    }
    sol_log_data(&[b"PQ5", &[0x0B], &p[P_NONCE..P_NONCE + 8], &[seat as u8], &[x]]);
    Ok(())
}
