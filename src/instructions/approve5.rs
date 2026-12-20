//! Approve5 (24), ONE-PUSH-DESIGN-v4.md 1.8 and 1.12, invariants 20 to 22, 25, 26, 32. A role (b) agent's approval
//! is admitted only when structurally in scope (`agent_in_scope`); its budget is checked at execute. The v6 message (1.7) is rebuilt from config and
//! proposal; the submitter supplies only seat, next link and signature.
use crate::compat::{AccountInfoExt, sol_log_data};
use pinocchio::{AccountView as AccountInfo, error::ProgramError, ProgramResult};

use crate::{
    error::VaultError,
    message::{vote_message, ACTION_APPROVE},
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
        return Err(VaultError::NotFinalized.into());
    }
    if t > rd_i64(&p, P_VALID_UNTIL) {
        return Err(VaultError::Expired.into());
    }
    if seat >= MAX_MEMBERS || cfg[C_MEMBER_MASK] & (1 << seat) == 0 {
        return Err(VaultError::BadSlot.into());
    }
    if cfg[C_SCHEME + seat] != SCHEME_WOTS_K256_W16 {
        return Err(VaultError::UnsupportedScheme.into());
    }
    if p[P_BITMAP] & (1 << seat) != 0 {
        return Err(VaultError::AlreadyApproved.into());
    }
    // Invariant 26: an agent's approval is structurally in scope (class, extras, declared assets within max), else
    // refused with nothing changed.
    if cfg[C_AGENT_MASK] & (1 << seat) != 0 {
        agent_in_scope(&cfg, &p, seat)?;
    }
    let msg = vote_message(ACTION_APPROVE, &crate::ID, config.address().as_array(), key_at(&cfg, C_VAULT), CLUSTER, rd_u32(&cfg, C_SETTINGS_EPOCH),
        key_at(&cfg, C_POLICY_DIGEST), rd_u64(&p, P_NONCE), p[P_KIND], key_at(&p, P_PAYLOAD_HASH), rd_i64(&p, P_VALID_UNTIL), seat as u8,
        rd_u32(&cfg, C_SLOT_EPOCH + 4 * seat), next);
    advance_seat(&mut cfg, seat, &wots::w16::recover_leaf(sig, &msg), next)?;
    p[P_BITMAP] |= 1 << seat;
    p[P_COUNT] += 1;
    wr_i64(&mut p, P_LAST_APPROVAL, t);
    // Invariant 32: q is written once, when popcount(B) >= M and h(p) >= H. h counts the human seats in B.
    let humans = (p[P_BITMAP] & !cfg[C_AGENT_MASK]).count_ones() as u8;
    if p[P_COUNT] >= cfg[C_THRESHOLD] && humans >= cfg[C_HUMAN_FLOOR] && rd_i64(&p, P_THRESHOLD_AT) == 0 {
        wr_i64(&mut p, P_THRESHOLD_AT, t);
    }
    sol_log_data(&[b"PQ5", &[0x04], &p[P_NONCE..P_NONCE + 8], &[seat as u8], &[p[P_COUNT]]]);
    Ok(())
}
