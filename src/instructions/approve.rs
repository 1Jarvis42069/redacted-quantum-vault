//! Approve (5), V4-DESIGN.md §2.5. One member, one transaction (v1 format: the 2,144-byte signature needs
//! SIMD-0296's 4,096-byte transactions). The message is rebuilt from stored fields only, so nothing the
//! submitter sends can change what was signed. The fee payer is never read: no member wallet appears on-chain.
//!
//! The seat moves to its next link here, at once (state::advance_seat). So a key is gone the moment its signature
//! counts, whatever happens to the proposal afterwards, and the key that follows was fixed when the member joined.
//!
//! `opening`: the approval that comes with a member's own open of a settings change (lib.rs, 20). The member signed
//! before the proposal was on chain, and must not have to know which number it would get: a listed device that is
//! stolen can move the vault's next number (cancel and open again) in front of the member's transaction, and a
//! signature that names a number would then be good for nothing and its key used up. So an opening is signed over
//! the same bytes with, in the number's place, OPENING (a bit no proposal number has: they count up from 1) and the
//! vault's count of settings changes carried out (message::opening_number). So an opening is never an approval of
//! something else, and an approval is never an opening. It names the change, its end time, the time lock, the seat
//! and the seat's next link, and it counts once: for whichever number the vault gives the change when the opening
//! lands, in the vault whose settings its member saw, and never again. Once it has counted the seat has moved on;
//! and once the members have carried out any settings change (which is also the only way a seat is ever put on a
//! link it carried before), the count it names is past for good.
use crate::compat::{AccountInfoExt, sol_log_data};
use pinocchio::{AccountView as AccountInfo, error::ProgramError, ProgramResult};

use crate::{
    error::VaultError,
    message::{approve_message, opening_number, MSG_NONCE},
    state::*,
    util::now,
};

pub fn process(data: &[u8], accounts: &[AccountInfo], opening: bool) -> ProgramResult {
    let [config, proposal] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != 33 + WOTS_SIG_LEN {
        return Err(VaultError::MalformedData.into());
    }
    let slot = data[0] as usize;
    let next: &[u8; 32] = data[1..33].try_into().unwrap();
    let sig: &[u8; WOTS_SIG_LEN] = data[33..].try_into().unwrap();
    let t = now()?;

    let mut cfg = config.try_borrow_mut()?;
    check_config(config.address().as_array(), config.owner_bytes(), &cfg)?;
    let mut p = proposal.try_borrow_mut()?;
    check_proposal(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
    if p[P_STATUS] != STATUS_ACTIVE {
        return Err(VaultError::NotFinalized.into());
    }
    if t > rd_i64(&p, P_VALID_UNTIL) {
        return Err(VaultError::Expired.into());
    }
    if slot >= MAX_MEMBERS || cfg[C_MEMBER_MASK] & (1 << slot) == 0 {
        return Err(VaultError::BadSlot.into());
    }
    if cfg[C_SCHEME + slot] != SCHEME_WOTS_K256_W16 {
        return Err(VaultError::UnsupportedScheme.into());
    }
    if p[P_BITMAP] & (1 << slot) != 0 {
        return Err(VaultError::AlreadyApproved.into());
    }
    let mut msg = approve_message(&crate::ID, config.address().as_array(), key_at(&cfg, C_VAULT), &p, slot as u8, next);
    if opening {
        msg[MSG_NONCE..MSG_NONCE + 8].copy_from_slice(&opening_number(&cfg).to_le_bytes());
    }
    advance_seat(&mut cfg, slot, &wots::w16::recover_leaf(sig, &msg), next)?;
    p[P_BITMAP] |= 1 << slot;
    p[P_COUNT] += 1;
    wr_i64(&mut p, P_LAST_APPROVAL, t);
    if p[P_COUNT] >= cfg[C_THRESHOLD] && rd_i64(&p, P_THRESHOLD_AT) == 0 {
        wr_i64(&mut p, P_THRESHOLD_AT, t);
    }
    sol_log_data(&[b"PQ4", &[0x04], &p[P_NONCE..P_NONCE + 8], &[slot as u8], &[p[P_COUNT]]]);
    Ok(())
}
