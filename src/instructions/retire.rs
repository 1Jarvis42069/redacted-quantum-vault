//! Retire (19). A member's one-time key signed an approval that was never counted: it reached the chain after the
//! proposal was cancelled or had expired, or it never reached the chain at all. The signature is public all the
//! same, and a one-time key must not sign a second message. Anyone who holds such a signature can show it here; the
//! seat then moves to its next link, exactly as an approval would have moved it. Nothing else changes.
//!
//! A signature for the proposal that is open now is not taken: it belongs in Approve, which anyone may send, so
//! nobody can turn a member's approval on its way to the chain into a mere key change. A signature can carry the
//! open proposal's number and still not be its approval (the proposal under that number was another one when it
//! was signed, on another cluster's twin of this vault it could not be: the cluster is in the bytes). Shown the
//! open proposal as a second account, the program tells the two apart. And a member's OPENING of a settings change
//! (lib.rs, 20; in the number's place the bytes carry OPENING and the vault's count of settings changes) is not taken
//! while it can still open (below).
use crate::compat::{AccountInfoExt, sol_log_data};
use pinocchio::{AccountView as AccountInfo, error::ProgramError, ProgramResult};

use crate::{
    error::VaultError,
    message::{approve_message, opening_number, MSG_KIND, MSG_LEN, MSG_NONCE, MSG_TIME_LOCK, MSG_VALID_UNTIL},
    state::*,
    util::now,
};

pub fn process(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let (config, proposal) = match accounts {
        [config] => (config, None),
        [config, proposal] => (config, Some(proposal)),
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    if data.len() != 1 + WOTS_SIG_LEN + MSG_LEN {
        return Err(VaultError::MalformedData.into());
    }
    let slot = data[0] as usize;
    let sig: &[u8; WOTS_SIG_LEN] = data[1..1 + WOTS_SIG_LEN].try_into().unwrap();
    let msg = &data[1 + WOTS_SIG_LEN..];

    let mut cfg = config.try_borrow_mut()?;
    check_config(config.address().as_array(), config.owner_bytes(), &cfg)?;
    if slot >= MAX_MEMBERS || cfg[C_MEMBER_MASK] & (1 << slot) == 0 {
        return Err(VaultError::BadSlot.into());
    }
    if cfg[C_SCHEME + slot] != SCHEME_WOTS_K256_W16 {
        return Err(VaultError::UnsupportedScheme.into());
    }
    // The signed bytes are an approval by this seat of this vault on this cluster.
    if &msg[0..28] != DOMAIN_TAG || msg[28..60] != crate::ID || &msg[60..92] != config.address().as_array() || &msg[92..124] != key_at(&cfg, C_VAULT) || msg[209] != CLUSTER || msg[210] as usize != slot {
        return Err(VaultError::NotAnApproval.into());
    }
    // An opening that can still open is not taken. A member who signs to open a settings change (lib.rs, 20) signs
    // bytes that carry OPENING and the vault's count of settings changes in the number's place, good for whichever
    // number comes next when it lands, as long as the vault's settings are the ones it was signed for. Taken here first it would only use up
    // the member's key and stop the opening, and anyone who saw the opening on its way could do that, again and
    // again: the members' one way to act without a listed device would be shut by an outsider. It can open as long
    // as its end time leaves room for the time lock it names and the window to carry it out (propose.rs checks the
    // same sum against the vault's time lock, and the signature only fits a proposal with that time lock). After
    // that moment it can never open, and it is retired like any signature that never counted. The key is tied for
    // that long, by the member's own choice of end time: the way out before then is to send the opening. An opening
    // made before the vault's last settings change, of another kind than a settings change, or for another time lock
    // than the vault has cannot open: it is retired.
    if rd_u64(msg, MSG_NONCE) == opening_number(&cfg)
        && msg[MSG_KIND] == KIND_CONFIG
        && rd_u32(msg, MSG_TIME_LOCK) == rd_u32(&cfg, C_TIME_LOCK)
        && now()?.saturating_add(rd_u32(msg, MSG_TIME_LOCK) as i64).saturating_add(MIN_EXEC_WINDOW_SECS) <= rd_i64(msg, MSG_VALID_UNTIL)
    {
        return Err(VaultError::StillCounts.into());
    }
    let open = rd_u64(&cfg, C_OPEN_NONCE);
    let next: [u8; 32] = msg[133..165].try_into().unwrap();
    if open != 0 && rd_u64(msg, MSG_NONCE) == open {
        let proposal = proposal.ok_or(VaultError::ProposalOpen)?;
        let p = proposal.try_borrow()?;
        check_proposal(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
        if msg == approve_message(&crate::ID, config.address().as_array(), key_at(&cfg, C_VAULT), &p, slot as u8, &next) {
            return Err(VaultError::ProposalOpen.into());
        }
    }
    advance_seat(&mut cfg, slot, &wots::w16::recover_leaf(sig, msg), &next)?;
    sol_log_data(&[b"PQ4", &[0x09], &[slot as u8], &cfg[C_SLOT_EPOCH + 4 * slot..C_SLOT_EPOCH + 4 * slot + 4]]);
    Ok(())
}
