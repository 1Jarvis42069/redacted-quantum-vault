//! ProposeExec (11) / ProposeConfig (15) / ProposeConfigAsMember (20), AppendChunk (12), Finalize (13):
//! V4-DESIGN.md §2.2–§2.4, §11.
//!
//! The proposer uploads the full instruction set into a buffer; Finalize validates it and freezes
//! payload_hash = sha256(buffer bytes) on-chain. A proposal says nothing about member keys: each member names
//! their own next key when they sign (approve.rs).
use crate::compat::{AccountInfoExt, find_program_address, sol_log_data};
use pinocchio::{
    AccountView as AccountInfo,
    cpi::{Seed, Signer},
    error::ProgramError,
    ProgramResult,
};

use crate::{
    error::VaultError,
    instructions::gov::{is_governance, split_gov},
    intent::Intent,
    payload::{ConfigChange, ExecView},
    state::*,
    util::{close_to, create_pda, now},
};

const FLAG_FINALIZE: u8 = 1;

fn is_listed_proposer(cfg: &[u8], who: &[u8; 32]) -> bool {
    (0..cfg[C_PROPOSER_COUNT] as usize).any(|i| key_at(cfg, C_PROPOSERS + 32 * i) == who)
}

/// A member's own open (lib.rs, 20) takes the place of the open proposal while nobody has approved it. `open`: that
/// proposal, its buffer and the device that paid for them and gets its rent back, all three checked as Cancel
/// checks them. Why: a member cannot cancel, so a stolen listed device that takes the slot again whenever it may
/// (cancel.rs, case Z) would otherwise hold a vault with no other listed device for good. One approval or more and
/// the proposal stays (ProposalOpen): what a member has signed leaves the slot only by its execute, by the listed
/// devices' delayed cancel or by expiry. A free slot has nothing to replace, and the three accounts are not read.
/// This is the first half: it frees the slot and returns the number that goes. The caller closes the two accounts
/// once it has made the new ones (process_propose says why in that order), opens the member's change and counts
/// their signature. Nothing here stands by itself: without that signature the instruction fails as a whole.
#[inline(never)]
fn release_unapproved(config: &AccountInfo, proposal: &AccountInfo, buffer: &AccountInfo, open: &[AccountInfo]) -> Result<Option<u64>, ProgramError> {
    let [old, old_buffer, recipient] = open else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let mut cfg = config.try_borrow_mut()?;
    check_config(config.address().as_array(), config.owner_bytes(), &cfg)?;
    if rd_u64(&cfg, C_OPEN_NONCE) == 0 {
        return Ok(None);
    }
    let p = old.try_borrow()?;
    check_proposal(config.address().as_array(), &cfg, old.owner_bytes(), &p)?; // its number is C_OPEN_NONCE, or NonceMismatch
    let b = old_buffer.try_borrow()?;
    check_buffer(old.address().as_array(), &p, old_buffer.address().as_array(), old_buffer.owner_bytes(), &b)?;
    if recipient.address().as_array() != key_at(&p, P_PROPOSER) {
        return Err(VaultError::WrongRentRecipient.into());
    }
    if p[P_COUNT] != 0 {
        return Err(VaultError::ProposalOpen.into());
    }
    // The proposal that goes and the one that comes carry different numbers, so they are different accounts.
    // Checked, not assumed: the caller makes the new ones while the old ones still stand.
    if [old.address().as_array(), old_buffer.address().as_array()].iter().any(|k| *k == proposal.address().as_array() || *k == buffer.address().as_array()) {
        return Err(VaultError::InvalidPda.into());
    }
    wr_u64(&mut cfg, C_OPEN_NONCE, 0);
    Ok(Some(rd_u64(&p, P_NONCE)))
}

/// `by_member`: the device that opens the proposal need not be listed, because the same instruction goes on to
/// count a member's approval of it and fails as a whole otherwise (lib.rs, ProposeConfigAsMember).
pub fn process_propose(kind: u8, data: &[u8], accounts: &[AccountInfo], by_member: bool) -> ProgramResult {
    let (accounts, gov) = split_gov(accounts);
    let [proposer, config, proposal, buffer, _system, open @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    // Three more accounts, and only on a member's open: the unapproved proposal it replaces (release_unapproved frees
    // the slot here, the accounts close below). A listed device brings none: a free slot, or ProposalOpen below.
    let replaced = match (by_member, open.len()) {
        (_, 0) => None,
        (true, 3) => release_unapproved(config, proposal, buffer, open)?,
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    if data.len() < 21 {
        return Err(VaultError::MalformedData.into());
    }
    let nonce = rd_u64(data, 0);
    let valid_until = rd_i64(data, 8);
    let payload_len = rd_u32(data, 16) as usize;
    let flags = data[20];
    let inline = &data[21..];
    let t = now()?;

    let (mask, time_lock, threshold) = {
        let cfg = config.try_borrow()?;
        check_config(config.address().as_array(), config.owner_bytes(), &cfg)?;
        if !proposer.is_signer() || !(by_member || is_listed_proposer(&cfg, proposer.address().as_array())) {
            return Err(VaultError::NotProposer.into());
        }
        if rd_u64(&cfg, C_OPEN_NONCE) != 0 {
            return Err(VaultError::ProposalOpen.into());
        }
        // Exactly the next number: a proposer device can never skip ahead and use up the vault's nonces. And never a
        // number with the bit that marks an opening (message.rs OPENING; 2^63 proposals away, and refused all the same).
        if Some(nonce) != rd_u64(&cfg, C_LAST_NONCE).checked_add(1) || nonce & crate::message::OPENING != 0 {
            return Err(VaultError::StaleNonce.into());
        }
        let tl = rd_u32(&cfg, C_TIME_LOCK);
        if !(valid_until > t && valid_until <= t + MAX_VALIDITY_SECS && valid_until >= t + tl as i64 + MIN_EXEC_WINDOW_SECS) {
            return Err(VaultError::BadValidity.into());
        }
        if payload_len == 0 || payload_len > MAX_PAYLOAD {
            return Err(VaultError::PayloadTooLarge.into());
        }
        if inline.len() > payload_len {
            return Err(VaultError::MalformedData.into());
        }
        (cfg[C_MEMBER_MASK], tl, cfg[C_THRESHOLD])
    };

    let nonce_le = nonce.to_le_bytes();
    let (p_pda, p_bump) = find_program_address(&[config.address().as_array(), &nonce_le], &crate::ID);
    let (b_pda, b_bump) = find_program_address(&[config.address().as_array(), &nonce_le, BUFFER_SEED], &crate::ID);
    if &p_pda != proposal.address().as_array() || &b_pda != buffer.address().as_array() {
        return Err(VaultError::InvalidPda.into());
    }
    let pb = [p_bump];
    let p_seeds = [Seed::from(config.address().as_array()), Seed::from(&nonce_le), Seed::from(&pb)];
    create_pda(proposer, proposal, PROPOSAL_SPACE, &[Signer::from(&p_seeds)])?;
    let bb = [b_bump];
    let b_seeds = [Seed::from(config.address().as_array()), Seed::from(&nonce_le), Seed::from(BUFFER_SEED), Seed::from(&bb)];
    create_pda(proposer, buffer, BUFFER_HEADER + payload_len, &[Signer::from(&b_seeds)])?;
    // The replaced proposal's accounts close here, after the last call into the System program and not before it.
    // At every such call the runtime adds up the lamports of this instruction's accounts as it knows them, and it
    // learns what this program has moved only for the accounts that go into the call. The device that gets the old
    // rent back may be the payer of the new accounts: paid back any earlier, the sum would be off by that rent and
    // the call refused (UnbalancedInstruction). So the payer funds the new accounts in full before any rent returns.
    if let Some(n) = replaced {
        close_to(&open[0], &open[2])?;
        close_to(&open[1], &open[2])?;
        // Cancel's event (cancel.rs), case R: replaced by a member. No seat had approved.
        sol_log_data(&[b"PQ4", &[0x07], &n.to_le_bytes(), &[b'R'], &[0]]);
    }

    {
        let mut p = proposal.try_borrow_mut()?;
        p[P_TYPE] = TYPE_PROPOSAL;
        p[P_BUMP] = p_bump;
        p[P_KIND] = kind;
        p[P_STATUS] = STATUS_UPLOADING;
        p[P_MASK_SNAP] = mask;
        p[P_THRESHOLD_SNAP] = threshold;
        wr_u32(&mut p, P_TIME_LOCK, time_lock);
        wr_u32(&mut p, P_BUF_LEN, payload_len as u32);
        wr_u32(&mut p, P_BUF_WRITTEN, inline.len() as u32);
        wr_u64(&mut p, P_NONCE, nonce);
        wr_i64(&mut p, P_CREATED_AT, t);
        wr_i64(&mut p, P_VALID_UNTIL, valid_until);
        p[P_CONFIG..P_CONFIG + 32].copy_from_slice(config.address().as_array());
        p[P_PROPOSER..P_PROPOSER + 32].copy_from_slice(proposer.address().as_array());
        p[P_BUFFER..P_BUFFER + 32].copy_from_slice(buffer.address().as_array());
    }
    {
        let mut b = buffer.try_borrow_mut()?;
        b[B_TYPE] = TYPE_BUFFER;
        b[B_BUMP] = b_bump;
        wr_u32(&mut b, B_LEN, payload_len as u32);
        b[B_PROPOSAL..B_PROPOSAL + 32].copy_from_slice(proposal.address().as_array());
        b[BUFFER_HEADER..BUFFER_HEADER + inline.len()].copy_from_slice(inline);
    }
    {
        let mut cfg = config.try_borrow_mut()?;
        wr_u64(&mut cfg, C_OPEN_NONCE, nonce);
        wr_u64(&mut cfg, C_LAST_NONCE, nonce);
    }
    sol_log_data(&[b"PQ4", &[0x02], &nonce_le, &[kind]]);

    if flags & FLAG_FINALIZE != 0 {
        if inline.len() != payload_len {
            return Err(VaultError::Incomplete.into());
        }
        finalize(config, proposal, buffer, gov)?;
    }
    Ok(())
}

pub fn process_append(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let (accounts, gov) = split_gov(accounts);
    let [proposer, config, proposal, buffer] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() < 6 {
        return Err(VaultError::MalformedData.into());
    }
    let flags = data[0];
    let offset = rd_u32(data, 1) as usize;
    let chunk = &data[5..];
    let t = now()?;
    let complete = {
        let cfg = config.try_borrow()?;
        check_config(config.address().as_array(), config.owner_bytes(), &cfg)?;
        let mut p = proposal.try_borrow_mut()?;
        check_proposal(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
        let mut b = buffer.try_borrow_mut()?;
        check_buffer(proposal.address().as_array(), &p, buffer.address().as_array(), buffer.owner_bytes(), &b)?;
        if !proposer.is_signer() || key_at(&p, P_PROPOSER) != proposer.address().as_array() {
            return Err(VaultError::NotProposer.into());
        }
        if p[P_STATUS] != STATUS_UPLOADING {
            return Err(VaultError::AlreadyFinalized.into());
        }
        if t > rd_i64(&p, P_VALID_UNTIL) {
            return Err(VaultError::Expired.into());
        }
        let written = rd_u32(&p, P_BUF_WRITTEN) as usize;
        let len = rd_u32(&p, P_BUF_LEN) as usize;
        if offset != written {
            return Err(VaultError::BadOffset.into());
        }
        if chunk.is_empty() || offset + chunk.len() > len {
            return Err(VaultError::PayloadTooLarge.into());
        }
        b[BUFFER_HEADER + offset..BUFFER_HEADER + offset + chunk.len()].copy_from_slice(chunk);
        wr_u32(&mut p, P_BUF_WRITTEN, (offset + chunk.len()) as u32);
        offset + chunk.len() == len
    };
    if flags & FLAG_FINALIZE != 0 {
        if !complete {
            return Err(VaultError::Incomplete.into());
        }
        finalize(config, proposal, buffer, gov)?;
    }
    Ok(())
}

pub fn process_finalize(accounts: &[AccountInfo]) -> ProgramResult {
    let (accounts, gov) = split_gov(accounts);
    let [proposer, config, proposal, buffer] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    {
        let cfg = config.try_borrow()?;
        check_config(config.address().as_array(), config.owner_bytes(), &cfg)?;
        let p = proposal.try_borrow()?;
        check_proposal(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
        if !proposer.is_signer() || key_at(&p, P_PROPOSER) != proposer.address().as_array() {
            return Err(VaultError::NotProposer.into());
        }
    }
    finalize(config, proposal, buffer, gov)
}

/// §2.4: validate the complete payload against this config and freeze it.
fn finalize(config: &AccountInfo, proposal: &AccountInfo, buffer: &AccountInfo, gov: Option<&AccountInfo>) -> ProgramResult {
    let cfg = config.try_borrow()?;
    check_config(config.address().as_array(), config.owner_bytes(), &cfg)?;
    let mut p = proposal.try_borrow_mut()?;
    check_proposal(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
    let b = buffer.try_borrow()?;
    check_buffer(proposal.address().as_array(), &p, buffer.address().as_array(), buffer.owner_bytes(), &b)?;
    if p[P_STATUS] != STATUS_UPLOADING {
        return Err(VaultError::AlreadyFinalized.into());
    }
    if rd_u32(&p, P_BUF_WRITTEN) != rd_u32(&p, P_BUF_LEN) {
        return Err(VaultError::Incomplete.into());
    }
    if now()? > rd_i64(&p, P_VALID_UNTIL) {
        return Err(VaultError::Expired.into());
    }
    let payload = &b[BUFFER_HEADER..];
    match p[P_KIND] {
        KIND_EXEC => ExecView::parse(payload)?.validate(config.address().as_array(), &cfg, proposal.address().as_array(), buffer.address().as_array(), is_governance(config.address().as_array(), gov)?)?,
        KIND_CONFIG => {
            if !crate::payload::is_migration(payload)? {
                ConfigChange::parse(payload)?.apply(config.address().as_array(), &cfg)?;
            }
        }
        KIND_INTENT => Intent::parse(payload)?.validate(config.address().as_array(), &cfg, proposal.address().as_array(), buffer.address().as_array())?,
        _ => return Err(VaultError::WrongKind.into()),
    }
    let hash = sha256(payload);
    p[P_PAYLOAD_HASH..P_PAYLOAD_HASH + 32].copy_from_slice(&hash);
    p[P_STATUS] = STATUS_ACTIVE;
    sol_log_data(&[b"PQ4", &[0x03], &p[P_NONCE..P_NONCE + 8], &[p[P_KIND]], &hash]);
    Ok(())
}
