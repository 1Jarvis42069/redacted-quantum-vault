//! Propose5 (21), Append5 (22), Finalize5 (23): ONE-PUSH-DESIGN-v4.md 1.8. The v4 upload (propose.rs) on a v5
//! config: many queue proposals may be open at once, each bounded per proposer entry by its limit, each carrying the
//! settings epoch it was admitted under. Settings changes never enter the queue (they use the lane, increment 7).
//! Finalize5 writes the class and the declaration from the frozen bytes (`v5::recognize`, 1.10).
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
    payload::ExecView,
    state::*,
    util::{create_pda, now},
    v5::*,
};

const FLAG_FINALIZE: u8 = 1;

/// The proposer's entry j in the list (1.3, eight entries), or NotProposer.
fn entry_of(cfg: &[u8], who: &[u8; 32]) -> Result<usize, ProgramError> {
    (0..(cfg[C_PROPOSER_COUNT] as usize).min(MAX_PROPOSERS5)).find(|j| key_at(cfg, proposer_at(*j)) == who).ok_or(VaultError::NotProposer.into())
}

pub fn process_propose(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let (accounts, gov) = split_gov(accounts);
    let [proposer, config, proposal, buffer, _system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() < 22 {
        return Err(VaultError::MalformedData.into());
    }
    let kind = data[0];
    let idx = rd_u64(data, 1);
    let valid_until = rd_i64(data, 9);
    let payload_len = rd_u32(data, 17) as usize;
    let flags = data[21];
    let inline = &data[22..];
    if kind != KIND_EXEC && kind != KIND_INTENT {
        return Err(VaultError::WrongKind.into());
    }
    let t = now()?;

    let (j, time_lock, mask, threshold, epoch) = {
        let mut cfg = config.try_borrow_mut()?;
        check_config5(config.owner_bytes(), &cfg)?;
        if !proposer.is_signer() {
            return Err(VaultError::NotProposer.into());
        }
        let j = entry_of(&cfg, proposer.address().as_array())?;
        // Exactly the next queue index, never one with the lane bit (invariant 1).
        if Some(idx) != rd_u64(&cfg, C_LAST_NONCE).checked_add(1) || idx & LANE_BIT != 0 {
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
        let limit = cfg[C_PROPOSER_LIMIT + j] as u32;
        let open = rd_u32(&cfg, C_PROPOSER_OPEN + 4 * j);
        // Limit 0 is refused by validate5 (audit r1); a config written before that rule still gets no unlimited
        // proposer: 0 means none may be open (audit r2).
        if open >= limit {
            return Err(VaultError::ProposalOpen.into());
        }
        wr_u32(&mut cfg, C_PROPOSER_OPEN + 4 * j, open.checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?);
        wr_u64(&mut cfg, C_LAST_NONCE, idx);
        (j, tl, cfg[C_MEMBER_MASK], cfg[C_THRESHOLD], rd_u32(&cfg, C_SETTINGS_EPOCH))
    };

    let idx_le = idx.to_le_bytes();
    let (p_pda, p_bump) = find_program_address(&[config.address().as_array(), &idx_le], &crate::ID);
    let (b_pda, b_bump) = find_program_address(&[config.address().as_array(), &idx_le, BUFFER_SEED], &crate::ID);
    if &p_pda != proposal.address().as_array() || &b_pda != buffer.address().as_array() {
        return Err(VaultError::InvalidPda.into());
    }
    let pb = [p_bump];
    let p_seeds = [Seed::from(config.address().as_array()), Seed::from(&idx_le), Seed::from(&pb)];
    create_pda(proposer, proposal, PROPOSAL_SPACE, &[Signer::from(&p_seeds)])?;
    let bb = [b_bump];
    let b_seeds = [Seed::from(config.address().as_array()), Seed::from(&idx_le), Seed::from(BUFFER_SEED), Seed::from(&bb)];
    create_pda(proposer, buffer, BUFFER_HEADER + payload_len, &[Signer::from(&b_seeds)])?;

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
        wr_u64(&mut p, P_NONCE, idx);
        wr_i64(&mut p, P_CREATED_AT, t);
        wr_i64(&mut p, P_VALID_UNTIL, valid_until);
        p[P_CONFIG..P_CONFIG + 32].copy_from_slice(config.address().as_array());
        p[P_PROPOSER..P_PROPOSER + 32].copy_from_slice(proposer.address().as_array());
        p[P_BUFFER..P_BUFFER + 32].copy_from_slice(buffer.address().as_array());
        p[P5_VERSION] = PROPOSAL_V5;
        p[P5_ADMISSION] = ADMISSION_QUEUE;
        p[P5_ADMISSION_SLOT] = j as u8;
        wr_u32(&mut p, P5_EPOCH, epoch);
    }
    {
        let mut b = buffer.try_borrow_mut()?;
        b[B_TYPE] = TYPE_BUFFER;
        b[B_BUMP] = b_bump;
        wr_u32(&mut b, B_LEN, payload_len as u32);
        b[B_PROPOSAL..B_PROPOSAL + 32].copy_from_slice(proposal.address().as_array());
        b[BUFFER_HEADER..BUFFER_HEADER + inline.len()].copy_from_slice(inline);
    }
    sol_log_data(&[b"PQ5", &[0x02], &idx_le, &[kind], &[j as u8]]);

    if flags & FLAG_FINALIZE != 0 {
        if inline.len() != payload_len {
            return Err(VaultError::Incomplete.into());
        }
        finalize(config, proposal, buffer, gov)?;
    }
    Ok(())
}

/// The checks Append5 and Finalize5 share: v5 config, v5 proposal of this config and epoch, its buffer, its proposer.
fn check_upload(proposer: &AccountInfo, config: &AccountInfo, cfg: &[u8], proposal: &AccountInfo, p: &[u8], buffer: &AccountInfo, b: &[u8]) -> ProgramResult {
    check_config5(config.owner_bytes(), cfg)?;
    check_proposal5(config.address().as_array(), cfg, proposal.owner_bytes(), p)?;
    check_buffer(proposal.address().as_array(), p, buffer.address().as_array(), buffer.owner_bytes(), b)?;
    if !proposer.is_signer() || key_at(p, P_PROPOSER) != proposer.address().as_array() {
        return Err(VaultError::NotProposer.into());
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
        let mut p = proposal.try_borrow_mut()?;
        let mut b = buffer.try_borrow_mut()?;
        check_upload(proposer, config, &cfg, proposal, &p, buffer, &b)?;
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
        let p = proposal.try_borrow()?;
        let b = buffer.try_borrow()?;
        check_upload(proposer, config, &cfg, proposal, &p, buffer, &b)?;
    }
    finalize(config, proposal, buffer, gov)
}

/// Validate the complete payload against this config and freeze it (v4 2.4). EXEC or INTENT only.
#[inline(never)]
fn finalize(config: &AccountInfo, proposal: &AccountInfo, buffer: &AccountInfo, gov: Option<&AccountInfo>) -> ProgramResult {
    let cfg = config.try_borrow()?;
    check_config5(config.owner_bytes(), &cfg)?;
    let mut p = proposal.try_borrow_mut()?;
    check_proposal5(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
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
        KIND_EXEC => ExecView::parse5(payload)?.validate(config.address().as_array(), &cfg, proposal.address().as_array(), buffer.address().as_array(), is_governance(config.address().as_array(), gov)?)?,
        KIND_INTENT => Intent::parse(payload)?.validate(config.address().as_array(), &cfg, proposal.address().as_array(), buffer.address().as_array())?,
        _ => return Err(VaultError::WrongKind.into()),
    }
    // 1.10: class, extras_used and the declaration, from the frozen bytes.
    recognize(p[P_KIND], payload, key_at(&cfg, C_VAULT), &mut p)?;
    // D2, when the vault's guard is on: an exec that can move an authority waits the guard after quorum at least; its
    // validity must leave the execute window after that, as Propose5 requires for the vault's own lock.
    // Freeze 2 V1-b: a payload holding a tag-7 loader instruction waits max(lock, guard, 24 h), even at guard 0. V7 r4
    // (owner 12-13, DESIGN-HANDOVER-SIMPLE.md): a tag 4 to a live vault and SetGovernance (37) wait the vault's own lock
    // and guard only.
    let guard = auth_min(&cfg);
    if p[P_KIND] == KIND_EXEC {
        let view = ExecView::parse5(payload)?;
        let vault = key_at(&cfg, C_VAULT);
        let t22 = cfg[C_AUTH_FLAGS] & AUTH_T22_EXEMPT == 0;
        let mut floor = if guard != 0 && moves_authority(&view, vault, t22)? { guard } else { 0 };
        if has_tag7(&view, vault)? {
            floor = floor.max(AUTH_MIN_LOCK_SECS);
        }
        if floor != 0 {
            let lock = crate::hatch::auth_lock(rd_u32(&p, P_TIME_LOCK), rd_i64(&p, P_VALID_UNTIL), now()?, floor)?;
            wr_u32(&mut p, P_TIME_LOCK, lock);
        }
    }
    let hash = sha256(payload);
    p[P_PAYLOAD_HASH..P_PAYLOAD_HASH + 32].copy_from_slice(&hash);
    p[P_STATUS] = STATUS_ACTIVE;
    sol_log_data(&[b"PQ5", &[0x03], &p[P_NONCE..P_NONCE + 8], &[p[P_KIND]], &hash]);
    Ok(())
}

/// Freeze 2 V1-b: does the payload hold a SetAuthorityChecked (tag 7) loader instruction in its exact shape?
pub(crate) fn has_tag7(view: &ExecView, vault: &[u8; 32]) -> Result<bool, ProgramError> {
    let mut hit = false;
    view.for_each_ix(|ix| {
        hit |= view.loader_shape(&ix, vault) == Some(7);
        Ok(())
    })?;
    Ok(hit)
}

/// D2 (reviewer V6 audit 11-27, council item 6b): a step that can move or renounce an authority. Over-inclusive on purpose
/// (every Token-2022 extension instruction counts unless the creator exempted them, `t22` false): a false positive
/// only waits longer.
pub(crate) fn moves_authority(view: &ExecView, vault: &[u8; 32], t22: bool) -> Result<bool, ProgramError> {
    let mut hit = crate::instructions::execute::uses_issuer(view, vault);
    view.for_each_ix(|ix| {
        let prog = view.key(ix.prog_idx);
        let tag = ix.data.first().copied();
        hit |= prog == &BPF_LOADER_UPGRADEABLE
            || (crate::intent::is_token_prog(prog) && (tag == Some(6) || (t22 && matches!(tag, Some(25..)))))
            || (prog == &STAKE_PROGRAM && matches!(tag, Some(1 | 8 | 10 | 11)))
            || (prog == &crate::ID && tag == Some(crate::ix::SET_GOVERNANCE)) // DESIGN-HANDOVER-SIMPLE.md
            || view.pool_handover_shape(&ix, vault); // V7 r4b (reviewer H-F2): the pool's op 67 waits the guard too
        Ok(())
    })?;
    Ok(hit)
}
