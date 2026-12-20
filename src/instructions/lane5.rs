//! The lane: DraftWrite5 (34), DraftClose5 (35), OpenConfig5 (26), ExecuteConfig5 (28). ONE-PUSH-DESIGN-v4.md 1.6
//! (draft), 1.8, 1.15, 2.2, 2.3; invariants 2, 9, 10, 15, 16, 17, 18, 19, 37, 39, 46 (c).
//!
//! A settings change never sits in the queue. A member drafts the ConfigChange v3 bytes (no signature, no authority),
//! then one OPEN_CONFIG signature over sha256(draft) opens lane proposal LANE_BIT | (last_lane + 1) with that
//! member's approval counted. Nothing here reads head, last, the proposer counters or a queue proposal (invariant 10).
//! ExecuteConfig5 applies the change in place (zero-copy), moves the epoch by one and resets the queue: every other
//! open proposal was admitted under the old epoch and is dead.
use crate::compat::{AccountInfoExt, find_program_address, sol_log_data};
use pinocchio::{
    AccountView as AccountInfo,
    cpi::{Seed, Signer},
    error::ProgramError,
    ProgramResult,
};

use crate::{
    error::VaultError,
    instructions::{execute::ready, execute5::counted},
    message::{vote_message, ACTION_OPEN_CONFIG},
    state::*,
    util::{close_to, create_pda, now},
    v5::*,
};

/// Draft header (40 bytes, the buffer header's shape): type 4 at B_TYPE, bump at B_BUMP, len at B_LEN, payer at
/// B_PROPOSAL. Binding turns it into a buffer: type 3 and B_PROPOSAL = the proposal.
pub const TYPE_DRAFT: u8 = 4;
pub const DRAFT_SEED: &[u8] = b"draft";

/// The draft PDA `[config, "draft", payer, draft_id]`, re-derived by every handler that takes a draft
/// (PROGRESS-v4.md item 34).
fn check_draft_pda(config: &[u8; 32], payer: &[u8; 32], id: u32, draft: &AccountInfo) -> ProgramResult {
    let (pda, _) = find_program_address(&[config, DRAFT_SEED, payer, &id.to_le_bytes()], &crate::ID);
    if draft.address().as_array() != &pda {
        return Err(VaultError::InvalidPda.into());
    }
    Ok(())
}

/// A draft not yet bound, whose header and length agree.
fn check_draft(draft: &AccountInfo, d: &[u8]) -> ProgramResult {
    if draft.owner_bytes() != &crate::ID {
        return Err(VaultError::InvalidAccountOwner.into());
    }
    if d.len() < BUFFER_HEADER || d[B_TYPE] != TYPE_DRAFT || d.len() != BUFFER_HEADER + rd_u32(d, B_LEN) as usize {
        return Err(VaultError::InvalidAccountType.into());
    }
    Ok(())
}

pub fn process_draft_write(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let [payer, config, draft, _system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() < 12 {
        return Err(VaultError::MalformedData.into());
    }
    let (id, offset, total) = (rd_u32(data, 0), rd_u32(data, 4) as usize, rd_u32(data, 8) as usize);
    let chunk = &data[12..];
    if !payer.is_signer() {
        return Err(VaultError::NotProposer.into());
    }
    check_config5(config.owner_bytes(), &config.try_borrow()?)?;
    if total == 0 || total > MAX_PAYLOAD {
        return Err(VaultError::PayloadTooLarge.into());
    }
    let id_le = id.to_le_bytes();
    let (pda, bump) = find_program_address(&[config.address().as_array(), DRAFT_SEED, payer.address().as_array(), &id_le], &crate::ID);
    if draft.address().as_array() != &pda {
        return Err(VaultError::InvalidPda.into());
    }
    if draft.owner_bytes() == &SYSTEM_PROGRAM && draft.data_len() == 0 {
        let bb = [bump];
        let seeds = [Seed::from(config.address().as_array()), Seed::from(DRAFT_SEED), Seed::from(payer.address().as_array()), Seed::from(&id_le), Seed::from(&bb)];
        create_pda(payer, draft, BUFFER_HEADER + total, &[Signer::from(&seeds)])?;
        let mut d = draft.try_borrow_mut()?;
        d[B_TYPE] = TYPE_DRAFT;
        d[B_BUMP] = bump;
        wr_u32(&mut d, B_LEN, total as u32);
        d[B_PROPOSAL..B_PROPOSAL + 32].copy_from_slice(payer.address().as_array());
    }
    let mut d = draft.try_borrow_mut()?;
    check_draft(draft, &d)?;
    if rd_u32(&d, B_LEN) as usize != total {
        return Err(VaultError::MalformedData.into());
    }
    let end = offset.checked_add(chunk.len()).ok_or(VaultError::BadOffset)?;
    if end > total {
        return Err(VaultError::BadOffset.into());
    }
    d[BUFFER_HEADER + offset..BUFFER_HEADER + end].copy_from_slice(chunk);
    Ok(())
}

pub fn process_draft_close(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let [payer, config, draft] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != 4 {
        return Err(VaultError::MalformedData.into());
    }
    {
        let d = draft.try_borrow()?;
        check_draft(draft, &d)?;
        if !payer.is_signer() || key_at(&d, B_PROPOSAL) != payer.address().as_array() {
            return Err(VaultError::NotProposer.into());
        }
        // The config is only a seed here (no read), so a draft can always be closed by its payer.
        check_draft_pda(config.address().as_array(), payer.address().as_array(), rd_u32(data, 0), draft)?;
    }
    close_to(draft, payer)
}

pub fn process_open(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let [payer, config, proposal, draft, _system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != 33 + WOTS_SIG_LEN + 12 {
        return Err(VaultError::MalformedData.into());
    }
    let seat = data[0] as usize;
    let next: &[u8; 32] = data[1..33].try_into().unwrap();
    let sig: &[u8; WOTS_SIG_LEN] = data[33..33 + WOTS_SIG_LEN].try_into().unwrap();
    let valid_until = rd_i64(data, 33 + WOTS_SIG_LEN);
    let draft_id = rd_u32(data, 41 + WOTS_SIG_LEN);
    let t = now()?;
    if !payer.is_signer() {
        return Err(VaultError::NotProposer.into());
    }

    let (idx, targets, hash, len, time_lock, mask, threshold, quorum, epoch) = {
        let mut cfg = config.try_borrow_mut()?;
        check_config5(config.owner_bytes(), &cfg)?;
        let d = draft.try_borrow()?;
        check_draft(draft, &d)?;
        // M17: the payer of the draft pays for the proposal and gets both rents back.
        if key_at(&d, B_PROPOSAL) != payer.address().as_array() {
            return Err(VaultError::NotProposer.into());
        }
        check_draft_pda(config.address().as_array(), payer.address().as_array(), draft_id, draft)?;
        // Invariant 15: an occupied human seat; agents never open.
        if seat >= MAX_MEMBERS || cfg[C_MEMBER_MASK] & (1 << seat) == 0 || cfg[C_AGENT_MASK] & (1 << seat) != 0 {
            return Err(VaultError::BadSlot.into());
        }
        if cfg[C_SCHEME + seat] != SCHEME_WOTS_K256_W16 {
            return Err(VaultError::UnsupportedScheme.into());
        }
        if cfg[C_LANE_BITS] & (1 << seat) != 0 {
            return Err(VaultError::ProposalOpen.into());
        }
        // The change must apply to the settings as they are now (canonical form, membership-only rule, invariant
        // 38). Applied to a copy on the heap; ExecuteConfig5 applies it again, in place, to the config itself.
        let change = &d[BUFFER_HEADER..];
        let mut copy = cfg.to_vec();
        let targets = apply_policy(&mut copy, change, config.address().as_array(), false)?;
        // D2 guard on (the creator's choice): a settings change waits max(lock, guard), so lowering or switching off
        // the guard waits the guard it lowers; one that only raises it waits the lock alone. Once any change executes,
        // every other open proposal is dead (new epoch), so no change opened under a weaker guard outlives a raise.
        let guard = auth_min(&cfg);
        let mut tl = rd_u32(&cfg, C_TIME_LOCK);
        if guard != 0 && !only_raises_guard(&cfg, &copy, change) {
            tl = tl.max(guard);
        }
        if !(valid_until > t && valid_until <= t + MAX_VALIDITY_SECS && valid_until >= t + tl as i64 + MIN_EXEC_WINDOW_SECS) {
            return Err(VaultError::BadValidity.into());
        }
        // Invariant 17: the member signed exactly these bytes.
        let hash = sha256(change);
        let msg = vote_message(ACTION_OPEN_CONFIG, &crate::ID, config.address().as_array(), key_at(&cfg, C_VAULT), CLUSTER, rd_u32(&cfg, C_SETTINGS_EPOCH),
            key_at(&cfg, C_POLICY_DIGEST), 0, KIND_CONFIG, &hash, valid_until, seat as u8, rd_u32(&cfg, C_SLOT_EPOCH + 4 * seat), next);
        advance_seat(&mut cfg, seat, &wots::w16::recover_leaf(sig, &msg), next)?;
        // Invariant 2: the next lane index, never the top bit.
        let lane = rd_u64(&cfg, C_LAST_LANE).checked_add(1).filter(|l| l & LANE_BIT == 0).ok_or(ProgramError::ArithmeticOverflow)?;
        wr_u64(&mut cfg, C_LAST_LANE, lane);
        cfg[C_LANE_BITS] |= 1 << seat;
        // One human approval so far: quorum when M = 1 (H ≤ M).
        let quorum = cfg[C_THRESHOLD] <= 1 && cfg[C_HUMAN_FLOOR] <= 1;
        (LANE_BIT | lane, targets, hash, change.len(), tl, cfg[C_MEMBER_MASK], cfg[C_THRESHOLD], quorum, rd_u32(&cfg, C_SETTINGS_EPOCH))
    };

    let idx_le = idx.to_le_bytes();
    let (p_pda, p_bump) = find_program_address(&[config.address().as_array(), &idx_le], &crate::ID);
    if &p_pda != proposal.address().as_array() {
        return Err(VaultError::InvalidPda.into());
    }
    let pb = [p_bump];
    let p_seeds = [Seed::from(config.address().as_array()), Seed::from(&idx_le), Seed::from(&pb)];
    create_pda(payer, proposal, PROPOSAL_SPACE, &[Signer::from(&p_seeds)])?;
    {
        let mut p = proposal.try_borrow_mut()?;
        p[P_TYPE] = TYPE_PROPOSAL;
        p[P_BUMP] = p_bump;
        p[P_KIND] = KIND_CONFIG;
        p[P_STATUS] = STATUS_ACTIVE;
        p[P_COUNT] = 1;
        p[P_BITMAP] = 1 << seat;
        p[P_MASK_SNAP] = mask;
        p[P_THRESHOLD_SNAP] = threshold;
        wr_u32(&mut p, P_TIME_LOCK, time_lock);
        wr_u32(&mut p, P_BUF_LEN, len as u32);
        wr_u32(&mut p, P_BUF_WRITTEN, len as u32);
        wr_u64(&mut p, P_NONCE, idx);
        wr_i64(&mut p, P_CREATED_AT, t);
        wr_i64(&mut p, P_VALID_UNTIL, valid_until);
        wr_i64(&mut p, P_LAST_APPROVAL, t);
        if quorum {
            wr_i64(&mut p, P_THRESHOLD_AT, t);
        }
        p[P_CONFIG..P_CONFIG + 32].copy_from_slice(config.address().as_array());
        p[P_PROPOSER..P_PROPOSER + 32].copy_from_slice(payer.address().as_array());
        p[P_BUFFER..P_BUFFER + 32].copy_from_slice(draft.address().as_array());
        p[P_PAYLOAD_HASH..P_PAYLOAD_HASH + 32].copy_from_slice(&hash);
        p[P5_VERSION] = PROPOSAL_V5;
        p[P5_ADMISSION] = ADMISSION_LANE;
        p[P5_ADMISSION_SLOT] = seat as u8;
        p[P5_AGENT_TARGETS] = targets;
        wr_u32(&mut p, P5_EPOCH, epoch);
    }
    {
        // Invariant 17: bound, the draft is the proposal's buffer and as immutable as a finalized one.
        let mut d = draft.try_borrow_mut()?;
        d[B_TYPE] = TYPE_BUFFER;
        d[B_PROPOSAL..B_PROPOSAL + 32].copy_from_slice(proposal.address().as_array());
    }
    sol_log_data(&[b"PQ5", &[0x0A], &idx_le, &[seat as u8], &hash]);
    Ok(())
}

pub fn process_execute_config(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let [config, proposal, buffer, recipient] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != 8 {
        return Err(VaultError::MalformedData.into());
    }
    let idx = rd_u64(data, 0);
    let t = now()?;
    {
        let mut cfg = config.try_borrow_mut()?;
        check_config5(config.owner_bytes(), &cfg)?;
        let p = proposal.try_borrow()?;
        check_proposal5(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
        let b = buffer.try_borrow()?;
        check_buffer(proposal.address().as_array(), &p, buffer.address().as_array(), buffer.owner_bytes(), &b)?;
        // Lane only, no head check (invariant 10).
        if idx & LANE_BIT == 0 || p[P5_ADMISSION] != ADMISSION_LANE {
            return Err(VaultError::WrongKind.into());
        }
        ready(&cfg, &p, KIND_CONFIG, idx, recipient, t)?;
        counted(&cfg, &p)?;
        let mut old = [0u8; 32 * MAX_MEMBERS];
        old.copy_from_slice(&cfg[C_LEAVES..C_LEAVES + 32 * MAX_MEMBERS]);
        apply_policy(&mut cfg, &b[BUFFER_HEADER..], config.address().as_array(), false)?;
        // One step in the key count of each seat filled anew (as v4 ExecuteConfig), checked.
        for s in 0..MAX_MEMBERS {
            if cfg[C_MEMBER_MASK] & (1 << s) != 0 && cfg[C_LEAVES + 32 * s..C_LEAVES + 32 * s + 32] != old[32 * s..32 * s + 32] {
                bump_seat_epoch(&mut cfg, s)?;
            }
        }
        // Invariants 4 and 9: epoch + 1, checked; the queue restarts after last; nothing old still counts.
        let e = rd_u32(&cfg, C_SETTINGS_EPOCH).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
        wr_u32(&mut cfg, C_SETTINGS_EPOCH, e);
        let head = rd_u64(&cfg, C_LAST_NONCE).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
        wr_u64(&mut cfg, C_NEXT_EXEC, head);
        wr_i64(&mut cfg, C_HEAD_SINCE, t);
        cfg[C_PROPOSER_OPEN..C_PROPOSER_OPEN + 4 * MAX_PROPOSERS5].fill(0);
        cfg[C_LANE_BITS] = 0;
    }
    close_to(proposal, recipient)?;
    close_to(buffer, recipient)?;
    sol_log_data(&[b"PQ5", &[0x06], &idx.to_le_bytes(), &[KIND_CONFIG]]);
    Ok(())
}
