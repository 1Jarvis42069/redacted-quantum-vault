//! Retire5 (31), the dead-signature predicate. ONE-PUSH-DESIGN-v4.md 1.14; invariants 20, 23, 24; M18.
//!
//! A signature by a seat's current one-time key that can never count is shown here, and the seat moves to its next
//! link exactly as an accepted vote would move it. Nothing else changes: no proposal, vote, counter, head or epoch.
//! A signature that could still count (now or later) is refused with StillCounts: anyone could otherwise turn a
//! member's vote on its way to the chain into a mere key change.
//!
//! Dead, in order: a legacy 211-byte message; any 245-byte message that does not name this program, config, vault,
//! cluster, seat and the seat's current seat epoch in a vote domain (no handler would rebuild it); BURN; a message from
//! another settings epoch or digest. Then OPEN_CONFIG, APPROVE and VETO per 1.14, judged on the canonical witness.
use crate::compat::{AccountInfoExt, find_program_address, sol_log_data};
use pinocchio::{AccountView as AccountInfo, error::ProgramError, ProgramResult};

use crate::{
    error::VaultError,
    instructions::cancel5::check_any5,
    message::{vote_message, ACTION_APPROVE, ACTION_OPEN_CONFIG, ACTION_VETO, MSG6_LEN, VOTE_DOMAIN},
    state::*,
    util::now,
    v5::*,
};

const LEGACY_LEN: usize = 211;
const LEGACY_NEXT: usize = 133;
const M6_ACTION: usize = 25;
const M6_EPOCH: usize = 123;
const M6_DIGEST: usize = 127;
const M6_IDX: usize = 159;
const M6_KIND: usize = 167;
const M6_VALID_UNTIL: usize = 200;
const M6_SEAT: usize = 208;
const M6_SEAT_EPOCH: usize = 209;
const M6_NEXT: usize = 213;

fn still() -> ProgramError {
    VaultError::StillCounts.into()
}

/// The 1.14 predicate for a v6 message whose header already names this vault, seat and seat epoch, in the current
/// settings epoch and digest. Ok(()) = dead; Err(StillCounts) = could still count; other errors = bad witness.
fn dead_vote(cfg: &[u8], config: &AccountInfo, witness: Option<&AccountInfo>, seat: usize, msg: &[u8], t: i64) -> ProgramResult {
    let action = msg[M6_ACTION];
    let vu = rd_i64(msg, M6_VALID_UNTIL);
    if action == ACTION_OPEN_CONFIG {
        if rd_u64(msg, M6_IDX) != 0 || msg[M6_KIND] != KIND_CONFIG || cfg[C_AGENT_MASK] & (1 << seat) != 0 {
            return Ok(()); // OpenConfig5 never rebuilds it
        }
        // D2: with the guard on, OpenConfig5 waits max(lock, guard), except a change that only raises the guard, which
        // waits the lock (lane5.rs). The message names no change, so the predicate takes the shortest wait any change
        // could have: an opening still counts while even a raise could open. Never dead too early (anyone could turn
        // a member's opening on its way to the chain into a key change); dead once no change could open, as before.
        let lock = rd_u32(cfg, C_TIME_LOCK) as i64;
        if t.saturating_add(lock).saturating_add(MIN_EXEC_WINDOW_SECS) > vu {
            return Ok(()); // no room left for lock + window; time only moves forward
        }
        return Err(still()); // could open, or will once the seat's lane bit clears
    }
    // Audit r19 (reviewer L): with V = 0 no veto counts, at any index. V changes only by a settings change, which moves the
    // settings epoch, and a message of an older epoch is dead (Retire5 checks the header first).
    if action == ACTION_VETO && cfg[C_VETO_THRESHOLD] == 0 {
        return Ok(());
    }
    let idx = rd_u64(msg, M6_IDX);
    let (lane, i) = (idx & LANE_BIT != 0, idx & !LANE_BIT);
    // Audit r20 (reviewers L): what no handler accepts in this settings epoch is dead at any index. The agent and
    // agent-veto masks move only by a settings change (apply_policy), like V; a lane proposal is always a settings
    // change (OpenConfig5) and a queue one never is (Propose5); an agent approves only a classed queue proposal
    // (agent_in_scope refuses class 0, and a lane proposal has no class). A queue proposal is only ever an exec or an
    // intent (Propose5): any other kind is dead too (audit r21 reviewer L).
    let agent = cfg[C_AGENT_MASK] & (1 << seat) != 0;
    let kind = msg[M6_KIND];
    if (if lane { kind != KIND_CONFIG } else { kind != KIND_EXEC && kind != KIND_INTENT })
        || (action == ACTION_VETO && agent && cfg[C_AGENT_VETO_MASK] & (1 << seat) == 0)
        || (action == ACTION_APPROVE && agent && lane)
    {
        return Ok(());
    }
    if lane {
        if i > rd_u64(cfg, C_LAST_LANE) {
            return if t > vu { Ok(()) } else { Err(still()) };
        }
    } else {
        if i < rd_u64(cfg, C_NEXT_EXEC) {
            return Ok(()); // invariant 8: below the head nothing executes or counts again
        }
        if i > rd_u64(cfg, C_LAST_NONCE) {
            return if t > vu { Ok(()) } else { Err(still()) };
        }
    }
    // The canonical witness [config, idx].
    let w = witness.ok_or(ProgramError::NotEnoughAccountKeys)?;
    let (pda, _) = find_program_address(&[config.address().as_array(), &idx.to_le_bytes()], &crate::ID);
    if w.address().as_array() != &pda {
        return Err(VaultError::InvalidPda.into());
    }
    if w.owner_bytes() == &SYSTEM_PROGRAM && w.data_len() == 0 {
        return Ok(()); // closed, never judged by lamports; the index is never reused
    }
    let p = w.try_borrow()?;
    check_any5(config.address().as_array(), w.owner_bytes(), &p)?;
    if rd_u32(&p, P5_EPOCH) != rd_u32(cfg, C_SETTINGS_EPOCH) || p[P_STATUS] == STATUS_VETOED || t > rd_i64(&p, P_VALID_UNTIL) {
        return Ok(());
    }
    // M18: an uploading proposal has no payload hash yet; only expiry or a stale epoch prove death.
    if p[P_STATUS] == STATUS_UPLOADING {
        return Err(still());
    }
    let next: &[u8; 32] = msg[M6_NEXT..M6_NEXT + 32].try_into().unwrap();
    let rebuilt = vote_message(action, &crate::ID, config.address().as_array(), key_at(cfg, C_VAULT), CLUSTER, rd_u32(cfg, C_SETTINGS_EPOCH),
        key_at(cfg, C_POLICY_DIGEST), rd_u64(&p, P_NONCE), p[P_KIND], key_at(&p, P_PAYLOAD_HASH), rd_i64(&p, P_VALID_UNTIL), seat as u8,
        rd_u32(cfg, C_SLOT_EPOCH + 4 * seat), next);
    if msg != rebuilt {
        return Ok(()); // not this proposal's message: no handler would accept it
    }
    if action == ACTION_APPROVE {
        // Dead if already counted, or if the seat is an agent failing the structural check (Approve5 would refuse it).
        let agent_out = cfg[C_AGENT_MASK] & (1 << seat) != 0 && agent_in_scope(cfg, &p, seat).is_err();
        return if p[P_BITMAP] & (1 << seat) != 0 || agent_out { Ok(()) } else { Err(still()) };
    }
    // VETO.
    if cfg[C_VETO_THRESHOLD] == 0 || !counting_vetoer(cfg, &p, seat) || p[P5_VETOES] & (1 << seat) != 0 {
        return Ok(());
    }
    let q = rd_i64(&p, P_THRESHOLD_AT);
    if q == 0 {
        return Err(still()); // a veto before quorum is not dead
    }
    let unlock = q.checked_add(rd_u32(&p, P_TIME_LOCK) as i64).ok_or(ProgramError::ArithmeticOverflow)?;
    if t >= unlock { Ok(()) } else { Err(still()) }
}

pub fn process(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let (config, witness) = match accounts {
        [config] => (config, None),
        [config, w] => (config, Some(w)),
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    if data.len() != 1 + WOTS_SIG_LEN + MSG6_LEN && data.len() != 1 + WOTS_SIG_LEN + LEGACY_LEN {
        return Err(VaultError::MalformedData.into());
    }
    let seat = data[0] as usize;
    let sig: &[u8; WOTS_SIG_LEN] = data[1..1 + WOTS_SIG_LEN].try_into().unwrap();
    let msg = &data[1 + WOTS_SIG_LEN..];
    let t = now()?;

    let mut cfg = config.try_borrow_mut()?;
    check_config5(config.owner_bytes(), &cfg)?;
    if seat >= MAX_MEMBERS || cfg[C_MEMBER_MASK] & (1 << seat) == 0 {
        return Err(VaultError::BadSlot.into());
    }
    if cfg[C_SCHEME + seat] != SCHEME_WOTS_K256_W16 {
        return Err(VaultError::UnsupportedScheme.into());
    }
    let next: [u8; 32] = if msg.len() == LEGACY_LEN {
        msg[LEGACY_NEXT..LEGACY_NEXT + 32].try_into().unwrap() // a legacy message never counts on a v5 config
    } else {
        let foreign = &msg[0..25] != VOTE_DOMAIN
            || msg[26..58] != crate::ID
            || &msg[58..90] != config.address().as_array()
            || &msg[90..122] != key_at(&cfg, C_VAULT)
            || msg[122] != CLUSTER
            || msg[M6_SEAT] as usize != seat
            || rd_u32(msg, M6_SEAT_EPOCH) != rd_u32(&cfg, C_SLOT_EPOCH + 4 * seat);
        let action = msg[M6_ACTION];
        let dead = foreign
            || !matches!(action, ACTION_APPROVE | ACTION_VETO | ACTION_OPEN_CONFIG)
            || rd_u32(msg, M6_EPOCH) != rd_u32(&cfg, C_SETTINGS_EPOCH)
            || &msg[M6_DIGEST..M6_DIGEST + 32] != key_at(&cfg, C_POLICY_DIGEST);
        // BURN (action 4) and the reserved actions fall in the not-a-vote case: dead.
        // Audit r3 (reviewer program L): no lane-bit rule here. A set lane bit is temporary, and dead_vote already counts
        // every well-formed OPEN_CONFIG with time left as still counting; a malformed or expired one is dead whatever the
        // lane, so it is retired now rather than held until the lane's proposal resolves.
        if !dead {
            dead_vote(&cfg, config, witness, seat, msg, t)?;
        }
        msg[M6_NEXT..M6_NEXT + 32].try_into().unwrap()
    };
    advance_seat(&mut cfg, seat, &wots::w16::recover_leaf(sig, msg), &next)?;
    sol_log_data(&[b"PQ5", &[0x08], &[seat as u8], &cfg[C_SLOT_EPOCH + 4 * seat..C_SLOT_EPOCH + 4 * seat + 4]]);
    Ok(())
}

/// Audit round 1, C1-02: the message offsets this file reads (M6_*) are the ones `vote_message` writes.
#[cfg(test)]
mod offsets {
    use super::*;
    use crate::core_spec::{decode_vote_message, Vote};

    #[test]
    fn c1_02_retire5_offsets_are_the_vote_message_s() {
        let v = Vote { action: 0xA1, program: [1; 32], config: [2; 32], vault: [3; 32], cluster: 0xC4, epoch: 0x0506_0708, digest: [9; 32],
            idx: 0x1011_1213_1415_1617, kind: 0xD8, payload_hash: [0x19; 32], valid_until: 0x2021_2223_2425_2627, seat: 0xE8, seat_epoch: 0x292A_2B2C,
            next: [0x2D; 32] };
        let m = v.bytes();
        assert_eq!(m[M6_ACTION], v.action);
        assert_eq!(rd_u32(&m, M6_EPOCH), v.epoch);
        assert_eq!(key_at(&m, M6_DIGEST), &v.digest);
        assert_eq!(rd_u64(&m, M6_IDX), v.idx);
        assert_eq!(m[M6_KIND], v.kind);
        assert_eq!(rd_i64(&m, M6_VALID_UNTIL), v.valid_until);
        assert_eq!(m[M6_SEAT], v.seat);
        assert_eq!(rd_u32(&m, M6_SEAT_EPOCH), v.seat_epoch);
        assert_eq!(&m[M6_NEXT..M6_NEXT + 32], &v.next);
        assert_eq!(M6_NEXT + 32, m.len());
        assert_eq!(decode_vote_message(&m), Some(v));
    }
}
