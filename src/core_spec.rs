//! Audit round 1, C1-02 (checklist item 62), tests only: the three time and count decisions the v5 handlers make
//! inline, written once as pure functions of plain values, pinned by exhaustive small-domain tables here and compared
//! with the real handlers at their boundaries (tests_v5.rs, `c1_02_*`). Compiled only under cfg(test): the program
//! binary does not contain this file. Moving the handlers onto these functions changes the binary and waits for the
//! next freeze.

use crate::message::{vote_message, MSG6_LEN};

/// Invariant 33 (veto5.rs): a veto counts in `q <= t < q + lock`, and never before quorum (`q == 0`).
/// None: `q + lock` overflows (the handler returns ArithmeticOverflow).
pub fn veto_open(q: i64, t: i64, lock: u32) -> Option<bool> {
    let unlock = q.checked_add(lock as i64)?;
    Some(!(q == 0 || t < q || t >= unlock))
}

/// Invariant 32 (approve5.rs): the quorum time is written by the approval after which the approvals reach M and the
/// human approvals reach H. `bitmap`: the seats that approved; `agent_mask`: the agent seats.
pub fn quorum(bitmap: u8, agent_mask: u8, m: u8, h: u8) -> bool {
    bitmap.count_ones() as u8 >= m && (bitmap & !agent_mask).count_ones() as u8 >= h
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Ready {
    Below,
    Overflow,
    Locked,
    Expired,
    Go,
}

/// execute.rs `ready`, its checks on count, quorum time, lock and validity, in its order.
pub fn ready(count: u8, m: u8, q: i64, lock: u32, valid_until: i64, t: i64) -> Ready {
    if count < m || q == 0 {
        return Ready::Below;
    }
    let Some(unlock) = q.checked_add(lock as i64) else { return Ready::Overflow };
    if t < unlock {
        return Ready::Locked;
    }
    if t > valid_until {
        return Ready::Expired;
    }
    Ready::Go
}

/// The fields of a v6 vote message (message.rs `vote_message`), read back from its bytes.
#[derive(Debug, PartialEq, Clone)]
pub struct Vote {
    pub action: u8,
    pub program: [u8; 32],
    pub config: [u8; 32],
    pub vault: [u8; 32],
    pub cluster: u8,
    pub epoch: u32,
    pub digest: [u8; 32],
    pub idx: u64,
    pub kind: u8,
    pub payload_hash: [u8; 32],
    pub valid_until: i64,
    pub seat: u8,
    pub seat_epoch: u32,
    pub next: [u8; 32],
}
impl Vote {
    pub fn bytes(&self) -> [u8; MSG6_LEN] {
        vote_message(self.action, &self.program, &self.config, &self.vault, self.cluster, self.epoch, &self.digest, self.idx, self.kind,
            &self.payload_hash, self.valid_until, self.seat, self.seat_epoch, &self.next)
    }
}
/// None: not a v6 vote message (wrong domain).
pub fn decode_vote_message(m: &[u8; MSG6_LEN]) -> Option<Vote> {
    if &m[0..25] != crate::message::VOTE_DOMAIN {
        return None;
    }
    let k = |a: usize| -> [u8; 32] { m[a..a + 32].try_into().unwrap() };
    Some(Vote {
        action: m[25],
        program: k(26),
        config: k(58),
        vault: k(90),
        cluster: m[122],
        epoch: u32::from_le_bytes(m[123..127].try_into().unwrap()),
        digest: k(127),
        idx: u64::from_le_bytes(m[159..167].try_into().unwrap()),
        kind: m[167],
        payload_hash: k(168),
        valid_until: i64::from_le_bytes(m[200..208].try_into().unwrap()),
        seat: m[208],
        seat_epoch: u32::from_le_bytes(m[209..213].try_into().unwrap()),
        next: k(213),
    })
}

// ---- audit round 2, C1-02 remainder (tests only): Cancel5's case, execute counting and agent charging, dead_vote ----

use crate::message::{ACTION_APPROVE, ACTION_OPEN_CONFIG, ACTION_VETO};
use crate::state::{CANCEL_DELAY_SECS, COUNT0_CANCEL_MIN_AGE_SECS, KIND_CONFIG, KIND_EXEC, KIND_INTENT, MIN_EXEC_WINDOW_SECS, STATUS_UPLOADING, UPLOAD_WINDOW_SECS};
use crate::v5::STATUS_VETOED;

/// Cancel5's fifth account: absent, not a listed proposer, or listed entry j (`device`: a member device; `own`: the
/// proposal was admitted under entry j).
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Who {
    Absent,
    Unlisted,
    Listed { signs: bool, device: bool, own: bool },
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum CancelNo {
    WrongKind,
    NotProposer,
    TooEarly,
    NotHead,
    Overflow,
}

/// What Cancel5 reads, as plain values: the proposal's status, times and count, whether its settings epoch is the
/// current one, whether it is a lane proposal and the queue head, the snapshotted lock, and head_since.
#[derive(Debug, Clone, Copy)]
pub struct Cancel {
    pub t: i64,
    pub valid_until: i64,
    pub status: u8,
    pub current: bool,
    pub lane: bool,
    pub created_at: i64,
    pub who: Who,
    pub count: u8,
    pub q: i64,
    pub last_approval: i64,
    pub at_head: bool,
    pub lock: u32,
    pub head_since: i64,
}

/// cancel5.rs: the case (E expired, T vetoed, O stale, U abandoned upload, Z no approvals, S stuck) in its order.
pub fn cancel_case(c: &Cancel) -> Result<u8, CancelNo> {
    if c.t > c.valid_until {
        return Ok(b'E');
    }
    if c.status == STATUS_VETOED {
        return Ok(b'T');
    }
    if !c.current {
        return Ok(b'O');
    }
    if c.lane {
        return Err(CancelNo::WrongKind);
    }
    if c.status == STATUS_UPLOADING && c.t > c.created_at + UPLOAD_WINDOW_SECS {
        return Ok(b'U');
    }
    let Who::Listed { signs: true, device, own } = c.who else { return Err(CancelNo::NotProposer) };
    if !device && !own {
        return Err(CancelNo::NotProposer);
    }
    if c.count == 0 {
        return if c.t < c.created_at + COUNT0_CANCEL_MIN_AGE_SECS { Err(CancelNo::TooEarly) } else { Ok(b'Z') };
    }
    let anchor = if c.q == 0 {
        c.last_approval
    } else {
        if !c.at_head {
            return Err(CancelNo::NotHead);
        }
        c.q.checked_add(c.lock as i64).ok_or(CancelNo::Overflow)?.max(c.head_since)
    };
    if c.t < anchor.checked_add(CANCEL_DELAY_SECS).ok_or(CancelNo::Overflow)? {
        return Err(CancelNo::TooEarly);
    }
    Ok(b'S')
}

/// Invariant 13: a cancel releases the proposer's open count (a lane proposal: its lane bit) only while it counts.
pub fn cancel_releases(c: &Cancel) -> bool {
    c.current && c.status != STATUS_VETOED
}

/// Invariant 41: the head moves (head + 1, head_since = now) only when a queue proposal at the head goes.
pub fn cancel_moves_head(c: &Cancel) -> bool {
    !c.lane && c.at_head
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Count {
    Below,
    /// the human approvals alone reach M: no agent is checked or charged
    Humans,
    /// M is reached only with agents: charge_agents must find them
    WithAgents,
}

/// execute5.rs `counted_exec`: the human floor first, then whether humans alone carry M, then all approvals with a
/// classed proposal (class 0 is humans only).
pub fn exec_count(bitmap: u8, agent_mask: u8, m: u8, h: u8, class: u8) -> Count {
    let humans = (bitmap & !agent_mask).count_ones() as u8;
    if humans < h {
        Count::Below
    } else if humans >= m {
        Count::Humans
    } else if (bitmap.count_ones() as u8) < m || class == 0 {
        Count::Below
    } else {
        Count::WithAgents
    }
}

/// execute5.rs `counted` (the lane path): humans only.
pub fn lane_count(bitmap: u8, agent_mask: u8, m: u8, h: u8) -> bool {
    let humans = (bitmap & !agent_mask).count_ones() as u8;
    humans >= m && humans >= h
}

/// An agent seat's budget record as plain values: (asset, max per proposal, budget per window, used in the window).
#[derive(Debug, PartialEq, Clone)]
pub struct AgentScope {
    pub period: u32,
    pub start: i64,
    pub assets: Vec<([u8; 32], u64, u64, u64)>,
}

/// execute5.rs `charge_agents`: take approving agents in ascending seat order until `need` are found. Each one's window
/// is rolled first (t >= start + period, saturating: start = t, every used = 0); it qualifies if it holds `must_hold`
/// and every nonzero outflow, in order, is one of its assets, at most its max, and fits its budget by checked addition
/// (each charged as it is checked, so one asset named twice is charged twice). Ok: the chosen seats with their new
/// records (nothing else is written). Err: fewer than `need` qualify.
pub fn charge(need: u8, agents: &[(usize, AgentScope)], out: &[([u8; 32], u64)], t: i64, must_hold: Option<&[u8; 32]>) -> Result<Vec<(usize, AgentScope)>, ()> {
    let mut chosen = vec![];
    for (seat, r) in agents {
        if chosen.len() == need as usize {
            break;
        }
        let mut r = r.clone();
        if t >= r.start.saturating_add(r.period as i64) {
            r.start = t;
            for a in r.assets.iter_mut() {
                a.3 = 0;
            }
        }
        if must_hold.is_some_and(|h| !r.assets.iter().any(|a| &a.0 == h)) {
            continue;
        }
        let ok = out.iter().filter(|(_, o)| *o > 0).all(|(asset, o)| {
            let Some(a) = r.assets.iter_mut().find(|a| &a.0 == asset) else { return false };
            match a.3.checked_add(*o) {
                Some(u) if *o <= a.1 && u <= a.2 => {
                    a.3 = u;
                    true
                }
                _ => false,
            }
        });
        if ok {
            chosen.push((*seat, r));
        }
    }
    if chosen.len() < need as usize { Err(()) } else { Ok(chosen) }
}

/// The witness Retire5 is given for the message's index, as plain values (a live one: what dead_vote reads of it).
#[derive(Debug, Clone, Copy)]
pub enum Witness {
    Missing,
    Closed,
    Live {
        current: bool,
        vetoed: bool,
        valid_until: i64,
        uploading: bool,
        /// the message is the one this proposal's handler would rebuild for this seat
        matches: bool,
        seat_approved: bool,
        /// an agent seat passes agent_in_scope (a human seat: true)
        in_scope: bool,
        counting_vetoer: bool,
        seat_vetoed: bool,
        q: i64,
        lock: u32,
    },
}

/// What dead_vote reads of the message and the settings, as plain values.
#[derive(Debug, Clone, Copy)]
pub struct DeadIn {
    pub action: u8,
    pub kind: u8,
    pub idx: u64,
    pub valid_until: i64,
    pub t: i64,
    pub agent: bool,
    pub agent_vetoer: bool,
    pub v: u8,
    pub lock: u32,
    pub head: u64,
    pub last_nonce: u64,
    pub last_lane: u64,
    pub witness: Witness,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Dead {
    Dead,
    Still,
    NeedWitness,
    Overflow,
}

/// retire5.rs `dead_vote` (the header already names this vault, seat, seat epoch, settings epoch and digest).
pub fn dead_vote(d: &DeadIn) -> Dead {
    use crate::v5::LANE_BIT;
    let still_until = |vu: i64| if d.t > vu { Dead::Dead } else { Dead::Still };
    if d.action == ACTION_OPEN_CONFIG {
        if d.idx != 0 || d.kind != KIND_CONFIG || d.agent {
            return Dead::Dead;
        }
        return if d.t.saturating_add(d.lock as i64).saturating_add(MIN_EXEC_WINDOW_SECS) > d.valid_until { Dead::Dead } else { Dead::Still };
    }
    if d.action == ACTION_VETO && d.v == 0 {
        return Dead::Dead;
    }
    let (lane, i) = (d.idx & LANE_BIT != 0, d.idx & !LANE_BIT);
    let kind_ok = if lane { d.kind == KIND_CONFIG } else { d.kind == KIND_EXEC || d.kind == KIND_INTENT };
    if !kind_ok || (d.action == ACTION_VETO && d.agent && !d.agent_vetoer) || (d.action == ACTION_APPROVE && d.agent && lane) {
        return Dead::Dead;
    }
    if lane {
        if i > d.last_lane {
            return still_until(d.valid_until);
        }
    } else {
        if i < d.head {
            return Dead::Dead;
        }
        if i > d.last_nonce {
            return still_until(d.valid_until);
        }
    }
    let Witness::Live { current, vetoed, valid_until, uploading, matches, seat_approved, in_scope, counting_vetoer, seat_vetoed, q, lock } = d.witness else {
        return if let Witness::Closed = d.witness { Dead::Dead } else { Dead::NeedWitness };
    };
    if !current || vetoed || d.t > valid_until {
        return Dead::Dead;
    }
    if uploading {
        return Dead::Still;
    }
    if !matches {
        return Dead::Dead;
    }
    if d.action == ACTION_APPROVE {
        return if seat_approved || (d.agent && !in_scope) { Dead::Dead } else { Dead::Still };
    }
    if !counting_vetoer || seat_vetoed {
        return Dead::Dead;
    }
    if q == 0 {
        return Dead::Still;
    }
    match q.checked_add(lock as i64) {
        None => Dead::Overflow,
        Some(unlock) if d.t >= unlock => Dead::Dead,
        Some(_) => Dead::Still,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every (q, lock, t) of a small domain against the window written as a range, and the overflow edge.
    #[test]
    fn c1_02_veto_open_table() {
        let mut open = 0;
        for q in -2i64..=6 {
            for lock in 0u32..=6 {
                for t in -4i64..=14 {
                    let want = q != 0 && (q..q + lock as i64).contains(&t);
                    assert_eq!(veto_open(q, t, lock), Some(want), "q {q} lock {lock} t {t}");
                    open += want as u32;
                }
                // the window holds exactly `lock` instants, the first at q and the last at q + lock - 1
                if q != 0 {
                    assert_eq!((-4i64..=14).filter(|t| veto_open(q, *t, lock) == Some(true)).count(), lock as usize, "q {q} lock {lock}");
                    assert_eq!(veto_open(q, q + lock as i64, lock), Some(false), "closed at unlock");
                    assert_eq!(veto_open(q, q - 1, lock), Some(false), "closed before quorum");
                    if lock > 0 {
                        assert_eq!(veto_open(q, q, lock), Some(true), "open at q");
                        assert_eq!(veto_open(q, q + lock as i64 - 1, lock), Some(true), "open at unlock - 1");
                    }
                }
            }
        }
        assert!(open > 0);
        assert_eq!(veto_open(i64::MAX, i64::MAX, 1), None, "q + lock past i64::MAX");
        assert_eq!(veto_open(i64::MAX - u32::MAX as i64, i64::MAX - 1, u32::MAX), Some(true), "the largest sum that fits");
        assert_eq!(veto_open(i64::MAX - u32::MAX as i64 + 1, 0, u32::MAX), None);
    }

    /// Every bitmap, agent mask, M and H in 0..=9 against a per-seat count; adding a seat never loses the quorum, and
    /// agents alone never meet a human floor.
    #[test]
    fn c1_02_quorum_table() {
        for bitmap in 0u8..=255 {
            for mask in 0u8..=255 {
                let (mut all, mut humans) = (0u8, 0u8);
                for s in 0..8 {
                    if bitmap >> s & 1 == 1 {
                        all += 1;
                        if mask >> s & 1 == 0 {
                            humans += 1;
                        }
                    }
                }
                for m in 0u8..=9 {
                    for h in 0u8..=9 {
                        let got = quorum(bitmap, mask, m, h);
                        assert_eq!(got, all >= m && humans >= h, "bitmap {bitmap:08b} mask {mask:08b} M {m} H {h}");
                        if got {
                            for s in 0..8 {
                                assert!(quorum(bitmap | 1 << s, mask, m, h), "one more approval never loses the quorum");
                            }
                        }
                        if h > 0 && bitmap & !mask == 0 {
                            assert!(!got, "agents alone never meet H = {h}");
                        }
                    }
                }
            }
        }
    }

    /// Every (count, M, q, lock, valid_until, t) of a small domain against the rule in words; and with the veto rule:
    /// at no instant can a proposal be both vetoed and executed, and between quorum and unlock a veto is always open.
    #[test]
    fn c1_02_ready_table() {
        for count in 0u8..=3 {
            for m in 0u8..=3 {
                for q in 0i64..=4 {
                    for lock in 0u32..=3 {
                        for vu in 0i64..=8 {
                            for t in 0i64..=9 {
                                let got = ready(count, m, q, lock, vu, t);
                                let approved = count >= m && q != 0;
                                let (waited, alive) = (t >= q + lock as i64, t <= vu);
                                let want = match (approved, waited, alive) {
                                    (false, _, _) => Ready::Below,
                                    (true, false, _) => Ready::Locked,
                                    (true, true, false) => Ready::Expired,
                                    (true, true, true) => Ready::Go,
                                };
                                assert_eq!(got, want, "count {count} M {m} q {q} lock {lock} vu {vu} t {t}");
                                let veto = veto_open(q, t, lock) == Some(true);
                                assert!(!(veto && got == Ready::Go), "veto and execute at the same instant");
                                if approved && t >= q {
                                    assert_eq!(veto, got == Ready::Locked, "from quorum on: veto open exactly while the lock holds");
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(ready(1, 1, i64::MAX, 1, i64::MAX, 0), Ready::Overflow);
        assert_eq!(ready(0, 1, i64::MAX, 1, i64::MAX, 0), Ready::Below, "below threshold is answered first");
    }

    fn rnd(s: &mut u64) -> u64 {
        *s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *s >> 11 ^ *s << 7
    }
    fn key(s: &mut u64) -> [u8; 32] {
        let mut k = [0u8; 32];
        for c in k.chunks_mut(8) {
            c.copy_from_slice(&rnd(s).to_le_bytes());
        }
        k
    }
    fn vote(s: &mut u64) -> Vote {
        Vote { action: rnd(s) as u8, program: key(s), config: key(s), vault: key(s), cluster: rnd(s) as u8, epoch: rnd(s) as u32, digest: key(s),
            idx: rnd(s), kind: rnd(s) as u8, payload_hash: key(s), valid_until: rnd(s) as i64, seat: rnd(s) as u8, seat_epoch: rnd(s) as u32, next: key(s) }
    }

    /// decode(encode(v)) == v over 2 000 pseudo-random field sets and the extremes; every byte after the domain belongs
    /// to exactly one field (flipping it changes that field and no other); another domain is not a vote.
    #[test]
    fn c1_02_vote_message_round_trip() {
        let mut s = 0x5eed_u64;
        for _ in 0..2_000 {
            let v = vote(&mut s);
            assert_eq!(decode_vote_message(&v.bytes()), Some(v));
        }
        for b in [0u8, 0xff] {
            let v = Vote { action: b, program: [b; 32], config: [b; 32], vault: [b; 32], cluster: b, epoch: u32::from_le_bytes([b; 4]), digest: [b; 32],
                idx: u64::from_le_bytes([b; 8]), kind: b, payload_hash: [b; 32], valid_until: i64::from_le_bytes([b; 8]), seat: b,
                seat_epoch: u32::from_le_bytes([b; 4]), next: [b; 32] };
            assert_eq!(decode_vote_message(&v.bytes()), Some(v));
        }
        let v = vote(&mut s);
        let m = v.bytes();
        // (first byte, length) of each field, in order: together they cover 25..245 with no gap and no overlap
        let fields = [(25, 1), (26, 32), (58, 32), (90, 32), (122, 1), (123, 4), (127, 32), (159, 8), (167, 1), (168, 32), (200, 8), (208, 1), (209, 4), (213, 32)];
        let mut at = 25;
        for (a, n) in fields {
            assert_eq!(a, at);
            at += n;
        }
        assert_eq!(at, MSG6_LEN);
        for i in 25..MSG6_LEN {
            let mut x = m;
            x[i] ^= 0x80;
            let d = decode_vote_message(&x).unwrap();
            let f = fields.iter().position(|(a, n)| (*a..*a + *n).contains(&i)).unwrap();
            let same = [d.action == v.action, d.program == v.program, d.config == v.config, d.vault == v.vault, d.cluster == v.cluster, d.epoch == v.epoch,
                d.digest == v.digest, d.idx == v.idx, d.kind == v.kind, d.payload_hash == v.payload_hash, d.valid_until == v.valid_until, d.seat == v.seat,
                d.seat_epoch == v.seat_epoch, d.next == v.next];
            for (j, s) in same.iter().enumerate() {
                assert_eq!(*s, j != f, "byte {i} belongs to field {f} only");
            }
            assert_eq!(d.bytes(), x, "encode(decode(x)) == x");
        }
        for i in 0..25 {
            let mut x = m;
            x[i] ^= 1;
            assert_eq!(decode_vote_message(&x), None, "domain byte {i}");
        }
    }

    // ---- audit round 2, C1-02 remainder ----

    /// Every Cancel5 input of a domain built from the boundaries, against the rules in words: anyone after expiry;
    /// a vetoed or stale proposal by anyone; a counting lane proposal never by a device; Z and S only by a listed signer
    /// that is a member device or the entry that opened it, and only after their waits; with quorum, the executor's
    /// grace at the head; and a cancel that is allowed at t stays allowed later.
    #[test]
    fn c1_02_cancel_case_table() {
        let (ca, la, q1, lock, hs) = (1_000i64, 1_050i64, 1_100i64, 3_600u32, 9_000i64);
        let mut ts = vec![ca, ca + COUNT0_CANCEL_MIN_AGE_SECS - 1, ca + COUNT0_CANCEL_MIN_AGE_SECS, ca + UPLOAD_WINDOW_SECS, ca + UPLOAD_WINDOW_SECS + 1,
            la + CANCEL_DELAY_SECS - 1, la + CANCEL_DELAY_SECS, q1 + lock as i64 + CANCEL_DELAY_SECS - 1, q1 + lock as i64 + CANCEL_DELAY_SECS,
            hs + CANCEL_DELAY_SECS - 1, hs + CANCEL_DELAY_SECS, 20_000, 20_001];
        ts.sort();
        let vu = 20_000;
        let mut whos = vec![Who::Absent, Who::Unlisted];
        for signs in [false, true] {
            for device in [false, true] {
                for own in [false, true] {
                    whos.push(Who::Listed { signs, device, own });
                }
            }
        }
        let (mut n, mut cases) = (0u32, std::collections::BTreeMap::new());
        for status in [STATUS_UPLOADING, 1, STATUS_VETOED] {
            for current in [false, true] {
                for lane in [false, true] {
                    for who in whos.iter().copied() {
                        for count in [0u8, 2] {
                            for q in [0, q1] {
                                for at_head in [false, true] {
                                    for head_since in [0, hs] {
                                        let mut prev: Option<Result<u8, CancelNo>> = None;
                                        for t in ts.iter().copied() {
                                            let c = Cancel { t, valid_until: vu, status, current, lane, created_at: ca, who, count, q, last_approval: la, at_head, lock, head_since };
                                            let got = cancel_case(&c);
                                            n += 1;
                                            *cases.entry(format!("{got:?}")).or_insert(0u32) += 1;
                                            let ctx = &c;
                                            let by_device = matches!(who, Who::Listed { signs: true, device, own } if device || own);
                                            let live = t <= vu && status != STATUS_VETOED && current;
                                            if t > vu {
                                                assert_eq!(got, Ok(b'E'), "{ctx:?}");
                                            } else if status == STATUS_VETOED {
                                                assert_eq!(got, Ok(b'T'), "{ctx:?}");
                                            } else if !current {
                                                assert_eq!(got, Ok(b'O'), "{ctx:?}");
                                            }
                                            if live && lane {
                                                assert_eq!(got, Err(CancelNo::WrongKind), "{ctx:?}");
                                            }
                                            if live && !lane && status == STATUS_UPLOADING && t > ca + UPLOAD_WINDOW_SECS {
                                                assert_eq!(got, Ok(b'U'), "{ctx:?}");
                                            }
                                            let open = live && !lane && !(status == STATUS_UPLOADING && t > ca + UPLOAD_WINDOW_SECS);
                                            if open {
                                                // Z and S, in words
                                                let waited = if count == 0 {
                                                    t >= ca + COUNT0_CANCEL_MIN_AGE_SECS
                                                } else if q == 0 {
                                                    t >= la + CANCEL_DELAY_SECS
                                                } else {
                                                    at_head && t >= q + lock as i64 + CANCEL_DELAY_SECS && t >= head_since + CANCEL_DELAY_SECS
                                                };
                                                assert_eq!(got.is_ok(), by_device && waited, "{ctx:?}");
                                                if got.is_ok() {
                                                    assert_eq!(got, Ok(if count == 0 { b'Z' } else { b'S' }), "{ctx:?}");
                                                }
                                                if count > 0 && q != 0 && got.is_ok() {
                                                    assert!(t >= q + lock as i64 + CANCEL_DELAY_SECS, "an executor always gets CANCEL_DELAY after unlock: {ctx:?}");
                                                }
                                                if !by_device {
                                                    assert_eq!(got, Err(CancelNo::NotProposer), "{ctx:?}");
                                                }
                                            }
                                            if let Some(Ok(_)) = prev {
                                                assert!(got.is_ok(), "allowed earlier, refused later: {ctx:?}");
                                            }
                                            prev = Some(got);
                                            assert_eq!(cancel_releases(&c), current && status != STATUS_VETOED);
                                            assert_eq!(cancel_moves_head(&c), !lane && at_head);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for k in ["Ok(69)", "Ok(84)", "Ok(79)", "Ok(85)", "Ok(90)", "Ok(83)", "Err(WrongKind)", "Err(NotProposer)", "Err(TooEarly)", "Err(NotHead)"] {
            assert!(cases.get(k).copied().unwrap_or(0) > 0, "case {k} was met: {cases:?}");
        }
        assert_eq!(n, 3 * 2 * 2 * 10 * 2 * 2 * 2 * 2 * 13);
        let big = Cancel { t: i64::MAX - 1, valid_until: i64::MAX, status: 1, current: true, lane: false, created_at: 0, who: Who::Listed { signs: true, device: true, own: false },
            count: 1, q: i64::MAX, last_approval: 0, at_head: true, lock: 1, head_since: 0 };
        assert_eq!(cancel_case(&big), Err(CancelNo::Overflow), "q + lock past i64::MAX");
        assert_eq!(cancel_case(&Cancel { q: i64::MAX - 1, lock: 1, ..big }), Err(CancelNo::Overflow), "anchor + delay past i64::MAX");
    }

    /// The real counted_exec and counted (execute5.rs), on config and proposal bytes, against exec_count and lane_count
    /// for every bitmap, agent mask, M, H in 0..=8 and class 0..=2; and against Approve5's quorum rule: execution never
    /// counts less than the quorum, and a classed proposal that met the quorum always counts.
    #[test]
    fn c1_02_counted_exec_table() {
        use crate::instructions::execute5::{counted, counted_exec};
        use crate::state::{C_THRESHOLD, P_BITMAP};
        use crate::v5::{CONFIG5_SPACE, C_AGENT_MASK, C_HUMAN_FLOOR, P5_CLASS};
        let (mut cfg, mut p) = (vec![0u8; CONFIG5_SPACE], vec![0u8; crate::state::PROPOSAL_SPACE]);
        let mut met = [0u32; 3];
        for bitmap in 0u8..=255 {
            p[P_BITMAP] = bitmap;
            for mask in 0u8..=255 {
                cfg[C_AGENT_MASK] = mask;
                for m in 0u8..=8 {
                    cfg[C_THRESHOLD] = m;
                    for h in 0u8..=8 {
                        cfg[C_HUMAN_FLOOR] = h;
                        assert_eq!(counted(&cfg, &p).is_ok(), lane_count(bitmap, mask, m, h), "lane: bitmap {bitmap:08b} mask {mask:08b} M {m} H {h}");
                        for class in 0u8..=2 {
                            p[P5_CLASS] = class;
                            let want = exec_count(bitmap, mask, m, h, class);
                            let got = match counted_exec(&cfg, &p) {
                                Ok(false) => Count::Humans,
                                Ok(true) => Count::WithAgents,
                                Err(e) => {
                                    assert_eq!(e, crate::error::VaultError::BelowThreshold.into());
                                    Count::Below
                                }
                            };
                            assert_eq!(got, want, "bitmap {bitmap:08b} mask {mask:08b} M {m} H {h} class {class}");
                            met[want as usize] += 1;
                            let q = quorum(bitmap, mask, m, h);
                            if want != Count::Below {
                                assert!(q, "execution counts less than the quorum");
                            }
                            if q && class != 0 {
                                assert_ne!(want, Count::Below, "a classed proposal at quorum counts");
                            }
                            if want == Count::Humans {
                                assert!(lane_count(bitmap, mask, m, h), "humans alone carry it");
                            }
                        }
                    }
                }
            }
        }
        assert!(met.iter().all(|x| *x > 0), "{met:?}");
    }

    /// The real charge_agents (execute5.rs) against `charge`, on config bytes: three seats, every role (human or agent,
    /// approved or not), seven budget records each, M 0..=3, three outflow lists and three must_hold values. On Ok the
    /// config bytes are exactly the old ones with the chosen seats' records replaced; on Err the execute reverts.
    #[test]
    fn c1_02_charge_agents_table() {
        use crate::instructions::execute5::charge_agents;
        use crate::state::{C_THRESHOLD, P_BITMAP};
        use crate::v5::{ASSET_LEN, CONFIG5_SPACE, C_AGENT_MASK, C_AGENT_SCOPE, SCOPE_LEN, S_ASSETS, S_N_ASSETS, S_PERIOD, S_WINDOW_START};
        let (a, b) = ([0xAA; 32], [0xBB; 32]);
        let t = 1_000i64;
        let sc = |start: i64, assets: &[([u8; 32], u64, u64, u64)]| AgentScope { period: 100, start, assets: assets.to_vec() };
        let profiles = [
            sc(t - 50, &[]),
            sc(t - 50, &[(a, 10, 10, 0), (b, 10, 10, 0)]),
            sc(t - 50, &[(a, 4, 10, 0)]),
            sc(t - 50, &[(a, 10, 10, 6)]),
            sc(t - 100, &[(a, 10, 10, 6)]),
            sc(t - 50, &[(b, 9, 9, 0), (a, u64::MAX, u64::MAX, u64::MAX - 2)]),
            sc(t - 50, &[(a, 5, 11, 6)]), // out 5 = max and used + 5 = budget exactly: qualifies
        ];
        let enc = |r: &AgentScope| {
            let mut x = vec![0u8; SCOPE_LEN];
            x[S_N_ASSETS] = r.assets.len() as u8;
            x[S_PERIOD..S_PERIOD + 4].copy_from_slice(&r.period.to_le_bytes());
            x[S_WINDOW_START..S_WINDOW_START + 8].copy_from_slice(&r.start.to_le_bytes());
            for (k, (asset, max, budget, used)) in r.assets.iter().enumerate() {
                let o = S_ASSETS + ASSET_LEN * k;
                x[o..o + 32].copy_from_slice(asset);
                x[o + 32..o + 40].copy_from_slice(&max.to_le_bytes());
                x[o + 40..o + 48].copy_from_slice(&budget.to_le_bytes());
                x[o + 48..o + 56].copy_from_slice(&used.to_le_bytes());
            }
            x
        };
        let outs: [&[([u8; 32], u64)]; 3] = [&[(a, 5), (b, 0)], &[(a, 3), (a, 3)], &[]];
        let p0 = vec![0u8; crate::state::PROPOSAL_SPACE];
        let (mut n, mut ok, mut written) = (0u32, 0u32, 0u32);
        for roles in 0..64u32 {
            // per seat: 0 human not approved, 1 human approved, 2 agent not approved, 3 agent approved
            let role = |s: usize| (roles >> (2 * s)) & 3;
            let (mut bitmap, mut mask) = (0u8, 0u8);
            for s in 0..3 {
                bitmap |= ((role(s) & 1) as u8) << s;
                mask |= ((role(s) >> 1) as u8) << s;
            }
            let mut p = p0.clone();
            p[P_BITMAP] = bitmap;
            for prof in 0..343usize {
                let pick = [prof % 7, prof / 7 % 7, prof / 49];
                let mut cfg = vec![0u8; CONFIG5_SPACE];
                cfg[C_AGENT_MASK] = mask;
                for s in 0..3 {
                    let at = C_AGENT_SCOPE + SCOPE_LEN * s;
                    cfg[at..at + SCOPE_LEN].copy_from_slice(&enc(&profiles[pick[s]]));
                }
                for m in 0u8..=3 {
                    cfg[C_THRESHOLD] = m;
                    let need = m.saturating_sub((bitmap & !mask).count_ones() as u8);
                    let agents: Vec<(usize, AgentScope)> = (0..3).filter(|s| role(*s) == 3).map(|s| (s, profiles[pick[s]].clone())).collect();
                    for out in outs {
                        for hold in [None, Some(&a), Some(&b)] {
                            n += 1;
                            let want = charge(need, &agents, out, t, hold);
                            let mut got = cfg.clone();
                            let r = charge_agents(&mut got, &p, out, t, hold);
                            let ctx = (roles, pick, m, out, hold);
                            assert_eq!(r.is_ok(), want.is_ok(), "{ctx:?}");
                            if let Err(e) = r {
                                assert_eq!(e, crate::error::VaultError::BelowThreshold.into(), "{ctx:?}");
                                continue;
                            }
                            ok += 1;
                            let chosen = want.unwrap();
                            assert_eq!(chosen.len(), need as usize, "{ctx:?}");
                            let mut expect = cfg.clone();
                            for (s, r) in &chosen {
                                let at = C_AGENT_SCOPE + SCOPE_LEN * s;
                                expect[at..at + SCOPE_LEN].copy_from_slice(&enc(r));
                                written += (enc(r) != enc(&profiles[pick[*s]])) as u32;
                            }
                            assert!(got == expect, "{ctx:?}: only the chosen records change, to the spec's");
                        }
                    }
                }
            }
        }
        assert_eq!(n, 64 * 343 * 4 * 3 * 3);
        assert!(ok > 0 && ok < n && written > 0, "both answers met, records written: {ok}/{n}, {written}");
    }

    /// dead_vote's rules in words over a domain built from the boundaries: a veto with V = 0, a vote below the head, a
    /// counted seat, a closed / stale / vetoed / expired witness are dead; a vote that a handler could still accept
    /// (a matching live witness, the seat not yet counted, in scope, the veto window open or not yet begun) is never
    /// dead; time only moves forward (dead at t stays dead later); and a witness is asked for only in head..=last.
    #[test]
    fn c1_02_dead_vote_table() {
        use crate::v5::LANE_BIT;
        let (lock, head, last, last_lane, q1) = (100u32, 5u64, 7u64, 3u64, 1_000i64);
        let ts = [0i64, 999, 1_000, 1_099, 1_100, 1_200, 4_899, 4_900, 4_901, 5_000, 5_001];
        let vu = 5_000i64;
        let mut lives = vec![Witness::Missing, Witness::Closed];
        for bits in 0..512u32 {
            let f = |k: u32| bits >> k & 1 == 1;
            for q in [0, q1, i64::MAX] {
                lives.push(Witness::Live { current: !f(0), vetoed: f(1), valid_until: if f(2) { 1_050 } else { vu }, uploading: f(3), matches: !f(4),
                    seat_approved: f(5), in_scope: !f(6), counting_vetoer: !f(7), seat_vetoed: f(8), q, lock });
            }
        }
        let mut met = [0u32; 4];
        for action in [ACTION_APPROVE, ACTION_VETO, ACTION_OPEN_CONFIG] {
            for kind in [KIND_EXEC, KIND_CONFIG, KIND_INTENT, 9] {
                for idx in [0u64, 4, 5, 7, 8, LANE_BIT | 3, LANE_BIT | 4] {
                    for (agent, agent_vetoer) in [(false, false), (true, false), (true, true)] {
                        for v in [0u8, 1] {
                            for w in lives.iter().copied() {
                                let mut was_dead = false;
                                for t in ts {
                                    let d = DeadIn { action, kind, idx, valid_until: vu, t, agent, agent_vetoer, v, lock, head, last_nonce: last, last_lane, witness: w };
                                    let got = dead_vote(&d);
                                    met[got as usize] += 1;
                                    let ctx = &d;
                                    if was_dead {
                                        assert_eq!(got, Dead::Dead, "dead earlier, alive later: {ctx:?}");
                                    }
                                    was_dead = got == Dead::Dead;
                                    if action == ACTION_OPEN_CONFIG {
                                        if idx == 0 && kind == KIND_CONFIG && !agent {
                                            assert_eq!(got == Dead::Dead, t + lock as i64 + MIN_EXEC_WINDOW_SECS > vu, "{ctx:?}");
                                        } else {
                                            assert_eq!(got, Dead::Dead, "{ctx:?}");
                                        }
                                        continue;
                                    }
                                    if action == ACTION_VETO && v == 0 {
                                        assert_eq!(got, Dead::Dead, "{ctx:?}");
                                        continue;
                                    }
                                    let (lane, i) = (idx & LANE_BIT != 0, idx & !LANE_BIT);
                                    let accepted = if lane { kind == KIND_CONFIG } else { kind == KIND_EXEC || kind == KIND_INTENT };
                                    if !accepted || (action == ACTION_APPROVE && agent && lane) || (action == ACTION_VETO && agent && !agent_vetoer) {
                                        assert_eq!(got, Dead::Dead, "no handler takes it: {ctx:?}");
                                        continue;
                                    }
                                    if !lane && i < head {
                                        assert_eq!(got, Dead::Dead, "below the head: {ctx:?}");
                                        continue;
                                    }
                                    if i > if lane { last_lane } else { last } {
                                        assert_eq!(got == Dead::Dead, t > vu, "a future index counts until its end: {ctx:?}");
                                        continue;
                                    }
                                    match w {
                                        Witness::Missing => assert_eq!(got, Dead::NeedWitness, "{ctx:?}"),
                                        Witness::Closed => assert_eq!(got, Dead::Dead, "{ctx:?}"),
                                        Witness::Live { current, vetoed, valid_until, uploading, matches, seat_approved, in_scope, counting_vetoer, seat_vetoed, q, lock } => {
                                            let gone = !current || vetoed || t > valid_until;
                                            if gone {
                                                assert_eq!(got, Dead::Dead, "{ctx:?}");
                                            } else if uploading {
                                                assert_eq!(got, Dead::Still, "an upload proves nothing but expiry or a stale epoch: {ctx:?}");
                                            } else if !matches {
                                                assert_eq!(got, Dead::Dead, "{ctx:?}");
                                            } else if action == ACTION_APPROVE {
                                                // Approve5 would still take it exactly when the seat is not counted and in scope
                                                assert_eq!(got == Dead::Still, !seat_approved && (!agent || in_scope), "{ctx:?}");
                                            } else if !counting_vetoer || seat_vetoed {
                                                assert_eq!(got, Dead::Dead, "{ctx:?}");
                                            } else if q == i64::MAX {
                                                assert_eq!(got, Dead::Overflow, "{ctx:?}");
                                            } else {
                                                // Veto5 takes it before quorum (later) and in q <= t < q + lock
                                                let could = q == 0 || t < q + lock as i64;
                                                assert_eq!(got == Dead::Still, could, "{ctx:?}");
                                                if q != 0 {
                                                    assert_eq!(got == Dead::Still, t < q || veto_open(q, t, lock) == Some(true), "{ctx:?}");
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(met.iter().all(|x| *x > 0), "every answer was met: {met:?}");
    }
}
