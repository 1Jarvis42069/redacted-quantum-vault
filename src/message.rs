//! The exact bytes a member's WOTS key signs (V4-DESIGN.md §3.3), rebuilt on-chain from stored fields only.
//! (config, nonce) maps to exactly one message: nonces never repeat and the proposal is immutable after Finalize.
use crate::state::*;

pub const MSG_LEN: usize = 211;
/// Where the proposal's number, kind, end time and time lock stand in those bytes. An opening (lib.rs, 20) carries
/// no proposal number there, but `opening_number`: approve.rs says why.
pub const MSG_NONCE: usize = 124;
/// The mark of an opening in the number's place: the top bit, which no proposal number has (they count up from 1).
pub const OPENING: u64 = 1 << 63;
/// What an opening carries in the number's place, for the vault as `cfg` has it now: the mark, and the vault's count
/// of settings changes carried out. So an opening is good only while the vault's settings are the ones its member
/// saw when signing. That count goes up with every settings change and never comes back, and a seat is put on
/// another link than the next of its own chain only by a settings change: so an opening that has counted (its seat
/// moved on) or outlived a settings change can never count again, whatever link a seat is given later.
pub fn opening_number(cfg: &[u8]) -> u64 {
    OPENING | rd_u32(cfg, C_SETTINGS_EPOCH) as u64
}
pub const MSG_KIND: usize = 132;
pub const MSG_VALID_UNTIL: usize = 197;
pub const MSG_TIME_LOCK: usize = 205;

/// `slot`: the seat that signs. A signature counts for that seat only, even if two seats were ever to carry the
/// same link. `next`: the link the seat carries after this signature (state::advance_seat checks it is the committed one).
pub fn approve_message(program_id: &[u8; 32], config: &[u8; 32], vault: &[u8; 32], prop: &[u8], slot: u8, next: &[u8; 32]) -> [u8; MSG_LEN] {
    let mut m = [0u8; MSG_LEN];
    m[0..28].copy_from_slice(DOMAIN_TAG);
    m[28..60].copy_from_slice(program_id);
    m[60..92].copy_from_slice(config);
    m[92..124].copy_from_slice(vault);
    m[124..132].copy_from_slice(&prop[P_NONCE..P_NONCE + 8]);
    m[132] = prop[P_KIND];
    m[133..165].copy_from_slice(next);
    m[165..197].copy_from_slice(&prop[P_PAYLOAD_HASH..P_PAYLOAD_HASH + 32]);
    m[197..205].copy_from_slice(&prop[P_VALID_UNTIL..P_VALID_UNTIL + 8]);
    m[205..209].copy_from_slice(&prop[P_TIME_LOCK..P_TIME_LOCK + 4]);
    m[209] = CLUSTER;
    m[210] = slot;
    m
}
