//! v4 constants and account layouts (launch-plan/V4-DESIGN.md §0–§1).
//!
//! Every account the program owns starts with an `account_type` byte (1 Config, 2 Proposal, 3 Buffer);
//! handlers check owner, type, exact length and, for Config, the layout version. Integers are little-endian.
//! Funds live in a separate SYSTEM-owned vault PDA [config, "vault"] (v3 kept SOL in the config itself, which
//! can't be the `from` of a System transfer or own token accounts for a swap).

use crate::compat::Pubkey;
use pinocchio::error::ProgramError;

use crate::error::VaultError;

pub const MAX_MEMBERS: usize = 8;
pub const MAX_PROPOSERS: usize = 4;
pub const MAX_ALLOWLIST: usize = 16;
/// 64-account lock limit minus the fixed accounts of an ExecuteExec tx (VERIFY-5).
pub const MAX_KEYS: usize = 56;
pub const MAX_IX: usize = 16;
pub const MAX_IX_ACCOUNTS: usize = 56;
/// Buffer account ≤ 10,240 B, the limit for creating an account via CPI (VERIFY-6).
pub const MAX_PAYLOAD: usize = 10_200;
/// Exec payload version 2: bytes left open at approval (§3.1a). Two private spends: 2 × (192 B proof + tree positions).
pub const MAX_FILLS: usize = 4;
pub const MAX_FILL_BYTES: usize = 512;
pub const WOTS_SIG_LEN: usize = wots::w16::SIG_LEN;

pub const SCHEME_NONE: u8 = 0;
/// Checksummed WOTS, full keccak-256 chains, 4-bit digits (wots::w16). 1 was the 8-bit-digit format used on devnet
/// until 2026-11-11 and is refused; 3..=255 reserved (Falcon / ML-DSA members later).
pub const SCHEME_WOTS_K256_W16: u8 = 2;

pub const MAX_TIME_LOCK_SECS: u32 = 1_209_600; // 14 d (DECISION-1)
pub const MAX_VALIDITY_SECS: i64 = 2_592_000; // 30 d: the open-proposal lock can always be released (I10)
pub const MIN_EXEC_WINDOW_SECS: i64 = 3_600;
pub const CANCEL_DELAY_SECS: i64 = 3_600; // DECISION-2
/// A proposal still uploading after this long can be cancelled by anyone: no key has signed it, and it holds the only slot.
pub const UPLOAD_WINDOW_SECS: i64 = 3_600;
/// A listed proposer may cancel a proposal nobody approved only once it is this old (DECISION-3; 0 until 2026-11-14).
/// At 0 a stolen device could put [Cancel N, Propose N+1] in every transaction: the slot was never free and the
/// vault's next number never held still, so a member's own open (lib.rs, 20) could not land. Its signature names no
/// number, but its transaction names the accounts of the proposal it replaces and of the number that comes next.
/// Now those hold for 120 s after every re-open, and in that time the member's open replaces the proposal in the slot.
pub const COUNT0_CANCEL_MIN_AGE_SECS: i64 = 120;
#[cfg(test)] // V7 (owner 12-10): no longer a rule; tests keep it as a 7-day value.
pub const GOV_MIN_TIME_LOCK_SECS: u32 = 604_800; // 7 d (DECISION-4)
/// D2 (council item 6b): the guard our own vaults set at creation (owner 11-27: "for us yes, for any other vault creator
/// it is their choice"). The program reads each vault's own guard (v5.rs C_AUTH_MIN); this value is what the site
/// and SDK preset, and what the tests use.
pub const AUTH_MIN_LOCK_SECS: u32 = 86_400; // 24 h

/// GOV-POINTER.md (owner 12-12): no governance address is compiled in. The governance vault is the one the governance
/// pointer names, the account PDA ["governance"] of this program (instructions/gov.rs): set once by the upgrade
/// authority (InitGovernance), then moved only by SetGovernance (37), one step of the current governance vault's
/// own proposal (V7 r4, DESIGN-HANDOVER-SIMPLE.md). Layout (GOV_SPACE bytes, unchanged since V7 r3): type 5, bump, two
/// reserved bytes, the current (config, vault) pair, then reserved bytes to the end. The reserved ranges held the r3
/// offer, previous pair and program lists; a handover zeroes them, and nothing reads them.
pub const GOV_SEED: &[u8] = b"governance";
/// GFeU6gtsym7gXLSmAVqLCt44sNQN6pm9nacKuZ5kScQx, the pointer's address (bump 250); the same on every cluster, as the
/// program id is. Re-derived by `gov_pointer_is_the_pda` and by the mainnet release guard (hatch.rs).
pub const GOV_POINTER: Pubkey = [226, 159, 204, 173, 247, 129, 95, 17, 121, 188, 96, 213, 204, 140, 73, 156, 40, 219, 129, 87, 213, 11, 211, 158, 251, 66, 154, 109, 25, 232, 253, 113];
pub const TYPE_GOV: u8 = 5;
pub const G_TYPE: usize = 0;
pub const G_BUMP: usize = 1;
pub const G_RESERVED_A: usize = 2;
pub const G_CONFIG: usize = 4;
pub const G_VAULT: usize = 36;
pub const G_RESERVED_B: usize = 68;
/// 452 B, as V7 r3 made it, so a pointer made before r4 still reads (check_pointer) and none needs resizing.
pub const GOV_SPACE: usize = 452;
/// Tests only: the config the suite creates with creator [0xA1; 32] and salt [0x60; 32] (tests.rs, `Env::governance`),
/// which the tests' pointer names. Nobody holds a key for that creator, so no one can create this vault on a live cluster.
#[cfg(test)]
pub const TEST_GOVERNANCE_CONFIG: Pubkey = [17, 31, 25, 99, 179, 103, 176, 252, 43, 109, 168, 104, 135, 163, 9, 162, 226, 102, 37, 226, 168, 247, 2, 124, 1, 185, 22, 61, 80, 161, 205, 236];

// Message layout 5 (2026-11-11): bytes 133..165 are what the signer's seat carries next, byte 210 is the seat.
// A signature made over the earlier layout (the proposer's choice of everyone's next keys) can never be read as one.
pub const DOMAIN_TAG: &[u8; 28] = b"redacted-pq-vault:approve:v5";
/// The cluster this build is for, the last byte of every signed approval: the program id and every vault address are
/// the same on devnet and mainnet, so without it an approval given on one could be replayed on the other.
/// Mainnet build: `--features mainnet`.
pub const CLUSTER: u8 = if cfg!(feature = "mainnet") { 1 } else { 0 };
/// A vault's id is sha256(ID_TAG ‖ the address of the device that creates it ‖ a 32-byte salt): create5.rs.
pub const ID_TAG: &[u8; 23] = b"redacted-pq-vault:id:v1";
pub const VAULT_SEED: &[u8] = b"vault";
pub const BUFFER_SEED: &[u8] = b"buffer";

pub const FLAG_OPEN_MODE: u8 = 1;
pub const KIND_EXEC: u8 = 0;
pub const KIND_CONFIG: u8 = 1;
pub const KIND_INTENT: u8 = 2; // swap terms; executed by ExecuteIntent with a route chosen at execute time
pub const STATUS_UPLOADING: u8 = 0;
pub const STATUS_ACTIVE: u8 = 1;

pub const TYPE_CONFIG: u8 = 1;
pub const TYPE_PROPOSAL: u8 = 2;
pub const TYPE_BUFFER: u8 = 3;
pub const LAYOUT_VERSION: u8 = 4;

// ---- well-known program ids ----
pub const SYSTEM_PROGRAM: Pubkey = [0u8; 32];
pub const BPF_LOADER_1: Pubkey = [2, 168, 246, 145, 78, 136, 161, 107, 189, 35, 149, 133, 95, 100, 4, 217, 180, 244, 86, 183, 130, 27, 176, 20, 87, 73, 66, 140, 0, 0, 0, 0];
pub const BPF_LOADER_2: Pubkey = [2, 168, 246, 145, 78, 136, 161, 110, 57, 90, 225, 40, 148, 143, 250, 105, 86, 147, 55, 104, 24, 221, 71, 67, 82, 33, 243, 198, 0, 0, 0, 0];
pub const BPF_LOADER_UPGRADEABLE: Pubkey = [2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22, 193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0];
/// Loader PDA derived from [crate::ID]; identical on both clusters. The SDK-derived
/// address is checked in governance_can_extend_only_its_own_program.
/// Size of a ProgramData account's metadata (tag u32, slot u64, Option<authority>).
pub const PROGRAMDATA_META: usize = 45;
pub const SYSVAR_RENT: Pubkey = [6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0];
pub const SYSVAR_CLOCK: Pubkey = [6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0];
pub const OWN_PROGRAM_DATA: Pubkey = [162, 33, 28, 146, 131, 73, 187, 10, 39, 120, 61, 64, 136, 48, 60, 103, 115, 154, 65, 35, 150, 117, 8, 224, 83, 163, 121, 25, 226, 76, 96, 142];
pub const LOADER_V4: Pubkey = [5, 18, 180, 17, 81, 81, 227, 122, 173, 10, 139, 197, 211, 136, 46, 123, 127, 218, 76, 243, 210, 192, 40, 200, 207, 131, 54, 24, 0, 0, 0, 0];
pub const NATIVE_LOADER: Pubkey = [5, 135, 132, 191, 20, 139, 164, 40, 47, 176, 18, 87, 72, 136, 169, 241, 83, 160, 125, 173, 247, 101, 192, 69, 92, 154, 151, 3, 128, 0, 0, 0];
pub const COMPUTE_BUDGET: Pubkey = [3, 6, 70, 111, 229, 33, 23, 50, 255, 236, 173, 186, 114, 195, 155, 231, 188, 140, 229, 187, 197, 247, 18, 107, 44, 67, 155, 58, 64, 0, 0, 0];
pub const ED25519_PRECOMPILE: Pubkey = [3, 125, 70, 214, 124, 147, 251, 190, 18, 249, 66, 143, 131, 141, 64, 255, 5, 112, 116, 73, 39, 244, 138, 100, 252, 202, 112, 68, 128, 0, 0, 0];
pub const SECP256K1_PRECOMPILE: Pubkey = [4, 198, 252, 32, 240, 80, 204, 240, 85, 132, 215, 33, 28, 159, 140, 245, 158, 193, 71, 133, 187, 22, 106, 30, 40, 48, 232, 18, 32, 0, 0, 0];
pub const SECP256R1_PRECOMPILE: Pubkey = [6, 146, 13, 236, 47, 234, 113, 181, 183, 35, 129, 77, 116, 45, 169, 3, 28, 131, 231, 95, 219, 121, 93, 86, 142, 117, 71, 128, 32, 0, 0, 0];
pub const TOKEN_PROGRAM: Pubkey = [6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237, 95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169];
/// Associated Token Account program (ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL).
pub const ASSOCIATED_TOKEN_PROGRAM: Pubkey = [140, 151, 37, 143, 78, 36, 137, 241, 187, 61, 16, 41, 20, 142, 13, 131, 11, 90, 19, 153, 218, 255, 16, 132, 4, 142, 123, 216, 219, 233, 248, 89];
pub const TOKEN_2022_PROGRAM: Pubkey = [6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228, 108, 205, 218, 182, 26, 252, 77, 131, 185, 13, 39, 254, 189, 249, 40, 216, 161, 139, 252];
/// The native mint, So11111111111111111111111111111111111111112 (wrapped SOL; swap intents version 2, IN_/OUT_NATIVE).
pub const NATIVE_MINT: Pubkey = [6, 155, 136, 87, 254, 171, 129, 132, 251, 104, 127, 99, 70, 24, 192, 53, 218, 196, 57, 220, 26, 235, 59, 85, 152, 160, 240, 0, 0, 0, 0, 1];
/// A v5 SOL declaration at or above this (10^18 lamports, more than all the SOL there is) caps nothing: payload.rs
/// `check_unbounded_sol` (audit r21 fix check, reviewer L1).
pub const UNBOUNDED_SOL: u64 = 1_000_000_000_000_000_000;
/// Token-2022's wrapped-SOL mint, 9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP (audit r21 reviewer F4).
pub const NATIVE_MINT_2022: Pubkey = [131, 13, 252, 159, 222, 95, 230, 184, 170, 124, 4, 164, 118, 233, 30, 138, 198, 187, 38, 74, 173, 144, 250, 25, 201, 223, 73, 216, 92, 62, 91, 94];
pub const STAKE_PROGRAM: Pubkey = [6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0];

/// Never a CPI target. The upgradeable loader is the one exception, and only for the governance vault (rule P11);
/// this program itself takes only SetGovernance (37, payload.rs `gov_op`).
pub fn is_denied_program(key: &Pubkey) -> bool {
    key == &crate::ID
        || [&BPF_LOADER_1, &BPF_LOADER_2, &BPF_LOADER_UPGRADEABLE, &LOADER_V4, &NATIVE_LOADER, &COMPUTE_BUDGET,
            &ED25519_PRECOMPILE, &SECP256K1_PRECOMPILE, &SECP256R1_PRECOMPILE]
            .iter()
            .any(|p| *p == key)
}

// ---- Config: 1,088 B, PDA [multisig_id] ----
pub const CONFIG_SPACE: usize = 1088;
pub const C_TYPE: usize = 0;
pub const C_VERSION: usize = 1;
pub const C_BUMP: usize = 2;
pub const C_VAULT_BUMP: usize = 3;
pub const C_THRESHOLD: usize = 4;
pub const C_MEMBER_COUNT: usize = 5;
pub const C_MEMBER_MASK: usize = 6;
pub const C_FLAGS: usize = 7;
pub const C_PROPOSER_COUNT: usize = 8;
pub const C_ALLOWLIST_COUNT: usize = 9;
pub const C_TIME_LOCK: usize = 12; // u32
pub const C_OPEN_NONCE: usize = 16; // u64
pub const C_LAST_NONCE: usize = 24; // u64
pub const C_MULTISIG_ID: usize = 32;
pub const C_VAULT: usize = 64;
pub const C_SCHEME: usize = 96; // [u8; 8]
pub const C_SLOT_EPOCH: usize = 104; // [u32; 8]
pub const C_LEAVES: usize = 136; // [[u8; 32]; 8]
pub const C_PROPOSERS: usize = 392; // [[u8; 32]; 4]
pub const C_ALLOWLIST: usize = 520; // [[u8; 32]; 16]
/// How many settings changes this vault has carried out (u32; execute.rs adds one each time). It stands in bytes no
/// version of this program wrote before, so it reads 0 in every vault that existed before it was kept. A member's
/// opening of a settings change names this count (message.rs `opening_number`): it is good for the vault's settings
/// as they were when it was signed, and for nothing after the members have changed them.
pub const C_SETTINGS_EPOCH: usize = 1032;

// ---- Proposal: 512 B, PDA [config, nonce_le8] ----
pub const PROPOSAL_SPACE: usize = 512;
pub const P_TYPE: usize = 0;
pub const P_BUMP: usize = 1;
pub const P_KIND: usize = 2;
pub const P_STATUS: usize = 3;
pub const P_COUNT: usize = 4;
pub const P_BITMAP: usize = 5;
pub const P_MASK_SNAP: usize = 6;
pub const P_THRESHOLD_SNAP: usize = 7;
pub const P_TIME_LOCK: usize = 8; // u32 snapshot (goes into the message)
pub const P_BUF_LEN: usize = 12; // u32
pub const P_BUF_WRITTEN: usize = 16; // u32
pub const P_NONCE: usize = 24; // u64
pub const P_CREATED_AT: usize = 32; // i64
pub const P_VALID_UNTIL: usize = 40; // i64
pub const P_THRESHOLD_AT: usize = 48; // i64, set once
pub const P_LAST_APPROVAL: usize = 56; // i64
pub const P_CONFIG: usize = 64;
pub const P_PROPOSER: usize = 96;
pub const P_BUFFER: usize = 128;
// 160..192 unused (was the hash of the next keys the proposer chose).
pub const P_PAYLOAD_HASH: usize = 192;
// 224..480 unused (was the next keys the proposer chose). Every seat's keys are now fixed when the member joins.

// ---- Buffer: 40 + payload_len B, PDA [config, nonce_le8, "buffer"] ----
pub const B_TYPE: usize = 0;
pub const B_BUMP: usize = 1;
pub const B_LEN: usize = 4; // u32
pub const B_PROPOSAL: usize = 8;
pub const BUFFER_HEADER: usize = 40;

// ---- little-endian field helpers ----
#[inline(always)]
pub fn rd_u16(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(d[o..o + 2].try_into().unwrap())
}
#[inline(always)]
pub fn rd_u32(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
}
#[inline(always)]
pub fn rd_u64(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}
#[inline(always)]
pub fn rd_i64(d: &[u8], o: usize) -> i64 {
    i64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}
#[inline(always)]
pub fn wr_u32(d: &mut [u8], o: usize, v: u32) {
    d[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline(always)]
pub fn wr_u64(d: &mut [u8], o: usize, v: u64) {
    d[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
#[inline(always)]
pub fn wr_i64(d: &mut [u8], o: usize, v: i64) {
    d[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
#[inline(always)]
pub fn key_at(d: &[u8], o: usize) -> &[u8; 32] {
    d[o..o + 32].try_into().unwrap()
}
#[inline(always)]
pub fn is_zero32(k: &[u8]) -> bool {
    k.iter().all(|b| *b == 0)
}

// ---- shared account checks (C-CFG / C-PROP / C-BUF) ----
pub fn check_config(cfg_key: &Pubkey, owner: &Pubkey, d: &[u8]) -> Result<(), ProgramError> {
    let _ = cfg_key;
    if owner != &crate::ID {
        return Err(VaultError::InvalidAccountOwner.into());
    }
    if d.len() != CONFIG_SPACE || d[C_TYPE] != TYPE_CONFIG || d[C_VERSION] != LAYOUT_VERSION {
        return Err(VaultError::InvalidAccountType.into());
    }
    Ok(())
}

pub fn check_proposal(cfg_key: &Pubkey, cfg: &[u8], owner: &Pubkey, p: &[u8]) -> Result<(), ProgramError> {
    if owner != &crate::ID {
        return Err(VaultError::InvalidAccountOwner.into());
    }
    if p.len() != PROPOSAL_SPACE || p[P_TYPE] != TYPE_PROPOSAL {
        return Err(VaultError::InvalidAccountType.into());
    }
    if key_at(p, P_CONFIG) != cfg_key {
        return Err(VaultError::InvalidPda.into());
    }
    let open = rd_u64(cfg, C_OPEN_NONCE);
    if open == 0 || rd_u64(p, P_NONCE) != open {
        return Err(VaultError::NonceMismatch.into());
    }
    // Config can only change through this proposal's own execute, so the snapshots must still hold.
    if p[P_MASK_SNAP] != cfg[C_MEMBER_MASK] || p[P_THRESHOLD_SNAP] != cfg[C_THRESHOLD] {
        return Err(VaultError::InvalidAccountType.into());
    }
    Ok(())
}

pub fn check_buffer(prop_key: &Pubkey, p: &[u8], buf_key: &Pubkey, owner: &Pubkey, b: &[u8]) -> Result<(), ProgramError> {
    if owner != &crate::ID {
        return Err(VaultError::InvalidAccountOwner.into());
    }
    if key_at(p, P_BUFFER) != buf_key {
        return Err(VaultError::InvalidPda.into());
    }
    let len = rd_u32(p, P_BUF_LEN) as usize;
    if b.len() != BUFFER_HEADER + len || b[B_TYPE] != TYPE_BUFFER || key_at(b, B_PROPOSAL) != prop_key || rd_u32(b, B_LEN) as usize != len {
        return Err(VaultError::InvalidAccountType.into());
    }
    Ok(())
}

/// What a seat carries (C_LEAVES) is not a one-time key but a link: sha256(one-time key || the link that follows).
/// So every key a member will ever sign with was fixed, in order, by the one value they brought when they joined:
/// no proposer, no other member and not even a forged signature can choose a seat's next key.
/// `key` has just signed: the seat moves to `next`, which must be the link that this seat's own link committed to.
pub fn advance_seat(cfg: &mut [u8], slot: usize, key: &[u8; 32], next: &[u8; 32]) -> Result<(), ProgramError> {
    let mut link = [0u8; 64];
    link[..32].copy_from_slice(key);
    link[32..].copy_from_slice(next);
    if &sha256(&link) != key_at(cfg, C_LEAVES + 32 * slot) {
        return Err(VaultError::BadSignature.into());
    }
    // A zero seat means "empty" everywhere else. (A member's last link ends in a value nobody can open, not in zero.)
    if is_zero32(next) {
        return Err(VaultError::LeafNotFresh.into());
    }
    bump_seat_epoch(cfg, slot)?;
    cfg[C_LEAVES + 32 * slot..C_LEAVES + 32 * slot + 32].copy_from_slice(next);
    Ok(())
}

/// Invariant 5 (v4, M42): a seat epoch changes only by +1, checked; the operation fails rather than wrap.
pub fn bump_seat_epoch(cfg: &mut [u8], slot: usize) -> Result<(), ProgramError> {
    let e = rd_u32(cfg, C_SLOT_EPOCH + 4 * slot).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    wr_u32(cfg, C_SLOT_EPOCH + 4 * slot, e);
    Ok(())
}

/// sha256 via the runtime syscall. pinocchio's wrapper emits static syscalls for sBPF v3, where
/// solana-nostd-sha256's `extern "C"` call can't be resolved. Host builds (tests) use the pure-Rust version.
#[cfg(target_os = "solana")]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let vals: [&[u8]; 1] = [data];
    unsafe { pinocchio::syscalls::sol_sha256(vals.as_ptr() as *const u8, 1, out.as_mut_ptr()) };
    out
}
#[cfg(not(target_os = "solana"))]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    solana_nostd_sha256::hash(data)
}

/// sha256 over several slices without copying them together (one syscall; the v5 policy digest, v5.rs).
#[cfg(target_os = "solana")]
pub fn sha256v(vals: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { pinocchio::syscalls::sol_sha256(vals.as_ptr() as *const u8, vals.len() as u64, out.as_mut_ptr()) };
    out
}
#[cfg(not(target_os = "solana"))]
pub fn sha256v(vals: &[&[u8]]) -> [u8; 32] {
    solana_nostd_sha256::hash(&vals.concat())
}

#[cfg(all(feature = "mainnet", feature = "devnet"))]
compile_error!("the mainnet and devnet features exclude each other");
// localtest is the mollusk test build only (devnet cluster byte): never mixed with a deploy feature (audit r2, reviewer).
#[cfg(all(feature = "localtest", any(feature = "mainnet", feature = "devnet")))]
compile_error!("localtest is the local test build only: it excludes mainnet and devnet");
// An on-chain build names what it is for (audit r1, reviewer): a plain `cargo build-sbf` would sign and verify with the
// devnet cluster byte, so a mainnet deploy that forgot `--features mainnet` would take devnet approvals. Host builds (cargo test) need no feature.
#[cfg(all(target_os = "solana", not(any(feature = "mainnet", feature = "devnet", feature = "localtest"))))]
compile_error!("an on-chain build needs --features mainnet, devnet or localtest (the local test build)");
