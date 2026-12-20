//! Freeze 2 V1 (DESIGN §9, PJ-5 Option A): the pure decisions the upgrade-key hatch rests on, pinned by
//! exhaustive small-domain tables (tests below) and read by the Lean V6 model.

use crate::compat::Pubkey;
use crate::error::VaultError;
use crate::state::{MIN_EXEC_WINDOW_SECS, OWN_PROGRAM_DATA};
use pinocchio::error::ProgramError;

/// Rule P11 with V1-a, for one loader instruction of exact shape `shape` (`loader_shape`: Some(3) Upgrade,
/// Some(4) SetAuthority to a live vault, Some(7) SetAuthorityChecked, None anything else) whose ProgramData is
/// `programdata`:
/// - tag 7 (to a signing key) or tag 4 (to a live layout-5 vault, V7 r4 DESIGN-HANDOVER-SIMPLE.md) on any ProgramData
///   except V6's own passes on ANY v5 vault (`v5`: the config is layout 5; the universal hatch). A legacy v4 config
///   keeps the old rule (governance only): its Finalize has no 24 h floor and no veto, so a v4 vault migrates first
///   (reviewer F5);
/// - tag 3, and tags 4 and 7 on V6's own ProgramData, pass only for the governance vault, at any lock (V7, owner 12-10)
///   (`governance`);
/// - every other loader instruction is refused.
pub fn tag7_allowed(shape: Option<u32>, programdata: Option<&Pubkey>, governance: bool, v5: bool) -> bool {
    match shape {
        Some(4) | Some(7) if v5 && programdata.is_some_and(|k| k != &OWN_PROGRAM_DATA) => true,
        Some(3) | Some(4) | Some(7) => governance,
        _ => false,
    }
}

/// V1-a: is this the universal hatch (tag 7, or tag 4 to a live vault, on a ProgramData that is not V6's own, on a v5
/// config)? Exempt from the allowlist (P10).
pub fn is_hatch(shape: Option<u32>, programdata: Option<&Pubkey>, v5: bool) -> bool {
    v5 && matches!(shape, Some(4) | Some(7)) && programdata.is_some_and(|k| k != &OWN_PROGRAM_DATA)
}

/// V1-b (replaces `auth_min_lock`'s inline clock read, C-05): the proposal's lock raised to `floor` at Finalize.
/// A lock already at or above the floor stays; otherwise the validity must still cover the floor plus the execute
/// window (BadValidity).
pub fn auth_lock(cur_lock: u32, valid_until: i64, now: i64, floor: u32) -> Result<u32, ProgramError> {
    if cur_lock >= floor {
        return Ok(cur_lock);
    }
    let need = now.checked_add(floor as i64).and_then(|t| t.checked_add(MIN_EXEC_WINDOW_SECS)).ok_or(ProgramError::ArithmeticOverflow)?;
    if valid_until < need {
        return Err(VaultError::BadValidity.into());
    }
    Ok(floor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_tag7_allowed_table() {
        let other = [7u8; 32];
        for shape in [None, Some(0), Some(3), Some(4), Some(5), Some(7), Some(9)] {
            for pd in [None, Some(&other), Some(&OWN_PROGRAM_DATA)] {
                for gov in [false, true] {
                    for v5 in [false, true] {
                        let want = match (shape, pd) {
                            (Some(4) | Some(7), Some(k)) if v5 && *k != OWN_PROGRAM_DATA => true,
                            (Some(3), _) | (Some(4), _) | (Some(7), _) => gov,
                            _ => false,
                        };
                        assert_eq!(tag7_allowed(shape, pd, gov, v5), want, "{shape:?} {pd:?} {gov} {v5}");
                        assert_eq!(is_hatch(shape, pd, v5), v5 && (shape == Some(7) || shape == Some(4)) && pd == Some(&other));
                    }
                }
            }
        }
    }

    /// `v1-auth-lock-pure`: every (lock, validity, now, floor) on a small domain, against the rule written out.
    #[test]
    fn v1_auth_lock_pure() {
        let w = MIN_EXEC_WINDOW_SECS;
        let vals_u = [0u32, 1, 3_600, 86_399, 86_400, 86_401, 604_800];
        let nows = [0i64, 1_000, 1_700_000_000];
        for &cur in &vals_u {
            for &floor in &vals_u {
                for &now in &nows {
                    for dv in [-1i64, 0, 1] {
                        let vu = now + floor as i64 + w + dv;
                        let got = auth_lock(cur, vu, now, floor);
                        if cur >= floor {
                            assert_eq!(got, Ok(cur));
                        } else if dv < 0 {
                            assert_eq!(got, Err(VaultError::BadValidity.into()), "{cur} {floor} {now} {dv}");
                        } else {
                            assert_eq!(got, Ok(floor));
                        }
                    }
                }
            }
        }
        assert_eq!(auth_lock(0, i64::MAX, i64::MAX, 1), Err(ProgramError::ArithmeticOverflow));
    }
}

/// V1-d (reviewer F3, C-08): run only by `build-mainnet.sh`, under `--features mainnet`. GOV-POINTER.md: no governance
/// address is compiled in any more; the build must sign with the mainnet cluster byte, and the two addresses the
/// governance rules rest on (this program's ProgramData, the governance pointer) are re-derived from crate::ID.
#[cfg(all(test, feature = "mainnet"))]
mod release {
    use crate::state::{CLUSTER, GOV_POINTER, GOV_SEED, OWN_PROGRAM_DATA};

    #[test]
    fn release_guard() {
        assert_eq!(CLUSTER, 1, "release guard: cluster byte");
        // reviewer R2: the self-ProgramData rule (tag 7 and tag 3 on V6's own key are governance-only) rests on this
        // constant, so the release build re-derives it from crate::ID.
        let pd = solana_pubkey::Pubkey::find_program_address(&[&crate::ID[..]], &solana_sdk_ids::bpf_loader_upgradeable::id()).0;
        assert_eq!(OWN_PROGRAM_DATA, pd.to_bytes(), "release guard: OWN_PROGRAM_DATA is not the ProgramData of crate::ID");
        let ptr = solana_pubkey::Pubkey::find_program_address(&[GOV_SEED], &solana_pubkey::Pubkey::new_from_array(crate::ID)).0;
        assert_eq!(GOV_POINTER, ptr.to_bytes(), "release guard: GOV_POINTER is not the governance pointer PDA of crate::ID");
    }
}
