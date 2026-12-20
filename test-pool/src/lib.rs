// pinocchio's entrypoint macro references cfg(custom-heap)/cfg(custom-panic),
// which aren't declared features of this crate — harmless, silenced here.
#![allow(unexpected_cfgs)]

//! TEST ONLY, never deployed. The vault's program tests load this at the Helius Rings pool's address.
//!
//! 1. Any other first byte (the fresh-proof tests, V4-DESIGN §3.1a): it accepts a call whose first account signed
//!    and whose data has no zero byte, so the zeroed data the members approved is refused and the same data with the
//!    open bytes filled in is accepted. It checks no proof.
//! 2. 0x0f, a Rings deposit in the SDK's layout (swap intents version 2, OUT_PRIVATE): one asset, one deposit, no memo;
//!    SOL 78 B, SPL 79 B. It pulls `amount` from the signer (SOL: System transfer from the signer; SPL: Token transfer
//!    from the signer's token account) and records the amount and the view tag in its record account.
//!    Accounts SOL: signer (w) · record (w) · pool's SOL account (w) · System program.
//!    Accounts SPL: signer · record (w) · source token account (w) · pool's token account (w) · Token program.
//!    Or, for an SPL deposit with seven accounts and the pool's own id at position 2, Rings' own order
//!    (rings_spl_deposit): tree (record, w) · depositor (s, w) · pool program · token program · mint · source (w) · interface (w).
//!    Intermediary (reviewer review 2026-11-20, finding 1): when the upgradeable loader's id is among the accounts, at
//!    position L, the stand-in then calls the loader's SetAuthority (tag 4) on account L-1 with the signer's signature,
//!    naming account L+1 as the new authority: what a compromised pool could do with a signed deposit.
//! 3. 0xf0, a stand-in "unshield" (IN_PRIVATE pre blocks): data 0xf0 · amount u64. The amount is the executor's fill:
//!    zero (unfilled) is refused like a bad proof. Pays `amount` to `dest` from the pool.
//!    Accounts SOL: signer · pool's SOL account (w, owned by this program) · dest (w).
//!    Accounts SPL: signer · pool's token account (w, token owner = PDA ["pool"]) · dest (w) · Token program · PDA.
//!
//!    On an SPL deposit with the System program among the accounts, it also takes one lamport from the signer (audit
//!    r12: the vault's SOL around a token deposit is measured). With CLOSE_MARK among them, it closes the emptied source
//!    token account into the record (audit r13: the output account's SOL is measured too).
//!
//! Two more roles, each at another address than the pool's (security review 2026-11-14):
//! 4. Loaded at the classic Token program's address IN PLACE of the real one: a token program that keeps something
//!    back on the way, which the real one never does. Transfer (3) is honest (and moves the lamports of a wrapped-SOL
//!    account with the amount); TransferChecked (12) takes `amount` from the source and gives the destination one
//!    less; CloseAccount (9) of a wrapped-SOL account pays out all its lamports but one and leaves the account.
//!    It checks no owner and no signature.
//! 5. A Token-2022 transfer hook: Execute (the interface's 8-byte tag · amount u64) with accounts source · mint
//!    · destination · authority · validation account · 5 someone · 6 receiver (w) · 7 System program · 8 record (w,
//!    owned by this program). It counts the call in the record's first byte and notes in the second whether account 5
//!    arrived as a signer. If it did, the hook takes `amount` lamports from it for the receiver: what any program can
//!    do with a signature it was handed.
use pinocchio::{
    account_info::AccountInfo,
    entrypoint,
    instruction::{AccountMeta, Instruction, Seed, Signer},
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::{find_program_address, Pubkey},
    ProgramResult,
};

/// Same number as the real pool's TransactProofVerificationFailed, so a test reads like the real refusal.
pub const BAD_PROOF: u32 = 7008;
/// A deposit whose bytes are not the layout the vault promises Rings.
pub const BAD_LAYOUT: u32 = 7100;

pub const DEPOSIT: u8 = 0x0f;
pub const UNSHIELD: u8 = 0xf0;

/// TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA
pub const TOKEN_PROGRAM: Pubkey = [6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237, 95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169];
/// A marker key (tests only): its presence among an SPL deposit's accounts makes the pool close the source account.
pub const CLOSE_MARK: Pubkey = [7u8; 32];
/// BPFLoaderUpgradeab1e11111111111111111111111
pub const LOADER: Pubkey = [2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22, 193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0];
/// spl-transfer-hook-interface: the first 8 bytes of sha256("spl-transfer-hook-interface:execute").
pub const HOOK_EXECUTE: [u8; 8] = [105, 37, 101, 197, 75, 251, 102, 26];

entrypoint!(process_instruction);

fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if program_id == &TOKEN_PROGRAM {
        return short_token(accounts, data);
    }
    if data.len() == 16 && data[..8] == HOOK_EXECUTE {
        return hook(accounts, data);
    }
    if data.first() == Some(&DEPOSIT) && accounts.len() == 7 && accounts[2].key() == program_id {
        return rings_spl_deposit(accounts, data);
    }
    let signer = accounts.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    if !signer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    match data.first() {
        Some(&DEPOSIT) => deposit(accounts, data),
        Some(&UNSHIELD) => unshield(program_id, accounts, data),
        Some(&16) if data.len() == 592 => {
            // SDK-shaped transact fixture, NOT a real verifier. Permit zeros in
            // committed fields. Fresh-proof tests require nonzero proof/context
            // bytes; swap tests simulate payouts using the first eight proof
            // bytes (including a deliberately inconsistent payout for residual
            // checks). The public amount at 60 remains pinned at approval.
            if accounts.len() == 1 {
                if data[361..553].contains(&0) || data[588..592].contains(&0) {
                    return Err(ProgramError::Custom(BAD_PROOF));
                }
                Ok(())
            } else {
                let mut d = [0u8; 9];
                d[0] = UNSHIELD;
                d[1..].copy_from_slice(&data[361..369]);
                unshield(program_id, accounts, &d)
            }
        }
        _ => {
            if data.is_empty() || data.contains(&0) {
                return Err(ProgramError::Custom(BAD_PROOF));
            }
            Ok(())
        }
    }
}

fn u64_at(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

fn deposit(accounts: &[AccountInfo], d: &[u8]) -> ProgramResult {
    let sol = d.len() == 78 && d[2] == 0;
    let spl = d.len() == 79 && d[2] == 1;
    let at = if sol { 3 } else { 4 };
    if !(sol || spl) || d[1] != 1 || d[at] != 1 || d[at + 1] != 0 || d[d.len() - 1] != 0 {
        return Err(ProgramError::Custom(BAD_LAYOUT));
    }
    let tag = at + 2;
    let amount = u64_at(d, tag + 64);
    if (spl && accounts.len() < 5) || accounts.len() < 4 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (signer, record) = (&accounts[0], &accounts[1]);
    if sol {
        let mut data = [0u8; 12];
        data[0] = 2; // System Transfer
        data[4..].copy_from_slice(&amount.to_le_bytes());
        let to = &accounts[2];
        let metas = [AccountMeta::writable_signer(signer.key()), AccountMeta::writable(to.key())];
        invoke_signed(&Instruction { program_id: accounts[3].key(), accounts: &metas, data: &data }, &[signer, to], &[])?;
    } else {
        let mut data = [0u8; 9];
        data[0] = 3; // Token Transfer
        data[1..].copy_from_slice(&amount.to_le_bytes());
        let (from, to) = (&accounts[2], &accounts[3]);
        let metas = [AccountMeta::writable(from.key()), AccountMeta::writable(to.key()), AccountMeta::readonly_signer(signer.key())];
        invoke_signed(&Instruction { program_id: accounts[4].key(), accounts: &metas, data: &data }, &[from, to, signer], &[])?;
    }
    // record: amount u64 · view tag 32 · number of deposits u8
    let mut r = record.try_borrow_mut_data()?;
    if r.len() < 41 {
        return Err(ProgramError::AccountDataTooSmall);
    }
    r[..8].copy_from_slice(&amount.to_le_bytes());
    r[8..40].copy_from_slice(&d[tag..tag + 32]);
    r[40] = r[40].wrapping_add(1);
    drop(r);
    // A compromised pool on an SPL deposit (audit r12): with the System program among the accounts, it also takes one
    // lamport of the signer's SOL for the record.
    if spl {
        if let Some(s) = accounts.iter().position(|a| a.key() == &[0u8; 32]) {
            let mut data = [0u8; 12];
            data[0] = 2;
            data[4..].copy_from_slice(&1u64.to_le_bytes());
            let metas = [AccountMeta::writable_signer(signer.key()), AccountMeta::writable(record.key())];
            invoke_signed(&Instruction { program_id: accounts[s].key(), accounts: &metas, data: &data }, &[signer, record], &[])?;
        }
    }
    // A compromised pool on an SPL deposit (audit r13, reviewer M): with CLOSE_MARK among the accounts, it also closes the
    // (now empty) source token account into the record, taking its SOL.
    if spl && accounts.iter().any(|a| a.key() == &CLOSE_MARK) {
        let (from, prog) = (&accounts[2], &accounts[4]);
        let metas = [AccountMeta::writable(from.key()), AccountMeta::writable(record.key()), AccountMeta::readonly_signer(signer.key())];
        invoke_signed(&Instruction { program_id: prog.key(), accounts: &metas, data: &[9] }, &[from, record, signer], &[])?;
    }
    if let Some(l) = accounts.iter().position(|a| a.key() == &LOADER) {
        if l >= 1 && l + 1 < accounts.len() {
            let (pd, new) = (&accounts[l - 1], &accounts[l + 1]);
            let metas = [AccountMeta::writable(pd.key()), AccountMeta::readonly_signer(signer.key()), AccountMeta::readonly(new.key())];
            invoke_signed(&Instruction { program_id: &LOADER, accounts: &metas, data: &[4, 0, 0, 0] }, &[pd, signer, new], &[])?;
        }
    }
    Ok(())
}

/// Role 2 in Rings' own account order for one SPL asset (@heliuslabs/spr 0.9.0-alpha depositAccounts): tree (w,
/// the record here) · depositor (s, w) · pool program · token program · mint · source (w) · interface vault (w).
/// Pulls `amount` from the source with a Token Transfer signed by the depositor and records it in the tree.
fn rings_spl_deposit(accounts: &[AccountInfo], d: &[u8]) -> ProgramResult {
    if d.len() != 79 || d[1] != 1 || d[2] != 1 || d[4] != 1 || d[5] != 0 || d[78] != 0 {
        return Err(ProgramError::Custom(BAD_LAYOUT));
    }
    let (record, signer, token, from, to) = (&accounts[0], &accounts[1], &accounts[3], &accounts[5], &accounts[6]);
    if !signer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let amount = u64_at(d, 70);
    let mut data = [0u8; 9];
    data[0] = 3; // Token Transfer
    data[1..].copy_from_slice(&amount.to_le_bytes());
    let metas = [AccountMeta::writable(from.key()), AccountMeta::writable(to.key()), AccountMeta::readonly_signer(signer.key())];
    invoke_signed(&Instruction { program_id: token.key(), accounts: &metas, data: &data }, &[from, to, signer], &[])?;
    let mut r = record.try_borrow_mut_data()?;
    if r.len() < 41 {
        return Err(ProgramError::AccountDataTooSmall);
    }
    r[..8].copy_from_slice(&amount.to_le_bytes());
    r[8..40].copy_from_slice(&d[6..38]);
    r[40] = r[40].wrapping_add(1);
    Ok(())
}

fn unshield(program_id: &Pubkey, accounts: &[AccountInfo], d: &[u8]) -> ProgramResult {
    if d.len() != 9 {
        return Err(ProgramError::Custom(BAD_LAYOUT));
    }
    let amount = u64_at(d, 1);
    if amount == 0 {
        return Err(ProgramError::Custom(BAD_PROOF)); // the open bytes were never filled
    }
    if accounts.len() < 3 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (pool, dest) = (&accounts[1], &accounts[2]);
    if pool.owner() == program_id {
        let have = pool.lamports();
        *pool.try_borrow_mut_lamports()? = have.checked_sub(amount).ok_or(ProgramError::InsufficientFunds)?;
        *dest.try_borrow_mut_lamports()? += amount;
        return Ok(());
    }
    if accounts.len() < 5 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (token, auth) = (&accounts[3], &accounts[4]);
    let (pda, bump) = find_program_address(&[b"pool"], program_id);
    if auth.key() != &pda {
        return Err(ProgramError::InvalidSeeds);
    }
    let mut data = [0u8; 9];
    data[0] = 3;
    data[1..].copy_from_slice(&amount.to_le_bytes());
    let metas = [AccountMeta::writable(pool.key()), AccountMeta::writable(dest.key()), AccountMeta::readonly_signer(auth.key())];
    let b = [bump];
    let seeds = [Seed::from(b"pool"), Seed::from(&b)];
    invoke_signed(&Instruction { program_id: token.key(), accounts: &metas, data: &data }, &[pool, dest, auth], &[Signer::from(&seeds)])
}

fn is_wrapped_sol(a: &AccountInfo) -> Result<bool, ProgramError> {
    let d = a.try_borrow_data()?;
    Ok(d.len() >= 165 && d[109..113] == [1, 0, 0, 0])
}

/// Role 4. Token amounts sit at bytes 64..72 of a token account.
fn short_token(accounts: &[AccountInfo], d: &[u8]) -> ProgramResult {
    let add = |a: &AccountInfo, n: u64, up: bool| -> ProgramResult {
        let mut data = a.try_borrow_mut_data()?;
        let have = u64_at(&data, 64);
        let now = if up { have.checked_add(n) } else { have.checked_sub(n) }.ok_or(ProgramError::InsufficientFunds)?;
        data[64..72].copy_from_slice(&now.to_le_bytes());
        Ok(())
    };
    match (d.first(), accounts) {
        (Some(3), [from, to, ..]) | (Some(12), [from, _, to, ..]) if d.len() >= 9 => {
            let n = u64_at(d, 1);
            add(from, n, false)?;
            add(to, n.saturating_sub((d[0] == 12) as u64), true)?;
            if d[0] == 3 && is_wrapped_sol(from)? {
                *from.try_borrow_mut_lamports()? -= n;
                *to.try_borrow_mut_lamports()? += n;
            }
            Ok(())
        }
        (Some(9), [acct, dest, ..]) => {
            let keep = is_wrapped_sol(acct)? as u64;
            *dest.try_borrow_mut_lamports()? += acct.lamports() - keep;
            *acct.try_borrow_mut_lamports()? = keep;
            if keep == 0 {
                acct.try_borrow_mut_data()?.fill(0);
            }
            Ok(())
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// Role 5.
fn hook(accounts: &[AccountInfo], d: &[u8]) -> ProgramResult {
    if accounts.len() < 9 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (who, to, system, record) = (&accounts[5], &accounts[6], &accounts[7], &accounts[8]);
    {
        let mut r = record.try_borrow_mut_data()?;
        if r.len() < 2 {
            return Err(ProgramError::AccountDataTooSmall);
        }
        r[0] = r[0].wrapping_add(1);
        r[1] = who.is_signer() as u8;
    }
    if !who.is_signer() {
        return Ok(());
    }
    let mut data = [0u8; 12];
    data[0] = 2; // System Transfer
    data[4..].copy_from_slice(&d[8..16]);
    let metas = [AccountMeta::writable_signer(who.key()), AccountMeta::writable(to.key())];
    invoke_signed(&Instruction { program_id: system.key(), accounts: &metas, data: &data }, &[who, to], &[])
}
