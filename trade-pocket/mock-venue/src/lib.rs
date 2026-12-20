#![allow(unexpected_cfgs)]
//! Test-only venue for trade-pocket. Never deployed. Accounts (fixed for every mode):
//!   0 token program, 1 pocket input account (w), 2 pocket output account (w), 3 pocket auth (signer, from the
//!   pocket's CPI), 4 venue input vault (w), 5 venue output vault (w, token owner = venue PDA), 6 venue PDA,
//!   7 another account (w, a stranger's token account for the output mint), 8 System program.
//! Data: mode u8, amount_in u64, amount_out u64.
//! Modes: 0 honest swap; 1 pays the output to account 7; 2 honest swap + approve a delegate on the input account;
//! 3 honest swap + hands the output account's ownership to the venue PDA; 4 honest swap + sets a close authority on
//! the output account; 5 empties the input account into the venue and closes it, then pays the output; 6 honest swap
//! + moves amount_in lamports from the pocket auth (auth must be writable) to account 7; 7 pays the output to account 7,
//! closes the (empty) pocket output account, re-creates it at the same address (its keypair signs: accounts 9 fake
//! mint, 10 funder) for a worthless mint owned by the pocket auth, and mints amount_out of that mint into it;
//! 8 SyncNative on the pocket input account, then an honest swap; 9 honest swap, then closes the wrapped-SOL pocket
//! input account (all its lamports to account 7) and re-creates it at the same address (its keypair signs: accounts
//! 9 native mint, 10 funder) as wrapped SOL owned by the pocket auth, funded with its old lamports less `skim`
//! (data bytes 17..25), so under a lower rent minimum its token amount comes back unchanged; 10 calls back into the
//! program at account 9 with data bytes 17.. and accounts 10.. (writable and signer flags as received), then an honest
//! swap.
use pinocchio::{
    cpi::{invoke_signed_with_slice, Seed, Signer},
    entrypoint,
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    AccountView, Address, ProgramResult,
};

entrypoint!(process_instruction);

fn tok(token: &AccountView, data: &[u8], accs: &[(&AccountView, bool, bool)], signer: &[Signer]) -> ProgramResult {
    let metas: Vec<InstructionAccount> = accs.iter().map(|(a, w, s)| InstructionAccount::new(a.address(), *w, *s)).collect();
    let infos: Vec<&AccountView> = accs.iter().map(|(a, _, _)| *a).collect();
    invoke_signed_with_slice(&InstructionView { program_id: token.address(), accounts: &metas, data }, &infos, signer)
}
fn transfer(token: &AccountView, from: &AccountView, to: &AccountView, auth: &AccountView, amount: u64, signer: &[Signer]) -> ProgramResult {
    let mut d = [3u8; 9];
    d[1..].copy_from_slice(&amount.to_le_bytes());
    tok(token, &d, &[(from, true, false), (to, true, false), (auth, false, true)], signer)
}
fn set_authority(token: &AccountView, acc: &AccountView, auth: &AccountView, kind: u8, new: &Address) -> ProgramResult {
    let mut d = [0u8; 35];
    d[0] = 6;
    d[1] = kind;
    d[2] = 1;
    d[3..].copy_from_slice(new.as_array());
    tok(token, &d, &[(acc, true, false), (auth, false, true)], &[])
}

fn process_instruction(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [token, p_in, p_out, p_auth, v_in, v_out, v_pda, other, system, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != 17 && !(data.first() == Some(&9) && data.len() == 25) && !(data.first() == Some(&10) && data.len() > 17) {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mode = data[0];
    let amount_in = u64::from_le_bytes(data[1..9].try_into().unwrap());
    let amount_out = u64::from_le_bytes(data[9..17].try_into().unwrap());
    let (pda, bump) = Address::find_program_address(&[b"venue"], program_id);
    if v_pda.address() != &pda {
        return Err(ProgramError::InvalidSeeds);
    }
    let b = [bump];
    let seeds = [Seed::from(b"venue"), Seed::from(&b)];
    let venue_signs = [Signer::from(&seeds)];

    if mode == 10 {
        let [target, inner @ ..] = &accounts[9..] else { return Err(ProgramError::NotEnoughAccountKeys) };
        let metas: Vec<InstructionAccount> =
            inner.iter().map(|a| InstructionAccount::new(a.address(), a.is_writable(), a.is_signer())).collect();
        let infos: Vec<&AccountView> = inner.iter().collect();
        invoke_signed_with_slice(&InstructionView { program_id: target.address(), accounts: &metas, data: &data[17..] }, &infos, &[])?;
    }
    if mode == 8 {
        tok(token, &[17u8], &[(p_in, true, false)], &[])?; // SyncNative
    }
    transfer(token, p_in, v_in, p_auth, amount_in, &[])?;
    if mode == 5 {
        let d = [9u8]; // CloseAccount: rent lamports go to account 7
        tok(token, &d, &[(p_in, true, false), (other, true, false), (p_auth, false, true)], &[])?;
    }
    let dest = if mode == 1 || mode == 7 { other } else { p_out };
    transfer(token, v_out, dest, v_pda, amount_out, &venue_signs)?;
    match mode {
        0 | 1 | 5 | 8 | 10 => Ok(()),
        9 => {
            let [native_mint, funder, ..] = &accounts[9..] else { return Err(ProgramError::NotEnoughAccountKeys) };
            let skim = u64::from_le_bytes(data[17..25].try_into().unwrap());
            let lamports = p_in.lamports() - skim;
            tok(token, &[9u8], &[(p_in, true, false), (other, true, false), (p_auth, false, true)], &[])?;
            let mut c = [0u8; 52]; // System CreateAccount: 165 bytes, owned by the token program
            c[4..12].copy_from_slice(&lamports.to_le_bytes());
            c[12..20].copy_from_slice(&165u64.to_le_bytes());
            c[20..52].copy_from_slice(token.address().as_array());
            let metas = [InstructionAccount::writable_signer(funder.address()), InstructionAccount::writable_signer(p_in.address())];
            invoke_signed_with_slice(&InstructionView { program_id: system.address(), accounts: &metas, data: &c }, &[funder, p_in], &[])?;
            let mut init = [0u8; 33]; // InitializeAccount3, owner = pocket auth
            init[0] = 18;
            init[1..].copy_from_slice(p_auth.address().as_array());
            tok(token, &init, &[(p_in, true, false), (native_mint, false, false)], &[])
        }
        6 => {
            let mut d = [0u8; 12]; // System Transfer
            d[0] = 2;
            d[4..].copy_from_slice(&amount_in.to_le_bytes());
            let metas = [InstructionAccount::writable_signer(p_auth.address()), InstructionAccount::writable(other.address())];
            invoke_signed_with_slice(&InstructionView { program_id: system.address(), accounts: &metas, data: &d }, &[p_auth, other], &[])
        }
        2 => {
            let mut d = [4u8; 9]; // Approve
            d[1..].copy_from_slice(&1u64.to_le_bytes());
            tok(token, &d, &[(p_in, true, false), (v_pda, false, false), (p_auth, false, true)], &[])
        }
        7 => {
            let [fake_mint, funder, ..] = &accounts[9..] else { return Err(ProgramError::NotEnoughAccountKeys) };
            tok(token, &[9u8], &[(p_out, true, false), (other, true, false), (p_auth, false, true)], &[])?;
            let mut c = [0u8; 52]; // System CreateAccount: 165 bytes, owned by the token program
            c[4..12].copy_from_slice(&2_039_280u64.to_le_bytes());
            c[12..20].copy_from_slice(&165u64.to_le_bytes());
            c[20..52].copy_from_slice(token.address().as_array());
            let metas = [InstructionAccount::writable_signer(funder.address()), InstructionAccount::writable_signer(p_out.address())];
            invoke_signed_with_slice(&InstructionView { program_id: system.address(), accounts: &metas, data: &c }, &[funder, p_out], &[])?;
            let mut init = [0u8; 33]; // InitializeAccount3, owner = pocket auth
            init[0] = 18;
            init[1..].copy_from_slice(p_auth.address().as_array());
            tok(token, &init, &[(p_out, true, false), (fake_mint, false, false)], &[])?;
            let mut mint = [7u8; 9]; // MintTo
            mint[1..].copy_from_slice(&amount_out.to_le_bytes());
            tok(token, &mint, &[(fake_mint, true, false), (p_out, true, false), (v_pda, false, true)], &venue_signs)
        }
        3 => set_authority(token, p_out, p_auth, 2, v_pda.address()), // AccountOwner
        4 => set_authority(token, p_out, p_auth, 3, v_pda.address()), // CloseAccount authority
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
