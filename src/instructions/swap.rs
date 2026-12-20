//! ExecuteIntent (18): run an approved swap intent with a route chosen NOW ("approve an intent, not a
//! quote"). Permissionless; the program enforces the members' terms:
//!   1. only `amount_in` leaves the vault, into an escrow token account owned by a per-intent swap authority PDA
//!      [config, nonce, "swap"] — the router never sees the vault or any other vault account;
//!   2. the executor's route instructions run signed by that swap authority, and only call the intent's routers;
//!   3. the escrow must have gained ≥ max(min_out, executor's tighter exec_min_out) of `out_mint`, or everything reverts;
//!   4. all output and any unspent input go back to the vault's own token accounts; the escrows are closed.
//! Same order as ExecuteExec (I9): checks → release lock → CPIs → post-checks → close.
//!
//! Accounts: 0 config (w) · 1 proposal (w) · 2 buffer (w) · 3 vault · 4 rent_recipient = proposer (w) · 5 swap_authority
//! · 6 vault_in (w) · 7 vault_out (w) · 8 escrow_in (w) · 9 escrow_out (w) · 10 in_mint · 11 out_mint · 12 in_token_program
//! · 13 out_token_program · 14.. route accounts (programs + accounts the route instructions use)
//! Data: nonce u64 · exec_min_out u64 · n_ix u8 · per ix: prog u8 (index into route accounts) · n_acc u8 · acc idx[n_acc] · len u32 · data
//!
//! Version 2 intents (intent.rs): one proposal = one swap, native SOL on either side. The Rings private sides are retired.
//! Accounts: the 14 fixed · route accounts. IN_NATIVE: account 6 IS the vault (escrow_in a wrapped-SOL account of the
//! swap authority); OUT_NATIVE: account 7 IS the vault. The vault must then be writable. The System program must be in
//! the account list when a native side is closed.
//! Data: nonce u64 · exec_min_out u64 · fill_len u16 · route as above. fill_len must be 0: a v2 intent carries no fill.
//! Order: checks + lock release → fund the escrow → route → minimum → everything back to the vault (native escrows
//! closed to the vault, their rent paid on to the proposer) → post-checks → close.
use crate::compat::{AccountInfoExt, find_program_address, sol_log_data};
use pinocchio::{
    AccountView as AccountInfo,
    instruction::{InstructionAccount as AccountMeta, InstructionView as Instruction},
    cpi::{Seed, Signer},
    cpi::invoke_signed_with_slice as slice_invoke_signed,
    error::ProgramError,
    ProgramResult,
};
use pinocchio_system::instructions::Transfer;

use crate::{
    error::VaultError,
    instructions::execute::{post_check, ready, snapshot},
    intent::{check_mint_2022, Intent, FIXED_ACCOUNTS, IN_NATIVE, OUT_NATIVE, SWAP_SEED},
    state::*,
    util::{close_to, now},
    v5::*,
};
use crate::instructions::execute5::{charge_agents, counted_exec};

const MAX_ROUTE_IX: usize = 8;

fn token_amount(a: &AccountInfo) -> Result<u64, ProgramError> {
    let d = a.try_borrow()?;
    if d.len() < 165 {
        return Err(VaultError::BadIntent.into());
    }
    Ok(rd_u64(&d, 64))
}

/// A token account of `mint`, owned (token-owner field) by `owner`, held by `prog`, with no delegate or close authority.
fn check_token_account(a: &AccountInfo, prog: &[u8; 32], mint: &[u8; 32], owner: &[u8; 32]) -> ProgramResult {
    if a.owner_bytes() != prog {
        return Err(VaultError::BadIntent.into());
    }
    let d = a.try_borrow()?;
    let is_acct = d.len() == 165 || (d.len() > 165 && d[165] == 2);
    if !is_acct || key_at(&d, 0) != mint || key_at(&d, 32) != owner || rd_u32(&d, 72) != 0 || rd_u32(&d, 129) != 0 {
        return Err(VaultError::BadIntent.into());
    }
    Ok(())
}

fn transfer_checked(prog: &AccountInfo, from: &AccountInfo, mint: &AccountInfo, to: &AccountInfo, auth: &AccountInfo,
                    amount: u64, signer: &[Signer]) -> ProgramResult {
    let decimals = { mint.try_borrow()?.get(44).copied().ok_or(VaultError::BadIntent)? };
    let mut data = [0u8; 10];
    data[0] = 12; // TransferChecked
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;
    let metas = [AccountMeta::writable(from.address()), AccountMeta::readonly(mint.address()), AccountMeta::writable(to.address()), AccountMeta::readonly_signer(auth.address())];
    slice_invoke_signed(&Instruction { program_id: prog.address(), accounts: &metas, data: &data }, &[from, mint, to, auth], signer)
}

/// The rent reserve of a wrapped-SOL token account (is_native = Some(reserve), bytes 109..121). Refuses any other account.
fn native_reserve(a: &AccountInfo) -> Result<u64, ProgramError> {
    let d = a.try_borrow()?;
    if d.len() < 165 || rd_u32(&d, 109) != 1 {
        return Err(VaultError::BadIntent.into());
    }
    Ok(rd_u64(&d, 113))
}

/// What a wrapped-SOL escrow holds above its rent: (that, the rent).
fn native_held(a: &AccountInfo) -> Result<(u64, u64), ProgramError> {
    let reserve = native_reserve(a)?;
    Ok((a.lamports().checked_sub(reserve).ok_or(VaultError::BadIntent)?, reserve))
}

fn sync_native(prog: &AccountInfo, acct: &AccountInfo) -> ProgramResult {
    let metas = [AccountMeta::writable(acct.address())];
    slice_invoke_signed(&Instruction { program_id: prog.address(), accounts: &metas, data: &[17] }, &[acct], &[])
}

/// The vault's public balance of one side: lamports when native, else its token account's amount.
fn public_balance(native: bool, a: &AccountInfo) -> Result<u64, ProgramError> {
    if native { Ok(a.lamports()) } else { token_amount(a) }
}

/// The members' minimum is measured on the escrow; this measures the step after it. `before`: the vault's public
/// balance of the output just before the one CPI that forwards `sent` to it. It must have risen by all of it: a
/// token program that keeps part back on the way (a fee, a hook) would otherwise leave the vault below the minimum.
fn forwarded(native: bool, vault_out: &AccountInfo, before: u64, sent: u64) -> ProgramResult {
    if public_balance(native, vault_out)?.checked_sub(before).map_or(true, |rise| rise < sent) {
        return Err(VaultError::OutputShort.into());
    }
    Ok(())
}

fn close_token(prog: &AccountInfo, acct: &AccountInfo, dest: &AccountInfo, auth: &AccountInfo, signer: &[Signer]) -> ProgramResult {
    let metas = [AccountMeta::writable(acct.address()), AccountMeta::writable(dest.address()), AccountMeta::readonly_signer(auth.address())];
    slice_invoke_signed(&Instruction { program_id: prog.address(), accounts: &metas, data: &[9] }, &[acct, dest, auth], signer)
}

pub fn process(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    run(data, accounts, false)
}

/// ExecuteIntent5 (29), ONE-PUSH-DESIGN-v4.md 1.8, 1.12, 2.1: the same swap on a layout-5 vault. Differences, all in
/// the checks before any CPI: v5 config and proposal (epoch), the queue head only (head and head_since move, the
/// proposer entry's open counter is released), and the counted set: H humans always; with fewer than M humans the
/// agents of B(p) are chosen and charged amount_in of in_mint (out_mint must be in their scope too). Accounts and
/// data as tag 18. The counted-set charge is the shared code below.
pub fn process5(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    run(data, accounts, true)
}

fn run(data: &[u8], accounts: &[AccountInfo], v5: bool) -> ProgramResult {
    if accounts.len() < 14 || data.len() < 17 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let [config, proposal, buffer, vault_ai, recipient, swap_auth, vault_in, vault_out, escrow_in, escrow_out, in_mint, out_mint, in_prog, out_prog] =
        <&[AccountInfo; 14]>::try_from(&accounts[..14]).unwrap();
    let nonce = rd_u64(data, 0);
    let exec_min_out = rd_u64(data, 8);
    let t = now()?;
    let nonce_le = nonce.to_le_bytes();

    let buf = buffer.try_borrow()?;
    let (vault, vault_bump, amount_in, min_out, swap_bump, route_at) = {
        let mut cfg = config.try_borrow_mut()?;
        let p = proposal.try_borrow()?;
        if v5 {
            check_config5(config.owner_bytes(), &cfg)?;
            check_proposal5(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
        } else {
            check_config(config.address().as_array(), config.owner_bytes(), &cfg)?;
            check_proposal(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
        }
        check_buffer(proposal.address().as_array(), &p, buffer.address().as_array(), buffer.owner_bytes(), &buf)?;
        ready(&cfg, &p, KIND_INTENT, nonce, recipient, t)?;
        let it = Intent::parse(&buf[BUFFER_HEADER..])?;
        if v5 {
            queue5(&mut cfg, &p, &it, nonce, t)?;
        }
        let vault = *key_at(&cfg, C_VAULT);
        if vault_ai.address().as_array() != &vault {
            return Err(VaultError::InvalidPda.into());
        }
        let (sa, swap_bump) = find_program_address(&[config.address().as_array(), &nonce_le, SWAP_SEED], &crate::ID);
        if swap_auth.address().as_array() != &sa || swap_auth.owner_bytes() != &SYSTEM_PROGRAM || swap_auth.data_len() != 0 {
            return Err(VaultError::InvalidPda.into());
        }
        if in_mint.address().as_array() != it.in_mint() || out_mint.address().as_array() != it.out_mint() || in_prog.address().as_array() != it.in_token_program()
            || out_prog.address().as_array() != it.out_token_program() || in_mint.owner_bytes() != in_prog.address().as_array() || out_mint.owner_bytes() != out_prog.address().as_array() {
            return Err(VaultError::BadIntent.into());
        }
        // A Token-2022 side (version 2 only; Finalize refuses it for version 1): the mint's extensions, read now.
        // Only metadata and group data (allowed, inert) can be added to a live mint, and here only the swap authority signs (the
        // route gets no other signature), so a mint field can change mid-swap only if the issuer made this swap's
        // authority its authority, and then a hook or a pause set makes the forwarding transfers fail (all reverts).
        for (m, p, output) in [(in_mint, in_prog, false), (out_mint, out_prog, true)] {
            if p.address().as_array() == &TOKEN_2022_PROGRAM {
                check_mint_2022(&m.try_borrow()?, &sa, output)?;
            }
        }
        // A native side's vault account is the vault itself; its escrow is a wrapped-SOL account of the swap authority.
        let (in_native, out_native) = (it.has(IN_NATIVE), it.has(OUT_NATIVE));
        if in_native {
            if vault_in.address().as_array() != &vault {
                return Err(VaultError::BadIntent.into());
            }
        } else {
            check_token_account(vault_in, in_prog.address().as_array(), in_mint.address().as_array(), &vault)?;
        }
        if out_native {
            if vault_out.address().as_array() != &vault {
                return Err(VaultError::BadIntent.into());
            }
        } else {
            check_token_account(vault_out, out_prog.address().as_array(), out_mint.address().as_array(), &vault)?;
        }
        // Every token side is determined by the signed mint/program and the vault,
        // never by the executor, including private input funding and output delivery.
        for (account, mint, program, native) in [
            (vault_in, in_mint, in_prog, in_native),
            (vault_out, out_mint, out_prog, out_native),
        ] {
            if !native {
                let (ata, _) = find_program_address(&[&vault, program.address().as_array(), mint.address().as_array()], &ASSOCIATED_TOKEN_PROGRAM);
                if account.address().as_array() != &ata {
                    return Err(VaultError::BadIntent.into());
                }
            }
        }
        check_token_account(escrow_in, in_prog.address().as_array(), in_mint.address().as_array(), &sa)?;
        check_token_account(escrow_out, out_prog.address().as_array(), out_mint.address().as_array(), &sa)?;
        if in_native {
            native_reserve(escrow_in)?;
        }
        if out_native {
            native_reserve(escrow_out)?;
        }
        if escrow_in.address().as_array() == escrow_out.address().as_array() || vault_in.address().as_array() == vault_out.address().as_array() {
            return Err(VaultError::BadIntent.into());
        }
        if exec_min_out < it.min_out() {
            return Err(VaultError::SlippageExceeded.into()); // the executor may only TIGHTEN the members' minimum
        }
        // Version 2 keeps the fill_len prefix. The retired Rings pre block took those bytes; a nonempty fill is refused.
        let route_at = if it.version == 2 {
            if data.len() < 18 {
                return Err(VaultError::MalformedData.into());
            }
            let fl = rd_u16(data, 16) as usize;
            if fl != 0 || data.len() < 19 {
                return Err(VaultError::MalformedData.into());
            }
            18
        } else {
            16
        };
        // Route accounts never include anything that is the vault's: the router's whole world is the escrow.
        for a in &accounts[FIXED_ACCOUNTS..] {
            let k = a.address().as_array();
            if k == config.address().as_array() || k == proposal.address().as_array() || k == buffer.address().as_array() || k == &vault || k == vault_in.address().as_array()
                || k == vault_out.address().as_array() || k == &crate::ID {
                return Err(VaultError::ForbiddenKey.into());
            }
            // Audit r2 (reviewer): nor any other token account the vault owns or stake account it controls.
            if crate::instructions::execute::holding(a, &vault, &[])?.is_some_and(|h| h.is_account()) {
                return Err(VaultError::ForbiddenKey.into());
            }
            // V7 B1b (reviewer B1 LOW): the EXEC loader policy (check_loader_accounts) for the route. Never the loader id or
            // V6's own ProgramData, nor any other ProgramData or Buffer (non-executable, loader-owned). Executable
            // Program accounts stay allowed: routes name the programs they call.
            if k == &BPF_LOADER_UPGRADEABLE || k == &OWN_PROGRAM_DATA || (a.owner_bytes() == &BPF_LOADER_UPGRADEABLE && !a.executable()) {
                return Err(VaultError::LoaderDenied.into());
            }
        }
        if !v5 {
            wr_u64(&mut cfg, C_OPEN_NONCE, 0);
        }
        (vault, cfg[C_VAULT_BUMP], it.amount_in(), it.min_out(), swap_bump, route_at)
    };
    let route = &accounts[FIXED_ACCOUNTS..];

    // The route loop needs the intent while the buffer is borrowed again (the config borrow above has ended).
    drop(buf);
    let buf = buffer.try_borrow()?;
    let it = Intent::parse(&buf[BUFFER_HEADER..])?;
    let (in_native, out_native) = (it.has(IN_NATIVE), it.has(OUT_NATIVE));

    let vb = [vault_bump];
    let v_seeds = [Seed::from(config.address().as_array()), Seed::from(VAULT_SEED), Seed::from(&vb)];
    let v_signer = [Signer::from(&v_seeds)];
    let sb = [swap_bump];
    let s_seeds = [Seed::from(config.address().as_array()), Seed::from(&nonce_le), Seed::from(SWAP_SEED), Seed::from(&sb)];
    let s_signer = [Signer::from(&s_seeds)];
    let pre_vin = snapshot(vault_in, &vault)?;
    let pre_vout = snapshot(vault_out, &vault)?;

    // 1. Only amount_in leaves the vault.
    if in_native {
        Transfer { from: vault_in, to: escrow_in, lamports: amount_in }.invoke_signed(&v_signer)?;
        sync_native(in_prog, escrow_in)?;
    } else {
        transfer_checked(in_prog, vault_in, in_mint, escrow_in, vault_ai, amount_in, &v_signer)?;
    }
    let out_before = token_amount(escrow_out)?;

    // 2. The executor's fresh route, signed by the swap authority only, calling only approved routers.
    let n_ix = data[route_at] as usize;
    if n_ix == 0 || n_ix > MAX_ROUTE_IX {
        return Err(VaultError::BadIntent.into());
    }
    let mut cur = route_at + 1;
    for _ in 0..n_ix {
        if cur + 2 > data.len() {
            return Err(VaultError::MalformedData.into());
        }
        let prog_i = data[cur] as usize;
        let n_acc = data[cur + 1] as usize;
        let accs_end = cur + 2 + n_acc;
        if prog_i >= route.len() || accs_end + 4 > data.len() {
            return Err(VaultError::MalformedData.into());
        }
        let prog = &route[prog_i];
        if !it.is_router(prog.address().as_array()) {
            return Err(VaultError::NotAllowlisted.into());
        }
        let len = rd_u32(data, accs_end) as usize;
        let d0 = accs_end + 4;
        if len > data.len() - d0 {
            return Err(VaultError::MalformedData.into());
        }
        let mut metas = std::vec::Vec::with_capacity(n_acc);
        let mut infos = std::vec::Vec::with_capacity(n_acc);
        for a in &data[cur + 2..accs_end] {
            let ai = route.get(*a as usize).ok_or(VaultError::MalformedData)?;
            // Signer privilege: the swap authority only. Whoever signed the outer transaction (a fee payer, a relay)
            // signs nothing inside the route.
            metas.push(AccountMeta::new(ai.address(), ai.is_writable(), ai.address().as_array() == swap_auth.address().as_array()));
            infos.push(ai);
        }
        slice_invoke_signed(&Instruction { program_id: prog.address(), accounts: &metas, data: &data[d0..d0 + len] }, &infos, &s_signer)?;
        cur = d0 + len;
    }
    if cur != data.len() {
        return Err(VaultError::TrailingBytes.into());
    }

    // 3. The members' price, enforced on what actually arrived.
    let got = token_amount(escrow_out)?.checked_sub(out_before).ok_or(VaultError::SlippageExceeded)?;
    if got < exec_min_out.max(min_out) {
        return Err(VaultError::SlippageExceeded.into());
    }
    // 4. Everything back to the vault, escrows closed (rent to the proposer, who fronted the proposal). A native
    //    escrow is closed to the vault (all its lamports) and the vault pays the escrow's rent on to the proposer.
    //    The output is measured again as it reaches the vault (`forwarded`), each time around the one CPI that moves
    //    it: rents and the other side also move the vault's lamports.
    let (out_all, out_rent) = if out_native { native_held(escrow_out)? } else { (token_amount(escrow_out)?, 0) };
    if !out_native && out_all > 0 {
        let before = token_amount(vault_out)?;
        transfer_checked(out_prog, escrow_out, out_mint, vault_out, swap_auth, out_all, &s_signer)?;
        forwarded(false, vault_out, before, out_all)?;
    }
    let (in_left, in_rent) = if in_native { native_held(escrow_in)? } else { (token_amount(escrow_in)?, 0) };
    if !in_native && in_left > 0 {
        transfer_checked(in_prog, escrow_in, in_mint, vault_in, swap_auth, in_left, &s_signer)?;
    }
    if out_native {
        let before = vault_out.lamports();
        close_token(out_prog, escrow_out, vault_out, swap_auth, &s_signer)?;
        forwarded(true, vault_out, before, out_all.checked_add(out_rent).ok_or(ProgramError::ArithmeticOverflow)?)?;
        Transfer { from: vault_out, to: recipient, lamports: out_rent }.invoke_signed(&v_signer)?;
    } else {
        close_token(out_prog, escrow_out, recipient, swap_auth, &s_signer)?;
    }
    if in_native {
        close_token(in_prog, escrow_in, vault_in, swap_auth, &s_signer)?;
        Transfer { from: vault_in, to: recipient, lamports: in_rent }.invoke_signed(&v_signer)?;
    } else {
        close_token(in_prog, escrow_in, recipient, swap_auth, &s_signer)?;
    }

    // Post-checks: the vault and the swap authority are untouched system accounts; the vault's token accounts kept
    // their owner and gained no delegate.
    if vault_ai.owner_bytes() != &SYSTEM_PROGRAM || vault_ai.data_len() != 0 || swap_auth.owner_bytes() != &SYSTEM_PROGRAM || swap_auth.data_len() != 0 {
        return Err(VaultError::VaultTampered.into());
    }
    post_check(vault_in, pre_vin, &vault, false)?;
    post_check(vault_out, pre_vout, &vault, false)?;

    let version = it.version;
    let flags = it.flags;
    drop(buf);
    close_to(proposal, recipient)?;
    close_to(buffer, recipient)?;
    let got_le = got.to_le_bytes();
    if v5 {
        sol_log_data(&[b"PQ5", &[0x08], &nonce_le, &[KIND_INTENT], &amount_in.to_le_bytes(), &got_le, &[version, flags], &out_all.to_le_bytes()]);
    } else if version == 1 {
        sol_log_data(&[b"PQ4", &[0x08], &nonce_le, &[KIND_INTENT], &amount_in.to_le_bytes(), &got_le]);
    } else {
        sol_log_data(&[b"PQ4", &[0x08], &nonce_le, &[KIND_INTENT], &amount_in.to_le_bytes(), &got_le, &[2, flags], &out_all.to_le_bytes()]);
    }
    Ok(())
}

/// ExecuteIntent5's queue and counted-set step (before any CPI; a later failure reverts it with everything else).
#[inline(never)]
fn queue5(cfg: &mut [u8], p: &[u8], it: &Intent, idx: u64, t: i64) -> ProgramResult {
    let need_agents = counted_exec(cfg, p)?;
    if idx & LANE_BIT != 0 || p[P5_ADMISSION] != ADMISSION_QUEUE {
        return Err(VaultError::WrongKind.into());
    }
    if idx != rd_u64(cfg, C_NEXT_EXEC) {
        return Err(VaultError::NotHead.into());
    }
    if need_agents {
        // 1.12 for SWAP: the outflow is amount_in of in_mint; out_mint must also be one of each chosen agent's assets.
        charge_agents(cfg, p, &[(*it.in_mint(), it.amount_in()), (*it.out_mint(), 0)], t, Some(it.out_mint()))?;
    }
    wr_u64(cfg, C_NEXT_EXEC, idx + 1);
    wr_i64(cfg, C_HEAD_SINCE, t);
    let j = C_PROPOSER_OPEN + 4 * p[P5_ADMISSION_SLOT] as usize;
    let open = rd_u32(cfg, j).checked_sub(1).ok_or(ProgramError::ArithmeticOverflow)?;
    wr_u32(cfg, j, open);
    Ok(())
}
