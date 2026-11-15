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
//! Version 2 intents (intent.rs, launch-plan/SWAP-V2.md): one proposal = one swap, native SOL and private balances.
//! Accounts: the 14 fixed · the pre block's keys (exactly, in order) · the deposit template's keys (exactly, in order)
//! · route accounts. IN_NATIVE: account 6 IS the vault (escrow_in a wrapped-SOL account of the swap authority);
//! OUT_NATIVE: account 7 IS the vault. The vault must then be writable. The System program (native sides) and the
//! Rings pool (OUT_PRIVATE) must be somewhere in the account list for their CPIs.
//! Data: nonce u64 · exec_min_out u64 · fill_len u16 · fill bytes (the pre block's open ranges) · route as above.
//! Order: checks + lock release → fills → pre block as the vault → fund the escrow → route → minimum → everything back
//! (native escrows closed to the vault, their rent paid on to the proposer) → OUT_PRIVATE: deposit the whole output
//! into the vault's own private balance → post-checks → close.
use pinocchio::{
    account_info::AccountInfo,
    instruction::{AccountMeta, Instruction, Seed, Signer},
    log::sol_log_data,
    program::slice_invoke_signed,
    program_error::ProgramError,
    pubkey::find_program_address,
    sysvars::{rent::Rent, Sysvar},
    ProgramResult,
};
use pinocchio_system::instructions::Transfer;

use crate::{
    error::VaultError,
    instructions::execute::{check_keys, invoke_view, post_check, post_check_keys, ready, snapshot, snapshot_keys, write_fills},
    intent::{check_mint_2022, Intent, Template, FIXED_ACCOUNTS, IN_NATIVE, IN_PRIVATE, MAX_TEMPLATE_KEYS, OUT_NATIVE, OUT_PRIVATE, SWAP_SEED},
    payload::Fill,
    state::*,
    util::{close_to, now},
};

const MAX_ROUTE_IX: usize = 8;

fn token_amount(a: &AccountInfo) -> Result<u64, ProgramError> {
    let d = a.try_borrow_data()?;
    if d.len() < 165 {
        return Err(VaultError::BadIntent.into());
    }
    Ok(rd_u64(&d, 64))
}

/// A token account of `mint`, owned (token-owner field) by `owner`, held by `prog`, with no delegate or close authority.
fn check_token_account(a: &AccountInfo, prog: &[u8; 32], mint: &[u8; 32], owner: &[u8; 32]) -> ProgramResult {
    if a.owner() != prog {
        return Err(VaultError::BadIntent.into());
    }
    let d = a.try_borrow_data()?;
    let is_acct = d.len() == 165 || (d.len() > 165 && d[165] == 2);
    if !is_acct || key_at(&d, 0) != mint || key_at(&d, 32) != owner || rd_u32(&d, 72) != 0 || rd_u32(&d, 129) != 0 {
        return Err(VaultError::BadIntent.into());
    }
    Ok(())
}

fn transfer_checked(prog: &AccountInfo, from: &AccountInfo, mint: &AccountInfo, to: &AccountInfo, auth: &AccountInfo,
                    amount: u64, signer: &[Signer]) -> ProgramResult {
    let decimals = { mint.try_borrow_data()?.get(44).copied().ok_or(VaultError::BadIntent)? };
    let mut data = [0u8; 10];
    data[0] = 12; // TransferChecked
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;
    let metas = [AccountMeta::writable(from.key()), AccountMeta::readonly(mint.key()), AccountMeta::writable(to.key()), AccountMeta::readonly_signer(auth.key())];
    slice_invoke_signed(&Instruction { program_id: prog.key(), accounts: &metas, data: &data }, &[from, mint, to, auth], signer)
}

/// The rent reserve of a wrapped-SOL token account (is_native = Some(reserve), bytes 109..121). Refuses any other account.
fn native_reserve(a: &AccountInfo) -> Result<u64, ProgramError> {
    let d = a.try_borrow_data()?;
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
    let metas = [AccountMeta::writable(acct.key())];
    slice_invoke_signed(&Instruction { program_id: prog.key(), accounts: &metas, data: &[17] }, &[acct], &[])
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
    let metas = [AccountMeta::writable(acct.key()), AccountMeta::writable(dest.key()), AccountMeta::readonly_signer(auth.key())];
    slice_invoke_signed(&Instruction { program_id: prog.key(), accounts: &metas, data: &[9] }, &[acct, dest, auth], signer)
}

pub fn process(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    if accounts.len() < 14 || data.len() < 17 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let [config, proposal, buffer, vault_ai, recipient, swap_auth, vault_in, vault_out, escrow_in, escrow_out, in_mint, out_mint, in_prog, out_prog] =
        <&[AccountInfo; 14]>::try_from(&accounts[..14]).unwrap();
    let nonce = rd_u64(data, 0);
    let exec_min_out = rd_u64(data, 8);
    let t = now()?;
    let nonce_le = nonce.to_le_bytes();

    let buf = buffer.try_borrow_data()?;
    let (vault, vault_bump, amount_in, min_out, swap_bump, flags, n_pre, n_tm, fill, route_at, fills, n_fill, pre_base) = {
        let mut cfg = config.try_borrow_mut_data()?;
        check_config(config.key(), config.owner(), &cfg)?;
        let p = proposal.try_borrow_data()?;
        check_proposal(config.key(), &cfg, proposal.owner(), &p)?;
        check_buffer(proposal.key(), &p, buffer.key(), buffer.owner(), &buf)?;
        ready(&cfg, &p, KIND_INTENT, nonce, recipient, t)?;
        let it = Intent::parse(&buf[BUFFER_HEADER..])?;
        let vault = *key_at(&cfg, C_VAULT);
        if vault_ai.key() != &vault {
            return Err(VaultError::InvalidPda.into());
        }
        let (sa, swap_bump) = find_program_address(&[config.key(), &nonce_le, SWAP_SEED], &crate::ID);
        if swap_auth.key() != &sa || swap_auth.owner() != &SYSTEM_PROGRAM || swap_auth.data_len() != 0 {
            return Err(VaultError::InvalidPda.into());
        }
        if in_mint.key() != it.in_mint() || out_mint.key() != it.out_mint() || in_prog.key() != it.in_token_program()
            || out_prog.key() != it.out_token_program() || in_mint.owner() != in_prog.key() || out_mint.owner() != out_prog.key() {
            return Err(VaultError::BadIntent.into());
        }
        // A Token-2022 side (version 2 only; Finalize refuses it for version 1): the mint's extensions, read now.
        // Only metadata and group data (allowed, inert) can be added to a live mint, and here only the swap authority signs (the
        // route gets no other signature), so a mint field can change mid-swap only if the issuer made this swap's
        // authority its authority, and then a hook or a pause set makes the forwarding transfers fail (all reverts).
        for (m, p, output) in [(in_mint, in_prog, false), (out_mint, out_prog, true)] {
            if p.key() == &TOKEN_2022_PROGRAM {
                check_mint_2022(&m.try_borrow_data()?, &sa, output)?;
            }
        }
        // A native side's vault account is the vault itself; its escrow is a wrapped-SOL account of the swap authority.
        let (in_native, out_native) = (it.has(IN_NATIVE), it.has(OUT_NATIVE));
        if in_native {
            if vault_in.key() != &vault {
                return Err(VaultError::BadIntent.into());
            }
        } else {
            check_token_account(vault_in, in_prog.key(), in_mint.key(), &vault)?;
        }
        if out_native {
            if vault_out.key() != &vault {
                return Err(VaultError::BadIntent.into());
            }
        } else {
            check_token_account(vault_out, out_prog.key(), out_mint.key(), &vault)?;
        }
        check_token_account(escrow_in, in_prog.key(), in_mint.key(), &sa)?;
        check_token_account(escrow_out, out_prog.key(), out_mint.key(), &sa)?;
        if in_native {
            native_reserve(escrow_in)?;
        }
        if out_native {
            native_reserve(escrow_out)?;
        }
        if escrow_in.key() == escrow_out.key() || vault_in.key() == vault_out.key() {
            return Err(VaultError::BadIntent.into());
        }
        if exec_min_out < it.min_out() {
            return Err(VaultError::SlippageExceeded.into()); // the executor may only TIGHTEN the members' minimum
        }
        // Version 2: the executor's bytes for the pre block, then the pre block's and the template's accounts.
        let (mut n_pre, mut n_tm, mut fill, mut route_at) = (0usize, 0usize, &data[16..16], 16usize);
        let (mut fills, mut n_fill) = ([Fill::default(); MAX_FILLS], 0usize);
        if it.version == 2 {
            if data.len() < 18 {
                return Err(VaultError::MalformedData.into());
            }
            let fl = rd_u16(data, 16) as usize;
            if data.len() < 18 + fl + 1 {
                return Err(VaultError::MalformedData.into());
            }
            fill = &data[18..18 + fl];
            route_at = 18 + fl;
            let view = it.pre_view()?;
            let tmpl = it.template()?;
            n_pre = view.as_ref().map_or(0, |v| v.n_keys);
            n_tm = tmpl.as_ref().map_or(0, |t| t.n_acc);
            if accounts.len() < FIXED_ACCOUNTS + n_pre + n_tm {
                return Err(ProgramError::NotEnoughAccountKeys);
            }
            match &view {
                Some(view) => {
                    let (f, total) = view.fills()?;
                    if fill.len() != total {
                        return Err(VaultError::MalformedData.into());
                    }
                    check_keys(view, &accounts[FIXED_ACCOUNTS..FIXED_ACCOUNTS + n_pre], &vault)?;
                    (fills, n_fill) = (f, view.n_fill);
                }
                None if !fill.is_empty() => return Err(VaultError::MalformedData.into()),
                None => {}
            }
            if let Some(t) = &tmpl {
                let tm_ai = &accounts[FIXED_ACCOUNTS + n_pre..FIXED_ACCOUNTS + n_pre + n_tm];
                for i in 0..n_tm {
                    if tm_ai[i].key() != t.key(i) {
                        return Err(VaultError::KeyMismatch.into());
                    }
                    if t.flags(i) & crate::intent::T_WRITABLE != 0 && !tm_ai[i].is_writable() {
                        return Err(VaultError::WritableMismatch.into());
                    }
                }
            }
        }
        // Route accounts never include anything that is the vault's: the router's whole world is the escrow.
        for a in &accounts[FIXED_ACCOUNTS + n_pre + n_tm..] {
            let k = a.key();
            if k == config.key() || k == proposal.key() || k == buffer.key() || k == &vault || k == vault_in.key()
                || k == vault_out.key() || k == &crate::ID {
                return Err(VaultError::ForbiddenKey.into());
            }
        }
        wr_u64(&mut cfg, C_OPEN_NONCE, 0);
        (vault, cfg[C_VAULT_BUMP], it.amount_in(), it.min_out(), swap_bump, it.flags, n_pre, n_tm, fill, route_at, fills, n_fill,
         BUFFER_HEADER + it.pre.0)
    };
    let pre_ai = &accounts[FIXED_ACCOUNTS..FIXED_ACCOUNTS + n_pre];
    let tm_ai = &accounts[FIXED_ACCOUNTS + n_pre..FIXED_ACCOUNTS + n_pre + n_tm];
    let route = &accounts[FIXED_ACCOUNTS + n_pre + n_tm..];
    let (in_native, out_native) = (flags & IN_NATIVE != 0, flags & OUT_NATIVE != 0);

    // The executor's bytes into the pre block's open ranges (as ExecuteExec does), then read the payload again.
    drop(buf);
    write_fills(buffer, pre_base, &fills[..n_fill], fill)?;
    let buf = buffer.try_borrow_data()?;
    let it = Intent::parse(&buf[BUFFER_HEADER..])?;
    let pre_view = it.pre_view()?;
    let tmpl = it.template()?;

    let vb = [vault_bump];
    let v_seeds = [Seed::from(config.key()), Seed::from(VAULT_SEED), Seed::from(&vb)];
    let v_signer = [Signer::from(&v_seeds)];
    let sb = [swap_bump];
    let s_seeds = [Seed::from(config.key()), Seed::from(&nonce_le), Seed::from(SWAP_SEED), Seed::from(&sb)];
    let s_signer = [Signer::from(&s_seeds)];
    let pre_vin = snapshot(vault_in, &vault)?;
    let pre_vout = snapshot(vault_out, &vault)?;
    let pre_keys = match &pre_view {
        Some(v) => snapshot_keys(v, pre_ai, &vault)?,
        None => [0u8; MAX_KEYS],
    };
    let mut pre_tm = [0u8; MAX_TEMPLATE_KEYS];
    if let Some(t) = &tmpl {
        for i in 0..n_tm {
            if t.flags(i) & crate::intent::T_WRITABLE != 0 {
                pre_tm[i] = snapshot(&tm_ai[i], &vault)?;
            }
        }
    }
    // The vault's public balance of the input before anything moves (IN_PRIVATE post-check).
    let in_public_before = if flags & IN_PRIVATE != 0 { public_balance(in_native, vault_in)? } else { 0 };

    // 0. IN_PRIVATE: the members' pre block (a Rings withdrawal to the vault) runs as the vault, as in ExecuteExec.
    if let Some(v) = &pre_view {
        invoke_view(v, pre_ai, &v_signer)?;
    }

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
        if !it.is_router(prog.key()) {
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
            metas.push(AccountMeta::new(ai.key(), ai.is_writable(), ai.key() == swap_auth.key()));
            infos.push(ai);
        }
        slice_invoke_signed(&Instruction { program_id: prog.key(), accounts: &metas, data: &data[d0..d0 + len] }, &infos, &s_signer)?;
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
    // The vault's public balance of the output before the output arrives (OUT_PRIVATE post-check).
    let out_public_before = if flags & OUT_PRIVATE != 0 { public_balance(out_native, vault_out)? } else { 0 };

    // 4. Everything back to the vault, escrows closed (rent to the proposer, who fronted the proposal). A native
    //    escrow is closed to the vault (all its lamports) and the vault pays the escrow's rent on to the proposer.
    //    An output that stays public is measured again as it reaches the vault (`forwarded`), each time around the one
    //    CPI that moves it: rents and the other side also move the vault's lamports. A private output is not: the
    //    deposit takes all of it out again, and PublicResidual holds the vault's public balance to what it was.
    let out_public = flags & OUT_PRIVATE == 0;
    let (out_all, out_rent) = if out_native { native_held(escrow_out)? } else { (token_amount(escrow_out)?, 0) };
    if !out_native && out_all > 0 {
        let before = token_amount(vault_out)?;
        transfer_checked(out_prog, escrow_out, out_mint, vault_out, swap_auth, out_all, &s_signer)?;
        if out_public {
            forwarded(false, vault_out, before, out_all)?;
        }
    }
    let (in_left, in_rent) = if in_native { native_held(escrow_in)? } else { (token_amount(escrow_in)?, 0) };
    if !in_native && in_left > 0 {
        transfer_checked(in_prog, escrow_in, in_mint, vault_in, swap_auth, in_left, &s_signer)?;
    }
    if out_native {
        let before = vault_out.lamports();
        close_token(out_prog, escrow_out, vault_out, swap_auth, &s_signer)?;
        if out_public {
            forwarded(true, vault_out, before, out_all.checked_add(out_rent).ok_or(ProgramError::ArithmeticOverflow)?)?;
        }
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

    // 5. OUT_PRIVATE: the whole output into the vault's own private balance, the amount written now.
    if let Some(t) = &tmpl {
        deposit(t, tm_ai, out_native, out_all, &v_signer)?;
    }

    // Post-checks: the vault and the swap authority are untouched system accounts; the vault's token accounts kept
    // their owner and gained no delegate.
    if vault_ai.owner() != &SYSTEM_PROGRAM || vault_ai.data_len() != 0 || swap_auth.owner() != &SYSTEM_PROGRAM || swap_auth.data_len() != 0 {
        return Err(VaultError::VaultTampered.into());
    }
    post_check(vault_in, pre_vin, &vault)?;
    post_check(vault_out, pre_vout, &vault)?;
    if it.version == 2 {
        v2_post_checks(&it, config, pre_view.as_ref(), pre_ai, &pre_keys, tmpl.as_ref(), tm_ai, &pre_tm, &vault,
                       vault_in, vault_out, in_public_before, in_left, out_public_before)?;
    }

    let version = it.version;
    drop(buf);
    close_to(proposal, recipient)?;
    close_to(buffer, recipient)?;
    let got_le = got.to_le_bytes();
    if version == 1 {
        sol_log_data(&[b"PQ4", &[0x08], &nonce_le, &[KIND_INTENT], &amount_in.to_le_bytes(), &got_le]);
    } else {
        sol_log_data(&[b"PQ4", &[0x08], &nonce_le, &[KIND_INTENT], &amount_in.to_le_bytes(), &got_le, &[2, flags], &out_all.to_le_bytes()]);
    }
    Ok(())
}

/// The Rings deposit of the template, with the amount written now: the vault signs; SOL comes from the vault's
/// lamports, SPL from the vault's token account the template names (Rings pulls it).
#[inline(never)]
fn deposit(t: &Template, tm_ai: &[AccountInfo], out_native: bool, amount: u64, v_signer: &[Signer]) -> ProgramResult {
    let src = t.data();
    let mut d = [0u8; crate::intent::DEP_SPL_LEN];
    let n = src.len();
    if n > d.len() {
        return Err(VaultError::BadIntent.into());
    }
    d[..n].copy_from_slice(src);
    let a = Template::amount_off(out_native);
    d[a..a + 8].copy_from_slice(&amount.to_le_bytes());
    let mut metas = std::vec::Vec::with_capacity(t.n_acc);
    let mut infos = std::vec::Vec::with_capacity(t.n_acc);
    for i in 0..t.n_acc {
        let f = t.flags(i);
        metas.push(AccountMeta::new(t.key(i), f & crate::intent::T_WRITABLE != 0, f & crate::intent::T_SIGNER != 0));
        infos.push(&tm_ai[i]);
    }
    slice_invoke_signed(&Instruction { program_id: &RINGS_POOL, accounts: &metas, data: &d[..n] }, &infos, v_signer)
}

/// Version 2 post-checks: §6.2 on every writable key of the pre block and the template; the config keeps its rent;
/// OUT_PRIVATE: the vault's public balance of the output ends exactly where it was before the output arrived
/// (all of it went private); IN_PRIVATE: what is public of the input is at most what was public before + the unspent input.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn v2_post_checks(it: &Intent, config: &AccountInfo, pre_view: Option<&crate::payload::ExecView>, pre_ai: &[AccountInfo], pre_keys: &[u8; MAX_KEYS],
                  tmpl: Option<&Template>, tm_ai: &[AccountInfo], pre_tm: &[u8; MAX_TEMPLATE_KEYS], vault: &[u8; 32],
                  vault_in: &AccountInfo, vault_out: &AccountInfo, in_public_before: u64, in_left: u64, out_public_before: u64) -> ProgramResult {
    if let Some(v) = pre_view {
        post_check_keys(v, pre_ai, pre_keys, vault)?;
        if config.lamports() < Rent::get()?.minimum_balance(CONFIG_SPACE) {
            return Err(VaultError::ConfigRentViolation.into());
        }
    }
    if let Some(t) = tmpl {
        for i in 0..t.n_acc {
            if t.flags(i) & crate::intent::T_WRITABLE != 0 {
                post_check(&tm_ai[i], pre_tm[i], vault)?;
            }
        }
    }
    if it.has(OUT_PRIVATE) && public_balance(it.has(OUT_NATIVE), vault_out)? != out_public_before {
        return Err(VaultError::PublicResidual.into());
    }
    if it.has(IN_PRIVATE) {
        let cap = in_public_before.checked_add(in_left).ok_or(ProgramError::ArithmeticOverflow)?;
        if public_balance(it.has(IN_NATIVE), vault_in)? > cap {
            return Err(VaultError::PublicResidual.into());
        }
    }
    Ok(())
}
