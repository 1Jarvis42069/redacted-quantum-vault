//! ExecuteExec (14) and ExecuteConfig (16), V4-DESIGN.md §2.7–§2.8. Permissionless.
//!
//! ExecuteExec replays the frozen instruction set as the vault PDA. Order (I9): every check, then release the lock,
//! then the CPIs, then the post-checks (§6.2), then close. Any failure reverts the whole transaction. No member key
//! changes here: a key is replaced the moment its signature counts (Approve) or is shown unused (Retire).
//! Only the vault PDA ever receives a signer privilege (I5).
use pinocchio::{
    account_info::AccountInfo,
    instruction::{AccountMeta, Instruction, Seed, Signer},
    log::sol_log_data,
    program::slice_invoke_signed,
    program_error::ProgramError,
    sysvars::{rent::Rent, Sysvar},
    ProgramResult,
};

use crate::{
    error::VaultError,
    payload::{ConfigChange, ExecView, Fill, F_SIGNER, F_WRITABLE},
    state::*,
    util::{close_to, now},
};

/// Checks 1–6 shared by both executes (and 8: the rent goes back to whoever fronted it).
pub(crate) fn ready(cfg: &[u8], p: &[u8], kind: u8, nonce: u64, recipient: &AccountInfo, t: i64) -> ProgramResult {
    if p[P_KIND] != kind {
        return Err(VaultError::WrongKind.into());
    }
    if rd_u64(p, P_NONCE) != nonce {
        return Err(VaultError::NonceMismatch.into());
    }
    if p[P_STATUS] != STATUS_ACTIVE {
        return Err(VaultError::NotFinalized.into());
    }
    let reached = rd_i64(p, P_THRESHOLD_AT);
    if p[P_COUNT] < cfg[C_THRESHOLD] || reached == 0 {
        return Err(VaultError::BelowThreshold.into());
    }
    if t < reached + rd_u32(p, P_TIME_LOCK) as i64 {
        return Err(VaultError::TimeLocked.into());
    }
    if t > rd_i64(p, P_VALID_UNTIL) {
        return Err(VaultError::Expired.into());
    }
    if recipient.key() != key_at(p, P_PROPOSER) {
        return Err(VaultError::WrongRentRecipient.into());
    }
    Ok(())
}

fn nonce_of(data: &[u8]) -> Result<u64, ProgramError> {
    if data.len() != 8 {
        return Err(VaultError::MalformedData.into());
    }
    Ok(rd_u64(data, 0))
}

// ---- §6.2 post-check snapshots ----
const PRE_TOKEN_OWNER: u8 = 1; // token account owned by the vault
const PRE_MINT_AUTH: u8 = 2; // mint whose mint authority is the vault
const PRE_FREEZE_AUTH: u8 = 4; // mint whose freeze authority is the vault
const PRE_STAKE: u8 = 8; // stake account whose staker or withdrawer is the vault
const PRE_FEE_AUTH: u8 = 16; // Token-2022 mint whose transfer-fee withdraw authority is the vault (review 2026-11-16 round 2)

fn is_token_program(k: &[u8; 32]) -> bool {
    k == &TOKEN_PROGRAM || k == &TOKEN_2022_PROGRAM
}
fn is_token_account(d: &[u8]) -> bool {
    d.len() == 165 || (d.len() > 165 && d[165] == 2)
}
fn is_mint(d: &[u8]) -> bool {
    d.len() == 82 || (d.len() > 165 && d[165] == 1)
}
/// COption<Pubkey> at `o`: u32 tag (0 None, 1 Some) then the key. VERIFY-11 offsets.
fn coption_is(d: &[u8], o: usize, who: &[u8; 32]) -> bool {
    rd_u32(d, o) == 1 && key_at(d, o + 4) == who
}
fn coption_none(d: &[u8], o: usize) -> bool {
    rd_u32(d, o) == 0
}
fn closed(a: &AccountInfo) -> bool {
    a.lamports() == 0 || a.owner() == &SYSTEM_PROGRAM
}

pub(crate) fn snapshot(a: &AccountInfo, vault: &[u8; 32]) -> Result<u8, ProgramError> {
    let mut s = 0u8;
    if is_token_program(a.owner()) {
        let d = a.try_borrow_data()?;
        if is_token_account(&d) && key_at(&d, 32) == vault {
            s |= PRE_TOKEN_OWNER;
        } else if is_mint(&d) {
            if coption_is(&d, 0, vault) {
                s |= PRE_MINT_AUTH;
            }
            if coption_is(&d, 46, vault) {
                s |= PRE_FREEZE_AUTH;
            }
            if fee_authority(&d) == Some(vault) {
                s |= PRE_FEE_AUTH;
            }
        }
    } else if a.owner() == &STAKE_PROGRAM {
        let d = a.try_borrow_data()?;
        if d.len() >= 76 && (key_at(&d, 12) == vault || key_at(&d, 44) == vault) {
            s |= PRE_STAKE;
        }
    }
    Ok(s)
}

pub(crate) fn post_check(a: &AccountInfo, pre: u8, vault: &[u8; 32]) -> ProgramResult {
    if pre & PRE_STAKE != 0 && !closed(a) && a.owner() != &STAKE_PROGRAM {
        return Err(VaultError::StakeAuthorityChanged.into()); // a stake account the vault controlled is now something else (review 2026-11-16)
    }
    if is_token_program(a.owner()) && a.lamports() > 0 {
        let d = a.try_borrow_data()?;
        if is_token_account(&d) {
            let ours = key_at(&d, 32) == vault;
            if pre & PRE_TOKEN_OWNER != 0 && !ours {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
            // Any vault-owned token account (including one created during this execute) carries no delegate and
            // no foreign close authority: either would be a classical-key path to the vault's funds.
            if ours && (!coption_none(&d, 72) || !(coption_none(&d, 129) || coption_is(&d, 129, vault))) {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
        } else if is_mint(&d) {
            // A vault mint authority may stay with the vault or be renounced (None), never handed to another key.
            if pre & PRE_MINT_AUTH != 0 && !(coption_none(&d, 0) || coption_is(&d, 0, vault)) {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
            if pre & PRE_FREEZE_AUTH != 0 && !(coption_none(&d, 46) || coption_is(&d, 46, vault)) {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
            // The fee-withdraw authority stays with the vault: never handed on, and never given up either (review round 4:
            // giving it up strands every fee withheld under the mint, on accounts this proposal does not even name).
            if pre & PRE_FEE_AUTH != 0 && fee_authority(&d) != Some(vault) {
                return Err(VaultError::TokenAuthorityChanged.into());
            }
        }
        return Ok(());
    }
    if pre & PRE_STAKE != 0 && !closed(a) {
        let d = a.try_borrow_data()?;
        if a.owner() != &STAKE_PROGRAM || d.len() < 76 || key_at(&d, 12) != vault || key_at(&d, 44) != vault {
            return Err(VaultError::StakeAuthorityChanged.into());
        }
        return Ok(());
    }
    if pre & PRE_TOKEN_OWNER != 0 && !closed(a) {
        return Err(VaultError::TokenAuthorityChanged.into());
    }
    Ok(())
}

// ---- spend limits (exec payload version 3, owner 2026-11-16) ----
// The approval screen simulates a proposal, but a called program can act differently when the vault program calls it.
// So the members approve, inside the payload, the most each vault holding may lose; the program measures every
// writable holding before and after the instructions and refuses the whole execution if one lost more (review
// 2026-11-16 round 1: each holding records WHAT it is, so a recreated account of another asset counts as a loss).
//   vault PDA: its lamports.
//   token account the vault owns: amount + withheld transfer fees (Token-2022 type 2); its lamports may drop by at most
//     the rent of its size, plus, for wrapped SOL, the amount it lost. A confidential balance (type 5) is refused.
//   stake account the vault controls: its lamports.
//   mint whose mint authority or transfer-fee withdraw authority is the vault: what it may still mint (u64::MAX - supply,
//     so minting counts as a loss the members must allow) + the fees withheld on it.

const H_VAULT: u8 = 1;
const H_TOKEN: u8 = 2;
const H_STAKE: u8 = 3;
const H_MINT: u8 = 4;
const H_FEES: u8 = 5; // fees withheld on someone else's token account, under a mint whose fee-withdraw authority is the vault

#[derive(Clone, Copy)]
pub(crate) struct Held {
    kind: u8,
    prog: [u8; 32], // the token program (token accounts and mints)
    mint: [u8; 32], // the token account's mint
    value: u64,
    fees: u64, // mints: the withheld part of `value`
    auth: bool, // mints: the vault was its mint authority
    fee_auth: bool, // mints: the vault was its transfer-fee withdraw authority
    lamports: u64,
    len: usize,
}

/// The value of Token-2022 extension `ty` in `d` (account or mint, TLV from byte 166), or None.
fn ext(d: &[u8], ty: u16) -> Option<&[u8]> {
    if d.len() <= 166 {
        return None;
    }
    let mut i = 166;
    while d.len() - i >= 4 {
        let (t, len) = (rd_u16(d, i), rd_u16(d, i + 2) as usize);
        if t == 0 || len > d.len() - i - 4 {
            return None;
        }
        if t == ty {
            return Some(&d[i + 4..i + 4 + len]);
        }
        i += 4 + len;
    }
    None
}
/// A Token-2022 mint's transfer-fee withdraw authority (type 1, bytes 32..64), when it has that extension.
fn fee_authority(d: &[u8]) -> Option<&[u8; 32]> {
    ext(d, 1).filter(|v| v.len() >= 72).map(|v| key_at(v, 32))
}
fn withheld(d: &[u8], ty: u16, at: usize) -> u64 {
    ext(d, ty).filter(|v| v.len() >= at + 8).map_or(0, |v| rd_u64(v, at))
}

/// What a holding is now, or None when the account is not one of the vault's holdings.
/// Whether the mint `mint` is among the committed keys and has the vault as its transfer-fee withdraw authority.
fn vault_fees(mint: &[u8; 32], keys_ai: &[AccountInfo], vault: &[u8; 32]) -> Result<bool, ProgramError> {
    for m in keys_ai {
        if m.key() == mint && m.owner() == &TOKEN_2022_PROGRAM {
            return Ok(fee_authority(&m.try_borrow_data()?) == Some(vault));
        }
    }
    Ok(false)
}

pub(crate) fn holding(a: &AccountInfo, vault: &[u8; 32], keys_ai: &[AccountInfo]) -> Result<Option<Held>, ProgramError> {
    let mut h = Held { kind: 0, prog: *a.owner(), mint: [0; 32], value: 0, fees: 0, auth: false, fee_auth: false, lamports: a.lamports(), len: a.data_len() };
    if a.key() == vault {
        h.kind = H_VAULT;
        h.value = a.lamports();
        return Ok(Some(h));
    }
    if is_token_program(a.owner()) {
        let d = a.try_borrow_data()?;
        if is_token_account(&d) && key_at(&d, 32) == vault {
            if ext(&d, 5).is_some() {
                return Err(VaultError::ConfidentialUnsupported.into()); // a hidden balance cannot be measured
            }
            h.kind = H_TOKEN;
            h.mint = *key_at(&d, 0);
            // Withheld fees count only when the vault controls their withdrawal (review round 3: fees someone else can
            // withdraw are not the vault's, and swapping spendable tokens for them must show as a loss).
            let fees = if a.owner() == &TOKEN_2022_PROGRAM && vault_fees(&h.mint, keys_ai, vault)? { withheld(&d, 2, 0) } else { 0 };
            h.value = rd_u64(&d, 64).checked_add(fees).ok_or(ProgramError::ArithmeticOverflow)?;
            return Ok(Some(h));
        }
        if is_mint(&d) {
            let auth = coption_is(&d, 0, vault);
            let fee_auth = fee_authority(&d) == Some(vault);
            if auth || fee_auth {
                h.kind = H_MINT;
                (h.auth, h.fee_auth) = (auth, fee_auth);
                h.fees = if fee_auth { withheld(&d, 1, 64) } else { 0 };
                h.value = (if auth { u64::MAX - rd_u64(&d, 36) } else { 0 }).saturating_add(h.fees);
                return Ok(Some(h));
            }
        }
    } else if a.owner() == &STAKE_PROGRAM {
        let d = a.try_borrow_data()?;
        if d.len() >= 76 && (key_at(&d, 12) == vault || key_at(&d, 44) == vault) {
            h.kind = H_STAKE;
            h.value = a.lamports();
            return Ok(Some(h));
        }
    }
    Ok(None)
}

/// What a holding lost, refusing outright a token account whose SOL fell by more than its rent (plus, for wrapped
/// SOL, the amount it lost). Anything that is no longer the same kind of holding of the same asset is worth nothing.
fn loss(a: &AccountInfo, pre: &Held, vault: &[u8; 32], keys_ai: &[AccountInfo], rent: &Rent) -> Result<u64, ProgramError> {
    if pre.kind == H_MINT || pre.kind == H_TOKEN {
        // SOL on a vault token account or vault-controlled mint may fall by at most the rent of its size (plus, for
        // wrapped SOL, the amount it lost: checked below); review rounds 1-2.
        let after_l = if closed(a) { 0 } else { a.lamports() };
        let drop = pre.lamports.saturating_sub(after_l);
        if pre.kind == H_MINT && drop > rent.minimum_balance(pre.len) {
            return Err(VaultError::SpendLimitExceeded.into());
        }
    }
    if pre.kind == H_FEES {
        let after = if closed(a) || a.owner() != &pre.prog { 0 } else { let d = a.try_borrow_data()?; if is_token_account(&d) && key_at(&d, 0) == &pre.mint { withheld(&d, 2, 0) } else { 0 } };
        return Ok(pre.value.saturating_sub(after));
    }
    if pre.kind == H_MINT {
        // Measured on the mint as it is afterwards, whoever holds the authorities then (giving one up is not a loss;
        // post_check refuses handing it to anyone else). Closed (Token-2022 closes only a mint with no supply): nothing
        // more was minted, its withheld fees are gone.
        if closed(a) {
            return Ok(pre.fees);
        }
        let d = a.try_borrow_data()?;
        if a.owner() != &pre.prog || !is_mint(&d) {
            return Ok(pre.value);
        }
        let now = (if pre.auth { u64::MAX - rd_u64(&d, 36) } else { 0 }).saturating_add(if pre.fee_auth { withheld(&d, 1, 64) } else { 0 });
        return Ok(pre.value.saturating_sub(now));
    }
    let now = if closed(a) && pre.kind != H_VAULT { None } else { holding(a, vault, keys_ai)? };
    let same = now.filter(|n| n.kind == pre.kind && n.prog == pre.prog && n.mint == pre.mint);
    let after = match (pre.kind, same) {
        (_, Some(n)) => n.value,
        _ => 0,
    };
    let lost = pre.value.saturating_sub(after);
    if pre.kind == H_TOKEN {
        let native = pre.mint == NATIVE_MINT && pre.prog == TOKEN_PROGRAM;
        let may = rent.minimum_balance(pre.len).saturating_add(if native { lost } else { 0 });
        let after_l = if closed(a) { 0 } else { a.lamports() };
        if pre.lamports.saturating_sub(after_l) > may {
            return Err(VaultError::SpendLimitExceeded.into());
        }
    }
    Ok(lost)
}
/// Someone else's Token-2022 account with withheld fees, whose mint (among the committed keys: a fee withdrawal must
/// name it) has the vault as fee-withdraw authority: those fees are the vault's to withdraw (review round 2).
fn fees_held(a: &AccountInfo, keys_ai: &[AccountInfo], vault: &[u8; 32]) -> Result<Option<Held>, ProgramError> {
    if a.owner() != &TOKEN_2022_PROGRAM {
        return Ok(None);
    }
    let d = a.try_borrow_data()?;
    if !is_token_account(&d) {
        return Ok(None);
    }
    let fees = withheld(&d, 2, 0);
    if fees == 0 {
        return Ok(None);
    }
    let mint = *key_at(&d, 0);
    if vault_fees(&mint, keys_ai, vault)? {
        return Ok(Some(Held { kind: H_FEES, prog: TOKEN_2022_PROGRAM, mint, value: fees, fees: 0, auth: false, fee_auth: false, lamports: a.lamports(), len: d.len() }));
    }
    Ok(None)
}

/// On the heap: 56 snapshots do not fit in an SBF stack frame (4 KB).
pub(crate) fn snapshot_holdings(view: &ExecView, keys_ai: &[AccountInfo], vault: &[u8; 32]) -> Result<std::vec::Vec<Option<Held>>, ProgramError> {
    let mut pre = std::vec::Vec::with_capacity(view.n_keys);
    for i in 0..view.n_keys {
        let mut h = if view.flags(i) & F_WRITABLE != 0 { holding(&keys_ai[i], vault, keys_ai)? } else { None };
        if h.is_none() && view.flags(i) & F_WRITABLE != 0 {
            h = fees_held(&keys_ai[i], keys_ai, vault)?;
        }
        pre.push(h);
    }
    Ok(pre)
}

pub(crate) fn check_limits(view: &ExecView, keys_ai: &[AccountInfo], pre: &[Option<Held>], vault: &[u8; 32]) -> ProgramResult {
    let rent = Rent::get()?;
    for i in 0..view.n_keys {
        if let Some(h) = &pre[i] {
            if loss(&keys_ai[i], h, vault, keys_ai, &rent)? > view.limit(i) {
                return Err(VaultError::SpendLimitExceeded.into());
            }
        }
    }
    Ok(())
}

// ---- the exec-block steps, shared by ExecuteExec and the pre block of a version 2 swap intent (swap.rs) ----

/// Checks 9–11: the accounts passed are exactly the committed keys, in order, writable where committed so, and a
/// loader Upgrade only consumes a buffer the vault already controls.
pub(crate) fn check_keys(view: &ExecView, keys_ai: &[AccountInfo], vault: &[u8; 32]) -> ProgramResult {
    if keys_ai.len() != view.n_keys {
        return Err(VaultError::KeyMismatch.into());
    }
    for i in 0..view.n_keys {
        if keys_ai[i].key() != view.key(i) {
            return Err(VaultError::KeyMismatch.into());
        }
        if view.flags(i) & F_WRITABLE != 0 && !keys_ai[i].is_writable() {
            return Err(VaultError::WritableMismatch.into());
        }
    }
    // Check 11: a loader Upgrade may only consume a buffer the vault already controls.
    view.for_each_ix(|ix| {
        if view.key(ix.prog_idx) == &BPF_LOADER_UPGRADEABLE && ix.data.len() >= 4 && rd_u32(ix.data, 0) == 3 {
            let b = ix.accs.get(2).ok_or(VaultError::UpgradeBufferAuthority)?;
            let d = keys_ai[*b as usize].try_borrow_data()?;
            if d.len() < 37 || rd_u32(&d, 0) != 1 || d[4] != 1 || key_at(&d, 5) != vault {
                return Err(VaultError::UpgradeBufferAuthority.into()); // VERIFY-10 loader Buffer layout
            }
        }
        Ok(())
    })
}

/// §2.7 step 7a: the executor's bytes into the open ranges. `base`: where the exec block starts in the buffer account.
/// The caller has checked that `fill` is exactly as long as the ranges together.
pub(crate) fn write_fills(buffer: &AccountInfo, base: usize, fills: &[Fill], fill: &[u8]) -> ProgramResult {
    if fills.is_empty() {
        return Ok(());
    }
    let mut b = buffer.try_borrow_mut_data()?;
    let mut at = 0;
    for f in fills {
        b[base + f.off..base + f.off + f.len].copy_from_slice(&fill[at..at + f.len]);
        at += f.len;
    }
    Ok(())
}

/// §6.2 pre-snapshot of every writable committed key.
pub(crate) fn snapshot_keys(view: &ExecView, keys_ai: &[AccountInfo], vault: &[u8; 32]) -> Result<[u8; MAX_KEYS], ProgramError> {
    let mut pre = [0u8; MAX_KEYS];
    for i in 0..view.n_keys {
        if view.flags(i) & F_WRITABLE != 0 {
            pre[i] = snapshot(&keys_ai[i], vault)?;
        }
    }
    Ok(pre)
}

/// The committed instructions, in order, as the vault (the only signer privilege they get, I5).
pub(crate) fn invoke_view(view: &ExecView, keys_ai: &[AccountInfo], signer: &[Signer]) -> ProgramResult {
    view.for_each_ix(|ix| {
        let mut metas = std::vec::Vec::with_capacity(ix.accs.len());
        let mut infos = std::vec::Vec::with_capacity(ix.accs.len());
        for a in ix.accs {
            let i = *a as usize;
            let f = view.flags(i);
            metas.push(AccountMeta::new(view.key(i), f & F_WRITABLE != 0, f & F_SIGNER != 0));
            infos.push(&keys_ai[i]);
        }
        let instruction = Instruction { program_id: view.key(ix.prog_idx), accounts: &metas, data: ix.data };
        slice_invoke_signed(&instruction, &infos, signer)
    })
}

/// §6.2 post-checks of every writable committed key against its snapshot.
pub(crate) fn post_check_keys(view: &ExecView, keys_ai: &[AccountInfo], pre: &[u8; MAX_KEYS], vault: &[u8; 32]) -> ProgramResult {
    for i in 0..view.n_keys {
        if view.flags(i) & F_WRITABLE != 0 {
            post_check(&keys_ai[i], pre[i], vault)?;
        }
    }
    Ok(())
}

pub fn process_exec(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    if accounts.len() < 5 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (config, proposal, buffer, vault_ai, recipient) = (&accounts[0], &accounts[1], &accounts[2], &accounts[3], &accounts[4]);
    let keys_ai = &accounts[5..];
    // nonce, then the bytes the payload left open (version 2; none for version 1).
    if data.len() < 8 {
        return Err(VaultError::MalformedData.into());
    }
    let (nonce, fill) = (rd_u64(data, 0), &data[8..]);
    let t = now()?;

    let buf = buffer.try_borrow_data()?;
    let (vault, vault_bump, nonce_le, hash, fills, n_fill) = {
        let mut cfg = config.try_borrow_mut_data()?;
        check_config(config.key(), config.owner(), &cfg)?;
        let p = proposal.try_borrow_data()?;
        check_proposal(config.key(), &cfg, proposal.owner(), &p)?;
        check_buffer(proposal.key(), &p, buffer.key(), buffer.owner(), &buf)?;
        ready(&cfg, &p, KIND_EXEC, nonce, recipient, t)?;
        let vault = *key_at(&cfg, C_VAULT);
        if vault_ai.key() != &vault {
            return Err(VaultError::InvalidPda.into());
        }
        let view = ExecView::parse(&buf[BUFFER_HEADER..])?;
        let (fills, total) = view.fills()?;
        if fill.len() != total {
            return Err(VaultError::MalformedData.into());
        }
        check_keys(&view, keys_ai, &vault)?;
        // State before any CPI (I9): release the lock. (Every key that signed was replaced when it signed.)
        wr_u64(&mut cfg, C_OPEN_NONCE, 0);
        (vault, cfg[C_VAULT_BUMP], nonce.to_le_bytes(), *key_at(&p, P_PAYLOAD_HASH), fills, view.n_fill)
    }; // config + proposal borrows dropped here

    // §2.7 step 7a: write the executor's bytes into the open ranges the members approved. Everything else in the
    // payload, every account included, stays as approved; the called program decides whether the bytes are good.
    drop(buf);
    write_fills(buffer, BUFFER_HEADER, &fills[..n_fill], fill)?;
    let buf = buffer.try_borrow_data()?;
    let view = ExecView::parse(&buf[BUFFER_HEADER..])?;
    let pre = snapshot_keys(&view, keys_ai, &vault)?;
    let held = snapshot_holdings(&view, keys_ai, &vault)?;

    let vb = [vault_bump];
    let seeds = [Seed::from(config.key()), Seed::from(VAULT_SEED), Seed::from(&vb)];
    let signer = [Signer::from(&seeds)];
    invoke_view(&view, keys_ai, &signer)?;

    // §6.2 post-checks.
    if vault_ai.owner() != &SYSTEM_PROGRAM || vault_ai.data_len() != 0 {
        return Err(VaultError::VaultTampered.into());
    }
    if config.lamports() < Rent::get()?.minimum_balance(CONFIG_SPACE) {
        return Err(VaultError::ConfigRentViolation.into());
    }
    post_check_keys(&view, keys_ai, &pre, &vault)?;
    check_limits(&view, keys_ai, &held, &vault)?;
    let mask = { config.try_borrow_data()?[C_MEMBER_MASK] };
    drop(buf);
    close_to(proposal, recipient)?;
    close_to(buffer, recipient)?;
    sol_log_data(&[b"PQ4", &[0x05], &nonce_le, &[KIND_EXEC], &hash, &[mask]]);
    Ok(())
}

pub fn process_config(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    let [config, proposal, buffer, recipient] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let nonce = nonce_of(data)?;
    let t = now()?;
    let old_mask;
    {
        let mut cfg = config.try_borrow_mut_data()?;
        check_config(config.key(), config.owner(), &cfg)?;
        let p = proposal.try_borrow_data()?;
        check_proposal(config.key(), &cfg, proposal.owner(), &p)?;
        let b = buffer.try_borrow_data()?;
        check_buffer(proposal.key(), &p, buffer.key(), buffer.owner(), &b)?;
        ready(&cfg, &p, KIND_CONFIG, nonce, recipient, t)?;
        // Re-parse and re-validate on the final state (defence in depth; Finalize already did it).
        let change = ConfigChange::parse(&b[BUFFER_HEADER..])?;
        let s = change.apply(config.key(), &cfg)?;
        old_mask = cfg[C_MEMBER_MASK];
        for i in 0..MAX_MEMBERS {
            let bit = 1u8 << i;
            // One step in the seat's key count for each seat that is filled anew.
            if change.add_mask & bit != 0 {
                let e = rd_u32(&cfg, C_SLOT_EPOCH + 4 * i).wrapping_add(1);
                wr_u32(&mut cfg, C_SLOT_EPOCH + 4 * i, e);
            }
        }
        s.write(&mut cfg);
        // One more settings change carried out: every opening signed for the settings as they were is past (message.rs).
        let n = rd_u32(&cfg, C_SETTINGS_EPOCH).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?; // never comes back to a count it had
        wr_u32(&mut cfg, C_SETTINGS_EPOCH, n);
        wr_u64(&mut cfg, C_OPEN_NONCE, 0);
    }
    close_to(proposal, recipient)?;
    close_to(buffer, recipient)?;
    sol_log_data(&[b"PQ4", &[0x06], &nonce.to_le_bytes(), &[KIND_CONFIG], &[old_mask]]);
    Ok(())
}
