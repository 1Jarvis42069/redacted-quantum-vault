//! ExecuteExec5 (27), ONE-PUSH-DESIGN-v4.md 1.8, 1.11, 1.17, 2.1; invariants 28, 29, 40, 44, 45. Permissionless.
//! Written once (M41): later increments extend the counted set (agents, 1.12) and charge budgets (1.13) at the two
//! places marked below, and ExecuteIntent5 reuses the step loop.
//!
//! Order: every check, then the queue moves (head, open counter) before any CPI, then the committed instructions one
//! by one, each followed by the step check (1.11 steps 2 and 3), then the end checks (rent on live length, the signed
//! spend limits, the declaration, the loader outcome), then close. Any failure reverts the whole transaction (40).
use crate::compat::{AccountInfoExt, Rent, sol_log_data};
use pinocchio::{
    AccountView as AccountInfo,
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::Sysvar,
    ProgramResult,
};

use crate::{
    error::VaultError,
    instructions::execute::{
        check_keys, check_limits, check_loader_accounts, check_loader_outcome, count_minting, fees_held, minting, holding, invoke_with_issuer, is_token_account,
        is_token_program, loss, ready, snapshot_holdings, snapshot_keys, write_fills, Held,
    },
    payload::{ExecView, F_WRITABLE},
    state::*,
    util::{close_to, now},
    v5::*,
};

/// Accounts larger than a classic token account are compared by their sha256 instead of a copy: the heap is 32 KB
/// and holds one record per writable key (about 256 B + the copy; 56 token accounts ≈ 23.5 KB with the holdings).
const RAW_MAX: usize = 165;

/// One writable committed key as the last step left it.
struct Rec {
    lamports: u64,
    owner: [u8; 32],
    len: usize,
    raw: std::vec::Vec<u8>, // the data, or its sha256 when longer than RAW_MAX
    held: Option<Held>,     // what it is to the vault (None: not vault-controlled)
    tok: Option<([u8; 32], [u8; 32], u64)>, // token account: (program, mint, amount)
}

/// V7 r4 final (reviewer R4F-1): of an account the upgradeable loader owns, only its header is compared (ProgramData 45 B:
/// tag, slot, authority; a buffer 37 B: tag, authority); lamports, owner and length are compared as for any account.
/// Anyone may enlarge a ProgramData (ExtendProgram needs no authority), and hashing all of it put governance upgrades
/// and key moves over 1.4M CU for about 5 SOL. The rest is bound elsewhere: the program bytes only change by an Upgrade
/// (the only loader steps a payload may hold are tags 3, 4 and 7, payload.rs loader_shape), whose buffer is checked
/// against its commitment before the CPIs and again right before the Upgrade (execute.rs check_keys and invoke_one,
/// check_upgrade_buffer); the authority is the header, and check_loader_outcome reads it after every execute.
fn compared<'a>(owner: &[u8; 32], d: &'a [u8]) -> &'a [u8] {
    if owner == &BPF_LOADER_UPGRADEABLE {
        let head = if d.len() >= 4 && rd_u32(d, 0) == 1 { 37 } else { PROGRAMDATA_META };
        return &d[..d.len().min(head)];
    }
    d
}

fn fill_raw(raw: &mut std::vec::Vec<u8>, owner: &[u8; 32], d: &[u8]) {
    let d = compared(owner, d);
    raw.clear();
    if d.len() <= RAW_MAX {
        raw.extend_from_slice(d);
    } else {
        raw.extend_from_slice(&sha256(d));
    }
}

fn token_of(a: &AccountInfo, d: &[u8]) -> Option<([u8; 32], [u8; 32], u64)> {
    (is_token_program(a.owner_bytes()) && is_token_account(d)).then(|| (*a.owner_bytes(), *key_at(d, 0), rd_u64(d, 64)))
}

fn controlled(a: &AccountInfo, vault: &[u8; 32], keys_ai: &[AccountInfo]) -> Result<Option<Held>, ProgramError> {
    match holding(a, vault, keys_ai)? {
        Some(h) => Ok(Some(h)),
        None => fees_held(a, keys_ai, vault),
    }
}

#[inline(never)]
fn record(a: &AccountInfo, vault: &[u8; 32], keys_ai: &[AccountInfo]) -> Result<Rec, ProgramError> {
    let d = a.try_borrow()?;
    let mut raw = std::vec::Vec::new();
    fill_raw(&mut raw, a.owner_bytes(), &d);
    let tok = token_of(a, &d);
    drop(d);
    Ok(Rec { lamports: a.lamports(), owner: *a.owner_bytes(), len: a.data_len(), raw, held: controlled(a, vault, keys_ai)?, tok })
}

fn unchanged(a: &AccountInfo, r: &Rec) -> Result<bool, ProgramError> {
    if a.lamports() != r.lamports || a.owner_bytes() != &r.owner || a.data_len() != r.len {
        return Ok(false);
    }
    let d = a.try_borrow()?;
    let d = compared(a.owner_bytes(), &d);
    Ok(if d.len() <= RAW_MAX { d[..] == r.raw[..] } else { sha256(d)[..] == r.raw[..] })
}

/// Per asset: L (drops of what the vault controlled before a step) and G (rises where it does not control after).
struct Sums(std::vec::Vec<([u8; 32], u64, u64)>);
impl Sums {
    fn add(&mut self, asset: &[u8; 32], l: u64, g: u64) -> ProgramResult {
        if l == 0 && g == 0 {
            return Ok(());
        }
        let e = match self.0.iter().position(|e| &e.0 == asset) {
            Some(i) => &mut self.0[i],
            None => {
                self.0.push((*asset, 0, 0));
                self.0.last_mut().unwrap()
            }
        };
        e.1 = e.1.checked_add(l).ok_or(ProgramError::ArithmeticOverflow)?;
        e.2 = e.2.checked_add(g).ok_or(ProgramError::ArithmeticOverflow)?;
        Ok(())
    }
}

/// 1.11 steps 2 and 3 after one vault-issued CPI. Unchanged keys skip measurement unless fee-sensitive,
/// but mints whose authority rules depend on other balances are still control-checked after every step.
/// Every other writable key: measured, control-checked
/// against the state before the execute (`pre`), loader outcome; then its record is replaced.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn step_check(view: &ExecView, keys_ai: &[AccountInfo], vault_ai: &AccountInfo, recs: &mut [Option<Rec>], pre: &mut [crate::instructions::execute::Pre; MAX_KEYS], vault: &[u8; 32],
    peers: &[[u8; 32]], human: bool, sums: &mut Sums, step_m: &mut [u64; MAX_KEYS], rent: &Rent) -> ProgramResult {
    if vault_ai.owner_bytes() != &SYSTEM_PROGRAM || vault_ai.data_len() != 0 {
        return Err(VaultError::VaultTampered.into());
    }
    for i in 0..view.n_keys {
        let Some(r) = recs[i].as_mut() else { continue };
        let a = &keys_ai[i];
        if unchanged(a, r)? && !r.held.as_ref().is_some_and(|h| h.fee_sensitive()) {
            // These mint rules depend on other committed accounts too (round 5 N1/N3).
            if crate::instructions::execute::balance_sensitive(pre[i]) {
                crate::instructions::execute::post_check_to(a, pre[i], vault, peers, human, keys_ai)?;
            }
            continue;
        }
        crate::instructions::execute::post_check_to(a, pre[i], vault, peers, human, keys_ai)?;
        crate::instructions::execute::lower_supply_to(a, &mut pre[i], vault, peers)?; // audit r4 (reviewer H1)
        if a.owner_bytes() == &BPF_LOADER_UPGRADEABLE {
            view.loader_outcome(i, a.owner_bytes(), &a.try_borrow()?, vault)?;
        }
        let now_held = controlled(a, vault, keys_ai)?;
        let d = a.try_borrow()?;
        let tok = token_of(a, &d);
        // owner 11-22 item 34: measured always; an empty declaration declares every asset 0 (check_declaration).
        {
            if let Some(h) = &r.held {
                drop(d);
                step_m[i] = step_m[i].saturating_add(crate::instructions::execute::minted_part(a, h)?);
                sums.add(&h.asset(a.address().as_array()), loss(a, h, vault, keys_ai, rent, crate::instructions::execute::dust_to_vault(view, i, h, vault)?)?, 0)?;
            } else {
                drop(d);
            }
            if !now_held.is_some_and(|h| h.own_lamports) {
                // Audit r2 (reviewer program L1): an account whose SOL was the vault's at this step's start and is not now
                // (a token account made the vault's in an earlier step, then handed to another owner) takes all its SOL
                // out; otherwise only what arrived counts.
                let was_own = r.held.as_ref().is_some_and(|h| h.own_lamports);
                sums.add(&NATIVE_MINT, 0, if was_own { a.lamports() } else { a.lamports().saturating_sub(r.lamports) })?;
            }
            // Tokens arriving count unless the account is the vault's own token account (audit r5, reviewer program M: a
            // third party's account that only holds fees withheld under a vault fee authority is not the vault's).
            if !now_held.as_ref().is_some_and(|h| h.kind == crate::instructions::execute::H_TOKEN) {
                if let Some((prog, mint, amount)) = tok {
                    // A wrapped-SOL account rises only in lamports, counted above.
                    if mint != NATIVE_MINT {
                        let was = match r.tok {
                            Some((p0, m0, a0)) if p0 == prog && m0 == mint => a0,
                            _ => 0,
                        };
                        sums.add(&mint, 0, amount.saturating_sub(was))?;
                    }
                }
            }
        }
        let d = a.try_borrow()?;
        fill_raw(&mut r.raw, a.owner_bytes(), &d);
        drop(d);
        (r.lamports, r.owner, r.len, r.held, r.tok) = (a.lamports(), *a.owner_bytes(), a.data_len(), now_held, tok);
    }
    Ok(())
}

/// 1.11 step 5: outflow(a) = max(G(a), L(a)) within the declared maximum; zero for every undeclared asset, so with an
/// empty declaration nothing may leave (owner 11-22 item 34; agents cannot pass an empty one: v5.rs).
fn check_declaration(view: &ExecView, sums: &Sums) -> ProgramResult {
    // Audit r21 (reviewer F6): "any amount of SOL" (UNBOUNDED_SOL or more) only for a payload that is exactly one loader
    // Upgrade; Finalize5 refuses it already, kept here too.
    view.check_unbounded_sol()?;
    for (asset, l, g) in sums.0.iter() {
        let out = (*l).max(*g);
        let max = (0..view.n_decl).map(|k| view.decl(k)).find(|(a, _)| *a == asset).map_or(0, |(_, m)| m);
        if out > max {
            return Err(VaultError::DeclarationExceeded.into());
        }
    }
    Ok(())
}

/// 1.12 before any CPI, for the queue path: H humans always; with fewer than M humans the approvals must reach M
/// structurally and the class must let agents count (their measured check is `charge_agents`, after the steps).
/// Returns whether agents are needed.
pub(crate) fn counted_exec(cfg: &[u8], p: &[u8]) -> Result<bool, ProgramError> {
    let humans = (p[P_BITMAP] & !cfg[C_AGENT_MASK]).count_ones() as u8;
    if humans < cfg[C_HUMAN_FLOOR] {
        return Err(VaultError::BelowThreshold.into());
    }
    if humans >= cfg[C_THRESHOLD] {
        return Ok(false); // humans alone carry it: no agent check, no charge
    }
    if p[P_BITMAP].count_ones() < cfg[C_THRESHOLD] as u32 || p[P5_CLASS] == 0 {
        return Err(VaultError::BelowThreshold.into());
    }
    Ok(true)
}

/// 1.12 and 1.13 after the steps: choose agents from B(p) in ascending seat order until humans + chosen = M. An agent
/// qualifies if, after rolling its window, every asset with outflow > 0 is one of its assets, within its maximum,
/// and window_used + outflow ≤ budget by checked addition (invariant 31; an overflow does not qualify), and holds
/// `must_hold` (SWAP: out_mint) as an asset. Only chosen
/// agents' records are written. Fewer than needed: BelowThreshold (the whole execute reverts).
#[inline(never)]
pub(crate) fn charge_agents(cfg: &mut [u8], p: &[u8], out: &[([u8; 32], u64)], t: i64, must_hold: Option<&[u8; 32]>) -> ProgramResult {
    let humans = (p[P_BITMAP] & !cfg[C_AGENT_MASK]).count_ones() as u8;
    let mut need = cfg[C_THRESHOLD].saturating_sub(humans);
    let agents = p[P_BITMAP] & cfg[C_AGENT_MASK];
    for s in 0..MAX_MEMBERS {
        if need == 0 {
            break;
        }
        if agents & (1 << s) == 0 {
            continue;
        }
        let at = C_AGENT_SCOPE + SCOPE_LEN * s;
        let mut r = [0u8; SCOPE_LEN];
        r.copy_from_slice(&cfg[at..at + SCOPE_LEN]);
        let start = rd_i64(&r, S_WINDOW_START);
        if t >= start.saturating_add(rd_u32(&r, S_PERIOD) as i64) {
            wr_i64(&mut r, S_WINDOW_START, t);
            for k in 0..4 {
                wr_u64(&mut r, S_ASSETS + ASSET_LEN * k + 48, 0);
            }
        }
        if must_hold.is_none_or(|a| scope_asset(&r, a).is_some()) && qualifies(&mut r, out) {
            cfg[at..at + SCOPE_LEN].copy_from_slice(&r);
            need -= 1;
        }
    }
    if need > 0 {
        return Err(VaultError::BelowThreshold.into());
    }
    Ok(())
}

fn qualifies(r: &mut [u8], out: &[([u8; 32], u64)]) -> bool {
    for (asset, o) in out {
        if *o == 0 {
            continue;
        }
        let Some(e) = scope_asset(r, asset) else { return false };
        if *o > rd_u64(r, e + 32) {
            return false;
        }
        match rd_u64(r, e + 48).checked_add(*o) {
            Some(u) if u <= rd_u64(r, e + 40) => wr_u64(r, e + 48, u),
            _ => return false,
        }
    }
    true
}

/// The lane path (ExecuteConfig5): settings changes are class 0, so humans only.
pub(crate) fn counted(cfg: &[u8], p: &[u8]) -> ProgramResult {
    let humans = (p[P_BITMAP] & !cfg[C_AGENT_MASK]).count_ones() as u8;
    if humans < cfg[C_THRESHOLD] || humans < cfg[C_HUMAN_FLOOR] {
        return Err(VaultError::BelowThreshold.into());
    }
    Ok(())
}

pub fn process(data: &[u8], accounts: &[AccountInfo]) -> ProgramResult {
    if accounts.len() < 5 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (config, proposal, buffer, vault_ai, recipient) = (&accounts[0], &accounts[1], &accounts[2], &accounts[3], &accounts[4]);
    let all = &accounts[5..];
    if data.len() < 8 {
        return Err(VaultError::MalformedData.into());
    }
    let (idx, fill) = (rd_u64(data, 0), &data[8..]);
    let t = now()?;

    let buf = buffer.try_borrow()?;
    let (vault, vault_bump, hash, fills, n_fill, need_agents, human, keys_ai) = {
        let mut cfg = config.try_borrow_mut()?;
        check_config5(config.owner_bytes(), &cfg)?;
        let p = proposal.try_borrow()?;
        check_proposal5(config.address().as_array(), &cfg, proposal.owner_bytes(), &p)?;
        check_buffer(proposal.address().as_array(), &p, buffer.address().as_array(), buffer.owner_bytes(), &buf)?;
        ready(&cfg, &p, KIND_EXEC, idx, recipient, t)?;
        let need_agents = counted_exec(&cfg, &p)?;
        // Queue order (2.1 rule 2): only the head executes. Lane proposals never reach this tag.
        if idx & LANE_BIT != 0 || p[P5_ADMISSION] != ADMISSION_QUEUE {
            return Err(VaultError::WrongKind.into());
        }
        if idx != rd_u64(&cfg, C_NEXT_EXEC) {
            return Err(VaultError::NotHead.into());
        }
        let vault = *key_at(&cfg, C_VAULT);
        if vault_ai.address().as_array() != &vault {
            return Err(VaultError::InvalidPda.into());
        }
        let view = ExecView::parse5(&buf[BUFFER_HEADER..])?;
        view.validate_fills()?;
        let (fills, total) = view.fills()?;
        if fill.len() != total {
            return Err(VaultError::MalformedData.into());
        }
        // A full human quorum of a class-zero execution: the only one that may sign as the issuer or move powers out.
        let human = !need_agents && p[P5_CLASS] == 0;
        crate::instructions::execute::check_issuer_access(&view, &vault, human)?;
        let (keys_ai, ptr) = crate::instructions::gov::exec_keys(all, view.n_keys);
        check_keys(&view, keys_ai, &vault)?;
        crate::instructions::execute::check_fill_sources(&view, keys_ai, &vault)?;
        let governance = crate::instructions::gov::is_governance(config.address().as_array(), ptr)?;
        check_loader_accounts(&view, keys_ai, &vault, governance, true)?;
        // State before any CPI: the queue moves on and the proposer entry's open count is released, once.
        wr_u64(&mut cfg, C_NEXT_EXEC, idx + 1);
        wr_i64(&mut cfg, C_HEAD_SINCE, t);
        let j = C_PROPOSER_OPEN + 4 * p[P5_ADMISSION_SLOT] as usize;
        let open = rd_u32(&cfg, j).checked_sub(1).ok_or(ProgramError::ArithmeticOverflow)?;
        wr_u32(&mut cfg, j, open);
        (vault, cfg[C_VAULT_BUMP], *key_at(&p, P_PAYLOAD_HASH), fills, view.n_fill, need_agents, human, keys_ai)
    };

    drop(buf);
    write_fills(buffer, BUFFER_HEADER, &fills[..n_fill], fill)?;
    let buf = buffer.try_borrow()?;
    let view = ExecView::parse5(&buf[BUFFER_HEADER..])?;
    let mut pre = snapshot_keys(&view, keys_ai, &vault)?;
    let mut hooks = crate::instructions::execute::snapshot_hooks(view.n_keys, keys_ai, &vault)?;
    let fees = crate::instructions::execute::snapshot_fees(view.n_keys, keys_ai)?;
    let held = snapshot_holdings(&view, keys_ai, &vault)?;
    let mut recs = std::vec::Vec::with_capacity(view.n_keys);
    for i in 0..view.n_keys {
        recs.push(if view.flags(i) & F_WRITABLE != 0 { Some(record(&keys_ai[i], &vault, keys_ai)?) } else { None });
    }
    let mut sums = Sums(std::vec::Vec::with_capacity(8));
    let rent = Rent::get()?;
    let peers = crate::instructions::execute::peer_issuers(keys_ai, human)?;

    let vb = [vault_bump];
    let seeds = [Seed::from(config.address().as_array()), Seed::from(VAULT_SEED), Seed::from(&vb)];
    let signer = [Signer::from(&seeds)];
    let mut mint_m = minting(&held);
    let mut step_m = [0u64; MAX_KEYS];
    view.for_each_ix(|ix| {
        invoke_with_issuer(&view, &ix, keys_ai, &signer, &vault)?;
        step_check(&view, keys_ai, vault_ai, &mut recs, &mut pre, &vault, &peers, human, &mut sums, &mut step_m, &rent)?;
        crate::instructions::execute::check_confidential(&view, &ix, keys_ai, &pre, &vault)?; // owner 11-22 F1
        crate::instructions::execute::check_hooks(view.n_keys, keys_ai, &mut hooks, &vault)?; // owner 11-22 item 10
        crate::instructions::execute::check_fees(&fees, keys_ai, &pre)?; // owner 11-22 item 16
        count_minting(keys_ai, &held, &mut mint_m) // audit r7 (reviewers program M)
    })?;

    // End checks: rent on the config's live length (M16), the signed spend limits per holding, the declaration, the
    // agents' budgets when humans alone are short of M (1.12, 1.13), the loader outcome (1.17 rule 6).
    if config.lamports() < rent.minimum_balance(config.data_len()) {
        return Err(VaultError::ConfigRentViolation.into());
    }
    check_limits(&view, keys_ai, &held, &mint_m, &vault)?;
    // Audit r8 (reviewer program M): everything a vault mint minted counts against its declaration and the agents' budgets,
    // as in the spend limit; a step that starts with the mint closed (re-created and minted in one CPI) has no holding
    // to measure there. Only what the steps did not already count for that mint is added (audit r9, reviewer M, reviewer L:
    // a maximum against the asset's whole sum let another account's loss of the same asset hide it).
    {
        for i in 0..view.n_keys {
            if let Some(h) = held[i].as_ref().filter(|h| h.kind == crate::instructions::execute::H_MINT && h.auth) {
                // Minting only (audit r10, reviewer M, reviewer L): the steps already counted fees withdrawn and other assets'
                // losses at this index; only minting they did not see (inside one CPI) is added here.
                let minted = crate::instructions::execute::with_minting(crate::instructions::execute::minted_part(&keys_ai[i], h)?, h, mint_m[i]);
                sums.add(&h.asset(keys_ai[i].address().as_array()), minted.saturating_sub(step_m[i]), 0)?;
            }
        }
    }
    check_declaration(&view, &sums)?;
    if need_agents {
        let out: std::vec::Vec<([u8; 32], u64)> = sums.0.iter().map(|(a, l, g)| (*a, (*l).max(*g))).collect();
        charge_agents(&mut config.try_borrow_mut()?, &proposal.try_borrow()?, &out, t, None)?;
    }
    check_loader_outcome(&view, keys_ai, &vault)?;
    drop(buf);
    close_to(proposal, recipient)?;
    close_to(buffer, recipient)?;
    sol_log_data(&[b"PQ5", &[0x05], &idx.to_le_bytes(), &[KIND_EXEC], &hash]);
    Ok(())
}
