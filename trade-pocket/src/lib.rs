// pinocchio's entrypoint macro references cfg(custom-heap)/cfg(custom-panic); harmless, silenced as in V6.
#![allow(unexpected_cfgs)]

//! Trade pocket (localnet prototype, research/trading-pocket.md). A pocket is a set of SPL Token accounts whose
//! token owner is this program's PDA `auth`. Two keys act on it:
//!   - the OWNER (in production the V6 vault PDA, signing through an ordinary proposal) creates the pocket, sets the
//!     venue list and the trading key, revokes, deposits and withdraws;
//!   - the TRADER (a hot key) may only call TRADE: one CPI into a venue program on the owner's list, with `auth`
//!     signing. Around that CPI the program checks that every registered account is still a plain token account owned
//!     by `auth` (same mint, no delegate, no close authority), that the input fell by at most `max_in`, that the output
//!     rose by at least `min_out`, that no other registered account fell, and that `auth` lost no lamports. A
//!     wrapped-SOL account must be synced before the call (amount = lamports - its stored reserve), and no registered
//!     account's lamports outside its token amount may fall, so SOL leaves a wrapped-SOL account only with its amount.
//! Any failed check fails the instruction, so the runtime undoes the venue's changes too.
use pinocchio::{
    cpi::{invoke_signed_with_slice, Seed, Signer},
    entrypoint,
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::create_account_with_minimum_balance_signed;

pub mod oracle;
use oracle::{read_price, value_micro, FEED_NONE, FEED_PYTH_V2};

pub mod ix {
    pub const INIT: u8 = 0;
    pub const SET_VENUES: u8 = 1;
    pub const SET_TRADER: u8 = 2;
    pub const REVOKE: u8 = 3;
    pub const DEPOSIT: u8 = 4;
    pub const WITHDRAW: u8 = 5;
    pub const TRADE: u8 = 6;
    pub const SET_RISK: u8 = 7;
    pub const SET_FEED: u8 = 8;
    pub const REVOKE_SELF: u8 = 9;
    pub const SWEEP: u8 = 10;
    pub const CLOSE: u8 = 11;
    pub const RESCUE: u8 = 12;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PocketError {
    NotOwner = 6000,
    NotTrader = 6001,
    Revoked = 6002,
    VenueNotAllowed = 6003,
    VenueForbidden = 6004,
    BadPocket = 6005,
    BadAuth = 6006,
    BadTokenAccount = 6007,
    NotRegistered = 6008,
    AccountsMismatch = 6009,
    TooManyIn = 6010,
    OutputShort = 6011,
    OtherAccountFell = 6012,
    AccountChanged = 6013,
    AuthChanged = 6014,
    BadData = 6015,
    OracleMissing = 6016,
    OracleBad = 6017,
    OracleStale = 6018,
    PriceDeviation = 6019,
    MathOverflow = 6020,
    DailyNotional = 6021,
    DailyLoss = 6022,
    NativeMismatch = 6023,
    Unpriced = 6024,
}
impl From<PocketError> for ProgramError {
    fn from(e: PocketError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

pub const TOKEN_PROGRAM: [u8; 32] = [
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237, 95, 91, 55, 145,
    58, 140, 245, 133, 126, 255, 0, 169,
]; // TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA
pub const TOKEN_2022_PROGRAM: [u8; 32] = [
    6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228, 108, 205, 218, 182, 26, 252, 77, 131, 185, 13, 39, 254,
    189, 249, 40, 216, 161, 139, 252,
]; // TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb
pub const SYSTEM_PROGRAM: [u8; 32] = [0; 32];
/// pythWSnswVUd12oZpeFP8e9CVaEqJg25g1Vtc2biRsT (Pyth push oracle: its price accounts are PDAs [shard u16 LE, feed id]).
pub const PYTH_PUSH_ORACLE: [u8; 32] = [
    12, 74, 160, 18, 142, 149, 211, 225, 98, 42, 165, 1, 197, 133, 169, 235, 7, 179, 115, 84, 193, 8, 234, 11, 121, 27,
    69, 109, 199, 238, 163, 54,
];

pub const MAX_VENUES: usize = 8;
pub const MAX_ACCOUNTS: usize = 8;
pub const DISC: [u8; 8] = *b"TPOCKET1";
// Pocket state layout.
pub const S_OWNER: usize = 8;
pub const S_TRADER: usize = 40; // all zero = revoked / no trader
pub const S_AUTH: usize = 72;
pub const S_AUTH_BUMP: usize = 104;
pub const S_BUMP: usize = 105;
pub const S_NVEN: usize = 106;
pub const S_NACC: usize = 107;
pub const S_ID: usize = 108;
pub const S_VENUES: usize = 140;
pub const S_ACCOUNTS: usize = S_VENUES + 32 * MAX_VENUES;
// Price check (owner sets; off while max_age = 0).
pub const S_MAX_AGE: usize = S_ACCOUNTS + 32 * MAX_ACCOUNTS; // u32 seconds; 0 = price check off
pub const S_MAX_DEV: usize = S_MAX_AGE + 4; // u16 bps, <= 10_000
pub const S_DAY_NOTIONAL: usize = S_MAX_DEV + 2; // u64 micro-quote per rolling 24 h; 0 = no limit
pub const S_DAY_LOSS: usize = S_DAY_NOTIONAL + 8; // u64 micro-quote per rolling 24 h; 0 = no limit
pub const S_RISK_FLAGS: usize = S_DAY_LOSS + 8; // u8, RISK_* bits; all clear after INIT
pub const S_FEEDS: usize = S_RISK_FLAGS + 1; // one entry per registered account, same order
pub const FEED_LEN: usize = 66; // kind u8, mint decimals u8, price account [32], feed id [32]
// Rolling 24 h window: 25 hourly buckets (hour u64, value given u64, shortfall u64), chain clock. A bucket counts
// while its hour is within the last 24 whole hours, so a trade is counted for at least 24 h and at most 25 h.
pub const S_BINS: usize = S_FEEDS + FEED_LEN * MAX_ACCOUNTS;
pub const NBINS: usize = 25;
pub const BIN_LEN: usize = 24;
pub const POCKET_LEN: usize = S_BINS + BIN_LEN * NBINS;
/// SET_RISK flag bits: each unlocks something that is otherwise refused, so an unbounded setting is always a
/// deliberate owner choice, never a default. A fresh pocket has none set and cannot trade until SET_RISK.
pub const RISK_UNPRICED_OK: u8 = 1; // trading allowed while the price check is off (max_age = 0)
pub const RISK_NO_NOTIONAL_LIMIT: u8 = 2; // price check on with day_notional = 0 (no daily notional limit)
pub const RISK_NO_LOSS_LIMIT: u8 = 4; // price check on with day_loss = 0 (no daily loss limit)
pub const RISK_FLAGS_ALL: u8 = RISK_UNPRICED_OK | RISK_NO_NOTIONAL_LIMIT | RISK_NO_LOSS_LIMIT;
pub const SET_RISK_LEN: usize = 23;
/// How far a price's publication time may lie ahead of the chain clock and still be accepted, in seconds. Pyth
/// publication times come from its publishers' clocks; Solana's clock is a stake-weighted validator estimate and may
/// trail them by a few seconds. A price published further ahead than this is refused as outside the freshness window,
/// like one older than `max_age`.
pub const MAX_FUTURE_SECS: i64 = 10;

// SPL Token account layout (165 bytes).
const T_LEN: usize = 165;
const T_MINT: usize = 0;
const T_OWNER: usize = 32;
const T_AMOUNT: usize = 64;
const T_DELEGATE: usize = 72; // COption<Pubkey>: 4-byte tag + 32
const T_STATE: usize = 108;
const T_NATIVE: usize = 109; // COption<u64>: 4-byte tag + the rent-exempt reserve of a wrapped-SOL account
const T_DELEGATED: usize = 121;
const T_CLOSE: usize = 129; // COption<Pubkey>
// SPL Token mint layout (82 bytes).
const M_LEN: usize = 82;
const M_DECIMALS: usize = 44;

entrypoint!(process_instruction);

fn process_instruction(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let (op, data) = data.split_first().ok_or(PocketError::BadData)?;
    match *op {
        ix::INIT => init(program_id, accounts, data),
        ix::SET_VENUES => set_venues(program_id, accounts, data),
        ix::SET_TRADER => set_trader(program_id, accounts, data),
        ix::REVOKE => revoke(program_id, accounts),
        ix::DEPOSIT => deposit(program_id, accounts, data),
        ix::WITHDRAW => withdraw(program_id, accounts, data),
        ix::TRADE => trade(program_id, accounts, data),
        ix::SET_RISK => set_risk(program_id, accounts, data),
        ix::SET_FEED => set_feed(program_id, accounts, data),
        ix::REVOKE_SELF => revoke_self(program_id, accounts),
        ix::SWEEP => sweep(program_id, accounts),
        ix::CLOSE => close(program_id, accounts),
        ix::RESCUE => rescue(program_id, accounts, data),
        _ => Err(PocketError::BadData.into()),
    }
}

pub(crate) fn key(a: &AccountView) -> &[u8; 32] {
    a.address().as_array()
}
pub(crate) fn owner_of(a: &AccountView) -> &[u8; 32] {
    // SAFETY: no assign happens while this reference is alive.
    unsafe { a.owner() }.as_array()
}
fn rd_u32(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(d[at..at + 4].try_into().unwrap())
}
fn rd_u16(d: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(d[at..at + 2].try_into().unwrap())
}
fn rd_u64(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(d[at..at + 8].try_into().unwrap())
}
fn arr32(d: &[u8], at: usize) -> [u8; 32] {
    d[at..at + 32].try_into().unwrap()
}

/// A venue the owner may list: not this program, not a token program, not the System program.
fn check_venues(program_id: &Address, venues: &[u8]) -> ProgramResult {
    if venues.len() % 32 != 0 || venues.len() / 32 > MAX_VENUES {
        return Err(PocketError::BadData.into());
    }
    for (i, v) in venues.chunks(32).enumerate() {
        if v == program_id.as_array() || v == TOKEN_PROGRAM || v == TOKEN_2022_PROGRAM || v == SYSTEM_PROGRAM {
            return Err(PocketError::VenueForbidden.into()); // guard: venue-forbidden
        }
        if venues[..i * 32].chunks(32).any(|w| w == v) {
            return Err(PocketError::BadData.into());
        }
    }
    Ok(())
}

/// A token account the pocket may hold: classic SPL Token, initialized, token owner = auth, no delegate, no close
/// authority. Token-2022 accounts are refused in this prototype (extensions are a separate review).
fn check_token_account(a: &AccountView, auth: &[u8; 32]) -> Result<(), ProgramError> {
    if owner_of(a) != &TOKEN_PROGRAM || a.data_len() != T_LEN {
        return Err(PocketError::BadTokenAccount.into());
    }
    let d = a.try_borrow()?;
    if &d[T_OWNER..T_OWNER + 32] != auth {
        return Err(PocketError::AccountChanged.into()); // guard: post-token-owner
    }
    if d[T_DELEGATE..T_DELEGATE + 4] != [0; 4] || rd_u64(&d, T_DELEGATED) != 0 {
        return Err(PocketError::AccountChanged.into()); // guard: post-delegate
    }
    if d[T_CLOSE..T_CLOSE + 4] != [0; 4] {
        return Err(PocketError::AccountChanged.into()); // guard: post-close-authority
    }
    if d[T_STATE] != 1 {
        return Err(PocketError::AccountChanged.into()); // guard: token-state
    }
    Ok(())
}

/// The pocket state, checked: this program owns it, it is initialized, and its address is the one its seeds give.
fn load<'a>(program_id: &Address, state: &'a AccountView) -> Result<pinocchio::account::Ref<'a, [u8]>, ProgramError> {
    if !state.owned_by(program_id) || state.data_len() != POCKET_LEN {
        return Err(PocketError::BadPocket.into()); // guard: state-owner
    }
    let d = state.try_borrow()?;
    if d[..8] != DISC {
        return Err(PocketError::BadPocket.into()); // guard: state-disc
    }
    Ok(d)
}

fn require_owner(program_id: &Address, state: &AccountView, owner: &AccountView) -> ProgramResult {
    let d = load(program_id, state)?;
    if !owner.is_signer() || key(owner) != &arr32(&d, S_OWNER) {
        return Err(PocketError::NotOwner.into()); // guard: owner-sig
    }
    Ok(())
}

fn registered(d: &[u8], k: &[u8; 32]) -> bool {
    (0..d[S_NACC] as usize).any(|i| &d[S_ACCOUNTS + 32 * i..S_ACCOUNTS + 32 * i + 32] == k)
}

/// 0 INIT. Accounts: state (w), owner (s), payer (w, s), auth, system program, then 1..=8 token accounts to register.
/// Data: id [32], trader [32], venues [32 × n].
fn init(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, owner, payer, auth, _system, toks @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() < 64 {
        return Err(PocketError::BadData.into());
    }
    let (id, trader, venues) = (&data[..32], &data[32..64], &data[64..]);
    if !owner.is_signer() {
        return Err(PocketError::NotOwner.into()); // guard: init-owner-sig
    }
    if trader == [0u8; 32] || toks.is_empty() || toks.len() > MAX_ACCOUNTS {
        return Err(PocketError::BadData.into()); // guard: init-args
    }
    check_venues(program_id, venues)?;
    let (want_state, bump) = Address::find_program_address(&[b"pocket", key(owner), id], program_id);
    if state.address() != &want_state {
        return Err(PocketError::BadPocket.into());
    }
    let (want_auth, auth_bump) = Address::find_program_address(&[b"auth", key(state)], program_id);
    if auth.address() != &want_auth {
        return Err(PocketError::BadAuth.into()); // guard: init-auth-pda
    }
    for (i, t) in toks.iter().enumerate() {
        check_token_account(t, key(auth))?;
        if toks[..i].iter().any(|u| key(u) == key(t)) {
            return Err(PocketError::BadData.into());
        }
    }
    let b = [bump];
    let seeds = [Seed::from(b"pocket"), Seed::from(key(owner)), Seed::from(id), Seed::from(&b)];
    // Only a fresh address: the helper below assigns, and the System program's Assign is a no-op on an account this
    // program already owns, so without this an existing pocket would be re-initialized.
    if owner_of(state) != &SYSTEM_PROGRAM || state.data_len() != 0 {
        return Err(PocketError::BadPocket.into()); // guard: init-fresh
    }
    // Not a plain CreateAccount: that fails on an address holding any lamports, so anyone could block this pocket by
    // sending SOL to its (predictable) address first. This tops the account up to the rent minimum if needed, then
    // assigns and allocates it; lamports sent there earlier stay in the state and come back on CLOSE.
    create_account_with_minimum_balance_signed(state, POCKET_LEN, program_id, payer, None, &[Signer::from(&seeds)])?;
    let mut d = state.try_borrow_mut()?;
    d[..8].copy_from_slice(&DISC);
    d[S_OWNER..S_OWNER + 32].copy_from_slice(key(owner));
    d[S_TRADER..S_TRADER + 32].copy_from_slice(trader);
    d[S_AUTH..S_AUTH + 32].copy_from_slice(key(auth));
    d[S_AUTH_BUMP] = auth_bump;
    d[S_BUMP] = bump;
    d[S_NVEN] = (venues.len() / 32) as u8;
    d[S_NACC] = toks.len() as u8;
    d[S_ID..S_ID + 32].copy_from_slice(id);
    d[S_VENUES..S_VENUES + venues.len()].copy_from_slice(venues);
    for (i, t) in toks.iter().enumerate() {
        d[S_ACCOUNTS + 32 * i..S_ACCOUNTS + 32 * i + 32].copy_from_slice(key(t));
    }
    Ok(())
}

/// 1 SET_VENUES (owner). Accounts: state (w), owner (s). Data: venues [32 × n], n ≤ 8; replaces the list.
fn set_venues(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, owner, ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    require_owner(program_id, state, owner)?;
    check_venues(program_id, data)?;
    let mut d = state.try_borrow_mut()?;
    d[S_VENUES..S_ACCOUNTS].fill(0);
    d[S_VENUES..S_VENUES + data.len()].copy_from_slice(data);
    d[S_NVEN] = (data.len() / 32) as u8;
    Ok(())
}

/// 2 SET_TRADER (owner). Accounts: state (w), owner (s). Data: new trading key [32], not zero.
fn set_trader(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, owner, ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    require_owner(program_id, state, owner)?;
    if data.len() != 32 || data == [0u8; 32] {
        return Err(PocketError::BadData.into());
    }
    state.try_borrow_mut()?[S_TRADER..S_TRADER + 32].copy_from_slice(data);
    Ok(())
}

/// 3 REVOKE (owner). Accounts: state (w), owner (s). Clears the trading key; trades stop at once.
fn revoke(program_id: &Address, accounts: &[AccountView]) -> ProgramResult {
    let [state, owner, ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    require_owner(program_id, state, owner)?;
    state.try_borrow_mut()?[S_TRADER..S_TRADER + 32].fill(0);
    Ok(())
}

fn token_transfer(
    token: &AccountView,
    from: &AccountView,
    to: &AccountView,
    authority: &AccountView,
    amount: u64,
    signer: &[Signer],
) -> ProgramResult {
    if key(token) != &TOKEN_PROGRAM {
        return Err(PocketError::BadTokenAccount.into()); // guard: transfer-token-program
    }
    let mut data = [0u8; 9];
    data[0] = 3; // Transfer
    data[1..].copy_from_slice(&amount.to_le_bytes());
    let metas = [
        InstructionAccount::writable(from.address()),
        InstructionAccount::writable(to.address()),
        InstructionAccount::readonly_signer(authority.address()),
    ];
    let ix = InstructionView { program_id: token.address(), accounts: &metas, data: &data };
    invoke_signed_with_slice(&ix, &[from, to, authority], signer)
}

/// 4 DEPOSIT (owner). Accounts: state, owner (s), source (w, token owner = owner), destination (w, registered),
/// token program. Data: amount u64. Anyone may also send tokens to a pocket account directly; that only adds.
fn deposit(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, owner, source, dest, token, ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    require_owner(program_id, state, owner)?;
    let amount = u64::from_le_bytes(data.try_into().map_err(|_| PocketError::BadData)?);
    if !registered(&load(program_id, state)?, key(dest)) {
        return Err(PocketError::NotRegistered.into());
    }
    token_transfer(token, source, dest, owner, amount, &[])
}

/// 5 WITHDRAW (owner). Accounts: state, owner (s), source (w, registered), destination (w), auth, token program.
/// Data: amount u64. The owner names the destination (its own token account, in a vault proposal).
fn withdraw(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, owner, source, dest, auth, token, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_owner(program_id, state, owner)?;
    let amount = u64::from_le_bytes(data.try_into().map_err(|_| PocketError::BadData)?);
    let ab = {
        let d = load(program_id, state)?;
        if !registered(&d, key(source)) {
            return Err(PocketError::NotRegistered.into());
        }
        if key(auth) != &arr32(&d, S_AUTH) {
            return Err(PocketError::BadAuth.into());
        }
        [d[S_AUTH_BUMP]]
    };
    let seeds = [Seed::from(b"auth"), Seed::from(key(state)), Seed::from(&ab)];
    token_transfer(token, source, dest, auth, amount, &[Signer::from(&seeds)])
}

/// 7 SET_RISK (owner). Accounts: state (w), owner (s). Data (23 bytes): max_age u32 (seconds; 0 turns the price
/// check off), max_dev u16 (bps the value received may fall short of the value given, at oracle prices; <= 10_000),
/// day_notional u64 and day_loss u64 (micro-quote units per rolling 24 h; 0 = no limit), flags u8 (RISK_* bits).
/// The limits are valued at oracle prices, so they need the price check on. The 24 h record is kept while they change.
/// Every unbounded setting needs its flag: price check off trades only with RISK_UNPRICED_OK; price check on with
/// day_notional = 0 needs RISK_NO_NOTIONAL_LIMIT, with day_loss = 0 RISK_NO_LOSS_LIMIT. A flag next to a non-zero
/// limit changes nothing (the limit applies).
/// What the limits bound: day_loss caps the shortfall measured at oracle prices. The oracle may trail the market by up
/// to max_age seconds (plus its own confidence band, which the check already counts against the trade), so the loss
/// against the live market per rolling 24 h can exceed day_loss by up to day_notional times the largest price move
/// within max_age. Without a loss limit the measured part is bounded only by day_notional x max_dev.
fn set_risk(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, owner, ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    require_owner(program_id, state, owner)?;
    if data.len() != SET_RISK_LEN {
        return Err(PocketError::BadData.into());
    }
    let (priced, flags) = (rd_u32(data, 0) != 0, data[22]);
    if flags & !RISK_FLAGS_ALL != 0 {
        return Err(PocketError::BadData.into()); // guard: risk-flag-bits
    }
    if priced && rd_u64(data, 6) == 0 && flags & RISK_NO_NOTIONAL_LIMIT == 0 {
        return Err(PocketError::BadData.into()); // guard: risk-notional-explicit
    }
    if priced && rd_u64(data, 14) == 0 && flags & RISK_NO_LOSS_LIMIT == 0 {
        return Err(PocketError::BadData.into()); // guard: risk-loss-explicit
    }
    if rd_u16(data, 4) > 10_000 {
        return Err(PocketError::BadData.into()); // guard: risk-dev-range
    }
    if rd_u32(data, 0) == 0 && (rd_u64(data, 6) != 0 || rd_u64(data, 14) != 0) {
        return Err(PocketError::BadData.into()); // guard: risk-limits-need-oracle
    }
    state.try_borrow_mut()?[S_MAX_AGE..S_MAX_AGE + SET_RISK_LEN].copy_from_slice(data);
    Ok(())
}

/// 8 SET_FEED (owner). Accounts: state (w), owner (s), the registered token account at `index`, its mint.
/// Data: index u8, kind u8 (0 = none, 1 = Pyth PriceUpdateV2), price account [32], feed id [32]. The mint's decimals
/// are read from the mint and stored, so the owner cannot get them wrong. For Pyth the price account must be the push
/// oracle's account for the feed (PDA [0u16 LE shard, feed id] of PYTH_PUSH_ORACLE), so a feed id and its account
/// cannot be mismatched.
fn set_feed(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, owner, tok, mint, ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    require_owner(program_id, state, owner)?;
    if data.len() != 66 || !(data[1] == FEED_NONE || data[1] == FEED_PYTH_V2) {
        return Err(PocketError::BadData.into());
    }
    let i = data[0] as usize;
    {
        let d = load(program_id, state)?;
        if i >= d[S_NACC] as usize {
            return Err(PocketError::BadData.into());
        }
        if key(tok) != &arr32(&d, S_ACCOUNTS + 32 * i) {
            return Err(PocketError::NotRegistered.into()); // guard: feed-account
        }
    }
    if key(mint) != &snap(tok)?.mint {
        return Err(PocketError::BadTokenAccount.into()); // guard: feed-mint
    }
    if owner_of(mint) != &TOKEN_PROGRAM || mint.data_len() != M_LEN {
        return Err(PocketError::BadTokenAccount.into()); // guard: feed-mint-owner
    }
    if data[1] == FEED_PYTH_V2 {
        let (push, _) = Address::find_program_address(&[&[0, 0], &data[34..66]], &Address::new_from_array(PYTH_PUSH_ORACLE));
        if push.as_array() != &data[2..34] {
            return Err(PocketError::OracleBad.into()); // guard: feed-push-address
        }
    }
    let decimals = mint.try_borrow()?[M_DECIMALS];
    let mut d = state.try_borrow_mut()?;
    let at = S_FEEDS + FEED_LEN * i;
    d[at] = data[1];
    d[at + 1] = decimals;
    d[at + 2..at + FEED_LEN].copy_from_slice(&data[2..]);
    Ok(())
}

/// 9 REVOKE_SELF (trader). Accounts: state (w), trading key (s). The trading key gives up its own rights (a kill
/// switch that only makes the pocket safer). The owner sets a new key with SET_TRADER.
fn revoke_self(program_id: &Address, accounts: &[AccountView]) -> ProgramResult {
    let [state, trader, ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    {
        let d = load(program_id, state)?;
        if !trader.is_signer() || key(trader) != &arr32(&d, S_TRADER) {
            return Err(PocketError::NotTrader.into()); // guard: revoke-self-sig
        }
    }
    state.try_borrow_mut()?[S_TRADER..S_TRADER + 32].fill(0);
    Ok(())
}

/// Move all of auth's lamports (sent to it by anyone) to `dest`, auth signing.
fn sweep_auth(state: &AccountView, auth: &AccountView, dest: &AccountView, auth_bump: u8) -> ProgramResult {
    let lamports = auth.lamports();
    if lamports == 0 {
        return Ok(());
    }
    let ab = [auth_bump];
    let seeds = [Seed::from(b"auth"), Seed::from(key(state)), Seed::from(&ab)];
    // A wrong `auth` fails here: the seeds sign only for the real one.
    pinocchio_system::instructions::Transfer { from: auth, to: dest, lamports }.invoke_signed(&[Signer::from(&seeds)])
}

/// 10 SWEEP (owner). Accounts: state, owner (s), auth (w), destination (w), System program.
fn sweep(program_id: &Address, accounts: &[AccountView]) -> ProgramResult {
    let [state, owner, auth, dest, _system, ..] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    require_owner(program_id, state, owner)?;
    let bump = load(program_id, state)?[S_AUTH_BUMP];
    sweep_auth(state, auth, dest, bump)
}

/// 11 CLOSE (owner). Accounts: state (w), owner (s), destination (w), auth (w), token program, System program, then
/// every registered token account (w) in order, then one owner-named token account (w) per registered account, same
/// order and mint, to receive its tokens. Moves each account's whole current balance (so tokens anyone sent later
/// cannot block it), closes each token account, sweeps auth, and closes the state; all rent goes to `destination`.
/// Every registered account must be closed together, so nothing is left that only a closed pocket could sign for.
fn close(program_id: &Address, accounts: &[AccountView]) -> ProgramResult {
    let [state, owner, dest, auth, token, _system, rest @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_owner(program_id, state, owner)?;
    let (toks, outs) = rest.split_at(rest.len() / 2);
    let bump = {
        let d = load(program_id, state)?;
        let n = d[S_NACC] as usize;
        if rest.len() != 2 * n || (0..n).any(|i| key(&toks[i]) != &arr32(&d, S_ACCOUNTS + 32 * i)) {
            return Err(PocketError::AccountsMismatch.into()); // guard: close-registered-set
        }
        d[S_AUTH_BUMP]
    };
    if key(token) != &TOKEN_PROGRAM {
        return Err(PocketError::BadTokenAccount.into()); // guard: close-token-program
    }
    let ab = [bump];
    let seeds = [Seed::from(b"auth"), Seed::from(key(state)), Seed::from(&ab)];
    for (t, out) in toks.iter().zip(outs) {
        let amount = snap(t)?.amount;
        if amount > 0 {
            token_transfer(token, t, out, auth, amount, &[Signer::from(&seeds)])?;
        }
        let metas = [
            InstructionAccount::writable(t.address()),
            InstructionAccount::writable(dest.address()),
            InstructionAccount::readonly_signer(auth.address()),
        ];
        let ix = InstructionView { program_id: token.address(), accounts: &metas, data: &[9] }; // CloseAccount
        invoke_signed_with_slice(&ix, &[t, dest, auth], &[Signer::from(&seeds)])?;
    }
    sweep_auth(state, auth, dest, bump)?;
    dest.set_lamports(dest.lamports().checked_add(state.lamports()).ok_or(PocketError::MathOverflow)?);
    state.set_lamports(0);
    state.close()
}

/// 12 RESCUE (owner). Accounts: state, owner (s), source (w: any SPL Token or Token-2022 account whose token owner is
/// auth, e.g. one created for auth by someone else), its mint, destination (w), auth, the source's token program, then
/// any extra accounts the token program needs (passed on as given, e.g. a transfer hook's). Data: amount u64.
/// TransferChecked, auth signing; the token program checks the source belongs to auth. TRADE refuses such accounts.
fn rescue(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, owner, source, mint, dest, auth, token, extra @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_owner(program_id, state, owner)?;
    let amount = u64::from_le_bytes(data.try_into().map_err(|_| PocketError::BadData)?);
    if key(token) != &TOKEN_PROGRAM && key(token) != &TOKEN_2022_PROGRAM {
        return Err(PocketError::BadTokenAccount.into()); // guard: rescue-token-program
    }
    let bump = load(program_id, state)?[S_AUTH_BUMP];
    let decimals = mint.try_borrow()?.get(M_DECIMALS).copied().ok_or(PocketError::BadTokenAccount)?;
    let mut ixd = [0u8; 10];
    ixd[0] = 12; // TransferChecked
    ixd[1..9].copy_from_slice(&amount.to_le_bytes());
    ixd[9] = decimals;
    let mut metas = Vec::with_capacity(4 + extra.len());
    metas.extend([
        InstructionAccount::writable(source.address()),
        InstructionAccount::readonly(mint.address()),
        InstructionAccount::writable(dest.address()),
        InstructionAccount::readonly_signer(auth.address()),
    ]);
    let mut infos = Vec::with_capacity(4 + extra.len());
    infos.extend([source, mint, dest, auth]);
    for a in extra {
        metas.push(InstructionAccount::new(a.address(), a.is_writable(), a.is_signer()));
        infos.push(a);
    }
    let ab = [bump];
    let seeds = [Seed::from(b"auth"), Seed::from(key(state)), Seed::from(&ab)];
    let ix = InstructionView { program_id: token.address(), accounts: &metas, data: &ixd };
    invoke_signed_with_slice(&ix, &infos, &[Signer::from(&seeds)])
}

#[derive(Clone, Copy)]
struct Feed {
    kind: u8,
    decimals: u8,
    address: [u8; 32],
    feed_id: [u8; 32],
}
fn feed(d: &[u8], i: usize) -> Feed {
    let at = S_FEEDS + FEED_LEN * i;
    Feed { kind: d[at], decimals: d[at + 1], address: arr32(d, at + 2), feed_id: arr32(d, at + 34) }
}

/// The price check after a trade: value received (at the low end of the oracle band) is at least value given (at the
/// high end) less `max_dev` bps. Returns (value given, shortfall) in micro-quote units for the daily limits.
fn price_check(now: i64, oracles: &[AccountView], feeds: [Feed; 2], max_age: u32, max_dev: u16, spent: u64, got: u64) -> Result<(u128, u128), ProgramError> {
    let mut p = [None; 2];
    let latest = now.checked_add(MAX_FUTURE_SECS).ok_or(PocketError::MathOverflow)?;
    for j in 0..2 {
        let pr = read_price(feeds[j].kind, &oracles[j], &feeds[j].address, &feeds[j].feed_id)?;
        if now.saturating_sub(pr.publish_time) > max_age as i64 {
            return Err(PocketError::OracleStale.into()); // guard: oracle-stale
        }
        if pr.publish_time > latest {
            return Err(PocketError::OracleStale.into()); // guard: oracle-future
        }
        p[j] = Some(pr);
    }
    let (pi, po) = (p[0].unwrap(), p[1].unwrap());
    let high_in = pi.price.checked_add(pi.conf).ok_or(PocketError::MathOverflow)?;
    let v_in = value_micro(spent, high_in, pi.expo, feeds[0].decimals, true).ok_or(PocketError::MathOverflow)?;
    let v_out = value_micro(got, po.price.saturating_sub(po.conf), po.expo, feeds[1].decimals, false).ok_or(PocketError::MathOverflow)?;
    let lhs = v_out.checked_mul(10_000).ok_or(PocketError::MathOverflow)?;
    let rhs = v_in.checked_mul(10_000 - max_dev as u128).ok_or(PocketError::MathOverflow)?;
    if lhs < rhs {
        return Err(PocketError::PriceDeviation.into()); // guard: oracle-deviation
    }
    Ok((v_in, v_in.saturating_sub(v_out)))
}

/// Add this trade to the rolling 24 h record and refuse it if a daily limit would be passed. Shortfalls add up;
/// a trade that gains refunds nothing.
fn record_and_limit(state: &AccountView, now: i64, given: u128, shortfall: u128) -> ProgramResult {
    let given = u64::try_from(given).map_err(|_| PocketError::MathOverflow)?;
    let shortfall = u64::try_from(shortfall).map_err(|_| PocketError::MathOverflow)?;
    let hour = now.max(0) as u64 / 3600;
    let mut d = state.try_borrow_mut()?;
    let (mut used_n, mut used_l) = (0u64, 0u64);
    for b in 0..NBINS {
        let at = S_BINS + BIN_LEN * b;
        if rd_u64(&d, at).saturating_add(24) >= hour {
            used_n = used_n.saturating_add(rd_u64(&d, at + 8)); // guard: limit-window
            used_l = used_l.saturating_add(rd_u64(&d, at + 16));
        }
    }
    let (cap_n, cap_l) = (rd_u64(&d, S_DAY_NOTIONAL), rd_u64(&d, S_DAY_LOSS));
    if cap_n != 0 && used_n.saturating_add(given) > cap_n {
        return Err(PocketError::DailyNotional.into()); // guard: limit-notional
    }
    if cap_l != 0 && used_l.saturating_add(shortfall) > cap_l {
        return Err(PocketError::DailyLoss.into()); // guard: limit-loss
    }
    let at = S_BINS + BIN_LEN * (hour as usize % NBINS);
    let (mut n0, mut l0) = (0, 0); // a bucket from an older hour is replaced
    if rd_u64(&d, at) == hour {
        (n0, l0) = (rd_u64(&d, at + 8), rd_u64(&d, at + 16)); // guard: limit-same-hour
    }
    d[at..at + 8].copy_from_slice(&hour.to_le_bytes());
    d[at + 8..at + 16].copy_from_slice(&n0.saturating_add(given).to_le_bytes());
    d[at + 16..at + 24].copy_from_slice(&l0.saturating_add(shortfall).to_le_bytes());
    Ok(())
}

#[derive(Clone, Copy)]
struct Snap {
    mint: [u8; 32],
    amount: u64,
    lamports: u64,
    reserve: Option<u64>, // Some(stored rent-exempt reserve) for a wrapped-SOL (native) account
}
fn snap(a: &AccountView) -> Result<Snap, ProgramError> {
    let d = a.try_borrow()?;
    let reserve = if rd_u32(&d, T_NATIVE) != 0 { Some(rd_u64(&d, T_NATIVE + 4)) } else { None };
    Ok(Snap { mint: arr32(&d, T_MINT), amount: rd_u64(&d, T_AMOUNT), lamports: a.lamports(), reserve })
}
impl Snap {
    /// Lamports the token amount does not represent: all of them for an ordinary token account, the rest after the
    /// amount for a wrapped-SOL one. No venue may lower this, so lamports can only leave with the token amount.
    fn sol_outside(&self) -> Result<u64, ProgramError> {
        let held = if self.reserve.is_some() { self.amount } else { 0 };
        Ok(self.lamports.checked_sub(held).ok_or(PocketError::NativeMismatch)?)
    }
}

/// 6 TRADE (trader). Refused while the price check is off unless the owner set RISK_UNPRICED_OK (a fresh pocket cannot
/// trade). Accounts: state (writable while the price check is on: it keeps the 24 h record), trader (s), auth, venue program, the pocket's registered token accounts in
/// registration order, then (only while the price check is on) the price accounts for `in` and `out`, then the
/// venue's own accounts (passed on to the venue as given; `auth` signs).
/// Data: in index u8, out index u8, max_in u64, min_out u64 (≥ 1), then the venue's instruction data.
fn trade(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, trader, auth, venue, rest @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() < 18 {
        return Err(PocketError::BadData.into());
    }
    let (i_in, i_out) = (data[0] as usize, data[1] as usize);
    let (max_in, min_out) = (rd_u64(data, 2), rd_u64(data, 10));
    let venue_data = &data[18..];

    let (n, ab, auth_key, max_age, max_dev, feeds) = {
        let d = load(program_id, state)?;
        let t = arr32(&d, S_TRADER);
        if t == [0u8; 32] {
            return Err(PocketError::Revoked.into()); // guard: trade-revoked
        }
        if !trader.is_signer() || key(trader) != &t {
            return Err(PocketError::NotTrader.into()); // guard: trade-trader-sig
        }
        if !(0..d[S_NVEN] as usize).any(|i| &d[S_VENUES + 32 * i..S_VENUES + 32 * i + 32] == key(venue)) {
            return Err(PocketError::VenueNotAllowed.into()); // guard: trade-venue-listed
        }
        if key(auth) != &arr32(&d, S_AUTH) {
            return Err(PocketError::BadAuth.into()); // guard: trade-auth-key
        }
        let n = d[S_NACC] as usize;
        if rest.len() < n {
            return Err(PocketError::AccountsMismatch.into());
        }
        for i in 0..n {
            if key(&rest[i]) != &arr32(&d, S_ACCOUNTS + 32 * i) {
                return Err(PocketError::AccountsMismatch.into()); // guard: trade-registered-set
            }
        }
        if i_in >= n || i_out >= n || i_in == i_out || min_out == 0 {
            return Err(PocketError::BadData.into()); // guard: trade-indexes
        }
        let max_age = rd_u32(&d, S_MAX_AGE);
        if max_age == 0 && d[S_RISK_FLAGS] & RISK_UNPRICED_OK == 0 {
            return Err(PocketError::Unpriced.into()); // guard: trade-unpriced
        }
        (n, [d[S_AUTH_BUMP]], arr32(&d, S_AUTH), max_age, rd_u16(&d, S_MAX_DEV), [feed(&d, i_in), feed(&d, i_out)])
    };
    // With the price check on, the two price accounts (for `in`, then `out`) follow the registered accounts.
    let n_oracle = if max_age > 0 { 2 } else { 0 };
    if rest.len() < n + n_oracle {
        return Err(PocketError::AccountsMismatch.into());
    }
    let (pocket, rest) = rest.split_at(n);
    let (oracles, venue_accounts) = rest.split_at(n_oracle);

    // Before: every registered account is clean; remember balances. A wrapped-SOL account must be synced: its token
    // amount is exactly its lamports less its stored reserve, so it holds no SOL the token amount does not show.
    let mut pre = [Snap { mint: [0; 32], amount: 0, lamports: 0, reserve: None }; MAX_ACCOUNTS];
    for i in 0..n {
        check_token_account(&pocket[i], &auth_key)?;
        pre[i] = snap(&pocket[i])?;
        if let Some(r) = pre[i].reserve {
            if pre[i].amount.checked_add(r) != Some(pre[i].lamports) {
                return Err(PocketError::NativeMismatch.into()); // guard: pre-native-synced
            }
        }
    }
    if pre[i_in].mint == pre[i_out].mint {
        return Err(PocketError::BadData.into()); // guard: trade-same-mint
    }
    let auth_lamports = auth.lamports();

    // The one CPI: the venue's instruction, accounts as the trader gave them; auth signs.
    let mut metas = Vec::with_capacity(venue_accounts.len());
    let mut infos = Vec::with_capacity(venue_accounts.len());
    for a in venue_accounts {
        // A token account of auth's that is not registered would be outside every check below: refuse it. (Its tokens
        // can be recovered with RESCUE.)
        let tok_acc = owner_of(a) == &TOKEN_PROGRAM || owner_of(a) == &TOKEN_2022_PROGRAM;
        if tok_acc && a.data_len() >= T_LEN && a.try_borrow()?[T_OWNER..T_OWNER + 32] == auth_key && !pocket.iter().any(|p| key(p) == key(a)) {
            return Err(PocketError::NotRegistered.into()); // guard: trade-unregistered-auth-account
        }
        metas.push(InstructionAccount::new(a.address(), a.is_writable(), a.is_signer() || key(a) == &auth_key));
        infos.push(a);
    }
    let seeds = [Seed::from(b"auth"), Seed::from(key(state)), Seed::from(&ab)];
    let vix = InstructionView { program_id: venue.address(), accounts: &metas, data: venue_data };
    invoke_signed_with_slice(&vix, &infos, &[Signer::from(&seeds)])?;

    // After: same accounts, still clean, value only moved from `in` to `out`.
    for i in 0..n {
        check_token_account(&pocket[i], &auth_key)?;
        let post = snap(&pocket[i])?;
        // Same mint: a registered account whose keypair the trader holds could be closed at zero balance and
        // re-created at the same address for another mint inside the venue call.
        if post.mint != pre[i].mint {
            return Err(PocketError::AccountChanged.into()); // guard: post-mint
        }
        // Lamports outside the token amount must not fall: a wrapped-SOL account closed and re-created with a smaller
        // reserve, or synced inside the venue call, would otherwise lose SOL the amount checks below do not see.
        if post.sol_outside()? < pre[i].sol_outside()? {
            return Err(PocketError::NativeMismatch.into()); // guard: post-sol-outside
        }
        if i == i_in {
            if pre[i].amount.saturating_sub(post.amount) > max_in {
                return Err(PocketError::TooManyIn.into()); // guard: post-max-in
            }
        } else if i == i_out {
            if post.amount < pre[i].amount.saturating_add(min_out) {
                return Err(PocketError::OutputShort.into()); // guard: post-min-out
            }
        } else if post.amount < pre[i].amount {
            return Err(PocketError::OtherAccountFell.into()); // guard: post-others
        }
    }
    if auth.lamports() < auth_lamports || owner_of(auth) != &SYSTEM_PROGRAM || auth.data_len() != 0 {
        return Err(PocketError::AuthChanged.into()); // guard: post-auth
    }
    if max_age > 0 {
        let spent = pre[i_in].amount.saturating_sub(snap(&pocket[i_in])?.amount);
        let got = snap(&pocket[i_out])?.amount - pre[i_out].amount; // >= min_out, checked above
        let now = Clock::get()?.unix_timestamp;
        let (given, shortfall) = price_check(now, oracles, feeds, max_age, max_dev, spent, got)?;
        record_and_limit(state, now, given, shortfall)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
