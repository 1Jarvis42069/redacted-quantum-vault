//! Mollusk tests. Build first: cargo build-sbf (root) and cargo build-sbf --manifest-path mock-venue/Cargo.toml.
//! Every key here is a made-up test key; none is a real vault, member or device address.
use std::collections::HashMap;

use mollusk_svm::{program::keyed_account_for_system_program, Mollusk};
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_pubkey::Pubkey;

use crate::{
    ix, BIN_LEN, NBINS, S_BINS, oracle::{PYTH_RECEIVER, PYTH_V2_DISC}, PocketError, MAX_FUTURE_SECS, PYTH_PUSH_ORACLE, RISK_NO_LOSS_LIMIT as NL,
    RISK_NO_NOTIONAL_LIMIT as NN, RISK_UNPRICED_OK as UNPRICED, TOKEN_2022_PROGRAM, TOKEN_PROGRAM,
};

const TOKEN_RENT: u64 = 2_039_280;

fn pid() -> Pubkey {
    Pubkey::new_from_array([0x77; 32])
}
fn venue() -> Pubkey {
    Pubkey::new_from_array([0x55; 32])
}
fn venue2() -> Pubkey {
    Pubkey::new_from_array([0x56; 32])
}
fn token() -> Pubkey {
    Pubkey::new_from_array(TOKEN_PROGRAM)
}
fn k(b: u8) -> Pubkey {
    Pubkey::new_from_array([b; 32])
}
const OWNER: u8 = 0x0A; // stands in for the V6 vault PDA (it signs by CPI in a proposal)
const TRADER: u8 = 0x0B;
const STRANGER: u8 = 0x0C;
const PAYER: u8 = 0x0D;
const TRADER2: u8 = 0x0E;
const MINT_A: u8 = 0xA0;
const MINT_B: u8 = 0xB0;
const MINT_C: u8 = 0xC0;
const ID: [u8; 32] = [0x11; 32];

const DEC_A: u8 = 2; // 1000 units of A = 10 tokens
const DEC_B: u8 = 3;
const FEED_A: [u8; 32] = [0xFA; 32];
const FEED_B: [u8; 32] = [0xFB; 32];
const NOW: i64 = 1_800_000_000;

/// The Pyth push-oracle price account for a feed (shard 0), as SET_FEED requires.
fn ora(feed_id: [u8; 32]) -> Pubkey {
    Pubkey::find_program_address(&[&[0, 0], &feed_id], &Pubkey::new_from_array(PYTH_PUSH_ORACLE)).0
}

fn mint_account(decimals: u8) -> Account {
    let mut d = vec![0u8; 82];
    d[44] = decimals;
    d[45] = 1; // initialized
    Account { lamports: 1_461_600, data: d, owner: token(), executable: false, rent_epoch: 0 }
}

/// A Pyth `PriceUpdateV2` account (Full verification), owned by the Pyth receiver program. Test data only.
fn pyth(feed_id: [u8; 32], price: i64, conf: u64, expo: i32, publish_time: i64) -> Account {
    let mut d = vec![0u8; 134];
    d[..8].copy_from_slice(&PYTH_V2_DISC);
    d[40] = 1;
    d[41..73].copy_from_slice(&feed_id);
    d[73..81].copy_from_slice(&price.to_le_bytes());
    d[81..89].copy_from_slice(&conf.to_le_bytes());
    d[89..93].copy_from_slice(&expo.to_le_bytes());
    d[93..101].copy_from_slice(&publish_time.to_le_bytes());
    Account { lamports: 1_000_000, data: d, owner: Pubkey::new_from_array(PYTH_RECEIVER), executable: false, rent_epoch: 0 }
}

fn err(e: PocketError) -> Result<(), InstructionError> {
    Err(InstructionError::Custom(e as u32))
}

fn token_account(mint: Pubkey, owner: Pubkey, amount: u64) -> Account {
    let mut d = vec![0u8; 165];
    d[0..32].copy_from_slice(mint.as_ref());
    d[32..64].copy_from_slice(owner.as_ref());
    d[64..72].copy_from_slice(&amount.to_le_bytes());
    d[108] = 1; // Initialized
    Account { lamports: TOKEN_RENT, data: d, owner: token(), executable: false, rent_epoch: 0 }
}

/// The feature set mainnet runs (V6 test-fixtures/mainnet-features/active.txt, read 2026-11-20).
fn mainnet_mollusk() -> Mollusk {
    let mut fs = agave_feature_set::FeatureSet::default();
    let text = std::fs::read_to_string("test-fixtures/mainnet-features/active.txt").expect("mainnet feature fixture");
    for line in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let mut w = line.split_whitespace();
        let id: Pubkey = w.next().unwrap().parse().unwrap();
        let slot: u64 = w.next().unwrap().parse().unwrap();
        fs.activate(&id, slot);
    }
    let mut m = Mollusk::default();
    m.feature_set = fs.runtime_features();
    m.program_cache = mollusk_svm::program::ProgramCache::new(&m.feature_set, &m.compute_budget, false);
    m
}

struct Env {
    m: Mollusk,
    acc: HashMap<Pubkey, Account>,
    state: Pubkey,
    auth: Pubkey,
    vpda: Pubkey,
    pa: Pubkey, // pocket, mint A
    pb: Pubkey, // pocket, mint B
    va: Pubkey, // venue vault, mint A
    vb: Pubkey, // venue vault, mint B
    sb: Pubkey, // stranger, mint B
    oa: Pubkey, // owner's own account, mint A
    oracles: Vec<Pubkey>, // price accounts passed to TRADE after the registered accounts (price check on)
}

impl Env {
    /// A fresh pocket: owner creates it with trader TRADER, venue list [venue()], accounts [pa (1000 A), pb (0 B)].
    fn new() -> Self {
        let mut e = Self::bare();
        let r = e.init(k(OWNER), true, &[venue()], &[e.pa, e.pb]);
        assert_eq!(r, Ok(()));
        e.allow_unpriced();
        e
    }
    /// The owner's explicit choice to trade with the price check off (a fresh pocket refuses to trade).
    fn allow_unpriced(&mut self) {
        assert_eq!(self.set_limits(k(OWNER), 0, 0, 0, 0, UNPRICED), Ok(()));
    }
    fn bare() -> Self {
        let mut m = mainnet_mollusk();
        m.add_program(&pid(), "target/deploy/trade_pocket");
        let venue_elf = std::fs::read("target/deploy/mock_venue.so").expect("build mock-venue first");
        for v in [venue(), venue2()] {
            m.add_program_with_loader_and_elf(&v, &mollusk_svm::program::loader_keys::LOADER_V3, &venue_elf);
        }
        let tok_elf = std::fs::read("test-fixtures/spl-token/spl_token.so").expect("see test-fixtures/spl-token/README.md");
        m.add_program_with_loader_and_elf(&token(), &mollusk_svm::program::loader_keys::LOADER_V3, &tok_elf);
        let mut acc = HashMap::new();
        let (sp, spd) = keyed_account_for_system_program();
        acc.insert(sp, spd);
        for p in [token(), venue(), venue2(), pid()] {
            acc.insert(p, mollusk_svm::program::create_program_account_loader_v3(&p));
        }
        let (state, _) = Pubkey::find_program_address(&[b"pocket", k(OWNER).as_ref(), &ID], &pid());
        let (auth, _) = Pubkey::find_program_address(&[b"auth", state.as_ref()], &pid());
        let (vpda, _) = Pubkey::find_program_address(&[b"venue"], &venue());
        let (pa, pb, va, vb, sb, oa) = (k(0x21), k(0x22), k(0x31), k(0x32), k(0x41), k(0x51));
        acc.insert(pa, token_account(k(MINT_A), auth, 1000));
        acc.insert(pb, token_account(k(MINT_B), auth, 0));
        acc.insert(va, token_account(k(MINT_A), vpda, 0));
        acc.insert(vb, token_account(k(MINT_B), vpda, 10_000));
        acc.insert(sb, token_account(k(MINT_B), k(STRANGER), 0));
        acc.insert(oa, token_account(k(MINT_A), k(OWNER), 5000));
        acc.insert(k(PAYER), Account { lamports: 10_000_000_000, ..Account::default() });
        acc.insert(k(MINT_A), mint_account(DEC_A));
        acc.insert(k(MINT_B), mint_account(DEC_B));
        Env { m, acc, state, auth, vpda, pa, pb, va, vb, sb, oa, oracles: vec![] }
    }
    fn get(&self, key: &Pubkey) -> Account {
        self.acc.get(key).cloned().unwrap_or_default()
    }
    fn amount(&self, key: &Pubkey) -> u64 {
        u64::from_le_bytes(self.get(key).data[64..72].try_into().unwrap())
    }
    /// Run one instruction; keep its account changes only when it succeeds. On failure, check that nothing changed.
    fn run(&mut self, ix: Instruction) -> Result<(), InstructionError> {
        let mut keys: Vec<Pubkey> = Vec::new();
        for meta in &ix.accounts {
            if !keys.contains(&meta.pubkey) {
                keys.push(meta.pubkey);
            }
        }
        let accounts: Vec<(Pubkey, Account)> = keys.iter().map(|k| (*k, self.get(k))).collect();
        let r = self.m.process_instruction(&ix, &accounts);
        if r.raw_result.is_ok() {
            for (k, a) in r.resulting_accounts {
                self.acc.insert(k, a);
            }
        } else {
            assert_eq!(r.resulting_accounts, accounts, "a failed instruction must leave every account as it was");
        }
        r.raw_result
    }
    fn init(&mut self, owner: Pubkey, signed: bool, venues: &[Pubkey], toks: &[Pubkey]) -> Result<(), InstructionError> {
        let mut data = vec![ix::INIT];
        data.extend_from_slice(&ID);
        data.extend_from_slice(k(TRADER).as_ref());
        for v in venues {
            data.extend_from_slice(v.as_ref());
        }
        let mut metas = vec![
            AccountMeta::new(self.state, false),
            AccountMeta::new_readonly(owner, signed),
            AccountMeta::new(k(PAYER), true),
            AccountMeta::new_readonly(self.auth, false),
            AccountMeta::new_readonly(Pubkey::default(), false),
        ];
        metas.extend(toks.iter().map(|t| AccountMeta::new_readonly(*t, false)));
        self.run(Instruction::new_with_bytes(pid(), &data, metas))
    }
    fn owner_ix(&mut self, signer: Pubkey, op: u8, data: &[u8]) -> Result<(), InstructionError> {
        let metas = vec![AccountMeta::new(self.state, false), AccountMeta::new_readonly(signer, true)];
        self.run(Instruction::new_with_bytes(pid(), &[&[op][..], data].concat(), metas))
    }
    fn set_venues(&mut self, signer: Pubkey, venues: &[Pubkey]) -> Result<(), InstructionError> {
        let data: Vec<u8> = venues.iter().flat_map(|v| v.to_bytes()).collect();
        self.owner_ix(signer, ix::SET_VENUES, &data)
    }
    fn deposit(&mut self, signer: Pubkey, source: Pubkey, dest: Pubkey, amount: u64) -> Result<(), InstructionError> {
        let metas = vec![
            AccountMeta::new_readonly(self.state, false),
            AccountMeta::new_readonly(signer, true),
            AccountMeta::new(source, false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(token(), false),
        ];
        self.run(Instruction::new_with_bytes(pid(), &[&[ix::DEPOSIT][..], &amount.to_le_bytes()].concat(), metas))
    }
    fn withdraw(&mut self, signer: Pubkey, source: Pubkey, dest: Pubkey, amount: u64) -> Result<(), InstructionError> {
        let metas = vec![
            AccountMeta::new_readonly(self.state, false),
            AccountMeta::new_readonly(signer, true),
            AccountMeta::new(source, false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(self.auth, false),
            AccountMeta::new_readonly(token(), false),
        ];
        self.run(Instruction::new_with_bytes(pid(), &[&[ix::WITHDRAW][..], &amount.to_le_bytes()].concat(), metas))
    }
    /// TRADE through `v` with mock-venue `mode`: pocket A → pocket B, amount_in A for amount_out B.
    fn trade_with(&mut self, trader: Pubkey, signed: bool, v: Pubkey, mode: u8, amount_in: u64, amount_out: u64, max_in: u64, min_out: u64) -> Result<(), InstructionError> {
        let mut data = vec![ix::TRADE, 0, 1];
        data.extend_from_slice(&max_in.to_le_bytes());
        data.extend_from_slice(&min_out.to_le_bytes());
        data.push(mode);
        data.extend_from_slice(&amount_in.to_le_bytes());
        data.extend_from_slice(&amount_out.to_le_bytes());
        let mut metas = vec![
            AccountMeta::new(self.state, false),
            AccountMeta::new_readonly(trader, signed),
            AccountMeta::new(self.auth, false),
            AccountMeta::new_readonly(v, false),
            AccountMeta::new(self.pa, false),
            AccountMeta::new(self.pb, false),
        ];
        metas.extend(self.oracles.iter().map(|o| AccountMeta::new_readonly(*o, false)));
        metas.extend([
            // the venue's accounts
            AccountMeta::new_readonly(token(), false),
            AccountMeta::new(self.pa, false),
            AccountMeta::new(self.pb, false),
            AccountMeta::new(self.auth, false),
            AccountMeta::new(self.va, false),
            AccountMeta::new(self.vb, false),
            AccountMeta::new_readonly(self.vpda, false),
            AccountMeta::new(self.sb, false),
            AccountMeta::new_readonly(Pubkey::default(), false),
        ]);
        self.run(Instruction::new_with_bytes(pid(), &data, metas))
    }
    fn trade(&mut self, mode: u8, amount_in: u64, amount_out: u64) -> Result<(), InstructionError> {
        self.trade_with(k(TRADER), true, venue(), mode, amount_in, amount_out, amount_in, amount_out)
    }
    /// Price check on (or off) with no daily limits, stated explicitly with the flags SET_RISK requires.
    fn set_risk(&mut self, signer: Pubkey, max_age: u32, max_dev: u16) -> Result<(), InstructionError> {
        let flags = if max_age == 0 { UNPRICED } else { NN | NL };
        self.set_limits(signer, max_age, max_dev, 0, 0, flags)
    }
    fn set_limits(&mut self, signer: Pubkey, max_age: u32, max_dev: u16, day_notional: u64, day_loss: u64, flags: u8) -> Result<(), InstructionError> {
        let data = [&max_age.to_le_bytes()[..], &max_dev.to_le_bytes(), &day_notional.to_le_bytes(), &day_loss.to_le_bytes(), &[flags]].concat();
        self.owner_ix(signer, ix::SET_RISK, &data)
    }
    /// Move the chain clock and republish both prices at the new time.
    fn at(&mut self, t: i64) {
        self.m.sysvars.clock.unix_timestamp = t;
        self.acc.insert(ora(FEED_A), pyth(FEED_A, 100_000_000, 0, -8, t));
        self.acc.insert(ora(FEED_B), pyth(FEED_B, 1_100_000_000, 0, -8, t));
    }
    fn set_feed(&mut self, signer: Pubkey, index: u8, kind: u8, tok: Pubkey, mint: Pubkey, address: Pubkey, feed_id: [u8; 32]) -> Result<(), InstructionError> {
        let metas = vec![
            AccountMeta::new(self.state, false),
            AccountMeta::new_readonly(signer, true),
            AccountMeta::new_readonly(tok, false),
            AccountMeta::new_readonly(mint, false),
        ];
        let data = [&[ix::SET_FEED, index, kind][..], address.as_ref(), &feed_id].concat();
        self.run(Instruction::new_with_bytes(pid(), &data, metas))
    }
    /// Price check on: A at $1.00, B at $11.00 (Pyth-style accounts, conf 0, published at `NOW`), 60 s, `dev` bps.
    fn with_prices(dev: u16) -> Self {
        let mut e = Self::new();
        e.m.sysvars.clock.unix_timestamp = NOW;
        e.acc.insert(ora(FEED_A), pyth(FEED_A, 100_000_000, 0, -8, NOW));
        e.acc.insert(ora(FEED_B), pyth(FEED_B, 1_100_000_000, 0, -8, NOW));
        let (pa, pb) = (e.pa, e.pb);
        assert_eq!(e.set_feed(k(OWNER), 0, 1, pa, k(MINT_A), ora(FEED_A), FEED_A), Ok(()));
        assert_eq!(e.set_feed(k(OWNER), 1, 1, pb, k(MINT_B), ora(FEED_B), FEED_B), Ok(()));
        assert_eq!(e.set_risk(k(OWNER), 60, dev), Ok(()));
        e.oracles = vec![ora(FEED_A), ora(FEED_B)];
        e
    }
    fn balances(&self) -> [u64; 4] {
        [self.amount(&self.pa), self.amount(&self.pb), self.amount(&self.sb), self.amount(&self.oa)]
    }
}

#[test]
fn token_program_ids_match_their_base58() {
    assert_eq!(token(), "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA".parse::<Pubkey>().unwrap());
    assert_eq!(Pubkey::new_from_array(TOKEN_2022_PROGRAM), "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb".parse::<Pubkey>().unwrap());
}

#[test]
fn trade_through_listed_venue_keeps_value_in_the_pocket() {
    let mut e = Env::new();
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    assert_eq!(e.balances(), [900, 90, 0, 5000]);
    assert_eq!(e.amount(&e.va), 100);
    assert_eq!(e.amount(&e.vb), 10_000 - 90);
    // A second trade in a row works the same way.
    assert_eq!(e.trade(0, 900, 800), Ok(()));
    assert_eq!(e.balances(), [0, 890, 0, 5000]);
}

#[test]
fn venue_paying_output_elsewhere_is_refused_and_rolled_back() {
    let mut e = Env::new();
    let before = e.balances();
    assert_eq!(e.trade(1, 100, 90), err(PocketError::OutputShort));
    assert_eq!(e.balances(), before); // the venue's transfers are undone too (Env::run checks every account)
    assert_eq!(e.amount(&e.va), 0);
}

#[test]
fn venue_granting_a_delegate_owner_or_close_authority_or_closing_is_refused() {
    let mut e = Env::new();
    assert_eq!(e.trade(2, 100, 90), err(PocketError::AccountChanged)); // delegate on the input account
    assert_eq!(e.trade(3, 100, 90), err(PocketError::AccountChanged)); // output account handed to the venue
    assert_eq!(e.trade(4, 100, 90), err(PocketError::AccountChanged)); // close authority set
    assert_eq!(e.trade(5, 1000, 90), err(PocketError::BadTokenAccount)); // input account emptied and closed
    assert_eq!(e.balances(), [1000, 0, 0, 5000]);
}

#[test]
fn trade_bounds_max_in_and_min_out() {
    let mut e = Env::new();
    // The venue takes 101 while the trader allowed 100.
    assert_eq!(e.trade_with(k(TRADER), true, venue(), 0, 101, 90, 100, 90), err(PocketError::TooManyIn));
    // The venue pays 89 while the trader asked for at least 90.
    assert_eq!(e.trade_with(k(TRADER), true, venue(), 0, 100, 89, 100, 90), err(PocketError::OutputShort));
    // A trade must ask for some output.
    assert_eq!(e.trade_with(k(TRADER), true, venue(), 0, 100, 0, 100, 0), err(PocketError::BadData));
    assert_eq!(e.trade_with(k(TRADER), true, venue(), 0, 100, 90, 100, 90), Ok(()));
}

#[test]
fn trading_key_cannot_withdraw_transfer_close_or_delegate() {
    let mut e = Env::new();
    let t = k(TRADER);
    // The pocket's own owner-only instructions.
    assert_eq!(e.withdraw(t, e.pa, e.sb, 1), err(PocketError::NotOwner));
    assert_eq!(e.deposit(t, e.oa, e.pa, 1), err(PocketError::NotOwner));
    assert_eq!(e.set_venues(t, &[venue(), venue2()]), err(PocketError::NotOwner));
    assert_eq!(e.owner_ix(t, ix::SET_TRADER, k(TRADER2).as_ref()), err(PocketError::NotOwner));
    assert_eq!(e.owner_ix(t, ix::REVOKE, &[]), err(PocketError::NotOwner));
    // The token program directly: the trading key is not the accounts' authority, and auth is a PDA only the
    // pocket program can sign for.
    let tok = |data: Vec<u8>, metas: Vec<AccountMeta>| Instruction::new_with_bytes(token(), &data, metas);
    let mut xfer = vec![3u8];
    xfer.extend_from_slice(&1u64.to_le_bytes());
    let mut approve = vec![4u8];
    approve.extend_from_slice(&1u64.to_le_bytes());
    let (pa, sb, auth) = (e.pa, e.sb, e.auth);
    for authority in [(t, true), (auth, false)] {
        let a = AccountMeta::new_readonly(authority.0, authority.1);
        assert!(e.run(tok(xfer.clone(), vec![AccountMeta::new(pa, false), AccountMeta::new(sb, false), a.clone()])).is_err());
        assert!(e.run(tok(approve.clone(), vec![AccountMeta::new(pa, false), AccountMeta::new_readonly(t, false), a.clone()])).is_err());
        assert!(e.run(tok(vec![9], vec![AccountMeta::new(e.pb, false), AccountMeta::new(sb, false), a.clone()])).is_err());
    }
    // Through TRADE: the token program is not a venue (and the owner cannot list it).
    assert_eq!(e.trade_with(t, true, token(), 0, 100, 90, 100, 90), err(PocketError::VenueNotAllowed));
    assert_eq!(e.balances(), [1000, 0, 0, 5000]);
}

#[test]
fn trade_needs_the_trading_key_signature_and_the_registered_accounts() {
    let mut e = Env::new();
    assert_eq!(e.trade_with(k(TRADER), false, venue(), 0, 100, 90, 100, 90), err(PocketError::NotTrader));
    assert_eq!(e.trade_with(k(STRANGER), true, venue(), 0, 100, 90, 100, 90), err(PocketError::NotTrader));
    assert_eq!(e.trade_with(k(OWNER), true, venue(), 0, 100, 90, 100, 90), err(PocketError::NotTrader));
    // Registered accounts out of order: refused before the venue runs.
    let (pa, pb) = (e.pa, e.pb);
    e.pa = pb;
    e.pb = pa;
    assert_eq!(e.trade(0, 100, 90), err(PocketError::AccountsMismatch));
}

#[test]
fn only_the_owner_changes_the_venue_list() {
    let mut e = Env::new();
    assert_eq!(e.trade_with(k(TRADER), true, venue2(), 0, 100, 90, 100, 90), err(PocketError::VenueNotAllowed));
    assert_eq!(e.set_venues(k(STRANGER), &[venue2()]), err(PocketError::NotOwner));
    assert_eq!(e.set_venues(k(OWNER), &[venue2()]), Ok(()));
    // venue2 runs the same mock code; its PDA differs, so its "venue PDA" check refuses our accounts: that is a
    // venue error, not a pocket refusal. venue (removed) is now refused by the pocket.
    assert_eq!(e.trade_with(k(TRADER), true, venue(), 0, 100, 90, 100, 90), err(PocketError::VenueNotAllowed));
    assert_eq!(e.trade_with(k(TRADER), true, venue2(), 0, 100, 90, 100, 90), Err(InstructionError::InvalidSeeds));
    assert_eq!(e.set_venues(k(OWNER), &[venue2(), venue()]), Ok(()));
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    // Forbidden venues: this program, the token programs, the System program.
    for bad in [pid(), token(), Pubkey::new_from_array(TOKEN_2022_PROGRAM), Pubkey::default()] {
        assert_eq!(e.set_venues(k(OWNER), &[bad]), err(PocketError::VenueForbidden));
    }
    assert_eq!(e.set_venues(k(OWNER), &[venue(), venue()]), err(PocketError::BadData));
    assert_eq!(e.set_venues(k(OWNER), &[k(0x60); 9]), err(PocketError::BadData));
}

#[test]
fn owner_deposits_and_withdraws_others_cannot() {
    let mut e = Env::new();
    let (oa, pa, pb, sb) = (e.oa, e.pa, e.pb, e.sb);
    assert_eq!(e.deposit(k(OWNER), oa, pa, 500), Ok(()));
    assert_eq!(e.balances(), [1500, 0, 0, 4500]);
    assert_eq!(e.deposit(k(OWNER), oa, sb, 1), err(PocketError::NotRegistered));
    assert_eq!(e.withdraw(k(OWNER), pa, oa, 700), Ok(()));
    assert_eq!(e.balances(), [800, 0, 0, 5200]);
    assert_eq!(e.withdraw(k(OWNER), sb, oa, 0), err(PocketError::NotRegistered));
    assert_eq!(e.withdraw(k(STRANGER), pa, oa, 1), err(PocketError::NotOwner));
    // Owner key named but not signing.
    let metas = vec![
        AccountMeta::new_readonly(e.state, false),
        AccountMeta::new_readonly(k(OWNER), false),
        AccountMeta::new(pa, false),
        AccountMeta::new(oa, false),
        AccountMeta::new_readonly(e.auth, false),
        AccountMeta::new_readonly(token(), false),
    ];
    let ixn = Instruction::new_with_bytes(pid(), &[&[ix::WITHDRAW][..], &1u64.to_le_bytes()].concat(), metas);
    assert_eq!(e.run(ixn), err(PocketError::NotOwner));
    let _ = pb;
}

#[test]
fn revocation_stops_trading_and_a_new_key_can_be_set() {
    let mut e = Env::new();
    assert_eq!(e.owner_ix(k(OWNER), ix::REVOKE, &[]), Ok(()));
    assert_eq!(e.trade(0, 100, 90), err(PocketError::Revoked));
    // Withdrawal still works after revocation.
    let (pa, oa) = (e.pa, e.oa);
    assert_eq!(e.withdraw(k(OWNER), pa, oa, 100), Ok(()));
    assert_eq!(e.owner_ix(k(OWNER), ix::SET_TRADER, &[0u8; 32]), err(PocketError::BadData));
    assert_eq!(e.owner_ix(k(OWNER), ix::SET_TRADER, k(TRADER2).as_ref()), Ok(()));
    assert_eq!(e.trade(0, 100, 90), err(PocketError::NotTrader)); // the old key stays out
    assert_eq!(e.trade_with(k(TRADER2), true, venue(), 0, 100, 90, 100, 90), Ok(()));
    assert_eq!(e.balances(), [800, 90, 0, 5100]);
}

// V7 r3 reviewer F10: lib.rs:266 `toks.len() > MAX_ACCOUNTS` is the only check that refuses a 9th account (without it INIT
// writes the 9th key over S_MAX_AGE.., the risk fields). 9 clean, distinct accounts: refused; 8: accepted.
#[test]
fn init_refuses_more_than_max_accounts() {
    let mut e = Env::bare();
    let auth = e.auth;
    let toks: Vec<Pubkey> = (0..crate::MAX_ACCOUNTS as u8 + 1).map(|i| Pubkey::new_from_array([0x60 + i; 32])).collect();
    for t in &toks {
        e.acc.insert(*t, token_account(k(MINT_A), auth, 0));
    }
    assert_eq!(e.init(k(OWNER), true, &[venue()], &toks), err(PocketError::BadData));
    assert_eq!(e.init(k(OWNER), true, &[venue()], &toks[..crate::MAX_ACCOUNTS]), Ok(()));
}

#[test]
fn init_checks_owner_signature_and_clean_accounts() {
    let mut e = Env::bare();
    let (pa, pb) = (e.pa, e.pb);
    assert_eq!(e.init(k(OWNER), false, &[venue()], &[pa, pb]), err(PocketError::NotOwner));
    // An account that already has a delegate, or another token owner, is not taken.
    let mut d = e.get(&pa);
    d.data[72] = 1;
    d.data[76..108].copy_from_slice(k(STRANGER).as_ref());
    e.acc.insert(pa, d);
    assert_eq!(e.init(k(OWNER), true, &[venue()], &[pa, pb]), err(PocketError::AccountChanged));
    let sb = e.sb;
    assert_eq!(e.init(k(OWNER), true, &[venue()], &[pb, sb]), err(PocketError::AccountChanged));
    assert_eq!(e.init(k(OWNER), true, &[token()], &[pb]), err(PocketError::VenueForbidden));
    assert_eq!(e.init(k(OWNER), true, &[venue()], &[pb, pb]), err(PocketError::BadData));
    // A different owner key derives a different pocket address: the state account given does not match.
    assert_eq!(e.init(k(STRANGER), true, &[venue()], &[pb]), err(PocketError::BadPocket));
    assert_eq!(e.init(k(OWNER), true, &[venue()], &[pb]), Ok(()));
    // Once created, it cannot be created again (nor reset: its settings and 24 h record stay).
    assert_eq!(e.init(k(OWNER), true, &[venue()], &[pb]), err(PocketError::BadPocket));
}

#[test]
fn a_pocket_with_three_accounts_refuses_a_fall_in_the_third() {
    // Register a third account (mint C). An honest A→B trade leaves C alone; this pins the "others" rule with a
    // case where the venue moves C. The mock venue only moves A and B, so C is fed in as the venue's input account.
    let mut e = Env::bare();
    let pc = k(0x23);
    e.acc.insert(pc, token_account(k(MINT_C), e.auth, 50));
    let vc = k(0x33);
    e.acc.insert(vc, token_account(k(MINT_C), e.vpda, 0));
    let (pa, pb) = (e.pa, e.pb);
    assert_eq!(e.init(k(OWNER), true, &[venue()], &[pa, pb, pc]), Ok(()));
    e.allow_unpriced();
    // Trade A→B, but the venue's "input" account is pocket C: C falls, A does not.
    let mut data = vec![ix::TRADE, 0, 1];
    data.extend_from_slice(&100u64.to_le_bytes());
    data.extend_from_slice(&1u64.to_le_bytes());
    data.push(0);
    data.extend_from_slice(&10u64.to_le_bytes());
    data.extend_from_slice(&5u64.to_le_bytes());
    let metas = vec![
        AccountMeta::new_readonly(e.state, false),
        AccountMeta::new_readonly(k(TRADER), true),
        AccountMeta::new_readonly(e.auth, false),
        AccountMeta::new_readonly(venue(), false),
        AccountMeta::new(pa, false),
        AccountMeta::new(pb, false),
        AccountMeta::new(pc, false),
        AccountMeta::new_readonly(token(), false),
        AccountMeta::new(pc, false),
        AccountMeta::new(pb, false),
        AccountMeta::new_readonly(e.auth, false),
        AccountMeta::new(vc, false),
        AccountMeta::new(e.vb, false),
        AccountMeta::new_readonly(e.vpda, false),
        AccountMeta::new(e.sb, false),
        AccountMeta::new_readonly(Pubkey::default(), false),
    ];
    assert_eq!(e.run(Instruction::new_with_bytes(pid(), &data, metas)), err(PocketError::OtherAccountFell));
}

#[test]
fn venue_taking_lamports_from_auth_is_refused() {
    // Someone sent lamports to the auth address. A venue that moves them out is refused.
    let mut e = Env::new();
    let auth = e.auth;
    e.acc.insert(auth, Account { lamports: 1_000_000, ..Account::default() });
    assert_eq!(e.trade(6, 100, 90), err(PocketError::AuthChanged));
    assert_eq!(e.get(&auth).lamports, 1_000_000);
    assert_eq!(e.trade(0, 100, 90), Ok(()));
}

#[test]
fn wrong_auth_or_a_state_account_this_program_does_not_own_is_refused() {
    let mut e = Env::new();
    let real = e.auth;
    e.auth = k(STRANGER);
    assert_eq!(e.trade(0, 100, 90), err(PocketError::BadAuth));
    e.auth = real;
    // The same bytes at the same address, owned by another program: not a pocket.
    let state = e.state;
    let mut s = e.get(&state);
    s.owner = venue();
    e.acc.insert(state, s);
    assert_eq!(e.trade(0, 100, 90), err(PocketError::BadPocket));
    assert_eq!(e.set_venues(k(OWNER), &[venue()]), err(PocketError::BadPocket));
    let (pa, oa) = (e.pa, e.oa);
    assert_eq!(e.withdraw(k(OWNER), pa, oa, 1), err(PocketError::BadPocket));
}

#[test]
fn registered_account_recreated_for_another_mint_is_refused() {
    // The trader holds the keypair of the (empty) output account. The venue pays the real output elsewhere, closes
    // the output account and re-creates it at the same address for a worthless mint, then mints min_out into it.
    let mut e = Env::new();
    let fake = k(0xF0);
    let mut d = vec![0u8; 82];
    d[0] = 1; // mint authority: the venue PDA
    d[4..36].copy_from_slice(e.vpda.as_ref());
    d[45] = 1; // initialized
    e.acc.insert(fake, Account { lamports: 1_461_600, data: d, owner: token(), executable: false, rent_epoch: 0 });
    e.acc.insert(k(TRADER), Account { lamports: 1_000_000_000, ..Account::default() });
    let mut data = vec![ix::TRADE, 0, 1];
    data.extend_from_slice(&100u64.to_le_bytes());
    data.extend_from_slice(&90u64.to_le_bytes());
    data.push(7);
    data.extend_from_slice(&100u64.to_le_bytes());
    data.extend_from_slice(&90u64.to_le_bytes());
    let metas = vec![
        AccountMeta::new_readonly(e.state, false),
        AccountMeta::new(k(TRADER), true),
        AccountMeta::new(e.auth, false),
        AccountMeta::new_readonly(venue(), false),
        AccountMeta::new(e.pa, false),
        AccountMeta::new(e.pb, true),
        AccountMeta::new_readonly(token(), false),
        AccountMeta::new(e.pa, false),
        AccountMeta::new(e.pb, true),
        AccountMeta::new(e.auth, false),
        AccountMeta::new(e.va, false),
        AccountMeta::new(e.vb, false),
        AccountMeta::new_readonly(e.vpda, false),
        AccountMeta::new(e.sb, false),
        AccountMeta::new_readonly(Pubkey::default(), false),
        AccountMeta::new(fake, false),
        AccountMeta::new(k(TRADER), true),
    ];
    assert_eq!(e.run(Instruction::new_with_bytes(pid(), &data, metas)), err(PocketError::AccountChanged));
    assert_eq!(e.balances(), [1000, 0, 0, 5000]);
}

#[test]
fn pyth_constants_match_their_sources() {
    assert_eq!(Pubkey::new_from_array(PYTH_RECEIVER), "rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ".parse::<Pubkey>().unwrap());
    // sha256("account:PriceUpdateV2")[..8], computed independently (python hashlib) on 2026-12-11.
    assert_eq!(PYTH_V2_DISC, [34, 241, 35, 99, 157, 126, 244, 205]);
}

#[test]
fn without_the_price_check_a_bad_price_trade_goes_through() {
    // The gap the price check closes: 100 A ($1.00) for 1 B ($0.011) passes when the check is off (the default).
    let mut e = Env::new();
    assert_eq!(e.trade(0, 100, 1), Ok(()));
    assert_eq!(e.balances(), [900, 1, 0, 5000]);
}

#[test]
fn price_check_refuses_a_bad_price_and_allows_a_fair_one() {
    let mut e = Env::with_prices(300);
    // 100 A = $1.00; 90 B = $0.99: 1% short, inside 3%.
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    // 100 A for 88 B = $0.968: 3.2% short.
    assert_eq!(e.trade(0, 100, 88), err(PocketError::PriceDeviation));
    // Close to the edge: $8.00 for 706 B = $7.766, 2.925% short.
    assert_eq!(e.trade(0, 800, 706), Ok(()));
    assert_eq!(e.balances(), [100, 796, 0, 5000]);
    // The check uses what actually moved, not what the trader claims: the venue takes 100, trader allowed 200.
    assert_eq!(e.trade_with(k(TRADER), true, venue(), 0, 100, 1, 200, 1), err(PocketError::PriceDeviation));
}

#[test]
fn price_check_counts_the_oracle_confidence_band_against_the_trade() {
    let mut e = Env::with_prices(300);
    // A at $1.00 ± $0.03: value given counts as $1.03; 90 B = $0.99 is 3.9% short of that.
    e.acc.insert(ora(FEED_A), pyth(FEED_A, 100_000_000, 3_000_000, -8, NOW));
    assert_eq!(e.trade(0, 100, 90), err(PocketError::PriceDeviation));
    e.acc.insert(ora(FEED_A), pyth(FEED_A, 100_000_000, 0, -8, NOW));
    // B at $11.00 ± $0.50: value received counts as $10.50 per B; 90 B = $0.945.
    e.acc.insert(ora(FEED_B), pyth(FEED_B, 1_100_000_000, 50_000_000, -8, NOW));
    assert_eq!(e.trade(0, 100, 90), err(PocketError::PriceDeviation));
    e.acc.insert(ora(FEED_B), pyth(FEED_B, 1_100_000_000, 0, -8, NOW));
    assert_eq!(e.trade(0, 100, 90), Ok(()));
}

#[test]
fn stale_price_is_refused() {
    let mut e = Env::with_prices(300);
    e.m.sysvars.clock.unix_timestamp = NOW + 61;
    assert_eq!(e.trade(0, 100, 90), err(PocketError::OracleStale));
    e.m.sysvars.clock.unix_timestamp = NOW + 60;
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    // The `out` price is checked too.
    e.acc.insert(ora(FEED_A), pyth(FEED_A, 100_000_000, 0, -8, NOW + 60));
    e.m.sysvars.clock.unix_timestamp = NOW + 61;
    assert_eq!(e.trade(0, 100, 90), err(PocketError::OracleStale));
}

#[test]
fn price_account_must_be_the_pinned_genuine_full_pyth_account_for_the_feed() {
    let mut e = Env::with_prices(300);
    let good = e.get(&ora(FEED_A));
    // Each case breaks one thing in the `in` price account and keeps a price at which the trade would pass.
    let cheap_in = |acc: &mut Account| acc.data[73..81].copy_from_slice(&1i64.to_le_bytes()); // A at $0.00000001
    let mut cases: Vec<(&str, Account)> = vec![];
    let mut a = good.clone();
    a.owner = venue();
    cheap_in(&mut a);
    cases.push(("owner", a));
    let mut a = good.clone();
    a.data[0] ^= 1;
    cheap_in(&mut a);
    cases.push(("discriminator", a));
    let mut a = good.clone();
    a.data[40] = 0; // Partial verification (layout differs; refused outright)
    cheap_in(&mut a);
    cases.push(("partial", a));
    let mut a = good.clone();
    a.data[41] ^= 1;
    cheap_in(&mut a);
    cases.push(("feed id", a));
    let mut a = good.clone();
    a.data[73..81].copy_from_slice(&0i64.to_le_bytes());
    cases.push(("zero price", a));
    let mut a = good.clone();
    a.data.truncate(100);
    cases.push(("short", a));
    for (what, a) in cases {
        e.acc.insert(ora(FEED_A), a);
        assert_eq!(e.trade(0, 100, 1), err(PocketError::OracleBad), "{what}");
    }
    // A genuine account for the right feed, at another address than the one the owner pinned.
    let mut a = good.clone();
    cheap_in(&mut a);
    e.acc.insert(k(0x63), a);
    e.acc.insert(ora(FEED_A), good);
    e.oracles = vec![k(0x63), ora(FEED_B)];
    assert_eq!(e.trade(0, 100, 1), err(PocketError::OracleBad));
    e.oracles = vec![ora(FEED_A), ora(FEED_B)];
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    // Price accounts missing from the trade.
    e.oracles = vec![];
    assert!(e.trade(0, 100, 90).is_err());
}

#[test]
fn price_check_needs_a_feed_for_both_tokens_and_can_be_turned_off() {
    let mut e = Env::with_prices(300);
    let (pa, pb) = (e.pa, e.pb);
    assert_eq!(e.set_feed(k(OWNER), 1, 0, pb, k(MINT_B), Pubkey::default(), [0; 32]), Ok(()));
    assert_eq!(e.trade(0, 100, 90), err(PocketError::OracleMissing));
    assert_eq!(e.set_feed(k(OWNER), 1, 1, pb, k(MINT_B), ora(FEED_B), FEED_B), Ok(()));
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    // Off again: no price accounts needed, and a bad price goes through.
    assert_eq!(e.set_risk(k(OWNER), 0, 0), Ok(()));
    e.oracles = vec![];
    assert_eq!(e.trade(0, 100, 1), Ok(()));
    let _ = pa;
}

#[test]
fn only_the_owner_sets_the_price_check_and_feeds_and_the_inputs_are_checked() {
    let mut e = Env::new();
    let (pa, pb, sb) = (e.pa, e.pb, e.sb);
    for who in [k(TRADER), k(STRANGER)] {
        assert_eq!(e.set_risk(who, 60, 300), err(PocketError::NotOwner));
        assert_eq!(e.set_feed(who, 0, 1, pa, k(MINT_A), ora(FEED_A), FEED_A), err(PocketError::NotOwner));
    }
    assert_eq!(e.set_risk(k(OWNER), 60, 10_001), err(PocketError::BadData));
    assert_eq!(e.set_risk(k(OWNER), 60, 10_000), Ok(()));
    // Feed index past the registered accounts, unknown kind.
    assert_eq!(e.set_feed(k(OWNER), 2, 1, pa, k(MINT_A), ora(FEED_A), FEED_A), err(PocketError::BadData));
    assert_eq!(e.set_feed(k(OWNER), 0, 2, pa, k(MINT_A), ora(FEED_A), FEED_A), err(PocketError::BadData));
    // The token account given must be the registered one at that index; the mint must be its mint, a real mint.
    assert_eq!(e.set_feed(k(OWNER), 0, 1, sb, k(MINT_B), ora(FEED_A), FEED_A), err(PocketError::NotRegistered));
    assert_eq!(e.set_feed(k(OWNER), 0, 1, pa, k(MINT_B), ora(FEED_A), FEED_A), err(PocketError::BadTokenAccount));
    let mut fake = e.get(&k(MINT_A));
    fake.owner = venue();
    e.acc.insert(k(MINT_A), fake);
    assert_eq!(e.set_feed(k(OWNER), 0, 1, pa, k(MINT_A), ora(FEED_A), FEED_A), err(PocketError::BadTokenAccount));
    let _ = pb;
}

#[test]
fn stored_decimals_come_from_the_mint() {
    // B has 3 decimals. Were 0 stored instead, 90 B would count as $990 and a 100-for-1 trade would look fine.
    let mut e = Env::with_prices(300);
    assert_eq!(e.trade(0, 100, 9), err(PocketError::PriceDeviation)); // 9 B = $0.099
    let d = e.get(&e.state).data;
    assert_eq!(d[crate::S_FEEDS + 1], DEC_A);
    assert_eq!(d[crate::S_FEEDS + crate::FEED_LEN + 1], DEC_B);
}

#[test]
fn value_micro_rounds_toward_the_pocket() {
    use crate::oracle::value_micro;
    // 1 unit of a 9-decimal token at $1 (expo -8) = 0.001 micro: up -> 1, down -> 0.
    assert_eq!(value_micro(1, 100_000_000, -8, 9, true), Some(1));
    assert_eq!(value_micro(1, 100_000_000, -8, 9, false), Some(0));
    // 1 whole 6-decimal token at $1 = 1_000_000 micro.
    assert_eq!(value_micro(1_000_000, 100_000_000, -8, 6, false), Some(1_000_000));
    // Positive net exponent multiplies; overflow is None, not a wrap.
    assert_eq!(value_micro(2, 3, 2, 0, false), Some(2 * 3 * 100_000_000));
    assert_eq!(value_micro(u64::MAX, u64::MAX, 30, 0, false), None);
    // Huge negative exponent: zero (down) or one micro (up) for any non-zero value.
    assert_eq!(value_micro(5, 5, -60, 0, true), Some(1));
    assert_eq!(value_micro(5, 5, -60, 0, false), Some(0));
}

#[test]
fn daily_notional_limit_over_a_rolling_24_hours() {
    let mut e = Env::with_prices(300);
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 3_000_000, 0, NL), Ok(())); // $3.00 per 24 h
    for _ in 0..3 {
        assert_eq!(e.trade(0, 100, 90), Ok(())); // $1.00 each, same hour
    }
    assert_eq!(e.trade(0, 100, 90), err(PocketError::DailyNotional));
    assert_eq!(e.trade(0, 1, 1), err(PocketError::DailyNotional)); // even one cent more
    e.at(NOW + 3600 * 12);
    assert_eq!(e.trade(0, 100, 90), err(PocketError::DailyNotional));
    e.at(NOW + 3600 * 24); // the trades' hour is still inside the window (counted 24 to 25 h)
    assert_eq!(e.trade(0, 100, 90), err(PocketError::DailyNotional));
    e.at(NOW + 3600 * 25);
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    assert_eq!(e.trade(0, 200, 180), Ok(()));
    assert_eq!(e.trade(0, 100, 90), err(PocketError::DailyNotional));
    // Trades in different hours add up too.
    e.at(NOW + 3600 * 50);
    assert_eq!(e.trade(0, 200, 180), Ok(()));
    e.at(NOW + 3600 * 51);
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    assert_eq!(e.trade(0, 1, 1), err(PocketError::DailyNotional));
    // The owner may raise the limit; the record stays. (Top up A first: the pocket has traded all 1000 away.)
    let (oa, pa) = (e.oa, e.pa);
    assert_eq!(e.deposit(k(OWNER), oa, pa, 500), Ok(()));
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 4_000_000, 0, NL), Ok(()));
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    assert_eq!(e.trade(0, 1, 1), err(PocketError::DailyNotional));
}

#[test]
fn daily_loss_limit_counts_shortfalls_and_gains_refund_nothing() {
    let mut e = Env::with_prices(300);
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 0, 25_000, NN), Ok(())); // $0.025 per 24 h
    assert_eq!(e.trade(0, 100, 90), Ok(())); // $1.00 for $0.99: $0.01 short
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    assert_eq!(e.trade(0, 100, 95), Ok(())); // $1.045 for $1.00: a gain, counts 0
    assert_eq!(e.trade(0, 100, 90), err(PocketError::DailyLoss)); // would make $0.03
    assert_eq!(e.trade(0, 100, 91), Ok(())); // $1.001: no shortfall
    e.at(NOW + 3600 * 25);
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    // Many small losing trades are the drain the limit bounds: the third $0.01-short trade in the new window is refused.
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    assert_eq!(e.trade(0, 100, 90), err(PocketError::DailyLoss));
}

#[test]
fn daily_limits_need_the_price_check_and_only_the_owner_sets_them() {
    let mut e = Env::new();
    assert_eq!(e.set_limits(k(OWNER), 0, 0, 1, 0, 0), err(PocketError::BadData));
    assert_eq!(e.set_limits(k(OWNER), 0, 0, 0, 1, 0), err(PocketError::BadData));
    assert_eq!(e.set_limits(k(TRADER), 60, 300, 0, 0, NN | NL), err(PocketError::NotOwner));
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 1, 1, 0), Ok(()));
    let mut e = Env::with_prices(300);
    assert_eq!(e.set_limits(k(TRADER), 60, 300, 1_000_000_000, 1_000_000_000, 0), err(PocketError::NotOwner));
    // With the price check on, the state must be writable (the 24 h record).
    let ixn = {
        let mut data = vec![ix::TRADE, 0, 1];
        data.extend_from_slice(&100u64.to_le_bytes());
        data.extend_from_slice(&90u64.to_le_bytes());
        data.extend_from_slice(&[0u8]);
        data.extend_from_slice(&100u64.to_le_bytes());
        data.extend_from_slice(&90u64.to_le_bytes());
        let mut metas = vec![
            AccountMeta::new_readonly(e.state, false),
            AccountMeta::new_readonly(k(TRADER), true),
            AccountMeta::new(e.auth, false),
            AccountMeta::new_readonly(venue(), false),
            AccountMeta::new(e.pa, false),
            AccountMeta::new(e.pb, false),
            AccountMeta::new_readonly(ora(FEED_A), false),
            AccountMeta::new_readonly(ora(FEED_B), false),
        ];
        metas.extend([
            AccountMeta::new_readonly(token(), false),
            AccountMeta::new(e.pa, false),
            AccountMeta::new(e.pb, false),
            AccountMeta::new(e.auth, false),
            AccountMeta::new(e.va, false),
            AccountMeta::new(e.vb, false),
            AccountMeta::new_readonly(e.vpda, false),
            AccountMeta::new(e.sb, false),
            AccountMeta::new_readonly(Pubkey::default(), false),
        ]);
        Instruction::new_with_bytes(pid(), &data, metas)
    };
    assert!(e.run(ixn).is_err());
}

#[test]
fn trading_key_may_revoke_itself_and_nobody_else_can_use_that() {
    let mut e = Env::new();
    for who in [k(STRANGER), k(OWNER)] {
        assert_eq!(e.owner_ix(who, ix::REVOKE_SELF, &[]), err(PocketError::NotTrader));
    }
    // Named but not signing.
    let metas = vec![AccountMeta::new(e.state, false), AccountMeta::new_readonly(k(TRADER), false)];
    assert_eq!(e.run(Instruction::new_with_bytes(pid(), &[ix::REVOKE_SELF], metas)), err(PocketError::NotTrader));
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    assert_eq!(e.owner_ix(k(TRADER), ix::REVOKE_SELF, &[]), Ok(()));
    assert_eq!(e.trade(0, 100, 90), err(PocketError::Revoked));
    assert_eq!(e.owner_ix(k(TRADER), ix::REVOKE_SELF, &[]), err(PocketError::NotTrader));
    // The owner can put a key back.
    assert_eq!(e.owner_ix(k(OWNER), ix::SET_TRADER, k(TRADER2).as_ref()), Ok(()));
    assert_eq!(e.trade_with(k(TRADER2), true, venue(), 0, 100, 90, 100, 90), Ok(()));
}

fn sweep_ix(e: &Env, signer: Pubkey, auth: Pubkey, dest: Pubkey) -> Instruction {
    let metas = vec![
        AccountMeta::new_readonly(e.state, false),
        AccountMeta::new_readonly(signer, true),
        AccountMeta::new(auth, false),
        AccountMeta::new(dest, false),
        AccountMeta::new_readonly(Pubkey::default(), false),
    ];
    Instruction::new_with_bytes(pid(), &[ix::SWEEP], metas)
}

#[test]
fn owner_sweeps_stray_lamports_from_auth() {
    let mut e = Env::new();
    let (auth, dest) = (e.auth, k(0x70));
    assert_eq!(e.run(sweep_ix(&e, k(OWNER), auth, dest)), Ok(())); // nothing to sweep
    e.acc.insert(auth, Account { lamports: 1_000_000, ..Account::default() });
    for who in [k(TRADER), k(STRANGER)] {
        assert_eq!(e.run(sweep_ix(&e, who, auth, dest)), err(PocketError::NotOwner));
    }
    // Another account named as auth: the pocket can only sign for the real one.
    e.acc.insert(k(0x71), Account { lamports: 1_000_000, ..Account::default() });
    assert!(e.run(sweep_ix(&e, k(OWNER), k(0x71), dest)).is_err());
    assert_eq!(e.run(sweep_ix(&e, k(OWNER), auth, dest)), Ok(()));
    assert_eq!(e.get(&auth).lamports, 0);
    assert_eq!(e.get(&dest).lamports, 1_000_000);
    // Trading still works after a sweep.
    assert_eq!(e.trade(0, 100, 90), Ok(()));
}

/// CLOSE: the registered accounts, then one owner-named account per registered account to take its tokens.
fn close_ix(e: &Env, signer: Pubkey, dest: Pubkey, toks: &[Pubkey], outs: &[Pubkey]) -> Instruction {
    close_ix_with(e, signer, dest, token(), toks, outs)
}
fn close_ix_with(e: &Env, signer: Pubkey, dest: Pubkey, tok: Pubkey, toks: &[Pubkey], outs: &[Pubkey]) -> Instruction {
    let mut metas = vec![
        AccountMeta::new(e.state, false),
        AccountMeta::new_readonly(signer, true),
        AccountMeta::new(dest, false),
        AccountMeta::new(e.auth, false),
        AccountMeta::new_readonly(tok, false),
        AccountMeta::new_readonly(Pubkey::default(), false),
    ];
    metas.extend(toks.iter().chain(outs).map(|t| AccountMeta::new(*t, false)));
    Instruction::new_with_bytes(pid(), &[ix::CLOSE], metas)
}

#[test]
fn owner_closes_a_pocket_and_gets_the_tokens_and_rent_back() {
    let mut e = Env::new();
    let (pa, pb, oa, auth, state, dest) = (e.pa, e.pb, e.oa, e.auth, e.state, k(0x70));
    let ob = k(0x52);
    e.acc.insert(ob, token_account(k(MINT_B), k(OWNER), 0));
    assert_eq!(e.trade(0, 100, 90), Ok(())); // pa 900 A, pb 90 B
    assert_eq!(e.run(close_ix(&e, k(TRADER), dest, &[pa, pb], &[oa, ob])), err(PocketError::NotOwner));
    // Every registered account, in order, each with a destination.
    assert_eq!(e.run(close_ix(&e, k(OWNER), dest, &[pb], &[ob])), err(PocketError::AccountsMismatch));
    assert_eq!(e.run(close_ix(&e, k(OWNER), dest, &[pb, pa], &[ob, oa])), err(PocketError::AccountsMismatch));
    assert_eq!(e.run(close_ix(&e, k(OWNER), dest, &[pa, pb], &[oa])), err(PocketError::AccountsMismatch));
    // A destination for the wrong mint: the token program refuses the transfer.
    assert!(e.run(close_ix(&e, k(OWNER), dest, &[pa, pb], &[ob, oa])).is_err());
    // Only the real token program.
    assert_eq!(e.run(close_ix_with(&e, k(OWNER), dest, venue(), &[pa, pb], &[oa, ob])), err(PocketError::BadTokenAccount));
    e.acc.insert(auth, Account { lamports: 5_000, ..Account::default() });
    let state_rent = e.get(&state).lamports;
    assert_eq!(e.run(close_ix(&e, k(OWNER), dest, &[pa, pb], &[oa, ob])), Ok(()));
    for a in [pa, pb, state, auth] {
        assert_eq!(e.get(&a).lamports, 0, "{a}");
    }
    assert_eq!((e.amount(&oa), e.amount(&ob)), (5000 + 900, 90));
    assert_eq!(e.get(&dest).lamports, 2 * TOKEN_RENT + state_rent + 5_000);
    assert_eq!(e.trade(0, 100, 90), err(PocketError::BadPocket));
}

#[test]
fn oracle_publication_time_has_a_future_bound() {
    // Chain clock at NOW. A price published up to MAX_FUTURE_SECS ahead is accepted; one second more is refused, for
    // the `in` feed and for the `out` feed.
    assert_eq!(MAX_FUTURE_SECS, 10);
    let mut e = Env::with_prices(300);
    let (a, b) = (|t| pyth(FEED_A, 100_000_000, 0, -8, t), |t| pyth(FEED_B, 1_100_000_000, 0, -8, t));
    e.acc.insert(ora(FEED_A), a(NOW + MAX_FUTURE_SECS));
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    e.acc.insert(ora(FEED_A), a(NOW + MAX_FUTURE_SECS + 1));
    assert_eq!(e.trade(0, 100, 90), err(PocketError::OracleStale));
    e.acc.insert(ora(FEED_A), a(NOW));
    e.acc.insert(ora(FEED_B), b(NOW + MAX_FUTURE_SECS + 1));
    assert_eq!(e.trade(0, 100, 90), err(PocketError::OracleStale));
    e.acc.insert(ora(FEED_B), b(NOW + MAX_FUTURE_SECS));
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    assert_eq!(e.balances(), [800, 180, 0, 5000]);
}

/// So11111111111111111111111111111111111111112, the wrapped-SOL mint.
fn native_mint() -> Pubkey {
    "So11111111111111111111111111111111111111112".parse().unwrap()
}

/// A wrapped-SOL token account as SPL Token lays it out: is_native = Some(reserve), amount = lamports - reserve
/// when synced. `unsynced` lamports were sent to it by a plain System transfer and are not yet in the amount.
fn native_account(owner: Pubkey, amount: u64, unsynced: u64) -> Account {
    let mut a = token_account(native_mint(), owner, amount);
    a.data[109] = 1; // COption tag: Some
    a.data[113..121].copy_from_slice(&TOKEN_RENT.to_le_bytes());
    a.lamports = TOKEN_RENT + amount + unsynced;
    a
}

impl Env {
    /// A pocket whose input account `pa` is wrapped SOL (1000 lamports in its amount, plus `unsynced`), output B.
    fn native(unsynced: u64) -> Self {
        let mut e = Self::bare();
        e.acc.insert(native_mint(), mint_account(9));
        e.acc.insert(e.pa, native_account(e.auth, 1000, unsynced));
        e.acc.insert(e.va, native_account(e.vpda, 0, 0));
        let (pa, pb) = (e.pa, e.pb);
        assert_eq!(e.init(k(OWNER), true, &[venue()], &[pa, pb]), Ok(()));
        e.allow_unpriced();
        e
    }
    /// TRADE wrapped SOL → B through the mock venue with any mode, extra venue data and extra venue accounts.
    fn native_trade(&mut self, mode: u8, amount_in: u64, amount_out: u64, extra: &[u8], pa_signs: bool, tail: &[AccountMeta]) -> Result<(), InstructionError> {
        let mut data = vec![ix::TRADE, 0, 1];
        data.extend_from_slice(&amount_in.to_le_bytes());
        data.extend_from_slice(&amount_out.to_le_bytes());
        data.push(mode);
        data.extend_from_slice(&amount_in.to_le_bytes());
        data.extend_from_slice(&amount_out.to_le_bytes());
        data.extend_from_slice(extra);
        let mut metas = vec![
            AccountMeta::new_readonly(self.state, false),
            AccountMeta::new_readonly(k(TRADER), true),
            AccountMeta::new(self.auth, false),
            AccountMeta::new_readonly(venue(), false),
            AccountMeta::new(self.pa, pa_signs),
            AccountMeta::new(self.pb, false),
            AccountMeta::new_readonly(token(), false),
            AccountMeta::new(self.pa, pa_signs),
            AccountMeta::new(self.pb, false),
            AccountMeta::new(self.auth, false),
            AccountMeta::new(self.va, false),
            AccountMeta::new(self.vb, false),
            AccountMeta::new_readonly(self.vpda, false),
            AccountMeta::new(self.sb, false),
            AccountMeta::new_readonly(Pubkey::default(), false),
        ];
        metas.extend_from_slice(tail);
        self.run(Instruction::new_with_bytes(pid(), &data, metas))
    }
}

#[test]
fn synced_wrapped_sol_trade_goes_through() {
    // Control: a synced wrapped-SOL account trades like any token; SOL leaves it only with its amount.
    let mut e = Env::native(0);
    let (pa, va) = (e.pa, e.va);
    assert_eq!(e.native_trade(0, 100, 90, &[], false, &[]), Ok(()));
    assert_eq!(e.balances(), [900, 90, 0, 5000]);
    assert_eq!(e.get(&pa).lamports, TOKEN_RENT + 900);
    assert_eq!(e.get(&va).lamports, TOKEN_RENT + 100);
}

#[test]
fn native_value_is_reconciled_before_trade() {
    // 1. Someone sent 500 lamports to the wrapped-SOL account without syncing: 500 SOL-lamports sit outside the token
    //    amount. Refused before the venue runs, even for an honest venue.
    let mut e = Env::native(500);
    let pa = e.pa;
    assert_eq!(e.native_trade(0, 100, 90, &[], false, &[]), err(PocketError::NativeMismatch));
    // 2. The M1 case: a venue that syncs the account inside its call can take 600 while the token amount falls by
    //    only 100 (max_in 100). Refused.
    assert_eq!(e.native_trade(8, 600, 90, &[], false, &[]), err(PocketError::NativeMismatch));
    assert_eq!(e.get(&pa).lamports, TOKEN_RENT + 1500);
    // Anyone may sync it (SyncNative needs no signature); after that it trades.
    assert_eq!(e.run(Instruction::new_with_bytes(token(), &[17], vec![AccountMeta::new(pa, false)])), Ok(()));
    assert_eq!(e.amount(&pa), 1500);
    assert_eq!(e.native_trade(0, 100, 90, &[], false, &[]), Ok(()));
    assert_eq!(e.get(&pa).lamports, TOKEN_RENT + 1400);

    // 3. The rent minimum has fallen since the account was made. A venue (the trader holds the account's keypair)
    //    closes it and re-creates it as wrapped SOL with the old lamports less the reserve difference: the token
    //    amount comes back exactly as an honest swap leaves it, and the difference went to another account.
    let mut e = Env::native(0);
    e.m.sysvars.rent.lamports_per_byte /= 2;
    let new_reserve = (165 + 128) * e.m.sysvars.rent.lamports_per_byte;
    let skim = TOKEN_RENT - new_reserve;
    let (pa, sb, funder) = (e.pa, e.sb, k(0x72));
    e.acc.insert(funder, Account { lamports: 1_000_000_000, ..Account::default() });
    let tail = [AccountMeta::new_readonly(native_mint(), false), AccountMeta::new(funder, true)];
    let before = (e.get(&pa), e.get(&sb).lamports);
    assert_eq!(e.native_trade(9, 100, 90, &skim.to_le_bytes(), true, &tail), err(PocketError::NativeMismatch));
    assert_eq!((e.get(&pa), e.get(&sb).lamports), before);
}

#[test]
fn pre_funding_the_pocket_address_does_not_block_init() {
    // The state address is predictable (seeds: owner, id). Someone sends SOL to it before INIT.
    for prefund in [1_000u64, 50_000_000] {
        let mut e = Env::bare();
        let (state, pa, pb, oa, sb, dest) = (e.state, e.pa, e.pb, e.oa, e.sb, k(0x70));
        e.acc.insert(state, Account { lamports: prefund, ..Account::default() });
        let payer_before = e.get(&k(PAYER)).lamports;
        assert_eq!(e.init(k(OWNER), true, &[venue()], &[pa, pb]), Ok(()));
        e.allow_unpriced();
        let min = e.m.sysvars.rent.minimum_balance(crate::POCKET_LEN);
        // The payer only tops up to the rent minimum; lamports already there stay in the state.
        assert_eq!(e.get(&state).lamports, min.max(prefund));
        assert_eq!(payer_before - e.get(&k(PAYER)).lamports, min.saturating_sub(prefund));
        assert_eq!(e.get(&state).owner, pid());
        assert_eq!(e.get(&state).data.len(), crate::POCKET_LEN);
        // The pocket works, and CLOSE returns everything in the state, pre-funded lamports included.
        assert_eq!(e.trade(0, 100, 90), Ok(()));
        assert_eq!(e.run(close_ix(&e, k(OWNER), dest, &[pa, pb], &[oa, sb])), Ok(()));
        assert_eq!(e.get(&dest).lamports, 2 * TOKEN_RENT + min.max(prefund));
    }
}

// ---- r29 (reviewer review): the five PoCs, now regressions, and the new guards ----

/// TRADE A→B where the venue's input account is `venue_in` (not necessarily the registered A account).
fn trade_from_ix(e: &Env, state_writable: bool, venue_in: Pubkey, amount_in: u64, amount_out: u64, max_in: u64, min_out: u64) -> Instruction {
    let mut data = vec![ix::TRADE, 0, 1];
    data.extend_from_slice(&max_in.to_le_bytes());
    data.extend_from_slice(&min_out.to_le_bytes());
    data.push(0);
    data.extend_from_slice(&amount_in.to_le_bytes());
    data.extend_from_slice(&amount_out.to_le_bytes());
    let mut metas = vec![
        if state_writable { AccountMeta::new(e.state, false) } else { AccountMeta::new_readonly(e.state, false) },
        AccountMeta::new_readonly(k(TRADER), true),
        AccountMeta::new(e.auth, false),
        AccountMeta::new_readonly(venue(), false),
        AccountMeta::new(e.pa, false),
        AccountMeta::new(e.pb, false),
    ];
    metas.extend(e.oracles.iter().map(|o| AccountMeta::new_readonly(*o, false)));
    metas.extend([
        AccountMeta::new_readonly(token(), false),
        AccountMeta::new(venue_in, false),
        AccountMeta::new(e.pb, false),
        AccountMeta::new(e.auth, false),
        AccountMeta::new(e.va, false),
        AccountMeta::new(e.vb, false),
        AccountMeta::new_readonly(e.vpda, false),
        AccountMeta::new(e.sb, false),
        AccountMeta::new_readonly(Pubkey::default(), false),
    ]);
    Instruction::new_with_bytes(pid(), &data, metas)
}

fn rescue_ix(e: &Env, signer: Pubkey, source: Pubkey, mint: Pubkey, dest: Pubkey, tok: Pubkey, amount: u64) -> Instruction {
    let metas = vec![
        AccountMeta::new_readonly(e.state, false),
        AccountMeta::new_readonly(signer, true),
        AccountMeta::new(source, false),
        AccountMeta::new_readonly(mint, false),
        AccountMeta::new(dest, false),
        AccountMeta::new_readonly(e.auth, false),
        AccountMeta::new_readonly(tok, false),
    ];
    Instruction::new_with_bytes(pid(), &[&[ix::RESCUE][..], &amount.to_le_bytes()].concat(), metas)
}

#[test]
fn an_unregistered_token_account_of_auth_is_refused_in_trade_and_rescued_by_the_owner() {
    let mut e = Env::with_prices(300);
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 1, 1, 0), Ok(()));
    let (u, auth, oa) = (k(0x23), e.auth, e.oa);
    e.acc.insert(u, token_account(k(MINT_A), auth, 500)); // tokens someone sent to an account auth owns
    assert_eq!(e.trade(0, 1, 1), err(PocketError::DailyNotional));
    let ix_ = trade_from_ix(&e, true, u, 500, 1, 0, 1);
    assert_eq!(e.run(ix_), err(PocketError::NotRegistered));
    // Same under Token-2022 ownership.
    let mut u22 = token_account(k(MINT_A), auth, 500);
    u22.owner = Pubkey::new_from_array(TOKEN_2022_PROGRAM);
    e.acc.insert(k(0x24), u22);
    let ix_ = trade_from_ix(&e, true, k(0x24), 500, 1, 0, 1);
    assert_eq!(e.run(ix_), err(PocketError::NotRegistered));
    // The owner gets the tokens out; nobody else can, and only through a token program.
    let ix_ = rescue_ix(&e, k(TRADER), u, k(MINT_A), oa, token(), 500);
    assert_eq!(e.run(ix_), err(PocketError::NotOwner));
    let ix_ = rescue_ix(&e, k(OWNER), u, k(MINT_A), oa, venue(), 500);
    assert_eq!(e.run(ix_), err(PocketError::BadTokenAccount));
    let ix_ = rescue_ix(&e, k(OWNER), u, k(MINT_A), oa, token(), 500);
    assert_eq!(e.run(ix_), Ok(()));
    assert_eq!((e.amount(&u), e.amount(&oa)), (0, 5500));
}

#[test]
fn a_fresh_pocket_cannot_trade_until_the_owner_chooses_unpriced_trading() {
    let mut e = Env::bare();
    let (pa, pb) = (e.pa, e.pb);
    assert_eq!(e.init(k(OWNER), true, &[venue()], &[pa, pb]), Ok(()));
    assert_eq!(e.trade_with(k(TRADER), true, venue(), 0, 1000, 1, u64::MAX, 1), err(PocketError::Unpriced));
    // Price check off without the flag: still refused.
    assert_eq!(e.set_limits(k(OWNER), 0, 0, 0, 0, 0), Ok(()));
    assert_eq!(e.trade(0, 100, 90), err(PocketError::Unpriced));
    // The owner's explicit choice.
    e.allow_unpriced();
    assert_eq!(e.trade(0, 100, 90), Ok(()));
    // Turning it back off.
    assert_eq!(e.set_limits(k(OWNER), 0, 0, 0, 0, 0), Ok(()));
    assert_eq!(e.trade(0, 100, 90), err(PocketError::Unpriced));
}

#[test]
fn price_check_on_needs_limits_or_an_explicit_no_limit_flag() {
    let mut e = Env::new();
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 0, 0, 0), err(PocketError::BadData));
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 0, 1, 0), err(PocketError::BadData));
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 1, 0, 0), err(PocketError::BadData));
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 0, 1, NL), err(PocketError::BadData));
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 1, 0, NN), err(PocketError::BadData));
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 1, 1, 8), err(PocketError::BadData));
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 0, 1, NN), Ok(()));
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 1, 0, NL), Ok(()));
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 0, 0, NN | NL), Ok(()));
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 1, 1, 0), Ok(()));
    // With a loss limit, the bleed stops: $0.021 lost per trade against a $0.03 limit.
    let mut e = Env::with_prices(300);
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 0, 30_000, NN), Ok(()));
    assert_eq!(e.trade(0, 100, 89), Ok(()));
    assert_eq!(e.trade(0, 100, 89), err(PocketError::DailyLoss));
}

#[test]
fn a_read_only_state_cannot_skip_the_24h_record() {
    let mut e = Env::with_prices(300);
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 3_000_000, 0, NL), Ok(()));
    let pa = e.pa;
    let ix_ = trade_from_ix(&e, false, pa, 100, 90, 100, 90);
    assert!(e.run(ix_).is_err());
}

#[test]
fn tokens_sent_to_the_pocket_do_not_block_close() {
    let mut e = Env::new();
    let (pa, pb, oa, auth, dest) = (e.pa, e.pb, e.oa, e.auth, k(0x70));
    let ob = k(0x52);
    e.acc.insert(ob, token_account(k(MINT_B), k(OWNER), 0));
    assert_eq!(e.withdraw(k(OWNER), pa, oa, 1000), Ok(()));
    // Empty accounts: no transfer runs, and CloseAccount still only goes to the real token program.
    assert_eq!(e.run(close_ix_with(&e, k(OWNER), dest, venue(), &[pa, pb], &[oa, ob])), err(PocketError::BadTokenAccount));
    e.acc.insert(pb, token_account(k(MINT_B), auth, 1)); // anyone sent 1 unit of B
    assert_eq!(e.run(close_ix(&e, k(OWNER), dest, &[pa, pb], &[oa, ob])), Ok(()));
    assert_eq!((e.amount(&oa), e.amount(&ob)), (6000, 1));
}

#[test]
fn set_feed_requires_the_push_oracle_account_of_the_feed() {
    let mut e = Env::new();
    let pa = e.pa;
    assert_eq!(e.set_feed(k(OWNER), 0, 1, pa, k(MINT_A), k(0x61), FEED_A), err(PocketError::OracleBad));
    assert_eq!(e.set_feed(k(OWNER), 0, 1, pa, k(MINT_A), ora(FEED_B), FEED_A), err(PocketError::OracleBad));
    assert_eq!(e.set_feed(k(OWNER), 0, 1, pa, k(MINT_A), ora(FEED_A), FEED_A), Ok(()));
    // Real mainnet SOL/USD: 7UVimffxr9ow1uXYxsr4LHAcV58mLzhmwaeKvJ1pjLiE for feed ef0d8b6f…b56d.
    let sol_usd: [u8; 32] = [
        0xef, 0x0d, 0x8b, 0x6f, 0xda, 0x2c, 0xeb, 0xa4, 0x1d, 0xa1, 0x5d, 0x40, 0x95, 0xd1, 0xda, 0x39, 0x2a, 0x0d, 0x2f, 0x8e,
        0xd0, 0xc6, 0xc7, 0xbc, 0x0f, 0x4c, 0xfa, 0xc8, 0xc2, 0x80, 0xb5, 0x6d,
    ];
    assert_eq!(ora(sol_usd).to_string(), "7UVimffxr9ow1uXYxsr4LHAcV58mLzhmwaeKvJ1pjLiE");
}

#[test]
fn trade_input_checks() {
    let mut e = Env::new();
    // min_out 0.
    assert_eq!(e.trade_with(k(TRADER), true, venue(), 0, 100, 90, 100, 0), err(PocketError::BadData));
    // A frozen registered account.
    let mut fa = e.get(&e.pa);
    fa.data[108] = 2;
    let pa = e.pa;
    e.acc.insert(pa, fa);
    assert_eq!(e.trade(0, 100, 90), err(PocketError::AccountChanged));
    // Two registered accounts of the same mint.
    let mut e = Env::bare();
    let p2 = k(0x24);
    let auth = e.auth;
    e.acc.insert(p2, token_account(k(MINT_A), auth, 0));
    let pa = e.pa;
    assert_eq!(e.init(k(OWNER), true, &[venue()], &[pa, p2]), Ok(()));
    e.allow_unpriced();
    e.pb = p2;
    assert_eq!(e.trade(0, 100, 90), err(PocketError::BadData));
}

#[test]
fn init_needs_at_least_one_account_and_deposit_needs_the_token_program() {
    let mut e = Env::bare();
    assert_eq!(e.init(k(OWNER), true, &[venue()], &[]), err(PocketError::BadData));
    let mut e = Env::new();
    let (state, oa, pa) = (e.state, e.oa, e.pa);
    let metas = vec![
        AccountMeta::new_readonly(state, false),
        AccountMeta::new_readonly(k(OWNER), true),
        AccountMeta::new(oa, false),
        AccountMeta::new(pa, false),
        AccountMeta::new_readonly(venue(), false),
    ];
    let ix_ = Instruction::new_with_bytes(pid(), &[&[ix::DEPOSIT][..], &1u64.to_le_bytes()].concat(), metas);
    assert_eq!(e.run(ix_), err(PocketError::BadTokenAccount));
}

// ---- limits with flags, measured loss bound, reentrancy, Token-2022, worst-case compute ----

#[test]
fn a_no_limit_flag_next_to_a_non_zero_limit_changes_nothing() {
    let mut e = Env::with_prices(300);
    assert_eq!(e.set_limits(k(OWNER), 60, 300, 3_000_000, 30_000, NN | NL), Ok(()));
    assert_eq!(e.trade(0, 100, 89), Ok(())); // $1.00 given, $0.021 short
    assert_eq!(e.trade(0, 100, 89), err(PocketError::DailyLoss)); // loss limit still applies
    assert_eq!(e.trade(0, 100, 91), Ok(())); // no shortfall
    assert_eq!(e.trade(0, 100, 91), Ok(()));
    assert_eq!(e.trade(0, 100, 91), err(PocketError::DailyNotional)); // notional limit still applies
}

/// Sum of (value given, shortfall) over the 24 h record, micro-quote.
fn record(e: &Env) -> (u64, u64) {
    let d = e.get(&e.state).data;
    (0..NBINS).fold((0, 0), |(g, s), i| {
        let at = S_BINS + BIN_LEN * i;
        let r = |o: usize| u64::from_le_bytes(d[at + o..at + o + 8].try_into().unwrap());
        (g + r(8), s + r(16))
    })
}

#[test]
fn without_a_loss_limit_the_measured_loss_stays_within_day_notional_times_max_dev() {
    let mut e = Env::with_prices(300); // 3%
    let notional = 3_000_000; // $3.00 per 24 h, no loss limit
    assert_eq!(e.set_limits(k(OWNER), 60, 300, notional, 0, NL), Ok(()));
    // Every trade as bad as the check allows: 100 A ($1.00) for 89 B ($0.979); 88 B ($0.968) is refused.
    assert_eq!(e.trade(0, 100, 88), err(PocketError::PriceDeviation));
    let mut n = 0;
    while e.trade(0, 100, 89).is_ok() {
        n += 1;
    }
    assert_eq!(e.trade(0, 100, 89), err(PocketError::DailyNotional));
    let (given, short) = record(&e);
    let bound = notional * 300 / 10_000; // $0.09
    assert_eq!((n, given, short), (3, 3_000_000, 63_000));
    assert!(short <= bound, "{short} > {bound}");
    // The same from the balances: 300 A ($3.00) became 267 B ($2.937).
    assert_eq!(e.balances(), [700, 267, 0, 5000]);
}

/// TRADE through the mock venue in mode 10: the venue calls back into the pocket with `inner` before swapping.
fn reenter_ix(e: &Env, inner_data: &[u8], inner: Vec<AccountMeta>) -> Instruction {
    let mut data = vec![ix::TRADE, 0, 1];
    data.extend_from_slice(&100u64.to_le_bytes());
    data.extend_from_slice(&90u64.to_le_bytes());
    data.push(10);
    data.extend_from_slice(&100u64.to_le_bytes());
    data.extend_from_slice(&90u64.to_le_bytes());
    data.extend_from_slice(inner_data);
    let mut metas = vec![
        AccountMeta::new(e.state, false),
        AccountMeta::new_readonly(k(TRADER), true),
        AccountMeta::new(e.auth, false),
        AccountMeta::new_readonly(venue(), false),
        AccountMeta::new(e.pa, false),
        AccountMeta::new(e.pb, false),
    ];
    metas.extend([
        AccountMeta::new_readonly(token(), false),
        AccountMeta::new(e.pa, false),
        AccountMeta::new(e.pb, false),
        AccountMeta::new(e.auth, false),
        AccountMeta::new(e.va, false),
        AccountMeta::new(e.vb, false),
        AccountMeta::new_readonly(e.vpda, false),
        AccountMeta::new(e.sb, false),
        AccountMeta::new_readonly(Pubkey::default(), false),
        AccountMeta::new_readonly(pid(), false),
    ]);
    metas.extend(inner);
    Instruction::new_with_bytes(pid(), &data, metas)
}

#[test]
fn a_venue_calling_back_into_the_pocket_is_refused() {
    let mut e = Env::new();
    let (state, auth, pa, pb, oa, va, vb, vpda, sb) = (e.state, e.auth, e.pa, e.pb, e.oa, e.va, e.vb, e.vpda, e.sb);
    // The callback is harmless on its own: the venue swaps honestly.
    let inner_trade = {
        let mut d = vec![ix::TRADE, 0, 1];
        d.extend_from_slice(&100u64.to_le_bytes());
        d.extend_from_slice(&90u64.to_le_bytes());
        d.push(0);
        d.extend_from_slice(&100u64.to_le_bytes());
        d.extend_from_slice(&90u64.to_le_bytes());
        d
    };
    let trade_accs = vec![
        AccountMeta::new(state, false),
        AccountMeta::new_readonly(k(TRADER), true),
        AccountMeta::new(auth, false),
        AccountMeta::new_readonly(venue(), false),
        AccountMeta::new(pa, false),
        AccountMeta::new(pb, false),
        AccountMeta::new_readonly(token(), false),
        AccountMeta::new(pa, false),
        AccountMeta::new(pb, false),
        AccountMeta::new(auth, false),
        AccountMeta::new(va, false),
        AccountMeta::new(vb, false),
        AccountMeta::new_readonly(vpda, false),
        AccountMeta::new(sb, false),
        AccountMeta::new_readonly(Pubkey::default(), false),
    ];
    // WITHDRAW and SET_RISK with the owner's signature present in the outer instruction (the strongest case).
    let withdraw_accs = vec![
        AccountMeta::new_readonly(state, false),
        AccountMeta::new_readonly(k(OWNER), true),
        AccountMeta::new(pa, false),
        AccountMeta::new(oa, false),
        AccountMeta::new_readonly(auth, false),
        AccountMeta::new_readonly(token(), false),
    ];
    let risk = [&0u32.to_le_bytes()[..], &0u16.to_le_bytes(), &0u64.to_le_bytes(), &0u64.to_le_bytes(), &[UNPRICED]].concat();
    let cases: [(Vec<u8>, Vec<AccountMeta>); 3] = [
        (inner_trade, trade_accs),
        ([&[ix::WITHDRAW][..], &100u64.to_le_bytes()].concat(), withdraw_accs),
        ([&[ix::SET_RISK][..], &risk].concat(), vec![AccountMeta::new(state, false), AccountMeta::new_readonly(k(OWNER), true)]),
    ];
    for (d, accs) in cases {
        let ixn = reenter_ix(&e, &d, accs);
        assert_eq!(e.run(ixn), Err(InstructionError::ReentrancyNotAllowed));
    }
    // Nothing moved, and the pocket still trades.
    assert_eq!(e.balances(), [1000, 0, 0, 5000]);
    assert_eq!(e.trade(0, 100, 90), Ok(()));
}

#[test]
fn token_2022_accounts_cannot_be_registered_so_a_transfer_hook_never_moves_pocket_value() {
    // Registered accounts must be SPL Token accounts: a Token-2022 account (and so any mint with a transfer hook) is
    // refused at INIT and in TRADE. A Token-2022 account of auth in the venue path is refused (NotRegistered: see
    // an_unregistered_token_account_of_auth_is_refused_in_trade_and_rescued_by_the_owner); a hook the venue triggers on
    // its own accounts runs inside the venue call, where the after-checks bound what any code can do.
    let mut e = Env::bare();
    let (pa, pb, auth) = (e.pa, e.pb, e.auth);
    let mut p22 = token_account(k(MINT_C), auth, 0);
    p22.owner = Pubkey::new_from_array(TOKEN_2022_PROGRAM);
    e.acc.insert(k(0x25), p22);
    assert_eq!(e.init(k(OWNER), true, &[venue()], &[pa, k(0x25)]), err(PocketError::BadTokenAccount));
    assert_eq!(e.init(k(OWNER), true, &[venue()], &[pa, pb]), Ok(()));
}

/// TRADE A→B with every registered account in `toks` and `pad` extra venue accounts (copies of the last registered
/// account: the most work for the unregistered-account scan). Returns (result, compute units).
fn cu_trade(e: &mut Env, toks: &[Pubkey], pad: usize) -> (Result<(), InstructionError>, u64) {
    let mut data = vec![ix::TRADE, 0, 1];
    data.extend_from_slice(&100u64.to_le_bytes());
    data.extend_from_slice(&90u64.to_le_bytes());
    data.push(0);
    data.extend_from_slice(&100u64.to_le_bytes());
    data.extend_from_slice(&90u64.to_le_bytes());
    let mut metas = vec![
        AccountMeta::new(e.state, false),
        AccountMeta::new_readonly(k(TRADER), true),
        AccountMeta::new(e.auth, false),
        AccountMeta::new_readonly(venue(), false),
    ];
    metas.extend(toks.iter().map(|t| AccountMeta::new(*t, false)));
    metas.extend(e.oracles.iter().map(|o| AccountMeta::new_readonly(*o, false)));
    metas.extend([
        AccountMeta::new_readonly(token(), false),
        AccountMeta::new(e.pa, false),
        AccountMeta::new(e.pb, false),
        AccountMeta::new(e.auth, false),
        AccountMeta::new(e.va, false),
        AccountMeta::new(e.vb, false),
        AccountMeta::new_readonly(e.vpda, false),
        AccountMeta::new(e.sb, false),
        AccountMeta::new_readonly(Pubkey::default(), false),
    ]);
    metas.extend((0..pad).map(|_| AccountMeta::new(*toks.last().unwrap(), false)));
    let ixn = Instruction::new_with_bytes(pid(), &data, metas);
    let mut keys: Vec<Pubkey> = Vec::new();
    for m in &ixn.accounts {
        if !keys.contains(&m.pubkey) {
            keys.push(m.pubkey);
        }
    }
    let accounts: Vec<(Pubkey, Account)> = keys.iter().map(|k| (*k, e.get(k))).collect();
    let r = e.m.process_instruction(&ixn, &accounts);
    (r.raw_result, r.compute_units_consumed)
}

#[test]
fn worst_case_trade_compute() {
    // Baseline: 2 registered accounts, 1 venue listed.
    let mut e = Env::with_prices(300);
    let (pa, pb) = (e.pa, e.pb);
    let (r, base) = cu_trade(&mut e, &[pa, pb], 0);
    assert_eq!(r, Ok(()));
    // Worst: 8 registered accounts, 8 venues listed (the one used last), price check on with both limits.
    let mut e = Env::bare();
    let (pa, pb, auth) = (e.pa, e.pb, e.auth);
    let mut toks = vec![pa, pb];
    for i in 0..6u8 {
        let t = k(0x90 + i);
        e.acc.insert(t, token_account(k(0xC1 + i), auth, 10));
        toks.push(t);
    }
    let venues: Vec<Pubkey> = (0..7u8).map(|i| k(0x80 + i)).chain([venue()]).collect();
    assert_eq!(e.init(k(OWNER), true, &venues, &toks), Ok(()));
    e.m.sysvars.clock.unix_timestamp = NOW;
    e.acc.insert(ora(FEED_A), pyth(FEED_A, 100_000_000, 0, -8, NOW));
    e.acc.insert(ora(FEED_B), pyth(FEED_B, 1_100_000_000, 0, -8, NOW));
    assert_eq!(e.set_feed(k(OWNER), 0, 1, pa, k(MINT_A), ora(FEED_A), FEED_A), Ok(()));
    assert_eq!(e.set_feed(k(OWNER), 1, 1, pb, k(MINT_B), ora(FEED_B), FEED_B), Ok(()));
    assert_eq!(e.set_limits(k(OWNER), 60, 300, u64::MAX / 4, u64::MAX / 4, 0), Ok(()));
    e.oracles = vec![ora(FEED_A), ora(FEED_B)];
    let mut rows = vec![format!("baseline 2 accounts, 1 venue, 9 venue accounts: {base} CU")];
    let mut worst = 0;
    for pad in [0usize, 64, 119, 200, 246] {
        let (r, cu) = cu_trade(&mut e, &toks, pad);
        rows.push(format!("8 accounts, 8 venues, {} venue accounts: {r:?} {cu} CU", 9 + pad));
        if r.is_ok() {
            worst = worst.max(cu);
        }
    }
    println!("WORST-CASE TRADE CU\n{}", rows.join("\n"));
    assert!(worst > 0 && worst < 1_400_000);
}

// V7 r1 C2-L2 (reviewer): the two guards that survived mutation untagged.
#[test]
fn init_with_an_auth_account_that_is_not_the_pocket_pda_is_refused() {
    let mut e = Env::bare();
    e.auth = k(0x77);
    assert_eq!(e.init(k(OWNER), true, &[venue()], &[e.pa, e.pb]), err(PocketError::BadAuth));
}

#[test]
fn a_program_owned_state_without_the_pocket_discriminator_is_refused() {
    let mut e = Env::new();
    let mut st = e.get(&e.state);
    st.data[0] ^= 0xff;
    e.acc.insert(e.state, st);
    assert_eq!(e.set_venues(k(OWNER), &[venue()]), err(PocketError::BadPocket));
}
