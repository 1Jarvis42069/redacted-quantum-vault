//! v4 program tests (mollusk, running the built SBF program: `cargo build-sbf --offline && cargo test --offline`).
//! The fresh-proof tests also need the stand-in pool: `(cd test-pool && cargo build-sbf --offline)`.
// Compile every Mollusk property twice; a normal cargo test exercises both rent schedules.
macro_rules! rent_suite {
    ($suite:ident, $rate:expr, $threshold:expr) => {
mod $suite {
    const RENT_RATE: u64 = $rate;
    const RENT_THRESHOLD: f64 = $threshold;
    const fn rent_floor(len: usize) -> u64 {
        (128 + len as u64) * RENT_RATE * RENT_THRESHOLD as u64
    }
    fn trace_cu(ix: &solana_instruction::Instruction, r: &mollusk_svm::result::InstructionResult) {
        if ix.program_id == pid() && std::env::var_os("V6_CU_TRACE").is_some() {
            println!("RENT_CU {} {} {} {} {:?}", RENT_RATE, RENT_THRESHOLD,
                ix.data.first().copied().unwrap_or(255), r.compute_units_consumed, r.program_result);
        }
    }
    use std::collections::HashMap;

    use mollusk_svm::{program::keyed_account_for_system_program, Mollusk};
    use solana_account::{AccountSharedData, ReadableAccount, WritableAccount};
    use solana_instruction::{AccountMeta, Instruction};
    use solana_instruction_error::InstructionError;
    use solana_pubkey::Pubkey;
    use solana_sdk_ids::system_program;

    use crate::{
        error::VaultError,
        ix,
        message::{approve_message, opening_number, OPENING},
        state::*,
    };

    const T0: i64 = 1_000_000;
    const SOL: u64 = 1_000_000_000;
    /// The old Helius Rings pool address. The program no longer names it. Tests still load the stand-in ELF here
    /// for roles that are not a Rings deposit (dishonest token, transfer hook, loader intermediary).
    const RINGS_POOL: [u8; 32] = [
        12, 188, 181, 120, 174, 97, 37, 129, 50, 238, 175, 106, 193, 33, 192, 164, 43, 136, 162, 232, 79, 177, 30, 126, 45, 91, 160, 175, 209, 39, 49, 99,
    ];

    fn pid() -> Pubkey {
        Pubkey::new_from_array(crate::ID)
    }
    /// One-time key for (slot, epoch): deterministic, distinct across slots and epochs.
    fn master(slot: usize, epoch: u32) -> [u8; 32] {
        let mut m = [0u8; 32];
        m[0] = slot as u8 + 1;
        m[1..5].copy_from_slice(&epoch.to_le_bytes());
        m[31] = 0x5a;
        m
    }
    /// Every test member has CHAIN one-time keys. After the last one the seat carries a value nobody can open.
    const CHAIN: u32 = 4;
    /// What the seat at `slot` carries at `epoch`: sha256(that epoch's one-time key || what it carries next).
    fn leaf(slot: usize, epoch: u32) -> [u8; 32] {
        if epoch >= CHAIN {
            return [0xE0 + slot as u8; 32];
        }
        solana_nostd_sha256::hash(&[wots::w16::pubkey_leaf(&master(slot, epoch)), leaf(slot, epoch + 1)].concat())
    }
    fn leaves(n: usize, epoch: u32) -> [u8; 256] {
        let mut out = [0u8; 256];
        for i in 0..n {
            out[32 * i..32 * i + 32].copy_from_slice(&leaf(i, epoch));
        }
        out
    }

    struct Env {
        m: Mollusk,
        acc: HashMap<Pubkey, AccountSharedData>,
        id: [u8; 32],
        config: Pubkey,
        vault: Pubkey,
        proposer: Pubkey,
        n: usize,
        /// Compute units of the last instruction `run` processed.
        cu: u64,
        salt: [u8; 32],
    }

    /// The feature set mainnet runs (test-fixtures/mainnet-features/active.txt), in place of mollusk's
    /// all_enabled(). The program cache is rebuilt from it, since ELF loading depends on the feature set.
    fn mainnet_features() -> agave_feature_set::FeatureSet {
        let mut fs = agave_feature_set::FeatureSet::default();
        let text = std::fs::read_to_string("test-fixtures/mainnet-features/active.txt").expect("mainnet feature fixture");
        for line in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
            let mut w = line.split_whitespace();
            let id: Pubkey = w.next().unwrap().parse().unwrap();
            let slot: u64 = w.next().unwrap().parse().unwrap();
            fs.activate(&id, slot);
        }
        fs
    }
    fn mainnet_mollusk() -> Mollusk {
        let mut m = Mollusk::default();
        m.sysvars.rent.lamports_per_byte = RENT_RATE;
        m.sysvars.rent.exemption_threshold = RENT_THRESHOLD.to_le_bytes();
        m.sysvars.rent.burn_percent = 50;
        m.feature_set = mainnet_features().runtime_features();
        m.program_cache = mollusk_svm::program::ProgramCache::new(&m.feature_set, &m.compute_budget, false);
        m
    }
    /// mollusk takes and returns `Account`; the tests keep `AccountSharedData`.
    fn to_accounts(v: &[(Pubkey, AccountSharedData)]) -> Vec<(Pubkey, solana_account::Account)> {
        v.iter().map(|(k, a)| (*k, solana_account::Account::from(a.clone()))).collect()
    }
    fn err(e: VaultError) -> InstructionError {
        InstructionError::Custom(e as u32)
    }
    const SALT: [u8; 32] = [7u8; 32];
    /// Salt of the governance vault the test build compiles in (GOVERNANCE_CONFIG, state.rs).
    const GOV_SALT: [u8; 32] = [0x60u8; 32];
    /// The id of the vault that device `creator` may create with `salt` (state.rs ID_TAG).
    fn vault_id(creator: &Pubkey, salt: &[u8; 32]) -> [u8; 32] {
        solana_nostd_sha256::hash(&[&ID_TAG[..], creator.as_ref(), salt].concat())
    }

    impl Env {
        fn new() -> Self {
            Self::new_with_salt(SALT)
        }
        /// The vault the creator makes with GOV_SALT is the governance vault of the test build (state.rs).
        fn governance() -> Self {
            Self::new_with_salt(GOV_SALT)
        }
        fn new_with_salt(salt: [u8; 32]) -> Self {
            let mut m = mainnet_mollusk();
            m.add_program(&pid(), "target/deploy/redacted_pq_vault");
            m.sysvars.clock.unix_timestamp = T0;
            let proposer = Pubkey::new_from_array([0xA1; 32]); // the same in every Env, so every Env has the same vault
            let id = vault_id(&proposer, &salt); // the listed device also creates the vault
            let (config, _) = Pubkey::find_program_address(&[&id], &pid());
            let (vault, _) = Pubkey::find_program_address(&[config.as_ref(), b"vault"], &pid());
            let mut acc = HashMap::new();
            let (sp, spd) = keyed_account_for_system_program();
            acc.insert(sp, AccountSharedData::from(spd));
            // The program's own account as the chain has it, for payloads that name it (the 4.x runtime refuses an
            // instruction whose program id is passed as a plain system account).
            acc.insert(pid(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&pid())));
            acc.insert(proposer, AccountSharedData::new(100 * SOL, 0, &system_program::id()));
            if salt == GOV_SALT {
                acc.insert(Pubkey::new_from_array(GOV_POINTER), pointer_account(&config));
            }
            Env { m, acc, id, config, vault, proposer, n: 0, cu: 0, salt }
        }
        fn get(&self, k: &Pubkey) -> AccountSharedData {
            self.acc.get(k).cloned().unwrap_or_else(|| AccountSharedData::new(0, 0, &system_program::id()))
        }
        fn run(&mut self, ix: &Instruction) -> Result<(), InstructionError> {
            // GOV-POINTER.md: an instruction that may finalize a proposal takes the pointer as its last account; the
            // tests pass it wherever the Env has one (the governance Envs).
            let ptr = Pubkey::new_from_array(GOV_POINTER);
            let finalizing = [ix::PROPOSE_EXEC, ix::PROPOSE_INTENT, ix::APPEND_CHUNK, ix::FINALIZE, ix::PROPOSE5, ix::APPEND5, ix::FINALIZE5];
            let mut owned;
            let ix = if ix.program_id == pid() && ix.data.first().is_some_and(|t| finalizing.contains(t)) && self.acc.contains_key(&ptr)
                && !ix.accounts.iter().any(|a| a.pubkey == ptr) {
                owned = ix.clone();
                owned.accounts.push(AccountMeta::new_readonly(ptr, false));
                &owned
            } else {
                ix
            };
            let mut seen = Vec::new();
            let mut accounts = Vec::new();
            for meta in &ix.accounts {
                if !seen.contains(&meta.pubkey) {
                    seen.push(meta.pubkey);
                    accounts.push((meta.pubkey, self.get(&meta.pubkey)));
                }
            }
            let r = self.m.process_instruction(ix, &to_accounts(&accounts));
            trace_cu(ix, &r);
            self.cu = r.compute_units_consumed;
            match r.program_result {
                mollusk_svm::result::ProgramResult::Success => {
                    for (k, a) in r.resulting_accounts {
                        self.acc.insert(k, AccountSharedData::from(a));
                    }
                    Ok(())
                }
                mollusk_svm::result::ProgramResult::Failure(e) => Err(InstructionError::from(u64::from(e))),
                mollusk_svm::result::ProgramResult::UnknownError(e) => Err(e),
            }
        }
        fn cfg(&self) -> Vec<u8> {
            self.get(&self.config).data().to_vec()
        }
        fn lamports(&self, k: &Pubkey) -> u64 {
            self.get(k).lamports()
        }
        fn now(&mut self, t: i64) {
            self.m.sysvars.clock.unix_timestamp = t;
        }

        fn create_data(&self, threshold: u8, n: usize, time_lock: u32, allow: &[Pubkey], ed25519: [u8; 32]) -> Vec<u8> {
            let mut d = vec![ix::CREATE_MULTISIG];
            d.extend_from_slice(&self.id);
            d.extend_from_slice(&[threshold, n as u8, 0, 1]);
            d.extend_from_slice(&time_lock.to_le_bytes());
            d.extend_from_slice(&ed25519);
            let mut schemes = [0u8; 8];
            schemes[..n].fill(SCHEME_WOTS_K256_W16);
            d.extend_from_slice(&schemes);
            d.extend_from_slice(&leaves(n, 0));
            let mut props = [0u8; 128];
            props[..32].copy_from_slice(self.proposer.as_ref());
            d.extend_from_slice(&props);
            d.push(allow.len() as u8);
            for a in allow {
                d.extend_from_slice(a.as_ref());
            }
            d.extend_from_slice(&self.salt);
            d
        }
        fn create_ix(&self, data: Vec<u8>) -> Instruction {
            Instruction::new_with_bytes(pid(), &data, vec![
                AccountMeta::new(self.proposer, true),
                AccountMeta::new(self.config, false),
                AccountMeta::new_readonly(system_program::id(), false),
            ])
        }
        /// Write the v4 config account that CreateMultisig (3) made from `data` (its instruction data, tag included)
        /// with `self.proposer` paying and signing. Tag 3 is retired (lib.rs), but v4 vaults made with it live on
        /// and every v4 path still runs against the real binary; this is tag 3's logic (the removed
        /// create_multisig.rs) moved here. v4_config_writer_matches_what_tag_3_made checks it against accounts the
        /// last binary with tag 3 produced (test-fixtures/tag3-golden/).
        fn write_v4(&mut self, data: &[u8]) -> Result<(), InstructionError> {
            let data = &data[1..];
            let bad = |e: VaultError| Err(err(e));
            if data.len() < 465 {
                return bad(VaultError::MalformedData);
            }
            let allowlist_count = data[464] as usize;
            if allowlist_count > MAX_ALLOWLIST || data.len() != 465 + 32 * allowlist_count + 32 {
                return bad(VaultError::MalformedData);
            }
            let multisig_id: [u8; 32] = data[0..32].try_into().unwrap();
            if vault_id(&self.proposer, &data[data.len() - 32..].try_into().unwrap()) != multisig_id {
                return bad(VaultError::NotCreator);
            }
            let (threshold, member_count, flags, proposer_count) = (data[32], data[33], data[34], data[35]);
            if !is_zero32(&data[40..72]) {
                return bad(VaultError::HybridRemoved);
            }
            if member_count as usize > MAX_MEMBERS {
                return bad(VaultError::InvalidThreshold);
            }
            let mut s = crate::payload::Settings {
                threshold,
                mask: ((1u16 << member_count) - 1) as u8,
                flags,
                time_lock: rd_u32(data, 36),
                schemes: data[72..80].try_into().unwrap(),
                leaves: [[0u8; 32]; MAX_MEMBERS],
                proposer_count,
                proposers: [[0u8; 32]; MAX_PROPOSERS],
                allowlist_count: allowlist_count as u8,
                allowlist: [[0u8; 32]; MAX_ALLOWLIST],
            };
            for i in 0..MAX_MEMBERS {
                s.leaves[i].copy_from_slice(&data[80 + 32 * i..112 + 32 * i]);
            }
            for i in 0..MAX_PROPOSERS {
                s.proposers[i].copy_from_slice(&data[336 + 32 * i..368 + 32 * i]);
            }
            for i in 0..allowlist_count {
                s.allowlist[i].copy_from_slice(&data[465 + 32 * i..497 + 32 * i]);
            }
            s.validate(&self.config.to_bytes()).map_err(|e| InstructionError::from(u64::from(e)))?;
            let (pda, bump) = Pubkey::find_program_address(&[&multisig_id], &pid());
            if pda != self.config {
                return bad(VaultError::InvalidPda);
            }
            let c = self.get(&self.config);
            if c.owner() != &system_program::id() || !c.data().is_empty() || c.lamports() != 0 {
                return bad(VaultError::AlreadyInitialized); // (create_pda's prefunded path is not modelled)
            }
            let (vault, vault_bump) = Pubkey::find_program_address(&[self.config.as_ref(), VAULT_SEED], &pid());
            let rent = self.m.sysvars.rent.minimum_balance(CONFIG_SPACE);
            let mut d = vec![0u8; CONFIG_SPACE];
            d[C_TYPE] = TYPE_CONFIG;
            d[C_VERSION] = LAYOUT_VERSION;
            d[C_BUMP] = bump;
            d[C_VAULT_BUMP] = vault_bump;
            d[C_MULTISIG_ID..C_MULTISIG_ID + 32].copy_from_slice(&multisig_id);
            d[C_VAULT..C_VAULT + 32].copy_from_slice(vault.as_ref());
            s.write(&mut d);
            let mut payer = self.get(&self.proposer);
            payer.checked_sub_lamports(rent).expect("payer funds the rent");
            self.acc.insert(self.proposer, payer);
            let mut a = AccountSharedData::new(rent, CONFIG_SPACE, &pid());
            a.set_data_from_slice(&d);
            self.acc.insert(self.config, a);
            Ok(())
        }
        fn create(&mut self, threshold: u8, n: usize, time_lock: u32, allow: &[Pubkey]) {
            let d = self.create_data(threshold, n, time_lock, allow, [0u8; 32]);
            self.write_v4(&d).expect("create");
            self.n = n;
            // Fund the vault (it's system-owned and created simply by receiving lamports).
            self.acc.insert(self.vault, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        }

        fn pdas(&self, nonce: u64) -> (Pubkey, Pubkey) {
            let n = nonce.to_le_bytes();
            let (p, _) = Pubkey::find_program_address(&[self.config.as_ref(), &n], &pid());
            let (b, _) = Pubkey::find_program_address(&[self.config.as_ref(), &n, b"buffer"], &pid());
            (p, b)
        }
        fn propose_ix(&self, kind_ix: u8, nonce: u64, valid_until: i64, payload_len: usize, inline: &[u8], finalize: bool) -> Instruction {
            let (p, b) = self.pdas(nonce);
            let mut d = vec![kind_ix];
            d.extend_from_slice(&nonce.to_le_bytes());
            d.extend_from_slice(&valid_until.to_le_bytes());
            d.extend_from_slice(&(payload_len as u32).to_le_bytes());
            d.push(finalize as u8);
            d.extend_from_slice(inline);
            Instruction::new_with_bytes(pid(), &d, vec![
                AccountMeta::new(self.proposer, true),
                AccountMeta::new(self.config, false),
                AccountMeta::new(p, false),
                AccountMeta::new(b, false),
                AccountMeta::new_readonly(system_program::id(), false),
            ])
        }
        fn propose(&mut self, kind_ix: u8, nonce: u64, payload: &[u8]) -> Result<(), InstructionError> {
            let ix = self.propose_ix(kind_ix, nonce, T0 + 30 * 86_400, payload.len(), payload, true);
            self.run(&ix)
        }
        /// The member at `slot` signs with `m` and shows the link that follows the one their seat carries now.
        fn approve_ix(&self, nonce: u64, slot: usize, m: [u8; 32]) -> Instruction {
            let next = leaf(slot, rd_u32(&self.cfg(), C_SLOT_EPOCH + 4 * (slot % 8)) + 1);
            self.approve_next_ix(nonce, slot, m, &next)
        }
        fn approve_next_ix(&self, nonce: u64, slot: usize, m: [u8; 32], next: &[u8; 32]) -> Instruction {
            let (p, _) = self.pdas(nonce);
            let msg = approve_message(&crate::ID, &self.config.to_bytes(), &self.vault.to_bytes(), self.get(&p).data(), slot as u8, next);
            let mut d = vec![ix::APPROVE, slot as u8];
            d.extend_from_slice(next);
            d.extend_from_slice(&wots::w16::sign(&m, &msg));
            Instruction::new_with_bytes(pid(), &d, vec![AccountMeta::new(self.config, false), AccountMeta::new(p, false)])
        }
        /// Anyone shows the program a signature and the 211 bytes it was made over.
        fn retire_ix(&self, slot: usize, sig: &[u8], msg: &[u8]) -> Instruction {
            Instruction::new_with_bytes(pid(), &[&[ix::RETIRE, slot as u8][..], sig, msg].concat(), vec![AccountMeta::new(self.config, false)])
        }
        /// The 211 bytes member `slot` signs to open a proposal that is not on chain yet (lib.rs, 20): they name no
        /// proposal number, but OPENING and the vault's count of settings changes as it stands (approve.rs, `opening`).
        /// `_nonce`: the number the caller expects the proposal to get; it is in the instruction, not in what is signed.
        fn opening_msg(&self, kind: u8, _nonce: u64, valid_until: i64, payload: &[u8], slot: usize) -> [u8; 211] {
            self.stray_msg(kind, opening_number(&self.cfg()), valid_until, payload, slot)
        }
        /// 211 bytes in the shape of an approval by member `slot`, for a proposal with these fields, on chain or not.
        fn stray_msg(&self, kind: u8, nonce: u64, valid_until: i64, payload: &[u8], slot: usize) -> [u8; 211] {
            let c = self.cfg();
            let mut p = [0u8; PROPOSAL_SPACE];
            p[P_KIND] = kind;
            wr_u64(&mut p, P_NONCE, nonce);
            wr_i64(&mut p, P_VALID_UNTIL, valid_until);
            p[P_TIME_LOCK..P_TIME_LOCK + 4].copy_from_slice(&c[C_TIME_LOCK..C_TIME_LOCK + 4]);
            p[P_PAYLOAD_HASH..P_PAYLOAD_HASH + 32].copy_from_slice(&solana_nostd_sha256::hash(payload));
            approve_message(&crate::ID, &self.config.to_bytes(), &self.vault.to_bytes(), &p, slot as u8, &leaf(slot, rd_u32(&c, C_SLOT_EPOCH + 4 * slot) + 1))
        }
        /// ProposeConfigAsMember: `payer` is any funded address; member `slot` signs with `m` over a proposal of `kind`.
        fn member_open_ix(&self, payer: Pubkey, kind: u8, nonce: u64, valid_until: i64, payload: &[u8], slot: usize, m: [u8; 32]) -> Instruction {
            let msg = self.opening_msg(kind, nonce, valid_until, payload, slot);
            let mut ix = self.propose_ix(0, nonce, valid_until, payload.len(), payload, true);
            ix.accounts[0] = AccountMeta::new(payer, true);
            ix.data = [&[ix::PROPOSE_CONFIG_AS_MEMBER, slot as u8][..], &msg[133..165], &wots::w16::sign(&m, &msg), &ix.data[1..]].concat();
            ix
        }
        /// The same settings change with three more accounts: it takes the place of open proposal `open`, which
        /// `opener` paid for, if nobody has approved that one (propose.rs, release_unapproved).
        fn member_replace_ix(&self, payer: Pubkey, nonce: u64, valid_until: i64, payload: &[u8], slot: usize, m: [u8; 32], open: u64, opener: Pubkey) -> Instruction {
            let mut ix = self.member_open_ix(payer, KIND_CONFIG, nonce, valid_until, payload, slot, m);
            let (p, b) = self.pdas(open);
            ix.accounts.extend([AccountMeta::new(p, false), AccountMeta::new(b, false), AccountMeta::new(opener, false)]);
            ix
        }
        fn approve(&mut self, nonce: u64, slot: usize) -> Result<(), InstructionError> {
            let e = rd_u32(&self.cfg(), C_SLOT_EPOCH + 4 * slot);
            let ix = self.approve_ix(nonce, slot, master(slot, e));
            self.run(&ix)
        }
        /// Execute an exec proposal whose committed keys are `keys` (writable flags from the payload).
        fn execute_ix(&self, nonce: u64, keys: &[(Pubkey, bool)]) -> Instruction {
            self.execute_fill_ix(nonce, keys, &[])
        }
        /// The same, with the bytes for the payload's open ranges (version 2).
        fn execute_fill_ix(&self, nonce: u64, keys: &[(Pubkey, bool)], fill: &[u8]) -> Instruction {
            let (p, b) = self.pdas(nonce);
            let mut metas = vec![
                AccountMeta::new(self.config, false),
                AccountMeta::new(p, false),
                AccountMeta::new(b, false),
                AccountMeta::new_readonly(self.vault, false),
                AccountMeta::new(self.proposer, false),
            ];
            for (k, w) in keys {
                metas.push(if *w { AccountMeta::new(*k, false) } else { AccountMeta::new_readonly(*k, false) });
            }
            // V7 r4 (coordinator item 2): as the SDK's executeExec5Ix, the governance pointer read-only after the keys
            // of a payload that calls the loader (a governance-only step is re-checked at execute against it).
            let (lk, gp) = (Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE), Pubkey::new_from_array(GOV_POINTER));
            if keys.iter().any(|(k, _)| k == &lk) && !keys.iter().any(|(k, _)| k == &gp) && self.acc.contains_key(&gp) {
                metas.push(AccountMeta::new_readonly(gp, false));
            }
            Instruction::new_with_bytes(pid(), &[&[ix::EXECUTE_EXEC][..], &nonce.to_le_bytes(), fill].concat(), metas)
        }
        /// Load the test-only stand-in (test-pool/) at the old Rings pool address.
        fn add_pool(&mut self) -> Pubkey {
            let pool = Pubkey::new_from_array(RINGS_POOL);
            let elf = std::fs::read("test-pool/target/deploy/test_pool.so").expect("build the stand-in first: (cd test-pool && cargo build-sbf --offline)");
            self.m.add_program_with_loader_and_elf(&pool, &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            self.acc.insert(pool, AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&pool)));
            pool
        }
        /// Load the real SPL Token program (the on-chain binary, test-fixtures/spl-token/README.md) at its own address.
        fn add_token(&mut self) {
            let elf = std::fs::read("test-fixtures/spl-token/spl_token.so").expect("the Token program binary: see test-fixtures/spl-token/README.md");
            self.m.add_program_with_loader_and_elf(&token_program(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            self.acc.insert(token_program(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&token_program())));
        }
        /// Load the real Associated Token Account program (the mainnet binary, BPFLoader2,
        /// test-fixtures/spl-associated-token-account/README.md) at its own address.
        fn add_ata(&mut self) {
            let at = Pubkey::new_from_array(ASSOCIATED_TOKEN_PROGRAM);
            let elf = std::fs::read("test-fixtures/spl-associated-token-account/spl_associated_token_account.so")
                .expect("the ATA program binary: see test-fixtures/spl-associated-token-account/README.md");
            self.m.add_program_with_loader_and_elf(&at, &mollusk_svm::program::loader_keys::LOADER_V2, &elf);
            self.acc.insert(at, AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v2(&elf)));
        }
        /// Load the stand-in (test-pool/) at another address than the pool's, for its other roles: at the Token
        /// program's address, in place of the real one, a token program that keeps something back (role 4); at any
        /// other address a Token-2022 transfer hook (role 5).
        fn add_stand_in(&mut self, at: &Pubkey) {
            let elf = std::fs::read("test-pool/target/deploy/test_pool.so").expect("build the stand-in first: (cd test-pool && cargo build-sbf --offline)");
            self.m.add_program_with_loader_and_elf(at, &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            self.acc.insert(*at, AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(at)));
        }
        fn cancel_ix(&self, nonce: u64, signer: Option<Pubkey>) -> Instruction {
            let (p, b) = self.pdas(nonce);
            let mut metas = vec![AccountMeta::new(self.config, false), AccountMeta::new(p, false), AccountMeta::new(b, false), AccountMeta::new(self.proposer, false)];
            if let Some(s) = signer {
                metas.push(AccountMeta::new_readonly(s, true));
            }
            Instruction::new_with_bytes(pid(), &[&[ix::CANCEL][..], &nonce.to_le_bytes()].concat(), metas)
        }
    }

    /// Increment 0 (M39): every test runs on the feature set mainnet runs, read from the feature accounts on
    /// 2026-11-20 (test-fixtures/mainnet-features/), not on mollusk's all_enabled() set, which turns on CPI and
    /// memory-mapping features mainnet has not activated.
    #[test]
    fn the_test_runtime_runs_the_mainnet_feature_set() {
        let e = Env::new();
        let f = &e.m.feature_set;
        // Active on mainnet.
        assert!(f.enable_bpf_loader_set_authority_checked_ix, "SetAuthorityChecked (tag 7) is allowed by CPI on mainnet");
        assert!(f.loader_v3_minimum_extend_program_size);
        // Not active on mainnet (all_enabled() would turn them on).
        assert!(!f.account_data_direct_mapping, "direct mapping is not active on mainnet");
        assert!(!f.virtual_address_space_adjustments);
        assert!(!f.raise_cpi_nesting_limit_to_8, "CPI depth is still 4 on mainnet");
        assert!(!f.direct_account_pointers_in_program_input);
    }

    // ---------------- increment 2: legacy-path lockdown (invariants 5 and 44 on the v4 path) ----------------

    /// Invariant 5: a seat epoch changes only by +1, checked; the approval fails rather than wrap to 0.
    #[test]
    fn seat_epoch_refuses_to_wrap() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        let mut c = e.get(&e.config);
        wr_u32(c.data_as_mut_slice(), C_SLOT_EPOCH, u32::MAX);
        e.acc.insert(e.config, c);
        // Seat 0 still carries leaf(0, 0): its key and next link are valid, only the count is at its end.
        let ix = e.approve_next_ix(1, 0, master(0, 0), &leaf(0, 1));
        assert_eq!(e.run(&ix), Err(InstructionError::ArithmeticOverflow));
        assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH), u32::MAX, "nothing moved");
        // One below the end still counts and lands on the end.
        let mut c = e.get(&e.config);
        wr_u32(c.data_as_mut_slice(), C_SLOT_EPOCH, u32::MAX - 1);
        e.acc.insert(e.config, c);
        e.run(&e.approve_next_ix(1, 0, master(0, 0), &leaf(0, 1))).expect("u32::MAX - 1 + 1");
        assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH), u32::MAX);
    }

    /// GOV-POINTER.md: the governance vault is the one the pointer names. `Env::governance` seeds the pointer with
    /// the config this suite creates with GOV_SALT (as InitGovernance writes it, gov_tests.rs); no other Env has one.
    #[test]
    fn governance_is_the_vault_the_pointer_names() {
        let e = Env::governance();
        assert_eq!(e.config.to_bytes(), TEST_GOVERNANCE_CONFIG);
        assert!(is_governance(&e.config.to_bytes()));
        assert!(e.acc.contains_key(&Pubkey::new_from_array(GOV_POINTER)));
        assert!(!Env::new().acc.contains_key(&Pubkey::new_from_array(GOV_POINTER)), "every other Env has no pointer");
        let (ptr, bump) = Pubkey::find_program_address(&[GOV_SEED], &pid());
        assert_eq!((ptr.to_bytes(), bump), (GOV_POINTER, 250), "gov_pointer_is_the_pda");
    }
    /// Tests: does the pointer the governance Envs carry name `config`? (It names TEST_GOVERNANCE_CONFIG.)
    fn is_governance(config: &[u8; 32]) -> bool {
        config == &TEST_GOVERNANCE_CONFIG
    }
    /// The pointer as InitGovernance writes it, naming `config` (vault: its vault PDA).
    fn pointer_account(config: &Pubkey) -> AccountSharedData {
        let (vault, _) = Pubkey::find_program_address(&[config.as_ref(), VAULT_SEED], &pid());
        let mut d = vec![0u8; GOV_SPACE];
        d[G_TYPE] = TYPE_GOV;
        d[G_BUMP] = 250;
        d[G_CONFIG..G_CONFIG + 32].copy_from_slice(config.as_ref());
        d[G_VAULT..G_VAULT + 32].copy_from_slice(vault.as_ref());
        let mut a = AccountSharedData::new(10 * SOL, GOV_SPACE, &pid());
        a.set_data_from_slice(&d);
        a
    }

    /// The upgradeable loader's builtin, a throwaway program's ProgramData whose upgrade authority is `auth`.
    fn throwaway_programdata(e: &mut Env, auth: &Pubkey) -> (Pubkey, Pubkey) {
        // (mollusk 0.15.1's keyed_account_for_bpf_loader_v3_program returns BPF loader 2, so name the builtin.)
        let lk = mollusk_svm::program::loader_keys::LOADER_V3;
        let (_, la) = mollusk_svm::program::create_keyed_account_for_builtin_program(&lk, "solana_bpf_loader_upgradeable_program");
        e.acc.insert(lk, AccountSharedData::from(la));
        let program = Pubkey::new_unique();
        let (pd, _) = Pubkey::find_program_address(&[program.as_ref()], &lk);
        let mut d = vec![3u8, 0, 0, 0];
        d.extend_from_slice(&7u64.to_le_bytes());
        d.push(1);
        d.extend_from_slice(auth.as_ref());
        d.extend_from_slice(&[0u8; 64]); // stands in for program bytes
        let mut a = AccountSharedData::new(SOL, d.len(), &lk);
        a.data_as_mut_slice().copy_from_slice(&d);
        e.acc.insert(pd, a);
        (program, pd)
    }
    /// A governance vault (3 seats, 2 to approve, 7-day lock, the loader allowed) with an approved version 4 payload
    /// that moves `pd`'s upgrade authority to `target` (SetAuthorityChecked, tag 7): the hatch, out.
    fn approved_hatch(e: &mut Env, pd: &Pubkey, target: &Pubkey) -> Vec<(Pubkey, bool)> {
        let loader = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        e.create(2, 3, GOV_MIN_TIME_LOCK_SECS, &[loader]);
        let mut p = exec_payload_v3(&[(*pd, 1), (e.vault, 2), (*target, 2), (loader, 0)], &[(3, vec![0, 1, 2], vec![7, 0, 0, 0])], &[], &[], &[]);
        p[0] = 4;
        p.push(0);
        e.propose(ix::PROPOSE_EXEC, 1, &p).expect("a tag 7 to a signing target is a valid governance payload");
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        e.now(T0 + GOV_MIN_TIME_LOCK_SECS as i64 + 1);
        vec![(*pd, true), (e.vault, false), (*target, false), (loader, false)]
    }
    fn programdata_authority(e: &Env, pd: &Pubkey) -> Option<Pubkey> {
        let d = e.get(pd).data().to_vec();
        (d[12] == 1).then(|| Pubkey::new_from_array(d[13..45].try_into().unwrap()))
    }

    /// 1.17 rules 4 and 5: tag 7 on any ProgramData the vault controls (a throwaway program, for the rehearsal), and
    /// the target signs the execute transaction.
    #[test]
    fn tag_7_moves_a_vault_controlled_programdata_only_when_the_target_signs() {
        let mut e = Env::governance();
        let target = Pubkey::new_unique();
        e.acc.insert(target, AccountSharedData::new(SOL, 0, &system_program::id()));
        let vault = e.vault;
        let (_, pd) = throwaway_programdata(&mut e, &vault);
        let keys = approved_hatch(&mut e, &pd, &target);
        let unsigned = e.execute_ix(1, &keys);
        assert_eq!(e.run(&unsigned), Err(err(VaultError::MissingSignature)), "the target must sign");
        let mut signed = unsigned.clone();
        signed.accounts[5 + 2].is_signer = true;
        e.run(&signed).expect("hatch out");
        assert_eq!(programdata_authority(&e, &pd), Some(target));
    }

    #[test]
    fn tag_7_on_programdata_the_vault_does_not_control_is_refused() {
        let mut e = Env::governance();
        let target = Pubkey::new_unique();
        let (_, pd) = throwaway_programdata(&mut e, &Pubkey::new_unique());
        let keys = approved_hatch(&mut e, &pd, &target);
        let mut ix = e.execute_ix(1, &keys);
        ix.accounts[5 + 2].is_signer = true;
        assert_eq!(e.run(&ix), Err(err(VaultError::LoaderDenied)), "refused by the vault before the loader is called");
    }

    /// 1.17 rule 3 at execute: a loader-owned account (here a ProgramData the vault controls) never reaches any
    /// other callee, so no intermediary can call the loader with the vault's signature. Any vault, any payload.
    #[test]
    fn loader_owned_account_passed_to_another_callee_is_refused() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let vault = e.vault;
        let (_, pd) = throwaway_programdata(&mut e, &vault);
        // A plain SOL transfer to it: the System program would allow it; the vault refuses to hand it on.
        let payload = exec_payload_v3(&[(e.vault, 3), (pd, 1), (system_program::id(), 0)], &[(2, vec![0, 1], sol_transfer(1))], &[], &[], &[(0, 1)]);
        e.propose(ix::PROPOSE_EXEC, 1, &payload).expect("Finalize cannot see owners");
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        let keys = vec![(e.vault, true), (pd, true), (system_program::id(), false)];
        assert_eq!(e.run(&e.execute_ix(1, &keys)), Err(err(VaultError::LoaderDenied)));
    }

    /// reviewer review 2026-11-20, finding 2: Buffer coverage of 1.17 rule 3 at execute. A Buffer the vault controls,
    /// handed to another callee, is refused like a ProgramData.
    #[test]
    fn loader_buffer_passed_to_another_callee_is_refused() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let vault = e.vault;
        let buf = loader_buffer(&mut e, &vault);
        let payload = exec_payload_v3(&[(e.vault, 3), (buf, 1), (system_program::id(), 0)], &[(2, vec![0, 1], sol_transfer(1))], &[], &[], &[(0, 1)]);
        e.propose(ix::PROPOSE_EXEC, 1, &payload).expect("Finalize cannot see owners");
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        let keys = vec![(e.vault, true), (buf, true), (system_program::id(), false)];
        assert_eq!(e.run(&e.execute_ix(1, &keys)), Err(err(VaultError::LoaderDenied)));
        assert_eq!(e.lamports(&buf), SOL, "nothing moved");
    }

    /// reviewer review 2026-11-20, finding 2: the executable-Program exemption of check_loader_accounts (PROGRESS-v4.md
    /// item 1). A loader-owned executable Program account passed as a plain account is accepted.
    #[test]
    fn executable_program_account_is_exempt_from_the_positional_rule() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let loader = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let prog = Pubkey::new_unique();
        e.acc.insert(prog, AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&prog)));
        assert!(e.get(&prog).executable() && e.get(&prog).owner() == &loader);
        // Rent-exempt to begin with: Agave 4.4 (mollusk 0.17) checks rent states after execution, as the runtime does.
        let dest = Pubkey::new_unique();
        e.acc.insert(dest, AccountSharedData::new(SOL, 0, &system_program::id()));
        let payload = exec_payload_v3(&[(e.vault, 3), (dest, 1), (system_program::id(), 0), (prog, 0)], &[(2, vec![0, 1, 3], sol_transfer(1))], &[], &[], &[(0, 1)]);
        e.propose(ix::PROPOSE_EXEC, 1, &payload).unwrap();
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        let keys = vec![(e.vault, true), (dest, true), (system_program::id(), false), (prog, false)];
        e.run(&e.execute_ix(1, &keys)).expect("a Program account as a plain account");
        assert_eq!(e.lamports(&dest), SOL + 1);
    }

    /// reviewer review 2026-11-20, finding 2: an actual intermediary CPI attempt on the exec path. The stand-in pool,
    /// allowed by the vault and signed for by it, is handed the vault's ProgramData and the loader id and calls tag 4
    /// (positive control in swap_template_cannot_carry_the_loader_or_loader_owned_accounts). Finalize refuses the loader
    /// id as an account; for a payload an older program finalized, execute refuses the ProgramData before any CPI
    /// (and, if that check were gone, rule 6 refuses the outcome: PROGRESS-v4.md, guard-removal record).
    #[test]
    fn intermediary_cannot_call_the_loader_with_the_vaults_signature() {
        let loader = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let mut e = Env::new();
        let pool = e.add_pool();
        e.create(2, 3, 0, &[system_program::id(), pool]);
        let vault = e.vault;
        let (_, pd) = throwaway_programdata(&mut e, &vault);
        let (record, pool_sol, attacker) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        e.acc.insert(record, AccountSharedData::new(SOL, 41, &pool));
        e.acc.insert(pool_sol, AccountSharedData::new(SOL, 0, &pool));
        let keys = |l: Pubkey| vec![(vault, 3u8), (record, 1), (pool_sol, 1), (system_program::id(), 0), (pd, 1), (l, 0), (attacker, 0), (pool, 0)];
        let ixs = vec![(7u8, vec![0u8, 1, 2, 3, 4, 5, 6], deposit_data(true, &vault))];
        let attack = exec_payload_v3(&keys(loader), &ixs, &[], &[], &[(0, 1)]);
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &attack), Err(err(VaultError::LoaderDenied)), "Finalize: the loader id is never an account");
        e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys(Pubkey::new_unique()), &ixs, &[], &[], &[(0, 1)])).unwrap();
        inject_payload(&mut e, 1, &attack);
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        let run: Vec<_> = keys(loader).iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
        assert_eq!(e.run(&e.execute_ix(1, &run)), Err(err(VaultError::LoaderDenied)), "execute");
        assert_eq!(programdata_authority(&e, &pd), Some(vault), "the vault keeps its program");
    }

    /// keys: (pubkey, flags), ixs: (prog_idx, account idxs, data)
    fn exec_payload(keys: &[(Pubkey, u8)], ixs: &[(u8, Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut p = vec![1u8, keys.len() as u8];
        for (k, _) in keys {
            p.extend_from_slice(k.as_ref());
        }
        for (_, f) in keys {
            p.push(*f);
        }
        p.push(ixs.len() as u8);
        for (prog, accs, data) in ixs {
            p.push(*prog);
            p.push(accs.len() as u8);
            p.extend_from_slice(accs);
            p.extend_from_slice(&(data.len() as u32).to_le_bytes());
            p.extend_from_slice(data);
        }
        p
    }
    /// Version 2: the same body, then the open ranges (instruction, offset in its data, length) and the annex.
    fn exec_payload_v2(keys: &[(Pubkey, u8)], ixs: &[(u8, Vec<u8>, Vec<u8>)], fills: &[(u8, u16, u16)], annex: &[u8]) -> Vec<u8> {
        let mut p = exec_payload(keys, ixs);
        p[0] = 2;
        p.push(fills.len() as u8);
        for (ix, off, len) in fills {
            p.push(*ix);
            p.extend_from_slice(&off.to_le_bytes());
            p.extend_from_slice(&len.to_le_bytes());
        }
        p.extend_from_slice(&(annex.len() as u16).to_le_bytes());
        p.extend_from_slice(annex);
        p
    }
    /// Version 3: version 2's trailer, then the spend limits (committed key index, most it may lose).
    fn exec_payload_v3(keys: &[(Pubkey, u8)], ixs: &[(u8, Vec<u8>, Vec<u8>)], fills: &[(u8, u16, u16)], annex: &[u8], limits: &[(u8, u64)]) -> Vec<u8> {
        let mut p = exec_payload_v2(keys, ixs, fills, annex);
        p[0] = 3;
        p.push(limits.len() as u8);
        for (i, max) in limits {
            p.push(*i);
            p.extend_from_slice(&max.to_le_bytes());
        }
        p
    }
    fn sol_transfer(lamports: u64) -> Vec<u8> {
        let mut d = 2u32.to_le_bytes().to_vec();
        d.extend_from_slice(&lamports.to_le_bytes());
        d
    }
    /// vault → dest SOL transfer through the System program.
    fn transfer_payload(e: &Env, dest: Pubkey, lamports: u64) -> Vec<u8> {
        exec_payload_v3(&[(e.vault, 3), (dest, 1), (system_program::id(), 0)], &[(2, vec![0, 1], sol_transfer(lamports))], &[], &[], &[(0, lamports)])
    }
    fn transfer_keys(e: &Env, dest: Pubkey) -> Vec<(Pubkey, bool)> {
        vec![(e.vault, true), (dest, true), (system_program::id(), false)]
    }

    // ---------------- create ----------------

    #[test]
    fn create_writes_config_and_vault() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let c = e.cfg();
        assert_eq!(c.len(), CONFIG_SPACE);
        assert_eq!((c[C_TYPE], c[C_VERSION], c[C_THRESHOLD], c[C_MEMBER_COUNT], c[C_MEMBER_MASK]), (1, 4, 2, 3, 0b111));
        assert_eq!(key_at(&c, C_VAULT), &e.vault.to_bytes());
        assert_eq!(&c[C_LEAVES..C_LEAVES + 256], &leaves(3, 0)[..]);
        assert_eq!(c[C_ALLOWLIST_COUNT], 1); // System program allowed even though its id is all zero
        assert_eq!((rd_u32(&c, C_SETTINGS_EPOCH), rd_u64(&c, C_LAST_NONCE)), (0, 0), "a new vault has carried out no settings change and opened no proposal");
        assert!(c[C_ALLOWLIST + 32 * MAX_ALLOWLIST..C_SETTINGS_EPOCH].iter().chain(&c[C_SETTINGS_EPOCH + 4..]).all(|b| *b == 0), "and nothing stands in the rest of the account's tail");
    }

    /// CreateMultisig (3) is retired (ONE-PUSH-DESIGN-v4.md 1.1): refused on any data, the create it used to accept
    /// included, and nothing is written. New vaults are made at v5 (tag 33).
    #[test]
    fn tag_3_is_refused() {
        let mut e = Env::new();
        let accepted = e.create_data(2, 3, 0, &[system_program::id()], [0u8; 32]);
        for data in [accepted.clone(), accepted[..accepted.len() - 32].to_vec(), vec![ix::CREATE_MULTISIG], [ix::CREATE_MULTISIG; 600].to_vec()] {
            assert_eq!(e.run(&e.create_ix(data.clone())), Err(err(VaultError::RetiredInstruction)));
            assert_eq!(e.run(&Instruction::new_with_bytes(pid(), &data, vec![])), Err(err(VaultError::RetiredInstruction)));
        }
        assert!(e.get(&e.config).data().is_empty() && e.lamports(&e.config) == 0, "no config account");
        assert_eq!(e.lamports(&e.proposer), 100 * SOL, "nothing paid");
    }

    /// The test helper that stands in for tag 3 (Env::write_v4) writes exactly the account the last binary with tag 3
    /// made: same data, rent, owner and address, and the same rent taken from the payer. The vectors were captured
    /// from that binary (sha256 bd28ae77…, commit d348511 source) by running tag 3 on these four creates.
    #[test]
    fn v4_config_writer_matches_what_tag_3_made() {
        let text = std::fs::read_to_string("test-fixtures/tag3-golden/vectors.txt").expect("golden vectors");
        let mut seen = 0;
        for line in text.lines() {
            let w: Vec<&str> = line.split(' ').collect();
            let mut e = if w[0] == "d_governance_loader" { Env::governance() } else { Env::new() };
            let before = e.lamports(&e.proposer);
            match w[0] {
                "a_2of3_system" => e.create(2, 3, 0, &[system_program::id()]),
                "b_2of5_lock600_system_token" => e.create(2, 5, 600, &[system_program::id(), token_program()]),
                "c_open_mode" => {
                    let mut d = e.create_data(2, 3, 0, &[], [0u8; 32]);
                    d[35] = 1;
                    e.write_v4(&d).unwrap();
                }
                "d_governance_loader" => e.create(2, 3, GOV_MIN_TIME_LOCK_SECS, &[Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE)]),
                other => panic!("unknown vector {other}"),
            }
            let a = e.get(&e.config);
            let hex: String = a.data().iter().map(|b| format!("{:02x}", b)).collect();
            let expected_rent = rent_floor(CONFIG_SPACE);
            // Golden bytes/owner are rent-independent; its lamport columns used 6,960 effective lamports/byte.
            let golden_rent = (128 + CONFIG_SPACE as u64) * 6_960;
            assert_eq!(golden_rent.to_string(), w[1], "{}: golden rent", w[0]);
            assert_eq!(golden_rent.to_string(), w[3], "{}: golden payment", w[0]);
            assert_eq!(a.lamports(), expected_rent, "{}: rent", w[0]);
            assert_eq!(a.owner().to_string(), w[2], "{}: owner", w[0]);
            assert_eq!(before - e.lamports(&e.proposer), expected_rent, "{}: paid by the creator", w[0]);
            assert_eq!(hex, w[4], "{}: config bytes", w[0]);
            seen += 1;
        }
        assert_eq!(seen, 4);
    }

    // ---------------- full flow ----------------

    #[test]
    fn version_4_preserves_signed_payload_and_spend_limits() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        let mut payload = transfer_payload(&e, dest, SOL);
        payload[0] = 4;
        payload.push(0); // no loader upgrades, therefore no buffer commitments
        e.propose(ix::PROPOSE_EXEC, 1, &payload).unwrap();
        let (p, _) = e.pdas(1);
        assert_eq!(key_at(e.get(&p).data(), P_PAYLOAD_HASH), &solana_nostd_sha256::hash(&payload));
        e.approve(1, 0).unwrap();
        e.approve(1, 2).unwrap();
        e.run(&e.execute_ix(1, &transfer_keys(&e, dest))).unwrap();
        assert_eq!(e.lamports(&dest), SOL);
    }

    #[test]
    fn sol_transfer_end_to_end_replaces_the_keys_that_signed() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        let payload = transfer_payload(&e, dest, SOL);
        let proposer_before = e.lamports(&e.proposer);
        e.propose(ix::PROPOSE_EXEC, 1, &payload).expect("propose+finalize");
        let (p, b) = e.pdas(1);
        assert_eq!(e.get(&p).data()[P_STATUS], STATUS_ACTIVE);
        assert_eq!(key_at(e.get(&p).data(), P_PAYLOAD_HASH), &solana_nostd_sha256::hash(&payload));

        e.approve(1, 0).expect("approve 0");
        assert_eq!((key_at(&e.cfg(), C_LEAVES), rd_u32(&e.cfg(), C_SLOT_EPOCH)), (&leaf(0, 1), 1), "the key is replaced the moment its signature counts");
        assert_eq!(e.run(&e.execute_ix(1, &transfer_keys(&e, dest))), Err(err(VaultError::BelowThreshold)));
        e.approve(1, 2).expect("approve 2");
        let vault_before = e.lamports(&e.vault);
        e.run(&e.execute_ix(1, &transfer_keys(&e, dest))).expect("execute");

        assert_eq!(e.lamports(&dest), SOL);
        assert_eq!(e.lamports(&e.vault), vault_before - SOL);
        assert_eq!(e.lamports(&p), 0);
        assert_eq!(e.lamports(&b), 0);
        assert_eq!(e.lamports(&e.proposer), proposer_before, "proposal + buffer rent refunded in full");
        let c = e.cfg();
        assert_eq!(rd_u64(&c, C_OPEN_NONCE), 0);
        for (i, epoch) in [(0, 1), (1, 0), (2, 1)] {
            assert_eq!(key_at(&c, C_LEAVES + 32 * i), &leaf(i, epoch), "slot {i}: a key changes when it signs and only then");
            assert_eq!(rd_u32(&c, C_SLOT_EPOCH + 4 * i), epoch);
        }
    }

    #[test]
    fn upload_in_chunks_then_finalize() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        let payload = transfer_payload(&e, dest, SOL);
        let (p, b) = e.pdas(1);
        e.run(&e.propose_ix(ix::PROPOSE_EXEC, 1, T0 + 86_400, payload.len(), &payload[..40], false)).expect("propose");
        let append = |off: usize, chunk: &[u8], fin: bool| {
            let mut d = vec![ix::APPEND_CHUNK, fin as u8];
            d.extend_from_slice(&(off as u32).to_le_bytes());
            d.extend_from_slice(chunk);
            Instruction::new_with_bytes(pid(), &d, vec![AccountMeta::new_readonly(e.proposer, true), AccountMeta::new_readonly(e.config, false), AccountMeta::new(p, false), AccountMeta::new(b, false)])
        };
        let bad_offset = append(41, &payload[41..], true);
        let finish = append(40, &payload[40..], true);
        assert_eq!(e.run(&bad_offset), Err(err(VaultError::BadOffset)));
        assert_eq!(e.run(&e.approve_ix(1, 0, master(0, 0))), Err(err(VaultError::NotFinalized)));
        e.run(&finish).expect("append + finalize");
        assert_eq!(e.get(&p).data()[P_STATUS], STATUS_ACTIVE);
    }

    // ---------------- approve ----------------

    #[test]
    fn approve_rejects_wrong_key_wrong_slot_and_double_vote() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, dest, SOL)).unwrap();
        assert_eq!(e.run(&e.approve_ix(1, 0, master(1, 0))), Err(err(VaultError::BadSignature)), "slot 1's key on slot 0");
        assert_eq!(e.run(&e.approve_ix(1, 0, master(0, 1))), Err(err(VaultError::BadSignature)), "next epoch's key");
        assert_eq!(e.run(&e.approve_ix(1, 5, master(0, 0))), Err(err(VaultError::BadSlot)));
        e.approve(1, 0).unwrap();
        assert_eq!(e.approve(1, 0), Err(err(VaultError::AlreadyApproved)));
    }

    /// A seat moves only to the link it committed to when the member joined. Nobody chooses it later: not whoever
    /// sends the transaction, and not the member's own (or a forged) signature over some other value.
    #[test]
    fn approve_moves_a_seat_only_to_the_link_fixed_at_join() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, dest, SOL)).unwrap();
        for (other, why) in [([0u8; 32], "zero"), ([0xAB; 32], "a key of the signer's choosing"), (leaf(0, 0), "the link it carries now"), (leaf(0, 2), "a later link of its own"), (leaf(1, 1), "another member's next link")] {
            assert_eq!(e.run(&e.approve_next_ix(1, 0, master(0, 0), &other)), Err(err(VaultError::BadSignature)), "signed by the member, naming {why}");
        }
        let mut swapped = e.approve_ix(1, 0, master(0, 0));
        swapped.data[2..34].copy_from_slice(&[0xAB; 32]); // changed on the way to the chain
        assert_eq!(e.run(&swapped), Err(err(VaultError::BadSignature)));
        let mut other_seat = e.approve_ix(1, 0, master(0, 0));
        other_seat.data[1] = 1; // a signature counts for the seat it names and no other
        assert_eq!(e.run(&other_seat), Err(err(VaultError::BadSignature)));
        let (c, p) = (e.cfg(), e.get(&e.pdas(1).0));
        assert_eq!((key_at(&c, C_LEAVES), rd_u32(&c, C_SLOT_EPOCH), p.data()[P_COUNT]), (&leaf(0, 0), 0, 0), "nothing counted, nothing moved");
        let mut read_only = e.approve_ix(1, 0, master(0, 0));
        read_only.accounts[0] = AccountMeta::new_readonly(e.config, false);
        assert!(e.run(&read_only).is_err(), "an approval that cannot replace the key is not counted");
        assert_eq!(e.get(&e.pdas(1).0).data()[P_COUNT], 0);
        e.approve(1, 0).unwrap();
    }

    /// A member has as many signatures as the keys they made when they joined. The last one leaves the seat on a
    /// value nobody can open: the seat signs nothing more until the members give it new keys (a settings change).
    #[test]
    fn a_seat_runs_out_after_its_last_key_and_is_renewed_by_the_members() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        for nonce in 1..=CHAIN as u64 {
            e.propose(ix::PROPOSE_EXEC, nonce, &transfer_payload(&e, dest, SOL)).unwrap();
            e.approve(nonce, 0).unwrap();
            e.approve(nonce, if nonce % 2 == 0 { 1 } else { 2 }).unwrap();
            e.run(&e.execute_ix(nonce, &transfer_keys(&e, dest))).unwrap();
        }
        assert_eq!((key_at(&e.cfg(), C_LEAVES), rd_u32(&e.cfg(), C_SLOT_EPOCH)), (&leaf(0, CHAIN), CHAIN), "seat 1 has used its last key");
        e.propose(ix::PROPOSE_EXEC, 5, &transfer_payload(&e, dest, SOL)).unwrap();
        for m in [master(0, CHAIN - 1), master(0, CHAIN)] {
            assert_eq!(e.run(&e.approve_ix(5, 0, m)), Err(err(VaultError::BadSignature)));
        }
        e.now(T0 + COUNT0_CANCEL_MIN_AGE_SECS);
        e.run(&e.cancel_ix(5, Some(e.proposer))).unwrap();
        // The other two give seat 1 a new set of keys: remove and add in the same seat. It starts at the next epoch.
        let fresh = [0x77u8; 32];
        let link = solana_nostd_sha256::hash(&[wots::w16::pubkey_leaf(&fresh), [0xEE; 32]].concat());
        let mut p = vec![1u8, 2, 0b001, 0b001];
        p.extend_from_slice(&link);
        p.push(SCHEME_WOTS_K256_W16);
        p.extend_from_slice(&0u32.to_le_bytes());
        p.push(0);
        p.push(1);
        p.extend_from_slice(e.proposer.as_ref());
        p.push(1);
        p.extend_from_slice(system_program::id().as_ref());
        e.propose(ix::PROPOSE_CONFIG, 6, &p).expect("propose the renewal");
        e.approve(6, 1).unwrap();
        e.approve(6, 2).unwrap();
        let (pp, b) = e.pdas(6);
        e.run(&Instruction::new_with_bytes(pid(), &[&[ix::EXECUTE_CONFIG][..], &6u64.to_le_bytes()].concat(), vec![
            AccountMeta::new(e.config, false), AccountMeta::new(pp, false), AccountMeta::new(b, false), AccountMeta::new(e.proposer, false),
        ])).expect("execute the renewal");
        assert_eq!((key_at(&e.cfg(), C_LEAVES), rd_u32(&e.cfg(), C_SLOT_EPOCH)), (&link, CHAIN + 1));
        e.propose(ix::PROPOSE_EXEC, 7, &transfer_payload(&e, dest, SOL)).unwrap();
        e.run(&e.approve_next_ix(7, 0, fresh, &[0xEE; 32])).expect("seat 1 signs again");
    }

    /// A member can build their keys so that their seat one day carries the same link as another member's seat
    /// (here member 1's second link is member 2's first). That gives them nothing: a signature names its seat, so
    /// member 2's approval counts once, for member 2, and member 1's seat is simply one that can no longer sign.
    #[test]
    fn one_signature_counts_for_one_seat_even_when_two_seats_carry_the_same_link() {
        let mut e = Env::new();
        let mut d = e.create_data(2, 3, 0, &[system_program::id()], [0u8; 32]);
        d[81..81 + 32].copy_from_slice(&solana_nostd_sha256::hash(&[wots::w16::pubkey_leaf(&master(0, 0)), leaf(1, 0)].concat()));
        e.write_v4(&d).expect("create");
        e.acc.insert(e.vault, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        let dest = Pubkey::new_unique();
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, dest, SOL)).unwrap();
        e.run(&e.approve_next_ix(1, 0, master(0, 0), &leaf(1, 0))).unwrap();
        e.approve(1, 2).unwrap();
        e.run(&e.execute_ix(1, &transfer_keys(&e, dest))).unwrap();
        assert_eq!(key_at(&e.cfg(), C_LEAVES), key_at(&e.cfg(), C_LEAVES + 32), "seats 1 and 2 carry the same link");

        e.propose(ix::PROPOSE_EXEC, 2, &transfer_payload(&e, dest, SOL)).unwrap();
        let theirs = e.approve_ix(2, 1, master(1, 0));
        let mut again = theirs.clone();
        again.data[1] = 0; // the same signature, sent for seat 1
        assert_eq!(e.run(&again), Err(err(VaultError::BadSignature)));
        e.run(&theirs).expect("member 2's approval");
        assert_eq!(e.run(&again), Err(err(VaultError::BadSignature)));
        assert_eq!(e.get(&e.pdas(2).0).data()[P_COUNT], 1, "one signature, one approval");
        assert_eq!(e.run(&e.execute_ix(2, &transfer_keys(&e, dest))), Err(err(VaultError::BelowThreshold)));
    }

    /// A link that ends in zero cannot be used: zero means "empty seat" everywhere else in the program.
    #[test]
    fn approve_refuses_to_leave_a_seat_on_zero() {
        let mut e = Env::new();
        let mut d = e.create_data(2, 3, 0, &[system_program::id()], [0u8; 32]);
        let ends_in_zero = solana_nostd_sha256::hash(&[wots::w16::pubkey_leaf(&master(2, 0)), [0u8; 32]].concat());
        d[81 + 64..81 + 96].copy_from_slice(&ends_in_zero);
        e.write_v4(&d).expect("create");
        e.acc.insert(e.vault, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        assert_eq!(key_at(&e.cfg(), C_LEAVES + 64), &ends_in_zero);
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        assert_eq!(e.run(&e.approve_next_ix(1, 2, master(2, 0), &[0u8; 32])), Err(err(VaultError::LeafNotFresh)));
    }

    #[test]
    fn old_signature_never_verifies_after_rotation() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, dest, SOL)).unwrap();
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        e.run(&e.execute_ix(1, &transfer_keys(&e, dest))).unwrap();
        e.propose(ix::PROPOSE_EXEC, 2, &transfer_payload(&e, dest, SOL)).unwrap();
        assert_eq!(e.run(&e.approve_ix(2, 0, master(0, 0))), Err(err(VaultError::BadSignature)), "epoch-0 key is retired");
        e.run(&e.approve_ix(2, 0, master(0, 1))).expect("epoch-1 key works");
    }

    // ---------------- finalize rules ----------------

    #[test]
    fn finalize_enforces_payload_rules() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let not_allowed = exec_payload(&[(e.vault, 3), (dest, 1), (other, 0)], &[(2, vec![0, 1], sol_transfer(1))]);
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &not_allowed), Err(err(VaultError::NotAllowlisted)));
        let foreign_signer = exec_payload(&[(e.vault, 1), (dest, 3), (system_program::id(), 0)], &[(2, vec![0, 1], sol_transfer(1))]);
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &foreign_signer), Err(err(VaultError::ForbiddenSigner)));
        let cb = Pubkey::new_from_array(COMPUTE_BUDGET);
        let denied = exec_payload(&[(e.vault, 3), (cb, 0)], &[(1, vec![0], vec![2, 0, 0, 0, 0])]);
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &denied), Err(err(VaultError::DeniedProgram)));
        let unused = exec_payload(&[(e.vault, 3), (dest, 1), (system_program::id(), 0), (other, 0)], &[(2, vec![0, 1], sol_transfer(1))]);
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &unused), Err(err(VaultError::UnusedKey)));
        let mut trailing = transfer_payload(&e, dest, 1);
        trailing.push(0);
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &trailing), Err(err(VaultError::TrailingBytes)));
        let config_key = exec_payload(&[(e.vault, 3), (e.config, 1), (system_program::id(), 0)], &[(2, vec![0, 1], sol_transfer(1))]);
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &config_key), Err(err(VaultError::ForbiddenKey)));
        let writable_prog = exec_payload(&[(e.vault, 3), (dest, 1), (system_program::id(), 1)], &[(2, vec![0, 1], sol_transfer(1))]);
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &writable_prog), Err(err(VaultError::WritableProgram)));
    }

    // ---------------- fresh proof at execution (payload version 2, §3.1a) ----------------

    // Test pool uses proof bytes to simulate accepted/rejected payouts. The
    // approved public amount remains fixed; this is not a cryptographic proof.
    fn unshield_fill(amount: u64) -> Vec<u8> {
        let mut fill = vec![9; 196];
        fill[..8].copy_from_slice(&amount.to_le_bytes());
        fill
    }

    // Independently encoded SDK 0.9.0-alpha confidentialSigner transact, one SOL
    // withdrawal, one output with an account owner tag and 215 bytes of note data.
    // Proof offset 361; with one input/tree, total length 592 (V4-DESIGN §5.6).
    fn rings_call(inputs: u8, trees: u8) -> (Vec<u8>, Vec<(u8, u16, u16)>) {
        let mut d = vec![16];
        d.extend_from_slice(&[255; 8]);
        d.extend_from_slice(&[7; 49]); // viewing public key and salt
        d.extend_from_slice(&[1, 1]); // one SOL withdrawal
        d.extend_from_slice(&1_000u64.to_le_bytes());
        d.extend_from_slice(&[0, 0, 1]); // absent data hashes, one output
        d.extend_from_slice(&[7; 32]);
        d.extend_from_slice(&[1, 0, 1, 215, 0]); // account owner, present note
        d.extend_from_slice(&[7; 215]);
        d.push(0); // messages
        d.extend_from_slice(&[7; 32]); // private transaction hash
        d.extend_from_slice(&[0, 0, inputs, 1, 1]); // circuit kind and shape
        assert_eq!(d.len(), 361);
        d.extend_from_slice(&[0; 192]);
        d.push(inputs);
        for i in 0..inputs { d.extend_from_slice(&[7; 32]); d.push(i % trees); }
        d.push(trees);
        let tree_at = d.len() as u16;
        d.resize(d.len() + 4 * trees as usize, 0);
        (d, vec![(0, 361, 192), (0, tree_at, 4 * trees as u16)])
    }

    /// The old Rings proof ranges are well-formed fills on a program that is not a token program. They are FillDenied.
    /// A fully committed instruction (no open range) is still accepted.
    #[test]
    fn rings_shaped_fills_are_denied() {
        use crate::payload::ExecView;
        let mut cfg = vec![0; CONFIG_SPACE];
        cfg[C_FLAGS] = FLAG_OPEN_MODE;
        let keys = [(pool_id(), 0)];
        let check = |ixs: &[(u8, Vec<u8>, Vec<u8>)], fills: &[(u8, u16, u16)]| {
            let p = exec_payload_v2(&keys, ixs, fills, &[]);
            ExecView::parse(&p).and_then(|v| v.validate(&[1; 32], &cfg, &[2; 32], &[3; 32], false))
        };
        let denied = Err(VaultError::FillDenied.into());
        for (inputs, trees) in [(1, 1), (2, 1), (2, 2)] {
            let (d, f) = rings_call(inputs, trees);
            assert_eq!(check(&[(0, vec![], d)], &f), denied, "inputs {inputs} trees {trees}");
        }
        let (base, _) = rings_call(1, 1);
        assert_eq!(check(&[(0, vec![], base)], &[]), Ok(()), "a fully committed instruction has no fill");
    }

    #[test]
    fn version_1_and_fill_free_version_2_take_no_bytes_at_execute() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        let v1 = exec_payload(&[(e.vault, 3), (dest, 1), (system_program::id(), 0)], &[(2, vec![0, 1], sol_transfer(SOL))]);
        e.propose(ix::PROPOSE_EXEC, 1, &v1).expect("propose v1");
        e.approve(1, 0).expect("approve 0");
        e.approve(1, 1).expect("approve 1");
        assert_eq!(e.run(&e.execute_fill_ix(1, &transfer_keys(&e, dest), &[1])), Err(err(VaultError::MalformedData)));
        // Spend limits (owner 2026-11-16): a version 1 or 2 payload carries none, so the vault may lose nothing.
        assert_eq!(e.run(&e.execute_ix(1, &transfer_keys(&e, dest))), Err(err(VaultError::SpendLimitExceeded)), "a v1 payment fails closed");
        e.now(T0 + CANCEL_DELAY_SECS + 1);
        e.run(&e.cancel_ix(1, Some(e.proposer))).expect("cancel");
        e.propose(ix::PROPOSE_EXEC, 2, &transfer_payload(&e, dest, SOL)).expect("propose v3");
        e.approve(2, 0).expect("approve 0");
        e.approve(2, 1).expect("approve 1");
        assert_eq!(e.run(&e.execute_fill_ix(2, &transfer_keys(&e, dest), &[1])), Err(err(VaultError::MalformedData)));
        e.run(&e.execute_ix(2, &transfer_keys(&e, dest))).expect("execute v3");

        let mut v2 = exec_payload(&[(e.vault, 3), (dest, 1), (system_program::id(), 0)], &[(2, vec![0, 1], sol_transfer(SOL))]);
        v2[0] = 2;
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 3, &v2), Err(err(VaultError::MalformedPayload)), "version 2 needs its trailer");
        let v2 = exec_payload_v2(&[(e.vault, 3), (dest, 1), (system_program::id(), 0)], &[(2, vec![0, 1], sol_transfer(SOL))], &[], b"note");
        e.propose(ix::PROPOSE_EXEC, 3, &v2).expect("propose v2 without open ranges");
        e.approve(3, 0).expect("approve 0");
        e.approve(3, 1).expect("approve 1");
        assert_eq!(e.run(&e.execute_fill_ix(3, &transfer_keys(&e, dest), &[1])), Err(err(VaultError::MalformedData)));
        assert_eq!(e.run(&e.execute_ix(3, &transfer_keys(&e, dest))), Err(err(VaultError::SpendLimitExceeded)), "a v2 payment fails closed too");
        assert_eq!(e.lamports(&dest), SOL, "only the v3 payment went through");
    }

    #[test]
    fn rings_fills_cannot_choose_public_amounts() {
        let mut e = Env::new();
        let pool = e.add_pool();
        e.create(2, 3, 0, &[pool]);
        // The old policy accepts ANY zero bytes of ANY instruction to Rings.
        let p = exec_payload_v2(&[(e.vault, 3), (pool, 0)],
            &[(1, vec![0], vec![0xf0, 0, 0, 0, 0, 0, 0, 0, 0])],
            &[(0, 1, 8)], &[]);
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &p), Err(err(VaultError::FillDenied)));
    }

    #[test]
    fn finalize_enforces_fill_rules() {
        let mut e = Env::new();
        let pool = e.add_pool();
        e.create(2, 3, 0, &[system_program::id(), pool]);
        let dest = Pubkey::new_unique();
        let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0), (pool, 0)];
        let pay = (2u8, vec![0u8, 1], sol_transfer(SOL));
        let call = |data: Vec<u8>| (3u8, vec![0u8], data);
        let mut go = |ixs: &[(u8, Vec<u8>, Vec<u8>)], fills: &[(u8, u16, u16)]| e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v2(&keys, ixs, fills, &[]));
        let bad = Err(err(VaultError::BadFill));

        // The case the rule exists for: an executor must never choose a payment's amount.
        assert_eq!(go(&[call(vec![7; 8]), (2, vec![0, 1], sol_transfer(0))], &[(1, 4, 8)]), Err(err(VaultError::FillDenied)));
        // A fill whose program is not Token or Token-2022 is FillDenied before the zero-byte check.
        assert_eq!(go(&[call(vec![7; 8]), pay.clone()], &[(0, 2, 4)]), Err(err(VaultError::FillDenied)), "a fill on the pool is not a burn");
        // Shape of the table.
        let z = || { let mut d = vec![7u8; 16]; d[4..12].fill(0); call(d) };
        assert_eq!(go(&[z(), pay.clone()], &[(0, 4, 0)]), bad, "empty range");
        assert_eq!(go(&[z(), pay.clone()], &[(0, 12, 5)]), bad, "past the end of the data");
        assert_eq!(go(&[z(), pay.clone()], &[(0, 4, 4), (0, 6, 4)]), bad, "overlap");
        assert_eq!(go(&[z(), pay.clone()], &[(0, 8, 4), (0, 4, 4)]), bad, "out of order");
        assert_eq!(go(&[z(), pay.clone()], &[(2, 4, 4)]), bad, "no such instruction");
        assert_eq!(go(&[z(), pay.clone()], &[(0, 4, 1), (0, 5, 1), (0, 6, 1), (0, 7, 1), (0, 8, 1)]), bad, "more than MAX_FILLS");
        assert_eq!(go(&[call(vec![0; 600]), pay.clone()], &[(0, 0, 513)]), bad, "more than MAX_FILL_BYTES");
        assert_eq!(go(&[call(vec![0; 600]), pay.clone()], &[(0, 0, 256), (0, 256, 256)]), Err(err(VaultError::FillDenied)), "P15 now rejects arbitrary adjacent ranges even at the P14 limit");
        let (data, ranges) = rings_call(1, 1);
        assert_eq!(go(&[call(data), pay.clone()], &ranges), Err(err(VaultError::FillDenied)), "a Rings-shaped fill is not a burn");
        drop(go);

        // Trailer framing on a fill-free payment. The refused proposes above did not open a nonce.
        let plain = [(e.vault, 3), (dest, 1), (system_program::id(), 0)];
        let good = exec_payload_v2(&plain, &[pay], &[], &[1, 2, 3]);
        let mut extra = good.clone();
        extra.push(0);
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &extra), Err(err(VaultError::TrailingBytes)));
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &good[..good.len() - 1]), Err(err(VaultError::MalformedPayload)), "annex shorter than its length");
        let mut v4 = good.clone();
        v4[0] = 4;
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &v4), Err(err(VaultError::MalformedPayload)));
        e.propose(ix::PROPOSE_EXEC, 1, &good).expect("well-formed");
    }

    #[test]
    fn spend_limits_bind_what_the_vault_may_lose() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0)];
        let pay = |n: u64| (2u8, vec![0u8, 1], sol_transfer(n));
        // Table shape (P15): indices in range, strictly ascending, at most one per key.
        let bad = Err(err(VaultError::BadLimit));
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &[pay(SOL)], &[], &[], &[(3, SOL)])), bad, "no such key");
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &[pay(SOL)], &[], &[], &[(1, 1), (0, SOL)])), bad, "out of order");
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &[pay(SOL)], &[], &[], &[(0, 1), (0, SOL)])), bad, "twice");
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &[pay(SOL)], &[], &[], &[(0, 1), (1, 1), (2, 1), (2, 1)])), bad, "more entries than keys");
        let mut short = exec_payload_v3(&keys, &[pay(SOL)], &[], &[], &[(0, SOL)]);
        short.pop();
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &short), bad, "table cut short");
        let mut long = exec_payload_v3(&keys, &[pay(SOL)], &[], &[], &[(0, SOL)]);
        long.push(0);
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &long), Err(err(VaultError::TrailingBytes)));

        // A payment one lamport over its limit fails as a whole; nothing moves, the proposal stays open.
        e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &[pay(SOL)], &[], &[], &[(0, SOL - 1)])).expect("propose");
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        let before = e.lamports(&e.vault);
        assert_eq!(e.run(&e.execute_ix(1, &transfer_keys(&e, dest))), Err(err(VaultError::SpendLimitExceeded)));
        assert_eq!((e.lamports(&e.vault), e.lamports(&dest)), (before, 0));
        e.now(T0 + CANCEL_DELAY_SECS + 1); // an approved proposal can be cancelled an hour after its last approval
        e.run(&e.cancel_ix(1, Some(e.proposer))).expect("cancel");
        // Exactly at the limit goes through; a limit on a key that is not the vault's leaves the vault at zero.
        e.propose(ix::PROPOSE_EXEC, 2, &exec_payload_v3(&keys, &[pay(SOL)], &[], &[], &[(1, u64::MAX)])).expect("propose");
        e.approve(2, 0).unwrap();
        e.approve(2, 1).unwrap();
        assert_eq!(e.run(&e.execute_ix(2, &transfer_keys(&e, dest))), Err(err(VaultError::SpendLimitExceeded)), "the limit is per account: dest's does not cover the vault");
        e.now(T0 + 2 * (CANCEL_DELAY_SECS + 1));
        e.run(&e.cancel_ix(2, Some(e.proposer))).expect("cancel");
        e.propose(ix::PROPOSE_EXEC, 3, &exec_payload_v3(&keys, &[pay(SOL / 2), pay(SOL / 2)], &[], &[], &[(0, SOL)])).expect("propose");
        e.approve(3, 0).unwrap();
        e.approve(3, 1).unwrap();
        e.run(&e.execute_ix(3, &transfer_keys(&e, dest))).expect("two payments that add up to exactly the limit");
        assert_eq!((e.lamports(&e.vault), e.lamports(&dest)), (before - SOL, SOL));
    }

    #[test]
    fn spend_limits_bind_token_balances_too() {
        let mut e = Env::new();
        e.add_token();
        e.create(2, 3, 0, &[token_program()]);
        let (mint, src, dst) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        e.acc.insert(mint, mint_account());
        e.acc.insert(src, token_account(&mint, &e.vault, 1_000));
        e.acc.insert(dst, token_account(&mint, &Pubkey::new_unique(), 0));
        let keys = [(e.vault, 2), (src, 1), (dst, 1), (token_program(), 0)];
        let mut d = vec![3u8]; // Token Transfer, 700 units, the vault as owner
        d.extend_from_slice(&700u64.to_le_bytes());
        let ixs = [(3u8, vec![1u8, 2, 0], d)];
        let run_keys = vec![(e.vault, false), (src, true), (dst, true), (token_program(), false)];
        e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &ixs, &[], &[], &[(1, 699)])).expect("propose");
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        assert_eq!(e.run(&e.execute_ix(1, &run_keys)), Err(err(VaultError::SpendLimitExceeded)), "700 out of the vault's token account against a limit of 699");
        e.now(T0 + CANCEL_DELAY_SECS + 1);
        e.run(&e.cancel_ix(1, Some(e.proposer))).expect("cancel");
        e.propose(ix::PROPOSE_EXEC, 2, &exec_payload_v3(&keys, &ixs, &[], &[], &[(1, 700)])).expect("propose");
        e.approve(2, 0).unwrap();
        e.approve(2, 1).unwrap();
        e.run(&e.execute_ix(2, &run_keys)).expect("700 against a limit of 700");
        assert_eq!(rd_u64(e.get(&dst).data(), 64), 700);
    }

    /// reviewer V6 audit 11-27 (D1), v4: a filled Burn's amount is chosen by whoever executes. Its source must be a vault
    /// token account, where the signed spend limit bounds it. Burning as an approved delegate from a holder's account
    /// is refused (59) before any CPI; the same filled burn from the vault's own account passes within its limit.
    #[test]
    fn a_filled_burn_must_come_from_a_vault_token_account() {
        for own in [false, true] {
            let mut e = Env::new();
            e.add_token();
            e.create(2, 3, 0, &[token_program()]);
            let (mint, src) = (Pubkey::new_unique(), Pubkey::new_unique());
            let mut m = mint_account();
            m.data_as_mut_slice()[36..44].copy_from_slice(&1_000u64.to_le_bytes());
            e.acc.insert(mint, m);
            let mut t = token_account(&mint, &if own { e.vault } else { Pubkey::new_unique() }, 1_000);
            if !own { // the vault is this holder's approved delegate for all 1,000
                let d = t.data_as_mut_slice();
                d[72] = 1;
                d[76..108].copy_from_slice(e.vault.as_ref());
                d[121..129].copy_from_slice(&1_000u64.to_le_bytes());
            }
            e.acc.insert(src, t);
            let keys = [(e.vault, 2), (src, 1), (mint, 1), (token_program(), 0)];
            let burn = (3u8, vec![1u8, 2, 0], [vec![8u8], vec![0u8; 8]].concat());
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &[burn], &[(0, 1, 8)], &[], &[(1, 7)])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            let run = vec![(e.vault, false), (src, true), (mint, true), (token_program(), false)];
            if own {
                assert_eq!(e.run(&e.execute_fill_ix(1, &run, &8u64.to_le_bytes())), Err(err(VaultError::SpendLimitExceeded)), "8 against a limit of 7");
                e.run(&e.execute_fill_ix(1, &run, &7u64.to_le_bytes())).expect("7 of the vault's own, within its limit");
                assert_eq!(rd_u64(e.get(&src).data(), 64), 993);
            } else {
                assert_eq!(e.run(&e.execute_fill_ix(1, &run, &1_000u64.to_le_bytes())), Err(err(VaultError::FillDenied)), "a holder's whole balance");
                assert_eq!(rd_u64(e.get(&src).data(), 64), 1_000);
            }
        }
    }

    /// owner 11-22 item 20 (dust), v4: a vault token account holding 1 lamport above its rent closes to the vault; to another
    /// key it is refused (66), as is a close to the vault in an execute where another program's step names the account.
    #[test]
    fn dust_closes_only_to_the_vault() {
        for case in ["vault", "other", "other program"] {
            let mut e = Env::new();
            e.add_token();
            e.create(2, 3, 0, &[token_program(), system_program::id()]);
            let (mint, acc, other) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
            e.acc.insert(mint, mint_account());
            let mut t = token_account(&mint, &e.vault, 0);
            t.set_lamports(rent_floor(165) + 1); // its rent and 1 lamport of dust
            e.acc.insert(acc, t);
            e.acc.insert(other, AccountSharedData::new(0, 0, &system_program::id()));
            let (keys, ixs) = match case {
                "vault" => (vec![(e.vault, 3), (acc, 1), (token_program(), 0)], vec![(2u8, vec![1u8, 0, 0], vec![9u8])]),
                "other" => (vec![(e.vault, 3), (acc, 1), (other, 1), (token_program(), 0)], vec![(3u8, vec![1u8, 2, 0], vec![9u8])]),
                // a System step naming the account (a transfer of 0 to it), then the close to the vault
                _ => (vec![(e.vault, 3), (acc, 1), (token_program(), 0), (system_program::id(), 0)], vec![(3u8, vec![0u8, 1], sol_transfer(0)), (2u8, vec![1u8, 0, 0], vec![9u8])]),
            };
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &ixs, &[], &[], &[(1, u64::MAX)])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            let run: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
            let before = e.lamports(&e.vault);
            let r = e.run(&e.execute_ix(1, &run));
            if case == "vault" {
                r.expect("rent and dust back to the vault");
                assert_eq!(e.lamports(&e.vault), before + (rent_floor(165) + 1));
            } else {
                assert_eq!(r, Err(err(VaultError::SpendLimitExceeded)), "{case}");
            }
        }
    }

    /// Audit r21 (reviewer M), v4: the dust a vault token account closes into the vault counts against the vault's own SOL
    /// limit, so a later step cannot pass it on (its rent may leave, as an empty account's close always let it). For
    /// classic wrapped SOL the amount counts at the account (its limit), only the SOL above that and its rent at the vault.
    #[test]
    fn dust_closed_to_the_vault_counts_at_the_vault() {
        const RENT: u64 = rent_floor(165);
        for (native, pay, vault_limit, ok) in [
            (false, RENT, 0, true), (false, RENT + 5_000, 0, false), (false, RENT + 5_000, 5_000, true),
            (true, RENT + 50_000, 0, true), (true, RENT + 50_000 + 5_000, 0, false), (true, RENT + 50_000 + 5_000, 5_000, true),
        ] {
            let mut e = Env::new();
            e.add_token();
            e.create(2, 3, 0, &[token_program(), system_program::id()]);
            let (mint, acc, other) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
            e.acc.insert(mint, mint_account());
            let mut t = if native { native_account(&e.vault, 50_000) } else { token_account(&mint, &e.vault, 0) };
            t.set_lamports(t.lamports() + 5_000); // 5,000 lamports of dust
            e.acc.insert(acc, t);
            e.acc.insert(other, AccountSharedData::new(SOL, 0, &system_program::id()));
            let keys = vec![(e.vault, 3), (acc, 1), (other, 1), (token_program(), 0), (system_program::id(), 0)];
            let ixs = vec![(3u8, vec![1u8, 0, 0], vec![9u8]), (4u8, vec![0u8, 2], sol_transfer(pay))];
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &ixs, &[], &[], &[(0, vault_limit), (1, u64::MAX)])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            let run: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
            let r = e.run(&e.execute_ix(1, &run));
            if ok { r.expect("within the limit"); } else { assert_eq!(r, Err(err(VaultError::SpendLimitExceeded)), "{native} {pay} {vault_limit}"); }
        }
    }

    /// Audit r21 (reviewer M; lead, from the client mirror), real Token-2022, v4: dust a vault token account gives the
    /// vault by WithdrawExcessLamports (the account stays open at its rent) counts at the vault like a close's: paid on
    /// with the vault's limit 0 it is refused (66); within a limit of 5,000 it passes.
    #[test]
    fn dust_withdrawn_to_the_vault_counts_at_the_vault() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED dust_withdrawn_to_the_vault_counts_at_the_vault: {T22_FIXTURE} is missing");
            return;
        };
        for (vault_limit, ok) in [(0u64, false), (4_999, false), (5_000, true)] {
            let mut e = Env::new();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            e.create(2, 3, 0, &[t22(), system_program::id()]);
            let mint = Pubkey::new_unique();
            let mut md = mint_2022_data(&[]);
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            e.acc.insert(mint, owned(&md, &t22()));
            let (acc, other) = (Pubkey::new_unique(), Pubkey::new_unique());
            let mut t = token_account_2022(&mint, &e.vault, 0, false);
            t.set_lamports(rent_floor(165) + 5_000);
            e.acc.insert(acc, t);
            e.acc.insert(other, AccountSharedData::new(SOL, 0, &system_program::id()));
            let keys = vec![(e.vault, 3), (acc, 1), (other, 1), (t22(), 0), (system_program::id(), 0)];
            let ixs = vec![(3u8, vec![1u8, 0, 0], vec![38u8]), (4u8, vec![0u8, 2], sol_transfer(5_000))];
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &ixs, &[], &[], &[(0, vault_limit), (1, u64::MAX)])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            let run: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
            let r = e.run(&e.execute_ix(1, &run));
            if ok {
                r.expect("within the limit");
                assert_eq!(e.lamports(&acc), rent_floor(165), "the account left at its rent");
            } else {
                assert_eq!(r, Err(err(VaultError::SpendLimitExceeded)), "limit {vault_limit}");
            }
        }
    }

    /// Audit r21 fix check (reviewer L2), real Token-2022, v4: Token-2022 wrapped SOL (amount 50,000, dust 5,000) closed into
    /// the vault and paid on counts once, like classic: its amount at the account's limit (50,000 passes, 49,999 is 66),
    /// only the dust at the vault's (rent + amount out with the vault's limit 0 passes; 5,000 more is 66, or passes with
    /// a vault limit of 5,000).
    #[test]
    fn token_2022_wrapped_sol_closed_to_the_vault_counts_once() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED token_2022_wrapped_sol_closed_to_the_vault_counts_once: {T22_FIXTURE} is missing");
            return;
        };
        const RENT: u64 = rent_floor(165);
        const A: u64 = 50_000;
        for (acc_limit, pay, vault_limit, ok) in [
            (u64::MAX, RENT + A, 0, true), (u64::MAX, RENT + A + 5_000, 0, false), (u64::MAX, RENT + A + 5_000, 5_000, true),
            (A, RENT + A, 0, true), (A - 1, RENT + A, 0, false),
        ] {
            let mut e = Env::new();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            e.create(2, 3, 0, &[t22(), system_program::id()]);
            let (acc, other) = (Pubkey::new_unique(), Pubkey::new_unique());
            let mut t = token_account_2022(&Pubkey::new_from_array(NATIVE_MINT_2022), &e.vault, A, false);
            {
                let d = t.data_as_mut_slice();
                d[109..113].copy_from_slice(&1u32.to_le_bytes()); // is_native = Some(rent)
                d[113..121].copy_from_slice(&RENT.to_le_bytes());
            }
            t.set_lamports(RENT + A + 5_000); // 5,000 lamports of dust
            e.acc.insert(acc, t);
            e.acc.insert(other, AccountSharedData::new(SOL, 0, &system_program::id()));
            let keys = vec![(e.vault, 3), (acc, 1), (other, 1), (t22(), 0), (system_program::id(), 0)];
            let ixs = vec![(3u8, vec![1u8, 0, 0], vec![9u8]), (4u8, vec![0u8, 2], sol_transfer(pay))];
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &ixs, &[], &[], &[(0, vault_limit), (1, acc_limit)])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            let run: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
            let r = e.run(&e.execute_ix(1, &run));
            if ok {
                r.expect("within the limits");
                assert_eq!(e.lamports(&acc), 0, "closed");
            } else {
                assert_eq!(r, Err(err(VaultError::SpendLimitExceeded)), "{acc_limit} {pay} {vault_limit}");
            }
        }
    }

    /// Audit r21 (reviewer F6): the step checks' largest case built so far on the v4 path (ExecuteExec), measured: 56 keys (53
    /// writable vault token accounts), 16 token transfers in a chain, each step naming 6 accounts. Every boundary
    /// post-checks all 53 writable keys and scans all 56 for hooks; the end measures every holding (the dust rule walks all
    /// 16 steps per holding). (A step naming many more accounts runs out of the 32 KB heap first: each CPI's account
    /// lists stay allocated.)
    #[test]
    fn execute_worst_case_compute_units() {
        let mut e = Env::new();
        e.add_token();
        e.create(2, 3, 0, &[token_program()]);
        let mint = Pubkey::new_unique();
        e.acc.insert(mint, mint_account());
        let n = 53u8;
        let accts: Vec<Pubkey> = (0..n).map(|_| Pubkey::new_unique()).collect();
        for a in &accts {
            e.acc.insert(*a, token_account(&mint, &e.vault, 1_000));
        }
        let mut keys = vec![(e.vault, 2u8), (token_program(), 0), (mint, 0)];
        keys.extend(accts.iter().map(|a| (*a, 1u8)));
        // step k: accts[k] -> accts[k + 1], naming 4 more keys in turn so that every key is used
        let ixs: Vec<_> = (0..16u8).map(|k| {
            let (s, d) = (3 + k, 4 + k);
            let mut accs = vec![s, d, 0];
            accs.extend((0..4u8).map(|j| 2 + (k * 4 + j) % (n + 1)).filter(|x| *x != s && *x != d));
            (1u8, accs, [vec![3u8], 1u64.to_le_bytes().to_vec()].concat())
        }).collect();
        e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &ixs, &[], &[], &[(3, 1)])).expect("propose");
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        let run: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
        e.run(&e.execute_ix(1, &run)).expect("16 transfers");
        println!("worst-case execute CU: {} (56 keys, 16 steps)", e.cu);
        assert!(e.cu < 1_400_000);
    }

    /// Review 2026-11-16 round 1: SOL in a vault token account counts (beyond its rent), and minting a token whose mint
    /// authority is the vault counts as a loss the members must allow.
    #[test]
    fn spend_limits_count_token_account_sol_and_new_supply() {
        let mut e = Env::new();
        e.add_token();
        e.create(2, 3, 0, &[token_program()]);
        let (mint, acc, thief) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        let mut m = mint_account();
        { let mut d = m.data().to_vec(); d[0] = 1; d[4..36].copy_from_slice(e.vault.as_ref()); d[36..44].copy_from_slice(&1_000u64.to_le_bytes()); m.set_data_from_slice(&d); }
        e.acc.insert(mint, m);
        let mut t = token_account(&mint, &e.vault, 0);
        t.set_lamports(SOL + rent_floor(165)); // a full SOL parked on an empty token account, beyond its rent
        e.acc.insert(acc, t);
        e.acc.insert(thief, AccountSharedData::new(0, 0, &system_program::id()));
        // Close the empty account to someone else: amount 0 → 0, but the SOL leaves. Refused whatever the table says about the amount.
        let keys = [(e.vault, 2), (acc, 1), (thief, 1), (token_program(), 0)];
        e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &[(3u8, vec![1u8, 2, 0], vec![9u8])], &[], &[], &[(1, u64::MAX)])).expect("propose");
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        assert_eq!(e.run(&e.execute_ix(1, &[(e.vault, false), (acc, true), (thief, true), (token_program(), false)])), Err(err(VaultError::SpendLimitExceeded)), "1 SOL out of an empty token account");
        e.now(T0 + CANCEL_DELAY_SECS + 1);
        e.run(&e.cancel_ix(1, Some(e.proposer))).expect("cancel");
        // Mint 500 more of a token whose mint authority is the vault into someone's account: a loss of 500 of what it may mint.
        let other = Pubkey::new_unique();
        e.acc.insert(other, token_account(&mint, &thief, 0));
        let mut d = vec![7u8];
        d.extend_from_slice(&500u64.to_le_bytes());
        let mkeys = [(e.vault, 2), (mint, 1), (other, 1), (token_program(), 0)];
        let run = vec![(e.vault, false), (mint, true), (other, true), (token_program(), false)];
        e.propose(ix::PROPOSE_EXEC, 2, &exec_payload_v3(&mkeys, &[(3u8, vec![1u8, 2, 0], d.clone())], &[], &[], &[(1, 499)])).expect("propose");
        e.approve(2, 0).unwrap();
        e.approve(2, 1).unwrap();
        assert_eq!(e.run(&e.execute_ix(2, &run)), Err(err(VaultError::SpendLimitExceeded)), "minting 500 against a limit of 499");
        e.now(T0 + 2 * (CANCEL_DELAY_SECS + 1));
        e.run(&e.cancel_ix(2, Some(e.proposer))).expect("cancel");
        e.propose(ix::PROPOSE_EXEC, 3, &exec_payload_v3(&mkeys, &[(3u8, vec![1u8, 2, 0], d)], &[], &[], &[(1, 500)])).expect("propose");
        e.approve(3, 0).unwrap();
        e.approve(3, 1).unwrap();
        e.run(&e.execute_ix(3, &run)).expect("minting 500 against a limit of 500");
        assert_eq!(rd_u64(e.get(&other).data(), 64), 500);
    }

    #[test]
    fn propose_rejects_non_proposer_and_second_open_proposal() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        let payload = transfer_payload(&e, dest, SOL);
        let mut outsider_ix = e.propose_ix(ix::PROPOSE_EXEC, 1, T0 + 86_400, payload.len(), &payload, true);
        let outsider = Pubkey::new_unique();
        e.acc.insert(outsider, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        outsider_ix.accounts[0] = AccountMeta::new(outsider, true);
        assert_eq!(e.run(&outsider_ix), Err(err(VaultError::NotProposer)));
        e.propose(ix::PROPOSE_EXEC, 1, &payload).unwrap();
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 2, &payload), Err(err(VaultError::ProposalOpen)));
    }

    // ---------------- execute guards ----------------

    #[test]
    fn execute_waits_for_time_lock_and_matches_committed_keys() {
        let mut e = Env::new();
        e.create(2, 3, 3_600, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, dest, SOL)).unwrap();
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        assert_eq!(e.run(&e.execute_ix(1, &transfer_keys(&e, dest))), Err(err(VaultError::TimeLocked)));
        e.now(T0 + 3_600);
        let swapped = Pubkey::new_unique();
        assert_eq!(e.run(&e.execute_ix(1, &[(e.vault, true), (swapped, true), (system_program::id(), false)])), Err(err(VaultError::KeyMismatch)));
        assert_eq!(e.run(&e.execute_ix(1, &[(e.vault, true), (dest, false), (system_program::id(), false)])), Err(err(VaultError::WritableMismatch)));
        e.run(&e.execute_ix(1, &transfer_keys(&e, dest))).expect("execute after the time lock");
        assert_eq!(e.lamports(&dest), SOL);
    }

    /// A proposal account written with P_THRESHOLD_AT near i64::MAX (not a clock the program would store) must fail
    /// the time-lock add instead of wrapping. The account is written directly; nothing moves.
    #[test]
    fn execute_refuses_a_time_lock_that_overflows() {
        let mut e = Env::new();
        e.create(2, 3, 3_600, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, dest, SOL)).unwrap();
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        let (pp, _) = e.pdas(1);
        let mut p = e.get(&pp);
        wr_i64(p.data_as_mut_slice(), P_THRESHOLD_AT, i64::MAX);
        e.acc.insert(pp, p);
        let before = e.get(&pp).data().to_vec();
        let vault_before = e.lamports(&e.vault);
        assert_eq!(e.run(&e.execute_ix(1, &transfer_keys(&e, dest))), Err(InstructionError::ArithmeticOverflow));
        assert_eq!(e.get(&pp).data(), before.as_slice(), "proposal unchanged");
        assert_eq!(e.lamports(&e.vault), vault_before, "nothing moved");
    }

    #[test]
    fn execute_refuses_to_brick_the_vault() {
        // System Assign of the vault to another owner would brick it; the post-check reverts the whole execute.
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let mut assign = 1u32.to_le_bytes().to_vec();
        assign.extend_from_slice(Pubkey::new_unique().as_ref());
        e.propose(ix::PROPOSE_EXEC, 1, &exec_payload(&[(e.vault, 3), (system_program::id(), 0)], &[(1, vec![0], assign)])).unwrap();
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        assert_eq!(e.run(&e.execute_ix(1, &[(e.vault, true), (system_program::id(), false)])), Err(err(VaultError::VaultTampered)));
    }

    /// owner 11-22 F1 (audit r21 reviewer F1), v4 (ExecuteExec): a System step naming, read-only and unchanged, a mint with
    /// confidential transfers whose mint authority and permanent delegate are both the vault's is refused (68); with no
    /// permanent delegate it passes. Covers check_confidential's v4 call site in execute.rs (restored after the Rings
    /// removal dropped it; it never used Rings). The mint helper is the v5 one (tests_v5.rs, same module).
    #[test]
    fn execute_confidential_mint_named_by_another_program_refused() {
        for pd in [true, false] {
            let mut e = Env::new();
            e.create(2, 3, 0, &[system_program::id()]);
            let mint = confidential_mint(&mut e, pd);
            let dest = Pubkey::new_unique();
            e.acc.insert(dest, AccountSharedData::new(SOL, 0, &system_program::id()));
            let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0), (mint, 0)];
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &[(2, vec![0, 1, 3], sol_transfer(1))], &[], &[], &[(0, 1)])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            let run: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
            let r = e.run(&e.execute_ix(1, &run));
            if pd { assert_eq!(r, Err(err(VaultError::ConfidentialUnsupported))); } else { r.expect("no permanent delegate"); }
        }
    }

    // ---------------- cancel ----------------

    #[test]
    fn cancel_changes_no_key() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, dest, SOL)).unwrap();
        assert_eq!(e.run(&e.cancel_ix(1, None)), Err(err(VaultError::NotProposer)), "outsiders can't cancel a live proposal");
        e.approve(1, 1).unwrap();
        let keys = e.cfg()[C_SLOT_EPOCH..C_LEAVES + 256].to_vec();
        assert_eq!(e.run(&e.cancel_ix(1, Some(e.proposer))), Err(err(VaultError::CancelTooEarly)));
        e.now(T0 + CANCEL_DELAY_SECS);
        e.run(&e.cancel_ix(1, Some(e.proposer))).expect("cancel S");
        let c = e.cfg();
        assert_eq!(&c[C_SLOT_EPOCH..C_LEAVES + 256], &keys[..], "the cancel itself touches no key");
        assert_eq!(key_at(&c, C_LEAVES), &leaf(0, 0), "slot 0 never signed: keeps its key");
        assert_eq!(key_at(&c, C_LEAVES + 32), &leaf(1, 1), "slot 1 signed: replaced when it signed");
        assert_eq!(rd_u32(&c, C_SLOT_EPOCH + 4), 1);
        assert_eq!(rd_u64(&c, C_OPEN_NONCE), 0);
    }

    #[test]
    fn expired_proposal_cancel_is_permissionless() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        let payload = transfer_payload(&e, dest, SOL);
        e.run(&e.propose_ix(ix::PROPOSE_EXEC, 1, T0 + 4_000, payload.len(), &payload, true)).unwrap();
        e.now(T0 + 4_001);
        e.run(&e.cancel_ix(1, None)).expect("cancel E needs no signer");
        e.propose(ix::PROPOSE_EXEC, 2, &payload).expect("lock released");
    }

    /// Scheme 1 (8-bit digits, 1088-byte signatures) was the devnet format until 2026-11-11. No member can be added
    /// under it (tag 3, which also refused it at creation, is retired).
    #[test]
    fn the_old_signature_scheme_is_refused() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let mut p = vec![1u8, 2, 0, 0b1000];
        p.extend_from_slice(&leaf(3, 1));
        p.push(1);
        p.extend_from_slice(&0u32.to_le_bytes());
        p.push(0);
        p.push(1);
        p.extend_from_slice(e.proposer.as_ref());
        p.push(1);
        p.extend_from_slice(system_program::id().as_ref());
        assert_eq!(e.propose(ix::PROPOSE_CONFIG, 1, &p), Err(err(VaultError::UnsupportedScheme)));
    }

    // ---------------- config change ----------------

    #[test]
    fn config_change_adds_member_and_raises_threshold() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let new_leaf = leaf(3, 1); // an added member joins at slot_epoch + 1 (§3.2)
        let mut p = vec![1u8, 3, 0, 0b1000];
        p.extend_from_slice(&new_leaf);
        p.push(SCHEME_WOTS_K256_W16);
        p.extend_from_slice(&0u32.to_le_bytes());
        p.push(0); // flags
        p.push(1);
        p.extend_from_slice(e.proposer.as_ref());
        p.push(1);
        p.extend_from_slice(system_program::id().as_ref());
        e.propose(ix::PROPOSE_CONFIG, 1, &p).expect("propose config");
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        let (pp, b) = e.pdas(1);
        let exec = Instruction::new_with_bytes(pid(), &[&[ix::EXECUTE_CONFIG][..], &1u64.to_le_bytes()].concat(), vec![
            AccountMeta::new(e.config, false), AccountMeta::new(pp, false), AccountMeta::new(b, false), AccountMeta::new(e.proposer, false),
        ]);
        e.run(&exec).expect("execute config");
        let c = e.cfg();
        assert_eq!((c[C_THRESHOLD], c[C_MEMBER_COUNT], c[C_MEMBER_MASK]), (3, 4, 0b1111));
        assert_eq!(key_at(&c, C_LEAVES + 96), &new_leaf);
        assert_eq!(rd_u32(&c, C_SLOT_EPOCH + 12), 1);
        // 3-of-4 now: two approvals are no longer enough.
        let dest = Pubkey::new_unique();
        e.propose(ix::PROPOSE_EXEC, 2, &transfer_payload(&e, dest, SOL)).unwrap();
        e.approve(2, 0).unwrap();
        e.approve(2, 3).unwrap();
        assert_eq!(e.run(&e.execute_ix(2, &transfer_keys(&e, dest))), Err(err(VaultError::BelowThreshold)));
    }

    /// reviewer review 2026-11-20, finding 2: invariant 5 in ExecuteConfig. A seat filled anew at seat epoch u32::MAX
    /// fails the whole execute rather than wrap; the config is unchanged.
    #[test]
    fn execute_config_refuses_to_wrap_a_seat_epoch() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let mut p = vec![1u8, 3, 0, 0b1000];
        p.extend_from_slice(&leaf(3, 0));
        p.push(SCHEME_WOTS_K256_W16);
        p.extend_from_slice(&0u32.to_le_bytes());
        p.push(0);
        p.push(1);
        p.extend_from_slice(e.proposer.as_ref());
        p.push(1);
        p.extend_from_slice(system_program::id().as_ref());
        e.propose(ix::PROPOSE_CONFIG, 1, &p).expect("propose config");
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        let (pp, b) = e.pdas(1);
        let exec = Instruction::new_with_bytes(pid(), &[&[ix::EXECUTE_CONFIG][..], &1u64.to_le_bytes()].concat(), vec![
            AccountMeta::new(e.config, false), AccountMeta::new(pp, false), AccountMeta::new(b, false), AccountMeta::new(e.proposer, false),
        ]);
        let mut c = e.get(&e.config);
        wr_u32(c.data_as_mut_slice(), C_SLOT_EPOCH + 12, u32::MAX);
        e.acc.insert(e.config, c);
        let before = e.cfg();
        assert_eq!(e.run(&exec), Err(InstructionError::ArithmeticOverflow));
        assert_eq!(e.cfg(), before, "nothing moved");
        let mut c = e.get(&e.config);
        wr_u32(c.data_as_mut_slice(), C_SLOT_EPOCH + 12, u32::MAX - 1);
        e.acc.insert(e.config, c);
        e.run(&exec).expect("u32::MAX - 1 + 1");
        assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH + 12), u32::MAX);
    }

    #[test]
    fn config_change_rejects_dropping_the_margin() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let mut p = vec![1u8, 3, 0, 0]; // 3-of-3: no spare key
        p.extend_from_slice(&0u32.to_le_bytes());
        p.push(0);
        p.push(1);
        p.extend_from_slice(e.proposer.as_ref());
        p.push(0);
        assert_eq!(e.propose(ix::PROPOSE_CONFIG, 1, &p), Err(err(VaultError::NoMargin)));
    }

    #[test]
    fn retired_v3_instructions_fail() {
        let mut e = Env::new();
        for d in [4u8, 6, 7, 9, 10, 200] {
            let ix = Instruction::new_with_bytes(pid(), &[d], vec![]);
            assert_eq!(e.run(&ix), Err(err(VaultError::RetiredInstruction)));
        }
    }

    /// An approval's cost: APPROVE_BASE + APPROVE_PER_STEP for each hash step of the signature check.
    const APPROVE_BASE: u64 = 5_914;
    const APPROVE_PER_STEP: u64 = 127;
    const APPROVE_WORST: u64 = APPROVE_BASE + APPROVE_PER_STEP * wots::w16::MAX_VERIFY_STEPS as u64;

    #[test]
    fn approve_compute_units() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, dest, SOL)).unwrap();
        let ix = e.approve_ix(1, 0, master(0, 0));
        let (p, _) = e.pdas(1);
        let r = e.m.process_instruction(&ix, &to_accounts(&vec![(e.config, e.get(&e.config)), (p, e.get(&p))]));
        trace_cu(&ix, &r);
        assert!(matches!(r.program_result, mollusk_svm::result::ProgramResult::Success));
        println!("approve CU: {}", r.compute_units_consumed);
        assert!(r.compute_units_consumed < 1_400_000);
    }

    /// The cost of an approval depends on the message: the checker walks `wots::w16::verify_steps(message)` hash
    /// steps, 960 at most and about 450 to 520 for most messages. So the limit a client asks for must cover 960
    /// steps, not one measurement.
    #[test]
    fn approve_compute_units_follow_the_steps() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..12 {
            let mut e = Env::new();
            e.create(2, 3, 0, &[system_program::id()]);
            e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
            let ix = e.approve_ix(1, 0, master(0, 0));
            let (p, _) = e.pdas(1);
            let steps = wots::w16::verify_steps(&approve_message(&crate::ID, &e.config.to_bytes(), &e.vault.to_bytes(), e.get(&p).data(), 0, &leaf(0, 1))) as u64;
            let r = e.m.process_instruction(&ix, &to_accounts(&vec![(e.config, e.get(&e.config)), (p, e.get(&p))]));
            trace_cu(&ix, &r);
            assert!(matches!(r.program_result, mollusk_svm::result::ProgramResult::Success));
            let cu = r.compute_units_consumed;
            seen.insert((steps, cu));
        }
        println!("approve CU over 12 messages (steps, CU): {seen:?}; worst case {APPROVE_WORST}");
        for (steps, cu) in seen {
            assert!((APPROVE_BASE + APPROVE_PER_STEP * steps).abs_diff(cu) < 64, "approve cost {cu} CU at {steps} steps does not fit {APPROVE_BASE} + {APPROVE_PER_STEP}·steps");
        }
        assert_eq!(APPROVE_WORST, 127_834);
    }

    // ---------------- audit pass 1 (2026-11-11) ----------------

    /// A proposer device is a plain ed25519 key. With "any higher nonce" one such key could propose u64::MAX, cancel,
    /// and leave the vault with no nonce to use, for ever (reviewer S1). The nonce is the next number or nothing.
    #[test]
    fn propose_takes_only_the_next_nonce() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        let payload = transfer_payload(&e, dest, SOL);
        for n in [0u64, 2, 3, u64::MAX] {
            assert_eq!(e.propose(ix::PROPOSE_EXEC, n, &payload), Err(err(VaultError::StaleNonce)), "nonce {n} on a new vault");
            assert_eq!(e.propose(ix::PROPOSE_CONFIG, n, &payload), Err(err(VaultError::StaleNonce)));
        }
        e.propose(ix::PROPOSE_EXEC, 1, &payload).unwrap();
        e.now(T0 + COUNT0_CANCEL_MIN_AGE_SECS);
        e.run(&e.cancel_ix(1, Some(e.proposer))).unwrap();
        assert_eq!(rd_u64(&e.cfg(), C_LAST_NONCE), 1, "a cancelled number is used up");
        for n in [1u64, 3, u64::MAX] {
            assert_eq!(e.propose(ix::PROPOSE_EXEC, n, &payload), Err(err(VaultError::StaleNonce)), "nonce {n} after 1");
        }
        e.propose(ix::PROPOSE_EXEC, 2, &payload).expect("the next number");
    }

    /// An upload nobody finishes held the vault's only slot until valid_until (up to 30 days) unless a listed device
    /// cancelled it (reviewer G9). After UPLOAD_WINDOW anyone may clear it; a finished proposal is not affected.
    #[test]
    fn abandoned_upload_is_cleared_by_anyone_after_the_window() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        let payload = transfer_payload(&e, dest, SOL);
        e.run(&e.propose_ix(ix::PROPOSE_EXEC, 1, T0 + 30 * 86_400, payload.len(), &payload[..40], false)).expect("start an upload");
        e.now(T0 + UPLOAD_WINDOW_SECS);
        assert_eq!(e.run(&e.cancel_ix(1, None)), Err(err(VaultError::NotProposer)), "inside the window only a listed device cancels");
        e.now(T0 + UPLOAD_WINDOW_SECS + 1);
        let before = e.lamports(&e.proposer);
        e.run(&e.cancel_ix(1, None)).expect("anyone clears an abandoned upload");
        assert!(e.lamports(&e.proposer) > before, "the rent goes back to the device that paid it");
        let c = e.cfg();
        assert_eq!(rd_u64(&c, C_OPEN_NONCE), 0);
        assert_eq!(key_at(&c, C_LEAVES), &leaf(0, 0), "no key signed, none changes");
        // A finished proposal of the same age stays: only its proposer devices (or expiry) remove it.
        e.propose(ix::PROPOSE_EXEC, 2, &payload).unwrap();
        e.now(T0 + 3 * UPLOAD_WINDOW_SECS);
        assert_eq!(e.run(&e.cancel_ix(2, None)), Err(err(VaultError::NotProposer)));
    }

    /// The last signed byte names the cluster (reviewer G14): a signature over the other cluster's message is not a signature here.
    #[test]
    fn approval_is_bound_to_the_cluster() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, dest, SOL)).unwrap();
        let (p, _) = e.pdas(1);
        let mut msg = approve_message(&crate::ID, &e.config.to_bytes(), &e.vault.to_bytes(), e.get(&p).data(), 0, &leaf(0, 1));
        assert_eq!((msg.len(), msg[209]), (211, CLUSTER));
        msg[209] ^= 1; // what the other cluster's build has a member sign for the same vault and proposal
        let sig = wots::w16::sign(&master(0, 0), &msg);
        let other = Instruction::new_with_bytes(pid(), &[&[ix::APPROVE, 0][..], &leaf(0, 1), &sig].concat(), vec![AccountMeta::new(e.config, false), AccountMeta::new(p, false)]);
        assert_eq!(e.run(&other), Err(err(VaultError::BadSignature)));
        assert_eq!(e.run(&e.retire_ix(0, &sig, &msg)), Err(err(VaultError::NotAnApproval)), "nor can it be used to change the key here");
        e.approve(1, 0).expect("this cluster's message");
    }

    // ---- swap intents: everything the program refuses before a token moves (the token program itself is not loaded here) ----

    fn token_program() -> Pubkey {
        Pubkey::new_from_array(TOKEN_PROGRAM)
    }
    fn vault_ata(vault: &Pubkey, mint: &Pubkey, program: &Pubkey) -> Pubkey {
        let associated = solana_pubkey::pubkey!("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
        Pubkey::find_program_address(&[vault.as_ref(), program.as_ref(), mint.as_ref()], &associated).0
    }

    fn intent_payload(in_mint: &Pubkey, out_mint: &Pubkey, in_prog: &[u8; 32], out_prog: &[u8; 32], amount_in: u64, min_out: u64, routers: &[Pubkey]) -> Vec<u8> {
        let mut p = vec![1u8];
        for k in [in_mint.as_ref(), out_mint.as_ref(), &in_prog[..], &out_prog[..]] {
            p.extend_from_slice(k);
        }
        p.extend_from_slice(&amount_in.to_le_bytes());
        p.extend_from_slice(&min_out.to_le_bytes());
        p.push(routers.len() as u8);
        for r in routers {
            p.extend_from_slice(r.as_ref());
        }
        p
    }
    fn mint_account() -> AccountSharedData {
        let mut d = vec![0u8; 82];
        d[44] = 6; // decimals
        d[45] = 1; // initialized
        let mut a = AccountSharedData::new(SOL, 82, &token_program());
        a.set_data_from_slice(&d);
        a
    }
    fn token_account(mint: &Pubkey, owner: &Pubkey, amount: u64) -> AccountSharedData {
        let mut d = vec![0u8; 165];
        d[..32].copy_from_slice(mint.as_ref());
        d[32..64].copy_from_slice(owner.as_ref());
        d[64..72].copy_from_slice(&amount.to_le_bytes());
        d[108] = 1; // initialized
        let mut a = AccountSharedData::new(SOL, 165, &token_program());
        a.set_data_from_slice(&d);
        a
    }
    /// The 14 fixed accounts of ExecuteIntent in order, then the route accounts.
    struct Swap {
        fixed: [Pubkey; 14],
    }
    const VAULT_IN: usize = 6;
    const IN_PROG: usize = 12;
    impl Swap {
        /// An approved 2-of-3 intent (nonce 1): sell 1,000 of mint A for at least 600 of mint B through the Token program.
        fn approved(e: &mut Env) -> Swap {
            e.create(2, 3, 0, &[system_program::id(), token_program()]);
            let (in_mint, out_mint) = (Pubkey::new_unique(), Pubkey::new_unique());
            e.propose(ix::PROPOSE_INTENT, 1, &intent_payload(&in_mint, &out_mint, &TOKEN_PROGRAM, &TOKEN_PROGRAM, 1_000, 600, &[token_program()])).expect("propose intent");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            let (p, b) = e.pdas(1);
            let (auth, _) = Pubkey::find_program_address(&[e.config.as_ref(), &1u64.to_le_bytes(), b"swap"], &pid());
            let (vault_in, vault_out) = (vault_ata(&e.vault, &in_mint, &token_program()), vault_ata(&e.vault, &out_mint, &token_program()));
            let [escrow_in, escrow_out] = [(); 2].map(|_| Pubkey::new_unique());
            e.acc.insert(in_mint, mint_account());
            e.acc.insert(out_mint, mint_account());
            e.acc.insert(vault_in, token_account(&in_mint, &e.vault, 5_000));
            e.acc.insert(vault_out, token_account(&out_mint, &e.vault, 0));
            e.acc.insert(escrow_in, token_account(&in_mint, &auth, 0));
            e.acc.insert(escrow_out, token_account(&out_mint, &auth, 0));
            Swap { fixed: [e.config, p, b, e.vault, e.proposer, auth, vault_in, vault_out, escrow_in, escrow_out, in_mint, out_mint, token_program(), token_program()] }
        }
        fn ix(&self, exec_min_out: u64, route: &[Pubkey]) -> Instruction {
            let mut metas: Vec<AccountMeta> = self.fixed.iter().enumerate()
                .map(|(i, k)| if matches!(i, 0..=2 | 4 | 6..=9) { AccountMeta::new(*k, false) } else { AccountMeta::new_readonly(*k, false) }).collect();
            metas.extend(route.iter().map(|k| AccountMeta::new_readonly(*k, false)));
            Instruction::new_with_bytes(pid(), &[&[ix::EXECUTE_INTENT][..], &1u64.to_le_bytes(), &exec_min_out.to_le_bytes(), &[0u8]].concat(), metas)
        }
    }

    #[test]
    fn intent_refuses_token_2022() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id(), token_program()]);
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        for (ip, op) in [(&TOKEN_2022_PROGRAM, &TOKEN_PROGRAM), (&TOKEN_PROGRAM, &TOKEN_2022_PROGRAM), (&TOKEN_2022_PROGRAM, &TOKEN_2022_PROGRAM)] {
            assert_eq!(e.propose(ix::PROPOSE_INTENT, 1, &intent_payload(&a, &b, ip, op, 1_000, 600, &[token_program()])), Err(err(VaultError::BadIntent)));
        }
        e.propose(ix::PROPOSE_INTENT, 1, &intent_payload(&a, &b, &TOKEN_PROGRAM, &TOKEN_PROGRAM, 1_000, 600, &[token_program()])).expect("classic Token program");
    }

    #[test]
    fn swap_refuses_bad_terms_and_accounts_before_any_token_moves() {
        let mut e = Env::new();
        let s = Swap::approved(&mut e);
        let epochs = |e: &Env| (0..3).map(|i| rd_u32(&e.cfg(), C_SLOT_EPOCH + 4 * i)).collect::<Vec<_>>();
        assert_eq!(e.run(&s.ix(599, &[])), Err(err(VaultError::SlippageExceeded)), "the executor may only tighten the members' minimum");
        for forbidden in [e.vault, e.config, s.fixed[1], s.fixed[2], s.fixed[6], s.fixed[7], pid()] {
            assert_eq!(e.run(&s.ix(600, &[token_program(), forbidden])), Err(err(VaultError::ForbiddenKey)), "a route may never name {forbidden}");
        }
        // The vault's token account of another mint, or one that carries a delegate.
        let mut other = Swap { fixed: s.fixed };
        other.fixed[VAULT_IN] = Pubkey::new_unique();
        e.acc.insert(other.fixed[VAULT_IN], token_account(&Pubkey::new_unique(), &e.vault, 5_000));
        assert_eq!(e.run(&other.ix(600, &[])), Err(err(VaultError::BadIntent)), "wrong mint");
        let mut delegated = token_account(&s.fixed[10], &e.vault, 5_000);
        let mut d = delegated.data().to_vec();
        d[72] = 1; // delegate: Some
        delegated.set_data_from_slice(&d);
        e.acc.insert(other.fixed[VAULT_IN], delegated);
        assert_eq!(e.run(&other.ix(600, &[])), Err(err(VaultError::BadIntent)), "a delegate on the vault's account");
        // A token program other than the one the members approved.
        let mut prog = Swap { fixed: s.fixed };
        prog.fixed[IN_PROG] = Pubkey::new_from_array(TOKEN_2022_PROGRAM);
        assert_eq!(e.run(&prog.ix(600, &[])), Err(err(VaultError::BadIntent)), "token program swapped");
        // An escrow that is not the per-swap authority's.
        let mut esc = Swap { fixed: s.fixed };
        esc.fixed[8] = Pubkey::new_unique();
        e.acc.insert(esc.fixed[8], token_account(&s.fixed[10], &Pubkey::new_unique(), 0));
        assert_eq!(e.run(&esc.ix(600, &[])), Err(err(VaultError::BadIntent)), "escrow owned by someone else");
        let mut auth = Swap { fixed: s.fixed };
        auth.fixed[5] = Pubkey::new_unique();
        assert_eq!(e.run(&auth.ix(600, &[])), Err(err(VaultError::InvalidPda)), "not the swap authority");
        assert_eq!(epochs(&e), vec![1, 1, 0], "a refused swap changes no key");
        assert_eq!(rd_u64(&e.cfg(), C_OPEN_NONCE), 1, "and the proposal stays open");
    }

    /// R13-OS-1: forged-owner accounts are rejected before token_amount/native_reserve can trust their bytes.
    #[test]
    fn r14_owner_swap_rejects_foreign_token_accounts_before_amount_reads() {
        let mut e = Env::new();
        let s = Swap::approved(&mut e);
        for index in [VAULT_IN, 7, 8, 9] {
            let key = s.fixed[index];
            let original = e.get(&key);
            for owner in [system_program::id(), Pubkey::new_unique()] {
                let mut foreign = original.clone();
                foreign.set_owner(owner);
                e.acc.insert(key, foreign);
                let before = e.acc.clone();
                assert_eq!(e.run(&s.ix(600, &[])), Err(err(VaultError::BadIntent)), "account {index}");
                assert_eq!(e.acc, before);
            }
            e.acc.insert(key, original);
        }
    }

    // ---- swaps that move tokens: the real Token program runs inside the test machine ----

    /// A stand-in market: it takes the input into `pool_in` and pays from `pool_out`, which holds 10,000 of the
    /// output token and lets the swap authority draw up to `allowance` of it (a token approval).
    struct Market {
        owner: Pubkey,
        pool_in: Pubkey,
        pool_out: Pubkey,
    }
    const R_TOKEN: u8 = 0;
    const R_ESCROW_IN: u8 = 1;
    const R_POOL_IN: u8 = 2;
    const R_AUTH: u8 = 3;
    const R_POOL_OUT: u8 = 4;
    const R_ESCROW_OUT: u8 = 5;
    const R_OWNER: u8 = 6;
    const R_SYSTEM: u8 = 7;
    fn amount(e: &Env, k: &Pubkey) -> u64 {
        rd_u64(e.get(k).data(), 64)
    }
    fn transfer(n: u64) -> Vec<u8> {
        [&[3u8][..], &n.to_le_bytes()].concat()
    }
    impl Swap {
        fn market(&self, e: &mut Env, allowance: u64) -> Market {
            e.add_token();
            let m = Market { owner: Pubkey::new_unique(), pool_in: Pubkey::new_unique(), pool_out: Pubkey::new_unique() };
            e.acc.insert(m.pool_in, token_account(&self.fixed[10], &m.owner, 0));
            let mut out = token_account(&self.fixed[11], &m.owner, 10_000);
            if allowance > 0 {
                let mut d = out.data().to_vec();
                d[72] = 1; // delegate: Some(swap authority)
                d[76..108].copy_from_slice(self.fixed[5].as_ref());
                d[121..129].copy_from_slice(&allowance.to_le_bytes());
                out.set_data_from_slice(&d);
            }
            e.acc.insert(m.pool_out, out);
            m
        }
        /// ExecuteIntent with a route: each step is (program, accounts, data), as indexes into the route accounts R_*.
        fn route_ix(&self, m: &Market, owner_signs: bool, exec_min_out: u64, steps: &[(u8, &[u8], Vec<u8>)]) -> Instruction {
            let mut ix = self.ix(exec_min_out, &[]);
            let f = &self.fixed;
            ix.accounts.extend([
                AccountMeta::new_readonly(token_program(), false),
                AccountMeta::new(f[8], false),
                AccountMeta::new(m.pool_in, false),
                AccountMeta::new_readonly(f[5], false),
                AccountMeta::new(m.pool_out, false),
                AccountMeta::new(f[9], false),
                AccountMeta::new_readonly(m.owner, owner_signs),
                AccountMeta::new_readonly(system_program::id(), false),
            ]);
            *ix.data.last_mut().unwrap() = steps.len() as u8;
            for (prog, accs, data) in steps {
                ix.data.extend([*prog, accs.len() as u8]);
                ix.data.extend(*accs);
                ix.data.extend((data.len() as u32).to_le_bytes());
                ix.data.extend(data);
            }
            ix
        }
        /// The usual two steps: the escrow pays `sell` into the market, the market pays `pays` into the escrow
        /// on the signature of account `payer_auth`.
        fn trade(&self, m: &Market, owner_signs: bool, exec_min_out: u64, sell: u64, pays: u64, payer_auth: u8) -> Instruction {
            self.route_ix(m, owner_signs, exec_min_out, &[
                (R_TOKEN, &[R_ESCROW_IN, R_POOL_IN, R_AUTH], transfer(sell)),
                (R_TOKEN, &[R_POOL_OUT, R_ESCROW_OUT, payer_auth], transfer(pays)),
            ])
        }
    }

    #[test]
    fn public_swap_requires_standard_vault_token_accounts() {
        for side in [6, 7] {
            let mut e = Env::new();
            let s = Swap::approved(&mut e);
            let m = s.market(&mut e, 700);
            let alternate = Pubkey::new_unique();
            e.acc.insert(alternate, e.acc[&s.fixed[side]].clone());
            let mut substituted = Swap { fixed: s.fixed };
            substituted.fixed[side] = alternate;
            assert_eq!(e.run(&substituted.trade(&m, false, 600, 400, 700, R_AUTH)),
                Err(err(VaultError::BadIntent)), "nonstandard public side {side}");
            assert_eq!(amount(&e, &s.fixed[6]), 5_000);
            assert_eq!(amount(&e, &s.fixed[7]), 0);
            assert_eq!(rd_u64(&e.cfg(), C_OPEN_NONCE), 1);
            e.run(&s.trade(&m, false, 600, 400, 700, R_AUTH)).expect("standard accounts work");
        }
    }

    #[test]
    fn public_swap_v2_pins_each_public_side_and_token_program() {
        // Only a public token side is substituted. Retired private flags never reach the account pin.
        for flags in [0, IN_NATIVE, OUT_NATIVE] {
            for side in [6, 7] {
                if (side == 6 && flags & IN_NATIVE != 0)
                    || (side == 7 && flags & OUT_NATIVE != 0) { continue; }
                let mut e = Env::new();
                let s = V2::setup(&mut e, flags);
                let payload = s.payload(&e);
                s.approve(&mut e, &payload);
                let mut trade = s.trade(&e, 1_000, 700);
                let original = trade.accounts[side].pubkey;
                let alternate = Pubkey::new_unique();
                e.acc.insert(alternate, e.acc[&original].clone());
                trade.accounts[side].pubkey = alternate;
                assert_eq!(e.run(&trade), Err(err(VaultError::BadIntent)), "flags {flags}, side {side}");
                assert_eq!(rd_u64(&e.cfg(), C_OPEN_NONCE), 1);
                e.run(&s.trade(&e, 1_000, 700)).expect("canonical public side works");
            }
        }
        for (flags, expect) in [(IN_PRIVATE, VaultError::PrivateInRetired), (OUT_PRIVATE, VaultError::PrivateOutRetired), (IN_PRIVATE | OUT_PRIVATE, VaultError::PrivateInRetired)] {
            let mut e = Env::new();
            let s = V2::setup(&mut e, flags);
            assert_eq!(e.propose(ix::PROPOSE_INTENT, 1, &s.payload(&e)), Err(err(expect)), "flags {flags}");
        }
        let classic = mint_account().data().to_vec();
        let plain = mint_2022_data(&[]);
        for (ip, op) in [(token_program(), t22()), (t22(), token_program()), (t22(), t22())] {
            for side in [6, 7] {
                for wrong_program_seed in [false, true] {
                    let mut e = Env::new();
                    let f = approved_2022(&mut e,
                        (if ip == t22() { &plain } else { &classic }, ip),
                        (if op == t22() { &plain } else { &classic }, op));
                    let mut bad = f;
                    let other_program = if f[side + 6] == t22() { token_program() } else { t22() };
                    bad[side] = if wrong_program_seed { vault_ata(&e.vault, &f[side + 4], &other_program) }
                        else { Pubkey::new_unique() };
                    e.acc.insert(bad[side], e.acc[&f[side]].clone());
                    assert_eq!(e.run(&execute_v2_ix(&bad, &[], &[])), Err(err(VaultError::BadIntent)),
                        "side {side}, wrong program seed {wrong_program_seed}");
                    assert_eq!(amount(&e, &f[6]), 5_000);
                    assert_eq!(amount(&e, &f[7]), 0);
                    assert_eq!(rd_u64(&e.cfg(), C_OPEN_NONCE), 1);
                }
            }
        }
    }

    #[test]
    fn swap_moves_only_the_approved_amount_and_everything_comes_back() {
        let mut e = Env::new();
        let s = Swap::approved(&mut e);
        let m = s.market(&mut e, 700);
        let rent_before = e.lamports(&e.proposer);
        // The route sells 400 of the approved 1,000 and the market pays 700 (the members' minimum was 600).
        e.run(&s.trade(&m, false, 600, 400, 700, R_AUTH)).expect("swap");
        assert_eq!(amount(&e, &s.fixed[VAULT_IN]), 4_600, "400 sold, the unspent 600 back in the vault");
        assert_eq!(amount(&e, &s.fixed[7]), 700, "the whole output is in the vault");
        assert_eq!((amount(&e, &m.pool_in), amount(&e, &m.pool_out)), (400, 9_300));
        assert_eq!((e.lamports(&s.fixed[8]), e.lamports(&s.fixed[9])), (0, 0), "both escrow accounts are closed");
        assert_eq!((e.lamports(&s.fixed[1]), e.lamports(&s.fixed[2])), (0, 0), "proposal and buffer are closed");
        assert!(e.lamports(&e.proposer) > rent_before, "their rent went to the proposer");
        assert_eq!((0..3).map(|i| rd_u32(&e.cfg(), C_SLOT_EPOCH + 4 * i)).collect::<Vec<_>>(), vec![1, 1, 0], "the two keys that signed were replaced when they signed; the swap changes none");
        assert_eq!(rd_u64(&e.cfg(), C_OPEN_NONCE), 0);
    }

    #[test]
    fn swap_reverts_when_the_route_pays_less_than_the_minimum() {
        let mut e = Env::new();
        let s = Swap::approved(&mut e);
        let m = s.market(&mut e, 1_000);
        assert_eq!(e.run(&s.trade(&m, false, 600, 1_000, 599, R_AUTH)), Err(err(VaultError::SlippageExceeded)), "one below the members' minimum");
        assert_eq!(e.run(&s.trade(&m, false, 700, 1_000, 650, R_AUTH)), Err(err(VaultError::SlippageExceeded)), "below the executor's own tighter minimum");
        assert_eq!(e.run(&s.trade(&m, false, 600, 1_000, 1_001, R_AUTH)), Err(InstructionError::Custom(1)), "the market's allowance is a hard cap (Token: insufficient funds)");
        e.run(&s.trade(&m, false, 600, 1_000, 600, R_AUTH)).expect("exactly the minimum is enough");
        assert_eq!((amount(&e, &s.fixed[VAULT_IN]), amount(&e, &s.fixed[7])), (4_000, 600));
    }

    #[test]
    fn swap_route_may_call_only_the_approved_routers() {
        let mut e = Env::new();
        let s = Swap::approved(&mut e);
        let m = s.market(&mut e, 700);
        let ix = s.route_ix(&m, false, 600, &[(R_SYSTEM, &[R_AUTH, R_OWNER], [&[2u8, 0, 0, 0][..], &1u64.to_le_bytes()].concat())]);
        assert_eq!(e.run(&ix), Err(err(VaultError::NotAllowlisted)), "the System program is not one of this intent's routers");
    }

    /// reviewer S4. The market's owner signs the outer transaction (as a relay or fee payer does) but has given the swap
    /// authority no allowance. A route step that needs the owner's signature must fail: no outer signature reaches
    /// the route. Before the fix this swap went through, so any route could spend from whoever paid the fee.
    #[test]
    fn swap_route_gets_no_signature_from_whoever_signed_the_transaction() {
        let mut e = Env::new();
        let s = Swap::approved(&mut e);
        let m = s.market(&mut e, 0);
        assert_eq!(e.run(&s.trade(&m, true, 600, 1_000, 700, R_OWNER)), Err(InstructionError::MissingRequiredSignature));
        assert_eq!(amount(&e, &m.pool_out), 10_000);
    }

    /// reviewer S2, reviewer cancel-Z; owner's decision 1. A cancel that lands before a member's approval leaves that
    /// member's signature public and never counted. Anyone can show it to the program, and the seat moves to the
    /// next key the member named in it, so the program never takes a second message under that one-time key.
    #[test]
    fn a_signature_that_never_landed_retires_its_key() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        let payload = transfer_payload(&e, dest, SOL);
        e.propose(ix::PROPOSE_EXEC, 1, &payload).unwrap();
        let in_flight = e.approve_ix(1, 1, master(1, 0)); // member 2 signed message A; the signature has left the device
        let msg_a = approve_message(&crate::ID, &e.config.to_bytes(), &e.vault.to_bytes(), e.get(&e.pdas(1).0).data(), 1, &leaf(1, 1));
        let sig_a = in_flight.data[34..].to_vec();
        // While the proposal is open the signature is an approval and nothing else: a third party who sees it on
        // its way cannot turn it into a mere key change.
        assert_eq!(e.run(&e.retire_ix(1, &sig_a, &msg_a)), Err(err(VaultError::ProposalOpen)));
        e.now(T0 + COUNT0_CANCEL_MIN_AGE_SECS);
        e.run(&e.cancel_ix(1, Some(e.proposer))).expect("cancel with no approval landed");
        assert_eq!(e.run(&in_flight), Err(err(VaultError::InvalidAccountOwner)), "the approval finds the proposal account closed");
        assert_eq!((key_at(&e.cfg(), C_LEAVES + 32), rd_u32(&e.cfg(), C_SLOT_EPOCH + 4)), (&leaf(1, 0), 0), "signed, public, not yet replaced");

        // What Retire refuses: another seat, changed bytes, another vault's or an older layout's message.
        assert_eq!(e.run(&e.retire_ix(0, &sig_a, &msg_a)), Err(err(VaultError::NotAnApproval)), "member 2's signature on member 1's seat");
        assert_eq!(e.run(&e.retire_ix(5, &sig_a, &msg_a)), Err(err(VaultError::BadSlot)));
        let mut other_key = msg_a;
        other_key[133..165].copy_from_slice(&[0xAB; 32]);
        assert_eq!(e.run(&e.retire_ix(1, &sig_a, &other_key)), Err(err(VaultError::BadSignature)), "a next link the member did not sign");
        assert_eq!(e.run(&e.retire_ix(1, &wots::w16::sign(&master(1, 0), &other_key), &other_key)), Err(err(VaultError::BadSignature)), "nor one they did sign, if it is not the committed one");
        for at in [0usize, 28, 60, 92, 209, 210] {
            let mut m = msg_a;
            m[at] ^= 1;
            let sig = wots::w16::sign(&master(1, 0), &m); // even with the member's own signature over it
            assert_eq!(e.run(&e.retire_ix(1, &sig, &m)), Err(err(VaultError::NotAnApproval)), "byte {at}");
        }
        assert_eq!(e.run(&e.retire_ix(1, &sig_a[1..], &msg_a)), Err(err(VaultError::MalformedData)));

        let rent = e.lamports(&e.config);
        e.run(&e.retire_ix(1, &sig_a, &msg_a)).expect("anyone retires the signed key");
        let c = e.cfg();
        assert_eq!((key_at(&c, C_LEAVES + 32), rd_u32(&c, C_SLOT_EPOCH + 4)), (&leaf(1, 1), 1), "the seat carries the key the member named");
        assert_eq!((key_at(&c, C_LEAVES), key_at(&c, C_LEAVES + 64), rd_u64(&c, C_OPEN_NONCE), e.lamports(&e.config)), (&leaf(0, 0), &leaf(2, 0), 0, rent), "nothing else changed");
        assert_eq!(e.run(&e.retire_ix(1, &sig_a, &msg_a)), Err(err(VaultError::BadSignature)), "once");

        // A second message under the old key is refused; the member's next key works.
        e.propose(ix::PROPOSE_EXEC, 2, &payload).unwrap();
        assert_eq!(e.run(&e.approve_ix(2, 1, master(1, 0))), Err(err(VaultError::BadSignature)), "the old key signs nothing more");
        e.approve(2, 1).expect("the next key");
        e.approve(2, 0).unwrap();
        e.run(&e.execute_ix(2, &transfer_keys(&e, dest))).expect("and the vault goes on working");
    }

    // ---------------- decision 3 (audit C5): every listed device is lost ----------------

    /// A settings change that keeps members, threshold and programs and lists `device` as the only proposer.
    fn relist(e: &Env, device: &Pubkey) -> Vec<u8> {
        let c = e.cfg();
        let mut p = vec![1u8, c[C_THRESHOLD], 0, 0];
        p.extend_from_slice(&c[C_TIME_LOCK..C_TIME_LOCK + 4]);
        p.extend_from_slice(&[c[C_FLAGS], 1]);
        p.extend_from_slice(device.as_ref());
        p.push(c[C_ALLOWLIST_COUNT]);
        p.extend_from_slice(&c[C_ALLOWLIST..C_ALLOWLIST + 32 * c[C_ALLOWLIST_COUNT] as usize]);
        p
    }
    fn funded(e: &mut Env) -> Pubkey {
        let k = Pubkey::new_unique();
        e.acc.insert(k, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        k
    }

    #[test]
    fn a_member_opens_a_settings_change_when_every_listed_device_is_lost() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        // The vault's one listed device is gone. A member's new device is not listed and opens nothing the usual way.
        let device = funded(&mut e);
        let change = relist(&e, &device);
        for kind in [ix::PROPOSE_EXEC, ix::PROPOSE_CONFIG, ix::PROPOSE_INTENT] {
            let mut usual = e.propose_ix(kind, 1, T0 + 86_400, change.len(), &change, true);
            usual.accounts[0] = AccountMeta::new(device, true);
            assert_eq!(e.run(&usual), Err(err(VaultError::NotProposer)), "instruction {kind}");
        }
        // With member 2's one-time signature over this very change, the same device opens it, and the signature counts.
        e.run(&e.member_open_ix(device, KIND_CONFIG, 1, T0 + 86_400, &change, 1, master(1, 0))).expect("a member opens the change");
        let (pp, b) = e.pdas(1);
        let p = e.get(&pp).data().to_vec();
        assert_eq!((p[P_KIND], p[P_STATUS], p[P_COUNT], p[P_BITMAP]), (KIND_CONFIG, STATUS_ACTIVE, 1, 0b010));
        assert_eq!(key_at(&p, P_PROPOSER), &device.to_bytes(), "the rent goes back to whoever paid it");
        let c = e.cfg();
        assert_eq!((rd_u64(&c, C_OPEN_NONCE), key_at(&c, C_LEAVES + 32), rd_u32(&c, C_SLOT_EPOCH + 4)), (1, &leaf(1, 1), 1), "the key that signed is replaced");
        assert_eq!(e.approve(1, 1), Err(err(VaultError::AlreadyApproved)), "one member is still one approval");
        // It is a proposal like any other from here: it needs the vault's threshold.
        let exec = Instruction::new_with_bytes(pid(), &[&[ix::EXECUTE_CONFIG][..], &1u64.to_le_bytes()].concat(), vec![
            AccountMeta::new(e.config, false), AccountMeta::new(pp, false), AccountMeta::new(b, false), AccountMeta::new(device, false),
        ]);
        assert_eq!(e.run(&exec), Err(err(VaultError::BelowThreshold)));
        e.approve(1, 0).unwrap();
        e.run(&exec).expect("execute the change");
        let c = e.cfg();
        assert_eq!((c[C_PROPOSER_COUNT], key_at(&c, C_PROPOSERS)), (1, &device.to_bytes()));
        e.proposer = device;
        e.propose(ix::PROPOSE_EXEC, 2, &transfer_payload(&e, Pubkey::new_unique(), SOL)).expect("the vault has a listed device again");
    }

    #[test]
    fn a_member_opened_change_takes_that_members_signature_over_exactly_that_change() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let device = funded(&mut e);
        let (until, change) = (T0 + 86_400, relist(&e, &device));
        let good = e.member_open_ix(device, KIND_CONFIG, 1, until, &change, 1, master(1, 0));

        assert_eq!(e.run(&e.member_open_ix(device, KIND_CONFIG, 1, until, &change, 1, master(0, 0))), Err(err(VaultError::BadSignature)), "another member's key on this seat");
        assert_eq!(e.run(&e.member_open_ix(device, KIND_CONFIG, 1, until, &change, 5, master(1, 0))), Err(err(VaultError::BadSlot)), "a seat nobody holds");
        let mut other_change = good.clone();
        let n = other_change.data.len();
        other_change.data[n - 40] ^= 1; // lists another device than the member signed for
        assert_eq!(e.run(&other_change), Err(err(VaultError::BadSignature)));
        let mut longer = good.clone();
        longer.data[1 + 33 + WOTS_SIG_LEN + 8..][..8].copy_from_slice(&(until + 1).to_le_bytes());
        assert_eq!(e.run(&longer), Err(err(VaultError::BadSignature)), "a later expiry than the member signed for");
        // Only a settings change: a payment the member signed as a payment is not opened here.
        let pay = exec_payload(&[(e.vault, 3), (Pubkey::new_unique(), 1), (system_program::id(), 0)], &[(2, vec![0, 1], sol_transfer(SOL))]);
        assert_eq!(e.run(&e.member_open_ix(device, KIND_EXEC, 1, until, &pay, 1, master(1, 0))), Err(err(VaultError::TrailingBytes)), "its bytes are read as a settings change, and are none");
        // The whole change comes in this one instruction; a signature alone, or an upload to be finished later, is refused.
        let mut upload = good.clone();
        upload.data[1 + 33 + WOTS_SIG_LEN + 20] = 0;
        assert_eq!(e.run(&upload), Err(err(VaultError::NotFinalized)));
        let mut short = good.clone();
        short.data.truncate(1 + 33 + WOTS_SIG_LEN - 1);
        assert_eq!(e.run(&short), Err(err(VaultError::MalformedData)));
        // One proposal at a time, as for a listed device.
        e.propose(ix::PROPOSE_EXEC, 1, &pay).unwrap();
        assert_eq!(e.run(&good), Err(err(VaultError::ProposalOpen)));
        assert_eq!(e.run(&e.member_open_ix(device, KIND_CONFIG, 2, until, &change, 1, master(1, 0))), Err(err(VaultError::ProposalOpen)));
    }

    /// A member's opening of a settings change is on its way. Whoever sees it cannot show its signature to Retire first:
    /// that would use up the member's key and make the opening fail, as often as the member tried (review 2026-11-14).
    /// The signature names no proposal number, so it stays an opening whatever the vault's next number becomes, and
    /// it is refused here for as long as it can still open. From the moment its end time no longer leaves room for
    /// the time lock and the window to carry the change out, it can never open, and its key is retired as any other
    /// that signed and never counted.
    #[test]
    fn a_member_opening_on_its_way_cannot_be_retired_first() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let device = funded(&mut e);
        let change = relist(&e, &device);
        let until = T0 + 86_400;
        let open = e.member_open_ix(device, KIND_CONFIG, 1, until, &change, 1, master(1, 0));
        let msg = e.opening_msg(KIND_CONFIG, 1, until, &change, 1);
        assert_eq!(rd_u64(&msg, 124), OPENING, "what the member signs names no proposal number: the mark of an opening, and the vault's count of settings changes (0 here)");
        let sig = open.data[34..34 + WOTS_SIG_LEN].to_vec();
        let seat = e.cfg()[C_LEAVES + 32..C_LEAVES + 64].to_vec();
        assert_eq!(e.run(&e.retire_ix(1, &sig, &msg)), Err(err(VaultError::StillCounts)), "no proposal open");
        assert_eq!(&e.cfg()[C_LEAVES + 32..C_LEAVES + 64], &seat[..], "the seat has not moved");
        // A listed device takes the number first. The member's opening is still an opening: it is not retired, with
        // or without a look at the open proposal, and it lands in that proposal's place under the number after it.
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        let thief = e.proposer;
        assert_eq!(e.run(&open), Err(err(VaultError::ProposalOpen)), "the transaction the member sent has lost its number");
        let (p1, _) = e.pdas(1);
        let mut shown = e.retire_ix(1, &sig, &msg);
        shown.accounts.push(AccountMeta::new_readonly(p1, false));
        for ix in [e.retire_ix(1, &sig, &msg), shown] {
            assert_eq!(e.run(&ix), Err(err(VaultError::StillCounts)), "a proposal open that nobody approved");
        }
        let replace = e.member_replace_ix(device, 2, until, &change, 1, master(1, 0), 1, thief);
        assert_eq!(&replace.data[34..34 + WOTS_SIG_LEN], &sig[..], "the very same signature, sent again");
        e.run(&replace).expect("so the opening lands");
        assert_eq!(rd_u64(&e.cfg(), C_OPEN_NONCE), 2);
        assert_ne!(&e.cfg()[C_LEAVES + 32..C_LEAVES + 64], &seat[..], "and the seat moved with it");
        assert_eq!(e.run(&e.retire_ix(1, &sig, &msg)), Err(err(VaultError::StillCounts)), "counted, it is still no key change (and the seat it would move has moved on)");
        // It counts once. The listed device cancels the member's change an hour after its approval, and the slot is
        // free again: the same opening, sent with the accounts of the next number, opens nothing, because the seat
        // carries the next key now. (The settings have not changed, and its end time is hours away.)
        e.now(T0 + CANCEL_DELAY_SECS + 1);
        let mut cancel = e.cancel_ix(2, Some(thief));
        cancel.accounts[3] = AccountMeta::new(device, false);
        e.run(&cancel).expect("a listed device cancels the approved change after the hour");
        let mut replay = e.member_open_ix(device, KIND_CONFIG, 3, until, &change, 1, master(1, 1));
        replay.data[1..34 + WOTS_SIG_LEN].copy_from_slice(&replace.data[1..34 + WOTS_SIG_LEN]);
        assert_eq!(e.run(&replay), Err(err(VaultError::BadSignature)), "an opening that has counted never counts again");
        assert_eq!(rd_u64(&e.cfg(), C_OPEN_NONCE), 0);

        // The last moment an opening can open, and the first at which it cannot. Time lock 600 s: the end time must
        // leave 600 s and the hour to carry the change out.
        let mut e = Env::new();
        e.create(2, 3, 600, &[system_program::id()]);
        let device = funded(&mut e);
        let change = relist(&e, &device);
        let last = until - 600 - MIN_EXEC_WINDOW_SECS;
        let late = e.member_open_ix(device, KIND_CONFIG, 1, until, &change, 1, master(1, 0));
        let msg = e.opening_msg(KIND_CONFIG, 1, until, &change, 1);
        let sig = late.data[34..34 + WOTS_SIG_LEN].to_vec();
        e.now(last);
        assert_eq!(e.run(&e.retire_ix(1, &sig, &msg)), Err(err(VaultError::StillCounts)), "it can open in this very second");
        e.now(last + 1);
        assert_eq!(e.run(&late), Err(err(VaultError::BadValidity)), "one second on the opening is too late for good");
        e.run(&e.retire_ix(1, &sig, &msg)).expect("so its key is retired");
        assert_eq!(key_at(&e.cfg(), C_LEAVES + 32), &leaf(1, 1));
        // And at that last moment it does open.
        let mut e = Env::new();
        e.create(2, 3, 600, &[system_program::id()]);
        let device = funded(&mut e);
        let change = relist(&e, &device);
        let in_time = e.member_open_ix(device, KIND_CONFIG, 1, until, &change, 1, master(1, 0));
        e.now(last);
        e.run(&in_time).expect("the opening lands at the last moment the retire rule protects");
    }

    /// reviewer, review round 3: a stolen listed device watches for the member's opening and, in front of it, cancels
    /// its own proposal (once that is 120 s old) and opens another, so the vault's next number moves. A signature that
    /// named the number was then good for nothing, and the thief retired it: one key lost per try, the lost-devices
    /// path shut. Now the opening names no number: the thief cannot retire it, cannot cancel the proposal it has just
    /// opened for 120 s, and the member sends the same signature again, in that proposal's place.
    #[test]
    fn a_stolen_listed_device_that_moves_the_number_does_not_stop_a_members_opening() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let device = funded(&mut e);
        let change = relist(&e, &device);
        let until = T0 + 86_400;
        let thief = e.proposer;
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        e.propose(ix::PROPOSE_EXEC, 1, &pay).unwrap(); // the thief holds the slot
        e.now(T0 + COUNT0_CANCEL_MIN_AGE_SECS);
        // The member signs once, and sends: in place of #1, as #2.
        let first = e.member_replace_ix(device, 2, until, &change, 1, master(1, 0), 1, thief);
        let sig = first.data[34..34 + WOTS_SIG_LEN].to_vec();
        let msg = e.opening_msg(KIND_CONFIG, 2, until, &change, 1);
        let seat = e.cfg()[C_LEAVES + 32..C_LEAVES + 64].to_vec();
        // In front of it: cancel #1, open #2, and try to retire the member's signature.
        e.run(&e.cancel_ix(1, Some(thief))).expect("the thief cancels its own proposal");
        e.propose(ix::PROPOSE_EXEC, 2, &pay).expect("and takes the next number");
        let (p2, _) = e.pdas(2);
        let mut shown = e.retire_ix(1, &sig, &msg);
        shown.accounts.push(AccountMeta::new_readonly(p2, false));
        for ix in [e.retire_ix(1, &sig, &msg), shown] {
            assert_eq!(e.run(&ix), Err(err(VaultError::StillCounts)), "the member's key is not used up");
        }
        assert!(e.run(&first).is_err(), "the member's first transaction fails: its accounts are of a number that is gone");
        assert_eq!(&e.cfg()[C_LEAVES + 32..C_LEAVES + 64], &seat[..], "and nothing of the member's has moved");
        // The thief cannot move the number again for 120 s.
        assert_eq!(e.run(&e.cancel_ix(2, Some(thief))), Err(err(VaultError::CancelTooEarly)));
        // The member's device sends the SAME signature again, with the accounts of the vault as it is now.
        let again = e.member_replace_ix(device, 3, until, &change, 1, master(1, 0), 2, thief);
        assert_eq!(&again.data[34..34 + WOTS_SIG_LEN], &sig[..], "no second signature was made");
        e.run(&again).expect("the member's change takes the slot");
        let (p3, _) = e.pdas(3);
        let c = e.cfg();
        assert_eq!((rd_u64(&c, C_OPEN_NONCE), rd_u64(&c, C_LAST_NONCE), key_at(&c, C_LEAVES + 32), rd_u32(&c, C_SLOT_EPOCH + 4)), (3, 3, &leaf(1, 1), 1));
        let p = e.get(&p3).data().to_vec();
        assert_eq!((p[P_KIND], p[P_COUNT], p[P_BITMAP]), (KIND_CONFIG, 1, 0b010));
        // It holds the slot against the thief: an approved proposal is cancelled only an hour after its last approval.
        e.now(T0 + 2 * COUNT0_CANCEL_MIN_AGE_SECS + 1);
        assert_eq!(e.run(&e.cancel_ix(3, Some(thief))), Err(err(VaultError::WrongRentRecipient)), "the rent is the member's device's, not the thief's");
        let mut c3 = e.cancel_ix(3, Some(thief));
        c3.accounts[3] = AccountMeta::new(device, false);
        assert_eq!(e.run(&c3), Err(err(VaultError::CancelTooEarly)));
        // And the signature that counted is spent: it opens nothing a second time.
        e.approve(3, 0).unwrap();
        let (_, b3) = e.pdas(3);
        e.run(&Instruction::new_with_bytes(pid(), &[&[ix::EXECUTE_CONFIG][..], &3u64.to_le_bytes()].concat(), vec![
            AccountMeta::new(e.config, false), AccountMeta::new(p3, false), AccountMeta::new(b3, false), AccountMeta::new(device, false),
        ])).expect("the members' change is carried out");
        let mut replay = e.member_open_ix(device, KIND_CONFIG, 4, until, &change, 1, master(1, 1)); // the accounts and the number of the vault as it is now
        replay.data[1..34 + WOTS_SIG_LEN].copy_from_slice(&again.data[1..34 + WOTS_SIG_LEN]); // the seat, the link and the signature that counted
        assert_eq!(e.run(&replay), Err(err(VaultError::BadSignature)), "the seat has moved on: the same signature opens nothing again");
    }

    /// An opening is never an approval, and an approval is never an opening, also when a listed device opens the
    /// very change the member signed to open, with the same end time.
    #[test]
    fn an_opening_and_an_approval_are_never_taken_for_each_other() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let device = funded(&mut e);
        let change = relist(&e, &device);
        let until = T0 + 86_400;
        let opening = e.member_open_ix(device, KIND_CONFIG, 1, until, &change, 1, master(1, 0));
        let ix = e.propose_ix(ix::PROPOSE_CONFIG, 1, until, change.len(), &change, true);
        e.run(&ix).expect("a listed device opens the same change, as #1");
        let (p1, _) = e.pdas(1);
        // The member's opening signature, sent as a plain approval of #1.
        let as_approval = Instruction::new_with_bytes(pid(), &[&[ix::APPROVE][..], &opening.data[1..34 + WOTS_SIG_LEN]].concat(), vec![AccountMeta::new(e.config, false), AccountMeta::new(p1, false)]);
        assert_eq!(e.run(&as_approval), Err(err(VaultError::BadSignature)));
        // A plain approval of #1 by that member, sent as the opening of the same change in #1's place.
        let approval = e.approve_ix(1, 1, master(1, 0));
        let mut as_opening = e.member_replace_ix(device, 2, until, &change, 1, master(1, 0), 1, e.proposer);
        as_opening.data[1..34 + WOTS_SIG_LEN].copy_from_slice(&approval.data[1..]);
        assert_eq!(e.run(&as_opening), Err(err(VaultError::BadSignature)));
        assert_eq!((rd_u64(&e.cfg(), C_OPEN_NONCE), e.get(&p1).data()[P_COUNT]), (1, 0), "nothing was replaced or counted");
        e.run(&approval).expect("and the approval is an approval");
    }

    /// An opening counts once, ever. It carries the vault's count of settings changes, which only goes up, and only
    /// a settings change puts a seat on another link than the next of its own chain: so also if the members put the
    /// seat back on the very link it carried when the opening was signed (open issue 16: the program cannot know
    /// which links a seat carried before), the opening that was published then opens nothing again (review round 8:
    /// with a bare "no number" it did, until its end time).
    #[test]
    fn an_opening_never_counts_twice_even_if_its_seat_is_put_back_on_the_same_link() {
        let mut e = Env::new();
        e.create(2, 4, 0, &[system_program::id()]);
        let device = funded(&mut e);
        let listed = e.proposer;
        let change = relist(&e, &listed); // it leaves the settings as they are, so it can be carried out and opened again
        let until = T0 + 86_400;
        let opening = e.member_open_ix(device, KIND_CONFIG, 1, until, &change, 3, master(3, 0));
        let msg = e.opening_msg(KIND_CONFIG, 1, until, &change, 3);
        let sig = opening.data[34..34 + WOTS_SIG_LEN].to_vec();
        let carry_out = |e: &mut Env, n: u64, rent_to: Pubkey| {
            let (pp, b) = e.pdas(n);
            e.run(&Instruction::new_with_bytes(pid(), &[&[ix::EXECUTE_CONFIG][..], &n.to_le_bytes()].concat(), vec![
                AccountMeta::new(e.config, false), AccountMeta::new(pp, false), AccountMeta::new(b, false), AccountMeta::new(rent_to, false),
            ])).expect("execute the settings change");
        };
        e.run(&opening).expect("member 4 opens the change, and it counts");
        e.approve(1, 0).unwrap();
        carry_out(&mut e, 1, device);
        assert_eq!((key_at(&e.cfg(), C_LEAVES + 96), rd_u32(&e.cfg(), C_SLOT_EPOCH + 12)), (&leaf(3, 1), 1));
        // The members take member 4 out and, in a second change, seat them again on the link they started on.
        let settings = |e: &Env, remove: u8, add: Option<[u8; 32]>| {
            let c = e.cfg();
            let mut p = vec![1u8, c[C_THRESHOLD], remove, if add.is_some() { 0b1000 } else { 0 }];
            if let Some(l) = add {
                p.extend_from_slice(&l);
                p.push(SCHEME_WOTS_K256_W16);
            }
            p.extend_from_slice(&c[C_TIME_LOCK..C_TIME_LOCK + 4]);
            p.extend_from_slice(&[c[C_FLAGS], 1]);
            p.extend_from_slice(listed.as_ref());
            p.push(c[C_ALLOWLIST_COUNT]);
            p.extend_from_slice(&c[C_ALLOWLIST..C_ALLOWLIST + 32 * c[C_ALLOWLIST_COUNT] as usize]);
            p
        };
        for (n, payload) in [(2u64, settings(&e, 0b1000, None)), (3, settings(&e, 0, Some(leaf(3, 0))))] {
            e.propose(ix::PROPOSE_CONFIG, n, &payload).unwrap();
            e.approve(n, 0).unwrap();
            e.approve(n, 1).unwrap();
            carry_out(&mut e, n, listed);
        }
        let c = e.cfg();
        assert_eq!((c[C_MEMBER_MASK], key_at(&c, C_LEAVES + 96), rd_u32(&c, C_SETTINGS_EPOCH)), (0b1111, &leaf(3, 0), 3), "the seat is on the same link again; the vault's count of settings changes has moved on");
        // Anyone sends the published opening again, with the accounts of the vault's next number. Its end time has not passed.
        let mut replay = e.member_open_ix(device, KIND_CONFIG, 4, until, &change, 3, master(3, 0));
        assert_ne!(&replay.data[34..34 + WOTS_SIG_LEN], &sig[..], "(what the seat would sign to open that change NOW is another message)");
        replay.data[1..34 + WOTS_SIG_LEN].copy_from_slice(&opening.data[1..34 + WOTS_SIG_LEN]);
        assert_eq!(e.run(&replay), Err(err(VaultError::BadSignature)), "the old opening opens nothing a second time");
        assert_eq!(rd_u64(&e.cfg(), C_OPEN_NONCE), 0);
        // What it does show is that this key has signed. It can never open in the vault as it is now, so it is retired at once.
        e.run(&e.retire_ix(3, &sig, &msg)).expect("the key that signed it is retired");
        assert_eq!((key_at(&e.cfg(), C_LEAVES + 96), rd_u32(&e.cfg(), C_SLOT_EPOCH + 12)), (&leaf(3, 1), 3));
    }

    /// An opening is good for the vault's settings as its member saw them, and for nothing after the members have
    /// changed them (review round 9: published and not landed, it could be sent by anyone, up to a day later, into a
    /// vault whose members, listed devices or threshold had changed since, and counted there as its member's
    /// approval; and Retire kept it all that time, so its member could not take it back).
    #[test]
    fn an_opening_is_past_once_the_members_have_changed_the_settings() {
        let mut e = Env::new();
        e.create(2, 4, 0, &[system_program::id()]);
        let device = funded(&mut e);
        let listed = e.proposer;
        let until = T0 + 86_400;
        // Member 4 signs to take member 3 out. A proposal that has an approval holds the slot, so it does not land.
        let c = e.cfg();
        let mut take_out = vec![1u8, c[C_THRESHOLD], 0b0100, 0];
        take_out.extend_from_slice(&c[C_TIME_LOCK..C_TIME_LOCK + 4]);
        take_out.extend_from_slice(&[c[C_FLAGS], 1]);
        take_out.extend_from_slice(listed.as_ref());
        take_out.push(c[C_ALLOWLIST_COUNT]);
        take_out.extend_from_slice(&c[C_ALLOWLIST..C_ALLOWLIST + 32 * c[C_ALLOWLIST_COUNT] as usize]);
        // The others' own settings change: the vault lists another device from now on.
        let other_device = funded(&mut e);
        e.propose(ix::PROPOSE_CONFIG, 1, &relist(&e, &other_device)).unwrap();
        e.approve(1, 0).unwrap();
        let opening = e.member_open_ix(device, KIND_CONFIG, 2, until, &take_out, 3, master(3, 0));
        let msg = e.opening_msg(KIND_CONFIG, 2, until, &take_out, 3);
        let sig = opening.data[34..34 + WOTS_SIG_LEN].to_vec();
        let mut early = e.member_replace_ix(device, 2, until, &take_out, 3, master(3, 0), 1, listed);
        assert_eq!(e.run(&early), Err(err(VaultError::ProposalOpen)), "an approved proposal is not replaced: the opening is public now, and has not landed");
        assert_eq!(e.run(&e.retire_ix(3, &sig, &msg)), Err(err(VaultError::StillCounts)), "while the settings are as it saw them, it can still open: not retired");
        e.approve(1, 1).unwrap();
        let (p1, b1) = e.pdas(1);
        e.run(&Instruction::new_with_bytes(pid(), &[&[ix::EXECUTE_CONFIG][..], &1u64.to_le_bytes()].concat(), vec![
            AccountMeta::new(e.config, false), AccountMeta::new(p1, false), AccountMeta::new(b1, false), AccountMeta::new(listed, false),
        ])).expect("the others' settings change is carried out");
        assert_eq!((rd_u32(&e.cfg(), C_SETTINGS_EPOCH), key_at(&e.cfg(), C_LEAVES + 96)), (1, &leaf(3, 0)), "the vault has counted one settings change; member 4's seat has not moved");
        // Anyone sends the published opening now, with the accounts of the vault's next number. The slot is free, its
        // end time is a day away, member 4's key is the one the seat carries: only the settings have changed.
        early = e.member_open_ix(device, KIND_CONFIG, 2, until, &take_out, 3, master(3, 0));
        assert_ne!(&early.data[34..34 + WOTS_SIG_LEN], &sig[..], "(what member 4 would sign to open that change NOW is another message)");
        early.data[1..34 + WOTS_SIG_LEN].copy_from_slice(&opening.data[1..34 + WOTS_SIG_LEN]);
        assert_eq!(e.run(&early), Err(err(VaultError::BadSignature)), "the opening signed for the old settings opens nothing in the new");
        assert_eq!((rd_u64(&e.cfg(), C_OPEN_NONCE), e.cfg()[C_MEMBER_MASK]), (0, 0b1111));
        // And its member, or anyone, can take it back at once: the key that signed it is retired.
        e.run(&e.retire_ix(3, &sig, &msg)).expect("an opening that is past is retired like any signature that never counted");
        assert_eq!(key_at(&e.cfg(), C_LEAVES + 96), &leaf(3, 1));
    }

    /// No proposal can ever carry a number with the bit that marks an opening.
    #[test]
    fn a_proposal_number_never_carries_the_mark_of_an_opening() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let mut a = e.get(&e.config);
        let mut d = a.data().to_vec();
        wr_u64(&mut d, C_LAST_NONCE, OPENING - 1); // a vault 2^63 proposals old
        a.set_data_from_slice(&d);
        e.acc.insert(e.config, a);
        assert_eq!(e.propose(ix::PROPOSE_EXEC, OPENING, &transfer_payload(&e, Pubkey::new_unique(), SOL)), Err(err(VaultError::StaleNonce)));
    }

    /// Retire keeps its hands off one thing only: a settings opening made for the vault's settings as they are that can
    /// still open. Bytes that carry the mark of an opening and can never open are retired like any signature that never counted.
    #[test]
    fn only_a_settings_opening_for_the_vault_as_it_is_is_kept_from_retire() {
        let mut e = Env::new();
        e.create(2, 5, 0, &[system_program::id()]);
        let device = funded(&mut e);
        let (until, change, pay) = (T0 + 86_400, relist(&e, &device), transfer_payload(&e, Pubkey::new_unique(), SOL));
        let signed = |m: [u8; 32], msg: &[u8; 211]| wots::w16::sign(&m, msg).to_vec();
        // The real thing first, for seat 1.
        let real = e.opening_msg(KIND_CONFIG, 1, until, &change, 0);
        assert_eq!(e.run(&e.retire_ix(0, &signed(master(0, 0), &real), &real)), Err(err(VaultError::StillCounts)));
        // The mark of an opening on a payment: tag 20 opens settings changes only.
        let a_payment = e.stray_msg(KIND_EXEC, OPENING, until, &pay, 1);
        e.run(&e.retire_ix(1, &signed(master(1, 0), &a_payment), &a_payment)).expect("no opening of a payment exists: retired");
        // A settings opening for a count of settings changes the vault does not stand at.
        let another_count = e.stray_msg(KIND_CONFIG, OPENING | 7, until, &change, 2);
        e.run(&e.retire_ix(2, &signed(master(2, 0), &another_count), &another_count)).expect("it can never open: retired");
        // Number 0 without the mark is no opening either (the form this branch had for a day).
        let bare_zero = e.stray_msg(KIND_CONFIG, 0, until, &change, 3);
        e.run(&e.retire_ix(3, &signed(master(3, 0), &bare_zero), &bare_zero)).expect("retired");
        // A settings opening for another time lock than the vault has (the members changed it after it was signed):
        // a proposal opened now carries the vault's time lock, so this signature fits none.
        let mut other_lock = e.stray_msg(KIND_CONFIG, OPENING, until, &change, 4);
        other_lock[205..209].copy_from_slice(&600u32.to_le_bytes());
        e.run(&e.retire_ix(4, &signed(master(4, 0), &other_lock), &other_lock)).expect("it cannot open in this vault: retired");
        let c = e.cfg();
        assert_eq!([0, 1, 2, 3, 4].map(|i| rd_u32(&c, C_SLOT_EPOCH + 4 * i)), [0, 1, 1, 1, 1], "four seats moved on, the real opening's did not");
    }

    /// A signature in the shape of an approval that carries the open proposal's number and is not its approval (a
    /// device signed other terms under that number: no honest path of this program's leads there since an opening
    /// names no number, but the key has signed and must go). Shown the open proposal, the program tells it apart.
    #[test]
    fn a_member_signature_under_the_open_number_that_is_not_its_approval_is_retired() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let device = funded(&mut e);
        let change = relist(&e, &device);
        let msg = e.stray_msg(KIND_CONFIG, 1, T0 + 86_400, &change, 1);
        let sig = wots::w16::sign(&master(1, 0), &msg).to_vec();
        let dest = Pubkey::new_unique();
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, dest, SOL)).unwrap();
        let (pp, _) = e.pdas(1);
        let shown = |e: &Env, slot: usize, sig: &[u8], msg: &[u8], proposal: Pubkey| {
            let mut ix = e.retire_ix(slot, sig, msg);
            ix.accounts.push(AccountMeta::new_readonly(proposal, false));
            ix
        };
        assert_eq!(e.run(&e.retire_ix(1, &sig, &msg)), Err(err(VaultError::ProposalOpen)), "not without a look at the open proposal");
        // The open proposal's own approval stays an approval, with or without that look.
        let in_flight = e.approve_ix(1, 0, master(0, 0));
        let msg_a = approve_message(&crate::ID, &e.config.to_bytes(), &e.vault.to_bytes(), e.get(&pp).data(), 0, &leaf(0, 1));
        assert_eq!(e.run(&shown(&e, 0, &in_flight.data[34..], &msg_a, pp)), Err(err(VaultError::ProposalOpen)));
        // Nor does a look-alike account that this program does not own turn it into a key change.
        let fake = Pubkey::new_unique();
        let mut data = e.get(&pp).data().to_vec();
        data[P_PAYLOAD_HASH] ^= 1;
        let mut look_alike = AccountSharedData::new(SOL, PROPOSAL_SPACE, &Pubkey::new_unique());
        look_alike.set_data_from_slice(&data);
        e.acc.insert(fake, look_alike);
        assert_eq!(e.run(&shown(&e, 0, &in_flight.data[34..], &msg_a, fake)), Err(err(VaultError::InvalidAccountOwner)));

        e.run(&shown(&e, 1, &sig, &msg, pp)).expect("the lost signature retires its key");
        let c = e.cfg();
        assert_eq!((key_at(&c, C_LEAVES + 32), rd_u32(&c, C_SLOT_EPOCH + 4), rd_u64(&c, C_OPEN_NONCE)), (&leaf(1, 1), 1, 1));
        assert_eq!(e.get(&pp).data()[P_COUNT], 0, "the open proposal is untouched");
        e.approve(1, 1).expect("member 2 approves the open proposal with their next key");
        e.run(&in_flight).expect("member 1's approval lands as an approval");
        e.run(&e.execute_ix(1, &transfer_keys(&e, dest))).unwrap();
    }

    /// Opening as a member = ProposeConfig + Approve in one instruction. The approval's share depends on the message
    /// (see approve_compute_units_follow_the_checksum), so the limit is judged at its worst case.
    #[test]
    fn member_open_compute_units() {
        // One vault and one change for both measurements: the approval's cost depends on the message signed.
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let change = relist(&e, &e.proposer);
        let (pp, b) = e.pdas(1);
        let mut cu = |by_member: bool| {
            let ix = if by_member {
                e.member_open_ix(e.proposer, KIND_CONFIG, 1, T0 + 86_400, &change, 0, master(0, 0))
            } else {
                e.run(&e.propose_ix(ix::PROPOSE_CONFIG, 1, T0 + 86_400, change.len(), &change, true)).unwrap();
                e.approve_ix(1, 0, master(0, 0))
            };
            let keys = if by_member { vec![e.proposer, e.config, pp, b, system_program::id()] } else { vec![e.config, pp] };
            let r = e.m.process_instruction(&ix, &to_accounts(&keys.iter().map(|k| (*k, e.get(k))).collect::<Vec<_>>())); // not stored
            trace_cu(&ix, &r);
            assert!(matches!(r.program_result, mollusk_svm::result::ProgramResult::Success));
            (r.compute_units_consumed, ix.data.len())
        };
        let ((both, bytes), (approve, _)) = (cu(true), cu(false));
        println!("member-opened change: {both} CU, of which the approval {approve}; worst case {} CU; {bytes} B of instruction data", both - approve + APPROVE_WORST);
        assert!(both - approve + APPROVE_WORST < 300_000); // what the site asks for a transaction that carries a one-time signature (lib/use-v4-vault SIGNED_CU)
    }

    #[test]
    fn retire_compute_units() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let msg = approve_message(&crate::ID, &e.config.to_bytes(), &e.vault.to_bytes(), &{ let mut p = [0u8; PROPOSAL_SPACE]; wr_u64(&mut p, P_NONCE, 9); p }, 0, &leaf(0, 1));
        let ix = e.retire_ix(0, &wots::w16::sign(&master(0, 0), &msg), &msg);
        let r = e.m.process_instruction(&ix, &to_accounts(&vec![(e.config, e.get(&e.config))]));
        trace_cu(&ix, &r);
        assert!(matches!(r.program_result, mollusk_svm::result::ProgramResult::Success), "a signature for a proposal that never reached the chain");
        println!("retire CU: {} at {} steps ({} B of instruction data)", r.compute_units_consumed, wots::w16::verify_steps(&msg), ix.data.len());
        assert!(r.compute_units_consumed < 300_000);
    }

    // ---------------- security review 2026-11-14, fix B: a stolen listed device keeps the one slot taken ----------------

    /// A listed device is a plain ed25519 key. Stolen, it could hold a vault with no other listed device for good:
    /// cancel its own unapproved proposal and open the next one in the same transaction, again and again. A member
    /// cannot cancel, and a member's own open found the slot taken every time. Now the device cancels only a proposal
    /// that is 120 s old, so the vault's next number holds still that long, and a member's open takes the place of
    /// a proposal nobody approved.
    #[test]
    fn a_member_open_replaces_an_unapproved_proposal_so_a_stolen_device_cannot_hold_the_slot() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let thief = e.proposer; // the vault's one listed device, in the wrong hands
        let junk = transfer_payload(&e, Pubkey::new_unique(), SOL);
        e.propose(ix::PROPOSE_EXEC, 1, &junk).unwrap();
        // The thief's turn: cancel N, open N+1. Between two turns it now waits 120 s.
        assert_eq!(e.run(&e.cancel_ix(1, Some(thief))), Err(err(VaultError::CancelTooEarly)));
        e.now(T0 + COUNT0_CANCEL_MIN_AGE_SECS);
        e.run(&e.cancel_ix(1, Some(thief))).unwrap();
        e.propose(ix::PROPOSE_EXEC, 2, &junk).unwrap();
        assert_eq!(e.run(&e.cancel_ix(2, Some(thief))), Err(err(VaultError::CancelTooEarly)), "3 stays the vault's next number for 120 s");

        // A member's new device, not listed, opens the change that lists it instead of the stolen one.
        let device = funded(&mut e);
        let (until, change) = (T0 + 86_400, relist(&e, &device));
        assert_eq!(e.run(&e.member_open_ix(device, KIND_CONFIG, 3, until, &change, 1, master(1, 0))), Err(err(VaultError::ProposalOpen)), "not without the open proposal's accounts");
        let ((old_p, old_b), (pp, b)) = (e.pdas(2), e.pdas(3));
        let (rent, thief_before, device_before) = (e.lamports(&old_p) + e.lamports(&old_b), e.lamports(&thief), e.lamports(&device));
        let steps = wots::w16::verify_steps(&e.opening_msg(KIND_CONFIG, 3, until, &change, 1)) as u64;
        e.run(&e.member_replace_ix(device, 3, until, &change, 1, master(1, 0), 2, thief)).expect("the member's change takes the slot");
        let worst = e.cu + APPROVE_PER_STEP * (wots::w16::MAX_VERIFY_STEPS as u64 - steps);
        println!("member-opened change that replaces a proposal: {} CU at {steps} steps; worst case {worst} CU", e.cu);
        assert!(worst < 300_000); // the site's budget for it (SIGNED_CU), also when the proposal it replaces is the largest upload a listed device can make
        let (c, p) = (e.cfg(), e.get(&pp).data().to_vec());
        assert_eq!((rd_u64(&c, C_OPEN_NONCE), rd_u64(&c, C_LAST_NONCE)), (3, 3));
        assert_eq!((p[P_KIND], p[P_STATUS], p[P_COUNT], p[P_BITMAP], key_at(&p, P_PROPOSER)), (KIND_CONFIG, STATUS_ACTIVE, 1, 0b010, &device.to_bytes()));
        assert_eq!((key_at(&c, C_LEAVES + 32), rd_u32(&c, C_SLOT_EPOCH + 4)), (&leaf(1, 1), 1), "the key that signed is replaced");
        for k in [old_p, old_b] {
            assert_eq!((e.lamports(&k), e.get(&k).data().len()), (0, 0), "the replaced proposal and its buffer are closed");
        }
        assert_eq!(e.lamports(&thief), thief_before + rent, "their rent goes back to the device that paid it");
        assert_eq!(e.lamports(&device), device_before - e.lamports(&pp) - e.lamports(&b), "the new device pays for the new proposal and nothing else");

        // The thief cannot take the slot back: a proposal a member approved waits out CANCEL_DELAY and is not replaced.
        let mut cancel = e.cancel_ix(3, Some(thief));
        cancel.accounts[3] = AccountMeta::new(device, false);
        assert_eq!(e.run(&cancel), Err(err(VaultError::CancelTooEarly)));
        e.now(T0 + 2 * COUNT0_CANCEL_MIN_AGE_SECS);
        assert_eq!(e.run(&cancel), Err(err(VaultError::CancelTooEarly)), "120 s is for a proposal nobody approved");
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 4, &junk), Err(err(VaultError::ProposalOpen)));
        // The members finish the change, and the stolen device is off the list.
        e.approve(3, 0).unwrap();
        e.run(&Instruction::new_with_bytes(pid(), &[&[ix::EXECUTE_CONFIG][..], &3u64.to_le_bytes()].concat(), vec![
            AccountMeta::new(e.config, false), AccountMeta::new(pp, false), AccountMeta::new(b, false), AccountMeta::new(device, false),
        ])).expect("execute the change");
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 4, &junk), Err(err(VaultError::NotProposer)), "the stolen device opens nothing more");
        e.proposer = device;
        e.propose(ix::PROPOSE_EXEC, 4, &junk).expect("the vault works again");
    }

    /// The device that opened the proposal may be the one that pays for the member's change: one account, named twice.
    /// It pays for the new accounts in full before the old rent comes back (propose.rs says why: paid back first, the
    /// runtime refuses the System program's call with UnbalancedInstruction). And a proposal still being uploaded is
    /// replaced like a finished one, since nobody can have approved it. The upload here is the largest there can be:
    /// its size is the opener's choice, and the compute limit of a member's open has to cover closing it.
    #[test]
    fn a_member_open_replaces_an_upload_of_the_very_device_that_pays() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let payload = transfer_payload(&e, Pubkey::new_unique(), SOL);
        e.run(&e.propose_ix(ix::PROPOSE_EXEC, 1, T0 + 86_400, MAX_PAYLOAD, &payload[..40], false)).expect("an upload, not finished");
        let ((old_p, old_b), (pp, b)) = (e.pdas(1), e.pdas(2));
        let (rent, before) = (e.lamports(&old_p) + e.lamports(&old_b), e.lamports(&e.proposer));
        let change = relist(&e, &e.proposer);
        let steps = wots::w16::verify_steps(&e.opening_msg(KIND_CONFIG, 2, T0 + 86_400, &change, 0)) as u64;
        e.run(&e.member_replace_ix(e.proposer, 2, T0 + 86_400, &change, 0, master(0, 0), 1, e.proposer)).expect("payer and rent recipient are one account");
        let worst = e.cu + APPROVE_PER_STEP * (wots::w16::MAX_VERIFY_STEPS as u64 - steps);
        println!("member-opened change that replaces the largest upload: {} CU at {steps} steps; worst case {worst} CU", e.cu);
        assert!(worst < 300_000); // the site's budget for it (SIGNED_CU), also when the proposal it replaces is the largest upload a listed device can make
        assert_eq!(e.lamports(&e.proposer), before + rent - e.lamports(&pp) - e.lamports(&b), "the old rent came back, the new was paid");
        assert_eq!((rd_u64(&e.cfg(), C_OPEN_NONCE), e.get(&pp).data()[P_COUNT], e.lamports(&old_p), e.lamports(&old_b)), (2, 1, 0, 0));
    }

    /// What a member has approved is not replaced: it leaves the slot by its execute, the delayed cancel or expiry.
    #[test]
    fn a_member_open_does_not_replace_a_proposal_that_has_an_approval() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, dest, SOL)).unwrap();
        e.approve(1, 0).unwrap();
        let device = funded(&mut e);
        let change = relist(&e, &device);
        assert_eq!(e.run(&e.member_replace_ix(device, 2, T0 + 86_400, &change, 1, master(1, 0), 1, e.proposer)), Err(err(VaultError::ProposalOpen)));
        e.approve(1, 2).unwrap();
        e.run(&e.execute_ix(1, &transfer_keys(&e, dest))).expect("the approved proposal goes on to its execute");
    }

    /// The three accounts are the open proposal, its own buffer and the device that paid for them, or nothing is replaced.
    #[test]
    fn a_member_open_replaces_only_the_open_proposal_with_its_own_buffer_and_payer() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        let device = funded(&mut e);
        let change = relist(&e, &device);
        let good = e.member_replace_ix(device, 2, T0 + 86_400, &change, 1, master(1, 0), 1, e.proposer);
        let ((old_p, old_b), (new_p, new_b)) = (e.pdas(1), e.pdas(2));
        // Look-alikes with the real bytes: owned by another program, and (as no account on chain can be) by this one.
        let mut copy = |of: &Pubkey, owner: Pubkey| {
            let (k, mut a) = (Pubkey::new_unique(), AccountSharedData::new(SOL, e.get(of).data().len(), &owner));
            a.set_data_from_slice(e.get(of).data());
            e.acc.insert(k, a);
            k
        };
        let (foreign_p, foreign_b, twin_p, twin_b) = (copy(&old_p, Pubkey::new_unique()), copy(&old_b, Pubkey::new_unique()), copy(&old_p, pid()), copy(&old_b, pid()));
        for (at, k, want, why) in [
            (5, foreign_p, err(VaultError::InvalidAccountOwner), "a proposal this program does not own"),
            (5, new_p, err(VaultError::InvalidAccountOwner), "the proposal that is still to be made"),
            (5, old_b, err(VaultError::InvalidAccountType), "the buffer in the proposal's place"),
            (5, twin_p, err(VaultError::InvalidAccountType), "the proposal's bytes at another address: the buffer names the real one"),
            (5, e.config, InstructionError::AccountBorrowFailed, "the vault's own settings"),
            (6, foreign_b, err(VaultError::InvalidAccountOwner), "a buffer this program does not own"),
            (6, new_b, err(VaultError::InvalidAccountOwner), "the buffer that is still to be made"),
            (6, old_p, err(VaultError::InvalidPda), "the proposal in its buffer's place"),
            (6, twin_b, err(VaultError::InvalidPda), "the buffer's bytes at another address"),
            (7, device, err(VaultError::WrongRentRecipient), "the rent claimed by the device that replaces"),
            (7, Pubkey::new_unique(), err(VaultError::WrongRentRecipient), "the rent sent to a third address"),
        ] {
            let mut ix = good.clone();
            ix.accounts[at] = AccountMeta::new(k, false);
            assert_eq!(e.run(&ix), Err(want), "{why}");
        }
        // The proposal that goes is never the one that comes.
        let mut same = good.clone();
        (same.accounts[2], same.accounts[3]) = (AccountMeta::new(old_p, false), AccountMeta::new(old_b, false));
        assert_eq!(e.run(&same), Err(err(VaultError::InvalidPda)));
        // Five accounts or eight, and the three only on a member's open: a listed device replaces nothing.
        for n in [6, 7] {
            let mut ix = good.clone();
            ix.accounts.truncate(n);
            assert_eq!(e.run(&ix), Err(err(VaultError::MalformedData)), "{n} accounts");
        }
        for kind in [ix::PROPOSE_EXEC, ix::PROPOSE_CONFIG, ix::PROPOSE_INTENT] {
            let mut listed = e.propose_ix(kind, 2, T0 + 86_400, change.len(), &change, true);
            listed.accounts.extend_from_slice(&good.accounts[5..]);
            assert_eq!(e.run(&listed), Err(InstructionError::NotEnoughAccountKeys), "instruction {kind} with the three accounts");
            assert_eq!(e.run(&e.propose_ix(kind, 2, T0 + 86_400, change.len(), &change, true)), Err(err(VaultError::ProposalOpen)), "instruction {kind}");
        }
        e.run(&good).expect("with the right three it goes through");
        assert_eq!(rd_u64(&e.cfg(), C_OPEN_NONCE), 2);
    }

    /// DECISION-3 as of 2026-11-14: a listed device cancels a proposal nobody approved only once it is 120 s old,
    /// finished or still uploading. An outsider never does (short of the upload window or expiry).
    #[test]
    fn a_listed_device_cancels_an_unapproved_proposal_only_once_it_is_two_minutes_old() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let payload = transfer_payload(&e, Pubkey::new_unique(), SOL);
        assert_eq!(COUNT0_CANCEL_MIN_AGE_SECS, 120);
        for (nonce, finished) in [(1u64, true), (2, false)] {
            let t = T0 + 1_000 * nonce as i64;
            e.now(t);
            e.run(&e.propose_ix(ix::PROPOSE_EXEC, nonce, t + 86_400, payload.len(), if finished { &payload[..] } else { &payload[..40] }, finished)).unwrap();
            for age in [0, 1, COUNT0_CANCEL_MIN_AGE_SECS - 1] {
                e.now(t + age);
                assert_eq!(e.run(&e.cancel_ix(nonce, Some(e.proposer))), Err(err(VaultError::CancelTooEarly)), "{age} s old");
            }
            e.now(t + COUNT0_CANCEL_MIN_AGE_SECS);
            assert_eq!(e.run(&e.cancel_ix(nonce, None)), Err(err(VaultError::NotProposer)), "an outsider, at any age short of the windows");
            e.run(&e.cancel_ix(nonce, Some(e.proposer))).expect("120 s old");
            assert_eq!((rd_u64(&e.cfg(), C_OPEN_NONCE), rd_u64(&e.cfg(), C_LAST_NONCE)), (0, nonce));
        }
    }

    /// Without the three accounts a member's open is what it was: it needs a free slot.
    #[test]
    fn a_member_open_with_five_accounts_still_needs_a_free_slot() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        let device = funded(&mut e);
        let change = relist(&e, &device);
        let open = e.member_open_ix(device, KIND_CONFIG, 2, T0 + 86_400, &change, 1, master(1, 0));
        assert_eq!(open.accounts.len(), 5);
        assert_eq!(e.run(&open), Err(err(VaultError::ProposalOpen)));
        e.now(T0 + COUNT0_CANCEL_MIN_AGE_SECS);
        e.run(&e.cancel_ix(1, Some(e.proposer))).unwrap();
        e.run(&open).expect("the slot is free");
        assert_eq!((rd_u64(&e.cfg(), C_OPEN_NONCE), e.get(&e.pdas(2).0).data()[P_COUNT]), (2, 1));
    }

    /// With a free slot the three accounts are not read: any three will do, and so will the accounts of a proposal
    /// that was cancelled while the member's open was on its way (a cancel does not move the vault's next number).
    #[test]
    fn a_member_open_with_a_free_slot_ignores_the_three_accounts() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let device = funded(&mut e);
        let change = relist(&e, &device);
        let mut any = e.member_open_ix(device, KIND_CONFIG, 1, T0 + 86_400, &change, 1, master(1, 0));
        any.accounts.extend([AccountMeta::new(Pubkey::new_unique(), false), AccountMeta::new(e.config, false), AccountMeta::new(e.vault, false)]);
        e.run(&any).expect("a free slot and three accounts that are no proposal at all");
        assert_eq!((rd_u64(&e.cfg(), C_OPEN_NONCE), e.get(&e.pdas(1).0).data()[P_COUNT]), (1, 1));

        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        let device = funded(&mut e);
        let change = relist(&e, &device);
        let on_its_way = e.member_replace_ix(device, 2, T0 + 86_400, &change, 1, master(1, 0), 1, e.proposer);
        e.now(T0 + COUNT0_CANCEL_MIN_AGE_SECS);
        e.run(&e.cancel_ix(1, Some(e.proposer))).unwrap();
        let before = e.lamports(&e.proposer);
        e.run(&on_its_way).expect("the proposal it was to replace is gone, the number it was signed for is not");
        assert_eq!((rd_u64(&e.cfg(), C_OPEN_NONCE), e.get(&e.pdas(2).0).data()[P_COUNT], e.lamports(&e.proposer)), (2, 1, before));
    }

    /// Still one instruction: without a member's valid one-time signature over exactly the new change it fails as a
    /// whole, and the runtime keeps nothing of a failed instruction. The open proposal is as it was.
    #[test]
    fn a_member_open_without_a_valid_signature_replaces_nothing() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let dest = Pubkey::new_unique();
        let payload = transfer_payload(&e, dest, SOL);
        e.propose(ix::PROPOSE_EXEC, 1, &payload).unwrap();
        let device = funded(&mut e);
        let (until, change) = (T0 + 86_400, relist(&e, &device));
        let ((old_p, old_b), before) = (e.pdas(1), (e.cfg(), e.get(&e.pdas(1).0), e.get(&e.pdas(1).1), e.lamports(&e.proposer)));
        let good = e.member_replace_ix(device, 2, until, &change, 1, master(1, 0), 1, e.proposer);
        let bad = Err(err(VaultError::BadSignature));
        assert_eq!(e.run(&e.member_replace_ix(device, 2, until, &change, 1, master(0, 0), 1, e.proposer)), bad, "another member's key on this seat");
        assert_eq!(e.run(&e.member_replace_ix(device, 2, until, &change, 1, master(1, 1), 1, e.proposer)), bad, "a key the seat does not carry yet");
        let mut forged = good.clone();
        forged.data[34..34 + WOTS_SIG_LEN].fill(7);
        assert_eq!(e.run(&forged), bad, "no signature at all");
        let mut other_change = good.clone();
        let n = other_change.data.len();
        other_change.data[n - 40] ^= 1;
        assert_eq!(e.run(&other_change), bad, "the member's signature over another change");
        assert_eq!(e.run(&e.member_replace_ix(device, 2, until, &change, 5, master(1, 0), 1, e.proposer)), Err(err(VaultError::BadSlot)), "a seat nobody holds");
        assert_eq!(e.run(&e.member_replace_ix(device, 3, until, &change, 1, master(1, 0), 1, e.proposer)), Err(err(VaultError::StaleNonce)), "a signature for another number than the vault's next");
        assert_eq!((e.cfg(), e.get(&old_p), e.get(&old_b), e.lamports(&e.proposer)), before, "nothing was replaced");
        e.approve(1, 0).unwrap();
        e.approve(1, 2).unwrap();
        e.run(&e.execute_ix(1, &transfer_keys(&e, dest))).expect("the open proposal is still open, and is executed");
    }

    /// Like a cancel, a replacement can leave a member's approval of the replaced proposal signed and never counted:
    /// it was on its way. Retire takes it, as after a cancel, and the seat moves to its next key.
    #[test]
    fn an_approval_of_a_replaced_proposal_retires_its_key() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        let in_flight = e.approve_ix(1, 0, master(0, 0));
        let msg = approve_message(&crate::ID, &e.config.to_bytes(), &e.vault.to_bytes(), e.get(&e.pdas(1).0).data(), 0, &leaf(0, 1));
        let device = funded(&mut e);
        let change = relist(&e, &device);
        e.run(&e.member_replace_ix(device, 2, T0 + 86_400, &change, 1, master(1, 0), 1, e.proposer)).unwrap();
        assert_eq!(e.run(&in_flight), Err(err(VaultError::InvalidAccountOwner)), "the approval finds its proposal closed");
        e.run(&e.retire_ix(0, &in_flight.data[34..], &msg)).expect("anyone retires the signed key");
        assert_eq!((key_at(&e.cfg(), C_LEAVES), rd_u32(&e.cfg(), C_SLOT_EPOCH)), (&leaf(0, 1), 1));
        e.approve(2, 0).expect("member 1 approves the change with their next key");
        assert_eq!(e.get(&e.pdas(2).0).data()[P_COUNT], 2);
    }

    // ---------------- swap intents version 2 (launch-plan/SWAP-V2.md): native SOL and private sides ----------------

    use crate::intent::{IN_NATIVE, IN_PRIVATE, OUT_NATIVE, OUT_PRIVATE};
    const RESERVE: u64 = rent_floor(165); // rent of a 165-byte token account
    const T_SIG: u8 = 1; // template flags (SWAP-V2.md): 1 signer, 2 writable
    const T_W: u8 = 2;

    fn pool_id() -> Pubkey {
        Pubkey::new_from_array(RINGS_POOL)
    }
    fn native_mint() -> Pubkey {
        Pubkey::new_from_array(NATIVE_MINT)
    }
    /// A wrapped-SOL token account: is_native = Some(rent), lamports = rent + amount.
    fn native_account(owner: &Pubkey, amount: u64) -> AccountSharedData {
        let mut d = vec![0u8; 165];
        d[..32].copy_from_slice(&NATIVE_MINT);
        d[32..64].copy_from_slice(owner.as_ref());
        d[64..72].copy_from_slice(&amount.to_le_bytes());
        d[108] = 1;
        d[109] = 1;
        d[113..121].copy_from_slice(&RESERVE.to_le_bytes());
        let mut a = AccountSharedData::new(RESERVE + amount, 165, &token_program());
        a.set_data_from_slice(&d);
        a
    }
    fn intent_v2(flags: u8, in_mint: &Pubkey, out_mint: &Pubkey, amount_in: u64, min_out: u64, pre: &[u8], dep: &[u8]) -> Vec<u8> {
        intent_v2_progs(flags, in_mint, out_mint, (&TOKEN_PROGRAM, &TOKEN_PROGRAM), &[token_program()], amount_in, min_out, pre, dep)
    }
    /// Version 2 with the side token programs (in, out) and routers chosen.
    #[allow(clippy::too_many_arguments)]
    fn intent_v2_progs(flags: u8, in_mint: &Pubkey, out_mint: &Pubkey, progs: (&[u8; 32], &[u8; 32]), routers: &[Pubkey], amount_in: u64, min_out: u64, pre: &[u8], dep: &[u8]) -> Vec<u8> {
        let mut p = vec![2u8, flags];
        for k in [in_mint.as_ref(), out_mint.as_ref(), &progs.0[..], &progs.1[..]] {
            p.extend_from_slice(k);
        }
        p.extend_from_slice(&amount_in.to_le_bytes());
        p.extend_from_slice(&min_out.to_le_bytes());
        p.push(routers.len() as u8);
        for r in routers {
            p.extend_from_slice(r.as_ref());
        }
        for sec in [pre, dep] {
            if !sec.is_empty() {
                p.extend_from_slice(&(sec.len() as u16).to_le_bytes());
                p.extend_from_slice(sec);
            }
        }
        p
    }
    fn template(keys: &[(Pubkey, u8)], data: &[u8]) -> Vec<u8> {
        let mut t = vec![keys.len() as u8];
        for (k, f) in keys {
            t.extend_from_slice(k.as_ref());
            t.push(*f);
        }
        t.extend_from_slice(&(data.len() as u16).to_le_bytes());
        t.extend_from_slice(data);
        t
    }
    /// The Rings SDK's deposit bytes: SOL 78 B, SPL 79 B (an interface bump after the kind); amount left zero.
    fn deposit_data(native: bool, view_tag: &Pubkey) -> Vec<u8> {
        let mut d = vec![0x0f, 1];
        if native { d.push(0) } else { d.extend([1, 254]) }
        d.extend([1, 0]);
        d.extend_from_slice(view_tag.as_ref());
        d.extend([0x11; 32]); // owner hash (not checkable on chain, see intent.rs)
        d.extend([0; 8]);
        d.push(0);
        d
    }

    /// A 2-of-3 vault (no time lock) that allows System, Token and the Rings pool; the real Token program and the
    /// stand-in pool are loaded. Intent: sell up to 1,000 of the input for at least 600 of the output.
    struct V2 {
        flags: u8,
        in_mint: Pubkey,
        out_mint: Pubkey,
        auth: Pubkey,
        vault_in: Pubkey,
        vault_out: Pubkey,
        escrow_in: Pubkey,
        escrow_out: Pubkey,
        m: Market,
        rings_sol: Pubkey,
        rings_tok_in: Pubkey,
        rings_tok_out: Pubkey,
        pool_auth: Pubkey,
        record: Pubkey,
    }
    impl V2 {
        fn setup(e: &mut Env, flags: u8) -> V2 {
            Self::setup_on(e, flags, |e, _, _| e.create(2, 3, 0, &[system_program::id(), token_program(), pool_id()]))
        }
        /// As `setup`, with the vault created by `create` once the mints are known (the v5 tests make it a v5 vault
        /// whose agent scope names them).
        fn setup_on(e: &mut Env, flags: u8, create: impl FnOnce(&mut Env, &Pubkey, &Pubkey)) -> V2 {
            e.add_token();
            e.add_pool();
            let (inn, outn) = (flags & IN_NATIVE != 0, flags & OUT_NATIVE != 0);
            let in_mint = if inn { native_mint() } else { Pubkey::new_unique() };
            let out_mint = if outn { native_mint() } else { Pubkey::new_unique() };
            create(e, &in_mint, &out_mint);
            e.acc.insert(in_mint, mint_account());
            e.acc.insert(out_mint, mint_account());
            let (auth, _) = Pubkey::find_program_address(&[e.config.as_ref(), &1u64.to_le_bytes(), b"swap"], &pid());
            let (pool_auth, _) = Pubkey::find_program_address(&[b"pool"], &pool_id());
            let u = || Pubkey::new_unique();
            let s = V2 {
                flags, in_mint, out_mint, auth,
                vault_in: if inn { e.vault } else { vault_ata(&e.vault, &in_mint, &token_program()) },
                vault_out: if outn { e.vault } else { vault_ata(&e.vault, &out_mint, &token_program()) },
                escrow_in: u(), escrow_out: u(),
                m: Market { owner: u(), pool_in: u(), pool_out: u() },
                rings_sol: u(), rings_tok_in: u(), rings_tok_out: u(), pool_auth, record: u(),
            };
            let acct = |native: bool, mint: &Pubkey, owner: &Pubkey, amount: u64| if native { native_account(owner, amount) } else { token_account(mint, owner, amount) };
            if !inn {
                e.acc.insert(s.vault_in, token_account(&in_mint, &e.vault, 5_000));
            }
            if !outn {
                e.acc.insert(s.vault_out, token_account(&out_mint, &e.vault, 0));
            }
            e.acc.insert(s.escrow_in, acct(inn, &in_mint, &auth, 0));
            e.acc.insert(s.escrow_out, acct(outn, &out_mint, &auth, 0));
            // The market: takes the input into pool_in, pays from pool_out (10,000) on the swap authority's allowance.
            e.acc.insert(s.m.pool_in, acct(inn, &in_mint, &s.m.owner, 0));
            let mut out = acct(outn, &out_mint, &s.m.owner, 10_000);
            let mut d = out.data().to_vec();
            d[72] = 1;
            d[76..108].copy_from_slice(auth.as_ref());
            d[121..129].copy_from_slice(&1_000u64.to_le_bytes());
            out.set_data_from_slice(&d);
            e.acc.insert(s.m.pool_out, out);
            // The stand-in pool's own accounts.
            e.acc.insert(s.rings_sol, AccountSharedData::new(10 * SOL, 0, &pool_id()));
            e.acc.insert(s.rings_tok_in, token_account(&in_mint, &pool_auth, 10_000));
            e.acc.insert(s.rings_tok_out, token_account(&out_mint, &Pubkey::new_unique(), 0));
            e.acc.insert(s.record, AccountSharedData::new(SOL, 41, &pool_id()));
            s
        }
        fn has(&self, f: u8) -> bool {
            self.flags & f != 0
        }
        /// The pre block: one pinned withdrawal with a stand-in proof supplied by the executor, to the vault's input account.
        /// Returns (exec payload v2, keys for execute).
        fn pre(&self, e: &Env) -> (Vec<u8>, Vec<(Pubkey, bool)>) {
            if !self.has(IN_PRIVATE) {
                return (vec![], vec![]);
            }
            let (data, ranges) = rings_call(1, 1);
            let (keys, ixs) = if self.has(IN_NATIVE) {
                (vec![(e.vault, 3), (self.rings_sol, 1), (pool_id(), 0)], vec![(2u8, vec![0u8, 1, 0], data)])
            } else {
                (vec![(e.vault, 3), (self.rings_tok_in, 1), (self.vault_in, 1), (pool_id(), 0), (token_program(), 0), (self.pool_auth, 0)],
                 vec![(3u8, vec![0u8, 1, 2, 4, 5], data)])
            };
            let p = exec_payload_v2(&keys, &ixs, &ranges, b"sealed plan");
            (p, keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect())
        }
        fn tm_keys(&self, e: &Env) -> Vec<(Pubkey, u8)> {
            if !self.has(OUT_PRIVATE) {
                return vec![];
            }
            if self.has(OUT_NATIVE) {
                vec![(e.vault, T_SIG | T_W), (self.record, T_W), (self.rings_sol, T_W), (system_program::id(), 0), (pool_id(), 0)]
            } else {
                // the vault writable, as the Rings SDK names its depositor (audit r12: the fixture had it read-only)
                vec![(e.vault, T_SIG | T_W), (self.record, T_W), (self.vault_out, T_W), (self.rings_tok_out, T_W), (token_program(), 0), (pool_id(), 0)]
            }
        }
        fn dep(&self, e: &Env) -> Vec<u8> {
            if !self.has(OUT_PRIVATE) {
                return vec![];
            }
            template(&self.tm_keys(e), &deposit_data(self.has(OUT_NATIVE), &e.vault))
        }
        fn payload(&self, e: &Env) -> Vec<u8> {
            intent_v2(self.flags, &self.in_mint, &self.out_mint, 1_000, 600, &self.pre(e).0, &self.dep(e))
        }
        fn approve(&self, e: &mut Env, payload: &[u8]) {
            e.propose(ix::PROPOSE_INTENT, 1, payload).expect("propose intent v2");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
        }
        fn fixed(&self, e: &Env) -> [Pubkey; 14] {
            let (p, b) = e.pdas(1);
            [e.config, p, b, e.vault, e.proposer, self.auth, self.vault_in, self.vault_out, self.escrow_in, self.escrow_out,
             self.in_mint, self.out_mint, token_program(), token_program()]
        }
        /// ExecuteIntent v2 with explicit pre keys, template keys and fill bytes; the route sells `sell` and is paid `pays`.
        fn ix_with(&self, e: &Env, exec_min_out: u64, fill: &[u8], pre_keys: &[(Pubkey, bool)], tm_keys: &[(Pubkey, u8)], sell: u64, pays: u64) -> Instruction {
            let mut metas: Vec<AccountMeta> = self.fixed(e).iter().enumerate()
                .map(|(i, k)| if matches!(i, 0..=4 | 6..=9) { AccountMeta::new(*k, false) } else { AccountMeta::new_readonly(*k, false) }).collect();
            metas.extend(pre_keys.iter().map(|(k, w)| if *w { AccountMeta::new(*k, false) } else { AccountMeta::new_readonly(*k, false) }));
            metas.extend(tm_keys.iter().map(|(k, f)| if f & T_W != 0 { AccountMeta::new(*k, false) } else { AccountMeta::new_readonly(*k, false) }));
            metas.extend([
                AccountMeta::new_readonly(token_program(), false),
                AccountMeta::new(self.escrow_in, false),
                AccountMeta::new(self.m.pool_in, false),
                AccountMeta::new_readonly(self.auth, false),
                AccountMeta::new(self.m.pool_out, false),
                AccountMeta::new(self.escrow_out, false),
                AccountMeta::new_readonly(self.m.owner, false),
                AccountMeta::new_readonly(system_program::id(), false),
            ]);
            let mut d = [&[ix::EXECUTE_INTENT][..], &1u64.to_le_bytes(), &exec_min_out.to_le_bytes(), &(fill.len() as u16).to_le_bytes(), fill].concat();
            let steps: [(u8, &[u8], Vec<u8>); 2] = [(R_TOKEN, &[R_ESCROW_IN, R_POOL_IN, R_AUTH], transfer(sell)), (R_TOKEN, &[R_POOL_OUT, R_ESCROW_OUT, R_AUTH], transfer(pays))];
            d.push(2);
            for (prog, accs, data) in steps {
                d.extend([prog, accs.len() as u8]);
                d.extend(accs);
                d.extend((data.len() as u32).to_le_bytes());
                d.extend(data);
            }
            Instruction::new_with_bytes(pid(), &d, metas)
        }
        /// The usual execute: unshield `unshield` (if IN_PRIVATE), sell 400, the market pays `pays`.
        fn trade(&self, e: &Env, unshield: u64, pays: u64) -> Instruction {
            let fill = if self.has(IN_PRIVATE) { unshield_fill(unshield) } else { vec![] };
            self.ix_with(e, 600, &fill, &self.pre(e).1, &self.tm_keys(e), 400, pays)
        }
        /// The vault's public balance of the input / output.
        fn pub_in(&self, e: &Env) -> u64 {
            if self.has(IN_NATIVE) { e.lamports(&e.vault) } else { amount(e, &self.vault_in) }
        }
        fn pub_out(&self, e: &Env) -> u64 {
            if self.has(OUT_NATIVE) { e.lamports(&e.vault) } else { amount(e, &self.vault_out) }
        }
    }

    /// Audit r2 (reviewer): the executor's route never lists a token account the vault owns (besides the swap's own escrow
    /// path) or a stake account it controls.
    #[test]
    fn swap_route_refuses_another_vault_holding() {
        let mut e = Env::new();
        let s = V2::setup(&mut e, 0);
        let other = Pubkey::new_unique();
        e.acc.insert(other, token_account(&s.in_mint, &e.vault, 700));
        let payload = intent_v2(s.flags, &s.in_mint, &s.out_mint, 1_000, 600, &[], &s.dep(&e));
        s.approve(&mut e, &payload);
        let mut trade = s.ix_with(&e, 600, &[], &[], &[], 400, 700);
        trade.accounts.push(AccountMeta::new(other, false));
        assert_eq!(e.run(&trade), Err(err(VaultError::ForbiddenKey)));
        let mut ok = s.ix_with(&e, 600, &[], &[], &[], 400, 700);
        ok.accounts.push(AccountMeta::new(Pubkey::new_unique(), false));
        e.acc.insert(ok.accounts.last().unwrap().pubkey, AccountSharedData::new(0, 0, &system_program::id()));
        e.run(&ok).expect("an unrelated extra route account is fine");
    }

    /// V7 B1b (reviewer B1 LOW, pre-existing): a swap route never lists the upgradeable loader id, V6's own ProgramData
    /// or any other ProgramData or Buffer (the EXEC loader policy). Each case is refused (32) before any CPI; then
    /// the same swap with a loader-owned executable Program account in its route (any upgradeable router's id) runs.
    /// Each case is the only one that one rule catches: the loader id is executable and native-loader owned (only
    /// the id rule); a system account at V6's ProgramData address (only the OWN_PROGRAM_DATA rule); another
    /// ProgramData and a Buffer (only the loader-owned rule).
    fn swap_route_refuses_loader_accounts(e: &mut Env, trade: impl Fn(&Env) -> Instruction) {
        let lk = mollusk_svm::program::loader_keys::LOADER_V3;
        assert_eq!(lk.to_bytes(), BPF_LOADER_UPGRADEABLE);
        let (_, la) = mollusk_svm::program::create_keyed_account_for_builtin_program(&lk, "solana_bpf_loader_upgradeable_program");
        let loader_owned = |d: Vec<u8>| {
            let mut a = AccountSharedData::new(SOL, d.len(), &lk);
            a.data_as_mut_slice().copy_from_slice(&d);
            a
        };
        // ProgramData (tag 3, slot, Some(authority), program bytes) and Buffer (tag 1, Some(authority), program bytes).
        let programdata = || loader_owned([&[3u8, 0, 0, 0][..], &7u64.to_le_bytes(), &[1], Pubkey::new_unique().as_ref(), &[0u8; 64]].concat());
        let buffer = loader_owned([&[1u8, 0, 0, 0][..], &[1], Pubkey::new_unique().as_ref(), &[0u8; 64]].concat());
        let own_pd = Pubkey::new_from_array(OWN_PROGRAM_DATA);
        let other_pd = Pubkey::find_program_address(&[Pubkey::new_unique().as_ref()], &lk).0;
        let cases: [(&str, Pubkey, AccountSharedData, bool); 5] = [
            ("the upgradeable loader id", lk, AccountSharedData::from(la), false),
            ("V6's own ProgramData", own_pd, programdata(), true),
            ("V6's own ProgramData address, whatever it holds", own_pd, AccountSharedData::new(SOL, 0, &system_program::id()), true),
            ("another program's ProgramData", other_pd, programdata(), true),
            ("a Buffer", Pubkey::new_unique(), buffer, true),
        ];
        for (what, k, a, writable) in cases {
            e.acc.insert(k, a);
            let mut ix = trade(e);
            ix.accounts.push(if writable { AccountMeta::new(k, false) } else { AccountMeta::new_readonly(k, false) });
            assert_eq!(e.run(&ix), Err(err(VaultError::LoaderDenied)), "{what} in the route");
        }
        let program = Pubkey::new_unique();
        e.acc.insert(program, AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&program)));
        let mut ok = trade(e);
        ok.accounts.push(AccountMeta::new_readonly(program, false));
        e.run(&ok).expect("a loader-owned executable Program account in the route is fine");
        println!("B1b swap with the Program account control, tag {}: {} CU", ok.data[0], e.cu);
    }

    #[test]
    fn v7_b1b_swap_route_refuses_loader_accounts_layout4() {
        let mut e = Env::new();
        let s = V2::setup(&mut e, 0);
        let payload = intent_v2(s.flags, &s.in_mint, &s.out_mint, 1_000, 600, &[], &s.dep(&e));
        s.approve(&mut e, &payload);
        swap_route_refuses_loader_accounts(&mut e, |e| s.ix_with(e, 600, &[], &[], &[], 400, 700));
        assert_eq!((s.pub_in(&e), s.pub_out(&e)), (4_600, 700), "the control swap ran");
    }

    /// Native flag combinations move the public amounts. A retired private bit is rejected at propose.
    #[test]
    fn swap_v2_every_flag_combination_moves_exactly_what_it_should() {
        let mut live = vec![];
        let mut dead = vec![];
        for inn in [0u8, IN_NATIVE] {
            for outn in [0u8, OUT_NATIVE] {
                for inp in [0u8, IN_PRIVATE] {
                    for outp in [0u8, OUT_PRIVATE] {
                        if inn != 0 && outn != 0 { continue; }
                        let flags = inn | outn | inp | outp;
                        if inp != 0 || outp != 0 { dead.push(flags); } else { live.push(flags); }
                    }
                }
            }
        }
        assert_eq!((live.len(), dead.len()), (3, 9));
        for flags in dead {
            let mut e = Env::new();
            let s = V2::setup(&mut e, flags);
            let expect = if flags & IN_PRIVATE != 0 { VaultError::PrivateInRetired } else { VaultError::PrivateOutRetired };
            assert_eq!(e.propose(ix::PROPOSE_INTENT, 1, &s.payload(&e)), Err(err(expect)), "flags {flags:#06b}");
        }
        for flags in live {
            let mut e = Env::new();
            let s = V2::setup(&mut e, flags);
            let payload = s.payload(&e);
            s.approve(&mut e, &payload);
            let (p, b) = e.pdas(1);
            let (inn, outn) = (s.has(IN_NATIVE), s.has(OUT_NATIVE));
            let refund = |e: &Env, k: &Pubkey, native: bool| if native { RESERVE } else { e.lamports(k) };
            let rent_back = e.lamports(&p) + e.lamports(&b) + refund(&e, &s.escrow_in, inn) + refund(&e, &s.escrow_out, outn);
            let (prop0, vault0, in0, out0) = (e.lamports(&e.proposer), e.lamports(&e.vault), s.pub_in(&e), s.pub_out(&e));
            // The route sells 400 of the approved 1,000; the market pays 700 (members' minimum 600).
            e.run(&s.trade(&e, 0, 700)).unwrap_or_else(|x| panic!("flags {flags:#06b}: {x:?}"));
            println!("ExecuteIntent v2 flags {flags:#06b}: {} CU, {} accounts", e.cu, s.trade(&e, 0, 700).accounts.len());
            assert!(e.cu < 1_400_000);
            if inn {
                assert_eq!(e.lamports(&e.vault), vault0 - 400, "flags {flags:#06b}: the vault's SOL");
            } else {
                assert_eq!(s.pub_in(&e), in0 - 400, "flags {flags:#06b}: the vault's input tokens");
            }
            assert_eq!(s.pub_out(&e), out0 + 700, "flags {flags:#06b}: the whole output is public in the vault");
            if !inn && !outn {
                assert_eq!(e.lamports(&e.vault), vault0, "flags {flags:#06b}: the vault's SOL is untouched");
            }
            assert_eq!((amount(&e, &s.m.pool_in), amount(&e, &s.m.pool_out)), (400, 9_300));
            assert_eq!((e.lamports(&s.escrow_in), e.lamports(&s.escrow_out), e.lamports(&p), e.lamports(&b)), (0, 0, 0, 0), "escrows, proposal and buffer closed");
            assert_eq!(e.lamports(&e.proposer), prop0 + rent_back, "flags {flags:#06b}: every rent (escrows included) goes to the proposer");
            assert_eq!(e.get(&e.vault).owner(), &system_program::id());
            assert_eq!(e.get(&e.vault).data().len(), 0);
            assert_eq!(rd_u64(&e.cfg(), C_OPEN_NONCE), 0);
        }
    }

    #[test]
    fn swap_v2_native_sides_take_the_vault_itself_and_wrapped_sol_escrows() {
        let mut e = Env::new();
        let s = V2::setup(&mut e, IN_NATIVE);
        let payload = s.payload(&e);
        s.approve(&mut e, &payload);
        // Account 6 must be the vault itself.
        let mut ix = s.trade(&e, 0, 700);
        let other = Pubkey::new_unique();
        e.acc.insert(other, native_account(&e.vault, 5_000));
        ix.accounts[6] = AccountMeta::new(other, false);
        assert_eq!(e.run(&ix), Err(err(VaultError::BadIntent)));
        // The escrow must be a wrapped-SOL account (is_native set).
        e.acc.insert(s.escrow_in, token_account(&native_mint(), &s.auth, 0));
        assert_eq!(e.run(&s.trade(&e, 0, 700)), Err(err(VaultError::BadIntent)));
        e.acc.insert(s.escrow_in, native_account(&s.auth, 0));
        e.run(&s.trade(&e, 0, 700)).expect("swap");
    }

    /// Retired flag bits are rejected before length and before an unknown bit. Native flag mistakes stay BadIntent.
    #[test]
    fn swap_v2_finalize_rejects_retired_flags_and_bad_native_flags() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id(), token_program()]);
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        let propose = |e: &mut Env, flags: u8, extra: &[u8]| {
            let mut p = intent_v2(flags, &a, &b, 1_000, 600, &[], &[]);
            p.extend_from_slice(extra);
            e.propose(ix::PROPOSE_INTENT, 1, &p)
        };
        assert_eq!(propose(&mut e, IN_PRIVATE, &[]), Err(err(VaultError::PrivateInRetired)));
        assert_eq!(propose(&mut e, OUT_PRIVATE, &[]), Err(err(VaultError::PrivateOutRetired)));
        assert_eq!(propose(&mut e, IN_PRIVATE | OUT_PRIVATE, &[]), Err(err(VaultError::PrivateInRetired)));
        assert_eq!(propose(&mut e, IN_PRIVATE, &[0]), Err(err(VaultError::PrivateInRetired)), "bit 4 wins over a trailing byte");
        assert_eq!(propose(&mut e, OUT_PRIVATE | 16, &[]), Err(err(VaultError::PrivateOutRetired)), "bit 8 wins over an unknown bit");
        assert_eq!(propose(&mut e, 16, &[]), Err(err(VaultError::BadIntent)), "unknown flag");
        let mut trailing = intent_v2(0, &a, &b, 1_000, 600, &[], &[]);
        trailing.push(0);
        assert_eq!(e.propose(ix::PROPOSE_INTENT, 1, &trailing), Err(err(VaultError::TrailingBytes)));
        assert_eq!(propose(&mut e, IN_NATIVE, &[]), Err(err(VaultError::BadIntent)), "a native side needs the native mint");
        assert_eq!(propose(&mut e, OUT_NATIVE, &[]), Err(err(VaultError::BadIntent)), "a native side needs the native mint");
        assert_eq!(e.propose(ix::PROPOSE_INTENT, 1, &intent_v2(IN_NATIVE | OUT_NATIVE, &native_mint(), &native_mint(), 1_000, 600, &[], &[])), Err(err(VaultError::BadIntent)), "SOL for SOL");
        e.propose(ix::PROPOSE_INTENT, 1, &intent_v2(0, &a, &b, 1_000, 600, &[], &[])).expect("a plain version 2 intent");
    }

    /// A nonempty version-2 fill is the retired Rings pre block. The same route with an empty fill still swaps.
    #[test]
    fn a_nonempty_v2_fill_is_malformed() {
        let mut e = Env::new();
        let s = V2::setup(&mut e, 0);
        let payload = s.payload(&e);
        s.approve(&mut e, &payload);
        let mut ix = s.ix_with(&e, 600, &[], &[], &[], 400, 700);
        let route_len = (ix.data.len() - 19) as u16;
        ix.data[17..19].copy_from_slice(&route_len.to_le_bytes());
        let before = (s.pub_in(&e), s.pub_out(&e), rd_u64(&e.cfg(), C_OPEN_NONCE));
        assert_eq!(e.run(&ix), Err(err(VaultError::MalformedData)));
        assert_eq!((s.pub_in(&e), s.pub_out(&e), rd_u64(&e.cfg(), C_OPEN_NONCE)), before);
        e.run(&s.ix_with(&e, 600, &[], &[], &[], 400, 700)).expect("an empty fill still swaps");
    }

    /// Replace the payload of proposal `nonce` after Finalize and re-bind its hash: the state an older program could
    /// have finalized (the approvals that follow sign the new hash, as they would have signed the old payload).
    fn inject_payload(e: &mut Env, nonce: u64, payload: &[u8]) {
        let (p, b) = e.pdas(nonce);
        let mut buf = e.get(&b).data().to_vec();
        assert_eq!(buf.len() - BUFFER_HEADER, payload.len(), "same length");
        buf[BUFFER_HEADER..].copy_from_slice(payload);
        e.acc.get_mut(&b).unwrap().set_data_from_slice(&buf);
        e.acc.get_mut(&p).unwrap().data_as_mut_slice()[P_PAYLOAD_HASH..P_PAYLOAD_HASH + 32]
            .copy_from_slice(&solana_nostd_sha256::hash(payload));
    }
    /// A loader Buffer whose authority is `auth`.
    fn loader_buffer(e: &mut Env, auth: &Pubkey) -> Pubkey {
        let lk = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let mut d = vec![1u8, 0, 0, 0, 1];
        d.extend_from_slice(auth.as_ref());
        d.extend_from_slice(&[0u8; 64]);
        let mut a = AccountSharedData::new(SOL, d.len(), &lk);
        a.data_as_mut_slice().copy_from_slice(&d);
        let k = Pubkey::new_unique();
        e.acc.insert(k, a);
        k
    }

    // ---------------- Token-2022 sides (swap intents version 2 only; intent.rs check_mint_2022) ----------------

    use crate::intent::{check_mint_2022, ext};

    fn t22() -> Pubkey {
        Pubkey::new_from_array(TOKEN_2022_PROGRAM)
    }
    /// A Token-2022 mint: the 82-byte base (decimals 6, initialized), then, iff there are extensions, zero padding to
    /// 165, the account type 1 and the TLV entries (type u16, length u16, value).
    fn mint_2022_data(exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut d = vec![0u8; 82];
        d[44] = 6;
        d[45] = 1;
        if exts.is_empty() {
            return d;
        }
        d.resize(165, 0);
        d.push(1);
        for (t, v) in exts {
            d.extend(t.to_le_bytes());
            d.extend((v.len() as u16).to_le_bytes());
            d.extend(v);
        }
        d
    }
    fn owned(data: &[u8], prog: &Pubkey) -> AccountSharedData {
        let mut a = AccountSharedData::new(SOL, data.len(), prog);
        a.set_data_from_slice(data);
        a
    }
    /// A Token-2022 token account; `immutable_owner` gives it the ATA layout (account type 2 + ImmutableOwner, 170 B).
    fn token_account_2022(mint: &Pubkey, owner: &Pubkey, amount: u64, immutable_owner: bool) -> AccountSharedData {
        let mut d = token_account(mint, owner, amount).data().to_vec();
        if immutable_owner {
            d.push(2);
            d.extend([7, 0, 0, 0]);
        }
        owned(&d, &t22())
    }
    /// Every mint extension the swap accepts, with values of their real sizes.
    fn allowed_exts(other: &Pubkey) -> Vec<(u16, Vec<u8>)> {
        let k = other.to_bytes().to_vec();
        vec![
            (ext::MINT_CLOSE_AUTHORITY, k.clone()),
            (ext::DEFAULT_ACCOUNT_STATE, vec![2]), // new accounts start frozen: a swap then just reverts
            (ext::INTEREST_BEARING_CONFIG, vec![3; 52]),
            (ext::PERMANENT_DELEGATE, k.clone()),
            (ext::TRANSFER_HOOK, [k.clone(), vec![0; 32]].concat()), // an authority, but no hook program
            (ext::METADATA_POINTER, [k.clone(), k.clone()].concat()),
            (ext::TOKEN_METADATA, vec![9; 120]),
            (ext::GROUP_POINTER, [k.clone(), k.clone()].concat()),
            (ext::TOKEN_GROUP, vec![4; 80]),
            (ext::GROUP_MEMBER_POINTER, [k.clone(), k.clone()].concat()),
            (ext::TOKEN_GROUP_MEMBER, vec![5; 72]),
            (ext::SCALED_UI_AMOUNT, vec![6; 56]),
            (ext::PAUSABLE, [k, vec![0]].concat()),
        ]
    }

    #[test]
    fn token_2022_mint_extensions_are_judged_by_an_allowlist() {
        let auth = Pubkey::new_unique().to_bytes();
        let other = Pubkey::new_unique();
        let unsafe_mint = Err(VaultError::UnsafeMint.into());
        let check = |d: &[u8]| check_mint_2022(d, &auth, false); // the input side; the output side adds one refusal (S3, below)
        // No extensions; one at a time; all at once; the account type alone.
        assert_eq!(check(&mint_2022_data(&[])), Ok(()));
        for e in allowed_exts(&other) {
            assert_eq!(check(&mint_2022_data(&[e.clone()])), Ok(()), "allowed: type {}", e.0);
        }
        let all = allowed_exts(&other);
        assert_eq!(check(&mint_2022_data(&all)), Ok(()));
        assert_eq!(check(&mint_2022_data(&all)[..166]), Ok(()), "account type, no entries");

        // Refused types, alone and after every allowed one. Account-side types never belong on a mint; unknown and
        // future types are refused until judged.
        let refused: [(u16, usize, &str); 18] = [
            (ext::TRANSFER_FEE_CONFIG, 108, "transfer fee"), (ext::CONFIDENTIAL_TRANSFER_MINT, 65, "confidential transfers"),
            (ext::NON_TRANSFERABLE, 0, "non-transferable"), (ext::CONFIDENTIAL_TRANSFER_FEE_CONFIG, 129, "confidential fee"),
            (ext::CONFIDENTIAL_MINT_BURN, 196, "confidential mint/burn"), (2, 8, "TransferFeeAmount"), (5, 295, "ConfidentialTransferAccount"),
            (7, 0, "ImmutableOwner"), (8, 1, "MemoTransfer"), (11, 1, "CpiGuard"), (13, 0, "NonTransferableAccount"),
            (15, 1, "TransferHookAccount"), (17, 64, "ConfidentialTransferFeeAmount"), (27, 0, "PausableAccount"),
            (28, 32, "PermissionedBurn (not judged)"), (29, 0, "unknown"), (0x7fff, 4, "unknown"), (0xffff, 4, "unknown"),
        ];
        for (t, len, what) in refused {
            assert_eq!(check(&mint_2022_data(&[(t, vec![0; len])])), unsafe_mint, "{what}");
            let mut many = all.clone();
            many.push((t, vec![0; len]));
            assert_eq!(check(&mint_2022_data(&many)), unsafe_mint, "{what} after the allowed ones");
        }
        // A hook program set; this swap's own authority as permanent delegate (any other delegate is allowed above).
        assert_eq!(check(&mint_2022_data(&[(ext::TRANSFER_HOOK, [vec![0; 32], other.to_bytes().to_vec()].concat())])), unsafe_mint, "hook program");
        assert_eq!(check(&mint_2022_data(&[(ext::PERMANENT_DELEGATE, auth.to_vec())])), unsafe_mint, "the swap authority as permanent delegate");
        assert_eq!(check(&mint_2022_data(&[(ext::PERMANENT_DELEGATE, vec![0; 32])])), Ok(()), "no delegate");
        // The values the check reads must have their exact sizes.
        for (t, len) in [(ext::TRANSFER_HOOK, 63), (ext::TRANSFER_HOOK, 65), (ext::PERMANENT_DELEGATE, 31), (ext::PERMANENT_DELEGATE, 33)] {
            assert_eq!(check(&mint_2022_data(&[(t, vec![0; len])])), unsafe_mint, "type {t} with {len} bytes");
        }

        // Malformed layouts.
        let good = mint_2022_data(&all);
        let mut d = good.clone();
        d[165] = 2;
        assert_eq!(check(&d), unsafe_mint, "account type 2 (a token account)");
        d[165] = 0;
        assert_eq!(check(&d), unsafe_mint, "account type 0");
        let mut d = good.clone();
        d[100] = 1;
        assert_eq!(check(&d), unsafe_mint, "padding not zero");
        for n in [0, 81, 83, 120, 165] {
            assert_eq!(check(&good[..n]), unsafe_mint, "{n} bytes");
        }
        // Truncated: a value longer than what is left; a type with no room for its length.
        let one = mint_2022_data(&[(ext::METADATA_POINTER, vec![1; 64])]);
        assert_eq!(check(&one[..one.len() - 1]), unsafe_mint, "value cut short");
        let mut d = one.clone();
        d[168] = 65; // length 65, 64 bytes there
        assert_eq!(check(&d), unsafe_mint, "length past the end");
        let mut d = one.clone();
        d.extend([1, 0, 0]);
        assert_eq!(check(&d), unsafe_mint, "a type with a cut length");
        let mut d = one.clone();
        d.extend([22, 0]);
        assert_eq!(check(&d), unsafe_mint, "a type with no length");
        let mut d = one.clone();
        d.push(1);
        assert_eq!(check(&d), Ok(()), "one spare byte is no entry (Token-2022 reads it the same way)");
        // Where Token-2022 stops reading (type 0), so does the check: what follows is not an extension of this mint.
        let mut d = one.clone();
        d.extend([0, 0, 0, 0, 1, 0, 108, 0]);
        d.resize(d.len() + 108, 0);
        assert_eq!(check(&d), Ok(()), "after the end marker");
    }

    #[test]
    fn intent_v2_takes_token_2022_sides_but_not_for_native_sol() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id(), token_program(), t22()]);
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        let go = |e: &mut Env, flags: u8, im: &Pubkey, om: &Pubkey, ip: &[u8; 32], op: &[u8; 32]|
            e.propose(ix::PROPOSE_INTENT, 1, &intent_v2_progs(flags, im, om, (ip, op), &[token_program(), t22()], 1_000, 600, &[], &[]));
        let bad = Err(err(VaultError::BadIntent));
        for (ip, op) in [(&TOKEN_2022_PROGRAM, &TOKEN_PROGRAM), (&TOKEN_PROGRAM, &TOKEN_2022_PROGRAM)] {
            assert_eq!(go(&mut e, 0, &a, &b, &STAKE_PROGRAM, op), bad, "not a token program");
            assert_eq!(go(&mut e, 0, &a, &b, ip, &STAKE_PROGRAM), bad, "not a token program");
            assert_eq!(go(&mut e, IN_NATIVE, &native_mint(), &b, &TOKEN_2022_PROGRAM, op), bad, "native SOL is classic only");
            assert_eq!(go(&mut e, OUT_NATIVE, &a, &native_mint(), ip, &TOKEN_2022_PROGRAM), bad, "native SOL is classic only");
        }
        // Version 1 stays classic only.
        assert_eq!(e.propose(ix::PROPOSE_INTENT, 1, &intent_payload(&a, &b, &TOKEN_PROGRAM, &TOKEN_2022_PROGRAM, 1_000, 600, &[t22()])), bad);
        go(&mut e, 0, &a, &b, &TOKEN_2022_PROGRAM, &TOKEN_2022_PROGRAM).expect("Token-2022 on both sides");
        e.now(T0 + COUNT0_CANCEL_MIN_AGE_SECS);
        e.run(&e.cancel_ix(1, Some(e.proposer))).expect("cancel");
        e.propose(ix::PROPOSE_INTENT, 2, &intent_v2_progs(IN_NATIVE, &native_mint(), &b, (&TOKEN_PROGRAM, &TOKEN_2022_PROGRAM), &[t22()], 1_000, 600, &[], &[]))
            .expect("native SOL in, a Token-2022 token out");
        e.now(T0 + 2 * COUNT0_CANCEL_MIN_AGE_SECS);
        e.run(&e.cancel_ix(2, Some(e.proposer))).expect("cancel");
        // A retired private bit is rejected on Token-2022 sides too, before the mint checks.
        let mut e = Env::new();
        let s = V2::setup(&mut e, IN_PRIVATE | OUT_PRIVATE);
        let p = intent_v2_progs(s.flags, &s.in_mint, &s.out_mint, (&TOKEN_2022_PROGRAM, &TOKEN_2022_PROGRAM), &[token_program()], 1_000, 600, &[], &[]);
        assert_eq!(e.propose(ix::PROPOSE_INTENT, 1, &p), Err(err(VaultError::PrivateInRetired)));
    }

    /// An approved version 2 intent (nonce 1, no flags) selling 1,000 of `in` for at least 600 of `out`, each side
    /// (mint data, token program); the vault holds 5,000 of the input. Returns the 14 fixed accounts.
    fn approved_2022(e: &mut Env, inn: (&[u8], Pubkey), out: (&[u8], Pubkey)) -> [Pubkey; 14] {
        e.create(2, 3, 0, &[system_program::id(), token_program(), t22()]);
        let (in_mint, out_mint) = (Pubkey::new_unique(), Pubkey::new_unique());
        let mut routers = vec![inn.1];
        if out.1 != inn.1 {
            routers.push(out.1);
        }
        let payload = intent_v2_progs(0, &in_mint, &out_mint, (&inn.1.to_bytes(), &out.1.to_bytes()), &routers, 1_000, 600, &[], &[]);
        e.propose(ix::PROPOSE_INTENT, 1, &payload).expect("propose");
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        let (p, b) = e.pdas(1);
        let (auth, _) = Pubkey::find_program_address(&[e.config.as_ref(), &1u64.to_le_bytes(), b"swap"], &pid());
        let acct = |prog: &Pubkey, mint: &Pubkey, owner: &Pubkey, amount: u64| {
            if prog == &t22() { token_account_2022(mint, owner, amount, true) } else { token_account(mint, owner, amount) }
        };
        let (vault_in, vault_out) = (vault_ata(&e.vault, &in_mint, &inn.1), vault_ata(&e.vault, &out_mint, &out.1));
        let [escrow_in, escrow_out] = [(); 2].map(|_| Pubkey::new_unique());
        e.acc.insert(in_mint, owned(inn.0, &inn.1));
        e.acc.insert(out_mint, owned(out.0, &out.1));
        e.acc.insert(vault_in, acct(&inn.1, &in_mint, &e.vault, 5_000));
        e.acc.insert(vault_out, acct(&out.1, &out_mint, &e.vault, 0));
        e.acc.insert(escrow_in, acct(&inn.1, &in_mint, &auth, 0));
        e.acc.insert(escrow_out, acct(&out.1, &out_mint, &auth, 0));
        [e.config, p, b, e.vault, e.proposer, auth, vault_in, vault_out, escrow_in, escrow_out, in_mint, out_mint, inn.1, out.1]
    }
    /// ExecuteIntent version 2 (no fill bytes) over `fixed`, with route accounts and route steps (prog, accs, data).
    fn execute_v2_ix(fixed: &[Pubkey; 14], route: &[AccountMeta], steps: &[(u8, Vec<u8>, Vec<u8>)]) -> Instruction {
        let mut metas: Vec<AccountMeta> = fixed.iter().enumerate()
            .map(|(i, k)| if matches!(i, 0..=2 | 4 | 6..=9) { AccountMeta::new(*k, false) } else { AccountMeta::new_readonly(*k, false) }).collect();
        metas.extend_from_slice(route);
        let mut d = [&[ix::EXECUTE_INTENT][..], &1u64.to_le_bytes(), &600u64.to_le_bytes(), &0u16.to_le_bytes(), &[steps.len() as u8]].concat();
        for (prog, accs, data) in steps {
            d.extend([*prog, accs.len() as u8]);
            d.extend(accs);
            d.extend((data.len() as u32).to_le_bytes());
            d.extend(data);
        }
        Instruction::new_with_bytes(pid(), &d, metas)
    }

    /// Refused before any token moves (the Token-2022 program is not loaded here: a mint that passes reaches the
    /// first transfer, which then fails for want of the program).
    #[test]
    fn swap_v2_execute_refuses_unsafe_token_2022_mints() {
        let other = Pubkey::new_unique();
        let classic = mint_account().data().to_vec();
        let safe = mint_2022_data(&allowed_exts(&other));
        // What the vault buys may have no permanent delegate (S3): the same mint without one.
        let safe_out = mint_2022_data(&allowed_exts(&other).into_iter().filter(|x| x.0 != ext::PERMANENT_DELEGATE).collect::<Vec<_>>());
        let fee = mint_2022_data(&[(ext::METADATA_POINTER, vec![1; 64]), (ext::TRANSFER_FEE_CONFIG, vec![0; 108])]);
        let hook = mint_2022_data(&[(ext::TRANSFER_HOOK, [vec![0; 32], other.to_bytes().to_vec()].concat())]);
        let open = |e: &Env| rd_u64(&e.cfg(), C_OPEN_NONCE);
        for (inn, out, what) in [(&fee, &classic, "fee mint in"), (&classic, &fee, "fee mint out"), (&hook, &safe_out, "hook mint in"), (&safe, &hook, "hook mint out")] {
            let mut e = Env::new();
            let ip = if inn == &classic { token_program() } else { t22() };
            let op = if out == &classic { token_program() } else { t22() };
            let f = approved_2022(&mut e, (inn, ip), (out, op));
            let before = (amount(&e, &f[6]), open(&e));
            assert_eq!(e.run(&execute_v2_ix(&f, &[], &[])), Err(err(VaultError::UnsafeMint)), "{what}");
            assert_eq!((amount(&e, &f[6]), open(&e)), before, "{what}: nothing moved, the proposal stays open");
        }
        // The swap authority as the mint's permanent delegate (it is only known at execute).
        let mut e = Env::new();
        let (auth, _) = Pubkey::find_program_address(&[e.config.as_ref(), &1u64.to_le_bytes(), b"swap"], &pid());
        let grab = mint_2022_data(&[(ext::PERMANENT_DELEGATE, auth.to_bytes().to_vec())]);
        let f = approved_2022(&mut e, (&classic, token_program()), (&grab, t22()));
        assert_eq!(f[5], auth);
        assert_eq!(e.run(&execute_v2_ix(&f, &[], &[])), Err(err(VaultError::UnsafeMint)), "the route would sign as the delegate");
        // A Token-2022 side's accounts must be the Token-2022 program's.
        let mut e = Env::new();
        let f = approved_2022(&mut e, (&safe, t22()), (&classic, token_program()));
        let esc = e.get(&f[8]).data().to_vec();
        e.acc.insert(f[8], owned(&esc, &token_program()));
        assert_eq!(e.run(&execute_v2_ix(&f, &[], &[])), Err(err(VaultError::BadIntent)), "escrow held by the classic program");
        // A safe mint (every allowed extension), ATA-layout accounts: past every check. Token-2022 input: on to the
        // first transfer (which fails here, the program being absent).
        for (inn, ip, out, op) in [(&safe, t22(), &classic, token_program()), (&safe, t22(), &safe_out, t22())] {
            let mut e = Env::new();
            e.add_token();
            let f = approved_2022(&mut e, (inn, ip), (out, op));
            let r = e.run(&execute_v2_ix(&f, &[], &[]));
            println!("safe Token-2022 input mint, Token-2022 program absent: {r:?}");
            assert_eq!(r, Err(InstructionError::UnsupportedProgramId), "the check passed; the absent program cannot run (Agave 4.x: UnsupportedProgramId; 2.1 said AccountNotExecutable)");
        }
        // Token-2022 output: the classic input moves, a do-nothing route runs, and the minimum is what refuses.
        let mut e = Env::new();
        e.add_token();
        let f = approved_2022(&mut e, (&classic, token_program()), (&safe_out, t22()));
        let route = [AccountMeta::new_readonly(token_program(), false), AccountMeta::new(f[8], false), AccountMeta::new_readonly(f[5], false)];
        assert_eq!(e.run(&execute_v2_ix(&f, &route, &[(0, vec![1, 1, 2], transfer(0))])), Err(err(VaultError::SlippageExceeded)));
    }

    const T22_FIXTURE: &str = "test-fixtures/spl-token-2022/spl_token_2022.so";

    /// Review 2026-11-16 rounds 2-3, with the real Token-2022 program: a vault-controlled fee mint. Handing the
    /// fee-withdraw authority away is refused; withdrawing fees withheld on someone else's account, or SOL parked on
    /// the mint, needs a limit.
    #[test]
    fn spend_limits_cover_token_2022_fees_and_mint_sol() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED spend_limits_cover_token_2022_fees_and_mint_sol: {T22_FIXTURE} is missing");
            return;
        };
        let mut e = Env::new();
        e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
        e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
        e.create(2, 3, 0, &[t22()]);
        let (mint, src, dst, thief) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        // TransferFeeConfig: config authority, withdraw authority (the vault), withheld 0, two fee settings (0 bps).
        let fee_cfg = [vec![0u8; 32], e.vault.to_bytes().to_vec(), vec![0u8; 8], vec![0u8; 36]].concat();
        let mut md = mint_2022_data(&[(1, fee_cfg)]);
        md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref()); // mint authority: the vault
        let mut m = owned(&md, &t22());
        m.set_lamports(m.lamports() + SOL); // a SOL parked on the mint, beyond its rent
        e.acc.insert(mint, m);
        let fee_acct = |owner: &Pubkey, withheld: u64| { let mut d = token_account(&mint, owner, 0).data().to_vec(); d.push(2); d.extend(2u16.to_le_bytes()); d.extend(8u16.to_le_bytes()); d.extend(withheld.to_le_bytes()); owned(&d, &t22()) };
        e.acc.insert(src, fee_acct(&Pubkey::new_unique(), 1_000)); // someone else's account, 1,000 withheld for the vault to withdraw
        e.acc.insert(dst, fee_acct(&thief, 0));
        e.acc.insert(thief, AccountSharedData::new(0, 0, &system_program::id()));
        let mut n = 0u64;
        let mut try_it = |e: &mut Env, keys: &[(Pubkey, u8)], ixs: &[(u8, Vec<u8>, Vec<u8>)], limits: &[(u8, u64)], run: &[(Pubkey, bool)]| {
            n += 1;
            e.now(T0 + n as i64 * (CANCEL_DELAY_SECS + 1));
            e.propose(ix::PROPOSE_EXEC, n, &exec_payload_v3(keys, ixs, &[], &[], limits)).expect("propose");
            let (x, y) = [(0, 1), (1, 2), (0, 2)][(n % 3) as usize]; // spread the approvals: each test member has only a few one-time keys
            e.approve(n, x).unwrap();
            e.approve(n, y).unwrap();
            let r = e.run(&e.execute_ix(n, run));
            if r.is_err() { e.now(T0 + (n as i64 + 1) * (CANCEL_DELAY_SECS + 1) - 1); e.run(&e.cancel_ix(n, Some(e.proposer))).expect("cancel"); }
            r
        };
        // 1. SetAuthority(WithheldWithdraw = 5) from the vault to the thief.
        let set = [vec![6u8, 5, 1], thief.to_bytes().to_vec()].concat();
        let keys = [(e.vault, 2), (mint, 1), (t22(), 0)];
        let run = vec![(e.vault, false), (mint, true), (t22(), false)];
        assert_eq!(try_it(&mut e, &keys, &[(2u8, vec![1u8, 0], set)], &[], &run), Err(err(VaultError::TokenAuthorityChanged)), "fee-withdraw authority handed away");
        let renounce = vec![6u8, 5, 0]; // SetAuthority(WithheldWithdraw, None): the fees could never be collected again
        assert_eq!(try_it(&mut e, &keys, &[(2u8, vec![1u8, 0], renounce)], &[], &run), Err(err(VaultError::TokenAuthorityChanged)), "fee-withdraw authority given up");
        // 2. WithdrawWithheldTokensFromAccounts (26, 3): 1,000 from someone's account to the thief's, with the vault as authority.
        let keys = [(e.vault, 2), (mint, 0), (dst, 1), (src, 1), (t22(), 0)];
        let run = vec![(e.vault, false), (mint, false), (dst, true), (src, true), (t22(), false)];
        let wd = (4u8, vec![1u8, 2, 0, 3], vec![26u8, 3, 1]);
        assert_eq!(try_it(&mut e, &keys, &[wd.clone()], &[], &run), Err(err(VaultError::SpendLimitExceeded)), "1,000 withheld fees out with no limit");
        try_it(&mut e, &keys, &[wd], &[(3, 1_000)], &run).expect("the same with a limit of 1,000");
        assert_eq!(rd_u64(e.get(&dst).data(), 64), 1_000);
        // 3. WithdrawExcessLamports (38): the SOL parked on the mint, to the thief.
        let keys = [(e.vault, 2), (mint, 1), (thief, 1), (t22(), 0)];
        let run = vec![(e.vault, false), (mint, true), (thief, true), (t22(), false)];
        assert_eq!(try_it(&mut e, &keys, &[(3u8, vec![1u8, 2, 0], vec![38u8])], &[(1, u64::MAX)], &run), Err(err(VaultError::SpendLimitExceeded)), "1 SOL off a vault-controlled mint, whatever the table");
    }

    /// Audit r1 (reviewer), with the real Token-2022 program: extension authorities the vault holds move no balance, so the
    /// control check must keep them. Handing the mint's close authority or its permanent delegate to another key is
    /// refused; giving the close authority up is allowed.
    #[test]
    fn token_2022_extension_authorities_stay_with_the_vault() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED token_2022_extension_authorities_stay_with_the_vault: {T22_FIXTURE} is missing");
            return;
        };
        let mut e = Env::new();
        e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
        e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
        e.create(2, 3, 0, &[t22()]);
        let (mint, thief) = (Pubkey::new_unique(), Pubkey::new_unique());
        let v = e.vault.to_bytes().to_vec();
        let mut md = mint_2022_data(&[(3, v.clone()), (12, v.clone())]); // MintCloseAuthority, PermanentDelegate: the vault
        md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
        e.acc.insert(mint, owned(&md, &t22()));
        let keys = [(e.vault, 2), (mint, 1), (t22(), 0)];
        let run = vec![(e.vault, false), (mint, true), (t22(), false)];
        let mut n = 0u64;
        let mut try_it = |e: &mut Env, data: Vec<u8>| {
            n += 1;
            e.now(T0 + n as i64 * (CANCEL_DELAY_SECS + 1));
            e.propose(ix::PROPOSE_EXEC, n, &exec_payload_v3(&keys, &[(2u8, vec![1u8, 0], data)], &[], &[], &[])).expect("propose");
            let (x, y) = [(0, 1), (1, 2), (0, 2)][(n % 3) as usize];
            e.approve(n, x).unwrap();
            e.approve(n, y).unwrap();
            let r = e.run(&e.execute_ix(n, &run));
            if r.is_err() { e.now(T0 + (n as i64 + 1) * (CANCEL_DELAY_SECS + 1) - 1); e.run(&e.cancel_ix(n, Some(e.proposer))).expect("cancel"); }
            r
        };
        // SetAuthority (6): CloseMint = 6, PermanentDelegate = 8 (spl-token-2022-interface AuthorityType).
        for (ty, what) in [(6u8, "close authority"), (8, "permanent delegate")] {
            let set = [vec![6u8, ty, 1], thief.to_bytes().to_vec()].concat();
            assert_eq!(try_it(&mut e, set), Err(err(VaultError::TokenAuthorityChanged)), "{what} handed away");
        }
        try_it(&mut e, vec![6u8, 6, 0]).expect("the close authority given up");
        assert_eq!(&e.get(&mint).data()[170..202], &[0u8; 32], "closed for good: no close authority");
    }

    /// Audit r2 (reviewer): the vault's mint authority does not create a new extension authority for another key. On the
    /// real Token-2022 program, TokenMetadata Initialize on a vault mint (MetadataPointer to itself) naming a stranger as
    /// update authority is refused; naming the vault works.
    #[test]
    fn token_2022_new_metadata_authority_stays_with_the_vault() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED token_2022_new_metadata_authority_stays_with_the_vault: {T22_FIXTURE} is missing");
            return;
        };
        // "thief, then renounce": the vault gives up its mint authority after naming the stranger, in the same execute (r4).
        for who in ["thief", "vault", "thief, then renounce"] {
            let mut e = Env::new();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            e.create(2, 3, 0, &[t22()]);
            let (mint, thief) = (Pubkey::new_unique(), Pubkey::new_unique());
            let renounce = who == "thief, then renounce";
            let who = if renounce { "thief" } else { who };
            let mut md = mint_2022_data(&[(18, [e.vault.to_bytes(), mint.to_bytes()].concat())]); // MetadataPointer -> itself
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            e.acc.insert(mint, owned(&md, &t22()));
            e.acc.insert(thief, AccountSharedData::new(0, 0, &system_program::id()));
            let mut keys = vec![(e.vault, 2), (mint, 1), (t22(), 0)];
            let mut run = vec![(e.vault, false), (mint, true), (t22(), false)];
            if who == "thief" { keys.push((thief, 0)); run.push((thief, false)); }
            let s = |x: &str| [(x.len() as u32).to_le_bytes().to_vec(), x.as_bytes().to_vec()].concat();
            let data = [vec![210u8, 225, 30, 162, 88, 184, 77, 141], s("Name"), s("SYM"), s("https://x")].concat();
            let upd_i = if who == "thief" { 3u8 } else { 0 };
            let mut steps = vec![(2u8, vec![1u8, upd_i, 1, 0], data)];
            if renounce { steps.push((2u8, vec![1u8, 0], vec![6u8, 0, 0])); } // SetAuthority MintTokens -> None
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &steps, &[], &[], &[])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            let r = e.run(&e.execute_ix(1, &run));
            if who == "thief" { assert_eq!(r, Err(err(VaultError::TokenAuthorityChanged)), "a stranger as update authority"); } else { r.expect("the vault as update authority"); }
        }
    }

    /// Audit r3 (reviewer program H), real Token-2022 program: a mint made in the execute with the vault as mint authority
    /// and another key as permanent delegate is refused; the vault as its own permanent delegate works.
    #[test]
    fn token_2022_new_vault_mint_has_no_foreign_permanent_delegate() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED token_2022_new_vault_mint_has_no_foreign_permanent_delegate: {T22_FIXTURE} is missing");
            return;
        };
        for who in ["thief", "vault", "fee thief", "freeze thief"] {
            let mut e = Env::new();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            e.create(2, 3, 0, &[t22()]);
            let mint = Pubkey::new_unique();
            let delegate = if who == "thief" { Pubkey::new_unique() } else { e.vault };
            let freeze = if who == "freeze thief" { [vec![1u8], Pubkey::new_unique().to_bytes().to_vec()].concat() } else { vec![0] };
            let fee = who == "fee thief";
            // 165 base bytes + the account type + one TLV entry (PermanentDelegate 32 bytes, or TransferFeeConfig 108):
            // not yet a mint
            e.acc.insert(mint, owned(&vec![0u8; 165 + 1 + 4 + if fee { 108 } else { 32 }], &t22()));
            let keys = vec![(mint, 1), (t22(), 0)]; // neither step names the vault: it signs nothing here
            let run = vec![(mint, true), (t22(), false)];
            let perm = if fee { // InitializeTransferFeeConfig: config authority the vault, withdraw authority a stranger
                [vec![26u8, 0, 1], e.vault.to_bytes().to_vec(), vec![1], Pubkey::new_unique().to_bytes().to_vec(), 10u16.to_le_bytes().to_vec(), 1_000u64.to_le_bytes().to_vec()].concat()
            } else { [vec![35u8], delegate.to_bytes().to_vec()].concat() }; // InitializePermanentDelegate
            let init = [vec![20u8, 6], e.vault.to_bytes().to_vec(), freeze].concat(); // InitializeMint2: authority the vault
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &[(1u8, vec![0u8], perm), (1u8, vec![0u8], init)], &[], &[], &[])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            let r = e.run(&e.execute_ix(1, &run));
            if who == "vault" { r.expect("the vault as its own permanent delegate"); } else { assert_eq!(r, Err(err(VaultError::TokenAuthorityChanged)), "{who}"); }
        }
        // A mint that already was one (the vault its mint authority, another key's permanent delegate or fee-withdraw
        // authority from before) is not new: a step that names it writable still runs (AmountToUiAmount changes nothing).
        for (fee, frozen) in [(false, false), (true, false), (false, true)] {
            let mut e = Env::new();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            e.create(2, 3, 0, &[t22()]);
            let mint = Pubkey::new_unique();
            let mut md = mint_2022_data(&[if fee {
                (ext::TRANSFER_FEE_CONFIG, [e.vault.to_bytes().to_vec(), Pubkey::new_unique().to_bytes().to_vec(), vec![0u8; 44]].concat())
            } else { (ext::PERMANENT_DELEGATE, Pubkey::new_unique().to_bytes().to_vec()) }]);
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            if frozen { md[46] = 1; md[50..82].copy_from_slice(Pubkey::new_unique().as_ref()); } // a stranger's freeze authority
            md[36..44].copy_from_slice(&7_000u64.to_le_bytes()); // tokens already out: none minted here
            e.acc.insert(mint, owned(&md, &t22()));
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&[(mint, 1), (t22(), 0)], &[(1u8, vec![0u8], [vec![23u8], 5u64.to_le_bytes().to_vec()].concat())], &[], &[], &[])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            e.run(&e.execute_ix(1, &[(mint, true), (t22(), false)])).expect(if fee { "an existing mint with an old foreign fee-withdraw authority" } else if frozen { "an old foreign freeze authority" } else { "an existing mint with an old foreign delegate" });
        }
    }

    /// Audit r4 (reviewer program H), real Token-2022 program: extensions planted with no signature on a mint account not yet
    /// initialized (permanent delegate, or a fee-withdraw authority of another key) are refused when the execute
    /// initializes it with the vault as mint authority; the same account initialized for a stranger is not the vault's.
    #[test]
    fn token_2022_planted_extension_on_uninitialized_vault_mint_refused() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED token_2022_planted_extension_on_uninitialized_vault_mint_refused: {T22_FIXTURE} is missing");
            return;
        };
        // Audit r4 (reviewer program M): a transfer-hook program with no hook authority (nobody can ever clear it); the same
        // hook with the vault as its authority is the vault's to change, and passes.
        for (who, ok) in [("delegate", false), ("fee", false), ("fixed hook", false), ("vault's hook", true), ("stranger's mint", true)] {
            let mut e = Env::new();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            e.create(2, 3, 0, &[t22()]);
            let mint = Pubkey::new_unique();
            // An outsider plants the extension first, in a transaction of its own and with no signature (Token-2022 lets
            // anyone initialize an extension on a mint account not yet initialized).
            let fee = who == "fee";
            let hook = who.contains("hook");
            e.acc.insert(mint, owned(&vec![0u8; 165 + 1 + 4 + if fee { 108 } else if hook { 64 } else { 32 }], &t22()));
            let plant = if hook {
                let a = if who == "fixed hook" { [0u8; 32] } else { e.vault.to_bytes() };
                [vec![36u8, 0], a.to_vec(), Pubkey::new_unique().to_bytes().to_vec()].concat() // TransferHook Initialize
            } else if fee {
                [vec![26u8, 0, 1], e.vault.to_bytes().to_vec(), vec![1], Pubkey::new_unique().to_bytes().to_vec(), 10u16.to_le_bytes().to_vec(), 1_000u64.to_le_bytes().to_vec()].concat()
            } else { [vec![35u8], Pubkey::new_unique().to_bytes().to_vec()].concat() };
            e.run(&Instruction { program_id: t22(), accounts: vec![AccountMeta::new(mint, false)], data: plant }).expect("planted, unsigned");
            assert_eq!(e.get(&mint).data()[45], 0, "still not initialized");
            let auth = if who == "stranger's mint" { Pubkey::new_unique() } else { e.vault };
            let init = [vec![20u8, 6], auth.to_bytes().to_vec(), vec![0]].concat(); // InitializeMint2
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&[(mint, 1), (t22(), 0)], &[(1u8, vec![0u8], init)], &[], &[], &[])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            let r = e.run(&e.execute_ix(1, &[(mint, true), (t22(), false)]));
            if ok { r.expect(who); } else { assert_eq!(r, Err(err(VaultError::TokenAuthorityChanged)), "{who}"); }
        }
    }

    /// Audit r5, real Token-2022: (reviewer program M) a token program's Batch is refused at propose; (reviewers L) the
    /// vault may give up its own transfer-hook authority; (reviewers L) a mint the vault mints with confidential
    /// mint/burn is refused.
    /// Audit r6 (reviewer program M, reviewer M), real Token-2022: a mint made here whose mint authority is a 1-of-2 token
    /// multisig (the vault, another key), minted through it: refused (80), so the other key is not left minting alone.
    #[test]
    fn token_2022_multisig_signer_refused() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED token_2022_multisig_signer_refused: {T22_FIXTURE} is missing");
            return;
        };
        for multisig in [true, false] {
            let mut e = Env::new();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            e.create(2, 3, 0, &[t22()]);
            let (mint, dest, ms, other) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
            e.acc.insert(mint, owned(&[0u8; 82], &t22()));
            e.acc.insert(dest, token_account_2022(&mint, &e.vault, 0, false));
            let mut md = vec![0u8; 355];
            md[0] = 1; md[1] = 2; md[2] = 1; // m = 1, n = 2, initialized
            md[3..35].copy_from_slice(e.vault.as_ref());
            md[35..67].copy_from_slice(other.as_ref());
            e.acc.insert(ms, owned(&md, &t22()));
            let auth = if multisig { ms } else { e.vault };
            let mut keys = vec![(e.vault, 2), (mint, 1), (t22(), 0), (dest, 1)];
            let mint_to = if multisig { keys.push((ms, 0)); vec![1u8, 3, 4, 0] } else { vec![1u8, 3, 0] };
            let steps = vec![
                (2u8, vec![1u8], [vec![20u8, 6], auth.to_bytes().to_vec(), vec![0]].concat()), // InitializeMint2
                (2u8, mint_to, [vec![7u8], 1_000u64.to_le_bytes().to_vec()].concat()), // MintTo
            ];
            let run: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &steps, &[], &[], &[(1, u64::MAX)])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            let r = e.run(&e.execute_ix(1, &run));
            if multisig { assert_eq!(r, Err(err(VaultError::TokenMultisig))); } else { r.expect("the vault itself as mint authority"); }
        }
    }

    /// owner 11-22 item 16 (lead review of 400999f), real Token-2022, v4: an inherited 5,000-bps fee the vault (fee-config
    /// authority) lowers to 500 passes; raised to 6,000 it is refused at check_fees's call site (62).
    #[test]
    fn inherited_fee_lowered_not_raised_v4() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED inherited_fee_lowered_not_raised_v4: {T22_FIXTURE} is missing");
            return;
        };
        for (bps, want) in [(500u16, Ok(())), (6_000, Err(err(VaultError::UnsafeMint)))] {
            let mut e = Env::new();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            e.create(2, 3, 0, &[t22()]);
            let mint = Pubkey::new_unique();
            let mut fee_cfg = [e.vault.to_bytes().to_vec(), vec![0u8; 32], vec![0u8; 8], vec![0u8; 36]].concat();
            fee_cfg[88..90].copy_from_slice(&5_000u16.to_le_bytes());
            fee_cfg[106..108].copy_from_slice(&5_000u16.to_le_bytes());
            let mut md = mint_2022_data(&[(ext::TRANSFER_FEE_CONFIG, fee_cfg)]);
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            e.acc.insert(mint, owned(&md, &t22()));
            let keys = [(e.vault, 2), (mint, 1), (t22(), 0)];
            let set = [vec![26u8, 5], bps.to_le_bytes().to_vec(), 1_000u64.to_le_bytes().to_vec()].concat(); // SetTransferFee
            let run: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &[(2u8, vec![1u8, 0], set)], &[], &[], &[(1, u64::MAX)])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            assert_eq!(e.run(&e.execute_ix(1, &run)), want, "5000 to {bps} bps");
        }
    }

    #[test]
    fn token_2022_batch_hook_renounce_confidential() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED token_2022_batch_hook_renounce_confidential: {T22_FIXTURE} is missing");
            return;
        };
        let env = || {
            let mut e = Env::new();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            e.create(2, 3, 0, &[t22(), token_program()]);
            e
        };
        let go = |e: &mut Env, keys: &[(Pubkey, u8)], steps: &[(u8, Vec<u8>, Vec<u8>)]| {
            let run: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(keys, steps, &[], &[], &[(1, u64::MAX)])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            e.run(&e.execute_ix(1, &run))
        };
        // Batch, both token programs
        for prog in [t22(), token_program()] {
            let mut e = env();
            let mint = Pubkey::new_unique();
            let keys = [(e.vault, 2), (mint, 1), (prog, 0)];
            let batch = [vec![255u8, 1, 1], vec![23u8, 1, 0, 0, 0, 0, 0, 0, 0]].concat(); // Batch [AmountToUiAmount 1]
            assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &[(2u8, vec![1u8], batch)], &[], &[], &[(1, u64::MAX)])), Err(err(VaultError::TokenBatch)));
        }
        // the vault gives up its own hook authority (the hook program stays: fixed from now on)
        {
            let mut e = env();
            let mint = Pubkey::new_unique();
            let mut md = mint_2022_data(&[(ext::TRANSFER_HOOK, [e.vault.to_bytes().to_vec(), Pubkey::new_unique().to_bytes().to_vec()].concat())]);
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            e.acc.insert(mint, owned(&md, &t22()));
            let keys = [(e.vault, 2), (mint, 1), (t22(), 0)];
            go(&mut e, &keys, &[(2u8, vec![1u8, 0], vec![6u8, 10, 0])]).expect("SetAuthority TransferHookProgramId -> None"); // 10: TransferHookProgramId
            assert_eq!(&e.get(&mint).data()[170..202], &[0u8; 32], "the hook authority is gone");
        }
        // audit r9 (reviewer program L): point the hook at another program, then give the authority up, in one execute:
        // refused by check_hooks at its call site (the program at the start is what may stay fixed)
        {
            let mut e = env();
            let mint = Pubkey::new_unique();
            let mut md = mint_2022_data(&[(ext::TRANSFER_HOOK, [e.vault.to_bytes().to_vec(), Pubkey::new_unique().to_bytes().to_vec()].concat())]);
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            e.acc.insert(mint, owned(&md, &t22()));
            let keys = [(e.vault, 2), (mint, 1), (t22(), 0)];
            let update = [vec![36u8, 1], Pubkey::new_unique().to_bytes().to_vec()].concat(); // TransferHook Update
            assert_eq!(go(&mut e, &keys, &[(2u8, vec![1u8, 0], update), (2u8, vec![1u8, 0], vec![6u8, 10, 0])]), Err(err(VaultError::TokenAuthorityChanged)));
        }
        // confidential mint/burn on a mint the vault mints
        {
            let mut e = env();
            let mint = Pubkey::new_unique();
            let mut md = mint_2022_data(&[(ext::CONFIDENTIAL_MINT_BURN, vec![0; 196])]);
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            e.acc.insert(mint, owned(&md, &t22()));
            let keys = [(mint, 1), (t22(), 0)];
            assert_eq!(go(&mut e, &keys, &[(1u8, vec![0u8], vec![23u8, 1, 0, 0, 0, 0, 0, 0, 0])]), Err(err(VaultError::ConfidentialUnsupported))); // AmountToUiAmount
        }
    }

    /// Audit r4 (reviewer program M), the control: a mint already live with a fixed transfer hook (no hook authority), the
    /// vault its mint authority, can still be minted on; only a fixed hook that was not there before is refused.
    #[test]
    fn token_2022_existing_fixed_hook_mint_still_mints() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED token_2022_existing_fixed_hook_mint_still_mints: {T22_FIXTURE} is missing");
            return;
        };
        let mut e = Env::new();
        e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
        e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
        e.create(2, 3, 0, &[t22()]);
        let (mint, dest) = (Pubkey::new_unique(), Pubkey::new_unique());
        let mut md = mint_2022_data(&[(ext::TRANSFER_HOOK, [vec![0; 32], Pubkey::new_unique().to_bytes().to_vec()].concat())]);
        md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
        e.acc.insert(mint, owned(&md, &t22()));
        e.acc.insert(dest, token_account_2022(&mint, &e.vault, 0, false));
        let keys = [(e.vault, 2), (mint, 1), (t22(), 0), (dest, 1)];
        let steps = [(2u8, vec![1u8, 3, 0], [vec![7u8], 1_000u64.to_le_bytes().to_vec()].concat())]; // MintTo
        e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &steps, &[], &[], &[(1, u64::MAX)])).expect("propose");
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        let run: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
        e.run(&e.execute_ix(1, &run)).expect("the hook was fixed before: not this execute's doing");
    }

    /// Audit r4 (reviewer program M, reviewer M), real Token-2022 program: tokens the vault mints in an execute carry no permanent
    /// delegate of another key when retained by the vault (round 5 N3); a mint made here and renounced after minting still has no foreign delegate.
    #[test]
    fn token_2022_minted_tokens_have_no_foreign_permanent_delegate() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED token_2022_minted_tokens_have_no_foreign_permanent_delegate: {T22_FIXTURE} is missing");
            return;
        };
        for (who, made_here) in [("thief", false), ("vault", false), ("thief", true), ("vault", true)] {
            let mut e = Env::new();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            e.create(2, 3, 0, &[t22()]);
            let (mint, dest) = (Pubkey::new_unique(), Pubkey::new_unique());
            let delegate = if who == "thief" { Pubkey::new_unique() } else { e.vault };
            if made_here {
                e.acc.insert(mint, owned(&vec![0u8; 165 + 1 + 4 + 32], &t22()));
            } else { // made by someone else: the vault its mint authority, `delegate` its permanent delegate, no supply
                let mut md = mint_2022_data(&[(ext::PERMANENT_DELEGATE, delegate.to_bytes().to_vec())]);
                md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
                e.acc.insert(mint, owned(&md, &t22()));
            }
            e.acc.insert(dest, token_account_2022(&mint, &e.vault, 0, false));
            let keys = vec![(e.vault, 2), (mint, 1), (t22(), 0), (dest, 1)];
            let run = vec![(e.vault, false), (mint, true), (t22(), false), (dest, true)];
            let mint_to = (2u8, vec![1u8, 3, 0], [vec![7u8], 1_000_000u64.to_le_bytes().to_vec()].concat()); // MintTo
            let steps = if made_here { vec![
                (2u8, vec![1u8], [vec![35u8], delegate.to_bytes().to_vec()].concat()), // InitializePermanentDelegate
                (2u8, vec![1u8], [vec![20u8, 6], e.vault.to_bytes().to_vec(), vec![0]].concat()), // InitializeMint2
                mint_to,
                (2u8, vec![1u8, 0], vec![6u8, 0, 0]), // SetAuthority MintTokens -> None
            ] } else { vec![mint_to] };
            // A mint the vault controls before the execute is a holding: minting on it is spending, within a limit.
            let limits = if made_here { vec![] } else { vec![(1u8, u64::MAX)] };
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &steps, &[], &[], &limits)).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            let r = e.run(&e.execute_ix(1, &run));
            if who == "vault" { r.expect("own delegate"); } else { assert_eq!(r, Err(err(VaultError::TokenAuthorityChanged)), "made here: {made_here}"); }
        }
    }

    /// Audit r4 (reviewer H1, H2), with the real Token-2022: minting is seen between steps, not only at the ends. (1) An
    /// existing mint (vault mint authority, a thief's permanent delegate, supply 1,000): Burn 1,000 from a third party's
    /// account delegated to the vault, then MintTo 1,000 to a third party: supply 1,000 -> 0 -> 1,000 is minting. (2) A mint
    /// made here with a thief as freeze authority, minted, then renounced: the vault minted on it.
    #[test]
    fn token_2022_minting_is_seen_between_steps() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED token_2022_minting_is_seen_between_steps: {T22_FIXTURE} is missing");
            return;
        };
        let load = |e: &mut Env| {
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            e.create(2, 3, 0, &[t22()]);
        };
        let go = |e: &mut Env, keys: &[(Pubkey, u8)], steps: &[(u8, Vec<u8>, Vec<u8>)], limits: &[(u8, u64)]| {
            let run: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(keys, steps, &[], &[], limits)).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            e.run(&e.execute_ix(1, &run))
        };
        // (1) burn, then mint
        // audit r5 (reviewers): mint then burn (1,000 -> 2,000 -> 1,000) is minting too
        for (order, want) in [("burn,mint", Err(err(VaultError::SpendLimitExceeded))), ("mint,burn", Err(err(VaultError::SpendLimitExceeded))), ("burn", Ok(()))] {
            let mut e = Env::new();
            load(&mut e);
            let (mint, theirs, dest, thief) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
            let mut md = mint_2022_data(&[(ext::PERMANENT_DELEGATE, thief.to_bytes().to_vec())]);
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            md[36..44].copy_from_slice(&1_000u64.to_le_bytes());
            e.acc.insert(mint, owned(&md, &t22()));
            let mut td = token_account_2022(&mint, &Pubkey::new_unique(), 1_000, false).data().to_vec();
            td[72] = 1; td[76..108].copy_from_slice(e.vault.as_ref()); td[121..129].copy_from_slice(&1_000u64.to_le_bytes());
            e.acc.insert(theirs, owned(&td, &t22()));
            // Keep the gross-mint limit test independent of the N3 retained-balance guard.
            e.acc.insert(dest, token_account_2022(&mint, &Pubkey::new_unique(), 0, false));
            let mut keys = vec![(e.vault, 2), (mint, 1), (t22(), 0), (theirs, 1)];
            let burn_ix = (2u8, vec![3u8, 1, 0], [vec![8u8], 1_000u64.to_le_bytes().to_vec()].concat()); // Burn, the vault as delegate
            let mint_to = (2u8, vec![1u8, 4, 0], [vec![7u8], 1_000u64.to_le_bytes().to_vec()].concat());
            if order != "burn" { keys.push((dest, 1)); }
            let steps = match order { "burn,mint" => vec![burn_ix, mint_to], "mint,burn" => vec![mint_to, burn_ix], _ => vec![burn_ix] }; // the control: the burn alone mints nothing
            assert_eq!(go(&mut e, &keys, &steps, &[(1, 999), (3, u64::MAX)]), want, "{order}");
        }
        // (2) made here, a thief's freeze authority, minted, renounced
        // audit r5 (reviewer program M, reviewer M): nor handed to another key after minting
        for (thief_freezes, to_thief) in [(true, false), (false, false), (false, true)] {
            let mut e = Env::new();
            load(&mut e);
            let (mint, dest) = (Pubkey::new_unique(), Pubkey::new_unique());
            e.acc.insert(mint, owned(&[0u8; 82], &t22()));
            e.acc.insert(dest, token_account_2022(&mint, &e.vault, 0, false));
            let freeze = if thief_freezes { Pubkey::new_unique() } else { e.vault };
            let keys = vec![(e.vault, 2), (mint, 1), (t22(), 0), (dest, 1)];
            let steps = vec![
                (2u8, vec![1u8], [vec![20u8, 6], e.vault.to_bytes().to_vec(), vec![1], freeze.to_bytes().to_vec()].concat()), // InitializeMint2
                (2u8, vec![1u8, 3, 0], [vec![7u8], 1_000u64.to_le_bytes().to_vec()].concat()), // MintTo
                // SetAuthority MintTokens -> None, or -> a thief
                (2u8, vec![1u8, 0], if to_thief { [vec![6u8, 0, 1], Pubkey::new_unique().to_bytes().to_vec()].concat() } else { vec![6u8, 0, 0] }),
            ];
            let r = go(&mut e, &keys, &steps, &[]);
            if thief_freezes || to_thief { assert_eq!(r, Err(err(VaultError::TokenAuthorityChanged)), "freeze {thief_freezes} to thief {to_thief}"); } else { r.expect("the vault's own freeze authority"); }
        }
    }

    /// Audit r7 (reviewers program M), the real Token-2022 on v4: Burn 1,000 of a third party's tokens delegated to the
    /// vault, then MintTo 1,000 to another key: the supply ends where it began, yet 1,000 were minted: a mint limit of 0
    /// refuses it; a limit of 1,000 allows it.
    #[test]
    fn token_2022_burn_does_not_hide_minting_from_the_limit() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED token_2022_burn_does_not_hide_minting_from_the_limit: {T22_FIXTURE} is missing");
            return;
        };
        for (limit, want) in [(0u64, Err(err(VaultError::SpendLimitExceeded))), (999, Err(err(VaultError::SpendLimitExceeded))), (1_000, Ok(()))] {
            let mut e = Env::new();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            e.create(2, 3, 0, &[t22()]);
            let (mint, theirs, dest) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
            let mut md = mint_2022_data(&[]);
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            md[36..44].copy_from_slice(&1_000u64.to_le_bytes());
            e.acc.insert(mint, owned(&md, &t22()));
            let mut td = token_account_2022(&mint, &Pubkey::new_unique(), 1_000, false).data().to_vec();
            td[72] = 1; td[76..108].copy_from_slice(e.vault.as_ref()); td[121..129].copy_from_slice(&1_000u64.to_le_bytes());
            e.acc.insert(theirs, owned(&td, &t22()));
            e.acc.insert(dest, token_account_2022(&mint, &Pubkey::new_unique(), 0, false));
            let keys = vec![(e.vault, 2), (mint, 1), (t22(), 0), (theirs, 1), (dest, 1)];
            let steps = vec![
                (2u8, vec![3u8, 1, 0], [vec![8u8], 1_000u64.to_le_bytes().to_vec()].concat()), // Burn, the vault as delegate
                (2u8, vec![1u8, 4, 0], [vec![7u8], 1_000u64.to_le_bytes().to_vec()].concat()), // MintTo another key
            ];
            let run: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &steps, &[], &[], &[(1, limit)])).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            assert_eq!(e.run(&e.execute_ix(1, &run)), want, "limit {limit}");
        }
    }

    /// Audit r9 (reviewers; corrects r8): a mint with confidential transfer fees whose transfer-fee
    /// withdraw authority is the vault may be passed to a token step (no lockout), but not to a step of another program
    /// that the vault signs (it could withdraw the encrypted fees). Control: the same system step without that mint.
    #[test]
    #[allow(clippy::type_complexity)]
    fn execute_confidential_fee_mint_only_in_token_steps() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED execute_confidential_fee_mint_only_in_token_steps: {T22_FIXTURE} is missing");
            return;
        };
        let sys = system_program::id();
        for (token_step, with, want) in [(true, true, Ok(())), (false, true, Err(err(VaultError::ConfidentialUnsupported))), (false, false, Ok(()))] {
            let mut e = Env::new();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            e.create(2, 3, 0, &[t22(), sys]);
            let (mint, dest, cmint) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
            let mut md = mint_2022_data(&[]);
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            md[36..44].copy_from_slice(&1_000u64.to_le_bytes());
            e.acc.insert(mint, owned(&md, &t22()));
            let other = Pubkey::new_unique().to_bytes().to_vec();
            let cd = mint_2022_data(&[(1, [other.clone(), e.vault.to_bytes().to_vec(), vec![0u8; 44]].concat()), (16, [other, vec![7u8; 32], vec![0u8; 65]].concat())]);
            e.acc.insert(cmint, owned(&cd, &t22()));
            e.acc.insert(dest, token_account_2022(&mint, &Pubkey::new_unique(), 0, false));
            let (mut keys, mut accs, steps): (Vec<(Pubkey, u8)>, Vec<u8>, Vec<(u8, Vec<u8>, Vec<u8>)>);
            if token_step {
                keys = vec![(e.vault, 2), (mint, 1), (t22(), 0), (dest, 1)];
                accs = vec![1u8, 3, 0];
            } else {
                keys = vec![(e.vault, 3), (mint, 1), (sys, 0), (dest, 1)];
                accs = vec![0u8, 3];
            }
            if with {
                keys.push((cmint, 0)); // an extra account the step ignores (every key must be used: error 28)
                accs.push(4);
            }
            if token_step {
                steps = vec![(2u8, accs, [vec![7u8], 10u64.to_le_bytes().to_vec()].concat())]; // MintTo
            } else {
                keys.retain(|(k, _)| k != &mint);
                accs = accs.iter().map(|&x| if x > 1 { x - 1 } else { x }).collect();
                steps = vec![(1u8, accs, [2u32.to_le_bytes().to_vec(), 0u64.to_le_bytes().to_vec()].concat())]; // System Transfer of 0
            }
            let run: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
            let limits: &[(u8, u64)] = if token_step { &[(1, 10)] } else { &[] };
            e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &steps, &[], &[], limits)).expect("propose");
            e.approve(1, 0).unwrap();
            e.approve(1, 1).unwrap();
            assert_eq!(e.run(&e.execute_ix(1, &run)), want, "token step {token_step}, with the confidential-fee mint {with}");
        }
    }

    /// With the real Token-2022 program (test-fixtures/spl-token-2022/, dumped from chain like the classic one):
    /// a swap from a classic token, and one between two Token-2022 tokens, through a stand-in market.
    /// Skipped, loudly, while the binary is absent.
    #[test]
    fn swap_v2_token_2022_with_the_real_program() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED swap_v2_token_2022_with_the_real_program: {T22_FIXTURE} is missing. Dump it: solana program dump -u https://api.mainnet-beta.solana.com TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb {T22_FIXTURE}");
            return;
        };
        let other = Pubkey::new_unique();
        let classic = mint_account().data().to_vec();
        let plain = mint_2022_data(&[]);
        let meta = mint_2022_data(&[(ext::METADATA_POINTER, [other.to_bytes(), other.to_bytes()].concat())]);
        // A third party's permanent delegate: allowed on what the vault sells, refused on what it would buy (S3).
        let rich = mint_2022_data(&[(ext::METADATA_POINTER, [other.to_bytes(), other.to_bytes()].concat()), (ext::PERMANENT_DELEGATE, other.to_bytes().to_vec())]);
        for (inn, ip, out, op) in [(&classic, token_program(), &meta, t22()), (&plain, t22(), &meta, t22()), (&rich, t22(), &meta, t22())] {
            let mut e = Env::new();
            e.add_token();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            let f = approved_2022(&mut e, (inn, ip), (out, op));
            let (owner, pool_in, pool_out) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
            let acct = |prog: &Pubkey, mint: &Pubkey, owner: &Pubkey, amount: u64| {
                if prog == &t22() { token_account_2022(mint, owner, amount, false) } else { token_account(mint, owner, amount) }
            };
            e.acc.insert(pool_in, acct(&ip, &f[10], &owner, 0));
            let mut po = acct(&op, &f[11], &owner, 10_000).data().to_vec();
            po[72] = 1; // delegate: the swap authority, up to 1,000
            po[76..108].copy_from_slice(f[5].as_ref());
            po[121..129].copy_from_slice(&1_000u64.to_le_bytes());
            e.acc.insert(pool_out, owned(&po, &op));
            // Route accounts: 0 in program · 1 escrow_in · 2 in_mint · 3 pool_in · 4 swap authority · 5 pool_out
            // · 6 out_mint · 7 escrow_out · 8 out program.
            let route = [
                AccountMeta::new_readonly(ip, false), AccountMeta::new(f[8], false), AccountMeta::new_readonly(f[10], false),
                AccountMeta::new(pool_in, false), AccountMeta::new_readonly(f[5], false), AccountMeta::new(pool_out, false),
                AccountMeta::new_readonly(f[11], false), AccountMeta::new(f[9], false), AccountMeta::new_readonly(op, false),
            ];
            let checked = |n: u64| [&[12u8][..], &n.to_le_bytes(), &[6]].concat();
            let steps = |pays: u64| [(0u8, vec![1u8, 2, 3, 4], checked(400)), (8, vec![5, 6, 7, 4], checked(pays))];
            assert_eq!(e.run(&execute_v2_ix(&f, &route, &steps(599))), Err(err(VaultError::SlippageExceeded)), "below the minimum");
            assert_eq!((amount(&e, &f[6]), amount(&e, &pool_out), rd_u64(&e.cfg(), C_OPEN_NONCE)), (5_000, 10_000, 1), "nothing moved");
            let rent_before = e.lamports(&e.proposer);
            e.run(&execute_v2_ix(&f, &route, &steps(700))).expect("swap with a Token-2022 side");
            println!("ExecuteIntent v2 with Token-2022 ({}): {} CU", if ip == t22() { "both sides" } else { "out side" }, e.cu);
            assert_eq!(amount(&e, &f[6]), 4_600, "400 sold, the unspent 600 back");
            assert_eq!(amount(&e, &f[7]), 700, "the whole output in the vault");
            assert_eq!((amount(&e, &pool_in), amount(&e, &pool_out)), (400, 9_300));
            assert_eq!((e.lamports(&f[8]), e.lamports(&f[9])), (0, 0), "escrows closed");
            assert!(e.lamports(&e.proposer) > rent_before, "rents to the proposer");
            assert_eq!(rd_u64(&e.cfg(), C_OPEN_NONCE), 0);
        }
    }

    // ---------------- security review 2026-11-14: payload rule P16 (fix L) and the swap fixes S2, S3 ----------------

    /// Token-2022 TransferChecked (12 · amount · decimals) and TransferCheckedWithFee (26 · 1 · amount · decimals · fee).
    fn checked(n: u64) -> Vec<u8> {
        [&[12u8][..], &n.to_le_bytes(), &[6]].concat()
    }
    fn checked_with_fee(n: u64) -> Vec<u8> {
        [&[26u8, 1][..], &n.to_le_bytes(), &[6], &0u64.to_le_bytes()].concat()
    }
    /// An exec payload of one instruction: `prog` called with `accs` in this order. The vault's key carries `vault_flags`.
    fn one_call(version: u8, vault: &Pubkey, vault_flags: u8, prog: Pubkey, accs: &[Pubkey], data: Vec<u8>) -> Vec<u8> {
        let mut keys: Vec<(Pubkey, u8)> = accs.iter().map(|k| (*k, if k == vault { vault_flags } else { 0 })).collect();
        keys.push((prog, 0));
        let ixs = [(accs.len() as u8, (0..accs.len() as u8).collect(), data)];
        if version == 1 { exec_payload(&keys, &ixs) } else { exec_payload_v2(&keys, &ixs, &[], &[]) }
    }

    /// Fix L. Token-2022 hands every account after the first four of a transfer to the mint's hook program: code on
    /// no list, that no member saw. With another authority in place 3 (a Token-2022 multisig that lists the vault)
    /// and the vault among the accounts after it, the vault's signature would be Token-2022's to pass on or not. The
    /// build tested passes none on (the test after the next), but Token-2022 can be upgraded and the vault does not
    /// rest on it: Finalize refuses a transfer that has the vault anywhere but in place 3, in open mode too, and
    /// leaves every other transfer alone.
    #[test]
    fn finalize_refuses_a_token_2022_transfer_with_the_vault_behind_another_authority() {
        let v = Env::new().vault; // the same for every Env::new()
        let [source, mint, dest, multisig, extra] = [(); 5].map(|_| Pubkey::new_unique());
        // One proposal on a new vault that allows both token programs, or allows everything (open mode).
        let finalize = |open_mode: bool, prog: Pubkey, vault_flags: u8, accs: &[Pubkey], data: &[u8]| {
            let mut e = Env::new();
            let allow = if open_mode { vec![] } else { vec![token_program(), t22()] };
            let mut d = e.create_data(2, 3, 0, &allow, [0u8; 32]);
            d[35] = open_mode as u8; // flags
            e.write_v4(&d).expect("create");
            assert_eq!((e.vault, e.cfg()[C_FLAGS]), (v, open_mode as u8));
            e.propose(ix::PROPOSE_EXEC, 1, &one_call(1, &v, vault_flags, prog, accs, data.to_vec()))
        };
        let refused = Err(err(VaultError::ForbiddenSigner));
        for open_mode in [false, true] {
            for data in [checked(5), checked_with_fee(5)] {
                let what = format!("open mode {open_mode}, instruction {}", data[0]);
                // The shape: the multisig is the authority, the vault signs as its one signer.
                assert_eq!(finalize(open_mode, t22(), 3, &[source, mint, dest, multisig, v], &data), refused, "{what}");
                // Anywhere after place 3, whatever stands around it and whether or not its key is marked a signer.
                assert_eq!(finalize(open_mode, t22(), 2, &[source, mint, dest, multisig, extra, v], &data), refused, "{what}");
                assert_eq!(finalize(open_mode, t22(), 1, &[source, mint, dest, multisig, v, extra], &data), refused, "{what}");
                // In one of the first three places, or in a transfer too short to have an authority.
                assert_eq!(finalize(open_mode, t22(), 3, &[v, mint, dest, multisig], &data), refused, "{what}");
                assert_eq!(finalize(open_mode, t22(), 3, &[source, mint, v], &data), refused, "{what}");
                // The ordinary transfer: the vault is the authority, also with further accounts (a hook's own) after it.
                finalize(open_mode, t22(), 2, &[source, mint, dest, v], &data).unwrap_or_else(|x| panic!("{what}: the vault as authority: {x:?}"));
                finalize(open_mode, t22(), 3, &[source, mint, dest, v, extra, multisig], &data).unwrap_or_else(|x| panic!("{what}: with further accounts: {x:?}"));
                // A transfer the vault is no part of, and the classic Token program, which calls no hook.
                finalize(open_mode, t22(), 0, &[source, mint, dest, multisig, extra], &data).unwrap_or_else(|x| panic!("{what}: without the vault: {x:?}"));
                finalize(open_mode, token_program(), 3, &[source, mint, dest, multisig, v], &data).unwrap_or_else(|x| panic!("{what}: classic Token: {x:?}"));
            }
            // The rule reads two instructions and no other: Transfer (3), another fee instruction (26 · 0), a lone 26.
            for data in [transfer(5), vec![26, 0, 5, 0], vec![26]] {
                finalize(open_mode, t22(), 3, &[source, dest, multisig, v], &data).unwrap_or_else(|x| panic!("open mode {open_mode}, data {data:?}: {x:?}"));
            }
        }
    }

    /// What that rule guards against, tried on the real Token-2022 program (the fixture; skipped, loudly, while it is
    /// absent). The vault's program takes no part: `who` is any account that signs a transfer, as the vault would. The
    /// mint's hook program (the stand-in, role 5) asks for `who` as a writable signer and takes lamports from it if it
    /// gets its signature. This build hands the hook no signature at all: not when `who` is the authority, not when it
    /// signs behind a multisig (the shape the review described), not when it is any other signer of the transfer.
    /// If a later build of Token-2022 fails here, rule P16 is what keeps the vault's signature from a hook program.
    #[test]
    fn token_2022_hands_no_signature_to_a_hook_program() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED token_2022_hands_no_signature_to_a_hook_program: {T22_FIXTURE} is missing. Dump it: solana program dump -u https://api.mainnet-beta.solana.com TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb {T22_FIXTURE}");
            return;
        };
        let mut e = Env::new();
        e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
        e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
        let [hook, mint, who, thief, record, multisig, behind, key, by_key, own, dest] = [(); 11].map(|_| Pubkey::new_unique());
        e.add_stand_in(&hook);
        e.acc.insert(who, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        e.acc.insert(record, AccountSharedData::new(SOL, 2, &hook));
        // Rent-exempt to begin with: Agave 4.4 (mollusk 0.17) checks rent states after execution, as the runtime does.
        e.acc.insert(thief, AccountSharedData::new(SOL, 0, &system_program::id()));
        e.acc.insert(mint, owned(&mint_2022_data(&[(ext::TRANSFER_HOOK, [vec![0; 32], hook.to_bytes().to_vec()].concat())]), &t22()));
        // A token account of a mint with a hook carries TransferHookAccount (type 15, one byte).
        let acct = |owner: &Pubkey, amount: u64| {
            let mut d = token_account(&mint, owner, amount).data().to_vec();
            d.extend([2, 15, 0, 1, 0, 0]);
            owned(&d, &t22())
        };
        // A 1-of-1 Token-2022 multisig (355 B: m · n · initialized · 11 signers) whose one signer is `who`.
        let mut ms = vec![0u8; 355];
        ms[..3].copy_from_slice(&[1, 1, 1]);
        ms[3..35].copy_from_slice(who.as_ref());
        e.acc.insert(multisig, owned(&ms, &t22()));
        e.acc.insert(own, acct(&who, 5 * SOL));
        e.acc.insert(behind, acct(&multisig, 5 * SOL));
        e.acc.insert(by_key, acct(&key, 5 * SOL));
        e.acc.insert(dest, acct(&Pubkey::new_unique(), 0));
        // The hook's list of further accounts, at [b"extra-account-metas", mint] of the hook program: the Execute tag,
        // the length, the count, then (0 = a fixed address · address · signer · writable) for each.
        let (list, _) = Pubkey::find_program_address(&[b"extra-account-metas", mint.as_ref()], &hook);
        let wanted = [(who, 1u8, 1u8), (thief, 0, 1), (system_program::id(), 0, 0), (record, 0, 1)];
        let mut l = vec![105u8, 37, 101, 197, 75, 251, 102, 26];
        l.extend((4 + 35 * wanted.len() as u32).to_le_bytes());
        l.extend((wanted.len() as u32).to_le_bytes());
        for (k, signer, writable) in wanted {
            l.push(0);
            l.extend(k.as_ref());
            l.extend([signer, writable]);
        }
        e.acc.insert(list, owned(&l, &hook));
        let tail = [AccountMeta::new(who, true), AccountMeta::new(thief, false), AccountMeta::new_readonly(system_program::id(), false),
                    AccountMeta::new(record, false), AccountMeta::new_readonly(hook, false), AccountMeta::new_readonly(list, false)];
        let send = |source: Pubkey, authority: AccountMeta| {
            let mut metas = vec![AccountMeta::new(source, false), AccountMeta::new_readonly(mint, false), AccountMeta::new(dest, false), authority];
            metas.extend_from_slice(&tail);
            Instruction::new_with_bytes(t22(), &checked(SOL), metas)
        };
        let seen = |e: &Env| (amount(e, &dest), e.get(&record).data().to_vec(), e.lamports(&who), e.lamports(&thief));

        // The stand-in does spend when a signature reaches it: called directly, as Token-2022 would call it.
        let mut direct = send(own, AccountMeta::new_readonly(who, false));
        direct.program_id = hook;
        direct.data = [&[105u8, 37, 101, 197, 75, 251, 102, 26][..], &7u64.to_le_bytes()].concat();
        direct.accounts.insert(4, AccountMeta::new_readonly(list, false));
        e.run(&direct).expect("the hook, called directly");
        assert_eq!(seen(&e), (0, vec![1, 1], 10 * SOL - 7, SOL + 7), "handed a signature, the hook program spends as `who`");

        // Through Token-2022. `who` as the authority (and once more after it, because the hook's list names it):
        e.run(&send(own, AccountMeta::new(who, true))).expect("the ordinary transfer");
        assert_eq!(seen(&e), (SOL, vec![2, 0], 10 * SOL - 7, SOL + 7), "the hook ran and got no signature");
        // `who` behind a multisig, the shape rule P16 refuses for the vault:
        e.run(&send(behind, AccountMeta::new_readonly(multisig, false))).expect("the transfer through the multisig");
        assert_eq!(seen(&e), (2 * SOL, vec![3, 0], 10 * SOL - 7, SOL + 7), "the hook ran and got no signature");
        // `who` as a signer that has nothing to do with the transfer (another key is the authority):
        e.run(&send(by_key, AccountMeta::new_readonly(key, true))).expect("the transfer by another key");
        assert_eq!(seen(&e), (3 * SOL, vec![4, 0], 10 * SOL - 7, SOL + 7), "the hook ran and got no signature");
        // The unchecked Transfer (3) never reaches a hook: without the mint, Token-2022 refuses the token.
        let plain = Instruction::new_with_bytes(t22(), &transfer(SOL), vec![AccountMeta::new(own, false), AccountMeta::new(dest, false), AccountMeta::new(who, true)]);
        assert_eq!(e.run(&plain), Err(InstructionError::Custom(31)), "Token-2022: MintRequiredForTransfer");
    }

    /// S3. A mint's permanent delegate can move any balance of that token at any time. On what the vault sells, that
    /// is a power the vault already lives with (and refusing it would trap the token in the vault). On what the vault
    /// would buy, a third party could take the output away with no proposal: refused, whoever the delegate is.
    #[test]
    fn swap_v2_refuses_any_permanent_delegate_on_the_output_mint_and_keeps_the_input_rule() {
        let auth = Pubkey::new_unique().to_bytes();
        let other = Pubkey::new_unique();
        let (ok, refused) = (Ok(()), Err(pinocchio::error::ProgramError::from(VaultError::UnsafeMint)));
        // check_mint_2022 itself, on crafted mint bytes: (as the input mint, as the output mint).
        let both = |exts: &[(u16, Vec<u8>)]| (check_mint_2022(&mint_2022_data(exts), &auth, false), check_mint_2022(&mint_2022_data(exts), &auth, true));
        let delegate = |k: &[u8]| vec![(ext::METADATA_POINTER, vec![1; 64]), (ext::PERMANENT_DELEGATE, k.to_vec())];
        assert_eq!(both(&delegate(other.as_ref())), (ok.clone(), refused.clone()), "a third party's delegate");
        assert_eq!(both(&delegate(&auth)), (refused.clone(), refused.clone()), "the swap authority as delegate");
        assert_eq!(both(&delegate(&[0; 32])), (ok.clone(), ok.clone()), "the extension with no delegate in it");
        for len in [31, 33] {
            assert_eq!(both(&delegate(&vec![0; len])), (refused.clone(), refused.clone()), "{len} bytes");
        }
        // Everything else the input side accepts, the output side accepts too.
        let rest: Vec<_> = allowed_exts(&other).into_iter().filter(|x| x.0 != ext::PERMANENT_DELEGATE).collect();
        assert_eq!(both(&rest), (ok.clone(), ok.clone()));
        assert_eq!(both(&allowed_exts(&other)), (ok.clone(), refused.clone()), "the delegate among the allowed ones");
        for x in rest {
            assert_eq!(both(&[x.clone()]), (ok.clone(), ok.clone()), "type {}", x.0);
        }

        // ExecuteIntent, before any token moves (Token-2022 is not loaded: a mint that passes reaches the first
        // transfer, which then fails for want of the program).
        let classic = mint_account().data().to_vec();
        let held = mint_2022_data(&delegate(other.as_ref()));
        let mut e = Env::new();
        let f = approved_2022(&mut e, (&classic, token_program()), (&held, t22()));
        let state = |e: &Env| (amount(e, &f[6]), rd_u64(&e.cfg(), C_OPEN_NONCE));
        let before = state(&e);
        assert_eq!(e.run(&execute_v2_ix(&f, &[], &[])), Err(err(VaultError::UnsafeMint)), "the vault would buy a token someone else can move");
        assert_eq!(state(&e), before, "nothing moved, the proposal stays open");
        let mut e = Env::new();
        e.add_token();
        let f = approved_2022(&mut e, (&held, t22()), (&classic, token_program()));
        assert_eq!(e.run(&execute_v2_ix(&f, &[], &[])), Err(InstructionError::UnsupportedProgramId), "selling it passes the check; the absent program cannot run (Agave 4.x error)");
    }

    /// S2. The members' minimum is measured on the escrow, and the escrow then sends the output on to the vault. The
    /// real token programs deliver every unit of it (a Token-2022 mint that would not is refused at execute), so a
    /// stand-in takes the Token program's place here (test-pool, role 4): it gives the vault one unit less than the
    /// escrow sent. Before the fix this swap went through and left the vault one below the minimum the members signed.
    #[test]
    fn swap_reverts_when_the_vault_receives_less_than_the_escrow_sent() {
        for flags in [OUT_PRIVATE, OUT_PRIVATE | OUT_NATIVE] {
            let mut e = Env::new();
            let s = V2::setup(&mut e, flags);
            assert_eq!(e.propose(ix::PROPOSE_INTENT, 1, &s.payload(&e)), Err(err(VaultError::PrivateOutRetired)), "flags {flags:#06b}");
        }
        for flags in [0, OUT_NATIVE] {
            let mut e = Env::new();
            let s = V2::setup(&mut e, flags);
            let payload = s.payload(&e);
            s.approve(&mut e, &payload);
            let snap = |e: &Env| (e.lamports(&e.vault), s.pub_in(e), s.pub_out(e), rd_u64(&e.cfg(), C_OPEN_NONCE));
            let before = snap(&e);
            // The market pays exactly the minimum (600) into the escrow; the vault would receive 599.
            e.add_stand_in(&token_program());
            assert_eq!(e.run(&s.trade(&e, 0, 600)), Err(err(VaultError::OutputShort)), "flags {flags:#06b}");
            assert_eq!(snap(&e), before, "flags {flags:#06b}: nothing moved, the proposal is still open");
            // The real Token program back in its place: the same swap delivers all 600.
            e.add_token();
            e.run(&s.trade(&e, 0, 600)).unwrap_or_else(|x| panic!("flags {flags:#06b}: {x:?}"));
            assert_eq!(s.pub_out(&e), before.2 + 600, "flags {flags:#06b}");
        }
    }

    // ---------------- v4 increment 1: feasibility spike (throwaway, test-only; FEASIBILITY.md) ----------------
    // Numbers, not production code. v5 instructions do not exist yet: their transactions are built from the byte
    // counts of design v4 sections 1.7 and 1.8, the v4 ones from this program's real instruction builders.
    // Run: cargo test spike_ -- --nocapture
    include!("tests_v5.rs");
    include!("tests_gov.rs");

    mod spike {
        use super::*;

        const SIG: usize = wots::w16::SIG_LEN; // 2,144
        const CU_IX_LEN: usize = 32 + 1 + 1 + 1 + 5; // a legacy SetComputeUnitLimit instruction (key + header + data)

        /// SIMD-0385 v1 transaction (enable_tx_v1, active on mainnet since slot 447,120,000): prefix byte, message,
        /// fixed signature array. The compute-unit limit rides in the message config.
        fn v1_size(payer: &Pubkey, ixs: &[Instruction]) -> (usize, usize) {
            let cfg = solana_message::v1::TransactionConfig::empty().with_compute_unit_limit(1_400_000);
            let m = solana_message::v1::Message::try_compile_with_config(payer, ixs, solana_hash::Hash::default(), cfg).expect("v1 compiles");
            (1 + m.size() + 64 * m.header.num_required_signatures as usize, m.account_keys.len())
        }
        fn compact(n: usize) -> usize { if n < 0x80 { 1 } else if n < 0x4000 { 2 } else { 3 } }
        /// Legacy wire size (packet limit 1,232 B), with a SetComputeUnitLimit instruction added.
        fn legacy_size(payer: &Pubkey, ixs: &[Instruction]) -> usize {
            let mut keys = vec![*payer];
            let mut signers = std::collections::BTreeSet::from([*payer]);
            for ix in ixs {
                for m in &ix.accounts {
                    if !keys.contains(&m.pubkey) { keys.push(m.pubkey); }
                    if m.is_signer { signers.insert(m.pubkey); }
                }
                if !keys.contains(&ix.program_id) { keys.push(ix.program_id); }
            }
            let ns = signers.len();
            let body: usize = ixs.iter().map(|ix| 1 + compact(ix.accounts.len()) + ix.accounts.len() + compact(ix.data.len()) + ix.data.len()).sum();
            compact(ns) + 64 * ns + 3 + compact(keys.len() + 1) + 32 * keys.len() + 32 + compact(ixs.len() + 1) + body + CU_IX_LEN
        }
        fn report(name: &str, payer: &Pubkey, ixs: &[Instruction]) -> usize {
            let (v1, n) = v1_size(payer, ixs);
            println!("SPIKE tx {name}: v1 {v1} B of 4,096 ({n} addresses of 64); legacy {} B of 1,232", legacy_size(payer, ixs));
            v1
        }
        fn data(len: usize) -> Vec<u8> { vec![7u8; len] }

        #[test]
        fn spike_transaction_sizes() {
            let mut e = Env::new();
            e.create(2, 3, 0, &[system_program::id()]);
            let payer = Pubkey::new_unique();
            let dest = Pubkey::new_unique();
            e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(&e, dest, SOL)).unwrap();
            let (p, _) = e.pdas(1);

            // v4, real builders (the design's baselines: 2,426 and 2,572 B).
            let v4_approve = report("v4 Approve (real)", &payer, &[e.approve_ix(1, 0, master(0, 0))]);
            let msg211 = approve_message(&crate::ID, &e.config.to_bytes(), &e.vault.to_bytes(), e.get(&p).data(), 0, &leaf(0, 1));
            let v4_retire = report("v4 Retire (real, 211-B message)", &payer, &[e.retire_ix(0, &wots::w16::sign(&master(0, 0), &msg211), &msg211)]);

            // v5 by the design's byte counts (1.7, 1.8).
            let w = |k: Pubkey| AccountMeta::new(k, false);
            let approve5 = Instruction::new_with_bytes(pid(), &data(1 + 1 + 32 + SIG), vec![w(e.config), w(p)]);
            let a5 = report("Approve5 / Veto5 (seat, next, sig)", &payer, &[approve5]);
            let retire5 = Instruction::new_with_bytes(pid(), &data(1 + 1 + SIG + 245), vec![w(e.config), AccountMeta::new_readonly(p, false)]);
            let r5 = report("Retire5 (245-B message + 1 witness)", &payer, &[retire5]);
            let draft = Pubkey::new_unique();
            let open5 = Instruction::new_with_bytes(pid(), &data(1 + 1 + 32 + SIG + 8), vec![AccountMeta::new(payer, true), w(e.config), w(p), w(draft), AccountMeta::new_readonly(system_program::id(), false)]);
            let o5 = report("OpenConfig5 (payload in the draft)", &payer, &[open5]);
            let draft_write = |chunk: usize| Instruction::new_with_bytes(pid(), &data(1 + 12 + chunk), vec![AccountMeta::new(payer, true), AccountMeta::new_readonly(e.config, false), w(draft), AccountMeta::new_readonly(system_program::id(), false)]);
            let fixed = v1_size(&payer, &[draft_write(0)]).0;
            let legacy_fixed = legacy_size(&payer, &[draft_write(0)]);
            println!("SPIKE tx DraftWrite5: largest chunk {} B in v1, {} B in legacy", 4096 - fixed, 1232 - legacy_fixed);

            // Hatch execute: the real tag 7 payload, the target signing (a second signature).
            let mut g = Env::governance();
            let target = Pubkey::new_unique();
            let vault = g.vault;
            let (_, pd) = throwaway_programdata(&mut g, &vault);
            let keys = approved_hatch(&mut g, &pd, &target);
            let mut hatch = g.execute_ix(1, &keys);
            hatch.accounts[5 + 2].is_signer = true;
            let h = report("hatch execute (tag 7, target signs)", &payer, &[hatch]);

            // 56-key execute: every committed key distinct, the fixed five, the program id and the fee payer.
            let keys: Vec<(Pubkey, bool)> = (0..MAX_KEYS).map(|_| (Pubkey::new_unique(), true)).collect();
            let ex = e.execute_fill_ix(1, &keys, &[]);
            let (x0, n) = v1_size(&payer, &[ex.clone()]);
            println!("SPIKE tx 56-key execute: {x0} B with no fill bytes, {n} addresses; room for {} fill bytes", 4096 - x0);
            assert!(n <= 64);

            assert!([a5, r5, o5, h, x0, v4_approve, v4_retire].iter().all(|&b| b <= 4096));
        }

        /// Loader behaviour in the pinned runtime with the mainnet feature set, at top level.
        #[test]
        fn spike_loader_extend_top_level_and_tag_9() {
            use solana_loader_v3_interface::instruction as li;
            let mut e = Env::new();
            let lk = mollusk_svm::program::loader_keys::LOADER_V3;
            let (_, la) = mollusk_svm::program::create_keyed_account_for_builtin_program(&lk, "solana_bpf_loader_upgradeable_program");
            e.acc.insert(lk, AccountSharedData::from(la));
            let elf = std::fs::read("target/deploy/redacted_pq_vault.so").unwrap();
            let program = Pubkey::new_unique();
            let (pd, _) = Pubkey::find_program_address(&[program.as_ref()], &lk);
            let auth = Pubkey::new_unique();
            let mut pdd = vec![3u8, 0, 0, 0];
            pdd.extend_from_slice(&7u64.to_le_bytes());
            pdd.push(1);
            pdd.extend_from_slice(auth.as_ref());
            pdd.extend_from_slice(&elf);
            let mut pda = AccountSharedData::new(10 * SOL, pdd.len(), &lk);
            pda.data_as_mut_slice().copy_from_slice(&pdd);
            e.acc.insert(pd, pda);
            let mut pa = AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&program));
            pa.set_lamports(SOL);
            e.acc.insert(program, pa);
            let funder = Pubkey::new_unique();
            e.acc.insert(funder, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
            e.m.add_program_with_loader_and_elf(&program, &lk, &elf);
            // (Clock slot stays 0: mollusk's program cache is fixed at slot 0 and the loader's redeploy asserts the
            // two agree. The ProgramData's deploy slot 7 differs from the clock's, which is all the loader asks.)

            // Plain ExtendProgram (tag 6) at top level: no authority account, anyone pays. The mainnet loader asks for
            // at least 10,240 more bytes (or up to the maximum size).
            let small = li::extend_program(&program, Some(&funder), 4096);
            let r = e.run(&small);
            println!("SPIKE loader ExtendProgram by 4,096 B: {r:?}");
            assert_eq!(r, Err(InstructionError::InvalidArgument));
            let ix6 = li::extend_program(&program, Some(&funder), 10_240);
            assert_eq!(&ix6.data[..4], &[6, 0, 0, 0]);
            let before = e.get(&pd).data().len();
            let r = e.run(&ix6);
            println!("SPIKE loader ExtendProgram (tag 6) top level, no authority: {r:?}, ProgramData {before} -> {} B, {} CU", e.get(&pd).data().len(), e.cu);
            assert_eq!(r, Ok(()));
            assert_eq!(e.get(&pd).data().len(), before + 10_240);

            // ExtendProgramChecked (tag 9): the authority signs.
            let mut d9 = vec![9u8, 0, 0, 0];
            d9.extend_from_slice(&10_240u32.to_le_bytes());
            let ix9 = Instruction::new_with_bytes(lk, &d9, vec![
                AccountMeta::new(pd, false), AccountMeta::new(program, false), AccountMeta::new_readonly(auth, true),
                AccountMeta::new_readonly(system_program::id(), false), AccountMeta::new(funder, true)]);
            e.acc.insert(auth, AccountSharedData::new(SOL, 0, &system_program::id()));
            let r9 = e.run(&ix9);
            println!("SPIKE loader ExtendProgramChecked (tag 9) top level, authority signing: {r9:?}");
            assert_eq!(r9, Err(InstructionError::InvalidInstructionData), "Agave 4.2.2 (and 4.4.1) have no tag 9");
        }

        /// An Upgrade (tag 3) issued by a vault by CPI, from a buffer the size of this program's real binary.
        #[test]
        fn spike_upgrade_by_vault_cpi_from_a_production_size_buffer() {
            let elf = std::fs::read("target/deploy/redacted_pq_vault.so").unwrap();
            for grow in [0usize, 100_000] {
                let mut e = Env::governance();
                let lk = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
                let (_, la) = mollusk_svm::program::create_keyed_account_for_builtin_program(&lk, "solana_bpf_loader_upgradeable_program");
                e.acc.insert(lk, AccountSharedData::from(la));
                let vault = e.vault;
                let program = Pubkey::new_unique();
                let (pd, _) = Pubkey::find_program_address(&[program.as_ref()], &lk);
                // The new bytes: the real ELF, padded to stand in for a larger v5 binary (an ELF may carry trailing bytes).
                let mut new_elf = elf.clone();
                new_elf.resize(elf.len() + grow, 0);
                let mut pdd = vec![3u8, 0, 0, 0];
                pdd.extend_from_slice(&7u64.to_le_bytes());
                pdd.push(1);
                pdd.extend_from_slice(vault.as_ref());
                pdd.extend_from_slice(&elf);
                pdd.resize(45 + new_elf.len(), 0);
                let mut a = AccountSharedData::new(20 * SOL, pdd.len(), &lk);
                a.data_as_mut_slice().copy_from_slice(&pdd);
                e.acc.insert(pd, a);
                let mut pa = AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&program));
                pa.set_lamports(SOL);
                e.acc.insert(program, pa);
                e.m.add_program_with_loader_and_elf(&program, &lk, &elf);
                let buffer = Pubkey::new_unique();
                let mut bd = vec![1u8, 0, 0, 0, 1];
                bd.extend_from_slice(vault.as_ref());
                bd.extend_from_slice(&new_elf);
                let mut b = AccountSharedData::new(20 * SOL, bd.len(), &lk);
                b.data_as_mut_slice().copy_from_slice(&bd);
                e.acc.insert(buffer, b);
                let spill = Pubkey::new_unique();
                let (rk, ra) = e.m.sysvars.keyed_account_for_rent_sysvar();
                let (ck, ca) = e.m.sysvars.keyed_account_for_clock_sysvar();
                e.acc.insert(rk, AccountSharedData::from(ra));
                e.acc.insert(ck, AccountSharedData::from(ca));

                e.create(2, 3, GOV_MIN_TIME_LOCK_SECS, &[lk]);
                let keys = [(pd, 1u8), (program, 1), (buffer, 1), (spill, 1), (rk, 0), (ck, 0), (vault, 2), (lk, 0)];
                let mut p = exec_payload_v3(&keys, &[(7, vec![0, 1, 2, 3, 4, 5, 6], vec![3, 0, 0, 0])], &[], &[], &[]);
                p[0] = 4;
                p.push(1);
                p.push(2);
                p.extend_from_slice(&solana_nostd_sha256::hash(&new_elf));
                e.propose(ix::PROPOSE_EXEC, 1, &p).expect("tag 3 by the governance vault");
                e.approve(1, 0).unwrap();
                e.approve(1, 1).unwrap();
                e.now(T0 + GOV_MIN_TIME_LOCK_SECS as i64 + 1);
                let (ck, ca) = e.m.sysvars.keyed_account_for_clock_sysvar(); // (a passed Clock account is what the program reads)
                e.acc.insert(ck, AccountSharedData::from(ca));
                let metas: Vec<(Pubkey, bool)> = keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect();
                let ix = e.execute_ix(1, &metas);
                let r = e.run(&ix);
                println!("SPIKE upgrade by vault CPI, buffer {} B of program bytes: {r:?}, {} CU", new_elf.len(), e.cu);
                assert_eq!(r, Ok(()));
                assert_eq!(&e.get(&pd).data()[45..], &new_elf[..]);
                assert_eq!(e.get(&buffer).lamports(), 0, "the buffer is drained to the spill account");
                report(&format!("upgrade execute ({} B buffer)", new_elf.len()), &Pubkey::new_unique(), &[ix]);
            }
        }

        /// The real program's once-per-execute work per writable committed key (snapshot, holdings, check_keys, the
        /// loader rule, post_check, limits): the CU slope of one SOL transfer as writable token keys are added.
        #[test]
        fn spike_real_post_check_cost_per_key() {
            let mut cus = vec![];
            for n in [0usize, 40] {
                let mut e = Env::new();
                e.create(2, 3, 0, &[system_program::id()]);
                let dest = Pubkey::new_unique();
                let mint = Pubkey::new_unique();
                let mut keys = vec![(e.vault, 3u8), (dest, 1), (system_program::id(), 0)];
                let mut metas = transfer_keys(&e, dest);
                for _ in 0..n {
                    let k = Pubkey::new_unique();
                    e.acc.insert(k, token_account(&mint, &e.vault, 1_000));
                    keys.push((k, 1));
                    metas.push((k, true));
                }
                // Every key must be used (UnusedKey): the extra token keys ride along as extra accounts of the transfer.
                let accs: Vec<u8> = [0u8, 1].into_iter().chain(3..3 + n as u8).collect();
                let p = exec_payload_v3(&keys, &[(2, accs, sol_transfer(SOL))], &[], &[], &[(0, SOL)]);
                e.propose(ix::PROPOSE_EXEC, 1, &p).expect("propose");
                e.approve(1, 0).unwrap();
                e.approve(1, 1).unwrap();
                e.run(&e.execute_ix(1, &metas)).expect("execute");
                cus.push(e.cu);
            }
            println!("SPIKE real execute: {} CU with 0 extra token keys, {} CU with 40 (per key {} CU: all once-per-execute checks plus passing it to the CPI)", cus[0], cus[1], (cus[1] - cus[0]) / 40);
        }
    }
}

    };
}
rent_suite!(tests, 6_960, 2.0);
rent_suite!(tests_live, 2_575, 1.0);
