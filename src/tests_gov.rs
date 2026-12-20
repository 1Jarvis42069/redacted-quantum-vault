    // ---- GOV-POINTER.md (owner 12-12): governance is the vault the pointer names, not a compiled-in address.
    // ---- DESIGN-HANDOVER-SIMPLE.md (owner 12-13: "Handover should be simple ... we could do it one at a time"): each
    // item moves by its own ordinary proposal of the governance vault: an upgrade key by loader SetAuthority (tag 4) to
    // a live vault, the pointer by SetGovernance (37). Each waits the vault's own lock (and guard), no 24 h floor.

    fn ptr_key() -> Pubkey {
        Pubkey::new_from_array(GOV_POINTER)
    }
    fn ptr(e: &Env) -> Vec<u8> {
        e.get(&ptr_key()).data().to_vec()
    }
    fn init_ix(authority: &Pubkey, pointer: &Pubkey, config: &Pubkey) -> Instruction {
        Instruction::new_with_bytes(pid(), &[ix::INIT_GOVERNANCE], vec![
            AccountMeta::new(*authority, true),
            AccountMeta::new(*pointer, false),
            AccountMeta::new_readonly(Pubkey::new_from_array(OWN_PROGRAM_DATA), false),
            AccountMeta::new_readonly(*config, false),
            AccountMeta::new_readonly(system_program::id(), false),
        ])
    }
    /// Let `e` act as the other vault `o` (both made by the same creator, so the same seats sign), and back.
    fn swap_vault(e: &mut Env, o: &mut Env) {
        std::mem::swap(&mut e.id, &mut o.id);
        std::mem::swap(&mut e.config, &mut o.config);
        std::mem::swap(&mut e.vault, &mut o.vault);
        std::mem::swap(&mut e.n, &mut o.n);
        std::mem::swap(&mut e.salt, &mut o.salt);
    }
    fn loader_key() -> Pubkey {
        Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE)
    }
    fn pd_of(program: &Pubkey) -> Pubkey {
        Pubkey::find_program_address(&[program.as_ref()], &loader_key()).0
    }
    fn vault_of(config: &Pubkey) -> Pubkey {
        Pubkey::find_program_address(&[config.as_ref(), VAULT_SEED], &pid()).0
    }
    /// SetGovernance (37) as a proposal's keys: pointer, this vault, the new config, then this program.
    fn sg_keys(e: &Env, to_cfg: &Pubkey) -> Vec<(Pubkey, u8)> {
        vec![(ptr_key(), 1u8), (e.vault, 2), (*to_cfg, 0), (pid(), 0)]
    }
    /// Loader SetAuthority (tag 4) as a proposal's keys: the ProgramData, this vault, the new vault, its config, the loader.
    fn key_keys(e: &Env, pd: &Pubkey, to_vault: &Pubkey, to_cfg: &Pubkey) -> Vec<(Pubkey, u8)> {
        vec![(*pd, 1u8), (e.vault, 2), (*to_vault, 0), (*to_cfg, 0), (loader_key(), 0)]
    }
    fn key_payload(keys: &[(Pubkey, u8)]) -> Vec<u8> {
        exec_payload_v5(keys, &[(4, vec![0, 1, 2, 3], vec![4, 0, 0, 0])], &[], &[])
    }
    /// One instruction of this program over all keys but the last (the program), with `data`.
    fn gov_payload(keys: &[(Pubkey, u8)], data: Vec<u8>) -> Vec<u8> {
        let n = keys.len() as u8 - 1;
        exec_payload_v5(keys, &[(n, (0..n).collect(), data)], &[], &[])
    }
    /// The test chains hold CHAIN keys a seat; these long scenarios re-key the seats (links and seat epochs are not
    /// policy, so nothing else changes) before each step.
    fn rekey(e: &mut Env) {
        let n = e.n;
        e.set_cfg(|c| {
            for s in 0..n {
                c[C_LEAVES + 32 * s..C_LEAVES + 32 * s + 32].copy_from_slice(&leaf(s, 0));
                c[C_SLOT_EPOCH + 4 * s..C_SLOT_EPOCH + 4 * s + 4].fill(0);
            }
        });
    }
    /// Propose, approve with 3 seats, wait the proposal's own lock, execute; the result of the execute.
    fn run_payload(e: &mut Env, keys: &[(Pubkey, u8)], payload: &[u8]) -> Result<(), InstructionError> {
        rekey(e);
        let idx = v1_propose(e, payload)?;
        let unlock = v1_approve(e, idx, &[0, 1, 2]);
        let lock = rd_u32(&e.cfg(), C_TIME_LOCK).max(auth_min(&e.cfg()));
        assert_eq!(rd_u32(&e.prop(idx), P_TIME_LOCK), lock, "NO FLOOR: a handover step waits the vault's own lock and guard");
        if unlock > e.m.sysvars.clock.unix_timestamp {
            e.now(unlock - 1);
            assert_eq!(e.exec5(idx, &run_keys(keys)), Err(err(VaultError::TimeLocked)), "a handover step before its lock");
        }
        e.now(unlock);
        let r = e.exec5(idx, &run_keys(keys));
        println!("GOV step: {} CU", e.cu);
        if r.is_err() {
            close(e, idx); // a refused step leaves its proposal open
        }
        r
    }
    /// SetGovernance: the pointer to the vault of `to_cfg`.
    fn set_gov(e: &mut Env, to_cfg: &Pubkey) -> Result<(), InstructionError> {
        let keys = sg_keys(e, to_cfg);
        run_payload(e, &keys, &gov_payload(&keys, vec![ix::SET_GOVERNANCE]))
    }
    /// Loader SetAuthority (tag 4): `program`'s upgrade key to the vault of `to_cfg`.
    fn move_key(e: &mut Env, program: &Pubkey, to_cfg: &Pubkey) -> Result<(), InstructionError> {
        let keys = key_keys(e, &pd_of(program), &vault_of(to_cfg), to_cfg);
        run_payload(e, &keys, &key_payload(&keys))
    }
    /// A: the governance vault (layout 5) whose vault holds the upgrade keys of this program and of a stand-in pool;
    /// B: an ordinary layout-5 vault of the same creator, made like any other. Returns (A as Env, B, stand-in pool, its ELF).
    fn two_vaults() -> (Env, Env, Pubkey, Vec<u8>) {
        let elf = std::fs::read("test-pool/target/deploy/test_pool.so").expect("build the stand-in first");
        let v6_elf = std::fs::read("target/deploy/redacted_pq_vault.so").unwrap();
        let mut g = gfae_migrated(Env::governance());
        let b = gfae_migrated(Env::new());
        for (k, a) in b.acc.clone() {
            g.acc.entry(k).or_insert(a);
        }
        let a_vault = g.vault;
        program_at(&mut g, &pid(), &v6_elf, 0, &a_vault);
        let (pool, _) = throwaway_program(&mut g, &elf, 256, &a_vault);
        (g, b, pool, elf)
    }
    /// Finalize, approve and execute an Upgrade of `pool` by the vault `g` acts as.
    fn upgrade_pool(g: &mut Env, pool: &Pubkey, new_elf: &[u8]) -> Result<(), InstructionError> {
        let pool_pd = pd_of(pool);
        later_block(g, &pool_pd);
        let vault = g.vault;
        let buf = elf_buffer(g, new_elf, &vault);
        let (p, keys) = vault_upgrade_payload(g, &pool_pd, pool, &buf, &Pubkey::new_unique(), new_elf);
        rekey(g);
        let idx = g.finalized5(KIND_EXEC, &p)?;
        let unlock = v1_approve(g, idx, &[0, 1, 2]);
        g.now(unlock.max(g.m.sysvars.clock.unix_timestamp));
        hatch_sysvars(g);
        let r = g.exec5(idx, &run_keys(&keys));
        if r.is_err() {
            close(g, idx);
        }
        r
    }
    /// Let an open proposal expire and close it, so the queue stays free (one open proposal at a time, 17).
    fn close(e: &mut Env, idx: u64) {
        e.now(rd_i64(&e.prop(idx), P_VALID_UNTIL) + 1);
        e.cancel5(idx, None).expect("close the proposal");
    }

    /// InitGovernance (36): refused unless signed by the upgrade authority in V6's ProgramData; writes the pointer
    /// (GfAe's v4 shape is accepted); a second init is refused (AlreadyInitialized), also by the authority.
    #[test]
    fn gov_init_once_by_the_upgrade_authority_only() {
        let mut e = gfae_shape(Env::new());
        assert!(!e.acc.contains_key(&ptr_key()));
        let v6_elf = std::fs::read("target/deploy/redacted_pq_vault.so").unwrap();
        let auth = e.funded(SOL);
        program_at(&mut e, &pid(), &v6_elf, 0, &auth);
        let stranger = e.funded(SOL);
        let config = e.config;
        assert_eq!(e.run(&init_ix(&stranger, &ptr_key(), &config)), Err(err(VaultError::NotGovernance)), "not the authority");
        let mut unsigned = init_ix(&auth, &ptr_key(), &config);
        unsigned.accounts[0].is_signer = false;
        assert_eq!(e.run(&unsigned), Err(err(VaultError::NotGovernance)), "the authority not signing");
        let other = Pubkey::new_unique();
        e.acc.insert(other, AccountSharedData::new(0, 0, &system_program::id()));
        assert_eq!(e.run(&init_ix(&auth, &other, &config)), Err(err(VaultError::InvalidPda)), "not the pointer PDA");
        assert_eq!(e.run(&init_ix(&auth, &ptr_key(), &Pubkey::new_unique())), Err(err(VaultError::InvalidAccountOwner)), "not a config");
        // A griefer's lamports at the address do not block the init (create_pda tops up and assigns).
        e.acc.insert(ptr_key(), AccountSharedData::new(1, 0, &system_program::id()));
        e.run(&init_ix(&auth, &ptr_key(), &config)).expect("init by the authority");
        println!("GOV init: {} CU", e.cu);
        let d = ptr(&e);
        assert_eq!((d.len(), d[G_TYPE], d[G_BUMP]), (GOV_SPACE, TYPE_GOV, 250));
        assert_eq!((key_at(&d, G_CONFIG), key_at(&d, G_VAULT)), (&config.to_bytes(), &e.vault.to_bytes()));
        assert!(d[G_RESERVED_A..G_CONFIG].iter().chain(&d[G_RESERVED_B..]).all(|b| *b == 0), "nothing but the governance pair");
        assert_eq!(e.get(&ptr_key()).owner(), &pid());
        assert_eq!(e.run(&init_ix(&auth, &ptr_key(), &config)), Err(err(VaultError::AlreadyInitialized)), "a second init");
    }

    /// The success path, one ordinary proposal per item, in the guide's order: the pool's key (tag 4), the vault
    /// program's key (tag 4), then the pointer (37). Each waits A's own lock (1 h here), no 24 h floor. Between the
    /// steps nobody but A acts; after the last, A governs nothing (no Upgrade, no key move, no pointer move) and B
    /// governs everything (a real loader Upgrade of the pool stand-in, then it hands everything back the same way).
    #[test]
    fn gov_handover_one_item_at_a_time() {
        let (mut g, mut b, pool, elf) = two_vaults();
        let (a_cfg, a_vault, b_cfg, b_vault) = (g.config, g.vault, b.config, b.vault);
        let (own_pd, pool_pd) = (Pubkey::new_from_array(OWN_PROGRAM_DATA), pd_of(&pool));
        assert_eq!(pd_of(&pid()), own_pd);
        g.set_cfg(|c| c[C_TIME_LOCK..C_TIME_LOCK + 4].copy_from_slice(&3_600u32.to_le_bytes()));
        // r3 leftovers in the pointer: cleared by the pointer step.
        g.acc.get_mut(&ptr_key()).unwrap().data_as_mut_slice()[G_RESERVED_A..G_CONFIG].fill(1);
        g.acc.get_mut(&ptr_key()).unwrap().data_as_mut_slice()[G_RESERVED_B..].fill(0xEE);
        let new_elf = [&elf[..], &[0u8; 64]].concat();

        // 1. The pool's upgrade key.
        move_key(&mut g, &pool, &b_cfg).expect("A moves the pool's key to B");
        assert_eq!(programdata_authority(&g, &pool_pd), Some(b_vault), "the pool's key is B's");
        assert_eq!((programdata_authority(&g, &own_pd), key_at(&ptr(&g), G_VAULT)), (Some(a_vault), &a_vault.to_bytes()), "nothing else moved");
        // Between: B holds the pool key but is not governance, so it cannot Upgrade (P11); A no longer holds it.
        swap_vault(&mut g, &mut b); // B
        assert_eq!(upgrade_pool(&mut g, &pool, &new_elf), Err(err(VaultError::LoaderDenied)), "BETWEEN: B upgrades before it governs");
        swap_vault(&mut g, &mut b); // A
        assert!(upgrade_pool(&mut g, &pool, &new_elf).is_err(), "BETWEEN: A upgrades a program whose key it gave away");

        // 2. The vault program's upgrade key (P11: only the governance vault may move it, so before the pointer).
        move_key(&mut g, &pid(), &b_cfg).expect("A moves the vault program's key to B");
        assert_eq!(programdata_authority(&g, &own_pd), Some(b_vault), "the vault program's key is B's");
        swap_vault(&mut g, &mut b); // B
        assert_eq!(move_key(&mut g, &pid(), &a_cfg), Err(err(VaultError::LoaderDenied)), "BETWEEN: B moves the vault key before it governs (P11)");
        swap_vault(&mut g, &mut b); // A

        // 3. The pointer.
        set_gov(&mut g, &b_cfg).expect("A points governance at B");
        let d = ptr(&g);
        assert_eq!((d.len(), key_at(&d, G_CONFIG), key_at(&d, G_VAULT)), (GOV_SPACE, &b_cfg.to_bytes(), &b_vault.to_bytes()), "the pointer names B");
        assert!(d[G_RESERVED_A..G_CONFIG].iter().chain(&d[G_RESERVED_B..]).all(|x| *x == 0), "nothing of the r3 offer or lists survives");

        // A governs nothing.
        assert_eq!(set_gov(&mut g, &b_cfg), Err(err(VaultError::NotGovernance)), "OLD GOVERNS: A moves the pointer");
        assert_eq!(move_key(&mut g, &pid(), &b_cfg), Err(err(VaultError::LoaderDenied)), "OLD GOVERNS: A moves the vault key (P11)");
        assert!(move_key(&mut g, &pool, &b_cfg).is_err(), "OLD GOVERNS: A moves the pool key it no longer holds");
        assert_eq!(upgrade_pool(&mut g, &pool, &new_elf), Err(err(VaultError::LoaderDenied)), "OLD GOVERNS: A upgrades");

        // B governs: a real loader Upgrade of the pool stand-in, then everything back to A, one item at a time.
        swap_vault(&mut g, &mut b); // B
        upgrade_pool(&mut g, &pool, &new_elf).expect("NEW GOVERNS: B upgrades the pool");
        assert_eq!(&g.get(&pool_pd).data()[45..45 + new_elf.len()], &new_elf[..], "the new binary");
        move_key(&mut g, &pool, &a_cfg).expect("B hands the pool key back");
        move_key(&mut g, &pid(), &a_cfg).expect("B hands the vault key back");
        set_gov(&mut g, &a_cfg).expect("B points governance back at A");
        assert_eq!(key_at(&ptr(&g), G_CONFIG), &a_cfg.to_bytes());
        assert_eq!((programdata_authority(&g, &own_pd), programdata_authority(&g, &pool_pd)), (Some(a_vault), Some(a_vault)));
    }

    /// V7 r4 (coordinator item 2): a proposal A finalized while it was governance cannot take a governance-only step
    /// after the pointer moved, even while A still holds the key (the wrong order). The vault re-checks the pointer at
    /// execute (execute.rs check_loader_accounts, gov.rs exec_keys); 37 checks it in gov.rs. A's queue: [37 to B, X];
    /// 37 runs, X is refused NotGovernance and nothing moves. Case 3: the governance vault itself, executing without the
    /// pointer, is refused too, and runs with it.
    #[test]
    fn gov_stale_proposal_refused_at_execute() {
        for case in 0..4 {
            let (mut g, b, pool, elf) = two_vaults();
            let c = gfae_migrated(Env::new_with_salt([7u8; 32]));
            for (k, a) in c.acc.clone() {
                g.acc.entry(k).or_insert(a);
            }
            let (a_vault, b_cfg) = (g.vault, b.config);
            let (own_pd, pool_pd) = (Pubkey::new_from_array(OWN_PROGRAM_DATA), pd_of(&pool));
            g.set_cfg(|x| (0..8).for_each(|j| if x[C_PROPOSER_LIMIT + j] != 0 { x[C_PROPOSER_LIMIT + j] = 4 }));
            let pool_before = g.get(&pool_pd).data().to_vec();
            if case == 3 {
                let k = key_keys(&g, &own_pd, &c.vault, &c.config);
                rekey(&mut g);
                let i = v1_propose(&mut g, &key_payload(&k)).unwrap();
                let u = v1_approve(&mut g, i, &[0, 1, 2]);
                g.now(u);
                let mut ix = g.execute5_ix(i, &run_keys(&k), &[]);
                assert_eq!(ix.accounts.pop().map(|m| m.pubkey), Some(ptr_key()), "the harness passes the pointer last");
                assert_eq!(g.run(&ix), Err(err(VaultError::NotGovernance)), "NO POINTER: the governance vault's own-key move without the pointer");
                g.exec5(i, &run_keys(&k)).expect("with the pointer it runs");
                assert_eq!(programdata_authority(&g, &own_pd), Some(c.vault));
                continue;
            }
            let k1 = sg_keys(&g, &b_cfg);
            rekey(&mut g);
            let i1 = v1_propose(&mut g, &gov_payload(&k1, vec![ix::SET_GOVERNANCE])).unwrap();
            let u1 = v1_approve(&mut g, i1, &[0, 1, 2]);
            let new_elf = [&elf[..], &[0u8; 64]].concat();
            let (i2, k2, why) = match case {
                0 => {
                    let k = key_keys(&g, &own_pd, &c.vault, &c.config);
                    (v1_propose(&mut g, &key_payload(&k)).unwrap(), k, "the vault program's key (tag 4, P11)")
                }
                1 => {
                    later_block(&mut g, &pool_pd);
                    let buf = elf_buffer(&mut g, &new_elf, &a_vault);
                    let (p, k) = vault_upgrade_payload(&g, &pool_pd, &pool, &buf, &Pubkey::new_unique(), &new_elf);
                    (g.finalized5(KIND_EXEC, &p).unwrap(), k, "an Upgrade of the pool (tag 3, P11)")
                }
                _ => {
                    let k = sg_keys(&g, &c.config);
                    (v1_propose(&mut g, &gov_payload(&k, vec![ix::SET_GOVERNANCE])).unwrap(), k, "the pointer (37) to C")
                }
            };
            rekey(&mut g);
            let u2 = v1_approve(&mut g, i2, &[0, 1, 2]);
            g.now(u1.max(u2).max(g.m.sysvars.clock.unix_timestamp));
            if case == 1 {
                hatch_sysvars(&mut g);
            }
            g.exec5(i1, &run_keys(&k1)).expect("A points governance at B");
            assert_eq!(g.exec5(i2, &run_keys(&k2)), Err(err(VaultError::NotGovernance)), "STALE: A's finalized proposal, {why}, after the pointer moved");
            if case != 2 {
                let mut ix = g.execute5_ix(i2, &run_keys(&k2), &[]);
                ix.accounts.pop();
                assert_eq!(g.run(&ix), Err(err(VaultError::NotGovernance)), "STALE: {why}, the pointer withheld");
            }
            assert_eq!(key_at(&ptr(&g), G_VAULT), &b.vault.to_bytes(), "the pointer names B");
            assert_eq!((programdata_authority(&g, &own_pd), programdata_authority(&g, &pool_pd)), (Some(a_vault), Some(a_vault)), "no key moved");
            assert_eq!(g.get(&pool_pd).data(), &pool_before[..], "the pool binary did not change");
        }
    }

    /// The wrong order is safe and recoverable: the pointer moves first while A still holds the vault program's key.
    /// A, no longer governance, cannot move that key (P11) and B cannot use a key it does not hold; nobody can upgrade
    /// the vault program. B points governance back at A, A moves the key, A moves the pointer again.
    #[test]
    fn gov_wrong_order_is_recoverable() {
        let (mut g, mut b, _pool, _) = two_vaults();
        let (a_cfg, a_vault, b_cfg, b_vault) = (g.config, g.vault, b.config, b.vault);
        let own_pd = Pubkey::new_from_array(OWN_PROGRAM_DATA);
        set_gov(&mut g, &b_cfg).expect("A points governance at B first");
        assert_eq!(move_key(&mut g, &pid(), &b_cfg), Err(err(VaultError::LoaderDenied)), "STRANDED: A no longer governs, P11");
        assert_eq!(programdata_authority(&g, &own_pd), Some(a_vault));
        swap_vault(&mut g, &mut b); // B
        set_gov(&mut g, &a_cfg).expect("RECOVER: B points governance back at A");
        swap_vault(&mut g, &mut b); // A
        move_key(&mut g, &pid(), &b_cfg).expect("RECOVER: A moves the vault key");
        set_gov(&mut g, &b_cfg).expect("RECOVER: A points governance at B again");
        assert_eq!((programdata_authority(&g, &own_pd), key_at(&ptr(&g), G_VAULT)), (Some(b_vault), &b_vault.to_bytes()));
    }

    /// The destination of a key (tag 4) and of the pointer (37) must be a live layout-5 vault of this program. A plain
    /// address, config bytes under another owner, a layout-4 config, another account of this program, and a right
    /// config with the wrong vault are refused at execute; nothing moves.
    #[test]
    fn gov_handover_refuses_a_destination_that_is_not_a_vault() {
        let (mut g, b, pool, _) = two_vaults();
        let a_vault = g.vault;
        let c = gfae_shape(Env::new_with_salt([9u8; 32])); // a layout-4 vault: not a destination
        for (k, a) in c.acc.clone() {
            g.acc.entry(k).or_insert(a);
        }
        let dead = Pubkey::new_unique();
        g.acc.insert(dead, AccountSharedData::new(SOL, 0, &system_program::id()));
        let foreign = Pubkey::new_unique();
        let mut fa = AccountSharedData::new(SOL, CONFIG5_SPACE, &system_program::id());
        fa.set_data_from_slice(&b.cfg());
        g.acc.insert(foreign, fa); // B's config bytes under another owner
        let odd = Pubkey::new_unique();
        g.acc.insert(odd, AccountSharedData::new(SOL, 100, &pid()));
        let cases = [
            (dead, vault_of(&dead), VaultError::InvalidAccountOwner, "DEST NOT A VAULT: a plain address"),
            (foreign, vault_of(&foreign), VaultError::InvalidAccountOwner, "DEST NOT A VAULT: config bytes, another owner"),
            (c.config, c.vault, VaultError::InvalidAccountType, "DEST NOT A VAULT: a layout-4 vault"),
            (odd, vault_of(&odd), VaultError::InvalidAccountType, "DEST NOT A VAULT: another account of this program"),
            (b.config, Pubkey::new_unique(), VaultError::InvalidPda, "DEST NOT A VAULT: B's config, another vault"),
        ];
        for program in [pool, pid()] {
            for (to_cfg, to_vault, want, why) in cases {
                let keys = key_keys(&g, &pd_of(&program), &to_vault, &to_cfg);
                assert_eq!(run_payload(&mut g, &keys, &key_payload(&keys)), Err(err(want)), "key of {program}: {why}");
            }
        }
        for (to_cfg, _, want, why) in cases.iter().take(4) {
            assert_eq!(set_gov(&mut g, to_cfg), Err(err(*want)), "pointer: {why}");
        }
        assert_eq!(key_at(&ptr(&g), G_VAULT), &a_vault.to_bytes(), "the pointer did not move");
        assert_eq!((programdata_authority(&g, &pd_of(&pid())), programdata_authority(&g, &pd_of(&pool))), (Some(a_vault), Some(a_vault)), "no key moved");
    }

    /// Self: a key to this vault itself is not the tag-4 shape (LoaderDenied at Finalize); this vault's own config can
    /// never be a key of its own payload (P4, ForbiddenKey), for the pointer too. gov.rs refuses a pointer to itself
    /// again (85), which no proposal can reach.
    #[test]
    fn gov_handover_refuses_self() {
        let (mut g, _b, pool, _) = two_vaults();
        let (a_cfg, a_vault) = (g.config, g.vault);
        let keys = key_keys(&g, &pd_of(&pool), &a_vault, &Pubkey::new_unique());
        assert!(v1_propose(&mut g, &key_payload(&keys)).is_err(), "DEST SELF: key to this vault");
        let keys = key_keys(&g, &pd_of(&pool), &Pubkey::new_unique(), &a_cfg);
        assert!(v1_propose(&mut g, &key_payload(&keys)).is_err(), "DEST SELF: this vault's config");
        assert!(set_gov(&mut g, &a_cfg).is_err(), "DEST SELF: pointer to this vault");
        assert_eq!(key_at(&ptr(&g), G_VAULT), &a_vault.to_bytes());
    }

    /// The tag-4 shape at Finalize: exactly four accounts (never "no authority"), the ProgramData writable, the vault
    /// signing, neither the new vault nor its config signing. Anything else is refused.
    #[test]
    fn gov_key_move_shape_at_finalize() {
        let (mut g, b, pool, _) = two_vaults();
        let pd = pd_of(&pool);
        let good = key_keys(&g, &pd, &b.vault, &b.config);
        let three = exec_payload_v5(&good, &[(4, vec![0, 1, 2], vec![4, 0, 0, 0])], &[], &[]);
        assert_eq!(v1_propose(&mut g, &three).map(|_| ()), Err(err(VaultError::LoaderDenied)), "three accounts (the old tag 4)");
        let two = exec_payload_v5(&good, &[(4, vec![0, 1], vec![4, 0, 0, 0])], &[], &[]);
        assert_eq!(v1_propose(&mut g, &two).map(|_| ()), Err(err(VaultError::LoaderDenied)), "no new authority (immutable)");
        let mut ro = good.clone();
        ro[0].1 = 0;
        assert!(v1_propose(&mut g, &key_payload(&ro)).is_err(), "read-only ProgramData");
        let mut signs = good.clone();
        signs[2].1 = 2;
        assert!(v1_propose(&mut g, &key_payload(&signs)).is_err(), "the new vault signing");
        let mut cfg_signs = good.clone();
        cfg_signs[3].1 = 2;
        assert!(v1_propose(&mut g, &key_payload(&cfg_signs)).is_err(), "its config signing");
        let extra = exec_payload_v5(&good, &[(4, vec![0, 1, 2, 3], vec![4, 0, 0, 0, 0])], &[], &[]);
        assert!(v1_propose(&mut g, &extra).is_err(), "five data bytes");
        // The ProgramData of a tag 4 stays at its loader position only (v4 1.17 rule 3): handed to another callee too, refused.
        let mut keys = good.clone();
        keys.push((system_program::id(), 0));
        let p = exec_payload_v5(&keys, &[(4, vec![0, 1, 2, 3], vec![4, 0, 0, 0]), (5, vec![1, 0], sol_transfer(1))], &[], &[]);
        assert_eq!(v1_propose(&mut g, &p).map(|_| ()), Err(err(VaultError::LoaderDenied)), "1.17: the ProgramData passed to the System program");
        // ... and a second tag 4 (here naming a ProgramData as its "settings"): since V7 r4b two loader steps never
        // share a proposal (reviewer H-F1, OneHandoverStep 86), which refuses it before the position rule is reached.
        let mut keys = good.clone();
        keys.push((pd_of(&pid()), 1));
        let p = exec_payload_v5(&keys, &[(4, vec![0, 1, 2, 3], vec![4, 0, 0, 0]), (4, vec![5, 1, 2, 0], vec![4, 0, 0, 0])], &[], &[]);
        assert_eq!(v1_propose(&mut g, &p).map(|_| ()), Err(err(VaultError::OneHandoverStep)), "a second tag 4 in the proposal");
        // ... and one tag 4 naming its own ProgramData as its settings (position 3): the position rule (1.17)
        let p = exec_payload_v5(&good, &[(4, vec![0, 1, 2, 0], vec![4, 0, 0, 0])], &[], &[]);
        assert_eq!(v1_propose(&mut g, &p).map(|_| ()), Err(err(VaultError::LoaderDenied)), "1.17: a ProgramData as a tag 4's settings");
        v1_propose(&mut g, &key_payload(&good)).expect("the one shape finalizes");
    }

    /// Who may move a key (hatch.rs tag7_allowed): any layout-5 vault, also in closed mode, for a program other than
    /// the vault program (the hatch); the vault program's own key only the governance vault (P11).
    #[test]
    fn gov_key_move_by_an_ordinary_vault() {
        let (mut g, mut b, pool, _) = two_vaults();
        let (a_cfg, a_vault) = (g.config, g.vault);
        move_key(&mut g, &pool, &b.config).expect("A moves the pool key to B");
        swap_vault(&mut g, &mut b); // B: not governance
        g.set_cfg(|c| c[C_FLAGS] &= !FLAG_OPEN_MODE);
        assert_eq!(g.cfg()[C_FLAGS] & FLAG_OPEN_MODE, 0, "closed mode");
        move_key(&mut g, &pool, &a_cfg).expect("an ordinary closed-mode vault hands an external key to a live vault");
        assert_eq!(programdata_authority(&g, &pd_of(&pool)), Some(a_vault));
        let keys = key_keys(&g, &pd_of(&pid()), &a_vault, &a_cfg);
        assert_eq!(v1_propose(&mut g, &key_payload(&keys)).map(|_| ()), Err(err(VaultError::LoaderDenied)), "P11: the vault program's key, not governance");
    }

    /// SetGovernance at the top level: the vault must sign (no vault PDA can, so nobody can send it that way), and a
    /// look-alike pointer (the pointer's bytes in another account of this program naming a key that signs) is refused.
    #[test]
    fn gov_set_governance_guard_unsigned_vault_and_lookalike_pointer() {
        let (mut g, b, _pool, _) = two_vaults();
        let a_vault = g.vault;
        let top = |pointer: &Pubkey, signer: &Pubkey, signs: bool| {
            Instruction::new_with_bytes(pid(), &[ix::SET_GOVERNANCE], vec![AccountMeta::new(*pointer, false), AccountMeta::new_readonly(*signer, signs), AccountMeta::new_readonly(b.config, false)])
        };
        let mut unsigned = top(&ptr_key(), &a_vault, false);
        assert_eq!(g.run(&unsigned), Err(err(VaultError::NotGovernance)), "UNSIGNED: the governance vault not signing");
        unsigned.accounts[0].is_writable = false;
        assert!(g.run(&unsigned).is_err(), "read-only pointer");
        let s = g.funded(SOL);
        let stranger = top(&ptr_key(), &s, true);
        // idl/vectors-v6.json takes this line as the tag-37 real vector (signed by a stranger: refused).
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let accs: Vec<String> = stranger.accounts.iter().map(|m| format!("{{\"pubkey\": \"{}\", \"signer\": {}, \"writable\": {}}}", m.pubkey, m.is_signer, m.is_writable)).collect();
        println!("VECTOR37 {{\"tag\": 37, \"test\": \"gov_set_governance_guard_unsigned_vault_and_lookalike_pointer\", \"accepted\": false, \"data\": \"{}\", \"accounts\": [{}]}}", hex(&stranger.data), accs.join(", "));
        assert_eq!(g.run(&stranger), Err(err(VaultError::NotGovernance)), "a stranger signs");
        let mut extra = top(&ptr_key(), &a_vault, true);
        extra.data.push(0);
        assert!(g.run(&extra).is_err(), "data after the tag");
        let fake = Pubkey::new_unique();
        let mut copy = g.acc.get(&ptr_key()).expect("pointer").clone();
        copy.data_as_mut_slice()[G_VAULT..G_VAULT + 32].copy_from_slice(s.as_ref());
        g.acc.insert(fake, copy);
        let r = g.run(&top(&fake, &s, true));
        println!("GOV-GUARD SetGovernance through a look-alike pointer: {r:?}");
        assert_eq!(r, Err(err(VaultError::GovPointer)), "LOOK-ALIKE pointer");
    }

    /// Tags 38, 39 and 40 (the r3 cancel, accept and claim) are retired.
    #[test]
    fn gov_r3_steps_are_retired() {
        let mut g = Env::governance();
        let s = g.funded(SOL);
        for t in [38u8, 39, 40] {
            let ix = Instruction::new_with_bytes(pid(), &[t], vec![AccountMeta::new(ptr_key(), false), AccountMeta::new_readonly(s, true)]);
            assert_eq!(g.run(&ix), Err(err(VaultError::RetiredInstruction)), "tag {t}");
        }
    }

    /// Finalize-time shape of SetGovernance (payload.rs gov_op): a read-only pointer, data after the tag, tag 36,
    /// tag 38, a signing config, an extra account and the loader id as an account are refused; the one shape finalizes.
    #[test]
    fn gov_set_governance_shape_at_finalize() {
        let (mut g, b, _pool, _) = two_vaults();
        let mut keys = sg_keys(&g, &b.config);
        keys[0].1 = 0;
        assert_eq!(v1_propose(&mut g, &gov_payload(&keys, vec![ix::SET_GOVERNANCE])).map(|_| ()), Err(err(VaultError::ForbiddenKey)), "read-only pointer");
        let keys = sg_keys(&g, &b.config);
        assert_eq!(v1_propose(&mut g, &gov_payload(&keys, vec![ix::SET_GOVERNANCE, 0])).map(|_| ()), Err(err(VaultError::ForbiddenKey)), "data after the tag");
        assert_eq!(v1_propose(&mut g, &gov_payload(&keys, vec![ix::INIT_GOVERNANCE])).map(|_| ()), Err(err(VaultError::ForbiddenKey)), "tag 36");
        assert_eq!(v1_propose(&mut g, &gov_payload(&keys, vec![38])).map(|_| ()), Err(err(VaultError::ForbiddenKey)), "tag 38");
        let mut signs = sg_keys(&g, &b.config);
        signs[2].1 = 2;
        assert!(v1_propose(&mut g, &gov_payload(&signs, vec![ix::SET_GOVERNANCE])).is_err(), "the new config signing");
        let mut more = sg_keys(&g, &b.config);
        more.insert(3, (b.vault, 0));
        assert_eq!(v1_propose(&mut g, &gov_payload(&more, vec![ix::SET_GOVERNANCE])).map(|_| ()), Err(err(VaultError::ForbiddenKey)), "an extra account");
        let mut loader = sg_keys(&g, &b.config);
        loader.insert(3, (loader_key(), 0));
        assert!(v1_propose(&mut g, &gov_payload(&loader, vec![ix::SET_GOVERNANCE])).is_err(), "the loader as an account");
        let one = gov_payload(&sg_keys(&g, &b.config), vec![ix::SET_GOVERNANCE]);
        v1_propose(&mut g, &one).expect("the one shape finalizes");
    }

    /// The governance steps are layout-5 only: on GfAe's layout 4 a SetGovernance is refused at Finalize (P4, 33), so
    /// GfAe migrates before it hands governance on.
    #[test]
    fn gov_v4_cannot_step() {
        let mut g = gfae_shape(Env::governance());
        let to = Pubkey::new_unique();
        let keys = sg_keys(&g, &to);
        let mut p = gov_payload(&keys, vec![ix::SET_GOVERNANCE]);
        p.pop(); // a v4 payload: no declaration count
        p[0] = 4;
        assert_eq!(g.propose(ix::PROPOSE_EXEC, 1, &p), Err(err(VaultError::ForbiddenKey)));
    }

    /// SetGovernance and a tag 4 count as authority moves (propose5.rs moves_authority), so the vault's guard binds
    /// them: with a 3-day guard each waits 3 days. With guard and lock 0 they wait nothing: no 24 h floor (owner 12-13:
    /// the delay is the vault's own setting). A tag 7 to a signing key keeps its 24 h floor.
    #[test]
    /// V7 r4b (reviewer H-F1, owner 12-13 "one at a time"): a proposal holds at most one handover step (SetGovernance 37,
    /// any loader step, the pool's op 67 shape); two are refused at the finalize (OneHandoverStep 86). One alone runs.
    fn gov_one_handover_step_per_proposal() {
        let (mut g, b, pool, _) = two_vaults();
        let refuse = Err(err(VaultError::OneHandoverStep));
        let (ptr, vault, ld, own_pd) = (ptr_key(), g.vault, loader_key(), pd_of(&pid()));
        let set37 = |i: u8| (i, vec![0u8, 1, 2], vec![ix::SET_GOVERNANCE]);
        let mut op67 = vec![67u8];
        op67.extend_from_slice(&b.vault.to_bytes());
        let pool_cfg = Pubkey::new_unique();
        // [37 -> B, tag 4 of the pool's key -> B]: keys ptr, vault, B cfg, pool PD, B vault, program, loader
        let k = [(ptr, 1u8), (vault, 2), (b.config, 0), (pd_of(&pool), 1), (b.vault, 0), (pid(), 0), (ld, 0)];
        let both = exec_payload_v5(&k, &[set37(5), (6, vec![3, 1, 4, 2], vec![4, 0, 0, 0])], &[], &[]);
        // two key moves (the pool's and the vault program's own)
        let k2 = [(pd_of(&pool), 1u8), (vault, 2), (b.vault, 0), (b.config, 0), (own_pd, 1), (ld, 0)];
        let two_keys = exec_payload_v5(&k2, &[(5, vec![0, 1, 2, 3], vec![4, 0, 0, 0]), (5, vec![4, 1, 2, 3], vec![4, 0, 0, 0])], &[], &[]);
        // [op 67 shape, 37]
        let k3 = [(pool_cfg, 1u8), (vault, 2), (b.config, 0), (pool, 0), (ptr, 1), (pid(), 0)];
        let pool_and_37 = exec_payload_v5(&k3, &[(3, vec![0, 1, 2], op67.clone()), (5, vec![4, 1, 2], vec![ix::SET_GOVERNANCE])], &[], &[]);
        for (what, p) in [("[37, tag 4]", &both), ("two tag 4", &two_keys), ("[op 67, 37]", &pool_and_37)] {
            rekey(&mut g);
            assert_eq!(v1_propose(&mut g, p), refuse, "ONE: {what} in one proposal");
        }
        // each alone finalizes
        let k4 = [(pool_cfg, 1u8), (vault, 2), (b.config, 0), (pool, 0)];
        for p in [gov_payload(&sg_keys(&g, &b.config), vec![ix::SET_GOVERNANCE]), key_payload(&key_keys(&g, &pd_of(&pool), &b.vault, &b.config)),
            exec_payload_v5(&k4, &[(3, vec![0, 1, 2], op67.clone())], &[], &[])] {
            rekey(&mut g);
            let idx = v1_propose(&mut g, &p).expect("one handover step finalizes");
            close(&mut g, idx);
        }
    }

    #[test]
    /// V7 r4b (reviewer H-F2): the pool's op 67 (by its shape) moves an authority, so it waits the vault's guard.
    fn gov_pool_handover_waits_the_guard() {
        use crate::instructions::propose5::moves_authority;
        let (mut g, b, pool, _) = two_vaults();
        let mut op67 = vec![67u8];
        op67.extend_from_slice(&b.vault.to_bytes());
        let p = exec_payload_v5(&[(Pubkey::new_unique(), 1u8), (g.vault, 2), (b.config, 0), (pool, 0)], &[(3, vec![0, 1, 2], op67)], &[], &[]);
        assert!(moves_authority(&crate::payload::ExecView::parse5(&p).unwrap(), &g.vault.to_bytes(), true).unwrap(), "op 67 moves an authority");
        rekey(&mut g);
        let idx = v1_propose(&mut g, &p).expect("finalizes");
        assert_eq!(rd_u32(&g.prop(idx), P_TIME_LOCK), 0, "lock 0, guard 0: no wait");
        close(&mut g, idx);
        let guard = 3 * AUTH_MIN_LOCK_SECS;
        g.set_cfg(|c| c[C_AUTH_MIN..C_AUTH_MIN + 4].copy_from_slice(&guard.to_le_bytes()));
        rekey(&mut g);
        let idx = v1_propose(&mut g, &p).expect("finalizes");
        assert_eq!(rd_u32(&g.prop(idx), P_TIME_LOCK), guard, "GUARD: op 67 waits the 3-day guard");
    }

    #[test]
    fn gov_steps_wait_the_vaults_own_settings() {
        use crate::instructions::propose5::moves_authority;
        let (mut g, b, pool, _) = two_vaults();
        let vault = g.vault.to_bytes();
        let sg = gov_payload(&sg_keys(&g, &b.config), vec![ix::SET_GOVERNANCE]);
        let km = key_payload(&key_keys(&g, &pd_of(&pool), &b.vault, &b.config));
        for p in [&sg, &km] {
            assert!(moves_authority(&crate::payload::ExecView::parse5(p).unwrap(), &vault, true).unwrap(), "an authority move");
        }
        assert_eq!(rd_u32(&g.cfg(), C_TIME_LOCK), 0, "GfAe: lock 0");
        for p in [&sg, &km] {
            rekey(&mut g);
            let idx = v1_propose(&mut g, p).expect("finalizes");
            assert_eq!(rd_u32(&g.prop(idx), P_TIME_LOCK), 0, "NO FLOOR: lock 0, guard 0, waits nothing");
            close(&mut g, idx);
        }
        let guard = 3 * AUTH_MIN_LOCK_SECS;
        g.set_cfg(|c| c[C_AUTH_MIN..C_AUTH_MIN + 4].copy_from_slice(&guard.to_le_bytes()));
        for p in [&sg, &km] {
            rekey(&mut g);
            let idx = v1_propose(&mut g, p).expect("finalizes");
            assert_eq!(rd_u32(&g.prop(idx), P_TIME_LOCK), guard, "MOVE: waits the 3-day guard");
            close(&mut g, idx);
        }
        g.set_cfg(|c| c[C_AUTH_MIN..C_AUTH_MIN + 4].fill(0));
        let target = g.funded(SOL);
        let t7 = exec_payload_v5(&[(pd_of(&pool), 1), (g.vault, 2), (target, 2), (loader_key(), 0)], &[(3, vec![0, 1, 2], vec![7, 0, 0, 0])], &[], &[]);
        rekey(&mut g);
        let idx = v1_propose(&mut g, &t7).expect("tag 7 finalizes");
        assert_eq!(rd_u32(&g.prop(idx), P_TIME_LOCK), AUTH_MIN_LOCK_SECS, "a tag 7 to a signing key keeps its 24 h floor");
    }

    /// V7 r4 final (reviewer R4F-1): anyone may enlarge a ProgramData (loader ExtendProgram needs no authority). The three
    /// loader steps a vault takes (a governance Upgrade, a tag 4 key move, a tag 7) must stay well under 1.4M CU with
    /// the target ProgramData at the 10 MiB maximum: execute5 compares only the loader header, not a hash of it all.
    /// Sizes as on mainnet: the pool's ProgramData is 420,805 B and its new binary (the stand-in, zero-padded) 420,000 B,
    /// so the Upgrade's buffer checks cost what the real pool's do. The freeze gate's CU table reads the R4F1 lines.
    #[test]
    fn gov_loader_steps_ignore_programdata_size() {
        const MAX: usize = 10 * 1024 * 1024;
        const POOL_PD: usize = 420_805;
        let mut seen = Vec::new();
        for size in [POOL_PD, MAX] {
            let (mut g, b, pool, elf) = two_vaults();
            let pool_pd = pd_of(&pool);
            let a = g.acc.get_mut(&pool_pd).unwrap();
            a.resize(size, 0);
            a.set_lamports(1_000 * SOL);
            let mut new_elf = elf.clone();
            new_elf.resize(420_000, 0);
            let r = upgrade_pool(&mut g, &pool, &new_elf);
            println!("R4F1 upgrade at {size} B: {} CU {r:?}", g.cu);
            r.expect("the governance Upgrade");
            let up = g.cu;
            let r = move_key(&mut g, &pool, &b.config);
            println!("R4F1 tag4 at {size} B: {} CU {r:?}", g.cu);
            r.expect("tag 4");
            let t4 = g.cu;
            // tag 7 on a fresh pair (the key above went to B): a signing target, its 24 h floor.
            let (mut g, _, pool, _) = two_vaults();
            let pool_pd = pd_of(&pool);
            let a = g.acc.get_mut(&pool_pd).unwrap();
            a.resize(size, 0);
            a.set_lamports(1_000 * SOL);
            let target = g.funded(SOL);
            let keys = [(pool_pd, 1), (g.vault, 2), (target, 2), (loader_key(), 0)];
            rekey(&mut g);
            let idx = v1_propose(&mut g, &exec_payload_v5(&keys, &[(3, vec![0, 1, 2], vec![7, 0, 0, 0])], &[], &[])).expect("tag 7 finalizes");
            let unlock = v1_approve(&mut g, idx, &[0, 1, 2]);
            g.now(unlock.max(g.m.sysvars.clock.unix_timestamp));
            let mut ix = g.execute5_ix(idx, &run_keys(&keys), &[]);
            ix.accounts[5 + 2].is_signer = true;
            let r = g.run(&ix);
            println!("R4F1 tag7 at {size} B: {} CU {r:?}", g.cu);
            r.expect("tag 7");
            assert_eq!(programdata_authority(&g, &pool_pd), Some(target));
            let t7 = g.cu;
            println!("R4F1 CU programdata={size} B: upgrade {up} tag4 {t4} tag7 {t7}");
            for cu in [up, t4, t7] {
                assert!(cu < 1_300_000, "R4F-1: a loader step at {size} B costs {cu} CU");
            }
            seen.push((up, t4, t7));
        }
        // the 10 MiB run costs no more than CPI serialization over the normal one (cpi_bytes_per_unit 250: ~42k per CPI)
        let (n, p) = (seen[0], seen[1]);
        for (a, b) in [(n.0, p.0), (n.1, p.1), (n.2, p.2)] {
            assert!(b < a + 100_000, "R4F-1: {a} CU at normal size, {b} CU at 10 MiB");
        }
    }
