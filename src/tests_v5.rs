// v5 tests (ONE-PUSH-DESIGN-v4.md section 9, increments 3 onward). Included into `mod tests` of tests.rs, so the
// harness (Env, leaf, master, err, ...) is shared.

    use crate::v5::*;

    // ---------------- increment 3: layout 5, wire format, digest, CreateMultisig5 (invariants 4, 38 base, 42) ----------------

    /// A settings policy in ConfigChange v3 wire format (1.15), every section present (what CreateMultisig5 takes).
    #[derive(Clone)]
    struct Pol {
        /// (seat, link, scheme, role, shared)
        seats: Vec<(u8, [u8; 32], u8, u8, u8)>,
        m: u8,
        h: u8,
        flags: u8,
        lock: u32,
        v: u8,
        agent_veto: u8,
        /// (key, type: 0 proposer-only / 1 member device, limit)
        proposers: Vec<([u8; 32], u8, u8)>,
        allow: Vec<[u8; 32]>,
        extras: Vec<[u8; 96]>,
        /// ROLES section: (seat, role, shared)
        roles: Vec<(u8, u8, u8)>,
        /// SCOPE bytes per agent seat (seat, bytes); an agent seat without an entry gets `scope_bytes()`.
        scopes: Vec<(u8, Vec<u8>)>,
        /// D2 GUARD section (guard seconds, flags); None = no section, the guard off.
        guard: Option<(u32, u8)>,
    }
    /// SCOPE bytes of a one-asset agent (only used to show agents are refused before increment 10).
    fn scope_bytes() -> Vec<u8> {
        let mut s = vec![1u8, 1];
        s.extend_from_slice(&0u16.to_le_bytes());
        s.extend_from_slice(&86_400u32.to_le_bytes());
        s.extend_from_slice(&NATIVE_MINT);
        s.extend_from_slice(&1u64.to_le_bytes());
        s.extend_from_slice(&1u64.to_le_bytes());
        s
    }
    impl Pol {
        /// n human seats 0..n with the chain links of the harness, M = m, H = 1, V = 0; the Env's device as a member
        /// device with limit 1; System program allowed.
        fn humans(e: &Env, n: usize, m: u8, lock: u32) -> Self {
            Pol {
                seats: (0..n).map(|i| (i as u8, leaf(i, 0), SCHEME_WOTS_K256_W16, 0, 0)).collect(),
                m, h: 1, flags: 0, lock, v: 0, agent_veto: 0,
                proposers: vec![(e.proposer.to_bytes(), 1, 1)],
                allow: vec![SYSTEM_PROGRAM],
                extras: vec![],
                roles: vec![],
                scopes: vec![],
                guard: None,
            }
        }
        fn scope_of(&self, seat: u8) -> Vec<u8> {
            self.scopes.iter().find(|x| x.0 == seat).map_or_else(scope_bytes, |x| x.1.clone())
        }
        fn bytes(&self) -> Vec<u8> {
            let mut b = vec![3u8, if self.guard.is_some() { SEC_ALL | SEC_GUARD } else { SEC_ALL }];
            b.push(0); // remove_mask
            b.push(self.seats.iter().fold(0u8, |a, s| a | 1 << s.0));
            let mut seats = self.seats.clone();
            seats.sort_by_key(|s| s.0);
            for (seat, link, scheme, role, shared) in &seats {
                b.extend_from_slice(link);
                b.extend_from_slice(&[*scheme, *role, *shared]);
                if *role == 1 {
                    b.extend_from_slice(&self.scope_of(*seat));
                }
            }
            b.extend_from_slice(&[self.m, self.h, self.flags]);
            b.extend_from_slice(&self.lock.to_le_bytes());
            b.extend_from_slice(&[self.v, self.agent_veto]);
            b.push(self.proposers.len() as u8);
            for (k, t, l) in &self.proposers {
                b.extend_from_slice(k);
                b.extend_from_slice(&[*t, *l]);
            }
            b.push(self.allow.len() as u8);
            for a in &self.allow {
                b.extend_from_slice(a);
            }
            b.push(self.extras.len() as u8);
            for x in &self.extras {
                b.extend_from_slice(x);
            }
            b.push(self.roles.iter().fold(0u8, |a, r| a | 1 << r.0));
            for (seat, role, shared) in &self.roles {
                b.extend_from_slice(&[*role, *shared]);
                if *role == 1 {
                    b.extend_from_slice(&self.scope_of(*seat));
                }
            }
            if let Some((g, f)) = self.guard {
                b.extend_from_slice(&g.to_le_bytes());
                b.push(f);
            }
            b
        }
    }

    impl Env {
        fn create5_ix(&self, policy: &[u8]) -> Instruction {
            let d = [&[ix::CREATE_MULTISIG5][..], &self.id, &self.salt, policy].concat();
            self.create_ix(d)
        }
        fn create5(&mut self, policy: &[u8]) -> Result<(), InstructionError> {
            let ix = self.create5_ix(policy);
            self.run(&ix)?;
            self.n = self.cfg()[C_MEMBER_COUNT] as usize;
            self.acc.insert(self.vault, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
            Ok(())
        }
    }

    fn hex32(s: &str) -> [u8; 32] {
        let mut o = [0u8; 32];
        for i in 0..32 {
            o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        o
    }
    /// test-fixtures/golden/policy_digest.py, vector A (computed from field values, not from config bytes).
    const GOLDEN_A: &str = "bded0d93ab472bec8ecc6930b3239a76b6e40036a40631fa50c28583f47ae0ff";
    /// Vector B: every digest input non-zero.
    const GOLDEN_B: &str = "509e1101ff9c64ad095d766a792256d999326d23499b31043b39bd8397173aed";

    /// The policy of golden vector A: 2-of-3 humans, seat 1 shared, lock 3,600; the Env's device ([0xA1; 32]) as a
    /// member device with limit 1 and [0xB2; 32] proposer-only with limit 2; System and Token allowed.
    fn golden_policy(e: &Env) -> Pol {
        let mut p = Pol::humans(e, 3, 2, 3_600);
        p.seats[1].4 = 1;
        p.proposers.push(([0xB2; 32], 0, 2));
        p.allow = vec![SYSTEM_PROGRAM, TOKEN_PROGRAM];
        p
    }

    #[test]
    fn create5_writes_layout_5() {
        let mut e = Env::new();
        assert_eq!(e.proposer.to_bytes(), [0xA1; 32], "vector A assumes this device");
        e.create5(&golden_policy(&e).bytes()).expect("create5");
        let c = e.cfg();
        let owner = e.get(&e.config).owner().to_bytes();
        assert_eq!(owner, crate::ID);
        assert_eq!(c.len(), CONFIG5_SPACE);
        assert_eq!((c[C_TYPE], c[C_VERSION]), (TYPE_CONFIG, LAYOUT_V5));
        assert_eq!(key_at(&c, C_MULTISIG_ID), &e.id);
        assert_eq!(key_at(&c, C_VAULT), &e.vault.to_bytes());
        assert_eq!((c[C_THRESHOLD], c[C_MEMBER_COUNT], c[C_MEMBER_MASK], c[C_FLAGS]), (2, 3, 0b111, 0));
        assert_eq!(rd_u32(&c, C_TIME_LOCK), 3_600);
        for i in 0..8 {
            assert_eq!(c[C_SCHEME + i], if i < 3 { SCHEME_WOTS_K256_W16 } else { 0 });
            assert_eq!(key_at(&c, C_LEAVES + 32 * i), &if i < 3 { leaf(i, 0) } else { [0u8; 32] });
            assert_eq!(rd_u32(&c, C_SLOT_EPOCH + 4 * i), 0);
        }
        assert_eq!(c[C_PROPOSER_COUNT], 2);
        assert_eq!(key_at(&c, proposer_at(0)), &[0xA1; 32]);
        assert_eq!(key_at(&c, proposer_at(1)), &[0xB2; 32]);
        assert_eq!(&c[C_PROPOSER_LIMIT..C_PROPOSER_LIMIT + 8], &[1, 2, 0, 0, 0, 0, 0, 0]);
        assert_eq!(c[C_MEMBER_DEVICE_MASK], 0b01);
        assert!(c[C_PROPOSER_OPEN..C_PROPOSER_OPEN + 32].iter().all(|b| *b == 0));
        assert_eq!(c[C_ALLOWLIST_COUNT], 2);
        assert_eq!(key_at(&c, C_ALLOWLIST + 32), &TOKEN_PROGRAM);
        assert_eq!((c[C_VETO_THRESHOLD], c[C_HUMAN_FLOOR], c[C_AGENT_MASK], c[C_AGENT_VETO_MASK]), (0, 1, 0, 0));
        assert_eq!((c[C_LANE_BITS], c[C_EXTRA_COUNT], c[C_SHARED_SEAT_MASK]), (0, 0, 0b010));
        assert_eq!(rd_u64(&c, C_OPEN_NONCE), 0);
        assert_eq!(rd_u64(&c, C_LAST_NONCE), 0);
        assert_eq!(rd_u64(&c, C_NEXT_EXEC), 1, "head = last + 1");
        assert_eq!(rd_i64(&c, C_HEAD_SINCE), T0);
        assert_eq!(rd_u64(&c, C_LAST_LANE), 0);
        assert_eq!(rd_u32(&c, C_SETTINGS_EPOCH), 0);
        assert!(c[C_EXTRAS..C_TAIL].iter().all(|b| *b == 0), "extras and scope records zero");
        assert!(c[C_RESERVED5..C_RESERVED5 + 4].iter().all(|b| *b == 0) && c[C_TAIL..].iter().all(|b| *b == 0));
        assert_eq!(key_at(&c, C_POLICY_DIGEST), &hex32(GOLDEN_A), "golden vector A (policy_digest.py)");
        assert_eq!(policy_digest(&c), hex32(GOLDEN_A), "the host digest agrees");
        assert_eq!(check_config5(&owner, &c), Ok(()));
    }

    /// Golden vector B: every digest input non-zero, written at its 1.3 / 1.4 offset; and the digest ignores exactly
    /// what 1.5 leaves out (links, seat epochs, counters, lane bits, head, head_since, last, last_lane, window state).
    #[test]
    fn policy_digest_golden_vectors() {
        let mut c = vec![0u8; CONFIG5_SPACE];
        c[C_THRESHOLD] = 3;
        c[C_MEMBER_MASK] = 0b0010_1111;
        c[C_FLAGS] = 1;
        wr_u32(&mut c, C_TIME_LOCK, 0x0102_0304);
        c[C_SCHEME..C_SCHEME + 8].copy_from_slice(&[2, 2, 2, 2, 0, 2, 0, 0]);
        c[C_PROPOSER_COUNT] = 8;
        for j in 0..8 {
            c[proposer_at(j)..proposer_at(j) + 32].fill(0x10 + j as u8);
            c[C_PROPOSER_LIMIT + j] = j as u8 + 1;
        }
        c[C_MEMBER_DEVICE_MASK] = 0xA5;
        c[C_ALLOWLIST_COUNT] = 16;
        for i in 0..16 {
            c[C_ALLOWLIST + 32 * i..C_ALLOWLIST + 32 * i + 32].fill(0x40 + i as u8);
        }
        c[C_VETO_THRESHOLD] = 2;
        c[C_HUMAN_FLOOR] = 2;
        c[C_AGENT_MASK] = 0x05;
        c[C_AGENT_VETO_MASK] = 0x01;
        c[C_SHARED_SEAT_MASK] = 0x02;
        c[C_EXTRA_COUNT] = 3;
        for i in 0..3 {
            for k in 0..96 {
                c[C_EXTRAS + 96 * i + k] = ((96 * i + k) % 251) as u8;
            }
        }
        for s in 0..8 {
            let r = C_AGENT_SCOPE + SCOPE_LEN * s;
            let n = s % 4 + 1;
            c[r + S_KINDS] = s as u8 + 1;
            c[r + S_N_ASSETS] = n as u8;
            c[r + S_EXTRAS_MASK..r + S_EXTRAS_MASK + 2].copy_from_slice(&(0x0100u16 + s as u16).to_le_bytes());
            wr_u32(&mut c, r + S_PERIOD, 3_600 + s as u32);
            for a in 0..n {
                let o = r + S_ASSETS + ASSET_LEN * a;
                c[o..o + 32].fill(0x80 + 4 * s as u8 + a as u8);
                wr_u64(&mut c, o + 32, 1000 * s as u64 + a as u64 + 1);
                wr_u64(&mut c, o + 40, 2000 * s as u64 + a as u64 + 1);
            }
        }
        let d = policy_digest(&c);
        assert_eq!(d, hex32(GOLDEN_B), "golden vector B (policy_digest.py)");

        // Left out of the digest: changing any of these changes nothing.
        let mut x = c.clone();
        x[C_LEAVES..C_LEAVES + 256].fill(0x33);
        x[C_SLOT_EPOCH..C_SLOT_EPOCH + 32].fill(0x44);
        wr_u64(&mut x, C_LAST_NONCE, 77);
        wr_u32(&mut x, C_SETTINGS_EPOCH, 9);
        x[C_LANE_BITS] = 0xFF;
        wr_u64(&mut x, C_NEXT_EXEC, 5);
        wr_i64(&mut x, C_HEAD_SINCE, 123);
        wr_u64(&mut x, C_LAST_LANE, 8);
        x[C_PROPOSER_OPEN..C_PROPOSER_OPEN + 32].fill(0x55);
        for s in 0..8 {
            let r = C_AGENT_SCOPE + SCOPE_LEN * s;
            wr_i64(&mut x, r + S_WINDOW_START, 12_345);
            for a in 0..4 {
                wr_u64(&mut x, r + S_ASSETS + ASSET_LEN * a + 48, 999);
            }
        }
        assert_eq!(policy_digest(&x), d, "links, epochs, counters, queue state and window state are not policy");

        // Every policy byte is in it: flip one byte of each input field in turn.
        let mut inputs = vec![C_THRESHOLD, C_MEMBER_MASK, C_FLAGS, C_TIME_LOCK + 3, C_SCHEME + 7, C_PROPOSER_COUNT,
            proposer_at(3) + 31, proposer_at(4), proposer_at(7) + 31, C_PROPOSER_LIMIT + 7, C_MEMBER_DEVICE_MASK,
            C_ALLOWLIST_COUNT, C_ALLOWLIST + 32 * 15 + 31, C_VETO_THRESHOLD, C_HUMAN_FLOOR, C_AGENT_MASK,
            C_AGENT_VETO_MASK, C_SHARED_SEAT_MASK, C_EXTRA_COUNT, C_EXTRAS, C_EXTRAS + 96 * 16 - 1];
        for s in [0usize, 7] {
            let r = C_AGENT_SCOPE + SCOPE_LEN * s;
            inputs.extend([r + S_KINDS, r + S_N_ASSETS, r + S_EXTRAS_MASK + 1, r + S_PERIOD + 3]);
            for a in 0..4 {
                let o = r + S_ASSETS + ASSET_LEN * a;
                inputs.extend([o, o + 31, o + 32, o + 47]);
            }
        }
        for at in inputs {
            let mut y = c.clone();
            y[at] ^= 0x01;
            assert_ne!(policy_digest(&y), d, "byte {at} is a policy input");
        }
    }

    /// Increment 3 creates humans-only vaults: a test of each bound of invariant 38 that applies to them.
    #[test]
    fn settings_validation_v5() {
        let cases: Vec<(&str, Box<dyn Fn(&mut Pol)>, VaultError)> = vec![
            ("M = 0", Box::new(|p| p.m = 0), VaultError::InvalidThreshold),
            ("no spare seat", Box::new(|p| p.m = 3), VaultError::NoMargin),
            ("H = 0", Box::new(|p| p.h = 0), VaultError::InvalidThreshold),
            ("H > M", Box::new(|p| p.h = 3), VaultError::InvalidThreshold),
            ("zero link", Box::new(|p| p.seats[1].1 = [0u8; 32]), VaultError::InvalidMemberSet),
            ("same link twice", Box::new(|p| p.seats[2].1 = p.seats[0].1), VaultError::DuplicateLeaf),
            ("scheme 1", Box::new(|p| p.seats[0].2 = 1), VaultError::UnsupportedScheme),
            ("agent role before increment 10", Box::new(|p| p.seats[2].3 = 1), VaultError::InvalidMemberSet),
            ("proposer zero", Box::new(|p| p.proposers[0].0 = [0u8; 32]), VaultError::InvalidProposers),
            ("proposer twice", Box::new(|p| p.proposers.push((p.proposers[0].0, 0, 2))), VaultError::InvalidProposers),
            ("9 proposers", Box::new(|p| p.proposers = (0..9).map(|j| ([0x10 + j as u8; 32], 0, 1)).collect()), VaultError::InvalidProposers),
            ("allowlist out of order", Box::new(|p| p.allow = vec![TOKEN_PROGRAM, SYSTEM_PROGRAM]), VaultError::InvalidAllowlist),
            ("allowlist twice", Box::new(|p| p.allow = vec![TOKEN_PROGRAM, TOKEN_PROGRAM]), VaultError::InvalidAllowlist),
            ("17 programs", Box::new(|p| p.allow = (0..17).map(|i| [0x40 + i as u8; 32]).collect()), VaultError::InvalidAllowlist),
            ("denied program", Box::new(|p| p.allow = vec![SYSTEM_PROGRAM, COMPUTE_BUDGET]), VaultError::DeniedProgram),
            // GOV-POINTER.md: the loader may be listed by any vault (it grants nothing); this program may not.
            ("this program listed", Box::new(|p| p.allow = vec![SYSTEM_PROGRAM, crate::ID]), VaultError::DeniedProgram),
            ("unknown flag", Box::new(|p| p.flags = 2), VaultError::InvalidFlags),
            ("lock over 14 days", Box::new(|p| p.lock = MAX_TIME_LOCK_SECS + 1), VaultError::TimeLockOutOfRange),
            ("agent veto mask outside the agents", Box::new(|p| p.agent_veto = 0b001), VaultError::InvalidMemberSet),
            ("a listed proposer with limit 0 (audit r1)", Box::new(|p| p.proposers[0].2 = 0), VaultError::InvalidProposers),
            ("a veto threshold with lock 0 (audit r1)", Box::new(|p| p.v = 1), VaultError::TimeLockOutOfRange),
        ];
        for (what, f, want) in cases {
            let mut e = Env::new();
            let mut p = Pol::humans(&e, 3, 2, 0);
            f(&mut p);
            assert_eq!(e.create5(&p.bytes()), Err(err(want)), "{what}");
            assert_eq!(e.get(&e.config).data().len(), 0, "{what}: nothing created");
        }
        // The edges that are valid.
        for f in [
            Box::new(|p: &mut Pol| p.h = 2) as Box<dyn Fn(&mut Pol)>,
            Box::new(|p: &mut Pol| p.lock = MAX_TIME_LOCK_SECS),
            Box::new(|p: &mut Pol| p.flags = FLAG_OPEN_MODE),
            Box::new(|p: &mut Pol| p.proposers = vec![]),
            Box::new(|p: &mut Pol| p.proposers = (0..8).map(|j| ([0x10 + j as u8; 32], (j % 2) as u8, j as u8 + 1)).collect()),
            Box::new(|p: &mut Pol| p.allow = vec![]),
            Box::new(|p: &mut Pol| p.allow = (0..16).map(|i| [0x40 + i as u8; 32]).collect()),
            Box::new(|p: &mut Pol| p.seats = vec![(1, leaf(1, 0), 2, 0, 1), (6, leaf(6, 0), 2, 0, 0), (7, leaf(7, 0), 2, 0, 1)]),
        ] {
            let mut e = Env::new();
            let mut p = Pol::humans(&e, 3, 2, 0);
            f(&mut p);
            e.create5(&p.bytes()).expect("valid edge");
        }
        // Eight proposers land at 392.. and 1104..
        let mut e = Env::new();
        let mut p = Pol::humans(&e, 3, 2, 0);
        p.proposers = (0..8).map(|j| ([0x10 + j as u8; 32], (j % 2) as u8, j as u8 + 1)).collect();
        e.create5(&p.bytes()).unwrap();
        let c = e.cfg();
        for j in 0..8 {
            assert_eq!(key_at(&c, proposer_at(j)), &[0x10 + j as u8; 32]);
            assert_eq!(c[C_PROPOSER_LIMIT + j], j as u8 + 1);
        }
        assert_eq!(c[C_MEMBER_DEVICE_MASK], 0b1010_1010);
    }

    #[test]
    fn v_above_vetoers_refused() {
        for v in 0..=4u8 {
            let mut e = Env::new();
            let mut p = Pol::humans(&e, 3, 2, 3_600); // a veto needs a lock
            p.v = v;
            let r = e.create5(&p.bytes());
            if v <= 3 {
                r.expect("0 = off, 1..=3 = at most the three human vetoers");
                assert_eq!(e.cfg()[C_VETO_THRESHOLD], v);
            } else {
                assert_eq!(r, Err(err(VaultError::InvalidThreshold)), "V = 4 > 3 vetoers");
            }
        }
    }

    #[test]
    fn governance_takes_any_lock_and_open_mode_and_any_valid_v() {
        // V7 (owner 12-10): no 7-day floor and no open-mode ban for the governance vault; GfAe is lock 0, open mode.
        let mut e = Env::governance();
        let mut p = Pol::humans(&e, 3, 2, 0);
        p.flags = FLAG_OPEN_MODE;
        p.allow = vec![SYSTEM_PROGRAM, BPF_LOADER_UPGRADEABLE];
        e.create5(&p.bytes()).expect("governance at lock 0, open mode");
        assert_eq!((e.cfg()[C_FLAGS], rd_u32(&e.cfg(), C_TIME_LOCK)), (FLAG_OPEN_MODE, 0));
        let mut e = Env::governance();
        let p = Pol::humans(&e, 3, 2, MAX_TIME_LOCK_SECS + 1);
        assert_eq!(e.create5(&p.bytes()), Err(err(VaultError::TimeLockOutOfRange)), "the 14-day cap still holds");
        for v in 0..=3u8 {
            let mut e = Env::governance();
            let mut p = Pol::humans(&e, 3, 2, GOV_MIN_TIME_LOCK_SECS);
            p.v = v;
            p.allow = vec![SYSTEM_PROGRAM, BPF_LOADER_UPGRADEABLE];
            e.create5(&p.bytes()).expect("the creator's choice of V");
        }
    }

    #[test]
    fn extra_count_must_be_zero() {
        let mut e = Env::new();
        let mut p = Pol::humans(&e, 3, 2, 0);
        let mut slot = [0u8; 96];
        slot[0..32].copy_from_slice(&TOKEN_PROGRAM);
        slot[33] = 1;
        p.extras = vec![slot];
        assert_eq!(e.create5(&p.bytes()), Err(err(VaultError::MalformedData)), "owner decision (a) = A1: extras ship empty");
    }

    /// M22: one encoding; unknown bits, values out of range, non-canonical order and trailing bytes are refused.
    #[test]
    fn canonical_wire_format_refuses_unknown_bits_trailing_bytes_and_order() {
        let e0 = Env::new();
        let good = Pol::humans(&e0, 3, 2, 0).bytes();
        let members_end = 4 + 3 * 35; // version, mask, remove, add, 3 x (link, scheme, role, shared)
        let mut cases: Vec<(&str, Vec<u8>, VaultError)> = vec![];
        let mut b = good.clone();
        b[0] = 2;
        cases.push(("version 2", b, VaultError::MalformedData));
        let mut b = good.clone();
        b[1] = 0xFF;
        cases.push(("bit 7 of the section mask", b, VaultError::MalformedData));
        let mut b = good.clone();
        b[1] = 0x7E;
        cases.push(("create without MEMBERS", b, VaultError::MalformedData));
        let mut b = good.clone();
        b.push(0);
        cases.push(("one trailing byte", b, VaultError::TrailingBytes));
        cases.push(("truncated", good[..good.len() - 1].to_vec(), VaultError::MalformedData));
        cases.push(("empty", vec![], VaultError::MalformedData));
        let mut b = good.clone();
        b[2] = 0b1000;
        cases.push(("remove an empty seat", b, VaultError::InvalidMemberSet));
        let mut b = good.clone();
        b[4 + 32 + 1] = 2;
        cases.push(("role 2", b, VaultError::MalformedData));
        let mut b = good.clone();
        b[4 + 32 + 2] = 2;
        cases.push(("shared 2", b, VaultError::MalformedData));
        let mut p = Pol::humans(&e0, 3, 2, 0);
        p.proposers[0].1 = 2;
        cases.push(("proposer type 2", p.bytes(), VaultError::MalformedData));
        let mut p = Pol::humans(&e0, 3, 2, 0);
        p.roles = vec![(0, 0, 1)];
        cases.push(("ROLES on a seat being added", p.bytes(), VaultError::InvalidMemberSet));
        let _ = members_end;
        for (what, b, want) in cases {
            let mut e = Env::new();
            assert_eq!(e.create5(&b), Err(err(want)), "{what}");
        }
        Env::new().create5(&good).expect("the canonical bytes");
    }

    /// 1.3: every reserved byte and the tail must be zero, and every v5 handler that reads the config refuses
    /// otherwise; C_OPEN_NONCE is always 0 in v5.
    #[test]
    fn non_zero_reserved_or_tail_byte_refused() {
        let mut e = Env::new();
        e.create5(&Pol::humans(&e, 3, 2, 0).bytes()).unwrap();
        let c = e.cfg();
        let id = crate::ID;
        assert_eq!(check_config5(&id, &c), Ok(()));
        for at in [C_RESERVED5, C_RESERVED5 + 3, C_OPEN_NONCE, C_OPEN_NONCE + 7, C_TAIL, C_TAIL + 200, CONFIG5_SPACE - 1] {
            let mut x = c.clone();
            x[at] = 1;
            assert_eq!(check_config5(&id, &x), Err(err_p(VaultError::InvalidAccountType)), "byte {at}");
        }
        let mut x = c.clone();
        x[C_VERSION] = 4;
        assert_eq!(check_config5(&id, &x), Err(err_p(VaultError::InvalidAccountType)));
        assert_eq!(check_config5(&id, &c[..CONFIG_SPACE]), Err(err_p(VaultError::InvalidAccountType)));
        assert_eq!(check_config5(&[9u8; 32], &c), Err(err_p(VaultError::InvalidAccountOwner)));
    }
    fn err_p(e: VaultError) -> pinocchio::error::ProgramError {
        e.into()
    }

    /// Invariant 42: v4 tags fail on a v5 config; CreateMultisig5 cannot overwrite an existing (v4) config.
    #[test]
    fn v5_handlers_refuse_v4_accounts_and_back() {
        let mut e = Env::new();
        e.create5(&Pol::humans(&e, 3, 2, 0).bytes()).unwrap();
        let before = e.cfg();
        let (p, _) = e.pdas(1);
        let payload = transfer_payload(&e, Pubkey::new_unique(), SOL);
        let mut v4: Vec<(&str, Instruction)> = vec![
            ("Propose 11", e.propose_ix(ix::PROPOSE_EXEC, 1, T0 + 86_400, payload.len(), &payload, true)),
            ("ProposeConfig 15", e.propose_ix(ix::PROPOSE_CONFIG, 1, T0 + 86_400, 4, &[1, 2, 0, 0], true)),
            ("ProposeIntent 17", e.propose_ix(ix::PROPOSE_INTENT, 1, T0 + 86_400, payload.len(), &payload, true)),
            ("Append 12", { let mut i = e.propose_ix(ix::APPEND_CHUNK, 1, 0, 0, &[], false); i.accounts.truncate(4); i }),
            ("Finalize 13", { let mut i = e.propose_ix(ix::FINALIZE, 1, 0, 0, &[], false); i.data.truncate(1); i.accounts.truncate(4); i }),
            ("Approve 5", Instruction::new_with_bytes(pid(), &[&[ix::APPROVE, 0][..], &[0u8; 32], &[0u8; WOTS_SIG_LEN]].concat(),
                vec![AccountMeta::new(e.config, false), AccountMeta::new(p, false)])),
            ("Retire 19", e.retire_ix(0, &[0u8; WOTS_SIG_LEN], &[0u8; 211])),
            ("Cancel 8", e.cancel_ix(1, Some(e.proposer))),
            ("ExecuteExec 14", e.execute_ix(1, &transfer_keys(&e, Pubkey::new_unique()))),
            ("MemberOpen 20", e.member_open_ix(e.proposer, KIND_CONFIG, 1, T0 + 86_400, &[1, 2, 0, 0], 0, master(0, 0))),
        ];
        let mut ex = e.execute_ix(1, &[]);
        ex.data[0] = ix::EXECUTE_CONFIG;
        v4.push(("ExecuteConfig 16", ex));
        let mut ex = e.execute_ix(1, &[]);
        ex.data[0] = ix::EXECUTE_INTENT;
        v4.push(("ExecuteIntent 18", ex));
        for (what, i) in v4 {
            assert!(e.run(&i).is_err(), "{what} on a v5 config");
            assert_eq!(e.cfg(), before, "{what} changed nothing");
        }
        assert_eq!(
            e.run(&e.propose_ix(ix::PROPOSE_EXEC, 1, T0 + 86_400, payload.len(), &payload, true)),
            Err(err(VaultError::InvalidAccountType)),
            "check_config requires version 4"
        );

        // And back: CreateMultisig5 never overwrites a v4 config under the same id.
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let before = e.cfg();
        assert_eq!(e.create5(&Pol::humans(&e, 3, 2, 0).bytes()), Err(err(VaultError::AlreadyInitialized)));
        assert_eq!(e.cfg(), before);
    }

    /// CreateMultisig5 keeps tag 3's binding of the id to the creating device and its salt.
    #[test]
    fn create5_binds_the_id_to_its_creator() {
        let mut e = Env::new();
        let pol = Pol::humans(&e, 3, 2, 0).bytes();
        let mut ix = e.create5_ix(&pol);
        ix.data[1 + 32] ^= 1; // another salt
        assert_eq!(e.run(&ix), Err(err(VaultError::NotCreator)));
        let mut ix = e.create5_ix(&pol);
        ix.accounts[0].is_signer = false;
        assert_eq!(e.run(&ix), Err(err(VaultError::MissingSignature)));
        e.create5(&pol).expect("the creator, with its salt");
    }

    /// Invariant 4 (base): a new v5 vault starts at epoch 0; no instruction available on a v5 config moves it yet
    /// (v4 tags are refused, invariant 42). Later increments add their instructions to this test.
    #[test]
    fn settings_epoch_moves_only_on_settings_execute() {
        let mut e = Env::new();
        e.create5(&Pol::humans(&e, 3, 2, 0).bytes()).unwrap();
        assert_eq!(rd_u32(&e.cfg(), C_SETTINGS_EPOCH), 0);
        // Increment 4: Propose5, Append5, Finalize5 and Approve5 leave it alone.
        e.set_cfg(|c| c[C_PROPOSER_LIMIT] = 255);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        e.run(&e.propose5_ix(KIND_EXEC, 1, T0 + 86_400, pay.len(), &pay[..10], false)).unwrap();
        e.run(&e.append5_ix(1, 10, &pay[10..], true)).unwrap();
        e.propose5(KIND_EXEC, 2, &pay).unwrap();
        e.run(&e.finalize5_ix(2)).unwrap_err();
        e.approve5(1, 0).unwrap();
        e.approve5(2, 1).unwrap();
        assert_eq!(rd_u32(&e.cfg(), C_SETTINGS_EPOCH), 0);
    }

    // ---------------- increment 4: v6 message, Propose5 / Append5 / Finalize5, Approve5 for humans ----------------
    // (invariants 1, 3, 20, 21, 22, 25, 32, 47; 18 and 42 for these tags)

    use crate::message::{vote_message, ACTION_APPROVE, ACTION_BURN, ACTION_OPEN_CONFIG, ACTION_VETO, MSG6_LEN};

    /// test-fixtures/golden/vote_message_v6.py: APPROVE of lane index 5, every field distinct.
    const GOLDEN_V6: &str = "72656461637465642d70712d7661756c743a766f74653a763601594b170036b5e9b05b94dfc6a0e1c00b3f9c6660c240cd6b3f564a699e7815e21111111111111111111111111111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222200040302013333333333333333333333333333333333333333333333333333333333333333050000000000008000444444444444444444444444444444444444444444444444444444444444444400f1536500000000060d0c0b0a5555555555555555555555555555555555555555555555555555555555555555";

    /// The 14 fields of a v6 message, as the test reads them from chain state (not through the program's builder).
    #[derive(Clone)]
    struct Msg6 {
        action: u8,
        program: [u8; 32],
        config: [u8; 32],
        vault: [u8; 32],
        cluster: u8,
        epoch: u32,
        digest: [u8; 32],
        idx: u64,
        kind: u8,
        hash: [u8; 32],
        valid_until: i64,
        seat: u8,
        seat_epoch: u32,
        next: [u8; 32],
    }
    impl Msg6 {
        fn bytes(&self) -> [u8; MSG6_LEN] {
            vote_message(self.action, &self.program, &self.config, &self.vault, self.cluster, self.epoch, &self.digest, self.idx, self.kind, &self.hash,
                self.valid_until, self.seat, self.seat_epoch, &self.next)
        }
    }

    impl Env {
        /// A humans-only v5 vault: n seats, M = m, H = 1, lock 0, the Env's device listed with limit 255.
        fn v5(n: usize, m: u8) -> Self {
            let mut e = Env::new();
            let mut p = Pol::humans(&e, n, m, 0);
            p.proposers[0].2 = 255; // the most a limit holds (0 is refused: audit r1)
            e.create5(&p.bytes()).expect("create5");
            e
        }
        fn propose5_ix(&self, kind: u8, idx: u64, valid_until: i64, payload_len: usize, inline: &[u8], finalize: bool) -> Instruction {
            let (p, b) = self.pdas(idx);
            let mut d = vec![ix::PROPOSE5, kind];
            d.extend_from_slice(&idx.to_le_bytes());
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
        fn propose5(&mut self, kind: u8, idx: u64, payload: &[u8]) -> Result<(), InstructionError> {
            let ix = self.propose5_ix(kind, idx, T0 + 7 * 86_400, payload.len(), payload, true);
            self.run(&ix)
        }
        fn append5_ix(&self, idx: u64, offset: u32, chunk: &[u8], finalize: bool) -> Instruction {
            let (p, b) = self.pdas(idx);
            let d = [&[ix::APPEND5, finalize as u8][..], &offset.to_le_bytes(), chunk].concat();
            Instruction::new_with_bytes(pid(), &d, vec![
                AccountMeta::new_readonly(self.proposer, true),
                AccountMeta::new_readonly(self.config, false),
                AccountMeta::new(p, false),
                AccountMeta::new(b, false),
            ])
        }
        fn finalize5_ix(&self, idx: u64) -> Instruction {
            let (p, b) = self.pdas(idx);
            Instruction::new_with_bytes(pid(), &[ix::FINALIZE5], vec![
                AccountMeta::new_readonly(self.proposer, true),
                AccountMeta::new_readonly(self.config, false),
                AccountMeta::new(p, false),
                AccountMeta::new_readonly(b, false),
            ])
        }
        /// The APPROVE message for proposal `idx` by `seat`, every field read from chain state by the test.
        fn msg6(&self, idx: u64, seat: usize) -> Msg6 {
            let c = self.cfg();
            let (p, _) = self.pdas(idx);
            let p = self.get(&p).data().to_vec();
            let se = rd_u32(&c, C_SLOT_EPOCH + 4 * seat);
            Msg6 {
                action: ACTION_APPROVE,
                program: crate::ID,
                config: self.config.to_bytes(),
                vault: *key_at(&c, C_VAULT),
                cluster: CLUSTER,
                epoch: rd_u32(&c, C_SETTINGS_EPOCH),
                digest: *key_at(&c, C_POLICY_DIGEST),
                idx: rd_u64(&p, P_NONCE),
                kind: p[P_KIND],
                hash: *key_at(&p, P_PAYLOAD_HASH),
                valid_until: rd_i64(&p, P_VALID_UNTIL),
                seat: seat as u8,
                seat_epoch: se,
                next: leaf(seat, se.wrapping_add(1)),
            }
        }
        /// Approve5 with `sig` over whatever bytes the caller chose, naming `seat` and `next`.
        fn approve5_raw(&self, idx: u64, seat: usize, next: &[u8; 32], sig: &[u8]) -> Instruction {
            let (p, _) = self.pdas(idx);
            let d = [&[ix::APPROVE5, seat as u8][..], next, sig].concat();
            Instruction::new_with_bytes(pid(), &d, vec![AccountMeta::new(self.config, false), AccountMeta::new(p, false)])
        }
        /// Seat `seat` signs `m` with its current one-time key and submits it with m's next link.
        fn approve5_msg(&self, idx: u64, seat: usize, m: &Msg6) -> Instruction {
            let key = master(seat, rd_u32(&self.cfg(), C_SLOT_EPOCH + 4 * seat));
            self.approve5_raw(idx, seat, &m.next, &wots::w16::sign(&key, &m.bytes()))
        }
        fn approve5(&mut self, idx: u64, seat: usize) -> Result<(), InstructionError> {
            let ix = self.approve5_msg(idx, seat, &self.msg6(idx, seat));
            self.run(&ix)
        }
        fn prop(&self, idx: u64) -> Vec<u8> {
            self.get(&self.pdas(idx).0).data().to_vec()
        }
        fn set_cfg(&mut self, f: impl Fn(&mut [u8])) {
            let mut c = self.get(&self.config);
            f(c.data_as_mut_slice());
            self.acc.insert(self.config, c);
        }
    }

    #[test]
    fn v6_message_golden_vector() {
        let m = vote_message(1, &crate::ID, &[0x11; 32], &[0x22; 32], 0, 0x0102_0304, &[0x33; 32], LANE_BIT | 5, 0, &[0x44; 32], 1_700_000_000, 6,
            0x0A0B_0C0D, &[0x55; 32]);
        let hex: String = m.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, GOLDEN_V6, "vote_message_v6.py");
        assert_eq!(m.len(), 245);
    }

    #[test]
    fn propose5_records_admission() {
        let mut e = Env::v5(3, 2);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        e.propose5(KIND_EXEC, 1, &pay).expect("propose5");
        let p = e.prop(1);
        let c = e.cfg();
        assert_eq!((p[P_TYPE], p[P_KIND], p[P_STATUS], p[P5_VERSION]), (TYPE_PROPOSAL, KIND_EXEC, STATUS_ACTIVE, PROPOSAL_V5));
        assert_eq!((p[P5_ADMISSION], p[P5_ADMISSION_SLOT]), (ADMISSION_QUEUE, 0));
        assert_eq!(rd_u32(&p, P5_EPOCH), rd_u32(&c, C_SETTINGS_EPOCH));
        assert_eq!((p[P5_CLASS], p[P5_N_DECL], p[P5_VETOES], p[P5_AGENT_TARGETS]), (0, 0, 0, 0));
        assert_eq!(rd_u64(&p, P_NONCE), 1);
        assert_eq!(key_at(&p, P_CONFIG), &e.config.to_bytes());
        assert_eq!(key_at(&p, P_PROPOSER), &e.proposer.to_bytes());
        assert_eq!(key_at(&p, P_PAYLOAD_HASH), &solana_nostd_sha256::hash(&pay));
        assert_eq!(rd_i64(&p, P_VALID_UNTIL), T0 + 7 * 86_400);
        assert_eq!(rd_i64(&p, P_CREATED_AT), T0);
        assert_eq!(rd_u64(&c, C_LAST_NONCE), 1);
        assert_eq!(rd_u32(&c, C_PROPOSER_OPEN), 1, "open[0] counted");
        assert_eq!(rd_u64(&c, C_OPEN_NONCE), 0, "deprecated in v5");
        assert_eq!(check_config5(&crate::ID, &c), Ok(()));
        // A second listed entry is admission slot 1.
        let other = Pubkey::new_unique();
        e.acc.insert(other, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        let mut e2 = Env::new();
        let mut pol = Pol::humans(&e2, 3, 2, 0);
        pol.proposers.push((other.to_bytes(), 0, 1));
        e2.create5(&pol.bytes()).unwrap();
        e2.acc.insert(other, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        let mut ix = e2.propose5_ix(KIND_EXEC, 1, T0 + 86_400, pay.len(), &pay, true);
        ix.accounts[0] = AccountMeta::new(other, true);
        e2.run(&ix).expect("entry 1 proposes");
        assert_eq!(e2.prop(1)[P5_ADMISSION_SLOT], 1);
        assert_eq!(rd_u32(&e2.cfg(), C_PROPOSER_OPEN + 4), 1);
    }

    /// Invariant 1: index = last + 1 exactly; no skip, no reuse, no overflow, never the top bit.
    #[test]
    fn queue_index_is_exactly_last_plus_one() {
        let mut e = Env::v5(3, 2);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        assert_eq!(e.propose5(KIND_EXEC, 2, &pay), Err(err(VaultError::StaleNonce)), "skip");
        assert_eq!(e.propose5(KIND_EXEC, 0, &pay), Err(err(VaultError::StaleNonce)));
        e.propose5(KIND_EXEC, 1, &pay).unwrap();
        assert_eq!(e.propose5(KIND_EXEC, 1, &pay), Err(err(VaultError::StaleNonce)), "reuse");
        e.propose5(KIND_EXEC, 2, &pay).unwrap();
        assert_eq!(rd_u64(&e.cfg(), C_LAST_NONCE), 2);
        assert_eq!(e.propose5(KIND_EXEC, LANE_BIT | 3, &pay), Err(err(VaultError::StaleNonce)), "lane space");
        e.set_cfg(|c| wr_u64(c, C_LAST_NONCE, LANE_BIT - 1));
        assert_eq!(e.propose5(KIND_EXEC, LANE_BIT, &pay), Err(err(VaultError::StaleNonce)), "the top bit is never a queue index");
        e.set_cfg(|c| wr_u64(c, C_LAST_NONCE, u64::MAX));
        assert_eq!(e.propose5(KIND_EXEC, 0, &pay), Err(err(VaultError::StaleNonce)), "no wrap");
    }

    #[test]
    fn propose5_refuses_config_kind_and_unlisted_devices() {
        let mut e = Env::v5(3, 2);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        assert_eq!(e.propose5(KIND_CONFIG, 1, &[3, 0]), Err(err(VaultError::WrongKind)), "settings only in the lane (15)");
        assert_eq!(e.propose5(7, 1, &pay), Err(err(VaultError::WrongKind)));
        let stranger = Pubkey::new_unique();
        e.acc.insert(stranger, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        let mut ix = e.propose5_ix(KIND_EXEC, 1, T0 + 86_400, pay.len(), &pay, true);
        ix.accounts[0] = AccountMeta::new(stranger, true);
        assert_eq!(e.run(&ix), Err(err(VaultError::NotProposer)));
        let mut ix = e.propose5_ix(KIND_EXEC, 1, T0 + 86_400, pay.len(), &pay, true);
        ix.accounts[0].is_signer = false;
        assert_eq!(e.run(&ix), Err(err(VaultError::NotProposer)));
        e.propose5(KIND_EXEC, 1, &pay).expect("the listed device");
    }

    /// Propose5's rule (1.8): open[j] < limit[j]. A limit of 0 (it was "unlimited") is refused (audit r1).
    #[test]
    fn entry_stops_at_its_limit() {
        let mut e = Env::new();
        let mut pol = Pol::humans(&e, 3, 2, 0);
        pol.proposers[0].2 = 2;
        e.create5(&pol.bytes()).unwrap();
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        e.propose5(KIND_EXEC, 1, &pay).unwrap();
        e.propose5(KIND_EXEC, 2, &pay).unwrap();
        assert_eq!(e.propose5(KIND_EXEC, 3, &pay), Err(err(VaultError::ProposalOpen)), "two live proposals at limit 2");
        assert_eq!(rd_u32(&e.cfg(), C_PROPOSER_OPEN), 2);
        let mut e = Env::new();
        let mut pol = Pol::humans(&e, 3, 2, 0);
        pol.proposers[0].2 = 0;
        assert_eq!(e.create5(&pol.bytes()), Err(err(VaultError::InvalidProposers)), "a listed entry with limit 0 (no limit)");
        // Audit r2: a config with limit 0 written before that rule (devnet) gets none open, not unlimited.
        let mut e = Env::new();
        e.create5(&Pol::humans(&e, 3, 2, 0).bytes()).unwrap();
        e.set_cfg(|c| c[C_PROPOSER_LIMIT] = 0);
        assert_eq!(e.propose5(KIND_EXEC, 1, &pay), Err(err(VaultError::ProposalOpen)), "limit 0 = none open");
    }

    /// Invariant 47 (Propose5 half; OpenConfig5 in increment 7).
    #[test]
    fn propose5_and_open_config5_refuse_validity_over_30_days() {
        let mut e = Env::v5(3, 2);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        for (vu, ok) in [(T0, false), (T0 + MIN_EXEC_WINDOW_SECS - 1, false), (T0 + MAX_VALIDITY_SECS + 1, false), (T0 + MIN_EXEC_WINDOW_SECS, true)] {
            let r = e.run(&e.propose5_ix(KIND_EXEC, 1, vu, pay.len(), &pay, true));
            if ok { r.unwrap() } else { assert_eq!(r, Err(err(VaultError::BadValidity)), "valid_until {vu}") }
        }
        e.run(&e.propose5_ix(KIND_EXEC, 2, T0 + MAX_VALIDITY_SECS, pay.len(), &pay, true)).expect("exactly 30 days");
        // The lock counts: with a 1-day lock the window must leave lock + 1 hour.
        let mut e = Env::new();
        let mut pol = Pol::humans(&e, 3, 2, 86_400);
        pol.proposers[0].2 = 255;
        e.create5(&pol.bytes()).unwrap();
        assert_eq!(e.run(&e.propose5_ix(KIND_EXEC, 1, T0 + 86_400 + MIN_EXEC_WINDOW_SECS - 1, pay.len(), &pay, true)), Err(err(VaultError::BadValidity)));
        e.run(&e.propose5_ix(KIND_EXEC, 1, T0 + 86_400 + MIN_EXEC_WINDOW_SECS, pay.len(), &pay, true)).unwrap();
        assert_eq!(rd_u32(&e.prop(1), P_TIME_LOCK), 86_400);
    }

    #[test]
    fn append5_and_finalize5_upload_and_freeze() {
        let mut e = Env::v5(3, 2);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        let (a, b) = pay.split_at(20);
        e.run(&e.propose5_ix(KIND_EXEC, 1, T0 + 86_400, pay.len(), a, false)).unwrap();
        assert_eq!(e.prop(1)[P_STATUS], STATUS_UPLOADING);
        assert_eq!(e.run(&e.finalize5_ix(1)), Err(err(VaultError::Incomplete)));
        assert_eq!(e.run(&e.append5_ix(1, 0, b, false)), Err(err(VaultError::BadOffset)));
        let mut ix = e.append5_ix(1, 20, b, false);
        ix.accounts[0] = AccountMeta::new_readonly(Pubkey::new_unique(), true);
        assert_eq!(e.run(&ix), Err(err(VaultError::NotProposer)), "only the proposer uploads");
        e.run(&e.append5_ix(1, 20, b, false)).unwrap();
        e.run(&e.finalize5_ix(1)).expect("finalize5");
        let p = e.prop(1);
        assert_eq!(p[P_STATUS], STATUS_ACTIVE);
        assert_eq!(key_at(&p, P_PAYLOAD_HASH), &solana_nostd_sha256::hash(&pay));
        assert_eq!(e.run(&e.finalize5_ix(1)), Err(err(VaultError::AlreadyFinalized)));
        assert_eq!(e.run(&e.append5_ix(1, pay.len() as u32, &[0], false)), Err(err(VaultError::AlreadyFinalized)));
        // Finalize5 runs the payload rules (here: a program outside the allowlist).
        let bad = exec_payload_v3(&[(e.vault, 3), (Pubkey::new_unique(), 1), (Pubkey::new_unique(), 0)], &[(2, vec![0, 1], sol_transfer(1))], &[], &[], &[(0, 1)]);
        assert_eq!(e.propose5(KIND_EXEC, 2, &bad), Err(err(VaultError::NotAllowlisted)));
        // After valid_until nothing more is uploaded or frozen.
        e.run(&e.propose5_ix(KIND_EXEC, 2, T0 + 86_400, pay.len(), a, false)).unwrap();
        e.now(T0 + 86_400 + 1);
        assert_eq!(e.run(&e.append5_ix(2, 20, b, true)), Err(err(VaultError::Expired)));
    }

    /// Invariant 3: once active, the frozen fields never change, whatever instruction runs next.
    #[test]
    fn finalized_fields_never_change() {
        let mut e = Env::v5(4, 2);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        e.propose5(KIND_EXEC, 1, &pay).unwrap();
        let frozen = |p: &[u8], b: &[u8]| -> Vec<u8> {
            [&p[P_KIND..P_KIND + 1], &p[P_TIME_LOCK..P_TIME_LOCK + 4], &p[P_NONCE..P_NONCE + 8], &p[P_VALID_UNTIL..P_VALID_UNTIL + 8],
                &p[P_PROPOSER..P_BUFFER + 32], &p[P5_VERSION..P5_N_DECL + 1], &p[P_PAYLOAD_HASH..P_PAYLOAD_HASH + 32], &p[P5_DECL..P5_DECL + 160], b]
                .concat()
        };
        let snap = |e: &Env| frozen(&e.prop(1), e.get(&e.pdas(1).1).data());
        let before = snap(&e);
        let _ = e.run(&e.append5_ix(1, pay.len() as u32, &[9], false));
        let _ = e.run(&e.finalize5_ix(1));
        assert_eq!(snap(&e), before);
        e.approve5(1, 0).unwrap();
        assert_eq!(snap(&e), before);
        e.propose5(KIND_EXEC, 2, &pay).unwrap();
        e.approve5(2, 1).unwrap();
        e.approve5(1, 2).unwrap();
        e.approve5(1, 3).unwrap();
        assert_eq!(snap(&e), before);
    }

    /// Invariants 20 and 21: each approval consumes the seat's current link, in chain order, whatever the proposal
    /// order; the same signature never counts twice.
    #[test]
    fn approvals_follow_chain_not_proposal_order() {
        let mut e = Env::v5(3, 2);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        e.propose5(KIND_EXEC, 1, &pay).unwrap();
        e.propose5(KIND_EXEC, 2, &pay).unwrap();
        e.approve5(2, 0).expect("key 0 on #2");
        assert_eq!(key_at(&e.cfg(), C_LEAVES), &leaf(0, 1));
        assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH), 1);
        e.approve5(1, 0).expect("key 1 on #1");
        assert_eq!(key_at(&e.cfg(), C_LEAVES), &leaf(0, 2));
        assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH), 2);
        assert_eq!((e.prop(1)[P_BITMAP], e.prop(2)[P_BITMAP]), (1, 1));
    }

    #[test]
    fn same_key_never_accepted_twice_across_queue_and_lane() {
        let mut e = Env::v5(3, 2);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        e.propose5(KIND_EXEC, 1, &pay).unwrap();
        e.propose5(KIND_EXEC, 2, &pay).unwrap();
        let m1 = e.msg6(1, 0);
        let ix1 = e.approve5_msg(1, 0, &m1);
        e.run(&ix1).unwrap();
        // The same signature again on #1: the seat has moved on.
        assert_eq!(e.run(&ix1), Err(err(VaultError::AlreadyApproved)));
        // The same key over #2's message (key 0 signing a second message): the link it opens is gone.
        let mut m2 = e.msg6(2, 0);
        m2.seat_epoch = 0;
        m2.next = leaf(0, 1);
        let sig = wots::w16::sign(&master(0, 0), &m2.bytes());
        assert_eq!(e.run(&e.approve5_raw(2, 0, &leaf(0, 1), &sig)), Err(err(VaultError::BadSignature)));
        assert_eq!(key_at(&e.cfg(), C_LEAVES), &leaf(0, 1), "link unchanged");
    }

    /// Invariant 5 on the v5 path: Approve5 adds 1 to the seat epoch, checked.
    #[test]
    fn seat_epoch_add_checked() {
        let mut e = Env::v5(3, 2);
        e.propose5(KIND_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        e.set_cfg(|c| wr_u32(c, C_SLOT_EPOCH, u32::MAX));
        let mut m = e.msg6(1, 0);
        m.next = leaf(0, 1);
        let sig = wots::w16::sign(&master(0, 0), &m.bytes());
        assert_eq!(e.run(&e.approve5_raw(1, 0, &leaf(0, 1), &sig)), Err(InstructionError::ArithmeticOverflow));
        assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH), u32::MAX);
    }

    /// Invariant 22: flipping any one of the 14 fields of what the member signed makes the approval fail, and the
    /// seat's link does not move.
    #[test]
    fn v6_message_fields_each_bound() {
        let mut e = Env::v5(3, 2);
        e.propose5(KIND_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        let good = e.msg6(1, 0);
        let flips: Vec<(&str, Box<dyn Fn(&mut Msg6)>)> = vec![
            ("action", Box::new(|m| m.action = ACTION_VETO)),
            ("program", Box::new(|m| m.program[0] ^= 1)),
            ("config", Box::new(|m| m.config[0] ^= 1)),
            ("vault", Box::new(|m| m.vault[0] ^= 1)),
            ("cluster", Box::new(|m| m.cluster ^= 1)),
            ("epoch", Box::new(|m| m.epoch += 1)),
            ("digest", Box::new(|m| m.digest[31] ^= 1)),
            ("idx", Box::new(|m| m.idx += 1)),
            ("kind", Box::new(|m| m.kind = KIND_INTENT)),
            ("payload hash", Box::new(|m| m.hash[0] ^= 1)),
            ("valid_until", Box::new(|m| m.valid_until += 1)),
            ("seat", Box::new(|m| m.seat = 1)),
            ("seat epoch", Box::new(|m| m.seat_epoch += 1)),
            ("next", Box::new(|m| m.next = leaf(0, 2))),
        ];
        assert_eq!(flips.len(), 14);
        for (what, f) in flips {
            let mut m = good.clone();
            f(&mut m);
            let sig = wots::w16::sign(&master(0, 0), &m.bytes());
            assert_eq!(e.run(&e.approve5_raw(1, 0, &good.next, &sig)), Err(err(VaultError::BadSignature)), "{what}");
            assert_eq!(key_at(&e.cfg(), C_LEAVES), &leaf(0, 0), "{what}: link unchanged");
        }
        e.run(&e.approve5_msg(1, 0, &good)).expect("the unflipped message");
    }

    #[test]
    fn wrong_policy_digest_fails() {
        let mut e = Env::v5(3, 2);
        e.propose5(KIND_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        // A client shown a false policy (here: lock 14 days) by its RPC computes that policy's digest.
        let mut fake = e.cfg();
        wr_u32(&mut fake, C_TIME_LOCK, MAX_TIME_LOCK_SECS);
        let mut m = e.msg6(1, 0);
        m.digest = policy_digest(&fake);
        assert_ne!(m.digest, *key_at(&e.cfg(), C_POLICY_DIGEST));
        assert_eq!(e.run(&e.approve5_msg(1, 0, &m)), Err(err(VaultError::BadSignature)));
    }

    #[test]
    fn approval_is_never_veto_opening_or_burn() {
        let mut e = Env::v5(3, 2);
        e.propose5(KIND_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        for action in [ACTION_VETO, ACTION_OPEN_CONFIG, ACTION_BURN, 5, 0] {
            let mut m = e.msg6(1, 0);
            m.action = action;
            assert_eq!(e.run(&e.approve5_msg(1, 0, &m)), Err(err(VaultError::BadSignature)), "action {action}");
        }
        // An OPEN_CONFIG or BURN message has its own zero fields (1.7); still not an approval.
        let mut m = e.msg6(1, 0);
        (m.action, m.idx, m.valid_until) = (ACTION_BURN, 0, 0);
        (m.epoch, m.digest, m.kind, m.hash) = (0, [0u8; 32], 0, [0u8; 32]);
        assert_eq!(e.run(&e.approve5_msg(1, 0, &m)), Err(err(VaultError::BadSignature)));
        // A legacy 211-byte approval of the same proposal is never read as v6.
        let legacy = crate::message::approve_message(&crate::ID, &e.config.to_bytes(), &e.vault.to_bytes(), &e.prop(1), 0, &leaf(0, 1));
        let sig = wots::w16::sign(&master(0, 0), &legacy);
        assert_eq!(e.run(&e.approve5_raw(1, 0, &leaf(0, 1), &sig)), Err(err(VaultError::BadSignature)));
        e.approve5(1, 0).expect("the APPROVE message");
    }

    /// Invariant 25: a seat enters B(p) only by its own valid signature, once; empty seats never.
    #[test]
    fn three_distinct_valid_seats_needed() {
        let mut e = Env::v5(4, 3);
        e.propose5(KIND_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        e.approve5(1, 0).unwrap();
        let m = e.msg6(1, 0);
        assert_eq!(e.run(&e.approve5_msg(1, 0, &m)), Err(err(VaultError::AlreadyApproved)), "seat 0's next key, same proposal");
        assert_eq!(e.run(&e.approve5_raw(1, 5, &[1u8; 32], &[0u8; WOTS_SIG_LEN])), Err(err(VaultError::BadSlot)));
        assert_eq!(e.run(&e.approve5_raw(1, 8, &[1u8; 32], &[0u8; WOTS_SIG_LEN])), Err(err(VaultError::BadSlot)));
        e.approve5(1, 1).unwrap();
        assert_eq!(rd_i64(&e.prop(1), P_THRESHOLD_AT), 0, "two of three");
        e.now(T0 + 50);
        e.approve5(1, 3).unwrap();
        let p = e.prop(1);
        assert_eq!((p[P_COUNT], p[P_BITMAP]), (3, 0b1011));
        assert_eq!(rd_i64(&p, P_THRESHOLD_AT), T0 + 50);
    }

    /// Invariant 32: q(p) is written once, by the approval after which popcount(B) ≥ M and h(p) ≥ H.
    #[test]
    fn quorum_time_starts_only_with_h_humans() {
        let mut e = Env::new();
        let mut pol = Pol::humans(&e, 4, 2, 0);
        pol.h = 2;
        pol.proposers[0].2 = 255;
        e.create5(&pol.bytes()).unwrap();
        e.propose5(KIND_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        e.approve5(1, 0).unwrap();
        assert_eq!(rd_i64(&e.prop(1), P_THRESHOLD_AT), 0);
        e.now(T0 + 10);
        e.approve5(1, 2).unwrap();
        assert_eq!(rd_i64(&e.prop(1), P_THRESHOLD_AT), T0 + 10, "two humans, H = 2");
    }

    #[test]
    fn quorum_time_never_moves() {
        let mut e = Env::v5(4, 2);
        e.propose5(KIND_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        e.approve5(1, 0).unwrap();
        e.now(T0 + 10);
        e.approve5(1, 1).unwrap();
        e.now(T0 + 99);
        e.approve5(1, 2).unwrap();
        let p = e.prop(1);
        assert_eq!(rd_i64(&p, P_THRESHOLD_AT), T0 + 10);
        assert_eq!(rd_i64(&p, P_LAST_APPROVAL), T0 + 99);
    }

    /// Invariant 18 for these tags: a proposal admitted under another settings epoch is dead to Append5, Finalize5
    /// and Approve5. (The epoch only moves at ExecuteConfig5, increment 7; here the test moves it by hand.)
    #[test]
    fn stale_epoch_refused_by_append_finalize_approve() {
        let mut e = Env::v5(3, 2);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        e.propose5(KIND_EXEC, 1, &pay).unwrap();
        e.run(&e.propose5_ix(KIND_EXEC, 2, T0 + 86_400, pay.len(), &pay[..10], false)).unwrap();
        e.set_cfg(|c| wr_u32(c, C_SETTINGS_EPOCH, 1));
        assert_eq!(e.approve5(1, 0), Err(err(VaultError::StaleEpoch)));
        assert_eq!(e.run(&e.append5_ix(2, 10, &pay[10..], false)), Err(err(VaultError::StaleEpoch)));
        assert_eq!(e.run(&e.finalize5_ix(2)), Err(err(VaultError::StaleEpoch)));
        e.set_cfg(|c| wr_u32(c, C_SETTINGS_EPOCH, 0));
        e.approve5(1, 0).expect("same epoch again (test only: the real epoch never goes back)");
    }

    /// Invariant 42 for tags 21 to 24: v4 configs and non-v5 proposals are refused.
    #[test]
    fn v5_tags_refuse_v4_configs_and_proposals() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        assert_eq!(e.propose5(KIND_EXEC, 1, &pay), Err(err(VaultError::InvalidAccountType)), "Propose5 on a v4 config");
        e.propose(ix::PROPOSE_EXEC, 1, &pay).unwrap();
        assert_eq!(e.run(&e.append5_ix(1, 0, &[0], false)), Err(err(VaultError::InvalidAccountType)));
        assert_eq!(e.run(&e.finalize5_ix(1)), Err(err(VaultError::InvalidAccountType)));
        assert_eq!(e.run(&e.approve5_raw(1, 0, &leaf(0, 1), &[0u8; WOTS_SIG_LEN])), Err(err(VaultError::InvalidAccountType)));
        // A v5 config with a proposal whose version byte is not 5.
        let mut e = Env::v5(3, 2);
        e.propose5(KIND_EXEC, 1, &pay).unwrap();
        let (p, _) = e.pdas(1);
        let mut a = e.get(&p);
        a.data_as_mut_slice()[P5_VERSION] = 0;
        e.acc.insert(p, a);
        assert_eq!(e.approve5(1, 0), Err(err(VaultError::InvalidAccountType)));
    }

    #[test]
    fn approve5_worst_case_cu_recorded() {
        let mut e = Env::v5(3, 2);
        e.propose5(KIND_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        e.approve5(1, 0).unwrap();
        println!("Approve5: {} CU", e.cu);
        assert!(e.cu < 150_000, "section 6 asks 150,000 ({} CU)", e.cu);
    }

    // ---------------- increment 5: ExecuteExec5, written once (invariants 28, 29 base, 40, 44, 45) ----------------

    /// Exec payload version 5 (1.11): version 4's body and trailers (no fills, no annex, `limits`, an empty upgrade
    /// table), then the declaration `n_decl ‖ (asset, max_out)*`.
    fn exec_payload_v5(keys: &[(Pubkey, u8)], ixs: &[(u8, Vec<u8>, Vec<u8>)], limits: &[(u8, u64)], decl: &[([u8; 32], u64)]) -> Vec<u8> {
        let mut p = exec_payload_v3(keys, ixs, &[], &[], limits);
        p[0] = 5;
        p.push(0);
        p.push(decl.len() as u8);
        for (a, m) in decl {
            p.extend_from_slice(a);
            p.extend_from_slice(&m.to_le_bytes());
        }
        p
    }
    fn tok(op: u8, amount: u64) -> Vec<u8> {
        [&[op][..], &amount.to_le_bytes()].concat()
    }
    fn set_authority(kind: u8, new: Option<&Pubkey>) -> Vec<u8> {
        match new {
            Some(k) => [&[6u8, kind, 1][..], k.as_ref()].concat(),
            None => vec![6, kind, 0],
        }
    }
    /// A third party's token account of `mint` holding `amount`, with the vault as its delegate for all of it.
    fn delegated_to_vault(e: &Env, mint: &Pubkey, amount: u64) -> AccountSharedData {
        let mut a = token_account(mint, &Pubkey::new_unique(), amount);
        let d = a.data_as_mut_slice();
        d[72..76].copy_from_slice(&1u32.to_le_bytes());
        d[76..108].copy_from_slice(e.vault.as_ref());
        d[121..129].copy_from_slice(&amount.to_le_bytes());
        a
    }

    impl Env {
        /// A 2-of-3 humans-only v5 vault, lock `lock`, `allow` (plus System) allowed, the Env's device at limit 255.
        fn v5_allow(allow: &[Pubkey], lock: u32) -> Self {
            let mut e = Env::new();
            e.make5(allow, lock);
            e
        }
        fn make5(&mut self, allow: &[Pubkey], lock: u32) {
            let mut p = Pol::humans(self, 3, 2, lock);
            p.proposers[0].2 = 255; // the most a limit holds (0 is refused: audit r1)
            p.allow.extend(allow.iter().map(|k| k.to_bytes()));
            p.allow.sort();
            self.create5(&p.bytes()).expect("create5");
        }
        /// D2: `v5_allow`'s vault created with the GUARD section (guard, flags) and veto threshold `v`.
        fn v5_guard(allow: &[Pubkey], lock: u32, guard: u32, flags: u8, v: u8) -> Self {
            let mut e = Env::new();
            let mut p = Pol::humans(&e, 3, 2, lock);
            p.proposers[0].2 = 255;
            p.allow.extend(allow.iter().map(|k| k.to_bytes()));
            p.allow.sort();
            p.guard = Some((guard, flags));
            p.v = v;
            e.create5(&p.bytes()).expect("create5 with a guard");
            e
        }
        /// D2: change the guard through the lane (seat 0 opens, seat 1 approves), after whatever wait it has.
        fn set_guard(&mut self, guard: u32, flags: u8) {
            let lane = self.open5(0, &guard_change(guard, flags)).expect("open the guard change");
            self.approve5(lane, 1).unwrap();
            self.unlock(lane);
            self.exec_config5(lane).expect("the guard change");
        }
        /// Propose and finalize `payload` (exec or intent) at the next queue index (validity: the longest wait it could
        /// have, plus two windows); its index.
        fn finalized5(&mut self, kind: u8, payload: &[u8]) -> Result<u64, InstructionError> {
            let idx = rd_u64(&self.cfg(), C_LAST_NONCE) + 1;
            let vu = self.m.sysvars.clock.unix_timestamp + rd_u32(&self.cfg(), C_TIME_LOCK).max(auth_min(&self.cfg())) as i64 + 2 * MIN_EXEC_WINDOW_SECS;
            let ix = self.propose5_ix(kind, idx, vu, payload.len(), payload, true);
            self.run(&ix).map(|_| idx)
        }
        /// Propose `payload` at the next queue index, approve it with seats 0 and 1, and move past the lock.
        fn approved5(&mut self, payload: &[u8]) -> u64 {
            let idx = rd_u64(&self.cfg(), C_LAST_NONCE) + 1;
            // D2: an authority-moving payload waits AUTH_MIN_LOCK_SECS at least (the proposal's own lock, read back).
            let vu = self.m.sysvars.clock.unix_timestamp + rd_u32(&self.cfg(), C_TIME_LOCK).max(AUTH_MIN_LOCK_SECS) as i64 + 2 * MIN_EXEC_WINDOW_SECS;
            let ix = self.propose5_ix(KIND_EXEC, idx, vu, payload.len(), payload, true);
            self.run(&ix).expect("propose5");
            self.approve5(idx, 0).unwrap();
            self.approve5(idx, 1).unwrap();
            let t = self.m.sysvars.clock.unix_timestamp + rd_u32(&self.prop(idx), P_TIME_LOCK) as i64;
            self.now(t);
            idx
        }
        fn execute5_ix(&self, idx: u64, keys: &[(Pubkey, bool)], fill: &[u8]) -> Instruction {
            let mut ix = self.execute_fill_ix(idx, keys, fill);
            ix.data[0] = ix::EXECUTE_EXEC5;
            ix
        }
        fn exec5(&mut self, idx: u64, keys: &[(Pubkey, bool)]) -> Result<(), InstructionError> {
            let ix = self.execute5_ix(idx, keys, &[]);
            self.run(&ix)
        }
    }
    /// transfer_payload as version 5, its SOL declared (owner 11-22 item 34: an empty declaration lets nothing leave).
    fn transfer_payload5(e: &Env, dest: Pubkey, lamports: u64) -> Vec<u8> {
        exec_payload_v5(&[(e.vault, 3), (dest, 1), (system_program::id(), 0)], &[(2, vec![0, 1], sol_transfer(lamports))], &[(0, lamports)], &[(NATIVE_MINT, lamports)])
    }
    fn run_keys(keys: &[(Pubkey, u8)]) -> Vec<(Pubkey, bool)> {
        keys.iter().map(|(k, f)| (*k, f & 1 != 0)).collect()
    }

    #[test]
    fn exec_payload_v5_declaration_wire_format() {
        let mut e = Env::v5(3, 2);
        let dest = Pubkey::new_unique();
        let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0)];
        let ixs = [(2u8, vec![0u8, 1], sol_transfer(SOL))];
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let bad = Err(err(VaultError::MalformedPayload));
        let five: Vec<_> = (0..5u8).map(|i| ([i + 1; 32], 1u64)).collect();
        assert_eq!(e.propose5(KIND_EXEC, 1, &exec_payload_v5(&keys, &ixs, &[(0, SOL)], &five)), bad, "n_decl > 4");
        assert_eq!(e.propose5(KIND_EXEC, 1, &exec_payload_v5(&keys, &ixs, &[(0, SOL)], &[(b, 1), (a, 1)])), bad, "descending");
        assert_eq!(e.propose5(KIND_EXEC, 1, &exec_payload_v5(&keys, &ixs, &[(0, SOL)], &[(a, 1), (a, 1)])), bad, "twice");
        let mut cut = exec_payload_v5(&keys, &ixs, &[(0, SOL)], &[(a, 1)]);
        cut.pop();
        assert_eq!(e.propose5(KIND_EXEC, 1, &cut), bad, "cut short");
        let mut long = exec_payload_v5(&keys, &ixs, &[(0, SOL)], &[(a, 1)]);
        long.push(0);
        assert_eq!(e.propose5(KIND_EXEC, 1, &long), Err(err(VaultError::TrailingBytes)));
        e.propose5(KIND_EXEC, 1, &exec_payload_v5(&keys, &ixs, &[(0, SOL)], &[(b, 1), (NATIVE_MINT, SOL)])).expect("version 5 on the v5 path");
        e.propose5(KIND_EXEC, 2, &exec_payload_v5(&keys, &ixs, &[(0, SOL)], &[])).expect("n_decl 0");
        // The v4 tags never take a declaration they would not enforce.
        let mut v4 = Env::new();
        v4.create(2, 3, 0, &[system_program::id()]);
        let keys4 = [(v4.vault, 3), (dest, 1), (system_program::id(), 0)];
        assert_eq!(v4.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v5(&keys4, &ixs, &[(0, SOL)], &[(NATIVE_MINT, SOL)])), bad);
    }

    /// Invariant 29 (base) and queue order (2.1 rule 2): the ready rule, idx = head, and what a success changes.
    #[test]
    fn execute5_ready_rule_and_head() {
        let mut e = Env::v5_allow(&[], 3_600);
        let dest = Pubkey::new_unique();
        let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0)];
        let pay = exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(SOL))], &[(0, SOL)], &[(NATIVE_MINT, SOL)]);
        let rk = run_keys(&keys);
        let vu = T0 + 3_600 + 2 * MIN_EXEC_WINDOW_SECS;
        e.run(&e.propose5_ix(KIND_EXEC, 1, vu, pay.len(), &pay, true)).unwrap();
        e.run(&e.propose5_ix(KIND_EXEC, 2, vu, pay.len(), &pay, true)).unwrap();
        e.approve5(1, 0).unwrap();
        assert_eq!(e.exec5(1, &rk), Err(err(VaultError::BelowThreshold)));
        e.now(T0 + 10);
        e.approve5(1, 1).unwrap();
        e.approve5(2, 0).unwrap();
        e.approve5(2, 1).unwrap();
        e.now(T0 + 10 + 3_599);
        assert_eq!(e.exec5(1, &rk), Err(err(VaultError::TimeLocked)));
        e.now(T0 + 10 + 3_600);
        assert_eq!(e.exec5(2, &rk), Err(err(VaultError::NotHead)), "2 waits for 1");
        let mut wrong = e.execute5_ix(1, &rk, &[]);
        wrong.data[1] = 2;
        assert_eq!(e.run(&wrong), Err(err(VaultError::NonceMismatch)), "the index named must be the proposal's");
        let mut rec = e.execute5_ix(1, &rk, &[]);
        rec.accounts[4] = AccountMeta::new(Pubkey::new_unique(), false);
        assert_eq!(e.run(&rec), Err(err(VaultError::WrongRentRecipient)));
        e.set_cfg(|c| wr_u32(c, C_SETTINGS_EPOCH, 1));
        assert_eq!(e.exec5(1, &rk), Err(err(VaultError::StaleEpoch)));
        e.set_cfg(|c| wr_u32(c, C_SETTINGS_EPOCH, 0));
        let proposer_before = e.lamports(&e.proposer);
        let rent = e.lamports(&e.pdas(1).0) + e.lamports(&e.pdas(1).1);
        e.exec5(1, &rk).expect("head, quorum, lock run");
        let c = e.cfg();
        assert_eq!((rd_u64(&c, C_NEXT_EXEC), rd_i64(&c, C_HEAD_SINCE)), (2, T0 + 3_610));
        assert_eq!(rd_u32(&c, C_PROPOSER_OPEN), 1, "open[0] released once");
        assert_eq!(e.lamports(&dest), SOL);
        assert_eq!(e.lamports(&e.pdas(1).0), 0, "closed");
        assert_eq!(e.lamports(&e.proposer), proposer_before + rent);
        assert_eq!(e.exec5(1, &rk), Err(err(VaultError::InvalidAccountOwner)), "never twice");
        e.now(vu + 1);
        assert_eq!(e.exec5(2, &rk), Err(err(VaultError::Expired)));
        // v4 accounts are refused (invariant 42 for tag 27).
        let mut v4 = Env::new();
        v4.create(2, 3, 0, &[system_program::id()]);
        assert_eq!(v4.exec5(1, &rk), Err(err(VaultError::InvalidAccountType)));
    }

    /// Invariant 28: the declaration binds what leaves, per asset, measured per step.
    #[test]
    fn declaration_binds_measured_outflow() {
        // SOL: one lamport over, an undeclared asset, exactly at the limit.
        for (decl, ok) in [(vec![(NATIVE_MINT, SOL - 1)], false), (vec![([9u8; 32], u64::MAX)], false), (vec![(NATIVE_MINT, SOL)], true)] {
            let mut e = Env::v5(3, 2);
            let dest = Pubkey::new_unique();
            let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0)];
            let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(SOL))], &[(0, SOL)], &decl));
            let r = e.exec5(idx, &run_keys(&keys));
            if ok { r.expect("at the declared maximum") } else { assert_eq!(r, Err(err(VaultError::DeclarationExceeded))) }
        }
        // Tokens: a transfer of 700 against 699 and 700; a burn of 300 against 299 and 300 (a burn is a loss).
        for (op, amount, max, ok) in [(3u8, 700u64, 699u64, false), (3, 700, 700, true), (8, 300, 299, false), (8, 300, 300, true)] {
            let mut e = Env::v5_allow(&[token_program()], 0);
            e.add_token();
            let (mint, src, dst) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
            let mut m = mint_account();
            m.data_as_mut_slice()[36..44].copy_from_slice(&1_000u64.to_le_bytes());
            e.acc.insert(mint, m);
            e.acc.insert(src, token_account(&mint, &e.vault, 1_000));
            e.acc.insert(dst, token_account(&mint, &Pubkey::new_unique(), 0));
            let (keys, accs) = if op == 3 {
                (vec![(e.vault, 2), (src, 1), (dst, 1), (token_program(), 0)], vec![1u8, 2, 0])
            } else {
                (vec![(e.vault, 2), (src, 1), (mint, 1), (token_program(), 0)], vec![1u8, 2, 0])
            };
            let idx = e.approved5(&exec_payload_v5(&keys, &[(3, accs, tok(op, amount))], &[(1, u64::MAX)], &[(mint.to_bytes(), max)]));
            let r = e.exec5(idx, &run_keys(&keys));
            if ok { r.expect("at the declared maximum") } else { assert_eq!(r, Err(err(VaultError::DeclarationExceeded)), "op {op}") }
        }
    }

    /// Audit r4 (reviewer H1) on the v5 path, the real Token-2022: a burn in one step and a mint in the next is minting,
    /// so a thief's permanent delegate on that mint is refused (45). The burn alone passes.
    #[test]
    fn execute5_minting_is_seen_between_steps() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED execute5_minting_is_seen_between_steps: {T22_FIXTURE} is missing");
            return;
        };
        // audit r5 (reviewers): mint then burn too
        for order in ["burn,mint", "mint,burn", "burn"] {
            let mut e = Env::v5_allow(&[t22()], 0);
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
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
            let burn = (2u8, vec![3u8, 1, 0], [vec![8u8], 1_000u64.to_le_bytes().to_vec()].concat()); // Burn, the vault as delegate
            let mint_to = (2u8, vec![1u8, 4, 0], [vec![7u8], 1_000u64.to_le_bytes().to_vec()].concat()); // MintTo
            if order != "burn" { keys.push((dest, 1)); }
            let ixs = match order { "burn,mint" => vec![burn, mint_to], "mint,burn" => vec![mint_to, burn], _ => vec![burn] };
            let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[(1, 999), (3, u64::MAX)], &[(mint.to_bytes(), u64::MAX)]));
            let r = e.exec5(idx, &run_keys(&keys));
            if order != "burn" { assert_eq!(r, Err(err(VaultError::SpendLimitExceeded)), "{order}"); } else { r.expect("the burn alone"); }
        }
    }

    /// Audit r9 (reviewers: no call-site test): on the v5 path, a hook the vault controls pointed at another
    /// program and then given up, in one execute, is refused at check_hooks's call site (45); given up alone, it passes.
    #[test]
    fn execute5_fixed_hook_keeps_the_start_program() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED execute5_fixed_hook_keeps_the_start_program: {T22_FIXTURE} is missing");
            return;
        };
        for change in [true, false] {
            let mut e = Env::v5_allow(&[t22()], 0);
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            let mint = Pubkey::new_unique();
            let mut md = mint_2022_data(&[(ext::TRANSFER_HOOK, [e.vault.to_bytes().to_vec(), Pubkey::new_unique().to_bytes().to_vec()].concat())]);
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            e.acc.insert(mint, owned(&md, &t22()));
            let keys = [(e.vault, 2), (mint, 1), (t22(), 0)];
            let update = (2u8, vec![1u8, 0], [vec![36u8, 1], Pubkey::new_unique().to_bytes().to_vec()].concat()); // TransferHook Update
            let renounce = (2u8, vec![1u8, 0], vec![6u8, 10, 0]); // SetAuthority TransferHookProgramId -> none
            let ixs = if change { vec![update, renounce] } else { vec![renounce] };
            let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[(1, u64::MAX)], &[(mint.to_bytes(), u64::MAX)]));
            let r = e.exec5(idx, &run_keys(&keys));
            if change { assert_eq!(r, Err(err(VaultError::TokenAuthorityChanged))); } else { r.expect("given up, the program kept"); }
        }
    }

    /// owner 11-22 item 10, real Token-2022, v5: the vault keeps its hook authority and points the hook at another program:
    /// refused (45; allowed before item 10); pointed at another program and back in one execute: refused at the step
    /// boundary between; keeping the program and giving the authority up passes (execute5_fixed_hook_keeps_the_start_program).
    #[test]
    fn execute5_hook_program_never_changes() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED execute5_hook_program_never_changes: {T22_FIXTURE} is missing");
            return;
        };
        for back in [false, true] {
            let mut e = Env::v5_allow(&[t22()], 0);
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            let (mint, x) = (Pubkey::new_unique(), Pubkey::new_unique());
            let mut md = mint_2022_data(&[(ext::TRANSFER_HOOK, [e.vault.to_bytes().to_vec(), x.to_bytes().to_vec()].concat())]);
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            e.acc.insert(mint, owned(&md, &t22()));
            let keys = [(e.vault, 2), (mint, 1), (t22(), 0)];
            let update = |p: &Pubkey| (2u8, vec![1u8, 0], [vec![36u8, 1], p.to_bytes().to_vec()].concat()); // TransferHook Update
            let ixs = if back { vec![update(&Pubkey::new_unique()), update(&x)] } else { vec![update(&Pubkey::new_unique())] };
            let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[(1, u64::MAX)], &[(mint.to_bytes(), u64::MAX)]));
            assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::TokenAuthorityChanged)), "back {back}");
        }
    }

    /// Audit r21 (reviewer L, reviewer F3), real Token-2022, v5: a live mint whose hook has the vault as authority and no program
    /// cannot gain one (none is the pinned program: 45; staying none passes); and Token-2022 itself adds no TransferHook
    /// extension to a live mint that lacks one.
    #[test]
    fn execute5_hook_none_cannot_gain_a_program() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED execute5_hook_none_cannot_gain_a_program: {T22_FIXTURE} is missing");
            return;
        };
        for case in ["gain", "stay", "add"] {
            let mut e = Env::v5_allow(&[t22()], 0);
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            let mint = Pubkey::new_unique();
            let exts = if case == "add" { vec![(ext::PERMANENT_DELEGATE, e.vault.to_bytes().to_vec())] } else { vec![(ext::TRANSFER_HOOK, [e.vault.to_bytes().to_vec(), vec![0u8; 32]].concat())] };
            let mut md = mint_2022_data(&exts);
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            e.acc.insert(mint, owned(&md, &t22()));
            let keys = [(e.vault, 2), (mint, 1), (t22(), 0)];
            let p = if case == "stay" { [0u8; 32] } else { Pubkey::new_unique().to_bytes() };
            let data = if case == "add" { [vec![36u8, 0], e.vault.to_bytes().to_vec(), p.to_vec()].concat() } else { [vec![36u8, 1], p.to_vec()].concat() };
            let idx = e.approved5(&exec_payload_v5(&keys, &[(2u8, vec![1u8, 0], data)], &[(1, u64::MAX)], &[(mint.to_bytes(), u64::MAX)]));
            let r = e.exec5(idx, &run_keys(&keys));
            match case {
                "gain" => assert_eq!(r, Err(err(VaultError::TokenAuthorityChanged))),
                "stay" => r.expect("none stays none"),
                _ => assert_eq!(r, Err(InstructionError::Custom(6)), "Token-2022's AlreadyInUse: the mint is initialized"),
            }
        }
    }

    /// owner 11-22 item 16, real Token-2022, v5: SetTransferFee by the vault as transfer-fee config authority to 1,001 bps
    /// is refused (62); 1,000 bps (10%) passes; an inherited 5,000 lowered to 500 passes, raised to 6,000 is refused.
    #[test]
    fn execute5_transfer_fee_capped_at_ten_percent() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED execute5_transfer_fee_capped_at_ten_percent: {T22_FIXTURE} is missing");
            return;
        };
        // (the start's older and newer bps, the newer set): a fee above 10% inherited may be lowered, never raised (lead
        // review of 400999f); Token-2022 moves the start's newer to the older (epoch 0 has arrived)
        // (the start's maximum fee 1,000, as set; audit r21 reviewer F2: raising it on a fee above 10% is a rise too)
        for (start, bps, start_max, want) in [(0u16, 1_001u16, 1_000u64, Err(err(VaultError::UnsafeMint))), (0, 1_000, 1_000, Ok(())),
            (1_000, 1_001, 1_000, Err(err(VaultError::UnsafeMint))), (5_000, 500, 1_000, Ok(())), (5_000, 6_000, 1_000, Err(err(VaultError::UnsafeMint))),
            (5_000, 5_000, 1_000, Ok(())), (5_000, 5_000, 0, Err(err(VaultError::UnsafeMint)))] {
            let mut e = Env::v5_allow(&[t22()], 0);
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            let mint = Pubkey::new_unique();
            let mut fee_cfg = [e.vault.to_bytes().to_vec(), vec![0u8; 32], vec![0u8; 8], vec![0u8; 36]].concat();
            fee_cfg[88..90].copy_from_slice(&start.to_le_bytes());
            fee_cfg[106..108].copy_from_slice(&start.to_le_bytes());
            fee_cfg[80..88].copy_from_slice(&start_max.to_le_bytes());
            fee_cfg[98..106].copy_from_slice(&start_max.to_le_bytes());
            let mut md = mint_2022_data(&[(ext::TRANSFER_FEE_CONFIG, fee_cfg)]);
            md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
            e.acc.insert(mint, owned(&md, &t22()));
            let keys = [(e.vault, 2), (mint, 1), (t22(), 0)];
            let set = (2u8, vec![1u8, 0], [vec![26u8, 5], bps.to_le_bytes().to_vec(), 1_000u64.to_le_bytes().to_vec()].concat()); // SetTransferFee
            let idx = e.approved5(&exec_payload_v5(&keys, &[set], &[(1, u64::MAX)], &[(mint.to_bytes(), u64::MAX)]));
            assert_eq!(e.exec5(idx, &run_keys(&keys)), want, "{start} to {bps} bps, maximum {start_max} to 1,000");
        }
    }

    /// A Token-2022 mint with confidential transfers (extension 4), the vault its mint authority and, when `pd`, its
    /// permanent delegate; supply 500.
    fn confidential_mint(e: &mut Env, pd: bool) -> Pubkey {
        let mint = Pubkey::new_unique();
        let delegate = if pd { e.vault.to_bytes().to_vec() } else { vec![0u8; 32] };
        let mut md = mint_2022_data(&[(ext::PERMANENT_DELEGATE, delegate), (ext::CONFIDENTIAL_TRANSFER_MINT, vec![0u8; 65])]);
        md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
        md[36..44].copy_from_slice(&500u64.to_le_bytes());
        e.acc.insert(mint, owned(&md, &t22()));
        mint
    }

    /// owner 11-22 F1 (replaces item 27), real Token-2022, v5: a regulated issuer's vault, mint authority and permanent
    /// delegate of a mint with confidential transfers, mints, burns a holder's tokens and moves them as the delegate, and
    /// gives both powers up, all in direct token-program steps.
    #[test]
    fn execute5_confidential_mint_issuer_token_steps_pass() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED execute5_confidential_mint_issuer_token_steps_pass: {T22_FIXTURE} is missing");
            return;
        };
        let mut e = Env::v5_allow(&[t22()], 0);
        e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
        e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
        let mint = confidential_mint(&mut e, true);
        let (dest, holder) = (Pubkey::new_unique(), Pubkey::new_unique());
        e.acc.insert(dest, token_account_2022(&mint, &e.vault, 0, false));
        e.acc.insert(holder, token_account_2022(&mint, &Pubkey::new_unique(), 500, false));
        let keys = [(e.vault, 2), (mint, 1), (t22(), 0), (dest, 1), (holder, 1)];
        let ixs = vec![
            (2u8, vec![1u8, 3, 0], [vec![7u8], 1_000u64.to_le_bytes().to_vec()].concat()), // MintTo
            (2u8, vec![4u8, 1, 0], [vec![8u8], 100u64.to_le_bytes().to_vec()].concat()), // Burn, as the delegate
            (2u8, vec![4u8, 1, 3, 0], [vec![12u8], 50u64.to_le_bytes().to_vec(), vec![6]].concat()), // TransferChecked
            (2u8, vec![1u8, 0], vec![6u8, 8, 0]), // the permanent delegate given up
            (2u8, vec![1u8, 0], vec![6u8, 0, 0]), // the mint authority given up
        ];
        let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[(1, u64::MAX)], &[(mint.to_bytes(), u64::MAX)]));
        e.exec5(idx, &run_keys(&keys)).expect("issuer steps");
        let md = e.acc[&mint].data().to_vec();
        assert_eq!((md[0], rd_u64(&md, 36)), (0, 1_400), "minted 1,000, burned 100, authority none");
    }

    /// owner 11-22 F1 (audit r21 reviewer F1), v5: a step to another program (System) naming such a mint read-only and
    /// unchanged is refused (68); with no permanent delegate it passes. (v5 skips unchanged accounts in step_check:
    /// check_confidential runs per step regardless.)
    #[test]
    fn execute5_confidential_mint_named_by_another_program_refused() {
        for pd in [true, false] {
            let mut e = Env::v5_allow(&[], 0);
            let mint = confidential_mint(&mut e, pd);
            let dest = Pubkey::new_unique();
            e.acc.insert(dest, AccountSharedData::new(SOL, 0, &system_program::id()));
            let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0), (mint, 0)];
            let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![0, 1, 3], sol_transfer(1))], &[(0, 1)], &[(NATIVE_MINT, 1)]));
            let r = e.exec5(idx, &run_keys(&keys));
            if pd { assert_eq!(r, Err(err(VaultError::ConfidentialUnsupported))); } else { r.expect("no permanent delegate"); }
        }
    }

    /// owner 11-22, v5, with the real Associated Token Account program (the mainnet binary, test-fixtures/
    /// spl-associated-token-account/) and the real Token-2022, on an issuer's confidential mint (ext 4, the vault its
    /// mint authority and permanent delegate): Create ([] and [0]) and CreateIdempotent ([1]) of a new holder's account,
    /// paid by the vault, pass and the account exists afterwards. RecoverNested ([2]) of the vault's nested account of
    /// the mint is refused (68): check_confidential runs once the call has returned, and the refusal undoes the execute.
    /// With no permanent delegate the same RecoverNested passes, so the ATA program itself accepts those accounts.
    #[test]
    fn execute5_confidential_mint_ata_create_only() {
        let elf = std::fs::read(T22_FIXTURE).expect("the Token-2022 binary: see test-fixtures/spl-token-2022/README.md");
        let atap = Pubkey::new_from_array(ASSOCIATED_TOKEN_PROGRAM);
        let ata_of = |w: &Pubkey, m: &Pubkey| Pubkey::find_program_address(&[w.as_ref(), t22().as_ref(), m.as_ref()], &atap).0;
        let setup = |pd: bool| {
            let mut e = Env::v5_allow(&[atap], 0);
            e.add_ata();
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            let mint = confidential_mint(&mut e, pd);
            (e, mint)
        };
        for data in [vec![], vec![0u8], vec![1u8]] {
            let (mut e, mint) = setup(true);
            let holder = Pubkey::new_unique();
            let ata = ata_of(&holder, &mint);
            let keys = [(e.vault, 3), (ata, 1), (holder, 0), (mint, 0), (system_program::id(), 0), (t22(), 0), (atap, 0)];
            let idx = e.approved5(&exec_payload_v5(&keys, &[(6, vec![0, 1, 2, 3, 4, 5], data.clone())], &[(0, u64::MAX)], &[(NATIVE_MINT, SOL)]));
            e.exec5(idx, &run_keys(&keys)).unwrap_or_else(|r| panic!("data {data:?}: {r:?}"));
            let a = e.get(&ata);
            let d = a.data();
            // Token-2022 account: mint, owner = the holder, initialized; account type 2 + ImmutableOwner (170 bytes).
            assert_eq!((a.owner(), d.len(), key_at(d, 0), key_at(d, 32), d[108], d[165]), (&t22(), 170, &mint.to_bytes(), &holder.to_bytes(), 1, 2), "data {data:?}");
        }
        for pd in [true, false] {
            let (mut e, mint) = setup(pd);
            let owner_mint = Pubkey::new_unique();
            e.acc.insert(owner_mint, owned(&mint_2022_data(&[]), &t22()));
            let owner_ata = ata_of(&e.vault, &owner_mint);
            let (nested, dest) = (ata_of(&owner_ata, &mint), ata_of(&e.vault, &mint));
            e.acc.insert(owner_ata, token_account_2022(&owner_mint, &e.vault, 0, true));
            e.acc.insert(nested, token_account_2022(&mint, &owner_ata, 300, true));
            e.acc.insert(dest, token_account_2022(&mint, &e.vault, 0, true));
            // RecoverNested: nested (w) · nested mint · destination (w) · owner ATA · owner mint · wallet (s, w) · token program.
            let keys = [(e.vault, 3), (nested, 1), (mint, 0), (dest, 1), (owner_ata, 0), (owner_mint, 0), (t22(), 0), (atap, 0)];
            let mut decl = vec![(NATIVE_MINT, SOL), (mint.to_bytes(), u64::MAX)];
            decl.sort();
            let idx = e.approved5(&exec_payload_v5(&keys, &[(7, vec![1, 2, 3, 4, 5, 0, 6], vec![2])], &[(0, u64::MAX)], &decl));
            let r = e.exec5(idx, &run_keys(&keys));
            if pd {
                assert_eq!(r, Err(err(VaultError::ConfidentialUnsupported)), "RecoverNested, permanent delegate the vault");
                assert_eq!((rd_u64(e.get(&nested).data(), 64), rd_u64(e.get(&dest).data(), 64)), (300, 0), "undone");
            } else {
                r.expect("RecoverNested, no permanent delegate");
                assert_eq!((e.get(&nested).lamports(), rd_u64(e.get(&dest).data(), 64)), (0, 300), "recovered and closed");
            }
        }
    }

    /// Audit r7 (reviewers program M), real Token-2022, v5 (a declaration that allows the minting: since owner 11-22 item
    /// 34 an empty one allows nothing): a burn of a third party's tokens then a mint of as many to another key ends at the
    /// starting supply, yet the mint limit counts the 1,000 minted.
    #[test]
    fn execute5_burn_does_not_hide_minting_from_the_limit() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED execute5_burn_does_not_hide_minting_from_the_limit: {T22_FIXTURE} is missing");
            return;
        };
        for (limit, want) in [(0u64, Err(err(VaultError::SpendLimitExceeded))), (1_000, Ok(()))] {
            let mut e = Env::v5_allow(&[t22()], 0);
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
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
            let burn = (2u8, vec![3u8, 1, 0], [vec![8u8], 1_000u64.to_le_bytes().to_vec()].concat());
            let mint_to = (2u8, vec![1u8, 4, 0], [vec![7u8], 1_000u64.to_le_bytes().to_vec()].concat());
            let idx = e.approved5(&exec_payload_v5(&keys, &[burn, mint_to], &[(1, limit)], &[(mint.to_bytes(), u64::MAX)]));
            assert_eq!(e.exec5(idx, &run_keys(&keys)), want, "limit {limit}");
        }
    }

    /// Audit r6 (reviewer M), real Token-2022, v5: minting through a token multisig listing the vault is refused (80).
    #[test]
    fn execute5_token_multisig_refused() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED execute5_token_multisig_refused: {T22_FIXTURE} is missing");
            return;
        };
        let mut e = Env::v5_allow(&[t22()], 0);
        e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
        e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
        let (mint, dest, ms, other) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        e.acc.insert(mint, owned(&[0u8; 82], &t22()));
        e.acc.insert(dest, token_account_2022(&mint, &e.vault, 0, false));
        let mut md = vec![0u8; 355];
        md[0] = 1; md[1] = 2; md[2] = 1;
        md[3..35].copy_from_slice(e.vault.as_ref());
        md[35..67].copy_from_slice(other.as_ref());
        e.acc.insert(ms, owned(&md, &t22()));
        let keys = vec![(e.vault, 2), (mint, 1), (t22(), 0), (dest, 1), (ms, 0)];
        let ixs = vec![
            (2u8, vec![1u8], [vec![20u8, 6], ms.to_bytes().to_vec(), vec![0]].concat()),
            (2u8, vec![1u8, 3, 4, 0], [vec![7u8], 1_000u64.to_le_bytes().to_vec()].concat()),
        ];
        let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[], &[(mint.to_bytes(), u64::MAX)]));
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::TokenMultisig)));
    }

    /// Audit r5 (reviewer program M), real Token-2022: tokens arriving at a third party's account count against the
    /// declaration even when that account holds fees withheld under the vault's fee authority (it is not the vault's).
    /// The source is someone's account the vault is delegate of (not a vault holding), so only arrivals see the 500.
    #[test]
    fn execute5_arrivals_at_a_fee_account_count() {
        let Ok(elf) = std::fs::read(T22_FIXTURE) else {
            println!("SKIPPED execute5_arrivals_at_a_fee_account_count: {T22_FIXTURE} is missing");
            return;
        };
        for (max, ok) in [(499u64, false), (500, true)] {
            let mut e = Env::v5_allow(&[t22()], 0);
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            let (mint, src, dst) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
            let fee_cfg = [vec![0u8; 32], e.vault.to_bytes().to_vec(), vec![0u8; 8], vec![0u8; 36]].concat(); // withdraw authority: the vault
            e.acc.insert(mint, owned(&mint_2022_data(&[(1, fee_cfg)]), &t22()));
            let fee_acct = |owner: &Pubkey, amount: u64, withheld: u64, delegate: Option<&Pubkey>| {
                let mut d = token_account(&mint, owner, amount).data().to_vec();
                if let Some(k) = delegate { d[72] = 1; d[76..108].copy_from_slice(k.as_ref()); d[121..129].copy_from_slice(&amount.to_le_bytes()); }
                d.push(2); d.extend(2u16.to_le_bytes()); d.extend(8u16.to_le_bytes()); d.extend(withheld.to_le_bytes());
                owned(&d, &t22())
            };
            e.acc.insert(src, fee_acct(&Pubkey::new_unique(), 500, 0, Some(&e.vault)));
            e.acc.insert(dst, fee_acct(&Pubkey::new_unique(), 0, 1, None)); // the thief's, 1 withheld
            let keys = [(e.vault, 2), (src, 1), (mint, 0), (dst, 1), (t22(), 0)];
            let ixs = [(4u8, vec![1u8, 2, 3, 0], [vec![12u8], 500u64.to_le_bytes().to_vec(), vec![6]].concat())]; // TransferChecked 500
            let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[], &[(mint.to_bytes(), max)]));
            let r = e.exec5(idx, &run_keys(&keys));
            if ok { r.expect("500 declared"); assert_eq!(rd_u64(e.get(&dst).data(), 64), 500); } else { assert_eq!(r, Err(err(VaultError::DeclarationExceeded))); }
        }
    }

    /// Invariant 28: a drop in one step is not offset by a refill in another. Step 1 claims 500 into the vault's
    /// account (the vault is a third party's delegate), step 2 sends 500 on: the vault's account ends where it began,
    /// so the end-only spend limit sees no loss, but 500 left.
    #[test]
    fn drop_not_offset_by_later_refill() {
        for (max, ok) in [(499u64, false), (500, true)] {
            let mut e = Env::v5_allow(&[token_program()], 0);
            e.add_token();
            let (mint, a, t, dst) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
            e.acc.insert(mint, mint_account());
            e.acc.insert(a, token_account(&mint, &e.vault, 1_000));
            e.acc.insert(t, delegated_to_vault(&e, &mint, 500));
            e.acc.insert(dst, token_account(&mint, &Pubkey::new_unique(), 0));
            let keys = [(e.vault, 2), (a, 1), (t, 1), (dst, 1), (token_program(), 0)];
            let ixs = [(4u8, vec![2u8, 1, 0], tok(3, 500)), (4, vec![1, 3, 0], tok(3, 500))];
            let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[], &[(mint.to_bytes(), max)]));
            let r = e.exec5(idx, &run_keys(&keys));
            if ok {
                r.expect("500 declared");
                assert_eq!((rd_u64(e.get(&a).data(), 64), rd_u64(e.get(&dst).data(), 64)), (1_000, 500));
            } else {
                assert_eq!(r, Err(err(VaultError::DeclarationExceeded)));
            }
        }
    }

    /// Invariant 28, the receive side: a token the vault receives is never outflow, into an account it already has or
    /// one it creates in the same batch; and an undeclared incoming asset is fine.
    #[test]
    fn undeclared_incoming_token_is_accepted_and_claim_into_new_vault_account_is_not_outflow() {
        let mut e = Env::v5_allow(&[token_program()], 0);
        e.add_token();
        let (mint, fresh, t) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        e.acc.insert(mint, mint_account());
        e.acc.insert(fresh, AccountSharedData::new(SOL, 165, &token_program())); // allocated, not initialized
        e.acc.insert(t, delegated_to_vault(&e, &mint, 500));
        let keys = [(e.vault, 2), (fresh, 1), (t, 1), (mint, 0), (token_program(), 0)];
        let init = [&[18u8][..], e.vault.as_ref()].concat(); // InitializeAccount3, owner = the vault
        let ixs = [(4u8, vec![1u8, 3], init), (4, vec![2, 1, 0], tok(3, 500))];
        let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[], &[(NATIVE_MINT, 0)]));
        e.exec5(idx, &run_keys(&keys)).expect("only SOL declared, at 0: receiving is not outflow");
        let d = e.get(&fresh).data().to_vec();
        assert_eq!((key_at(&d, 32), rd_u64(&d, 64)), (&e.vault.to_bytes(), 500));
    }

    /// Invariant 28 (M21): what a vault mint authority mints counts, per step.
    #[test]
    fn mint_capacity_counted_per_step() {
        for (max, ok) in [(499u64, false), (500, true)] {
            let mut e = Env::v5_allow(&[token_program()], 0);
            e.add_token();
            let (mint, other) = (Pubkey::new_unique(), Pubkey::new_unique());
            let mut m = mint_account();
            {
                let d = m.data_as_mut_slice();
                d[0] = 1;
                d[4..36].copy_from_slice(e.vault.as_ref());
            }
            e.acc.insert(mint, m);
            e.acc.insert(other, token_account(&mint, &Pubkey::new_unique(), 0));
            let keys = [(e.vault, 2), (mint, 1), (other, 1), (token_program(), 0)];
            let idx = e.approved5(&exec_payload_v5(&keys, &[(3, vec![1, 2, 0], tok(7, 500))], &[(1, u64::MAX)], &[(mint.to_bytes(), max)]));
            let r = e.exec5(idx, &run_keys(&keys));
            if ok { r.expect("500 declared") } else { assert_eq!(r, Err(err(VaultError::DeclarationExceeded))) }
        }
    }

    /// Audit r2 (reviewer program L1): a token account the vault comes to own in one step and hands to someone else in a later
    /// step takes its SOL out of the vault: native outflow, refused against a declaration of 0 SOL, fine when declared.
    #[test]
    fn a_token_account_owned_for_one_step_then_given_away_is_native_outflow() {
        for declared in [false, true] {
            let mut e = Env::v5_allow(&[token_program()], 0);
            e.add_token();
            let (mint, t, x) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
            e.acc.insert(mint, mint_account());
            e.acc.insert(t, AccountSharedData::new(rent_floor(165), 165, &token_program())); // its rent, paid from outside
            let rent = e.lamports(&t);
            let keys = vec![(e.vault, 3), (t, 1), (mint, 0), (token_program(), 0)];
            let init = [&[18u8][..], e.vault.as_ref()].concat(); // InitializeAccount3, owner = the vault
            let give = [&[6u8, 2, 1][..], x.as_ref()].concat(); // SetAuthority AccountOwner -> x
            let ixs = vec![(3u8, vec![1u8, 2], init), (3u8, vec![1u8, 0], give)];
            let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[], &[(NATIVE_MINT, if declared { rent } else { 0 })]));
            let r = e.exec5(idx, &run_keys(&keys));
            if declared { r.expect("declared: the rent may go"); } else { assert_eq!(r, Err(err(VaultError::DeclarationExceeded))); }
        }
    }

    /// Audit r13 (reviewer program M), owner 11-22 item 34: an empty declaration declares every asset 0, so a token account the
    /// vault comes to own in one step and hands to another owner in a later step takes its SOL out: refused (71; before
    /// item 34 the owner latched as in v4, 45).
    #[test]
    fn empty_declaration_measures_a_gained_token_owner() {
        let mut e = Env::v5_allow(&[token_program()], 0);
        e.add_token();
        let (mint, t, x) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        e.acc.insert(mint, mint_account());
        e.acc.insert(t, AccountSharedData::new(rent_floor(165), 165, &token_program()));
        let keys = vec![(e.vault, 3), (t, 1), (mint, 0), (token_program(), 0)];
        let init = [&[18u8][..], e.vault.as_ref()].concat();
        let give = [&[6u8, 2, 1][..], x.as_ref()].concat();
        let idx = e.approved5(&exec_payload_v5(&keys, &[(3u8, vec![1u8, 2], init.clone()), (3u8, vec![1u8, 0], give)], &[], &[]));
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::DeclarationExceeded)));
        // made the vault's and kept: fine
        let mut e = Env::v5_allow(&[token_program()], 0);
        e.add_token();
        e.acc.insert(mint, mint_account());
        e.acc.insert(t, AccountSharedData::new(rent_floor(165), 165, &token_program()));
        let keys2 = vec![(t, 1), (mint, 0), (token_program(), 0)];
        let idx = e.approved5(&exec_payload_v5(&keys2, &[(2u8, vec![0u8, 1], init)], &[], &[]));
        e.exec5(idx, &run_keys(&keys2)).expect("kept");
    }

    /// Audit r1 (reviewer): SOL that arrives at a holding counted only for its tokens or mint capacity has left the vault.
    /// An empty vault token account closed into a mint the vault can mint (but someone else could close and empty) moves
    /// its rent out: that is native outflow against a declaration of 0 SOL. Closed into the vault itself, it is not.
    #[test]
    fn rent_closed_into_a_vault_mint_is_native_outflow() {
        for into_vault in [false, true] {
            let mut e = Env::v5_allow(&[token_program()], 0);
            e.add_token();
            let (mint, src) = (Pubkey::new_unique(), Pubkey::new_unique());
            let mut m = mint_account();
            {
                let d = m.data_as_mut_slice();
                d[0] = 1;
                d[4..36].copy_from_slice(e.vault.as_ref());
            }
            e.acc.insert(mint, m);
            let mut t = token_account(&mint, &e.vault, 0);
            t.set_lamports(rent_floor(165)); // exactly its rent (165 bytes): only the rent may leave a token account
            e.acc.insert(src, t);
            let rent = e.lamports(&src);
            let dst = if into_vault { e.vault } else { mint };
            let (keys, ixs) = if into_vault {
                (vec![(e.vault, 3), (src, 1), (token_program(), 0)], vec![(2u8, vec![1u8, 0, 0], vec![9u8])])
            } else {
                (vec![(e.vault, 3), (src, 1), (mint, 1), (token_program(), 0)], vec![(3u8, vec![1u8, 2, 0], vec![9u8])])
            };
            let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[], &[(NATIVE_MINT, 0)]));
            let before = e.lamports(&dst);
            let r = e.exec5(idx, &run_keys(&keys));
            if into_vault {
                r.expect("rent back to the vault is no outflow");
                assert_eq!(e.lamports(&dst), before + rent);
            } else {
                assert_eq!(r, Err(err(VaultError::DeclarationExceeded)));
                assert_eq!(e.lamports(&dst), before, "nothing moved");
            }
        }
    }

    /// owner 11-22 item 34: an empty outflow declaration (or a payload of an older version, which has none) declares every
    /// asset 0: SOL or tokens leaving are refused (71); an execute that moves nothing out still runs
    /// (empty_declaration_measures_a_gained_token_owner, "kept").
    #[test]
    fn empty_declaration_lets_nothing_leave() {
        for v3 in [false, true] {
            let mut e = Env::v5(3, 2);
            let dest = Pubkey::new_unique();
            let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0)];
            let p = if v3 { transfer_payload(&e, dest, SOL) } else { exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(SOL))], &[(0, SOL)], &[]) };
            let idx = e.approved5(&p);
            assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::DeclarationExceeded)), "SOL, version 3 {v3}");
        }
        let mut e = Env::v5_allow(&[token_program()], 0);
        e.add_token();
        let (mint, src, dst) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        let mut m = mint_account();
        m.data_as_mut_slice()[36..44].copy_from_slice(&1_000u64.to_le_bytes());
        e.acc.insert(mint, m);
        e.acc.insert(src, token_account(&mint, &e.vault, 1_000));
        e.acc.insert(dst, token_account(&mint, &Pubkey::new_unique(), 0));
        let keys = vec![(e.vault, 2), (src, 1), (dst, 1), (token_program(), 0)];
        let idx = e.approved5(&exec_payload_v5(&keys, &[(3, vec![1u8, 2, 0], tok(3, 700))], &[(1, u64::MAX)], &[]));
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::DeclarationExceeded)), "tokens");
    }

    /// owner 11-22 item 20 (dust), v5: a vault token account holding 1 lamport above its rent closes to the vault (all of
    /// its SOL arrives there, no outflow); closed to another key it is refused (66).
    #[test]
    fn execute5_dust_closes_only_to_the_vault() {
        for into_vault in [true, false] {
            let mut e = Env::v5_allow(&[token_program()], 0);
            e.add_token();
            let (mint, src, other) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
            e.acc.insert(mint, mint_account());
            let mut t = token_account(&mint, &e.vault, 0);
            t.set_lamports(rent_floor(165) + 1); // its rent (165 bytes) and 1 lamport of dust
            e.acc.insert(src, t);
            e.acc.insert(other, AccountSharedData::new(0, 0, &system_program::id()));
            let (keys, ixs) = if into_vault {
                (vec![(e.vault, 3), (src, 1), (token_program(), 0)], vec![(2u8, vec![1u8, 0, 0], vec![9u8])])
            } else {
                (vec![(e.vault, 3), (src, 1), (other, 1), (token_program(), 0)], vec![(3u8, vec![1u8, 2, 0], vec![9u8])])
            };
            let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[], &[(NATIVE_MINT, if into_vault { 0 } else { UNBOUNDED_SOL - 1 })]));
            let before = e.lamports(&e.vault);
            let r = e.exec5(idx, &run_keys(&keys));
            if into_vault {
                r.expect("rent and dust back to the vault");
                assert_eq!(e.lamports(&e.vault), before + (rent_floor(165) + 1));
            } else {
                assert_eq!(r, Err(err(VaultError::SpendLimitExceeded)));
            }
        }
    }

    /// Audit r21 (reviewer M), v5: dust closed into the vault and paid on is SOL leaving: the declaration counts the
    /// vault's drop in that step (71 with SOL declared 0), and check_limits the vault's own limit (66 with SOL declared).
    #[test]
    fn execute5_dust_closed_to_the_vault_counts_at_the_vault() {
        const RENT: u64 = rent_floor(165);
        for (decl, vault_limit, want) in [
            (0, u64::MAX, Err(err(VaultError::DeclarationExceeded))),
            (10 * SOL, 0, Err(err(VaultError::SpendLimitExceeded))),
            (10 * SOL, 5_000, Ok(())),
        ] {
            let mut e = Env::v5_allow(&[token_program()], 0);
            e.add_token();
            let (mint, acc, other) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
            e.acc.insert(mint, mint_account());
            let mut t = token_account(&mint, &e.vault, 0);
            t.set_lamports(RENT + 5_000);
            e.acc.insert(acc, t);
            e.acc.insert(other, AccountSharedData::new(SOL, 0, &system_program::id()));
            let keys = vec![(e.vault, 3), (acc, 1), (other, 1), (token_program(), 0), (system_program::id(), 0)];
            let ixs = vec![(3u8, vec![1u8, 0, 0], vec![9u8]), (4u8, vec![0u8, 2], sol_transfer(RENT + 5_000))];
            let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[(0, vault_limit), (1, u64::MAX)], &[(NATIVE_MINT, decl)]));
            assert_eq!(e.exec5(idx, &run_keys(&keys)), want, "{decl} {vault_limit}");
        }
    }

    /// Audit r21 (reviewer F6): execute_worst_case_compute_units on the v5 path, at the most writable token accounts its
    /// 32 KB heap holds with 16 steps (36: a record and a holding per writable key; 44 runs out of heap at 3055e21).
    #[test]
    fn execute5_worst_case_compute_units() {
        let mut e = Env::v5_allow(&[token_program()], 0);
        e.add_token();
        let mint = Pubkey::new_unique();
        e.acc.insert(mint, mint_account());
        let n = 36u8;
        let accts: Vec<Pubkey> = (0..n).map(|_| Pubkey::new_unique()).collect();
        for a in &accts {
            e.acc.insert(*a, token_account(&mint, &e.vault, 1_000));
        }
        let mut keys = vec![(e.vault, 2u8), (token_program(), 0), (mint, 0)];
        keys.extend(accts.iter().map(|a| (*a, 1u8)));
        let ixs: Vec<_> = (0..16u8).map(|k| {
            let (s, d) = (3 + k, 4 + k);
            let mut accs = vec![s, d, 0];
            accs.extend((0..4u8).map(|j| 2 + (k * 4 + j) % (n + 1)).filter(|x| *x != s && *x != d));
            (1u8, accs, tok(3, 1))
        }).collect();
        let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[(3, 1)], &[(mint.to_bytes(), 16)]));
        e.exec5(idx, &run_keys(&keys)).expect("16 transfers");
        println!("worst-case execute5 CU: {} ({} keys, 16 steps)", e.cu, keys.len());
        assert!(e.cu < 1_400_000);
    }

    /// Invariant 40: a failed execute changes nothing, and the proposal can still execute later as approved.
    #[test]
    fn failed_execute_changes_nothing() {
        let mut e = Env::v5(3, 2);
        let dest = Pubkey::new_unique();
        let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0)];
        let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(SOL))], &[(0, SOL)], &[(NATIVE_MINT, SOL - 1)]));
        let snap = |e: &Env| (e.cfg(), e.prop(idx), e.get(&e.pdas(idx).1).data().to_vec(), e.lamports(&e.vault), e.lamports(&dest));
        let before = snap(&e);
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::DeclarationExceeded)));
        assert!(snap(&e) == before);
    }

    /// Invariant 45: the control check runs after every step, so a delegate set in one step and revoked in the next is
    /// refused (an end-only check would see a clean account).
    #[test]
    fn delegate_set_and_cleared_across_steps_refused() {
        let mut e = Env::v5_allow(&[token_program()], 0);
        e.add_token();
        let (mint, a, thief) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        e.acc.insert(mint, mint_account());
        e.acc.insert(a, token_account(&mint, &e.vault, 1_000));
        let keys = [(e.vault, 2), (a, 1), (thief, 0), (token_program(), 0)];
        let ixs = [(3u8, vec![1u8, 2, 0], tok(4, 1)), (3, vec![1, 0], vec![5])];
        let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[(1, 0)], &[]));
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::TokenAuthorityChanged)));
    }

    #[test]
    fn delegate_on_new_vault_token_account_refused() {
        let mut e = Env::v5_allow(&[token_program()], 0);
        e.add_token();
        let (mint, fresh, thief) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        e.acc.insert(mint, mint_account());
        e.acc.insert(fresh, AccountSharedData::new(SOL, 165, &token_program()));
        let keys = [(e.vault, 2), (fresh, 1), (thief, 0), (mint, 0), (token_program(), 0)];
        let init = [&[18u8][..], e.vault.as_ref()].concat();
        let ixs = [(4u8, vec![1u8, 3], init), (4, vec![1, 2, 0], tok(4, 1))];
        let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[], &[]));
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::TokenAuthorityChanged)));
    }

    /// Invariant 45: owner and close authority of a vault token account, mint authority of a vault mint.
    #[test]
    fn token_owner_close_and_mint_authority_kept() {
        let thief = Pubkey::new_unique();
        // (account is the mint?, SetAuthority data, the step after it, refused?)
        let cases: Vec<(bool, Vec<u8>, Option<Vec<u8>>, bool)> = vec![
            (false, set_authority(2, Some(&thief)), None, true),                         // AccountOwner
            (false, set_authority(3, Some(&thief)), None, true),                         // CloseAccount to someone else
            (false, set_authority(3, Some(&thief)), Some(set_authority(3, None)), true), // set then cleared
            (true, set_authority(0, Some(&thief)), None, true),                          // MintTokens to someone else
            (true, set_authority(0, None), None, false),                                 // renounced: allowed
        ];
        for (is_mint, data, then, refused) in cases {
            let mut e = Env::v5_allow(&[token_program()], 0);
            e.add_token();
            let (mint, a) = (Pubkey::new_unique(), Pubkey::new_unique());
            let mut m = mint_account();
            {
                let d = m.data_as_mut_slice();
                d[0] = 1;
                d[4..36].copy_from_slice(e.vault.as_ref());
            }
            e.acc.insert(mint, m);
            e.acc.insert(a, token_account(&mint, &e.vault, 0));
            let target = if is_mint { mint } else { a };
            let keys = [(e.vault, 2), (target, 1), (token_program(), 0)];
            let mut ixs = vec![(2u8, vec![1u8, 0], data.clone())];
            if let Some(t) = then {
                ixs.push((2, vec![1, 0], t));
            }
            let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[(1, u64::MAX)], &[]));
            let r = e.exec5(idx, &run_keys(&keys));
            if refused { assert_eq!(r, Err(err(VaultError::TokenAuthorityChanged)), "{data:?}") } else { r.expect("renounce") }
        }
    }

    /// D2 (reviewer V6 audit 11-27, council item 6b), guard 24 h set at creation: on a lock-0 vault an authority move (here a mint authority
    /// renounce) still waits AUTH_MIN_LOCK_SECS after quorum, and its validity must cover that wait; a payment does not
    /// wait; a settings change opened in the lane waits too.
    #[test]
    fn authority_moves_wait_24h_on_a_lock_0_vault() {
        let mut e = Env::v5_guard(&[token_program()], 0, AUTH_MIN_LOCK_SECS, 0, 0);
        e.add_token();
        let mint = Pubkey::new_unique();
        let mut m = mint_account();
        m.data_as_mut_slice()[0] = 1;
        m.data_as_mut_slice()[4..36].copy_from_slice(e.vault.as_ref());
        e.acc.insert(mint, m);
        let keys = [(e.vault, 2), (mint, 1), (token_program(), 0)];
        let payload = exec_payload_v5(&keys, &[(2u8, vec![1u8, 0], set_authority(0, None))], &[(1, u64::MAX)], &[]);
        let t = e.m.sysvars.clock.unix_timestamp;
        let short = e.propose5_ix(KIND_EXEC, 1, t + 2 * MIN_EXEC_WINDOW_SECS, payload.len(), &payload, true);
        assert_eq!(e.run(&short), Err(err(VaultError::BadValidity)), "validity ends before the 24 h wait does");
        let ok = e.propose5_ix(KIND_EXEC, 1, t + AUTH_MIN_LOCK_SECS as i64 + 2 * MIN_EXEC_WINDOW_SECS, payload.len(), &payload, true);
        e.run(&ok).expect("propose5");
        assert_eq!(rd_u32(&e.prop(1), P_TIME_LOCK), AUTH_MIN_LOCK_SECS);
        e.approve5(1, 0).unwrap();
        e.approve5(1, 1).unwrap();
        let q = rd_i64(&e.prop(1), P_THRESHOLD_AT);
        e.now(q + AUTH_MIN_LOCK_SECS as i64 - 1);
        assert_eq!(e.exec5(1, &run_keys(&keys)), Err(err(VaultError::TimeLocked)));
        e.now(q + AUTH_MIN_LOCK_SECS as i64);
        e.exec5(1, &run_keys(&keys)).expect("renounce after 24 h");
        // A payment on the same vault keeps the vault's lock 0.
        let dest = Pubkey::new_unique();
        let idx = e.approved5(&transfer_payload5(&e, dest, SOL));
        assert_eq!(rd_u32(&e.prop(idx), P_TIME_LOCK), 0);
        e.exec5(idx, &transfer_keys(&e, dest)).expect("a payment does not wait");
        // A settings change waits 24 h too.
        let lane = e.open5(0, &rules(1, 0)).unwrap();
        e.approve5(lane, 1).unwrap();
        assert_eq!(e.exec_config5(lane), Err(err(VaultError::TimeLocked)));
        e.unlock(lane);
        e.exec_config5(lane).expect("settings change after 24 h");
    }

    /// Option A (reviewer-poolswap/DESIGN.md 2.3): the vault's pool deposit is an ordinary ExecuteExec5 step to an
    /// allowlisted pool program that pulls SOL from the vault signer. The stand-in (test-pool role 2, at a fresh
    /// address standing for PQ_POOL) pulls `amount`; the signed declaration bounds it, and no fill can change it.
    #[test]
    fn option_a_pool_deposit_is_bounded_by_the_declaration() {
        let amount = SOL / 2;
        let mut data = vec![0x0fu8, 1, 0, 1, 0];
        data.extend([7u8; 64]);
        data.extend(amount.to_le_bytes());
        data.push(0);
        assert_eq!(data.len(), 78);
        // (declared, open fill?) -> expected
        for (declared, fill, want) in [(amount, false, None), (amount - 1, false, Some(VaultError::DeclarationExceeded)), (amount, true, Some(VaultError::FillDenied))] {
            let pool = Pubkey::new_unique();
            let mut e = Env::v5_allow(&[pool], 0);
            e.add_stand_in(&pool);
            let (record, pool_sol) = (Pubkey::new_unique(), Pubkey::new_unique());
            e.acc.insert(record, AccountSharedData::new(SOL, 64, &pool));
            e.acc.insert(pool_sol, AccountSharedData::new(SOL, 0, &system_program::id()));
            let keys = [(e.vault, 3), (record, 1), (pool_sol, 1), (pool, 0), (system_program::id(), 0)];
            let ixs = [(3u8, vec![0u8, 1, 2, 4], data.clone())];
            let decl = [(NATIVE_MINT, declared)];
            if fill {
                // A fill on a pool step is refused when the payload freezes (validate_fills: burns only).
                let payload = exec_payload_v5_fills(&keys, &ixs, &[(0, 69, 8)], &[(0, u64::MAX)], &decl);
                let vu = e.m.sysvars.clock.unix_timestamp + 2 * MIN_EXEC_WINDOW_SECS;
                let ix = e.propose5_ix(KIND_EXEC, 1, vu, payload.len(), &payload, true);
                assert_eq!(e.run(&ix), Err(err(want.unwrap())));
                continue;
            }
            let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[(0, u64::MAX)], &decl));
            assert_eq!(rd_u32(&e.prop(idx), P_TIME_LOCK), 0, "a deposit is no authority move");
            let before = e.lamports(&pool_sol);
            let r = e.exec5(idx, &run_keys(&keys));
            match want {
                None => {
                    r.expect("deposit");
                    assert_eq!(e.lamports(&pool_sol), before + amount);
                    assert_eq!(rd_u64(e.get(&record).data(), 0), amount);
                }
                Some(x) => {
                    assert_eq!(r, Err(err(x)));
                    assert_eq!(e.lamports(&pool_sol), before);
                }
            }
        }
    }

    /// Invariant 45: the vault PDA stays System-owned with no data, after every step.
    #[test]
    fn vault_pda_stays_system_owned() {
        let mut e = Env::v5(3, 2);
        let keys = [(e.vault, 3), (system_program::id(), 0)];
        let allocate = [&8u32.to_le_bytes()[..], &8u64.to_le_bytes()].concat();
        let idx = e.approved5(&exec_payload_v5(&keys, &[(1, vec![0], allocate)], &[(0, 0)], &[]));
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::VaultTampered)));
    }

    /// 1.11 rule 6 (M16): the config keeps the rent minimum of its live length (5,120 bytes), not of 1,088.
    #[test]
    fn config_rent_checked_on_live_length() {
        let mut e = Env::v5(3, 2);
        let dest = Pubkey::new_unique();
        let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0)];
        let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(SOL))], &[(0, SOL)], &[]));
        let rent = e.m.sysvars.rent.clone();
        let mut c = e.get(&e.config);
        c.set_lamports(rent.minimum_balance(CONFIG_SPACE) + 1);
        assert!(c.lamports() < rent.minimum_balance(CONFIG5_SPACE));
        e.acc.insert(e.config, c);
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::ConfigRentViolation)));
    }

    /// Invariant 44 on the v5 path: tag 7 on a ProgramData the governance vault controls, only when the target signs;
    /// a loader-owned account never reaches another callee.
    #[test]
    fn loader_rules_on_the_v5_path() {
        let loader = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let mut e = Env::governance();
        e.make5(&[loader], GOV_MIN_TIME_LOCK_SECS);
        let target = Pubkey::new_unique();
        e.acc.insert(target, AccountSharedData::new(SOL, 0, &system_program::id()));
        let vault = e.vault;
        let (_, pd) = throwaway_programdata(&mut e, &vault);
        let keys = [(pd, 1), (e.vault, 2), (target, 2), (loader, 0)];
        let idx = e.approved5(&exec_payload_v5(&keys, &[(3, vec![0, 1, 2], vec![7, 0, 0, 0])], &[], &[]));
        let unsigned = e.execute5_ix(idx, &run_keys(&keys), &[]);
        assert_eq!(e.run(&unsigned), Err(err(VaultError::MissingSignature)), "the target must sign");
        let mut signed = unsigned.clone();
        signed.accounts[5 + 2].is_signer = true;
        e.run(&signed).expect("hatch out on the v5 path");
        assert_eq!(programdata_authority(&e, &pd), Some(target));
        // Any vault: a ProgramData handed to the System program is refused.
        let mut e = Env::v5(3, 2);
        let vault = e.vault;
        let (_, pd) = throwaway_programdata(&mut e, &vault);
        let keys = [(e.vault, 3), (pd, 1), (system_program::id(), 0)];
        let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(1))], &[(0, 1)], &[]));
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::LoaderDenied)));
    }

    // ---------------- increment 13: the hatch end to end (1.17 "The hatch", invariant 44 round trip) ----------------

    /// A throwaway upgradeable program running `elf`, its ProgramData sized for `elf` plus `room` bytes, authority
    /// `auth`; the loader builtin, Rent and Clock loaded. Returns (program, ProgramData).
    fn throwaway_program(e: &mut Env, elf: &[u8], room: usize, auth: &Pubkey) -> (Pubkey, Pubkey) {
        let lk = mollusk_svm::program::loader_keys::LOADER_V3;
        let (_, la) = mollusk_svm::program::create_keyed_account_for_builtin_program(&lk, "solana_bpf_loader_upgradeable_program");
        e.acc.insert(lk, AccountSharedData::from(la));
        let program = Pubkey::new_unique();
        let (pd, _) = Pubkey::find_program_address(&[program.as_ref()], &lk);
        let mut d = vec![3u8, 0, 0, 0];
        d.extend_from_slice(&7u64.to_le_bytes());
        d.push(1);
        d.extend_from_slice(auth.as_ref());
        d.extend_from_slice(elf);
        d.resize(45 + elf.len() + room, 0);
        let mut a = AccountSharedData::new(20 * SOL, d.len(), &lk);
        a.data_as_mut_slice().copy_from_slice(&d);
        e.acc.insert(pd, a);
        let mut pa = AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&program));
        pa.set_lamports(SOL);
        e.acc.insert(program, pa);
        e.m.add_program_with_loader_and_elf(&program, &lk, elf);
        hatch_sysvars(e);
        (program, pd)
    }
    fn hatch_sysvars(e: &mut Env) {
        let (rk, ra) = e.m.sysvars.keyed_account_for_rent_sysvar();
        let (ck, ca) = e.m.sysvars.keyed_account_for_clock_sysvar();
        e.acc.insert(rk, AccountSharedData::from(ra));
        e.acc.insert(ck, AccountSharedData::from(ca));
    }
    /// A loader Buffer holding `elf` with authority `auth`.
    fn elf_buffer(e: &mut Env, elf: &[u8], auth: &Pubkey) -> Pubkey {
        let lk = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let mut d = vec![1u8, 0, 0, 0, 1];
        d.extend_from_slice(auth.as_ref());
        d.extend_from_slice(elf);
        let mut a = AccountSharedData::new(20 * SOL, d.len(), &lk);
        a.data_as_mut_slice().copy_from_slice(&d);
        let k = Pubkey::new_unique();
        e.acc.insert(k, a);
        k
    }
    /// The test runtime has one slot (mollusk's program cache is fixed at slot 0), and the loader refuses a second
    /// Upgrade "in this block". On chain each hatch step is at least 7 days apart; this writes an older deploy slot.
    fn later_block(e: &mut Env, pd: &Pubkey) {
        e.acc.get_mut(pd).unwrap().data_as_mut_slice()[4..12].copy_from_slice(&7u64.to_le_bytes());
    }
    /// Version 5 governance payload: one Upgrade (tag 3) of `program` from `buffer` by the vault, upgrade table
    /// (buffer, hash of `elf`), SOL declared (the buffer's lamports go to the spill account; owner 11-22 item 34).
    fn vault_upgrade_payload(e: &Env, pd: &Pubkey, program: &Pubkey, buffer: &Pubkey, spill: &Pubkey, elf: &[u8]) -> (Vec<u8>, Vec<(Pubkey, u8)>) {
        let lk = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let (rk, _) = e.m.sysvars.keyed_account_for_rent_sysvar();
        let (ck, _) = e.m.sysvars.keyed_account_for_clock_sysvar();
        let keys = vec![(*pd, 1u8), (*program, 1), (*buffer, 1), (*spill, 1), (rk, 0), (ck, 0), (e.vault, 2), (lk, 0)];
        let mut p = exec_payload_v3(&keys, &[(7, vec![0, 1, 2, 3, 4, 5, 6], vec![3, 0, 0, 0])], &[], &[], &[]);
        p[0] = 5;
        p.push(1);
        p.push(2);
        p.extend_from_slice(&solana_nostd_sha256::hash(elf));
        p.push(1);
        p.extend_from_slice(&NATIVE_MINT);
        p.extend_from_slice(&u64::MAX.to_le_bytes());
        (p, keys)
    }

    /// Audit r21 (reviewer F6), widened at the fix check (reviewer L1, reviewer L): SOL declared at UNBOUNDED_SOL (10^18) or more
    /// ("any amount") is accepted only for a payload that is exactly one loader Upgrade. A System transfer alone with
    /// u64::MAX, u64::MAX - 1 or 10^18 is refused at Finalize5 (71); 10^18 - 1 is a number and passes, and so does a
    /// token at u64::MAX. ExecuteExec5
    /// keeps its own check: a buffer an older build let through with 10^18 is 71 there. A lone Upgrade passes (at
    /// u64::MAX and at 10^18); the same with a System transfer after it, or two Upgrades, is 71 at Finalize5.
    #[test]
    fn execute5_any_sol_only_for_a_lone_upgrade() {
        let mut e = Env::v5_allow(&[], 0);
        let dest = Pubkey::new_unique();
        e.acc.insert(dest, AccountSharedData::new(SOL, 0, &system_program::id()));
        let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0)];
        let pay = |m: u64| exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(1))], &[(0, 1)], &[(NATIVE_MINT, m)]);
        for m in [u64::MAX, u64::MAX - 1, UNBOUNDED_SOL] {
            assert_eq!(e.finalized5(KIND_EXEC, &pay(m)).map(|_| ()), Err(err(VaultError::DeclarationExceeded)), "a transfer alone, {m}");
        }
        let idx = e.approved5(&pay(UNBOUNDED_SOL - 1));
        e.exec5(idx, &run_keys(&keys)).expect("10^18 - 1 is a number");
        let idx = e.approved5(&pay(UNBOUNDED_SOL - 1));
        let b = e.pdas(idx).1;
        let at = BUFFER_HEADER + pay(0).len() - 8;
        e.acc.get_mut(&b).unwrap().data_as_mut_slice()[at..at + 8].copy_from_slice(&UNBOUNDED_SOL.to_le_bytes());
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::DeclarationExceeded)), "execute keeps its check");
        let token = exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(1))], &[(0, 1)], &[(NATIVE_MINT, 1), ([7; 32], u64::MAX)]);
        e.finalized5(KIND_EXEC, &token).expect("the rule is for SOL only");
        let lk = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let elf = std::fs::read("test-pool/target/deploy/test_pool.so").expect("build the stand-in first");
        for case in ["lone", "lone at 10^18", "and a transfer", "two upgrades"] {
            let mut e = Env::governance();
            e.make5(&[lk], GOV_MIN_TIME_LOCK_SECS);
            let vault = e.vault;
            let (rk, _) = e.m.sysvars.keyed_account_for_rent_sysvar();
            let (ck, _) = e.m.sysvars.keyed_account_for_clock_sysvar();
            let (spill, elf_v) = (Pubkey::new_unique(), [&elf[..], &[0u8; 64]].concat());
            let mut keys = vec![(spill, 1u8), (rk, 0), (ck, 0), (vault, 3), (lk, 0)];
            let (mut ixs, mut table) = (vec![], vec![]);
            for _ in 0..if case == "two upgrades" { 2 } else { 1 } {
                let (program, pd) = throwaway_program(&mut e, &elf, 64, &vault);
                let vbuf = elf_buffer(&mut e, &elf_v, &vault);
                let at = keys.len() as u8;
                keys.extend([(pd, 1u8), (program, 1), (vbuf, 1)]);
                ixs.push((4u8, vec![at, at + 1, at + 2, 0, 1, 2, 3], vec![3u8, 0, 0, 0]));
                table.push(at + 2);
            }
            if case == "and a transfer" {
                keys.push((system_program::id(), 0));
                ixs.push((keys.len() as u8 - 1, vec![3, 0], sol_transfer(1)));
            }
            let mut p = exec_payload_v3(&keys, &ixs, &[], &[], &[(3, 1)]);
            p[0] = 5;
            p.push(table.len() as u8);
            for b in table {
                p.push(b);
                p.extend_from_slice(&solana_nostd_sha256::hash(&elf_v));
            }
            p.push(1);
            p.extend_from_slice(&NATIVE_MINT);
            p.extend_from_slice(&if case == "lone at 10^18" { UNBOUNDED_SOL } else { u64::MAX }.to_le_bytes());
            if case.starts_with("lone") {
                let idx = e.approved5(&p);
                hatch_sysvars(&mut e);
                e.exec5(idx, &run_keys(&keys)).expect("a lone Upgrade");
            } else {
                // V7 r4b (reviewer H-F1): two upgrades in one proposal are refused before the declaration is read
                let want = if case == "two upgrades" { VaultError::OneHandoverStep } else { VaultError::DeclarationExceeded };
                assert_eq!(e.finalized5(KIND_EXEC, &p).map(|_| ()), Err(err(want)), "{case}");
            }
        }
    }

    /// Invariant 44, `hatch_round_trip_wallet_upgrades_and_returns` (increment 13), in the pinned runtime on a
    /// throwaway program controlled by the v5 governance vault (7-day lock): (1) out, tag 7 to the hatch wallet, which
    /// signs the execute; (2) in the wallet, a plain top-level ExtendProgram of 10,240 bytes and a top-level Upgrade
    /// to a binary that needs the extension; (3) back, a top-level SetAuthority (tag 4) naming the vault PDA; (4) an
    /// Upgrade (tag 3) by the vault itself through a governance payload. The vault refuses to act while the wallet
    /// holds the authority, and the wallet cannot act once it has returned it.
    #[test]
    fn hatch_round_trip_wallet_upgrades_and_returns() {
        use solana_loader_v3_interface::instruction as li;
        let lk = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let elf = std::fs::read("test-pool/target/deploy/test_pool.so").expect("build the stand-in first");
        let mut e = Env::governance();
        e.make5(&[lk], GOV_MIN_TIME_LOCK_SECS);
        let vault = e.vault;
        let wallet = Pubkey::new_unique();
        e.acc.insert(wallet, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        let (program, pd) = throwaway_program(&mut e, &elf, 0, &vault);

        // (1) Out: M approvals, the 7-day lock, the wallet signs.
        let keys = [(pd, 1), (vault, 2), (wallet, 2), (lk, 0)];
        let idx = e.approved5(&exec_payload_v5(&keys, &[(3, vec![0, 1, 2], vec![7, 0, 0, 0])], &[], &[]));
        let mut out = e.execute5_ix(idx, &run_keys(&keys), &[]);
        out.accounts[5 + 2].is_signer = true;
        e.run(&out).expect("hatch out");
        assert_eq!(programdata_authority(&e, &pd), Some(wallet), "out: the wallet holds the authority");

        // While the wallet holds it, a vault Upgrade (approved, unlocked) is refused before the loader is called.
        let spill = Pubkey::new_unique();
        let elf_v = [&elf[..], &[0u8; 64]].concat();
        let vbuf = elf_buffer(&mut e, &elf_v, &vault);
        let (pv, vkeys) = vault_upgrade_payload(&e, &pd, &program, &vbuf, &spill, &elf_v);
        let iv = e.approved5(&pv);
        hatch_sysvars(&mut e);
        assert_eq!(e.exec5(iv, &run_keys(&vkeys)), Err(err(VaultError::LoaderDenied)), "the vault no longer controls it");

        // (2) In the wallet: extend by 10,240 (no authority, anyone pays), then upgrade to a binary that needs it.
        let small = li::extend_program(&program, Some(&wallet), 4_096);
        assert_eq!(e.run(&small), Err(InstructionError::InvalidArgument), "the loader asks for at least 10,240 bytes");
        let before = e.get(&pd).data().len();
        e.run(&li::extend_program(&program, Some(&wallet), 10_240)).expect("plain extension at top level");
        assert_eq!(e.get(&pd).data().len(), before + 10_240);
        let elf_w = [&elf[..], &vec![0u8; 10_000][..]].concat();
        let wbuf = elf_buffer(&mut e, &elf_w, &wallet);
        // ExtendProgram redeploys and stamps the current slot: an Upgrade in the same block is refused, so the wallet's
        // upgrade must land in a later block than its extension.
        assert_eq!(e.run(&li::upgrade(&program, &wbuf, &wallet, &wallet)), Err(InstructionError::InvalidArgument), "same block as the extension");
        later_block(&mut e, &pd);
        e.run(&li::upgrade(&program, &wbuf, &wallet, &wallet)).expect("the wallet upgrades directly");
        assert_eq!(&e.get(&pd).data()[45..45 + elf_w.len()], &elf_w[..], "the wallet's binary");
        assert_eq!(programdata_authority(&e, &pd), Some(wallet));

        // (3) Back: plain SetAuthority (tag 4) from the wallet naming the vault PDA.
        let back = li::set_upgrade_authority(&program, &wallet, Some(&vault));
        assert_eq!(&back.data[..4], &[4, 0, 0, 0]);
        e.run(&back).expect("hatch back");
        assert_eq!(programdata_authority(&e, &pd), Some(vault), "back: the vault holds the authority");
        later_block(&mut e, &pd);
        let wbuf2 = elf_buffer(&mut e, &elf_w, &wallet);
        assert_eq!(e.run(&li::upgrade(&program, &wbuf2, &wallet, &wallet)), Err(InstructionError::IncorrectAuthority), "the wallet has no power left");

        // (4) Tag 3 by the vault: the Upgrade it was refused during the window, now that it controls the ProgramData.
        // The refused execute changed nothing, so the same proposal is still the head.
        hatch_sysvars(&mut e);
        e.exec5(iv, &run_keys(&vkeys)).expect("the vault upgrades by CPI");
        println!("hatch: vault Upgrade (tag 3) on the v5 path: {} CU", e.cu);
        assert_eq!(&e.get(&pd).data()[45..45 + elf_v.len()], &elf_v[..], "the vault's binary");
        assert_eq!(programdata_authority(&e, &pd), Some(vault), "outcome check: authority stays with the vault");
        assert_eq!(e.get(&vbuf).lamports(), 0, "the buffer is drained to the spill account");
    }

    /// Section 6: 56 keys, 12 steps, each step changing one key (the measured case of 1.11 step 2).
    #[test]
    fn execute_gross_measurement_cu_at_56_keys_12_steps() {
        let mut e = Env::v5(3, 2);
        let mut keys = vec![(e.vault, 3u8), (system_program::id(), 0)];
        for _ in 0..54 {
            keys.push((Pubkey::new_unique(), 1));
        }
        // Every committed key must be used (UnusedKey): the first payment also names the other 42 as extra accounts
        // (the System program ignores them).
        let mut ixs: Vec<_> = (0..12u8).map(|i| (1u8, vec![0u8, 2 + i], sol_transfer(SOL / 10))).collect();
        ixs[0].1.extend(14u8..56);
        let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[(0, 12 * SOL / 10)], &[(NATIVE_MINT, 12 * SOL / 10)]));
        e.exec5(idx, &run_keys(&keys)).expect("12 payments, 56 keys");
        println!("ExecuteExec5, 56 keys x 12 steps: {} CU", e.cu);
        assert!(e.cu < 1_400_000, "{} CU", e.cu);
    }

    /// reviewer review 2026-11-20, finding 2, on the v5 path: a Buffer handed to another callee is refused, a loader-owned
    /// executable Program account is exempt, and an intermediary handed a ProgramData (in a payload an older program
    /// finalized with the loader id) gets no loader call out of the vault's signature.
    #[test]
    fn loader_rules_on_the_v5_path_buffer_exemption_intermediary() {
        let loader = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let mut e = Env::v5(3, 2);
        let vault = e.vault;
        let buf = loader_buffer(&mut e, &vault);
        let keys = [(e.vault, 3), (buf, 1), (system_program::id(), 0)];
        let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(1))], &[(0, 1)], &[]));
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::LoaderDenied)), "Buffer");

        let mut e = Env::v5(3, 2);
        let prog = Pubkey::new_unique();
        e.acc.insert(prog, AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&prog)));
        let dest = Pubkey::new_unique();
        e.acc.insert(dest, AccountSharedData::new(SOL, 0, &system_program::id()));
        let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0), (prog, 0)];
        let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![0, 1, 3], sol_transfer(1))], &[(0, 1)], &[(NATIVE_MINT, 1)]));
        e.exec5(idx, &run_keys(&keys)).expect("a Program account as a plain account");

        let mut e = Env::new();
        let pool = e.add_pool();
        e.make5(&[pool], 0);
        let vault = e.vault;
        let (_, pd) = throwaway_programdata(&mut e, &vault);
        let (record, pool_sol, attacker) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        e.acc.insert(record, AccountSharedData::new(SOL, 41, &pool));
        e.acc.insert(pool_sol, AccountSharedData::new(SOL, 0, &pool));
        let keys = |l: Pubkey| vec![(vault, 3u8), (record, 1), (pool_sol, 1), (system_program::id(), 0), (pd, 1), (l, 0), (attacker, 0), (pool, 0)];
        let ixs = vec![(7u8, vec![0u8, 1, 2, 3, 4, 5, 6], deposit_data(true, &vault))];
        let attack = exec_payload_v5(&keys(loader), &ixs, &[(0, 1)], &[]);
        assert_eq!(e.propose5(KIND_EXEC, 1, &attack), Err(err(VaultError::LoaderDenied)), "Finalize5");
        let idx = e.approved5(&exec_payload_v5(&keys(Pubkey::new_unique()), &ixs, &[(0, 1)], &[]));
        inject_payload(&mut e, idx, &attack);
        assert_eq!(e.exec5(idx, &run_keys(&keys(loader))), Err(err(VaultError::LoaderDenied)), "execute");
        assert_eq!(programdata_authority(&e, &pd), Some(vault));
    }

    // ---------------- increment 6: the queue (head, head_since, Advance5, Cancel5; invariants 6, 7, 8, 11, 12, 13, 14, 41, 46 a b) ----------------

    impl Env {
        /// Cancel5 of `idx`, refund to `recipient`, with an optional fifth account (a listed proposer, signer flag).
        fn cancel5_to(&self, idx: u64, recipient: Pubkey, who: Option<(Pubkey, bool)>) -> Instruction {
            let (p, mut b) = self.pdas(idx);
            let d = self.get(&p).data().to_vec();
            if d.len() == PROPOSAL_SPACE {
                b = Pubkey::new_from_array(*key_at(&d, P_BUFFER)); // a lane proposal's buffer is its bound draft
            }
            let mut a = vec![AccountMeta::new(self.config, false), AccountMeta::new(p, false), AccountMeta::new(b, false), AccountMeta::new(recipient, false)];
            if let Some((k, s)) = who {
                a.push(AccountMeta::new_readonly(k, s));
            }
            Instruction::new_with_bytes(pid(), &[&[ix::CANCEL5][..], &idx.to_le_bytes()].concat(), a)
        }
        fn cancel5(&mut self, idx: u64, who: Option<(Pubkey, bool)>) -> Result<(), InstructionError> {
            let ix = self.cancel5_to(idx, self.proposer, who);
            self.run(&ix)
        }
        /// The Env's device, listed and signing.
        fn dev(&self) -> Option<(Pubkey, bool)> {
            Some((self.proposer, true))
        }
        /// Advance5 with the canonical witnesses for `from`, `from + 1`, … (`n` of them).
        fn advance5_ix(&self, from: u64, n: u64) -> Instruction {
            let mut a = vec![AccountMeta::new(self.config, false)];
            a.extend((from..from + n).map(|i| AccountMeta::new_readonly(self.pdas(i).0, false)));
            Instruction::new_with_bytes(pid(), &[ix::ADVANCE5], a)
        }
        fn advance5(&mut self, from: u64, n: u64) -> Result<(), InstructionError> {
            let ix = self.advance5_ix(from, n);
            self.run(&ix)
        }
        fn head(&self) -> (u64, i64) {
            let c = self.cfg();
            (rd_u64(&c, C_NEXT_EXEC), rd_i64(&c, C_HEAD_SINCE))
        }
        fn open(&self, j: usize) -> u32 {
            rd_u32(&self.cfg(), C_PROPOSER_OPEN + 4 * j)
        }
        fn propose5_until(&mut self, idx: u64, valid_until: i64) {
            let pay = transfer_payload(self, Pubkey::new_unique(), SOL);
            let ix = self.propose5_ix(KIND_EXEC, idx, valid_until, pay.len(), &pay, true);
            self.run(&ix).expect("propose5");
        }
        fn set_prop(&mut self, idx: u64, f: impl Fn(&mut [u8])) {
            let k = self.pdas(idx).0;
            let mut a = self.get(&k);
            f(a.data_as_mut_slice());
            self.acc.insert(k, a);
        }
    }
    const WEEK: i64 = 7 * 86_400;

    /// Case E (invariant 46 b): anyone, any proposal, once expired. Refund to P_PROPOSER only, open[j] released once,
    /// head moves only when idx = head (invariant 41).
    #[test]
    fn cancel5_e_anyone_after_expiry() {
        let mut e = Env::v5(3, 2);
        e.propose5_until(1, T0 + WEEK);
        e.propose5_until(2, T0 + WEEK);
        assert_eq!(e.open(0), 2);
        assert_eq!(e.cancel5(2, None), Err(err(VaultError::NotProposer)), "not expired: only a listed proposer, by Z or S");
        e.now(T0 + WEEK + 1);
        let stranger = Pubkey::new_unique();
        assert_eq!(e.run(&e.cancel5_to(2, stranger, None)), Err(err(VaultError::WrongRentRecipient)));
        let mut short = e.cancel5_to(2, e.proposer, None);
        short.data.pop();
        assert_eq!(e.run(&short), Err(err(VaultError::MalformedData)));
        let mut named = e.cancel5_to(2, e.proposer, None);
        named.data[1] = 1;
        assert_eq!(e.run(&named), Err(err(VaultError::NonceMismatch)), "the index named is the proposal's");
        let before = e.lamports(&e.proposer);
        let rent = e.lamports(&e.pdas(2).0) + e.lamports(&e.pdas(2).1);
        e.cancel5(2, None).expect("E by anyone");
        assert_eq!(e.lamports(&e.proposer), before + rent, "refund to the proposer");
        assert_eq!(e.lamports(&e.pdas(2).0), 0);
        assert_eq!((e.head(), e.open(0)), ((1, T0), 1), "idx != head: head stays");
        assert_eq!(e.cancel5(2, None), Err(err(VaultError::InvalidAccountOwner)), "never twice");
        e.cancel5(1, None).expect("E on the head");
        assert_eq!((e.head(), e.open(0)), ((2, T0 + WEEK + 1), 0), "head + 1, head_since = now");
        assert_eq!(check_config5(&crate::ID, &e.cfg()), Ok(()));
    }

    /// Case U: anyone, an upload older than UPLOAD_WINDOW_SECS.
    #[test]
    fn cancel5_u_abandoned_upload() {
        let mut e = Env::v5(3, 2);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        e.run(&e.propose5_ix(KIND_EXEC, 1, T0 + WEEK, pay.len(), &pay[..10], false)).unwrap();
        assert_eq!(e.prop(1)[P_STATUS], STATUS_UPLOADING);
        e.now(T0 + UPLOAD_WINDOW_SECS);
        assert_eq!(e.cancel5(1, None), Err(err(VaultError::NotProposer)), "the window is not over");
        e.now(T0 + UPLOAD_WINDOW_SECS + 1);
        e.cancel5(1, None).expect("U by anyone");
        assert_eq!((e.head().0, e.open(0)), (2, 0));
    }

    /// Case Z: a listed proposer that signs, no approvals, age at least 120 s. The released counter admits again.
    #[test]
    fn cancel5_z_listed_proposer_after_120_s() {
        let mut e = Env::new();
        let pol = Pol::humans(&e, 3, 2, 0); // the device's limit is 1
        e.create5(&pol.bytes()).unwrap();
        e.propose5_until(1, T0 + WEEK);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        assert_eq!(e.propose5(KIND_EXEC, 2, &pay), Err(err(VaultError::ProposalOpen)));
        e.now(T0 + COUNT0_CANCEL_MIN_AGE_SECS - 1);
        assert_eq!(e.cancel5(1, e.dev()), Err(err(VaultError::CancelTooEarly)));
        e.now(T0 + COUNT0_CANCEL_MIN_AGE_SECS);
        let other = Pubkey::new_unique();
        assert_eq!(e.cancel5(1, Some((other, true))), Err(err(VaultError::NotProposer)), "unlisted");
        assert_eq!(e.cancel5(1, Some((e.proposer, false))), Err(err(VaultError::NotProposer)), "listed, not signing");
        e.cancel5(1, e.dev()).expect("Z");
        assert_eq!((e.head().0, e.open(0)), (2, 0));
        e.propose5(KIND_EXEC, 2, &pay).expect("the limit counts only live proposals");
    }

    /// Invariant 14: a proposer-only entry cancels by Z or S only what it opened, whatever its limit; a member device
    /// cancels any queue proposal.
    #[test]
    fn cancel5_proposer_only_entry_cancels_only_its_own() {
        let mut e = Env::new();
        let other = Pubkey::new_unique();
        let mut pol = Pol::humans(&e, 3, 2, 0);
        pol.proposers[0].2 = 255;
        pol.proposers.push((other.to_bytes(), 0, 5));
        e.create5(&pol.bytes()).unwrap();
        e.acc.insert(other, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        e.propose5_until(1, T0 + WEEK);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        for i in [2u64, 3] {
            let mut ix = e.propose5_ix(KIND_EXEC, i, T0 + WEEK, pay.len(), &pay, true);
            ix.accounts[0] = AccountMeta::new(other, true);
            e.run(&ix).unwrap();
        }
        assert_eq!((e.open(0), e.open(1)), (1, 2));
        e.now(T0 + COUNT0_CANCEL_MIN_AGE_SECS);
        assert_eq!(e.run(&e.cancel5_to(1, e.proposer, Some((other, true)))), Err(err(VaultError::NotProposer)), "not its own");
        e.run(&e.cancel5_to(2, other, Some((other, true)))).expect("its own");
        e.run(&e.cancel5_to(3, other, e.dev())).expect("a member device cancels another entry's proposal");
        e.cancel5(1, e.dev()).expect("and its own");
        assert_eq!((e.open(0), e.open(1), e.head().0), (0, 0, 2));
    }

    /// Case S without quorum: CANCEL_DELAY after the last approval.
    #[test]
    fn cancel5_s_without_quorum_waits_after_the_last_approval() {
        let mut e = Env::v5(3, 2);
        e.propose5_until(1, T0 + WEEK);
        e.now(T0 + 10);
        e.approve5(1, 0).unwrap();
        e.now(T0 + 10 + CANCEL_DELAY_SECS - 1);
        assert_eq!(e.cancel5(1, e.dev()), Err(err(VaultError::CancelTooEarly)));
        e.now(T0 + 10 + CANCEL_DELAY_SECS);
        e.cancel5(1, e.dev()).expect("S");
        assert_eq!((e.head().0, e.open(0)), (2, 0));
    }

    /// Invariant 11, the head grace: with quorum, case S only at idx = head and only from
    /// max(unlock, head_since) + CANCEL_DELAY.
    #[test]
    fn cancel5_s_with_quorum_head_grace() {
        let mut e = Env::v5_allow(&[], 3_600);
        e.propose5_until(1, T0 + WEEK);
        e.propose5_until(2, T0 + WEEK);
        for i in [1, 2] {
            e.approve5(i, 0).unwrap();
            e.approve5(i, 1).unwrap();
        }
        assert_eq!(rd_i64(&e.prop(1), P_THRESHOLD_AT), T0);
        e.now(T0 + 3_600 + CANCEL_DELAY_SECS);
        assert_eq!(e.cancel5(2, e.dev()), Err(err(VaultError::NotHead)), "behind the head");
        e.now(T0 + 3_600 + CANCEL_DELAY_SECS - 1);
        assert_eq!(e.cancel5(1, e.dev()), Err(err(VaultError::CancelTooEarly)), "unlock + delay");
        e.set_cfg(|c| wr_i64(c, C_HEAD_SINCE, T0 + 5_000));
        e.now(T0 + 3_600 + CANCEL_DELAY_SECS);
        assert_eq!(e.cancel5(1, e.dev()), Err(err(VaultError::CancelTooEarly)), "head_since + delay is later");
        e.now(T0 + 5_000 + CANCEL_DELAY_SECS);
        e.cancel5(1, e.dev()).expect("S at the head after the grace");
        assert_eq!(e.head(), (2, T0 + 5_000 + CANCEL_DELAY_SECS));
        assert_eq!(e.cancel5(2, e.dev()), Err(err(VaultError::CancelTooEarly)), "the new head gets its own hour");
        e.now(T0 + 5_000 + 2 * CANCEL_DELAY_SECS);
        e.cancel5(2, e.dev()).expect("S");
        assert_eq!((e.head().0, e.open(0)), (3, 0));
    }

    /// Case O and invariant 13: a stale proposal (e(p) != e) goes by anyone's cancel and releases no counter (the
    /// settings execute already zeroed them and moved head to last + 1).
    #[test]
    fn cancel5_o_stale_releases_nothing() {
        let mut e = Env::v5(3, 2);
        e.propose5_until(1, T0 + WEEK);
        e.propose5_until(2, T0 + WEEK);
        // What ExecuteConfig5 leaves (increment 7): epoch + 1, head = last + 1, counters zero.
        e.set_cfg(|c| {
            wr_u32(c, C_SETTINGS_EPOCH, 1);
            wr_u64(c, C_NEXT_EXEC, 3);
            wr_u32(c, C_PROPOSER_OPEN, 0);
        });
        e.cancel5(1, None).expect("O by anyone");
        e.cancel5(2, None).expect("O by anyone");
        assert_eq!((e.head().0, e.open(0)), (3, 0), "no counter released twice, head untouched");
    }

    /// Invariant 16 (decision 3 B): a lane proposal leaves only by execute, E, T or O; no device cancels it.
    #[test]
    fn cancel5_lane_proposal_only_by_e_or_o() {
        let mut e = Env::v5(3, 2);
        e.propose5_until(1, T0 + WEEK);
        // A lane proposal in all but its index (OpenConfig5 is increment 7): admission (2, seat 0), lane bit 0 set.
        e.set_prop(1, |p| p[P5_ADMISSION] = ADMISSION_LANE);
        e.set_cfg(|c| c[C_LANE_BITS] = 1);
        e.now(T0 + 1_000);
        assert_eq!(e.cancel5(1, e.dev()), Err(err(VaultError::WrongKind)), "Z");
        e.approve5(1, 0).unwrap();
        e.now(T0 + 1_000 + CANCEL_DELAY_SECS);
        assert_eq!(e.cancel5(1, e.dev()), Err(err(VaultError::WrongKind)), "S");
        assert_eq!(e.cancel5(1, None), Err(err(VaultError::WrongKind)), "anyone, before expiry");
        e.now(T0 + WEEK + 1);
        e.cancel5(1, None).expect("E");
        let c = e.cfg();
        assert_eq!((c[C_LANE_BITS], rd_u64(&c, C_NEXT_EXEC), rd_u32(&c, C_PROPOSER_OPEN)), (0, 1, 1), "lane bit released; queue untouched");
    }

    /// Invariants 6, 8 and 46 (a): Advance5 moves head past each resolved index in order (closed, expired, stale or
    /// VETOED), stops at the first unresolved one or at last + 1, sets head_since, and refuses to move nothing.
    #[test]
    fn advance5_moves_past_resolved_indices_only() {
        let mut e = Env::v5(3, 2);
        for (i, vu) in [(1, T0 + 86_400), (2, T0 + WEEK), (3, T0 + WEEK), (4, T0 + 86_400), (5, T0 + WEEK)] {
            e.propose5_until(i, vu);
        }
        assert_eq!(e.advance5(1, 5), Err(err(VaultError::NotResolved)), "nothing resolved");
        e.now(T0 + 86_401);
        let mut swapped = e.advance5_ix(1, 2);
        swapped.accounts.swap(1, 2);
        assert_eq!(e.run(&swapped), Err(err(VaultError::InvalidPda)), "witnesses in order");
        let mut buf = e.advance5_ix(1, 1);
        buf.accounts[1] = AccountMeta::new_readonly(e.pdas(1).1, false);
        assert_eq!(e.run(&buf), Err(err(VaultError::InvalidPda)), "the proposal PDA, not the buffer");
        e.now(T0 + 86_401 + COUNT0_CANCEL_MIN_AGE_SECS);
        e.cancel5(2, e.dev()).expect("Z behind the head: closed, head stays");
        assert_eq!(e.head().0, 1);
        e.set_prop(3, |p| p[P_STATUS] = STATUS_VETOED);
        e.advance5(1, 5).expect("past 1 (expired), 2 (closed), 3 (VETOED), 4 (expired)");
        assert_eq!(e.head(), (5, T0 + 86_401 + COUNT0_CANCEL_MIN_AGE_SECS), "stops at 5, unresolved");
        // Behind the head is final (invariant 8).
        assert_eq!(e.approve5(1, 0), Err(err(VaultError::Expired)));
        assert_eq!(e.approve5(3, 0), Err(err(VaultError::NotFinalized)));
        assert_eq!(e.advance5(5, 1), Err(err(VaultError::NotResolved)));
        // Stale: a settings change resolves everything at once; Advance5 stops at last + 1 (invariant 6).
        e.set_cfg(|c| wr_u32(c, C_SETTINGS_EPOCH, 1));
        e.advance5(5, 3).expect("past 5 (stale), then last + 1");
        assert_eq!(e.head().0, 6);
        assert_eq!(e.advance5(6, 1), Err(err(VaultError::NotResolved)), "head = last + 1");
        assert_eq!(check_config5(&crate::ID, &e.cfg()), Ok(()));
    }

    #[test]
    fn advance5_account_and_data_bounds() {
        let mut e = Env::v5(3, 2);
        for i in 1..=21 {
            e.propose5_until(i, T0 + 86_400);
        }
        e.now(T0 + 86_401);
        assert_eq!(e.advance5(1, 0), Err(InstructionError::NotEnoughAccountKeys), "no witness");
        assert_eq!(e.advance5(1, 21), Err(InstructionError::NotEnoughAccountKeys), "at most 20");
        let mut long = e.advance5_ix(1, 1);
        long.data.push(0);
        assert_eq!(e.run(&long), Err(err(VaultError::TrailingBytes)));
        let mut v4 = Env::new();
        v4.create(2, 3, 0, &[system_program::id()]);
        assert_eq!(v4.advance5(1, 1), Err(err(VaultError::InvalidAccountType)), "v5 configs only");
        e.advance5(1, 20).expect("20 witnesses");
        println!("Advance5 with 20 witnesses: {} CU", e.cu);
        assert!(e.cu < 200_000, "Advance5 CU {}", e.cu);
        assert_eq!(e.head().0, 21);
    }

    /// Invariant 7 with several open proposals: only the head executes; a cancel or an Advance5 hands the head on.
    #[test]
    fn queue_executes_in_order_after_cancel_and_advance() {
        let mut e = Env::v5_allow(&[], 0);
        let dest = Pubkey::new_unique();
        e.acc.insert(dest, AccountSharedData::new(SOL, 0, &system_program::id()));
        let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0)];
        let pay = exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(SOL))], &[(0, SOL)], &[(NATIVE_MINT, SOL)]);
        let rk = run_keys(&keys);
        let (a, b, c) = (e.approved5(&pay), e.approved5(&pay), e.approved5(&pay));
        assert_eq!((a, b, c), (1, 2, 3));
        assert_eq!(e.exec5(2, &rk), Err(err(VaultError::NotHead)));
        e.now(T0 + CANCEL_DELAY_SECS);
        e.cancel5(1, e.dev()).expect("S at the head after the grace");
        assert_eq!(e.exec5(3, &rk), Err(err(VaultError::NotHead)));
        e.exec5(2, &rk).expect("2 is the head");
        e.set_prop(3, |p| p[P_STATUS] = STATUS_VETOED);
        assert_eq!(e.exec5(3, &rk), Err(err(VaultError::NotFinalized)), "a vetoed head never executes");
        e.advance5(3, 1).expect("Advance5 past the vetoed head");
        let cfg = e.cfg();
        assert_eq!((rd_u64(&cfg, C_NEXT_EXEC), rd_u64(&cfg, C_LAST_NONCE)), (4, 3), "head = last + 1");
        assert_eq!(e.lamports(&dest), 2 * SOL, "one transfer ran");
    }

    /// A closed proposal or buffer is System-owned at once, inside the closing transaction too, so resolved(i) (1.2:
    /// "System owner, zero data") holds for it in a later instruction of the same transaction and after anyone pays
    /// lamports into it. pinocchio 0.7's AccountInfo::close leaves bytes 24..32 of the old owner in place (it skips
    /// one of the four words), which would leave the account owned by a program that does not exist; if someone then
    /// paid rent into it in the same transaction it would stay so, and Advance5 could never move past that index.
    #[test]
    fn closed_accounts_are_system_owned_in_the_same_transaction() {
        let sys = system_program::id();
        let owners = |e: &Env, i: u64| (*e.get(&e.pdas(i).0).owner(), *e.get(&e.pdas(i).1).owner());
        let mut e = Env::v5(3, 2);
        e.propose5_until(1, T0 + WEEK);
        e.propose5_until(2, T0 + WEEK);
        e.now(T0 + WEEK + 1);
        e.cancel5(2, None).unwrap();
        assert_eq!(owners(&e, 2), (sys, sys), "Cancel5");
        e.acc.insert(e.pdas(2).0, AccountSharedData::new(SOL, 0, &sys));
        e.cancel5(1, None).unwrap();
        e.advance5(2, 1).expect("a closed index with lamports paid into it is still resolved");
        assert_eq!(owners(&e, 1), (sys, sys), "Cancel5 at the head");
        // The v4 handlers share the same close.
        let mut v4 = Env::new();
        v4.create(2, 3, 0, &[system_program::id()]);
        let pay = transfer_payload(&v4, Pubkey::new_unique(), SOL);
        v4.propose(ix::PROPOSE_EXEC, 1, &pay).unwrap();
        let vu = rd_i64(&v4.get(&v4.pdas(1).0).data().to_vec(), P_VALID_UNTIL);
        v4.now(vu + 1);
        let c = v4.cancel_ix(1, None);
        v4.run(&c).expect("v4 cancel E");
        assert_eq!(owners(&v4, 1), (sys, sys), "v4 Cancel");
    }

    // ---------------- increment 7: the lane (invariants 2, 9, 10, 15, 16, 17, 18, 19, 37 humans, 39, 46 c) ----------------

    const TYPE_DRAFT_T: u8 = 4;
    impl Env {
        fn draft_pda(&self, payer: &Pubkey, id: u32) -> Pubkey {
            Pubkey::find_program_address(&[self.config.as_ref(), b"draft", payer.as_ref(), &id.to_le_bytes()], &pid()).0
        }
        fn draft_write_ix(&self, payer: Pubkey, id: u32, offset: u32, total: u32, chunk: &[u8]) -> Instruction {
            let d = [&[ix::DRAFT_WRITE5][..], &id.to_le_bytes(), &offset.to_le_bytes(), &total.to_le_bytes(), chunk].concat();
            Instruction::new_with_bytes(pid(), &d, vec![
                AccountMeta::new(payer, true),
                AccountMeta::new_readonly(self.config, false),
                AccountMeta::new(self.draft_pda(&payer, id), false),
                AccountMeta::new_readonly(system_program::id(), false),
            ])
        }
        /// The whole draft in one write by the Env's device.
        fn draft(&mut self, id: u32, bytes: &[u8]) -> Pubkey {
            let ix = self.draft_write_ix(self.proposer, id, 0, bytes.len() as u32, bytes);
            self.run(&ix).expect("draft write");
            self.draft_pda(&self.proposer, id)
        }
        /// DraftClose5: payer, config (the draft's, so its PDA is re-derived: PROGRESS-v4 item 34), draft.
        fn draft_close_ix(&self, payer: Pubkey, draft: Pubkey, id: u32) -> Instruction {
            Instruction::new_with_bytes(pid(), &[&[ix::DRAFT_CLOSE5][..], &id.to_le_bytes()].concat(),
                vec![AccountMeta::new(payer, true), AccountMeta::new_readonly(self.config, false), AccountMeta::new(draft, false)])
        }
        /// The OPEN_CONFIG message seat `seat` signs for `hash` (1.7: idx 0, kind CONFIG).
        fn open_msg(&self, seat: usize, hash: [u8; 32], valid_until: i64) -> Msg6 {
            let c = self.cfg();
            let se = rd_u32(&c, C_SLOT_EPOCH + 4 * seat);
            Msg6 {
                action: ACTION_OPEN_CONFIG,
                program: crate::ID,
                config: self.config.to_bytes(),
                vault: *key_at(&c, C_VAULT),
                cluster: CLUSTER,
                epoch: rd_u32(&c, C_SETTINGS_EPOCH),
                digest: *key_at(&c, C_POLICY_DIGEST),
                idx: 0,
                kind: KIND_CONFIG,
                hash,
                valid_until,
                seat: seat as u8,
                seat_epoch: se,
                next: leaf(seat, se.wrapping_add(1)),
            }
        }
        fn next_lane(&self) -> u64 {
            let c = self.cfg();
            if c.len() < C_LAST_LANE + 8 {
                return LANE_BIT | 1; // a v4 config: any address, the handler refuses the config first
            }
            LANE_BIT | (rd_u64(&c, C_LAST_LANE) + 1)
        }
        /// OpenConfig5 by `seat` over message `m` (signed with the seat's current key), paid by `payer`, for `draft`.
        /// `id` is the draft's draft_id: OpenConfig5 re-derives the draft PDA from it (PROGRESS-v4 item 34).
        fn open5_ix(&self, payer: Pubkey, seat: usize, draft: Pubkey, id: u32, m: &Msg6) -> Instruction {
            let key = master(seat, rd_u32(&self.cfg(), C_SLOT_EPOCH + 4 * seat));
            let sig = wots::w16::sign(&key, &m.bytes());
            let d = [&[ix::OPEN_CONFIG5, seat as u8][..], &m.next, &sig, &m.valid_until.to_le_bytes(), &id.to_le_bytes()].concat();
            Instruction::new_with_bytes(pid(), &d, vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(self.config, false),
                AccountMeta::new(self.pdas(self.next_lane()).0, false),
                AccountMeta::new(draft, false),
                AccountMeta::new_readonly(system_program::id(), false),
            ])
        }
        /// Draft `change` under a fresh id and open it from `seat`; returns the lane index.
        fn open5(&mut self, seat: usize, change: &[u8]) -> Result<u64, InstructionError> {
            let h = solana_nostd_sha256::hash(change);
            let id = u32::from_le_bytes(h[..4].try_into().unwrap()) ^ seat as u32;
            let draft = self.draft(id, change);
            let vu = self.m.sysvars.clock.unix_timestamp + WEEK;
            let m = self.open_msg(seat, solana_nostd_sha256::hash(change), vu);
            let idx = self.next_lane();
            let ix = self.open5_ix(self.proposer, seat, draft, id, &m);
            self.run(&ix).map(|_| idx)
        }
        fn exec_config5_ix(&self, idx: u64) -> Instruction {
            let p = self.prop(idx);
            Instruction::new_with_bytes(pid(), &[&[ix::EXECUTE_CONFIG5][..], &idx.to_le_bytes()].concat(), vec![
                AccountMeta::new(self.config, false),
                AccountMeta::new(self.pdas(idx).0, false),
                AccountMeta::new(Pubkey::new_from_array(*key_at(&p, P_BUFFER)), false),
                AccountMeta::new(Pubkey::new_from_array(*key_at(&p, P_PROPOSER)), false),
            ])
        }
        fn exec_config5(&mut self, idx: u64) -> Result<(), InstructionError> {
            let ix = self.exec_config5_ix(idx);
            self.run(&ix)
        }
        /// Move the clock to the proposal's unlock (quorum + its own lock), never back (D2: 24 h at least for authority moves).
        fn unlock(&mut self, idx: u64) {
            let p = self.prop(idx);
            let t = rd_i64(&p, P_THRESHOLD_AT) + rd_u32(&p, P_TIME_LOCK) as i64;
            if t > self.m.sysvars.clock.unix_timestamp {
                self.now(t);
            }
        }
    }
    /// D2 GUARD section only.
    fn guard_change(guard: u32, flags: u8) -> Vec<u8> {
        [&[3u8, SEC_GUARD][..], &guard.to_le_bytes(), &[flags]].concat()
    }
    /// RULES section only: M, H = 1, flags 0, lock.
    fn rules(m: u8, lock: u32) -> Vec<u8> {
        [&[3u8, SEC_RULES, m, 1, 0][..], &lock.to_le_bytes()].concat()
    }

    #[test]
    fn draft_write5_creates_writes_and_closes() {
        let mut e = Env::v5(3, 2);
        let payer = e.proposer;
        let d = e.draft_pda(&payer, 7);
        let bytes: Vec<u8> = (0..100u8).collect();
        e.run(&e.draft_write_ix(payer, 7, 0, 100, &bytes[..60])).expect("first write creates");
        let a = e.get(&d);
        assert_eq!((a.owner(), a.data().len()), (&pid(), BUFFER_HEADER + 100));
        assert_eq!((a.data()[B_TYPE], rd_u32(a.data(), B_LEN), key_at(a.data(), B_PROPOSAL)), (TYPE_DRAFT_T, 100, &payer.to_bytes()));
        assert_eq!(e.run(&e.draft_write_ix(payer, 7, 60, 101, &bytes[60..])), Err(err(VaultError::MalformedData)), "total_len fixed by the first write");
        assert_eq!(e.run(&e.draft_write_ix(payer, 7, 61, 100, &bytes[60..])), Err(err(VaultError::BadOffset)), "past the end");
        e.run(&e.draft_write_ix(payer, 7, 60, 100, &bytes[60..])).expect("second chunk");
        assert_eq!(&e.get(&d).data()[BUFFER_HEADER..], &bytes[..]);
        assert_eq!(e.run(&e.draft_write_ix(payer, 8, 0, MAX_PAYLOAD as u32 + 1, &[1])), Err(err(VaultError::PayloadTooLarge)));
        assert_eq!(e.run(&e.draft_write_ix(payer, 8, 0, 0, &[])), Err(err(VaultError::PayloadTooLarge)));
        // Another key can neither write to nor close this payer's draft.
        let other = Pubkey::new_unique();
        e.acc.insert(other, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        let mut w = e.draft_write_ix(other, 7, 0, 100, &bytes[..1]);
        w.accounts[2] = AccountMeta::new(d, false);
        assert_eq!(e.run(&w), Err(err(VaultError::InvalidPda)), "the draft PDA names its payer");
        assert_eq!(e.run(&e.draft_close_ix(other, d, 7)), Err(err(VaultError::NotProposer)), "payer only");
        let before = e.lamports(&payer);
        let rent = e.lamports(&d);
        e.run(&e.draft_close_ix(payer, d, 7)).expect("close");
        assert_eq!((e.lamports(&payer), e.lamports(&d)), (before + rent, 0));
        let mut v4 = Env::new();
        v4.create(2, 3, 0, &[system_program::id()]);
        assert_eq!(v4.run(&v4.draft_write_ix(v4.proposer, 1, 0, 1, &[1])), Err(err(VaultError::InvalidAccountType)), "v5 configs only");
    }

    /// Invariants 2, 15, 17, 10 and 46 (c): OpenConfig5 makes lane proposal LANE_BIT | (last_lane + 1) from a human
    /// seat's OPEN_CONFIG signature over sha256(draft), counts that approval, sets that seat's lane bit, and binds the
    /// draft, whatever the queue holds.
    #[test]
    fn open_config5_opens_a_lane_proposal() {
        let mut e = Env::new();
        let pol = Pol::humans(&e, 3, 2, 3_600); // the device's limit is 1
        e.create5(&pol.bytes()).unwrap();
        e.propose5_until(1, T0 + WEEK); // the queue: the entry at its limit, the head stuck
        let change = rules(1, 3_600);
        let draft = e.draft(1, &change);
        let vu = T0 + WEEK;
        let m = e.open_msg(0, solana_nostd_sha256::hash(&change), vu);
        assert_eq!(e.next_lane(), LANE_BIT | 1);
        let cfg0 = e.cfg();
        e.run(&e.open5_ix(e.proposer, 0, draft, 1, &m)).expect("open");
        println!("OpenConfig5 ({} B change): {} CU", change.len(), e.cu);
        let p = e.prop(LANE_BIT | 1);
        assert_eq!((p[P_TYPE], p[P_KIND], p[P_STATUS], p[P_COUNT], p[P_BITMAP]), (TYPE_PROPOSAL, KIND_CONFIG, STATUS_ACTIVE, 1, 1));
        assert_eq!((p[P5_VERSION], p[P5_ADMISSION], p[P5_ADMISSION_SLOT]), (PROPOSAL_V5, ADMISSION_LANE, 0));
        assert_eq!((rd_u64(&p, P_NONCE), rd_i64(&p, P_VALID_UNTIL), rd_u32(&p, P_TIME_LOCK)), (LANE_BIT | 1, vu, 3_600), "guard off: the vault's lock, as before D2");
        assert_eq!((rd_i64(&p, P_CREATED_AT), rd_i64(&p, P_LAST_APPROVAL), rd_i64(&p, P_THRESHOLD_AT)), (T0, T0, 0));
        assert_eq!(rd_u32(&p, P5_EPOCH), rd_u32(&cfg0, C_SETTINGS_EPOCH));
        assert_eq!((key_at(&p, P_PROPOSER), key_at(&p, P_BUFFER)), (&e.proposer.to_bytes(), &draft.to_bytes()));
        assert_eq!(key_at(&p, P_PAYLOAD_HASH), &solana_nostd_sha256::hash(&change));
        let b = e.get(&draft).data().to_vec();
        assert_eq!((b[B_TYPE], key_at(&b, B_PROPOSAL)), (TYPE_BUFFER, &e.pdas(LANE_BIT | 1).0.to_bytes()), "the draft is now the proposal's buffer");
        let c = e.cfg();
        assert_eq!((c[C_LANE_BITS], rd_u64(&c, C_LAST_LANE)), (1, 1));
        assert_eq!(rd_u32(&c, C_SLOT_EPOCH), rd_u32(&cfg0, C_SLOT_EPOCH) + 1, "the opener's key is spent");
        assert_eq!(key_at(&c, C_LEAVES), &m.next);
        assert_eq!((rd_u64(&c, C_LAST_NONCE), rd_u64(&c, C_NEXT_EXEC), rd_u32(&c, C_PROPOSER_OPEN)), (1, 1, 1), "the queue is untouched");
        // One live lane proposal per seat; another seat opens the next lane index.
        assert_eq!(e.open5(0, &rules(2, 0)), Err(err(VaultError::ProposalOpen)), "seat 0's lane bit is set");
        assert_eq!(e.open5(1, &rules(2, 0)), Ok(LANE_BIT | 2));
        assert_eq!((e.cfg()[C_LANE_BITS], rd_u64(&e.cfg(), C_LAST_LANE)), (0b11, 2));
        // A bound draft cannot be written, closed or opened again.
        assert_eq!(e.run(&e.draft_write_ix(e.proposer, 1, 0, change.len() as u32, &change)), Err(err(VaultError::InvalidAccountType)));
        assert_eq!(e.run(&e.draft_close_ix(e.proposer, draft, 1)), Err(err(VaultError::InvalidAccountType)));
        let m2 = e.open_msg(2, solana_nostd_sha256::hash(&change), vu);
        assert_eq!(e.run(&e.open5_ix(e.proposer, 2, draft, 1, &m2)), Err(err(VaultError::InvalidAccountType)), "one draft, one proposal");
    }

    #[test]
    fn open_config5_refusals() {
        let mut e = Env::v5_allow(&[], 3_600);
        let change = rules(1, 3_600);
        let hash = solana_nostd_sha256::hash(&change);
        let draft = e.draft(1, &change);
        let vu = T0 + WEEK;
        // The draft's bytes must be what the member signed (invariant 17).
        let m = e.open_msg(0, solana_nostd_sha256::hash(&rules(1, 0)), vu);
        assert_eq!(e.run(&e.open5_ix(e.proposer, 0, draft, 1, &m)), Err(err(VaultError::BadSignature)), "another hash");
        // The payer is the draft's payer (M17).
        let other = Pubkey::new_unique();
        e.acc.insert(other, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        let m = e.open_msg(0, hash, vu);
        assert_eq!(e.run(&e.open5_ix(other, 0, draft, 1, &m)), Err(err(VaultError::NotProposer)), "payer != draft payer");
        // Validity bounds as Propose5 (invariant 47).
        let m = e.open_msg(0, hash, T0 + MAX_VALIDITY_SECS + 1);
        assert_eq!(e.run(&e.open5_ix(e.proposer, 0, draft, 1, &m)), Err(err(VaultError::BadValidity)), "over 30 days");
        let m = e.open_msg(0, hash, T0 + 3_600 + MIN_EXEC_WINDOW_SECS - 1);
        assert_eq!(e.run(&e.open5_ix(e.proposer, 0, draft, 1, &m)), Err(err(VaultError::BadValidity)), "inside lock + window");
        // Only an occupied seat.
        let m = e.open_msg(5, hash, vu);
        assert_eq!(e.run(&e.open5_ix(e.proposer, 5, draft, 1, &m)), Err(err(VaultError::BadSlot)));
        // The change must be valid as a whole (invariant 38) and canonical.
        assert_eq!(e.open5(0, &rules(0, 0)), Err(err(VaultError::InvalidThreshold)), "M = 0");
        assert_eq!(e.open5(0, &rules(1, 0)[..6]), Err(err(VaultError::MalformedData)), "cut short");
        // Invariant 39: a removal carries no other section.
        let mut rm = vec![3u8, SEC_MEMBERS | SEC_RULES, 0b100, 0];
        rm.extend(&rules(2, 0)[2..]);
        assert_eq!(e.open5(0, &rm), Err(err(VaultError::InvalidMemberSet)), "removal plus RULES");
        // A v4 config is refused.
        let mut v4 = Env::new();
        v4.create(2, 3, 0, &[system_program::id()]);
        let m = v4.open_msg(0, hash, vu);
        assert_eq!(v4.run(&v4.open5_ix(v4.proposer, 0, draft, 1, &m)), Err(err(VaultError::InvalidAccountType)));
        // Nothing above changed the vault.
        assert_eq!((e.cfg()[C_LANE_BITS], rd_u64(&e.cfg(), C_LAST_LANE), rd_u32(&e.cfg(), C_SLOT_EPOCH)), (0, 0, 0));
    }

    /// PROGRESS-v4 item 34: the draft address is re-derived as `[config, "draft", payer, draft_id]` by OpenConfig5
    /// (draft_id in its data) and by DraftClose5 (the config account), as every other PDA is. A draft written under
    /// config A is neither opened nor closed through config B, nor under another draft_id.
    #[test]
    fn draft_pda_is_re_derived_by_open_and_close() {
        let mut a = Env::new_with_salt([0x5A; 32]);
        let mut pa = Pol::humans(&a, 3, 2, 0);
        pa.proposers[0].2 = 255;
        a.create5(&pa.bytes()).unwrap();
        let mut e = Env::v5(3, 2);
        assert_ne!(a.config, e.config);
        let change = rules(1, 0);
        let hash = solana_nostd_sha256::hash(&change);
        let foreign = a.draft(1, &change); // config A's draft, same payer
        e.acc.insert(foreign, a.get(&foreign));
        let m = e.open_msg(0, hash, T0 + WEEK);
        assert_eq!(e.run(&e.open5_ix(e.proposer, 0, foreign, 1, &m)), Err(err(VaultError::InvalidPda)), "a draft of another config");
        assert_eq!(e.run(&e.draft_close_ix(e.proposer, foreign, 1)), Err(err(VaultError::InvalidPda)), "closed through another config");
        let own = e.draft(2, &change);
        assert_eq!(e.run(&e.open5_ix(e.proposer, 0, own, 3, &m)), Err(err(VaultError::InvalidPda)), "another draft_id");
        assert_eq!(e.run(&e.draft_close_ix(e.proposer, own, 3)), Err(err(VaultError::InvalidPda)), "closed under another draft_id");
        assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH), 0, "no key spent");
        e.run(&e.open5_ix(e.proposer, 0, own, 2, &m)).expect("its own config and id");
        // The foreign draft still closes through its own config.
        a.run(&a.draft_close_ix(a.proposer, foreign, 1)).expect("close through config A");
    }

    /// Invariants 9, 18, 19, 37 (humans) and ExecuteConfig5's effects: a settings change waits the lock it was opened
    /// under, applies, moves the epoch by one, resets the queue (head = last + 1, counters and lane bits zero) and
    /// kills every other open proposal.
    #[test]
    fn execute_config5_applies_and_resets_the_queue() {
        let mut e = Env::v5_allow(&[], 3_600);
        e.propose5_until(1, T0 + WEEK);
        e.propose5_until(2, T0 + WEEK);
        let lane = e.open5(0, &rules(1, 0)).unwrap(); // M 1, lock 0
        let other = e.open5(2, &rules(2, 7_200)).unwrap();
        assert_eq!(e.exec_config5(lane), Err(err(VaultError::BelowThreshold)));
        e.now(T0 + 10);
        e.approve5(lane, 1).unwrap();
        assert_eq!(rd_i64(&e.prop(lane), P_THRESHOLD_AT), T0 + 10, "quorum with the opener's approval and one more");
        e.now(T0 + 10 + 3_599);
        assert_eq!(e.exec_config5(lane), Err(err(VaultError::TimeLocked)), "the lock it was opened under, not the one it sets");
        e.now(T0 + 10 + 3_600);
        let mut rec = e.exec_config5_ix(lane);
        rec.accounts[3] = AccountMeta::new(Pubkey::new_unique(), false);
        assert_eq!(e.run(&rec), Err(err(VaultError::WrongRentRecipient)));
        assert_eq!(e.exec_config5(1), Err(err(VaultError::WrongKind)), "a queue proposal never executes as settings");
        let epoch = rd_u32(&e.cfg(), C_SETTINGS_EPOCH);
        let again = e.exec_config5_ix(lane);
        e.exec_config5(lane).expect("execute");
        println!("ExecuteConfig5: {} CU", e.cu);
        let c = e.cfg();
        assert_eq!((c[C_THRESHOLD], rd_u32(&c, C_TIME_LOCK)), (1, 0), "applied");
        assert_eq!(rd_u32(&c, C_SETTINGS_EPOCH), epoch + 1);
        assert_eq!((rd_u64(&c, C_NEXT_EXEC), rd_i64(&c, C_HEAD_SINCE), rd_u64(&c, C_LAST_NONCE)), (3, T0 + 3_610, 2), "head = last + 1");
        assert_eq!((rd_u32(&c, C_PROPOSER_OPEN), c[C_LANE_BITS]), (0, 0));
        assert_eq!(key_at(&c, C_POLICY_DIGEST), &policy_digest(&c));
        assert_eq!(check_config5(&crate::ID, &c), Ok(()));
        assert_eq!(validate5(&c, &e.config.to_bytes()), Ok(()));
        assert_eq!(e.lamports(&e.pdas(lane).0), 0, "closed");
        // Every other open proposal is dead (invariant 18) and leaves by case O.
        assert_eq!(e.approve5(other, 1), Err(err(VaultError::StaleEpoch)));
        assert_eq!(e.approve5(1, 1), Err(err(VaultError::StaleEpoch)));
        assert_eq!(e.exec_config5(other), Err(err(VaultError::StaleEpoch)));
        e.cancel5(other, None).expect("O");
        e.cancel5(1, None).expect("O");
        assert_eq!(e.cfg()[C_LANE_BITS], 0);
        assert_eq!(e.run(&again), Err(err(VaultError::InvalidAccountOwner)), "never twice");
    }

    /// A member recovery: remove a seat and fill it with a new link in one membership-only change; the seat's key
    /// count moves by one, its lane bit goes, and a link any seat carries is refused.
    #[test]
    fn execute_config5_member_recovery() {
        let mut e = Env::v5(3, 2);
        let fresh = leaf(6, 0);
        let mut rec = vec![3u8, SEC_MEMBERS, 0b100, 0b100];
        rec.extend(fresh);
        rec.extend([SCHEME_WOTS_K256_W16, 0, 0]);
        let mut dup = vec![3u8, SEC_MEMBERS, 0b100, 0b100];
        dup.extend(*key_at(&e.cfg(), C_LEAVES + 32));
        dup.extend([SCHEME_WOTS_K256_W16, 0, 0]);
        assert_eq!(e.open5(0, &dup), Err(err(VaultError::LeafNotFresh)), "a link seat 1 carries");
        // Audit r3 (reviewer M): nor the removed seat's own link, taken back in the same change.
        let mut own = vec![3u8, SEC_MEMBERS, 0b100, 0b100];
        own.extend(*key_at(&e.cfg(), C_LEAVES + 64));
        own.extend([SCHEME_WOTS_K256_W16, 0, 0]);
        assert_eq!(e.open5(0, &own), Err(err(VaultError::LeafNotFresh)), "the removed seat's own link");
        let lost = e.open5(2, &rules(2, 0)).unwrap(); // the lost seat's own lane proposal
        let idx = e.open5(0, &rec).unwrap();
        e.approve5(idx, 1).unwrap();
        let se2 = rd_u32(&e.cfg(), C_SLOT_EPOCH + 8);
        e.unlock(idx);
        e.exec_config5(idx).expect("recovery");
        let c = e.cfg();
        assert_eq!((key_at(&c, C_LEAVES + 64), c[C_MEMBER_MASK], c[C_LANE_BITS]), (&fresh, 0b111, 0));
        assert_eq!(rd_u32(&c, C_SLOT_EPOCH + 8), se2 + 1, "the filled seat's key count moves");
        assert_eq!(e.approve5(lost, 1), Err(err(VaultError::StaleEpoch)));
    }

    /// Invariant 16 on a real lane proposal (OpenConfig5): no device cancels it by Z or S; it goes by E.
    #[test]
    fn cancel5_refuses_z_and_s_on_an_opened_lane_proposal() {
        let mut e = Env::v5(3, 2);
        let idx = e.open5(0, &rules(1, 0)).unwrap();
        e.now(T0 + COUNT0_CANCEL_MIN_AGE_SECS + CANCEL_DELAY_SECS);
        assert_eq!(e.cancel5(idx, e.dev()), Err(err(VaultError::WrongKind)), "S (the opener's approval counts)");
        assert_eq!(e.cancel5(idx, None), Err(err(VaultError::WrongKind)));
        e.now(rd_i64(&e.prop(idx), P_VALID_UNTIL) + 1);
        e.cancel5(idx, None).expect("E");
        assert_eq!(e.cfg()[C_LANE_BITS], 0);
    }

    // ---------------- increment 8: Retire5, the dead-signature predicate (1.14; invariants 23, 24) ----------------

    impl Env {
        /// Seat `seat` signs `msg` with its current one-time key.
        fn sign_now(&self, seat: usize, msg: &[u8]) -> Vec<u8> {
            wots::w16::sign(&master(seat, rd_u32(&self.cfg(), C_SLOT_EPOCH + 4 * seat)), msg).to_vec()
        }
        fn retire5_ix(&self, seat: usize, sig: &[u8], msg: &[u8], witness: Option<Pubkey>) -> Instruction {
            let mut a = vec![AccountMeta::new(self.config, false)];
            if let Some(w) = witness {
                a.push(AccountMeta::new_readonly(w, false));
            }
            Instruction::new_with_bytes(pid(), &[&[ix::RETIRE5, seat as u8][..], sig, msg].concat(), a)
        }
        /// Seat `seat` signs `m` now and Retire5 is sent with the witness for m's index (`w`).
        fn retire5(&mut self, seat: usize, m: &Msg6, w: bool) -> Result<(), InstructionError> {
            let b = m.bytes();
            let ix = self.retire5_ix(seat, &self.sign_now(seat, &b), &b, w.then(|| self.pdas(m.idx).0));
            self.run(&ix)
        }
        fn burn_msg(&self, seat: usize) -> Msg6 {
            let mut m = self.open_msg(seat, [0; 32], 0);
            (m.action, m.epoch, m.digest, m.kind) = (ACTION_BURN, 0, [0; 32], 0);
            m
        }
    }

    /// A retire moves the seat to its next link (checked seat epoch) and changes nothing else (invariant 23).
    #[test]
    fn retire5_burn_and_legacy_are_dead() {
        let mut e = Env::v5(3, 2);
        e.propose5_until(1, T0 + WEEK);
        let before = e.cfg();
        let m = e.burn_msg(0);
        let b = m.bytes();
        let wrong = wots::w16::sign(&master(1, 0), &b);
        assert_eq!(e.run(&e.retire5_ix(0, &wrong, &b, None)), Err(err(VaultError::BadSignature)), "another seat's key");
        assert_eq!(e.run(&e.retire5_ix(5, &e.sign_now(5, &b), &b, None)), Err(err(VaultError::BadSlot)));
        let mut short = e.retire5_ix(0, &e.sign_now(0, &b), &b, None);
        short.data.pop();
        assert_eq!(e.run(&short), Err(err(VaultError::MalformedData)), "245 or 211 bytes");
        e.retire5(0, &m, false).expect("BURN is dead");
        println!("Retire5 (BURN, no witness): {} CU", e.cu);
        let after = e.cfg();
        assert_eq!(rd_u32(&after, C_SLOT_EPOCH), 1);
        assert_eq!(key_at(&after, C_LEAVES), &m.next);
        let mut expect = before.clone();
        expect[C_LEAVES..C_LEAVES + 32].copy_from_slice(&m.next);
        expect[C_SLOT_EPOCH..C_SLOT_EPOCH + 4].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(after, expect, "nothing else changes");
        // A legacy 211-byte message (approve:v5) never counts on a v5 config.
        let mut legacy = vec![0u8; 211];
        legacy[133..165].copy_from_slice(&leaf(1, 1));
        let ix = e.retire5_ix(1, &e.sign_now(1, &legacy), &legacy, None);
        e.run(&ix).expect("legacy is dead");
        assert_eq!(key_at(&e.cfg(), C_LEAVES + 32), &leaf(1, 1));
    }

    /// OPEN_CONFIG: refused while it could still open (or while the seat's lane bit is set); dead once its epoch or
    /// digest is not the config's, or its end leaves no room for lock + window.
    #[test]
    fn retire5_open_config() {
        let mut e = Env::v5_allow(&[], 3_600);
        let live = e.open_msg(0, [7; 32], T0 + WEEK);
        assert_eq!(e.retire5(0, &live, false), Err(err(VaultError::StillCounts)), "could still open");
        let mut short = live.clone();
        short.valid_until = T0 + 3_600 + MIN_EXEC_WINDOW_SECS - 1;
        e.retire5(0, &short, false).expect("no room for lock + window");
        let mut stale = e.open_msg(0, [7; 32], T0 + WEEK);
        stale.epoch += 1;
        e.retire5(0, &stale, false).expect("another epoch");
        let mut digest = e.open_msg(0, [7; 32], T0 + WEEK);
        digest.digest[0] ^= 1;
        e.retire5(0, &digest, false).expect("another digest");
        // A set lane bit is temporary: a live opening still counts.
        e.open5(1, &rules(1, 3_600)).unwrap();
        let blocked = e.open_msg(1, [7; 32], T0 + WEEK);
        assert_eq!(e.retire5(1, &blocked, false), Err(err(VaultError::StillCounts)), "lane bit set");
        // Audit r3 (reviewer program L): one with no room left for lock + window is dead with the lane bit set too.
        let mut late = blocked.clone();
        late.valid_until = T0 + 3_600 + MIN_EXEC_WINDOW_SECS - 1;
        e.retire5(1, &late, false).expect("dead whatever the lane");
    }

    /// D2 is the creator's choice (owner 11-27). Off (no GUARD section): an authority move and a settings change wait the
    /// vault's lock only, as before D2. On at creation: the guard is stored, in the policy digest, and an authority move
    /// waits it. Raised later on an off vault: the next authority move waits it too.
    #[test]
    fn guard_is_the_creators_choice() {
        let day = AUTH_MIN_LOCK_SECS;
        let renounce = |e: &Env| {
            let mint = Pubkey::new_unique();
            let keys = [(e.vault, 2), (mint, 1), (token_program(), 0)];
            exec_payload_v5(&keys, &[(2u8, vec![1u8, 0], set_authority(0, None))], &[(1, u64::MAX)], &[])
        };
        let mut off = Env::v5_allow(&[token_program()], 0);
        let c = off.cfg();
        assert_eq!((auth_min(&c), c[C_AUTH_FLAGS]), (0, 0));
        let t = off.m.sysvars.clock.unix_timestamp;
        let p = renounce(&off);
        off.run(&off.propose5_ix(KIND_EXEC, 1, t + MIN_EXEC_WINDOW_SECS + 1, p.len(), &p, true)).expect("off: no 24 h validity needed");
        assert_eq!(rd_u32(&off.prop(1), P_TIME_LOCK), 0, "off: the vault's lock");
        let lane = off.open5(1, &rules(2, 0)).unwrap();
        assert_eq!(rd_u32(&off.prop(lane), P_TIME_LOCK), 0, "off: a settings change waits the lock");

        let on = Env::v5_guard(&[token_program()], 0, day, 0, 0);
        let c = on.cfg();
        assert_eq!((auth_min(&c), c[C_AUTH_FLAGS]), (day, 0), "stored at creation");
        assert_eq!(key_at(&c, C_POLICY_DIGEST), &policy_digest(&c));
        let mut bare = c.clone();
        bare[C_AUTH_MIN..C_AUTH_MIN + 5].fill(0);
        assert_ne!(policy_digest(&bare), policy_digest(&c), "the guard is in the digest");
        let mut on = on;
        let idx = on.finalized5(KIND_EXEC, &renounce(&on)).unwrap();
        assert_eq!(rd_u32(&on.prop(idx), P_TIME_LOCK), day);

        let mut later = Env::v5_allow(&[token_program()], 0);
        later.set_guard(day, 0);
        let idx = later.finalized5(KIND_EXEC, &renounce(&later)).unwrap();
        assert_eq!(rd_u32(&later.prop(idx), P_TIME_LOCK), day, "raised after creation");
    }

    /// D2, which steps count as an authority move (propose5.rs `moves_authority`), read back as the proposal's lock on a
    /// lock-0 vault with the guard at 24 h: SetAuthority, every Token-2022 extension instruction (25 and up) unless the
    /// creator exempted them, a stake Authorize (1, 8, 10, 11); never a payment, a plain transfer, tag 24 or a
    /// delegation. With AUTH_T22_EXEMPT the extension instructions wait the lock only; SetAuthority still waits.
    #[test]
    fn d2_which_steps_wait() {
        let stake = Pubkey::new_from_array(STAKE_PROGRAM);
        let day = AUTH_MIN_LOCK_SECS;
        let meta_update_authority = [vec![0xd7u8, 0xe4, 0xa6, 0xe4, 0x54, 0x64, 0x56, 0x7b], vec![0; 32]].concat();
        // (what, program, data, wait with Token-2022 extensions counting, wait with them exempt)
        let cases: Vec<(&str, Pubkey, Vec<u8>, u32, u32)> = vec![
            ("token SetAuthority", token_program(), set_authority(0, None), day, day),
            ("token Transfer", token_program(), [vec![3u8], 1u64.to_le_bytes().to_vec()].concat(), 0, 0),
            ("t22 SetAuthority", t22(), set_authority(1, None), day, day),
            ("t22 tag 24 UiAmountToAmount", t22(), vec![24u8, b'1'], 0, 0),
            ("t22 tag 25 InitializeMintCloseAuthority", t22(), vec![25u8, 0], day, 0),
            ("t22 MetadataPointer Update", t22(), [vec![39u8, 1], vec![0; 32]].concat(), day, 0),
            ("t22 metadata UpdateAuthority", t22(), meta_update_authority, day, 0),
            ("stake Authorize", stake, [1u32.to_le_bytes().to_vec(), vec![9; 32], 0u32.to_le_bytes().to_vec()].concat(), day, day),
            ("stake AuthorizeWithSeed", stake, [8u32.to_le_bytes().to_vec(), vec![9; 32]].concat(), day, day),
            ("stake AuthorizeChecked", stake, [10u32.to_le_bytes().to_vec(), 1u32.to_le_bytes().to_vec()].concat(), day, day),
            ("stake AuthorizeCheckedWithSeed", stake, 11u32.to_le_bytes().to_vec(), day, day),
            ("stake DelegateStake", stake, 2u32.to_le_bytes().to_vec(), 0, 0),
        ];
        for (what, prog, data, counting, exempt) in cases {
            for (flags, want) in [(0u8, counting), (AUTH_T22_EXEMPT, exempt)] {
                let mut e = Env::v5_guard(&[prog], 0, day, flags, 0);
                let keys = [(e.vault, 2), (Pubkey::new_unique(), 1), (prog, 0)];
                let idx = e.finalized5(KIND_EXEC, &exec_payload_v5(&keys, &[(2u8, vec![1u8, 0], data.clone())], &[(1, u64::MAX)], &[])).expect(what);
                assert_eq!(rd_u32(&e.prop(idx), P_TIME_LOCK), want, "{what}, flags {flags}");
            }
        }
    }

    /// D2: lowering the guard, switching it off, or newly exempting Token-2022 extensions waits the CURRENT guard
    /// (an attacker holding a quorum cannot switch it off and move an authority at once); so does any change that
    /// touches another section. A change that only makes it stronger waits the vault's lock alone (here 0: at once).
    #[test]
    fn guard_lowering_waits_the_current_guard() {
        let day = AUTH_MIN_LOCK_SECS;
        let mixed = [&[3u8, SEC_RULES | SEC_GUARD, 2, 1, 0][..], &0u32.to_le_bytes(), &(2 * day).to_le_bytes(), &[0]].concat();
        // (what, guard, flags before, change, the wait it gets)
        let cases: Vec<(&str, u32, u8, Vec<u8>, u32)> = vec![
            ("off", day, 0, guard_change(0, 0), day),
            ("lower by a second", day, 0, guard_change(day - 1, 0), day),
            ("newly exempt Token-2022 extensions", day, 0, guard_change(day, AUTH_T22_EXEMPT), day),
            ("another section", day, 0, rules(2, 0), day),
            ("a raise with another section", day, 0, mixed, day),
            ("the same guard", day, 0, guard_change(day, 0), 0),
            ("raise", day, 0, guard_change(2 * day, 0), 0),
            ("stop exempting", day, AUTH_T22_EXEMPT, guard_change(day, 0), 0),
            ("raise and keep exempting", day, AUTH_T22_EXEMPT, guard_change(2 * day, AUTH_T22_EXEMPT), 0),
            ("from off, exempting", 0, 0, guard_change(day, AUTH_T22_EXEMPT), 0),
        ];
        for (what, g, f, change, want) in cases {
            let mut e = if g == 0 { Env::v5_allow(&[], 0) } else { Env::v5_guard(&[], 0, g, f, 0) };
            let lane = e.open5(0, &change).expect(what);
            assert_eq!(rd_u32(&e.prop(lane), P_TIME_LOCK), want, "{what}");
            e.approve5(lane, 1).unwrap();
            let q = rd_i64(&e.prop(lane), P_THRESHOLD_AT);
            if want > 0 {
                e.now(q + want as i64 - 1);
                assert_eq!(e.exec_config5(lane), Err(err(VaultError::TimeLocked)), "{what}");
            }
            e.now(q + want as i64);
            e.exec_config5(lane).expect(what);
        }
        // Its validity must cover the current guard plus the window.
        let mut e = Env::v5_guard(&[], 0, day, 0, 0);
        let change = guard_change(0, 0);
        let draft = e.draft(5, &change);
        let t = e.m.sysvars.clock.unix_timestamp;
        let m = e.open_msg(0, solana_nostd_sha256::hash(&change), t + day as i64 + MIN_EXEC_WINDOW_SECS - 1);
        assert_eq!(e.run(&e.open5_ix(e.proposer, 0, draft, 5, &m)), Err(err(VaultError::BadValidity)));
        let m = e.open_msg(0, solana_nostd_sha256::hash(&change), t + day as i64 + MIN_EXEC_WINDOW_SECS);
        e.run(&e.open5_ix(e.proposer, 0, draft, 5, &m)).expect("room for the guard and the window");
    }

    /// D2: a raise reaches proposals already open. An authority move finalized while the guard was off (lock 0) is dead
    /// once the raise executes (every settings change starts a new epoch, invariant 9), so it cannot run at once.
    #[test]
    fn a_guard_raise_ends_authority_moves_already_open() {
        let mut e = Env::v5_allow(&[token_program()], 0);
        e.add_token();
        let mint = Pubkey::new_unique();
        let mut m = mint_account();
        m.data_as_mut_slice()[0] = 1;
        m.data_as_mut_slice()[4..36].copy_from_slice(e.vault.as_ref());
        e.acc.insert(mint, m);
        let keys = [(e.vault, 2), (mint, 1), (token_program(), 0)];
        let idx = e.approved5(&exec_payload_v5(&keys, &[(2u8, vec![1u8, 0], set_authority(0, None))], &[(1, u64::MAX)], &[]));
        assert_eq!(rd_u32(&e.prop(idx), P_TIME_LOCK), 0);
        e.set_guard(AUTH_MIN_LOCK_SECS, 0);
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::StaleEpoch)));
    }

    /// D2 guard values: at most MAX_TIME_LOCK_SECS, only the AUTH_T22_EXEMPT flag, no flag while off
    /// (TimeLockOutOfRange, 15), at creation and in a change. A veto threshold needs a wait to land in: the vault's
    /// lock, or the guard (validate5).
    #[test]
    fn guard_values_are_checked() {
        let bad = Err(err(VaultError::TimeLockOutOfRange));
        for (g, f) in [(MAX_TIME_LOCK_SECS + 1, 0u8), (AUTH_MIN_LOCK_SECS, 2), (0, AUTH_T22_EXEMPT)] {
            let mut e = Env::v5_allow(&[], 0);
            assert_eq!(e.open5(0, &guard_change(g, f)).map(|_| ()), bad, "change ({g}, {f})");
            let mut c = Env::new();
            let mut p = Pol::humans(&c, 3, 2, 0);
            p.guard = Some((g, f));
            assert_eq!(c.create5(&p.bytes()), bad, "create ({g}, {f})");
        }
        let mut e = Env::v5_allow(&[], 0);
        e.open5(0, &guard_change(MAX_TIME_LOCK_SECS, AUTH_T22_EXEMPT)).expect("the longest guard");
        let mut c = Env::new();
        let mut p = Pol::humans(&c, 3, 2, 0);
        p.v = 1;
        assert_eq!(c.create5(&p.bytes()), bad, "a veto with no lock and no guard");
        p.guard = Some((AUTH_MIN_LOCK_SECS, 0));
        c.create5(&p.bytes()).expect("a veto with the guard as its window");
    }

    /// D2 + veto (owner 11-27 item 18: 1 day to approve on top of the wait, veto available). Lock 0, guard 24 h, V = 1.
    /// The proposal's validity covers 1 day of approval + the 24 h wait + the window. A veto at any point of the wait
    /// (its first second, the middle, its last second) makes the authority move VETOED and its execute fails with
    /// NotFinalized (23), even after the wait. At the end of the wait a veto is VetoClosed (74) and the move executes.
    /// A payment on the same vault has no wait, so no veto window.
    #[test]
    fn a_veto_cancels_an_authority_move_during_the_guard_wait() {
        let day = AUTH_MIN_LOCK_SECS as i64;
        let setup = || {
            let mut e = Env::v5_guard(&[token_program()], 0, AUTH_MIN_LOCK_SECS, 0, 1);
            e.add_token();
            let mint = Pubkey::new_unique();
            let mut m = mint_account();
            m.data_as_mut_slice()[0] = 1;
            m.data_as_mut_slice()[4..36].copy_from_slice(e.vault.as_ref());
            e.acc.insert(mint, m);
            let keys = [(e.vault, 2), (mint, 1), (token_program(), 0)];
            let payload = exec_payload_v5(&keys, &[(2u8, vec![1u8, 0], set_authority(0, None))], &[(1, u64::MAX)], &[]);
            let t = e.m.sysvars.clock.unix_timestamp;
            e.run(&e.propose5_ix(KIND_EXEC, 1, t + day + day + MIN_EXEC_WINDOW_SECS, payload.len(), &payload, true)).expect("propose5");
            e.approve5(1, 0).unwrap();
            e.now(t + day - 60); // the second approval late in its day
            e.approve5(1, 1).unwrap();
            let q = rd_i64(&e.prop(1), P_THRESHOLD_AT);
            assert_eq!(q, t + day - 60);
            (e, keys, q)
        };
        for at in [0, day / 2, day - 1] {
            let (mut e, keys, q) = setup();
            e.now(q + at);
            e.veto5(1, 2).expect("a veto inside the wait");
            assert_eq!(e.prop(1)[P_STATUS], STATUS_VETOED, "at q + {at}");
            assert_eq!(e.exec5(1, &run_keys(&keys)), Err(err(VaultError::NotFinalized)), "at q + {at}");
            e.now(q + day);
            assert_eq!(e.exec5(1, &run_keys(&keys)), Err(err(VaultError::NotFinalized)), "after the wait too");
        }
        let (mut e, keys, q) = setup();
        e.now(q + day);
        assert_eq!(e.veto5(1, 2), Err(err(VaultError::VetoClosed)), "the wait is over");
        e.exec5(1, &run_keys(&keys)).expect("not vetoed: it executes inside its validity");
        let dest = Pubkey::new_unique();
        let pay = transfer_payload5(&e, dest, SOL);
        let idx = e.finalized5(KIND_EXEC, &pay).unwrap();
        e.approve5(idx, 0).unwrap();
        e.approve5(idx, 1).unwrap();
        assert_eq!(e.veto5(idx, 2), Err(err(VaultError::VetoClosed)), "a payment has no wait on a lock-0 vault");
        e.exec5(idx, &transfer_keys(&e, dest)).expect("the payment");
    }

    /// Retire5 with the guard on (lock 1 h, guard 24 h). The OPEN_CONFIG message names no change, and a change that
    /// only raises the guard waits the lock alone, so an opening still counts while it leaves room for the lock and the
    /// window, even with no room for the guard (StillCounts, 64); with no room for the lock either it is dead.
    #[test]
    fn retire5_open_config_with_the_guard_on() {
        let mut e = Env::v5_guard(&[], 3_600, AUTH_MIN_LOCK_SECS, 0, 0);
        let t = e.m.sysvars.clock.unix_timestamp;
        let edge = t + 3_600 + MIN_EXEC_WINDOW_SECS;
        let raise = guard_change(2 * AUTH_MIN_LOCK_SECS, 0);
        let h = solana_nostd_sha256::hash(&raise);
        let live = e.open_msg(0, h, edge);
        assert_eq!(e.retire5(0, &live, false), Err(err(VaultError::StillCounts)), "a raise could still open");
        let dead = e.open_msg(0, h, edge - 1);
        e.retire5(0, &dead, false).expect("no room for the lock and the window");
        // The live one does open: a raise waits the lock only.
        let draft = e.draft(9, &raise);
        let live = e.open_msg(0, h, edge);
        e.run(&e.open5_ix(e.proposer, 0, draft, 9, &live)).expect("the raise opens");
    }

    /// Layout 4 has no guard: a v4 vault with lock 0 still moves a mint authority at once (the rules before D2). A v4
    /// vault takes the guard by migrating to v5 and then setting it.
    #[test]
    fn v4_vaults_have_no_guard() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[token_program(), system_program::id()]);
        e.add_token();
        let mint = Pubkey::new_unique();
        let mut m = mint_account();
        m.data_as_mut_slice()[0] = 1;
        m.data_as_mut_slice()[4..36].copy_from_slice(e.vault.as_ref());
        e.acc.insert(mint, m);
        let keys = [(e.vault, 2), (mint, 1), (token_program(), 0)];
        let payload = exec_payload_v3(&keys, &[(2u8, vec![1u8, 0], set_authority(0, None))], &[], &[], &[(1, u64::MAX)]);
        e.propose(ix::PROPOSE_EXEC, 1, &payload).unwrap();
        assert_eq!(rd_u32(&e.prop(1), P_TIME_LOCK), 0);
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        e.run(&e.execute_ix(1, &run_keys(&keys))).expect("at once");
        assert_eq!(e.get(&mint).data()[0], 0, "renounced");
    }

    /// CU of Propose5 + Finalize5 and OpenConfig5 with the guard off and on (printed; artifacts/v6d2/compute.py).
    #[test]
    fn guard_compute_units() {
        for g in [0, AUTH_MIN_LOCK_SECS] {
            let mut e = if g == 0 { Env::v5_allow(&[token_program()], 0) } else { Env::v5_guard(&[token_program()], 0, g, 0, 0) };
            let keys = [(e.vault, 2), (Pubkey::new_unique(), 1), (token_program(), 0)];
            e.finalized5(KIND_EXEC, &exec_payload_v5(&keys, &[(2u8, vec![1u8, 0], set_authority(0, None))], &[(1, u64::MAX)], &[])).unwrap();
            println!("guard {g}: propose5+finalize, authority move: {} CU", e.cu);
            let dest = Pubkey::new_unique();
            e.finalized5(KIND_EXEC, &transfer_payload5(&e, dest, SOL)).unwrap();
            println!("guard {g}: propose5+finalize, payment: {} CU", e.cu);
            e.open5(0, &rules(2, 0)).unwrap();
            println!("guard {g}: OpenConfig5, rules: {} CU", e.cu);
        }
    }

    /// APPROVE naming a queue index: below the head dead with no witness; between head and last judged on the
    /// canonical witness; above last refused while it could still count (invariants 23, 24).
    #[test]
    fn retire5_approve_queue() {
        let mut e = Env::v5(3, 2);
        for i in 1..=3 {
            e.propose5_until(i, T0 + WEEK);
        }
        let old = e.msg6(1, 0);
        e.now(T0 + COUNT0_CANCEL_MIN_AGE_SECS);
        e.cancel5(1, e.dev()).unwrap();
        e.retire5(0, &old, false).expect("i < head: dead, no witness");
        // head <= i <= last: the live approval is refused, with or without its witness.
        let live = e.msg6(2, 1);
        assert_eq!(e.retire5(1, &live, true), Err(err(VaultError::StillCounts)), "it would count");
        assert_eq!(e.retire5(1, &live, false), Err(InstructionError::NotEnoughAccountKeys), "a witness is needed");
        let b = live.bytes();
        let bad = e.retire5_ix(1, &e.sign_now(1, &b), &b, Some(e.pdas(3).0));
        assert_eq!(e.run(&bad), Err(err(VaultError::InvalidPda)), "the canonical witness only");
        let mut other = live.clone();
        other.hash[0] ^= 1;
        e.retire5(1, &other, true).expect("not this proposal's message: dead");
        // A seat already in B(p): a second approval by its next key is dead.
        e.approve5(3, 2).unwrap();
        let twice = e.msg6(3, 2);
        e.retire5(2, &twice, true).expect("seat already counted");
        // Closed witness: dead.
        let gone = e.msg6(3, 0);
        e.now(T0 + WEEK + 1);
        e.cancel5(3, None).unwrap();
        e.retire5(0, &gone, true).expect("closed");
        // i > last: refused while epoch = e and valid_until not passed; dead after.
        let mut ahead = e.msg6(2, 1);
        ahead.idx = 9;
        ahead.valid_until = T0 + 2 * WEEK;
        assert_eq!(e.retire5(1, &ahead, false), Err(err(VaultError::StillCounts)), "could still count");
        ahead.valid_until = T0 + WEEK;
        e.retire5(1, &ahead, false).expect("its end has passed");
        // Expired witness: dead.
        let late = e.msg6(2, 1);
        e.retire5(1, &late, true).expect("expired");
        println!("Retire5 (APPROVE, witness): {} CU", e.cu);
    }

    /// M18: a witness still uploading is evidence of death only by expiry or a stale epoch.
    #[test]
    fn retire5_uploading_witness() {
        let mut e = Env::v5(3, 2);
        let pay = transfer_payload(&e, Pubkey::new_unique(), SOL);
        e.run(&e.propose5_ix(KIND_EXEC, 1, T0 + WEEK, pay.len(), &pay[..10], false)).unwrap();
        let mut m = e.msg6(1, 0);
        m.hash = solana_nostd_sha256::hash(&pay); // what an approval of the finished payload will carry
        assert_eq!(e.retire5(0, &m, true), Err(err(VaultError::StillCounts)), "uploading: not evidence");
        e.set_cfg(|c| wr_u32(c, C_SETTINGS_EPOCH, 1));
        e.retire5(0, &m, true).expect("stale epoch");
        let mut e = Env::v5(3, 2);
        e.run(&e.propose5_ix(KIND_EXEC, 1, T0 + WEEK, pay.len(), &pay[..10], false)).unwrap();
        let m = e.msg6(1, 0);
        e.now(T0 + WEEK + 1);
        e.retire5(0, &m, true).expect("expired");
    }

    /// Lane indices: judged on the witness [config, LANE_BIT | i]; above last_lane refused while it could count.
    #[test]
    fn retire5_approve_lane() {
        let mut e = Env::v5(3, 2);
        let idx = e.open5(0, &rules(1, 0)).unwrap();
        let live = e.msg6(idx, 1);
        assert_eq!(e.retire5(1, &live, true), Err(err(VaultError::StillCounts)));
        let mut ahead = live.clone();
        ahead.idx = LANE_BIT | 5;
        assert_eq!(e.retire5(1, &ahead, false), Err(err(VaultError::StillCounts)), "above last_lane");
        e.approve5(idx, 2).unwrap();
        e.unlock(idx);
        e.exec_config5(idx).unwrap();
        let mut dead = live.clone();
        dead.seat_epoch = rd_u32(&e.cfg(), C_SLOT_EPOCH + 4);
        dead.next = leaf(1, dead.seat_epoch + 1);
        e.retire5(1, &dead, true).expect("closed by its execute");
        // Built from `live` (its proposal is closed now): the old epoch, above last_lane, the seat's current key.
        let mut stale = live.clone();
        stale.idx = LANE_BIT | 5;
        stale.seat_epoch = rd_u32(&e.cfg(), C_SLOT_EPOCH + 4);
        stale.next = leaf(1, stale.seat_epoch + 1);
        assert_eq!(stale.epoch + 1, rd_u32(&e.cfg(), C_SETTINGS_EPOCH));
        e.retire5(1, &stale, false).expect("above last_lane, old epoch");
    }

    /// VETO: dead when veto is off, the seat is no counting vetoer, or the window (q <= now < unlock) is over;
    /// refused before quorum and inside the window.
    #[test]
    fn retire5_veto() {
        let mut e = Env::v5_allow(&[], 3_600);
        e.propose5_until(1, T0 + WEEK);
        let veto = |e: &Env, seat: usize| {
            let mut m = e.msg6(1, seat);
            m.action = ACTION_VETO;
            m
        };
        e.retire5(2, &veto(&e, 2), true).expect("veto off (V = 0)");
        // Audit r19 (reviewer L): with V = 0 a veto naming a future index is dead at once, queue or lane.
        let mut ahead = veto(&e, 2);
        ahead.idx = 9;
        ahead.valid_until = T0 + 2 * WEEK;
        e.retire5(2, &ahead, false).expect("V = 0: a future veto is dead");
        let mut ahead = veto(&e, 2); // the retirement used the seat's key: the next message is on its next one
        ahead.idx = LANE_BIT | 9;
        ahead.valid_until = T0 + 2 * WEEK;
        e.retire5(2, &ahead, false).expect("V = 0: a future lane veto is dead");
        e.set_cfg(|c| c[C_VETO_THRESHOLD] = 1);
        assert_eq!(e.retire5(2, &veto(&e, 2), true), Err(err(VaultError::StillCounts)), "before quorum");
        let mut ahead = veto(&e, 2);
        ahead.idx = 9;
        ahead.valid_until = T0 + 2 * WEEK;
        assert_eq!(e.retire5(2, &ahead, false), Err(err(VaultError::StillCounts)), "V = 1: a future veto could count");
        e.approve5(1, 0).unwrap();
        e.approve5(1, 1).unwrap();
        e.now(T0 + 3_599);
        assert_eq!(e.retire5(2, &veto(&e, 2), true), Err(err(VaultError::StillCounts)), "inside the window");
        e.now(T0 + 3_600);
        e.retire5(2, &veto(&e, 2), true).expect("window over");
    }

    // ---------------- increment 9: Veto5 (1.8, 2.4; invariants 33, 34 humans, 35, 38 governance) ----------------

    impl Env {
        /// An n-seat humans-only v5 vault: M = m, V = v, lock `lock`, the Env's device unlimited, System allowed.
        fn v5_veto(n: usize, m: u8, v: u8, lock: u32) -> Self {
            let mut e = Env::new();
            let mut p = Pol::humans(&e, n, m, lock);
            p.proposers[0].2 = 255; // the most a limit holds (0 is refused: audit r1)
            p.v = v;
            e.create5(&p.bytes()).expect("create5");
            e
        }
        /// The VETO message for proposal `idx` by `seat`, every field read from chain state by the test.
        fn veto_msg(&self, idx: u64, seat: usize) -> Msg6 {
            let mut m = self.msg6(idx, seat);
            m.action = ACTION_VETO;
            m
        }
        fn veto5_msg(&self, idx: u64, seat: usize, m: &Msg6) -> Instruction {
            let mut ix = self.approve5_msg(idx, seat, m);
            ix.data[0] = ix::VETO5;
            ix
        }
        fn veto5(&mut self, idx: u64, seat: usize) -> Result<(), InstructionError> {
            let ix = self.veto5_msg(idx, seat, &self.veto_msg(idx, seat));
            self.run(&ix)
        }
    }

    /// Invariant 33: a veto counts only with V > 0, on an active current-epoch proposal, inside q <= now < unlock and
    /// before expiry, from a counting vetoer not yet in X(p), over exactly the rebuilt VETO message. A refused veto
    /// spends no key.
    #[test]
    fn veto_window_boundaries() {
        let mut e = Env::v5_veto(3, 2, 2, 3_600);
        e.propose5_until(1, T0 + WEEK);
        e.propose5_until(2, T0 + WEEK);
        assert_eq!(e.veto5(1, 2), Err(err(VaultError::VetoClosed)), "before quorum");
        e.now(T0 + 10);
        for i in [1, 2] {
            e.approve5(i, 0).unwrap();
            e.approve5(i, 1).unwrap();
        }
        assert_eq!(rd_i64(&e.prop(1), P_THRESHOLD_AT), T0 + 10);
        assert_eq!(e.veto5(1, 5), Err(err(VaultError::BadSlot)), "an empty seat");
        let mut wrong = e.veto_msg(1, 2);
        wrong.action = ACTION_APPROVE;
        assert_eq!(e.run(&e.veto5_msg(1, 2, &wrong)), Err(err(VaultError::BadSignature)), "an APPROVE is never a veto");
        let mut wrong = e.veto_msg(1, 2);
        wrong.idx = 2;
        assert_eq!(e.run(&e.veto5_msg(1, 2, &wrong)), Err(err(VaultError::BadSignature)), "another index");
        assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH + 8), 0, "no key spent by a refusal");
        e.veto5(1, 2).expect("at q");
        println!("Veto5: {} CU", e.cu);
        let p = e.prop(1);
        assert_eq!((p[P5_VETOES], p[P_STATUS]), (0b100, STATUS_ACTIVE), "one of two vetoes");
        assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH + 8), 1, "the vetoer's key is spent");
        assert_eq!(e.veto5(1, 2), Err(err(VaultError::AlreadyApproved)), "once per seat");
        e.now(T0 + 10 + 3_599);
        e.veto5(1, 0).expect("at unlock - 1, an approver may veto too");
        assert_eq!(e.prop(1)[P_STATUS], STATUS_VETOED);
        e.now(T0 + 10 + 3_600);
        assert_eq!(e.veto5(2, 2), Err(err(VaultError::VetoClosed)), "at unlock");
        e.now(T0 + WEEK + 1);
        assert_eq!(e.veto5(2, 2), Err(err(VaultError::Expired)), "after expiry");
        // Lock 0: q = unlock, so there would be no window: a veto threshold with no lock is refused (audit r1).
        let mut z = Env::new();
        let mut p = Pol::humans(&z, 3, 2, 0);
        p.proposers[0].2 = 255;
        p.v = 1;
        assert_eq!(z.create5(&p.bytes()), Err(err(VaultError::TimeLockOutOfRange)), "V = 1 with lock 0");
        p.v = 0;
        z.create5(&p.bytes()).expect("lock 0 with the veto off");
        // Veto off.
        let mut off = Env::v5_allow(&[], 3_600);
        off.propose5_until(1, T0 + WEEK);
        off.approve5(1, 0).unwrap();
        off.approve5(1, 1).unwrap();
        assert_eq!(off.veto5(1, 2), Err(err(VaultError::VetoClosed)), "V = 0");
        assert_eq!(rd_u32(&off.cfg(), C_SLOT_EPOCH + 8), 0);
    }

    /// Invariant 34 for humans (1 A, the F1 counterexample): in a 3-of-4 vault with V = 1 the member whose seat a
    /// change replaces vetoes it inside the lock, and the change never executes. The same for a plain removal.
    #[test]
    fn human_target_can_veto_own_removal_and_replacement() {
        let mut e = Env::v5_veto(4, 3, 1, 3_600);
        let mut rep = vec![3u8, SEC_MEMBERS, 0b1000, 0b1000];
        rep.extend(leaf(6, 0));
        rep.extend([SCHEME_WOTS_K256_W16, 0, 0]);
        let idx = e.open5(0, &rep).unwrap();
        e.approve5(idx, 1).unwrap();
        e.approve5(idx, 2).unwrap();
        assert_eq!(rd_i64(&e.prop(idx), P_THRESHOLD_AT), T0, "quorum: 3 of 4");
        assert_eq!(e.prop(idx)[P5_AGENT_TARGETS], 0, "a human target is never an agent target");
        e.now(T0 + 1_000);
        e.veto5(idx, 3).expect("the replaced member vetoes");
        let p = e.prop(idx);
        assert_eq!((p[P_STATUS], p[P5_VETOES], rd_i64(&p, P5_VETOED_AT)), (STATUS_VETOED, 0b1000, T0 + 1_000));
        assert_eq!(e.cfg()[C_LANE_BITS], 0, "the opener's lane bit is released by the veto");
        e.now(T0 + 3_600);
        assert_eq!(e.exec_config5(idx), Err(err(VaultError::NotFinalized)), "a vetoed change never executes");
        assert_eq!(e.approve5(idx, 3), Err(err(VaultError::NotFinalized)));
        assert_eq!(key_at(&e.cfg(), C_LEAVES + 96), &leaf(3, 1), "seat 3 keeps its chain");
        // The opener may open again, and anyone clears the vetoed account (case T), releasing nothing twice.
        let rent = e.lamports(&e.pdas(idx).0);
        let before = e.lamports(&e.proposer);
        e.cancel5(idx, None).expect("T");
        assert!(e.lamports(&e.proposer) >= before + rent);
        assert_eq!(e.cfg()[C_LANE_BITS], 0);
        e.open5(0, &rules(3, 3_600)).expect("the lane is free again");
        // A plain removal, 2-of-4: the removed member vetoes it.
        let mut r = Env::v5_veto(4, 2, 1, 3_600);
        let idx = r.open5(0, &[3u8, SEC_MEMBERS, 0b1000, 0]).unwrap();
        r.approve5(idx, 1).unwrap();
        r.veto5(idx, 3).expect("the removed member vetoes");
        assert_eq!(r.prop(idx)[P_STATUS], STATUS_VETOED);
    }

    /// Invariant 35: the V-th veto makes the proposal VETOED in that instruction and releases its open counter once;
    /// nothing executes it or changes its status; the head skips it (Advance5 or Cancel5 T); the next proposal runs.
    #[test]
    fn vetoed_proposal_never_executes_and_head_skips_it() {
        let mut e = Env::v5_veto(3, 2, 1, 3_600);
        let (d1, d2) = (Pubkey::new_unique(), Pubkey::new_unique());
        for d in [d1, d2] {
            e.acc.insert(d, AccountSharedData::new(SOL, 0, &system_program::id()));
            let pay = transfer_payload5(&e, d, SOL);
            let idx = rd_u64(&e.cfg(), C_LAST_NONCE) + 1;
            let ix = e.propose5_ix(KIND_EXEC, idx, T0 + WEEK, pay.len(), &pay, true);
            e.run(&ix).unwrap();
            e.approve5(idx, 0).unwrap();
            e.approve5(idx, 1).unwrap();
        }
        assert_eq!(e.open(0), 2);
        e.now(T0 + 60);
        e.veto5(1, 2).expect("veto");
        let p = e.prop(1);
        assert_eq!((p[P_STATUS], rd_i64(&p, P5_VETOED_AT)), (STATUS_VETOED, T0 + 60));
        assert_eq!(e.open(0), 1, "released by the veto");
        assert_eq!(e.veto5(1, 0), Err(err(VaultError::NotFinalized)), "terminal");
        assert_eq!(e.approve5(1, 2), Err(err(VaultError::NotFinalized)));
        e.now(T0 + 3_600);
        assert_eq!(e.exec5(1, &transfer_keys(&e, d1)), Err(err(VaultError::NotFinalized)), "never executes");
        assert_eq!(e.exec5(2, &transfer_keys(&e, d2)), Err(err(VaultError::NotHead)), "#2 waits behind the vetoed head");
        e.advance5(1, 1).expect("VETOED is resolved");
        assert_eq!(e.head(), (2, T0 + 3_600));
        e.exec5(2, &transfer_keys(&e, d2)).expect("#2 runs");
        assert_eq!((e.lamports(&d1), e.lamports(&d2)), (SOL, 2 * SOL));
        e.cancel5(1, None).expect("T after the head moved");
        assert_eq!(e.open(0), 0, "released once");
    }

    // ---------------- increment 10: roles (agent mask, H floor, N1, agent veto mask, shared mask, agent_target_mask;
    // invariants 30, 34 agents, 37 roles, 38 scopes; 1.13 usage carried by asset) ----------------

    /// SCOPE bytes (1.15): kinds ‖ n_assets ‖ extras_mask 0 ‖ period ‖ assets in the order given (asset, max, budget).
    fn scope(kinds: u8, period: u32, assets: &[([u8; 32], u64, u64)]) -> Vec<u8> {
        let mut s = vec![kinds, assets.len() as u8, 0, 0];
        s.extend_from_slice(&period.to_le_bytes());
        for (a, max, budget) in assets {
            s.extend_from_slice(a);
            s.extend_from_slice(&max.to_le_bytes());
            s.extend_from_slice(&budget.to_le_bytes());
        }
        s
    }
    const MINT_A: [u8; 32] = [0x11; 32];
    const MINT_B: [u8; 32] = [0x22; 32];
    const MINT_C: [u8; 32] = [0x33; 32];
    const K_PAY: u8 = 1;
    const K_SWAP: u8 = 2;

    /// 2-of-4: seats 0..2 human, seat 3 a role (b) agent with `sc`; V = v, agent veto mask `av`, lock `lock`, the Env's
    /// device unlimited, System allowed.
    fn agents_pol(e: &Env, sc: Vec<u8>, v: u8, av: u8, lock: u32) -> Pol {
        let mut p = Pol::humans(e, 4, 2, lock);
        p.proposers[0].2 = 255; // the most a limit holds (0 is refused: audit r1)
        p.seats[3].3 = 1;
        p.scopes = vec![(3, sc)];
        p.v = v;
        p.agent_veto = av;
        p
    }
    impl Env {
        fn v5_agents(sc: Vec<u8>, v: u8, av: u8, lock: u32) -> Self {
            let mut e = Env::new();
            let p = agents_pol(&e, sc, v, av, lock);
            e.create5(&p.bytes()).expect("create5 with an agent");
            e
        }
    }
    fn rec(c: &[u8], s: usize) -> &[u8] {
        &c[C_AGENT_SCOPE + SCOPE_LEN * s..C_AGENT_SCOPE + SCOPE_LEN * (s + 1)]
    }
    fn used(c: &[u8], s: usize, k: usize) -> u64 {
        rd_u64(c, C_AGENT_SCOPE + SCOPE_LEN * s + S_ASSETS + ASSET_LEN * k + 48)
    }

    /// Invariant 30 (N1 A): with an agent, the human seats must exceed M; H stays within 1..M; an agent is never a
    /// shared seat. Creation writes the scope record (window state zero) and the digest covers it.
    #[test]
    fn humans_must_exceed_m_with_agents() {
        let sc = scope(K_PAY, 86_400, &[(MINT_A, 10, 100), (MINT_B, 5, 5)]);
        let e = Env::v5_agents(sc.clone(), 0, 0, 0);
        let c = e.cfg();
        assert_eq!((c[C_MEMBER_MASK], c[C_AGENT_MASK], c[C_SHARED_SEAT_MASK]), (0b1111, 0b1000, 0));
        let r = rec(&c, 3);
        assert_eq!(&r[..8], &sc[..8], "kinds, n_assets, extras_mask, period");
        assert_eq!(rd_i64(r, S_WINDOW_START), 0);
        assert_eq!((&r[S_ASSETS..S_ASSETS + 48], used(&c, 3, 0)), (&sc[8..56], 0));
        assert_eq!((&r[S_ASSETS + ASSET_LEN..S_ASSETS + ASSET_LEN + 48], used(&c, 3, 1)), (&sc[56..104], 0));
        assert!(r[S_ASSETS + 2 * ASSET_LEN..].iter().all(|b| *b == 0));
        assert_eq!(key_at(&c, C_POLICY_DIGEST), &policy_digest(&c));
        assert_eq!(validate5(&c, &e.config.to_bytes()), Ok(()));
        let mut x = c.clone();
        x[C_AGENT_SCOPE + SCOPE_LEN * 3 + S_ASSETS + 32] ^= 1; // a max_per_proposal byte
        assert_ne!(policy_digest(&x), policy_digest(&c), "scopes are in the digest");
        // Refused: humans = M with an agent (2-of-3 with one agent; 3-of-5 with two), an agent as a shared seat.
        let mut e = Env::new();
        let mut p = Pol::humans(&e, 3, 2, 0);
        p.seats[2].3 = 1;
        assert_eq!(e.create5(&p.bytes()), Err(err(VaultError::InvalidMemberSet)), "2-of-3, one agent");
        let mut p = Pol::humans(&e, 5, 3, 0);
        p.seats[3].3 = 1;
        p.seats[4].3 = 1;
        assert_eq!(e.create5(&p.bytes()), Err(err(VaultError::InvalidMemberSet)), "3-of-5, two agents");
        let mut p = agents_pol(&e, sc.clone(), 0, 0, 0);
        p.seats[3].4 = 1;
        assert_eq!(e.create5(&p.bytes()), Err(err(VaultError::MalformedData)), "an agent is never shared");
        let mut p = agents_pol(&e, sc.clone(), 0, 0, 0);
        p.h = 3;
        assert_eq!(e.create5(&p.bytes()), Err(err(VaultError::InvalidThreshold)), "H > M");
        // Valid edges: H = M = 2 with one agent of four; agent allowed to veto; V counting the agent (4 vetoers).
        let mut p = agents_pol(&e, sc.clone(), 4, 0b1000, 3_600);
        p.h = 2;
        e.create5(&p.bytes()).expect("H = 2, V = 4 with an agent that may veto");
        // A change that would leave humans = M is refused when opened.
        let mut e = Env::v5_agents(sc.clone(), 0, 0, 0);
        let mut ch = vec![3u8, SEC_ROLES, 0b100, 1, 0];
        ch.extend(&sc);
        assert_eq!(e.open5(0, &ch), Err(err(VaultError::InvalidMemberSet)), "seat 2 made an agent: humans 2 = M");
    }

    /// Invariant 38 for scope records (1.4): kinds ⊆ {PAYMENT, SWAP} non-empty, 1..4 assets strictly ascending,
    /// 0 < max ≤ budget, period ≥ 3,600, no extras (none exist, decision (a) = A1).
    #[test]
    fn scope_validation_v5() {
        let one = |a: [u8; 32]| (a, 1u64, 1u64);
        let mut ext = scope(K_PAY, 3_600, &[one(MINT_A)]);
        ext[2] = 1;
        let cases: Vec<(&str, Vec<u8>, VaultError)> = vec![
            ("kinds 0", scope(0, 3_600, &[one(MINT_A)]), VaultError::InvalidScope),
            ("kinds bit 2", scope(4, 3_600, &[one(MINT_A)]), VaultError::InvalidScope),
            ("no asset", scope(K_PAY, 3_600, &[]), VaultError::InvalidScope),
            ("five assets", scope(K_PAY, 3_600, &[one([1; 32]), one([2; 32]), one([3; 32]), one([4; 32]), one([5; 32])]), VaultError::InvalidScope),
            ("an extra", ext, VaultError::InvalidScope),
            ("period 3,599", scope(K_PAY, 3_599, &[one(MINT_A)]), VaultError::InvalidScope),
            ("max 0", scope(K_PAY, 3_600, &[(MINT_A, 0, 1)]), VaultError::InvalidScope),
            ("budget 0", scope(K_PAY, 3_600, &[(MINT_A, 0, 0)]), VaultError::InvalidScope),
            ("max > budget", scope(K_PAY, 3_600, &[(MINT_A, 2, 1)]), VaultError::InvalidScope),
            ("assets descending", scope(K_PAY, 3_600, &[one(MINT_B), one(MINT_A)]), VaultError::InvalidScope),
            ("asset twice", scope(K_PAY, 3_600, &[one(MINT_A), one(MINT_A)]), VaultError::InvalidScope),
        ];
        for (what, sc, want) in cases {
            let mut e = Env::new();
            assert_eq!(e.create5(&agents_pol(&e, sc, 0, 0, 0).bytes()), Err(err(want)), "{what}");
            assert_eq!(e.get(&e.config).data().len(), 0, "{what}: nothing created");
        }
        // A policy cut off inside the agent's scope record (seat 3's scope is the last seat field written).
        let mut e = Env::new();
        let full = agents_pol(&e, scope(K_PAY, 3_600, &[one(MINT_A)]), 0, 0, 0).bytes();
        let cut = 4 + 3 * 35 + 35 + 20;
        assert_eq!(e.create5(&full[..cut]), Err(err(VaultError::MalformedData)), "cut short inside the scope");
        assert_eq!(e.get(&e.config).data().len(), 0, "cut short: nothing created");
        for sc in [
            scope(K_PAY | K_SWAP, 3_600, &[(NATIVE_MINT, 7, 9), (MINT_A, 1, 1), (MINT_B, 2, 3), (MINT_C, u64::MAX, u64::MAX)]), // So11.. = 0x06..
            scope(K_SWAP, u32::MAX, &[(NATIVE_MINT, 1, 1)]),
        ] {
            let mut e = Env::new();
            e.create5(&agents_pol(&e, sc, 0, 0, 0).bytes()).expect("valid scope");
        }
    }

    #[test]
    fn retire5_never_accepted_is_dead() {
        // Audit r20 (reviewers L): votes no handler accepts in this epoch retire at any index, even a future one.
        let sc = scope(K_PAY, 86_400, &[(MINT_A, 10, 100)]);
        let ahead = |e: &Env, seat: usize, action: u8, idx: u64, kind: u8| {
            let mut m = e.msg6(1, seat);
            (m.action, m.idx, m.kind, m.valid_until) = (action, idx, kind, T0 + 2 * WEEK);
            m
        };
        let mut e = Env::v5_agents(sc.clone(), 1, 0, 3_600); // seat 3 an agent with no veto right
        e.propose5_until(1, T0 + WEEK);
        e.retire5(3, &ahead(&e, 3, ACTION_VETO, 9, KIND_EXEC), false).expect("an agent outside the veto mask");
        e.retire5(3, &ahead(&e, 3, ACTION_APPROVE, LANE_BIT | 9, KIND_CONFIG), false).expect("an agent approving a lane");
        e.retire5(1, &ahead(&e, 1, ACTION_APPROVE, 9, KIND_CONFIG), false).expect("a settings kind in the queue");
        e.retire5(1, &ahead(&e, 1, ACTION_APPROVE, LANE_BIT | 9, KIND_EXEC), false).expect("an exec kind in a lane");
        assert_eq!(e.retire5(1, &ahead(&e, 1, ACTION_APPROVE, LANE_BIT | 9, KIND_CONFIG), false), Err(err(VaultError::StillCounts)), "a human's future lane approval");
        assert_eq!(e.retire5(1, &ahead(&e, 1, ACTION_VETO, 9, KIND_EXEC), false), Err(err(VaultError::StillCounts)), "a human's future veto");
        assert_eq!(e.retire5(3, &ahead(&e, 3, ACTION_APPROVE, 9, KIND_EXEC), false), Err(err(VaultError::StillCounts)), "an agent's future queue approval");
        // audit r21 (reviewer L): a queue proposal is only an exec or an intent; any other kind is dead
        for (seat, kind) in [(0usize, 3u8), (2, 255)] {
            e.retire5(seat, &ahead(&e, seat, ACTION_APPROVE, 9, kind), false).expect("an impossible queue kind, approved");
            e.retire5(seat, &ahead(&e, seat, ACTION_VETO, 9, kind), false).expect("an impossible queue kind, vetoed");
            e.retire5(seat, &ahead(&e, seat, ACTION_APPROVE, LANE_BIT | 9, kind), false).expect("an impossible lane kind");
        }
        assert_eq!(e.retire5(1, &ahead(&e, 1, ACTION_APPROVE, 9, KIND_INTENT), false), Err(err(VaultError::StillCounts)), "a future intent");
        let mut e = Env::v5_agents(sc, 1, 0b1000, 3_600); // the agent may veto
        e.propose5_until(1, T0 + WEEK);
        assert_eq!(e.retire5(3, &ahead(&e, 3, ACTION_VETO, 9, KIND_EXEC), false), Err(err(VaultError::StillCounts)), "an agent in the veto mask");
    }

    /// Invariant 34 for agents (N4 A): an agent's veto counts only if the creator allowed it, and never on a proposal
    /// that removes it or changes its role or scope (agent_target_mask). Retire5 treats such a veto as dead.
    #[test]
    fn agent_target_veto_never_counts() {
        let sc = scope(K_PAY, 86_400, &[(MINT_A, 10, 100)]);
        let mut e = Env::v5_agents(sc.clone(), 1, 0b1000, 3_600);
        e.propose5_until(1, T0 + WEEK);
        e.approve5(1, 0).unwrap();
        e.approve5(1, 1).unwrap();
        e.veto5(1, 3).expect("an allowed agent vetoes a payment");
        assert_eq!(e.prop(1)[P_STATUS], STATUS_VETOED);
        // A removal of the agent targets it: its veto never counts there.
        let rm = e.open5(0, &[3u8, SEC_MEMBERS, 0b1000, 0]).unwrap();
        assert_eq!(e.prop(rm)[P5_AGENT_TARGETS], 0b1000);
        e.approve5(rm, 1).unwrap();
        let se = rd_u32(&e.cfg(), C_SLOT_EPOCH + 12);
        assert_eq!(e.veto5(rm, 3), Err(err(VaultError::NotVetoer)), "the target agent");
        assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH + 12), se, "no key spent");
        e.retire5(3, &e.veto_msg(rm, 3), true).expect("such a veto is dead");
        e.veto5(rm, 2).expect("a human vetoes it");
        // A scope change targets the agent too.
        let mut ch = vec![3u8, SEC_ROLES, 0b1000, 1, 0];
        ch.extend(scope(K_PAY, 86_400, &[(MINT_A, 20, 100)]));
        let sc_idx = e.open5(1, &ch).unwrap();
        assert_eq!(e.prop(sc_idx)[P5_AGENT_TARGETS], 0b1000);
        e.approve5(sc_idx, 2).unwrap();
        assert_eq!(e.veto5(sc_idx, 3), Err(err(VaultError::NotVetoer)));
        // audit r17 (reviewer program L): a change that takes its veto right away targets it too, as does switching
        // vetoes off; a change that keeps it does not
        let mut v = Env::v5_agents(sc.clone(), 1, 0b1000, 3_600);
        let rv = v.open5(0, &[3u8, SEC_VETO, 1, 0]).unwrap();
        assert_eq!(v.prop(rv)[P5_AGENT_TARGETS], 0b1000);
        v.approve5(rv, 1).unwrap();
        assert_eq!(v.veto5(rv, 3), Err(err(VaultError::NotVetoer)), "its own revocation");
        let off = v.open5(1, &[3u8, SEC_VETO, 0, 0b1000]).unwrap();
        assert_eq!(v.prop(off)[P5_AGENT_TARGETS], 0b1000, "vetoes switched off");
        let keep = v.open5(2, &[3u8, SEC_VETO, 2, 0b1000]).unwrap();
        assert_eq!(v.prop(keep)[P5_AGENT_TARGETS], 0, "its right kept");
        // Without the creator's permission an agent never vetoes.
        let mut n = Env::v5_agents(sc, 1, 0, 3_600);
        n.propose5_until(1, T0 + WEEK);
        n.approve5(1, 0).unwrap();
        n.approve5(1, 1).unwrap();
        assert_eq!(n.veto5(1, 3), Err(err(VaultError::NotVetoer)), "agent veto mask clear");
        n.retire5(3, &n.veto_msg(1, 3), true).expect("dead");
    }

    /// Invariant 15 and 26 (before the recognizer): an agent seat never opens a lane, and its approval of a class-0
    /// payload is refused with nothing changed.
    #[test]
    fn agent_seat_cannot_open_or_count_on_class_0() {
        let mut e = Env::v5_agents(scope(K_PAY, 86_400, &[(NATIVE_MINT, SOL, SOL)]), 0, 0, 0);
        assert_eq!(e.open5(3, &rules(2, 0)), Err(err(VaultError::BadSlot)), "agents never open");
        e.propose5_until(1, T0 + WEEK);
        assert_eq!(e.prop(1)[P5_CLASS], 0);
        let c0 = e.cfg();
        assert_eq!(e.approve5(1, 3), Err(err(VaultError::AgentOutOfScope)), "class 0");
        assert_eq!(e.cfg(), c0, "nothing changed");
        assert_eq!(e.prop(1)[P_BITMAP], 0);
    }

    /// 1.13 and invariant 37 (roles): a settings change waits the lock it was opened under; for a staying agent the
    /// window start is kept and usage follows the asset, never the position (a removed asset's usage is dropped, a new
    /// one starts at 0); a role change zeroes the record.
    #[test]
    fn settings_change_keeps_window_and_usage_by_asset() {
        let sc = scope(K_PAY, 86_400, &[(MINT_A, 10, 100), (MINT_B, 10, 100)]);
        let mut e = Env::v5_agents(sc, 0, 0, 600);
        e.set_cfg(|c| {
            let r = C_AGENT_SCOPE + SCOPE_LEN * 3;
            wr_i64(c, r + S_WINDOW_START, T0 - 100);
            wr_u64(c, r + S_ASSETS + 48, 5); // MINT_A used 5
            wr_u64(c, r + S_ASSETS + ASSET_LEN + 48, 7); // MINT_B used 7
        });
        let mut ch = vec![3u8, SEC_ROLES, 0b1000, 1, 0];
        ch.extend(scope(K_PAY | K_SWAP, 7_200, &[(MINT_B, 20, 200), (MINT_C, 1, 1)]));
        let idx = e.open5(0, &ch).unwrap();
        e.approve5(idx, 1).unwrap();
        e.now(T0 + 599);
        assert_eq!(e.exec_config5(idx), Err(err(VaultError::TimeLocked)), "a wider scope waits the lock");
        e.now(T0 + 600);
        e.exec_config5(idx).expect("scope change");
        let c = e.cfg();
        let r = rec(&c, 3);
        assert_eq!((r[S_KINDS], r[S_N_ASSETS], rd_u32(r, S_PERIOD), rd_i64(r, S_WINDOW_START)), (3, 2, 7_200, T0 - 100));
        assert_eq!((key_at(r, S_ASSETS), used(&c, 3, 0)), (&MINT_B, 7), "MINT_B's usage moved with it");
        assert_eq!((key_at(r, S_ASSETS + ASSET_LEN), used(&c, 3, 1)), (&MINT_C, 0), "a new asset starts at 0");
        assert!(r[S_ASSETS + 2 * ASSET_LEN..].iter().all(|b| *b == 0), "MINT_A's usage is dropped");
        assert_eq!(c[C_AGENT_MASK], 0b1000);
        // Agent made human: record zeroed; made agent again: a fresh record.
        let idx = e.open5(0, &[3u8, SEC_ROLES, 0b1000, 0, 0]).unwrap();
        assert_eq!(e.prop(idx)[P5_AGENT_TARGETS], 0b1000);
        e.approve5(idx, 1).unwrap();
        e.unlock(idx);
        e.exec_config5(idx).expect("agent made human");
        let c = e.cfg();
        assert_eq!(c[C_AGENT_MASK], 0);
        assert!(rec(&c, 3).iter().all(|b| *b == 0));
        let mut ch = vec![3u8, SEC_ROLES, 0b1000, 1, 0];
        ch.extend(scope(K_PAY, 3_600, &[(MINT_B, 1, 1)]));
        let idx = e.open5(0, &ch).unwrap();
        assert_eq!(e.prop(idx)[P5_AGENT_TARGETS], 0, "a human made an agent is not an agent target");
        e.approve5(idx, 1).unwrap();
        e.unlock(idx);
        e.exec_config5(idx).expect("human made agent");
        let c = e.cfg();
        assert_eq!((c[C_AGENT_MASK], rd_i64(rec(&c, 3), S_WINDOW_START), used(&c, 3, 0)), (0b1000, 0, 0));
    }

    // ---------------- increment 11: the agent recognizer (1.10, decision (a) = A1) and the approval check (1.12,
    // invariant 26) ----------------

    const ALLOW_PAY: [[u8; 32]; 4] = [SYSTEM_PROGRAM, TOKEN_PROGRAM, RINGS_POOL, ASSOCIATED_TOKEN_PROGRAM];
    /// `agents_pol` with System, Token, the Rings pool and ATA allowed (sorted) and Token as a router.
    fn pay_pol(e: &Env, sc: Vec<u8>) -> Pol {
        let mut p = agents_pol(e, sc, 0, 0, 0);
        p.allow = ALLOW_PAY.to_vec();
        p.allow.sort();
        p
    }
    impl Env {
        fn v5_pay(sc: Vec<u8>) -> Self {
            let mut e = Env::new();
            let p = pay_pol(&e, sc);
            e.create5(&p.bytes()).expect("create5");
            e
        }
    }
    fn checked_transfer(amount: u64) -> Vec<u8> {
        [&[12u8][..], &amount.to_le_bytes(), &[6]].concat()
    }
    fn pay_sol(vault: &Pubkey, dest: &Pubkey, lamports: u64, decl: &[([u8; 32], u64)]) -> Vec<u8> {
        let keys = [(*vault, 3), (*dest, 1), (system_program::id(), 0)];
        exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(lamports))], &[(0, u64::MAX)], decl)
    }
    fn class_decl(p: &[u8]) -> (u8, u8, Vec<([u8; 32], u64)>) {
        let d = (0..p[P5_N_DECL] as usize).map(|k| (*key_at(p, P5_DECL + 40 * k), rd_u64(p, P5_DECL + 40 * k + 32))).collect();
        (p[P5_CLASS], p[P5_N_DECL], d)
    }

    /// 1.10: class is a pure function of the frozen bytes. PAYMENT = exec version 5 with a declaration, no fill, no
    /// upgrade, only System Transfer / TransferChecked / ATA CreateIdempotent, with the vault paying. A Rings-shaped
    /// deposit is not on that list, so it is class 0. SWAP = an intent v1 or v2 that parses; retired private flags
    /// refuse Finalize5. Static sums above the declaration, or an undeclared parsed asset, are class 0.
    #[test]
    fn recognizer_classes() {
        let mut e = Env::v5_pay(scope_bytes());
        let ev = e.vault;
        let (dest, mint, src, dst) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        let decl_sol = [(NATIVE_MINT, SOL)];
        let cls = |e: &mut Env, kind: u8, p: &[u8]| e.finalized5(kind, p).map(|i| class_decl(&e.prop(i)));
        assert_eq!(cls(&mut e, KIND_EXEC, &pay_sol(&ev, &dest, SOL, &decl_sol)), Ok((1, 1, decl_sol.to_vec())), "SOL transfer");
        let two = [(NATIVE_MINT, 2 * SOL), (mint.to_bytes(), 50)];
        let mut two_sorted = two.to_vec();
        two_sorted.sort();
        // Two transfers of SOL (sum 2 SOL) and a TransferChecked of 50 of `mint` with the vault as authority.
        let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0), (src, 1), (Pubkey::new_from_array(mint.to_bytes()), 0), (dst, 1), (token_program(), 0)];
        let ixs = vec![
            (2u8, vec![0u8, 1], sol_transfer(SOL)),
            (2, vec![0, 1], sol_transfer(SOL)),
            (6, vec![3, 4, 5, 0], checked_transfer(50)),
        ];
        let p = exec_payload_v5(&keys, &ixs, &[(0, u64::MAX), (3, u64::MAX)], &two_sorted);
        assert_eq!(cls(&mut e, KIND_EXEC, &p), Ok((1, 2, two_sorted.clone())), "SOL + TransferChecked");
        let zero = |e: &mut Env, p: &[u8], what: &str| assert_eq!(e.finalized5(KIND_EXEC, p).map(|i| e.prop(i)[P5_CLASS]), Ok(0), "{what}");
        // ATA CreateIdempotent paid by the vault, then a SOL Rings deposit of 3 lamports.
        let ata = Pubkey::new_unique();
        let atap = Pubkey::new_from_array(ASSOCIATED_TOKEN_PROGRAM);
        let mut dep = deposit_data(true, &dest);
        dep[69..77].copy_from_slice(&3u64.to_le_bytes());
        // The SOL deposit in Rings' account order: tree (w) · depositor (s, w) · pool program · system · SOL interface (w).
        let (stree, sif) = (Pubkey::new_unique(), Pubkey::new_unique());
        let keys = [(e.vault, 3), (ata, 1), (dest, 0), (mint, 0), (system_program::id(), 0), (token_program(), 0), (atap, 0), (pool_id(), 0), (stree, 1), (sif, 1)];
        let ixs = vec![(6u8, vec![0u8, 1, 2, 3, 4, 5], vec![1u8]), (7, vec![8, 0, 7, 4, 9], dep.clone())];
        zero(&mut e, &exec_payload_v5(&keys, &ixs, &[(0, u64::MAX)], &[(NATIVE_MINT, 3)]), "ATA + a Rings-shaped SOL deposit is not a payment");
        // Class 0: no declaration; a version 3 payload; Transfer (not checked); a TransferChecked by someone else;
        // a System instruction other than Transfer; Transfer data one byte long; an SPL Rings deposit not in Rings'
        // account order; ATA paid by another account.
        zero(&mut e, &pay_sol(&ev, &dest, SOL, &[]), "n_decl 0");
        let keys3 = [(e.vault, 3), (dest, 1), (system_program::id(), 0)];
        zero(&mut e, &exec_payload_v3(&keys3, &[(2, vec![0, 1], sol_transfer(SOL))], &[], &[], &[(0, SOL)]), "version 3");
        let keys = [(e.vault, 2), (src, 1), (dst, 1), (token_program(), 0)];
        zero(&mut e, &exec_payload_v5(&keys, &[(3, vec![1, 2, 0], tok(3, 50))], &[(1, u64::MAX)], &[(mint.to_bytes(), 50)]), "Transfer");
        let other = Pubkey::new_unique();
        let keys = [(e.vault, 1), (mint, 0), (dst, 1), (other, 0), (token_program(), 0)];
        zero(&mut e, &exec_payload_v5(&keys, &[(4, vec![0, 1, 2, 3], checked_transfer(50))], &[(0, u64::MAX)], &[(mint.to_bytes(), 50)]), "authority not the vault");
        let assign = [&[1u8, 0, 0, 0][..], &[7u8; 32]].concat();
        let keys = [(e.vault, 3), (system_program::id(), 0)];
        zero(&mut e, &exec_payload_v5(&keys, &[(1, vec![0], assign)], &[(0, u64::MAX)], &decl_sol), "System Assign");
        let mut long = sol_transfer(SOL);
        long.push(0);
        zero(&mut e, &exec_payload_v5(&keys3, &[(2, vec![0, 1], long)], &[(0, u64::MAX)], &decl_sol), "Transfer data + 1 byte");
        let mut spl = deposit_data(false, &dest);
        spl[70..78].copy_from_slice(&3u64.to_le_bytes());
        let keys = [(e.vault, 3), (dest, 1), (pool_id(), 0)];
        zero(&mut e, &exec_payload_v5(&keys, &[(2, vec![0, 1], spl.clone())], &[(0, u64::MAX)], &[(mint.to_bytes(), 3)]), "SPL deposit, two accounts");
        // Audit r19 (reviewer L): the SOL deposit only in Rings' account order, with the vault depositing.
        let sol_keys = [(e.vault, 3), (stree, 1), (pool_id(), 0), (system_program::id(), 0), (sif, 1)];
        let sol_dep = |accs: Vec<u8>| vec![(2u8, accs, dep.clone())];
        zero(&mut e, &exec_payload_v5(&sol_keys, &sol_dep(vec![1, 0, 2, 3, 4]), &[(0, u64::MAX)], &[(NATIVE_MINT, 3)]), "SOL deposit in the old Rings order");
        let two_keys = [(e.vault, 3), (sif, 1), (pool_id(), 0)];
        zero(&mut e, &exec_payload_v5(&two_keys, &sol_dep(vec![0, 1]), &[(0, u64::MAX)], &[(NATIVE_MINT, 3)]), "SOL deposit, two accounts");
        let six = [(e.vault, 3), (stree, 1), (pool_id(), 0), (system_program::id(), 0), (sif, 1), (other, 0)];
        zero(&mut e, &exec_payload_v5(&six, &sol_dep(vec![1, 0, 2, 3, 4, 5]), &[(0, u64::MAX)], &[(NATIVE_MINT, 3)]), "SOL deposit, six accounts");
        let not_vault = [(e.vault, 3), (stree, 1), (pool_id(), 0), (system_program::id(), 0), (other, 1)];
        zero(&mut e, &exec_payload_v5(&not_vault, &sol_dep(vec![1, 4, 2, 3, 0]), &[(0, u64::MAX)], &[(NATIVE_MINT, 3)]), "SOL deposit, the depositor not the vault");
        zero(&mut e, &exec_payload_v5(&sol_keys, &sol_dep(vec![1, 0, 4, 3, 2]), &[(0, u64::MAX)], &[(NATIVE_MINT, 3)]), "SOL deposit, account 2 not the pool");
        zero(&mut e, &exec_payload_v5(&sol_keys, &sol_dep(vec![1, 0, 2, 4, 3]), &[(0, u64::MAX)], &[(NATIVE_MINT, 3)]), "SOL deposit, account 3 not System");
        // PROGRESS-v4.md 51: the SPL deposit in Rings' own account order (@heliuslabs/spr 0.9.0-alpha
        // interface/instructions/index.js depositAccounts, plain deposit, one SPL asset): tree (w) · depositor (s, w)
        // · pool program · token program · mint · source (w) · interface vault (w). Asset = the mint at position 4.
        let tree = Pubkey::new_unique();
        let spl_keys = |dep: Pubkey, tp: Pubkey| [(tree, 1u8), (dep, 3), (pool_id(), 0), (tp, 0), (mint, 0), (src, 1), (dst, 1)];
        let spl_ix = |n: u8| vec![(2u8, (0..n).collect::<Vec<u8>>(), spl.clone())];
        let decl_m = [(mint.to_bytes(), 3)];
        let p = exec_payload_v5(&spl_keys(e.vault, token_program()), &spl_ix(7), &[(1, u64::MAX), (5, u64::MAX)], &decl_m);
        zero(&mut e, &p, "SPL deposit in the old Rings account order");
        let p = exec_payload_v5(&spl_keys(e.vault, token_program()), &spl_ix(7), &[(1, u64::MAX), (5, u64::MAX)], &[(NATIVE_MINT, 3)]);
        zero(&mut e, &p, "SPL deposit, the mint not declared");
        let p = exec_payload_v5(&spl_keys(e.vault, token_program())[..6], &spl_ix(6), &[(1, u64::MAX), (5, u64::MAX)], &decl_m);
        zero(&mut e, &p, "SPL deposit, six accounts");
        let mut k = spl_keys(other, token_program());
        k[1].1 = 1; // a signer other than the vault is refused outright (ForbiddenSigner); writable only here
        let p = exec_payload_v5(&k, &spl_ix(7), &[(5, u64::MAX)], &decl_m);
        zero(&mut e, &p, "SPL deposit, the depositor not the vault");
        let p = exec_payload_v5(&spl_keys(e.vault, Pubkey::new_unique()), &spl_ix(7), &[(1, u64::MAX), (5, u64::MAX)], &decl_m);
        zero(&mut e, &p, "SPL deposit, account 3 not a token program");
        let keys = [(e.vault, 1), (other, 1), (ata, 1), (mint, 0), (system_program::id(), 0), (token_program(), 0), (atap, 0)];
        zero(&mut e, &exec_payload_v5(&keys, &[(6, vec![1, 2, 0, 3, 4, 5], vec![1u8])], &[(0, u64::MAX)], &decl_sol), "ATA paid by another");
        // Static consistency: one lamport over the declaration, an undeclared parsed asset. The design (1.10) has
        // Finalize5 refuse these; the increment-5 tests finalize such payloads to test the execute-time refusal
        // (declaration_binds_measured_outflow), so they are class 0 instead (PROGRESS-v4.md 50): no agent counts and
        // the execute fails with DeclarationExceeded.
        zero(&mut e, &pay_sol(&ev, &dest, SOL, &[(NATIVE_MINT, SOL - 1)]), "one lamport over");
        zero(&mut e, &pay_sol(&ev, &dest, SOL, &[([0xFE; 32], SOL)]), "undeclared asset");
        // SWAP: v1 and a native v2. A retired private flag is not stored as class 0.
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        let v1 = intent_payload(&a, &b, &TOKEN_PROGRAM, &TOKEN_PROGRAM, 1_000, 600, &[token_program()]);
        assert_eq!(cls(&mut e, KIND_INTENT, &v1), Ok((2, 2, vec![(a.to_bytes(), 1_000), (b.to_bytes(), 0)])), "intent v1");
        let nat = Pubkey::new_from_array(NATIVE_MINT);
        let v2 = intent_v2(IN_NATIVE, &nat, &b, 7, 6, &[], &[]);
        assert_eq!(cls(&mut e, KIND_INTENT, &v2), Ok((2, 2, vec![(NATIVE_MINT, 7), (b.to_bytes(), 0)])), "intent v2 IN_NATIVE");
        let pv = intent_v2(OUT_PRIVATE, &a, &b, 1_000, 600, &[], &[]);
        assert_eq!(e.finalized5(KIND_INTENT, &pv), Err(err(VaultError::PrivateOutRetired)), "retired OUT_PRIVATE");
        let both = intent_v2(IN_PRIVATE | OUT_PRIVATE, &a, &b, 1_000, 600, &[], &[]);
        assert_eq!(e.finalized5(KIND_INTENT, &both), Err(err(VaultError::PrivateInRetired)), "both retired bits");
    }

    /// Invariant 26 (1.12): an agent's approval counts only if the proposal's class is in its kinds and every declared
    /// asset is one of its assets within max_per_proposal; otherwise refused and nothing changes. An in-scope agent
    /// approval completes quorum structurally (q is set).
    #[test]
    fn agent_approval_is_structurally_in_scope() {
        let mint = Pubkey::new_unique();
        let mut e = Env::v5_pay(scope(K_PAY, 86_400, &[(NATIVE_MINT, SOL, 5 * SOL)]));
        let ev = e.vault;
        let dest = Pubkey::new_unique();
        let refused = |e: &mut Env, idx: u64, what: &str| {
            let (c, p) = (e.cfg(), e.prop(idx));
            assert_eq!(e.approve5(idx, 3), Err(err(VaultError::AgentOutOfScope)), "{what}");
            assert_eq!((e.cfg(), e.prop(idx)), (c, p), "{what}: nothing changed");
        };
        let over = e.finalized5(KIND_EXEC, &pay_sol(&ev, &dest, SOL, &[(NATIVE_MINT, SOL + 1)])).unwrap();
        refused(&mut e, over, "declared above max_per_proposal");
        let mut d = vec![(NATIVE_MINT, SOL), (mint.to_bytes(), 1)];
        d.sort();
        let other = e.finalized5(KIND_EXEC, &pay_sol(&ev, &dest, SOL, &d)).unwrap();
        refused(&mut e, other, "a declared asset outside the scope");
        let nat = Pubkey::new_from_array(NATIVE_MINT);
        let swap = e.finalized5(KIND_INTENT, &intent_v2(IN_NATIVE, &nat, &mint, 7, 6, &[], &[])).unwrap();
        refused(&mut e, swap, "SWAP not in kinds");
        let ok = e.finalized5(KIND_EXEC, &pay_sol(&ev, &dest, SOL, &[(NATIVE_MINT, SOL)])).unwrap();
        e.approve5(ok, 0).unwrap();
        e.approve5(ok, 3).expect("in scope");
        let p = e.prop(ok);
        assert_eq!((p[P_BITMAP], p[P_COUNT]), (0b1001, 2));
        assert_eq!(rd_i64(&p, P_THRESHOLD_AT), T0, "quorum holds structurally with H = 1 human");
        // SWAP scope: in and out must both be assets of the agent (decl[1] = out, 0).
        let mut s = Env::v5_pay(scope(K_SWAP, 86_400, &[(NATIVE_MINT, 7, 7)]));
        let sw = s.finalized5(KIND_INTENT, &intent_v2(IN_NATIVE, &nat, &mint, 7, 6, &[], &[])).unwrap();
        refused(&mut s, sw, "out mint outside the scope");
        let mut d = vec![(NATIVE_MINT, 7, 7), (mint.to_bytes(), 1, 1)];
        d.sort();
        let mut s = Env::v5_pay(scope(K_SWAP, 86_400, &d));
        let sw = s.finalized5(KIND_INTENT, &intent_v2(IN_NATIVE, &nat, &mint, 7, 6, &[], &[])).unwrap();
        s.approve5(sw, 3).expect("swap in scope");
        let sv = s.vault;
        let pay = s.finalized5(KIND_EXEC, &pay_sol(&sv, &dest, 1, &[(NATIVE_MINT, 1)])).unwrap();
        refused(&mut s, pay, "PAYMENT not in kinds");
    }

    // ---------------- increment 12: budgets at execute (1.12, 1.13, invariant 31) ----------------

    /// A SOL payment of `lamports` declared at `decl`, finalized and approved by `seats`; its execute keys.
    fn pay_approved(e: &mut Env, lamports: u64, decl: u64, seats: &[usize]) -> (u64, Vec<(Pubkey, bool)>) {
        let (vault, dest) = (e.vault, Pubkey::new_unique());
        let idx = e.finalized5(KIND_EXEC, &pay_sol(&vault, &dest, lamports, &[(NATIVE_MINT, decl)])).unwrap();
        for s in seats {
            e.approve5(idx, *s).unwrap();
        }
        (idx, run_keys(&[(vault, 3), (dest, 1), (system_program::id(), 0)]))
    }

    /// 1.12 and 1.13: with fewer than M humans, an agent counts only if the measured outflow fits its maximum and its
    /// budget; the measured outflow (not the declaration) is charged; a failed check charges nothing; humans alone are
    /// never charged; the window rolls after its period.
    #[test]
    fn agent_counted_payment_charges_measured_outflow() {
        let mut e = Env::v5_pay(scope(K_PAY, 86_400, &[(NATIVE_MINT, SOL, 3 * SOL / 2)]));
        let (i1, k1) = pay_approved(&mut e, 6 * SOL / 10, SOL, &[0, 3]);
        e.exec5(i1, &k1).expect("one human and the agent");
        println!("agent-approved payment (ExecuteExec5, 1 human + 1 agent, one SOL transfer): {} CU", e.cu);
        let c = e.cfg();
        assert_eq!((used(&c, 3, 0), rd_i64(rec(&c, 3), S_WINDOW_START)), (6 * SOL / 10, T0), "measured outflow charged, window opened");
        let (i2, k2) = pay_approved(&mut e, 6 * SOL / 10, SOL, &[0, 3]);
        e.exec5(i2, &k2).expect("1.2 SOL of 1.5");
        assert_eq!(used(&e.cfg(), 3, 0), 12 * SOL / 10);
        let (i3, k3) = pay_approved(&mut e, 6 * SOL / 10, SOL, &[0, 3]);
        let c0 = e.cfg();
        assert_eq!(e.exec5(i3, &k3), Err(err(VaultError::BelowThreshold)), "over the budget");
        assert_eq!(e.cfg(), c0, "nothing charged, head unchanged");
        e.approve5(i3, 1).unwrap();
        e.exec5(i3, &k3).expect("two humans carry it");
        assert_eq!(used(&e.cfg(), 3, 0), 12 * SOL / 10, "humans alone: no charge");
        e.now(T0 + 86_399);
        let (i4, k4) = pay_approved(&mut e, 6 * SOL / 10, SOL, &[0, 3]);
        assert_eq!(e.exec5(i4, &k4), Err(err(VaultError::BelowThreshold)), "same window, one second before the roll");
        e.now(T0 + 86_400);
        e.exec5(i4, &k4).expect("a new window");
        let c = e.cfg();
        assert_eq!((used(&c, 3, 0), rd_i64(rec(&c, 3), S_WINDOW_START)), (6 * SOL / 10, T0 + 86_400));
    }

    /// 1.12: agents are chosen in ascending seat order, only as many as needed; an agent whose usage would overflow
    /// (checked addition, invariant 31, M12) or exceed its budget does not qualify and is not charged.
    #[test]
    fn agents_chosen_in_seat_order_with_checked_addition() {
        let mut e = Env::new();
        let mut p = Pol::humans(&e, 5, 2, 0);
        p.proposers[0].2 = 255; // the most a limit holds (0 is refused: audit r1)
        p.seats[3].3 = 1;
        p.seats[4].3 = 1;
        p.scopes = vec![(3, scope(K_PAY, 86_400, &[(NATIVE_MINT, u64::MAX, u64::MAX)])), (4, scope(K_PAY, 86_400, &[(NATIVE_MINT, SOL, SOL)]))];
        p.allow = ALLOW_PAY.to_vec();
        p.allow.sort();
        e.create5(&p.bytes()).expect("3 humans, 2 agents, M = 2");
        let (i1, k1) = pay_approved(&mut e, SOL, SOL, &[0, 3, 4]);
        e.exec5(i1, &k1).expect("seat 3 first");
        let c = e.cfg();
        assert_eq!((used(&c, 3, 0), used(&c, 4, 0)), (SOL, 0), "only the first qualifying agent is charged");
        e.set_cfg(|c| wr_u64(c, C_AGENT_SCOPE + SCOPE_LEN * 3 + S_ASSETS + 48, u64::MAX - 5));
        let (i2, k2) = pay_approved(&mut e, SOL, SOL, &[0, 3, 4]);
        e.exec5(i2, &k2).expect("seat 3 would overflow, seat 4 qualifies");
        let c = e.cfg();
        assert_eq!((used(&c, 3, 0), used(&c, 4, 0)), (u64::MAX - 5, SOL));
        let (i3, k3) = pay_approved(&mut e, SOL, SOL, &[0, 3, 4]);
        let c0 = e.cfg();
        assert_eq!(e.exec5(i3, &k3), Err(err(VaultError::BelowThreshold)), "seat 3 overflows, seat 4 is at its budget");
        assert_eq!(e.cfg(), c0);
    }

    // ---------------- increment 12: ExecuteIntent5 (29), the v5 swap with the queue, agents and budgets ----------------

    fn used_of(c: &[u8], s: usize, asset: &[u8]) -> u64 {
        let r = rec(c, s);
        rd_u64(r, scope_asset(r, asset).expect("asset in scope") + 48)
    }
    /// A v5 swap vault for `V2::setup_on`: 2-of-4, seat 3 a SWAP agent over both mints (amount_in max 1,000, budget
    /// 1,500), System, Token and the Rings pool allowed.
    fn swap5(e: &mut Env, inm: &Pubkey, outm: &Pubkey) {
        let mut assets = vec![(inm.to_bytes(), 1_000u64, 1_500u64), (outm.to_bytes(), 1, 1)];
        assets.sort();
        let mut p = agents_pol(e, scope(K_SWAP, 86_400, &assets), 0, 0, 0);
        p.allow = vec![SYSTEM_PROGRAM, TOKEN_PROGRAM, RINGS_POOL];
        p.allow.sort();
        e.create5(&p.bytes()).expect("create5 swap vault");
    }
    fn trade5(s: &V2, e: &Env, pays: u64) -> Instruction {
        let mut ix = s.trade(e, 0, pays);
        ix.data[0] = ix::EXECUTE_INTENT5;
        ix
    }

    /// 1.12 for SWAP: one human and the agent carry a public swap; the agent is charged amount_in of the input; the
    /// queue moves; the v4 tag refuses the v5 vault; over the budget the execute fails and charges nothing.
    #[test]
    fn execute_intent5_agent_swap_charges_amount_in() {
        let mut e = Env::new();
        let s = V2::setup_on(&mut e, IN_NATIVE, swap5);
        let payload = s.payload(&e);
        e.propose5(KIND_INTENT, 1, &payload).expect("propose5 intent");
        assert_eq!(e.prop(1)[P5_CLASS], 2);
        e.approve5(1, 0).unwrap();
        e.approve5(1, 3).expect("agent in scope");
        let mut v4 = s.trade(&e, 0, 700);
        v4.data[0] = ix::EXECUTE_INTENT;
        assert_eq!(e.run(&v4), Err(err(VaultError::InvalidAccountType)), "tag 18 on a v5 vault");
        e.run(&trade5(&s, &e, 700)).expect("ExecuteIntent5 with an agent");
        println!("ExecuteIntent5, 1 human + 1 agent, IN_NATIVE public swap: {} CU", e.cu);
        let c = e.cfg();
        assert_eq!(used_of(&c, 3, &NATIVE_MINT), 1_000, "amount_in charged");
        assert_eq!(rd_u64(&c, C_NEXT_EXEC), 2, "head moved");
        assert_eq!(e.open(0), 0, "open counter released");
        assert_eq!(e.get(&e.pdas(1).0).lamports(), 0, "proposal closed");
    }

    /// V7 B1b: the layout-5 swap (tag 29) runs the same route filter (swap_route_refuses_loader_accounts, tests.rs).
    #[test]
    fn v7_b1b_swap_route_refuses_loader_accounts_layout5() {
        let mut e = Env::new();
        let s = V2::setup_on(&mut e, IN_NATIVE, swap5);
        let payload = s.payload(&e);
        e.propose5(KIND_INTENT, 1, &payload).expect("propose5 intent");
        e.approve5(1, 0).unwrap();
        e.approve5(1, 3).expect("agent in scope");
        swap_route_refuses_loader_accounts(&mut e, |e| trade5(&s, e, 700));
        assert_eq!(rd_u64(&e.cfg(), C_NEXT_EXEC), 2, "the control swap ran and moved the head");
        assert_eq!(s.pub_out(&e), 700, "the whole output is in the vault");
    }

    /// ExecuteIntent5 keeps the queue order (only the head). An agent over budget does not carry the swap.
    #[test]
    fn execute_intent5_head_and_class() {
        let mut e = Env::new();
        let s = V2::setup_on(&mut e, IN_NATIVE, swap5);
        let payload = s.payload(&e);
        e.propose5(KIND_INTENT, 1, &payload).unwrap();
        e.approve5(1, 0).unwrap();
        e.approve5(1, 3).unwrap();
        e.set_cfg(|c| wr_u64(c, C_NEXT_EXEC, 0));
        assert_eq!(e.run(&trade5(&s, &e, 700)), Err(err(VaultError::NotHead)));
        e.set_cfg(|c| wr_u64(c, C_NEXT_EXEC, 1));
        // Over the budget: 1,000 used of 1,500 before; nothing charged on failure.
        e.set_cfg(|c| {
            let r = C_AGENT_SCOPE + SCOPE_LEN * 3;
            wr_i64(c, r + S_WINDOW_START, T0);
            let o = r + scope_asset(&c[r..r + SCOPE_LEN], &NATIVE_MINT).unwrap() + 48;
            wr_u64(c, o, 501);
        });
        let c0 = e.cfg();
        assert_eq!(e.run(&trade5(&s, &e, 700)), Err(err(VaultError::BelowThreshold)), "501 + 1,000 > 1,500");
        assert_eq!(e.cfg(), c0);
        e.approve5(1, 1).unwrap();
        e.run(&trade5(&s, &e, 700)).expect("two humans");
        assert_eq!(used_of(&e.cfg(), 3, &NATIVE_MINT), 501, "humans alone: no charge");
    }

    /// 1.14 (APPROVE) for agents: an agent's approval that fails the structural check (class, kinds, declared assets,
    /// max) can never count, so it is dead; one that passes is live until it lands.
    #[test]
    fn retire5_agent_approve_dead_when_out_of_scope() {
        let mut e = Env::v5_pay(scope(K_PAY, 86_400, &[(NATIVE_MINT, SOL, 5 * SOL)]));
        let (ev, dest) = (e.vault, Pubkey::new_unique());
        let out = e.finalized5(KIND_EXEC, &pay_sol(&ev, &dest, SOL, &[(NATIVE_MINT, SOL + 1)])).unwrap();
        let zero = e.finalized5(KIND_EXEC, &pay_sol(&ev, &dest, SOL, &[])).unwrap();
        let ok = e.finalized5(KIND_EXEC, &pay_sol(&ev, &dest, SOL, &[(NATIVE_MINT, SOL)])).unwrap();
        assert_eq!(e.retire5(3, &e.msg6(ok, 3), true), Err(err(VaultError::StillCounts)), "in scope: it would count");
        e.retire5(3, &e.msg6(out, 3), true).expect("above max_per_proposal: dead");
        e.retire5(3, &e.msg6(zero, 3), true).expect("class 0: dead");
        assert_eq!(e.retire5(0, &e.msg6(zero, 0), true), Err(err(VaultError::StillCounts)), "a human on class 0 still counts");
    }

    // ---------------- increment 14: migration (1.16, payload 0x80; invariant 43) ----------------

    const MIGRATE: [u8; 1] = [0x80];
    impl Env {
        /// Legacy ExecuteConfig (16) of `nonce` with the migration's payer (signer flag `signs`) and the System program.
        fn migrate_ix(&self, nonce: u64, payer: Option<(Pubkey, bool)>) -> Instruction {
            let (pp, b) = self.pdas(nonce);
            let mut a = vec![AccountMeta::new(self.config, false), AccountMeta::new(pp, false), AccountMeta::new(b, false), AccountMeta::new(self.proposer, false)];
            if let Some((k, s)) = payer {
                a.push(AccountMeta::new(k, s));
                a.push(AccountMeta::new_readonly(system_program::id(), false));
            }
            Instruction::new_with_bytes(pid(), &[&[ix::EXECUTE_CONFIG][..], &nonce.to_le_bytes()].concat(), a)
        }
        fn funded(&mut self, lamports: u64) -> Pubkey {
            let k = Pubkey::new_unique();
            self.acc.insert(k, AccountSharedData::new(lamports, 0, &system_program::id()));
            k
        }
    }

    /// A v4 2-of-3 vault (lock `lock`) that has executed one payment (last = 1, seats 0 and 1 moved on), with the
    /// migration proposed at nonce 2 and approved by seats 0 and 1.
    fn v4_ready_to_migrate(e: &mut Env, lock: u32, allow: &[Pubkey]) {
        e.create(2, 3, lock, allow);
        let dest = Pubkey::new_unique();
        e.acc.insert(dest, AccountSharedData::new(SOL, 0, &system_program::id()));
        e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(e, dest, SOL)).unwrap();
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        e.now(T0 + lock as i64);
        e.run(&e.execute_ix(1, &transfer_keys(e, dest))).expect("a v4 payment first");
        e.propose(ix::PROPOSE_CONFIG, 2, &MIGRATE).expect("Finalize accepts the migration payload on a v4 config");
        e.approve(2, 0).unwrap();
        e.approve(2, 1).unwrap();
    }

    /// Invariant 43, `migration_preserves_everything_listed` (1.16): version 5 at 5,120 bytes; bytes 0..1032 kept
    /// except the version and C_OPEN_NONCE (0); V 0, H 1, agent/shared/veto masks 0, extras 0, scopes 0; each
    /// existing proposer a member device with limit 1; open counters 0, lane bits 0; head = last + 1, head_since =
    /// now, last_lane 0; reserved bytes and tail 0; the digest; epoch + 1. The migration proposal and buffer close.
    /// The migrated vault then works on the v5 path and the legacy handlers refuse it.
    #[test]
    fn migration_preserves_everything_listed() {
        let mut e = Env::new();
        v4_ready_to_migrate(&mut e, 3_600, &[system_program::id()]);
        e.now(T0 + 2 * 3_600 + 1);
        let c0 = e.cfg();
        assert_eq!(c0.len(), CONFIG_SPACE);
        let payer = e.funded(SOL);
        e.run(&e.migrate_ix(2, Some((payer, true)))).expect("migrate");
        println!("migration (legacy ExecuteConfig with 0x80): {} CU", e.cu);
        let c = e.cfg();
        assert_eq!(c.len(), CONFIG5_SPACE);
        assert_eq!((c[C_TYPE], c[C_VERSION]), (TYPE_CONFIG, LAYOUT_V5));
        assert_eq!(&c[2..C_OPEN_NONCE], &c0[2..C_OPEN_NONCE], "bump, threshold, members, flags, counts, lock");
        assert_eq!(rd_u64(&c, C_OPEN_NONCE), 0, "deprecated in v5");
        assert_eq!(&c[C_LAST_NONCE..C_SETTINGS_EPOCH], &c0[C_LAST_NONCE..C_SETTINGS_EPOCH], "last, id, vault, schemes, seat epochs, links, proposers, allowlist");
        assert_eq!(rd_u32(&c, C_SETTINGS_EPOCH), rd_u32(&c0, C_SETTINGS_EPOCH) + 1);
        assert_eq!(&c[C_VETO_THRESHOLD..C_POLICY_DIGEST], &[0, 1, 0, 0, 0, 0, 0b1, 0, 0, 0, 0, 0], "V, H, masks, lane bits, extras, member devices, reserved");
        assert_eq!(key_at(&c, C_POLICY_DIGEST), &policy_digest(&c));
        assert_eq!((rd_u64(&c, C_NEXT_EXEC), rd_i64(&c, C_HEAD_SINCE), rd_u64(&c, C_LAST_LANE)), (3, T0 + 2 * 3_600 + 1, 0));
        assert!(c[C_PROPOSERS_HI..C_PROPOSER_LIMIT].iter().all(|b| *b == 0), "proposers 4..7 empty");
        assert_eq!(&c[C_PROPOSER_LIMIT..C_PROPOSER_OPEN], &[1, 0, 0, 0, 0, 0, 0, 0], "today's single slot as limit 1");
        assert!(c[C_PROPOSER_OPEN..].iter().all(|b| *b == 0), "counters, extras, scopes, tail");
        let (pp, b) = e.pdas(2);
        assert_eq!((e.get(&pp).lamports(), e.get(&b).lamports()), (0, 0), "migration proposal and buffer closed");
        // The v5 path takes it: a payment at the next queue index, approved by the seats' next keys.
        let dest = Pubkey::new_unique();
        e.acc.insert(dest, AccountSharedData::new(SOL, 0, &system_program::id()));
        let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0)];
        let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(SOL))], &[(0, SOL)], &[(NATIVE_MINT, SOL)]));
        assert_eq!(idx, 3);
        e.exec5(idx, &run_keys(&keys)).expect("a v5 payment on the migrated vault");
        assert_eq!(e.get(&dest).lamports(), 2 * SOL, "its 1 SOL plus the payment");
        // The legacy handlers refuse it.
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 4, &transfer_payload(&e, dest, 1)), Err(err(VaultError::InvalidAccountType)));
    }

    /// Audit r1 (reviewer F5): v4 asked only for distinct allowlist entries, v5 for ascending ones. A migrated vault whose v4
    /// allowlist was out of order gets it sorted (the same set), so a later settings change that does not touch it works.
    #[test]
    fn migration_sorts_a_v4_allowlist() {
        let mut e = Env::new();
        v4_ready_to_migrate(&mut e, 3_600, &[Pubkey::new_from_array(TOKEN_PROGRAM), system_program::id()]);
        assert_eq!(key_at(&e.cfg(), C_ALLOWLIST), &TOKEN_PROGRAM, "v4 kept them in the order given");
        e.now(T0 + 2 * 3_600 + 1);
        let payer = e.funded(SOL);
        e.run(&e.migrate_ix(2, Some((payer, true)))).expect("migrate");
        let c = e.cfg();
        assert_eq!((key_at(&c, C_ALLOWLIST), key_at(&c, C_ALLOWLIST + 32)), (&system_program::id().to_bytes(), &TOKEN_PROGRAM));
        assert_eq!(key_at(&c, C_POLICY_DIGEST), &policy_digest(&c));
        e.open5(0, &[3u8, 0]).expect("a settings change that does not touch the allowlist");
    }

    /// Audit r2: the migrated config passes validate5 or the migration is refused, nothing written. A v4 config
    /// listing one proposer twice (v4 never wrote that; set here directly) cannot become a v5 vault.
    #[test]
    fn migration_refuses_a_config_v5_would_not_accept() {
        let mut e = Env::new();
        v4_ready_to_migrate(&mut e, 3_600, &[system_program::id()]);
        e.set_cfg(|c| { let k: [u8; 32] = c[proposer_at(0)..proposer_at(0) + 32].try_into().unwrap(); c[proposer_at(1)..proposer_at(1) + 32].copy_from_slice(&k); c[C_PROPOSER_COUNT] = 2; });
        e.now(T0 + 2 * 3_600 + 1);
        let before = e.cfg();
        let payer = e.funded(SOL);
        assert_eq!(e.run(&e.migrate_ix(2, Some((payer, true)))), Err(err(VaultError::InvalidProposers)));
        assert_eq!(e.cfg(), before, "still the v4 config");
    }

    /// Invariant 43, `migration_needs_m_approvals_and_current_lock`: under v4 rules, M legacy approvals and the
    /// current lock; the migration is refused before then and nothing changes.
    #[test]
    fn migration_needs_m_approvals_and_current_lock() {
        let mut e = Env::new();
        e.create(2, 3, 3_600, &[system_program::id()]);
        e.propose(ix::PROPOSE_CONFIG, 1, &MIGRATE).unwrap();
        e.approve(1, 0).unwrap();
        let payer = e.funded(SOL);
        e.now(T0 + 7_200);
        let c0 = e.cfg();
        assert_eq!(e.run(&e.migrate_ix(1, Some((payer, true)))), Err(err(VaultError::BelowThreshold)), "one approval of two");
        e.approve(1, 1).unwrap();
        let c1 = e.cfg();
        assert_ne!(c0, c1);
        assert_eq!(e.run(&e.migrate_ix(1, Some((payer, true)))), Err(err(VaultError::TimeLocked)), "the lock runs from quorum");
        assert_eq!(e.cfg(), c1, "nothing changed");
        e.now(T0 + 7_200 + 3_600);
        e.run(&e.migrate_ix(1, Some((payer, true)))).expect("after the lock");
        assert_eq!(e.cfg()[C_VERSION], LAYOUT_V5);
    }

    /// Invariant 43, `migration_grows_config_with_payer_rent`: the fifth account is a funded signer; it pays exactly
    /// the rent for 5,120 bytes less what the config holds; the config is rent-exempt at its new length.
    #[test]
    fn migration_grows_config_with_payer_rent() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        e.propose(ix::PROPOSE_CONFIG, 1, &MIGRATE).unwrap();
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        assert_eq!(e.run(&e.migrate_ix(1, None)), Err(InstructionError::NotEnoughAccountKeys), "no payer");
        let payer = e.funded(SOL);
        assert_eq!(e.run(&e.migrate_ix(1, Some((payer, false)))), Err(err(VaultError::MissingSignature)), "the payer signs");
        let rent = e.m.sysvars.rent.clone();
        let have = e.get(&e.config).lamports();
        let need = rent.minimum_balance(CONFIG5_SPACE) - have;
        let poor = e.funded(need - 1);
        assert!(e.run(&e.migrate_ix(1, Some((poor, true)))).is_err(), "a payer short of the rent");
        assert_eq!(e.cfg().len(), CONFIG_SPACE);
        e.run(&e.migrate_ix(1, Some((payer, true)))).expect("migrate");
        assert_eq!(e.get(&e.config).lamports(), rent.minimum_balance(CONFIG5_SPACE), "rent-exempt at 5,120 bytes");
        assert_eq!(e.get(&payer).lamports(), SOL - need, "the payer paid exactly the difference");
    }

    /// Invariant 43, `payload_0x81_refused`: there is no 0x81 (owner decision (b)), and 0x80 is exactly one byte. A
    /// migration payload is never an exec payload. On a v5 config the legacy handlers refuse everything.
    #[test]
    fn payload_0x81_refused() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let bad = Err(err(VaultError::MalformedPayload));
        assert_eq!(e.propose(ix::PROPOSE_CONFIG, 1, &[0x81]), bad, "0x81");
        assert_eq!(e.propose(ix::PROPOSE_CONFIG, 1, &[0x80, 0]), Err(err(VaultError::TrailingBytes)), "0x80 with a trailing byte");
        assert!(e.propose(ix::PROPOSE_EXEC, 1, &MIGRATE).is_err(), "0x80 as an exec payload");
    }

    /// Invariant 43, `legacy_pending_signature_retires_after_migration`: a seat that signed a legacy approval of the
    /// migration that never landed retires that key on v5 (Retire5, legacy 211-byte message).
    #[test]
    fn legacy_pending_signature_retires_after_migration() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        e.propose(ix::PROPOSE_CONFIG, 1, &MIGRATE).unwrap();
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        let (pp, _) = e.pdas(1);
        let legacy = crate::message::approve_message(&crate::ID, &e.config.to_bytes(), &e.vault.to_bytes(), e.get(&pp).data(), 2, &leaf(2, 1));
        let sig = e.sign_now(2, &legacy);
        let payer = e.funded(SOL);
        e.run(&e.migrate_ix(1, Some((payer, true)))).expect("migrate");
        let ix = e.retire5_ix(2, &sig, &legacy, None);
        e.run(&ix).expect("a legacy signature is dead on v5");
        let c = e.cfg();
        assert_eq!((rd_u32(&c, C_SLOT_EPOCH + 8), key_at(&c, C_LEAVES + 64)), (1, &leaf(2, 1)), "seat 2 moved to its next key");
    }

    /// 1.16 step 4: the governance vault migrates with 0x80 like every vault (V = 0) and keeps its loader rights
    /// and 7-day lock.
    #[test]
    fn governance_vault_migrates_like_every_vault() {
        let loader = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let mut e = Env::governance();
        e.create(2, 3, GOV_MIN_TIME_LOCK_SECS, &[loader]);
        e.propose(ix::PROPOSE_CONFIG, 1, &MIGRATE).unwrap();
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        e.now(T0 + GOV_MIN_TIME_LOCK_SECS as i64);
        let payer = e.funded(SOL);
        e.run(&e.migrate_ix(1, Some((payer, true)))).expect("migrate the governance vault");
        let c = e.cfg();
        assert_eq!((c[C_VERSION], c[C_VETO_THRESHOLD], rd_u32(&c, C_TIME_LOCK)), (LAYOUT_V5, 0, GOV_MIN_TIME_LOCK_SECS));
        let vault = e.vault;
        let target = Pubkey::new_unique();
        e.acc.insert(target, AccountSharedData::new(SOL, 0, &system_program::id()));
        let (_, pd) = throwaway_programdata(&mut e, &vault);
        let keys = [(pd, 1), (e.vault, 2), (target, 2), (loader, 0)];
        let idx = e.approved5(&exec_payload_v5(&keys, &[(3, vec![0, 1, 2], vec![7, 0, 0, 0])], &[], &[]));
        let mut ix = e.execute5_ix(idx, &run_keys(&keys), &[]);
        ix.accounts[5 + 2].is_signer = true;
        e.run(&ix).expect("the hatch works after migration");
        assert_eq!(programdata_authority(&e, &pd), Some(target));
    }

    // ---------------- increment 15: interleaving property tests (invariants 6 to 9, 13, 19, 21, 36, 46 as sequences) ----------------

    /// xorshift64*: a fixed-seed generator, so every failing sequence replays exactly.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// Everything the invariants below read, per step.
    #[derive(Clone, PartialEq, Debug)]
    struct Snap {
        head: u64,
        last: u64,
        epoch: u32,
        seat_epochs: Vec<u32>,
        props: Vec<(u64, Vec<u8>)>, // (lamports, data) of every queue index 1..=last and every lane index opened
    }

    /// Random interleavings of Propose5, Approve5, ExecuteExec5, Advance5, Cancel5, time passing and settings
    /// changes through the lane (open, approve, ExecuteConfig5) on a 2-of-3 vault with an unlimited device. After
    /// every step, success or not: head and last never move back and head <= last + 1 (8, 9); every queue index below
    /// head is resolved: closed, vetoed, stale or expired (8); the settings epoch and every seat epoch never move back
    /// (4, 21); the device's open counter equals its live current-epoch queue proposals (13). For every successful
    /// step: an execute was of the head (6, 7), an approval was not below the head (8), and no proposal other than the
    /// one the instruction names changed (36). Settings executes leave every older queue proposal stale (18, 19).
    #[test]
    fn interleavings_keep_queue_invariants() {
        const LANES: usize = 4;
        let mut executed = 0;
        let mut settings = 0;
        for seed in 1..=8u64 {
            let mut r = Rng(0x9E37_79B9_7F4A_7C15 ^ seed);
            let mut e = Env::v5(3, 2);
            let mut dests: Vec<Pubkey> = vec![Pubkey::default()]; // index 0 unused
            let mut lanes: Vec<u64> = vec![];
            let snap = |e: &Env, lanes: &[u64]| {
                let c = e.cfg();
                let last = rd_u64(&c, C_LAST_NONCE);
                let mut props: Vec<(u64, Vec<u8>)> = (1..=last).map(|i| { let a = e.get(&e.pdas(i).0); (a.lamports(), a.data().to_vec()) }).collect();
                props.extend(lanes.iter().map(|i| { let a = e.get(&e.pdas(*i).0); (a.lamports(), a.data().to_vec()) }));
                Snap { head: rd_u64(&c, C_NEXT_EXEC), last, epoch: rd_u32(&c, C_SETTINGS_EPOCH), seat_epochs: (0..3).map(|s| rd_u32(&c, C_SLOT_EPOCH + 4 * s)).collect(), props }
            };
            let mut before = snap(&e, &lanes);
            for step in 0..80 {
                let now = e.m.sysvars.clock.unix_timestamp;
                let c = e.cfg();
                let (head, last) = (rd_u64(&c, C_NEXT_EXEC), rd_u64(&c, C_LAST_NONCE));
                // Any index 1..=last + 1 (last + 1: nothing there), the head two times in three.
                let pick = |r: &mut Rng| if r.below(3) > 0 { head } else { 1 + r.below(last.max(1) + 1) };
                let op = r.below(100);
                // (what, target index, result); target 0 = the instruction names no proposal.
                let (what, target, res): (&str, u64, Result<(), InstructionError>) = match op {
                    0..=24 => {
                        let dest = Pubkey::new_unique();
                        e.acc.insert(dest, AccountSharedData::new(SOL, 0, &system_program::id()));
                        let pay = transfer_payload5(&e, dest, 1_000);
                        let vu = now + 2 * MIN_EXEC_WINDOW_SECS + r.below(3 * 86_400) as i64;
                        let ix = e.propose5_ix(KIND_EXEC, last + 1, vu, pay.len(), &pay, true);
                        let res = e.run(&ix);
                        if res.is_ok() {
                            dests.push(dest);
                        }
                        ("propose", last + 1, res)
                    }
                    25..=49 => {
                        let i = pick(&mut r);
                        let s = r.below(3) as usize;
                        let res = if i <= last && e.get(&e.pdas(i).0).data().len() == PROPOSAL_SPACE { e.approve5(i, s) } else { Err(InstructionError::InvalidArgument) };
                        if res.is_ok() {
                            assert!(i >= head, "seed {seed} step {step}: approval accepted below the head ({i} < {head})");
                        }
                        ("approve", i, res)
                    }
                    50..=64 => {
                        let i = pick(&mut r);
                        let res = if i <= last { e.exec5(i, &transfer_keys(&e, dests[i as usize])) } else { Err(InstructionError::InvalidArgument) };
                        if res.is_ok() {
                            assert_eq!(i, head, "seed {seed} step {step}: only the head executes");
                            executed += 1;
                        }
                        ("execute", i, res)
                    }
                    65..=74 => {
                        let n = 1 + r.below(3);
                        ("advance", 0, e.advance5(head, n))
                    }
                    75..=84 => {
                        let i = pick(&mut r);
                        let who = if r.below(2) == 0 { e.dev() } else { None };
                        let res = if i <= last && e.get(&e.pdas(i).0).data().len() == PROPOSAL_SPACE { e.cancel5(i, who) } else { Err(InstructionError::InvalidArgument) };
                        ("cancel", i, res)
                    }
                    85..=94 | 97..=99 => {
                        e.now(now + r.below(if op < 97 { 86_400 } else { 7_200 }) as i64);
                        ("time", 0, Ok(()))
                    }
                    95..=96 => {
                        // A settings change through the lane: open by seat s, approve by another seat, execute.
                        let s = r.below(3) as usize;
                        let res = if lanes.len() < LANES { e.open5(s, &rules(2, lanes.len() as u32)).map(|i| { lanes.push(i); i }) } else { Err(InstructionError::InvalidArgument) };
                        match res {
                            Ok(i) => {
                                let ok = e.approve5(i, (s + 1) % 3).and_then(|_| { e.unlock(i); e.exec_config5(i) });
                                if ok.is_ok() {
                                    settings += 1;
                                }
                                ("settings", i, ok)
                            }
                            Err(x) => ("settings", 0, Err(x)),
                        }
                    }
                    _ => unreachable!(),
                };
                let after = snap(&e, &lanes);
                let ctx = format!("seed {seed} step {step} {what} {target} -> {res:?}");
                assert!(after.head >= before.head && after.last >= before.last, "{ctx}: head or last moved back");
                assert!(after.head >= 1 && after.head <= after.last + 1, "{ctx}: head {} out of 1..=last+1 ({})", after.head, after.last);
                assert!(after.epoch >= before.epoch, "{ctx}: settings epoch moved back");
                assert!(after.seat_epochs.iter().zip(&before.seat_epochs).all(|(a, b)| a >= b), "{ctx}: a seat epoch moved back");
                let now = e.m.sysvars.clock.unix_timestamp;
                let mut live = 0u32;
                for i in 1..=after.last {
                    let (lam, d) = &after.props[i as usize - 1];
                    let alive = *lam > 0 && d.len() == PROPOSAL_SPACE;
                    let current = alive && rd_u32(d, P5_EPOCH) == after.epoch;
                    if current && d[P_STATUS] != STATUS_VETOED {
                        live += 1;
                    }
                    if i < after.head {
                        let resolved = !alive || d[P_STATUS] == STATUS_VETOED || !current || now > rd_i64(d, P_VALID_UNTIL);
                        assert!(resolved, "{ctx}: index {i} below head {} is not resolved", after.head);
                    }
                }
                assert_eq!(e.open(0), live, "{ctx}: open counter vs live current-epoch queue proposals");
                if res.is_ok() && what != "time" && what != "settings" {
                    // Invariant 36: only the named proposal changed (a new one appears for propose).
                    for (k, p) in before.props.iter().enumerate() {
                        let i = if k < before.last as usize { k as u64 + 1 } else { lanes[k - before.last as usize] };
                        let now_p = if i & LANE_BIT == 0 { &after.props[i as usize - 1] } else { &after.props[after.last as usize + (k - before.last as usize)] };
                        if i != target {
                            assert_eq!(p, now_p, "{ctx}: proposal {i} changed");
                        }
                    }
                }
                if res.is_ok() && what == "settings" {
                    assert_eq!(after.head, after.last + 1, "{ctx}: settings execute moves head past last (9)");
                    assert_eq!(after.epoch, before.epoch + 1, "{ctx}: epoch + 1");
                }
                before = after;
            }
        }
        println!("interleavings: {executed} executes, {settings} settings changes over 8 seeds x 80 steps");
        assert!(executed >= 8 && settings >= 2, "the sequences reach executes ({executed}) and settings changes ({settings})");
    }

    // ---------------- increment 15: tests for the mutation-pass survivors (PROGRESS-v4.md 67) ----------------

    /// 1.12, the H floor binds the agent path too: with H = 2 and M = 2, one human and an in-scope agent reach M but
    /// not H; the execute is refused and nothing is charged. A second human carries it. Approve5 starts the lock only
    /// once H humans approved, so the ready rule refuses first here; the execute-time floor (survivor M2) is checked on
    /// bytes in counted_exec_rule_on_bytes.
    #[test]
    fn h_floor_binds_when_an_agent_would_complete_m() {
        let mut e = Env::new();
        let mut p = pay_pol(&e, scope(K_PAY, 86_400, &[(NATIVE_MINT, SOL, 3 * SOL)]));
        p.h = 2;
        e.create5(&p.bytes()).expect("create5 with H = M = 2 and an agent");
        assert_eq!((e.cfg()[C_THRESHOLD], e.cfg()[C_HUMAN_FLOOR]), (2, 2));
        let (i, k) = pay_approved(&mut e, SOL / 2, SOL, &[0, 3]);
        let c0 = e.cfg();
        assert_eq!(e.exec5(i, &k), Err(err(VaultError::BelowThreshold)), "1 human < H = 2, whatever the agent");
        assert_eq!(e.cfg(), c0, "nothing charged");
        e.approve5(i, 1).unwrap();
        e.exec5(i, &k).expect("two humans");
        assert_eq!(used(&e.cfg(), 3, 0), 0, "humans alone: no charge");
    }

    /// 1.12 at the rule itself (counted_exec): H humans always; below M humans the approvals must reach M and the
    /// class must let agents count. Class 0 with an agent bit set cannot be reached through Approve5 (it refuses an
    /// agent on class 0), so the rule is checked on bytes. (Survivors M2 and M3.)
    #[test]
    fn counted_exec_rule_on_bytes() {
        use crate::instructions::execute5::counted_exec;
        let mut c = vec![0u8; CONFIG5_SPACE];
        c[C_AGENT_MASK] = 1 << 3;
        c[C_THRESHOLD] = 2;
        c[C_HUMAN_FLOOR] = 1;
        let mut p = vec![0u8; PROPOSAL_SPACE];
        p[P_BITMAP] = 0b1001;
        p[P5_CLASS] = 1;
        assert_eq!(counted_exec(&c, &p), Ok(true), "1 human + agent, class 1: agents needed");
        p[P5_CLASS] = 0;
        assert_eq!(counted_exec(&c, &p), Err(VaultError::BelowThreshold.into()), "class 0: agents never count");
        p[P5_CLASS] = 2;
        c[C_HUMAN_FLOOR] = 2;
        assert_eq!(counted_exec(&c, &p), Err(VaultError::BelowThreshold.into()), "below H");
        p[P_BITMAP] = 0b0011;
        assert_eq!(counted_exec(&c, &p), Ok(false), "M humans: no agent check");
        p[P_BITMAP] = 0b0001;
        c[C_HUMAN_FLOOR] = 1;
        assert_eq!(counted_exec(&c, &p), Err(VaultError::BelowThreshold.into()), "below M with no agent");
    }

    /// 1.10 says a payload with a fill is never PAYMENT. Finalize5 accepts a fill only as a burn on a token program
    /// (FillDenied otherwise), and a System transfer is not that. This pins the premise; without it the n_fill check
    /// in is_payment would be the only guard. (Survivor M25, an equivalent mutant while this test passes.)
    #[test]
    fn fill_only_on_rings_so_payment_never_has_one() {
        let mut e = Env::v5_pay(scope_bytes());
        let (vault, dest) = (e.vault, Pubkey::new_unique());
        let keys = [(vault, 3), (dest, 1), (system_program::id(), 0)];
        let decl = [(NATIVE_MINT, SOL)];
        let plain = exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(SOL))], &[(0, u64::MAX)], &decl);
        let i = e.finalized5(KIND_EXEC, &plain).unwrap();
        assert_eq!(e.prop(i)[P5_CLASS], 1, "the transfer without a fill is PAYMENT");
        // The same transfer with its amount (bytes 4..12) left open as a fill, in the v5 wire format.
        let mut filled = exec_payload_v3(&keys, &[(2, vec![0, 1], sol_transfer(0))], &[(0, 4, 8)], &[], &[(0, u64::MAX)]);
        filled[0] = 5;
        filled.push(0);
        filled.push(1);
        filled.extend_from_slice(&NATIVE_MINT);
        filled.extend_from_slice(&SOL.to_le_bytes());
        assert_eq!(e.finalized5(KIND_EXEC, &filled), Err(err(VaultError::FillDenied)), "a fill on a System transfer is refused at finalize");
    }

    /// 1.17 rule 3, the vault's own place: in a loader instruction the vault may stand only as the authority (Upgrade
    /// position 6, SetAuthorityChecked position 1). A tag 7 naming the vault as the new authority as well is refused
    /// as LoaderDenied, not left to fail later for a missing signature. loader_shape already gives such an instruction
    /// no shape, so the vault clause of rule 3 (mutant M44) is an equivalent mutant while loader_shape holds.
    #[test]
    fn vault_only_as_the_loader_authority() {
        let loader = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let mut e = Env::governance();
        e.make5(&[loader], GOV_MIN_TIME_LOCK_SECS);
        let vault = e.vault;
        let (_, pd) = throwaway_programdata(&mut e, &vault);
        let keys = [(pd, 1), (e.vault, 2), (loader, 0)];
        let p = exec_payload_v5(&keys, &[(2, vec![0, 1, 1], vec![7, 0, 0, 0])], &[], &[]);
        let r = match e.finalized5(KIND_EXEC, &p) {
            Err(x) => Err(x),
            Ok(i) => {
                e.approve5(i, 0).unwrap();
                e.approve5(i, 1).unwrap();
                e.now(e.m.sysvars.clock.unix_timestamp + GOV_MIN_TIME_LOCK_SECS as i64 + 1);
                e.exec5(i, &run_keys(&keys))
            }
        };
        assert_eq!(r, Err(err(VaultError::LoaderDenied)), "the vault as the new authority of a tag 7");
    }

    // ---------------- increment 16: section 6 re-measured on the final code ----------------

    /// Section 6 on the final code, at the worst case. A signed instruction costs base + APPROVE_PER_STEP per hash
    /// step of its one-time signature (approve_compute_units_follow_the_checksum), so each is measured at the steps
    /// its message happened to need and extended to wots::w16::MAX_VERIFY_STEPS. Finalize5 is measured on the
    /// 56-key, 12-instruction payload of execute_gross_measurement_cu_at_56_keys_12_steps.
    #[test]
    fn section_6_worst_cases_on_the_final_code() {
        let worst = |cu: u64, msg: &[u8]| cu + APPROVE_PER_STEP * (wots::w16::MAX_VERIFY_STEPS as u64 - wots::w16::verify_steps(msg) as u64);
        // Approve5
        let mut e = Env::v5(3, 2);
        e.propose5(KIND_EXEC, 1, &transfer_payload(&e, Pubkey::new_unique(), SOL)).unwrap();
        let m = e.msg6(1, 0);
        e.run(&e.approve5_msg(1, 0, &m)).unwrap();
        let approve = worst(e.cu, &m.bytes());
        // Veto5, at q
        let mut e = Env::v5_veto(3, 2, 2, 3_600);
        e.propose5_until(1, T0 + WEEK);
        e.now(T0 + 10);
        e.approve5(1, 0).unwrap();
        e.approve5(1, 1).unwrap();
        let m = e.veto_msg(1, 2);
        e.run(&e.veto5_msg(1, 2, &m)).unwrap();
        let veto = worst(e.cu, &m.bytes());
        // OpenConfig5 with a member recovery (a MEMBERS section with a fresh link)
        let mut e = Env::v5(3, 2);
        let mut rec = vec![3u8, SEC_MEMBERS, 0b100, 0b100];
        rec.extend(leaf(6, 0));
        rec.extend([SCHEME_WOTS_K256_W16, 0, 0]);
        let draft = e.draft(9, &rec);
        let m = e.open_msg(0, solana_nostd_sha256::hash(&rec), T0 + WEEK);
        e.run(&e.open5_ix(e.proposer, 0, draft, 9, &m)).unwrap();
        let open = worst(e.cu, &m.bytes());
        // Retire5 BURN, no witness
        let mut e = Env::v5(3, 2);
        let m = e.burn_msg(2);
        e.retire5(2, &m, false).unwrap();
        let retire = worst(e.cu, &m.bytes());
        // Finalize5 on the widest payload
        let mut e = Env::v5(3, 2);
        let mut keys = vec![(e.vault, 3u8), (system_program::id(), 0)];
        for _ in 0..54 {
            keys.push((Pubkey::new_unique(), 1));
        }
        let mut ixs: Vec<_> = (0..12u8).map(|i| (1u8, vec![0u8, 2 + i], sol_transfer(SOL / 10))).collect();
        ixs[0].1.extend(14u8..56);
        let pay = exec_payload_v5(&keys, &ixs, &[(0, 12 * SOL / 10)], &[(NATIVE_MINT, 12 * SOL / 10)]);
        e.run(&e.propose5_ix(KIND_EXEC, 1, T0 + WEEK, pay.len(), &pay, false)).unwrap();
        e.run(&e.finalize5_ix(1)).unwrap();
        let finalize = e.cu;
        println!("INC16 worst Approve5 {approve} · Veto5 {veto} · OpenConfig5 (recovery) {open} · Retire5 BURN {retire} · Finalize5 56 keys x 12 {finalize} ({} B payload)", pay.len());
        assert!(approve < 150_000 && veto < 150_000, "section 6 asks 150,000");
        assert!(open < 300_000 && retire < 300_000, "the site's SIGNED_CU");
        assert!(finalize < 200_000);
    }


    fn issuer_v6_setup() -> (Env, Pubkey, Pubkey) {
        let elf = std::fs::read(T22_FIXTURE).expect("Token-2022 fixture required");
        let mut e = Env::v5_allow(&[t22()], 0);
        e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
        e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
        let issuer = Pubkey::find_program_address(&[b"issuer", e.vault.as_ref()], &pid()).0;
        assert_eq!(issuer.to_bytes(), crate::instructions::execute::issuer_address(&e.vault.to_bytes()).0);
        let mint = confidential_mint(&mut e, true);
        let mut md = e.get(&mint).data().to_vec();
        md[4..36].copy_from_slice(issuer.as_ref());
        md[46] = 1; md[50..82].copy_from_slice(issuer.as_ref());
        md[170..202].copy_from_slice(issuer.as_ref());
        e.acc.insert(mint, owned(&md, &t22()));
        (e, mint, issuer)
    }

    #[test]
    fn issuer_v6_token_powers_and_supply_limits() {
        for limited in [false, true] {
            let (mut e, mint, issuer) = issuer_v6_setup();
            let (dest, holder) = (Pubkey::new_unique(), Pubkey::new_unique());
            e.acc.insert(dest, token_account_2022(&mint, &e.vault, 0, false));
            e.acc.insert(holder, token_account_2022(&mint, &Pubkey::new_unique(), 500, false));
            let keys = [(issuer, 2), (mint, 1), (t22(), 0), (dest, 1), (holder, 1)];
            let ixs = vec![
                (2, vec![4, 1, 0], [vec![8], 100u64.to_le_bytes().to_vec()].concat()),
                (2, vec![1, 3, 0], [vec![7], 100u64.to_le_bytes().to_vec()].concat()),
                (2, vec![4, 1, 0], vec![10]), // FreezeAccount
                (2, vec![4, 1, 0], vec![11]), // ThawAccount
                (2, vec![4, 1, 3, 0], checked_transfer(50)), // seize as permanent delegate
                (2, vec![4, 1, 0], vec![10]), // final frozen state
            ];
            let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[(1, if limited {99} else {100})], &[(mint.to_bytes(), 100)]));
            let before = e.get(&holder);
            let result = e.exec5(idx, &run_keys(&keys));
            if limited {
                assert_eq!(result, Err(err(VaultError::SpendLimitExceeded)));
                assert_eq!(e.get(&holder), before);
            } else {
                result.expect("human issuer token actions");
                assert_eq!(rd_u64(e.get(&mint).data(), 36), 500);
                assert_eq!(rd_u64(e.get(&dest).data(), 64), 150);
                assert_eq!((rd_u64(e.get(&holder).data(), 64), e.get(&holder).data()[108]), (350, 2));
                println!("issuer-v6 token powers six steps: {} CU", e.cu);
            }
        }
    }

    #[test]
    fn issuer_v6_migration_then_outside_mint_reference() {
        let (mut e, mint, issuer) = issuer_v6_setup();
        let mut md = e.get(&mint).data().to_vec();
        for off in [4, 50, 170] { md[off..off+32].copy_from_slice(e.vault.as_ref()); }
        e.acc.insert(mint, owned(&md, &t22()));
        let keys = [(e.vault, 2), (mint, 1), (t22(), 0)];
        let ixs = [0, 1, 8].map(|ty| (2, vec![1, 0], [vec![6, ty, 1], issuer.to_bytes().to_vec()].concat()));
        let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[], &[]));
        e.exec5(idx, &run_keys(&keys)).expect("ordinary vault-signed SetAuthority migration");
        println!("issuer-v6 migration three steps: {} CU", e.cu);
        for off in [4, 50, 170] { assert_eq!(&e.get(&mint).data()[off..off+32], issuer.as_ref()); }
        let dest = Pubkey::new_unique();
        e.acc.insert(dest, AccountSharedData::new(SOL, 0, &system_program::id()));
        for mint_flag in [0, 1] {
            let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0), (mint, mint_flag)];
            let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![0, 1, 3], sol_transfer(1))], &[(0, 1)], &[(NATIVE_MINT, 1)]));
            e.exec5(idx, &run_keys(&keys)).expect("outside program can name migrated confidential mint, read-only or writable");
            println!("issuer-v6 outside reference (mint flag {mint_flag}): {} CU", e.cu);
        }
    }

    #[test]
    fn issuer_v6_powers_cannot_return_to_vault() {
        for ty in [0, 1, 8] {
            let (mut e, mint, issuer) = issuer_v6_setup();
            let keys = [(issuer, 2), (mint, 1), (t22(), 0)];
            let set = [vec![6, ty, 1], e.vault.to_bytes().to_vec()].concat();
            let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![1, 0], set)], &[], &[]));
            assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::TokenAuthorityChanged)), "authority {ty}");
        }
    }

    #[test]
    fn issuer_v6_outside_signing_refused_at_finalize_and_runtime() {
        let (mut e, mint, issuer) = issuer_v6_setup();
        let dest = Pubkey::new_unique();
        let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0), (mint, 0), (issuer, 2)];
        let payload = exec_payload_v5(&keys, &[(2, vec![0, 1, 3, 4], sol_transfer(1))], &[(0, 1)], &[(NATIVE_MINT, 1)]);
        assert_eq!(e.finalized5(KIND_EXEC, &payload), Err(err(VaultError::ForbiddenSigner)));
        // Independently exercise execute revalidation using a previously approved proposal's buffer.
        let good_keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0), (mint, 0), (issuer, 0)];
        let good = exec_payload_v5(&good_keys, &[(2, vec![0, 1, 3, 4], sol_transfer(1))], &[(0, 1)], &[(NATIVE_MINT, 1)]);
        let idx = e.approved5(&good);
        let (_, buffer) = e.pdas(idx);
        let mut b = e.get(&buffer).data().to_vec();
        b[BUFFER_HEADER..].copy_from_slice(&payload);
        e.acc.insert(buffer, owned(&b, &pid()));
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::ForbiddenSigner)));
    }

    #[test]
    fn issuer_v6_agent_cannot_approve_or_execute() {
        let mut e = Env::v5_pay(scope_bytes());
        e.add_token();
        let issuer = Pubkey::find_program_address(&[b"issuer", e.vault.as_ref()], &pid()).0;
        let (mint, src) = (Pubkey::new_unique(), Pubkey::new_unique());
        let keys = [(e.vault, 2), (mint, 0), (src, 1), (issuer, 3), (token_program(), 0)];
        // An otherwise recognized PAYMENT, with an issuer signer on its destination key.
        let payload = exec_payload_v5(&keys, &[(4, vec![2, 1, 3, 0], checked_transfer(1))], &[(2, 1)], &[(mint.to_bytes(), 1)]);
        let idx = e.finalized5(KIND_EXEC, &payload).unwrap();
        assert_eq!(e.prop(idx)[P5_CLASS], 0);
        assert_eq!(e.approve5(idx, 3), Err(err(VaultError::AgentOutOfScope)));
        e.approve5(idx, 0).unwrap(); e.approve5(idx, 1).unwrap();
        // A stale PAYMENT classification must not enable issuer use, even with a full human quorum.
        let (proposal, _) = e.pdas(idx);
        let mut p = e.prop(idx); p[P5_CLASS] = CLASS_PAYMENT;
        e.acc.insert(proposal, owned(&p, &pid()));
        e.unlock(idx);
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::ForbiddenSigner)));
        // And a classification that counts an agent cannot supply the human issuer quorum.
        p[P_BITMAP] = (1 << 0) | (1 << 3);
        e.acc.insert(proposal, owned(&p, &pid()));
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::ForbiddenSigner)));
    }

    use solana_program_runtime::solana_sbpf::program::BuiltinFunctionDefinition;
    solana_program_runtime::declare_process_instruction!(IssuerV6Attack, 1, |ctx| {
        let ic = ctx.transaction_context.get_current_instruction_context()?;
        assert!(ic.is_instruction_account_signer(0)?); // malicious program really receives the vault signature
        let (vault, mint, holder, dest, token) = (
            *ic.get_key_of_instruction_account(0)?, *ic.get_key_of_instruction_account(1)?,
            *ic.get_key_of_instruction_account(2)?, *ic.get_key_of_instruction_account(3)?,
            *ic.get_key_of_instruction_account(4)?);
        let burn = ic.get_instruction_data()[0] == 1;
        let data = [vec![if burn {8} else {7}], 1u64.to_le_bytes().to_vec()].concat();
        let accounts = if burn { vec![AccountMeta::new(holder, false), AccountMeta::new(mint, false), AccountMeta::new_readonly(vault, true)] }
            else { vec![AccountMeta::new(mint, false), AccountMeta::new(dest, false), AccountMeta::new_readonly(vault, true)] };
        ctx.native_invoke_signed(Instruction {program_id: token, accounts, data}, &[])
    });

    #[test]
    fn issuer_v6_malicious_outside_cannot_mint_or_burn() {
        for burn in [false, true] {
            let (mut e, mint, _) = issuer_v6_setup();
            let attack = Pubkey::new_unique();
            // Test-only native attacker, real runtime CPI and real Token-2022. No fixture program rebuild.
            e.m.program_cache.add_builtin(mollusk_svm::program::Builtin { program_id: attack, name: "issuer-v6-attacker", register_fn: IssuerV6Attack::register });
            let (_, account) = mollusk_svm::program::create_keyed_account_for_builtin_program(&attack, "issuer-v6-attacker");
            e.acc.insert(attack, AccountSharedData::from(account));
            let mut cfg = e.cfg();
            let n = cfg[C_ALLOWLIST_COUNT] as usize;
            cfg[C_ALLOWLIST + n*32..C_ALLOWLIST + (n+1)*32].copy_from_slice(attack.as_ref());
            cfg[C_ALLOWLIST_COUNT] += 1;
            e.acc.insert(e.config, owned(&cfg, &pid()));
            let (holder, dest) = (Pubkey::new_unique(), Pubkey::new_unique());
            e.acc.insert(holder, token_account_2022(&mint, &Pubkey::new_unique(), 500, false));
            e.acc.insert(dest, token_account_2022(&mint, &e.vault, 0, false));
            let keys = [(e.vault, 2), (mint, 1), (holder, 1), (dest, 1), (t22(), 0), (attack, 0)];
            let idx = e.approved5(&exec_payload_v5(&keys, &[(5, vec![0, 1, 2, 3, 4], vec![burn as u8])], &[(1, 1)], &[(mint.to_bytes(), 1)]));
            let before = (e.get(&mint), e.get(&holder), e.get(&dest));
            assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(InstructionError::Custom(4)), "Token-2022 OwnerMismatch, burn {burn}");
            assert_eq!((e.get(&mint), e.get(&holder), e.get(&dest)), before);
        }
    }

    #[test]
    fn issuer_v6_legacy_human_execution() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[t22()]);
        let elf = std::fs::read(T22_FIXTURE).expect("Token-2022 fixture");
        e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
        e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
        let issuer = Pubkey::find_program_address(&[b"issuer", e.vault.as_ref()], &pid()).0;
        let (mint, dest) = (Pubkey::new_unique(), Pubkey::new_unique());
        let mut md = mint_2022_data(&[]); md[0] = 1; md[4..36].copy_from_slice(issuer.as_ref());
        e.acc.insert(mint, owned(&md, &t22()));
        e.acc.insert(dest, token_account_2022(&mint, &e.vault, 0, false));
        let keys = [(issuer, 2), (mint, 1), (dest, 1), (t22(), 0)];
        let payload = exec_payload_v3(&keys, &[(3, vec![1, 2, 0], [vec![7], 1u64.to_le_bytes().to_vec()].concat())], &[], &[], &[(1, 1)]);
        e.propose(ix::PROPOSE_EXEC, 1, &payload).unwrap();
        e.approve(1, 0).unwrap(); e.approve(1, 1).unwrap();
        e.run(&e.execute_ix(1, &run_keys(&keys))).expect("legacy human quorum issuer signing");
        assert_eq!(rd_u64(e.get(&dest).data(), 64), 1);
        println!("issuer-v6 legacy mint: {} CU", e.cu);
    }

    #[test]
    fn issuer_v6_cu_control_vault_token_steps() {
        let (mut e, mint, _) = issuer_v6_setup();
        // Optional baseline binary is loaded before proposing, approving and executing this unchanged legacy scenario.
        if let Ok(path) = std::env::var("ISSUER_BASELINE_ELF") {
            let elf = std::fs::read(path).unwrap();
            e.m.add_program_with_loader_and_elf(&pid(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
        }
        let mut md = e.get(&mint).data().to_vec();
        for off in [4, 50, 170] { md[off..off+32].copy_from_slice(e.vault.as_ref()); }
        e.acc.insert(mint, owned(&md, &t22()));
        let (dest, holder) = (Pubkey::new_unique(), Pubkey::new_unique());
        e.acc.insert(dest, token_account_2022(&mint, &e.vault, 0, false));
        e.acc.insert(holder, token_account_2022(&mint, &Pubkey::new_unique(), 500, false));
        let keys = [(e.vault, 2), (mint, 1), (t22(), 0), (dest, 1), (holder, 1)];
        let ixs = vec![
            (2, vec![4, 1, 0], [vec![8], 100u64.to_le_bytes().to_vec()].concat()),
            (2, vec![1, 3, 0], [vec![7], 100u64.to_le_bytes().to_vec()].concat()),
            (2, vec![4, 1, 0], vec![10]), (2, vec![4, 1, 0], vec![11]),
            (2, vec![4, 1, 3, 0], checked_transfer(50)), (2, vec![4, 1, 0], vec![10]),
        ];
        let idx = e.approved5(&exec_payload_v5(&keys, &ixs, &[(1, 100)], &[(mint.to_bytes(), 100)]));
        e.exec5(idx, &run_keys(&keys)).expect("vault control six separate token steps");
        println!("issuer-v6 vault control six steps: {} CU", e.cu);
    }

    // ---------------- s2-03 (owner 2026-11-25): issuer powers move to another vault's issuer signer, and back ----------------

    /// Which vault an Env is acting as (several v5 vaults of the same device in one Env).
    #[derive(Clone, Copy)]
    struct VaultIds { id: [u8; 32], salt: [u8; 32], config: Pubkey, vault: Pubkey }
    impl Env {
        fn ids(&self) -> VaultIds {
            VaultIds { id: self.id, salt: self.salt, config: self.config, vault: self.vault }
        }
        fn use_vault(&mut self, v: &VaultIds) {
            (self.id, self.salt, self.config, self.vault) = (v.id, v.salt, v.config, v.vault);
        }
        /// Another 2-of-3 humans-only v5 vault of the same device (Token-2022 allowed), made with `salt`. The Env stays
        /// on the vault it was on.
        fn add_vault5(&mut self, salt: [u8; 32]) -> VaultIds {
            let a = self.ids();
            let id = vault_id(&self.proposer, &salt);
            let (config, _) = Pubkey::find_program_address(&[&id], &pid());
            let (vault, _) = Pubkey::find_program_address(&[config.as_ref(), b"vault"], &pid());
            self.use_vault(&VaultIds { id, salt, config, vault });
            self.make5(&[t22()], 0);
            let b = self.ids();
            self.use_vault(&a);
            b
        }
    }
    fn issuer_of(vault: &Pubkey) -> Pubkey {
        Pubkey::find_program_address(&[b"issuer", vault.as_ref()], &pid()).0
    }
    /// The mint authority, freeze authority and permanent delegate of `mint` (offsets 4, 50, 170).
    fn powers(e: &Env, mint: &Pubkey) -> [Pubkey; 3] {
        let d = e.get(mint).data().to_vec();
        [4, 50, 170].map(|o| Pubkey::new_from_array(*key_at(&d, o)))
    }
    /// Three SetAuthority steps (mint, freeze, permanent delegate) signed by `from`, naming `proof` (another vault's
    /// config, or whatever a test passes in its place) as a read-only extra account of the first step.
    fn move_payload(from: &Pubkey, mint: &Pubkey, to: &Pubkey, proof: Option<Pubkey>) -> (Vec<(Pubkey, u8)>, Vec<u8>) {
        let mut keys = vec![(*from, 2), (*mint, 1), (t22(), 0)];
        let mut first = vec![1u8, 0];
        if let Some(p) = proof {
            keys.push((p, 0));
            first.push(3);
        }
        let ixs: Vec<_> = [0u8, 1, 8].iter().enumerate()
            .map(|(i, ty)| (2u8, if i == 0 { first.clone() } else { vec![1, 0] }, set_authority(*ty, Some(to))))
            .collect();
        let payload = exec_payload_v5(&keys, &ixs, &[], &[]);
        (keys, payload)
    }

    /// The powers go from vault A's issuer signer to vault B's (named by B's config), B can use them (it mints), they
    /// come back to A, and go on to a fresh vault C. Token-2022's SetAuthority needs no signature of the new authority.
    #[test]
    fn issuer_v6_powers_move_to_another_vault_and_back() {
        let (mut e, mint, ia) = issuer_v6_setup();
        let a = e.ids();
        let b = e.add_vault5([8; 32]);
        let ib = issuer_of(&b.vault);
        let (keys, payload) = move_payload(&ia, &mint, &ib, Some(b.config));
        let idx = e.approved5(&payload);
        e.exec5(idx, &run_keys(&keys)).expect("A's issuer powers to B's issuer signer");
        println!("issuer-v6 move A -> B (three SetAuthority): {} CU", e.cu);
        assert_eq!(powers(&e, &mint), [ib; 3]);
        // B can use them.
        let dest = Pubkey::new_unique();
        e.acc.insert(dest, token_account_2022(&mint, &b.vault, 0, false));
        let mint_keys = |who: Pubkey| [(who, 2), (mint, 1), (dest, 1), (t22(), 0)];
        let mint_ix = (3u8, vec![1u8, 2, 0], [vec![7u8], 5u64.to_le_bytes().to_vec()].concat());
        e.use_vault(&b);
        let idx = e.approved5(&exec_payload_v5(&mint_keys(ib), &[mint_ix.clone()], &[(1, 5)], &[(mint.to_bytes(), 5)]));
        e.exec5(idx, &run_keys(&mint_keys(ib))).expect("B mints with the moved power");
        assert_eq!(rd_u64(e.get(&dest).data(), 64), 5);
        // Back to A, by B's members.
        let (keys, payload) = move_payload(&ib, &mint, &ia, Some(a.config));
        let idx = e.approved5(&payload);
        e.exec5(idx, &run_keys(&keys)).expect("B's issuer powers back to A");
        println!("issuer-v6 move B -> A (three SetAuthority): {} CU", e.cu);
        assert_eq!(powers(&e, &mint), [ia; 3]);
        // And on to a fresh vault C, by A's members.
        e.use_vault(&a);
        let c = e.add_vault5([9; 32]);
        let ic = issuer_of(&c.vault);
        let (keys, payload) = move_payload(&ia, &mint, &ic, Some(c.config));
        let idx = e.approved5(&payload);
        e.exec5(idx, &run_keys(&keys)).expect("A's issuer powers on to C");
        assert_eq!(powers(&e, &mint), [ic; 3]);
        // A cannot use them any more (Token-2022 OwnerMismatch, 4).
        let idx = e.approved5(&exec_payload_v5(&mint_keys(ia), &[mint_ix], &[(1, 5)], &[(mint.to_bytes(), 5)]));
        assert_eq!(e.exec5(idx, &run_keys(&mint_keys(ia))), Err(InstructionError::Custom(4)), "A no longer mints");
    }

    /// Never to anything but a vault's issuer signer proven by that vault's config: not a plain key, not B's vault
    /// address, not B's issuer without B's config, not with a copy of B's config this program does not own, nor with an
    /// account this program owns that is not a config (wrong type, wrong size), nor with a config whose address or vault
    /// is not the program address its stored id and bumps give.
    #[test]
    fn issuer_v6_powers_never_move_to_a_non_vault_address() {
        for case in 0..9 {
            let (mut e, mint, ia) = issuer_v6_setup();
            let b = e.add_vault5([8; 32]);
            let ib = issuer_of(&b.vault);
            let fake = Pubkey::new_unique();
            let mut cfg = e.get(&b.config).data().to_vec();
            let (to, proof) = match case {
                0 => (Pubkey::new_unique(), Some(b.config)),
                1 => (b.vault, Some(b.config)),
                2 => (ib, None),
                3 => { e.acc.insert(fake, owned(&cfg, &system_program::id())); (ib, Some(fake)) }
                4 => { cfg[C_TYPE] = TYPE_PROPOSAL; e.acc.insert(fake, owned(&cfg, &pid())); (ib, Some(fake)) }
                5 => { cfg.truncate(2000); e.acc.insert(fake, owned(&cfg, &pid())); (ib, Some(fake)) }
                // reviewer review of 93ff453 (defence in depth): a program-owned copy of B's config at another address (not
                // the PDA of the id it stores), and B's own config naming a vault that is not its vault PDA.
                6 => { e.acc.insert(fake, owned(&cfg, &pid())); (ib, Some(fake)) }
                7 => {
                    let x = Pubkey::new_unique();
                    cfg[C_VAULT..C_VAULT + 32].copy_from_slice(x.as_ref());
                    e.acc.insert(b.config, owned(&cfg, &pid()));
                    (issuer_of(&x), Some(b.config))
                }
                // B's own config (its vault still its vault PDA) storing an id it is not the PDA of.
                _ => {
                    cfg[C_MULTISIG_ID] ^= 1;
                    e.acc.insert(b.config, owned(&cfg, &pid()));
                    (ib, Some(b.config))
                }
            };
            let before = e.get(&mint);
            let (keys, payload) = move_payload(&ia, &mint, &to, proof);
            let idx = e.approved5(&payload);
            assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::TokenAuthorityChanged)), "case {case}");
            assert_eq!(e.get(&mint), before, "case {case}: nothing moved");
        }
    }

    /// Only a full human quorum of a class-zero execution moves powers out. Issuer-held powers: the issuer does not sign
    /// otherwise (ForbiddenSigner, 30). Then the class and the human count, each on its own (see the loop).
    #[test]
    fn issuer_v6_move_needs_a_full_human_class_zero_quorum() {
        // Issuer-held, stale class 1.
        {
            let (mut e, mint, ia) = issuer_v6_setup();
            let b = e.add_vault5([8; 32]);
            let (keys, payload) = move_payload(&ia, &mint, &issuer_of(&b.vault), Some(b.config));
            let idx = e.approved5(&payload);
            let (proposal, _) = e.pdas(idx);
            let mut p = e.prop(idx);
            p[P5_CLASS] = CLASS_PAYMENT;
            e.acc.insert(proposal, owned(&p, &pid()));
            assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::ForbiddenSigner)));
        }
        // Real SPL Token, a vault with an agent (seat 3), the power held by the vault or by its issuer. how 0: class zero,
        // full human quorum: moves. how 1: full human quorum, class PAYMENT: refused (vault-held 45; the issuer does not
        // sign, 30). how 2: class zero, one human and the agent (reviewer review of 93ff453: kept apart from the class, so a
        // regression counting an agent as human is seen): BelowThreshold (39) from the execution quorum count.
        for by_issuer in [false, true] {
            for how in 0..3 {
                let mut e = Env::v5_pay(scope_bytes());
                e.add_token();
                let b = e.add_vault5([8; 32]);
                let ib = issuer_of(&b.vault);
                let holder = if by_issuer { issuer_of(&e.vault) } else { e.vault };
                let mint = Pubkey::new_unique();
                let mut md = vec![0u8; 82];
                md[0] = 1;
                md[4..36].copy_from_slice(holder.as_ref());
                md[44] = 6;
                md[45] = 1;
                let mut ma = AccountSharedData::new(SOL, 82, &token_program());
                ma.set_data_from_slice(&md);
                e.acc.insert(mint, ma);
                let keys = [(holder, 2), (mint, 1), (token_program(), 0), (b.config, 0)];
                let payload = exec_payload_v5(&keys, &[(2, vec![1, 0, 3], set_authority(0, Some(&ib)))], &[], &[]);
                let idx = e.approved5(&payload);
                let (proposal, _) = e.pdas(idx);
                let mut p = e.prop(idx);
                assert_eq!((p[P5_CLASS], p[P_BITMAP].count_ones(), e.cfg()[C_THRESHOLD]), (0, 2, 2));
                if how == 1 {
                    p[P5_CLASS] = CLASS_PAYMENT;
                }
                if how == 2 {
                    p[P_BITMAP] = (1 << 0) | (1 << 3); // one human and the agent, class zero
                }
                e.acc.insert(proposal, owned(&p, &pid()));
                let r = e.exec5(idx, &run_keys(&keys));
                let want = match (how, by_issuer) {
                    (0, _) => Ok(()),
                    (1, false) => Err(err(VaultError::TokenAuthorityChanged)),
                    (1, true) => Err(err(VaultError::ForbiddenSigner)),
                    _ => Err(err(VaultError::BelowThreshold)),
                };
                assert_eq!(r, want, "how {how}, by issuer {by_issuer}");
                if how == 0 && !by_issuer {
                    println!("issuer-v6 move vault-held SPL mint authority to B: {} CU", e.cu);
                }
                if how == 0 && by_issuer {
                    println!("issuer-v6 move issuer-held SPL mint authority to B: {} CU", e.cu);
                }
                let now = if how == 0 { ib } else { holder };
                assert_eq!(key_at(e.get(&mint).data(), 4), &now.to_bytes(), "how {how}, by issuer {by_issuer}");
            }
        }
    }

    /// Round 3 (owner 2026-11-25: "We want them to be able to give up freeze authority or mint authority if they want to,
    /// but they do not have to"). Renouncing (SetAuthority to None) the SPL mint or freeze authority, held by the vault or
    /// by its issuer signer. Every real renounce proposal is class zero (recognize: SetAuthority is not on the payment
    /// list). how 0: full human quorum, class zero: renounced. how 2: one human + the agent, class zero: BelowThreshold
    /// (39), the same code as the move test. how 1 / 3: the stored class forced to PAYMENT (full humans / one human + the
    /// agent), a state Finalize never writes for this payload: issuer-held is refused (ForbiddenSigner, 30, the issuer
    /// does not sign); vault-held is refused with TokenAuthorityChanged (45), independently of stored classification.
    #[test]
    fn issuer_v6_renounce_mint_or_freeze_quorum_gate() {
        for kind in [0u8, 1] {
            let at = if kind == 0 { 0 } else { 46 };
            for by_issuer in [false, true] {
                for how in 0..4 {
                    let mut e = Env::v5_pay(scope_bytes());
                    e.add_token();
                    let holder = if by_issuer { issuer_of(&e.vault) } else { e.vault };
                    let mint = Pubkey::new_unique();
                    let mut md = vec![0u8; 82];
                    md[0] = 1;
                    md[4..36].copy_from_slice(holder.as_ref());
                    md[44] = 6;
                    md[45] = 1;
                    md[46] = 1;
                    md[50..82].copy_from_slice(holder.as_ref());
                    let mut ma = AccountSharedData::new(SOL, 82, &token_program());
                    ma.set_data_from_slice(&md);
                    e.acc.insert(mint, ma);
                    let keys = [(holder, 2), (mint, 1), (token_program(), 0)];
                    let payload = exec_payload_v5(&keys, &[(2, vec![1, 0], set_authority(kind, None))], &[], &[]);
                    let idx = e.approved5(&payload);
                    let (proposal, _) = e.pdas(idx);
                    let mut p = e.prop(idx);
                    assert_eq!((p[P5_CLASS], p[P_BITMAP].count_ones(), e.cfg()[C_THRESHOLD]), (0, 2, 2), "a renounce is class zero");
                    if how & 1 == 1 {
                        p[P5_CLASS] = CLASS_PAYMENT;
                    }
                    if how & 2 == 2 {
                        p[P_BITMAP] = (1 << 0) | (1 << 3); // one human and the agent
                    }
                    e.acc.insert(proposal, owned(&p, &pid()));
                    let cfg_before = e.cfg();
                    let r = e.exec5(idx, &run_keys(&keys));
                    let ctx = format!("kind {kind}, by issuer {by_issuer}, how {how}");
                    let want = match (how, by_issuer) {
                        (0, _) => Ok(()),
                        (1 | 3, false) => Err(err(VaultError::TokenAuthorityChanged)),
                        (2, _) => Err(err(VaultError::BelowThreshold)),
                        _ => Err(err(VaultError::ForbiddenSigner)),
                    };
                    assert_eq!(r, want, "{ctx}");
                    if r.is_ok() {
                        assert_eq!(rd_u32(e.get(&mint).data(), at), 0, "{ctx}: renounced");
                        let mut rest = md.clone();
                        rest[at..at + 4].fill(0); // SPL Token clears the COption tag only
                        assert_eq!(e.get(&mint).data(), &rest[..], "{ctx}: only that power changed");
                        if how == 0 {
                            println!("issuer-v6 renounce {} ({}-held): {} CU", ["mint", "freeze"][kind as usize], if by_issuer { "issuer" } else { "vault" }, e.cu);
                        }
                    } else {
                        assert_eq!(e.get(&mint).data(), &md[..], "{ctx}: mint unchanged");
                        assert_eq!(e.cfg(), cfg_before, "{ctx}: config unchanged");
                    }
                }
            }
        }
    }

    // ---------------- s2-07: a seat at the end of its keys ----------------

    /// A seat made with 128 one-time keys (the client's CARD_EPOCHS) burns 127 of them (Retire5), signs a real approval
    /// with its 128th, the last, and then can sign nothing: every attempt is refused with BadSignature (8), cleanly, and
    /// leaves the config and the proposal byte for byte as they were. The two other seats still carry a quorum: they pay,
    /// and they move the issuer powers out to another vault.
    #[test]
    fn a_seat_signs_with_its_128th_key_then_is_refused_and_the_others_still_act() {
        const KEYS: u32 = 128;
        let mut links = vec![[0u8; 32]; KEYS as usize + 1];
        links[KEYS as usize] = solana_nostd_sha256::hash(b"pq-v4:last stand-in"); // what the client ends a chain on
        for k in (0..KEYS as usize).rev() {
            links[k] = solana_nostd_sha256::hash(&[wots::w16::pubkey_leaf(&master(0, k as u32)), links[k + 1]].concat());
        }
        let elf = std::fs::read(T22_FIXTURE).expect("Token-2022 fixture required");
        let mut e = Env::new();
        let mut pol = Pol::humans(&e, 3, 2, 0);
        pol.proposers[0].2 = 255;
        pol.allow.push(t22().to_bytes());
        pol.allow.sort();
        pol.seats[0].1 = links[0];
        e.create5(&pol.bytes()).expect("create5");
        e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
        e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
        let ia = issuer_of(&e.vault);
        let mint = confidential_mint(&mut e, true);
        let mut md = e.get(&mint).data().to_vec();
        md[4..36].copy_from_slice(ia.as_ref());
        md[46] = 1; md[50..82].copy_from_slice(ia.as_ref());
        md[170..202].copy_from_slice(ia.as_ref());
        e.acc.insert(mint, owned(&md, &t22()));
        let b = e.add_vault5([8; 32]);

        for k in 0..KEYS - 1 {
            let mut m = e.burn_msg(0);
            m.next = links[k as usize + 1];
            e.retire5(0, &m, false).unwrap_or_else(|x| panic!("retire key {k}: {x:?}"));
        }
        assert_eq!((rd_u32(&e.cfg(), C_SLOT_EPOCH), key_at(&e.cfg(), C_LEAVES)), (KEYS - 1, &links[KEYS as usize - 1]), "on its last key");
        // The last key signs a real approval; the seat then carries the end value.
        let dest = Pubkey::new_unique();
        let idx = rd_u64(&e.cfg(), C_LAST_NONCE) + 1;
        e.propose5(KIND_EXEC, idx, &transfer_payload5(&e, dest, SOL)).unwrap();
        let mut m = e.msg6(idx, 0);
        m.next = links[KEYS as usize];
        let ix = e.approve5_msg(idx, 0, &m);
        e.run(&ix).expect("the 128th key counts like any other");
        assert_eq!((rd_u32(&e.cfg(), C_SLOT_EPOCH), key_at(&e.cfg(), C_LEAVES)), (KEYS, &links[KEYS as usize]), "used up");
        e.approve5(idx, 1).unwrap();
        e.exec5(idx, &transfer_keys(&e, dest)).expect("that payment executes");
        // One past: a 129th key, the 128th again, a retire, an approval naming a zero next link. All refused, nothing changes.
        let idx = rd_u64(&e.cfg(), C_LAST_NONCE) + 1;
        e.propose5(KIND_EXEC, idx, &transfer_payload5(&e, dest, SOL)).unwrap();
        let (cfg0, p0) = (e.cfg(), e.prop(idx));
        let mut m = e.msg6(idx, 0);
        for (key, next) in [(master(0, KEYS), [0x42; 32]), (master(0, KEYS - 1), links[KEYS as usize]), (master(0, KEYS), [0; 32])] {
            m.next = next;
            let ix = e.approve5_raw(idx, 0, &next, &wots::w16::sign(&key, &m.bytes()));
            assert_eq!(e.run(&ix), Err(err(VaultError::BadSignature)));
        }
        let mut burn = e.burn_msg(0);
        burn.next = [0x42; 32];
        assert_eq!(e.retire5(0, &burn, false), Err(err(VaultError::BadSignature)), "retire past the end");
        assert_eq!((e.cfg(), e.prop(idx)), (cfg0, p0), "no state changed");
        // The other seats: pay, then move the issuer powers out to vault B.
        e.approve5(idx, 1).unwrap();
        e.approve5(idx, 2).unwrap();
        e.exec5(idx, &transfer_keys(&e, dest)).expect("seats 2 and 3 still pay");
        let ib = issuer_of(&b.vault);
        let (keys, payload) = move_payload(&ia, &mint, &ib, Some(b.config));
        let idx = rd_u64(&e.cfg(), C_LAST_NONCE) + 1;
        e.propose5(KIND_EXEC, idx, &payload).unwrap();
        assert_eq!(e.approve5(idx, 0), Err(err(VaultError::BadSignature)), "the spent seat cannot help");
        e.approve5(idx, 1).unwrap();
        e.approve5(idx, 2).unwrap();
        e.unlock(idx);
        e.exec5(idx, &run_keys(&keys)).expect("seats 2 and 3 move the issuer powers out");
        assert_eq!(powers(&e, &mint), [ib; 3]);
    }

    /// Burn every one-time key `seat` has left (Retire5), so it carries the end value nobody can open.
    fn exhaust(e: &mut Env, seat: usize) {
        while rd_u32(&e.cfg(), C_SLOT_EPOCH + 4 * seat) < CHAIN {
            let m = e.burn_msg(seat);
            e.retire5(seat, &m, false).expect("retire");
        }
        assert_eq!(key_at(&e.cfg(), C_LEAVES + 32 * seat), &leaf(seat, CHAIN), "seat {seat} used up");
        let m = e.burn_msg(seat);
        assert_eq!(e.retire5(seat, &m, false), Err(err(VaultError::BadSignature)), "seat {seat} has no key left");
    }
    /// The settings change that seats `seat` anew with a fresh chain (member 6's: link leaf(6, 0)).
    fn renewal(seat: usize) -> Vec<u8> {
        let mut rec = vec![3u8, SEC_MEMBERS, 1 << seat, 1 << seat];
        rec.extend(leaf(6, 0));
        rec.extend([SCHEME_WOTS_K256_W16, 0, 0]);
        rec
    }

    /// reviewer review of 93ff453: an exhausted seat is given a fresh chain by the ordinary settings change, which the other
    /// members open and approve; the seat then approves with its new chain, and that approval carries an execution.
    #[test]
    fn an_exhausted_seat_is_renewed_by_the_others_and_signs_with_its_new_chain() {
        let mut e = Env::v5(3, 2);
        exhaust(&mut e, 0);
        assert_eq!(e.open5(0, &renewal(0)), Err(err(VaultError::BadSignature)), "the spent seat cannot open its own renewal");
        let idx = e.open5(1, &renewal(0)).expect("seat 1 opens the renewal");
        e.approve5(idx, 2).unwrap();
        e.unlock(idx);
        e.exec_config5(idx).expect("the renewal executes");
        let c = e.cfg();
        assert_eq!((key_at(&c, C_LEAVES), rd_u32(&c, C_SLOT_EPOCH)), (&leaf(6, 0), CHAIN + 1), "fresh chain, seat epoch moved");
        // A payment: the renewed seat approves with key 0 of its new chain, seat 1 approves, it executes.
        let dest = Pubkey::new_unique();
        let idx = rd_u64(&e.cfg(), C_LAST_NONCE) + 1;
        e.propose5(KIND_EXEC, idx, &transfer_payload5(&e, dest, SOL)).unwrap();
        let mut m = e.msg6(idx, 0);
        m.next = leaf(6, 1);
        let old = e.approve5_raw(idx, 0, &m.next, &wots::w16::sign(&master(0, CHAIN), &m.bytes()));
        assert_eq!(e.run(&old), Err(err(VaultError::BadSignature)), "not with the old chain");
        let ix = e.approve5_raw(idx, 0, &m.next, &wots::w16::sign(&master(6, 0), &m.bytes()));
        e.run(&ix).expect("the renewed seat approves with its new chain");
        assert_eq!((key_at(&e.cfg(), C_LEAVES), rd_u32(&e.cfg(), C_SLOT_EPOCH)), (&leaf(6, 1), CHAIN + 2));
        assert_eq!(e.prop(idx)[P_BITMAP], 1, "its approval is recorded");
        e.approve5(idx, 1).unwrap();
        let before = e.lamports(&dest);
        e.exec5(idx, &transfer_keys(&e, dest)).expect("the renewed seat's approval carries the payment");
        assert_eq!(e.lamports(&dest), before + SOL);
    }

    /// reviewer review of 93ff453: why the client warns at 10 keys left. In a 2-of-3 vault with two exhausted seats the one
    /// seat left can approve alone, and that is never a quorum: neither a payment nor the renewal that would give the
    /// spent seats new keys executes (BelowThreshold, 39), and the spent seats can neither approve nor open (37). Nothing
    /// in the program gets past this: the vault is frozen for good.
    #[test]
    fn two_exhausted_seats_of_a_2_of_3_vault_leave_no_quorum_for_a_payment_or_a_renewal() {
        let mut e = Env::v5(3, 2);
        exhaust(&mut e, 0);
        exhaust(&mut e, 1);
        let dest = Pubkey::new_unique();
        let idx = rd_u64(&e.cfg(), C_LAST_NONCE) + 1;
        e.propose5(KIND_EXEC, idx, &transfer_payload5(&e, dest, SOL)).unwrap();
        e.approve5(idx, 2).unwrap();
        for s in [0, 1] {
            assert_eq!(e.approve5(idx, s), Err(err(VaultError::BadSignature)), "spent seat {s} approves");
        }
        assert_eq!(e.exec5(idx, &transfer_keys(&e, dest)), Err(err(VaultError::BelowThreshold)), "payment");
        for s in [0, 1] {
            assert_eq!(e.open5(s, &renewal(s)), Err(err(VaultError::BadSignature)), "spent seat {s} opens a renewal");
        }
        let lane = e.open5(2, &renewal(0)).expect("the live seat opens a renewal");
        for s in [0, 1] {
            assert_eq!(e.approve5(lane, s), Err(err(VaultError::BadSignature)), "spent seat {s} approves the renewal");
        }
        let before = e.cfg();
        assert_eq!(e.exec_config5(lane), Err(err(VaultError::BelowThreshold)), "renewal");
        assert_eq!(e.cfg(), before, "nothing changed");
    }

    /// A v4 (legacy ExecuteExec) vault moves its issuer's mint authority to a v5 vault's issuer signer too, and not to
    /// a plain key.
    #[test]
    fn issuer_v6_legacy_vault_moves_powers_to_another_vault() {
        for to_vault in [true, false] {
            let mut e = Env::new();
            e.create(2, 3, 0, &[t22()]);
            let elf = std::fs::read(T22_FIXTURE).expect("Token-2022 fixture");
            e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
            e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
            let ia = issuer_of(&e.vault);
            let b = e.add_vault5([8; 32]);
            let to = if to_vault { issuer_of(&b.vault) } else { Pubkey::new_unique() };
            let mint = Pubkey::new_unique();
            let mut md = mint_2022_data(&[]); md[0] = 1; md[4..36].copy_from_slice(ia.as_ref());
            e.acc.insert(mint, owned(&md, &t22()));
            let keys = [(ia, 2), (mint, 1), (t22(), 0), (b.config, 0)];
            let payload = exec_payload_v3(&keys, &[(2, vec![1, 0, 3], set_authority(0, Some(&to)))], &[], &[], &[]);
            e.propose(ix::PROPOSE_EXEC, 1, &payload).unwrap();
            e.approve(1, 0).unwrap(); e.approve(1, 1).unwrap();
            let r = e.run(&e.execute_ix(1, &run_keys(&keys)));
            if to_vault {
                r.expect("legacy issuer mint authority to B's issuer signer");
                println!("issuer-v6 legacy move to B: {} CU", e.cu);
                assert_eq!(key_at(e.get(&mint).data(), 4), &to.to_bytes());
            } else {
                assert_eq!(r, Err(err(VaultError::TokenAuthorityChanged)));
                assert_eq!(key_at(e.get(&mint).data(), 4), &ia.to_bytes());
            }
        }
    }
    // Round 4: all cases execute the real local Token-2022 ELF.
    fn v6_new_peer_authority(kind: &str) {
        for to_vault in [true, false] {
        let (mut e, _, _) = issuer_v6_setup();
        let b = e.add_vault5([8; 32]);
        let ib = issuer_of(&b.vault);
        let mint = Pubkey::new_unique();
        let size = if kind == "fee" {108} else if kind == "hook" {64} else {32};
        e.acc.insert(mint, owned(&vec![0; 170 + size], &t22()));
        let dest = Pubkey::new_unique();
        let mut td = token_account_2022(&mint, &if to_vault {e.vault} else {Pubkey::new_unique()}, 0, false).data().to_vec();
        if kind == "fee" || kind == "hook" {
            let (ty, len) = if kind == "fee" {(2u16, 8u16)} else {(15, 1)};
            td.push(2); td.extend(ty.to_le_bytes()); td.extend(len.to_le_bytes()); td.resize(td.len() + len as usize, 0);
        }
        e.acc.insert(dest, owned(&td, &t22()));
        let keys = [(e.vault, 2), (mint, 1), (t22(), 0), (b.config, 0), (dest, 1)];
        let extension = match kind {
            "fee" => [vec![26, 0, 1], e.vault.to_bytes().to_vec(), vec![1], ib.to_bytes().to_vec(), 0u16.to_le_bytes().to_vec(), 0u64.to_le_bytes().to_vec()].concat(),
            "hook" => [vec![36, 0], ib.to_bytes().to_vec(), vec![0; 32]].concat(),
            _ => [vec![35], if kind == "delegate" {ib} else {e.vault}.to_bytes().to_vec()].concat(),
        };
        let freeze = if kind == "freeze" {[vec![1], ib.to_bytes().to_vec()].concat()} else {vec![0]};
        let steps = [
            (2, vec![1, 3], extension),
            (2, vec![1], [vec![20, 6], e.vault.to_bytes().to_vec(), freeze].concat()),
            (2, vec![1, 4, 0], [vec![7], 5u64.to_le_bytes().to_vec()].concat()),
        ];
        let idx = e.approved5(&exec_payload_v5(&keys, &steps, &[], &[(mint.to_bytes(), 5)]));
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::TokenAuthorityChanged)), "new {kind} for peer, to vault {to_vault}");
        assert_eq!(rd_u64(e.get(&dest).data(), 64), 0);
        }
    }
    #[test] fn issuer_v6_new_peer_delegate_refused() { v6_new_peer_authority("delegate"); }
    #[test] fn issuer_v6_new_peer_freeze_refused() { v6_new_peer_authority("freeze"); }
    #[test] fn issuer_v6_new_peer_fee_refused() { v6_new_peer_authority("fee"); }
    #[test] fn issuer_v6_new_peer_hook_refused() { v6_new_peer_authority("hook"); }

    fn v6_peer_balance_guard(kind: u8) {
        for by_issuer in [false, true] {
            // T18 (r5 R2): the last case is a balance in a token account owned by A's issuer PDA, not the vault.
            for (balance, writable, confidential, issuer_owned) in [(0, false, false, false), (7, false, false, false), (7, true, false, false), (0, false, true, false), (7, false, false, true)] {
                let (mut e, mint, _) = issuer_v6_setup();
                let holder = if by_issuer {issuer_of(&e.vault)} else {e.vault};
                let b = e.add_vault5([8; 32]);
                let ib = issuer_of(&b.vault);
                // Mint authority is external, so this test isolates the handoff rule.
                let extension = match kind { 4 => (1, fee_config_ext(&holder)), 10 => (14, [holder.to_bytes().to_vec(), vec![0;32]].concat()), 16 => (26, [holder.to_bytes().to_vec(), vec![0]].concat()), _ => (12, holder.to_bytes().to_vec()) };
                let mut md = mint_2022_data(&[extension]);
                md[46] = 1; md[50..82].copy_from_slice(holder.as_ref());
                e.acc.insert(mint, owned(&md, &t22()));
                let account = Pubkey::new_unique();
                let mut td = token_account_2022(&mint, &if issuer_owned {issuer_of(&e.vault)} else {e.vault}, balance, false).data().to_vec();
                if confidential {
                    td.push(2); td.extend(5u16.to_le_bytes()); td.extend(295u16.to_le_bytes()); td.extend(vec![1; 295]);
                }
                e.acc.insert(account, owned(&td, &t22()));
                let keys = [(holder, 2), (mint, 1), (t22(), 0), (b.config, 0), (account, u8::from(writable))];
                let limits = if writable {vec![(4, balance)]} else {vec![]};
                let payload = exec_payload_v5(&keys, &[(2, vec![1, 0, 3, 4], set_authority(kind, Some(&ib)))], &limits, &[(mint.to_bytes(), balance)]);
                let idx = e.approved5(&payload);
                let before = e.get(&mint);
                let want = if balance == 0 && !confidential {Ok(())} else {Err(err(VaultError::TokenAuthorityChanged))};
                assert_eq!(e.exec5(idx, &run_keys(&keys)), want, "kind {kind}, issuer {by_issuer}, balance {balance}, writable {writable}, confidential {confidential}, issuer-owned {issuer_owned}");
                if balance != 0 || confidential { assert_eq!(e.get(&mint), before); }
            }
        }
    }
    #[test] fn issuer_v6_peer_freeze_cannot_control_existing_balances() { v6_peer_balance_guard(1); }
    #[test] fn issuer_v6_peer_delegate_cannot_control_existing_balances() { v6_peer_balance_guard(8); }
    #[test] fn issuer_v6_peer_hook_cannot_control_existing_balances() { v6_peer_balance_guard(10); }
    #[test] fn issuer_v6_peer_pause_cannot_control_existing_balances() { v6_peer_balance_guard(16); }
    /// T18 (reviewer): the transfer-fee config authority (EXT_AUTHS[0], SetAuthority kind 4) handed to a peer with a
    /// committed nonzero or confidential vault balance is refused with TokenAuthorityChanged (45).
    /// Mutation: drop `fee_config_moved` from the gate in post_check_to: the balance cases then see Ok.
    #[test] fn issuer_v6_peer_fee_config_cannot_control_existing_balances() { v6_peer_balance_guard(4); }
    /// TransferFeeConfig (extension 1) with `config` as the config authority, no withdraw authority, both fees zero.
    fn fee_config_ext(config: &Pubkey) -> Vec<u8> {
        [config.to_bytes().to_vec(), vec![0; 32], vec![0; 8], vec![0; 36]].concat()
    }

    fn v6_receive_after_handoff(kind: u8) {
        // freeze-r3 triage: an outside-owned source (the vault only its delegate) is the case only the per-step
        // balance_sensitive recheck in execute5 catches; the issuer-owned source is also caught elsewhere.
        for outside_source in [false, true] {
        for receive_first in [false, true] {
            let (mut e, mint, ia) = issuer_v6_setup();
            let b = e.add_vault5([8;32]);
            let holder = e.vault;
            let ext = match kind { 4 => (1, fee_config_ext(&holder)), 10 => (14, [holder.to_bytes().to_vec(), vec![0;32]].concat()), 16 => (26, [holder.to_bytes().to_vec(), vec![0]].concat()), _ => (12, if kind == 8 {holder.to_bytes().to_vec()} else {vec![0;32]}) };
            let mut md = mint_2022_data(&[ext]);
            md[36..44].copy_from_slice(&7u64.to_le_bytes());
            if kind == 1 {md[46] = 1; md[50..82].copy_from_slice(holder.as_ref());}
            e.acc.insert(mint, owned(&md, &t22()));
            let source = Pubkey::new_unique(); let dest = Pubkey::new_unique();
            let mut td = token_account_2022(&mint, &if outside_source {Pubkey::new_unique()} else {ia}, 7, false).data().to_vec();
            td[72] = 1; td[76..108].copy_from_slice(holder.as_ref()); td[121..129].copy_from_slice(&7u64.to_le_bytes());
            let mut dd = token_account_2022(&mint, &e.vault, 0, false).data().to_vec();
            if kind == 4 {
                // a mint with TransferFeeConfig needs TransferFeeAmount (extension 2) on each account it moves between
                for x in [&mut td, &mut dd] { x.push(2); x.extend(2u16.to_le_bytes()); x.extend(8u16.to_le_bytes()); x.extend([0u8; 8]); }
            }
            e.acc.insert(source, owned(&td, &t22()));
            e.acc.insert(dest, owned(&dd, &t22()));
            let keys = [(holder, 2), (mint, 1), (t22(), 0), (b.config, 0), (source, 1), (dest, 1)];
            let handoff = (2, vec![1,0,3], set_authority(kind, Some(&issuer_of(&b.vault))));
            let receive = (2, vec![4,1,5,0], checked_transfer(7));
            let steps = if receive_first {vec![receive,handoff]} else {vec![handoff,receive]};
            let idx = e.approved5(&exec_payload_v5(&keys, &steps, &[], &[]));
            let before = [e.get(&mint), e.get(&source), e.get(&dest), e.get(&e.config)];
            assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::TokenAuthorityChanged)), "handoff {kind}, receive first {receive_first}, outside source {outside_source}");
            assert_eq!([e.get(&mint), e.get(&source), e.get(&dest), e.get(&e.config)], before);
        }
        }
    }
    #[test] fn issuer_v6_receive_after_delegate_handoff_refused() { v6_receive_after_handoff(8); }
    #[test] fn issuer_v6_receive_after_freeze_handoff_refused() { v6_receive_after_handoff(1); }
    #[test] fn issuer_v6_receive_after_hook_handoff_refused() { v6_receive_after_handoff(10); }
    #[test] fn issuer_v6_receive_after_pause_handoff_refused() { v6_receive_after_handoff(16); }
    /// T18 (reviewer): receive-then-handoff and handoff-then-receive of the transfer-fee config authority: 45.
    /// Mutation: drop `fee_config_moved` from the gate: Ok instead. (Dropping `1 << PRE_EXT_SHIFT` from
    /// balance_sensitive alone survives: the moved mint's bytes changed, so it is post-checked anyway.)
    #[test] fn issuer_v6_receive_after_fee_config_handoff_refused() { v6_receive_after_handoff(4); }

    #[test]
    fn issuer_v6_foreign_delegate_cannot_take_new_vault_balances() {
        for to_vault in [false, true] {
            for readonly in [false, true] {
                let (mut e, mint, ia) = issuer_v6_setup();
                let mut md = mint_2022_data(&[(12, Pubkey::new_unique().to_bytes().to_vec())]);
                md[0] = 1; md[4..36].copy_from_slice(ia.as_ref());
                e.acc.insert(mint, owned(&md, &t22()));
                let dest = Pubkey::new_unique(); let retained = Pubkey::new_unique();
                e.acc.insert(dest, token_account_2022(&mint, &if to_vault {e.vault} else {Pubkey::new_unique()}, 0, false));
                e.acc.insert(retained, token_account_2022(&mint, &e.vault, if readonly {7} else {0}, false));
                let keys = [(ia,2), (mint,1), (t22(),0), (dest,1), (retained,0)];
                let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![1,3,0,4], [vec![7],5u64.to_le_bytes().to_vec()].concat())], &[(1,5)], &[(mint.to_bytes(),5)]));
                let before = e.get(&mint);
                let want = if to_vault || readonly {Err(err(VaultError::TokenAuthorityChanged))} else {Ok(())};
                assert_eq!(e.exec5(idx, &run_keys(&keys)), want, "to vault {to_vault}, retained readonly balance {readonly}");
                if to_vault || readonly {assert_eq!(e.get(&mint), before); assert_eq!(rd_u64(e.get(&dest).data(),64),0);}
            }
        }
    }

    /// T18 (r5 R3, N3 remainder): A (its issuer) mints on a mint whose freeze, transfer-hook or pause authority is an
    /// outside key (grandfathered, so the creation rules let it stay). Minting to a third party is fine; minting to
    /// A's own account, or minting while A retains a committed balance, is refused with TokenAuthorityChanged (45).
    /// Mutation: drop `foreign_power_minted` from the gate in post_check_to: the refused cases then see Ok.
    #[test]
    fn issuer_v6_foreign_freeze_hook_pause_cannot_take_new_vault_balances() {
        for power in ["freeze", "hook", "pause"] {
            for (to_vault, retained) in [(false, false), (true, false), (false, true)] {
                let (mut e, mint, ia) = issuer_v6_setup();
                let outsider = Pubkey::new_unique();
                let exts: Vec<(u16, Vec<u8>)> = match power {
                    "hook" => vec![(14, [outsider.to_bytes().to_vec(), vec![0; 32]].concat())],
                    "pause" => vec![(26, [outsider.to_bytes().to_vec(), vec![0]].concat())],
                    _ => vec![],
                };
                let mut md = mint_2022_data(&exts);
                md[0] = 1; md[4..36].copy_from_slice(ia.as_ref());
                if power == "freeze" { md[46] = 1; md[50..82].copy_from_slice(outsider.as_ref()); }
                e.acc.insert(mint, owned(&md, &t22()));
                let dest = Pubkey::new_unique(); let kept = Pubkey::new_unique();
                e.acc.insert(dest, token_account_2022(&mint, &if to_vault {e.vault} else {Pubkey::new_unique()}, 0, false));
                e.acc.insert(kept, token_account_2022(&mint, &e.vault, if retained {7} else {0}, false));
                let keys = [(ia,2), (mint,1), (t22(),0), (dest,1), (kept,0)];
                let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![1,3,0,4], [vec![7],5u64.to_le_bytes().to_vec()].concat())], &[(1,5)], &[(mint.to_bytes(),5)]));
                let before = e.get(&mint);
                let want = if to_vault || retained {Err(err(VaultError::TokenAuthorityChanged))} else {Ok(())};
                assert_eq!(e.exec5(idx, &run_keys(&keys)), want, "foreign {power}, to vault {to_vault}, retained {retained}");
                if want.is_err() {assert_eq!(e.get(&mint), before); assert_eq!(rd_u64(e.get(&dest).data(),64),0);}
            }
        }
    }

    #[test]
    fn issuer_v6_foreign_delegate_mint_then_receive_refused() {
        let (mut e, mint, _) = issuer_v6_setup();
        let mut md = mint_2022_data(&[(12, Pubkey::new_unique().to_bytes().to_vec())]);
        md[0] = 1; md[4..36].copy_from_slice(e.vault.as_ref());
        e.acc.insert(mint, owned(&md, &t22()));
        let source = Pubkey::new_unique(); let dest = Pubkey::new_unique();
        let mut td = token_account_2022(&mint, &Pubkey::new_unique(), 0, false).data().to_vec();
        td[72] = 1; td[76..108].copy_from_slice(e.vault.as_ref()); td[121..129].copy_from_slice(&5u64.to_le_bytes());
        e.acc.insert(source, owned(&td, &t22()));
        e.acc.insert(dest, token_account_2022(&mint, &e.vault, 0, false));
        let keys = [(e.vault,2), (mint,1), (t22(),0), (source,1), (dest,1)];
        let steps = [(2,vec![1,3,0],[vec![7],5u64.to_le_bytes().to_vec()].concat()), (2,vec![3,1,4,0],checked_transfer(5))];
        let idx = e.approved5(&exec_payload_v5(&keys,&steps,&[(1,5)],&[(mint.to_bytes(),5)]));
        let before = [e.get(&mint),e.get(&source),e.get(&dest)];
        assert_eq!(e.exec5(idx,&run_keys(&keys)),Err(err(VaultError::TokenAuthorityChanged)), "foreign delegate: mint then receive");
        assert_eq!([e.get(&mint),e.get(&source),e.get(&dest)],before);
    }

    fn v6_created_power_not_held(kind: u8) {
        for own_mint in [true, false] {
        let (mut e, mint, _) = issuer_v6_setup();
        let b = e.add_vault5([8;32]);
        let cfg = matches!(kind, 4 | 5);
        let size = match kind {10 => 64, 16 => 33, 4 | 5 => 108, _ => 32};
        e.acc.insert(mint, owned(&vec![0; 170 + size], &t22()));
        let keys = [(e.vault,2), (mint,1), (t22(),0), (b.config,0)];
        let extension = if cfg {
            [vec![26,0,1], e.vault.to_bytes().to_vec(), vec![1], e.vault.to_bytes().to_vec(), vec![0;10]].concat()
        } else if kind == 10 {
            [vec![36,0], e.vault.to_bytes().to_vec(), vec![0;32]].concat()
        } else if kind == 16 {
            [vec![44,0], e.vault.to_bytes().to_vec()].concat()
        } else { [vec![35], e.vault.to_bytes().to_vec()].concat() };
        let freeze = if kind == 1 {[vec![1], e.vault.to_bytes().to_vec()].concat()} else {vec![0]};
        let steps = [
            (2, vec![1], extension),
            (2, vec![1], [vec![20,6], if own_mint {e.vault} else {Pubkey::new_unique()}.to_bytes().to_vec(), freeze].concat()),
            (2, vec![1,0,3], set_authority(kind, Some(&issuer_of(&b.vault)))),
        ];
        let idx = e.approved5(&exec_payload_v5(&keys, &steps, &[], &[]));
        let before = e.get(&mint);
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::TokenAuthorityChanged)), "created then handed off kind {kind}, mint authority ours {own_mint}");
        assert_eq!(e.get(&mint), before);
        }
    }
    #[test] fn issuer_v6_created_delegate_not_a_held_handoff() { v6_created_power_not_held(8); }
    #[test] fn issuer_v6_created_fee_config_not_a_held_handoff() { v6_created_power_not_held(4); }
    #[test] fn issuer_v6_created_fee_withdraw_not_a_held_handoff() { v6_created_power_not_held(5); }

    #[test] fn issuer_v6_created_freeze_not_a_held_handoff() { v6_created_power_not_held(1); }
    #[test] fn issuer_v6_created_hook_not_a_held_handoff() { v6_created_power_not_held(10); }
    #[test] fn issuer_v6_created_pause_not_a_held_handoff() { v6_created_power_not_held(16); }

    fn v6_peer_fee_loss(where_fees: u8) {
        // A short per-holding limit must give 66; a short asset declaration must give 71.
        for mode in 0..3 {
            let (mut e, mint, _) = issuer_v6_setup();
            let b = e.add_vault5([8; 32]);
            let ib = issuer_of(&b.vault);
            let mut cfg = vec![0; 108];
            cfg[32..64].copy_from_slice(e.vault.as_ref());
            if where_fees == 0 {cfg[64..72].copy_from_slice(&9u64.to_le_bytes());}
            e.acc.insert(mint, owned(&mint_2022_data(&[(1, cfg)]), &t22()));
            let account = Pubkey::new_unique();
            let owner = if where_fees == 2 {Pubkey::new_unique()} else {e.vault};
            let mut td = token_account_2022(&mint, &owner, 0, false).data().to_vec();
            td.resize(165, 0); td.push(2); td.extend(2u16.to_le_bytes()); td.extend(8u16.to_le_bytes());
            td.extend(if where_fees == 0 {0u64} else {9u64}.to_le_bytes());
            e.acc.insert(account, owned(&td, &t22()));
            let keys = [(e.vault, 2), (mint, 1), (t22(), 0), (b.config, 0), (account, 1)];
            let holding = if where_fees == 0 {1} else {4};
            let limits = [(holding, if mode == 0 {8} else {9})];
            let decl = [(mint.to_bytes(), if mode == 1 {8} else {9})];
            let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![1, 0, 3, 4], set_authority(5, Some(&ib)))], &limits, &decl));
            let before = e.get(&mint);
            let want = match mode {0 => Err(err(VaultError::SpendLimitExceeded)), 1 => Err(err(VaultError::DeclarationExceeded)), _ => Ok(())};
            assert_eq!(e.exec5(idx, &run_keys(&keys)), want, "fee location {where_fees}, mode {mode}");
            if mode != 2 {assert_eq!(e.get(&mint), before);}
        }
    }
    #[test] fn issuer_v6_peer_mint_withheld_fees_are_lost() { v6_peer_fee_loss(0); }
    #[test] fn issuer_v6_peer_vault_account_withheld_fees_are_lost() { v6_peer_fee_loss(1); }
    #[test] fn issuer_v6_peer_external_account_withheld_fees_are_lost() { v6_peer_fee_loss(2); }

    #[test]
    fn issuer_v6_partial_move_keeps_preexisting_delegate_and_b_mints() {
        for limit in [5, 4] {
            let (mut e, mint, ia) = issuer_v6_setup();
            let b = e.add_vault5([8; 32]);
            let ib = issuer_of(&b.vault);
            let keys = [(ia, 2), (mint, 1), (t22(), 0), (b.config, 0)];
            let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![1, 0, 3], set_authority(0, Some(&ib)))], &[], &[]));
            e.exec5(idx, &run_keys(&keys)).unwrap();
            e.use_vault(&b);
            let dest = Pubkey::new_unique();
            e.acc.insert(dest, token_account_2022(&mint, &Pubkey::new_unique(), 0, false));
            let keys = [(ib, 2), (mint, 1), (t22(), 0), (dest, 1)]; // deliberately no A proof
            let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![1, 3, 0], [vec![7], 5u64.to_le_bytes().to_vec()].concat())], &[(1, limit)], &[(mint.to_bytes(), 5)]));
            let want = if limit == 4 {Err(err(VaultError::SpendLimitExceeded))} else {Ok(())};
            assert_eq!(e.exec5(idx, &run_keys(&keys)), want, "B mints with A's preexisting delegate, limit {limit}");
            assert_eq!(rd_u64(e.get(&dest).data(), 64), if limit == 4 {0} else {5});
            assert_eq!(powers(&e, &mint)[2], ia);
        }
    }

    #[test]
    fn issuer_v6_extension_renounce_requires_human_class_zero() {
        for kind in [4u8, 8, 10] {
            for human in [false, true] {
                let mut e = Env::v5_pay(scope_bytes());
                let elf = std::fs::read(T22_FIXTURE).unwrap();
                e.m.add_program_with_loader_and_elf(&t22(), &mollusk_svm::program::loader_keys::LOADER_V3, &elf);
                e.acc.insert(t22(), AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(&t22())));
                let mut cfg = e.cfg();
                cfg[C_ALLOWLIST..C_ALLOWLIST+32].copy_from_slice(t22().as_ref());
                e.acc.insert(e.config, owned(&cfg, &pid()));
                let value = match kind {4 => [e.vault.to_bytes().to_vec(), vec![0;76]].concat(), 10 => [e.vault.to_bytes().to_vec(), vec![0;32]].concat(), _ => e.vault.to_bytes().to_vec()};
                let ty = match kind {4 => 1, 10 => 14, _ => 12};
                let mint = Pubkey::new_unique();
                e.acc.insert(mint, owned(&mint_2022_data(&[(ty, value)]), &t22()));
                let keys = [(e.vault, 2), (mint, 1), (t22(), 0)];
                let idx = e.approved5(&exec_payload_v5(&keys, &[(2, vec![1, 0], set_authority(kind, None))], &[], &[]));
                if !human {
                    let (pp, _) = e.pdas(idx); let mut p = e.prop(idx); p[P5_CLASS] = CLASS_PAYMENT;
                    e.acc.insert(pp, owned(&p, &pid()));
                }
                let want = if human {Ok(())} else {Err(err(VaultError::TokenAuthorityChanged))};
                assert_eq!(e.exec5(idx, &run_keys(&keys)), want, "kind {kind}, human {human}");
            }
        }
    }

    #[test]
    fn issuer_v6_v4_and_migrated_peer_proofs() {
        // T18 (reviewer): case 4 flips only the TYPE_CONFIG byte of B's real config, at B's real config address.
        // Mutation: drop `d[C_TYPE] == TYPE_CONFIG` from peer_issuers: case 4 then moves the powers (Ok).
        for version_case in 0..5 {
            let mut peer = Env::new_with_salt([8; 32]);
            if version_case == 1 {
                v4_ready_to_migrate(&mut peer, 0, &[system_program::id()]);
                let payer = peer.funded(SOL);
                peer.run(&peer.migrate_ix(2, Some((payer, true)))).unwrap();
            } else {peer.create(2, 3, 0, &[t22()]);}
            let mut cfg = peer.cfg();
            if version_case == 2 {cfg[C_VERSION] = LAYOUT_V5;}
            if version_case == 3 {cfg.resize(CONFIG5_SPACE, 0);}
            if version_case == 4 {assert_eq!(cfg[C_TYPE], TYPE_CONFIG); cfg[C_TYPE] ^= 0xff;}
            let (mut e, mint, ia) = issuer_v6_setup();
            e.acc.insert(peer.config, owned(&cfg, &pid()));
            let ib = issuer_of(&peer.vault);
            let (keys, payload) = move_payload(&ia, &mint, &ib, Some(peer.config));
            let idx = e.approved5(&payload);
            let want = if version_case < 2 {Ok(())} else {Err(err(VaultError::TokenAuthorityChanged))};
            assert_eq!(e.exec5(idx, &run_keys(&keys)), want, "proof case {version_case}");
            if version_case < 2 {assert_eq!(powers(&e, &mint), [ib; 3]);} else {assert_eq!(powers(&e, &mint), [ia; 3], "proof case {version_case}: nothing moved");}
        }
    }

    fn exec_payload_v5_fills(keys: &[(Pubkey, u8)], ixs: &[(u8, Vec<u8>, Vec<u8>)], fills: &[(u8, u16, u16)], limits: &[(u8, u64)], decl: &[([u8; 32], u64)]) -> Vec<u8> {
        let mut p = exec_payload_v3(keys, ixs, fills, &[], limits);
        p[0] = 5;
        p.push(0);
        p.push(decl.len() as u8);
        for (a, m) in decl {
            p.extend_from_slice(a);
            p.extend_from_slice(&m.to_le_bytes());
        }
        p
    }

    /// reviewer follow-up 5 (dust griefing on handoff): an attacker sends dust to Vault A's committed token account during
    /// the timelock. With a Burn (tag 8) or BurnChecked (tag 15) 8-byte amount fill before SetAuthority, the executor
    /// burns the exact timelock dust and the handoff succeeds (and works with 0 dust too). Under-filling leaves dust
    /// and still fails with TokenAuthorityChanged (45); over-cap dust fails with LimitExceeded (66) / DeclarationExceeded (71).
    #[test]
    fn issuer_v6_handoff_survives_timelock_dust_griefing_via_burn_fill() {
        for checked in [false, true] {
            for dust in [0u64, 7u64] {
                let (mut e, mint, _) = issuer_v6_setup();
                let b = e.add_vault5([8; 32]);
                let ib = issuer_of(&b.vault);
                let mut md = mint_2022_data(&[]);
                md[36..44].copy_from_slice(&1000u64.to_le_bytes());
                md[44] = 6;
                md[46] = 1;
                md[50..82].copy_from_slice(e.vault.as_ref());
                e.acc.insert(mint, owned(&md, &t22()));
                let acct = Pubkey::new_unique();
                e.acc.insert(acct, token_account_2022(&mint, &e.vault, 0, false));
                let keys = [(e.vault, 2), (mint, 1), (t22(), 0), (b.config, 0), (acct, 1)];
                let burn_data = if checked { vec![15, 0, 0, 0, 0, 0, 0, 0, 0, 6] } else { vec![8, 0, 0, 0, 0, 0, 0, 0, 0] };
                let steps = [
                    (2, vec![4, 1, 0], burn_data),
                    (2, vec![1, 0, 3], set_authority(1, Some(&ib))),
                ];
                let payload = exec_payload_v5_fills(&keys, &steps, &[(0, 1, 8)], &[(4, 100)], &[(mint.to_bytes(), 100)]);
                let idx = e.approved5(&payload);
                assert_eq!(e.prop(idx)[P5_CLASS], 0, "burn+handoff is always class 0");
                // Attacker injects timelock dust before execute.
                if dust > 0 {
                    e.acc.insert(acct, token_account_2022(&mint, &e.vault, dust, false));
                    // Negative: under-filling (0) leaves dust and still fails with 45.
                    let before = e.get(&mint);
                    let ix_under = e.execute5_ix(idx, &run_keys(&keys), &0u64.to_le_bytes());
                    assert_eq!(e.run(&ix_under), Err(err(VaultError::TokenAuthorityChanged)), "checked {checked}: underfill leaves dust -> 45");
                    assert_eq!(e.get(&mint), before);
                }
                // Positive: exact dust fill burns dust and completes handoff.
                let ix = e.execute5_ix(idx, &run_keys(&keys), &dust.to_le_bytes());
                assert_eq!(e.run(&ix), Ok(()), "checked {checked}, dust {dust}: handoff succeeds");
                assert_eq!(rd_u64(e.get(&acct).data(), 64), 0, "account emptied");
                assert_eq!(&e.get(&mint).data()[50..82], ib.as_ref(), "freeze moved to peer issuer");
            }
        }
        // Negative: over-cap dust (101 > signed limit 100) is refused by LimitExceeded (66).
        let (mut e, mint, _) = issuer_v6_setup();
        let b = e.add_vault5([8; 32]);
        let ib = issuer_of(&b.vault);
        let mut md = mint_2022_data(&[]);
        md[36..44].copy_from_slice(&1000u64.to_le_bytes());
        md[44] = 6;
        md[46] = 1;
        md[50..82].copy_from_slice(e.vault.as_ref());
        e.acc.insert(mint, owned(&md, &t22()));
        let acct = Pubkey::new_unique();
        e.acc.insert(acct, token_account_2022(&mint, &e.vault, 101, false));
        let keys = [(e.vault, 2), (mint, 1), (t22(), 0), (b.config, 0), (acct, 1)];
        let steps = [
            (2, vec![4, 1, 0], vec![15, 0, 0, 0, 0, 0, 0, 0, 0, 6]),
            (2, vec![1, 0, 3], set_authority(1, Some(&ib))),
        ];
        let idx = e.approved5(&exec_payload_v5_fills(&keys, &steps, &[(0, 1, 8)], &[(4, 100)], &[(mint.to_bytes(), 100)]));
        let ix = e.execute5_ix(idx, &run_keys(&keys), &101u64.to_le_bytes());
        assert_eq!(e.run(&ix), Err(err(VaultError::SpendLimitExceeded)), "burn fill cannot exceed signed spend limit");
    }

    /// reviewer V6 audit 11-27 (D1), v5: the issuer burning a holder's tokens as permanent delegate with a filled amount
    /// would let any executor pick it (up to the holder's whole balance; no spend limit or declaration measures a holder).
    /// Refused (59) before any CPI, the holder untouched. A fixed-amount burn of the same holder still runs.
    #[test]
    fn issuer_v6_filled_burn_of_a_holder_is_refused() {
        for filled in [true, false] {
            let (mut e, mint, issuer) = issuer_v6_setup();
            let holder = Pubkey::new_unique();
            e.acc.insert(holder, token_account_2022(&mint, &Pubkey::new_unique(), 500, false));
            let keys = [(issuer, 2), (mint, 1), (t22(), 0), (holder, 1)];
            if filled {
                let open = (2u8, vec![3u8, 1, 0], vec![8u8, 0, 0, 0, 0, 0, 0, 0, 0]);
                let idx = e.approved5(&exec_payload_v5_fills(&keys, &[open], &[(0, 1, 8)], &[], &[]));
                assert_eq!(e.run(&e.execute5_ix(idx, &run_keys(&keys), &500u64.to_le_bytes())), Err(err(VaultError::FillDenied)));
                assert_eq!(rd_u64(e.get(&holder).data(), 64), 500, "holder untouched");
            } else {
                let fixed = (2u8, vec![3u8, 1, 0], [vec![8u8], 100u64.to_le_bytes().to_vec()].concat());
                let idx = e.approved5(&exec_payload_v5(&keys, &[fixed], &[], &[]));
                e.exec5(idx, &run_keys(&keys)).expect("the amount the members signed");
                assert_eq!(rd_u64(e.get(&holder).data(), 64), 400);
            }
        }
    }

    /// D2: any step the issuer signs (here a FreezeAccount, which no token-tag rule names) waits 24 h on a lock-0 vault.
    #[test]
    fn issuer_use_waits_24h_on_a_lock_0_vault() {
        let (mut e, mint, issuer) = issuer_v6_setup();
        e.set_guard(AUTH_MIN_LOCK_SECS, 0); // raised after creation: at once, the vault's lock is 0
        let holder = Pubkey::new_unique();
        e.acc.insert(holder, token_account_2022(&mint, &Pubkey::new_unique(), 500, false));
        let keys = [(issuer, 2), (mint, 1), (t22(), 0), (holder, 1)];
        let idx = e.approved5(&exec_payload_v5(&keys, &[(2u8, vec![3u8, 1, 0], vec![10u8])], &[], &[]));
        assert_eq!(rd_u32(&e.prop(idx), P_TIME_LOCK), AUTH_MIN_LOCK_SECS);
        let q = rd_i64(&e.prop(idx), P_THRESHOLD_AT);
        e.now(q + AUTH_MIN_LOCK_SECS as i64 - 1);
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::TimeLocked)));
        e.now(q + AUTH_MIN_LOCK_SECS as i64);
        e.exec5(idx, &run_keys(&keys)).expect("freeze after 24 h");
    }

    /// Negative test for reviewer follow-up 5: token fills are accepted ONLY at (offset 1, len 8) of Burn (8, len 9) or
    /// BurnChecked (15, len 10). TransferChecked, SetAuthority, wrong offset, wrong length, or extra fills all give FillDenied (59).
    #[test]
    fn issuer_v6_token_fill_refuses_non_burn_or_bad_range() {
        let (mut e, mint, _) = issuer_v6_setup();
        let acct = Pubkey::new_unique();
        let dest = Pubkey::new_unique();
        let keys_xfer = [(e.vault, 2), (mint, 1), (t22(), 0), (acct, 1), (dest, 1)];
        let keys_auth = [(e.vault, 2), (mint, 1), (t22(), 0)];
        let keys_burn = [(e.vault, 2), (mint, 1), (t22(), 0), (acct, 1)];
        // 1. TransferChecked (tag 12, len 10) cannot take a fill.
        let p_xfer = exec_payload_v5_fills(&keys_xfer, &[(2, vec![3, 1, 4, 0], vec![12, 0, 0, 0, 0, 0, 0, 0, 0, 6])], &[(0, 1, 8)], &[], &[]);
        assert_eq!(e.finalized5(KIND_EXEC, &p_xfer), Err(err(VaultError::FillDenied)), "TransferChecked fill refused");
        // 2. SetAuthority (tag 6) cannot take a fill.
        let p_auth = exec_payload_v5_fills(&keys_auth, &[(2, vec![1, 0], [vec![6, 1, 1], vec![0; 32]].concat())], &[(0, 3, 32)], &[], &[]);
        assert_eq!(e.finalized5(KIND_EXEC, &p_auth), Err(err(VaultError::FillDenied)), "SetAuthority fill refused");
        // 3. Burn with wrong length (4 instead of 8) refused.
        let p_len = exec_payload_v5_fills(&keys_burn, &[(2, vec![3, 1, 0], vec![8, 0, 0, 0, 0, 0, 0, 0, 0])], &[(0, 1, 4)], &[], &[]);
        assert_eq!(e.finalized5(KIND_EXEC, &p_len), Err(err(VaultError::FillDenied)), "Burn wrong fill length refused");
        // 4. Burn with wrong offset (2 instead of 1) refused.
        let p_off = exec_payload_v5_fills(&keys_burn, &[(2, vec![3, 1, 0], vec![15, 0, 0, 0, 0, 0, 0, 0, 0, 0])], &[(0, 2, 8)], &[], &[]);
        assert_eq!(e.finalized5(KIND_EXEC, &p_off), Err(err(VaultError::FillDenied)), "BurnChecked wrong offset refused");
        // 5. Burn with two fills refused.
        let p_two = exec_payload_v5_fills(&keys_burn, &[(2, vec![3, 1, 0], vec![15, 0, 0, 0, 0, 0, 0, 0, 0, 0])], &[(0, 1, 8), (0, 9, 1)], &[], &[]);
        assert_eq!(e.finalized5(KIND_EXEC, &p_two), Err(err(VaultError::FillDenied)), "BurnChecked second fill refused");
    }

    // ---------------- Freeze 2 V1 (DESIGN §9, PJ-5 Option A): an upgrade key can always leave a v5 vault ----------------

    /// A non-governance v5 vault in closed mode (System only on its list): n seats, M = m, `lock`, guard, veto V.
    fn v1_vault(n: usize, m: u8, lock: u32, guard: Option<(u32, u8)>, v: u8) -> Env {
        let mut e = Env::new();
        let mut p = Pol::humans(&e, n, m, lock);
        p.proposers[0].2 = 255;
        p.guard = guard;
        p.v = v;
        e.create5(&p.bytes()).expect("create5");
        assert!(!is_governance(&e.config.to_bytes()), "a non-governance vault");
        assert_eq!(e.cfg()[C_FLAGS] & FLAG_OPEN_MODE, 0, "closed mode");
        e
    }
    /// A throwaway program whose upgrade authority is the vault, and the tag-7 keys handing it to a fresh EOA
    /// (`target_flags` 2 = signs). Returns (ProgramData, target, keys).
    fn v1_keys(e: &mut Env, target_flags: u8) -> (Pubkey, Pubkey, Vec<(Pubkey, u8)>) {
        let loader = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let target = Pubkey::new_unique();
        e.acc.insert(target, AccountSharedData::new(SOL, 0, &system_program::id()));
        let vault = e.vault;
        let (_, pd) = throwaway_programdata(e, &vault);
        (pd, target, vec![(pd, 1), (e.vault, 2), (target, target_flags), (loader, 0)])
    }
    fn v1_payload(keys: &[(Pubkey, u8)], tag: u8) -> Vec<u8> {
        exec_payload_v5(keys, &[(3, vec![0, 1, 2], vec![tag, 0, 0, 0])], &[], &[])
    }
    /// Propose and finalize with validity covering the 24 h hatch wait plus two windows; the index.
    fn v1_propose(e: &mut Env, payload: &[u8]) -> Result<u64, InstructionError> {
        let idx = rd_u64(&e.cfg(), C_LAST_NONCE) + 1;
        let wait = rd_u32(&e.cfg(), C_TIME_LOCK).max(auth_min(&e.cfg())).max(AUTH_MIN_LOCK_SECS);
        let vu = e.m.sysvars.clock.unix_timestamp + wait as i64 + 2 * MIN_EXEC_WINDOW_SECS;
        let ix = e.propose5_ix(KIND_EXEC, idx, vu, payload.len(), payload, true);
        e.run(&ix).map(|_| idx)
    }
    /// Approve with `seats`; the unlock time (quorum + the proposal's lock). The clock is not moved.
    fn v1_approve(e: &mut Env, idx: u64, seats: &[usize]) -> i64 {
        for &s in seats {
            e.approve5(idx, s).unwrap();
        }
        let p = e.prop(idx);
        rd_i64(&p, P_THRESHOLD_AT) + rd_u32(&p, P_TIME_LOCK) as i64
    }
    fn v1_signed(e: &Env, idx: u64, keys: &[(Pubkey, u8)]) -> Instruction {
        let mut ix = e.execute5_ix(idx, &run_keys(keys), &[]);
        ix.accounts[5 + 2].is_signer = true;
        ix
    }

    /// `v1-hatch-any-vault`, `v1-closed-mode`: a 3-of-4 non-governance vault in closed mode with a 24 h lock holds a
    /// program's upgrade authority; tag 7 to a signing EOA lands after the wait and the EOA holds the key.
    #[test]
    fn v1_hatch_any_vault() {
        let mut e = v1_vault(4, 3, AUTH_MIN_LOCK_SECS, None, 0);
        let (pd, target, keys) = v1_keys(&mut e, 2);
        let idx = v1_propose(&mut e, &v1_payload(&keys, 7)).expect("v1-hatch-any-vault: finalize");
        assert_eq!(rd_u32(&e.prop(idx), P_TIME_LOCK), AUTH_MIN_LOCK_SECS);
        let unlock = v1_approve(&mut e, idx, &[0, 1, 2]);
        e.now(unlock);
        e.run(&v1_signed(&e, idx, &keys)).expect("v1-hatch-any-vault: execute");
        assert_eq!(programdata_authority(&e, &pd), Some(target), "v1-hatch-any-vault");
    }

    /// `v1-hatch-early`, `v1-hatch-guard0`: guard 0 and lock 0 still wait 24 h. At unlock - 1 the hatch is TimeLocked;
    /// at unlock it lands. The floor also holds with the guard on and set below 24 h.
    #[test]
    fn v1_hatch_waits_24h_at_guard_0() {
        for guard in [None, Some((3_600u32, 0u8))] {
            let mut e = v1_vault(3, 2, 0, guard, 0);
            let (pd, target, keys) = v1_keys(&mut e, 2);
            let idx = v1_propose(&mut e, &v1_payload(&keys, 7)).expect("finalize");
            assert_eq!(rd_u32(&e.prop(idx), P_TIME_LOCK), AUTH_MIN_LOCK_SECS, "v1-hatch-guard0 {guard:?}");
            let unlock = v1_approve(&mut e, idx, &[0, 1]);
            e.now(unlock - 1);
            assert_eq!(e.run(&v1_signed(&e, idx, &keys)), Err(err(VaultError::TimeLocked)), "v1-hatch-early {guard:?}");
            e.now(unlock);
            e.run(&v1_signed(&e, idx, &keys)).expect("at unlock");
            assert_eq!(programdata_authority(&e, &pd), Some(target));
        }
        // Validity that does not cover the 24 h wait plus the execute window is refused at Finalize.
        let mut e = v1_vault(3, 2, 0, None, 0);
        let (_, _, keys) = v1_keys(&mut e, 2);
        let p = v1_payload(&keys, 7);
        let idx = rd_u64(&e.cfg(), C_LAST_NONCE) + 1;
        let vu = e.m.sysvars.clock.unix_timestamp + AUTH_MIN_LOCK_SECS as i64 + MIN_EXEC_WINDOW_SECS - 1;
        let ix = e.propose5_ix(KIND_EXEC, idx, vu, p.len(), &p, true);
        assert_eq!(e.run(&ix), Err(err(VaultError::BadValidity)), "v1-hatch-validity");
    }

    /// `v1-hatch-veto`: on a vault with vetoers, a veto inside the window kills the hatch.
    #[test]
    fn v1_hatch_veto() {
        let mut e = v1_vault(3, 2, 3_600, None, 1);
        let (pd, _, keys) = v1_keys(&mut e, 2);
        let idx = v1_propose(&mut e, &v1_payload(&keys, 7)).unwrap();
        let unlock = v1_approve(&mut e, idx, &[0, 1]);
        e.now(unlock - 1);
        e.veto5(idx, 2).expect("veto in the window");
        assert_eq!(e.prop(idx)[P_STATUS], STATUS_VETOED);
        e.now(unlock);
        assert!(e.run(&v1_signed(&e, idx, &keys)).is_err(), "v1-hatch-veto");
        let vault = e.vault;
        assert_eq!(programdata_authority(&e, &pd), Some(vault));
    }

    /// `v1-hatch-target-signs`: the target must be a signer in the payload (otherwise it is no tag-7 shape and the
    /// loader is denied) and must sign at execute.
    #[test]
    fn v1_hatch_target_signs() {
        let mut e = v1_vault(3, 2, 0, None, 0);
        let (_, _, keys) = v1_keys(&mut e, 0);
        assert_eq!(v1_propose(&mut e, &v1_payload(&keys, 7)), Err(err(VaultError::LoaderDenied)), "v1-hatch-target-signs payload");
        let (_, _, keys) = v1_keys(&mut e, 2);
        let idx = v1_propose(&mut e, &v1_payload(&keys, 7)).unwrap();
        let unlock = v1_approve(&mut e, idx, &[0, 1]);
        e.now(unlock);
        let unsigned = e.execute5_ix(idx, &run_keys(&keys), &[]);
        assert_eq!(e.run(&unsigned), Err(err(VaultError::MissingSignature)), "v1-hatch-target-signs execute");
    }

    /// `v1-tag4-refused`, `v1-self-programdata` on chain: on a non-governance vault, a tag 4 and a tag 7 on V6's own
    /// ProgramData are each refused at Finalize.
    #[test]
    fn v1_loader_limits_on_a_non_governance_vault() {
        // (v1-tag3-gov-only is at the policy layer, payload.rs v1_policy_rows: on chain an Upgrade without its
        // committed buffer stops earlier, at UpgradeBufferHash.)
        let lk = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let mut e = v1_vault(3, 2, GOV_MIN_TIME_LOCK_SECS, None, 0);
        let (_, _, keys4) = v1_keys(&mut e, 0); // tag 4: the new authority does not sign
        assert_eq!(v1_propose(&mut e, &v1_payload(&keys4, 4)), Err(err(VaultError::LoaderDenied)), "v1-tag4-refused");
        let (_, _, keys) = v1_keys(&mut e, 2);
        let own = Pubkey::new_from_array(OWN_PROGRAM_DATA);
        let mut keys = keys;
        keys[0].0 = own;
        assert_eq!(v1_propose(&mut e, &v1_payload(&keys, 7)), Err(err(VaultError::LoaderDenied)), "v1-self-programdata");
        // Tag 4 stays refused on the governance vault too.
        let mut g = Env::governance();
        g.make5(&[lk], GOV_MIN_TIME_LOCK_SECS);
        let (_, _, keys4) = v1_keys(&mut g, 0);
        assert_eq!(v1_propose(&mut g, &v1_payload(&keys4, 4)), Err(err(VaultError::LoaderDenied)), "v1-tag4-refused governance");
        let (_, _, keys) = v1_keys(&mut g, 2);
        // The governance vault keeps its own ProgramData hatch (the 7-day lock path), unchanged.
        let mut keys = keys;
        keys[0].0 = own;
        v1_propose(&mut g, &v1_payload(&keys, 7)).expect("governance tag 7 on V6's own ProgramData");
    }

    /// `v1-allowlist-still-denied`: the loader on a non-governance allowlist is still refused at creation.
    #[test]
    fn v1_allowlist_still_denied() {
        let mut e = Env::new();
        let mut p = Pol::humans(&e, 3, 2, AUTH_MIN_LOCK_SECS);
        p.proposers[0].2 = 255;
        p.allow.push(crate::ID);
        p.allow.sort();
        assert_eq!(e.create5(&p.bytes()).map(|_| ()), Err(err(VaultError::DeniedProgram)), "v1-allowlist-still-denied");
        // GOV-POINTER.md: the loader may be listed by any vault; it grants nothing (P11).
        let mut p = Pol::humans(&e, 3, 2, AUTH_MIN_LOCK_SECS);
        p.proposers[0].2 = 255;
        p.allow.push(BPF_LOADER_UPGRADEABLE);
        p.allow.sort();
        e.create5(&p.bytes()).expect("the loader listed");
    }

    /// `v1-agent-refused`: an agent seat can never count toward a loader payload (its class is 0).
    #[test]
    fn v1_agent_refused() {
        let mut e = Env::v5_agents(scope(K_PAY, 86_400, &[(NATIVE_MINT, SOL, SOL)]), 0, 0, 0);
        let (_, _, keys) = v1_keys(&mut e, 2);
        let idx = v1_propose(&mut e, &v1_payload(&keys, 7)).expect("finalize");
        assert_eq!(e.prop(idx)[P5_CLASS], 0);
        assert_eq!(e.approve5(idx, 3), Err(err(VaultError::AgentOutOfScope)), "v1-agent-refused");
    }

    /// `v1-hatch-guard-above-24h`: a guard longer than 24 h stays the floor (max, not replaced by 24 h).
    #[test]
    fn v1_hatch_guard_above_24h() {
        let mut e = v1_vault(3, 2, 0, Some((2 * AUTH_MIN_LOCK_SECS, 0)), 0);
        let (_, _, keys) = v1_keys(&mut e, 2);
        let idx = v1_propose(&mut e, &v1_payload(&keys, 7)).expect("finalize");
        assert_eq!(rd_u32(&e.prop(idx), P_TIME_LOCK), 2 * AUTH_MIN_LOCK_SECS, "v1-hatch-guard-above-24h");
    }

    /// `v1-v4-legacy` (reviewer F5, from the review's `review_v4_hatch_executes_without_v1_wait`): a legacy layout-4,
    /// non-governance, zero-lock vault with an empty allowlist cannot finalize a tag-7 handoff; the legacy Finalize has
    /// no 24 h floor and no veto, so the universal hatch is for v5 configs only.
    #[test]
    fn v1_v4_legacy_hatch_refused() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[]);
        assert!(!is_governance(&e.config.to_bytes()));
        assert_eq!(e.cfg()[C_VERSION], LAYOUT_VERSION);
        let target = Pubkey::new_unique();
        e.acc.insert(target, AccountSharedData::new(SOL, 0, &system_program::id()));
        let vault = e.vault;
        let (_, pd) = throwaway_programdata(&mut e, &vault);
        let loader = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let mut payload = exec_payload_v3(&[(pd, 1), (e.vault, 2), (target, 2), (loader, 0)], &[(3, vec![0, 1, 2], vec![7, 0, 0, 0])], &[], &[], &[]);
        payload[0] = 4;
        payload.push(0);
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &payload).map(|_| ()), Err(err(VaultError::LoaderDenied)), "v1-v4-legacy");
        assert_eq!(programdata_authority(&e, &pd), Some(vault));
    }

    /// `v1-v4-migrate-then-hatch` (reviewer F5): the same legacy zero-lock vault migrates to v5, then hands the key out on
    /// the v5 path, which waits 24 h after quorum (TimeLocked at unlock - 1, lands at unlock).
    #[test]
    fn v1_v4_migrate_then_hatch() {
        let mut e = Env::new();
        v4_ready_to_migrate(&mut e, 0, &[system_program::id()]); // (its setup pays once, so System is listed)
        let payer = e.funded(SOL);
        e.run(&e.migrate_ix(2, Some((payer, true)))).expect("migrate");
        assert_eq!(e.cfg()[C_VERSION], LAYOUT_V5);
        let (pd, target, keys) = v1_keys(&mut e, 2);
        let idx = v1_propose(&mut e, &v1_payload(&keys, 7)).expect("v1-v4-migrate-then-hatch: finalize");
        assert_eq!(rd_u32(&e.prop(idx), P_TIME_LOCK), AUTH_MIN_LOCK_SECS);
        let unlock = v1_approve(&mut e, idx, &[0, 1]);
        e.now(unlock - 1);
        assert_eq!(e.run(&v1_signed(&e, idx, &keys)), Err(err(VaultError::TimeLocked)), "v1-v4-migrate-then-hatch early");
        e.now(unlock);
        e.run(&v1_signed(&e, idx, &keys)).expect("v1-v4-migrate-then-hatch");
        assert_eq!(programdata_authority(&e, &pd), Some(target));
    }

    // ---- audit round 1, C1-02: the real handlers against the pure rules of core_spec.rs, at every boundary ----
    use crate::core_spec::{quorum, ready, veto_open, Ready};

    /// Veto5 against `veto_open`: one instant before quorum, at it, inside, the last open instant, at unlock, after.
    #[test]
    fn c1_02_veto5_matches_veto_open_at_the_boundaries() {
        let mut seen = [0u32; 2];
        for lock in [1u32, 2, 3_600] {
            let mut points = vec![-1i64, 0, 1, lock as i64 - 1, lock as i64, lock as i64 + 1];
            points.sort();
            points.dedup();
            for dt in points {
                let mut e = Env::v5_veto(3, 2, 2, lock);
                e.propose5_until(1, T0 + WEEK);
                e.now(T0 + 10);
                e.approve5(1, 0).unwrap();
                e.approve5(1, 1).unwrap();
                let p = e.prop(1);
                let (q, l) = (rd_i64(&p, P_THRESHOLD_AT), rd_u32(&p, P_TIME_LOCK));
                assert_eq!((q, l), (T0 + 10, lock));
                e.now(q + dt);
                let open = veto_open(q, q + dt, l).unwrap();
                let want = if open { Ok(()) } else { Err(err(VaultError::VetoClosed)) };
                assert_eq!(e.veto5(1, 2), want, "lock {lock}, {dt} s from quorum");
                seen[open as usize] += 1;
            }
        }
        assert!(seen[0] >= 6 && seen[1] >= 4, "both answers were met: {seen:?}");
        // before quorum (q = 0), whatever the time
        let mut e = Env::v5_veto(3, 2, 2, 3_600);
        e.propose5_until(1, T0 + WEEK);
        e.approve5(1, 0).unwrap();
        assert_eq!(veto_open(rd_i64(&e.prop(1), P_THRESHOLD_AT), T0, 3_600), Some(false));
        assert_eq!(e.veto5(1, 2), Err(err(VaultError::VetoClosed)));
    }

    /// Approve5 against `quorum`: 2-of-4 with seat 3 an agent, H = 1 and H = 2, every order of the four approvals. The
    /// quorum time is written by the first approval after which the rule holds, at that approval's time, and never again.
    #[test]
    fn c1_02_approve5_matches_quorum_in_every_order() {
        let mut orders = vec![];
        for a in 0..4usize {
            for b in 0..4 {
                for c in 0..4 {
                    for d in 0..4 {
                        if (1u8 << a | 1 << b | 1 << c | 1 << d) == 0b1111 {
                            orders.push([a, b, c, d]);
                        }
                    }
                }
            }
        }
        assert_eq!(orders.len(), 24);
        let mut agent_completed_m_without_h = 0;
        for h in [1u8, 2] {
            for order in &orders {
                let mut e = Env::new();
                let mut p = pay_pol(&e, scope(K_PAY, 86_400, &[(NATIVE_MINT, SOL, 3 * SOL)]));
                p.h = h;
                e.create5(&p.bytes()).expect("create5");
                let (vault, dest) = (e.vault, Pubkey::new_unique());
                let idx = e.finalized5(KIND_EXEC, &pay_sol(&vault, &dest, SOL / 2, &[(NATIVE_MINT, SOL)])).unwrap();
                let c = e.cfg();
                let (m, hf, mask) = (c[C_THRESHOLD], c[C_HUMAN_FLOOR], c[C_AGENT_MASK]);
                assert_eq!((m, hf, mask), (2, h, 0b1000));
                let mut first: Option<i64> = None;
                for (step, seat) in order.iter().enumerate() {
                    let t = T0 + 100 + step as i64;
                    e.now(t);
                    e.approve5(idx, *seat).unwrap();
                    let p = e.prop(idx);
                    assert_eq!(p[P_COUNT], p[P_BITMAP].count_ones() as u8);
                    let holds = quorum(p[P_BITMAP], mask, m, hf);
                    if holds && first.is_none() {
                        first = Some(t);
                    }
                    if !holds && p[P_COUNT] >= m {
                        agent_completed_m_without_h += 1;
                    }
                    assert_eq!(rd_i64(&p, P_THRESHOLD_AT), first.unwrap_or(0), "H {h}, order {order:?}, after {} approval(s)", step + 1);
                }
                assert!(first.is_some());
            }
        }
        assert!(agent_completed_m_without_h > 0, "the case where M is met and H is not was met");
    }

    /// ExecuteExec5 against `ready`: below M, one second before unlock, at unlock, at the last valid second, one after.
    #[test]
    fn c1_02_execute5_matches_ready_at_the_boundaries() {
        let lock = 3_600u32;
        let vu = T0 + lock as i64 + 2 * MIN_EXEC_WINDOW_SECS;
        let q = T0 + 10;
        let mut met = vec![];
        for (approvals, t) in [(1usize, q + lock as i64), (2, q + lock as i64 - 1), (2, q + lock as i64), (2, vu), (2, vu + 1)] {
            let mut e = Env::v5_allow(&[], lock);
            let dest = Pubkey::new_unique();
            let keys = [(e.vault, 3), (dest, 1), (system_program::id(), 0)];
            let pay = exec_payload_v5(&keys, &[(2, vec![0, 1], sol_transfer(SOL))], &[(0, SOL)], &[(NATIVE_MINT, SOL)]);
            e.run(&e.propose5_ix(KIND_EXEC, 1, vu, pay.len(), &pay, true)).unwrap();
            e.now(q);
            for s in 0..approvals {
                e.approve5(1, s).unwrap();
            }
            let (p, c) = (e.prop(1), e.cfg());
            e.now(t);
            let rule = ready(p[P_COUNT], c[C_THRESHOLD], rd_i64(&p, P_THRESHOLD_AT), rd_u32(&p, P_TIME_LOCK), rd_i64(&p, P_VALID_UNTIL), t);
            let want = match rule {
                Ready::Below => Err(err(VaultError::BelowThreshold)),
                Ready::Locked => Err(err(VaultError::TimeLocked)),
                Ready::Expired => Err(err(VaultError::Expired)),
                Ready::Go => Ok(()),
                Ready::Overflow => unreachable!(),
            };
            assert_eq!(e.exec5(1, &run_keys(&keys)), want, "{approvals} approval(s), t = {t}");
            met.push(rule);
        }
        assert_eq!(met, [Ready::Below, Ready::Locked, Ready::Go, Ready::Go, Ready::Expired]);
    }

    // ---- audit round 2, C1-02 remainder: Cancel5 and Retire5 against the pure rules of core_spec.rs ----
    use crate::core_spec::{cancel_case, cancel_moves_head, cancel_releases, dead_vote, Cancel, CancelNo, Dead, DeadIn, Who, Witness};

    /// Cancel5 against `cancel_case`, `cancel_releases` and `cancel_moves_head`: every status, epoch, lane/queue, head
    /// or behind it, fifth account (none, unlisted, the member device or a proposer-only entry, signing or not, its own
    /// proposal or not), count, quorum and head_since, at the instants around every wait. On success: the counter or
    /// lane bit released exactly when the rule says, the head moved exactly when it says, the rent to the proposer.
    #[test]
    fn c1_02_cancel5_matches_cancel_case() {
        let mut e = Env::new();
        let other = Pubkey::new_unique();
        let lock = 3_600u32;
        let mut pol = Pol::humans(&e, 3, 2, lock);
        pol.proposers[0].2 = 255;
        pol.proposers.push((other.to_bytes(), 0, 5));
        e.create5(&pol.bytes()).unwrap();
        e.propose5_until(1, T0 + WEEK);
        e.propose5_until(2, T0 + WEEK);
        let snap = e.acc.clone();
        let (la, q1, hs1) = (T0 + 50, T0 + 100, T0 + 9_000);
        let mut ts = vec![119, 120, 3_600, 3_601, 50 + 3_599, 50 + 3_600, 100 + 3_600 + 3_599, 100 + 3_600 + 3_600, 9_000 + 3_599, 9_000 + 3_600, WEEK, WEEK + 1];
        ts.sort();
        let stranger = Pubkey::new_unique();
        let mut met = std::collections::BTreeMap::new();
        for status in [STATUS_UPLOADING, STATUS_ACTIVE, STATUS_VETOED] {
            for current in [false, true] {
                for lane in [false, true] {
                    for idx in [1u64, 2] {
                        for who in 0..6 {
                            for slot in [0u8, 1] {
                                for count in [0u8, 2] {
                                    for q in [0, q1] {
                                        for hs in [T0, hs1] {
                                            for dt in ts.iter().copied() {
                                                e.acc = snap.clone();
                                                let epoch = rd_u32(&e.cfg(), C_SETTINGS_EPOCH);
                                                e.set_prop(idx, |p| {
                                                    p[P_STATUS] = status;
                                                    wr_u32(p, P5_EPOCH, if current { epoch } else { epoch + 1 });
                                                    p[P5_ADMISSION] = if lane { ADMISSION_LANE } else { ADMISSION_QUEUE };
                                                    p[P5_ADMISSION_SLOT] = slot;
                                                    p[P_COUNT] = count;
                                                    wr_i64(p, P_THRESHOLD_AT, q);
                                                    wr_i64(p, P_LAST_APPROVAL, la);
                                                });
                                                e.set_cfg(|c| {
                                                    wr_i64(c, C_HEAD_SINCE, hs);
                                                    wr_u32(c, C_PROPOSER_OPEN + 4, 1); // as if entry 1 had opened one
                                                    c[C_LANE_BITS] = 0b11;
                                                });
                                                let who_acc = match who {
                                                    0 => None,
                                                    1 => Some((stranger, true)),
                                                    2 => Some((e.proposer, false)),
                                                    3 => Some((e.proposer, true)),
                                                    4 => Some((other, false)),
                                                    _ => Some((other, true)),
                                                };
                                                let t = T0 + dt;
                                                e.now(t);
                                                let (p, c) = (e.prop(idx), e.cfg());
                                                let spec_who = match who {
                                                    0 => Who::Absent,
                                                    1 => Who::Unlisted,
                                                    _ => {
                                                        let entry = (who >= 4) as u8;
                                                        Who::Listed { signs: who % 2 == 1, device: entry == 0, own: p[P5_ADMISSION_SLOT] == entry }
                                                    }
                                                };
                                                let input = Cancel { t, valid_until: rd_i64(&p, P_VALID_UNTIL), status: p[P_STATUS], current: rd_u32(&p, P5_EPOCH) == rd_u32(&c, C_SETTINGS_EPOCH),
                                                    lane: p[P5_ADMISSION] == ADMISSION_LANE, created_at: rd_i64(&p, P_CREATED_AT), who: spec_who, count: p[P_COUNT], q: rd_i64(&p, P_THRESHOLD_AT),
                                                    last_approval: rd_i64(&p, P_LAST_APPROVAL), at_head: idx == rd_u64(&c, C_NEXT_EXEC), lock: rd_u32(&p, P_TIME_LOCK), head_since: rd_i64(&c, C_HEAD_SINCE) };
                                                assert_eq!((input.created_at, input.valid_until, input.lock), (T0, T0 + WEEK, lock));
                                                let want = cancel_case(&input);
                                                *met.entry(format!("{want:?}")).or_insert(0u32) += 1;
                                                let (open_before, bits_before, head_before) = (rd_u32(&c, C_PROPOSER_OPEN + 4 * slot as usize), c[C_LANE_BITS], e.head());
                                                let rent = e.lamports(&e.pdas(idx).0) + e.lamports(&e.pdas(idx).1);
                                                let before = e.lamports(&e.proposer);
                                                let got = e.run(&e.cancel5_to(idx, e.proposer, who_acc));
                                                let expect = want.map(|_| ()).map_err(|n| match n {
                                                    CancelNo::WrongKind => err(VaultError::WrongKind),
                                                    CancelNo::NotProposer => err(VaultError::NotProposer),
                                                    CancelNo::TooEarly => err(VaultError::CancelTooEarly),
                                                    CancelNo::NotHead => err(VaultError::NotHead),
                                                    CancelNo::Overflow => InstructionError::ArithmeticOverflow,
                                                });
                                                assert_eq!(got, expect, "{input:?}");
                                                if got.is_err() {
                                                    continue;
                                                }
                                                let c2 = e.cfg();
                                                let released = cancel_releases(&input);
                                                if input.lane {
                                                    assert_eq!(c2[C_LANE_BITS] == bits_before & !(1 << slot), released, "lane bit: {input:?}");
                                                    assert_eq!(rd_u32(&c2, C_PROPOSER_OPEN + 4 * slot as usize), open_before, "{input:?}");
                                                } else {
                                                    assert_eq!(rd_u32(&c2, C_PROPOSER_OPEN + 4 * slot as usize), open_before - released as u32, "open count: {input:?}");
                                                    assert_eq!(c2[C_LANE_BITS], bits_before, "{input:?}");
                                                }
                                                let moved = if cancel_moves_head(&input) { (head_before.0 + 1, t) } else { head_before };
                                                assert_eq!(e.head(), moved, "head: {input:?}");
                                                assert_eq!((e.lamports(&e.pdas(idx).0), e.lamports(&e.proposer)), (0, before + rent), "{input:?}");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for k in ["Ok(69)", "Ok(84)", "Ok(79)", "Ok(85)", "Ok(90)", "Ok(83)", "Err(WrongKind)", "Err(NotProposer)", "Err(TooEarly)", "Err(NotHead)"] {
            assert!(met.get(k).copied().unwrap_or(0) > 0, "case {k} was met: {met:?}");
        }
    }

    /// Retire5 against `dead_vote`: approvals and vetoes of a proposal at quorum, one without approvals and a future
    /// index, with V = 0 and 1, the head at 1, 2 and 3, the witness given or not, and the witness live, vetoed, stale,
    /// uploading, closed, for another message, with the seat already counted or already vetoed; at the instants around
    /// the veto window and the end of validity.
    #[test]
    fn c1_02_retire5_matches_dead_vote() {
        let lock = 3_600u32;
        let mut e = Env::v5_veto(3, 2, 1, lock);
        for i in 1..=3 {
            e.propose5_until(i, T0 + WEEK);
        }
        e.approve5(1, 0).unwrap();
        e.approve5(1, 1).unwrap();
        assert_eq!(rd_i64(&e.prop(1), P_THRESHOLD_AT), T0);
        let snap = e.acc.clone();
        let seat = 2usize;
        let mut met = [0u32; 4];
        for action in [ACTION_APPROVE, ACTION_VETO] {
            for idx in [1u64, 2, 9] {
                for m in 0..if idx == 9 { 1 } else { 8 } {
                    for head in [1u64, 2, 3] {
                        for w in [false, true] {
                            for v in [0u8, 1] {
                                for t in [T0, T0 + lock as i64 - 1, T0 + lock as i64, T0 + WEEK, T0 + WEEK + 1] {
                                    e.acc = snap.clone();
                                    e.now(t);
                                    let epoch = rd_u32(&e.cfg(), C_SETTINGS_EPOCH);
                                    let pda = e.pdas(idx).0;
                                    match m {
                                        1 => e.set_prop(idx, |p| p[P_STATUS] = STATUS_VETOED),
                                        2 => e.set_prop(idx, |p| wr_u32(p, P5_EPOCH, epoch + 1)),
                                        3 => e.set_prop(idx, |p| p[P_STATUS] = STATUS_UPLOADING),
                                        4 => drop(e.acc.remove(&pda)),
                                        6 => e.set_prop(idx, |p| p[P_BITMAP] |= 1 << seat),
                                        7 => e.set_prop(idx, |p| p[P5_VETOES] |= 1 << seat),
                                        _ => {}
                                    }
                                    e.set_cfg(|c| {
                                        wr_u64(c, C_NEXT_EXEC, head);
                                        c[C_VETO_THRESHOLD] = v;
                                    });
                                    // the message: the one the proposal's handler would rebuild (read from chain), or for idx 9 the head's, renamed
                                    let mut msg = e.msg6(if idx == 9 { 1 } else if m == 4 { 3 } else { idx }, seat);
                                    msg.action = action;
                                    msg.idx = idx;
                                    if m == 5 {
                                        msg.hash[0] ^= 1;
                                    }
                                    let c = e.cfg();
                                    let witness = if !w {
                                        Witness::Missing
                                    } else if !e.acc.contains_key(&pda) {
                                        Witness::Closed
                                    } else {
                                        let p = e.prop(idx);
                                        let mut rebuilt = e.msg6(idx, seat);
                                        rebuilt.action = action;
                                        Witness::Live { current: rd_u32(&p, P5_EPOCH) == rd_u32(&c, C_SETTINGS_EPOCH), vetoed: p[P_STATUS] == STATUS_VETOED,
                                            valid_until: rd_i64(&p, P_VALID_UNTIL), uploading: p[P_STATUS] == STATUS_UPLOADING, matches: rebuilt.bytes() == msg.bytes(),
                                            seat_approved: p[P_BITMAP] & (1 << seat) != 0, in_scope: true, counting_vetoer: counting_vetoer(&c, &p, seat),
                                            seat_vetoed: p[P5_VETOES] & (1 << seat) != 0, q: rd_i64(&p, P_THRESHOLD_AT), lock: rd_u32(&p, P_TIME_LOCK) }
                                    };
                                    let input = DeadIn { action, kind: msg.kind, idx, valid_until: msg.valid_until, t, agent: false, agent_vetoer: false, v: c[C_VETO_THRESHOLD],
                                        lock: rd_u32(&c, C_TIME_LOCK), head: rd_u64(&c, C_NEXT_EXEC), last_nonce: rd_u64(&c, C_LAST_NONCE), last_lane: rd_u64(&c, C_LAST_LANE), witness };
                                    let want = dead_vote(&input);
                                    met[want as usize] += 1;
                                    let expect = match want {
                                        Dead::Dead => Ok(()),
                                        Dead::Still => Err(err(VaultError::StillCounts)),
                                        Dead::NeedWitness => Err(InstructionError::NotEnoughAccountKeys),
                                        Dead::Overflow => Err(InstructionError::ArithmeticOverflow),
                                    };
                                    let b = msg.bytes();
                                    let ix = e.retire5_ix(seat, &e.sign_now(seat, &b), &b, w.then_some(pda));
                                    assert_eq!(e.run(&ix), expect, "{input:?}");
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(met[0] > 0 && met[1] > 0 && met[2] > 0, "dead, still and a witness needed were all met: {met:?}");
    }

    // ---------------- round 12 BACKLOG: duplicate signer / duplicate signature counted twice (TEST ONLY) ----------------

    #[test]
    fn r12_v6_dupsigner_approve5_rejects_same_seat_and_cross_seat_replay() {
        let mut e = Env::v5(3, 2);
        let dest = Pubkey::new_from_array([0xDD; 32]);
        let payload = transfer_payload(&e, dest, SOL);
        e.propose5(KIND_EXEC, 1, &payload).expect("propose5");

        // Seat 0 approves once: counted (count=1, bitmap=0b001, no quorum yet for M=2).
        let first_ix = e.approve5_msg(1, 0, &e.msg6(1, 0));
        e.run(&first_ix).expect("seat 0 first approval");
        assert_eq!(e.prop(1)[P_COUNT], 1);
        assert_eq!(e.prop(1)[P_BITMAP], 1 << 0);
        assert_eq!(rd_i64(&e.prop(1), P_THRESHOLD_AT), 0);
        let seat0_epoch_after_first = rd_u32(&e.cfg(), C_SLOT_EPOCH);

        // 1. Replaying seat 0's exact first signature is rejected (AlreadyApproved).
        assert_eq!(e.run(&first_ix), Err(err(VaultError::AlreadyApproved)));
        // 2. Seat 0 signing a fresh valid WOTS signature with its NEXT key is also rejected (AlreadyApproved),
        //    without incrementing P_COUNT, reaching quorum, or burning seat 0's next key.
        let fresh_seat0 = e.approve5_msg(1, 0, &e.msg6(1, 0));
        assert_eq!(e.run(&fresh_seat0), Err(err(VaultError::AlreadyApproved)));
        assert_eq!(e.prop(1)[P_COUNT], 1);
        assert_eq!(e.prop(1)[P_BITMAP], 1 << 0);
        assert_eq!(rd_i64(&e.prop(1), P_THRESHOLD_AT), 0);
        assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH), seat0_epoch_after_first, "rejected dup vote must not advance seat 0");

        // 3. Replaying seat 0's signature under seat 1 (cross-seat replay) is rejected (BadSignature).
        let mut cross = first_ix.clone();
        cross.data[1] = 1; // claim seat 1 with seat 0's signature
        assert_eq!(e.run(&cross), Err(err(VaultError::BadSignature)));
        assert_eq!(e.prop(1)[P_COUNT], 1);
        assert_eq!(e.prop(1)[P_BITMAP], 1 << 0);

        // 4. Execute still fails BelowThreshold until a distinct second seat approves.
        assert_eq!(e.exec5(1, &[(dest, true), (system_program::id(), false)]), Err(err(VaultError::BelowThreshold)));
        e.approve5(1, 1).expect("distinct seat 1 reaches quorum");
        assert_eq!(e.prop(1)[P_COUNT], 2);
        assert_eq!(e.prop(1)[P_BITMAP], 0b011);
        assert!(rd_i64(&e.prop(1), P_THRESHOLD_AT) > 0);
    }

    #[test]
    fn r12_v6_dupsigner_open_config5_then_approve5_rejects_opener_second_vote() {
        let mut e = Env::v5(3, 2);
        let change = rules(2, 60);
        let idx = e.open5(0, &change).expect("seat 0 opens lane config change");
        assert_eq!(e.prop(idx)[P_COUNT], 1);
        assert_eq!(e.prop(idx)[P_BITMAP], 1 << 0);
        assert_eq!(rd_i64(&e.prop(idx), P_THRESHOLD_AT), 0);
        let seat0_epoch = rd_u32(&e.cfg(), C_SLOT_EPOCH);

        // Seat 0 cannot approve its own opened lane proposal with a fresh WOTS signature from its next key.
        assert_eq!(e.approve5(idx, 0), Err(err(VaultError::AlreadyApproved)));
        assert_eq!(e.prop(idx)[P_COUNT], 1);
        assert_eq!(e.prop(idx)[P_BITMAP], 1 << 0);
        assert_eq!(rd_i64(&e.prop(idx), P_THRESHOLD_AT), 0);
        assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH), seat0_epoch);

        // Cross-seat replay: seat 0's signature submitted as seat 1 is rejected.
        let mut cross = e.approve5_msg(idx, 0, &e.msg6(idx, 0));
        cross.data[1] = 1;
        assert_eq!(e.run(&cross), Err(err(VaultError::BadSignature)));

        // ExecuteConfig5 fails BelowThreshold until a distinct seat approves.
        assert_eq!(e.exec_config5(idx), Err(err(VaultError::BelowThreshold)));
        e.approve5(idx, 1).expect("distinct seat 1 approves lane proposal");
        assert_eq!(e.prop(idx)[P_COUNT], 2);
        assert_eq!(e.prop(idx)[P_BITMAP], 0b011);
    }

    #[test]
    fn r12_v6_dupsigner_veto5_rejects_same_seat_and_cross_seat_replay() {
        let mut e = Env::v5_veto(3, 2, 2, 3_600);
        e.propose5_until(1, T0 + WEEK);
        e.approve5(1, 0).expect("seat 0 approve");
        e.approve5(1, 1).expect("seat 1 approve -> quorum");

        // Seat 0 casts the first veto (V = 2, so proposal stays ACTIVE).
        let first_veto = e.veto5_msg(1, 0, &e.veto_msg(1, 0));
        e.run(&first_veto).expect("seat 0 first veto");
        assert_eq!(e.prop(1)[P5_VETOES], 1 << 0);
        assert_eq!(e.prop(1)[P_STATUS], STATUS_ACTIVE);
        let seat0_epoch = rd_u32(&e.cfg(), C_SLOT_EPOCH);

        // 1. Replaying seat 0's exact veto signature is rejected (AlreadyApproved).
        assert_eq!(e.run(&first_veto), Err(err(VaultError::AlreadyApproved)));
        // 2. Seat 0 casting a fresh valid veto signature with its next WOTS key is rejected (AlreadyApproved);
        //    cannot reach V = 2 alone and does not burn seat 0's next key.
        assert_eq!(e.veto5(1, 0), Err(err(VaultError::AlreadyApproved)));
        assert_eq!(e.prop(1)[P5_VETOES], 1 << 0);
        assert_eq!(e.prop(1)[P_STATUS], STATUS_ACTIVE);
        assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH), seat0_epoch);

        // 3. Cross-seat replay: seat 0's veto signature submitted as seat 1 is rejected (BadSignature).
        let mut cross = first_veto.clone();
        cross.data[1] = 1;
        assert_eq!(e.run(&cross), Err(err(VaultError::BadSignature)));
        assert_eq!(e.prop(1)[P5_VETOES], 1 << 0);
        assert_eq!(e.prop(1)[P_STATUS], STATUS_ACTIVE);

        // 4. Distinct seat 1 veto reaches V = 2 -> STATUS_VETOED.
        e.veto5(1, 1).expect("distinct seat 1 second veto");
        assert_eq!(e.prop(1)[P5_VETOES], 0b011);
        assert_eq!(e.prop(1)[P_STATUS], STATUS_VETOED);
    }

    #[test]
    fn r12_v6_dupsigner_create5_and_config5_reject_duplicate_member_leaves() {
        // 1. CreateMultisig5 rejects two seats carrying the same WOTS leaf.
        let mut e = Env::new();
        let mut dup_pol = Pol::humans(&e, 3, 2, 0);
        dup_pol.seats[1].1 = dup_pol.seats[0].1;
        assert_eq!(e.create5(&dup_pol.bytes()), Err(err(VaultError::DuplicateLeaf)));

        // 2. OpenConfig5 rejects adding a seat whose leaf matches an existing seat (LeafNotFresh).
        let mut e = Env::v5(3, 2);
        let existing_leaf = leaf(0, 0);
        let mut add_existing = vec![3u8, SEC_MEMBERS, 0, 1 << 3];
        add_existing.extend_from_slice(&existing_leaf);
        add_existing.extend_from_slice(&[SCHEME_WOTS_K256_W16, 0, 0]);
        assert_eq!(e.open5(0, &add_existing), Err(err(VaultError::LeafNotFresh)));

        // 3. OpenConfig5 rejects adding two new seats carrying the same fresh leaf (DuplicateLeaf).
        let fresh_leaf = leaf(7, 0);
        let mut add_two_same = vec![3u8, SEC_MEMBERS, 0, (1 << 3) | (1 << 4)];
        for _ in 0..2 {
            add_two_same.extend_from_slice(&fresh_leaf);
            add_two_same.extend_from_slice(&[SCHEME_WOTS_K256_W16, 0, 0]);
        }
        assert_eq!(e.open5(0, &add_two_same), Err(err(VaultError::DuplicateLeaf)));
    }

    #[test]
    fn r12_v6_dupsigner_v4_approve_and_propose_config_as_member_reject_duplicate_seat() {
        // 1. Legacy v4 Approve (tag 5): same signature, fresh next-key signature, and cross-seat replay all rejected.
        {
            let mut e = Env::new();
            e.create(2, 3, 0, &[system_program::id()]);
            let dest = Pubkey::new_from_array([0xEE; 32]);
            let payload = transfer_payload(&e, dest, SOL);
            e.propose(ix::PROPOSE_EXEC, 1, &payload).expect("v4 propose");

            let first_ix = e.approve_ix(1, 0, master(0, 0));
            e.run(&first_ix).expect("v4 seat 0 first approve");
            assert_eq!(e.prop(1)[P_COUNT], 1);
            assert_eq!(e.prop(1)[P_BITMAP], 1 << 0);
            assert_eq!(rd_i64(&e.prop(1), P_THRESHOLD_AT), 0);
            let seat0_epoch = rd_u32(&e.cfg(), C_SLOT_EPOCH);

            assert_eq!(e.run(&first_ix), Err(err(VaultError::AlreadyApproved)));
            let fresh_ix = e.approve_ix(1, 0, master(0, 1));
            assert_eq!(e.run(&fresh_ix), Err(err(VaultError::AlreadyApproved)));
            assert_eq!(e.prop(1)[P_COUNT], 1);
            assert_eq!(rd_i64(&e.prop(1), P_THRESHOLD_AT), 0);
            assert_eq!(rd_u32(&e.cfg(), C_SLOT_EPOCH), seat0_epoch);

            let mut cross = first_ix.clone();
            cross.data[1] = 1;
            assert_eq!(e.run(&cross), Err(err(VaultError::BadSignature)));
            assert_eq!(e.prop(1)[P_COUNT], 1);
        }

        // 2. Legacy v4 ProposeConfigAsMember (tag 20) counts seat 0's approval once; subsequent Approve (tag 5) by seat 0
        //    (with a fresh next-key signature) or cross-seat replay is rejected.
        {
            let mut e = Env::new();
            e.create(2, 3, 0, &[system_program::id()]);
            let cfg_payload = relist(&e, &e.proposer);
            let open_ix = e.member_open_ix(e.proposer, KIND_CONFIG, 1, T0 + WEEK, &cfg_payload, 0, master(0, 0));
            e.run(&open_ix).expect("v4 ProposeConfigAsMember");
            assert_eq!(e.prop(1)[P_COUNT], 1);
            assert_eq!(e.prop(1)[P_BITMAP], 1 << 0);
            assert_eq!(rd_i64(&e.prop(1), P_THRESHOLD_AT), 0);

            let fresh_ix = e.approve_ix(1, 0, master(0, 1));
            assert_eq!(e.run(&fresh_ix), Err(err(VaultError::AlreadyApproved)));
            assert_eq!(e.prop(1)[P_COUNT], 1);
            assert_eq!(rd_i64(&e.prop(1), P_THRESHOLD_AT), 0);

            let mut cross = fresh_ix.clone();
            cross.data[1] = 1;
            assert_eq!(e.run(&cross), Err(err(VaultError::BadSignature)));
            assert_eq!(e.prop(1)[P_COUNT], 1);
        }
    }
    fn r13_legacy_config_duplicate_case(member_open: bool) {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let p = r13_legacy_config_payload(&e, true);
        let result = if member_open {
            e.run(&e.member_open_ix(e.proposer, KIND_CONFIG, 1, T0 + WEEK, &p, 0, master(0, 0)))
        } else { e.propose(ix::PROPOSE_CONFIG, 1, &p) };
        assert_eq!(result, Err(err(VaultError::DuplicateLeaf)), "member_open={member_open}");
    }
    #[test]
    fn r13_legacy_config_rejects_duplicate_new_member_leaves() {
        r13_legacy_config_duplicate_case(false);
    }
    #[test]
    fn r13_legacy_config_member_rejects_duplicate_new_member_leaves() {
        r13_legacy_config_duplicate_case(true);
    }

    #[test]
    fn r13_legacy_config_uploaded_finalize_rejects_duplicate_new_member_leaves() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let payload = r13_legacy_config_payload(&e, true);
        let (pp, b) = e.pdas(1);
        e.run(&e.propose_ix(ix::PROPOSE_CONFIG, 1, T0 + WEEK, payload.len(), &payload[..4], false)).unwrap();
        let append = Instruction::new_with_bytes(pid(),
            &[&[ix::APPEND_CHUNK, 0][..], &4u32.to_le_bytes(), &payload[4..]].concat(), vec![
                AccountMeta::new_readonly(e.proposer, true), AccountMeta::new_readonly(e.config, false),
                AccountMeta::new(pp, false), AccountMeta::new(b, false),
            ]);
        e.run(&append).expect("upload duplicate payload without finalizing");
        let finalize = Instruction::new_with_bytes(pid(), &[ix::FINALIZE], append.accounts);
        assert_eq!(e.run(&finalize), Err(err(VaultError::DuplicateLeaf)));
        assert_eq!(e.get(&pp).data()[P_STATUS], STATUS_UPLOADING);
    }

    // Execute revalidates stored settings. Inject a corrupted finalized buffer to reach this
    // defence-in-depth guard; normal admission already rejects the duplicate.
    #[test]
    fn r13_legacy_config_execute_revalidates_duplicate_new_member_leaves() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let payload = r13_legacy_config_payload(&e, false);
        e.propose(ix::PROPOSE_CONFIG, 1, &payload).unwrap();
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        let (pp, b) = e.pdas(1);
        let duplicate = r13_legacy_config_payload(&e, true);
        let mut buffer = e.get(&b);
        buffer.data_as_mut_slice()[BUFFER_HEADER..].copy_from_slice(&duplicate);
        e.acc.insert(b, buffer);
        let cfg_before = e.cfg();
        let exec = Instruction::new_with_bytes(pid(), &[&[ix::EXECUTE_CONFIG][..], &1u64.to_le_bytes()].concat(), vec![
            AccountMeta::new(e.config, false), AccountMeta::new(pp, false), AccountMeta::new(b, false), AccountMeta::new(e.proposer, false),
        ]);
        assert_eq!(e.run(&exec), Err(err(VaultError::DuplicateLeaf)));
        assert_eq!(e.cfg(), cfg_before);
        assert_eq!(e.get(&pp).data()[P_STATUS], STATUS_ACTIVE);
    }

    fn r13_legacy_config_payload(e: &Env, duplicate: bool) -> Vec<u8> {
        let mut p = vec![1u8, 2, 0, (1 << 3) | (1 << 4)];
        p.extend_from_slice(&leaf(7, 0));
        p.extend_from_slice(&leaf(if duplicate { 7 } else { 6 }, 0));
        p.extend_from_slice(&[SCHEME_WOTS_K256_W16; 2]);
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&[0, 1]);
        p.extend_from_slice(e.proposer.as_ref());
        p.push(1);
        p.extend_from_slice(system_program::id().as_ref());
        p
    }


    /// R13-OS-2: a second, genuinely created config cannot govern vault A's proposal.
    #[test]
    fn r14_owner_other_real_config_rejected_by_approve_execute_veto_cancel() {
        for action in 0..4 {
            let mut a = Env::v5_veto(3, 2, 2, 3_600);
            let mut b = Env::new_with_salt([0xD4; 32]);
            let mut policy = Pol::humans(&b, 3, 2, 3_600);
            policy.proposers[0].2 = 255;
            policy.v = 2;
            b.create5(&policy.bytes()).unwrap();
            assert_ne!(a.config, b.config);
            assert_eq!(b.get(&b.config).owner(), &pid());
            let dest = Pubkey::new_unique();
            let payload = transfer_payload5(&a, dest, SOL);
            a.propose5(KIND_EXEC, 1, &payload).unwrap();
            b.propose5(KIND_EXEC, 1, &transfer_payload5(&b, dest, SOL)).unwrap();
            if action == 1 || action == 2 {
                for seat in 0..2 {
                    a.approve5(1, seat).unwrap();
                    b.approve5(1, seat).unwrap();
                }
            }
            let keys = transfer_keys(&a, dest);
            let correct = match action {
                0 => a.approve5_msg(1, 0, &a.msg6(1, 0)),
                1 => { a.now(T0 + 3_600); a.execute5_ix(1, &keys, &[]) },
                2 => a.veto5_msg(1, 2, &a.veto_msg(1, 2)),
                _ => { a.now(T0 + WEEK + 1); a.cancel5_to(1, a.proposer, None) },
            };
            let mut wrong = correct.clone();
            wrong.accounts[0].pubkey = b.config;
            // Sign for the supplied config B, so signature domain separation cannot mask a missing binding.
            if action == 0 || action == 2 {
                let seat = if action == 0 { 0 } else { 2 };
                let mut msg = if action == 0 { a.msg6(1, seat) } else { a.veto_msg(1, seat) };
                msg.config = b.config.to_bytes();
                msg.vault = b.vault.to_bytes();
                msg.digest = *key_at(&b.cfg(), C_POLICY_DIGEST);
                wrong.data = if action == 0 { b.approve5_msg(1, seat, &msg).data } else { b.veto5_msg(1, seat, &msg).data };
            }
            a.acc.insert(b.config, b.get(&b.config));
            let before = a.acc.clone();
            let got = a.run(&wrong);
            assert!(got.is_err(), "CRITICAL: action {action} accepted another real vault's config");
            assert_eq!(got, Err(err(VaultError::InvalidPda)), "action {action}");
            assert_eq!(a.acc, before, "rejection changes no account");
            a.run(&correct).expect("same instruction with its own config succeeds");
        }
    }

    /// R13-OS-3: foreign-owned typed proposal/buffer bytes never reach close_to through Cancel5.
    #[test]
    fn r14_owner_close_rejects_foreign_proposal_and_buffer() {
        let mut e = Env::v5(3, 2);
        e.propose5_until(1, T0 + WEEK);
        e.now(T0 + WEEK + 1);
        let (p, b) = e.pdas(1);
        for key in [p, b] {
            let original = e.get(&key);
            for owner in [system_program::id(), Pubkey::new_unique()] {
                let mut foreign = original.clone();
                foreign.set_owner(owner);
                e.acc.insert(key, foreign);
                let before = e.acc.clone();
                assert_eq!(e.cancel5(1, None), Err(err(VaultError::InvalidAccountOwner)));
                assert_eq!(e.acc, before, "foreign account and recipient remain unchanged");
            }
            e.acc.insert(key, original);
        }
        e.cancel5(1, None).expect("valid owned accounts close");
        for key in [p, b] {
            assert_eq!(e.get(&key).owner(), &system_program::id());
            assert_eq!(e.lamports(&key), 0);
            assert!(e.get(&key).data().is_empty());
        }
    }


    #[test]
    fn r14_owner_other_real_config_rejected_by_legacy_cancel() {
        let mut a = Env::new();
        let mut b = Env::new_with_salt([0xD4; 32]);
        for e in [&mut a, &mut b] {
            e.create(2, 3, 0, &[system_program::id()]);
            e.propose(ix::PROPOSE_EXEC, 1, &transfer_payload(e, Pubkey::new_unique(), SOL)).unwrap();
            e.now(T0 + 30 * 86_400 + 1);
        }
        a.acc.insert(b.config, b.get(&b.config));
        let correct = a.cancel_ix(1, None);
        let mut wrong = correct.clone();
        wrong.accounts[0].pubkey = b.config;
        let before = a.acc.clone();
        let got = a.run(&wrong);
        assert!(got.is_err(), "CRITICAL: legacy cancel accepted another real vault's config");
        assert_eq!(got, Err(err(VaultError::InvalidPda)));
        assert_eq!(a.acc, before);
        a.run(&correct).expect("own config cancels");
    }

    #[test]
    fn r14_owner_close_rejects_foreign_draft() {
        let mut e = Env::v5(3, 2);
        let d = e.draft(17, &[1, 2, 3]);
        let original = e.get(&d);
        let close = e.draft_close_ix(e.proposer, d, 17);
        for owner in [system_program::id(), Pubkey::new_unique()] {
            let mut foreign = original.clone();
            foreign.set_owner(owner);
            e.acc.insert(d, foreign);
            let before = e.acc.clone();
            assert_eq!(e.run(&close), Err(err(VaultError::InvalidAccountOwner)));
            assert_eq!(e.acc, before);
        }
        e.acc.insert(d, original);
        e.run(&close).expect("owned draft closes");
        assert_eq!(e.lamports(&d), 0);
        assert!(e.get(&d).data().is_empty());
    }

    /// R16 M1: exact rent values at both schedules and the non-integer fallback stay pinned.
    #[test]
    fn compat_rent_matches_schedule() {
        let e = Env::new();
        assert_eq!(e.m.sysvars.rent.lamports_per_byte, RENT_RATE);
        assert_eq!(e.m.sysvars.rent.exemption_threshold, RENT_THRESHOLD.to_le_bytes());
        let rent = crate::compat::Rent {
            lamports_per_byte_year: RENT_RATE, exemption_threshold: RENT_THRESHOLD, burn_percent: 50,
        };
        for len in [0, 33, 165, 170, CONFIG_SPACE, CONFIG5_SPACE, 10_485_760] {
            assert_eq!(rent.minimum_balance(len), rent_floor(len), "{len} bytes");
            assert_eq!(rent.minimum_balance(len), e.m.sysvars.rent.minimum_balance(len));
        }
        assert_eq!(rent.minimum_balance(0), if RENT_RATE == 2_575 { 329_600 } else { 1_781_760 });
        assert_eq!(rent.minimum_balance(33), if RENT_RATE == 2_575 { 414_575 } else { 2_241_120 });
        let fractional = crate::compat::Rent { exemption_threshold: 1.5, ..rent };
        assert_eq!(fractional.minimum_balance(0), 192 * RENT_RATE);
    }

    /// R16 M2: an account funded before a rent cut closes to the vault, then pays 0.05 SOL.
    /// The vault limit is pay - min(funding, current rent); one lamport less rejects on both layouts.
    #[test]
    fn old_rent_close_and_sol_send_uses_current_rent_limit() {
        const FUNDING: u64 = 2_039_280; // intentionally funded at the previous rent
        const PAY: u64 = 50_000_000;
        let limit = PAY - FUNDING.min(rent_floor(165));
        assert_eq!(limit, if RENT_RATE == 2_575 { 49_245_525 } else { 47_960_720 });
        for v5 in [false, true] {
            for allowed in [limit - 1, limit] {
                let mut e = Env::new();
                e.add_token();
                if v5 {
                    e.make5(&[token_program()], 0);
                } else {
                    e.create(2, 3, 0, &[token_program(), system_program::id()]);
                }
                let (mint, src, dest) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
                e.acc.insert(mint, mint_account());
                let mut t = token_account(&mint, &e.vault, 0);
                t.set_lamports(FUNDING);
                e.acc.insert(src, t);
                e.acc.insert(dest, AccountSharedData::new(SOL, 0, &system_program::id()));
                let keys = [(e.vault, 3), (src, 1), (dest, 1), (token_program(), 0), (system_program::id(), 0)];
                let steps = [(3, vec![1, 0, 0], vec![9]), (4, vec![0, 2], sol_transfer(PAY))];
                let limits = [(0, allowed), (1, u64::MAX)];
                let idx = if v5 {
                    e.approved5(&exec_payload_v5(&keys, &steps, &limits, &[(NATIVE_MINT, PAY)]))
                } else {
                    e.propose(ix::PROPOSE_EXEC, 1, &exec_payload_v3(&keys, &steps, &[], &[], &limits)).unwrap();
                    e.approve(1, 0).unwrap();
                    e.approve(1, 1).unwrap();
                    1
                };
                let before = (e.lamports(&e.vault), e.lamports(&dest));
                let result = if v5 { e.exec5(idx, &run_keys(&keys)) } else { e.run(&e.execute_ix(idx, &run_keys(&keys))) };
                if allowed == limit {
                    result.expect("exact live-rent limit permits close and payment");
                    assert_eq!(e.lamports(&src), 0);
                    assert_eq!(e.lamports(&e.vault), before.0 + FUNDING - PAY);
                    assert_eq!(e.lamports(&dest), before.1 + PAY);
                } else {
                    assert_eq!(result, Err(err(VaultError::SpendLimitExceeded)));
                    assert_eq!((e.lamports(&e.vault), e.lamports(&dest), e.lamports(&src)), (before.0, before.1, FUNDING));
                }
            }
        }
    }

    /// R16 CU coverage: exercise standalone legacy Finalize successfully, rather than only append-and-finalize.
    #[test]
    fn standalone_finalize_uses_complete_payload() {
        let mut e = Env::new();
        e.create(2, 3, 0, &[system_program::id()]);
        let payload = transfer_payload(&e, Pubkey::new_unique(), SOL);
        let (p, b) = e.pdas(1);
        e.run(&e.propose_ix(ix::PROPOSE_EXEC, 1, T0 + 86_400, payload.len(), &payload, false)).unwrap();
        let finalize = Instruction::new_with_bytes(pid(), &[ix::FINALIZE], vec![
            AccountMeta::new_readonly(e.proposer, true), AccountMeta::new_readonly(e.config, false),
            AccountMeta::new(p, false), AccountMeta::new_readonly(b, false),
        ]);
        e.run(&finalize).expect("standalone finalize");
        assert_eq!(e.get(&p).data()[P_STATUS], STATUS_ACTIVE);
        assert_eq!(&e.get(&p).data()[P_PAYLOAD_HASH..P_PAYLOAD_HASH + 32], &solana_nostd_sha256::hash(&payload));
    }

    // ---------------- V7 B1 (owner 12-10): the program keys go into GfAe, the governance vault, as it is ----------------

    /// A settings change that replaces the allowed list with `list` (sorted by the caller).
    fn allow_change(list: &[[u8; 32]]) -> Vec<u8> {
        let mut c = vec![3u8, SEC_ALLOWLIST, list.len() as u8];
        for k in list {
            c.extend_from_slice(k);
        }
        c
    }

    /// GfAe's shape (treasury, layout 4): 3-of-4, open mode, lock 0, five programs listed (System, Token, ATA and two
    /// others, none the loader: audit-loop/final/m1-mainnet-elf.md section 2b), made at `e`'s address: Env::governance()
    /// for GfAe as the compiled governance vault (5a8c089: GOVERNANCE_CONFIG = GfAe), Env::new() for an ordinary vault.
    fn gfae_shape(mut e: Env) -> Env {
        let mut allow = vec![system_program::id(), Pubkey::new_from_array(TOKEN_PROGRAM), Pubkey::new_from_array(ASSOCIATED_TOKEN_PROGRAM),
                             Pubkey::new_from_array(RINGS_POOL), Pubkey::new_from_array([0x77; 32])];
        allow.reverse(); // a v4 list is in any order; migration sorts it
        let mut d = e.create_data(3, 4, 0, &allow, [0u8; 32]);
        d[1 + 34] = FLAG_OPEN_MODE;
        e.write_v4(&d).expect("GfAe-shaped v4 vault");
        e.n = 4;
        e.acc.insert(e.vault, AccountSharedData::new(10 * SOL, 0, &system_program::id()));
        let c = e.cfg();
        assert_eq!((c[C_VERSION], c[C_THRESHOLD], c[C_FLAGS], rd_u32(&c, C_TIME_LOCK)), (LAYOUT_VERSION, 3, FLAG_OPEN_MODE, 0));
        e
    }
    /// Legacy ProposeConfig `nonce` with `payload`, approved by seats 0, 1 and 2, executed (ExecuteConfig; a payer for
    /// the migration payload).
    fn gfae_config(e: &mut Env, nonce: u64, payload: &[u8]) -> Result<(), InstructionError> {
        e.propose(ix::PROPOSE_CONFIG, nonce, payload)?;
        for s in [0, 1, 2] {
            e.approve(nonce, s).unwrap();
        }
        let payer = (payload == MIGRATE).then(|| (e.funded(SOL), true));
        e.run(&e.migrate_ix(nonce, payer))
    }
    fn gfae_migrated(e: Env) -> Env {
        let mut e = gfae_shape(e);
        gfae_config(&mut e, 1, &MIGRATE).expect("GfAe migrates with 0x80 alone");
        e
    }

    /// V7 (owner 12-10: "design the program vault just the same way as the LP vault"): the governance vault has no 7-day
    /// floor and no open-mode ban (v5.rs validate5, payload.rs ConfigChange::validate). GfAe, the compiled governance
    /// vault, at lock 0 in open mode: (1) a legacy settings change that keeps lock 0 and open mode (and lists the loader)
    /// executes; (2) the migration 0x80 executes with no settings change before it (at 5a8c089 it was refused 15: M1
    /// section 2b); (3) a layout-5 settings change that keeps lock 0 and open mode executes. Each state read back.
    #[test]
    fn v7_gfae_changes_settings_and_migrates_at_lock_0_open_mode() {
        let mut e = gfae_shape(Env::governance());
        assert!(is_governance(&e.config.to_bytes()), "GfAe stands for the compiled governance vault");
        let mut p = vec![1u8, 3, 0, 0]; // 3-of-4 kept
        p.extend_from_slice(&0u32.to_le_bytes()); // lock 0
        p.push(FLAG_OPEN_MODE);
        p.push(1);
        p.extend_from_slice(e.proposer.as_ref());
        p.push(2);
        p.extend_from_slice(system_program::id().as_ref());
        p.extend_from_slice(&BPF_LOADER_UPGRADEABLE);
        gfae_config(&mut e, 1, &p).expect("(1) legacy settings change at lock 0, open mode");
        let c = e.cfg();
        assert_eq!((c[C_VERSION], c[C_FLAGS], rd_u32(&c, C_TIME_LOCK), c[C_ALLOWLIST_COUNT]), (LAYOUT_VERSION, FLAG_OPEN_MODE, 0, 2));
        assert_eq!(key_at(&c, C_ALLOWLIST + 32), &BPF_LOADER_UPGRADEABLE);
        let mut e = gfae_shape(Env::governance());
        gfae_config(&mut e, 1, &MIGRATE).expect("(2) GfAe migrates with 0x80 alone");
        let c = e.cfg();
        assert_eq!((c[C_VERSION], c[C_THRESHOLD], c[C_MEMBER_MASK], c[C_FLAGS], rd_u32(&c, C_TIME_LOCK)), (LAYOUT_V5, 3, 0b1111, FLAG_OPEN_MODE, 0));
        assert_eq!((c[C_AGENT_MASK], c[C_ALLOWLIST_COUNT]), (0, 5));
        let list: Vec<[u8; 32]> = (0..5).map(|i| *key_at(&c, C_ALLOWLIST + 32 * i)).collect();
        assert!(list.windows(2).all(|w| w[0] < w[1]) && !list.contains(&BPF_LOADER_UPGRADEABLE), "sorted, as it was");
        validate5(&c, &e.config.to_bytes()).expect("the migrated GfAe passes validate5");
        let rules = [&[3u8, SEC_RULES, 3, 1, FLAG_OPEN_MODE][..], &0u32.to_le_bytes()].concat();
        for ch in [rules, allow_change(&[SYSTEM_PROGRAM, BPF_LOADER_UPGRADEABLE])] {
            let idx = e.open5(0, &ch).expect("(3) a layout-5 settings change at lock 0, open mode");
            e.approve5(idx, 1).unwrap();
            e.approve5(idx, 2).unwrap();
            e.exec_config5(idx).expect("executes at once (lock 0)");
        }
        let c = e.cfg();
        assert_eq!((c[C_THRESHOLD], c[C_FLAGS], rd_u32(&c, C_TIME_LOCK), c[C_ALLOWLIST_COUNT]), (3, FLAG_OPEN_MODE, 0, 2));
        assert_eq!(key_at(&c, C_ALLOWLIST + 32), &BPF_LOADER_UPGRADEABLE);
    }

    /// V7 task (4), the owner's key order on the 5a8c089 config (GfAe = the governance vault: 3-of-4, lock 0, open mode, no
    /// loader on its list): (a) a junk program's upgrade authority, held by a plain key, is handed to GfAe's vault by a
    /// top-level loader SetAuthority (tag 4, the CLI's set-upgrade-authority); (b) an Upgrade by a legacy (v4) proposal,
    /// 3 approvals; (c) the migration 0x80; (d) an Upgrade by a layout-5 proposal, 3 approvals; (e) the authority handed
    /// back out to a plain key (tag 7, the key signs, after the 24 h hatch wait). ProgramData read back after each step.
    #[test]
    fn v7_key_order_on_gfae_v4_upgrade_migrate_v5_upgrade_hand_out() {
        use solana_loader_v3_interface::instruction as li;
        let lk = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let elf = std::fs::read("test-pool/target/deploy/test_pool.so").expect("build the stand-in first");
        let mut e = gfae_shape(Env::governance());
        let vault = e.vault;
        let deployer = e.funded(SOL);
        let (program, pd) = throwaway_program(&mut e, &elf, 256, &deployer);
        assert_eq!(programdata_authority(&e, &pd), Some(deployer));
        // (a) In: the plain key hands the authority to the vault (the vault need not sign tag 4).
        e.run(&li::set_upgrade_authority(&program, &deployer, Some(&vault))).expect("(a) hand in");
        assert_eq!(programdata_authority(&e, &pd), Some(vault), "(a) the vault holds the key");
        // (b) A legacy Upgrade (payload version 4, upgrade table), M = 3, lock 0.
        let elf_b = [&elf[..], &[0u8; 64]].concat();
        let buf = elf_buffer(&mut e, &elf_b, &vault);
        let (rk, _) = e.m.sysvars.keyed_account_for_rent_sysvar();
        let (ck, _) = e.m.sysvars.keyed_account_for_clock_sysvar();
        let keys = [(pd, 1u8), (program, 1), (buf, 1), (Pubkey::new_unique(), 1), (rk, 0), (ck, 0), (vault, 2), (lk, 0)];
        let mut p = exec_payload_v3(&keys, &[(7, vec![0, 1, 2, 3, 4, 5, 6], vec![3, 0, 0, 0])], &[], &[], &[]);
        p[0] = 4;
        p.push(1);
        p.push(2);
        p.extend_from_slice(&solana_nostd_sha256::hash(&elf_b));
        e.propose(ix::PROPOSE_EXEC, 1, &p).expect("(b) a v4 Upgrade by GfAe at lock 0, open mode");
        e.approve(1, 0).unwrap();
        e.approve(1, 1).unwrap();
        hatch_sysvars(&mut e);
        assert_eq!(e.run(&e.execute_ix(1, &run_keys(&keys))), Err(err(VaultError::BelowThreshold)), "(b) 2 of 3");
        e.approve(1, 2).unwrap();
        e.run(&e.execute_ix(1, &run_keys(&keys))).expect("(b) v4 Upgrade");
        println!("V7_KEY_ORDER v4 Upgrade: {} CU", e.cu);
        assert_eq!(&e.get(&pd).data()[45..45 + elf_b.len()], &elf_b[..], "(b) the new binary");
        assert_eq!(programdata_authority(&e, &pd), Some(vault), "(b) the vault keeps the key");
        // (c) Migration, nothing before it.
        gfae_config(&mut e, 2, &MIGRATE).expect("(c) migrate");
        let c = e.cfg();
        assert_eq!((c[C_VERSION], c[C_THRESHOLD], c[C_FLAGS], rd_u32(&c, C_TIME_LOCK)), (LAYOUT_V5, 3, FLAG_OPEN_MODE, 0));
        assert_eq!(programdata_authority(&e, &pd), Some(vault), "(c) the key stays with the vault");
        // (d) A layout-5 Upgrade, M = 3.
        later_block(&mut e, &pd);
        let elf_d = [&elf[..], &[0u8; 128]].concat();
        let buf = elf_buffer(&mut e, &elf_d, &vault);
        let (p, keys) = vault_upgrade_payload(&e, &pd, &program, &buf, &Pubkey::new_unique(), &elf_d);
        let idx = e.finalized5(KIND_EXEC, &p).expect("(d) a v5 Upgrade by GfAe");
        e.approve5(idx, 0).unwrap();
        e.approve5(idx, 1).unwrap();
        hatch_sysvars(&mut e);
        assert_eq!(e.exec5(idx, &run_keys(&keys)), Err(err(VaultError::BelowThreshold)), "(d) 2 of 3");
        e.approve5(idx, 2).unwrap();
        e.exec5(idx, &run_keys(&keys)).expect("(d) v5 Upgrade");
        println!("V7_KEY_ORDER v5 Upgrade: {} CU", e.cu);
        assert_eq!(&e.get(&pd).data()[45..45 + elf_d.len()], &elf_d[..], "(d) the new binary");
        assert_eq!(programdata_authority(&e, &pd), Some(vault), "(d) the vault keeps the key");
        // (e) Out to a plain key, which signs; the hatch waits 24 h at least (propose5.rs) even at lock 0.
        let plain = e.funded(SOL);
        let keys = [(pd, 1), (vault, 2), (plain, 2), (lk, 0)];
        let idx = v1_propose(&mut e, &v1_payload(&keys, 7)).expect("(e) tag 7 to a plain key");
        let unlock = v1_approve(&mut e, idx, &[0, 1, 2]);
        assert!(unlock >= e.m.sysvars.clock.unix_timestamp + AUTH_MIN_LOCK_SECS as i64, "(e) the 24 h floor");
        e.now(unlock - 1);
        hatch_sysvars(&mut e);
        assert_eq!(e.run(&v1_signed(&e, idx, &keys)), Err(err(VaultError::TimeLocked)), "(e) before the wait");
        e.now(unlock);
        hatch_sysvars(&mut e);
        e.run(&v1_signed(&e, idx, &keys)).expect("(e) hand out");
        assert_eq!(programdata_authority(&e, &pd), Some(plain), "(e) the plain key holds the authority");
        assert_eq!(&e.get(&pd).data()[45..45 + elf_d.len()], &elf_d[..], "(e) the binary is untouched");
    }

    /// V7 (m1b-key-in-out.md section 3): GfAe as it is (v4, 3-of-4, lock 0, open mode) hands a program key back out
    /// on the legacy path too: SetAuthorityChecked (tag 7, payload version 4) to a plain key that signs, 3 approvals.
    /// Plain SetAuthority (tag 4) stays refused for every vault (32), as before.
    #[test]
    fn v7_gfae_v4_hands_a_key_out() {
        let lk = Pubkey::new_from_array(BPF_LOADER_UPGRADEABLE);
        let mut e = gfae_shape(Env::governance());
        let vault = e.vault;
        let (_, pd) = throwaway_programdata(&mut e, &vault);
        let plain = e.funded(SOL);
        let tag = |t: u8| {
            let mut p = exec_payload_v3(&[(pd, 1), (vault, 2), (plain, if t == 7 { 2 } else { 0 }), (lk, 0)], &[(3, vec![0, 1, 2], vec![t, 0, 0, 0])], &[], &[], &[]);
            p[0] = 4;
            p.push(0);
            p
        };
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &tag(4)), Err(err(VaultError::LoaderDenied)), "tag 4 refused");
        e.propose(ix::PROPOSE_EXEC, 1, &tag(7)).expect("tag 7 by GfAe at lock 0, open mode");
        for s in [0, 1, 2] {
            e.approve(1, s).unwrap();
        }
        let keys = vec![(pd, true), (vault, false), (plain, false), (lk, false)];
        let mut ix = e.execute_ix(1, &keys);
        ix.accounts[5 + 2].is_signer = true;
        e.run(&ix).expect("hand out on v4");
        assert_eq!(programdata_authority(&e, &pd), Some(plain), "the plain key holds the authority");
    }

    /// The other half of the rule (kept): an ordinary vault of the same GfAe shape, migrated (v5, open mode), cannot
    /// Upgrade (tag 3) any program, nor tag 7 V6's own ProgramData; both refused at Finalize (32). The universal hatch
    /// (tag 7 on another program's ProgramData) stays open to it. On layout 4 it cannot even propose a tag 3 (32).
    #[test]
    fn v7_ordinary_gfae_shape_has_no_loader_rights() {
        let mut e = gfae_shape(Env::new());
        assert!(!is_governance(&e.config.to_bytes()));
        let vault = e.vault;
        let elf = std::fs::read("test-pool/target/deploy/test_pool.so").expect("build the stand-in first");
        let (program, pd) = throwaway_program(&mut e, &elf, 64, &vault);
        let elf_v = [&elf[..], &[0u8; 64]].concat();
        let buf = elf_buffer(&mut e, &elf_v, &vault);
        let (mut p4, _) = vault_upgrade_payload(&e, &pd, &program, &buf, &Pubkey::new_unique(), &elf_v);
        p4[0] = 4;
        p4.truncate(p4.len() - 41); // a v4 payload has no SOL declaration
        assert_eq!(e.propose(ix::PROPOSE_EXEC, 1, &p4), Err(err(VaultError::LoaderDenied)), "v4 tag 3");
        let mut c = vec![1u8, 3, 0, 0];
        c.extend_from_slice(&0u32.to_le_bytes());
        c.push(FLAG_OPEN_MODE);
        c.push(1);
        c.extend_from_slice(e.proposer.as_ref());
        c.push(2);
        c.extend_from_slice(system_program::id().as_ref());
        c.extend_from_slice(&BPF_LOADER_UPGRADEABLE);
        // GOV-POINTER.md: any vault may list the loader; listing it grants nothing (the Upgrade above is still 32).
        e.propose(ix::PROPOSE_CONFIG, 1, &c).expect("v4: the loader on its list");
        let mut e = gfae_migrated(Env::new());
        let vault = e.vault;
        let (program, pd) = throwaway_program(&mut e, &elf, 64, &vault);
        let buf = elf_buffer(&mut e, &elf_v, &vault);
        let (p, _) = vault_upgrade_payload(&e, &pd, &program, &buf, &Pubkey::new_unique(), &elf_v);
        assert_eq!(e.finalized5(KIND_EXEC, &p).map(|_| ()), Err(err(VaultError::LoaderDenied)), "tag 3");
        let (_, _, mut keys) = v1_keys(&mut e, 2);
        let other = keys[0].0;
        keys[0].0 = Pubkey::new_from_array(OWN_PROGRAM_DATA);
        assert_eq!(v1_propose(&mut e, &v1_payload(&keys, 7)).map(|_| ()), Err(err(VaultError::LoaderDenied)), "tag 7 on V6's own ProgramData");
        keys[0].0 = other;
        v1_propose(&mut e, &v1_payload(&keys, 7)).expect("the hatch on another program's ProgramData");
    }

    /// `program` running `elf` under the upgradeable loader, its ProgramData sized for `elf` plus `room`, authority
    /// `auth`; V6 itself (already loaded by Env) gets only its ProgramData. Returns the ProgramData address.
    fn program_at(e: &mut Env, program: &Pubkey, elf: &[u8], room: usize, auth: &Pubkey) -> Pubkey {
        let lk = mollusk_svm::program::loader_keys::LOADER_V3;
        let (_, la) = mollusk_svm::program::create_keyed_account_for_builtin_program(&lk, "solana_bpf_loader_upgradeable_program");
        e.acc.insert(lk, AccountSharedData::from(la));
        let (pd, _) = Pubkey::find_program_address(&[program.as_ref()], &lk);
        let mut d = vec![3u8, 0, 0, 0];
        d.extend_from_slice(&7u64.to_le_bytes());
        d.push(1);
        d.extend_from_slice(auth.as_ref());
        d.extend_from_slice(elf);
        d.resize(45 + elf.len() + room, 0);
        let mut a = AccountSharedData::new(20 * SOL, d.len(), &lk);
        a.data_as_mut_slice().copy_from_slice(&d);
        e.acc.insert(pd, a);
        if program != &pid() {
            let mut pa = AccountSharedData::from(mollusk_svm::program::create_program_account_loader_v3(program));
            pa.set_lamports(SOL);
            e.acc.insert(*program, pa);
            e.m.add_program_with_loader_and_elf(program, &lk, elf);
        }
        hatch_sysvars(e);
        pd
    }

    /// T1.4: the governance vault (GfAe's shape, migrated: 3-of-4, lock 0, open mode, no loader on its list) upgrades
    /// the pool's ProgramData (the real mainnet pool ELF at 2v5B..., test-fixtures/pool) and V6's own, each by a loader
    /// Upgrade (tag 3) by CPI, refused with 2 approvals and executed with 3.
    #[test]
    fn v7_t1_4_governance_upgrades_v6_and_the_pool() {
        const POOL_ID: [u8; 32] = [0x1c, 0x74, 0x34, 0x20, 0xab, 0x9c, 0x49, 0x16, 0xcd, 0x37, 0xab, 0x6f, 0xf2, 0x52, 0x79, 0x35,
                                   0x21, 0x99, 0xe3, 0xb7, 0x9a, 0xe5, 0x1c, 0x29, 0x4e, 0xd6, 0xa1, 0xfc, 0xa6, 0xc6, 0xdf, 0x29];
        let mut g = gfae_migrated(Env::governance());
        let vault = g.vault;
        let v6_elf = std::fs::read("target/deploy/redacted_pq_vault.so").unwrap();
        let pool_elf = std::fs::read("test-fixtures/pool/pool_mainnet.so").expect("test-fixtures/pool/README.md");
        let pool = Pubkey::new_from_array(POOL_ID);
        // The pool first: after V6 upgrades itself, the test runtime (one slot) no longer runs V6 (the loader's
        // next-slot visibility), so nothing can follow it here.
        for (name, program, elf) in [("pool", pool, pool_elf), ("V6", pid(), v6_elf)] {
            let pd = program_at(&mut g, &program, &elf, 64, &vault);
            if name == "V6" {
                assert_eq!(pd.to_bytes(), OWN_PROGRAM_DATA, "V6's own ProgramData");
            }
            let new_elf = [&elf[..], &[0u8; 64]].concat();
            let buf = elf_buffer(&mut g, &new_elf, &vault);
            let (p, keys) = vault_upgrade_payload(&g, &pd, &program, &buf, &Pubkey::new_unique(), &new_elf);
            let idx = g.finalized5(KIND_EXEC, &p).unwrap_or_else(|e| panic!("{name}: finalize {e:?}"));
            g.approve5(idx, 0).unwrap();
            g.approve5(idx, 1).unwrap();
            hatch_sysvars(&mut g);
            assert_eq!(g.exec5(idx, &run_keys(&keys)), Err(err(VaultError::BelowThreshold)), "{name}: 2 of 3");
            g.approve5(idx, 2).unwrap();
            g.exec5(idx, &run_keys(&keys)).unwrap_or_else(|e| panic!("{name}: upgrade with 3 {e:?}"));
            println!("V7_T1_4 {name} upgrade by the governance vault: {} CU, {} B", g.cu, new_elf.len());
            assert_eq!(&g.get(&pd).data()[45..45 + new_elf.len()], &new_elf[..], "{name}: the new binary");
            assert_eq!(programdata_authority(&g, &pd), Some(vault), "{name}: the vault keeps the key");
            assert_eq!(g.get(&buf).lamports(), 0, "{name}: the buffer is drained to the spill account");
        }
    }

    /// T1.5, changed by GOV-POINTER.md: any vault may list the loader (so a vault that hands governance on keeps a
    /// valid config); the listing grants nothing, P11 still refuses an ordinary vault's Upgrade (v7_ordinary_gfae_shape_
    /// has_no_loader_rights). Other denied programs stay refused (14).
    #[test]
    fn v7_t1_5_loader_listed_grants_nothing() {
        let mut e = Env::v5(3, 2);
        e.open5(0, &allow_change(&[SYSTEM_PROGRAM, BPF_LOADER_UPGRADEABLE])).expect("the loader on an ordinary list");
        let mut e = Env::v5(3, 2);
        assert_eq!(e.open5(0, &allow_change(&[SYSTEM_PROGRAM, crate::ID])).map(|_| ()), Err(err(VaultError::DeniedProgram)), "this program");
        e.open5(0, &allow_change(&[SYSTEM_PROGRAM, TOKEN_PROGRAM])).expect("control: an ordinary list");
    }

    /// T1.8: on the governance vault (GfAe's shape, migrated), loader SetAuthority (4), Close (5), ExtendProgram (6) and ExtendProgramChecked
    /// (9) stay refused at Finalize (32), on another program's ProgramData and on V6's own. So its ProgramData can never
    /// grow from inside the vault (DESIGN-V7.md section 6 step 5).
    #[test]
    fn v7_t1_8_governance_loader_tags_refused() {
        let mut g = gfae_migrated(Env::governance());
        for own in [false, true] {
            for tag in [4u8, 5, 6, 9] {
                let (_, _, mut keys) = v1_keys(&mut g, 0); // no signing target: not a tag-7 shape
                if own {
                    keys[0].0 = Pubkey::new_from_array(OWN_PROGRAM_DATA);
                }
                assert_eq!(v1_propose(&mut g, &v1_payload(&keys, tag)).map(|_| ()), Err(err(VaultError::LoaderDenied)), "tag {tag}, own {own}");
            }
        }
    }

    /// V7 (audit-loop/v7/c1-c4.md C4a, replaces the retired spike_zero_copy_settings_apply): the largest settings change
    /// the rules allow, applied by the real program through OpenConfig5 and ExecuteConfig5. Every section present: six
    /// agents added with four assets each, both humans' roles, rules, veto, 8 proposers, 16 programs, no extras.
    /// Seven agents (the spike's case) cannot exist: with any agent the humans must number M + 1 >= 2 (invariant 30,
    /// v5.rs validate5), so 8 seats hold 6 agents at most; the 7-agent change is refused (8).
    #[test]
    fn v7_largest_settings_change_applies() {
        let assets = |s: u8| -> Vec<([u8; 32], u64, u64)> { (0..4u8).map(|k| ([16 * s + k; 32], 1_000, 1_000)).collect() };
        let change = |agents: &[u8]| -> Vec<u8> {
            let add = agents.iter().filter(|s| **s >= 2).fold(0u8, |a, s| a | 1 << s);
            let mut d = vec![3u8, SEC_ALL, 0, add];
            for s in 2..8u8 {
                if add & (1 << s) != 0 {
                    d.extend_from_slice(&leaf(s as usize, 0));
                    d.extend_from_slice(&[SCHEME_WOTS_K256_W16, 1, 0]);
                    d.extend(scope(K_PAY | K_SWAP, 86_400, &assets(s)));
                }
            }
            d.extend_from_slice(&[1, 1, 0]); // M 1, H 1, closed
            d.extend_from_slice(&GOV_MIN_TIME_LOCK_SECS.to_le_bytes());
            d.extend_from_slice(&[0, 0]); // veto off
            d.push(8);
            for j in 0..8u8 {
                d.extend_from_slice(&[0xc0 + j; 32]);
                d.extend_from_slice(&[j & 1, 2]);
            }
            d.push(16);
            for j in 0..16u8 {
                d.extend_from_slice(&[0x20 + j; 32]);
            }
            d.push(0); // extras
            d.push(0b11); // ROLES: seats 0 and 1
            for s in 0..2u8 {
                if agents.contains(&s) {
                    d.extend_from_slice(&[1, 0]);
                    d.extend(scope(K_PAY | K_SWAP, 86_400, &assets(s)));
                } else {
                    d.extend_from_slice(&[0, 1]); // human, shared seat
                }
            }
            d
        };
        let base = || {
            let mut e = Env::new();
            let mut p = Pol::humans(&e, 2, 1, 0);
            p.proposers[0].2 = 255;
            e.create5(&p.bytes()).unwrap();
            e
        };
        let mut e = base();
        let seven = change(&[1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(e.open5(0, &seven).map(|_| ()), Err(err(VaultError::InvalidMemberSet)), "7 agents: one human left");
        let mut e = base();
        let big = change(&[2, 3, 4, 5, 6, 7]);
        let idx = e.open5(0, &big).expect("OpenConfig5 of the largest change");
        let open_cu = e.cu;
        e.exec_config5(idx).expect("ExecuteConfig5 of the largest change (lock 0: quorum of 1 at open)");
        let exec_cu = e.cu;
        println!("V7_LARGEST_CHANGE rent {RENT_RATE}x{RENT_THRESHOLD}: draft {} B, OpenConfig5 {open_cu} CU, ExecuteConfig5 {exec_cu} CU", big.len());
        assert!(open_cu < 1_400_000 && exec_cu < 1_400_000);
        let c = e.cfg();
        assert_eq!((c[C_MEMBER_MASK], c[C_AGENT_MASK], c[C_SHARED_SEAT_MASK], c[C_PROPOSER_COUNT], c[C_ALLOWLIST_COUNT]), (0xff, 0xfc, 0b11, 8, 16));
        assert_eq!((c[C_THRESHOLD], rd_u32(&c, C_TIME_LOCK)), (1, GOV_MIN_TIME_LOCK_SECS));
        for s in 2..8usize {
            assert_eq!(rec(&c, s)[S_N_ASSETS], 4, "agent {s}");
        }
        validate5(&c, &e.config.to_bytes()).expect("the result passes invariant 38");
    }
