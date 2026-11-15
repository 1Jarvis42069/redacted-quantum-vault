//! Checksummed Winternitz One-Time Signatures (w=256, 256-bit keccak chains).
//!
//! v2 (2026-09-15): N 28→32. The 224-bit truncation existed only to fit a 1232-byte
//! transaction; Solana's 4096-byte tx v1 (SIMD-0296, mainnet 2026-09-15) removes that
//! constraint, so chains now use the full keccak-256 output (NIST L1-class, 128-bit quantum).
//!
//! This replaces the checksum-LESS `solana-winternitz` primitive (audit C-2).
//! The checksum is the whole point: without it, given one published signature an
//! attacker can forge a signature for any message whose digest is element-wise
//! dominated by the original — fatal for a multisig where approvals are revealed
//! on-chain *before* the spend. With the checksum, the message chains and the
//! checksum chains move in opposite directions, so no single forged message can
//! satisfy both at once.
//!
//! Layout: 32 message chains + 2 checksum chains = 34 chains, each a 32-byte
//! (256-bit) keccak hash chain of length 256. Signature = 34*32 = 1088B.
//! A member's Merkle-tree leaf = keccak256(all 34 pubkey scalars concatenated).

#[cfg(not(target_os = "solana"))]
use solana_nostd_keccak::hash as keccak;

/// keccak-256 via the runtime syscall, static-syscall aware (sBPF v3 programs).
#[cfg(target_os = "solana")]
#[inline(always)]
fn keccak(input: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let vals: [&[u8]; 1] = [input];
    unsafe { pinocchio::syscalls::sol_keccak256(vals.as_ptr() as *const u8, 1, out.as_mut_ptr()) };
    out
}

/// Scalar length (full keccak-256), bytes.
pub const N: usize = 32;
/// Message chains (one per byte of the 32-byte message digest).
pub const MSG_CHAINS: usize = 32;
/// Checksum chains. max checksum = 32*255 = 8160 < 2^16, so 2 base-256 digits.
pub const CK_CHAINS: usize = 2;
/// Total hash chains.
pub const CHAINS: usize = MSG_CHAINS + CK_CHAINS; // 34
/// Signature length in bytes.
pub const SIG_LEN: usize = N * CHAINS; // 1088

#[inline]
fn h(input: &[u8]) -> [u8; N] {
    keccak(input)
}

#[inline]
fn chain(mut v: [u8; N], times: u16) -> [u8; N] {
    for _ in 0..times {
        v = h(&v);
    }
    v
}

/// The 34 chain digits for a message: 32 message-digest bytes + 2 checksum bytes.
fn digits(message: &[u8]) -> [u16; CHAINS] {
    let d = keccak(message); // 32 bytes
    let mut out = [0u16; CHAINS];
    let mut csum: u32 = 0;
    for i in 0..MSG_CHAINS {
        out[i] = d[i] as u16;
        csum += 255 - d[i] as u32;
    }
    out[MSG_CHAINS] = ((csum >> 8) & 0xff) as u16;
    out[MSG_CHAINS + 1] = (csum & 0xff) as u16;
    out
}

/// Derive chain `i`'s private seed from a 32-byte master secret.
fn seed(master: &[u8; 32], i: usize) -> [u8; N] {
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(master);
    buf[32] = i as u8;
    h(&buf)
}

// ── Verify side (used on-chain; no secrets, no allocation) ──────────────────

/// Recover the signer's leaf commitment from a 1088-byte signature over `message`.
/// Compare the result to the member's Merkle leaf to verify membership.
pub fn recover_leaf(sig: &[u8; SIG_LEN], message: &[u8]) -> [u8; 32] {
    let dg = digits(message);
    let mut pubcat = [0u8; SIG_LEN];
    for i in 0..CHAINS {
        let mut s = [0u8; N];
        s.copy_from_slice(&sig[i * N..(i + 1) * N]);
        // pubkey scalar = chain(seed, 256) = chain(sig, digit)
        let p = chain(s, dg[i]);
        pubcat[i * N..(i + 1) * N].copy_from_slice(&p);
    }
    keccak(&pubcat)
}

// ── Full side (off-chain: keygen + signing) ─────────────────────────────────

/// The member's Merkle-tree leaf for a 32-byte master secret.
pub fn pubkey_leaf(master: &[u8; 32]) -> [u8; 32] {
    let mut pubcat = [0u8; SIG_LEN];
    for i in 0..CHAINS {
        let p = chain(seed(master, i), 256);
        pubcat[i * N..(i + 1) * N].copy_from_slice(&p);
    }
    keccak(&pubcat)
}

/// Sign `message` with a 32-byte master secret. ONE-TIME: never sign twice.
pub fn sign(master: &[u8; 32], message: &[u8]) -> [u8; SIG_LEN] {
    let dg = digits(message);
    let mut sig = [0u8; SIG_LEN];
    for i in 0..CHAINS {
        let s = chain(seed(master, i), 256 - dg[i]);
        sig[i * N..(i + 1) * N].copy_from_slice(&s);
    }
    sig
}

/// The same construction with 4-bit digits (w=16, the usual Winternitz parameter, as in XMSS / RFC 8391): 64 message
/// chains + 3 checksum chains, each 15 steps long. Against w=256 the signature is about twice as long (2144 B) and
/// checking it walks at most 960 hash steps instead of 8,160, which is what an approval costs on chain. The v4
/// vault signs with this one; the w=256 functions above stay for the older vault's tools.
pub mod w16 {
    use super::{h, keccak, N};

    /// Message chains (one per 4-bit digit of the 32-byte message digest).
    pub const MSG_CHAINS: usize = 64;
    /// Checksum chains. max checksum = 64*15 = 960 < 16^3, so 3 base-16 digits.
    pub const CK_CHAINS: usize = 3;
    pub const CHAINS: usize = MSG_CHAINS + CK_CHAINS; // 67
    /// Steps from a chain's seed to its public end.
    pub const STEPS: u8 = 15;
    pub const SIG_LEN: usize = N * CHAINS; // 2144
    /// The most hash steps a check can walk (see `verify_steps`).
    pub const MAX_VERIFY_STEPS: u16 = MSG_CHAINS as u16 * STEPS as u16; // 960

    #[inline]
    fn chain(mut v: [u8; N], times: u8) -> [u8; N] {
        for _ in 0..times {
            v = h(&v);
        }
        v
    }

    /// The 67 chain digits for a message: 64 digest digits (high half of each byte first) + 3 checksum digits.
    fn digits(message: &[u8]) -> [u8; CHAINS] {
        digits_of(&keccak(message))
    }

    fn digits_of(d: &[u8; 32]) -> [u8; CHAINS] {
        let mut out = [0u8; CHAINS];
        let mut csum: u16 = 0;
        for i in 0..32 {
            out[2 * i] = d[i] >> 4;
            out[2 * i + 1] = d[i] & 15;
            csum += (2 * STEPS - out[2 * i] - out[2 * i + 1]) as u16;
        }
        out[MSG_CHAINS] = (csum >> 8) as u8;
        out[MSG_CHAINS + 1] = ((csum >> 4) & 15) as u8;
        out[MSG_CHAINS + 2] = (csum & 15) as u8;
        out
    }

    /// Chain `i`'s private seed. The 16 keeps these seeds apart from the w=256 ones for the same master.
    fn seed(master: &[u8; 32], i: usize) -> [u8; N] {
        let mut buf = [0u8; 34];
        buf[..32].copy_from_slice(master);
        buf[32] = 16;
        buf[33] = i as u8;
        h(&buf)
    }

    /// Hash steps `recover_leaf` walks for this message: what a check costs on chain. 0..=960.
    pub fn verify_steps(message: &[u8]) -> u16 {
        digits(message).iter().map(|d| *d as u16).sum()
    }

    /// Recover the signer's leaf commitment from a 2144-byte signature over `message`.
    #[inline(never)]
    pub fn recover_leaf(sig: &[u8; SIG_LEN], message: &[u8]) -> [u8; 32] {
        let dg = digits(message);
        let mut pubcat = [0u8; SIG_LEN];
        for i in 0..CHAINS {
            let mut s = [0u8; N];
            s.copy_from_slice(&sig[i * N..(i + 1) * N]);
            // pubkey scalar = chain(seed, 15) = chain(sig, digit)
            pubcat[i * N..(i + 1) * N].copy_from_slice(&chain(s, dg[i]));
        }
        keccak(&pubcat)
    }

    /// The member's leaf for a 32-byte master secret.
    pub fn pubkey_leaf(master: &[u8; 32]) -> [u8; 32] {
        let mut pubcat = [0u8; SIG_LEN];
        for i in 0..CHAINS {
            pubcat[i * N..(i + 1) * N].copy_from_slice(&chain(seed(master, i), STEPS));
        }
        keccak(&pubcat)
    }

    /// Sign `message` with a 32-byte master secret. ONE-TIME: never sign twice.
    pub fn sign(master: &[u8; 32], message: &[u8]) -> [u8; SIG_LEN] {
        let dg = digits(message);
        let mut sig = [0u8; SIG_LEN];
        for i in 0..CHAINS {
            sig[i * N..(i + 1) * N].copy_from_slice(&chain(seed(master, i), STEPS - dg[i]));
        }
        sig
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn roundtrip_and_sizes() {
            assert_eq!((CHAINS, SIG_LEN, MAX_VERIFY_STEPS), (67, 2144, 960));
            let master = [7u8; 32];
            let leaf = pubkey_leaf(&master);
            let sig = sign(&master, b"approve this spend");
            assert_eq!(recover_leaf(&sig, b"approve this spend"), leaf);
            assert_ne!(recover_leaf(&sig, b"different"), leaf);
            assert_ne!(leaf, super::super::pubkey_leaf(&master), "not the w=256 key of the same master");
        }

        /// Vector byte-checked against the site's lib/pq-wots16.ts (`cargo test -- --nocapture` prints it).
        #[test]
        fn vector() {
            let hex = |b: &[u8]| b.iter().map(|x| std::format!("{:02x}", x)).collect::<std::string::String>();
            let master = [1u8; 32];
            let msg = b"redacted-pq-vault wots16 vector";
            let sig = sign(&master, msg);
            std::println!("wots16 vector master=[1;32] leaf={} sig_keccak={} steps={}", hex(&pubkey_leaf(&master)), hex(&keccak(&sig)), verify_steps(msg));
        }

        /// What a holder of one signature can do is hash its chain values further, which reaches exactly the
        /// digests whose digits are all the same or SMALLER. Any such digest has a larger checksum, so at least one
        /// of its three checksum digits is LARGER: a chain that would have to be walked backward.
        #[test]
        fn lowering_message_digits_raises_a_checksum_digit() {
            let mut tried = 0;
            for round in 0u32..5000 {
                let (a, r) = (keccak(&round.to_le_bytes()), keccak(&[&round.to_le_bytes()[..], &[1]].concat()));
                let mut b = a;
                for i in 0..32 {
                    // every 4th round lowers one digit by one, the others lower many digits at once
                    if round % 4 != 0 || i == (r[0] % 32) as usize {
                        b[i] = if round % 4 == 0 { a[i] - (a[i] & 15).min(1) } else { ((a[i] >> 4).min(r[i] >> 4) << 4) | (a[i] & 15).min(r[i] & 15) };
                    }
                }
                if b == a {
                    continue;
                }
                let (da, db) = (digits_of(&a), digits_of(&b));
                assert!((0..MSG_CHAINS).all(|i| db[i] <= da[i]));
                assert!((MSG_CHAINS..CHAINS).any(|i| db[i] > da[i]), "digest b is reachable from a's signature");
                tried += 1;
            }
            assert!(tried > 4000);
        }

        #[test]
        fn checksum_blocks_domination() {
            for k in 0u32..2000 {
                let a = digits(&k.to_le_bytes());
                let b = digits(&(k + 1_000_000).to_le_bytes());
                let reachable = (0..CHAINS).all(|i| b[i] <= a[i]);
                assert!(!reachable, "message b could be signed from a's signature");
                assert!(verify_steps(&k.to_le_bytes()) <= MAX_VERIFY_STEPS);
                let csum: u16 = a[..MSG_CHAINS].iter().map(|d| (STEPS - d) as u16).sum();
                assert_eq!(((a[64] as u16) << 8) | ((a[65] as u16) << 4) | a[66] as u16, csum);
            }
            let master = [9u8; 32];
            let sig = sign(&master, b"pay 1 sol to alice");
            for k in 0u32..100 {
                let m2 = [&b"pay 1 sol to mallory "[..], &k.to_le_bytes()].concat();
                assert_ne!(recover_leaf(&sig, &m2), pubkey_leaf(&master));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_recover_roundtrip() {
        let master = [7u8; 32];
        let msg = b"approve this spend";
        let leaf = pubkey_leaf(&master);
        let sig = sign(&master, msg);
        assert_eq!(recover_leaf(&sig, msg), leaf);
        // wrong message -> different leaf
        assert_ne!(recover_leaf(&sig, b"different"), leaf);
    }

    #[test]
    fn sizes_are_256_bit() {
        assert_eq!(N, 32);
        assert_eq!(SIG_LEN, 1088);
        let master = [1u8; 32];
        let leaf = pubkey_leaf(&master);
        // Vector printed by `cargo test -- --nocapture` and byte-checked against ui/wots.mjs + pq-wots.ts.
        std::println!("wots256 vector master=[1;32] leaf={}", leaf.iter().map(|b| std::format!("{:02x}", b)).collect::<std::string::String>());
        assert_ne!(leaf, [0u8; 32]);
    }

    #[test]
    fn forgery_resistance_checksum_blocks_domination() {
        // Given a signature for m1, an attacker tries to forward-hash chains to
        // forge m2. The checksum chains move opposite the message chains, so for
        // any m2 != m1 at least one chain would require walking BACKWARD (impossible).
        let master = [9u8; 32];
        let m1 = b"pay 1 sol to alice";
        let sig1 = sign(&master, m1);
        let leaf = pubkey_leaf(&master);
        assert_eq!(recover_leaf(&sig1, m1), leaf);

        // Forge attempt: take sig1's chains and forward-hash each by a few steps,
        // then check no resulting message accidentally verifies as a different msg.
        // (Exhaustive forgery is infeasible; here we assert the primitive at least
        // rejects sig1 as a signature for any of a batch of other messages.)
        for k in 0u32..100 {
            let mut m2 = Vec::from(*b"pay 1 sol to mallory ");
            m2.extend_from_slice(&k.to_le_bytes());
            assert_ne!(recover_leaf(&sig1, &m2), leaf, "sig1 verified for a different message");
        }
    }
}
