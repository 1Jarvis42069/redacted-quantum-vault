> **Historical (v3 and earlier). Not the deployed program.** See `SECURITY.md` and `README.md` for the program as it is.

# Redacted PQ Vault — quantum-resistant multisig (MVP design)

**Goal:** the first private *multisig* on Solana hardened against both quantum threats —
post-quantum **confidentiality** (Arcium MPC, already in Redacted) + post-quantum
**spend authorization** (this: hash-based Winternitz signatures).

**Decision (2026-06-21):** build the **WOTS** route. Falcon syscall (SIMD-0461) is still
in review, NOT on mainnet — so reusable-lattice is unavailable today. WOTS ships now.

## Proven foundation (verified locally 2026-06-21)
`solana-winternitz-vault` (Dean Little / Blueshift) — pinocchio program,
`solana-winternitz` WOTS crate, 224-bit truncated Keccak (176-bit PQ security to fit the
1232B tx limit). **Builds to a deployable .so, 3/3 tests pass, single-sig spend = 517,836 CU
(37% of the 1.4M budget).** It's single-signer + lamports-only + unaudited.

## What's novel (= the IP / the defensible "first")
Single-signer WOTS vaults exist. A **WOTS M-of-N multisig** does not. That's the build.

## MVP architecture
1. **Membership:** vault PDA seeded by a Merkle root over the N members' WOTS public keys
   (+ threshold M + policy). Recover each signer's WOTS pubkey from its signature, prove
   membership against the root.
2. **Spend:** requires M valid WOTS signatures over the canonical spend message
   (amount, destination, vault nonce — binds against replay/malleability, as the
   foundation's split_vault already does for one key).
3. **One-time-key rotation (the core problem):** reuse the foundation's **split_vault**
   primitive — every spend closes the vault and opens fresh vaults with new per-member
   WOTS keypairs, preserving an unbroken quantum-resistant chain. Program enforces
   single-use. (Alt: XMSS-style Merkle-batched pre-generated one-time keys per member to
   amortize rotation UX.)
4. **CU budget:** measured 518K CU for M=1. M=2-3 likely fits under 1.4M; if tight, split
   signature verification across instructions or request max CU. Measure per added signer.
5. **Assets:** v1 native SOL (like the foundation); v2 SPL via a token-vault PDA.

## Lowest-risk v1: hybrid co-signature
Ship **Ed25519 (Squads-v4) + WOTS co-signature** first — classical security *now* (Squads,
audited) with the quantum-resistant authorization layer added on top. A spend needs both the
normal Squads threshold AND the WOTS proof. This is shippable, conservative, and lets the
pure-WOTS multisig mature behind it.

## Honest claim gating (do NOT overclaim)
- ✅ "first private multisig on Solana with post-quantum protection on confidentiality AND
  spend authorization."
- ✅ Solana is structurally worse than BTC/ETH (address = pubkey → every signed address is a
  Shor target). We fix both layers.
- ❌ NOT "audited," NOT "production-grade," NOT "256-bit" (current 176-bit; foundation
  unaudited; threat is forward-only — Shor once a CRQC exists, not harvest-now).

## CRITICAL CONSTRAINT (discovered from foundation code 2026-06-21)
A single WOTS signature is **896 bytes**; Solana's tx limit is **1232 bytes** → **only ONE
WOTS sig fits per transaction.** Therefore M-of-N CANNOT be one tx. The multisig MUST be a
**stateful, multi-transaction approval flow.** Foundation patterns confirmed:
- Vault = a 0-space PDA holding lamports; ownership proven cryptographically (no stored key).
- Spend = `signature.recover_pubkey(&message).merklize()` → compare to the PDA-seed hash via a
  fast `hashv(hash||bump||ID||"ProgramDerivedAddress") == vault.key()` equivalence check.
- Message binds amount + destination(s) → replay/malleability safe. WOTS is one-time.

## Refined multisig instruction set (multi-tx state machine)
1. `create_multisig` — config PDA seeded by `merkle_root(member WOTS pubkey-hash leaves)`;
   stores {merkle_root[32], threshold M, member_count N}.
2. `propose` — create a proposal PDA: {spend message (amount,dest,nonce), approvals bitmap, count}.
3. `approve` — ONE member per tx: submit a WOTS sig over the proposal message + a Merkle proof of
   membership → recover pubkey, merklize → verify membership against root → mark that leaf in the
   bitmap (reject double-approve) → count++. (Each member's WOTS key consumed here = one-time.)
4. `execute` — when count ≥ M: move funds, then rotate members to fresh WOTS keypairs (split into
   fresh per-member leaves; new config PDA with the new root) to preserve the unbroken PQ chain.
Each approve = 1 sig = fits 1232B. CU headroom: single-sig verify measured ~460-503K of 1.4M.

## Build order
1. Fork the foundation into this repo; get it building here.
2. Extend state: member set + threshold + Merkle root of WOTS pubkeys.
3. `propose`/`approve` instructions collecting M WOTS sigs; verify + membership-check.
4. Rotation via split into fresh per-member vaults; enforce single-use.
5. Mollusk tests for 2-of-3; measure CU per signer.
6. SPL support; then the Ed25519+WOTS hybrid wrapper for the conservative v1.

## Open questions (from the research)
- Reconcile one-time WOTS with Squads-v4 member/threshold/spending-limit semantics + UX cost.
- Re-check SIMD-0461 (Falcon syscall) — if it ships, a reusable Falcon multisig may beat WOTS.
- Audit path / 176-bit risk vs waiting for SIMD-0296 (4096B tx → full 256-bit).
- Hash-based (STARK/FRI) ZK proof-of-PQ-sig that avoids the EC-SNARK forgery trap.
