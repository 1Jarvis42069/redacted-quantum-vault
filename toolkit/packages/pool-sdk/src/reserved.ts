import type { PublicKey } from "@solana/web3.js";
import { DESTINATION_BELOW_RENT_TEXT, PoolError } from "./errors.ts";
import { assertLiveRent } from "./fees.ts";
import { nullifierPda, poolPda } from "./layout.ts";

/**
 * Solana runtime reserved account keys that the runtime demotes to read-only by address
 * (regardless of whether an account exists, its owner, or its executable flag).
 *
 * Source (active + pending union, matching `ReservedAccountKeys::all_keys_iter()`):
 * - `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/solana-sdk-2.1.0/src/reserved_account_keys.rs:151-190`
 *   (16 builtin programs, 12 sysvars, 2 other: NativeLoader and Sysvar owner)
 * - `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/solana-sdk-ids-3.1.0/src/lib.rs:56-58` and
 *   `agave-feature-set-4.4.1/src/lib.rs:1220` (`secp256r1_program`, SIMD-0075 `enable_secp256r1_precompile`)
 */
export const RESERVED_ACCOUNT_KEYS: ReadonlySet<string> = new Set([
  // Builtin programs
  "AddressLookupTab1e1111111111111111111111111", // address_lookup_table::program::id()
  "BPFLoader2111111111111111111111111111111111", // bpf_loader::id()
  "BPFLoader1111111111111111111111111111111111", // bpf_loader_deprecated::id()
  "BPFLoaderUpgradeab1e11111111111111111111111", // bpf_loader_upgradeable::id()
  "ComputeBudget111111111111111111111111111111", // compute_budget::id()
  "Config1111111111111111111111111111111111111", // config::program::id()
  "Ed25519SigVerify111111111111111111111111111", // ed25519_program::id()
  "Feature111111111111111111111111111111111111", // feature::id()
  "LoaderV411111111111111111111111111111111111", // loader_v4::id()
  "KeccakSecp256k11111111111111111111111111111", // secp256k1_program::id()
  "Secp256r1SigVerify1111111111111111111111111", // secp256r1_program::id() (SIMD-0075)
  "StakeConfig11111111111111111111111111111111", // stake::config::id()
  "Stake11111111111111111111111111111111111111", // stake::program::id()
  "11111111111111111111111111111111",            // system_program::id()
  "Vote111111111111111111111111111111111111111", // vote::program::id()
  "ZkE1Gama1Proof11111111111111111111111111111", // zk_elgamal_proof_program::id()
  "ZkTokenProof1111111111111111111111111111111", // zk_token_proof_program::id()

  // Sysvars
  "SysvarC1ock11111111111111111111111111111111", // sysvar::clock::id()
  "SysvarEpochRewards1111111111111111111111111", // sysvar::epoch_rewards::id()
  "SysvarEpochSchedu1e111111111111111111111111", // sysvar::epoch_schedule::id()
  "SysvarFees111111111111111111111111111111111", // sysvar::fees::id()
  "Sysvar1nstructions1111111111111111111111111", // sysvar::instructions::id()
  "SysvarLastRestartS1ot1111111111111111111111", // sysvar::last_restart_slot::id()
  "SysvarRecentB1ockHashes11111111111111111111", // sysvar::recent_blockhashes::id()
  "SysvarRent111111111111111111111111111111111", // sysvar::rent::id()
  "SysvarRewards111111111111111111111111111111", // sysvar::rewards::id()
  "SysvarS1otHashes111111111111111111111111111", // sysvar::slot_hashes::id()
  "SysvarS1otHistory11111111111111111111111111", // sysvar::slot_history::id()
  "SysvarStakeHistory1111111111111111111111111", // sysvar::stake_history::id()

  // Other
  "NativeLoader1111111111111111111111111111111", // native_loader::id()
  "Sysvar1111111111111111111111111111111111111", // sysvar::id()
]);

export const DESTINATION_RESERVED_TEXT =
  "The destination is a Solana runtime-reserved address; a payout to it cannot be write-locked.";
export const DESTINATION_IS_PROGRAM_TEXT =
  "The destination is the pool program account; a program account cannot receive a payout.";
export const DESTINATION_IS_NULLIFIER_TEXT =
  "The destination is this note's own nullifier account; paying it would strand the funds in the tombstone.";
export const DESTINATION_UNWRITABLE_TEXT =
  "The destination failed the simulated transfer writability probe and cannot be credited on chain.";

export function isReservedAccountKey(key: PublicKey | string): boolean {
  return RESERVED_ACCOUNT_KEYS.has(typeof key === "string" ? key : key.toBase58());
}

export interface CheckRecipientOpts {
  programId: PublicKey;
  nullifierHash?: Uint8Array | null;
  toRecipient?: bigint | null;
  /** Live 0-byte account rent from getMinimumBalanceForRentExemption(0); required whenever toRecipient is checked. */
  emptyAccountRentLamports?: bigint;
}

/**
 * Shared recipient check (D5-1, A6-L2, D6-1): requires `programId` and refuses Solana runtime-reserved keys,
 * the pool program itself, the note's own nullifier PDA (A-L2), and payouts below the live rent(0) floor.
 * Called by checkExit, checkFresh, planExit, planCreditFromNote (CLI/MCP), checkExitIntent, and POST /api/pool/relay
 * before any plan is saved or proof is made.
 */
export function checkRecipient(recipient: PublicKey, opts: CheckRecipientOpts): void {
  if (!opts?.programId) {
    throw new PoolError("CONFIG", "The pool program id is required to check a recipient.");
  }
  if (isReservedAccountKey(recipient)) {
    throw new PoolError("DESTINATION_RESERVED", DESTINATION_RESERVED_TEXT);
  }
  if (recipient.equals(opts.programId)) {
    throw new PoolError("DESTINATION_IS_PROGRAM", DESTINATION_IS_PROGRAM_TEXT);
  }
  if (opts.nullifierHash) {
    const ownNullifier = nullifierPda(opts.programId, poolPda(opts.programId), opts.nullifierHash).key;
    if (recipient.equals(ownNullifier)) {
      throw new PoolError("DESTINATION_IS_NULLIFIER", DESTINATION_IS_NULLIFIER_TEXT);
    }
  }
  if (opts.toRecipient !== undefined && opts.toRecipient !== null) {
    const minRent = assertLiveRent(opts.emptyAccountRentLamports, "empty account rent (rent(0))");
    if (opts.toRecipient < minRent) {
      throw new PoolError("DESTINATION_BELOW_RENT", DESTINATION_BELOW_RENT_TEXT, null, {
        toRecipient: opts.toRecipient.toString(),
        min: minRent.toString(),
      });
    }
  }
}
