import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { PoolError } from "./errors.ts";
import { CONFIG_BYTES, CONFIG_VERSION, configPda } from "./layout.ts";

/**
 * V7 B2 (DESIGN-V7 3.2, owner 12-10 scope): the pool's entry-only pause. The pool's governance vault pauses (op 57)
 * and unpauses (op 58), effective at once, with no expiry. While paused the program refuses only new value: a deposit
 * (op 53) and the birth of a top-up session (op 43, sign 1), both with error 196. A top-up session born before the pause
 * does not pay in either: its op 41 lands, moves nothing and records the refusal in the session (PAUSE_REFUSED_BIT,
 * race.ts). That record is final (a later op 41 fails with 197, also after the unpause); op 45 then returns the stake
 * to the payer, so the user does not pay for the pause. Every exit (withdraw, private transfer, refund, reclaim,
 * append) keeps working.
 * Config layout (pool lifecycle.rs): [8..40] the governance vault (check_governance: the only signer ops 57 and 58
 * accept), [180] paused (0 open; the program counts any nonzero value as paused).
 */
export const OP_PAUSE = 57;
export const OP_UNPAUSE = 58;
export const CONFIG_PAUSED_OFF = 180;
export const CONFIG_GOVERNANCE_OFF = 8;
/** reviewSession's PAUSED blocker (a deposit or a top-up start while paused), worded as the site's notice. */
export const PAUSED_NOTICE = "Deposits are paused. Withdrawals work.";
export const PAUSED_TEXT = "New deposits and top-ups are paused. Withdrawals and private transfers still work.";

export interface PauseState {
  /** The program refuses deposits and top-up births, and records (and so ends) top-up payouts, while true. */
  paused: boolean;
  /** The pool's governance vault (Config[8..40], set by op 47), base58: the only signer that can pause or unpause. */
  governance: string;
}

/** Decode the pause byte of the 256-byte Config account. Like the program's check_config (lifecycle.rs), anything that
 *  is not a 256-byte version-2 Config is refused (BAD_CONFIG_STATE), never read as "open". */
export function decodePauseState(config: Uint8Array): PauseState {
  if (config.length !== CONFIG_BYTES) throw new PoolError("BAD_CONFIG_STATE", `The config account is ${config.length} bytes, not ${CONFIG_BYTES}.`);
  if (config[0] !== CONFIG_VERSION) throw new PoolError("BAD_CONFIG_STATE", `The config version is ${config[0]}, not ${CONFIG_VERSION}.`);
  return { paused: config[CONFIG_PAUSED_OFF] !== 0, governance: new PublicKey(config.subarray(CONFIG_GOVERNANCE_OFF, CONFIG_GOVERNANCE_OFF + 32)).toBase58() };
}

const ix = (programId: PublicKey, governanceVault: PublicKey, op: number) => new TransactionInstruction({
  programId,
  keys: [
    { pubkey: configPda(programId), isSigner: false, isWritable: true },
    { pubkey: governanceVault, isSigner: true, isWritable: false },
  ],
  data: Buffer.from([op]),
});

/** Op 57, signed by the pool's governance vault: pause new deposits and top-ups until op 58. */
export function pauseIx(programId: PublicKey, governanceVault: PublicKey): TransactionInstruction {
  return ix(programId, governanceVault, OP_PAUSE);
}

/** Op 58, signed by the pool's governance vault: open deposits and top-ups again. */
export function unpauseIx(programId: PublicKey, governanceVault: PublicKey): TransactionInstruction {
  return ix(programId, governanceVault, OP_UNPAUSE);
}

/** Op 67 (pool lifecycle.rs hand_over_governance; V7 r4 DESIGN-HANDOVER-SIMPLE.md): hand the pool's governance
 *  (Config[8..40]) to the vault of `newConfig`, by an ordinary proposal of the governance vault. Accounts: [config
 *  writable, governance signer, the new vault's settings (a live layout-5 vault config of the vault program)]. Data:
 *  67 || new vault (33 B). Every pending pool schedule is cleared. Errors 51 (not the governance), 52 (bad data, or the
 *  new vault is the governance now), 203 (the settings are not a live vault's, or not the named vault's). */
export const OP_HAND_OVER_GOVERNANCE = 67;
/** The vault program, the same on every cluster (lifecycle.rs VAULT_PROGRAM). */
export const VAULT_PROGRAM = new PublicKey("71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK");
/** The vault of a vault-program settings account: PDA [settings, "vault"]. */
export const vaultOfConfig = (config: PublicKey) => PublicKey.findProgramAddressSync([config.toBuffer(), Buffer.from("vault")], VAULT_PROGRAM)[0];
export function governanceHandoverIx(programId: PublicKey, governanceVault: PublicKey, newConfig: PublicKey): TransactionInstruction {
  const newVault = vaultOfConfig(newConfig);
  if (newVault.equals(governanceVault)) throw new PoolError("BAD_GOVERNANCE_DATA", "The handover names another vault, not the governance vault.");
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: configPda(programId), isSigner: false, isWritable: true },
      { pubkey: governanceVault, isSigner: true, isWritable: false },
      { pubkey: newConfig, isSigner: false, isWritable: false },
    ],
    data: Buffer.from([OP_HAND_OVER_GOVERNANCE, ...newVault.toBytes()]),
  });
}
