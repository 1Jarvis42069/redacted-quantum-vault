import { VAULT_LOCALNET } from "./local-deployment.ts";
// Program v5 constants (program ~/redacted-pq-vault-onepush, branch one-push: src/lib.rs, src/state.rs, src/v5.rs,
// src/message.rs; ONE-PUSH-DESIGN-v4.md section 1). Byte offsets are the program's, little-endian throughout.
import { PublicKey } from "@solana/web3.js";

/** Same program id as v4: the upgrade keeps the address (lib.rs ID). */
export const PROGRAM_ID = new PublicKey(VAULT_LOCALNET?.program ?? "71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK");

export const IX5 = {
  PROPOSE5: 21, APPEND5: 22, FINALIZE5: 23, APPROVE5: 24, VETO5: 25, OPEN_CONFIG5: 26, EXECUTE_EXEC5: 27, EXECUTE_CONFIG5: 28,
  EXECUTE_INTENT5: 29, CANCEL5: 30, RETIRE5: 31, ADVANCE5: 32, CREATE_MULTISIG5: 33, DRAFT_WRITE5: 34, DRAFT_CLOSE5: 35,
} as const;

export const KIND_EXEC = 0;
export const KIND_CONFIG = 1;
export const KIND_INTENT = 2;
export const STATUS_UPLOADING = 0;
export const STATUS_ACTIVE = 1;
export const STATUS_VETOED = 2;
export const CLASS_NONE = 0;
export const CLASS_PAYMENT = 1;
export const CLASS_SWAP = 2;

export const ACTION_APPROVE = 1;
export const ACTION_VETO = 2;
export const ACTION_OPEN_CONFIG = 3;
export const ACTION_BURN = 4;

export const LANE_BIT = 1n << 63n;
export const MAX_MEMBERS = 8;
export const MAX_PROPOSERS5 = 8;
export const MAX_ALLOWLIST = 16;
export const MAX_KEYS = 56;
export const MAX_IX = 16;
export const MAX_PAYLOAD = 10_200;
export const MAX_ADVANCE = 20;
export const MIN_PERIOD_SECS = 3_600;
export const MAX_TIME_LOCK_SECS = 1_209_600;
export const MAX_VALIDITY_SECS = 2_592_000;
export const MIN_EXEC_WINDOW_SECS = 3_600;
export const CANCEL_DELAY_SECS = 3_600;
export const UPLOAD_WINDOW_SECS = 3_600;
export const COUNT0_CANCEL_MIN_AGE_SECS = 120;
export const SCHEME_WOTS_K256_W16 = 2;
/** wots::w16::SIG_LEN: 67 chains × 32 bytes. */
export const WOTS_SIG_LEN = 2_144;
export const MSG6_LEN = 245;
export const LEGACY_MSG_LEN = 211;
export const FLAG_OPEN_MODE = 1;
export const SCOPE_PAYMENT = 1;
export const SCOPE_SWAP = 2;

export const VOTE_DOMAIN = new TextEncoder().encode("redacted-pq-vault:vote:v6");
export const POLICY_DOMAIN = new TextEncoder().encode("redacted-pq-vault:policy:v6");
export const ID_TAG = new TextEncoder().encode("redacted-pq-vault:id:v1");

export const CONFIG5_SPACE = 5_120;
export const PROPOSAL_SPACE = 512;
export const BUFFER_HEADER = 40;
export const TYPE_CONFIG = 1;
export const TYPE_PROPOSAL = 2;
export const TYPE_BUFFER = 3;
export const TYPE_DRAFT = 4;

/** Config layout 5 (1.3). */
export const C5 = {
  TYPE: 0, VERSION: 1, BUMP: 2, VAULT_BUMP: 3, THRESHOLD: 4, MEMBER_COUNT: 5, MEMBER_MASK: 6, FLAGS: 7, PROPOSER_COUNT: 8,
  ALLOWLIST_COUNT: 9, TIME_LOCK: 12, OPEN_NONCE: 16, LAST_NONCE: 24, MULTISIG_ID: 32, VAULT: 64, SCHEME: 96, SLOT_EPOCH: 104,
  LEAVES: 136, PROPOSERS: 392, ALLOWLIST: 520, SETTINGS_EPOCH: 1032, VETO_THRESHOLD: 1036, HUMAN_FLOOR: 1037, AGENT_MASK: 1038,
  AGENT_VETO_MASK: 1039, LANE_BITS: 1040, EXTRA_COUNT: 1041, MEMBER_DEVICE_MASK: 1042, SHARED_SEAT_MASK: 1043, RESERVED5: 1044,
  POLICY_DIGEST: 1048, NEXT_EXEC: 1080, HEAD_SINCE: 1088, LAST_LANE: 1096, PROPOSERS_HI: 1104, PROPOSER_LIMIT: 1232,
  PROPOSER_OPEN: 1240, EXTRAS: 1272, AGENT_SCOPE: 2808, AUTH_MIN: 4728, AUTH_FLAGS: 4732, TAIL: 4736,
} as const;
/** D2 guard flag (v5.rs C_AUTH_FLAGS): Token-2022 extension instructions (tags 25 and up) do not count as authority moves. */
export const AUTH_T22_EXEMPT = 1;
export const EXTRA_SLOT = 96;
export const SCOPE_LEN = 240;
export const ASSET_LEN = 56;

/** Proposal version 5 (1.6); 0..160 and 192..224 keep their v4 meaning. */
export const P5 = {
  TYPE: 0, BUMP: 1, KIND: 2, STATUS: 3, COUNT: 4, BITMAP: 5, TIME_LOCK: 8, BUF_LEN: 12, BUF_WRITTEN: 16, NONCE: 24,
  CREATED_AT: 32, VALID_UNTIL: 40, THRESHOLD_AT: 48, LAST_APPROVAL: 56, CONFIG: 64, PROPOSER: 96, BUFFER: 128,
  VERSION: 160, ADMISSION: 161, ADMISSION_SLOT: 162, VETOES: 163, AGENT_TARGETS: 164, CLASS: 165, EXTRAS_USED: 166,
  EPOCH: 168, N_DECL: 172, VETOED_AT: 176, PAYLOAD_HASH: 192, DECL: 224,
} as const;

export const SYSTEM_PROGRAM = new PublicKey("11111111111111111111111111111111");
/** Never a call target of the vault (state.rs is_denied_program): the loaders, compute budget, the signature precompiles
 *  and the vault program itself. Any vault may LIST the upgradeable loader (v5.rs validate5; listing grants nothing):
 *  only the governance vault the on-chain pointer names may call it for an Upgrade or for the vault program's own
 *  upgrade authority (rule P11, governance.ts). */
export const UPGRADEABLE_LOADER5 = "BPFLoaderUpgradeab1e11111111111111111111111";
export const DENIED_PROGRAMS5: readonly string[] = ["BPFLoader1111111111111111111111111111111111", "BPFLoader2111111111111111111111111111111111", UPGRADEABLE_LOADER5,
  "LoaderV411111111111111111111111111111111111", "NativeLoader1111111111111111111111111111111", "ComputeBudget111111111111111111111111111111",
  "Ed25519SigVerify111111111111111111111111111", "KeccakSecp256k11111111111111111111111111111", "Secp256r1SigVerify1111111111111111111111111", PROGRAM_ID.toBase58()];
export const TOKEN_PROGRAM = new PublicKey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
export const TOKEN_2022_PROGRAM = new PublicKey("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
export const ASSOCIATED_TOKEN_PROGRAM = new PublicKey("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
export const NATIVE_MINT = new PublicKey("So11111111111111111111111111111111111111112");
// Mint and decimals from test/fixtures/jupiter-cash/cash-mint-account.json.
export const CASH_MINT = new PublicKey("CASHx9KJUStyftLFWGvEVf59SGeG9sh5FfcnZMVPCASH");
export const CASH_DECIMALS = 6;
export const JUPITER = new PublicKey("JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4");

export const IN_NATIVE = 1, OUT_NATIVE = 2, IN_PRIVATE = 4, OUT_PRIVATE = 8;

/** The cluster byte of every v6 message (state.rs CLUSTER: the mainnet build is 1). */
export const CLUSTER = { devnet: 0, mainnet: 1 } as const;
export type ClusterName = keyof typeof CLUSTER;
/** The genesis hash of each cluster (getGenesisHash): a reader that names a cluster must answer for it. */
export const GENESIS: Record<ClusterName, string> = { devnet: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG", mainnet: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d" };
