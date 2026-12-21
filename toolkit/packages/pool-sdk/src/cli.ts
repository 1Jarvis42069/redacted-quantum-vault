#!/usr/bin/env node
import { anchorRecoveryRoot } from "./review.ts";
import { abandonUnsentSpend, newSpendRecord, readSpendRecovery, recoverSpend, recoveredSpendFile, advanceSpend, canUndoSpend, reproveUnsentSpend, type SpendRecord } from "./spend-progress.ts";
import { RELAY_START_DELAY_CODE, selectRelayTransport, submitRelayUpload, spendConnection, assertRelaySpendEnabled, unpadUpload } from "./relay.ts";
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { socksFetch } from "./tor.ts";
import { FLOAT_PER_ACTION_LAMPORTS, NOTE_ACTION_FEE_TEXT, RELAYED_TRANSFER_LEFTOVER_TEXT, assertLiveRent, feeLines } from "./fees.ts";
import { Connection, PublicKey } from "@solana/web3.js";
import { hex, unhex } from "./bytes.ts";
import { CROWD_UNIT, FLOAT_FEE_LAMPORTS, NOTE_PAID_CREDIT_ACCEPTED, spendEnabled, abandonExit, confirmDeposit, confirmExit, crowdFor, noteById, noteFileBalance, planCreditFromNote, planDepositNote, planExit, checkExitAccount, readExitAccount } from "./anon.ts";
import { readNoteTree } from "./notetree.ts";
import { indexNoteTree, leavesFromFile, type HistoryFile, type Rpc } from "./indexer.ts";
import { decodeSnapshot, encodeSnapshot, loadLeaves, loadLeavesOnChain } from "./snapshot.ts";
import { PoolError, QUEUE_TEXT, REPROVE_TEXT, DESTINATION_BELOW_RENT_TEXT } from "./errors.ts";
import { LIVE_ROOT_SUPPORTED, POOL_SPEND_PROVER_SHA256, checkWasmDomain, poolProgramProblem, clusterFromGenesis, loadWasmFromBytes, proveNode, proverSha256, verifyWasmPin, type PoolCluster } from "./prover.ts";
import { CREDIT_PROVER_SHA256, checkProverBytes, creditFromSeed, creditProveRequest, creditRoots, digestFromHex, encodeCreditCode, newCreditSeed, parseCreditCode, parseCreditPublic } from "./credit.ts";
import { WARNING_TEXT, buildDeposit, buildFloatTopup, buildPlan } from "./plan.ts";
import { DEFAULT_LEVEL, IMMEDIATE_RELAY_TEXT, LOW_LEVEL_TEXT, depositsSince, privacyStatus, readNoteCount, type PrivacyLevel } from "./privacy.ts";
import { PIECE_LAMPORTS, PIECE_TEXT, pieceNoteLamports, pieceReserveLamports, splitPieces } from "./pieces.ts";
import { CAP_TREE_COUNT, CAP_TX_CAPPED_T192, CONFIG_CONTRIB_OFF, nullifierPda, poolPda, QUERIES_T192, SECURITY_LABEL } from "./layout.ts";
import { buildRelayPlan } from "./relay-plan.ts";
import { mnemonicToSeed, seedToMnemonic } from "./mnemonic.ts";
import { parsePublicBin } from "./public.ts";
import { RELAY_BUCKET_BYTES, padUpload, relayTransportKind, routeFor, uploadRoutingOf, type RelaySurface, type RelayTransportEnv } from "./relay.ts";
import { planDigest } from "./review.ts";
import { LOST_RACE_TEXT, noteSpent, reclaimIxFor } from "./race.ts";
import { decodeSession, encodeSession, recordIx } from "./session.ts";
import { refundIx } from "./instructions.ts";
import { PAUSED_NOTICE, PAUSED_TEXT, decodePauseState, pauseIx, unpauseIx } from "./pause.ts";
import { GOV_SET, OP_MIGRATE_FLOAT, OP_WITHDRAW_CONTRIBUTIONS, contributionIx, deadlineIx, floatMoveIx, floatTargetIx, floatWithdrawIx, govAction, pendingEtas, pendingLines, proposeIxsJson, readGovSchedules, solWords, suiteIx, valueCapIx } from "./admin.ts";
import type { TransactionInstruction } from "@solana/web3.js";
import { NOTETREE_RENT_LAMPORTS, mayOpenNextTree, openNextTreeIx, readFeeDestination, readPool, refundOpen, setFeeDestinationIx, type TreeRouting } from "./tree.ts";
import { proveSpend, spendBundleFiles } from "./spend.ts";
import { DEFAULT_ARGON, verifyStoreBackup, decryptStore, emptyPlaintext, encryptStore, type NotePlaintext } from "./store.ts";
import { noteFileOpened, noteFileSummary } from "./note-summary.ts";

/** V7 E2a finding 1: these plans are offline, so the pause shows at review time (reviewSession), before any signature. */
const PAUSE_REVIEW_NOTE = ` While the pool is paused (pause-status) the program refuses a new deposit or top-up (196): reviewSession then shows the PAUSED wait blocker "${PAUSED_NOTICE}" and sendSession signs nothing.`;

const START_DELAY_HELP = "From Medium up the relayer first waits a random time (privacy delay); this command waits through it, printing \"waiting N s before the first step (privacy delay)\" and reading again at the relayer's hint. --no-wait returns at once.";
export const HELP: Record<string, string> = {
  "spend-status": "Safe recovery step 1 (always run spend-status first, then spend-recover): read finalized nullifier/session for --record-file and --session-file via required --level and --rpc (Medium+ through Tor). Fetches relay job status live. If the proof root is still in the finalized, program-owned ring, saves the recovery root anchor into --session-file. At Medium+, chain reads also go through the relayer (no direct fallback); if the relayer is unreachable, wait for it to return or pass --level low intentionally (reveals IP). Reports unspent, paid, spent-elsewhere, expired, active or unknown. No secrets, no sends. " + START_DELAY_HELP,
  "spend-recover": "Safe recovery step 2 (run spend-status first, then spend-recover): chain-check recovery via --record-file, --session-file, --level, --rpc, then write --out record for --action undo, reprove or spent-elsewhere. With undo or spent-elsewhere, also pass --store, --store-out, and --passphrase-file (or POOL_PASSPHRASE) to save the updated encrypted note file. Reprove uses the SAME saved store/change and a fresh snapshot with prove. Recovery needs a terminal relay failure or chain-proven root expiry with a saved root observation; signed transactions must expire. Relay-route planning requires a verified --snapshot-file or --history-file plus --notetree-file containing the proof root to save that observation; spend-status can also save it late while the root is still in the finalized ring. At Medium+, chain reads also go through the relayer (no direct fallback); if the relayer is unreachable, wait for it to return or pass --level low intentionally (reveals IP). For a lost/refused upload with no job id (including a refusal on the very first upload POST), Undo stays locked until 256 newer deposits move the tree past the proof root; retry with --upload-file (also requires --session-out) and an accepted job is saved before following. No transaction signing. If no safe action applies, DM support on X: https://x.com/1jarvis42069 (no manual override)." + " " + START_DELAY_HELP,
  "verify-backup": "Reopen --backup with --passphrase-file (or POOL_PASSPHRASE) and verify it is the exact updated --store snapshot before proving or signing. Returns no secrets. Site note files use this same POOLNOTE1 format; the words alone cannot restore random note seeds.",
  shield: NOTE_ACTION_FEE_TEXT + " Plan a self-paid first SOL deposit (op 53 with the note's 36-byte --pre, then op 55 with its fee sink and Config); sponsored deposits (with an explicit sponsor) are SDK/operator-only (buildDeposit). Pays the note action fee (0.0001 SOL at launch; the pool's Config sets it) to the pool's fee wallet, or the Float while none is set. V7: pass --pool-file (the append names the active tree) and --config-file (the fee wallet); without them the plan is for a pool still on tree 0 with no fee wallet. Dry run: writes a session file and does not sign or send. The wallet, the amount, and the leaf are public. On devnet or mainnet-beta (--cluster, or POOL_CLUSTER) --program must be that cluster's pinned pool program." + PAUSE_REVIEW_NOTE,
  topup: "Plan a SOL top-up of an existing note (pub_sign 1). CLI/MCP-only (no site wizard; review and sign the written session file). Pays the note action fee (0.0001 SOL at launch; the pool's Config sets it) to the pool's fee wallet, or the Float while none is set, separately from the note amount. Dry run. The recipient must be this wallet, which links the payment to it. On devnet or mainnet-beta (--cluster, or POOL_CLUSTER) --program must be that cluster's pinned pool program." + PAUSE_REVIEW_NOTE,
  withdraw: `Withdraw step 3: plan a SOL withdraw to a fresh address (pub_sign 0) using --program, --recipient, --public-bin, --setup-input, --queries-dir, --session-out (optional --lamports, --note-nullifier, --cluster). Pays the note action fee (0.0001 SOL at launch; the pool's Config sets it) to the pool's fee wallet, or the Float while none is set. Refuses the connected wallet unless --allow-payer-recipient is set. --level defaults to ${DEFAULT_LEVEL}. Relay-route plans (medium, high, ultra, or low with --relay) require --snapshot-file (with optional live --notetree-file, or live --rpc routed via Tor at Medium+) or --history-file (with --notetree-file) containing the proof root so recovery can anchor it; optional for Low direct plans. Low plans a direct send from --payer: the legacy full path (~1 min), or with --capped the v1 capped path from the capped queries (<dir>/cap, <dir>/capped). Pass --relay with --level low for an immediate relayed withdrawal with 0 later notes required (your IP is not tied to the spend steps, but no crowd wait is enforced). Medium, high and ultra go through the relay (capped v1): pass --relayer (one key, or the relayer's keys from /v1/info comma-separated: one is picked at random) and --upload-out, and send that one file to the relayer over its onion address. At birth, Custom 146 means "${QUEUE_TEXT}": send again in a few seconds. Custom 164 means "${REPROVE_TEXT}": prove against the newest root and plan again. Dry run.` + " " + DESTINATION_BELOW_RENT_TEXT,
  transfer: "Plan a private transfer (F1 fee-only: pub_sign 0, recipient = pool float PDA, amount = contrib (the note action fee: 0.0001 SOL at launch, read from Config) direct or up to contrib + kmax (rent(33) + 5,000 * cap) relayed) using --program, --recipient, --public-bin, --setup-input, --queries-dir, --session-out (optional --note-nullifier, --cluster, --record-rent). CLI/MCP-only (no site wizard; review and sign the session file or send the relay upload). Relay-route plans (medium, high, ultra, or low with --relay) require --snapshot-file (with optional live --notetree-file or --rpc) or --history-file (with --notetree-file) containing the proof root so recovery can anchor it; optional for Low direct plans. Relay (--relayer, --upload-out, optional --relay at Low), --capped, and --level as for withdraw. Dry run. " + RELAYED_TRANSFER_LEFTOVER_TEXT,
  "float-topup": "Operator/CLI/MCP-only (no site pool-page action): plan a permissionless float top-up (op 48) of --lamports from --payer. Free (0 contribution fee). On devnet or mainnet-beta (--cluster, or POOL_CLUSTER) --program must be that cluster's pinned pool program. Dry run.",
  status: `Privacy count from a pool account file. --level defaults to ${DEFAULT_LEVEL}. Without --pool-file the chain is unread. This command does not open a connection.`,
  balance: "Read the private balance of --file using --passphrase-file or POOL_PASSPHRASE. Set --program or POOL_PROGRAM for the pool and --rpc or POOL_RPC for its network. Nullifier records are checked through the Tor relay. Returns lamports, notes and spentOnChain.",
  backup: "Encrypt or re-export the local note file and print the 24-word master backup. Extra note seeds live only in the file.",
  restore: "Restore from a 24-word file plus the encrypted backup. Words alone restore the master seed, not the other notes.",
  "credit-new": "Anonymous start: make a new credit and write its code (nt1.…) to --out. Prints the memo the $9.99 payment must carry (nt1:<commitment>). The code is never printed: whoever holds it can redeem the credit. Nothing is sent.",
  "credit-check": "Anonymous start: read --code-file and --leaves-file (the JSON array GET /api/anon-credits?leaves returns) and say whether this credit is in the tree, its leaf position, the tree size (the anonymity set) and the newest root. Opens no connection; check each leaf's payment on chain yourself before trusting the size.",
  "credit-prove": "Anonymous start: prove on this device that the credit in --code-file is in the tree of --leaves-file, for --recipient (the fresh device address the relayer pays). Needs --wasm (the pinned prover build). Writes --out: the JSON body to POST to /api/anon-credits ({action: \"redeem\", proof, publicBin, device}). About 45-90 s and 0.5 GB of memory. Nothing is sent.",
  "anon-deposit": "Anonymous setup, step 1: add a new note to the encrypted file (--init makes the file and writes the 24 words to --words-out, never to stdout), then plan its deposit from any wallet. V7: pass --pool-file (the append names the active tree) and --config-file (the fee wallet), as for shield; without them the plan is for a pool still on tree 0 with no fee wallet. Dry run." + PAUSE_REVIEW_NOTE,
  "anon-confirm": "Mark a deposit (--note) or an exit (--note and --change) as landed in --store (with --passphrase-file or POOL_PASSPHRASE, optional --cluster), with --next-index = the pool's note count after it (Pool[84..92], every tree; the same as tree 0's next index before any rollover) and --note-tree = the tree it landed in (the active tree then; default 0). A later spend proves against that tree's leaves (leaves --note-tree).",
  "anon-status": "Crowd for one note: later notes in the pool since it landed, against its level (low 0, medium 10, high 50, ultra 200), and an ETA only from two samples. Reads the Pool account file (--pool-file, its note count covers every tree) or, while the pool has one tree, the note tree account file (--notetree-file).",
  "anon-exit": "Withdraw step 1 (plan exit): pass --store, --passphrase-file (or POOL_PASSPHRASE), --note, --recipient, --recipient-account-file (the recipient's getAccountInfo JSON, or null for a new address), --relayer, --lamports, --program, --intent-out (optional --record-out, --level, --cluster). Pass --record-out to write the PLANNED spend record so anon-abandon --record-file can undo before sending without hand-writing a record. Pays at least --lamports from a note to the vault or its device and keeps the change as a new note. The note also holds the program's largest network cost (K, repaid to whoever pays the session; the part K does not use goes to the recipient) and the pool's note action fee (0.0001 SOL at launch; pass --config-file, the pool's Config, to plan with the amount it sets now). There is no relay fee to set: the program fixes K and the review shows it exactly. Saves the change note first, then writes the public relay intent. Dry run.",
  "anon-abandon": "Cancel a local exit in --store (with --passphrase-file or POOL_PASSPHRASE, --note, --change, optional --record-file, --record-out, --cluster): both seeds stay encrypted; the input stays locked unless --record-file (written by anon-exit --record-out) proves a matching unsent plan. Otherwise use spend-recover for chain and root expiry checks.",
  "anon-credit": "Plan paying the 9.99 USD setup credit from a note. The issuer does not accept this yet, so the file is not changed and accepted is false.",
  leaves: "Rebuild every note tree leaf, in order, from chain history and check them against the note tree account (--program). With --snapshot-file and --rpc (optional --cluster), indexes directly from --rpc using indexNoteTree and writes a v1 leaves snapshot JSON file. Offline mode reads --history-file and --notetree-file and writes the leaves as a JSON array of hex to --out. Refuses any gap or mismatch. V7 rollover: each note tree has its own leaves; --note-tree k indexes tree k (default 0; offline, the tree comes from the --notetree-file header and the history file's prior lists trees 0..k-1). Prove a note against the tree it was appended to.",
  reclaim: "A spend whose note another session paid while this one was in setup: finish setup and attach (op 39), send nothing after it, then send this op 45 (the session's own nullifier hash). After attach anyone may send it; before attach only the payer, signing, may (and the stake is then lost) until the deadline. If someone else pays your note first, your stake comes back. If the note was already paid when you opened the spend, no session was created and there is nothing to reclaim. Reads --session-file, writes the instruction to --out. Dry run.",
  prove: "Withdraw step 2 (after anon-exit saved the change note and verify-backup checked it): prove the exit on this device from the saved --store (with --passphrase-file or POOL_PASSPHRASE), for --note and its saved --change, paying --lamports (the split's pubAmount) to --recipient. Leaves come from --snapshot-file (optional live --notetree-file), verified before proving. Needs --wasm (the pinned spend prover for --cluster) and --program. Refuses unless the saved file already holds the change note, and refuses if the proof does not open to it. Writes the proof files to --out (the --queries-dir, --public-bin and --setup-input that withdraw reads). About 45-90 s and 0.5 GB of memory. Nothing is sent.",
  "pause-status": "Entry pause (V7): read the pool Config account bytes from --config-file and say whether new deposits and top-ups are paused, and which governance vault (Config[8..40]) may pause or unpause. A file that is not a 256-byte version-2 Config is refused (BAD_CONFIG_STATE), never read as open. Withdrawals and private transfers are never paused. Opens no connection.",
  "pause-ix": "Entry pause (V7): write one pool instruction to --out for a governance vault proposal, not signed or sent. --action pause (op 57) or unpause (op 58); both take effect when they land and a pause has no end date. --signer is the pool's governance vault address (Config[8..40]; any other signer gets NOT_GOVERNANCE, Custom 151); --program is required (on devnet or mainnet-beta, by --cluster or POOL_CLUSTER, it must be that cluster's pinned pool program). The file is the vault's propose-ixs input; the reply names the next command. A pause stops new deposits and top-ups only; every exit keeps working.",
  "tree-status": "Note trees (V7 rollover): read the Pool account (--pool-file), the active note tree account (--notetree-file) and optional Config (--config-file) and report the active tree id, its fill (next index / capacity), whether the next tree is open (standby), whether op 65 may open it now (from 60% fill), whether a pending deposit may be refunded (op 56, only at the last slot with no next tree), the all-tree note count and the fee wallet. The append that takes a tree's last slot fails with Custom 194 until the next tree is open. Opens no connection.",
  "open-next-tree": "Note trees (V7 rollover): write op 65 to --out, not signed or sent. Anyone may send it; --payer signs and pays the new 10,240-byte tree's rent (about 0.027 SOL on devnet and mainnet, no fee). Checks --pool-file and the active tree (--notetree-file) first: refused unless the tree is at least 60% full with no next tree open (the program says Custom 200), or if the file is not the active tree (199). Two openers racing: the loser gets 200 or 201 and nothing is taken; re-read and treat the tree as open. --program (pinned per --cluster or POOL_CLUSTER).",
  "refund-ix": "Note trees (V7 rollover): write op 56 to --out, not signed or sent. It takes back a pending deposit (op 53 landed, its append op 55 did not) and is allowed only while the active note tree is at its last slot with no next tree open (otherwise Custom 176: append it instead). --payer is the wallet that made op 53 and signs; --commitment is the deposit's 36-byte leaf (hex); --relayer when a relayer paid the pending deposit's rent (it gets that rent back). Checks --pool-file and the active tree (--notetree-file) first (199 if the file is not the active tree). --program (pinned per --cluster or POOL_CLUSTER).",
  "fee-destination": "Fee wallet (V7): read Config (--config-file) and say where each note action's fee (0.0001 SOL at launch) goes: the fee wallet set by the governance vault (op 66), or the pool Float when none is set. Refuses a file that is not a 256-byte version-2 Config. Opens no connection.",
  "fee-destination-ix": "Fee wallet (V7): write op 66 to --out for a governance vault proposal, not signed or sent. --destination is the new fee wallet address, or float to send fees to the pool Float again. --signer is the pool's governance vault (Config[8..40]; any other signer gets NOT_GOVERNANCE, Custom 151); --program (pinned per --cluster or POOL_CLUSTER). It takes effect when it lands, and moves no stored funds. The fee wallet must be an ordinary key-backed wallet: on the ed25519 curve (checked here; a PDA such as the Float, the pool, a session or a note tree is refused), System-owned and holding no data (the program checks those, Custom 198, and the vault's approval card reads them from chain). A wallet with 0 lamports is fine: while a fee would leave it under its rent minimum, that fee goes to the Float (ops 41 and 55).",
  "float-target-ix": "Pool governance (op 49): the Float target, --lamports. A higher or equal target applies when it lands; a lower one waits 48 h: a second proposal with --action activate and the same value applies it after 48 h (Custom 154 before; 153 when it does not match the pending one). --signer is the pool's governance vault (Config[8..40]; any other signer gets NOT_GOVERNANCE, Custom 151); --program is required (pinned on devnet and mainnet-beta). --action set (or schedule), activate or cancel. Writes the vault's propose-ixs input to --out, not signed or sent; the reply names the next command (pq-vault propose-ixs --ixs @<out>). Opens no connection.",
  "value-cap-ix": "Pool governance (op 50): the pool value cap, --lamports. A lower or equal cap applies when it lands; a raise waits 48 h: a second proposal with --action activate and the same value applies it after 48 h (Custom 154 before; 153 when it does not match the pending one). --signer is the pool's governance vault (Config[8..40]; any other signer gets NOT_GOVERNANCE, Custom 151); --program is required (pinned on devnet and mainnet-beta). --action set (or schedule), activate or cancel. Writes the vault's propose-ixs input to --out, not signed or sent; the reply names the next command (pq-vault propose-ixs --ixs @<out>). Opens no connection.",
  "suite-ix": "Pool governance (op 52): the proof suite, --suite 3 (128-bit, 28 queries) or 4 (192-bit, 42 queries). More queries apply when it lands; fewer wait 48 h: a second proposal with --action activate and the same value applies it after 48 h (Custom 154 before; 153 when it does not match the pending one). Custom 157 for any other suite. --signer is the pool's governance vault (Config[8..40]; any other signer gets NOT_GOVERNANCE, Custom 151); --program is required (pinned on devnet and mainnet-beta). --action set (or schedule), activate or cancel. Writes the vault's propose-ixs input to --out, not signed or sent; the reply names the next command (pq-vault propose-ixs --ixs @<out>). Opens no connection.",
  "contribution-ix": "Pool governance (op 60): the fee per note action, --lamports (0 to 1,000,000 = 0.001 SOL; Custom 175 above). A lower or equal fee applies when it lands; a raise waits 48 h: a second proposal with --action activate and the same value applies it after 48 h (Custom 154 before; 153 when it does not match the pending one). --signer is the pool's governance vault (Config[8..40]; any other signer gets NOT_GOVERNANCE, Custom 151); --program is required (pinned on devnet and mainnet-beta). --action set (or schedule), activate or cancel. Writes the vault's propose-ixs input to --out, not signed or sent; the reply names the next command (pq-vault propose-ixs --ixs @<out>). Opens no connection.",
  "deadline-ix": "Pool governance (op 63): the session deadline, --slots (750 to 9,000; Custom 188 outside). Every change waits 48 h: a second proposal with --action activate and the same value applies it after 48 h (Custom 154 before; 153 when it does not match the pending one). --signer is the pool's governance vault (Config[8..40]; any other signer gets NOT_GOVERNANCE, Custom 151); --program is required (pinned on devnet and mainnet-beta). --action set (or schedule), activate or cancel. Writes the vault's propose-ixs input to --out, not signed or sent; the reply names the next command (pq-vault propose-ixs --ixs @<out>). Opens no connection.",
  "float-withdraw-ix": "Pool governance (op 51): take --lamports of seeded principal out of the Float to --recipient (not the Float), after 48 h. One Float move is pending at a time (ops 51, 61, 62; Custom 153 while another is). Activate names the same amount and recipient, and is refused if the Float would fall below its rent plus what open sessions hold (Custom 155) or would spend collected fees (172). Cancel takes any --recipient. --signer is the pool's governance vault (Config[8..40]; any other signer gets NOT_GOVERNANCE, Custom 151); --program is required (pinned on devnet and mainnet-beta). --action set (or schedule), activate or cancel. Writes the vault's propose-ixs input to --out, not signed or sent; the reply names the next command (pq-vault propose-ixs --ixs @<out>). Opens no connection.",
  "fees-withdraw-ix": "Pool governance (op 61): take the fees collected in the Float (what no open session holds) to --destination (not the Float), after 48 h. One Float move is pending at a time (ops 51, 61, 62). --signer is the pool's governance vault (Config[8..40]; any other signer gets NOT_GOVERNANCE, Custom 151); --program is required (pinned on devnet and mainnet-beta). --action set (or schedule), activate or cancel. Writes the vault's propose-ixs input to --out, not signed or sent; the reply names the next command (pq-vault propose-ixs --ixs @<out>). Opens no connection.",
  "float-migrate-ix": "Pool governance (op 62): move everything spare in the Float and the pool account to --destination, after 48 h, and only once no session is open. One Float move is pending at a time (ops 51, 61, 62). --signer is the pool's governance vault (Config[8..40]; any other signer gets NOT_GOVERNANCE, Custom 151); --program is required (pinned on devnet and mainnet-beta). --action set (or schedule), activate or cancel. Writes the vault's propose-ixs input to --out, not signed or sent; the reply names the next command (pq-vault propose-ixs --ixs @<out>). Opens no connection.",
  "gov-pending": "Pool governance: read Config (--config-file; optional Float --float-file for a pending withdrawal's amount) and list every pending change (value cap raise, Float target, fee, deadline, proof suite, Float move) with when it may be activated (--at unix seconds, default this machine's clock). Opens no connection.",
  pieces: `Split --lamports into 0.5 SOL pieces (${PIECE_LAMPORTS} lamports) and what is left: deposit or withdraw them one piece at a time. ${PIECE_TEXT} Or --pieces N --record-rent <live rent(33)> --contrib <the Config's note fee>: the one shield amount for N pieces with each piece's exit costs on top (V2.1 Move screen). Opens no connection.`,
  "prover-check": "Check a spend prover wasm file (--wasm) against --program, --cluster, and the cluster's pinned SHA-256 (and optional --sha256) before proving. Refuses imports, wrong or unpinned hash, missing wasm_domain(), or wrong deployment domain (the localnet pin is the same build as the credit prover). Nothing is sent.",
};

const FLAGS = ["file", "slots", "suite", "float-file", "at", "program", "payer", "recipient", "lamports", "commitment", "public-bin", "setup-input", "queries-dir", "session-out", "allow-payer-recipient", "pool-file", "birth", "level", "samples", "store", "out", "init", "passphrase-file", "words-file", "backup", "note-nullifier", "relayer", "relay", "upload-out", "argon-m", "argon-t", "argon-p", "code-file", "leaves-file", "wasm", "pre", "note", "change", "next-index", "notetree-file", "intent-out", "issuer", "memo", "words-out", "session-file", "history-file", "snapshot-file", "capped", "cluster", "sha256", "recipient-account-file", "rpc", "record-file", "record-out", "action", "store-out", "upload-file", "record-rent", "empty-rent", "config-file", "signer", "note-tree", "destination", "no-wait", "pieces", "contrib"] as const;

export interface CliDeps {
  stdout(line: string): void;
  stderr(line: string): void;
  /** The wait between status reads while the relayer sits out its start delay (tests inject one). */
  sleep?(ms: number): Promise<void>;
  env: Record<string, string | undefined>;
  readFile(path: string): Uint8Array;
  writeFile(path: string, data: Uint8Array): void;
  randomBytes(n: number): Uint8Array;
  rpc?(url: string): Rpc;
  surface?: RelaySurface;
  /** Tor-capable fetch and onion endpoint for live spend reads. Never falls back to direct RPC. */
  spendEnv?: RelayTransportEnv;
}

// Owner 12-20 "downloads need to be like clear signing": every note file this CLI writes adds its plain summary (what it
// holds, what changed against the file it replaces) to the JSON reply as `fileSummary`, the same words the site shows.
const sealedSummaries = new WeakMap<CliDeps, string[]>();
async function sealTo(deps: CliDeps, path: string, next: NotePlaintext, pass: string, params: Parameters<typeof encryptStore>[2], prev: NotePlaintext | null): Promise<void> {
  deps.writeFile(path, await encryptStore(next, pass, params));
  sealedSummaries.get(deps)?.push(noteFileSummary(next, prev));
}

export async function runCli(argv: string[], deps: CliDeps): Promise<number> {
  try {
    const [cmd, ...rest] = argv;
    if (!cmd || !(cmd in HELP)) {
      deps.stdout(JSON.stringify({ ok: false, commands: Object.keys(HELP), sent: false }));
      return cmd ? 1 : 0;
    }
    const flags = parseFlags(rest);
    rpcFromEnv(flags, deps);
    if (flags.has("rpc") && cmd !== "leaves" && !["balance", "spend-status", "spend-recover", "anon-exit", "anon-credit"].includes(cmd) && !(["withdraw", "transfer"].includes(cmd) && flags.has("snapshot-file"))) throw new PoolError("NO_RPC", "This CLI does not open a connection.");
    if (flags.has("yes") || flags.has("send")) throw new PoolError("NO_SEND", "This CLI does not sign or send. Remove --yes and --send.");
    if (flags.has("passphrase")) throw new PoolError("PASSPHRASE_ON_ARGV", "Put the passphrase in --passphrase-file or POOL_PASSPHRASE, not on the command line.");
    const said: string[] = [];
    sealedSummaries.set(deps, said);
    const body = await dispatch(cmd, flags, deps);
    deps.stdout(JSON.stringify(said.length && body && typeof body === "object" ? { ...body, fileSummary: said.join(" ") } : body));
    return 0;
  } catch (e) {
    const error = e instanceof PoolError ? e.toJSON() : { code: "CLI", message: e instanceof Error ? e.message : "command failed", programCode: null, details: {} };
    deps.stdout(JSON.stringify({ ok: false, sent: false, error }));
    return 1;
  }
}

/** The line printed while the relayer sits out its random start delay. */
export const startDelayLine = (ms: number) => `waiting ${Math.ceil(ms / 1000)} s before the first step (privacy delay)`;
async function dispatch(cmd: string, flags: Map<string, string | true>, deps: CliDeps): Promise<unknown> {
  if (cmd === "balance") {
    const path = need(flags, "file");
    const programFlag = flags.has("program") ? need(flags, "program") : (deps.env.POOL_PROGRAM ?? deps.env.NEXT_PUBLIC_POOL_PROGRAM)?.trim();
    if (!programFlag) throw new PoolError("CONFIG", "Set --program or POOL_PROGRAM.");
    const program = pinnedProgram(new PublicKey(programFlag), clusterFromCli(flags, deps));
    const pool = poolPda(program);
    const rpc = flags.has("rpc") ? need(flags, "rpc") : deps.env.POOL_RPC?.trim();
    if (!rpc) throw new PoolError("MISSING_FLAG", "Set --rpc or POOL_RPC for the pool's network.");
    const plain = await decryptStore(deps.readFile(path), passphrase(flags, deps));
    let readConnection: Connection | undefined;
    const summary = await noteFileBalance(plain, { isSpent: async (hash) => {
      try {
        const connection = readConnection ??= spendConnection("medium", {
          ...deps.spendEnv,
          fetchImpl: deps.spendEnv?.fetchImpl ?? socksFetch(deps.env.POOL_TOR_SOCKS),
          surface: deps.surface ?? "cli",
          onionUrl: deps.spendEnv?.onionUrl ?? deps.env.POOL_RELAY_ONION,
          direct: new Connection(rpc),
        });
        const record = await connection.getAccountInfo(nullifierPda(program, pool, hash).key, "finalized");
        return noteSpent(program, record);
      } catch {
        throw new PoolError("BALANCE_UNREAD", "Could not read the private balance through the relay.");
      }
    } });
    return { ...summary, lamports: summary.lamports.toString() };
  }
  if (cmd === "spend-status" || cmd === "spend-recover") {
    need(flags, "level"); // A saved Medium+ spend must never silently fall back to direct reads.
    need(flags, "rpc");
    if (cmd === "spend-recover") {
      const action = need(flags, "action");
      if (!["undo", "reprove", "spent-elsewhere"].includes(action)) throw new PoolError("BAD_ACTION", "Action is undo, reprove or spent-elsewhere.");
      need(flags, "out");
      if (action !== "reprove") { need(flags, "store"); need(flags, "store-out"); }
    }
    const sessionPath = need(flags, "session-file");
    let record = JSON.parse(new TextDecoder().decode(deps.readFile(need(flags, "record-file")))) as SpendRecord;
    let session = decodeSession(new TextDecoder().decode(deps.readFile(sessionPath)));
    if (cmd === "spend-recover" && flags.get("action") === "reprove" && canUndoSpend(record)) {
      const next = reproveUnsentSpend(record, Date.now());
      deps.writeFile(need(flags, "out"), new TextEncoder().encode(JSON.stringify(next)));
      return { ok: true, sent: false, state: next.state, message: REPROVE_TEXT };
    }
    const spendEnv = { ...deps.spendEnv, fetchImpl: deps.spendEnv?.fetchImpl ?? socksFetch(deps.env.POOL_TOR_SOCKS), surface: deps.surface ?? "cli", onionUrl: deps.spendEnv?.onionUrl ?? deps.env.POOL_RELAY_ONION };
    if (cmd === "spend-recover" && record.route === "relay" && !record.jobId && flags.has("upload-file")) {
      // Resubmit only the exact saved approved upload. A lost response remains SENDING; retry this command.
      const bytes = deps.readFile(need(flags, "upload-file")), upload = unpadUpload(bytes);
      if (upload.planDigest !== record.planDigest || upload.planDigest !== planDigest(session) || upload.relayer !== session.payer
        || upload.programId !== session.programId || upload.recipient !== session.recipient) throw new PoolError("RELAY_PLAN_CHANGED", "Saved upload is for another plan.");
      const selected = selectRelayTransport(spendEnv);
      const recordOut = need(flags, "out"), sessionOut = need(flags, "session-out");
      const connection = spendConnection(levelOf(flags), { ...spendEnv, direct: new Connection(need(flags, "rpc")) });
      await assertRelaySpendEnabled(connection);
      if (record.state !== "SENDING") throw new PoolError("BAD_PROGRESS", "Only SENDING may resubmit an upload.");
      deps.writeFile(recordOut, new TextEncoder().encode(JSON.stringify(record)));
      deps.writeFile(sessionOut, new TextEncoder().encode(encodeSession(session)));
      const { jobId } = await submitRelayUpload(selected.transport, selected.baseUrl, bytes, record.planDigest!);
      if (jobId) {
        record = advanceSpend(record, "JOB", Date.now(), { jobId });
        session = { ...session, relay: { jobId, planDigest: record.planDigest! } };
        deps.writeFile(sessionOut, new TextEncoder().encode(encodeSession(session)));
        deps.writeFile(recordOut, new TextEncoder().encode(JSON.stringify(record)));
      }
    }
    const relay = record.route === "relay" && record.jobId ? selectRelayTransport(spendEnv) : null;
    // An unavailable job is unknown, not permission to release the note.
    const readStatus = () => relay ? relay.transport.poll(relay.baseUrl, record.jobId!, new PublicKey(session.payer)).catch(() => undefined) : Promise.resolve(undefined);
    let relayStatus = await readStatus();
    // Coordinator 12-11: wait through the relayer's privacy start delay by default (--no-wait returns at once).
    while (relayStatus?.state === "waiting" && relayStatus.code === RELAY_START_DELAY_CODE && !flags.has("no-wait")) {
      const ms = relayStatus.retryAfterMs ?? 30_000;
      deps.stderr(startDelayLine(ms));
      await (deps.sleep ?? ((t: number) => new Promise<void>((r) => setTimeout(r, t))))(ms);
      relayStatus = await readStatus();
    }
    const o = { connection: new Connection(need(flags, "rpc")), level: levelOf(flags), record, session, spendEnv, relayStatus };
    const status = await readSpendRecovery(o);
    let anchorSaved: boolean | undefined;
    let warning: string | undefined;
    if (status.observedRootCount !== undefined && status.observedRootCount > (session.recoveryRootCount ?? 0)) {
      session = { ...session, recoveryRootCount: status.observedRootCount };
      o.session = session;
      try {
        const latest = decodeSession(new TextDecoder().decode(deps.readFile(sessionPath)));
        if (planDigest(latest) === planDigest(session) && status.observedRootCount > (latest.recoveryRootCount ?? 0)) {
          session = { ...latest, recoveryRootCount: status.observedRootCount };
          o.session = session;
          const bytes = new TextEncoder().encode(encodeSession(session));
          deps.writeFile(sessionPath, bytes);
          if (flags.has("session-out") && need(flags, "session-out") !== sessionPath) deps.writeFile(need(flags, "session-out"), bytes);
          anchorSaved = true;
        }
      } catch {
        anchorSaved = false;
        warning = "Recovery root anchor could not be saved. Keep the session file and retry on writable storage.";
      }
    }
    if (cmd === "spend-status") return { ok: true, sent: false, ...status, anchorSaved, warning };
    const action = need(flags, "action");
    if (action !== "undo" && action !== "reprove" && action !== "spent-elsewhere") throw new PoolError("BAD_ACTION", "Action is undo, reprove or spent-elsewhere.");
    try {
      const next = await recoverSpend(o, action, Date.now());
      if (action !== "reprove") {
        const pass = flags.has("passphrase-file") ? new TextDecoder().decode(deps.readFile(need(flags, "passphrase-file"))).trimEnd() : deps.env.POOL_PASSPHRASE;
        if (!pass) throw new PoolError("BAD_PASSPHRASE", "Use --passphrase-file or POOL_PASSPHRASE.");
        const plain = await decryptStore(deps.readFile(need(flags, "store")), pass);
        const updated = recoveredSpendFile(plain, record, session, action);
        await sealTo(deps, need(flags, "store-out"), updated, pass, argonParams(flags), plain);
      }
      deps.writeFile(need(flags, "out"), new TextEncoder().encode(JSON.stringify(next)));
      return { ok: true, sent: false, state: next.state, recovery: next.recovery, anchorSaved, warning };
    } catch (e) {
      if (warning) {
        if (e instanceof PoolError) throw new PoolError(e.code, e.message, e.programCode, { ...e.details, anchorSaved: false, warning });
        throw new PoolError("CLI", e instanceof Error ? e.message : "command failed", null, { anchorSaved: false, warning });
      }
      throw e;
    }
  }
  if (cmd === "verify-backup") {
    const pass = flags.has("passphrase-file") ? new TextDecoder().decode(deps.readFile(String(flags.get("passphrase-file")))).trimEnd() : deps.env.POOL_PASSPHRASE;
    if (!pass) throw new PoolError("BAD_PASSPHRASE", "Use --passphrase-file or POOL_PASSPHRASE.");
    const opened = await verifyStoreBackup(deps.readFile(String(flags.get("backup"))), deps.readFile(String(flags.get("store"))), pass);
    return { ok: true, verified: true, sent: false, opened: noteFileOpened(opened) };
  }
  if (cmd === "status") return status(flags, deps);
  if (cmd === "backup") return backup(flags, deps);
  if (cmd === "restore") return restore(flags, deps);
  if (cmd === "shield") return depositCommand(flags, deps);
  if (cmd === "credit-new") return creditNew(flags, deps);
  if (cmd === "credit-check") return creditCheck(flags, deps);
  if (cmd === "credit-prove") return creditProve(flags, deps);
  if (cmd.startsWith("anon-")) return anon(cmd, flags, deps);
  if (cmd === "reclaim") return reclaimCommand(flags, deps);
  if (cmd === "pause-status") return pauseStatusCommand(flags, deps);
  if (cmd === "pause-ix") return pauseIxCommand(flags, deps);
  if (cmd === "tree-status") return treeStatusCommand(flags, deps);
  if (cmd === "open-next-tree") return openNextTreeCommand(flags, deps);
  if (cmd === "refund-ix") return refundIxCommand(flags, deps);
  if (cmd === "fee-destination") return feeDestinationCommand(flags, deps);
  if (cmd === "fee-destination-ix") return feeDestinationIxCommand(flags, deps);
  if (cmd in GOV_IX) return govIxCommand(cmd, flags, deps);
  if (cmd === "gov-pending") return govPendingCommand(flags, deps);
  if (cmd === "leaves") return leavesCommand(flags, deps);
  if (cmd === "float-topup") return floatTopupCommand(flags, deps);
  if (cmd === "prover-check") return proverCheckCommand(flags, deps);
  if (cmd === "prove") return proveCommand(flags, deps);
  if (cmd === "pieces") {
    // owner 2026-12-20 Move screen: --pieces N gives the one deposit (note) amount for N pieces with exit costs on top.
    if (flags.has("pieces")) {
      const raw = String(flags.get("pieces"));
      if (!/^\d+$/.test(raw)) throw new PoolError("BAD_AMOUNT", "--pieces must be a whole number of pieces.");
      const n = Number(raw), rent = assertLiveRent(flags.has("record-rent") ? BigInt(String(flags.get("record-rent"))) : undefined, "record rent (--record-rent, rent(33))");
      // The note fee is fixed into the note at deposit: take it live from the Config (contrib), never a default.
      if (!/^\d+$/.test(String(flags.get("contrib") ?? ""))) throw new PoolError("MISSING_FLAG", "Pass --contrib, the Config's current note action fee in lamports (pool gov-pending shows it).");
      const contrib = BigInt(String(flags.get("contrib")));
      return { ok: true, sent: false, pieces: n, piece: PIECE_LAMPORTS.toString(), reservePerPiece: pieceReserveLamports(rent, contrib).toString(), noteLamports: pieceNoteLamports(n, rent, contrib).toString(), why: "Use noteLamports as the shield amount: each piece carries its exit costs, so each 0.5 SOL exit pays out at least 0.5 SOL and leaves no dust." };
    }
    const p = splitPieces(BigInt(need(flags, "lamports")));
    return { ok: true, sent: false, piece: p.piece.toString(), count: p.count.toString(), rest: p.rest.toString(), why: PIECE_TEXT };
  }
  return planCommand(cmd as "topup" | "withdraw" | "transfer", flags, deps);
}


/** Env vars the live-read commands use. Named in HELP (B-R8-5) so nobody has to read the source to find them. */
export const ENV_TEXT = "Env: POOL_RPC is the RPC URL read when --rpc is given with no value (keeps an API key out of the process list; a --rpc value with a user:password@ part or a ?query is refused on the command line). POOL_RELAY_ONION is the relayer's onion URL. POOL_TOR_SOCKS is the Tor SOCKS proxy host:port (default 127.0.0.1:9050).";
for (const c of ["spend-status", "spend-recover", "withdraw", "transfer", "leaves"]) HELP[c] += " " + ENV_TEXT;
/** V7 7.7 / 7.8: where a spend's accounts come from. */
export const ROUTING_TEXT = "V7 trees and fee wallet: the payout (op 41) names the pool's active tree and, when set, the fee wallet; birth (op 43) and finalize (op 40) name the note's own tree. Pass --pool-file (Pool.active) and --config-file (the fee wallet and current note action fee); the note's tree comes from the verified --snapshot-file or --notetree-file header, or --note-tree. Without them the plan assumes tree 0, fees to the Float, and the launch 0.0001 SOL note action fee, and the program refuses it on a pool that rolled over (199), has a fee wallet (198), or changed the fee (op 60).";
for (const c of ["withdraw", "transfer", "topup"]) HELP[c] += " " + ROUTING_TEXT;
/** Owner 12-11: 0.5 SOL pieces are the default size; at Low the plan says what the RPC provider sees. */
export const PIECE_DEFAULT_TEXT = `--lamports defaults to ${PIECE_LAMPORTS} (0.5 SOL): ${PIECE_TEXT} \`pieces\` splits a larger amount.`;
for (const c of ["anon-deposit", "anon-exit"]) HELP[c] += " " + PIECE_DEFAULT_TEXT;
for (const c of ["withdraw", "transfer", "anon-exit"]) HELP[c] += ` At level low the output carries lowLevel: "${LOW_LEVEL_TEXT}"`;

/** B-R8-4: `--rpc` alone reads POOL_RPC. On a real command line (not MCP, whose arguments arrive on stdin) a URL
 *  carrying credentials (user:pass@) or a query string (?api-key=) is refused: argv shows in `ps` and shell history. */
function rpcFromEnv(flags: Map<string, string | true>, deps: CliDeps): void {
  const v = flags.get("rpc");
  if (v === undefined) return;
  if (v === true) {
    const url = deps.env.POOL_RPC?.trim();
    if (!url) throw new PoolError("MISSING_FLAG", "--rpc has no value: set POOL_RPC, or pass the URL.");
    flags.set("rpc", url);
    return;
  }
  if (deps.surface === "mcp") return;
  let u: URL;
  try { u = new URL(v); } catch { throw new PoolError("BAD_RPC", "--rpc is not a URL."); }
  if (u.username || u.password || u.search) throw new PoolError("RPC_SECRET_ON_ARGV", "This --rpc URL carries a key (user:password@ or ?query). Put it in POOL_RPC and pass --rpc alone; the command line is visible to other processes.");
}

function levelOf(flags: Map<string, string | true>): PrivacyLevel {
  if (!flags.has("level")) return DEFAULT_LEVEL;
  const level = String(flags.get("level")) as PrivacyLevel;
  if (!(level in { low: 1, medium: 1, high: 1, ultra: 1 })) throw new PoolError("BAD_LEVEL", "Level is low, medium, high, or ultra.");
  return level;
}

function status(flags: Map<string, string | true>, deps: CliDeps): unknown {
  const level = levelOf(flags);
  const samples = flags.has("samples") ? parseSamples(deps.readFile(String(flags.get("samples")))) : [];
  if (!flags.has("pool-file")) {
    return { ok: true, chain: "unread", level, levelDefaulted: !flags.has("level"), etaMs: null, depositsSince: null, sent: false, message: "No pool account file was given, so the chain was not read." };
  }
  const current = readNoteCount(deps.readFile(String(flags.get("pool-file"))));
  if (!flags.has("birth")) throw new PoolError("NEED_BIRTH", "Pass --birth, the note counter after this note was inserted.");
  const since = depositsSince(current, BigInt(String(flags.get("birth"))));
  const privacy = privacyStatus(level, since, samples);
  return {
    ok: true, chain: "file", sent: false, level, levelDefaulted: !flags.has("level"),
    depositsSince: since.toString(), remaining: privacy.remaining.toString(), met: privacy.met,
    etaMs: privacy.etaMs, etaReason: privacy.etaReason, threshold: privacy.threshold,
  };
}

function argonParams(flags: Map<string, string | true>) {
  return {
    m: flags.has("argon-m") ? Number(flags.get("argon-m")) : DEFAULT_ARGON.m,
    t: flags.has("argon-t") ? Number(flags.get("argon-t")) : DEFAULT_ARGON.t,
    p: flags.has("argon-p") ? Number(flags.get("argon-p")) : DEFAULT_ARGON.p,
  };
}

async function backup(flags: Map<string, string | true>, deps: CliDeps): Promise<unknown> {
  const pass = passphrase(flags, deps);
  const dest = need(flags, "store");
  const params = argonParams(flags);
  let plain: NotePlaintext;
  if (flags.get("init") === true) {
    plain = emptyPlaintext(deps.randomBytes(32));
    await sealTo(deps, dest, plain, pass, params, null);
  } else {
    plain = await decryptStore(deps.readFile(dest), pass);
  }
  if (flags.has("out")) await sealTo(deps, String(flags.get("out")), plain, pass, params, null);
  return {
    ok: true, sent: false,
    words: seedToMnemonic(unhex(plain.masterSeedHex)),
    notes: plain.notes.length,
    message: "These 24 words are the master seed. Other note seeds are random and live only in the encrypted file. Losing the file loses them. Nothing was sent.",
  };
}

async function restore(flags: Map<string, string | true>, deps: CliDeps): Promise<unknown> {
  const pass = passphrase(flags, deps);
  const words = new TextDecoder().decode(deps.readFile(need(flags, "words-file")));
  const master = mnemonicToSeed(words);
  const out = need(flags, "out");
  const params = argonParams(flags);
  if (!flags.has("backup")) {
    await sealTo(deps, out, emptyPlaintext(master), pass, params, null);
    return { ok: true, sent: false, masterOnly: true, notes: 0, code: "RESTORED_MASTER_ONLY", message: "The words restored the master seed only. Extra note seeds were only in the encrypted file." };
  }
  const plain = await decryptStore(deps.readFile(String(flags.get("backup"))), pass);
  if (plain.masterSeedHex !== hex(master)) throw new PoolError("SEED_MISMATCH", "The words do not match the master seed inside the backup.");
  deps.writeFile(out, deps.readFile(String(flags.get("backup"))));
  return { ok: true, sent: false, masterOnly: false, notes: plain.notes.length, message: "The encrypted backup was restored. Nothing was sent." };
}

function pauseStatusCommand(flags: Map<string, string | true>, deps: CliDeps): unknown {
  const s = decodePauseState(deps.readFile(need(flags, "config-file")));
  return { ok: true, sent: false, ...s, message: s.paused ? PAUSED_TEXT : "Deposits and top-ups are open." };
}

function pauseIxCommand(flags: Map<string, string | true>, deps: CliDeps): unknown {
  const programId = pinnedProgram(new PublicKey(need(flags, "program")), clusterFromCli(flags, deps));
  const signer = new PublicKey(need(flags, "signer")), action = need(flags, "action");
  const ix = action === "pause" ? pauseIx(programId, signer) : action === "unpause" ? unpauseIx(programId, signer) : null;
  if (!ix) throw new PoolError("BAD_ACTION", "Action is pause or unpause.");
  return writeGovIx(flags, deps, ix, { action, signer: signer.toBase58() }, `Op ${ix.data[0]} written, not signed or sent. Propose it from the pool's governance vault.`);
}

function treeStatusCommand(flags: Map<string, string | true>, deps: CliDeps): unknown {
  const pool = readPool(deps.readFile(need(flags, "pool-file")));
  const t = readNoteTree(deps.readFile(need(flags, "notetree-file")));
  if (t.id !== pool.activeTree) throw new PoolError("NOT_ACTIVE_TREE", `--notetree-file is tree ${t.id}; the pool's active tree is ${pool.activeTree}.`, 199, { guard: 99 });
  const feeWallet = flags.has("config-file") ? readFeeDestination(deps.readFile(String(flags.get("config-file")))) : undefined;
  const mayOpen = mayOpenNextTree(t);
  return {
    ok: true, sent: false, activeTree: pool.activeTree, noteCount: pool.noteCount.toString(), nextIndex: t.nextIndex, capacity: t.capacity,
    fillPercent: Math.floor((t.nextIndex * 1000) / t.capacity) / 10, nextTreeOpen: t.standbyReady, sealed: t.sealed, pending: t.pending,
    mayOpenNextTree: mayOpen, refundOpen: refundOpen(t), lastSlotBlocked: !t.standbyReady && t.nextIndex + 1 >= t.capacity,
    ...(feeWallet === undefined ? {} : { feeWallet: feeWallet ? feeWallet.toBase58() : null }),
    message: t.standbyReady ? `Tree ${t.id + 1} is open; appends roll over to it when tree ${t.id} fills.`
      : mayOpen ? `Tree ${t.id} is at least 60% full: open tree ${t.id + 1} now (open-next-tree, op 65).`
      : `Tree ${t.id} is below 60% full; the next tree cannot be opened yet.`,
  };
}

function openNextTreeCommand(flags: Map<string, string | true>, deps: CliDeps): unknown {
  const programId = pinnedProgram(new PublicKey(need(flags, "program")), clusterFromCli(flags, deps));
  const payer = new PublicKey(need(flags, "payer"));
  const pool = readPool(deps.readFile(need(flags, "pool-file")));
  const t = readNoteTree(deps.readFile(need(flags, "notetree-file")));
  if (t.id !== pool.activeTree) throw new PoolError("NOT_ACTIVE_TREE", `--notetree-file is tree ${t.id}; the pool's active tree is ${pool.activeTree}.`, 199, { guard: 99 });
  if (!mayOpenNextTree(t)) throw new PoolError("OPEN_TREE", t.standbyReady ? `Tree ${t.id + 1} is already open.` : `Tree ${t.id} is ${t.nextIndex} of ${t.capacity}: below 60% full.`, 200, { guard: 100 });
  const ix = openNextTreeIx(programId, payer, pool.activeTree);
  deps.writeFile(need(flags, "out"), new TextEncoder().encode(JSON.stringify({ programId: programId.toBase58(), ix: recordIx("open-next-tree", ix) })));
  return { ok: true, sent: false, op: 65, activeTree: pool.activeTree, newTree: pool.activeTree + 1, rentLamports: NOTETREE_RENT_LAMPORTS.toString(), rentSource: "mainnet/devnet 2,575 lamports/byte", message: `Op 65 written, not signed or sent. ${payer.toBase58()} signs and pays the new tree's rent (about 0.027 SOL on devnet and mainnet; live cluster rent applies); no fee.` };
}

/** V7 r1 surface parity: op 56 had an SDK builder (refundIx) but no CLI or MCP command. */
function refundIxCommand(flags: Map<string, string | true>, deps: CliDeps): unknown {
  const programId = pinnedProgram(new PublicKey(need(flags, "program")), clusterFromCli(flags, deps));
  const payer = new PublicKey(need(flags, "payer")), leaf = unhex(need(flags, "commitment"));
  const relayer = flags.has("relayer") ? new PublicKey(String(flags.get("relayer"))) : undefined;
  const pool = readPool(deps.readFile(need(flags, "pool-file")));
  const t = readNoteTree(deps.readFile(need(flags, "notetree-file")));
  if (t.id !== pool.activeTree) throw new PoolError("NOT_ACTIVE_TREE", `--notetree-file is tree ${t.id}; the pool's active tree is ${pool.activeTree}.`, 199, { guard: 99 });
  if (!refundOpen(t)) throw new PoolError("REFUND_CLOSED", t.standbyReady ? `Tree ${t.id + 1} is open: the pending deposit can be appended (op 55).` : `Tree ${t.id} is ${t.nextIndex} of ${t.capacity}: not at its last slot, so append the pending deposit (op 55) instead.`, 176, { guard: 76 });
  const ix = refundIx(programId, payer, leaf, relayer, { activeTree: pool.activeTree });
  deps.writeFile(need(flags, "out"), new TextEncoder().encode(JSON.stringify({ programId: programId.toBase58(), ix: recordIx("refund-pending", ix) })));
  return { ok: true, sent: false, op: 56, activeTree: pool.activeTree, pending: ix.keys[0]!.pubkey.toBase58(), message: `Op 56 written, not signed or sent. ${payer.toBase58()} signs; the deposit and its pending account's rent come back.` };
}

function feeDestinationCommand(flags: Map<string, string | true>, deps: CliDeps): unknown {
  const config = deps.readFile(need(flags, "config-file"));
  const w = readFeeDestination(config);
  return { ok: true, sent: false, feeWallet: w ? w.toBase58() : null, governance: decodePauseState(config).governance, message: w ? `Each note action's fee goes to the fee wallet ${w.toBase58()}.` : "No fee wallet is set: each note action's fee goes to the pool Float." };
}

function feeDestinationIxCommand(flags: Map<string, string | true>, deps: CliDeps): unknown {
  const programId = pinnedProgram(new PublicKey(need(flags, "program")), clusterFromCli(flags, deps));
  const signer = new PublicKey(need(flags, "signer")), dest = need(flags, "destination");
  const destination = dest === "float" ? null : new PublicKey(dest);
  const ix = setFeeDestinationIx(programId, signer, destination);
  return writeGovIx(flags, deps, ix, { destination: destination ? destination.toBase58() : null, signer: signer.toBase58() }, `Op 66 written, not signed or sent. Propose it from the pool's governance vault. When it lands, fees go to ${destination ? destination.toBase58() : "the pool Float"}.`);
}

/** V7 r5 (reviewer M-2, reviewer S4-05): every governance *-ix writes the vault's propose-ixs input (a JSON array of
 *  { programId, keys, data }), so the file goes straight to `pq-vault propose-ixs --ixs @<out>`; the reply says so. */
function writeGovIx(flags: Map<string, string | true>, deps: CliDeps, ix: TransactionInstruction, extra: Record<string, unknown>, message: string): unknown {
  const out = need(flags, "out");
  deps.writeFile(out, new TextEncoder().encode(proposeIxsJson([ix])));
  const next = `pq-vault propose-ixs --ixs @${out}`;
  return { ok: true, sent: false, op: ix.data[0], ...extra, out, next, nextMcp: "vault_propose-ixs with ixs set to this file's text",
    message: `${message} Next: ${next} shows the step as members will read it; add --yes to propose it from the governance vault.` };
}

/** V7 r5 (reviewer M-1): ops 49-52, 60-63 for a governance vault proposal (admin.ts). */
const GOV_IX: Record<string, (p: PublicKey, gov: PublicKey, action: 0 | 1 | 2, f: Map<string, string | true>) => { ix: TransactionInstruction; extra: Record<string, unknown> }> = {
  "float-target-ix": (p, g, a, f) => { const l = BigInt(need(f, "lamports")); return { ix: floatTargetIx(p, g, a, l), extra: { lamports: l.toString(), sol: solWords(l) } }; },
  "value-cap-ix": (p, g, a, f) => { const l = BigInt(need(f, "lamports")); return { ix: valueCapIx(p, g, a, l), extra: { lamports: l.toString(), sol: solWords(l) } }; },
  "contribution-ix": (p, g, a, f) => { const l = BigInt(need(f, "lamports")); return { ix: contributionIx(p, g, a, l), extra: { lamports: l.toString(), sol: solWords(l) } }; },
  "deadline-ix": (p, g, a, f) => { const n = a === 2 && !f.has("slots") ? 0 : Number(need(f, "slots")); return { ix: deadlineIx(p, g, a, n), extra: { slots: n } }; },
  "suite-ix": (p, g, a, f) => { const n = a === 2 && !f.has("suite") ? 0 : Number(need(f, "suite")); return { ix: suiteIx(p, g, a, n), extra: { suite: n } }; },
  "float-withdraw-ix": (p, g, a, f) => { const l = a === 2 && !f.has("lamports") ? 0n : BigInt(need(f, "lamports")), r = new PublicKey(need(f, "recipient")); return { ix: floatWithdrawIx(p, g, a, l, r), extra: { lamports: l.toString(), sol: solWords(l), recipient: r.toBase58() } }; },
  "fees-withdraw-ix": (p, g, a, f) => { const d = new PublicKey(need(f, "destination")); return { ix: floatMoveIx(p, g, OP_WITHDRAW_CONTRIBUTIONS, a, d), extra: { destination: d.toBase58() } }; },
  "float-migrate-ix": (p, g, a, f) => { const d = new PublicKey(need(f, "destination")); return { ix: floatMoveIx(p, g, OP_MIGRATE_FLOAT, a, d), extra: { destination: d.toBase58() } }; },
};
function govIxCommand(cmd: string, flags: Map<string, string | true>, deps: CliDeps): unknown {
  const programId = pinnedProgram(new PublicKey(need(flags, "program")), clusterFromCli(flags, deps));
  const signer = new PublicKey(need(flags, "signer")), action = govAction(need(flags, "action"));
  const { ix, extra } = GOV_IX[cmd]!(programId, signer, action, flags);
  const verb = action === GOV_SET ? "set" : action === 1 ? "activate" : "cancel";
  return writeGovIx(flags, deps, ix, { action: verb, signer: signer.toBase58(), ...extra }, `Op ${ix.data[0]} (${verb}) written, not signed or sent. Propose it from the pool's governance vault.`);
}

/** V7 r5 (reviewer M-1): every pending pool change, in plain words with the time left (admin.ts pendingLines). */
function govPendingCommand(flags: Map<string, string | true>, deps: CliDeps): unknown {
  const config = deps.readFile(need(flags, "config-file"));
  const s = readGovSchedules(config, flags.has("float-file") ? deps.readFile(String(flags.get("float-file"))) : null);
  let now = Math.floor(Date.now() / 1000);
  if (flags.has("at")) {
    const raw = need(flags, "at").trim();
    const parsed = Number(raw);
    if (!/^\d+$/.test(raw) || !Number.isSafeInteger(parsed)) {
      throw new PoolError("BAD_ARGV", "--at must be a finite Unix timestamp in seconds (whole number).");
    }
    now = parsed;
  }
  const pending = pendingLines(s, now);
  const etas = pendingEtas(s);
  return { ok: true, sent: false, governance: decodePauseState(config).governance, pending, pendingEtas: etas,
    valueCap: s.valueCap.now.toString(), floatTarget: s.floatTarget.now.toString(), contribution: s.contribution.now.toString(), deadlineSlots: s.deadline.now, suite: s.suite.now.id,
    message: pending.length ? `Pending pool changes: ${pending.join("; ")}.` : "No pool change is pending." };
}

/** V7 7.7 / 7.8 routing for a plan, from account files (this CLI opens no connection): --pool-file gives Pool.active,
 *  --config-file the fee wallet, --note-tree (or the verified snapshot / --notetree-file header) the note's own tree.
 *  None given: the legacy pool (tree 0, fees to the Float). A wrong guess is refused by the program (199 / 198). */
/** Round 5 (reviewer S4-09, reviewer S2-L4): the pool's note action fee as --config-file holds it (op 60 may change it); without
 *  the file, the launch value. */
function contribFromFlags(flags: Map<string, string | true>, deps: CliDeps): bigint | undefined {
  if (!flags.has("config-file")) return undefined;
  const c = deps.readFile(String(flags.get("config-file")));
  decodePauseState(c); // the size and version check (BAD_CONFIG_STATE)
  return new DataView(c.buffer, c.byteOffset, c.byteLength).getBigUint64(CONFIG_CONTRIB_OFF, true);
}

function routingFromFlags(flags: Map<string, string | true>, deps: CliDeps, noteTree?: number): TreeRouting | undefined {
  const given = flags.has("pool-file") || flags.has("config-file") || flags.has("note-tree") || noteTree !== undefined;
  if (!given) return undefined;
  const note = flags.has("note-tree") ? treeIdFlag(String(flags.get("note-tree"))) : noteTree ?? 0;
  if (noteTree !== undefined && note !== noteTree) throw new PoolError("BAD_ARGV", `--note-tree ${note} is not the verified tree ${noteTree}.`);
  return {
    noteTree: note,
    activeTree: flags.has("pool-file") ? readPool(deps.readFile(String(flags.get("pool-file")))).activeTree : 0,
    feeWallet: flags.has("config-file") ? readFeeDestination(deps.readFile(String(flags.get("config-file")))) : null,
  };
}

function treeIdFlag(v: string): number {
  const n = Number(v);
  if (!/^\d+$/.test(v) || !Number.isSafeInteger(n) || n > 0xffffffff) throw new PoolError("BAD_ARGV", "A tree id is a whole number (0 = the first tree).");
  return n;
}

function reclaimCommand(flags: Map<string, string | true>, deps: CliDeps): unknown {
  const session = decodeSession(new TextDecoder().decode(deps.readFile(need(flags, "session-file"))));
  const ix = recordIx("reclaim", reclaimIxFor(session));
  deps.writeFile(need(flags, "out"), new TextEncoder().encode(JSON.stringify({ programId: session.programId, ix })));
  return {
    ok: true, sent: false, op: 45, payerSigns: false, nullifierHashHex: session.nullifierHashHex,
    message: `Op 45 written, not signed or sent. Send it only if another session paid this note, and after this session's attach (op 39) landed. ${LOST_RACE_TEXT}`,
  };
}

async function depositCommand(flags: Map<string, string | true>, deps: CliDeps): Promise<unknown> {
  const programId = pinnedProgram(new PublicKey(need(flags, "program")), clusterFromCli(flags, deps));
  const payer = new PublicKey(need(flags, "payer"));
  if (flags.has("recipient") && String(flags.get("recipient")) !== payer.toBase58()) {
    throw new PoolError("TOPUP_RECIPIENT", "A deposit names the payer. There is no separate recipient.");
  }
  const pre = unhex(need(flags, "pre"));
  const commitment = flags.has("commitment") ? unhex(String(flags.get("commitment"))) : undefined;
  const contributionLamports = contribFromFlags(flags, deps);
  const feeLamports = contributionLamports ?? FLOAT_FEE_LAMPORTS;
  const session = buildDeposit({ programId, payer, amount: BigInt(need(flags, "lamports")), pre, commitment, routing: routingFromFlags(flags, deps) });
  deps.writeFile(need(flags, "session-out"), new TextEncoder().encode(encodeSession(session)));
  return {
    ok: true, sent: false, liveRootSupported: LIVE_ROOT_SUPPORTED, kind: "shield", op: 53, security: SECURITY_LABEL,
    protocolFeeLamports: 0, noteActionFeeLamports: feeLamports.toString(), escrowLamports: feeLamports.toString(), denom: "SOL",
    warnings: session.warnings, transactions: session.txs.length,
    message: "Session written. No transaction was signed or sent. A first shield is a deposit in two steps (op 53, then op 55 by anyone): the wallet, the amount, and the leaf are public.",
  };
}

/** --relayer: one key, or the relayer's fee-payer keys comma-separated; one is picked at random to plan with. */
function pickKey(list: string, deps: CliDeps): PublicKey {
  const keys = list.split(",").map((k) => new PublicKey(k.trim()));
  const r = deps.randomBytes(4);
  return keys[(((r[0]! << 24) | (r[1]! << 16) | (r[2]! << 8) | r[3]!) >>> 0) % keys.length]!;
}

async function planCommand(kind: "topup" | "withdraw" | "transfer", flags: Map<string, string | true>, deps: CliDeps): Promise<unknown> {
  const programId = pinnedProgram(new PublicKey(need(flags, "program")), clusterFromCli(flags, deps));
  const level = levelOf(flags);
  const forceRelay = flags.get("relay") === true;
  if (forceRelay && kind === "topup") throw new PoolError("BAD_ARGV", "--relay is for a withdraw or a transfer.");
  const route = routeFor(level, kind, { relay: forceRelay });
  // Relay: the relayer pays and is the plan's payer; the wallet (--payer, optional) is only checked against the recipient.
  const wallet = route === "relay" && !flags.has("payer") ? null : new PublicKey(need(flags, "payer"));
  const payer = route === "relay" ? pickKey(need(flags, "relayer"), deps) : wallet!;
  // B-09: Low may plan the capped v1 path straight from the wallet (send-v1.ts), which a fresh recipient needs.
  const capped = route === "direct" && flags.get("capped") === true;
  if (capped && kind === "topup") throw new PoolError("BAD_ARGV", "--capped is for a withdraw or a transfer.");
  if (route === "relay" && wallet && kind === "withdraw" && String(flags.get("recipient")) === wallet.toBase58() && flags.get("allow-payer-recipient") !== true) {
    throw new PoolError("RECIPIENT_IS_PAYER", WARNING_TEXT.RECIPIENT_IS_PAYER);
  }
  const recipientKey = kind === "topup"
    ? (flags.has("recipient") ? String(flags.get("recipient")) : payer.toBase58())
    : need(flags, "recipient");
  if (kind === "topup" && recipientKey !== payer.toBase58()) {
    throw new PoolError("TOPUP_RECIPIENT", "A top-up must name the payer as recipient.");
  }
  const recipient = new PublicKey(recipientKey);
  const setupInput = deps.readFile(need(flags, "setup-input"));
  const publicBin = deps.readFile(need(flags, "public-bin"));
  const dir = need(flags, "queries-dir");
  const queries: Uint8Array[] = [];
  // Direct: the 42 full queries. Relay (Freeze 2 C2): the 47 capped parts, five cap proofs then 42 bottom queries,
  // in the pool layout <dir>/cap/tree-<t>.bin and <dir>/capped/query-<q>.bin.
  if (route === "relay" || capped) {
    for (let t = 0; t < CAP_TREE_COUNT; t++) queries.push(deps.readFile(`${dir}/cap/tree-${t}.bin`));
    for (let i = 0; i < QUERIES_T192; i++) queries.push(deps.readFile(`${dir}/capped/query-${String(i).padStart(2, "0")}.bin`));
  } else {
    for (let i = 0; i < QUERIES_T192; i++) queries.push(deps.readFile(`${dir}/query-${String(i).padStart(2, "0")}.bin`));
  }
  const stated = parsePublicBin(publicBin);
  let recoveryTree: Uint8Array | undefined;
  let noteTree: number | undefined;
  let snapshotMeta: { slot: number; cluster: PoolCluster; root: string; leaves: number } | undefined;
  if (kind === "withdraw" || kind === "transfer") {
    if (flags.has("snapshot-file") && flags.has("history-file")) {
      throw new PoolError("BAD_ARGV", "Pass either --snapshot-file or --history-file, not both.");
    }
    if (route === "relay" && !flags.has("snapshot-file") && !flags.has("history-file")) {
      throw new PoolError("NEED_ROOT_ANCHOR", "Relay-route plans require --snapshot-file (or --history-file with --notetree-file) so recovery can anchor the proof root.");
    }
    if (flags.has("snapshot-file")) {
      const cluster = clusterFromCli(flags, deps);
      const decoded = decodeSnapshot(deps.readFile(need(flags, "snapshot-file")), { programId, ...(cluster ? { cluster } : {}) });
      const liveAccount = flags.has("notetree-file") ? deps.readFile(need(flags, "notetree-file")) : decoded.account;
      const expected = { programId, ...(cluster ? { cluster } : {}) };
      const loaded = flags.has("rpc")
        ? await loadLeavesOnChain(decoded, level, { ...deps.spendEnv, fetchImpl: deps.spendEnv?.fetchImpl ?? socksFetch(deps.env.POOL_TOR_SOCKS), surface: deps.surface ?? "cli", onionUrl: deps.spendEnv?.onionUrl ?? deps.env.POOL_RELAY_ONION, direct: new Connection(need(flags, "rpc")) }, expected)
        : loadLeaves(decoded, liveAccount, expected);
      recoveryTree = loaded.account;
      noteTree = loaded.tree;
      snapshotMeta = { slot: decoded.slot, cluster: decoded.cluster, root: hex(loaded.root), leaves: loaded.leaves.length };
    } else if (flags.has("history-file")) {
      const file = JSON.parse(new TextDecoder().decode(deps.readFile(need(flags, "history-file")))) as HistoryFile;
      recoveryTree = deps.readFile(need(flags, "notetree-file"));
      leavesFromFile(programId, file, recoveryTree);
      noteTree = readNoteTree(recoveryTree).id;
    }
  }
  if (flags.has("lamports")) {
    const want = BigInt(String(flags.get("lamports")));
    if (want !== stated.pubAmount) {
      throw new PoolError("PROOF_INTENT_MISMATCH", "The lamports flag does not match public.bin.", null, { want: want.toString(), got: stated.pubAmount.toString() });
    }
  }
  // The relay plan is the one the relayer rebuilds (SDK relay-plan.ts), so the reviewed digest matches its rebuild.
  const routing = routingFromFlags(flags, deps, noteTree);
  const contributionLamports = contribFromFlags(flags, deps);
  const recordRentLamports = parsePositiveRentFlag(flags, "record-rent");
  const session = route === "relay" || capped
    ? buildRelayPlan({
      programId, payer, recipient, kind, publicBin, setupInput, queries, allowPayerRecipient: capped && flags.get("allow-payer-recipient") === true, routing,
      noteNullifierHash: flags.has("note-nullifier") ? unhex(String(flags.get("note-nullifier"))) : undefined,
      contributionLamports,
    })
    : buildPlan({
      programId, payer, recipient, kind, publicBin, setupInput, queries, routing,
      allowPayerRecipient: flags.get("allow-payer-recipient") === true,
      noteNullifierHash: flags.has("note-nullifier") ? unhex(String(flags.get("note-nullifier"))) : undefined,
      recordRentLamports,
      contributionLamports,
    });
  if (recoveryTree) anchorRecoveryRoot(session, recoveryTree);
  if (route === "relay" && !(Number.isSafeInteger(session.recoveryRootCount) && session.recoveryRootCount! > 0)) {
    throw new PoolError("NEED_ROOT_ANCHOR", "The verified --snapshot-file or --history-file tree does not contain this proof's root; cannot save the recovery root anchor.");
  }
  const digest = planDigest(session);
  if (route === "relay") {
    // The one file sent to the relayer: padded to one bucket, so every spend's upload has the same size.
    deps.writeFile(need(flags, "upload-out"), padUpload({ v: 1, kind, programId: session.programId, recipient: session.recipient, relayer: session.payer, planDigest: digest, publicBin, setupInput, queries, ...uploadRoutingOf(session), level }));
  }
  deps.writeFile(need(flags, "session-out"), new TextEncoder().encode(encodeSession(session)));
  const relayTransport = route === "relay" ? relayTransportKind({ surface: deps.surface ?? "cli" }) : undefined;
  const relayedTransferEstimate = kind === "transfer" && route === "relay" ? (() => {
    const contrib = contributionLamports ?? FLOAT_PER_ACTION_LAMPORTS;
    const contributionSource = flags.has("config-file") ? "config-file" : "launch-default";
    if (recordRentLamports === undefined) {
      return {
        status: "missing_inputs" as const,
        maxNoteDebitLamports: stated.pubAmount.toString(),
        contributionLamports: contrib.toString(),
        contributionSource,
        missingInputs: ["record-rent"],
        note: "Pass --record-rent (live getMinimumBalanceForRentExemption(33)) to estimate relayer reimbursement and unused reserve.",
      };
    }
    const fl = feeLines({
      kind: "transfer", route: "relay", networkFeeLamports: 0n,
      recordRentLamports,
      txCount: session.txs.length, feeOnlyRelayed: true,
      contributionLamports: contrib, capTx: CAP_TX_CAPPED_T192,
      pubAmountLamports: stated.pubAmount,
    });
    return {
      status: "estimated" as const,
      maxNoteDebitLamports: stated.pubAmount.toString(),
      contributionLamports: fl.breakdown.floatContributionLamports,
      estimatedReimbursementLamports: fl.cost.lamports,
      estimatedLeftoverLamports: fl.breakdown.relayedTransferLeftoverLamports!,
      contributionSource,
      note: "Estimated until payout lands; actual reimbursement is min(K, public amount - contribution) and any unused reserve goes to the pool.",
    };
  })() : undefined;
  return {
    ok: true, sent: false, liveRootSupported: LIVE_ROOT_SUPPORTED, kind, level, levelDefaulted: !flags.has("level"), route, capped: route === "relay" || capped, planDigest: digest, security: SECURITY_LABEL,
    ...(kind !== "topup" && level === "low" && route === "direct" ? { lowLevel: LOW_LEVEL_TEXT } : {}),
    ...(kind !== "topup" && level === "low" && route === "relay" ? { immediateRelay: IMMEDIATE_RELAY_TEXT } : {}),
    ...(kind === "transfer" && route === "relay" ? { relayedTransferLeftover: RELAYED_TRANSFER_LEFTOVER_TEXT, relayedTransferEstimate } : {}),
    ...(route === "relay" ? { relayer: session.payer, uploadBytes: RELAY_BUCKET_BYTES, relayTransport, recoveryRootCount: session.recoveryRootCount } : {}),
    ...(snapshotMeta ? { snapshot: snapshotMeta } : {}),
    protocolFeeLamports: 0, denom: "SOL",
    warnings: session.warnings, transactions: session.txs.length,
    message: route === "relay"
      ? "Session and relay upload written. Nothing was signed or sent. Send the upload file to the relayer over its onion address; the relayer pays and sends the steps, so they are not tied to this device's IP."
      : "Session written. No transaction was signed or sent. A spend proves against the Merkle path in the request.",
  };
}

function floatTopupCommand(flags: Map<string, string | true>, deps: CliDeps): unknown {
  const session = buildFloatTopup({ programId: pinnedProgram(new PublicKey(need(flags, "program")), clusterFromCli(flags, deps)), payer: new PublicKey(need(flags, "payer")), amount: BigInt(need(flags, "lamports")) });
  deps.writeFile(need(flags, "session-out"), new TextEncoder().encode(encodeSession(session)));
  return { ok: true, sent: false, kind: session.kind, planDigest: planDigest(session), warnings: session.warnings, transactions: session.txs.length, message: "Session written. No transaction was signed or sent." };
}

async function proverCheckCommand(flags: Map<string, string | true>, deps: CliDeps): Promise<unknown> {
  const wasm = deps.readFile(need(flags, "wasm"));
  const programId = new PublicKey(need(flags, "program"));
  const rawCluster = need(flags, "cluster").trim();
  if (rawCluster !== "localnet" && rawCluster !== "devnet" && rawCluster !== "mainnet-beta") {
    throw new PoolError("BAD_CLUSTER", "Cluster is localnet, devnet, or mainnet-beta.");
  }
  const cluster: PoolCluster = rawCluster;
  pinnedProgram(programId, cluster);
  const clusterPin = POOL_SPEND_PROVER_SHA256[cluster];
  if (!clusterPin) {
    throw new PoolError("PROVER_WASM_PIN", `No spend prover wasm is pinned for ${cluster}.`, null, { cluster });
  }
  if (flags.has("sha256")) {
    const flagSha = String(flags.get("sha256")).trim().toLowerCase();
    verifyWasmPin(wasm, flagSha);
    if (flagSha !== clusterPin) {
      throw new PoolError("PROVER_WASM_PIN", `Provided --sha256 does not match the pinned spend prover for ${cluster}.`, null, { cluster, expected: clusterPin, got: flagSha });
    }
  }
  const exp = await loadWasmFromBytes(wasm, { expectedSha256: clusterPin, domain: { programId, cluster } });
  const domain = checkWasmDomain(exp, { programId, cluster });
  return { ok: true, sent: false, sha256: proverSha256(wasm), cluster, pin: clusterPin, domain };
}

function creditNew(flags: Map<string, string | true>, deps: CliDeps): unknown {
  const seed = newCreditSeed(deps.randomBytes), c = creditFromSeed(seed);
  deps.writeFile(need(flags, "out"), new TextEncoder().encode(encodeCreditCode(seed) + "\n"));
  return {
    ok: true, sent: false, memo: c.memo, commitment: c.commitmentHex,
    message: "Code written to --out. Pay the package to the relayer from GET /api/anon-credits in ONE transaction with a System transfer and a Memo instruction carrying exactly this memo, then POST {action: \"buy\", paySig, commitment, quote} once it is finalized. Keep the code file private and off this wallet's machine if you can.",
  };
}

function creditLeaves(flags: Map<string, string | true>, deps: CliDeps): Uint8Array[] {
  let raw: unknown;
  try { raw = JSON.parse(new TextDecoder().decode(deps.readFile(need(flags, "leaves-file")))); } catch { throw new PoolError("BAD_LEAVES", "--leaves-file is not JSON."); }
  const list = Array.isArray(raw) ? raw : (raw as { leaves?: unknown })?.leaves;
  if (!Array.isArray(list)) throw new PoolError("BAD_LEAVES", "--leaves-file must hold the leaves array (or the GET reply with a leaves field).");
  return list.map((x, i) => {
    const d = digestFromHex(typeof x === "string" ? x : (x as { c?: unknown })?.c);
    if (!d) throw new PoolError("BAD_LEAVES", `Leaf ${i} is not a canonical 72-hex commitment.`);
    return d;
  });
}
function creditCode(flags: Map<string, string | true>, deps: CliDeps): Uint8Array {
  return parseCreditCode(new TextDecoder().decode(deps.readFile(need(flags, "code-file"))));
}

function creditCheck(flags: Map<string, string | true>, deps: CliDeps): unknown {
  const seed = creditCode(flags, deps), leaves = creditLeaves(flags, deps), c = creditFromSeed(seed);
  const index = leaves.findIndex((l) => hex(l) === c.commitmentHex), roots = creditRoots(leaves);
  return {
    ok: true, sent: false, inTree: index >= 0, leafIndex: index >= 0 ? index : null, treeSize: leaves.length,
    newestRoot: roots[roots.length - 1] ?? null, commitment: c.commitmentHex,
    message: index >= 0 ? "This credit is in the tree. The tree size is the anonymity set only if every leaf's payment is real: check them on chain." : "This credit is not in the tree. If its payment was finalized, POST the buy for it first.",
  };
}

async function creditProve(flags: Map<string, string | true>, deps: CliDeps): Promise<unknown> {
  const seed = creditCode(flags, deps), leaves = creditLeaves(flags, deps);
  const device = new PublicKey(need(flags, "recipient"));
  const wasm = deps.readFile(need(flags, "wasm"));
  checkProverBytes(wasm);
  const t0 = Date.now();
  const b = await proveNode(wasm, creditProveRequest(seed, leaves, device.toBytes(), deps.randomBytes(32)), { expectedSha256: CREDIT_PROVER_SHA256, domain: null });
  const st = parseCreditPublic(b.publicBin);
  const body = { action: "redeem", proof: Buffer.from(b.proof).toString("base64"), publicBin: Buffer.from(b.publicBin).toString("base64"), device: device.toBase58() };
  deps.writeFile(need(flags, "out"), new TextEncoder().encode(JSON.stringify(body)));
  return {
    ok: true, sent: false, proofBytes: b.proof.length, proveMs: Date.now() - t0, root: st.rootHex, nullifier: st.nullifierHex,
    device: device.toBase58(), prover: CREDIT_PROVER_SHA256,
    message: "Redeem body written to --out. POST it to /api/anon-credits from a different network than the purchase (Tor or a VPN). The proof works only for this device address.",
  };
}

function clusterFromCli(flags: Map<string, string | true>, deps: CliDeps): PoolCluster | null {
  const raw = flags.has("cluster")
    ? String(flags.get("cluster")).trim()
    : (deps.env.POOL_CLUSTER ?? deps.env.NEXT_PUBLIC_POOL_CLUSTER ?? "").trim();
  if (!raw) return null;
  if (raw === "localnet" || raw === "devnet" || raw === "mainnet-beta") return raw;
  throw new PoolError("BAD_CLUSTER", "Cluster is localnet, devnet, or mainnet-beta.");
}

/** r18: a live cluster's pool program is pinned (prover.ts POOL_PROGRAM_ID); another id is refused before anything is built.
 *  Every command that takes --program calls it (audit r18 reviewer M2 L2: shield, topup, withdraw, transfer, float-topup too). */
function pinnedProgram(programId: PublicKey, cluster: PoolCluster | null): PublicKey {
  const p = cluster ? poolProgramProblem(programId, cluster) : null;
  if (p) throw new PoolError("BAD_PROGRAM", p, null, { cluster });
  return programId;
}

function anonFlags(flags: Map<string, string | true>, deps: CliDeps) {
  const cluster = clusterFromCli(flags, deps);
  const feeLamports = contribFromFlags(flags, deps) ?? FLOAT_FEE_LAMPORTS;
  return { sent: false, cluster, sendEnabled: spendEnabled(cluster), protocolFeeLamports: 0, floatFeeLamports: feeLamports.toString() };
}

async function anon(cmd: string, flags: Map<string, string | true>, deps: CliDeps): Promise<unknown> {
  const af = anonFlags(flags, deps);
  const pass = passphrase(flags, deps);
  const path = need(flags, "store");
  const params = argonParams(flags);
  const random = deps.randomBytes;
  if (cmd === "anon-deposit") {
    const programId = pinnedProgram(new PublicKey(need(flags, "program")), af.cluster);
    const payer = new PublicKey(need(flags, "payer"));
    let plain: NotePlaintext;
    let wordsOut: string | null = null;
    if (flags.get("init") === true) {
      wordsOut = need(flags, "words-out");
      plain = emptyPlaintext(random(32));
    } else {
      plain = await decryptStore(deps.readFile(path), pass);
    }
    const level = levelOf(flags);
    const lamports = flags.has("lamports") ? BigInt(String(flags.get("lamports"))) : PIECE_LAMPORTS;
    const planned = planDepositNote(plain, { lamports, level, depositWallet: payer, random });
    // The note is on disk before the deposit exists, so a crash never leaves money without its note.
    await sealTo(deps, path, planned.plain, pass, params, flags.get("init") === true ? null : plain);
    if (wordsOut) deps.writeFile(wordsOut, new TextEncoder().encode(seedToMnemonic(unhex(planned.plain.masterSeedHex)) + "\n"));
    const contributionLamports = contribFromFlags(flags, deps);
    const feeLamports = contributionLamports ?? FLOAT_FEE_LAMPORTS;
    const session = buildDeposit({ programId, payer, amount: lamports, pre: planned.pre, commitment: planned.commitment, routing: routingFromFlags(flags, deps) });
    deps.writeFile(need(flags, "session-out"), new TextEncoder().encode(encodeSession(session)));
    return {
      ok: true, ...af, note: planned.note.id, level, lamports: lamports.toString(),
      noteActionFeeLamports: feeLamports.toString(), escrowLamports: feeLamports.toString(), ops: [53, 55],
      wordsWritten: wordsOut !== null, warnings: session.warnings,
      message: "The note is saved in the encrypted file. Session written, not signed or sent. Run anon-confirm after op 55 lands.",
    };
  }
  const plain = await decryptStore(deps.readFile(path), pass);
  const noteId = need(flags, "note");
  if (cmd === "anon-confirm") {
    const nextIndex = Number(need(flags, "next-index"));
    const tree = flags.has("note-tree") ? treeIdFlag(String(flags.get("note-tree"))) : undefined;
    const next = flags.has("change") ? confirmExit(plain, noteId, String(flags.get("change")), nextIndex, tree) : confirmDeposit(plain, noteId, nextIndex, tree);
    await sealTo(deps, path, next, pass, params, plain);
    return { ok: true, ...af, note: noteId, birth: nextIndex, tree: tree ?? 0 };
  }
  if (cmd === "anon-abandon") {
    const changeId = need(flags, "change");
    let next = abandonExit(plain, noteId, changeId);
    let state = "change-planned";
    let abandonedRecord: SpendRecord | null = null;
    if (flags.has("record-file")) {
      const record = JSON.parse(new TextDecoder().decode(deps.readFile(need(flags, "record-file")))) as SpendRecord;
      if (record.v !== 1 || record.noteId !== noteId || record.changeId !== changeId) throw new PoolError("BAD_PROGRESS", "The record does not match this input and change.");
      next = abandonUnsentSpend(plain, record);
      abandonedRecord = advanceSpend(record, "ABANDONED", Date.now());
      state = "unspent";
    }
    await sealTo(deps, path, next, pass, params, plain);
    const recordOut = flags.has("record-out") && abandonedRecord ? need(flags, "record-out") : null;
    if (recordOut && abandonedRecord) {
      deps.writeFile(recordOut, new TextEncoder().encode(JSON.stringify(abandonedRecord)));
    }
    return {
      ok: true, ...af, note: noteId, state,
      ...(recordOut ? { recordOut } : {}),
      message: state === "unspent" ? "Unsent plan undone; change seed retained." : "Input stays locked. Pass --record-file from anon-exit --record-out to undo before sending, or use spend-recover to check the chain and proof root expiry.",
    };
  }
  if (cmd === "anon-status") {
    const note = noteById(plain, noteId);
    const level = flags.has("level") ? levelOf(flags) : (note.level ?? DEFAULT_LEVEL) as PrivacyLevel;
    // V7 rollover: the crowd counts every tree (Pool note_count). One tree's next index restarts at 0 in a new tree,
    // so it stands in for the count only on tree 0 before any rollover.
    const tree = flags.has("notetree-file") || !flags.has("pool-file") ? readNoteTree(deps.readFile(need(flags, "notetree-file"))) : null;
    let count: number;
    if (flags.has("pool-file")) count = Number(readPool(deps.readFile(String(flags.get("pool-file")))).noteCount);
    else {
      if (tree!.id !== 0 || tree!.sealed || tree!.standbyReady) throw new PoolError("NEED_POOL_FILE", "The pool has more than one note tree: pass --pool-file (its note count covers every tree).");
      count = tree!.nextIndex;
    }
    const samples = flags.has("samples") ? parseSamples(deps.readFile(String(flags.get("samples")))) : [];
    const read = crowdFor(note, level, count, samples);
    return {
      ok: true, ...af, note: noteId, state: note.state ?? "unspent", level, unit: CROWD_UNIT,
      since: read.since === null ? null : read.since.toString(), remaining: read.status.remaining.toString(), met: read.status.met,
      etaMs: read.status.etaMs, etaReason: read.status.etaReason, pendingDeposits: tree && tree.id === 0 ? tree.pending : null,
    };
  }
  const relayer = new PublicKey(need(flags, "relayer"));
  const lamports = flags.has("lamports") ? BigInt(String(flags.get("lamports"))) : PIECE_LAMPORTS;
  const programFlag = flags.has("program") ? String(flags.get("program")) : (deps.env.POOL_PROGRAM ?? deps.env.NEXT_PUBLIC_POOL_PROGRAM);
  if (!programFlag) throw new PoolError("CONFIG", "Set --program or POOL_PROGRAM.");
  const programId = new PublicKey(programFlag);
  let recordRentLamports = parsePositiveRentFlag(flags, "record-rent");
  let emptyAccountRentLamports = parsePositiveRentFlag(flags, "empty-rent");
  if ((recordRentLamports === undefined || emptyAccountRentLamports === undefined) && flags.has("rpc")) {
    const note = noteById(plain, noteId);
    const level = flags.has("level") ? levelOf(flags) : (note.level ?? DEFAULT_LEVEL) as PrivacyLevel;
    const connection = spendConnection(level, {
      ...deps.spendEnv,
      fetchImpl: deps.spendEnv?.fetchImpl ?? socksFetch(deps.env.POOL_TOR_SOCKS),
      surface: deps.surface ?? "cli",
      onionUrl: deps.spendEnv?.onionUrl ?? deps.env.POOL_RELAY_ONION,
      direct: new Connection(need(flags, "rpc")),
    });
    // reviewer r16 lows2 Low: an injected deps.rpc is a direct path, so it may serve rent reads only at Low.
    const rpc = level === "low" ? deps.rpc?.(need(flags, "rpc")) : undefined;
    const readRent = async (bytes: number): Promise<bigint> => {
      const v = rpc ? await rpc("getMinimumBalanceForRentExemption", [bytes])
        : await connection.getMinimumBalanceForRentExemption(bytes);
      if (typeof v !== "number" || !Number.isSafeInteger(v) || v <= 0) {
        throw new PoolError("NEED_RENT", `RPC returned an invalid rent exemption for ${bytes} bytes.`);
      }
      return BigInt(v);
    };
    if (recordRentLamports === undefined) recordRentLamports = await readRent(33);
    if (emptyAccountRentLamports === undefined) emptyAccountRentLamports = await readRent(0);
  }
  if (recordRentLamports === undefined || emptyAccountRentLamports === undefined) {
    throw new PoolError("NEED_RENT", "Live cluster rent is required: pass --rpc, or both --record-rent and --empty-rent.");
  }
  if (cmd === "anon-credit") {
    const c = planCreditFromNote(plain, {
      noteId, issuer: new PublicKey(need(flags, "issuer")), relayer, quoteLamports: lamports, memo: need(flags, "memo"),
      programId, random, recordRentLamports, emptyAccountRentLamports,
    });
    deps.writeFile(need(flags, "intent-out"), new TextEncoder().encode(JSON.stringify(c.intent)));
    return { ok: true, ...af, floatFeeLamports: c.split.floatFee.toString(), accepted: NOTE_PAID_CREDIT_ACCEPTED, reason: c.reason, storeChanged: false, split: splitJson(c.split) };
  }
  if (cmd !== "anon-exit") throw new PoolError("BAD_ARGV", "Unknown command.");
  const note = noteById(plain, noteId);
  const level = flags.has("level") ? levelOf(flags) : (note.level ?? DEFAULT_LEVEL) as PrivacyLevel;
  const forceRelay = flags.get("relay") === true;
  const exitRoute = routeFor(level, "withdraw", { relay: forceRelay });
  const ex = planExit(plain, {
    noteId, recipient: new PublicKey(need(flags, "recipient")), relayer, toRecipient: lamports,
    programId, random, recordRentLamports, emptyAccountRentLamports, contributionLamports: contribFromFlags(flags, deps),
  });
  // D7-3: the exit page's account check, before anything is written. Offline like every command here: the caller
  // passes the recipient's getAccountInfo result as a file.
  const acct = checkExitAccount(readExitAccount(deps.readFile(need(flags, "recipient-account-file"))), programId);
  if (!acct.ok) throw new PoolError("DESTINATION_ACCOUNT", acct.error!);
  await sealTo(deps, path, ex.plain, pass, params, plain);
  deps.writeFile(need(flags, "intent-out"), new TextEncoder().encode(JSON.stringify(ex.intent)));
  let recordOut: string | undefined;
  let recordId: string | undefined;
  if (flags.has("record-out")) {
    recordOut = need(flags, "record-out");
    const rec = newSpendRecord({
      id: hex(random(16)),
      route: exitRoute,
      noteId,
      changeId: ex.changeId,
      recipient: ex.intent.recipient,
      pubAmount: ex.intent.pubAmount,
      now: Date.now(),
    });
    recordId = rec.id;
    deps.writeFile(recordOut, new TextEncoder().encode(JSON.stringify(rec)));
  }
  return {
    ok: true, ...af, floatFeeLamports: ex.split.floatFee.toString(), noteActionFeeLamports: ex.split.floatFee.toString(),
    note: noteId, change: ex.changeId, split: splitJson(ex.split), provingEnabled: af.sendEnabled,
    ...(recordOut ? { recordOut, recordId } : {}),
    ...(level === "low" && exitRoute === "direct" ? { lowLevel: LOW_LEVEL_TEXT } : {}),
    ...(level === "low" && exitRoute === "relay" ? { immediateRelay: IMMEDIATE_RELAY_TEXT } : {}),
    message: af.sendEnabled
      ? "The change note is saved first. The relay intent holds no seed."
      : "The change note is saved first. The relay intent holds no seed. Proving and sending stay off on this cluster.",
  };
}

async function proveCommand(flags: Map<string, string | true>, deps: CliDeps): Promise<unknown> {
  const programId = new PublicKey(need(flags, "program"));
  const cluster = clusterFromCli(flags, deps);
  if (!cluster) throw new PoolError("BAD_CLUSTER", "Pass --cluster (localnet or devnet).");
  pinnedProgram(programId, cluster);
  if (!spendEnabled(cluster)) throw new PoolError("SPEND_OFF", "Spending is off on this cluster.");
  const pin = POOL_SPEND_PROVER_SHA256[cluster];
  if (!pin) throw new PoolError("PROVER_UNPINNED", "No spend prover is pinned for this cluster.");
  const decoded = decodeSnapshot(deps.readFile(need(flags, "snapshot-file")), { programId, cluster });
  const live = flags.has("notetree-file") ? deps.readFile(need(flags, "notetree-file")) : decoded.account;
  const loaded = loadLeaves(decoded, live, { programId, cluster });
  const recipient = new PublicKey(need(flags, "recipient"));
  const pubAmount = BigInt(need(flags, "lamports"));
  const t0 = Date.now();
  const r = await proveSpend(deps.readFile(need(flags, "wasm")), {
    savedStore: deps.readFile(need(flags, "store")), passphrase: passphrase(flags, deps),
    noteId: need(flags, "note"), changeId: need(flags, "change"), recipient: recipient.toBytes(), pubAmount,
    noteTree: decoded.account, leaves: loaded.leaves, root: loaded.root, osRand: deps.randomBytes(32),
  }, { expectedSha256: pin, domain: { programId, cluster } });
  const out = need(flags, "out");
  for (const [name, bytes] of Object.entries(spendBundleFiles(r.bundle))) deps.writeFile(`${out}/${name}`, bytes);
  return {
    ok: true, sent: false, cluster, proveMs: Date.now() - t0, leafIndex: r.leafIndex, leaves: loaded.leaves.length,
    snapshotSlot: decoded.slot, changeCommitment: hex(r.changeCommitment), prover: pin,
    publicBin: `${out}/public.bin`, setupInput: `${out}/setup-input.bin`, queriesDir: out,
    message: "Proof files written. The proof opens to the saved change note. Next: withdraw with --queries-dir, --public-bin and --setup-input from --out.",
  };
}

function splitJson(s: { toRecipient: bigint; costMax: bigint; floatFee: bigint; pubAmount: bigint; change: bigint }) {
  return { toRecipient: s.toRecipient.toString(), costMax: s.costMax.toString(), floatFee: s.floatFee.toString(), pubAmount: s.pubAmount.toString(), change: s.change.toString() };
}

function parseSamples(bytes: Uint8Array): { count: bigint; timeMs: number }[] {
  const parsed = JSON.parse(new TextDecoder().decode(bytes)) as { count: string; timeMs: number }[];
  if (!Array.isArray(parsed)) throw new PoolError("BAD_SAMPLES", "Samples are a JSON array of {count, timeMs}.");
  return parsed.map((row) => ({ count: BigInt(row.count), timeMs: row.timeMs }));
}

function passphrase(flags: Map<string, string | true>, deps: CliDeps): string {
  if (flags.has("passphrase-file")) return new TextDecoder().decode(deps.readFile(String(flags.get("passphrase-file")))).trim();
  const env = deps.env.POOL_PASSPHRASE;
  if (!env) throw new PoolError("NEED_PASSPHRASE", "Set --passphrase-file or POOL_PASSPHRASE.");
  return env;
}

function defaultRpc(url: string): Rpc {
  return async (method: string, params: unknown[]): Promise<unknown> => {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    if (!res.ok) throw new PoolError("RPC_ERROR", `RPC HTTP ${res.status}.`);
    const body = (await res.json()) as { result?: unknown; error?: { message?: string } };
    if (body.error) throw new PoolError("RPC_ERROR", body.error.message || "RPC error.");
    return body.result;
  };
}

async function leavesCommand(flags: Map<string, string | true>, deps: CliDeps): Promise<unknown> {
  const program = new PublicKey(need(flags, "program"));
  if (flags.has("snapshot-file")) {
    const snapshotOut = need(flags, "snapshot-file");
    const rpcUrl = need(flags, "rpc");
    const rpc = deps.rpc ? deps.rpc(rpcUrl) : defaultRpc(rpcUrl);
    const genesis = await rpc("getGenesisHash", []) as string | null;
    const detected = clusterFromGenesis(genesis, rpcUrl);
    const explicit = clusterFromCli(flags, deps);
    if (explicit && detected && explicit !== detected) {
      throw new PoolError("BAD_CLUSTER", `RPC genesis maps to ${detected}, which does not match --cluster ${explicit}.`);
    }
    const cluster = explicit ?? detected;
    if (!cluster) throw new PoolError("BAD_CLUSTER", "Could not detect cluster from RPC genesis; pass --cluster.");
    pinnedProgram(program, cluster);
    const indexed = await indexNoteTree({ rpc, programId: program, tree: flags.has("note-tree") ? treeIdFlag(String(flags.get("note-tree"))) : 0 });
    const encoded = encodeSnapshot({
      cluster,
      programId: program,
      slot: indexed.slot,
      account: indexed.account,
      leaves: indexed.leaves,
    });
    deps.writeFile(snapshotOut, new TextEncoder().encode(encoded));
    return {
      ok: true,
      sent: false,
      leaves: indexed.leaves.length,
      nextIndex: indexed.nextIndex,
      tree: indexed.tree,
      slot: indexed.slot,
      cluster,
      programId: program.toBase58(),
      snapshotFile: snapshotOut,
      message: "Verified leaves snapshot written.",
    };
  }
  const file = JSON.parse(new TextDecoder().decode(deps.readFile(need(flags, "history-file")))) as HistoryFile;
  const leaves = leavesFromFile(program, file, deps.readFile(need(flags, "notetree-file")));
  deps.writeFile(need(flags, "out"), new TextEncoder().encode(JSON.stringify(leaves.map((l) => hex(l)))));
  return { ok: true, sent: false, leaves: leaves.length, nextIndex: leaves.length, message: "The leaves replay to this note tree account." };
}

function parsePositiveRentFlag(flags: Map<string, string | true>, name: string): bigint | undefined {
  if (!flags.has(name)) return undefined;
  const raw = flags.get(name);
  if (typeof raw !== "string" || !/^\d+$/.test(raw.trim())) {
    throw new PoolError("BAD_FLAG", `--${name} must be a positive integer number of lamports.`);
  }
  const value = BigInt(raw.trim());
  if (value <= 0n) {
    throw new PoolError("BAD_FLAG", `--${name} must be a positive integer number of lamports.`);
  }
  return value;
}

function need(flags: Map<string, string | true>, name: string): string {
  const v = flags.get(name);
  if (typeof v !== "string" || v.length === 0) throw new PoolError("MISSING_FLAG", `Missing --${name}.`);
  return v;
}

function parseFlags(rest: string[]): Map<string, string | true> {
  const flags = new Map<string, string | true>();
  const bools = new Set(["allow-payer-recipient", "init", "yes", "send", "capped", "no-wait", "relay"]);
  for (let i = 0; i < rest.length; i++) {
    const token = rest[i]!;
    if (!token.startsWith("--")) throw new PoolError("BAD_ARGV", "Unexpected argument.");
    const name = token.slice(2);
    if (name === "rpc") {
      const next = rest[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags.set("rpc", next);
        i++;
      } else {
        flags.set("rpc", true);
      }
      continue;
    }
    if (name === "passphrase") { flags.set("passphrase", true); continue; }
    if (![...FLAGS, "yes", "send", "rpc", "passphrase"].includes(name)) throw new PoolError("BAD_ARGV", `Unknown flag --${name}.`);
    if (bools.has(name)) { flags.set(name, true); continue; }
    const value = rest[++i];
    if (value === undefined || value.startsWith("--")) throw new PoolError("BAD_ARGV", `--${name} needs a value.`);
    flags.set(name, value);
  }
  return flags;
}

/** Same-directory rename keeps a failed write from truncating the saved session. */
export function atomicWriteFile(path: string, data: Uint8Array): void {
  mkdirSync(dirname(path), { recursive: true });
  const temp = mkdtempSync(join(dirname(path), ".pool-write-"));
  try {
    const file = join(temp, "data");
    writeFileSync(file, data, { mode: 0o600 });
    renameSync(file, path);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

if (import.meta.main) {
  const code = await runCli(process.argv.slice(2), {
    stdout: (s) => console.log(s),
    stderr: (s) => console.error(s),
    env: process.env,
    readFile: (path) => new Uint8Array(readFileSync(path)),
    writeFile: atomicWriteFile,
    randomBytes: (n) => {
      const b = new Uint8Array(n);
      crypto.getRandomValues(b);
      return b;
    },
  });
  process.exit(code);
}
