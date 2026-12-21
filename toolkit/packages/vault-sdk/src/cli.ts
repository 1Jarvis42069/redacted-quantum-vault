#!/usr/bin/env node
// pq-vault: a thin CLI on the SDK for agents (Track D-T2). Commands mirror apps/web/scripts/jarvis-proposer.ts for
// a v5 vault. A dry run is the default: every command builds and checks, and sends nothing; --yes sends.
//
//   PQ_VAULT_AGENT_SETTINGS=/path/settings.json node packages/vault-sdk/src/cli.ts <command> [options]
//
//   keygen                                   make the agent's proposer key, in the Keychain only; prints its public key
//   whoami                                   the settings, and whether the Keychain key is the proposer the vault lists
//   accept-invite --invite <text> [--dir <new key store dir>]   redeem a member's "Add an agent" invite: make this
//                                            agent's keys HERE (proposer key in the Keychain; for a seat a fresh chain
//                                            in a new key store directory) and print the reply for the site (public
//                                            values only: the key's address and the chain's first link)
//   status                                   the vault: members and roles, threshold, proposers, queue head and last
//   positions                                the vault's LP positions (ids for collect)
//   send --to <addr>:<amount>[,…] [--mint <mint>]   pay one or several addresses in ONE proposal (PAYMENT class)
//   collect [--position <id>[,…]]             collect LP fees (every position with fees waiting, or the ones named) in ONE proposal
//   pocket-refill --pocket <addr> [--amount <SOL>] [--expected-per-day <SOL>]   refill a hot pocket (on the
//                                            settings' "pockets" list) in ONE ordinary SOL payment proposal, under that
//                                            pocket's own limits (its owner's setting): at most its per-refill limit and
//                                            what is left of its own rolling 24 h limit (chain time; the vault's payments
//                                            to it read from chain, plus open refills to it); off-chain limits; alerts
//                                            at 80% or a fast drain
//   pocket-list                              the settings' pockets: address, kind, label, limits
//   pocket-add --address <addr> --kind <relayer|rent|wallet|card|trading> --label <name> --max-per-refill <SOL|none>
//              --per-24h <SOL|none> [--min-refill <SOL>]   add a pocket with its owner's limits (settings file)
//   pocket-set-limits --address <addr> [--max-per-refill <SOL|none>] [--per-24h <SOL|none>] [--min-refill <SOL>]
//                                            change a pocket's limits; the next refill uses them (settings file)
//   pocket-remove --address <addr>           take a pocket off the list (settings file)
//   swap --sell <mint> --buy <mint> --amount <n> [--min-out <raw units>]   a public swap intent through Jupiter;
//                                            shows Jupiter's quote and suggests --min-out; a send needs --min-out given
//   cancel --idx <n>                          cancel a proposal this agent opened (cases Z / S)
//   execute [--idx <n>]                       execute the queue head: a public exec payload, or a swap with a fresh
//                                            Jupiter route. A payload that still leaves a private proof open is refused.
//   advance                                   move the queue head past resolved proposals (permissionless)
//   approve --idx <n>                         approve a proposal as this member's seat, signed by the desktop key store
//   veto --idx <n>                            veto a proposal (inside the veto window), signed the same way
//   propose-ixs --ixs <json | @file>          any DeFi as ONE ordinary proposal: hand-built instructions (JSON array of
//                                            { programId, keys: [{ pubkey, isSigner, isWritable }], data: base64 }; only
//                                            the vault may sign), declared and bounded by the site's spend limits
//   stake --amount <SOL> --validator <vote> [--seed <s>]   new stake account (createWithSeed, base = vault) + delegate
//   unstake --stake <addr>  |  withdraw-stake --stake <addr> [--amount <SOL>|all]   deactivate; withdraw to the vault
//   jito-deposit --amount <SOL> [--pool <addr>]  |  jito-withdraw --amount <raw pool tokens>|all [--pool <addr>]
//   kamino-deposit|kamino-borrow|kamino-repay|kamino-withdraw --reserve <addr> --amount <n>|all   Kamino klend v2
//   migrate-check                             a v4 vault: would the vault program carry out its move to layout 5? Runs
//                                            the checks the program makes only at that move's execute (SDK
//                                            migrationProblems: validate5) on the settings as read now. Reads only. Refused unless the
//                                            settings' cluster is "devnet" or "mainnet" and the RPC's genesis is that cluster's.
//   gov-status                                a v4 vault: what it needs before the move (SDK governanceNeeds): for the
//                                            governance vault nothing (V7), the one-time keys, whether it may call the
//                                            upgradeable loader, and that upgrades are built for layout 5; for any other
//                                            vault nothing. Same checks as migrate-check. Reads only.
//   governance [--pool <pool program>]       the governance pointer (GOV_POINTER): the governance vault; with --pool, the
//                                            pool's governance vault too. Reads only.
//   governance-handover --config <settings> [--step <step>] [--pool <pool program>]   from the governance vault: hand
//                                            governance to the vault of those (layout 5) settings, one item per proposal,
//                                            each waiting this vault's own lock: --step pool-governance (pool op 67),
//                                            pool-key, vault-key (loader SetAuthority to the new vault), pointer (37, last).
//                                            Without --step: where each item is now, and the order. Assets: send --to.
//   governance-init --config <settings>      once, the operator: InitGovernance, signed by the vault program's upgrade
//                                            authority (this CLI's key must be it); not an MCP tool
//
// The settings file (JSON) holds the agent's role and identity: { "role": "propose" | "propose-execute" | "execute",
// "config": "<vault config>", "proposer": "<agent address>", "cluster": "devnet" | "mainnet", "rpc": "<url>",
// "keychainAccount": "<macOS Keychain account, service jarvis>", "pockets": [{ "address": "<addr>", "kind": "relayer" |
// "rent" | "wallet" | "card" | "trading", "label": "<name>", "maxPerRefill": "<lamports>" | null, "per24h": "<lamports>" |
// null, "minRefill": "<lamports>" }, …] }. "pockets" is the list of hot pockets, each with its owner's limits (null = no
// limit; owner 2026-12-11: nobody's cap is dictated): pocket-refill refills only an address on it, under that pocket's own
// limits. pocket-add, pocket-set-limits and pocket-remove edit it (written whole and atomically, mode 0600); the old
// list of plain addresses is refused. The role is a tool setting (v4 decision (a)): no
// command-line option changes it. The program enforces the rest (proposer list, approvals, scopes).
//
// approve and veto are member actions, not proposer actions: they need "keyd": { "socket": "<the key store's
// agent.sock>", "seat": <n> } in the settings and then work for any role. The seat and the key store decide: the store
// signs a simple payment within the member's budget unattended and asks at the desktop for anything else, or refuses
// (its text is printed unchanged). A store signature cannot be taken back (its index is never reused for another
// message), so a dry run never asks the store to sign; it shows the message hash it would sign.
//
// A transaction that fits the legacy format (1,232 B) goes out as one; a larger one as v1 (4,096 B); a larger one still
// is refused. A private spend's execution needs "rings": { "keychainAccount": "<account holding {\"nk\":hex,\"vk\":hex}>",
// "rpc": "<Helius RPC root, default the rpc above>" } in the settings.
import { execFileSync } from "node:child_process";
import { closeSync, fchmodSync, fsyncSync, linkSync, mkdirSync, openSync, readFileSync, readdirSync, realpathSync, renameSync, statSync, unlinkSync, writeSync } from "node:fs";
import { homedir, hostname, tmpdir } from "node:os";
import { ComputeBudgetProgram, Connection, Keypair, MessageV0, PublicKey, SendTransactionError, Transaction, TransactionInstruction, VersionedTransaction } from "@solana/web3.js";
import type { AddressLookupTableAccount } from "@solana/web3.js";
import { createHash, randomBytes } from "node:crypto";
import * as sdk from "./index.ts";
import { dirname, join } from "node:path";
import { keydClient } from "../../vault-keyd/src/client.ts";
import { decodePauseState, governanceHandoverIx } from "../../pool-sdk/src/pause.ts";
import { configPda as poolConfigPda, floatPda as poolFloatPda } from "../../pool-sdk/src/layout.ts";
import { errorFromCustom as poolErrorFromCustom } from "../../pool-sdk/src/errors.ts";
import { POOL_PROGRAM_ID } from "../../pool-sdk/src/prover.ts";
import { pendingLines, readGovSchedules } from "../../pool-sdk/src/admin.ts";

export type Role = "propose" | "propose-execute" | "execute";
export type AgentSettings = { role: Role; config: string; proposer: string; cluster: sdk.ClusterName; rpc?: string; keychainAccount?: string;
  keyd?: { socket: string; seat: number }; rings?: { keychainAccount: string; rpc?: string };
  /** Every hot pocket with its owner's limits (pocket-refill refills only these): objects as sdk.parsePockets reads them. */
  pockets?: unknown;
  /** V7 trading pockets: the pocket program's id (a setting, never built in), known venues (program → name) and the
   *  price feed table (trade-pocket.ts parseFeedTable). */
  tradePocket?: { program: string; venues?: Record<string, string>; feeds?: unknown };
  /** V7 r2 (reviewer C): the pool program's id (a setting, never built in). With it, a proposal's pool pause, resume and
   *  fee wallet steps (ops 57, 58, 66) are read in words and checked against the pool's Config; without it they are ✗. */
  pool?: { program: string };
  /** card-pay's job files (default ~/.pq-vault/card-jobs), mode 0600: the only place an invoice is written down. */
  cardJobsDir?: string };
/** send: legacy transactions (up to 1,232 B); sendV1: one v1 transaction (up to 4,096 B), for approve and veto, whose
 *  2,144-byte signature fits no legacy transaction. */
export type AgentKey = { publicKey: PublicKey; send(txs: TransactionInstruction[][]): Promise<string[]>; sendV1(ixs: TransactionInstruction[]): Promise<string> };
export type ChainReader = sdk.AccountReader & {
  getMinimumBalanceForRentExemption(n: number): Promise<number>;
  getBalance(k: PublicKey): Promise<number>;
  getAccountInfoAndContext?: Connection["getAccountInfoAndContext"];
  /** Only migrate-check reads it (the RPC must answer for the settings' cluster); a reader without it is refused there. */
  getGenesisHash?(): Promise<string>;
  /** The slot the RPC is at (r28 L-3: shown beside the trading pocket comparisons); optional. */
  getSlot?(commitment?: "confirmed" | "finalized"): Promise<number>;
};
/** The macOS Keychain, service "jarvis" (get: null when there is no such item). */
export type Keychain = { get(account: string): string | null; add(account: string, secret: string): void };
/** An LP position as the site's reader gives it (apps/web/lib/v4-positions.ts Position). */
export type LpPosition = { id: string; dex: string; pool: string; mintA: string; mintB: string; feeA: bigint | null; feeB: bigint | null; inRange: boolean | null };
/** The site's LP and spend-limit code (apps/web/lib/v4-positions.ts, v4-limits.ts), bound to the settings' rpc. */
export type SiteLp = {
  readPositions(vault: PublicKey): Promise<{ positions: LpPosition[]; errors: string[] }>;
  collectIxs(vault: PublicKey, p: LpPosition): Promise<TransactionInstruction[]>;
  lpLines(vault: PublicKey, ixs: TransactionInstruction[], opens: Map<string, string>): Promise<Record<number, string>>;
  simulateGain(vault: PublicKey, ixs: TransactionInstruction[]): Promise<{ ok: boolean; why?: string; delta: Map<string, bigint> }>;
  spendLimits(vault: PublicKey, ixs: TransactionInstruction[]): Promise<Map<string, bigint> & { declare?: Map<string, bigint>; rough?: true }>;
  /** V7 r3 propose-ixs: the site's execBody5 (payment class when the steps are plain payments; else the simulated
   *  declaration and spend limits, spendLimits with `payer` as the simulation's fee payer). */
  execBody?(vault: PublicKey, ixs: TransactionInstruction[], payer: PublicKey): Promise<{ payload: Uint8Array; what: string; klass: string }>;
  /** Each step as the site's approval card reads it (lib/v4-approve-gate stepLine); null = the card cannot read it. */
  /** V7 r5 (reviewer S4-12): `pool`, the pool program (settings) and its accounts as read now (Config, proposed fee wallets),
   *  so the pool's governance steps read as on the card. */
  stepWords?(vault: PublicKey, ixs: TransactionInstruction[], pool?: { program: PublicKey; accounts: Map<string, { owner: string; data: Uint8Array } | null | "unread"> }): Promise<(string | null)[]>;
};
/** Jupiter's API (path under api.jup.ag, as apps/web/lib/jup-server.ts): the parsed JSON, or a throw. */
export type Jup = (path: string, init?: { method: string; headers: Record<string, string>; body: string }) => Promise<unknown>;
/** Old private-spend filler. The CLI no longer opens one: private SOL uses the pool at /pool. */
export type RingsFill = { fill(open: { fills: sdk.PayloadFill[]; annex: Uint8Array }): Promise<Uint8Array> };
export type CliDeps = { conn: ChainReader; settings: AgentSettings; out: (line: string) => void; key: () => Promise<AgentKey>; now: () => number;
  /** A person at a terminal (stdin and stdout both a TTY): agent-seat full/resume need it (a speed bump, reviewer2-21). */
  tty?: boolean;
  keychain?: Keychain; jup?: Jup; site?: () => Promise<SiteLp>; rings?: (vault: PublicKey) => Promise<RingsFill>;
  /** A fresh seat chain in a NEW key store directory (vault-keyd restore); its first link. */
  seatChain?: (o: { dir: string; config: string; seat: number }) => Promise<Uint8Array>;
  /** The vault's transaction history (pocket-refill's 24 h budget); default: raw JSON-RPC to settings.rpc. */
  history?: sdk.HistoryReader;
  /** pocket-refill's one-at-a-time lock file; default: <tmpdir>/vault-pocket-refill-<config>.lock. */
  refillLock?: string;
  /** The settings file (PQ_VAULT_AGENT_SETTINGS). The pocket commands read its "pockets" fresh on every run (so a
   *  change made with pocket-set-limits applies to the next refill, also in a running MCP server) and write it. */
  settingsPath?: string;
  /** Set by the MCP server: the call comes from an AI caller. */
  viaMcp?: boolean;
  /** card-pay: the card pocket's own key from the Keychain (account named in the pocket's settings), sending legacy
   *  transactions. Default: the macOS Keychain (service jarvis). */
  pocketKey?: (account: string) => Promise<{ publicKey: PublicKey; send(txs: TransactionInstruction[][]): Promise<string[]>;
    sendCardSwap?(swap: CardSwapSend): Promise<string> }> };
type CardSwapSend = { instructions: TransactionInstruction[]; tables: AddressLookupTableAccount[];
  signer: Keypair; quoteStartedAt: number };

export const OPTIONS: Record<string, string[]> = {
  keygen: [], whoami: [], "accept-invite": ["invite", "dir"], status: [], positions: [], send: ["to", "mint", "yes", "again"], collect: ["position", "yes", "again"], swap: ["sell", "buy", "amount", "min-out", "yes", "again"], cancel: ["idx", "yes"], execute: ["idx", "yes"], advance: ["yes"],
  approve: ["idx", "yes", "build-hash"], veto: ["idx", "yes"], "migrate-check": [], "gov-status": [], "agent-seat": ["set", "settings"],
  governance: ["pool"], "governance-handover": ["config", "step", "pool", "yes", "again"], "upgrade-propose": ["program", "buffer", "spill", "yes", "again"],
  "move-key": ["program", "config", "pool", "yes", "again"], "hatch-out-propose": ["program", "wallet", "yes", "again"], "hatch-out-execute": ["program", "wallet", "idx", "yes"], "governance-init": ["config", "yes"],
  "pocket-refill": ["pocket", "amount", "expected-per-day", "yes", "again"],
  "pocket-list": [], "pocket-add": ["address", "new-key", "kind", "label", "max-per-refill", "per-24h", "min-refill", "keychain-account", "max-per-payment", "card-per-24h", "providers", "max-cash-per-payment", "cash-per-24h", "max-swap-slippage-bps", "yes"],
  "pocket-set-limits": ["address", "max-per-refill", "per-24h", "min-refill", "max-per-payment", "card-per-24h", "providers", "max-cash-per-payment", "cash-per-24h", "max-swap-slippage-bps", "yes"], "pocket-remove": ["address", "yes"],
  "card-pay": ["pocket", "invoice", "destination", "amount", "expires", "invoice-id", "token", "yes", "again", "ledger-only"],
  "card-swap": ["pocket", "sol", "destination", "max-slippage-bps", "min-cash", "yes", "ledger-only"],
  "trade-pocket-status": ["name"],
  "trade-pocket-create": ["name", "trader", "venues", "mints", "deposit", "max-age", "max-dev", "day-notional", "day-loss", "no-price-check", "yes", "again"],
  "trade-pocket-venues": ["name", "venues", "yes", "again"], "trade-pocket-trader": ["name", "trader", "yes", "again"],
  "trade-pocket-feed": ["name", "yes", "again"], "trade-pocket-risk": ["name", "max-age", "max-dev", "day-notional", "day-loss", "off", "allow-unpriced", "yes", "again"],
  "trade-pocket-deposit": ["name", "mint", "amount", "yes", "again"],
  "trade-pocket-revoke": ["name", "yes", "again"], "trade-pocket-withdraw": ["name", "mint", "amount", "yes", "again"],
  "trade-pocket-sweep": ["name", "yes", "again"], "trade-pocket-close": ["name", "yes", "again"],
  "trade-pocket-rescue": ["name", "source", "amount", "yes", "again"],
  "propose-ixs": ["ixs", "yes", "again"], stake: ["amount", "validator", "seed", "yes", "again"], unstake: ["stake", "yes", "again"], "withdraw-stake": ["stake", "amount", "yes", "again"],
  "jito-deposit": ["amount", "pool", "yes", "again"], "jito-withdraw": ["amount", "pool", "yes", "again"],
  "kamino-deposit": ["reserve", "amount", "yes", "again"], "kamino-borrow": ["reserve", "amount", "yes", "again"], "kamino-repay": ["reserve", "amount", "yes", "again"], "kamino-withdraw": ["reserve", "amount", "yes", "again"],
};
/** V7 r3: the DeFi proposal commands (propose-ixs and its convenience commands): proposers' commands, MCP tools. */
export const DEFI_COMMANDS = ["propose-ixs", "stake", "unstake", "withdraw-stake", "jito-deposit", "jito-withdraw", "kamino-deposit", "kamino-borrow", "kamino-repay", "kamino-withdraw"];
/** The commands that edit the settings file's pocket list. owner 2026-12-20 ("Agents should be able to do what people
 *  want not limited by us"): MCP tools since then (they were command-line only from 2026-12-11). A person tells their
 *  agent what pocket they want and it adds it; every refill is still an ordinary proposal the members approve. */
export const SETTINGS_EDITS = ["pocket-add", "pocket-set-limits", "pocket-remove"];
/** Trading pocket proposals that widen what the hot trading key can do or put more value in its reach: a new pocket, a
 *  venue list (may add venues), a new trading key, a feed change, a risk change (may raise a limit or turn the price
 *  check off), a deposit. MCP tools since 2026-12-20 (as SETTINGS_EDITS): each is an ordinary proposal the members
 *  approve, and the card marks it ⚠. Revoke, withdraw, sweep, close and status only take power or value away. */
export const TRADE_POCKET_WIDENING = ["trade-pocket-create", "trade-pocket-venues", "trade-pocket-trader", "trade-pocket-feed", "trade-pocket-risk", "trade-pocket-deposit"];
/** InitGovernance is signed by the vault program's upgrade authority, once: the operator's, never an agent's. */
export const GOVERNANCE_INIT = ["governance-init"];
/** Every command the MCP server lists no tool for. */
// reviewer2-21: agent-seat is the owner's switch over keyd ui.sock; an agent never gets it as a tool.
export const OPERATOR_ONLY = [...GOVERNANCE_INIT, "agent-seat"];
/** One line per command (the MCP server's tool descriptions). */
export const HELP: Record<string, string> = {
  keygen: "Make the agent's proposer key in the Keychain (never replaces one); prints the public key and the settings line to add.",
  whoami: "The settings, and whether the Keychain key is the settings' proposer and on the vault's proposer list.",
  "accept-invite": "Redeem a member's 'Add an agent' invite: makes this agent's keys on this machine (the proposer key in the Keychain; for a seat, a fresh key chain in a NEW key store directory dir) and prints the reply to paste on the site: public values only.",
  status: "The vault: members and roles, threshold, proposers, wait timing (e.g. 24 h wait + 24 h to approve = 48 h), queue head and last.",
  positions: "The vault's LP positions and the fees waiting (ids for collect).",
  collect: "Collect LP fees in ONE proposal. position = id[,…] (default: every position with fees waiting).",
  send: "Pay one or several addresses in ONE proposal (class PAYMENT). to = <addr>:<amount>[,…]; mint = a token mint (default SOL). Wait timing: e.g. 24 h wait + 24 h to approve = 48 h when a 24 h lock applies.",
  "pocket-refill": "Refill a hot pocket (a plain wallet: a relayer fee payer, the pool float's rent wallet, a regular wallet, a debit card's top-up wallet, or a trading pocket) with ONE ordinary SOL payment proposal (class PAYMENT) from the vault, approved by the vault's usual threshold. Each pocket has its own limits, set by its owner when it is added and changeable later (pocket-add, pocket-set-limits; nothing is dictated): at most its per-refill limit, and at most its own per-24-hours limit in any rolling 24 hours measured in chain time, counted against that pocket's own payments only; either may be none (no limit), and a refill below the pocket's minimum is not proposed. Suggested for a relayer or rent pocket: 0.5 SOL per refill, 1 SOL per 24 hours. It proposes amount (SOL) when given, else the most the limits allow; a pocket with no limit at all needs amount. No cap on a pocket's balance. The pockets are the list in the settings file (\"pockets\"), read fresh each run; an address not on it is refused, and the old list of plain addresses is refused until it is converted. The 24 h budget is counted from the chain: the vault's executed SOL payments to this pocket in the last 24 h of chain time (the newest finalized block's time; nothing is proposed if this machine's clock differs from it by more than 60 s) plus open refills to it in the queue, read across every listed pocket; if that cannot be read completely, does not add up to the vault's balance, or shows a token payment (wrapped SOL included) to a listed pocket in the window, nothing is proposed. A trading pocket's trade limits live on chain (set by its owner); this tool refills it with SOL only. A trading pocket's entry on the list is the trading key's own fee wallet (not the pocket's program address), so a token paid to it is refused like any pocket's. One --yes run at a time (a lock file; it is cleared only when the process that holds it on this machine has ended, never by age; a lock from another machine or an unreadable one is removed by hand). pocket = the pocket to refill (on the settings' list). Alerts when the pocket's 24 h limit would be 80% used, and, with expected-per-day (SOL), when the pocket spends faster than that (then nothing is proposed: a person looks first). The vault program does not enforce these limits: any threshold of members can approve a larger payment by hand, and a payment goes to whatever address it names, so check the pocket address. Wait timing: e.g. 24 h wait + 24 h to approve = 48 h when a 24 h lock applies.",
  "pocket-list": "The hot pockets in the settings file, each with its kind, label and its owner's limits (per refill, per rolling 24 h of chain time, minimum refill; none = no limit). Reads the settings file only.",
  "pocket-add": "Add a hot pocket to the settings file with its owner's limits. address (or new-key, for a card pocket: makes the card pocket's own key in the Keychain under keychain-account, never replacing one, and lists its address; a dry run makes none); kind = relayer, rent, wallet, card or trading; a card pocket also needs keychain-account (where its own key is, for card-pay) and max-per-payment (SOL per invoice, or none); label = a name; max-per-refill and per-24h = SOL, or none for no limit (both must be given: nothing is assumed); min-refill = SOL (default 0). Suggested for a relayer or rent pocket: 0.5 per refill, 1 per 24 h, 0.01 minimum. For CASH payments set both max-cash-per-payment and cash-per-24h (CASH, or none). A card pocket may also have card-per-24h (SOL its card payments may spend in any 24 h of chain time, or none) and providers (comma-separated addresses, phantom-cash:<address> for a standing Phantom Cash destination, or none for any). A trading pocket's entry is the trading key's own fee wallet (not the pocket's program address); its trade limits live on chain (set by its owner); these limits cover only its SOL refills. Names and labels are printable ASCII. A dry run shows the entry; --yes takes the pocket-refill lock (one edit or refill at a time) and writes the file (whole, atomically, mode 0600).",
  "pocket-set-limits": "Change a listed pocket's limits in the settings file: any of max-per-refill, per-24h (SOL, or none for no limit), min-refill (SOL), and for a card pocket max-per-payment (SOL, or none), card-per-24h (SOL its card payments may spend in any 24 h of chain time, or none) and providers (comma-separated addresses, phantom-cash:<address> for a standing Phantom Cash destination, or none for any). For a card pocket, max-cash-per-payment and cash-per-24h set the CASH limits (CASH, or none). max-swap-slippage-bps sets the owner’s swap tolerance for MCP calls. The next refill uses them; payments already made in the last 24 h still count against the new 24 h limit. A dry run shows before and after; --yes takes the pocket-refill lock (one edit or refill at a time) and writes the file (whole, atomically, mode 0600).",
  "pocket-remove": "Take a pocket off the settings file's list: it is no longer refilled. Other pockets' budgets do not change (each counts its own payments). A dry run shows it; --yes takes the pocket-refill lock (one edit or refill at a time) and writes the file (whole, atomically, mode 0600).",
  "card-pay": "Pay a debit card's top-up invoice or saved Phantom Cash destination from a card pocket (kind card on the settings' pocket list), signed by that pocket's own Keychain key. It needs the execute role. Set both --max-cash-per-payment and --cash-per-24h before the first CASH payment (amounts in CASH or none). The card pocket is filled in advance by ordinary refills (pocket-refill) under its owner's limits. For a saved phantom-cash provider use --destination <address> --token cash --amount <CASH>. This standing payment needs no invoice or expiry. For an invoice, invoice = the provider's deposit address; amount = exact invoice amount, in SOL by default or CASH with --token cash; expires = when the invoice runs out (unix seconds, or an ISO time with its zone), checked against chain time. Refused when the invoice has expired or has under 2 minutes left; when the amount is above the pocket's balance (it always keeps the fee and its rent) or above the pocket's per-payment limit; when the pocket's spending in the last 24 h of chain time (read from chain) plus this amount passes its 24 h card limit; when the pocket has a provider list and the invoice address is not on it; when the invoice points back to the pocket or is the wrong account type for the asset; when a job file shows this invoice was paid or tried already, an invoice being its address, amount and expiry plus invoice-id when given (the provider's invoice number; a fixed provider deposit address takes a new top-up as a new invoice), or the pocket's own history shows a transfer of the same amount to that address within 2 h before the invoice expires (a person may pay again with --again on the command line). Earlier payments from this pocket that the chain does not show yet (sending, unknown, or not yet listed) count against the 24 h card limit. SOL history skips transactions the pocket did not sign; if its history still cannot be read in full (e.g. flooded with dust), a person may count from this machine's job files with --ledger-only. One payment per pocket at a time. The owner may set each spending limit and the provider list to none. --again and --ledger-only are not offered over MCP, a bound that holds only while the agent has no shell of its own (an agent that can run this command line itself is, here, a person). A dry run is the default; --yes pays. Privacy: the refill to the pocket and the payment to the provider are public on chain, and the provider knows who its cardholder is; this tool keeps the invoice only in a local job file (card-jobs, mode 0600), and the output shows it shortened. One machine per card pocket: the duplicate-invoice and 24 h limit checks read this machine's job files and the chain, so keep the card key on one machine and run every card-pay for it there.",
  "card-swap": "Convert an exact amount of SOL from a card pocket to CASH through Jupiter. Give --pocket and --sol. If the local checks pass, the swap asks Jupiter's API with the pocket's address, including on dry runs. CASH goes into the pocket's token account. Use --destination to transfer the guaranteed minimum CASH in the same transaction to an initialized Token-2022 CASH account at a provider address or its CASH associated token account. Before using --destination, the operator must set both --max-cash-per-payment and --cash-per-24h with pocket-add or pocket-set-limits (amounts in CASH, or none for either). Any excess stays in the pocket. The owner's CASH limits check the full quoted amount, and any valid CASH destination is allowed if providers is none. Slippage is measured from Jupiter's quote. The default price tolerance is 50 basis points (0.5%). The owner sets --max-swap-slippage-bps with pocket-set-limits, and MCP callers can only lower it with --max-slippage-bps. Set --min-cash <amount> to require a minimum CASH output of your choice. The pocket keeps enough SOL for wallet rent and fees. Its owner-set SOL spending limits apply and may be none. A person can count spending from this machine's job files with --ledger-only when chain history cannot be read. The swap is public and requires the execute role. A swap with status \"unknown\" counts against the 24 h limits until the chain confirms or rejects it. Check the pocket's last transaction before retrying. If the CASH issuer activates a transfer hook, CASH commands refuse before signing until the tooling is updated. Add --yes to sign and send.",
  "trade-pocket-status": "A trading pocket of this vault (name = its name): its trading key or that it is revoked, venues, token accounts and balances, price feeds, the price check and daily limits, and the last 24 h used as the program counts it. Reads only.",
  "trade-pocket-create": "Propose a new trading pocket: its token accounts (the pocket's own associated accounts per mint), the trading key, the venues it may trade on, optional deposits from the vault (mint:raw-amount,…), and the price check (max-age seconds, max-dev bps, from the settings' feed table; all feeds one quote currency) with its daily limits (day-notional, day-loss, in the quote currency, each an amount or none: no limit is always said out loud). Without a price check it is refused unless no-price-check is given: the pocket then trades without one, and a bad trade is not stopped.",
  "trade-pocket-venues": "Propose a new venue list for a trading pocket (replaces it). A venue not on the settings' known list is flagged.",
  "trade-pocket-trader": "Propose a new trading key for a trading pocket.",
  "trade-pocket-feed": "Propose the price feeds of a trading pocket from the settings' feed table, one per token account; refused when their quote currencies differ; each price account is checked on chain first.",
  "trade-pocket-risk": "Propose a trading pocket's price check and daily limits (max-age s, max-dev bps, day-notional and day-loss in the quote currency, each an amount or none), or off: trading is then refused, unless allow-unpriced is also given (trading without a price check). A proposal only; members approve it. What it widens against the pocket now is shown with ⚠.",
  "trade-pocket-deposit": "Propose moving tokens from the vault into a trading pocket (mint, amount in raw units).",
  "trade-pocket-revoke": "Propose revoking a trading pocket's trading key: trading stops at once once it runs; withdrawals still work. (The key can also switch itself off at once with the trader tool's revoke-self.)",
  "trade-pocket-withdraw": "Propose moving tokens out of a trading pocket into the vault's own token account (mint; amount in raw units, or all).",
  "trade-pocket-sweep": "Propose moving SOL someone sent to a trading pocket's signing address back to the vault.",
  "trade-pocket-close": "Propose closing a trading pocket: at execution each pocket account's whole balance goes to the vault's own token account for its mint (made first if missing; wrapped SOL is unwrapped), then all its rent to the vault. For non-wSOL tokens, a trade or token sent in before execute cannot block it; if the pocket holds wrapped SOL and more wSOL arrives before execute, the vault refuses it (error 71, DeclarationExceeded): anyone can send wrapped SOL to the pocket or the vault, so revoking the trading key does not prevent this: cancel the proposal and re-propose.",
  "trade-pocket-rescue": "Propose moving tokens out of a token account the pocket's signing address owns but does not trade (one someone else made for it; any SPL Token or Token-2022 account; source = that account) into the vault's own token account for its mint (amount in raw units, or all).",
  "propose-ixs": "Any DeFi as ONE ordinary proposal (people approve it): ixs = a JSON array of instructions [{ programId, keys: [{ pubkey, isSigner, isWritable }], data: base64 }] (or @file on the command line). Only the vault may be a signer: accounts it makes come from its own seeds (createWithSeed, base = vault; PDAs), never a fresh keypair. The outflow declaration and spend limits come from simulating the steps as the vault (site spendLimits): the proposal fails at execute if more would leave. Prints each step as the approval card reads it; a step printed 'cannot read' gets no Approve on the site; a step the card marks ✗ is refused, and a governance handover step goes by governance-handover only.",
  stake: "Propose native staking: a new stake account (createWithSeed, base = the vault, seed = seed or a fresh one) holding amount SOL plus its rent, delegated to validator (its vote account). The vault stays staker and withdrawer.",
  unstake: "Propose deactivating a vault stake account (stake = its address): it stops earning and can be withdrawn after the current epoch.",
  "withdraw-stake": "Propose withdrawing SOL from a deactivated vault stake account back into the vault (amount in SOL, or all = its whole balance, which closes it).",
  "jito-deposit": "Propose depositing amount SOL into the Jito stake pool (or pool = another SPL stake pool) for JitoSOL, into the vault's own token account (made if missing).",
  "jito-withdraw": "Propose swapping pool tokens back to SOL at the Jito stake pool (or pool), into the vault: amount in raw pool-token units, or all (the empty token account stays open, so the approval card reads every step).",
  "kamino-deposit": "Propose lending amount (in the token's units; SOL is wrapped first) of a Kamino reserve's token as collateral (reserve = the reserve address). Opens the vault's Kamino account, position and reward farm when missing.",
  "kamino-borrow": "Propose borrowing amount (token units) from a Kamino reserve against the vault's collateral, into the vault's own token account. Liquidation risk: if the collateral loses value, Kamino can sell part of it.",
  "kamino-repay": "Propose repaying a Kamino loan from the vault's own token account: amount in token units, or all (the whole loan; keep a little extra for interest).",
  "kamino-withdraw": "Propose withdrawing collateral from a Kamino reserve into the vault's own token account (SOL is unwrapped): amount in raw collateral units, or all.",
  swap: "A public swap intent through Jupiter. sell, buy = mints; amount = in the sold token's units; min-out = raw units of the token bought (shown from Jupiter's quote when left out; a send needs it).",
  cancel: "Cancel a proposal this agent opened. idx = the proposal index. Prints the rent refunded, read now, and the full address of the proposer it goes to.",
  execute: "Execute the queue head: a public exec payload, or a swap with a fresh Jupiter route (its full mints, base units and the vault's full output account printed first). Checks the payload against the approved hash and prints its outflow cap and steps first (an upgrade with its full spill account and code hash; a buffer that changed is refused; its size change and about what the spill account gets). An upgrade that grows the program by more than 10,240 bytes (SIMD-0433: more than a vault execute may) first needs a top-level ExtendProgram: execute then sends only that, paid by this agent, and the next execute run (a later block) executes the upgrade; a step it cannot read is marked 'cannot read'. A payload that leaves a private proof open is refused. A hand-over of a program's upgrade key runs only with the new authority's key. An ordinary vault may hand out an external program authority with an exact tag-7 hatch, waiting max(lock, guard, 24 h) after quorum; upgrades and the vault program authority stay governance-only. idx = the head's index (optional).",
  advance: "Move the queue head past resolved proposals (permissionless).",
  approve: "Approve proposal idx as this member's seat, signed by the desktop key store. Fetches and verifies the payload buffer (sha256 == payloadHash) and prints before signing: the payload's own outflow cap; each payment it can read (recipient, amount, asset); for a swap the amount sold, the least bought and the routers, and the vault's full output account; for a program upgrade the program, the full spill account and the committed code hash, with the buffer read now and checked against that hash. A step it cannot read is marked 'cannot read' and counted, not described. Signs through the SDK's reviewed approval, which reads the payload again at the signing step and signs only what was printed. Fails closed on a hash mismatch, a payload that does not decode, a cap that differs from the chain read's, or an upgrade buffer that no longer holds the committed code. A program upgrade needs --build-hash <64 hex>: the `solana-verify get-executable-hash target/deploy/<program>.so` of YOUR OWN build from source, as the web card asks (owner 12-21: the CLI does what the site does); without it, or on a mismatch, there is no approval, and the buffer's hash is not printed first (the site's audit r2 M1). The key store asks at the desktop when the seat is low on one-time keys and keeps the last key for the seat's own renewal.",
  "migrate-check": "For a vault still on the v4 layout: says whether the vault program would carry out its move to the new layout (5), by running every check the program makes only at that move's execute (validate5) on the settings as read now. A move the program would refuse costs the approvers one-time keys for nothing: run this before anyone proposes it. Refused unless the settings' cluster is \"devnet\" or \"mainnet\" and the RPC answers for that cluster (its genesis hash). Reads only; nothing is signed or sent.",
  "gov-status": "For a vault still on the v4 layout: what it needs before the vault program will move it to the new layout (5). The governance vault (the one the on-chain governance pointer names; see governance) keeps its own time lock and open mode (V7): nothing before the move, which waits its own time lock (the approvals' one-time keys counted); whether, with open mode off, it may call the upgradeable loader (a settings change must add it); and that the SDK builds upgrades, key hand-outs and the governance handover for layout 5 only, so the move comes first. Any other vault: nothing. Also the move's checks as the settings stand now (as migrate-check) and the rent the executing device pays. Same cluster and RPC genesis check as migrate-check. Reads only; nothing is signed or sent.",
  governance: "The governance pointer (GOV_POINTER, an account of the vault program): which vault is governance now (the one vault whose proposals may upgrade a program or hand out the vault program's own upgrade authority). pool = the pool program: its Config's governance vault too, and every pending pool change (value cap raise, Float target, fee, deadline, proof suite, Float withdrawal or move) with when it may be activated. Before governance-init there is no governance vault. Reads only.",
  "governance-handover": "From the governance vault: hand governance to the vault of config (its settings address; a live layout-5 vault, made like any vault), one item per proposal, each an ordinary proposal waiting this vault's own time lock (and its guard; no 24 h floor). step = pool-governance (pool op 67: the pool's governance; its pending schedules are cancelled; needs pool), pool-key (the pool program's upgrade key; needs pool), vault-key (the vault program's upgrade key), pointer (SetGovernance: from then on the new vault governs; last, after vault-key). Without step: reads where each item is now, the receiving vault's policy/closed-mode readiness, any open handover or upgrade proposals queued in the receiving vault (to cancel first), and prints the order with the reason for each place. Send the assets with send --to <the new vault>. Each step can only be undone by the new vault.",
  "upgrade-propose": "From the governance vault only: propose an upgrade of program (the pool program or the vault program, any program whose upgrade authority is this vault) from buffer, a loader buffer already written whose buffer authority is this vault (solana program write-buffer, then solana program set-buffer-authority <buffer> --new-buffer-authority <vault>). The proposal commits the sha256 of the buffer's bytes, so a buffer changed after the proposal fails at execute. spill gets the buffer's rent back (default: this agent's key). Checks first, as the vault page does: this vault is the network's governance vault, the buffer is a loader buffer and its authority is this vault, and the program's upgrade authority is this vault. Members approve it like any proposal; after the time lock, execute runs it. Without --yes only the preview.",
  "move-key": "Propose moving a program's upgrade key (any program whose upgrade authority is this vault, not the vault program's own: that is governance-handover --step vault-key) to the vault of config (a live layout-5 vault, read and refused otherwise before anything is signed). Loader SetAuthority (tag 4); waits only this vault's own time lock. The receiving vault hands it back the same way.",
  "hatch-out-propose": "Propose handing a program's upgrade key out of the vault to a signing wallet (default: this agent's key), which signs the execute. Loader SetAuthorityChecked (tag 7): waits at least 24 h after the last approval needed, vetoable; proposals run in order, so nothing later executes during the wait. The vault program's own key: governance vault only.",
  "agent-seat": "The vault owner's switch for this seat's agent in the desktop key store (vault-keyd ui.sock, not agent.sock): --set full gives it a FULL seat (it approves what it can read with no tap; the key store asks at the desktop first), --settings with full adds settings changes, --set off takes it back, --set pause / resume stops or restarts all agent signing, --set status reads it. For the vault owner at a terminal: an agent must not run it (full and resume refuse without a terminal, a speed bump only); a shell agent can still reach ui.sock, so the desktop Allow is the real control. Not an MCP tool.",
  "hatch-out-execute": "Execute a hand-out proposal (idx, default the queue head) once its wait is over, checked first to be exactly one SetAuthorityChecked of program to wallet by this vault. The wallet must be this agent's key (it signs); another wallet executes from the vault page.",
  "governance-init": "Once, the operator's command (not an MCP tool): create the governance pointer naming the vault of config (layout 4 or 5) as governance. Signed by the vault program's upgrade authority as recorded on chain; this CLI's key must be that key. A dry run shows who it is.",
  veto: "Veto proposal idx (inside the veto window; e.g. 24 h wait + 24 h to approve = 48 h for 24 h lock/guard or V1 tag-7 hatch), signed by the desktop key store. Prints what approve prints (cap, readable payments, swap terms; unreadable steps marked 'cannot read'); a payload it cannot verify or decode is said so and the veto goes on. A veto spends a one-time key of the seat too.",
};
const mayPropose = (r: Role) => r === "propose" || r === "propose-execute";
const mayExecute = (r: Role) => r === "execute" || r === "propose-execute";
const short = (k: PublicKey | string) => { const s = String(k); return `${s.slice(0, 4)}…${s.slice(-4)}`; };
const sol = (l: bigint) => (Number(l) / 1e9).toFixed(6);

class Refused extends Error {}

/** One pocket refill at a time (V7 B3): a lock file made with O_EXCL. Only a lock held by a process on this host that
 *  no longer runs is stale and is cleared (moved aside, checked unchanged, removed); age alone never clears one, since a
 *  live run may still be reading history or proposing. A lock from another host or one that cannot be read stays until
 *  a person removes it. The lock is removed when the refill ends, and on process exit. `refused` says what a refusal
 *  stopped: a refill proposes nothing; a settings edit (pocket-add, pocket-set-limits, pocket-remove) writes nothing. */
export function takeRefillLock(path: string, nowMs = Date.now(), refused = "one refill at a time; nothing proposed"): () => void {
  const me = JSON.stringify({ pid: process.pid, host: hostname(), at: nowMs, id: randomBytes(8).toString("hex") });
  const create = () => {
    let fd: number;
    try { fd = openSync(path, "wx", 0o600); } catch (e) { if ((e as NodeJS.ErrnoException).code === "EEXIST") return false; throw e; }
    try { writeSync(fd, me); } finally { closeSync(fd); }
    return true;
  };
  if (!create()) {
    let old: string | null;
    try { old = readFileSync(path, "utf8"); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; old = null; }
    if (old === null) { if (!create()) throw new Refused(`another pocket-refill took the lock ${path} first: ${refused}`); }
    else {
      let o: { pid?: number; host?: string; at?: number } | null = null;
      try { o = JSON.parse(old); } catch { o = null; }
      const at = typeof o?.at === "number" ? o.at : statSync(path).mtimeMs;
      const alive = (pid: number) => { try { process.kill(pid, 0); return true; } catch (e) { return (e as NodeJS.ErrnoException).code === "EPERM"; } };
      const stale = o?.host === hostname() && typeof o.pid === "number" && Number.isInteger(o.pid) && o.pid > 0 && !alive(o.pid);
      if (!stale) throw new Refused(`another pocket-refill is running (lock ${path}, pid ${o?.pid ?? "?"}${o?.host && o.host !== hostname() ? ` on ${o.host}` : ""}, ${Math.round((nowMs - at) / 1000)} s old): ${refused}. A lock is cleared only when its process on this machine has ended; remove it by hand only if no refill is running`);
      const aside = `${path}.stale-${randomBytes(4).toString("hex")}`;
      renameSync(path, aside);
      if (readFileSync(aside, "utf8") !== old) { try { linkSync(aside, path); } catch { /* a newer lock is already back */ } unlinkSync(aside); throw new Refused(`the refill lock ${path} changed while it was being cleared: try again; ${refused}`); }
      unlinkSync(aside);
      if (!create()) throw new Refused(`another pocket-refill took the lock ${path} first: ${refused}`);
    }
  }
  const release = () => { try { if (readFileSync(path, "utf8") === me) unlinkSync(path); } catch { /* already gone */ } };
  process.once("exit", release);
  return () => { release(); process.removeListener("exit", release); };
}

function parse(rest: string[], allowed: string[]) {
  const opt: Record<string, string | true> = {};
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    if (!a.startsWith("--")) throw new Refused(`unexpected argument: ${a}`);
    const k = a.slice(2), nxt = rest[i + 1];
    if (!allowed.includes(k)) throw new Refused(`unknown option --${k}`);
    if (nxt === undefined || nxt.startsWith("--")) opt[k] = true; else { opt[k] = nxt; i++; }
  }
  return opt;
}
const str = (opt: Record<string, string | true>, k: string) => { const v = opt[k]; if (typeof v !== "string") throw new Refused(`--${k} <value> is needed`); return v; };
const toUnits = (amount: string, decimals: number) => {
  if (!/^\d+(\.\d+)?$/.test(amount)) throw new Refused(`not an amount: ${amount}`);
  const [w, f = ""] = amount.split(".");
  if (f.length > decimals) throw new Refused(`${amount} has more than ${decimals} decimals`);
  const u = BigInt(w!) * 10n ** BigInt(decimals) + BigInt((f + "0".repeat(decimals)).slice(0, decimals));
  if (u <= 0n) throw new Refused("amount must be above zero");
  return u;
};

function cardCommandHelp(args: string[]): string | undefined {
  const [cmd, flag] = args;
  if (args.length === 2 && flag === "--help" && (cmd === "card-swap" || cmd === "card-pay")) return HELP[cmd];
  return undefined;
}

export async function runCli(argv: string[], d: CliDeps): Promise<number> {
  const help = cardCommandHelp(argv);
  if (help) { d.out(help); return 0; }
  const [cmd, ...rest] = argv;
  if (!cmd || !(cmd in OPTIONS)) {
    d.out(`commands: ${Object.keys(OPTIONS).join(" | ")}   (see the top of packages/vault-sdk/src/cli.ts)`);
    return cmd ? 1 : 0;
  }
  try {
    const opt = parse(rest, OPTIONS[cmd]!);
    const role = d.settings.role;
    if (cmd === "accept-invite") { await acceptInvite(d, opt); return 0; } // before a role exists: the invite names it
    if (!["propose", "propose-execute", "execute"].includes(role)) throw new Refused(`settings: role must be propose, propose-execute or execute, not ${role}`);
    if (["send", "swap", "cancel", "collect", "pocket-refill", "governance-handover", "move-key", "hatch-out-propose", ...DEFI_COMMANDS].includes(cmd) || (cmd.startsWith("trade-pocket-") && cmd !== "trade-pocket-status")) if (!mayPropose(role)) throw new Refused(`role "${role}" may not propose (settings)`);
    if (cmd === "upgrade-propose" && !mayPropose(role)) throw new Refused(`role "${role}" may not propose (settings)`);
    if (["execute", "hatch-out-execute", "advance", "card-pay", "card-swap", "governance-init"].includes(cmd) && !mayExecute(role)) throw new Refused(`role "${role}" may not execute (settings)`);
    await COMMANDS[cmd]!(d, opt, opt.yes === true);
    return 0;
  } catch (e) {
    d.out(`✗ ${e instanceof Error ? e.message : String(e)}${programError(e)}`);
    return 1;
  }
}

/** A handover step as the vault program's one-step rule counts it (payload.rs handover_step, 86): any loader instruction,
 *  the pointer (37: data [37], 3 accounts, pointer writable), or the op-67 shape (33 bytes, 3 accounts, vault signing at 1). */
export const handoverStep = (ix: TransactionInstruction, vault: PublicKey) =>
  ix.programId.equals(sdk.LOADER_UPGRADEABLE)
  || (ix.programId.equals(sdk.PROGRAM_ID) && ix.data.length === 1 && ix.data[0] === sdk.GOV_IX.SET_GOVERNANCE && ix.keys.length === 3 && !!ix.keys[0]?.pubkey.equals(sdk.GOV_POINTER) && ix.keys[0]!.isWritable)
  || (ix.data.length === 33 && ix.data[0] === 67 && ix.keys.length === 3 && !!ix.keys[1]?.pubkey.equals(vault) && ix.keys[1]!.isSigner);
/** reviewer S3-F2: the open exec proposals (head to the last number) carrying more than one handover step, each with what to do. */
async function multiHandover(d: CliDeps, c: Ctx, vault: PublicKey): Promise<string[]> {
  const out: string[] = [];
  for (let i = c.cfg.head; i <= c.cfg.lastNonce && i < c.cfg.head + 64n; i++) {
    const p = await sdk.fetchProposal5(d.conn, sdk.proposalPda(c.config, i)).catch(() => null);
    if (!p || p.status !== sdk.STATUS_ACTIVE || p.kind !== sdk.KIND_EXEC) continue;
    let n: number;
    try { n = sdk.decodeExecPayload5(await sdk.fetchPayload(d.conn, p.buffer)).ixs.filter((ix) => handoverStep(ix, vault)).length; }
    catch { out.push(`  ⚠ proposal #${i}: its payload could not be read; read it on the vault page before the handover`); continue; }
    if (n > 1) out.push(`  ⚠ proposal #${i} carries ${n} handover steps in one proposal (finalized before the one-step rule): execute would run them all. Cancel it before the handover${p.proposer.equals(c.agent) ? ` (cancel --idx ${i})` : " (a member clears it on the vault page)"}.`);
  }
  if (!out.length) out.push("  No open proposal carries more than one handover step.");
  return out;
}
/** A step the vault program runs only for the governance vault (execute re-reads the pointer; NotGovernance, 84): the
 *  pointer (37), an Upgrade (loader tag 3) of any program, or any loader step on the vault program's own ProgramData. */
export const governanceOnly = (ix: TransactionInstruction) =>
  (ix.programId.equals(sdk.PROGRAM_ID) && ix.data[0] === sdk.GOV_IX.SET_GOVERNANCE)
  || (ix.programId.equals(sdk.LOADER_UPGRADEABLE) && (ix.data[0] === 3 || !!ix.keys[0]?.pubkey.equals(sdk.programDataPda(sdk.PROGRAM_ID))));
/** V7 r6 (reviewer S3-L2): an op 67 pool governance handover step in its on-chain shape (33 bytes, 3 accounts, vault signing at 1). */
export const isPool67Step = (ix: TransactionInstruction, vault: PublicKey) =>
  ix.data.length === 33 && ix.data[0] === 67 && ix.keys.length === 3 && !!ix.keys[1]?.pubkey.equals(vault) && ix.keys[1]!.isSigner;
/** reviewer S3-F1 / reviewer S3-L2 / S3-L4: the words for a governance-only step at the head of a vault that is no longer the governance vault. */
export const staleGovernanceText = (idx: bigint) => `this vault is not the governance vault any more, so the vault program refuses proposal #${idx} (it needs the governance vault): cancel proposal #${idx} (cancel --idx ${idx} if this agent opened it; otherwise a member clears it on the vault page; cancel opens one hour after it reached the head). The head stays blocked until it is cancelled or it expires; after a hand-back it could run again while it is still valid. Nothing sent.`;
const poolProgramEnv = () => process.env.POOL_PROGRAM?.trim() || undefined;
/** The vault program's own error number where an error's logs carry one (kit's context.logs, web3's logs), as a tail
 * for the message: a refusal's message alone may not name it (audit r6, reviewers client M). */
export function programError(e: unknown, op?: number): string {
  const x = e as { logs?: string[]; context?: { logs?: string[] }; cause?: { logs?: string[]; context?: { logs?: string[] } } } | null;
  const logs = x?.context?.logs ?? x?.cause?.context?.logs ?? x?.logs ?? x?.cause?.logs ?? [];
  const m = logs.join("\n").match(/Program (\w+) failed: custom program error: (0x[0-9a-f]+)/i);
  if (!m) return "";
  const n = parseInt(m[2]!, 16);
  if (m[1] === sdk.PROGRAM_ID.toBase58()) return sdk.VAULT_ERROR_TEXT[n] ? `. ${sdk.VAULT_ERROR_TEXT[n]} (vault program error ${n})` : sdk.VAULT_ERROR_NAMES[n - 1] ? `. ${sdk.VAULT_ERROR_NAMES[n - 1]!.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase()} (vault program error ${n})` : ` (vault program error ${n})`;
  // Round 5 (reviewer L-2) / Round 6 (reviewer S1-04): a pool refusal in the pool's own words, with op context when known.
  if (Object.values(POOL_PROGRAM_ID).includes(m[1]!) || m[1] === poolProgramEnv()) return `. The pool refused it: ${poolErrorFromCustom(n, op).message} (pool error ${n})`;
  return ` (program ${m[1]} refused it with its own error ${n})`;
}

/** The node refused the transaction itself (its simulation failed), so it was not broadcast: web3 sets no `name` on
 * its error and uses the same class for any JSON-RPC error (audit r6, reviewer SDK L, reviewer L); kit's -32002. Not
 * AlreadyProcessed: the node has it. As the site's refusedByNode (apps/web/lib/pq-tx.ts). */
const kitCodes = (e: unknown, depth = 0): number[] => {
  const x = e as { context?: { __code?: unknown }; cause?: unknown } | null;
  if (!x || typeof x !== "object" || depth > 4) return [];
  return [...(typeof x.context?.__code === "number" ? [x.context.__code] : []), ...kitCodes(x.cause, depth + 1)];
};
export function refusedByNode(e: unknown): boolean {
  const x = e as { message?: string; context?: { __code?: number }; cause?: { message?: string; context?: { __code?: number } } } | null;
  if (kitCodes(e).includes(7050007)) return false; // kit's AlreadyProcessed by its code (audit r7: production messages)
  if (/AlreadyProcessed|already been processed/i.test(`${x?.message} ${x?.cause?.message}`)) return false;
  return (e instanceof SendTransactionError && /simulation failed/i.test(e.transactionError?.message ?? e.message))
    || x?.context?.__code === -32002 || x?.cause?.context?.__code === -32002;
}

type Ctx = { config: PublicKey; cfg: sdk.Config5View; agent: PublicKey };
async function load(d: CliDeps): Promise<Ctx> {
  const config = new PublicKey(d.settings.config), agent = new PublicKey(d.settings.proposer);
  const cfg = await sdk.fetchConfig5(d.conn, config);
  if (!sdk.vaultPda(config).equals(cfg.vault)) throw new Refused("config and vault address disagree");
  return { config, cfg, agent };
}
async function keyFor(d: CliDeps, agent: PublicKey) {
  const k = await d.key();
  if (!k.publicKey.equals(agent)) throw new Refused(`the key is ${k.publicKey.toBase58()}, but the settings name ${agent.toBase58()}`);
  return k;
}
// ---- legacy or v1, by the serialized size ----
/** Bytes of `ixs` as one legacy transaction paid by `payer`, with the compute request keychainKey.send adds (src/size.ts). */
export const legacySize = sdk.legacySize;
type Fit = { v1: boolean; bytes: number };
/** Legacy where it fits, else v1; refused over 4,096 B (checked in a dry run too, before any key is read; src/size.ts txForm). */
async function fit(payer: PublicKey, txs: TransactionInstruction[][]): Promise<Fit[]> {
  const out: Fit[] = [];
  for (const ixs of txs) {
    const l = legacySize(payer, ixs);
    const { v1Size } = l > sdk.LEGACY_MAX ? await import("../../../apps/web/lib/pq-tx.ts") : { v1Size: () => 0 };
    const f = sdk.txForm(l, () => v1Size(payer.toBase58(), ixs));
    if ("refused" in f) throw new Refused(f.refused);
    out.push(f);
  }
  return out;
}
const fitText = (f: Fit[]) => `${f.length} transaction(s): ${f.map((x) => `${x.v1 ? "v1" : "legacy"} ${x.bytes} B`).join(", ")}`;
export async function sendAll(d: CliDeps, payer: PublicKey, txs: TransactionInstruction[][], fits: Fit[], unfinished?: string) {
  const k = await keyFor(d, payer), sigs: string[] = [];
  for (let i = 0; i < txs.length; i++) {
    try { sigs.push(fits[i]!.v1 ? await k.sendV1(txs[i]!) : (await k.send([txs[i]!]))[0]!); }
    catch (e) {
      // what landed before, and what to do about it (audit r6, reviewer SDK L, reviewer client L)
      if (!sigs.length) throw e;
      // a transaction whose fate is unknown may still finish what the hint calls unfinished (audit r9, reviewer SDK L)
      const x = e as { sig?: string; failedOnChain?: boolean; notBroadcast?: boolean };
      const hint = x?.sig && !x.failedOnChain && !x.notBroadcast ? `; transaction ${x.sig} may still land: check it in an explorer before acting${unfinished ? ` (if it did not: ${unfinished})` : ""}` : unfinished ? `; ${unfinished}` : "";
      throw Object.assign(new Error(`${e instanceof Error ? e.message : String(e)} (after ${sigs.length} transaction(s) that landed: ${sigs.join(", ")}${hint})`, { cause: e }), { landed: sigs });
    }
  }
  return sigs;
}
const entryOf = (c: Ctx) => c.cfg.policy.proposers.findIndex((p) => sdk.eqBytes(sdk.kb(p.key), c.agent.toBytes()));

// Custom 18 (StaleNonce): another proposal took the index first. Read the vault again (with the duplicate check) and
// propose at the next free index.
async function propose(d: CliDeps, c: Ctx, kind: number, payload: Uint8Array, programs: PublicKey[], what: string[], yes: boolean, again = false, tag?: TransactionInstruction) {
  return sdk.retryStaleNonce(async (attempt) => proposeOnce(d, attempt === 1 ? c : await load(d), kind, payload, programs, what, yes, again, tag),
    { onRetry: () => d.out("  ↻ another proposal took that number first; reading the vault again") });
}

/** `tag`: one instruction sent beside the first Propose5 (pocket-refill's public pocket tag, sdk.pocketTagIx); it is
 *  no step of the proposal. */
async function proposeOnce(d: CliDeps, c: Ctx, kind: number, payload: Uint8Array, programs: PublicKey[], what: string[], yes: boolean, again = false, tag?: TransactionInstruction) {
  const { cfg } = c, pol = cfg.policy, problems: string[] = [];
  const j = entryOf(c);
  if (j < 0) problems.push(`${c.agent.toBase58()} is not on this vault's proposer list. The members add it with a settings change (PROPOSERS).`);
  else if (cfg.proposerOpen[j]! >= pol.proposers[j]!.limit) problems.push(`this proposer already has ${cfg.proposerOpen[j]} open proposal(s), its limit.`);
  if (!(pol.flags & sdk.FLAG_OPEN_MODE)) {
    const missing = programs.filter((p) => !pol.allowlist.some((a) => sdk.eqBytes(sdk.kb(a), p.toBytes())));
    if (missing.length) problems.push(`the vault may not call: ${missing.map(String).join(", ")}.`);
  }
  if (payload.length > sdk.MAX_PAYLOAD) problems.push(`the proposal is ${payload.length} bytes; at most ${sdk.MAX_PAYLOAD} fit.`);
  // owner 11-22 items C5, C6: steps the program refuses at execute (hook change, fee over 10%, fee authority moved away,
  // ext 4 with the vault as mint authority and permanent delegate, a token multisig account), refused before propose
  // audit r21 C6: a swap's pre block too
  else if (kind === sdk.KIND_EXEC || kind === sdk.KIND_INTENT) problems.push(...await sdk.stepProblems5(cfg.vault, sdk.checkedSteps5(kind, payload), d.conn));
  const rent = BigInt(await d.conn.getMinimumBalanceForRentExemption(sdk.PROPOSAL_SPACE)) + BigInt(await d.conn.getMinimumBalanceForRentExemption(sdk.BUFFER_HEADER + payload.length));
  const have = BigInt(await d.conn.getBalance(c.agent));
  if (have < rent + 200_000n) problems.push(`the agent has ${sol(have)} SOL; opening this needs about ${sol(rent + 200_000n)} (rent, refunded on close, plus fees).`);
  // The same proposal already open from this agent (audit r8, reviewer SDK L: a rerun or an MCP retry after "check <sig>
  // before retrying" opened a second copy, and an agent seat could approve both): refused unless a person adds --again.
  // Audit r9 (reviewer SDK, site, reviewers): every index from the head to the last, read in parallel; a read that
  // fails is refused, not skipped; a vetoed or expired copy is not open; an unfinished one matches only when the bytes
  // uploaded so far are this payload's.
  if (j >= 0 && !again) {
    const want = createHash("sha256").update(payload).digest(), now = BigInt(d.now());
    const idxs: bigint[] = [];
    // a bounded scan (audit r10, reviewer SDK L: a lying RPC's lastNonce would build an endless list)
    if (cfg.lastNonce - cfg.head >= DUP_SCAN_MAX) problems.push(`the queue reads ${cfg.lastNonce - cfg.head + 1n} indexes from the head, more than the duplicate check reads (${DUP_SCAN_MAX}): check the RPC, or have a person look at the queue and add --again.`);
    else for (let i = cfg.head; i <= cfg.lastNonce; i++) idxs.push(i);
    for (let k = 0; k < idxs.length; k += 16) {
      await Promise.all(idxs.slice(k, k + 16).map(async (i) => {
        let o: sdk.Proposal5View | null;
        try { o = await sdk.fetchProposal5(d.conn, sdk.proposalPda(c.config, i)); }
        catch (e) { problems.push(`proposal #${i} could not be read (${e instanceof Error ? e.message : String(e)}), so the duplicate check is incomplete: try again.`); return; }
        if (!o || !o.proposer.equals(c.agent) || o.kind !== kind || o.validUntil <= now) return;
        let why = "";
        if (o.status === sdk.STATUS_ACTIVE && Buffer.from(o.payloadHash).equals(want)) why = "is this same proposal, already open";
        else if (o.status === sdk.STATUS_UPLOADING && o.bufLen === payload.length) {
          let got: Uint8Array;
          try { got = await sdk.fetchPayload(d.conn, o.buffer); }
          catch (e) { problems.push(`proposal #${i}'s upload could not be read (${e instanceof Error ? e.message : String(e)}), so the duplicate check is incomplete: try again.`); return; }
          if (sdk.eqBytes(got.subarray(0, o.bufWritten), payload.subarray(0, o.bufWritten))) why = "is this same proposal, its upload unfinished";
        }
        if (why) problems.push(`proposal #${i} from this agent ${why}. If it is a mistaken copy, cancel it (cancel --idx ${i}); a person at the command line can add --again to open another anyway.`);
      }));
    }
  }
  const idx = cfg.lastNonce + 1n;
  d.out(`Proposal #${idx} on vault ${cfg.vault} (${pol.threshold} of ${cfg.memberCount}, at least ${pol.humanFloor} human):`);
  for (const l of what) d.out(`  • ${l}`);
  d.out(`  payload ${payload.length} bytes, rent ${sol(rent)} SOL (refunded on close), paid by ${short(c.agent)}`);
  if (problems.length) { for (const p of problems) d.out(`  ✗ ${p}`); throw new Refused("not sent"); }
  const guard = sdk.authMinWaitOf(cfg), authority = sdk.waitsAuthorityLock(kind, payload, cfg.vault, sdk.PROGRAM_ID, sdk.t22CountsOf(cfg));
  const hatchTag7 = kind === sdk.KIND_EXEC && sdk.hasTag7Hatch(payload);
  const validUntil = sdk.proposalValidUntil(d.now(), pol.timeLockSecs, authority, guard, hatchTag7);
  d.out(`  timing: ${sdk.waitSummary(pol.timeLockSecs, guard, authority, hatchTag7)}`);
  if (hatchTag7) d.out(`  V1 tag-7 hatch: waits at least 24 h (${Math.max(pol.timeLockSecs, guard, sdk.AUTH_MIN_LOCK_SECS)} s) after approvals; members can veto during the wait`);
  else if (authority && pol.timeLockSecs < guard) d.out(`  it moves an authority: after its approvals it waits ${guard} s (this vault's guard), not its ${pol.timeLockSecs} s lock; members can veto during the wait`);
  // GOV-POINTER.md: the governance vault's finalize carries the pointer (else its Upgrade is refused, LoaderDenied 32)
  const gov = sdk.isGovernanceConfig(await sdk.readGovernance(d.conn), c.config);
  const txs = sdk.propose5Txs({ kind, proposer: c.agent, config: c.config, idx, payload, validUntil, gov });
  if (tag) txs[0]!.push(tag);
  const fits = await fit(c.agent, txs);
  if (!yes) { d.out(`  ✓ checks pass (${fitText(fits)}). Dry run: nothing sent. Add --yes to open it.`); return; }
  for (const s of await sendAll(d, c.agent, txs, fits, `proposal #${idx} is open and unfinished: nobody can approve it; cancel it with cancel --idx ${idx} (from 2 minutes after it opened)`)) d.out(`  ✓ sent ${s}`);
  d.out(`  Open. Members approve it (${pol.threshold} needed), then it executes at the head of the queue.`);
}

async function mintInfo(d: CliDeps, mint: PublicKey, payment = false): Promise<sdk.MintInfo> {
  if (mint.equals(sdk.NATIVE_MINT)) return { mint, decimals: 9, program: sdk.TOKEN_PROGRAM };
  const a = await d.conn.getAccountInfo(mint);
  // An initialized mint's layout (audit r5, reviewer client M): 82 bytes, or a Token-2022 mint with extensions (account
  // type 1 at byte 165). A token account (165 bytes) is not a mint.
  const t22 = !!a?.owner.equals(sdk.TOKEN_2022_PROGRAM);
  const layout = !!a && (a.owner.equals(sdk.TOKEN_PROGRAM) || t22) && (a.data.length === 82 || (t22 && a.data.length > 165 && a.data[165] === 1));
  if (!a || !layout || a.data[45] !== 1) throw new Refused(`${mint} is not a token mint`);
  // Payments only: a swap's mints are checked by the program itself (check_mint_2022), and it creates no accounts here.
  if (payment && t22 && a.data.length !== 82) throw new Refused("a Token-2022 mint with extensions: its recipient accounts' rent is not worked out here yet (OPEN.md)");
  return { mint, decimals: a.data[44]!, program: a.owner };
}

class DryRun extends Error {}
const KINDS = ["exec", "config", "intent"], CLASSES = ["none", "PAYMENT", "SWAP"];

// approve / veto: the SDK rebuilds the v6 message from chain and the key store signs it. The store's refusal (declined
// tap, paused agent, over budget, index reserved) comes back as its own text.
async function vote(d: CliDeps, opt: Record<string, string | true>, yes: boolean, action: "approve" | "veto") {
  const ks = d.settings.keyd;
  if (!ks) throw new Refused(`${action} signs through the desktop key store: the settings file needs "keyd": { "socket": "<agent.sock>", "seat": <n> }`);
  const c = await load(d), idx = BigInt(str(opt, "idx"));
  const p = await sdk.fetchProposal5(d.conn, sdk.proposalPda(c.config, idx));
  if (!p) throw new Refused(`no open proposal #${idx}`);
  d.out(`${action === "approve" ? "Approve" : "Veto"} proposal #${idx} as seat ${ks.seat}: kind ${KINDS[p.kind] ?? p.kind}, class ${CLASSES[p.klass] ?? p.klass}, ${p.count} approval(s) so far`);
  // C-04 (DESIGN §10): before approve or veto, fetch the payload buffer, verify sha256 == payloadHash,
  // decode it, and print every recipient, amount, asset and step; approve fails closed on a mismatch.
  let rawPayload: Uint8Array | null = null;
  let hashMatched = false;
  try {
    rawPayload = await sdk.fetchPayload(d.conn, p.buffer);
    hashMatched = createHash("sha256").update(rawPayload).digest().equals(Buffer.from(p.payloadHash));
  } catch {
    rawPayload = null;
    hashMatched = false;
  }
  if (!rawPayload || !hashMatched) {
    const why = !rawPayload
      ? `payload buffer ${p.buffer.toBase58()} could not be read`
      : `payload buffer hash mismatch (expected ${Buffer.from(p.payloadHash).toString("hex").slice(0, 16)}…)`;
    if (action === "approve") throw new Refused(`cannot approve: ${why} (fail closed)`);
    d.out(`  ⚠ ${why} (veto continues so a bad proposal can still be stopped)`);
  }
  // What the payload itself says (audit round 1, C1-01a/c): an execute's outflow cap is the declaration inside the
  // verified payload (what the program enforces), not the RPC's copy of it; a swap shows what it sells, the least it
  // must buy and where it may route; a step this tool cannot read is said so. An approval of a payload that does not
  // decode, or whose cap differs from the chain read's copy, is refused here (the key store refuses it too).
  const assetName = (a: PublicKey) => (a.equals(sdk.NATIVE_MINT) ? "SOL (lamports)" : a.toBase58());
  const refuse = (why: string) => { if (action === "approve") throw new Refused(`cannot approve: ${why} (fail closed)`); d.out(`  ⚠ ${why} (veto continues so a bad proposal can still be stopped)`); };
  let view: sdk.ExecView | null = null, unread = 0;
  if (p.kind === sdk.KIND_EXEC && rawPayload && hashMatched) {
    try { view = sdk.decodeExecPayload5(rawPayload); } catch (e) { refuse(`exec payload failed to decode (${e instanceof Error ? e.message : String(e)})`); }
  }
  const own = view ? [...view.declaration].map(([a, amount]) => ({ asset: new PublicKey(a), amount })) : null;
  if (own && !(own.length === p.declaration.length && own.every((x) => p.declaration.some((y) => y.asset.equals(x.asset) && y.amount === x.amount))))
    refuse("the chain read's outflow cap differs from the one in the payload it commits to");
  const lone = view ? sdk.loneUpgrade(view.ixs) : null;
  for (const x of own ?? p.declaration) {
    const name = assetName(x.asset);
    const words = !sdk.unbounded(x.asset, x.amount) ? `${x.amount} of ${name}`
      : x.asset.equals(sdk.NATIVE_MINT) ? sdk.loneUpgradeWords(lone) : sdk.unboundedWords(x.asset, name, lone);
    d.out(`  • declared outflow ${words}${own ? "" : " (the chain read's copy, not checked against the payload)"}`);
  }
  if (p.kind === sdk.KIND_EXEC && !(own ?? p.declaration).length) d.out("  • declares no outflow: nothing may leave the vault");
  let reviewOpts: Parameters<typeof sdk.describeExecSteps>[2];
  if (view) {
    const o = await describeOpts(d, view.ixs, c.cfg.vault), tpo = o?.tradePocket, r = sdk.describeExecSteps(view, c.cfg.vault, o);
    reviewOpts = o;
    for (const s of r.steps) d.out(`  • ${s}`);
    const br = badReceiver(r.steps);
    if (br && action === "approve") refuse(`${br.slice(br.indexOf("| ✗") + 2)}: no approval on what this tool can show`);
    if (tpo && view.ixs.some((ix) => ix.programId.equals(tpo.program))) d.out(`  • (${sdk.tpSourceWords(d.settings.rpc, await d.conn.getSlot?.("finalized").catch(() => null), "finalized")})`);
    unread += r.unread;
    await upgradeBuffers(d, r.upgrades, c.cfg.vault, refuse, undefined, action === "approve" ? { mine: typeof opt["build-hash"] === "string" ? opt["build-hash"] : null } : undefined);
  } else if (rawPayload && hashMatched && p.kind === sdk.KIND_CONFIG) {
    try {
      const change = sdk.decodeConfigChange(rawPayload);
      d.out(`  • settings change: ${JSON.stringify(change, (_, v) => typeof v === "bigint" ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString("hex") : v)}`);
    } catch (e) { refuse(`settings change failed to decode (${e instanceof Error ? e.message : String(e)})`); }
  } else if (rawPayload && hashMatched && p.kind === sdk.KIND_INTENT) {
    try {
      const it = sdk.decodeIntent(rawPayload);
      const side = (mint: PublicKey, native: boolean, priv: boolean) => `${assetName(mint)}${native ? " (native SOL)" : ""}${priv ? " (private)" : ""}`;
      d.out(`  • swap ${it.amountIn} base units of ${side(it.inMint, !!(it.flags & sdk.IN_NATIVE), !!(it.flags & sdk.IN_PRIVATE))} for at least ${it.minOut} base units of ${side(it.outMint, !!(it.flags & sdk.OUT_NATIVE), !!(it.flags & sdk.OUT_PRIVATE))}`);
      d.out(`  • routed only through ${it.routers.map((r) => r.toBase58()).join(", ") || "no router"}`);
      if (!it.template) d.out(`  • output to ${sdk.swapOutputWords(c.cfg.vault, it)}`);
      if (it.pre) {
        const r = sdk.describeExecSteps(sdk.decodeExecPayload5(it.pre), c.cfg.vault);
        for (const s of r.steps) d.out(`  • first, a private step: ${s}`);
        unread += r.unread;
      }
      if (it.template) { d.out("  • ⚠ cannot read: the output goes to a private note"); unread++; }
    } catch (e) { refuse(`swap failed to decode (${e instanceof Error ? e.message : String(e)})`); }
  }
  if (unread) d.out(`  ⚠ ${unread} step(s) this tool cannot read: read them on the vault page${action === "approve" ? " (the key store refuses an agent's approval of them)" : ""}`);
  d.out(`  payload hash ${Buffer.from(p.payloadHash).toString("hex").slice(0, 16)}…`);
  const k = yes ? await keyFor(d, c.agent) : null; // the payer key first: a store signature with nothing to send it wastes an index
  const store = keydClient(ks.socket, ks.seat);
  // Audit round 1, C1-04: say when the seat runs low on one-time keys (the store decides; this only reports it).
  try {
    const st = await store.status();
    if (st.keysLow) d.out(`  ⚠ ${st.keysLeft} one-time key(s) left on this seat: renew it soon (a settings change that seats it anew).${Number(st.keysLeft) <= 1 ? " The last key is kept for that renewal." : ""} The key store asks at the desktop for every signature now.`);
  } catch { /* a store that does not answer status still answers the signing request, with its own text */ }
  let hash = "";
  const signer: sdk.VoteSigner = {
    seat: ks.seat, next: () => store.next(),
    async sign(m) { hash = createHash("sha256").update(m).digest("hex"); if (!yes) throw new DryRun(); return store.sign(m); },
  };
  const ctx = { config: c.config, cfg: c.cfg, proposal: p, cluster: sdk.CLUSTER[d.settings.cluster], now: BigInt(d.now()) };
  let ix: TransactionInstruction;
  // Audit round 2, C2-02: an approval goes through the SDK's reviewed approval, which reads the payload again at the
  // signing step and refuses bytes other than the committed ones; those are the bytes printed above, so this confirms.
  // r29 reviewer I-3: `confirm: () => true` is no blind approval. The member's review is the printout above, made from the
  // payload read from chain and checked against the proposal's hash; approveReviewed reads it again and refuses any other
  // bytes before the key signs. Without --yes the signer throws DryRun before any key is used, and the key store
  // (vault-keyd) shows its own reading at the desktop for everything it does not sign unattended. A caller that prints
  // nothing first must pass a confirm that looks at the review itself.
  try { ix = await (action === "approve" ? sdk.approveReviewed(signer, { ...ctx, conn: d.conn, confirm: () => true, describe: reviewOpts }) : sdk.vetoWith(signer, ctx)); }
  catch (e) {
    if (!(e instanceof DryRun)) throw e;
    d.out(`  ✓ checks pass. Dry run: the key store signed nothing. It would sign message ${hash.slice(0, 16)}…; add --yes to sign and send.`);
    return;
  }
  d.out(`  ✓ the key store signed message ${hash.slice(0, 16)}…`);
  try { d.out(`  ✓ sent ${await k!.sendV1([ix])}`); }
  catch (e) {
    // "not sent" only when it was not (audit r6, reviewer SDK L, reviewer L, reviewers client M)
    const m = `${e instanceof Error ? e.message : String(e)}${programError(e)}`;
    // an error that carries the signature was broadcast and is unknown, whatever its cause says (audit r8, reviewer SDK L, reviewer L)
    if ((e as { notBroadcast?: boolean })?.notBroadcast || (!(e as { sig?: string })?.sig && refusedByNode(e))) throw new Refused(`signed but not sent (${m}). The same command again sends the same signature.`);
    // landed and failed (audit r9, reviewer SDK L): the vote did not count; the key store keeps this index for this message
    if ((e as { failedOnChain?: boolean })?.failedOnChain || /failed on.chain/i.test(m)) throw new Refused(`signed and sent; it failed on chain (${m}), so the vote did not count. The key store keeps this one-time index for this message: the same command again sends the same signature, which helps only if the failure was passing. If it fails again, the proposal no longer accepts it: retire this index from the desktop key store (Retire5) before this seat signs anything else.`);
    throw new Refused(`signed and sent, not confirmed (${m}). Check it in an explorer; the same command again sends the same signature, which counts once.`);
  }
}

/** Audit round 2, C2-01: each Upgrade's buffer, read now and checked as the program will check it; `bad` gets why not.
 *  SIMD-0433 S-0433-1: with the program's ProgramData read too, the upgrade's size, its SOL to the spill account, and
 *  the top-level ExtendProgram it needs first (returned: the pre-steps, each its own transaction, paid by `payer`). */
// owner 12-21: an approval of an upgrade needs the member's own build hash, as the web card (apps/web/lib/v5-loader.ts).
const normalHash = (s: string) => { const t = s.trim().toLowerCase().replace(/^0x/, "").replace(/\s+/g, ""); return /^[0-9a-f]{64}$/.test(t) ? t : null; };
async function upgradeBuffers(d: CliDeps, ups: ReturnType<typeof sdk.describeExecSteps>["upgrades"], vault: PublicKey, bad: (why: string) => void, payer?: PublicKey, build?: { mine: string | null }): Promise<TransactionInstruction[]> {
  const pre: TransactionInstruction[] = [];
  for (const u of ups) {
    let acc: Awaited<ReturnType<ChainReader["getAccountInfo"]>> = null;
    try { acc = await d.conn.getAccountInfo(u.buffer); } catch { acc = null; }
    const r = sdk.checkUpgradeBuffer(acc, vault, u.hash);
    if (r.ok && build) {
      const mine = build.mine === null ? null : normalHash(build.mine), onChain = Buffer.from(r.verify).toString("hex");
      if (build.mine === null) { bad(`program upgrade: --build-hash is required (solana-verify get-executable-hash target/deploy/<program>.so of your own build from source; get-buffer-hash only repeats the chain read)`); continue; }
      if (mine === null) { bad(`--build-hash is not a 64-character hex hash`); continue; }
      if (mine !== onChain) { bad(`buffer ${u.buffer.toBase58()} does not hold the code your build hashes to (--build-hash differs from the buffer's solana-verify hash)`); continue; }
      d.out(`  • buffer ${u.buffer.toBase58()} holds exactly the committed bytes now, and ✓ matches your own build (${onChain})`);
    } else if (r.ok) d.out(`  • buffer ${u.buffer.toBase58()} holds exactly the committed bytes now; solana-verify get-buffer-hash prints ${Buffer.from(r.verify).toString("hex")}: compare it with the verified build before you approve`);
    else { bad(r.why); continue; }
    let pd: Awaited<ReturnType<ChainReader["getAccountInfo"]>> = null, on: boolean, rent: sdk.Rent;
    try { pd = await d.conn.getAccountInfo(sdk.programDataPda(u.program)); on = await sdk.simd0433Active(d.conn); rent = await sdk.fetchRent(d.conn); } catch { d.out("  ⚠ the program's ProgramData, the SIMD-0433 feature or the Rent sysvar could not be read: its size and the spill's SOL are not shown"); continue; }
    if (!pd) { d.out(`  ⚠ program ${u.program.toBase58()} has no ProgramData on chain: the upgrade cannot run as it stands`); continue; }
    const lam = (a: object) => { const l = (a as { lamports?: number }).lamports; return typeof l === "number" ? BigInt(l) : undefined; };
    const plan = sdk.upgradePlan({ programDataLen: pd.data.length, bufferLen: acc!.data.length, programDataLamports: lam(pd), bufferLamports: lam(acc!), cpi: true, simd0433: on, rent });
    d.out(`  • ${sdk.upgradePlanWords(plan, (l) => `${sol(l)} SOL`)} (${u.spill.toBase58()})${on ? "" : " [SIMD-0433 not active on this cluster: the old loader rules]"}`);
    if (plan.extend && payer) pre.push(...sdk.preExtendIxs(u.program, payer, plan));
  }
  return pre;
}

// ---- Jupiter (as apps/web/lib/v4-swap.ts and app/api/jupiter): a quote, and a route the swap's own authority signs ----
type JupQuote = { inAmount: string; outAmount: string } & Record<string, unknown>;
type JupIx = { programId: string; accounts: { pubkey: string; isSigner: boolean; isWritable: boolean }[]; data: string };
async function jupQuote(d: CliDeps, inMint: PublicKey, outMint: PublicKey, amount: bigint, slippageBps: number, maxAccounts: number): Promise<JupQuote> {
  if (!d.jup) throw new Refused("no Jupiter access in this setup");
  const q = new URLSearchParams({ inputMint: inMint.toBase58(), outputMint: outMint.toBase58(), amount: amount.toString(), slippageBps: String(slippageBps), maxAccounts: String(maxAccounts) });
  const r = await d.jup(`/swap/v1/quote?${q}`) as JupQuote;
  if (typeof r?.outAmount !== "string" || !/^\d+$/.test(r.outAmount)) throw new Refused(`Jupiter: ${JSON.stringify(r).slice(0, 200)}`);
  if (r.inAmount !== amount.toString()) throw new Refused("Jupiter quoted a different amount than the swap sells");
  return r;
}
/** Execute a swap intent (version 2): a fresh route now, the escrows opened (paid by this agent, back to the proposer
 *  when they close), the private input's proof if it has one; as components/v4/OpenProposal.tsx on mainnet. */
async function swapExec(d: CliDeps, c: Ctx, idx: bigint, recipient: PublicKey, payload: Uint8Array, yes: boolean): Promise<TransactionInstruction[][]> {
  const it = sdk.decodeIntent(payload);
  if (it.version !== 2) throw new Refused("an older kind of swap proposal (version 1), which this tool does not execute: cancel it and propose the swap again");
  if (d.settings.cluster !== "mainnet") throw new Refused("Jupiter routes exist on mainnet only; a devnet swap executes against the site's test market");
  if (!it.routers.some((r) => r.equals(sdk.JUPITER))) throw new Refused("this swap may not route through Jupiter, the only router this tool asks");
  const auth = sdk.swapAuthorityPda(c.config, idx), inN = !!(it.flags & sdk.IN_NATIVE), outN = !!(it.flags & sdk.OUT_NATIVE), vault = c.cfg.vault;
  const pre = it.pre ? sdk.decodeExecPayload5(it.pre) : null;
  const fill = pre?.fills.length ? await proof(d, c, pre, yes) : new Uint8Array(0);
  const preKeys = pre?.keys ?? [], templateKeys = it.template?.keys ?? [];
  const room = 64 - 14 - preKeys.length - templateKeys.length - 8; // a transaction locks at most 64 accounts
  if (room < 12) throw new Refused("this swap's private steps leave too little room in one transaction for a route");
  const q = await jupQuote(d, it.inMint, it.outMint, it.amountIn, 50, Math.min(room, 40)), out = BigInt(q.outAmount);
  if (out < it.minOut) throw new Refused(`the best route now pays ${out} raw units, less than the approved ${it.minOut}: not executed (try again later)`);
  const j = await d.jup!("/swap/v1/swap-instructions", { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ quoteResponse: q, userPublicKey: auth.toBase58(), wrapAndUnwrapSol: false, useSharedAccounts: true }) }) as { swapInstruction?: JupIx };
  const x = j?.swapInstruction;
  if (!x) throw new Refused(`Jupiter gave no swap instruction: ${JSON.stringify(j).slice(0, 200)}`);
  const route = new TransactionInstruction({ programId: new PublicKey(x.programId), data: Buffer.from(x.data, "base64"),
    keys: x.accounts.map((a) => ({ pubkey: new PublicKey(a.pubkey), isSigner: a.isSigner, isWritable: a.isWritable })) });
  if (!route.programId.equals(sdk.JUPITER)) throw new Refused("Jupiter's route is not a Jupiter instruction");
  const pIn = it.inTokenProgram, pOut = it.outTokenProgram;
  const escrowIn = sdk.ataAddress(auth, it.inMint, pIn), escrowOut = sdk.ataAddress(auth, it.outMint, pOut);
  const vaultIn = inN ? vault : sdk.ataAddress(vault, it.inMint, pIn), vaultOut = sdk.swapOutputAccount(vault, it);
  const opens: [PublicKey, PublicKey, PublicKey, PublicKey][] = [[escrowIn, auth, it.inMint, pIn], [escrowOut, auth, it.outMint, pOut],
    ...(inN ? [] : [[vaultIn, vault, it.inMint, pIn] as [PublicKey, PublicKey, PublicKey, PublicKey]]), ...(outN ? [] : [[vaultOut, vault, it.outMint, pOut] as [PublicKey, PublicKey, PublicKey, PublicKey]])];
  const setup = opens.map(([a, owner, mint, prog]) => new TransactionInstruction({ programId: sdk.ASSOCIATED_TOKEN_PROGRAM, data: Buffer.from([1]), keys: [
    { pubkey: c.agent, isSigner: true, isWritable: true }, { pubkey: a, isSigner: false, isWritable: true }, { pubkey: owner, isSigner: false, isWritable: false },
    { pubkey: mint, isSigner: false, isWritable: false }, { pubkey: sdk.SYSTEM_PROGRAM, isSigner: false, isWritable: false }, { pubkey: prog, isSigner: false, isWritable: false }] }));
  const ix = sdk.executeIntent5Ix({ config: c.config, vault, idx, recipient, execMinOut: it.minOut, vaultIn, vaultOut, escrowIn, escrowOut,
    inMint: it.inMint, outMint: it.outMint, inTokenProgram: pIn, outTokenProgram: pOut, route: [route], v2: { fill, preKeys, templateKeys } });
  d.out(`Execute swap #${idx}: sell ${it.amountIn} base units of ${it.inMint.toBase58()}, at least ${it.minOut} base units of ${it.outMint.toBase58()}; the route now pays ${out}${pre?.fills.length ? "; the private input's proof made now" : ""}; output to ${sdk.swapOutputWords(vault, it)}.`);
  return [[...setup, ix]];
}

/** A payload that leaves a private proof open. A dry run sizes the transaction with zeros and sends nothing.
 *  A real execute is refused: private SOL uses the pool, and this CLI does not make that proof or read a key. */
async function proof(_d: CliDeps, _c: Ctx, view: { fills: sdk.PayloadFill[]; annex: Uint8Array }, yes: boolean): Promise<Uint8Array> {
  if (yes) throw new Refused("Private SOL uses the pool at /pool. This site does not open another private balance.");
  return new Uint8Array(view.fills.reduce((n, f) => n + f.length, 0));
}

/** migrate-check and gov-status: the settings' cluster (audit r18 reviewer M2 L1: the cluster byte decides the governance
 *  rule, so the settings must name a cluster the SDK knows and the RPC must answer for it; a missing or other name, or
 *  another network's RPC, would skip the rule), and the v4 settings account (a: null, said so, when it is not v4). */
async function v4Settings(d: CliDeps): Promise<{ cluster: "devnet" | "mainnet"; config: PublicKey; a: { data: Uint8Array; lamports?: number } | null }> {
  const cluster = d.settings.cluster;
  if (cluster !== "devnet" && cluster !== "mainnet") throw new Refused(`the settings file's cluster is ${JSON.stringify(cluster)}; it must be "devnet" or "mainnet". Nothing was checked.`);
  const genesis = d.conn.getGenesisHash ? await d.conn.getGenesisHash() : undefined;
  if (genesis !== sdk.GENESIS[cluster]) throw new Refused(`the RPC answers for genesis ${genesis ?? "(not read)"}, not ${cluster} (${sdk.GENESIS[cluster]}): use the ${cluster} RPC. Nothing was checked.`);
  const config = new PublicKey(d.settings.config), a = await d.conn.getAccountInfo(config) as { data: Uint8Array; owner: PublicKey; lamports?: number } | null;
  if (!a) throw new Refused(`the settings account ${config.toBase58()} could not be read`);
  if (!a.owner.equals(sdk.PROGRAM_ID)) throw new Refused(`${config.toBase58()} is not owned by the vault program`);
  if (a.data.length !== sdk.CONFIG4_SPACE || a.data[1] !== 4) { d.out(`settings ${config.toBase58()}: layout ${a.data[1]} (${a.data.length} bytes), not a v4 vault: nothing to move`); return { cluster, config, a: null }; }
  return { cluster, config, a };
}
// ---- the governance pointer (GOV-POINTER.md) ----
const poolOpt = (opt: Record<string, string | true>) => (typeof opt.pool === "string" ? keyList(opt.pool, "--pool")[0]! : null);
async function govOf(d: CliDeps): Promise<sdk.Governance> {
  const g = await sdk.readGovernance(d.conn);
  if (!g) throw new Refused("there is no governance pointer yet (governance-init makes it, once)");
  return g;
}
/** One exec proposal of one handover step (DESIGN-HANDOVER-SIMPLE.md), described with the receiving vault's policy
 *  (D4-M2). `programs`: what must be on the allowlist (the pool for op 67; the loader and the vault program never are).
 *  A step the card marks ✗ is not proposed. */
async function govPropose(d: CliDeps, c: Ctx, ixs: TransactionInstruction[], pool: PublicKey | null, programs: PublicKey[], yes: boolean, again: boolean) {
  const { payload } = sdk.encodeExecPayload5(c.cfg.vault, ixs);
  const what = sdk.describeExecSteps(sdk.decodeExecPayload5(payload), c.cfg.vault, { poolProgram: pool }).steps;
  const bad = what.find((w) => w.includes("✗"));
  if (bad) throw new Refused(`the card refuses this handover: ${bad}`);
  for (const ix of ixs) {
    const r = sdk.handoverReceiver(ix, c.cfg.vault, pool);
    if (!r) continue;
    let acc: Awaited<ReturnType<typeof d.conn.getAccountInfo>>;
    try { acc = await d.conn.getAccountInfo(r.config); }
    catch { throw new Refused(`could not read the receiving vault's settings ${r.config} from the RPC: nothing sent. Check the RPC connection and try again.`); }
    const w = sdk.receiverWords(r.config, r.vault, acc, pool);
    if (!w.ok) throw new Refused(w.words);
    what.push(w.words, sdk.HANDOVER_FINAL);
  }
  await propose(d, c, sdk.KIND_EXEC, payload, programs, what, yes, again);
}
/** The upgrade authority a program's ProgramData records now, or null (none, frozen, or unreadable). */
async function upgradeKeyOf(d: CliDeps, program: PublicKey): Promise<PublicKey | null> {
  try { const a = await d.conn.getAccountInfo(sdk.programDataPda(program)); const s = a && a.owner.equals(sdk.LOADER_UPGRADEABLE) ? sdk.decodeLoaderAccount(new Uint8Array(a.data)) : null; return s?.kind === "programdata" ? s.authority : null; }
  catch { return null; }
}
async function site(d: CliDeps) { if (!d.site) throw new Refused("no access to the site's LP code in this setup"); return d.site(); }
const keychain = (d: CliDeps) => { if (!d.keychain) throw new Refused("no Keychain in this setup"); return d.keychain; };
const pubOf = (secret: string) => sdk.keypairFromSecretJson(secret, "the Keychain key").publicKey;

/** vault-keyd's store and restore load the site's WOTS code: by a computed path, so the SDK's typecheck does not walk
 *  into the web app, and only when a command needs them (lib/pq-vault-v4 reads PQ_V4_NET when it loads). */
const keydModule = (f: string) => import(new URL(`../../vault-keyd/src/${f}`, import.meta.url).href);

/** The agent's Ed25519 key in the Keychain: made when there is none (never replaced), else the one there. */
function ownKey(d: CliDeps): { publicKey: PublicKey; made: boolean } {
  const acct = d.settings.keychainAccount, kc = keychain(d);
  if (!acct) throw new Refused("the settings file names no keychainAccount (the Keychain account for this agent's key)");
  const had = kc.get(acct);
  if (had !== null) return { publicKey: pubOf(had), made: false };
  const k = Keypair.generate();
  kc.add(acct, JSON.stringify(Array.from(k.secretKey)));
  const back = kc.get(acct);
  if (!back || !pubOf(back).equals(k.publicKey)) throw new Refused("the Keychain read-back does not match");
  return { publicKey: k.publicKey, made: true };
}

// accept-invite: the agent side of "Add an agent" (SITE-V5-PLAN.md S9). The invite and the reply carry public values
// only (src/invite.ts): secrets are made here and stay here (the Keychain, the key store directory).
async function acceptInvite(d: CliDeps, opt: Record<string, string | true>) {
  let inv: sdk.AgentInvite;
  try { inv = sdk.decodeInvite(str(opt, "invite")); } catch (e) { throw new Refused((e as Error).message); }
  if (inv.cluster !== d.settings.cluster) throw new Refused(`the invite is for ${inv.cluster}, these settings for ${d.settings.cluster}`);
  if (d.settings.config && d.settings.config !== inv.config) throw new Refused(`these settings are for vault config ${d.settings.config}, the invite for ${inv.config}: use a settings file of its own`);
  let dir = "";
  if (inv.seat !== null) {
    dir = str(opt, "dir");
    if (!d.seatChain) throw new Refused("no key store in this setup");
  }
  const k = ownKey(d);
  d.out(k.made ? `Made this agent's key in the Keychain (account ${d.settings.keychainAccount}).` : `Using this agent's key already in the Keychain (account ${d.settings.keychainAccount}).`);
  let link0: string | null = null;
  if (inv.seat !== null) {
    const l = await d.seatChain!({ dir, config: inv.config, seat: inv.seat });
    link0 = Buffer.from(l).toString("hex");
    // The key store signs a simple payment unattended only within its own budget: the same amounts and period the vault
    // program will hold the seat to (a rolling window of the scope's period; audit r1: it was 24 h whatever the period).
    const budget = Object.fromEntries(inv.scope!.assets.map((a) => [new PublicKey(a.asset).toBase58(),
      { perProposal: a.maxPerProposal.toString(), perDay: a.budgetPerPeriod.toString(), periodSecs: String(inv.scope!.periodSecs || 86_400) }]));
    const { writeAtomic } = await keydModule("store.ts");
    // the chain is made: a budget that cannot be written says what is left (audit r8, reviewer SDK L; nothing is enrolled yet)
    try { writeAtomic(join(dir, "agent-budget.json"), JSON.stringify(budget)); }
    catch (e) { throw new Refused(`made the key chain in ${dir} but could not write its budget (${e instanceof Error ? e.message : String(e)}). Nothing is enrolled yet: remove ${dir} and its Keychain item (the account is in ${join(dir, "state.json")}: security delete-generic-password -s redacted-pq-keyd -a <account>), then run accept-invite again with a new dir.`); }
    d.out(`Made a fresh key chain for seat ${inv.seat + 1} in ${dir} (sealed; its key in the Keychain). Its budget there: the invite's scope.`);
  }
  const reply: sdk.AgentReply = { v: 1, id: inv.id, config: inv.config, key: k.publicKey.toBase58(), seat: inv.seat, link0 };
  const p = inv.powers, role: Role = p.propose && p.execute ? "propose-execute" : p.propose ? "propose" : "execute";
  d.out("Paste this reply into the site's \"Add an agent\" box (it holds public values only: this agent's address and its seat's first link):");
  d.out(sdk.encodeReply(reply));
  d.out(`fingerprint ${sdk.replyPrint(reply)} (the site shows the same; compare before ticking)`);
  d.out(`settings lines: "role": "${role}", "config": "${inv.config}", "proposer": "${k.publicKey}"${inv.seat !== null ? `, "keyd": { "socket": "${join(dir, "agent.sock")}", "seat": ${inv.seat} }` : ""}`);
  if (inv.seat !== null) d.out(`once the vault has run the settings change, start the key store: node --disable-sigusr1 packages/vault-keyd/src/daemon.ts --dir ${dir} --config ${inv.config} --seat ${inv.seat} --rpc <url>`);
  d.out(`send ${k.publicKey} a little SOL: it pays this agent's transactions${p.propose ? " and proposal rent (refunded on close)" : ""}.`);
}

const COMMANDS: Record<string, (d: CliDeps, opt: Record<string, string | true>, yes: boolean) => Promise<void>> = {
  async keygen(d) {
    const acct = d.settings.keychainAccount, kc = keychain(d);
    if (!acct) throw new Refused("the settings file names no keychainAccount (the Keychain account for this agent's key)");
    if (kc.get(acct) !== null) throw new Refused(`the Keychain already holds a key under ${acct}; not replacing it (delete it by hand if you really mean to)`);
    const k = Keypair.generate();
    kc.add(acct, JSON.stringify(Array.from(k.secretKey)));
    const back = kc.get(acct);
    if (!back || !pubOf(back).equals(k.publicKey)) throw new Refused("the Keychain read-back does not match");
    d.out(`Proposer key made and stored in the Keychain (service jarvis, account ${acct}).`);
    d.out(`public key ${k.publicKey}`);
    d.out(`settings line: "proposer": "${k.publicKey}"`);
    d.out("The members then add it to the vault's proposer list (a settings change, PROPOSERS); it pays proposal rent, so send it a little SOL.");
  },
  async whoami(d) {
    const s = d.settings, problems: string[] = [];
    d.out(`role ${s.role}\nconfig ${s.config}\nproposer ${s.proposer}\ncluster ${s.cluster}`);
    d.out(s.keyd ? `keyd ${s.keyd.socket}, seat ${s.keyd.seat}` : "keyd: none (approve and veto unavailable)");
    const raw = s.keychainAccount ? keychain(d).get(s.keychainAccount) : null;
    if (!s.keychainAccount) problems.push("the settings file names no keychainAccount");
    else if (raw === null) problems.push(`no key in the Keychain under ${s.keychainAccount}: run keygen`);
    else if (!pubOf(raw).equals(new PublicKey(s.proposer))) problems.push(`the Keychain key is ${pubOf(raw)}, but the settings name ${s.proposer}`);
    else d.out(`✓ the Keychain key (account ${s.keychainAccount}) is the settings' proposer`);
    const c = await load(d);
    if (entryOf(c) < 0) problems.push(`${c.agent} is not on this vault's proposer list`);
    else d.out("✓ on the vault's proposer list");
    d.out(`${sol(BigInt(await d.conn.getBalance(c.agent)))} SOL (pays proposal rent, refunded on close)`);
    if (problems.length) { for (const p of problems) d.out(`✗ ${p}`); throw new Refused(`${problems.length} problem(s)`); }
  },
  async positions(d) {
    const c = await load(d), r = await (await site(d)).readPositions(c.cfg.vault);
    for (const p of r.positions) d.out(`${p.id}  ${p.dex}  pool ${short(p.pool)}  fees ${p.feeA ?? "-"} / ${p.feeB ?? "-"} (raw units of ${short(p.mintA)} / ${short(p.mintB)})  ${p.inRange === null ? "" : p.inRange ? "in range" : "out of range"}`);
    if (!r.positions.length) d.out("no LP positions held by the vault");
    for (const e of r.errors) d.out(`could not read ${e}`);
  },
  async collect(d, opt, yes) {
    // As jarvis-proposer.ts collect: the site's own steps, its approver check (every step ✓) and a simulation of what the vault receives.
    const c = await load(d), lp = await site(d), vault = c.cfg.vault, r = await lp.readPositions(vault);
    const want = typeof opt.position === "string" ? opt.position.split(",") : null;
    const picked = r.positions.filter((p) => want ? want.includes(p.id) : (p.feeA ?? 0n) > 0n || (p.feeB ?? 0n) > 0n);
    if (want && picked.length !== want.length) throw new Refused(`not a position of this vault: ${want.filter((w) => !picked.some((p) => p.id === w)).join(", ")}`);
    if (!picked.length) throw new Refused("no position has fees waiting (or name one with --position)");
    const ixs: TransactionInstruction[] = [];
    for (const p of picked) ixs.push(...await lp.collectIxs(vault, p));
    const opens = new Map(ixs.filter((ix) => ix.programId.equals(sdk.ASSOCIATED_TOKEN_PROGRAM) && ix.keys.length >= 4).map((ix) => [ix.keys[1]!.pubkey.toBase58(), ix.keys[2]!.pubkey.toBase58()]));
    const bad = Object.entries(await lp.lpLines(vault, ixs, opens)).filter(([, l]) => !String(l).includes("✓"));
    if (bad.length) throw new Refused(`the approver check does not pass every step:\n${bad.map(([i, l]) => `  step ${i}: ${l}`).join("\n")}`);
    const sim = await lp.simulateGain(vault, ixs);
    if (!sim.ok) throw new Refused(`simulation from the vault fails: ${sim.why}`);
    // owner 11-22 item C8 (P5: an empty declaration means nothing may leave): the measured outflow, declared per asset
    const limits = await lp.spendLimits(vault, ixs), declare = new Map([...(limits.declare ?? [])].filter(([, m]) => m > 0n));
    if (limits.size && !declare.size) throw new Refused("the spend limits came without the outflow they add up to, so the declaration cannot be written (the vault program would let nothing leave)");
    const { payload } = sdk.encodeExecPayload5(vault, ixs, { limits, declare });
    const programs = [...new Set(ixs.map((i) => i.programId.toBase58()))].map((x) => new PublicKey(x));
    const rough = limits.rough ? [`declaring ${[...declare].map(([a, m]) => sdk.roughBoundWords(new PublicKey(a), m, a === sdk.NATIVE_MINT.toBase58() ? "SOL (lamports)" : short(a))).join(" and ")}`] : [];
    await propose(d, c, sdk.KIND_EXEC, payload, programs, [...picked.map((p) => `collect fees of ${p.dex} position ${p.id}`),
      `simulated: vault receives ${[...sim.delta].map(([m, x]) => `${x} of ${short(m)}`).join(", ") || "nothing"}`, ...rough], yes, opt.again !== undefined);
  },
  async "migrate-check"(d) {
    const { cluster, config, a } = await v4Settings(d);
    if (!a) return;
    const p = sdk.migrationProblems(a.data);
    if (p.length) throw new Refused(`the vault program would refuse the move of ${config.toBase58()} to layout 5: ${p.join(" ")}`);
    d.out(`✓ settings ${config.toBase58()}: the vault program's checks pass for the move to layout 5 (proposed and approved on the site, payload 0x80). Nothing was signed or sent.`);
  },
  async "agent-seat"(d, opt) {
    const ks = d.settings.keyd;
    if (!ks) throw new Refused(`agent-seat talks to the desktop key store: the settings file needs "keyd": { "socket": "<agent.sock>", "seat": <n> }`);
    const ui = keydClient(join(dirname(ks.socket), "ui.sock"), ks.seat), set = str(opt, "set"), settings = opt.settings !== undefined;
    if (settings && set !== "full") throw new Refused("--settings comes only with --set full (settings changes sit on top of a full seat)");
    // reviewer2-21: a speed bump, not a boundary (the desktop Allow is): raising the agent's seat is typed by a person.
    if ((set === "full" || set === "resume") && !d.tty) throw new Refused(`--set ${set} is for the vault owner at a terminal, never an agent`);
    const r = set === "full" ? await ui.setFullSeat(true, settings) : set === "off" ? await ui.setFullSeat(false)
      : set === "pause" ? await ui.pauseAgent() : set === "resume" ? await ui.resumeAgent() : set === "status" ? await ui.status()
      : (() => { throw new Refused("--set full | off | pause | resume | status"); })();
    d.out(JSON.stringify(r));
  },
  async "gov-status"(d) {
    const { cluster, config, a } = await v4Settings(d);
    if (!a) return;
    const gov = sdk.isGovernanceConfig(await sdk.readGovernance(d.conn), config), needs = sdk.governanceNeeds(a.data, gov);
    d.out(gov ? `settings ${config.toBase58()}: the governance vault the ${cluster} governance pointer names. Before and after its move to layout 5:` : `settings ${config.toBase58()}: not the governance vault the ${cluster} governance pointer names; nothing is asked of it.`);
    for (const l of needs) d.out(`  ${l}`);
    const p = sdk.migrationProblems(a.data);
    d.out(p.length ? `As the settings stand now, the vault program would refuse the move: ${p.join(" ")}` : "As the settings stand now, the vault program's checks pass for the move (migrate-check).");
    const rent5 = await d.conn.getMinimumBalanceForRentExemption(sdk.CONFIG5_SPACE), held = a.lamports;
    d.out(held === undefined ? `The device that executes the move pays the rent for ${sdk.CONFIG5_SPACE.toLocaleString("en-US")} bytes (${sol(BigInt(rent5))} SOL) less what the settings account holds (not read). Nothing was signed or sent.`
      : `The device that executes the move pays ${sol(BigInt(Math.max(0, rent5 - held)))} SOL (rent for ${sdk.CONFIG5_SPACE.toLocaleString("en-US")} bytes, less the ${sol(BigInt(held))} SOL the settings account holds). Nothing was signed or sent.`);
  },
  async status(d) {
    const { config, cfg, agent } = await load(d), pol = cfg.policy;
    d.out(`config ${config}\nvault  ${cfg.vault}`);
    d.out(`${pol.threshold} of ${cfg.memberCount} members (at least ${pol.humanFloor} human), time lock ${pol.timeLockSecs}s (${sdk.waitSummary(pol.timeLockSecs)}), guard ${cfg.authMinWaitSecs ? `${cfg.authMinWaitSecs}s (${sdk.waitSummary(pol.timeLockSecs, cfg.authMinWaitSecs, true)})${cfg.authFlags & sdk.AUTH_T22_EXEMPT ? " (Token-2022 extensions exempt)" : ""}` : "off"}, veto ${pol.vetoThreshold || "off"}, settings epoch ${cfg.settingsEpoch}`);
    for (const s of cfg.seats) d.out(`  seat ${s.seat}: ${s.role}${s.shared ? " (shared with its member's agent)" : ""}${s.role === "agent" ? `, kinds ${pol.scopes[s.seat]!.kinds}` : ""}`);
    d.out(`proposers: ${pol.proposers.map((p, j) => `${short(new PublicKey(sdk.kb(p.key)))}${sdk.eqBytes(sdk.kb(p.key), agent.toBytes()) ? " (this agent)" : ""} ${cfg.proposerOpen[j]}/${p.limit}`).join(", ") || "none"}`);
    d.out(pol.flags & sdk.FLAG_OPEN_MODE ? "OPEN MODE (any program)" : `${pol.allowlist.length} allowed programs`);
    d.out(`queue: head #${cfg.head}, last #${cfg.lastNonce}; lane: last ${cfg.lastLane}`);
    d.out(`role: ${d.settings.role}`);
  },
  async send(d, opt, yes) {
    const c = await load(d);
    const mint = typeof opt.mint === "string" ? await mintInfo(d, new PublicKey(opt.mint), true) : null;
    const pays = str(opt, "to").split(",").map((part) => {
      const [addr, amt] = part.split(":");
      if (!addr || !amt) throw new Refused(`bad --to entry: ${part}`);
      return { to: new PublicKey(addr), amount: toUnits(amt, mint ? mint.decimals : 9), label: `${amt} ${mint ? short(mint.mint) : "SOL"} to ${addr}` };
    });
    const tokenRent = mint ? BigInt(await d.conn.getMinimumBalanceForRentExemption(sdk.tokenAccountSize(mint.program))) : undefined;
    const plan = sdk.paymentPlan(c.cfg.vault, pays, mint, tokenRent);
    const { payload } = sdk.encodeExecPayload5(c.cfg.vault, plan.ixs, { limits: plan.limits, declare: plan.declare });
    const programs = [...new Set(plan.ixs.map((i) => i.programId.toBase58()))].map((p) => new PublicKey(p));
    await propose(d, c, sdk.KIND_EXEC, payload, programs, [...pays.map((p) => `send ${p.label}`),
      `class PAYMENT: declared outflow ${[...plan.declare].map(([a, m]) => `${m} of ${short(a)}`).join(", ")}`], yes, opt.again !== undefined);
  },
  async "pocket-refill"(d, opt, yes) {
    // Only a run that proposes (--yes) takes the lock: a dry run sends nothing.
    const release = yes ? takeRefillLock(pocketLock(d)) : () => {};
    try { await pocketRefill(d, opt, yes); } finally { release(); }
  },
  async "pocket-list"(d) {
    const list = settingsPockets(d);
    if (!list.length) { d.out("No pockets in the settings file."); return; }
    for (const p of list) d.out(pocketLine(p));
    d.out("Limits are each pocket's owner's setting, enforced off chain by pocket-refill only; the vault program does not enforce them.");
  },
  async "pocket-add"(d, opt, yes) {
    // owner 2026-12-20: an agent makes a card pocket end to end from plain words. --new-key makes the card pocket's own
    // key in the Keychain under --keychain-account (never replacing one) and lists its address; a dry run makes none.
    const fresh = opt["new-key"] !== undefined, kind = str(opt, "kind"), label = str(opt, "label");
    if (fresh && opt.address !== undefined) throw new Refused("give --address or --new-key, not both");
    if (fresh && kind !== "card") throw new Refused("--new-key makes a card pocket's own key: use it with --kind card");
    if (fresh && opt["keychain-account"] !== undefined && keychain(d).get(str(opt, "keychain-account")) !== null) throw new Refused(`the Keychain already holds a key under ${str(opt, "keychain-account")}; not replacing it (name another --keychain-account)`);
    let address = fresh ? Keypair.generate().publicKey.toBase58() : addressOpt(opt);
    if (!sdk.POCKET_KINDS.includes(kind as sdk.PocketKind)) throw new Refused(`--kind must be one of ${sdk.POCKET_KINDS.join(", ")}`);
    if (opt["max-per-refill"] === undefined || opt["per-24h"] === undefined) throw new Refused("--max-per-refill and --per-24h are both needed (SOL, or none for no limit): a pocket's limits are its owner's choice, never assumed");
    const p: sdk.Pocket = { address, kind: kind as sdk.PocketKind, label, limits: { maxPerRefill: limitOpt(opt, "max-per-refill"), per24h: limitOpt(opt, "per-24h"), minRefill: minOpt(opt) ?? 0n } };
    if (kind === "card") {
      if (opt["keychain-account"] === undefined || opt["max-per-payment"] === undefined) throw new Refused("a card pocket needs --keychain-account (where its own key is, for card-pay) and --max-per-payment (SOL per invoice, or none): its owner's choice, never assumed");
      p.card = { keychainAccount: str(opt, "keychain-account"), maxPerPayment: limitOpt(opt, "max-per-payment"), per24h: opt["card-per-24h"] === undefined ? null : limitOpt(opt, "card-per-24h"), providers: opt.providers === undefined ? null : providersOpt(opt), ...cashLimitOpts(opt), ...swapSlippageOpt(opt) };
    } else if (["keychain-account", "max-per-payment", "card-per-24h", "providers", ...CASH_LIMIT_OPTS, "max-swap-slippage-bps"].some((k) => opt[k] !== undefined)) throw new Refused("card payment and swap settings are for a card pocket only");
    editPockets(d, yes, (list) => {
      if (fresh && yes) {
        const k = Keypair.generate(), acct = p.card!.keychainAccount, kc = keychain(d);
        kc.add(acct, JSON.stringify(Array.from(k.secretKey)));
        const back = kc.get(acct);
        if (!back || !pubOf(back).equals(k.publicKey)) throw new Refused("the Keychain read-back does not match: nothing written");
        address = p.address = k.publicKey.toBase58();
        d.out(`New card pocket key made and stored in the Keychain (service jarvis, account ${acct}): ${address}`);
      }
      if (list.some((x) => x.address === address)) throw new Refused(`${address} is already listed: change its limits with pocket-set-limits`);
      d.out(`add ${pocketLine(p)}`);
      if (fresh && !yes) d.out("  --new-key: the address above is only an example; with --yes a new key is made in the Keychain and its address listed");
      if (kind === "trading") d.out("  A trading pocket: its trade limits live on chain (set by its owner); these limits cover only its SOL refills.");
      return [...list, p];
    });
  },
  async "pocket-set-limits"(d, opt, yes) {
    const address = addressOpt(opt);
    if (["max-per-refill", "per-24h", "min-refill", "max-per-payment", "card-per-24h", "providers", ...CASH_LIMIT_OPTS, "max-swap-slippage-bps"].every((k) => opt[k] === undefined)) throw new Refused("give at least one of --max-per-refill, --per-24h, --min-refill, --max-per-payment, --card-per-24h, --providers, --max-cash-per-payment, --cash-per-24h, --max-swap-slippage-bps");
    editPockets(d, yes, (list) => {
      const i = list.findIndex((x) => x.address === address);
      if (i < 0) throw new Refused(`${address} is not on the settings' pocket list: add it with pocket-add`);
      const was = list[i]!, l = was.limits;
      const now: sdk.Pocket = { ...was, limits: {
        maxPerRefill: opt["max-per-refill"] === undefined ? l.maxPerRefill : limitOpt(opt, "max-per-refill"),
        per24h: opt["per-24h"] === undefined ? l.per24h : limitOpt(opt, "per-24h"),
        minRefill: minOpt(opt) ?? l.minRefill } };
      if (["max-per-payment", "card-per-24h", "providers", ...CASH_LIMIT_OPTS, "max-swap-slippage-bps"].some((k) => opt[k] !== undefined)) {
        if (!was.card) throw new Refused("card payment and swap settings are for a card pocket only");
        now.card = { ...was.card,
          ...(opt["max-per-payment"] !== undefined ? { maxPerPayment: limitOpt(opt, "max-per-payment") } : {}),
          ...(opt["card-per-24h"] !== undefined ? { per24h: limitOpt(opt, "card-per-24h") } : {}),
          ...(opt.providers !== undefined ? { providers: providersOpt(opt) } : {}), ...cashLimitOpts(opt, was.card.cash), ...swapSlippageOpt(opt) };
      }
      d.out(`before: ${pocketLine(was)}`);
      d.out(`after:  ${pocketLine(now)}`);
      return list.map((x, j) => (j === i ? now : x));
    });
  },
  async "pocket-remove"(d, opt, yes) {
    const address = addressOpt(opt);
    editPockets(d, yes, (list) => {
      const p = list.find((x) => x.address === address);
      if (!p) throw new Refused(`${address} is not on the settings' pocket list`);
      d.out(`remove ${pocketLine(p)}`);
      return list.filter((x) => x !== p);
    });
  },
  async swap(d, opt, yes) {
    const c = await load(d);
    const sell = new PublicKey(str(opt, "sell")), buy = new PublicKey(str(opt, "buy"));
    if (sell.equals(buy)) throw new Refused("sell and buy are the same token");
    const [si, bi] = await Promise.all([mintInfo(d, sell), mintInfo(d, buy)]);
    const amountIn = toUnits(str(opt, "amount"), si.decimals), given = typeof opt["min-out"] === "string" ? opt["min-out"] : null;
    if (given === null && yes) throw new Refused("--yes needs --min-out given (raw units of the token bought): no slippage is chosen silently");
    if (given !== null && !/^\d+$/.test(given)) throw new Refused(`--min-out is raw units (a whole number), not ${given}`);
    let quoted: bigint | null = null, why = "";
    try { quoted = BigInt((await jupQuote(d, sell, buy, amountIn, 50, 30)).outAmount); } catch (e) { why = e instanceof Error ? e.message : String(e); }
    if (given === null && quoted === null) throw new Refused(`no quote from Jupiter (${why}), and no --min-out given`);
    const minOut = given !== null ? BigInt(given) : quoted! - quoted! / 100n;
    if (minOut <= 0n) throw new Refused("--min-out must be above zero (raw units of the token bought)");
    const quoteLine = quoted === null ? `no quote from Jupiter now (${why})` : `Jupiter quotes ${quoted} raw units now${given === null ? `; suggested --min-out ${minOut} (the quote less 1%), which a send needs given` : minOut > quoted ? "; --min-out is above it, so it executes only if the price moves up" : ""}`;
    const flags = (sell.equals(sdk.NATIVE_MINT) ? sdk.IN_NATIVE : 0) | (buy.equals(sdk.NATIVE_MINT) ? sdk.OUT_NATIVE : 0);
    const payload = sdk.encodeIntentV2({ flags, inMint: sell, outMint: buy, inTokenProgram: si.program, outTokenProgram: bi.program, amountIn, minOut, routers: [sdk.JUPITER] });
    await propose(d, c, sdk.KIND_INTENT, payload, [sdk.JUPITER], [`swap ${opt.amount} ${short(sell)} for at least ${minOut} raw units of ${short(buy)}, public, through Jupiter`, quoteLine, "class SWAP"], yes, opt.again !== undefined);
  },
  async cancel(d, opt, yes) {
    const c = await load(d), idx = BigInt(str(opt, "idx"));
    const p = await sdk.fetchProposal5(d.conn, sdk.proposalPda(c.config, idx));
    if (!p) throw new Refused(`no open proposal #${idx}`);
    if (!p.proposer.equals(c.agent)) throw new Refused(`proposal #${idx} was not opened by this agent`);
    if (p.lane) throw new Refused("a lane proposal (settings change) cannot be cancelled by a device");
    const ix = sdk.cancel5Ix({ config: c.config, idx, recipient: p.proposer, signer: c.agent });
    // Audit round 2, C2-03: the refund's amount (the proposal's and its buffer's lamports, read now) and its full address.
    const rent = (await Promise.all([ix.keys[1]!.pubkey, ix.keys[2]!.pubkey].map((k) => d.conn.getBalance(k)))).reduce((a, b) => a + b, 0);
    d.out(`Cancel proposal #${idx} (${p.count} approval(s) so far): ${rent} lamports of rent back to the proposer ${p.proposer.toBase58()}.`);
    const fits = await fit(c.agent, [[ix]]);
    if (!yes) { d.out("Dry run: nothing sent. Add --yes to cancel it."); return; }
    for (const s of await sendAll(d, c.agent, [[ix]], fits)) d.out(`✓ ${s}`);
  },
  async execute(d, opt, yes) {
    const c = await load(d), idx = typeof opt.idx === "string" ? BigInt(opt.idx) : c.cfg.head;
    if (idx !== c.cfg.head) throw new Refused(`only the queue head (#${c.cfg.head}) executes`);
    const p = await sdk.fetchProposal5(d.conn, sdk.proposalPda(c.config, idx));
    if (!p) throw new Refused(`no proposal #${idx} (closed or not opened): run advance`);
    if (p.epoch !== c.cfg.settingsEpoch) throw new Refused(`proposal #${idx} is stale (settings changed since): run advance`);
    if (p.kind !== sdk.KIND_EXEC && p.kind !== sdk.KIND_INTENT) throw new Refused("a settings change executes from the lane, not from this tool");
    if (p.status !== sdk.STATUS_ACTIVE) throw new Refused(`proposal #${idx} is not active`);
    const now = BigInt(d.now());
    if (p.thresholdAt === 0n) throw new Refused(`proposal #${idx} has no quorum yet (${p.count} of ${c.cfg.policy.threshold})`);
    if (now < p.thresholdAt + BigInt(p.timeLockSecs)) throw new Refused(`proposal #${idx} is time-locked until ${p.thresholdAt + BigInt(p.timeLockSecs)}`);
    if (now > p.validUntil) throw new Refused(`proposal #${idx} has expired: run advance`);
    const payload = await sdk.fetchPayload(d.conn, p.buffer);
    // Audit round 1, C1-01b: what is said below is read from these bytes, so they must be the ones the members approved.
    if (!createHash("sha256").update(payload).digest().equals(Buffer.from(p.payloadHash))) throw new Refused(`proposal #${idx}: the payload read is not the one approved (hash mismatch): nothing sent`);
    let txs: TransactionInstruction[][];
    let poolOp: number | undefined;
    if (p.kind === sdk.KIND_INTENT) txs = await swapExec(d, c, idx, p.proposer, payload, yes);
    else {
      const view = sdk.decodeExecPayload5(payload);
      const poolProg = d.settings.pool?.program;
      const poolOps = new Set(view.ixs.filter((x) => {
        const pid = x.programId.toBase58();
        return pid === poolProg || pid === poolProgramEnv() || Object.values(POOL_PROGRAM_ID).includes(pid);
      }).map((x) => x.data[0]).filter((op): op is number => op !== undefined));
      poolOp = poolOps.size === 1 ? [...poolOps][0] : undefined;
      // Round 5 (reviewer S3-F1): a step only the governance vault may run (an Upgrade, a move of the vault program's key, the
      // pointer) is refused by the program (84) when the pointer no longer names this vault, and the proposal then stays at
      // the head. Say so before anything is sent; a pointer that cannot be read refuses too (fail closed).
      if (view.ixs.some(governanceOnly)) {
        let g: sdk.Governance | null;
        try { g = await sdk.readGovernance(d.conn); } catch { throw new Refused(`proposal #${idx} needs the governance vault and the governance pointer could not be read: nothing sent. Try again.`); }
        if (!sdk.isGovernanceConfig(g, c.config)) throw new Refused(staleGovernanceText(idx));
      }
      // Round 6 (reviewer S3-L2): a stale pool op 67 at the head is refused by the pool (151) and stays at the head, and
      // runs again after a hand-back. Check the pool Config's governance before sending, as for governanceOnly.
      for (const ix of view.ixs) {
        if (!isPool67Step(ix, c.cfg.vault)) continue;
        let a: Awaited<ReturnType<typeof d.conn.getAccountInfo>>;
        try { a = await d.conn.getAccountInfo(poolConfigPda(ix.programId)); } catch { throw new Refused(`proposal #${idx} hands over pool governance and the pool's Config could not be read: nothing sent. Try again.`); }
        if (!a || !a.owner.equals(ix.programId)) throw new Refused(staleGovernanceText(idx));
        let govKey: string;
        try { govKey = decodePauseState(new Uint8Array(a.data)).governance; } catch { throw new Refused(staleGovernanceText(idx)); }
        if (govKey !== c.cfg.vault.toBase58()) throw new Refused(staleGovernanceText(idx));
      }
      const fill = view.fills.length ? await proof(d, c, view, yes) : undefined;
      // Audit round 1, X-2: a hand-over of a program's upgrade key commits the new authority as a signer, and the
      // program wants that signature on the execute itself. Only that key can send it.
      const handover = view.keys.some((k) => k.isSigner && !k.pubkey.equals(c.cfg.vault));
      let ix = sdk.executeExec5Ix({ config: c.config, vault: c.cfg.vault, idx, recipient: p.proposer, keys: view.keys, fill });
      if (handover) {
        const h = sdk.hatchOutExecuteIx({ config: c.config, vault: c.cfg.vault, idx, recipient: p.proposer, keys: view.keys });
        if (fill || !h.target.equals(c.agent)) throw new Refused(`the new authority ${h.target.toBase58()} signs this execute: run it with that key (this agent's key is ${c.agent.toBase58()})`);
        ix = h.ix;
      }
      txs = [[ix]];
      d.out(`Execute #${idx}: ${view.ixs.length} instruction(s), ${view.keys.length} accounts${fill ? ", a private spend (its proof made now)" : ""}, rent back to ${short(p.proposer)}.`);
      // Audit round 1, C1-01b: the outflow cap and every step, before anything is sent.
      // reviewer C-L2 (V7 r4): the same reader options as approve (pool program, trading pocket), so the same words
      const lone = sdk.loneUpgrade(view.ixs), said = sdk.describeExecSteps(view, c.cfg.vault, await describeOpts(d, view.ixs, c.cfg.vault));
      for (const [a, amount] of view.declaration) {
        const asset = new PublicKey(a), name = asset.equals(sdk.NATIVE_MINT) ? "SOL (lamports)" : a;
        d.out(`  • declared outflow ${!sdk.unbounded(asset, amount) ? `${amount} of ${name}` : asset.equals(sdk.NATIVE_MINT) ? sdk.loneUpgradeWords(lone) : sdk.unboundedWords(asset, name, lone)}`);
      }
      if (!view.declaration.size) d.out("  • declares no outflow: nothing may leave the vault");
      for (const s of said.steps) d.out(`  • ${s}`);
      { const br = badReceiver(said.steps); if (br) throw new Refused(`${br.slice(br.indexOf("| ✗") + 2)}: nothing sent`); }
      const pre = await upgradeBuffers(d, said.upgrades, c.cfg.vault, (why) => { throw new Refused(`${why}: nothing sent`); }, c.agent);
      // S-0433-1: the ExtendProgram goes first, alone, and the execute in a later run (a later slot: the loader refuses
      // an upgrade in the slot of the last extend). This agent pays its rent.
      if (pre.length) {
        for (const ix of pre) d.out(`  • first: ExtendProgram of ${new DataView(ix.data.buffer, ix.data.byteOffset).getUint32(4, true).toLocaleString("en-US")} bytes on ${ix.keys[1]!.pubkey.toBase58()}, sent by this agent (permissionless; it pays the rent)`);
        const pf = await fit(c.agent, pre.map((ix) => [ix]));
        if (!yes) { d.out(`Dry run (${fitText(pf)}): nothing sent. With --yes the ExtendProgram is sent now and the execute is left for the next run (a later block).`); return; }
        for (const s of await sendAll(d, c.agent, pre.map((ix) => [ix]), pf)) d.out(`✓ ${s}`);
        d.out(`ExtendProgram sent. Run execute again (a later block) to execute #${idx}.`);
        return;
      }
      if (said.unread) d.out(`  ⚠ ${said.unread} step(s) this tool cannot read: read them on the vault page before sending`);
      if (handover) d.out("  • this agent's key becomes that program's upgrade authority and signs this execute");
    }
    const fits = await fit(c.agent, txs);
    if (!yes) { d.out(`Dry run (${fitText(fits)}): nothing sent. Add --yes to execute it.`); return; }
    try { for (const s of await sendAll(d, c.agent, txs, fits)) d.out(`✓ ${s}`); }
    catch (e) { if (poolOp !== undefined) throw new Refused(`${e instanceof Error ? e.message : String(e)}${programError(e, poolOp)}`); throw e; }
  },
  async advance(d, _opt, yes) {
    const c = await load(d), n = c.cfg.lastNonce + 1n - c.cfg.head;
    if (n <= 0n) throw new Refused("the head is already past the last proposal");
    const ix = sdk.advance5Ix({ config: c.config, head: c.cfg.head, count: Number(n > 20n ? 20n : n) });
    d.out(`Advance the head from #${c.cfg.head} past resolved proposals (${ix.keys.length - 1} witness(es)).`);
    const fits = await fit(c.agent, [[ix]]);
    if (!yes) { d.out("Dry run: nothing sent. Add --yes to send it."); return; }
    for (const s of await sendAll(d, c.agent, [[ix]], fits)) d.out(`✓ ${s}`);
  },
  async governance(d, opt) {
    const g = await sdk.readGovernance(d.conn), me = new PublicKey(d.settings.config), mine = (c: PublicKey) => (c.equals(me) ? " (this vault)" : "");
    d.out(`governance pointer ${sdk.GOV_POINTER}`);
    if (!g) d.out("No governance vault: the pointer does not exist yet (governance-init makes it, once). Nothing may upgrade a program through a vault.");
    else {
      d.out(`governance vault ${g.vault} (settings ${g.config})${mine(g.config)}`);
    }
    const pool = poolOpt(opt);
    if (pool) {
      const a = await d.conn.getAccountInfo(poolConfigPda(pool));
      if (!a || !a.owner.equals(pool)) d.out(`pool ${pool}: no Config account`);
      else {
        const poolGov = decodePauseState(new Uint8Array(a.data)).governance;
        const myVault = sdk.vaultPda(me).toBase58();
        d.out(`pool ${pool}: governance vault ${poolGov}${poolGov === myVault ? " (this vault)" : " (not this vault: its changes are proposed from that vault)"}`);
        // V7 r5 (reviewer M-1): every pending pool change (value cap raise, Float withdrawal, ...) with the time left
        const f = await d.conn.getAccountInfo(poolFloatPda(pool)) as { data: Uint8Array; owner: PublicKey; lamports?: number } | null;
        const floatOk = f && f.owner.equals(pool) ? f : null;
        const pAcc = await d.conn.getAccountInfo(sdk.poolAccountPda(pool)) as { data: Uint8Array; owner: PublicKey; lamports?: number } | null;
        const poolOk = pAcc && pAcc.owner.equals(pool) ? pAcc : null;
        const floatRent = floatOk ? await d.conn.getMinimumBalanceForRentExemption(64).catch(() => null) : null;
        const poolRent = poolOk ? await d.conn.getMinimumBalanceForRentExemption(104).catch(() => null) : null;
        const lines = pendingLines(readGovSchedules(new Uint8Array(a.data), floatOk ? new Uint8Array(floatOk.data) : null, {
          floatLamports: floatOk?.lamports,
          floatRent,
          pool: poolOk ? new Uint8Array(poolOk.data) : null,
          poolLamports: poolOk?.lamports,
          poolRent,
        }), d.now());
        d.out(lines.length ? `pool ${pool}: pending changes: ${lines.join("; ")}` : `pool ${pool}: no pending change`);
      }
    }
  },
  // V7 r5 (reviewer L-3): a program upgrade by proposal, with the vault page's checks (apps/web/lib/v5-loader.ts upgradeBody5)
  async "upgrade-propose"(d, opt, yes) {
    const c = await load(d), vault = c.cfg.vault, program = new PublicKey(str(opt, "program")), buffer = new PublicKey(str(opt, "buffer"));
    const spill = typeof opt.spill === "string" ? new PublicKey(opt.spill) : c.agent;
    // the vault program refuses an Upgrade whose spill is the vault (payload.rs loader_shape): said before anything else
    if (spill.equals(vault)) throw new Refused(`the spill account cannot be the vault itself (${vault}): the vault program refuses that upgrade. Name a wallet (default: this agent's key) with --spill`);
    const g = await sdk.readGovernance(d.conn);
    if (!g || !g.vault.equals(vault)) throw new Refused(`only this network's governance vault may upgrade a program; the governance pointer names ${g ? g.vault.toBase58() : "no vault yet"}, not this vault ${vault.toBase58()}`);
    const b = await d.conn.getAccountInfo(buffer);
    if (!b || !b.owner.equals(sdk.LOADER_UPGRADEABLE)) throw new Refused(`there is no loader buffer at ${buffer.toBase58()}`);
    const st = sdk.decodeLoaderAccount(new Uint8Array(b.data));
    if (st.kind !== "buffer") throw new Refused(`${buffer.toBase58()} is not a loader buffer`);
    if (!st.authority?.equals(vault)) throw new Refused(`the buffer's authority is ${st.authority?.toBase58() ?? "nobody"}: hand it to the vault first (solana program set-buffer-authority ${buffer.toBase58()} --new-buffer-authority ${vault.toBase58()})`);
    const pdKey = sdk.programDataPda(program);
    const [progAcc, pd] = await Promise.all([d.conn.getAccountInfo(program), d.conn.getAccountInfo(pdKey)]);
    const progSt = progAcc && progAcc.owner.equals(sdk.LOADER_UPGRADEABLE) ? sdk.decodeLoaderAccount(new Uint8Array(progAcc.data)) : null;
    if (progSt?.kind !== "program" || !progSt.programData.equals(pdKey)) throw new Refused(`${program.toBase58()} is not an upgradeable program (missing or mismatched Program account)`);
    const ps = pd && pd.owner.equals(sdk.LOADER_UPGRADEABLE) ? sdk.decodeLoaderAccount(new Uint8Array(pd.data)) : null;
    if (ps?.kind !== "programdata") throw new Refused(`${program.toBase58()} is not an upgradeable program (no program data account)`);
    if (!ps.authority?.equals(vault)) throw new Refused(`program ${program.toBase58()}'s upgrade authority is ${ps.authority?.toBase58() ?? "nobody (frozen)"}, not this vault: the upgrade would fail at execute`);
    const h = sdk.bufferHashes(new Uint8Array(b.data));
    const { payload } = sdk.vaultUpgradePayload5({ programData: sdk.programDataPda(program), program, buffer, spill, vault, bufferHash: h.full });
    await propose(d, c, sdk.KIND_EXEC, payload, [sdk.LOADER_UPGRADEABLE], [`upgrade program ${program.toBase58()} from buffer ${buffer.toBase58()} (its bytes hash to ${Buffer.from(h.full).toString("hex")}; the buffer's rent goes to ${spill.toBase58()})`], yes, again(opt));
  },
  // owner 2026-12-21 (agent parity for the treasury steps): a program's upgrade key from this vault to another live
  // layout-5 vault (loader tag 4: waits only this vault's lock), out to a signing wallet (tag 7: at least 24 h after
  // quorum), and that hand-out's execute, as the vault page's Programs panel does them.
  async "move-key"(d, opt, yes) {
    const c = await load(d), vault = c.cfg.vault, program = new PublicKey(str(opt, "program")), next = new PublicKey(str(opt, "config"));
    if (next.equals(c.config)) throw new Refused("the new settings are this vault's own (HandoverToSelf, 85)");
    if (program.equals(sdk.PROGRAM_ID)) throw new Refused("the vault program's own key moves only by governance-handover --step vault-key (the governance vault, in the handover's order)");
    const now = await upgradeKeyOf(d, program);
    if (!now?.equals(vault)) throw new Refused(`program ${program}'s upgrade key is with ${now ?? "nobody (or unreadable)"}, not this vault: nothing to move`);
    // govPropose reads the receiving settings (sdk.receiverWords) and refuses anything but a live layout-5 vault
    await govPropose(d, c, [sdk.moveUpgradeKeyIx({ program, vault, newConfig: next })], poolOpt(opt), [sdk.LOADER_UPGRADEABLE], yes, again(opt));
    d.out("  It waits only this vault's own time lock. The receiving vault can hand it back the same way (move-key from there).");
  },
  async "hatch-out-propose"(d, opt, yes) {
    const c = await load(d), vault = c.cfg.vault, program = new PublicKey(str(opt, "program"));
    const wallet = typeof opt.wallet === "string" ? new PublicKey(opt.wallet) : c.agent;
    if (wallet.equals(vault)) throw new Refused("the hatch wallet is the vault itself");
    if (program.equals(sdk.PROGRAM_ID)) {
      const g = await sdk.readGovernance(d.conn);
      if (!sdk.isGovernanceConfig(g, c.config)) throw new Refused("only this network's governance vault may hand out the vault program's own upgrade key");
    }
    const now = await upgradeKeyOf(d, program);
    if (!now?.equals(vault)) throw new Refused(`program ${program}'s upgrade key is with ${now ?? "nobody (or unreadable)"}, not this vault: nothing to hand out`);
    const h = sdk.hatchOutPayload5({ programData: sdk.programDataPda(program), vault, target: wallet, timeLockSecs: c.cfg.policy.timeLockSecs });
    d.out(`Hatch out: program ${program}'s upgrade key to the wallet ${wallet}${wallet.equals(c.agent) ? " (this agent's key)" : ""}, which signs the execute. It waits at least 24 h after the last approval needed (${h.waitSummary}); members can veto during the wait. Proposals run in order: while it waits, no later proposal of this vault can execute, so propose an upgrade first.`);
    await propose(d, c, sdk.KIND_EXEC, h.payload, [sdk.LOADER_UPGRADEABLE], [`hatch out: program ${program}'s upgrade authority to the wallet ${wallet} (SetAuthorityChecked; the wallet signs the execute)`], yes, again(opt));
  },
  async "hatch-out-execute"(d, opt, yes) {
    // the vault page's checks (use-v4-vault executeHatchOut5): the head is exactly one SetAuthorityChecked by this
    // vault, of this program, to this wallet; then the ordinary execute, which this agent's key signs as the new authority
    const c = await load(d), vault = c.cfg.vault, program = new PublicKey(str(opt, "program"));
    const wallet = typeof opt.wallet === "string" ? new PublicKey(opt.wallet) : c.agent, idx = typeof opt.idx === "string" ? BigInt(opt.idx) : c.cfg.head;
    if (!wallet.equals(c.agent)) throw new Refused(`the hatch wallet ${wallet} signs this execute, and it is not this agent's key (${c.agent}): connect that wallet on the vault page (Programs, "Execute with the hatch wallet")`);
    const p = await sdk.fetchProposal5(d.conn, sdk.proposalPda(c.config, idx));
    if (!p) throw new Refused(`no proposal #${idx} (closed or not opened)`);
    const bytes = await sdk.fetchPayload(d.conn, p.buffer);
    if (!createHash("sha256").update(bytes).digest().equals(Buffer.from(p.payloadHash))) throw new Refused(`#${idx}: its payload buffer does not match the approved proposal: nothing sent`);
    const ev = sdk.decodeExecPayload5(bytes), ix0 = ev.ixs[0];
    if (ev.ixs.length !== 1 || !ix0 || !ix0.programId.equals(sdk.LOADER_UPGRADEABLE) || !sdk.eqBytes(new Uint8Array(ix0.data), Uint8Array.of(7, 0, 0, 0)) || ix0.keys.length !== 3
      || ev.keys.length !== 4 || !ix0.keys[1]!.pubkey.equals(vault) || ev.fills.length || ev.annex.length || ev.limits.size || ev.declaration.size || ev.upgradeTable.length)
      throw new Refused(`#${idx} is not a hatch-out (one SetAuthorityChecked by the vault)`);
    if (!ix0.keys[0]!.pubkey.equals(sdk.programDataPda(program))) throw new Refused(`#${idx} hands over another program than ${program}: check the proposal number`);
    if (!ix0.keys[2]!.pubkey.equals(wallet)) throw new Refused(`#${idx} hands the program to ${ix0.keys[2]!.pubkey}, not the wallet ${wallet}`);
    if (!(await upgradeKeyOf(d, program))?.equals(vault)) throw new Refused(`program ${program}'s upgrade key is not with this vault now: nothing to hand out`);
    await COMMANDS.execute!(d, { idx: String(idx) }, yes);
  },
  async "governance-handover"(d, opt, yes) {
    // B4b-L1 (V7 r4b): the pointer is read only for the steps it governs (vault-key, pointer, the guide); op 67's
    // authority is the pool's Config, so pool-governance and pool-key go without it.
    const c = await load(d), pool = poolOpt(opt), next = new PublicKey(str(opt, "config")), vault = c.cfg.vault;
    if (next.equals(c.config)) throw new Refused("the new settings are this vault's own (HandoverToSelf, 85)");
    let nextAcc: Awaited<ReturnType<typeof d.conn.getAccountInfo>>;
    try { nextAcc = await d.conn.getAccountInfo(next); }
    catch { throw new Refused(`could not read the receiving vault's settings ${next} from the RPC: nothing sent. Check the RPC connection and try again.`); }
    let nextCfg: sdk.Config5View;
    try {
      if (!nextAcc || !nextAcc.owner.equals(sdk.PROGRAM_ID)) throw new Error("bad");
      nextCfg = sdk.decodeConfig5(new Uint8Array(nextAcc.data));
    } catch { throw new Refused(`${next} is not the settings of a live layout-5 vault: make the new vault first, like any vault`); }
    const to = sdk.vaultPda(next), step = typeof opt.step === "string" ? opt.step : null;
    const holder = async (program: PublicKey) => {
      try { const a = await d.conn.getAccountInfo(sdk.programDataPda(program)); const s = a ? sdk.decodeLoaderAccount(new Uint8Array(a.data)) : null; return s?.kind === "programdata" ? s.authority : null; } catch { return null; }
    };
    const poolGov = async (p: PublicKey) => { const a = await d.conn.getAccountInfo(poolConfigPda(p)); return a && a.owner.equals(p) ? new PublicKey(decodePauseState(new Uint8Array(a.data)).governance) : null; };
    const who = (k: PublicKey | null) => (!k ? "nobody (or unreadable)" : k.equals(vault) ? "this vault" : k.equals(to) ? "the new vault" : String(k));
    const recvWarnings = await sdk.receiverHandoverWarnings(d.conn, next, nextCfg, pool);
    if (!step) {
      const g = await sdk.readGovernance(d.conn);
      d.out(`Handover from vault ${vault} to vault ${to} (settings ${next}): one proposal per item, in this order:`);
      sdk.HANDOVER_ORDER.forEach((o, i) => d.out(`  ${i + 1}. ${o.step}: ${o.why}`));
      d.out(`Now: the pointer names ${g ? who(g.vault) : "nothing (no pointer yet)"}; the vault program's key: ${who(await holder(sdk.PROGRAM_ID))}`);
      if (pool) d.out(`  the pool's governance: ${who(await poolGov(pool))}; the pool's key: ${who(await holder(pool))}`);
      else d.out("  Pass --pool <pool program> to see the pool's governance and key.");
      // Round 5 (reviewer S3-F2): a proposal finalized before the one-step rule (86, vault program bf4e0b3) may carry two
      // handover steps, and execute still runs both: cancel each before the handover.
      for (const l of await multiHandover(d, c, vault)) d.out(l);
      // Round 6 (reviewer S3-L1): open handover steps in the receiving vault can run as soon as the item arrives.
      for (const l of recvWarnings) d.out(`  ${l}`);
      // Round 7 (reviewer S3-R7-2): show the receiving vault's policy and closed-mode readiness on the guide command too.
      d.out(`  ${sdk.receiverWords(next, to, { owner: nextAcc!.owner, data: new Uint8Array(nextAcc!.data) }, pool).words}`);
      // Round 5 (reviewer S3-F3): the assets come first, as the numbered order says.
      d.out("Assets first, with send --to the new vault; then propose one item at a time with --step pool-governance | pool-key | vault-key | pointer, in that order. The key store asks a person at the desktop for each handover step, unless the vault owner gave this agent a full seat. Nothing sent.");
      return;
    }
    for (const l of recvWarnings) d.out(`  ${l}`);
    const needPool = () => { if (!pool) throw new Refused(`--pool <pool program> is required for --step ${step}`); return pool; };
    const needGov = async () => { const g = await govOf(d); if (!g.vault.equals(vault)) throw new Refused(`this vault is not the governance vault (${g.vault}): only it can move the ${step === "pointer" ? "pointer" : "vault program's key"}`); };
    let ix: TransactionInstruction, programs: PublicKey[] = [];
    if (step === "pool-governance") {
      const p = needPool(), now = await poolGov(p);
      if (!now?.equals(vault)) throw new Refused(`the pool's governance is ${who(now)}, not this vault: only it can hand the pool's governance on`);
      ix = governanceHandoverIx(p, vault, next); programs = [p];
    } else if (step === "pool-key" || step === "vault-key") {
      const program = step === "pool-key" ? needPool() : sdk.PROGRAM_ID;
      if (step === "vault-key") await needGov();
      const now = await holder(program);
      if (!now?.equals(vault)) throw new Refused(`the upgrade key of ${program} is with ${who(now)}, not this vault`);
      ix = sdk.moveUpgradeKeyIx({ program, vault, newConfig: next });
    } else if (step === "pointer") {
      await needGov();
      // The guide's order (DESIGN-HANDOVER-SIMPLE.md): the vault program's key first, or it stays with a vault that
      // may no longer move it (P11) until the new vault points governance back. H-F5 (V7 r4b): ready only when the key
      // is confirmed with the new vault (a failed read, nobody or a third key: not ready).
      const vk = await holder(sdk.PROGRAM_ID);
      if (vk?.equals(vault)) throw new Refused("the vault program's upgrade key is still with this vault: move it first (--step vault-key); after the pointer moves, this vault can no longer move it");
      if (!vk?.equals(to)) throw new Refused(`the vault program's upgrade key is with ${who(vk)}, not confirmed with the new vault ${to}: not ready for the pointer (move the key there first, --step vault-key)`);
      ix = sdk.setGovernanceIx({ vault, newConfig: next });
    } else throw new Refused(`--step must be pool-governance, pool-key, vault-key or pointer (not ${step})`);
    await govPropose(d, c, [ix], pool, programs, yes, opt.again !== undefined);
    d.out(`  Assets go by an ordinary send --to ${to}.`);
  },
  async "governance-init"(d, opt, yes) {
    const config = new PublicKey(str(opt, "config")), payer = new PublicKey(d.settings.proposer);
    if (await sdk.readGovernance(d.conn)) throw new Refused("the governance pointer exists already: InitGovernance runs once; a new governance vault comes by a handover (governance-handover)");
    const pd = await d.conn.getAccountInfo(sdk.programDataPda(sdk.PROGRAM_ID));
    let authority: PublicKey | null = null;
    try { const s = pd ? sdk.decodeLoaderAccount(new Uint8Array(pd.data)) : null; authority = s?.kind === "programdata" ? s.authority : null; } catch { /* below */ }
    if (!authority) throw new Refused("the vault program's ProgramData could not be read, or the program has no upgrade authority");
    const ca = await d.conn.getAccountInfo(config);
    if (!ca || !ca.owner.equals(sdk.PROGRAM_ID) || ca.data[0] !== sdk.TYPE_CONFIG || (ca.data[1] !== 4 && ca.data[1] !== 5)) throw new Refused(`${config} is not the settings of a vault of the vault program (layout 4 or 5)`);
    d.out(`InitGovernance: the pointer ${sdk.GOV_POINTER} will name vault ${sdk.vaultPda(config)} (settings ${config}) as governance. Signed and paid by the upgrade authority ${authority}.`);
    if (!authority.equals(payer)) throw new Refused(`this CLI's key is ${payer}, not the upgrade authority ${authority}: only that key can send it`);
    const ix = sdk.initGovernanceIx({ authority, config }), fits = await fit(payer, [[ix]]);
    if (!yes) { d.out("Dry run: nothing sent. Add --yes to send it."); return; }
    for (const s of await sendAll(d, payer, [[ix]], fits)) d.out(`✓ ${s}`);
  },
  approve: (d, opt, yes) => vote(d, opt, yes, "approve"),
  veto: (d, opt, yes) => vote(d, opt, yes, "veto"),
};

// ---- the real deps: only built when the file runs as a program ----
export const macKeychain: Keychain = {
  get(account) { try { return execFileSync("security", ["find-generic-password", "-s", "jarvis", "-a", account, "-w"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch { return null; } },
  // The secret goes in on stdin (`security -i`), never in argv, where any process could read it from the process list.
  add(account, secret) {
    if (!/^[\w.@:-]+$/.test(account) || !/^[\w\[\],:+/=-]+$/.test(secret)) throw new Error("keychain: unexpected characters in the account or secret");
    execFileSync("security", ["-i"], { input: `add-generic-password -s jarvis -a "${account}" -w "${secret}"\n`, stdio: ["pipe", "ignore", "ignore"] });
  },
};
/** The reader options from the settings (V7 r4, reviewer C-L2: one place, for approve and execute alike): with a trading
 *  pocket program, its owner steps in words (⚠ on what widens the key); with a pool program, its Config and fee wallets
 *  as read now, so pause, resume, fee wallet and handover (op 67) steps read in the card's words. */
async function describeOpts(d: CliDeps, ixs: TransactionInstruction[], vault: PublicKey): Promise<NonNullable<Parameters<typeof sdk.describeExecSteps>[2]>> {
  const tpo = d.settings.tradePocket?.program ? await tpReadOpts(d, tpConf(d), ixs) : undefined;
  let poolProgram: PublicKey | null = null;
  if (d.settings.pool?.program) { try { poolProgram = new PublicKey(d.settings.pool.program); } catch { throw new Refused("pool.program is not an address"); } }
  const pool = await sdk.poolGovReadContext(ixs, poolProgram, (k) => d.conn.getAccountInfo(k, "finalized"), (n) => d.conn.getMinimumBalanceForRentExemption(n));
  // V7 r4b (reviewer H-F3): the receiving vault of each handover step, read now (as the site's card)
  const receivers = await sdk.readReceivers(ixs, vault, poolProgram, { getAccountInfo: (k) => d.conn.getAccountInfo(k, "finalized") });
  // V7 r6 (reviewer S3-L1): warn on approve when a governance-only step is proposed by a vault the pointer does not name.
  let isGovernance: boolean | undefined;
  if (ixs.some(governanceOnly)) {
    try { const g = await sdk.readGovernance(d.conn); if (g) isGovernance = sdk.isGovernanceConfig(g, new PublicKey(d.settings.config)); } catch { /* leave undefined */ }
  }
  return { ...(tpo ? { tradePocket: tpo } : {}), pool, poolProgram, receivers, ...(isGovernance !== undefined ? { isGovernance } : {}) };
}
/** A handover step whose receiving vault is missing, not a live vault or not read (receiverLine ✗). */
const badReceiver = (steps: string[]) => steps.find((s) => s.includes("| ✗"));

/** A priority fee as the site sets one (apps/web/lib/pq-tx.ts priorityFeeLamports; audit r4, reviewers client L): the
 * 75th percentile of recent fees on the accounts written, total between 10,000 and 500,000 lamports at `units`, in
 * micro-lamports per compute unit. None where the connection cannot tell (a local validator, a test). */
export async function cuPrice(conn: Partial<Pick<Connection, "getRecentPrioritizationFees">>, ixs: TransactionInstruction[], units = sdk.CU_FLOOR): Promise<number> {
  if (!conn.getRecentPrioritizationFees) return 0;
  const floor = Math.ceil(10_000 * 1e6 / units), cap = Math.floor(500_000 * 1e6 / units);
  try {
    const writable = [...new Map(ixs.flatMap((ix) => ix.keys.filter((k) => k.isWritable).map((k) => [k.pubkey.toBase58(), k.pubkey] as const))).values()].slice(0, 128);
    const fees = (await conn.getRecentPrioritizationFees({ lockedWritableAccounts: writable })).map((f) => f.prioritizationFee).sort((a, b) => a - b);
    const p75 = fees.length ? fees[Math.floor(0.75 * (fees.length - 1))]! : 0;
    return Math.min(cap, Math.max(floor, p75));
  } catch { return floor; }
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/** Base58 (a transaction signature), without a dependency for it. */
export function base58(b: Uint8Array): string {
  let n = 0n;
  for (const x of b) n = n * 256n + BigInt(x);
  let s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const x of b) { if (x !== 0) break; s = "1" + s; }
  return s;
}

/** V7 r4: a legacy transaction's compute limit from a simulation of it at MAX_CU (sdk cu.ts: +10%, at least CU_FLOOR,
 *  at most MAX_CU; refused in plain words above MAX_CU). CU_FLOOR where the connection cannot simulate (a test). A
 *  legacy transaction never carries a one-time signature (those need v1), so simulating it publishes nothing. */
export async function legacyCu(conn: Partial<Pick<Connection, "simulateTransaction">>, payer: PublicKey, ixs: TransactionInstruction[]): Promise<number> {
  if (!conn.simulateTransaction) return sdk.CU_FLOOR;
  const msg = new Transaction({ feePayer: payer, blockhash: "11111111111111111111111111111111", lastValidBlockHeight: 0 })
    .add(ComputeBudgetProgram.setComputeUnitLimit({ units: sdk.MAX_CU }), ...ixs).compileMessage();
  let r: { err: unknown; unitsConsumed?: number | null };
  try { r = (await conn.simulateTransaction(new VersionedTransaction(msg), { sigVerify: false, replaceRecentBlockhash: true, commitment: "confirmed" })).value; }
  catch { return sdk.CU_FLOOR; }
  return sdk.cuFromSimulation(r);
}

/** Legacy transactions one after another, each confirmed. A transaction that landed and FAILED (confirmTransaction
 *  resolves with value.err) throws, so the CLI and MCP report the failure and a multi-transaction upload stops there
 *  (audit r2, reviewer M3). */
export async function sendLegacy(conn: Pick<Connection, "getLatestBlockhash" | "sendRawTransaction" | "confirmTransaction" | "getSignatureStatuses"> & Partial<Pick<Connection, "getRecentPrioritizationFees" | "simulateTransaction">>, kp: Keypair, txs: TransactionInstruction[][], pollMs = 800): Promise<string[]> {
  const sigs: string[] = [];
  for (const ixs of txs) {
    const { blockhash, lastValidBlockHeight } = await conn.getLatestBlockhash("confirmed");
    // From a simulation (legacyCu, V7 r4): the 200,000 default refuses an execute with a swap route, the old fixed
    // 1,200,000 a pool upgrade by governance.
    const units = await legacyCu(conn, kp.publicKey, ixs), price = await cuPrice(conn, ixs, units);
    const tx = new Transaction({ feePayer: kp.publicKey, blockhash, lastValidBlockHeight })
      .add(ComputeBudgetProgram.setComputeUnitLimit({ units }), ...(price > 0 ? [ComputeBudgetProgram.setComputeUnitPrice({ microLamports: price })] : []), ...ixs);
    tx.sign(kp);
    const landed = sigs.length ? ` (after ${sigs.length} that landed: ${sigs.join(", ")})` : "";
    // The signature from the signed transaction (audit r5, reviewers L): a send that throws after broadcast is
    // read like a confirmation that throws. A refusal by the node itself (its simulation failed) was not broadcast.
    const sig = base58(tx.signature!);
    let r;
    try {
      // the signature it computed, never one an RPC answers with (audit r6, reviewer SDK L)
      const got = await conn.sendRawTransaction(tx.serialize());
      if (got !== sig) throw new Error(`the RPC answered with signature ${got}, not this transaction's`);
      r = await conn.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, "confirmed");
    } catch (e) {
      // It may still have landed (audit r4, reviewer client L; the site's afterSendError): read it, history included, once
      // more a poll later, before anything is said, so a late Propose5 or payment is not sent again. A refusal is
      // believed only when the chain does not have the signature either (audit r7, reviewer client M).
      // Read twice a poll apart, both answered (audit r8, reviewer SDK PoC, reviewers): undefined = the read failed.
      const read = async () => { try { return (await conn.getSignatureStatuses([sig], { searchTransactionHistory: true })).value[0] ?? null; } catch { return undefined; } };
      const refused = refusedByNode(e);
      let st = await read();
      if (!st) { await new Promise((res) => setTimeout(res, pollMs)); const again = await read(); st = again ? again : again === null && st === null ? null : undefined; }
      if (refused && st === null) { if (landed && e instanceof Error) e.message += landed; throw e; }
      if (st?.err) throw Object.assign(new Error(`transaction ${sig} failed on chain: ${JSON.stringify(st.err)}${landed}`), { sig, failedOnChain: true });
      if (st && (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized")) { sigs.push(sig); continue; }
      // with its signature, so callers know it may have gone out (audit r10, all reviewers)
      throw Object.assign(new Error(`${e instanceof Error ? e.message : String(e)} — check ${sig} in an explorer before retrying${landed}`), { sig });
    }
    if (r.value.err) throw Object.assign(new Error(`transaction ${sig} failed on chain: ${JSON.stringify(r.value.err)}${landed}`), { sig, failedOnChain: true });
    sigs.push(sig);
  }
  return sigs;
}

/** The most queue indexes the duplicate check reads (audit r10). */
export const DUP_SCAN_MAX = 4096n;

function keychainKey(account: string, conn: Connection, rpc: string): AgentKey {
  // Read only under --yes (runCli asks for the key after every check has passed), as jarvis-proposer.ts does.
  const raw = macKeychain.get(account);
  if (raw === null) throw new Error(`no key in the Keychain (service jarvis, account ${account}): run keygen`);
  const kp = sdk.keypairFromSecretJson(raw, `the Keychain key ${account}`);
  return {
    publicKey: kp.publicKey,
    send: (txs) => sendLegacy(conn, kp, txs),
    async sendV1(ixs) {
      // v1 (4,096 B) through the site's sender; loaded only here, so the rest of the CLI does not need @solana/kit.
      // V7 r4: the compute limit from a simulation (pq-tx cuFor), or the floor for a one-time signature (never simulated).
      const { sendV1WithKeypair } = await import("../../../apps/web/lib/pq-tx.ts");
      return sendV1WithKeypair(rpc, kp.secretKey, ixs);
    },
  };
}

/** The settings file named by PQ_VAULT_AGENT_SETTINGS, and the real deps on it (no network until a command reads). */
export function loadSettings(): AgentSettings {
  const path = process.env.PQ_VAULT_AGENT_SETTINGS;
  if (!path) throw new Error("set PQ_VAULT_AGENT_SETTINGS to the agent's settings file (role, config, proposer, cluster, rpc)");
  const settings = JSON.parse(readFileSync(path, "utf8")) as AgentSettings;
  if (!settings.rpc) throw new Error("the settings file names no rpc");
  return settings;
}
// The site's modules are loaded by a computed path, so the SDK's typecheck does not walk into the web app; the alias
// hook lets node resolve their "@/..." imports. lib/pq-vault-v4 reads the cluster from PQ_V4_NET when it loads.
const siteModule = async (rel: string) => {
  await import(new URL("../../../apps/web/scripts/alias-hook.mjs", import.meta.url).href);
  return import(new URL(`../../../apps/web/${rel}`, import.meta.url).href);
};
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
export function realDeps(settings: AgentSettings, out: (line: string) => void): CliDeps {
  const conn = new Connection(settings.rpc!, "confirmed"), rpc = settings.rpc!;
  process.env.PQ_V4_NET = settings.cluster;
  return {
    conn, settings, out, now: () => Math.floor(Date.now() / 1000), tty: process.stdin.isTTY === true && process.stdout.isTTY === true, keychain: macKeychain, settingsPath: process.env.PQ_VAULT_AGENT_SETTINGS,
    async seatChain(o) {
      // As vault-keyd's restore command: the chain's key in the Keychain (service redacted-pq-keyd), handed over on stdin.
      const { restore } = await keydModule("restore.ts"), { keychainKey: chainKey, newChainKey, dropChainKey } = await keydModule("daemon.ts");
      // Its own Keychain item, made once the directory checks pass (audit r4, reviewer SDK M1 and L1), dropped again if the
      // restore fails after it was made (audit r6, reviewer SDK L, reviewers client L).
      return (await restore({ dir: o.dir, config: o.config, seat: o.seat, keys: 256, shared: false, newKey: () => newChainKey(o.config, o.seat), keySource: (acc: string) => chainKey(acc), dropKey: dropChainKey })).link0;
    },
    key: async () => { if (!settings.keychainAccount) throw new Error("the settings file names no keychainAccount"); return keychainKey(settings.keychainAccount, conn, rpc); },
    async jup(path, init) {
      const { jupFetch } = await import(new URL("../../../apps/web/lib/jup-server.ts", import.meta.url).href); // api.jup.ag, Keychain JUPITER_API_KEY
      const r: Response = await jupFetch(path, { ...init, signal: AbortSignal.timeout(15_000) });
      const j = await r.json().catch(() => ({ error: `Jupiter answered ${r.status}` }));
      if (!r.ok || j.error) throw new Error(`Jupiter: ${String(j.error ?? r.status).slice(0, 300)}`);
      return j;
    },
    async site() {
      const [pos, lim] = await Promise.all([siteModule("lib/v4-positions.ts"), siteModule("lib/v4-limits.ts")]);
      return {
        readPositions: (v) => pos.readPositions(rpc, v),
        collectIxs: (v, p) => pos.positionIxs(rpc, v, p, { kind: "collect" }, 100),
        lpLines: (v, ixs, opens) => pos.lpLines(rpc, v, ixs, opens),
        simulateGain: (v, ixs) => pos.simulateGain(rpc, v, ixs),
        spendLimits: (v, ixs) => lim.spendLimits(rpc, v, ixs, null),
        async execBody(v, ixs, payer) {
          const p5 = await siteModule("lib/v5-propose.ts");
          return p5.execBody5(v, ixs, null, (x: TransactionInstruction[], open: unknown) => lim.spendLimits(rpc, v, x, open, payer), (b: number) => conn.getMinimumBalanceForRentExemption(b));
        },
        async stepWords(v, ixs, pool) { return (await siteModule("lib/v4-approve-gate.ts")).stepWordsPlain(v, ixs, pool); },
      };
    },
    async rings(_vault) {
      throw new Error("Private SOL uses the pool at /pool. This site does not open another private balance.");
    },
  };
}


// ---- hot pockets: the settings file's list, each pocket with its owner's limits ----
/** The settings' pockets, read fresh from the settings file when its path is known (else the settings in memory).
 *  The old list of plain addresses, or anything malformed, is refused. */
function settingsPockets(d: CliDeps): sdk.Pocket[] {
  let raw = d.settings.pockets;
  if (d.settingsPath) {
    try { raw = (JSON.parse(readFileSync(d.settingsPath, "utf8")) as { pockets?: unknown }).pockets; }
    catch (e) { throw new Refused(`the settings file ${d.settingsPath} could not be read (${(e as Error).message}): nothing done`); }
  }
  try { return sdk.parsePockets(raw); } catch (e) { throw new Refused(`${(e as Error).message}; nothing done`); }
}
/** pocket-refill's lock, also held by every settings edit: two edits cannot lose one another's change (each reads,
 *  changes and renames the whole file), and an edit cannot land in the middle of a refill that read the list. */
const pocketLock = (d: CliDeps) => d.refillLock ?? join(tmpdir(), `vault-pocket-refill-${d.settings.config}.lock`);
/** Change the settings file's pocket list: a dry run prints only; --yes takes the pocket lock (as pocket-refill: cleared
 *  only when its process on this machine has ended), then reads, changes and writes the whole file atomically (a new
 *  file made with mode 0600 in the same folder, synced, then renamed over it), keeping every other setting. */
export const POCKET_EDIT_REFUSED = "one refill or settings edit at a time; the settings file was not changed (nothing written)";
function editPockets(d: CliDeps, yes: boolean, f: (list: sdk.Pocket[]) => sdk.Pocket[]) {
  const release = yes ? takeRefillLock(pocketLock(d), Date.now(), POCKET_EDIT_REFUSED) : () => {};
  try { editPocketsLocked(d, yes, f); } finally { release(); }
}
function editPocketsLocked(d: CliDeps, yes: boolean, f: (list: sdk.Pocket[]) => sdk.Pocket[]) {
  const path = d.settingsPath;
  if (!path) throw new Refused("the settings file's path is not known (PQ_VAULT_AGENT_SETTINGS): nothing written");
  let raw: Record<string, unknown>;
  try { raw = JSON.parse(readFileSync(path, "utf8")); } catch (e) { throw new Refused(`the settings file ${path} could not be read (${(e as Error).message}): nothing written`); }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Refused(`the settings file ${path} is not a JSON object: nothing written`);
  let list: sdk.Pocket[];
  try { list = sdk.parsePockets(raw.pockets); } catch (e) { throw new Refused(`${(e as Error).message}; nothing written`); }
  const next = f(list).map(sdk.pocketJson);
  try { sdk.parsePockets(next); } catch (e) { throw new Refused(`${(e as Error).message}; nothing written`); }
  if (!yes) { d.out("Dry run: the settings file is unchanged. Add --yes to write it."); return; }
  const tmp = `${realpathSync(path)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`, fd = openSync(tmp, "wx", 0o600);
  try {
    fchmodSync(fd, 0o600);
    writeSync(fd, JSON.stringify({ ...raw, pockets: next }, null, 2) + "\n");
    fsyncSync(fd);
  } catch (e) { closeSync(fd); unlinkSync(tmp); throw e; }
  closeSync(fd);
  // r28 I-4: a settings file that is a symlink is written where it points, not replaced by a plain file
  try { renameSync(tmp, realpathSync(path)); } catch (e) { unlinkSync(tmp); throw e; }
  d.settings.pockets = next;
  d.out(`✓ wrote ${path} (${next.length} pocket(s))`);
}
const providersOpt = (opt: Record<string, string | true>) => {
  try { return sdk.parseProviderArgs(str(opt, "providers")); }
  catch (e) { throw new Refused((e as Error).message); }
};
const addressOpt = (opt: Record<string, string | true>) => {
  const a = str(opt, "address");
  try { return new PublicKey(a).toBase58(); } catch { throw new Refused(`--address: ${a} is not an address`); }
};
/** A limit option: SOL, or "none" for no limit. */
function parseSwapSlippage(value: string, flag: string): number {
  const bps = Number(value);
  if (!/^\d+$/.test(value) || !sdk.cardSlippageOK(bps)) throw new Refused(`--${flag} must be a nonnegative whole number in basis points`);
  return bps;
}
function swapSlippageOpt(opt: Record<string, string | true>) {
  if (opt["max-swap-slippage-bps"] === undefined) return {};
  return { maxSwapSlippageBps: parseSwapSlippage(str(opt, "max-swap-slippage-bps"), "max-swap-slippage-bps") };
}
const CASH_LIMIT_OPTS = ["max-cash-per-payment", "cash-per-24h"] as const;
function cashLimitOpts(opt: Record<string, string | true>, previous?: sdk.CardSettings["cash"]): { cash?: sdk.CardSettings["cash"] } {
  if (CASH_LIMIT_OPTS.every((k) => opt[k] === undefined)) return {};
  if (!previous && CASH_LIMIT_OPTS.some((k) => opt[k] === undefined)) throw new Refused("set both --max-cash-per-payment and --cash-per-24h (amounts in CASH, or none)");
  const value = (k: string, old: bigint | null) => opt[k] === undefined ? old : opt[k] === "none" ? null : toUnits(str(opt, k), sdk.CASH_DECIMALS);
  return { cash: { maxPerPayment: value("max-cash-per-payment", previous?.maxPerPayment ?? null), per24h: value("cash-per-24h", previous?.per24h ?? null) } };
}
const limitOpt = (opt: Record<string, string | true>, k: string) => { const v = str(opt, k); return v === "none" ? null : toUnits(v, 9); };
const minOpt = (opt: Record<string, string | true>) => {
  if (opt["min-refill"] === undefined) return undefined;
  const v = str(opt, "min-refill");
  return /^0+(\.0+)?$/.test(v) ? 0n : toUnits(v, 9);
};
const limitText = (v: bigint | null, what: string) => (v === null ? `no ${what} limit` : `${sol(v)} SOL ${what}`);
const pocketLine = (p: sdk.Pocket) => `${p.label} (${p.kind}) ${p.address}: ${limitText(p.limits.maxPerRefill, "per refill")}, ${limitText(p.limits.per24h, "per 24 h")}, minimum refill ${sol(p.limits.minRefill)} SOL${p.card ? `; card payments ${limitText(p.card.maxPerPayment, "per payment")}, ${limitText(p.card.per24h, "per 24 h")}, ${p.card.providers ? `only to ${p.card.providers.map(sdk.providerArg).join(", ")}` : "to any address"}, key in Keychain account ${p.card.keychainAccount}; card-swap MCP slippage limit ${p.card.maxSwapSlippageBps ?? sdk.CARD_SWAP_DEFAULT_BPS} bps${p.card.cash ? `; CASH limits ${p.card.cash.maxPerPayment === null ? "none" : formatCash(p.card.cash.maxPerPayment)} per payment, ${p.card.cash.per24h === null ? "none" : formatCash(p.card.cash.per24h)} per 24 h` : ""}` : ""}` +
  (p.card?.providers === null && (p.card.per24h === null || p.card.cash?.per24h === null) ? `\n${sdk.CARD_NO_DAILY_LIMIT_WARNING}` : "");

async function pocketRefill(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), pocket = new PublicKey(str(opt, "pocket")), H24 = sdk.POCKET_WINDOW_SECS / 3600;
    // The pocket list, from the settings file (read fresh): nothing off it is refilled, and the history read covers all of it.
    const list = settingsPockets(d);
    if (!list.length) throw new Refused(`the settings file lists no "pockets" (each hot pocket with its owner's limits; add one with pocket-add): nothing proposed`);
    const pockets = list.map((x) => new PublicKey(x.address));
    if (pockets.some((k) => k.equals(c.cfg.vault))) throw new Refused("the settings' pocket list holds the vault itself");
    const entry = list.find((x) => x.address === pocket.toBase58());
    if (!entry) throw new Refused(`${pocket.toBase58()} is not on the settings' pocket list: nothing proposed`);
    const L = entry.limits, key = entry.address;
    const h = d.history ?? (d.settings.rpc ? sdk.rpcHistory(d.settings.rpc) : null);
    if (!h) throw new Refused("this setup cannot read the vault's history, so the 24 h budget cannot be counted: nothing proposed");
    // A pocket is a plain wallet: an account owned by any program but System is refused.
    const acc = await d.conn.getAccountInfo(pocket);
    if (acc && !acc.owner.equals(sdk.SYSTEM_PROGRAM)) throw new Refused(`${pocket.toBase58()} is owned by ${acc.owner.toBase58()}, not a plain wallet`);
    // Chain time, not this machine's clock (which must agree within 60 s): the window and open-refill expiry use it.
    const now = await sdk.chainNow(h, d.now()), balance = BigInt(await d.conn.getBalance(pocket));
    // Open refills first, then the history: a refill that executes between the two reads is counted twice, never zero times.
    const trading = list.filter((x) => x.kind === "trading").map((x) => new PublicKey(x.address));
    const tpProg = d.settings.tradePocket?.program ? new PublicKey(d.settings.tradePocket.program) : null;
    const pend = await sdk.pendingByPocket(d.conn, c.config, c.cfg, pockets, now, trading, tpProg ? sdk.tradePocketKnownStep(tpProg, c.cfg.vault) : undefined);
    const hist = await sdk.pocketPaymentsInWindow(h, c.cfg.vault, pockets, now, sdk.POCKET_WINDOW_SECS, undefined, undefined, trading);
    // Per pocket (owner 2026-12-11): only this pocket's own payments and open refills count against its 24 h limit.
    const paidHere = hist.byPocket.get(key) ?? 0n, pending = pend.get(key) ?? 0n, used = paidHere + pending;
    const want = typeof opt.amount === "string" ? toUnits(opt.amount, 9) : undefined;
    const per = typeof opt["expected-per-day"] === "string" ? toUnits(opt["expected-per-day"], 9) : null;
    // This pocket spent at least what it was paid in the window less what it holds now (it held 0 or more before), over
    // the time since the first of those payments: a lower bound, so a fresh refill never trips it.
    const mine = hist.payments.filter((x) => x.to === key), paid = mine.reduce((a, x) => a + x.lamports, 0n);
    const first = mine.length ? Math.min(...mine.map((x) => x.time)) : now, spent = paid > balance ? paid - balance : 0n;
    const drain = per !== null && now > first ? { spent, overSecs: now - first, expectedPerDay: per } : undefined;
    d.out(`Pocket ${entry.label} (${entry.kind}) ${key}: ${sol(balance)} SOL`);
    if (entry.kind === "trading") d.out("A trading pocket: its trade limits live on chain (set by its owner); this tool refills it with SOL only.");
    d.out(`Limits for this pocket (its owner's setting in the settings file; this tool's, off-chain): ${limitText(L.maxPerRefill, "per refill")}, ${L.per24h === null ? "no 24 h limit" : `${sol(L.per24h)} SOL in any rolling ${H24} h of chain time`}, minimum refill ${sol(L.minRefill)} SOL. Paid to this pocket in the last ${H24} h (read from chain, chain time ${now}): ${sol(paidHere)} SOL in ${mine.length} payment(s); open in the queue to it: ${sol(pending)} SOL; left ${L.per24h === null ? "no 24 h limit" : `${sol(used >= L.per24h ? 0n : L.per24h - used)} SOL`} (history read across all ${pockets.length} pocket(s) on the settings' list)`);
    d.out("These limits are this tool's only: the vault program does not enforce them, and any threshold of members can approve a larger payment by hand. The payment goes to whatever address it names: check the pocket address.");
    let plan: sdk.RefillPlan;
    try { plan = sdk.refillPlan({ balance, used, limits: L, drain, want }); }
    catch (e) { throw new Refused(`${(e as Error).message}${/name the amount/.test((e as Error).message) ? " (--amount <SOL>)" : ""}: nothing proposed`); }
    if (plan.alerts.includes("budget80")) d.out(`  ⚠ ALERT: the pocket's ${H24} h budget is ${plan.amount ? "80% or more used after this refill" : "80% or more used"}`);
    if (plan.alerts.includes("drain")) throw new Refused(`ALERT: the pocket spent at least ${sol(spent)} SOL in ${now - first} s (paid ${sol(paid)} in the window, holds ${sol(balance)}), ahead of the expected ${sol(per!)} SOL a day: not proposed; a person should look at the pocket first`);
    if (plan.amount === 0n) { d.out(`No refill: ${plan.remaining === 0n ? `the pocket's ${H24} h budget is used` : `the refill would be below the minimum of ${sol(L.minRefill)} SOL`}.`); return; }
    const { payload } = sdk.pocketRefillPayload(c.cfg.vault, pocket, plan.amount, { balance, used, limits: L });
    const pol = c.cfg.policy;
    await propose(d, c, sdk.KIND_EXEC, payload, [sdk.SYSTEM_PROGRAM], [`refill pocket ${entry.label} ${key} with ${sol(plan.amount)} SOL (${plan.amount} lamports)`,
      `class PAYMENT: declared outflow ${plan.amount} of SOL; the vault's usual approvals (${pol.threshold} of ${c.cfg.memberCount}, at least ${pol.humanFloor} human)`,
      `public tag beside it: "${sdk.pocketTagText(entry.kind, pocket)}" (the kind only, never the name), so the vault's site shows this pocket on every device`], yes, opt.again !== undefined, sdk.pocketTagIx(entry.kind, pocket));
}

// ---- debit card pocket: card-pay ----
const cardJobsDir = (d: CliDeps) => d.settings.cardJobsDir ?? join(homedir(), ".pq-vault", "card-jobs");
/** The one record of an invoice: a job file, mode 0600, in a folder of mode 0700. */
function writeCardJob(d: CliDeps, job: Record<string, unknown>, path?: string): string {
  const dir = cardJobsDir(d);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path ?? join(dir, `${new Date().toISOString().replace(/[:.]/g, "-")}-${randomBytes(4).toString("hex")}.json`);
  const tmp = `${file}.${randomBytes(4).toString("hex")}.tmp`, fd = openSync(tmp, "wx", 0o600);
  try { fchmodSync(fd, 0o600); writeSync(fd, JSON.stringify(job, null, 2) + "\n"); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(tmp, file);
  return file;
}
/** Every job file (the local send ledger), by name; null for one that cannot be read. */
function cardJobs(d: CliDeps): [string, sdk.CardJob | null][] {
  const dir = cardJobsDir(d);
  let names: string[];
  try { names = readdirSync(dir).filter((f) => f.endsWith(".json")); } catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") return []; throw e; }
  return names.map((f) => { try { const j = JSON.parse(readFileSync(join(dir, f), "utf8")) as unknown; return [f, j && typeof j === "object" && !Array.isArray(j) ? j as sdk.CardJob : null]; } catch { return [f, null]; } });
}
const PRINTABLE_ID = /^[\w.:-]+$/;
function cardPocket(d: CliDeps, opt: Record<string, string | true>) {
  let pocket: PublicKey;
  try { pocket = new PublicKey(str(opt, "pocket")); } catch { throw new Refused("--pocket is not an address"); }
  const entry = settingsPockets(d).find((x) => x.address === pocket.toBase58());
  if (!entry) throw new Refused(`${pocket.toBase58()} is not on the settings' pocket list: nothing paid`);
  if (entry.kind !== "card" || !entry.card) throw new Refused(`${entry.label} is a ${entry.kind} pocket, not a card pocket: nothing paid`);
  return { pocket, entry, card: entry.card };
}
function cardDestination(opt: Record<string, string | true>, flag: string) {
  try { return new PublicKey(str(opt, flag)); } catch { throw new Refused(`--${flag} is not an address`); }
}
async function externalCashAccount(d: CliDeps, address: PublicKey) {
  const direct = await d.conn.getAccountInfo(address);
  const token = sdk.cashAccount(direct);
  if (token) return { address, owner: token.owner, account: direct };
  // A wallet address can name its existing CASH ATA. A supplied token account must itself hold CASH.
  if (!direct || direct.owner.equals(sdk.SYSTEM_PROGRAM)) {
    const ata = sdk.cashAta(address), account = await d.conn.getAccountInfo(ata);
    if (sdk.cashAccount(account)?.owner.equals(address)) return { address: ata, owner: address, account };
  }
  throw new Refused("the destination must be an initialized Token-2022 CASH account or a wallet with one");
}
function cardReader(d: CliDeps) {
  const h = d.history ?? (d.settings.rpc ? sdk.rpcHistory(d.settings.rpc) : null);
  if (!h) throw new Refused("this setup cannot read chain history, so neither chain time nor the pocket's past payments can be checked: nothing paid");
  return h;
}
function cardPocketJobs(ledger: [string, sdk.CardJob | null][], pocket: PublicKey) {
  const unreadable = ledger.filter(([, j]) => !j).map(([f]) => f);
  if (unreadable.length) throw new Refused(`job file(s) ${unreadable.join(", ")} cannot be read: what this pocket spent cannot be counted. Nothing paid`);
  return ledger.map(([, j]) => j!).filter((j) => j.pocket === pocket.toBase58());
}
function cardLock(d: CliDeps, name: string, what: string, yes: boolean) {
  if (!yes) return () => {};
  mkdirP(cardJobsDir(d));
  const path = join(cardJobsDir(d), `${name}.lock`);
  try { return takeRefillLock(path); } catch (e) {
    if (!(e instanceof Refused)) throw e;
    throw new Refused(`another card-pay ${what} is running or a card swap holds the lock (${path}): nothing paid`);
  }
}
function cardPending(jobs: sdk.CardJob[], pocket: PublicKey, transfers: sdk.CardTransfer[], now: number, seen: Set<string>, cash: boolean) {
  const candidates = jobs.filter((j) => (j.token === "cash") === cash);
  const unseen = sdk.unseenJobs(candidates, pocket.toBase58(), transfers, now, sdk.POCKET_WINDOW_SECS, 300, seen);
  // Reconcile swaps against CASH history by signature only. A same-size payment to the same provider may be unrelated.
  const other = jobs.filter((j) => cash ? j.token === "swap" && j.cashDelivered !== undefined : j.token === "cash");
  unseen.push(...sdk.unseenJobs(other, pocket.toBase58(), [], now, sdk.POCKET_WINDOW_SECS, 300, seen));
  return { count: unseen.length, amount: unseen.reduce((a, j) => a + (cash ? BigInt(j.cashDelivered ?? j.lamports) : j.solCost === undefined
    ? BigInt(j.lamports) + sdk.CARD_FEE_RESERVE : BigInt(j.solCost)), 0n) };
}
const cardUnits = (amount: bigint, cash: boolean) => cash ? `${formatCash(amount)} CASH` : `${sol(amount)} SOL`;
function showCardPending(d: CliDeps, pending: { count: number; amount: bigint }, cash: boolean, ledgerOnly: boolean) {
  if (pending.count) d.out(ledgerOnly ? `  ${pending.count} payment(s) in the job files in the last 24 h: ${cardUnits(pending.amount, cash)}`
    : `  ⚠ ${pending.count} earlier payment(s) from this pocket (${cardUnits(pending.amount, cash)}) are not on chain yet and may still land: counted as spent`);
}
const showLedgerOnly = (d: CliDeps) => d.out("  ⚠ --ledger-only: the pocket's spending and past payments are counted from this machine's job files only, not from chain");
async function readCardHistory(d: CliDeps, h: sdk.HistoryReader, pocket: PublicKey, now: number, cash: boolean, verb: string) {
  const seen = new Set<string>(), source = sdk.cashAta(pocket);
  const cashBalance = async (minSlot: number) => {
    const account = d.conn.getAccountInfoAndContext
      ? (await d.conn.getAccountInfoAndContext(source, { commitment: "confirmed", minContextSlot: minSlot })).value
      : await d.conn.getAccountInfo(source);
    if (!account) return 0n;
    const parsed = sdk.cashAccount(account);
    if (!parsed?.owner.equals(pocket)) throw new Refused("the pocket's CASH account could not be read");
    return parsed.amount;
  };
  try {
    const hist = await sdk.cardHistory(h, pocket, now, undefined, undefined, undefined, { seen, ...(cash ? { cashBalance } : {}) });
    return { ...hist, seen };
  } catch (e) {
    throw new Refused(`${(e as Error).message}: nothing ${verb}${d.viaMcp ? "" : " (a person may count from this machine's job files instead with --ledger-only)"}`);
  }
}
const emptyCardHistory = () => ({ spent: 0n, transfers: [], seen: new Set<string>() });
async function cardKey(d: CliDeps, account: string, pocket: PublicKey) {
  const key = await (d.pocketKey ?? macPocketKey(d))(account);
  if (!key.publicKey.equals(pocket)) throw new Refused(`the Keychain key under ${account} is ${key.publicKey.toBase58()}, not this pocket: nothing paid`);
  return key;
}
async function sendCardJob(d: CliDeps, job: Record<string, unknown>, send: () => Promise<string>, verb: string) {
  const file = writeCardJob(d, { ...job, status: "sending" });
  let sig: string;
  try { sig = await send(); }
  catch (e) {
    const { sig: signature, notSent } = (e ?? {}) as { sig?: string; notSent?: boolean };
    if (notSent && !signature) {
      writeCardJob(d, { ...job, status: "not-sent" }, file);
      throw new Refused(`${(e as Error).message}: nothing ${verb} (job file ${file})`);
    }
    writeCardJob(d, { ...job, status: "unknown", ...(signature ? { signature } : {}) }, file);
    throw new Refused(`${(e as Error).message}: check the pocket's last transaction before ${verb === "paid" ? "paying" : "swapping"} again (job file ${file})`);
  }
  if (!sig) {
    writeCardJob(d, { ...job, status: "unknown" }, file);
    throw new Refused(`the sender did not return a signature: check the pocket's last transaction (job file ${file})`);
  }
  writeCardJob(d, { ...job, status: "paid", signature: sig }, file);
  d.out(`  ✓ ${verb} ${sig} (job file ${file})`);
}
async function cardPay(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
  const { pocket, entry, card } = cardPocket(d, opt);
  const standing = opt.destination !== undefined;
  if (standing && ["invoice", "expires", "invoice-id", "again"].some((flag) => opt[flag] !== undefined))
    throw new Refused("--destination uses a saved Phantom Cash address. Use --invoice for an expiring invoice.");
  const recipient = cardDestination(opt, standing ? "destination" : "invoice");
  const providerMatches = card.providers?.filter((p) => sdk.providerAddress(p) === recipient.toBase58());
  const phantomCash = providerMatches?.some((p) => typeof p !== "string");
  if (standing && !phantomCash) throw new Refused("--destination must be a saved phantom-cash provider");
  const token = opt.token === undefined ? "sol" : str(opt, "token");
  if (phantomCash && token !== "cash") throw new Refused("this saved Phantom Cash destination only accepts CASH. Use --token cash.");
  if (token !== "sol" && token !== "cash") throw new Refused("--token must be sol or cash");
  const cash = token === "cash", limits = cash ? card.cash : card;
  if (!limits) throw new Refused("this pocket's owner must set both CASH limits before using CASH");
  let expiresAt: number | null = null;
  if (!standing) {
    try { expiresAt = sdk.parseExpiry(str(opt, "expires")); } catch (e) { throw new Refused((e as Error).message); }
  }
  const amount = toUnits(str(opt, "amount"), cash ? sdk.CASH_DECIMALS : 9), again = opt.again === true, ledgerOnly = opt["ledger-only"] === true;
  const invoiceId = opt["invoice-id"] === undefined ? null : str(opt, "invoice-id");
  if (invoiceId !== null && (invoiceId.length > 128 || !PRINTABLE_ID.test(invoiceId))) throw new Refused("--invoice-id is 1 to 128 letters, digits or . _ : - (the provider's invoice number)");
  if (ledgerOnly && d.viaMcp) throw new Refused("--ledger-only is for a person on the command line"); // r29 N-4
  if (providerMatches?.length === 0) throw new Refused(`invoice address ${short(recipient)} is not on ${entry.label}'s provider list: nothing paid`);
  if (card.providers === null && limits.per24h === null) d.out(sdk.CARD_NO_DAILY_LIMIT_WARNING);
  const h = cardReader(d);
  const external = standing ? await externalCashAccount(d, recipient) : null;
  const invoice = external?.address ?? recipient;
  const releaseInvoice = cardLock(d, `invoice-${invoice.toBase58()}`, standing ? "to this destination" : "to this invoice address", yes);
  let release = () => {};
  try { release = cardLock(d, pocket.toBase58(), "from this pocket", yes); } catch (e) { releaseInvoice(); throw e; }
  try {
    const localStart = d.now();
    const now = await (async () => { try { return await sdk.chainNow(h, localStart); } catch (e) { throw new Refused(`${(e as Error).message}: nothing paid`); } })(); // r28 L-7
    // r29 N-2: an invoice is its address, amount and expiry (and the provider's invoice id when given): a fixed
    // provider deposit address can take a new top-up; the same invoice again is refused.
    const key = expiresAt === null ? null : { invoice: invoice.toBase58(), lamports: amount, expiresAt, invoiceId, token } as const;
    const ledger = cardJobs(d);
    const prior = key ? ledger.filter(([, j]) => sdk.sameInvoice(j, key)).map(([f]) => f) : [];
    if (prior.length && !again) throw new Refused(`a job file already names this invoice (${prior.join(", ")}): it was paid or tried. Check it; a person may pay again with --again on the command line. Nothing paid`);
    const jobs = cardPocketJobs(ledger, pocket);
    const source = sdk.cashAta(pocket);
    const read = async (inCash: boolean) => ledgerOnly ? emptyCardHistory() : readCardHistory(d, h, pocket, now, inCash, "paid");
    if (ledgerOnly) showLedgerOnly(d);
    const hist = await read(cash);
    const units = (a: bigint) => cardUnits(a, cash);
    const paid = key ? sdk.chainPaid(hist.transfers, key) : [];
    if (paid.length && !again) throw new Refused(`the pocket already paid ${units(amount)} to this invoice address on chain within the invoice's lifetime (${paid.join(", ")}): nothing paid (a person may pay again with --again)`);
    const pending = cardPending(jobs, pocket, hist.transfers, now, hist.seen, cash);
    showCardPending(d, pending, cash, ledgerOnly);
    const spent = hist.spent + pending.amount;
    const [balance, rent, acc, cashSource, mint] = await Promise.all([d.conn.getBalance(pocket), d.conn.getMinimumBalanceForRentExemption(0),
      external?.account ?? d.conn.getAccountInfo(invoice), cash ? d.conn.getAccountInfo(source) : null, cash ? d.conn.getAccountInfo(sdk.CASH_MINT) : null]);
    const common = { pocket, invoice, amount, expiresAt, now, balance: BigInt(balance), maxPerPayment: limits.maxPerPayment, rentExemptMin: BigInt(rent) };
    const problems = cash ? sdk.cardCashPayProblems({ ...common, source: cashSource, destination: acc, per24h: limits.per24h, spent })
      : sdk.cardPayProblems({ ...common, expiresAt: expiresAt!, invoiceOwner: acc ? acc.owner : null });
    if (cash && !sdk.cashMintSupported(mint)) problems.push("the CASH mint account could not be verified");
    if (card.per24h !== null) {
      const solHist = cash ? await read(false) : hist;
      const solSpent = cash ? solHist.spent + cardPending(jobs, pocket, solHist.transfers, now, solHist.seen, false).amount : spent;
      if (solSpent + (cash ? 0n : amount) + sdk.CARD_FEE_RESERVE > card.per24h) problems.push(`the pocket spent ${sol(solSpent)} SOL in the last 24 h of chain time; with ${sol(cash ? 0n : amount)} more and up to ${sol(sdk.CARD_FEE_RESERVE)} SOL for its fee that passes its ${sol(card.per24h)} SOL card limit (its owner's setting)`);
    }
    const destinationText = expiresAt === null ? `saved Phantom Cash destination ${short(recipient)}` : `invoice ${short(invoice)} (${expiresAt - now} s left, chain time)`;
    d.out(`Card pocket ${entry.label} ${short(pocket)}: pay ${units(amount)} to ${destinationText}; per payment ${limits.maxPerPayment === null ? "no limit" : units(limits.maxPerPayment)}; spent in 24 h ${units(spent)} of ${limits.per24h === null ? "no limit" : units(limits.per24h)}.`);
    if (problems.length) { for (const x of problems) d.out(`  ✗ ${x}`); throw new Refused("nothing paid"); }
    if (!yes) { d.out("  ✓ checks pass. Dry run: nothing paid, nothing written. Add --yes to pay."); return; }
    const pk_ = await cardKey(d, card.keychainAccount, pocket);
    if (cash && expiresAt !== null && expiresAt - now - Math.max(0, d.now() - localStart) < sdk.CARD_MIN_LEFT_SECS) throw new Refused("the CASH invoice has under 2 minutes left");
    const job = { pocket: pocket.toBase58(), invoice: invoice.toBase58(), lamports: amount.toString(), expiresAt, invoiceId, startedAt: now, token,
      ...(cash ? { solCost: sdk.CARD_FEE_RESERVE.toString() } : {}) };
    const ix = cash ? sdk.cardCashPayIx(pocket, invoice, amount) : sdk.cardPayIx(pocket, invoice, amount);
    await sendCardJob(d, job, async () => {
      const [sig] = await pk_.send([[ix]]);
      return sig ?? "";
    }, "paid");
  } finally { release(); releaseInvoice(); }
}
const formatCash = (amount: bigint) => `${amount / 1_000_000n}.${(amount % 1_000_000n).toString().padStart(sdk.CASH_DECIMALS, "0")}`;
async function cardSwap(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
  const { pocket, entry, card } = cardPocket(d, opt);
  const ledgerOnly = opt["ledger-only"] === true;
  if (ledgerOnly && d.viaMcp) throw new Refused("--ledger-only is for a person on the command line");
  const recipient = opt.destination === undefined ? null : cardDestination(opt, "destination");
  if (recipient && card.providers && !card.providers.some((p) => sdk.providerAddress(p) === recipient.toBase58()))
    throw new Refused(`destination ${short(recipient)} is not on ${entry.label}'s provider list: nothing swapped`);
  if (recipient && !card.cash) throw new Refused("this pocket's owner must set both CASH limits before using CASH");
  if (card.providers === null && card.per24h === null && (!recipient || card.cash?.per24h == null)) d.out(sdk.CARD_NO_DAILY_LIMIT_WARNING);
  const amount = toUnits(str(opt, "sol"), 9);
  if (amount >= 1n << 64n) throw new Refused("the SOL amount is too large");
  const minCash = opt["min-cash"] === undefined ? undefined : toUnits(str(opt, "min-cash"), sdk.CASH_DECIMALS);
  if (minCash !== undefined && minCash >= 1n << 64n) throw new Refused("the minimum CASH amount is too large");
  const ownerSlippage = card.maxSwapSlippageBps ?? sdk.CARD_SWAP_DEFAULT_BPS;
  const maxSlippageBps = opt["max-slippage-bps"] === undefined ? ownerSlippage : parseSwapSlippage(str(opt, "max-slippage-bps"), "max-slippage-bps");
  if (d.viaMcp && maxSlippageBps > ownerSlippage) throw new Refused("the requested slippage is above the owner's card-swap limit");
  if (!d.jup) throw new Refused("no Jupiter access in this setup");
  const h = cardReader(d), release = cardLock(d, pocket.toBase58(), "from this pocket", yes);
  try {
    const now = await sdk.chainNow(h, d.now()), jobs = cardPocketJobs(cardJobs(d), pocket);
    const external = recipient ? await externalCashAccount(d, recipient) : null;
    const destination = sdk.cashAta(pocket), limits = external ? card.cash : undefined;
    if (ledgerOnly) showLedgerOnly(d);
    const [hist, cashHist, rent, splRent, cashRent, mint, account] = await Promise.all([
      ledgerOnly ? d.conn.getBalance(pocket).then((balance) => ({ ...emptyCardHistory(), balance: BigInt(balance) }))
        : readCardHistory(d, h, pocket, now, false, "swapped"),
      external && limits?.per24h != null && !ledgerOnly ? readCardHistory(d, h, pocket, now, true, "swapped") : emptyCardHistory(),
      d.conn.getMinimumBalanceForRentExemption(0), d.conn.getMinimumBalanceForRentExemption(165),
      d.conn.getMinimumBalanceForRentExemption(sdk.CASH_ATA_RENT_BYTES), d.conn.getAccountInfo(sdk.CASH_MINT), d.conn.getAccountInfo(destination),
    ]);
    if (!sdk.cashMintSupported(mint)) throw new Refused("the CASH mint account could not be verified");
    if (account && !sdk.cashAccount(account)?.owner.equals(pocket)) throw new Refused("the pocket's CASH account could not be verified");
    const destinationRent = account ? 0n : BigInt(cashRent);
    const pending = cardPending(jobs, pocket, hist.transfers, now, hist.seen, false);
    showCardPending(d, pending, false, ledgerOnly);
    const cashPending = limits?.per24h != null ? cardPending(jobs, pocket, cashHist.transfers, now, cashHist.seen, true) : null;
    if (cashPending) showCardPending(d, cashPending, true, ledgerOnly);
    // Ledger-only history includes confirmed local jobs. Reserve only unresolved jobs from the live balance.
    const reserved = ledgerOnly ? cardPending(jobs.filter((j) => j.status !== "paid"), pocket, [], now, hist.seen, false).amount : pending.amount;
    const local = { pocket, amount, balance: hist.balance - reserved, rentExemptMin: BigInt(rent), legacyAtaRent: BigInt(splRent),
      ...(external ? { destination: external.address, destinationOwner: external.owner } : {}), destinationRent,
      maxPerPayment: card.maxPerPayment, per24h: card.per24h, spent: hist.spent + pending.amount };
    const problems = sdk.cardSwapLocalProblems(local);
    const cashLimits = limits && { ...limits, spent: cashHist.spent + (cashPending?.amount ?? 0n) };
    if (cashLimits) problems.push(...sdk.cardCashLimitProblems(minCash ?? 1n, cashLimits.maxPerPayment, cashLimits.per24h, cashLimits.spent));
    if (problems.length) { for (const p of problems) d.out(`  ✗ ${p}`); throw new Refused("nothing swapped"); }
    const signer = Keypair.generate(), quoteStartedAt = d.now();
    const quoteSlippageBps = Math.min(maxSlippageBps, sdk.CARD_SWAP_MAX_QUOTE_BPS);
    const q = new URLSearchParams({ inputMint: sdk.NATIVE_MINT.toBase58(), outputMint: sdk.CASH_MINT.toBase58(),
      amount: amount.toString(), slippageBps: String(quoteSlippageBps), swapMode: "ExactIn", instructionVersion: "V1",
      dexes: "Meteora DLMM,Whirlpool,BisonFi", restrictIntermediateTokens: "true" });
    const quote = await d.jup(`/swap/v1/quote?${q}`) as sdk.CardSwapInput["quote"];
    if (!sdk.cardSwapQuoteFeeOK(quote)) throw new Refused("the quote includes a platform fee");
    const swap = await d.jup("/swap/v1/swap-instructions", { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ quoteResponse: quote, userPublicKey: signer.publicKey.toBase58(), payer: pocket.toBase58(),
        destinationTokenAccount: destination.toBase58(), wrapAndUnwrapSol: true, useSharedAccounts: false, skipUserAccountsRpcCalls: true,
        dynamicComputeUnitLimit: false, dynamicSlippage: false }),
    }) as sdk.JupiterSwapIxs;
    const plan = sdk.planCardSwap({ ...local, cashAtaRent: BigInt(cashRent),
      swapSigner: signer.publicKey, cashLimits, minCash, maxSlippageBps: quoteSlippageBps, quoteStartedAt, now: d.now(), quote, swap });
    if (plan.problems.length) { for (const p of plan.problems) d.out(`  ✗ ${p}`); throw new Refused("nothing swapped"); }
    const tables = await Promise.all(plan.tables.map(async (key) => sdk.lookupTable(key, await d.conn.getAccountInfo(key))));
    if (!sdk.cardQuoteFresh(quoteStartedAt, d.now())) throw new Refused("the Jupiter quote expired while building the transaction");
    const oversized = () => new Refused("the Jupiter route is too large for a single transaction");
    let size: number;
    try { size = sdk.v0Size(pocket, plan.instructions, tables); }
    catch (e) { if (e instanceof RangeError) throw oversized(); throw e; }
    if (size > sdk.LEGACY_MAX) throw oversized();
    const price = formatCash(BigInt(quote.outAmount) * 1_000_000_000n / amount);
    const delivery = external ? ` Deliver exactly ${formatCash(plan.minOut)} CASH to ${external.address.toBase58()} and keep any excess in the pocket.` : "";
    d.out(`Card pocket ${entry.label} ${short(pocket)}: swap ${sol(amount)} SOL for at least ${formatCash(plan.minOut)} CASH into ${destination.toBase58()}. Quoted price ${price} CASH per SOL. Slippage ${quote.slippageBps} bps (requested maximum ${maxSlippageBps} bps).${delivery}`);
    if (!yes) {
      d.out(`  ✓ checks pass. Dry run: nothing swapped or written. ${d.viaMcp ? "Set send = true to swap." : "Add --yes to swap."}`);
      return;
    }
    const key = await cardKey(d, card.keychainAccount, pocket), send = key.sendCardSwap;
    if (!send) throw new Refused("the pocket's signer cannot send a card swap");
    const job = { pocket: pocket.toBase58(), invoice: sdk.ataAddress(signer.publicKey, sdk.NATIVE_MINT, sdk.TOKEN_PROGRAM).toBase58(),
      lamports: amount.toString(), solCost: sdk.cardSwapCost(amount, destinationRent).toString(), token: "swap", startedAt: now,
      ...(external ? { cashDelivered: plan.minOut.toString() } : {}) };
    await sendCardJob(d, job, () => send({ instructions: plan.instructions, tables, signer, quoteStartedAt }), "swapped");
  } finally { release(); }
}
const mkdirP = (dir: string) => { mkdirSync(dir, { recursive: true, mode: 0o700 }); return dir; };
// Both built-in senders attach the transaction signature to an error if a send may have reached the network.
async function cardSend<T>(send: () => Promise<T>): Promise<T> {
  try { return await send(); }
  catch (e) {
    if ((e as { sig?: string })?.sig) throw e;
    throw Object.assign(new Error((e as Error).message), { notSent: true });
  }
}
export function sendCardSwapTransaction(conn: Pick<Connection, "getLatestBlockhash" | "sendRawTransaction" | "confirmTransaction">,
  kp: Keypair, swap: CardSwapSend, now: () => number): Promise<string> {
  return cardSend(async () => {
    const { blockhash, lastValidBlockHeight } = await conn.getLatestBlockhash("confirmed");
    const message = MessageV0.compile({ payerKey: kp.publicKey, recentBlockhash: blockhash,
      instructions: swap.instructions, addressLookupTableAccounts: swap.tables });
    if (!sdk.cardQuoteFresh(swap.quoteStartedAt, now())) throw new Refused("the Jupiter quote expired before signing");
    const tx = new VersionedTransaction(message);
    tx.sign([kp, swap.signer]);
    const sig = base58(tx.signatures[0]!);
    try {
      const got = await conn.sendRawTransaction(tx.serialize(), { preflightCommitment: "confirmed" });
      if (got !== sig) throw new Error("the RPC did not return the signed transaction's signature");
      const confirmation = await conn.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, "confirmed");
      if (confirmation.value.err) throw new Error(`swap failed on chain: ${JSON.stringify(confirmation.value.err)}`);
      return sig;
    } catch (e) {
      throw Object.assign(new Error(`could not confirm swap ${sig}: ${(e as Error).message}`), { sig });
    }
  });
}
const macPocketKey = (d: CliDeps) => async (account: string) => {
  const raw = macKeychain.get(account);
  if (raw === null) throw new Refused(`no key in the Keychain (service jarvis, account ${account})`);
  const kp = sdk.keypairFromSecretJson(raw, `the Keychain key ${account}`);
  const conn = d.conn as unknown as Connection;
  return { publicKey: kp.publicKey, send: (txs: TransactionInstruction[][]) => cardSend(() => sendLegacy(conn, kp, txs)),
    sendCardSwap: (swap: CardSwapSend) => sendCardSwapTransaction(conn, kp, swap, d.now) };
};

// ---- trading pockets (V7; trade-pocket.ts) ----
type TpConf = { program: PublicKey; venues: Map<string, string>; feeds: sdk.FeedRow[] };
function tpConf(d: CliDeps): TpConf {
  const t = d.settings.tradePocket;
  if (!t?.program) throw new Refused(`the settings file names no "tradePocket": { "program": "<trading pocket program id>" }`);
  let program: PublicKey;
  try { program = new PublicKey(t.program); } catch { throw new Refused("tradePocket.program is not an address"); }
  let feeds: sdk.FeedRow[], venues: Map<string, string>;
  try { venues = sdk.parseVenueNames(t.venues); feeds = sdk.parseFeedTable(t.feeds); } catch (e) { throw new Refused((e as Error).message); }
  return { program, venues, feeds };
}
const keyList = (v: string, what: string) => v.split(",").filter(Boolean).map((x) => { try { return new PublicKey(x); } catch { throw new Refused(`${what}: ${x} is not an address`); } });
/** The pocket named `name` of this vault, read now; null when it does not exist. */
async function tpRead(d: CliDeps, tp: TpConf, vault: PublicKey, name: string) {
  const id = (() => { try { return sdk.pocketId(name); } catch (e) { throw new Refused((e as Error).message); } })();
  const pdas = sdk.tradePocketPdas({ program: tp.program, owner: vault, id }), a = await d.conn.getAccountInfo(pdas.state);
  if (!a) return { id, pdas, s: null };
  if (!a.owner.equals(tp.program)) throw new Refused(`${pdas.state.toBase58()} is not an account of the trading pocket program`);
  const s = sdk.decodeTradePocket(new Uint8Array(a.data));
  if (!s.owner.equals(vault)) throw new Refused("that pocket's owner is not this vault");
  return { id, pdas, s };
}
async function tpNeed(d: CliDeps, tp: TpConf, vault: PublicKey, opt: Record<string, string | true>) {
  const r = await tpRead(d, tp, vault, str(opt, "name"));
  if (!r.s) throw new Refused(`no trading pocket "${str(opt, "name")}" on this vault (${r.pdas.state.toBase58()})`);
  return r as typeof r & { s: sdk.TradePocketState };
}
/** Each registered account's mint and balance, read now (classic SPL Token accounts). */
async function tpHoldings(d: CliDeps, s: sdk.TradePocketState) {
  return Promise.all(s.accounts.map(async (a) => {
    const x = await d.conn.getAccountInfo(a);
    if (!x || x.data.length < 72) throw new Refused(`pocket account ${a.toBase58()} could not be read`);
    return { account: a, mint: new PublicKey(x.data.slice(0, 32)), amount: Buffer.from(x.data).readBigUInt64LE(64) };
  }));
}
/** The approval decoder's view of a payload's trading pocket steps: the pockets read now, and their accounts' mints. */
async function tpReadOpts(d: CliDeps, tp: TpConf, ixs: TransactionInstruction[], extra?: sdk.TradePocketState): Promise<sdk.TpReadOpts & { program: PublicKey }> {
  // V7 r2 (reviewer C L2): read at "finalized", as the key store does, so the CLI and the desktop compare with the same state
  const read = async (k: PublicKey) => { const a = await d.conn.getAccountInfo(k, "finalized"); return a ? { owner: a.owner, data: new Uint8Array(a.data) } : null; };
  const { current, mintOf, quote, feeds } = await sdk.tpReadContext(ixs, tp.program, read, tp.feeds, extra ? [extra] : []);
  return { program: tp.program, venues: tp.venues, current, mintOf, quote, ...(feeds ? { feeds } : {}) };
}
async function tpVaultWsol(d: CliDeps, vault: PublicKey): Promise<bigint> {
  return sdk.readVaultWsolBalance(async (k) => {
    const a = await d.conn.getAccountInfo(k);
    return a ? { owner: a.owner, data: new Uint8Array(a.data) } : null;
  }, vault);
}
async function tpPropose(d: CliDeps, c: Ctx, tp: TpConf, p: sdk.TpProposal, opt: Record<string, string | true>, yes: boolean, head: string[] = []) {
  const r = sdk.describeExecSteps(sdk.decodeExecPayload5(p.payload), c.cfg.vault, { tradePocket: await tpReadOpts(d, tp, p.ixs) });
  if (r.unread) throw new Refused(`the proposal has ${r.unread} step(s) the approval screen cannot read: not sent`);
  const decl = [...p.declare].map(([a, m]) => `${m} of ${a === sdk.NATIVE_MINT.toBase58() ? "SOL (lamports)" : a}`).join(", ") || "nothing (nothing may leave the vault)";
  const programs = [...new Set(p.ixs.map((i) => i.programId.toBase58()))].map((x) => new PublicKey(x));
  await propose(d, c, sdk.KIND_EXEC, p.payload, programs, [...head, ...r.steps, `declared outflow: ${decl}`], yes, opt.again !== undefined);
}
/** A daily limit as typed: an amount in the quote currency, or none (the program's flag for "no limit": always said). */
const quoteOpt = (opt: Record<string, string | true>, k: string, flag: number): [bigint, number] => {
  if (opt[k] === undefined) throw new Refused(`--${k}: an amount in the quote currency, or none for no daily limit (said out loud: the program refuses an unsaid one)`);
  const v = str(opt, k);
  if (v === "none") return [0n, flag];
  if (/^0+(\.0+)?$/.test(v)) throw new Refused(`--${k}: 0 is not a limit: an amount above 0, or none`);
  return [toUnits(v, 6), 0];
};
function riskOpt(opt: Record<string, string | true>): sdk.Risk | null {
  if (opt["max-age"] === undefined) {
    if (opt["max-dev"] !== undefined || opt["day-notional"] !== undefined || opt["day-loss"] !== undefined) throw new Refused("--max-dev and the daily limits need --max-age (the price check on)");
    return null;
  }
  const age = str(opt, "max-age"), dev = opt["max-dev"] === undefined ? "100" : str(opt, "max-dev");
  if (!/^\d+$/.test(age) || Number(age) < 1) throw new Refused("--max-age: whole seconds, 1 or more");
  if (!/^\d+$/.test(dev)) throw new Refused("--max-dev: whole basis points");
  const [dayNotional, fn] = quoteOpt(opt, "day-notional", sdk.RISK_NO_NOTIONAL_LIMIT), [dayLoss, fl] = quoteOpt(opt, "day-loss", sdk.RISK_NO_LOSS_LIMIT);
  const r: sdk.Risk = { maxAgeSecs: Number(age), maxDevBps: Number(dev), dayNotional, dayLoss, flags: fn | fl };
  try { sdk.checkRisk(r); } catch (e) { throw new Refused((e as Error).message); }
  return r;
}
/** Every feed row checked on chain as the program will check it (less the age); the age is printed. */
async function checkFeeds(d: CliDeps, rows: sdk.FeedRow[]) {
  for (const f of rows) {
    let px: sdk.PythPrice;
    try { px = sdk.readPythAccount(await d.conn.getAccountInfo(f.account), f.feedId); } catch (e) { throw new Refused(`feed ${f.symbol} (${f.account.toBase58()}): ${(e as Error).message}`); }
    const age = d.now() - Number(px.publishTime);
    if (age < -sdk.TP_MAX_FUTURE_SECS) throw new Refused(`feed ${f.symbol} (${f.account.toBase58()}): published ${-age} s ahead of now; the program refuses a price more than ${sdk.TP_MAX_FUTURE_SECS} s ahead`);
    d.out(`  feed ${f.symbol} ${f.account.toBase58()}: checked on chain, published ${age} s ago`);
  }
}
async function classicMint(d: CliDeps, m: PublicKey) {
  const i = await mintInfo(d, m);
  if (!i.program.equals(sdk.TOKEN_PROGRAM)) throw new Refused(`${m.toBase58()} is a Token-2022 mint: the pocket program holds classic SPL Token accounts only`);
  return i;
}
async function tpStatus(d: CliDeps, opt: Record<string, string | true>) {
  const c = await load(d), tp = tpConf(d), { pdas, s } = await tpNeed(d, tp, c.cfg.vault, opt);
  const q = sdk.tpQuote(tp.feeds, [s]), used = sdk.usedInWindow(s, d.now());
  d.out(`Trading pocket "${s.name}" ${pdas.state.toBase58()} (signing address ${s.auth.toBase58()}), owner: this vault`);
  d.out(s.revoked ? "  trading key: REVOKED (trading is off)" : `  trading key: ${s.trader!.toBase58()}`);
  d.out(`  venues: ${s.venues.map((v) => `${tp.venues.get(v.toBase58()) ?? "⚠ not on your known list"} ${v.toBase58()}`).join("; ") || "none"}`);
  for (const [i, h] of (await tpHoldings(d, s)).entries()) {
    const f = s.feeds[i]!;
    d.out(`  account ${i}: ${h.account.toBase58()} holds ${h.amount} base units of ${h.mint.toBase58()}; ${f.kind === sdk.FEED_NONE ? "no price feed" : `Pyth ${f.account.toBase58()}`}`);
  }
  d.out(`  ${sdk.riskWords(s.risk, q)}`);
  if (s.risk.maxAgeSecs) d.out(`  last 24 h (chain clock, as the program counts): traded ${sdk.microWords(used.given, q)}${s.risk.dayNotional ? ` of ${sdk.microWords(s.risk.dayNotional, q)}` : ""}; lost ${sdk.microWords(used.shortfall, q)}${s.risk.dayLoss ? ` of ${sdk.microWords(s.risk.dayLoss, q)}` : ""}`);
  else if (!s.revoked && sdk.riskTradable(s.risk)) d.out("  ⚠ trading without a price check: a bad trade is not stopped");
}

Object.assign(COMMANDS, {
  "card-pay": cardPay,
  "card-swap": cardSwap,
  "trade-pocket-status": (d: CliDeps, opt: Record<string, string | true>) => tpStatus(d, opt),
  async "trade-pocket-create"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), tp = tpConf(d), name = str(opt, "name"), r = await tpRead(d, tp, c.cfg.vault, name);
    if (r.s) throw new Refused(`a trading pocket "${name}" already exists on this vault (${r.pdas.state.toBase58()})`);
    const trader = keyList(str(opt, "trader"), "--trader")[0]!, venues = keyList(str(opt, "venues"), "--venues"), mints = keyList(str(opt, "mints"), "--mints");
    if ([c.cfg.vault, c.agent].some((k) => k.equals(trader))) throw new Refused("the trading key may not be the vault or this proposer");
    for (const m of mints) await classicMint(d, m);
    const deposits = new Map<string, bigint>();
    if (typeof opt.deposit === "string") for (const x of opt.deposit.split(",")) {
      const [m, a] = x.split(":");
      if (!m || !a || !/^\d+$/.test(a)) throw new Refused("--deposit is mint:raw-amount[,…]");
      deposits.set(new PublicKey(m).toBase58(), BigInt(a));
    }
    let risk = riskOpt(opt);
    if (!risk && opt["no-price-check"] !== true) throw new Refused("no price check: with it off, a bad trade is not stopped and a stolen key can trade the pocket away at any price. Recommended for any agent key: --max-age 60 --max-dev 100 --day-notional <amount> and a --day-loss you would accept losing in a day. To create it trading without the check anyway, add --no-price-check");
    if (risk && opt["no-price-check"] === true) throw new Refused("--no-price-check or --max-age, not both");
    let feeds: sdk.FeedRow[] | undefined;
    if (risk) { try { feeds = sdk.pickFeeds(tp.feeds, mints); } catch (e) { throw new Refused((e as Error).message); } await checkFeeds(d, feeds); }
    else { risk = { ...sdk.RISK_OFF, flags: sdk.RISK_UNPRICED_OK }; d.out("  ⚠ trading without a price check (--no-price-check): a bad trade is not stopped"); }
    const rent = { state: BigInt(await d.conn.getMinimumBalanceForRentExemption(sdk.TP_POCKET_LEN)), tokenAccount: BigInt(await d.conn.getMinimumBalanceForRentExemption(165)) };
    let p: sdk.TpProposal;
    try { p = sdk.proposeCreate(c.cfg.vault, { program: tp.program, id: r.id, trader, venues, mints, deposits, feeds, risk, rent }); } catch (e) { throw new Refused((e as Error).message); }
    await tpPropose(d, c, tp, p, opt, yes);
  },
  async "trade-pocket-venues"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), tp = tpConf(d), { id } = await tpNeed(d, tp, c.cfg.vault, opt);
    await tpPropose(d, c, tp, (() => { try { return sdk.proposeVenues(c.cfg.vault, tp.program, id, keyList(str(opt, "venues"), "--venues")); } catch (e) { throw new Refused((e as Error).message); } })(), opt, yes);
  },
  async "trade-pocket-trader"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), tp = tpConf(d), { id } = await tpNeed(d, tp, c.cfg.vault, opt), t = keyList(str(opt, "trader"), "--trader")[0]!;
    if ([c.cfg.vault, c.agent].some((k) => k.equals(t))) throw new Refused("the trading key may not be the vault or this proposer");
    await tpPropose(d, c, tp, sdk.proposeTrader(c.cfg.vault, tp.program, id, t), opt, yes);
  },
  async "trade-pocket-revoke"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), tp = tpConf(d), { id, s } = await tpNeed(d, tp, c.cfg.vault, opt);
    if (s.revoked) d.out("  note: the trading key is already revoked");
    await tpPropose(d, c, tp, sdk.proposeRevoke(c.cfg.vault, tp.program, id), opt, yes);
  },
  async "trade-pocket-feed"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), tp = tpConf(d), { id, s } = await tpNeed(d, tp, c.cfg.vault, opt), mints = (await tpHoldings(d, s)).map((h) => h.mint);
    let p: sdk.TpProposal;
    try { p = sdk.proposeFeeds(c.cfg.vault, tp.program, id, s, mints, tp.feeds); } catch (e) { throw new Refused((e as Error).message); }
    await checkFeeds(d, sdk.pickFeeds(tp.feeds, mints));
    await tpPropose(d, c, tp, p, opt, yes);
  },
  async "trade-pocket-risk"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), tp = tpConf(d), { id, s } = await tpNeed(d, tp, c.cfg.vault, opt);
    if (opt["allow-unpriced"] !== undefined && opt.off !== true) throw new Refused("--allow-unpriced goes with --off (trading without a price check)");
    const risk = opt.off === true ? (opt["max-age"] !== undefined ? (() => { throw new Refused("--off or --max-age, not both"); })() : { ...sdk.RISK_OFF, flags: opt["allow-unpriced"] === true ? sdk.RISK_UNPRICED_OK : 0 }) : riskOpt(opt);
    if (!risk) throw new Refused("give --max-age (and --max-dev, --day-notional, --day-loss) or --off");
    if (risk.maxAgeSecs && s.feeds.some((f) => f.kind === sdk.FEED_NONE)) throw new Refused("a token account has no price feed: set the feeds first (trade-pocket-feed), or every trade will be refused");
    await tpPropose(d, c, tp, sdk.proposeRisk(c.cfg.vault, tp.program, id, risk), opt, yes);
  },
  async "trade-pocket-deposit"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), tp = tpConf(d), { id, s } = await tpNeed(d, tp, c.cfg.vault, opt), mint = new PublicKey(str(opt, "mint"));
    const h = (await tpHoldings(d, s)).find((x) => x.mint.equals(mint));
    if (!h) throw new Refused(`the pocket holds no account for ${mint.toBase58()}`);
    const a = str(opt, "amount");
    if (!/^\d+$/.test(a) || BigInt(a) <= 0n) throw new Refused("--amount is raw units above 0");
    await tpPropose(d, c, tp, sdk.proposeDeposit(c.cfg.vault, tp.program, id, s, [{ mint, account: h.account, amount: BigInt(a) }]), opt, yes);
  },
  async "trade-pocket-withdraw"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), tp = tpConf(d), { id, s } = await tpNeed(d, tp, c.cfg.vault, opt), mint = new PublicKey(str(opt, "mint"));
    const h = (await tpHoldings(d, s)).find((x) => x.mint.equals(mint));
    if (!h) throw new Refused(`the pocket holds no account for ${mint.toBase58()}`);
    const a = str(opt, "amount"), amount = a === "all" ? h.amount : /^\d+$/.test(a) ? BigInt(a) : (() => { throw new Refused("--amount is raw units, or all"); })();
    if (amount <= 0n) throw new Refused("nothing to withdraw");
    if (amount > h.amount) throw new Refused(`the account holds ${h.amount}, less than ${amount}`);
    if (!s.revoked && a === "all") d.out("  note: the trading key is still set; a trade before this runs can change the balance (then the withdrawal fails): revoke first to withdraw everything");
    const vaultWsol = mint.equals(sdk.NATIVE_MINT) ? await tpVaultWsol(d, c.cfg.vault) : 0n;
    const head = vaultWsol > 0n ? [`vault's own wrapped-SOL account holds ${vaultWsol} lamports (unwrapped too; included in declared outflow and spend limits)`] : [];
    await tpPropose(d, c, tp, sdk.proposeWithdraw(c.cfg.vault, tp.program, id, [{ mint, account: h.account, amount }], BigInt(await d.conn.getMinimumBalanceForRentExemption(165)), vaultWsol), opt, yes, head);
  },
  async "trade-pocket-sweep"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), tp = tpConf(d), { id, s } = await tpNeed(d, tp, c.cfg.vault, opt), bal = await d.conn.getBalance(s.auth);
    if (!bal) throw new Refused("the pocket's signing address holds no SOL");
    await tpPropose(d, c, tp, sdk.proposeSweep(c.cfg.vault, tp.program, id), opt, yes, [`sweep ${sol(BigInt(bal))} SOL (read now) to the vault`]);
  },
  async "trade-pocket-close"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), tp = tpConf(d), { id, s } = await tpNeed(d, tp, c.cfg.vault, opt), held = await tpHoldings(d, s);
    const hasWsol = held.some((h) => h.mint.equals(sdk.NATIVE_MINT));
    const vaultWsol = hasWsol ? await tpVaultWsol(d, c.cfg.vault) : 0n;
    let p: sdk.TpProposal;
    try { p = sdk.proposeClose(c.cfg.vault, tp.program, id, s, held, BigInt(await d.conn.getMinimumBalanceForRentExemption(165)), vaultWsol); } catch (e) { throw new Refused((e as Error).message); }
    if (!s.revoked) d.out(hasWsol
      ? "  note: the trading key is still set: it may trade until this runs; if more wrapped SOL arrives in the pocket before execute, the vault refuses it (error 71, DeclarationExceeded) — revoke first and re-propose"
      : "  note: the trading key is still set: it may trade until this runs (the close then moves whatever the accounts hold)");
    const head = ["each pocket account's whole balance at execution goes to the vault's own token account for its mint"];
    if (vaultWsol > 0n) head.push(`vault's own wrapped-SOL account holds ${vaultWsol} lamports (unwrapped too; included in declared outflow and spend limits)`);
    await tpPropose(d, c, tp, p, opt, yes, head);
  },
  async "trade-pocket-rescue"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), tp = tpConf(d), { id, s } = await tpNeed(d, tp, c.cfg.vault, opt), source = new PublicKey(str(opt, "source"));
    if (s.accounts.some((a) => a.equals(source))) throw new Refused("that is one of the pocket's own accounts: use trade-pocket-withdraw");
    const x = await d.conn.getAccountInfo(source);
    if (!x || !(x.owner.equals(sdk.TOKEN_PROGRAM) || x.owner.equals(sdk.TOKEN_2022_PROGRAM)) || x.data.length < 165) throw new Refused(`${source.toBase58()} is not a token account`);
    if (!new PublicKey(x.data.slice(32, 64)).equals(s.auth)) throw new Refused(`${source.toBase58()} is not owned by the pocket's signing address ${s.auth.toBase58()}`);
    const mint = new PublicKey(x.data.slice(0, 32)), held = Buffer.from(x.data).readBigUInt64LE(64), a = str(opt, "amount");
    const amount = a === "all" ? held : /^\d+$/.test(a) ? BigInt(a) : (() => { throw new Refused("--amount is raw units, or all"); })();
    if (amount <= 0n) throw new Refused("nothing to rescue");
    if (amount > held) throw new Refused(`the account holds ${held}, less than ${amount}`);
    const vaultWsol = mint.equals(sdk.NATIVE_MINT) && x.owner.equals(sdk.TOKEN_PROGRAM) ? await tpVaultWsol(d, c.cfg.vault) : 0n;
    let p: sdk.TpProposal;
    try { p = sdk.proposeRescue(c.cfg.vault, tp.program, id, { source, mint, tokenProgram: x.owner, amount }, BigInt(await d.conn.getMinimumBalanceForRentExemption(x.owner.equals(sdk.TOKEN_PROGRAM) ? 165 : 170)), vaultWsol); } catch (e) { throw new Refused((e as Error).message); }
    const head = vaultWsol > 0n ? [`vault's own wrapped-SOL account holds ${vaultWsol} lamports (unwrapped too; included in declared outflow and spend limits)`] : [];
    await tpPropose(d, c, tp, p, opt, yes, head);
  },
});

// Last in the file: the helpers above are consts, not yet set while an earlier top-level await runs (a pocket command
// run as a program failed with "Cannot access 'pocketLine' before initialization").
// ---------------- V7 r3: DeFi as ordinary proposals (propose-ixs and its convenience commands) ----------------
/** One proposal from hand-built steps: each step as the card reads it, the site's execBody5 (simulated declaration and
 *  spend limits, the agent as fee payer), then the ordinary propose path. */
async function proposeSteps(d: CliDeps, c: Ctx, ixs: TransactionInstruction[], what: string[], yes: boolean, again: boolean) {
  const vault = c.cfg.vault, lp = await site(d);
  for (const [i, ix] of ixs.entries()) for (const k of ix.keys) if (k.isSigner && !k.pubkey.equals(vault)) throw new Refused(`step ${i}: ${k.pubkey.toBase58()} as a signer: only the vault can sign inside a proposal`);
  if (!lp.execBody) throw new Refused("this setup has no access to the site's proposal builder (execBody5)");
  // reviewer C-I1 (V7 r4): a handover step goes by governance-handover only (it reads the receiving vault from chain, as the
  // card does, and refuses a ✗); and a step the card marks ✗ is refused here before anything is built, as govPropose does.
  let poolProgram: PublicKey | null = null;
  if (d.settings.pool?.program) { try { poolProgram = new PublicKey(d.settings.pool.program); } catch { throw new Refused("pool.program is not an address"); } }
  for (const [i, ix] of ixs.entries()) {
    const h = sdk.govStepWords(ix, vault) ?? sdk.keyMoveWords(ix, vault) ?? sdk.poolHandoverWords(ix, vault, poolProgram);
    if (h) throw new Refused(`step ${i} is a governance handover step (${h.slice(0, 160)}): propose it with governance-handover --step, one item per proposal`);
  }
  // V7 r5 (reviewer S4-12): the pool's Config and proposed fee wallets, read now, so its governance steps read as on the card
  let pool: { program: PublicKey; accounts: Map<string, { owner: string; data: Uint8Array } | null | "unread"> } | undefined;
  if (poolProgram && ixs.some((ix) => ix.programId.equals(poolProgram!))) {
    const g = await sdk.poolGovReadContext(ixs, poolProgram, (k) => d.conn.getAccountInfo(k, "finalized"), (n) => d.conn.getMinimumBalanceForRentExemption(n));
    const conv = (a: sdk.PoolGovAccount | undefined) => a === undefined || a === "unread" ? "unread" as const : a === null ? null : { owner: a.owner.toBase58(), data: a.data };
    pool = {
      program: poolProgram,
      accounts: new Map([
        [sdk.poolConfigPda(poolProgram).toBase58(), conv(g.config)],
        ...(g.float !== undefined ? [[sdk.poolFloatPda(poolProgram).toBase58(), conv(g.float)] as const] : []),
        ...[...(g.wallets ?? new Map()).entries()].map(([k, v]) => [k, conv(v)] as const),
      ]),
    };
  }
  const words = lp.stepWords ? await lp.stepWords(vault, ixs, pool) : ixs.map(() => null);
  const bad = words.findIndex((w) => w?.startsWith("✗"));
  if (bad >= 0) throw new Refused(`step ${bad}: ${words[bad]}: the approval card refuses it, so nothing was proposed`);
  const body = await lp.execBody(vault, ixs, c.agent).catch((e: Error) => { throw new Refused(e.message); });
  const lines = words.map((w, i) => `step ${i}: ${w ?? "⚠ the approval card cannot read this step: members get no Approve on the site"}`);
  const programs = [...new Set(ixs.map((i) => i.programId.toBase58()))].map((x) => new PublicKey(x));
  await propose(d, c, sdk.KIND_EXEC, body.payload, programs, [...what, body.what, ...lines], yes, again);
}
const solOpt = (opt: Record<string, string | true>, k = "amount") => toUnits(str(opt, k), 9);
const tokenAmountOf = (d: Uint8Array) => new DataView(d.buffer, d.byteOffset, d.byteLength).getBigUint64(64, true);
async function reserveOf(d: CliDeps, opt: Record<string, string | true>) {
  const r = new PublicKey(str(opt, "reserve")), a = await d.conn.getAccountInfo(r);
  if (!a) throw new Refused(`no account at ${r.toBase58()}`);
  try { return sdk.defi.readReserve(r, a.owner, new Uint8Array(a.data)); } catch (e) { throw new Refused((e as Error).message); }
}
async function kaminoState(d: CliDeps, vault: PublicKey, r: sdk.defi.Reserve): Promise<sdk.defi.KaminoState> {
  const o = sdk.defi.kaminoPdas(vault, r.market), [um, ob] = await Promise.all([d.conn.getAccountInfo(o.userMeta), d.conn.getAccountInfo(o.obligation)]);
  const farms = new Set<string>();
  for (const f of [r.farmCollateral, r.farmDebt]) if (!f.equals(PublicKey.default) && ob && await d.conn.getAccountInfo(o.farmUser(f))) farms.add(f.toBase58());
  const held: sdk.defi.Reserve[] = [];
  if (ob) for (const k of sdk.defi.obligationReserves(new Uint8Array(ob.data))) {
    if (k.equals(r.reserve)) { held.push(r); continue; }
    const a = await d.conn.getAccountInfo(k); if (!a) throw new Refused(`the obligation holds reserve ${k.toBase58()}, which is not on chain`);
    held.push(sdk.defi.readReserve(k, a.owner, new Uint8Array(a.data)));
  }
  return { userMeta: !!um, obligation: !!ob, farms, held };
}
async function poolOf(d: CliDeps, opt: Record<string, string | true>) {
  const pool = typeof opt.pool === "string" ? new PublicKey(opt.pool) : sdk.defi.JITO_POOL, a = await d.conn.getAccountInfo(pool);
  if (!a) throw new Refused(`no stake pool at ${pool.toBase58()}`);
  try { return sdk.defi.readStakePool(pool, a.owner, new Uint8Array(a.data)); } catch (e) { throw new Refused((e as Error).message); }
}
const again = (opt: Record<string, string | true>) => opt.again !== undefined;
Object.assign(COMMANDS, {
  async "propose-ixs"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), raw = str(opt, "ixs"), json = raw.startsWith("@") && !d.viaMcp ? readFileSync(raw.slice(1), "utf8") : raw;
    let ixs: TransactionInstruction[];
    try { ixs = sdk.defi.parseIxsJson(json, c.cfg.vault); } catch (e) { throw new Refused((e as Error).message); }
    await proposeSteps(d, c, ixs, [`${ixs.length} hand-built step(s) for ${[...new Set(ixs.map((i) => i.programId.toBase58()))].join(", ")}`], yes, again(opt));
  },
  async stake(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), amount = solOpt(opt), vote = new PublicKey(str(opt, "validator")), seed = typeof opt.seed === "string" ? opt.seed : `stake-${d.now().toString(36)}`;
    const rent = BigInt(await d.conn.getMinimumBalanceForRentExemption(sdk.defi.STAKE_SPACE));
    const { ixs, stake } = await sdk.defi.stakeIxs(c.cfg.vault, vote, amount + rent, seed);
    // Round 5 (reviewer S4-13): the seed as the card prints it (site defi-readers seedWords): quoted only when plain text.
    const seedText = /^[\x20-\x7e]*$/.test(seed) ? JSON.stringify(seed) : "that is not plain text";
    if (await d.conn.getAccountInfo(stake)) throw new Refused(`a stake account with seed ${seedText} already exists (${stake.toBase58()}): pick another --seed`);
    await proposeSteps(d, c, ixs, [`stake ${str(opt, "amount")} SOL with validator ${vote.toBase58()} in new stake account ${stake.toBase58()} (seed ${seedText})`], yes, again(opt));
  },
  async unstake(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), stake = new PublicKey(str(opt, "stake"));
    await proposeSteps(d, c, sdk.defi.unstakeIxs(c.cfg.vault, stake), [`deactivate stake account ${stake.toBase58()}`], yes, again(opt));
  },
  async "withdraw-stake"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), stake = new PublicKey(str(opt, "stake")), all = opt.amount === undefined || opt.amount === "all";
    const lamports = all ? BigInt(await d.conn.getBalance(stake)) : solOpt(opt);
    if (lamports <= 0n) throw new Refused(`stake account ${stake.toBase58()} holds nothing`);
    await proposeSteps(d, c, sdk.defi.withdrawStakeIxs(c.cfg.vault, stake, lamports), [`withdraw ${all ? "all of" : str(opt, "amount") + " SOL from"} stake account ${stake.toBase58()} to the vault`], yes, again(opt));
  },
  async "jito-deposit"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), p = await poolOf(d, opt);
    let ixs: TransactionInstruction[]; try { ixs = sdk.defi.stakePoolDepositIxs(c.cfg.vault, p, solOpt(opt)); } catch (e) { throw new Refused((e as Error).message); }
    await proposeSteps(d, c, ixs, [`deposit ${str(opt, "amount")} SOL into stake pool ${p.pool.toBase58()} for its token ${p.poolMint.toBase58()}`], yes, again(opt));
  },
  async "jito-withdraw"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), p = await poolOf(d, opt), all = str(opt, "amount") === "all";
    let amount: bigint;
    if (all) { const a = await d.conn.getAccountInfo(sdk.ataAddress(c.cfg.vault, p.poolMint, p.tokenProgram)); if (!a) throw new Refused("the vault holds none of the pool's token"); amount = tokenAmountOf(new Uint8Array(a.data)); }
    else { if (!/^\d+$/.test(str(opt, "amount"))) throw new Refused("--amount is raw pool-token units or all"); amount = BigInt(str(opt, "amount")); }
    if (amount <= 0n) throw new Refused("nothing to withdraw");
    let ixs: TransactionInstruction[]; try { ixs = sdk.defi.stakePoolWithdrawIxs(c.cfg.vault, p, amount, false); } catch (e) { throw new Refused((e as Error).message); }
    await proposeSteps(d, c, ixs, [`swap ${amount} raw units of ${p.poolMint.toBase58()} back to SOL at stake pool ${p.pool.toBase58()}${all ? " (all; the empty token account stays open: the approval card reads only a close of wrapped SOL)" : ""}`], yes, again(opt));
  },
  async "kamino-deposit"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), r = await reserveOf(d, opt), m = await mintInfo(d, r.mint), amount = toUnits(str(opt, "amount"), m.decimals);
    await proposeSteps(d, c, sdk.defi.kaminoDepositIxs(c.cfg.vault, r, amount, await kaminoState(d, c.cfg.vault, r)), [`lend ${str(opt, "amount")} of ${r.mint.toBase58()} to Kamino reserve ${r.reserve.toBase58()} as collateral`], yes, again(opt));
  },
  async "kamino-borrow"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), r = await reserveOf(d, opt), m = await mintInfo(d, r.mint), amount = toUnits(str(opt, "amount"), m.decimals), s = await kaminoState(d, c.cfg.vault, r);
    let ixs: TransactionInstruction[]; try { ixs = sdk.defi.kaminoBorrowIxs(c.cfg.vault, r, amount, s); } catch (e) { throw new Refused((e as Error).message); }
    await proposeSteps(d, c, ixs, [`borrow ${str(opt, "amount")} of ${r.mint.toBase58()} from Kamino reserve ${r.reserve.toBase58()} (liquidation risk if the collateral falls)`], yes, again(opt));
  },
  async "kamino-repay"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), r = await reserveOf(d, opt), all = str(opt, "amount") === "all", amount = all ? sdk.defi.U64_MAX : toUnits(str(opt, "amount"), (await mintInfo(d, r.mint)).decimals);
    let ixs: TransactionInstruction[]; try { ixs = sdk.defi.kaminoRepayIxs(c.cfg.vault, r, amount, await kaminoState(d, c.cfg.vault, r)); } catch (e) { throw new Refused((e as Error).message); }
    await proposeSteps(d, c, ixs, [`repay ${all ? "the whole" : str(opt, "amount") + " of the"} Kamino loan of ${r.mint.toBase58()}`], yes, again(opt));
  },
  async "kamino-withdraw"(d: CliDeps, opt: Record<string, string | true>, yes: boolean) {
    const c = await load(d), r = await reserveOf(d, opt), all = str(opt, "amount") === "all";
    if (!all && !/^\d+$/.test(str(opt, "amount"))) throw new Refused("--amount is raw collateral units or all");
    const amount = all ? sdk.defi.U64_MAX : BigInt(str(opt, "amount"));
    let ixs: TransactionInstruction[]; try { ixs = sdk.defi.kaminoWithdrawIxs(c.cfg.vault, r, amount, await kaminoState(d, c.cfg.vault, r), true); } catch (e) { throw new Refused((e as Error).message); }
    await proposeSteps(d, c, ixs, [`withdraw ${all ? "all" : amount + " raw units of"} collateral from Kamino reserve ${r.reserve.toBase58()} to the vault`], yes, again(opt));
  },
});

if (import.meta.main) {
  const argv = process.argv.slice(2), help = cardCommandHelp(argv);
  if (help) { console.log(help); process.exit(0); }
  let settings: AgentSettings;
  try { settings = loadSettings(); } catch (e) { console.error(`✗ ${(e as Error).message}`); process.exit(1); }
  process.exit(await runCli(argv, realDeps(settings, (l) => console.log(l))));
}
