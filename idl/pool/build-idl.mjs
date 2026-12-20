#!/usr/bin/env node
/**
 * Writes redacted-pq-pool.codama.json (Codama 1.0 + sRFC 39 display nodes) for the privacy pool program.
 * Source read: V7 pool v7r4-simple (op 67 per DESIGN-HANDOVER-SIMPLE.md) (pool/program/src/lib.rs, lifecycle.rs).
 * Rerun after the program changes:
 *   node idl/pool/build-idl.mjs && node idl/pool/test-decode.mjs
 * Zero dependencies.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const SOURCE_COMMIT = "66e718807fcf5faf86b6db083330f6ee04c98cb9";
// V7 unified pool (v7-unified/pool); the IDL describes pool/program/src at SOURCE_COMMIT.
const PROGRAM_COMMIT = "66e7188";
const IX_SYSVAR = "Sysvar1nstructions1111111111111111111111111";
// lifecycle.rs LOCALNET_PDAS.program = [0x9e; 32] (pool_stmt::POOL_PROGRAM_ID), the localnet test id. Devnet and mainnet
// builds compile their own id (DEVNET_PDAS 9wbM1GeY..., MAINNET_PDAS 2v5Bpm3w...); process refuses any other (guard 102).
const PROGRAM_ID = "BgBhcaacS7vo3JXBvCYAyJwXa6EoR3UZHUJgD45f3dxh";

const num = (format) => ({ kind: "numberTypeNode", format, endian: "le" });
const fixed = (size) => ({ kind: "fixedSizeTypeNode", size, type: { kind: "bytesTypeNode" } });
const rest = () => ({ kind: "bytesTypeNode" });
const pubkey = () => ({ kind: "publicKeyTypeNode" });
const link = (name) => ({ kind: "definedTypeLinkNode", name });
const sol = { kind: "amountFormatterNode", isNative: true };
const raw = { kind: "rawFormatterNode" };

function acc(name, { w = false, s = false, opt = false, label, skip, docs, value }) {
  const display = { kind: "accountDisplayNode" };
  if (label) display.label = label;
  if (skip) display.skip = skip;
  const node = { kind: "instructionAccountNode", name, isWritable: w, isSigner: s, isOptional: opt, docs: [docs], display };
  if (value) node.defaultValue = { kind: "publicKeyValueNode", publicKey: value };
  return node;
}
// lifecycle.rs note_tx / account_len: the instructions sysvar, read to count this session's transactions.
const sysvarAcc = (docs) => acc("instructionsSysvar", { skip: "always", value: IX_SYSVAR, docs: `Instructions sysvar (${IX_SYSVAR}). ${docs}` });
const COUNTED = "Required: lifecycle.rs note_tx counts this transaction into the session (once per transaction) and fails with UnsupportedSysvar without it.";
function arg(name, type, { label, formatter, skip, docs }) {
  const display = { kind: "argumentDisplayNode" };
  if (label) display.label = label;
  if (formatter) display.formatter = formatter;
  if (skip) display.skip = skip;
  return { kind: "instructionArgumentNode", name, docs: [docs], type, display };
}
function ix(name, tag, title, sentence, docs, accounts, args, { size, optionalAccountStrategy = "programId" } = {}) {
  const disc = {
    kind: "instructionArgumentNode", name: "discriminator", defaultValueStrategy: "omitted",
    docs: [`1-byte op (${tag}). Dispatch: pool/program/src/lib.rs process, lifecycle.rs process.`],
    type: num("u8"), defaultValue: { kind: "numberValueNode", number: tag },
    display: { kind: "argumentDisplayNode", skip: "always" },
  };
  return {
    kind: "instructionNode", name, docs, optionalAccountStrategy,
    display: { kind: "instructionDisplayNode", intent: title, interpolatedIntent: sentence },
    accounts, arguments: [disc, ...args], remainingAccounts: [],
    discriminators: [{ kind: "fieldDiscriminatorNode", name: "discriminator", offset: 0 }, ...(size ? [{ kind: "sizeDiscriminatorNode", size }] : [])],
  };
}

// Accounts shared by the session ops 39, 40, 41, 42, 45 (lifecycle.rs process doc comment), plus the trailing
// instructions sysvar that account_len-style counting allows (process: base = len - trailing sysvar, base 14; op 41
// alone may have base 15, the fee wallet at a[14]). Ops 39, 40, 41 need the sysvar (note_tx); 42 and 45 accept it.
// Writable flags as process checks them: ops 40 and 41 pin only the session (a[5]) and the stake (a[7]) (pin_only),
// so the input, progress, output and cache slots are not read and may be read-only; ops 39, 42 and 45 check all six
// role slots writable (check 5). a[12]: op 41 the active tree (writable, guard 99), op 40 the note's own tree (any
// valid tree, read-only), ops 39, 42, 45 do not read it.
const NOT_SHOWN = "The amount and destination are inside the proof and are not shown here.";
function sessionAccounts({ op, recipientShown, payerSigns, counted }) {
  const pinOnly = op === 40 || op === 41;
  const role = (name, docs) => acc(name, { w: !pinOnly, skip: "always", docs: pinOnly ? `${docs} Not read by op ${op} (pin_only); read-only is enough.` : docs });
  const tree = op === 41
    ? acc("notetree", { w: true, skip: "always", docs: "The active NoteTree PDA (Pool [100..104] names it: tree 0 [b\"notetree-r4\"], tree k [b\"notetree-r4\", k u32 LE]); the change note is appended here (guard 99 if another tree)." })
    : op === 40
      ? acc("notetree", { skip: "always", docs: "The note's own NoteTree PDA, any valid tree (check_tree), read-only." })
      : acc("notetree", { skip: "always", docs: "NoteTree PDA slot; this op does not read it (the SDK sends tree 0)." });
  const list = [
    acc("pool", { w: true, label: "Pool", skip: "withAdditionalMetadata", docs: "Pool PDA [b\"pool-r4\"]: holds deposits." }),
    acc("payer", { w: true, s: payerSigns ? true : "either", label: "Session Payer", docs: payerSigns ? "Session payer (signer). Pays the stake and, at payout, the nullifier rent." : "Session payer. Must sign when no session account exists (guard 33) and to reclaim before the deadline (guard 81); otherwise need not sign." }),
    role("input", "Session input PDA [b\"r4\", payer, digest, b\"input\"]."),
    role("progress", "Setup progress PDA (role progress)."),
    role("output", "Setup output PDA (role output)."),
    acc("session", { w: true, label: "Session", skip: "withAdditionalMetadata", docs: "Receipt-session PDA (role session): pinned root, receipts, proven meta." }),
    role("cache", "Cache PDA slot (role cache; retired with the cached suites, normally absent)."),
    acc("queryBuffer", { w: true, skip: "always", docs: "Query buffer PDA (role query). Its rent is the payer's stake." }),
    acc("nullifier", { w: true, skip: "always", docs: "Nullifier PDA [b\"nullifier\", pool, nfhash]: 1 = reserved, 2 = paid." }),
    acc("recipient", recipientShown
      ? { w: true, label: "Destination", docs: "Proven recipient (guard 21), or the float PDA itself for a fee-only spend (guard 90). Writable." }
      : { w: true, skip: "always", docs: "Recipient slot. Not checked by this op, so it is not displayed." }),
    acc("systemProgram", { skip: "always", docs: "System program." }),
    acc("float", { w: true, label: "Pool Float", skip: "withAdditionalMetadata", docs: "Float PDA [b\"float-r4\"]: fronts session rent, collects fees while no fee wallet is set." }),
    tree,
    acc("config", { skip: "always", docs: "Config PDA [b\"config-r4\"]." }),
  ];
  if (op === 41) list.push(acc("feeWallet", { w: true, opt: true, label: "Fee Wallet", docs: "Optional a[14]: the fee wallet the Config names (Config [181..213], set by op 66). Pass it (writable) exactly while one is set; omit it while none is (guard 98 either way). A wallet that would stay under its rent minimum after the credit gets nothing: that fee goes to the float." }));
  list.push(sysvarAcc(counted ? COUNTED : "Optional for this op (14 or 15 accounts); this op does not count transactions."));
  return list;
}
const sessionArgs = [
  arg("inputDigest", fixed(32), { skip: "always", docs: "SHA-256 of the session input; seeds every session PDA." }),
  arg("nullifierHash", fixed(32), { skip: "always", docs: "SHA-256 of the proof's nullifier." }),
];
const govAccounts = (signerDoc) => [
  acc("config", { w: true, label: "Pool Config", skip: "withAdditionalMetadata", docs: "Config PDA [b\"config-r4\"]." }),
  acc("governance", { s: true, label: "Governance Vault", docs: signerDoc },),
];
const GOV_DOC = "Governing vault stored in Config [8..40]. Signs only through CPI from an approved vault proposal (check_governance).";

const instructions = [];

// --- user-facing: deposit ---
const RELAY_DOC = "Relayed deposit (8 accounts): the relayer pays the pending and seen rent; the depositor escrows the live contribution plus a fee ceiling (seen rent + 4 x 5,000 lamports) on the pending PDA.";
instructions.push(ix("deposit", 53, "Deposit Into Privacy Pool",
  "Deposit {amount} into the privacy pool from {payer}. {payer} also pays rent for a pending account (returned when it is added) and a permanent marker (not returned), and sets aside the pool contribution (at most 0.001 SOL), taken when the deposit is added. Minimum 0.01 SOL. If a relayer signs as an eighth account, the relayer pays both rents instead, and {payer} also sets aside a fee allowance of the marker rent plus 0.00002 SOL; what the relayer is not owed comes back when the deposit is added.",
  ["Op 53 (lifecycle.rs deposit). Data: 53 || amount u64 || pre 36 B || claimed commitment 36 B (81 B). 7 accounts, or 8 with a relayer.",
   "Transfers amount from depositor to the pool (tracked deposits, Pool [92..100]), records the leaf the program computed in a pending PDA (136 B), creates the permanent seen PDA (33 B). Both modes escrow the live contribution (Config [104..112]) on the pending PDA. A retry by the same depositor is a no-op; another depositor with the same leaf is refused (guard 60). A new deposit is refused while the pool is paused (guard 96); the idempotent retries stay open.",
   RELAY_DOC + " The relayer must be a different signer (guard 60). The pending PDA stores flag [77], relayer [80..112], signature count [112..114], contribution [114..122], fee budget [122..130]."],
  [acc("payer", { w: true, s: true, label: "From", docs: "Depositor (signer, writable). Stored in the pending and seen PDAs." }),
   acc("pool", { w: true, label: "Pool", skip: "withAdditionalMetadata", docs: "Pool PDA [b\"pool-r4\"] (104 B)." }),
   acc("notetree", { w: true, skip: "always", docs: "NoteTree PDA of tree 0 (check_notetree): holds the pool-wide pending counter." }),
   acc("config", { skip: "always", docs: "Config PDA (value cap; pause; contribution)." }),
   acc("systemProgram", { skip: "always", docs: "System program." }),
   acc("pending", { w: true, skip: "always", docs: "Pending PDA [b\"pend-r4\", leaf[..32], leaf[32..36]]." }),
   acc("seen", { w: true, skip: "always", docs: "Seen PDA [b\"seen-r4\", leaf[..32], leaf[32..36]]. Never closed." }),
   acc("relayer", { w: true, s: true, opt: true, label: "Rent Paid By", docs: "Optional 8th account: a relayer (signer, writable, not the depositor) that pays the pending and seen rent. Omit it for a self-paid deposit." })],
  [arg("amount", num("u64"), { label: "Amount", formatter: sol, docs: "Lamports moved into the pool. At least 10,000,000 (guard 66); tracked deposits stay within the value cap (guard 62)." }),
   arg("pre", fixed(36), { skip: "always", docs: "Note pre-commitment (Poseidon2 digest)." }),
   arg("commitment", fixed(36), { skip: "always", docs: "Claimed leaf; must equal commit_note(pre, amount) (guard 65)." })],
  { optionalAccountStrategy: "omitted" }));

// Op 55 has two account layouts that the program tells apart by count (append_pending): self-paid 7 (8 with the
// active tree), relayed 9 (10). The relayer is inserted at a[4], so they are two nodes with the same data (55, 1 B);
// a decoder picks the node by account count (Codama has no account-count discriminator).
const APPEND_DOC = "Op 55 (lifecycle.rs append_pending). Data: 55 (1 B). The leaf is read from the pending PDA, never from this instruction. Anyone may crank it.";
const APPEND_TREE = "V7 rollover: a[2] is always tree 0 (it holds the pool-wide pending counter). While Pool.active [100..104] is not 0 the active tree follows as one more trailing account and the leaf goes there; while it is 0 no trailing tree (guard 99 either way). An append that would fill the active tree's last slot needs the next tree open first (op 65; guard 94).";
const FEE_SINK_DOC = "Fee sink: the fee wallet the Config names (Config [181..213], exactly that address, writable; guard 98), or the Float PDA while none is set (the Float is then passed twice). A fee the wallet could not take without staying under its rent minimum goes to the float (counted).";
const appendHead = [
  acc("pending", { w: true, label: "Pending Deposit", docs: "Pending PDA; closed into the depositor (self-paid) or the relayer (relayed)." }),
  acc("pool", { w: true, skip: "always", docs: "Pool PDA." }),
  acc("notetree", { w: true, skip: "always", docs: "NoteTree PDA of tree 0 (pending counter; the append target while Pool.active is 0)." }),
  acc("payer", { w: true, label: "Rent Back To", docs: "The depositor stored in the pending PDA (guard 60 if another)." }),
];
const appendTail = [
  acc("feeSink", { w: true, label: "Fee To", docs: FEE_SINK_DOC }),
  acc("config", { skip: "always", docs: "Config PDA (fee wallet)." }),
  acc("float", { w: true, skip: "always", docs: "Float PDA (checked, writable): takes the fee when the fee wallet cannot." }),
];
const activeTreeAcc = (w, docs) => acc("activeTree", { w, opt: true, skip: "always", docs });
instructions.push(ix("appendDeposit", 55, "Add Deposit To Note Tree",
  "Add pending deposit {pending} to the pool's note tree and return its rent to {payer}. Its contribution goes to {feeSink}: the fee wallet the Config names, or the pool float when none is set. Moves no deposit funds. Anyone may send this.",
  [APPEND_DOC, "Self-paid pending: 7 accounts [pending, pool, tree 0, depositor, fee sink, config, float], 8 with the active tree. A relayed pending in this form is refused (guard 79); the six-account and older forms are refused (guard 60). " + FEE_SINK_DOC, APPEND_TREE],
  [...appendHead, ...appendTail,
   activeTreeAcc(true, "Trailing active NoteTree PDA, only while Pool.active is not 0: the leaf goes there.")],
  [], { optionalAccountStrategy: "omitted" }));
instructions.push(ix("appendRelayedDeposit", 55, "Add Deposit To Note Tree",
  "Add relayed pending deposit {pending} to the pool's note tree. The relayer {relayer} gets the rent back with the marker rent and counted signature fees, the contribution goes to {feeSink} (the fee wallet the Config names, or the pool float when none is set), and the rest of the allowance returns to {payer}. Moves no deposit funds. Anyone may send this.",
  [APPEND_DOC, "Relayed pending: 9 accounts [pending, pool, tree 0, depositor, relayer, fee sink, config, float, instructions sysvar], 10 with the active tree. A seven-account crank of a relayed pending is refused (guard 79). " + FEE_SINK_DOC,
   "Relayer repayment K = seen rent + 5,000 x signatures counted, at most the stored fee budget (guard 79). An append that would count more than 4 signatures is refused (guard 84); the crank resends with fewer signers.", APPEND_TREE],
  [...appendHead,
   acc("relayer", { w: true, s: "either", label: "Relayer", docs: "The relayer stored in the pending PDA (writable; not the depositor). Its signatures in this transaction are counted." }),
   ...appendTail,
   acc("instructionsSysvar", { skip: "always", value: IX_SYSVAR, docs: `Instructions sysvar (${IX_SYSVAR}); counts this transaction's signers (deposit_note).` }),
   activeTreeAcc(true, "Trailing active NoteTree PDA, only while Pool.active is not 0: the leaf goes there.")],
  [], { optionalAccountStrategy: "omitted" }));

instructions.push(ix("refundDeposit", 56, "Refund Pending Deposit",
  "Refund pending deposit {pending} to {payer}. Allowed only when the active note tree is at its last slot and the next tree is not open yet. The amount is the one stored at deposit, not shown here. For a relayed deposit, the relayer gets the rent and counted signature fees, no contribution is taken, and the rest of the allowance returns to {payer}.",
  ["Op 56 (lifecycle.rs refund_pending). Data: 56 (1 B). Allowed only while the active tree is at its last slot and the next tree does not exist (refund_open; guard 76). The stored depositor signs.",
   "Self-paid pending: 4 accounts. Relayed pending: 5 accounts (relayer); a 4-account refund of a relayed pending is refused (guard 79). If the relayer signs, its signatures in this transaction are counted too.",
   "V7 rollover: while Pool.active is not 0 the active tree (read-only) follows as one more trailing account (4..=6 accounts). A 5-account refund is therefore relayed (Pool.active 0) or self-paid with the active tree (Pool.active not 0); the program decides from Pool.active, a decoder cannot from the count alone."],
  [acc("pending", { w: true, label: "Pending Deposit", docs: "Pending PDA; holds the amount; closed into the depositor or the relayer." }),
   acc("pool", { w: true, skip: "always", docs: "Pool PDA; pays the amount back." }),
   acc("notetree", { w: true, skip: "always", docs: "NoteTree PDA." }),
   acc("payer", { w: true, s: true, label: "Refund To", docs: "The depositor stored in the pending PDA (signer)." }),
   acc("relayer", { w: true, s: "either", opt: true, label: "Relayer", docs: "Relayed pending only: the relayer stored in the pending PDA (writable; may sign)." }),
   activeTreeAcc(false, "Trailing active NoteTree PDA (read-only), only while Pool.active is not 0: refund_open is read from it.")],
  [], { optionalAccountStrategy: "omitted" }));

instructions.push(ix("topUpFloat", 48, "Give To Pool Float",
  "Give {amount} to the pool float from {payer}. This is not a deposit: you cannot withdraw it.",
  ["Op 48 (lifecycle.rs top_up_float). Data: 48 || amount u64 (9 B). Permissionless."],
  [acc("payer", { w: true, s: true, label: "From", docs: "Donor (signer)." }),
   acc("float", { w: true, label: "Pool Float", docs: "Float PDA [b\"float-r4\"]." }),
   acc("systemProgram", { skip: "always", docs: "System program." })],
  [arg("amount", num("u64"), { label: "Amount", formatter: sol, docs: "Lamports, > 0." })]));

// --- user-facing: private session (withdrawal, top-up or private transfer) ---
const createAccounts = (prereqDoc) => [
  acc("float", { w: true, label: "Pool Float", skip: "withAdditionalMetadata", docs: "Float PDA; fronts rent for every role but the stake." }),
  acc("payer", { w: true, s: true, label: "Session Payer", docs: "Session payer (signer); pays the stake (role 5)." }),
  acc("target", { w: true, skip: "always", docs: "The role PDA [b\"r4\", payer, digest, role]." }),
  acc("systemProgram", { skip: "always", docs: "System program." }),
  acc("prerequisite", { w: true, skip: "always", docs: prereqDoc }),
  acc("config", { skip: "always", docs: "Config PDA (security suite snapshot; contribution)." }),
];
instructions.push(ix("createSessionAccount", 43, "Open Private Pool Session",
  "Create or grow the {role} account of your private pool session. {payer} pays only the query-buffer stake (returned after payout, lost if the session times out unpaid); the pool float fronts the other rent. " + NOT_SHOWN,
  ["Op 43 (lifecycle.rs create), roles 0, 1, 2, 5. Data: 43 || input digest 32 B || role u8 || input length u16 (role 0 only, else 0) (36 B). Role 3 is openSession (145 B); a 36-byte role 3 is refused (guard 26). Role 4 (cache) is retired with the cached suites (guard 27).",
   "6 accounts plus the instructions sysvar (account_len(a, 6)). Roles 0, 1, 2 count this transaction into the session (note_tx) and need the sysvar; role 5 (the stake) does not read it. Each call grows the account by at most 10,240 B."],
  [...createAccounts("Roles 0, 1, 2: this session's PDA, writable (guard 36: these roles spend the session's promise). Role 5: the stake (query-buffer) PDA again, the same key as account 2; the program does not read this slot's flag, and the SDK sends it read-only (the transaction still marks the key writable from account 2)."),
   sysvarAcc("Required for roles 0, 1, 2 (note_tx); optional for role 5.")],
  [arg("inputDigest", fixed(32), { skip: "always", docs: "SHA-256 of the session input." }),
   arg("role", link("sessionRole"), { label: "Account", docs: "Role 0 (input), 1 (progress), 2 (output) or 5 (stake); 3 uses openSession; 4 (cache) is retired (guard 27)." }),
   arg("inputLength", num("u16"), { skip: "always", docs: "Input size for role 0 (1..=12,800), else 0." })],
  { size: 36 }));

instructions.push(ix("openSession", 43, "Open Private Pool Session",
  "Open or grow your private pool session for {sign} of {pubAmount} to {recipient}. The proof must match these at attach, so they cannot change later. An amount of 0 is a private transfer. A public exit to an address other than {payer} also repays {payer} for the session's counted signature fees (and its own close, paid in advance) and the nullifier rent, out of the amount. {payer} pays only the query-buffer stake (returned after payout, lost if the session times out unpaid); the pool float fronts the other rent.",
  ["Op 43 (lifecycle.rs create), role 3. Data: 43 || input digest 32 B || role u8 (= 3) || input length u16 (= 0) || proof root 36 B || sign u8 || recipient 32 B || public amount u64 || nullifier hash 32 B (145 B, SESSION_IX_BYTES). Every grow sends the same 145 bytes.",
   "9 accounts plus the instructions sysvar (account_len(a, 9)); the sysvar is required (birth_tx_count, note_tx). Account 7 is the note's own tree, any valid one (check_tree, V7 rollover); account 8 is the nullifier PDA of the declared hash (guard 85). A birth on a note already paid is refused (guard 93). Op 39 requires the proof's nullifier hash to equal the declared one (guard 80). Birth checks the root against that tree's 256-root ring (guard 64) and pins it; later grows must repeat the root (guard 67) and the declaration (guard 80). Op 39 requires the proof's sign, recipient and amount to equal the declaration (guard 80).",
   "Birth snapshots the contribution (Config [104..112]) and the session deadline (Config [168..170]). Kinds: sign 1 top-up (recipient = payer, guard 59; refused while paused, guard 96); recipient = float PDA fee-only (amount from the contribution to the contribution + K max, guard 91); recipient = payer direct exit; else relayed exit, which must cover nullifier rent + 5,000 x the capped cap (96 T192, 72 T128) plus the contribution (guard 78) and leave the recipient an empty account's rent (guard 95). A spend that moves nothing is refused (guard 92); an exit below the contribution is guard 74."],
  [...createAccounts("Query buffer PDA (role 5) of this session; read-only."),
   acc("pool", { skip: "always", docs: "Pool PDA, read-only." }),
   acc("notetree", { skip: "always", docs: "The note's own NoteTree PDA, any valid tree, read-only (root ring)." }),
   acc("nullifier", { skip: "always", docs: "Nullifier PDA [b\"nullifier\", pool, declared hash], read-only: birth reads whether the note is already paid (guard 85)." }),
   sysvarAcc(COUNTED)].map((a) => (a.name === "prerequisite" ? { ...a, isWritable: false } : a)),
  [arg("inputDigest", fixed(32), { skip: "always", docs: "SHA-256 of the session input." }),
   arg("role", link("sessionRole"), { skip: "always", docs: "Must be 3 (session)." }),
   arg("inputLength", num("u16"), { skip: "always", docs: "0 for role 3." }),
   arg("sessionRoot", fixed(36), { skip: "always", docs: "The proof's note-tree root (must be in the ring at birth)." }),
   arg("sign", link("exitKind"), { label: "Kind", docs: "Declared public sign: 0 public exit (pool pays out), 1 top-up (payer pays in; recipient must be the payer, guard 59)." }),
   arg("recipient", pubkey(), { label: "Destination", docs: "Declared public recipient; must equal the proof's." }),
   arg("pubAmount", num("u64"), { label: "Amount", formatter: sol, docs: "Declared public amount in lamports; must equal the proof's." }),
   arg("nullifierHash", fixed(32), { skip: "always", docs: "Declared nullifier hash; the proof's must equal it at attach (guard 80)." })],
  { size: 145 }));

instructions.push(ix("uploadProofData", 46, "Upload Private Proof Data",
  "Upload proof data at byte {offset} to your private pool session. Moves no funds. Private by design: this data cannot show the amount or the destination.",
  ["Op 46 (lifecycle.rs upload). Data: 46 || input digest 32 B || role u8 (0 input, 5 query buffer) || offset u32 || bytes.",
   "4 accounts plus the instructions sysvar (account_len(a, 4)). An identical resend changes nothing and is not counted; any other write counts this transaction (note_tx).",
   "Input is write-once and freezes once setup starts (guards 42, 43); the query buffer is rewritten per query, until a cap tree is sealed in it (guard 87)."],
  [acc("payer", { s: true, label: "Session Payer", docs: "Session payer (signer). The program needs only its signature (guard 2), not a writable meta; the SDK sends it writable because it is normally also the fee payer." }),
   acc("target", { w: true, skip: "always", docs: "Input or query-buffer PDA." }),
   acc("progress", { skip: "always", docs: "Progress PDA (freeze check)." }),
   acc("session", { w: true, skip: "always", docs: "Session PDA of this payer and digest (guard 37); its transaction count." }),
   sysvarAcc(COUNTED)],
  [arg("inputDigest", fixed(32), { skip: "always", docs: "SHA-256 of the session input." }),
   arg("role", link("sessionRole"), { skip: "always", docs: "0 (input) or 5 (query buffer); others guard 38." }),
   arg("offset", num("u32"), { label: "Byte", formatter: raw, docs: "Write offset." }),
   arg("bytes", rest(), { skip: "always", docs: "Proof bytes. Opaque by design." })]));

for (let stage = 0; stage < 8; stage++) {
  instructions.push(ix(`setupStep${stage}`, 30 + stage, "Check Private Proof Setup",
    `Run proof setup step ${stage + 1} of 8 for your private pool session. Moves no funds. ${NOT_SHOWN}`,
    [`Op ${30 + stage} (lib.rs setup_lab, phase ${stage}). Data: ${30 + stage} || input digest 32 B (33 B). Counts this transaction (note_tx).`],
    [acc("input", { skip: "always", docs: "Input PDA." }),
     acc("progress", { w: true, skip: "always", docs: "Progress PDA." }),
     acc("output", { w: true, skip: "always", docs: "Output PDA." }),
     acc("payer", { s: true, label: "Session Payer", docs: "Session payer (signer, guard 45)." }),
     acc("session", { w: true, skip: "always", docs: "Session PDA (suite snapshot; transaction count)." }),
     sysvarAcc(COUNTED)],
    [arg("inputDigest", fixed(32), { skip: "always", docs: "SHA-256 of the session input." })]));
}

// Ops 23, 24, 25 (lib.rs query_full, query_cap). Data: op || x u8 || input digest 32 B || session bump u8 || buffer
// bump u8 || bytes. Accounts: session (writable), query buffer, payer (signer), instructions sysvar (note_tx). The
// cached op 22 is retired (Freeze 2 P1a); ops 20 and 21 exist only in the lab monolith build and are not described.
const queryAccounts = (bufferWritable) => [
  acc("session", { w: true, skip: "always", docs: "Session PDA (role session); stores the query receipt and the query mode." }),
  acc("queryBuffer", { w: bufferWritable, skip: "always", docs: bufferWritable ? "Query buffer PDA (role query, writable): the sealed cap nodes are written here." : "Query buffer PDA (role query), read-only." }),
  acc("payer", { s: true, label: "Session Payer", docs: "Session payer (signer, guard 45); with the bumps, the session and buffer must be this payer's PDAs (guard 44, Custom(144) for a bad bump)." }),
  sysvarAcc(COUNTED),
];
const queryHead = (xArg) => [
  xArg,
  arg("inputDigest", fixed(32), { skip: "always", docs: "SHA-256 of the session input." }),
  arg("sessionBump", num("u8"), { skip: "always", docs: "Bump of the session PDA." }),
  arg("bufferBump", num("u8"), { skip: "always", docs: "Bump of the query-buffer PDA." }),
];
instructions.push(ix("queryFull", 23, "Check Private Proof Part",
  `Check proof part {queryIndex} for your private pool session. Moves no funds. ${NOT_SHOWN}`,
  ["Op 23 (lib.rs query_full, full-path query for the no-cache suites 3 and 4). Data: 23 || query index u8 || input digest 32 B || session bump u8 || buffer bump u8 || bytes (at least 36 B). Counts this transaction (note_tx).",
   "The query payload is the buffer frame's payload followed by bytes (either may be empty). Needs an attached session of a valid suite in query mode 0 or 1 (Custom(23)); a success leaves mode 1. A query that does not verify is Custom(20)."],
  queryAccounts(false),
  [...queryHead(arg("queryIndex", num("u8"), { label: "Part", formatter: raw, docs: "0..min_queries-1 (28 or 42)." })),
   arg("bytes", rest(), { skip: "always", docs: "Query bytes after the buffer frame. Opaque by design." })]));
instructions.push(ix("queryCapped", 24, "Check Private Proof Part",
  `Check capped proof part {queryIndex} for your private pool session. Moves no funds. ${NOT_SHOWN}`,
  ["Op 24 (lib.rs query_cap, Freeze 2 P1b). Data: 24 || query index u8 || input digest 32 B || session bump u8 || buffer bump u8 || capped query bytes. Counts this transaction (note_tx).",
   "Needs an attached session in query mode 2 (capped) with all five cap trees sealed (Custom(24)); the query is checked against the five sealed nodes in the buffer. A query that does not verify is Custom(20)."],
  queryAccounts(false),
  [...queryHead(arg("queryIndex", num("u8"), { label: "Part", formatter: raw, docs: "0..min_queries-1 (28 or 42)." })),
   arg("bytes", rest(), { skip: "always", docs: "Capped query bytes. Opaque by design." })]));
instructions.push(ix("sealCap", 25, "Seal Private Proof Part",
  `Seal proof cap tree {tree} of 5 into your private pool session. Moves no funds. ${NOT_SHOWN}`,
  ["Op 25 (lib.rs query_cap, Freeze 2 P1b). Data: 25 || tree u8 (0..5) || input digest 32 B || session bump u8 || buffer bump u8 || cap proof (32-byte hashes). Counts this transaction (note_tx).",
   "Needs an attached session in query mode 0 or 2; a tree already sealed, or a cap proof that does not verify, is Custom(25). Writes the tree's nodes to buffer 8 + tree * q * 32, sets its bit and the mode to 2 (capped)."],
  queryAccounts(true),
  [...queryHead(arg("tree", num("u8"), { label: "Tree", formatter: raw, docs: "Cap tree index 0..4." })),
   arg("capProof", rest(), { skip: "always", docs: "Cap proof hashes. Opaque by design." })]));

instructions.push(ix("attachProof", 39, "Attach Private Proof",
  `Attach your checked proof setup to private pool session {session}. Moves no funds; setup rent returns to the pool float. The proof's amount and destination must equal those declared when the session opened.`,
  ["Op 39 (lifecycle.rs process, data[0]==39). Data: 39 || input digest 32 B || nullifier hash 32 B (65 B). 14 accounts plus the instructions sysvar (counted). a[12] is not read.",
   "Checks the proof's sign, recipient and amount against the session-birth declaration (guard 80) and the contribution snapshotted at birth (guard 74), then binds the nullifier hash and change note. The recipient account is not checked here."],
  sessionAccounts({ op: 39, recipientShown: false, payerSigns: true, counted: true }), sessionArgs));

instructions.push(ix("finalizeSession", 40, "Mark Private Session Ready",
  "Mark your private pool session ready to pay out to {recipient}, checked against the proof. Moves no funds.",
  ["Op 40 (lifecycle.rs process). Same data as op 39, 14 accounts plus the instructions sysvar (counted). Checks every query receipt (and, for a capped session, all five sealed cap trees: guard 15), the session deadline (guard 68), the recipient (guard 21, or the float for a fee-only spend: guard 90), then sets the finalized flag. a[12] is the note's own tree, any valid one."],
  sessionAccounts({ op: 40, recipientShown: true, payerSigns: true, counted: true }), sessionArgs));

instructions.push(ix("payout", 41, "Complete Private Session",
  "Complete your private pool session: pay the proven amount to {recipient}, less the pool contribution fixed when the session opened (at most 0.001 SOL); when {recipient} is not {payer}, also less {payer}'s counted signature fees (and its own close, paid in advance) and the nullifier rent, which go to {payer}. For a top-up, move the proven amount and the contribution from {payer} into the pool; while the pool is paused a top-up moves nothing. The contribution goes to the fee wallet the Config names, or to the pool float when none is set. The amount is fixed by the proof and not shown here. {payer} pays the nullifier rent.",
  ["Op 41 (lifecycle.rs process). Same data as op 39. 14 accounts, then the fee wallet the Config names as a[14] while one is set (guard 98), then the instructions sysvar (counted): 15 or 16 accounts. a[12] is the active tree (writable, guard 99); the change note goes there. Needs op 40 first (guard 69).",
   "Kinds (classify): sign 1 top-up; recipient = float PDA fee-only; recipient = payer direct exit; else relayed exit. Direct exit: pool -> recipient amount - contribution. Relayed exit: also K to the payer, K = nullifier rent funded here + 5,000 x min(session signature units + 1, suite cap: 500 T192 / 360 T128 full path, 96 / 72 capped), the + 1 being the payer's own op 42 (guard 78 if the amount cannot cover it). Fee-only: the amount goes to the fee sink, less K (at most what is left) to the payer. Top-up: payer -> pool amount (value cap, guard 62) and payer -> fee sink contribution; recipient must be the payer (guard 59). Fee sink: the fee wallet when set and it can take the fee without staying under rent, else the float (counted in contributions). Appends the change note; nullifier becomes 2 (paid).",
   "Pays nothing and returns Ok when: a top-up while paused (records PAUSE_REFUSED; later op 41 is guard 97, op 45 returns the stake), or the bound recipient is owned by this program (records UNPAYABLE; op 45 returns the stake).",
   "Return data: signature units u16 (without the close) || K u64 (10 B)."],
  sessionAccounts({ op: 41, recipientShown: true, payerSigns: true, counted: true }), sessionArgs, { optionalAccountStrategy: "omitted" }));

instructions.push(ix("closeSession", 42, "Close Paid Private Session",
  "Close your private pool session {session} after its note was paid. The stake returns to {payer}; fronted rent returns to the pool float. Moves no pool funds.",
  ["Op 42 (lifecycle.rs process). Same data and accounts as op 39; the instructions sysvar is optional (not counted). Needs the nullifier at status 2 (guard 7), paid by this session or another one on the same note. A session still present must be attached and bound to this nullifier hash (guard 82)."],
  sessionAccounts({ op: 42, recipientShown: false, payerSigns: true, counted: false }), sessionArgs));

instructions.push(ix("reclaimSession", 45, "Reclaim Private Session",
  "Reclaim the private pool session of {payer} that timed out or lost the race to another session. If the note was paid, or another session took it after this one attached, or the payout was refused (a top-up while paused, or a destination this program owns), the stake returns to {payer}; if the session is unpaid, the stake goes to the pool float. Before the session's deadline (at most about 1 h), unless the session lost the race, only {payer}, signing, may send this; after it, anyone may.",
  ["Op 45 (lifecycle.rs reclaim). Same data and accounts as op 39; the instructions sysvar is optional (not counted). The payer must sign when no session account exists (then only the payer's stake is returned, guard 33).",
   "Before the session deadline (Config's session_deadline at birth, 750..=9,000 slots; op 63) a full-size session that has not lost a race needs the payer's signature (guard 81). The nullifier hash must be the one the session declared at birth, partial sessions included (guard 86), so account 8 is always the declared nullifier. Lost race (attached sessions only, G18): the nullifier account names another session. The stake then comes back to the payer from anyone's op 45 (a birth on an already-paid note is refused, guard 93). An unattached session whose note was paid elsewhere must attach first: before the deadline it needs the payer's signature (guard 81), and it forfeits the stake. A session still short of full size has no deadline and anyone may sweep it at once."],
  sessionAccounts({ op: 45, recipientShown: false, payerSigns: false, counted: false }), sessionArgs));

// --- one-time init (upgrade authority) ---
instructions.push(ix("initConfigAndFloat", 47, "Initialize Pool Settings",
  "Initialize the pool settings (upgrade authority only): governance vault {governanceVault}, float target {floatTarget}, pool value cap {valueCap}, contribution 0.0001 SOL, T192 security suite. {payer} pays the rent.",
  ["Op 47 (lifecycle.rs init_config_and_float). Data: 47 || governance vault 32 B || float target u64 || value cap u64 (49 B). Payer must be the upgrade authority in ProgramData (guard 70). One time. Writes Config v2 (256 B): suite 4 (T192, 42 queries, no cache), contribution 100,000 lamports, session deadline 9,000 slots, not paused, no fee wallet."],
  [acc("payer", { w: true, s: true, label: "Upgrade Authority", docs: "Program upgrade authority (signer)." }),
   acc("config", { w: true, skip: "always", docs: "Config PDA (created)." }),
   acc("float", { w: true, skip: "always", docs: "Float PDA (created)." }),
   acc("systemProgram", { skip: "always", docs: "System program." }),
   acc("programData", { skip: "always", docs: "ProgramData PDA of this program (loader v3)." })],
  [arg("governanceVault", pubkey(), { label: "Governance Vault", docs: "Config [8..40]. The only signer for ops 49-52, 57, 58, 60-63, 66." }),
   arg("floatTarget", num("u64"), { label: "Float Target", formatter: sol, docs: "Config [40..48]." }),
   arg("valueCap", num("u64"), { label: "Value Cap", formatter: sol, docs: "Config [48..56]: tracked deposits (Pool [92..100]: deposits and top-ups minus exits and refunds) stay at or below this." })]));

instructions.push(ix("initPoolAndTree", 54, "Initialize Pool",
  "Initialize the pool and its note tree (upgrade authority only), with a largest single exit of {maxPubAmount}. {payer} pays the rent.",
  ["Op 54 (lifecycle.rs init_pool_and_tree). Data: 54 || max public amount u64 (9 B). Guard 70 as op 47. One time."],
  [acc("payer", { w: true, s: true, label: "Upgrade Authority", docs: "Program upgrade authority (signer)." }),
   acc("pool", { w: true, skip: "always", docs: "Pool PDA (created, 104 B; tracked deposits [92..100] start at 0)." }),
   acc("notetree", { w: true, skip: "always", docs: "NoteTree PDA (created)." }),
   acc("systemProgram", { skip: "always", docs: "System program." }),
   acc("programData", { skip: "always", docs: "ProgramData PDA." })],
  [arg("maxPubAmount", num("u64"), { label: "Largest Exit", formatter: sol, docs: "Pool [40..48]." })]));

// --- governance (CPI from the governing vault) ---
const TL = "Config";
instructions.push(ix("setFloatTarget", 49, "Pool Governance: Float Target",
  "Pool governance: {action} float target {newFloatTarget}. A higher target applies now; a lower one waits 48 h (schedule, then activate after the wait). Cancel clears a scheduled lowering.",
  ["Op 49 (lifecycle.rs set_float_target). Data: 49 || action u8 || value u64 (10 B). Timelock state: " + TL + " pending_float_target [76..84], eta [84..92]."],
  govAccounts(GOV_DOC),
  [arg("action", link("timelockAction"), { label: "Action", docs: "0 set now or schedule, 1 activate (value must equal the pending one, after eta), 2 cancel." }),
   arg("newFloatTarget", num("u64"), { label: "Float Target", formatter: sol, docs: "Lamports." })]));
instructions.push(ix("setValueCap", 50, "Pool Governance: Value Cap",
  "Pool governance: {action} pool value cap {newCap}. A lower cap applies now; a higher one waits 48 h (schedule, then activate after the wait). Cancel clears a scheduled raise.",
  ["Op 50 (lifecycle.rs update_value_cap). Data: 50 || action u8 || value u64 (10 B). Timelock state: Config pending_value_cap [56..64], eta [64..72]."],
  govAccounts(GOV_DOC),
  [arg("action", link("timelockAction"), { label: "Action", docs: "0 set now or schedule, 1 activate, 2 cancel." }),
   arg("newCap", num("u64"), { label: "Value Cap", formatter: sol, docs: "Lamports." })]));
const MOVE_DOC = "Timelock state: Config move_kind [1], move_dest [128..160], move_eta [160..168]. One move slot shared by ops 51, 61 and 62: scheduling while another move is pending, or cancelling another op's move, is refused (guard 53); cancelling an empty slot is a no-op.";
const MOVE_SLOT = "Only one of these moves (principal, contributions, whole float) can be scheduled at a time.";
instructions.push(ix("withdrawFloat", 51, "Pool Governance: Withdraw Float",
  "Pool governance: {action} withdrawal of {amount} from the pool float to {destination}. Schedule starts a 48 h wait; activate pays after it, the same amount to the same destination; cancel clears it. " + MOVE_SLOT + " It cannot take session reserves or collected contributions.",
  ["Op 51 (lifecycle.rs withdraw_float). Data: 51 || action u8 || amount u64 (10 B). The scheduled amount is kept in Float [25..33]. " + MOVE_DOC,
   "Activate needs move_kind 51, the stored amount and destination (guard 53) and the eta passed (guard 54); then it keeps rent + reserved (guard 55) and contributions (guard 72), checked against the float at that time."],
  [acc("config", { w: true, label: "Pool Config", skip: "withAdditionalMetadata", docs: "Config PDA (writable: the move slot)." }),
   acc("float", { w: true, label: "Pool Float", skip: "withAdditionalMetadata", docs: "Float PDA." }),
   acc("governance", { s: true, label: "Governance Vault", docs: GOV_DOC }),
   acc("destination", { w: true, label: "Destination", docs: "Receives the lamports; not the float. Stored at schedule; activate needs the same address." })],
  [arg("action", link("moveAction"), { label: "Action", docs: "0 schedule (amount > 0), 1 activate (amount must equal the scheduled one), 2 cancel." }),
   arg("amount", num("u64"), { label: "Amount", formatter: sol, docs: "Lamports." })]));
instructions.push(ix("setSecuritySuite", 52, "Pool Governance: Security Suite",
  "Pool governance: {action} security suite {suiteId} ({minQueries} proof queries, {cacheSlots} cache slots). More queries apply now; fewer queries wait 48 h.",
  ["Op 52 (lifecycle.rs set_security_suite). Data: 52 || action u8 || suite u8 || min queries u8 || cache slots u16 (6 B). Valid (valid_suite): (3, 28, 0) T128 or (4, 42, 0) T192, both without a cache (Freeze 2 P1a; the cached suites 1 and 2 are refused, guard 57). Timelock state: Config [92..104]."],
  govAccounts(GOV_DOC),
  [arg("action", link("timelockAction"), { label: "Action", docs: "0 set now or schedule, 1 activate, 2 cancel." }),
   arg("suiteId", num("u8"), { label: "Suite", formatter: raw, docs: "3 = T128, 4 = T192 (no cache)." }),
   arg("minQueries", num("u8"), { label: "Queries", formatter: raw, docs: "28 or 42." }),
   arg("cacheSlots", num("u16"), { label: "Cache Slots", formatter: raw, docs: "0 (no-cache suites only)." })]));
instructions.push(ix("setContribution", 60, "Pool Governance: Exit Contribution",
  "Pool governance: {action} per-exit contribution {newContribution} (at most 0.001 SOL). A lower one, or zero, applies now; a higher one waits 48 h.",
  ["Op 60 (lifecycle.rs set_contribution). Data: 60 || action u8 || value u64 (10 B). Above 1,000,000 lamports is guard 75. Timelock state: Config pending_contrib [112..120], eta [120..128]."],
  govAccounts(GOV_DOC),
  [arg("action", link("timelockAction"), { label: "Action", docs: "0 set now or schedule, 1 activate, 2 cancel." }),
   arg("newContribution", num("u64"), { label: "Contribution", formatter: sol, docs: "Lamports per public exit." })]));
const moveAccounts = [
  acc("config", { w: true, label: "Pool Config", skip: "withAdditionalMetadata", docs: "Config PDA." }),
  acc("float", { w: true, label: "Pool Float", skip: "withAdditionalMetadata", docs: "Float PDA." }),
  acc("governance", { s: true, label: "Governance Vault", docs: GOV_DOC }),
  acc("destination", { w: true, label: "Destination", docs: "Stored at schedule; activate needs the same address." }),
];
instructions.push(ix("withdrawContributions", 61, "Pool Governance: Withdraw Contributions",
  "Pool governance: {action} withdrawal of collected exit contributions to {destination}. Schedule starts a 48 h wait; activate pays after it, to the same destination; cancel clears it. " + MOVE_SLOT,
  ["Op 61 (lifecycle.rs move_float kind 61). Data: 61 || action u8 (2 B), 4 accounts. " + MOVE_DOC + " Pays min(contributions, float above rent + reserved); nothing to pay is guard 73."],
  moveAccounts, [arg("action", link("moveAction"), { label: "Action", docs: "0 schedule, 1 activate, 2 cancel." })]));
instructions.push(ix("migrateFloat", 62, "Pool Governance: Move Whole Float",
  "Pool governance: {action} moving all of the pool float above rent, principal and contributions, and any pool lamports above rent and tracked deposits, to {destination}. Schedule starts a 48 h wait; activate needs no open sessions and the same destination; cancel clears it. " + MOVE_SLOT + " User deposits stay in the pool.",
  ["Op 62 (lifecycle.rs move_float kind 62). Data: 62 || action u8 (2 B), 5 accounts (the pool PDA is the 5th; 4 accounts are refused, guard 52). " + MOVE_DOC + " Activate needs reserved == 0 and outstanding == 0 (guard 73).",
   "Pool surplus = pool lamports - rent - tracked deposits (Pool [92..100]), so donations to the pool PDA can leave but deposits cannot."],
  [...moveAccounts, acc("pool", { w: true, label: "Pool", skip: "withAdditionalMetadata", docs: "Pool PDA [b\"pool-r4\"] (writable, 104 B): its surplus moves too." })],
  [arg("action", link("moveAction"), { label: "Action", docs: "0 schedule, 1 activate, 2 cancel." })]));

instructions.push(ix("setSessionDeadline", 63, "Pool Governance: Session Deadline",
  "Pool governance: {action} session deadline {newDeadline} slots (750 to 9,000, about 5 minutes to 1 hour). Every change waits 48 h, shorter or longer. Sessions keep the deadline they were born with.",
  ["Op 63 (lifecycle.rs set_session_deadline). Data: 63 || action u8 || deadline u16 (4 B), 2 accounts. Action 0 schedules (replacing any pending), 1 activates (value must equal the pending one, after eta), 2 cancels. Out of [750, 9,000] at the proposal or at activation is guard 88. Timelock state: Config session_deadline [168..170], pending [170..172], eta [172..180]."],
  govAccounts(GOV_DOC),
  [arg("action", link("moveAction"), { label: "Action", docs: "0 schedule, 1 activate, 2 cancel." }),
   arg("newDeadline", num("u16"), { label: "Deadline", formatter: raw, docs: "Slots, 750..=9,000." })]));
const PAUSE_DOC = "Ops 57, 58 (lifecycle.rs set_paused). Data: the op byte only (1 B), 2 accounts. Writes Config paused [180] and nothing else; effective at once, no expiry. While paused: no new deposit (op 53, guard 96), no top-up session birth (op 43 sign 1, guard 96), and op 41 on a top-up moves nothing (PAUSE_REFUSED; op 45 returns the stake). Exits, appends, refunds, closes and reclaims are not paused.";
instructions.push(ix("pause", 57, "Pool Governance: Pause Entries",
  "Pool governance: pause new value entering the pool, starting now. New deposits and top-ups are refused until governance unpauses; withdrawals and refunds keep working. No funds move.",
  [PAUSE_DOC], govAccounts(GOV_DOC), []));
instructions.push(ix("unpause", 58, "Pool Governance: Resume Entries",
  "Pool governance: end the pause, starting now. New deposits and top-ups are accepted again. No funds move.",
  [PAUSE_DOC], govAccounts(GOV_DOC), []));
instructions.push(ix("openNextTree", 65, "Open Next Note Tree",
  "Open the next note tree (the one after the active tree) as its standby. {payer} pays its rent; no fee, nothing is paid back. Allowed once the active tree is at least 60% full and no next tree exists. Moves no pool funds. Anyone may send this.",
  ["Op 65 (lifecycle.rs open_next_tree, V7 rollover). Data: 65 (1 B), 5 accounts (guard 100 otherwise). The active tree must be the one Pool [100..104] names, valid and unsealed (guard 99), at least 60% full (5 x next >= 3 x capacity) with no standby (guard 100).",
   "The new tree must be PDA [b\"notetree-r4\", active + 1 u32 LE], writable, System-owned and empty (it may already hold lamports; guard 101). Writes the header (capacity copied from the active tree) and the empty root, then sets the active tree's standby flag [27]."],
  [acc("payer", { w: true, s: true, label: "Rent From", docs: "Any signer (guard 2); pays the new tree's rent shortfall (10,240 B)." }),
   acc("pool", { skip: "always", docs: "Pool PDA, read-only: active tree id [100..104] (guard 3)." }),
   acc("activeTree", { w: true, skip: "always", docs: "The active NoteTree PDA (writable: its standby flag is set)." }),
   acc("newTree", { w: true, label: "New Note Tree", skip: "withAdditionalMetadata", docs: "NoteTree PDA [b\"notetree-r4\", active + 1 u32 LE] (created)." }),
   acc("systemProgram", { skip: "always", docs: "System program (guard 22)." })],
  []));
instructions.push(ix("setFeeDestination", 66, "Pool Governance: Fee Wallet",
  "Pool governance: make {feeDestination} the fee wallet the Config names, starting now. Fees taken after this go there; no stored funds move. The all-zero address (11111111111111111111111111111111) sends fees to the pool float again.",
  ["Op 66 (lifecycle.rs set_fee_destination, V7 7.7). Data: 66 || address 32 B (33 B). Writes Config fee_dest [181..213]; effective at once, no timelock.",
   "Zero address: 2 accounts [config, governance]. Any other address: 3 accounts, the third the proposed wallet itself (read-only is enough), which must be that address, System-owned, data-less and on the ed25519 curve, so a key-backed wallet and never a PDA (guard 98). Wrong count or data length: guard 52."],
  [...govAccounts(GOV_DOC),
   acc("feeWallet", { opt: true, skip: "always", docs: "The proposed fee wallet (= feeDestination), read-only. Omitted for the zero address." })],
  [arg("feeDestination", pubkey(), { label: "Fee Wallet", docs: "The fee wallet the Config will name; all zero = none (fees go to the Float)." })],
  { optionalAccountStrategy: "omitted" }));

instructions.push(ix("handOverGovernance", 67, "Pool Governance: Hand Over",
  "Hand the pool's governance to vault {vault} (settings {newConfig}), signed by the governance vault {governance}. Pending pool schedules are cancelled. No funds move.",
  ["Op 67 (lifecycle.rs hand_over_governance, DESIGN-HANDOVER-SIMPLE.md V7 r4). Data: 67 || vault 32 B (33 B), 3 accounts (guard 52 otherwise). Its own ordinary proposal of the governance vault, waiting that vault's own time lock.",
   "The signer is the governance vault (guard 51); the vault is not it (guard 52); the third account is a live layout-5 vault config of the vault program (owner 71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK, 5,120 B, type 1, version 5, the PDA of its id by its stored bump) whose vault PDA [config, 'vault'] by its stored bump is exactly that vault (guard 103). Then Config [8..40] = vault and every pending schedule is cleared (cap, float target, suite, contribution, move, deadline, offer slot)."],
  [acc("config", { w: true, label: "Pool Config", skip: "withAdditionalMetadata", docs: "Config PDA [b\"config-r4\"]." }),
   acc("governance", { s: true, label: "Governance Vault", docs: "The governance vault in Config [8..40]. Signs only through CPI from an approved vault proposal." }),
   acc("newConfig", { label: "New Vault Settings", docs: "The new governance vault's layout-5 config, owned by the vault program 71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK; read-only." })],
  [arg("vault", pubkey(), { label: "New Vault", docs: "The new governance vault (32 B): the vault PDA of newConfig." })]));

const enumType = (name, docs, labels) => ({
  kind: "definedTypeNode", name, docs: [docs],
  type: { kind: "enumTypeNode", size: num("u8"), variants: labels.map(([n, l]) => ({ kind: "enumEmptyVariantTypeNode", name: n, formatter: { kind: "enumVariantFormatterNode", variantLabel: l } })) },
});
const definedTypes = [
  enumType("sessionRole", "Session account role (lifecycle.rs ROLES). Role 4 (cache) is retired: op 43 refuses it (guard 27).", [["input", "input"], ["progress", "setup progress"], ["output", "setup output"], ["session", "session"], ["cache", "proof cache"], ["query", "query buffer (stake)"]]),
  enumType("timelockAction", "Ops 49, 50, 52, 60: 0 sets a safer value now or schedules a riskier one (48 h), 1 activates a scheduled one, 2 cancels it.", [["setOrSchedule", "Set or schedule"], ["activate", "Activate scheduled"], ["cancel", "Cancel scheduled"]]),
  enumType("moveAction", "Ops 51, 61, 62 (one shared move slot) and op 63 (its own slot): 0 schedules (48 h), 1 activates, 2 cancels.", [["schedule", "Schedule"], ["activate", "Activate"], ["cancel", "Cancel"]]),
  enumType("exitKind", "Op 43 role 3 declared sign (the proof's public sign): 0 public exit, 1 top-up.", [["publicExit", "a public exit"], ["topUp", "a top-up from the session payer"]]),
];

// Errors: ProgramError::Custom(100 + guard id) from lifecycle.rs check(); 20 and 30 from lib.rs. Literal ids at SOURCE_COMMIT:
// 1-15, 17-31, 33, 36-45 (16 went with the cache suites; 34 is no longer used: op 45 before the deadline is G_RECLAIM_EARLY 81).
const GUARDS = {
  1: "SessionDataShape: session op data is not 65 bytes, or not 14 accounts (op 41: 14 or 15 with the fee wallet; plus the instructions sysvar last)", 2: "PayerNotSigner: the session payer must sign and be writable",
  3: "WrongPool: not the pool PDA", 4: "WrongNullifier: not the nullifier PDA for this note", 5: "WrongSessionAccount: a session account is not this payer's PDA",
  6: "CloseNoNullifier: close needs the note's nullifier", 7: "CloseNotPaid: the note is not paid yet", 8: "NotProgramOwned: account not owned by the pool program",
  9: "SessionNotOwned: session accounts not owned by the pool program", 10: "InputDigest: input does not hash to the digest", 11: "SetupIncomplete: proof setup not finished",
  12: "SetupOutput: setup output does not match", 13: "SessionSize: session account has the wrong size", 14: "AttachConflict: already attached differently or not clean",
  15: "QueriesIncomplete: not attached, a query receipt is missing, or a capped session has not sealed all five cap trees", 17: "PublicCount: proof has the wrong public-input count",
  18: "NullifierHash: nullifier hash does not match the proof", 19: "PoolLayout: pool account has the wrong size or version", 20: "RecipientEncoding: proof recipient or flag out of range",
  21: "RecipientMismatch: destination is not the proven recipient", 22: "SystemProgram: not the System program", 23: "NullifierAccount: nullifier account malformed",
  24: "NoteTaken: the note is already paid or reserved by another session", 25: "NullifierStatus: bad nullifier status", 26: "CreateDataShape: op 43 data or accounts have the wrong shape",
  27: "BadRole: role above 5", 28: "BadInputLength: input length 0 or above 12,800", 29: "WrongTarget: not the role PDA", 30: "AccountTooLarge: account already larger than its role",
  31: "TargetNotEmpty: role PDA already in use", 33: "StakeOwnerMustSign: only the payer may take back a stake with no session",
  36: "Prerequisite: prerequisite account wrong or not writable", 37: "UploadDataShape: op 46 data or accounts have the wrong shape, or not this payer's session PDA", 38: "UploadRole: only input or query buffer",
  39: "UploadTarget: not this payer's PDA", 40: "UploadProgress: not this payer's progress PDA", 41: "UploadRange: write past the end", 42: "InputFrozen: setup already started",
  43: "InputWritten: input bytes already written", 44: "SessionPolicy: session-family account mismatch", 45: "SetupPayerNotSigner: the session payer must sign",
};
const errors = [];
for (const [id, text] of Object.entries(GUARDS)) {
  const [name, message] = text.split(": ");
  errors.push({ kind: "errorNode", name: name[0].toLowerCase() + name.slice(1), code: 100 + Number(id), message, docs: [`lifecycle.rs check(${id}, ..) -> Custom(${100 + Number(id)}).`] });
}
// Named guards at HEAD (lifecycle.rs const G_*), with the source's doc comment where it has one.
const G_IDS = [
  ["G_FLOAT_SHORT", 46, "The pool float cannot front this session's rent."],
  ["G_BAD_FLOAT", 47, "Not the float PDA, or it is malformed."],
  ["G_BAD_CONFIG", 48, "Not the config PDA, or it is malformed."],
  ["G_BAD_INIT", 49, "Init data or accounts malformed, or already initialized."],
  ["G_BAD_TOPUP", 50, "Top-up data or accounts malformed, or amount 0."],
  ["G_NOT_GOVERNANCE", 51, "Signer is not the governing vault."],
  ["G_BAD_GOV_DATA", 52, "Governance data or accounts malformed."],
  ["G_NO_PENDING_CAP", 53, "Nothing scheduled that matches this value, the shared move slot is taken, or the cancel names another op's move."],
  ["G_TIMELOCK_ACTIVE", 54, "The 48 h wait has not ended."],
  ["G_FLOAT_WITHDRAW_FLOOR", 55, "Withdrawal would take the float below rent plus session reserves."],
  ["G_PHASE_ORDER", 56, "Session account created out of phase order."],
  ["G_BAD_SUITE", 57, "Not a valid security suite."],
  ["G_BAD_PUB_AMOUNT", 58, "Proven public amount out of range or above the largest exit."],
  ["G_TOPUP_RECIPIENT", 59, "A top-up's recipient must be the payer."],
  ["G_BAD_DEPOSIT", 60, "Deposit data or accounts malformed, or another payer for this leaf."],
  ["G_BAD_NOTETREE", 61, "Not the note-tree PDA, or it is malformed."],
  ["G_VALUE_CAP", 62, "Tracked deposits would exceed the value cap."],
  ["G_TREE_FULL", 63, "The note tree is at its deposit high-water mark."],
  ["G_MIN_DEPOSIT", 66, "Deposit below 0.01 SOL."],
  ["G_UNKNOWN_ROOT", 64, "The proof root is not in the 256-root ring at session birth."],
  ["G_BELOW_MIN_EXIT", 74, "Public exit above zero and below the live contribution."],
  ["G_CONTRIB_LOCKED", 72, "Op 51 would spend contributed lamports. Only op 61, after the timelock, may."],
  ["G_SESSIONS_ACTIVE", 73, "Migrate or contribution withdrawal would take lamports an active session still has reserved."],
  ["G_CONTRIB_CAP", 75, "Contribution above `MAX_CONTRIB_LAMPORTS`."],
  ["G_DEPOSIT_BIND", 65, "Claimed commitment does not equal `commit_note(pre, transferred amount)`."],
  ["G_REFUND_OPEN", 76, "Op 56 while this pending leaf can still be appended."],
  ["G_EXIT_COST", 78, "A relayed exit cannot cover this suite's reimbursement ceiling plus the contribution."],
  ["G_DEPOSIT_RELAY", 79, "A relayed pending deposit was appended or refunded as if the depositor had paid the rent."],
  ["G_DECLARE", 80, "The proof's public fields or nullifier hash, or a later grow, do not match the declaration stored at session birth."],
  ["G_RECLAIM_EARLY", 81, "Op 45 before the deadline, and this is not a lost race. The payer may sign; a stranger may not. If another session paid the note, attach first (op 39), or wait for the deadline."],
  ["G_CLOSE_UNBOUND", 82, "Op 42 before the session is attached, or with a nullifier hash other than the one it bound."],
  ["G_RECLAIM_DECLARED", 86, "Op 45 names a nullifier hash other than the one the session declared at birth (G19)."],
  ["G_BIRTH_NULLIFIER", 85, "Op 43 session: account 8 is not the nullifier PDA of the declared hash, so birth cannot read whether the note is paid."],
  ["G_DEPOSIT_SIGS", 84, "Op 55 would count more than 4 signature units for this deposit. Resend the append with fewer signers."],
  ["G_ROOT_PIN", 67, "Proof root is not the root copied from the pool when the session reached full size."],
  ["G_PIN_EXPIRED", 68, "The session is past its deadline (`session_deadline`, Config's value at birth; default 9,000 slots, about one hour)."],
  ["G_NOT_FINALIZED", 69, "Op 41 before op 40. The session has not been marked finalized."],
  ["G_SEALED", 87, "Op 46 writes the stake/query buffer after a cap tree was sealed (the sealed nodes live there)."],
  ["G_BAD_DEADLINE", 88, "Op 63 deadline outside [DEADLINE_MIN_SLOTS, DEADLINE_MAX_SLOTS], at the proposal or at activation; or Config holds one."],
  ["G_SESSION_LAYOUT", 89, "A full session whose tail has an unknown layout version or query mode."],
  ["G_FEE_ONLY_ACCOUNT", 90, "A fee-only payout names an a[9] other than the float PDA."],
  ["G_FEE_ONLY_RANGE", 91, "A fee-only spend's amount is outside its range."],
  ["G_ZERO_SPEND", 92, "A spend that moves nothing: zero amount, or a zero top-up at fee 0."],
  ["G_BORN_PAID", 93, "Op 43 session birth declares a note that is already paid (status 2). Refused, not recorded as late."],
  ["G_NEXT_TREE_MISSING", 94, "The append's last slot (capacity - 1) is written only when the next tree exists. Nothing changes: op 65 opens the next tree, then the same call succeeds."],
  ["G_EXIT_RENT", 95, "A relayed exit must leave the recipient at least the rent of an empty account after the fee and the worst-case K."],
  ["G_PAUSED", 96, "Op 53 admission or a top-up session birth (op 43, sign 1) while paused."],
  ["G_PAUSE_REFUSED", 97, "Op 41 on a session whose top-up payout a pause already refused. Final: op 45 returns the stake."],
  ["G_FEE_DEST", 98, "The fee wallet passed is not Config's `fee_dest` (or one is passed while none is set, or none while one is). Op 66: the new destination is not a System-owned, data-less, on-curve wallet at that address."],
  ["G_NOT_ACTIVE_TREE", 99, "An append target (op 41 a[12], op 55's tree) is not the active tree, or the tree is sealed."],
  ["G_OPEN_TREE", 100, "Op 65: the active tree is below 60% full or already has a standby, or the instruction is malformed."],
  ["G_BAD_NEW_TREE", 101, "Op 65: the new tree account is not PDA(active + 1), or not an empty System account, or not writable."],
  ["G_GOV_DEST", 103, "Op 67: the third account is not a live layout-5 vault config of the vault program whose vault is the new vault (its reserved bytes 16..24, 1044..1048 and 4736..5120 zero, as the vault program's own check)."],
  ["G_WRONG_PROGRAM", 102, "Any lifecycle op on a program id other than the compiled one."],
  ["G_NOT_UPGRADE_AUTH", 70, "Init signer is not the program's upgrade authority. None (immutable) is rejected: an authority-less program would make init permissionless again."],
];
for (const [cname, id, message] of G_IDS) {
  const name = cname.slice(2).toLowerCase().replace(/_([a-z])/g, (_, c) => c.toUpperCase());
  errors.push({ kind: "errorNode", name, code: 100 + id, message, docs: [`lifecycle.rs ${cname} = ${id} -> Custom(${100 + id}).`] });
}
errors.push({ kind: "errorNode", name: "queryRejected", code: 20, message: "A proof query did not verify", docs: ["lib.rs query_full, query_cap -> Custom(20)."] });
errors.push({ kind: "errorNode", name: "setupRejected", code: 30, message: "A proof setup step did not verify", docs: ["lib.rs setup_lab -> Custom(30)."] });
errors.push({ kind: "errorNode", name: "queryFullRefused", code: 23, message: "Op 23 needs an attached session of a valid suite in query mode 0 or 1", docs: ["lib.rs query_full -> Custom(23)."] });
errors.push({ kind: "errorNode", name: "capsNotSealed", code: 24, message: "Op 24 needs an attached session in capped mode with all five cap trees sealed", docs: ["lib.rs query_cap op 24 -> Custom(24)."] });
errors.push({ kind: "errorNode", name: "sealRefused", code: 25, message: "Op 25: wrong session mode, tree already sealed, or the cap proof did not verify", docs: ["lib.rs query_cap op 25 -> Custom(25)."] });
errors.sort((a, b) => a.code - b.code);
const codes = errors.map((e) => e.code);
if (new Set(codes).size !== codes.length) throw new Error("duplicate error code");

const idl = {
  kind: "rootNode", standard: "codama", version: "1.0.0",
  program: {
    kind: "programNode", name: "redactedPqPool", publicKey: PROGRAM_ID, version: "0.1.0", origin: "handPacked",
    docs: [
      "Redacted post-quantum privacy pool: Codama IDL with sRFC 39 clear-signing display metadata.",
      `Read from the V7 pool ${SOURCE_COMMIT} (pool/program/src/lib.rs, lifecycle.rs; program ${PROGRAM_COMMIT}), production feature set querylab without monolith.`,
      `Counted session ops (23-25, 30-37, 39-41, 43 roles 0-3, 46) and the relayed op 55 need the instructions sysvar ${IX_SYSVAR}; without it they fail with ProgramError::UnsupportedSysvar, not a Custom code.`,
      "Op 55 has two nodes with the same data (appendDeposit 7-8 accounts, appendRelayedDeposit 9-10 accounts); pick the node by account count. Op 56 with 5 accounts is relayed or carries the active tree, decided by Pool.active on chain.",
      "publicKey is the localnet test id [0x9e; 32] (lifecycle.rs LOCALNET_PDAS). Devnet and mainnet builds compile their own id and refuse any other (guard 102): replace it with the deployed program ID before publishing.",
      "Note on Custom(144): lifecycle.rs policy_with_bumps returns Custom(144) for a bad bump, the same code as guard 44.",
    ],
    accounts: [], instructions, definedTypes, pdas: [], errors,
  },
  additionalPrograms: [],
};
fs.writeFileSync(path.join(here, "redacted-pq-pool.codama.json"), JSON.stringify(idl, null, 2) + "\n");
console.log(`wrote ${instructions.length} instructions, ${errors.length} errors`);
