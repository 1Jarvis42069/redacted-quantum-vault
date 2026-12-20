// Every v5 instruction (ONE-PUSH-DESIGN-v4.md 1.8 with its corrections; ONE-PUSH-NOTES.md increments 3 to 12 and
// item 34; program src/instructions/{create5,propose5,approve5,veto5,lane5,execute5,cancel5,retire5}.rs, swap.rs).
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { sha256 } from "@noble/hashes/sha256";
import { ID_TAG, IX5, KIND_EXEC, KIND_INTENT, LANE_BIT, LEGACY_MSG_LEN, MAX_ADVANCE, MAX_MEMBERS, MAX_PAYLOAD, MSG6_LEN, PROGRAM_ID, SYSTEM_PROGRAM, WOTS_SIG_LEN } from "./constants.ts";
import { cat, i64, u16, u32, u64, u8 } from "./bytes.ts";
import type { PayloadKey, TemplateKey } from "./payload.ts";
import { LOADER_UPGRADEABLE, programDataPda } from "./loader.ts";
import { GOV_POINTER } from "./governance.ts";

// ---- PDAs ----
export const vaultId = (creator: PublicKey, salt: Uint8Array) => {
  if (salt.length !== 32) throw new Error("the salt is 32 bytes");
  return sha256(cat(ID_TAG, creator.toBytes(), salt));
};
export const configPda = (multisigId: Uint8Array) => PublicKey.findProgramAddressSync([multisigId], PROGRAM_ID)[0];
export const vaultPda = (config: PublicKey) => PublicKey.findProgramAddressSync([config.toBuffer(), Buffer.from("vault")], PROGRAM_ID)[0];
/** Queue index, or LANE_BIT | lane index (1.6). */
export const proposalPda = (config: PublicKey, idx: bigint) => PublicKey.findProgramAddressSync([config.toBuffer(), u64(idx)], PROGRAM_ID)[0];
export const bufferPda = (config: PublicKey, idx: bigint) => PublicKey.findProgramAddressSync([config.toBuffer(), u64(idx), Buffer.from("buffer")], PROGRAM_ID)[0];
export const draftPda = (config: PublicKey, payer: PublicKey, draftId: number) =>
  PublicKey.findProgramAddressSync([config.toBuffer(), Buffer.from("draft"), payer.toBuffer(), u32(draftId)], PROGRAM_ID)[0];
export const swapAuthorityPda = (config: PublicKey, idx: bigint) => PublicKey.findProgramAddressSync([config.toBuffer(), u64(idx), Buffer.from("swap")], PROGRAM_ID)[0];

const W = (pubkey: PublicKey) => ({ pubkey, isSigner: false, isWritable: true });
const R = (pubkey: PublicKey) => ({ pubkey, isSigner: false, isWritable: false });
const S = (pubkey: PublicKey, isWritable: boolean) => ({ pubkey, isSigner: true, isWritable });
const ix = (data: Uint8Array, keys: { pubkey: PublicKey; isSigner: boolean; isWritable: boolean }[]) =>
  new TransactionInstruction({ programId: PROGRAM_ID, data: Buffer.from(data), keys });
const isLane = (idx: bigint) => (idx & LANE_BIT) !== 0n;
/** The governance pointer as the optional last account of an instruction that may finalize a proposal (read-only).
 *  `gov`: the proposal's vault is the governance vault the pointer names now (readGovernance, isGovernanceConfig);
 *  without it a governance vault's Upgrade or own-ProgramData tag 7 is refused at finalize (LoaderDenied 32). */
const govTail = (gov?: boolean) => (gov ? [R(GOV_POINTER)] : []);
const voteData = (seat: number, next: Uint8Array, signature: Uint8Array) => {
  if (!Number.isInteger(seat) || seat < 0 || seat >= MAX_MEMBERS) throw new Error(`seat ${seat} is not 0..7`);
  if (next.length !== 32) throw new Error("the next link is 32 bytes");
  if (signature.length !== WOTS_SIG_LEN) throw new Error(`a signature is ${WOTS_SIG_LEN} bytes`);
  return cat(u8(seat), next, signature);
};

// ---- create ----
/** CreateMultisig5 (33): data multisig_id ‖ salt ‖ policy (a ConfigChange v3 with all seven sections). */
export function createMultisig5Ix(o: { payer: PublicKey; salt: Uint8Array; policy: Uint8Array }): TransactionInstruction {
  const id = vaultId(o.payer, o.salt);
  return ix(cat(u8(IX5.CREATE_MULTISIG5), id, o.salt, o.policy), [S(o.payer, true), W(configPda(id)), R(SYSTEM_PROGRAM)]);
}

// ---- the queue: upload ----
/** Propose5 (21): kind (EXEC or INTENT) ‖ idx u64 (= last + 1) ‖ valid_until i64 ‖ payload_len u32 ‖ flags ‖ inline. */
export function propose5Ix(o: { kind: number; proposer: PublicKey; config: PublicKey; idx: bigint; validUntil: bigint; payloadLen: number; inline: Uint8Array; finalize: boolean; gov?: boolean }): TransactionInstruction {
  if (o.kind !== KIND_EXEC && o.kind !== KIND_INTENT) throw new Error("Propose5 takes EXEC or INTENT only; settings changes use the lane (OpenConfig5)");
  if (isLane(o.idx) || o.idx < 1n) throw new Error("a queue index is ≥ 1 and never has the lane bit");
  if (o.payloadLen < 1 || o.payloadLen > MAX_PAYLOAD || o.inline.length > o.payloadLen) throw new Error(`a payload is 1 to ${MAX_PAYLOAD} bytes`);
  return ix(cat(u8(IX5.PROPOSE5), u8(o.kind), u64(o.idx), i64(o.validUntil), u32(o.payloadLen), u8(o.finalize ? 1 : 0), o.inline),
    [S(o.proposer, true), W(o.config), W(proposalPda(o.config, o.idx)), W(bufferPda(o.config, o.idx)), R(SYSTEM_PROGRAM), ...govTail(o.gov && o.finalize)]);
}
/** Append5 (22): flags ‖ offset u32 ‖ chunk. */
export function append5Ix(o: { proposer: PublicKey; config: PublicKey; idx: bigint; offset: number; chunk: Uint8Array; finalize: boolean; gov?: boolean }): TransactionInstruction {
  if (!o.chunk.length) throw new Error("an empty chunk");
  return ix(cat(u8(IX5.APPEND5), u8(o.finalize ? 1 : 0), u32(o.offset), o.chunk),
    [S(o.proposer, false), R(o.config), W(proposalPda(o.config, o.idx)), W(bufferPda(o.config, o.idx)), ...govTail(o.gov && o.finalize)]);
}
/** Finalize5 (23): no data. */
export function finalize5Ix(o: { proposer: PublicKey; config: PublicKey; idx: bigint; gov?: boolean }): TransactionInstruction {
  return ix(u8(IX5.FINALIZE5), [S(o.proposer, false), R(o.config), W(proposalPda(o.config, o.idx)), R(bufferPda(o.config, o.idx)), ...govTail(o.gov)]);
}
/** A proposal as the transactions that carry it, in order (sizes as the site's proposeTxs). `gov`: see govTail. */
export function propose5Txs(o: { kind: number; proposer: PublicKey; config: PublicKey; idx: bigint; validUntil: bigint; payload: Uint8Array; gov?: boolean }): TransactionInstruction[][] {
  const FIRST = 2_800, NEXT = 3_200, p = o.payload;
  const txs = [[propose5Ix({ ...o, payloadLen: p.length, inline: p.subarray(0, FIRST), finalize: p.length <= FIRST })]];
  for (let at = FIRST; at < p.length; at += NEXT) txs.push([append5Ix({ proposer: o.proposer, config: o.config, idx: o.idx, offset: at, chunk: p.subarray(at, at + NEXT), finalize: at + NEXT >= p.length, gov: o.gov })]);
  return txs;
}

// ---- votes ----
/** Approve5 (24): seat ‖ next ‖ sig. The message is rebuilt by the program; see signer.ts approveWith. */
export const approve5Ix = (o: { config: PublicKey; idx: bigint; seat: number; next: Uint8Array; signature: Uint8Array }) =>
  ix(cat(u8(IX5.APPROVE5), voteData(o.seat, o.next, o.signature)), [W(o.config), W(proposalPda(o.config, o.idx))]);
/** Veto5 (25): as Approve5, action VETO. */
export const veto5Ix = (o: { config: PublicKey; idx: bigint; seat: number; next: Uint8Array; signature: Uint8Array }) =>
  ix(cat(u8(IX5.VETO5), voteData(o.seat, o.next, o.signature)), [W(o.config), W(proposalPda(o.config, o.idx))]);

// ---- execute ----
/** V7 r4: the governance pointer read-only after the committed keys of a payload that calls the program loader. The
 *  program re-checks a governance-only loader step (an Upgrade, or the vault program's own key) at execute against
 *  the pointer as it is then (execute.rs check_loader_accounts, gov.rs exec_keys): without it that step is refused
 *  (NotGovernance 84), and a stale proposal of a vault that is no longer governance is refused while another vault
 *  governs (cancel it, or it could run again after a hand-back while still valid). */
export const execGovTail = (keys: { pubkey: PublicKey }[]) =>
  keys.some((k) => k.pubkey.equals(LOADER_UPGRADEABLE)) && !keys.some((k) => k.pubkey.equals(GOV_POINTER)) ? [R(GOV_POINTER)] : [];
/** ExecuteExec5 (27): idx ‖ fills; config, proposal, buffer, vault, recipient (= P_PROPOSER), the committed keys, and
 *  the governance pointer when the payload calls the loader (execGovTail). */
export function executeExec5Ix(o: { config: PublicKey; vault: PublicKey; idx: bigint; recipient: PublicKey; keys: PayloadKey[]; fill?: Uint8Array }): TransactionInstruction {
  if (isLane(o.idx)) throw new Error("ExecuteExec5 takes a queue index; a lane proposal executes with ExecuteConfig5");
  return ix(cat(u8(IX5.EXECUTE_EXEC5), u64(o.idx), o.fill ?? new Uint8Array()), [
    W(o.config), W(proposalPda(o.config, o.idx)), W(bufferPda(o.config, o.idx)), R(o.vault), W(o.recipient),
    ...o.keys.map((k) => ({ pubkey: k.pubkey, isSigner: false, isWritable: k.isWritable })), ...execGovTail(o.keys),
  ]);
}

/** V7 B1b (program swap.rs route filter, LoaderDenied 32): a swap route never names the upgradeable loader or the
 *  vault program's own ProgramData. The program also refuses any other ProgramData or Buffer (a non-executable
 *  account the loader owns); telling those apart needs the account itself, so only the program checks that. */
export function refuseLoaderRouteKeys(keys: PublicKey[]): void {
  const own = programDataPda(PROGRAM_ID);
  const bad = keys.find((k) => k.equals(LOADER_UPGRADEABLE) || k.equals(own));
  if (bad) throw new Error(`a swap route cannot name ${bad.toBase58()}: the program loader and the vault program's own ProgramData never reach a router`);
}

/** ExecuteIntent5 (29): accounts and data exactly as ExecuteIntent (18). `route`: the fresh route's instructions;
 *  inside a route only the swap's own authority signs (the program signs for it by seeds). */
export function executeIntent5Ix(o: {
  config: PublicKey; vault: PublicKey; idx: bigint; recipient: PublicKey; execMinOut: bigint;
  vaultIn: PublicKey; vaultOut: PublicKey; escrowIn: PublicKey; escrowOut: PublicKey;
  inMint: PublicKey; outMint: PublicKey; inTokenProgram: PublicKey; outTokenProgram: PublicKey; route: TransactionInstruction[];
  v2?: { fill: Uint8Array; preKeys: PayloadKey[]; templateKeys: TemplateKey[] };
}): TransactionInstruction {
  if (isLane(o.idx)) throw new Error("ExecuteIntent5 takes a queue index");
  const swapAuth = swapAuthorityPda(o.config, o.idx);
  const routeKeys: { pubkey: PublicKey; isSigner: boolean; isWritable: boolean }[] = [];
  const at = (k: PublicKey, w: boolean) => {
    let i = routeKeys.findIndex((x) => x.pubkey.equals(k));
    if (i < 0) { routeKeys.push({ pubkey: k, isSigner: false, isWritable: false }); i = routeKeys.length - 1; }
    routeKeys[i]!.isWritable ||= w;
    return i;
  };
  const enc = o.route.map((r) => {
    const bad = r.keys.find((m) => m.isSigner && !m.pubkey.equals(swapAuth));
    if (bad) throw new Error(`a swap route cannot use the signature of ${bad.pubkey.toBase58()}: only the swap's own authority signs inside a route`);
    const accs = r.keys.map((m) => at(m.pubkey, m.isWritable));
    const p = at(r.programId, false);
    return cat(u8(p), u8(accs.length), Uint8Array.from(accs), u32(r.data.length), new Uint8Array(r.data));
  });
  refuseLoaderRouteKeys(routeKeys.map((k) => k.pubkey));
  if (o.v2) at(SYSTEM_PROGRAM, false); // (the retired Rings pool is no longer named: the program never read it; audit round 1, C1-03)
  const data = cat(u8(IX5.EXECUTE_INTENT5), u64(o.idx), u64(o.execMinOut), ...(o.v2 ? [u16(o.v2.fill.length), o.v2.fill] : []), u8(o.route.length), ...enc);
  const native = (k: PublicKey) => k.equals(o.vault);
  return ix(data, [
    W(o.config), W(proposalPda(o.config, o.idx)), W(bufferPda(o.config, o.idx)), R(o.vault), W(o.recipient), R(swapAuth),
    W(o.vaultIn), W(o.vaultOut), W(o.escrowIn), W(o.escrowOut), R(o.inMint), R(o.outMint), R(o.inTokenProgram), R(o.outTokenProgram),
    ...(o.v2 ? [...o.v2.preKeys.map((k) => ({ pubkey: k.pubkey, isSigner: false, isWritable: k.isWritable })),
      ...o.v2.templateKeys.map((k) => ({ pubkey: k.pubkey, isSigner: false, isWritable: k.isWritable || native(k.pubkey) }))] : []),
    ...routeKeys,
  ]);
}

// ---- the queue: leaving it ----
/** Cancel5 (30): idx; config, proposal, buffer (a lane proposal's is its bound draft), recipient (= P_PROPOSER),
 *  and for cases Z and S the listed proposer as signer. */
export function cancel5Ix(o: { config: PublicKey; idx: bigint; recipient: PublicKey; signer?: PublicKey; buffer?: PublicKey }): TransactionInstruction {
  if (isLane(o.idx) && !o.buffer) throw new Error("a lane proposal's buffer is its draft: pass buffer");
  return ix(cat(u8(IX5.CANCEL5), u64(o.idx)), [
    W(o.config), W(proposalPda(o.config, o.idx)), W(o.buffer ?? bufferPda(o.config, o.idx)), W(o.recipient), ...(o.signer ? [S(o.signer, false)] : []),
  ]);
}
/** Advance5 (32): permissionless; witnesses = the PDAs of head, head + 1, … (1 to 20). */
export function advance5Ix(o: { config: PublicKey; head: bigint; count: number }): TransactionInstruction {
  if (!Number.isInteger(o.count) || o.count < 1 || o.count > MAX_ADVANCE) throw new Error("Advance5 takes 1 to 20 witnesses");
  return ix(u8(IX5.ADVANCE5), [W(o.config), ...Array.from({ length: o.count }, (_, k) => R(proposalPda(o.config, o.head + BigInt(k))))]);
}
/** Retire5 (31): seat ‖ sig ‖ msg (245-byte v6, or a 211-byte legacy message); config, optional witness. */
export function retire5Ix(o: { config: PublicKey; seat: number; signature: Uint8Array; message: Uint8Array; witness?: PublicKey }): TransactionInstruction {
  if (o.message.length !== MSG6_LEN && o.message.length !== LEGACY_MSG_LEN) throw new Error("a retired message is 245 or 211 bytes");
  if (o.signature.length !== WOTS_SIG_LEN) throw new Error(`a signature is ${WOTS_SIG_LEN} bytes`);
  return ix(cat(u8(IX5.RETIRE5), u8(o.seat), o.signature, o.message), [W(o.config), ...(o.witness ? [R(o.witness)] : [])]);
}

// ---- the lane ----
/** DraftWrite5 (34): draft_id ‖ offset ‖ total_len ‖ chunk; payer, config, draft, system. */
export function draftWrite5Ix(o: { payer: PublicKey; config: PublicKey; draftId: number; offset: number; totalLen: number; chunk: Uint8Array }): TransactionInstruction {
  if (o.totalLen < 1 || o.totalLen > MAX_PAYLOAD || o.offset + o.chunk.length > o.totalLen) throw new Error(`a draft is 1 to ${MAX_PAYLOAD} bytes and a chunk stays inside it`);
  return ix(cat(u8(IX5.DRAFT_WRITE5), u32(o.draftId), u32(o.offset), u32(o.totalLen), o.chunk),
    [S(o.payer, true), R(o.config), W(draftPda(o.config, o.payer, o.draftId)), R(SYSTEM_PROGRAM)]);
}
export function draftWriteTxs(o: { payer: PublicKey; config: PublicKey; draftId: number; bytes: Uint8Array }): TransactionInstruction[][] {
  const STEP = 3_000, out: TransactionInstruction[][] = [];
  for (let at = 0; at < o.bytes.length; at += STEP) out.push([draftWrite5Ix({ ...o, offset: at, totalLen: o.bytes.length, chunk: o.bytes.subarray(at, at + STEP) })]);
  return out;
}
/** DraftClose5 (35): draft_id; payer, config (a seed only), draft. */
export const draftClose5Ix = (o: { payer: PublicKey; config: PublicKey; draftId: number }) =>
  ix(cat(u8(IX5.DRAFT_CLOSE5), u32(o.draftId)), [S(o.payer, true), R(o.config), W(draftPda(o.config, o.payer, o.draftId))]);
/** OpenConfig5 (26): seat ‖ next ‖ sig ‖ valid_until ‖ draft_id; the proposal is lane LANE_BIT | (last_lane + 1). */
export function openConfig5Ix(o: { payer: PublicKey; config: PublicKey; lastLane: bigint; draftId: number; seat: number; next: Uint8Array; signature: Uint8Array; validUntil: bigint }): TransactionInstruction {
  const idx = LANE_BIT | (o.lastLane + 1n);
  return ix(cat(u8(IX5.OPEN_CONFIG5), voteData(o.seat, o.next, o.signature), i64(o.validUntil), u32(o.draftId)),
    [S(o.payer, true), W(o.config), W(proposalPda(o.config, idx)), W(draftPda(o.config, o.payer, o.draftId)), R(SYSTEM_PROGRAM)]);
}
/** ExecuteConfig5 (28): idx (a lane index); config, proposal, buffer = the bound draft, recipient (= P_PROPOSER). */
export function executeConfig5Ix(o: { config: PublicKey; idx: bigint; draft: PublicKey; recipient: PublicKey }): TransactionInstruction {
  if (!isLane(o.idx)) throw new Error("ExecuteConfig5 takes a lane index (LANE_BIT | n)");
  return ix(cat(u8(IX5.EXECUTE_CONFIG5), u64(o.idx)), [W(o.config), W(proposalPda(o.config, o.idx)), W(o.draft), W(o.recipient)]);
}

