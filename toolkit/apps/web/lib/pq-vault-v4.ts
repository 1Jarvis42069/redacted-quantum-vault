import { VAULT_LOCALNET } from "../../../packages/vault-sdk/src/local-deployment.ts";
import { execGovTail, refuseLoaderRouteKeys } from "../../../packages/vault-sdk/src/instructions.ts";
// Redacted PQ vault v4 client core (program 71ZhJnYa…, ~/redacted-pq-vault branch v4, launch-plan/V4-DESIGN.md).
// Byte-for-byte mirror of the program's layouts, instruction data and the 211-byte approval message.
// v4 executes ANY committed instruction set as the system-owned vault PDA [config, "vault"]; members WOTS-sign
// a message rebuilt from on-chain fields only, so the client must re-read the proposal + buffer from chain
// before signing (never trust a proposer's description).
import { PublicKey, TransactionInstruction, SystemProgram } from "@solana/web3.js";
import { sha256 } from "@noble/hashes/sha256";

export const PQ_V4_PROGRAM_ID = new PublicKey(VAULT_LOCALNET?.program ?? "71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK");

export const IX = { CREATE_MULTISIG: 3, APPROVE: 5, CANCEL: 8, PROPOSE_EXEC: 11, APPEND_CHUNK: 12, FINALIZE: 13, EXECUTE_EXEC: 14, PROPOSE_CONFIG: 15, EXECUTE_CONFIG: 16, PROPOSE_INTENT: 17, EXECUTE_INTENT: 18, RETIRE: 19, PROPOSE_CONFIG_AS_MEMBER: 20 } as const;
export const KIND_EXEC = 0;
export const KIND_CONFIG = 1;
export const KIND_INTENT = 2;
export const MAX_MEMBERS = 8;
export const MAX_PROPOSERS = 4;
export const MAX_ALLOWLIST = 16;
export const FLAG_OPEN_MODE = 1; // the vault may call any program
/** Members' signature format: one-time hash signatures with 4-bit digits (lib/pq-wots16.ts). 1 was the devnet format
 *  until 11 November 2026; the program refuses it. */
export const SCHEME_WOTS_K256_W16 = 2;
export const DOMAIN_TAG = new TextEncoder().encode("redacted-pq-vault:approve:v5");
export const CANCEL_DELAY_SECS = 3600;
export const COUNT0_CANCEL_MIN_AGE_SECS = 120; // upgraded program: a listed device cancels a proposal nobody approved only once it is this old
/** An upload still unfinished after this long can be cleared by anyone (program: state.rs UPLOAD_WINDOW_SECS). */
export const UPLOAD_WINDOW_SECS = 3600;
export const MIN_EXEC_WINDOW_SECS = 3600;
export const MAX_VALIDITY_SECS = 30 * 86_400;
export const MAX_PAYLOAD = 10_200; // bytes of one proposal's payload

// ---- layouts (src/state.rs) ----
export const C = { TYPE: 0, VERSION: 1, BUMP: 2, VAULT_BUMP: 3, THRESHOLD: 4, MEMBER_COUNT: 5, MEMBER_MASK: 6, FLAGS: 7, PROPOSER_COUNT: 8, ALLOWLIST_COUNT: 9, TIME_LOCK: 12, OPEN_NONCE: 16, LAST_NONCE: 24, MULTISIG_ID: 32, VAULT: 64, SCHEME: 96, SLOT_EPOCH: 104, LEAVES: 136, PROPOSERS: 392, ALLOWLIST: 520, SETTINGS_EPOCH: 1032, SPACE: 1088 } as const;
export const P = { TYPE: 0, BUMP: 1, KIND: 2, STATUS: 3, COUNT: 4, BITMAP: 5, MASK_SNAP: 6, THRESHOLD_SNAP: 7, TIME_LOCK: 8, BUF_LEN: 12, BUF_WRITTEN: 16, NONCE: 24, CREATED_AT: 32, VALID_UNTIL: 40, THRESHOLD_AT: 48, LAST_APPROVAL: 56, CONFIG: 64, PROPOSER: 96, BUFFER: 128, PAYLOAD_HASH: 192, SPACE: 512 } as const;
export const BUFFER_HEADER = 40;

const u16 = (v: number) => Uint8Array.of(v & 255, v >> 8);
const u32 = (v: number) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); return b; };
const u64 = (v: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, v, true); return b; };
const i64 = (v: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigInt64(0, v, true); return b; };
const cat = (...parts: Uint8Array[]) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
const dv = (d: Uint8Array) => new DataView(d.buffer, d.byteOffset, d.byteLength);

// ---- PDAs (seed totals 32/37/40/46 B are distinct, invariant I13) ----
export const configPda = (multisigId: Uint8Array) => PublicKey.findProgramAddressSync([multisigId], PQ_V4_PROGRAM_ID)[0];
export const vaultPda = (config: PublicKey) => PublicKey.findProgramAddressSync([config.toBuffer(), Buffer.from("vault")], PQ_V4_PROGRAM_ID)[0];
export const proposalPda = (config: PublicKey, nonce: bigint) => PublicKey.findProgramAddressSync([config.toBuffer(), u64(nonce)], PQ_V4_PROGRAM_ID)[0];
export const bufferPda = (config: PublicKey, nonce: bigint) => PublicKey.findProgramAddressSync([config.toBuffer(), u64(nonce), Buffer.from("buffer")], PQ_V4_PROGRAM_ID)[0];

// ---- account decoders ----
export type ConfigView = {
  threshold: number; memberCount: number; memberMask: number; flags: number; timeLockSecs: number;
  openNonce: bigint; lastNonce: bigint; multisigId: Uint8Array; vault: PublicKey;
  schemes: number[]; slotEpochs: number[]; leaves: Uint8Array[]; proposers: PublicKey[]; allowlist: PublicKey[];
  settingsEpoch: number; // how many settings changes the vault has carried out (the upgraded program counts them; 0 in a vault that had none since)
};
export function decodeConfig(d: Uint8Array): ConfigView {
  if (d.length !== C.SPACE || d[C.TYPE]! !== 1 || d[C.VERSION]! !== 4) throw new Error("not a v4 vault config");
  const v = dv(d);
  return {
    threshold: d[C.THRESHOLD]!, memberCount: d[C.MEMBER_COUNT]!, memberMask: d[C.MEMBER_MASK]!, flags: d[C.FLAGS]!,
    timeLockSecs: v.getUint32(C.TIME_LOCK, true), openNonce: v.getBigUint64(C.OPEN_NONCE, true), lastNonce: v.getBigUint64(C.LAST_NONCE, true),
    multisigId: d.slice(C.MULTISIG_ID, C.MULTISIG_ID + 32), vault: new PublicKey(d.slice(C.VAULT, C.VAULT + 32)),
    schemes: [...d.slice(C.SCHEME, C.SCHEME + 8)],
    slotEpochs: Array.from({ length: 8 }, (_, i) => v.getUint32(C.SLOT_EPOCH + 4 * i, true)),
    settingsEpoch: v.getUint32(C.SETTINGS_EPOCH, true),
    leaves: Array.from({ length: 8 }, (_, i) => d.slice(C.LEAVES + 32 * i, C.LEAVES + 32 * i + 32)),
    proposers: Array.from({ length: d[C.PROPOSER_COUNT]! }, (_, i) => new PublicKey(d.slice(C.PROPOSERS + 32 * i, C.PROPOSERS + 32 * i + 32))),
    allowlist: Array.from({ length: d[C.ALLOWLIST_COUNT]! }, (_, i) => new PublicKey(d.slice(C.ALLOWLIST + 32 * i, C.ALLOWLIST + 32 * i + 32))),
  };
}
export type ProposalView = {
  kind: number; status: "uploading" | "active"; count: number; bitmap: number; timeLockSecs: number; bufferLen: number; bufferWritten: number;
  nonce: bigint; createdAt: bigint; validUntil: bigint; thresholdReachedAt: bigint; lastApprovalAt: bigint; proposer: PublicKey; buffer: PublicKey;
  payloadHash: Uint8Array;
};
export function decodeProposal(d: Uint8Array): ProposalView {
  if (d.length !== P.SPACE || d[P.TYPE]! !== 2) throw new Error("not a v4 proposal");
  const v = dv(d);
  return {
    kind: d[P.KIND]!, status: d[P.STATUS]! === 1 ? "active" : "uploading", count: d[P.COUNT]!, bitmap: d[P.BITMAP]!,
    timeLockSecs: v.getUint32(P.TIME_LOCK, true), bufferLen: v.getUint32(P.BUF_LEN, true), bufferWritten: v.getUint32(P.BUF_WRITTEN, true),
    nonce: v.getBigUint64(P.NONCE, true), createdAt: v.getBigInt64(P.CREATED_AT, true), validUntil: v.getBigInt64(P.VALID_UNTIL, true),
    thresholdReachedAt: v.getBigInt64(P.THRESHOLD_AT, true), lastApprovalAt: v.getBigInt64(P.LAST_APPROVAL, true), proposer: new PublicKey(d.slice(P.PROPOSER, P.PROPOSER + 32)),
    buffer: new PublicKey(d.slice(P.BUFFER, P.BUFFER + 32)), payloadHash: d.slice(P.PAYLOAD_HASH, P.PAYLOAD_HASH + 32),
  };
}

/** This Mac, or an address on the home network (the preview server, owner 2026-11-12: "see how they would fit on a
 *  computer and a phone"): never a public host. */
export const LOCAL_HOST = /^(localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})$/;
/** The network the vault screens work on. One build serves both: in a browser on this Mac (localhost) it is the
 *  devnet copy, in a browser anywhere else it is mainnet. Outside a browser (the test scripts): devnet unless
 *  PQ_V4_NET=mainnet. It differs between server and browser, so a screen shows what depends on it only once mounted. */
export const NET: "devnet" | "mainnet" = VAULT_LOCALNET ? "devnet" : typeof window === "undefined" ? (process.env.PQ_V4_NET === "mainnet" ? "mainnet" : "devnet")
  : LOCAL_HOST.test(window.location.hostname) ? "devnet" : "mainnet";
/** The cluster byte that ends every signed approval (program: state.rs CLUSTER; the mainnet program is built with
 *  `--features mainnet` and verifies 1), so an approval given on one network is no signature on the other. */
export const CLUSTER = NET === "mainnet" ? 1 : 0;
/** Whether the vault program on this network carries the upgrade of November 2026 (program branch `v4-fixes`). With it:
 *  what a member signs to open a settings change names no proposal number (so the same signature can be sent again
 *  after a listed device has moved the number, and nobody can retire it while it can still open; it names the vault's
 *  count of settings changes instead, so it is good only for the settings its member saw); such an opening may
 *  take the place of an open proposal that nobody has approved; a vault's id is tied to the device that creates it
 *  (`vaultId`), so nobody else can create the vault first; and a listed device waits 120 s before it can cancel a
 *  proposal nobody approved. Both networks have it since 2026-11-14. A page from before that (the other kind) opens
 *  and creates nothing against the upgraded program: it has to be reloaded. The program must never go back to a
 *  build from before the upgrade (SECURITY.md, invariant 9). */
export const UPGRADED = typeof window === "undefined" && process.env.PQ_V4_UPGRADED ? process.env.PQ_V4_UPGRADED === "1" : true; // mainnet was upgraded on 2026-11-14 (devnet earlier that day). Outside a browser a test can still say which program it talks to (PQ_V4_UPGRADED=0 or 1)
/** Whether the vault program on this network is the v5 build (config layout 5, ONE-PUSH-DESIGN-v4.md): the ONE switch
 *  the mainnet upgrade checklist flips, in the same change that follows the upgrade. Where it is on, Setup creates v5
 *  vaults (CreateMultisig5, tag 33; lib/v5-setup) and NEVER v4 ones (the v5 build refuses tag 3: PROGRESS-v4 81), and a
 *  v4 vault can be moved to layout 5 (lib/v4-migrate MIGRATES is this). Where it is off, Setup creates v4 vaults with
 *  tag 3 exactly as before, and nothing offers the move: the old program has no tag 33 and no move. A constant per
 *  network, never read from chain: an RPC's answer must not decide which program a page sends to. Devnet runs the v5
 *  build (PROGRESS 74). Mainnet: on from site r18, for V6 5a8c089 (mainnet ELF b7a74a35…2f45, reviewer sign-off M2).
 *  A site build with this on must go live only AFTER that upgrade has landed on mainnet: against the old program the
 *  v5 create and the move are refused. */
export const PROGRAM5: Record<"devnet" | "mainnet", boolean> = { devnet: true, mainnet: true };
/** Spend limits (exec payload version 3, program branch spend-limits, owner 2026-11-16): every exec proposal carries
 *  the most each vault holding may lose, and the program refuses an execution that loses more. On a network whose
 *  program does not have it yet, version 3 is refused as malformed, so this says per network which one the site speaks.
 *  Devnet and mainnet both have it since 2026-11-16. */
export const LIMITS = typeof window === "undefined" && process.env.PQ_V4_LIMITS ? process.env.PQ_V4_LIMITS === "1" : true; // both networks since 2026-11-16 (mainnet slot 470279028, build sha256 3a232767…)
/** What stands in the place of the proposal's number in a member's opening on the upgraded program (src/message.rs
 *  OPENING, opening_number): a bit no proposal number has, and with it the vault's count of settings changes carried out. */
export const OPENING = 1n << 63n;
const ID_TAG = new TextEncoder().encode("redacted-pq-vault:id:v1");
/** The id of the vault that device `creator` may create with `salt` (program: create_multisig.rs). Only that device
 *  can: the program makes the same hash from the address that signs the create. */
export const vaultId = (creator: PublicKey, salt: Uint8Array) => sha256(cat(ID_TAG, creator.toBytes(), salt));

/** What a seat carries (src/state.rs advance_seat): the member's current one-time key hashed together with the link
 *  that takes its place once that key has signed. A member makes all their keys when they join and gives the vault
 *  only the first link, so nobody else ever chooses a member's next key. */
export const seatLink = (key: Uint8Array, next: Uint8Array) => sha256(cat(key, next));

/** The exact 211 bytes the member in seat `slot` signs (src/message.rs): the on-chain proposal, the link their seat
 *  moves to (`next`), and the seat itself. */
export function approveMessage(config: PublicKey, vault: PublicKey, proposalData: Uint8Array, slot: number, next: Uint8Array): Uint8Array {
  const p = proposalData;
  return cat(DOMAIN_TAG, PQ_V4_PROGRAM_ID.toBytes(), config.toBytes(), vault.toBytes(),
    p.slice(P.NONCE, P.NONCE + 8), Uint8Array.of(p[P.KIND]!), next,
    p.slice(P.PAYLOAD_HASH, P.PAYLOAD_HASH + 32), p.slice(P.VALID_UNTIL, P.VALID_UNTIL + 8), p.slice(P.TIME_LOCK, P.TIME_LOCK + 4), Uint8Array.of(CLUSTER, slot));
}

/** The 211 bytes a member signs to open a settings change that is not on chain yet (program instruction 20): the
 *  message an approval of that proposal carries, built from what the proposal will hold. On the upgraded program
 *  they carry, in the number's place, OPENING and `o.settings`: the vault's count of settings changes as it has it now
 *  (`settingsEpoch`), whatever number the proposal gets (`o.nonce` is then not signed). So the opening is good for
 *  the vault's settings as the member saw them and for whichever number comes next, and for nothing once the members
 *  have carried out another settings change: see UPGRADED. */
export function openingMessage(config: PublicKey, vault: PublicKey, o: { nonce: bigint; settings: number; validUntil: bigint; timeLockSecs: number; payload: Uint8Array }, slot: number, next: Uint8Array): Uint8Array {
  const p = new Uint8Array(P.SPACE);
  p[P.KIND] = KIND_CONFIG; p.set(u32(o.timeLockSecs), P.TIME_LOCK); p.set(u64(UPGRADED ? OPENING | BigInt(o.settings) : o.nonce), P.NONCE); p.set(i64(o.validUntil), P.VALID_UNTIL); p.set(sha256(o.payload), P.PAYLOAD_HASH);
  return approveMessage(config, vault, p, slot, next);
}

// ---- exec payload (§3.1) ----
export type PayloadKey = { pubkey: PublicKey; isWritable: boolean; isSigner: boolean };
// A stretch of one instruction's data that the members leave open (payload version 2, §3.1a): the approved payload
// holds zeros there and whoever executes supplies the bytes. The v2 program allows this only inside calls to the
// pool account it still names. These screens do not start that spend. Private SOL uses the pool at /pool.
// `annex`: bytes the members approve along with the payload and the program never reads (the sealed plan from which a
// member's device makes that proof).
export type PayloadFill = { ix: number; offset: number; length: number };
export type PayloadOpen = { fills: PayloadFill[]; annex: Uint8Array };
/** Encode instructions the vault will run. The vault is the only allowed signer; key order = first use.
 *  With `open`, the payload is version 2: the open stretches are zeroed here, whatever `ixs` holds there.
 *  With `limits` (account address → the most it may lose, in its own unit), version 3: version 2's trailer, then the
 *  limits. A vault holding the proposal writes to with no limit may lose nothing (program execute.rs check_limits). */
export function encodeExecPayload(vault: PublicKey, ixs: TransactionInstruction[], open?: PayloadOpen, limits?: Map<string, bigint>): { payload: Uint8Array; keys: PayloadKey[] } {
  const keys: PayloadKey[] = [];
  const idx = (k: PublicKey) => { let i = keys.findIndex((x) => x.pubkey.equals(k)); if (i < 0) { keys.push({ pubkey: k, isWritable: false, isSigner: false }); i = keys.length - 1; } return i; };
  const encoded: Uint8Array[] = [];
  for (const ix of ixs) {
    const accs = ix.keys.map((m) => {
      const i = idx(m.pubkey);
      keys[i]!.isWritable ||= m.isWritable;
      if (m.isSigner) {
        if (!m.pubkey.equals(vault)) throw new Error(`only the vault can sign; ${m.pubkey.toBase58()} asked to`);
        keys[i]!.isSigner = true;
      }
      return i;
    });
    const p = idx(ix.programId);
    const data = new Uint8Array(ix.data);
    for (const f of open?.fills ?? []) if (f.ix === encoded.length) {
      if (f.length < 1 || f.offset + f.length > data.length) throw new Error("an open stretch lies outside its instruction");
      data.fill(0, f.offset, f.offset + f.length);
    }
    encoded.push(cat(Uint8Array.of(p, accs.length), Uint8Array.from(accs), u32(data.length), data));
  }
  if (keys.length > 56) throw new Error(`too many accounts (${keys.length} > 56)`);
  const fills = [...(open?.fills ?? [])].sort((a, b) => a.ix - b.ix || a.offset - b.offset); // the order the program wants, and the order the bytes are sent in at execution
  if (fills.some((f) => f.ix >= ixs.length)) throw new Error("an open stretch names an instruction that is not there");
  const trailer = open || limits ? [Uint8Array.of(fills.length), ...fills.map((f) => cat(Uint8Array.of(f.ix), u16(f.offset), u16(f.length))), u16(open?.annex.length ?? 0), open?.annex ?? new Uint8Array()] : [];
  if (limits) {
    const lim = keys.map((k, i) => [i, limits.get(k.pubkey.toBase58())] as const).filter(([, m]) => m !== undefined && m > 0n) as [number, bigint][];
    for (const a of limits.keys()) if (!keys.some((k) => k.pubkey.toBase58() === a)) throw new Error(`a spend limit names ${a}, which the proposal does not use`);
    trailer.push(Uint8Array.of(lim.length), ...lim.map(([i, m]) => cat(Uint8Array.of(i), u64(m))));
  }
  const payload = cat(Uint8Array.of(limits ? 3 : open ? 2 : 1, keys.length), ...keys.map((k) => k.pubkey.toBytes()),
    Uint8Array.from(keys.map((k) => (k.isWritable ? 1 : 0) | (k.isSigner ? 2 : 0))), Uint8Array.of(ixs.length), ...encoded, ...trailer);
  return { payload, keys };
}

/** Keys committed in a payload, in order, with their writable flag — what ExecuteExec must be given. */
export function payloadKeys(payload: Uint8Array): PayloadKey[] {
  const n = payload[1]!;
  return Array.from({ length: n }, (_, i) => {
    const f = payload[2 + 32 * n + i]!;
    return { pubkey: new PublicKey(payload.slice(2 + 32 * i, 34 + 32 * i)), isWritable: (f & 1) !== 0, isSigner: (f & 2) !== 0 };
  });
}

// ---- instructions ----
export function createMultisigIx(o: {
  payer: PublicKey; multisigId: Uint8Array; threshold: number; leaves: Uint8Array[]; timeLockSecs: number;
  proposers: PublicKey[]; allowlist: PublicKey[]; openMode?: boolean;
  salt?: Uint8Array; // upgraded program: `multisigId` must be vaultId(payer, salt), and the salt ends the data
}): TransactionInstruction {
  const n = o.leaves.length;
  const schemes = new Uint8Array(8).fill(0, 0); schemes.fill(SCHEME_WOTS_K256_W16, 0, n);
  const leaves = new Uint8Array(256); o.leaves.forEach((l, i) => leaves.set(l, 32 * i));
  const props = new Uint8Array(128); o.proposers.forEach((p, i) => props.set(p.toBytes(), 32 * i));
  const data = cat(Uint8Array.of(IX.CREATE_MULTISIG), o.multisigId, Uint8Array.of(o.threshold, n, o.openMode ? 1 : 0, o.proposers.length),
    u32(o.timeLockSecs), new Uint8Array(32) /* ed25519 co-signer: always zero (hybrid removed) */, schemes, leaves, props,
    Uint8Array.of(o.allowlist.length), ...o.allowlist.map((a) => a.toBytes()), ...(o.salt ? [o.salt] : []));
  const config = configPda(o.multisigId);
  return new TransactionInstruction({ programId: PQ_V4_PROGRAM_ID, data: Buffer.from(data), keys: [
    { pubkey: o.payer, isSigner: true, isWritable: true }, { pubkey: config, isSigner: false, isWritable: true },
    { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
  ] });
}

export function proposeIx(o: {
  kind: number; proposer: PublicKey; config: PublicKey; nonce: bigint; validUntil: bigint; payloadLen: number;
  inline: Uint8Array; finalize: boolean;
}): TransactionInstruction {
  const disc = o.kind === KIND_CONFIG ? IX.PROPOSE_CONFIG : o.kind === KIND_INTENT ? IX.PROPOSE_INTENT : IX.PROPOSE_EXEC;
  const data = cat(Uint8Array.of(disc), u64(o.nonce), i64(o.validUntil),
    u32(o.payloadLen), Uint8Array.of(o.finalize ? 1 : 0), o.inline);
  return new TransactionInstruction({ programId: PQ_V4_PROGRAM_ID, data: Buffer.from(data), keys: [
    { pubkey: o.proposer, isSigner: true, isWritable: true }, { pubkey: o.config, isSigner: false, isWritable: true },
    { pubkey: proposalPda(o.config, o.nonce), isSigner: false, isWritable: true }, { pubkey: bufferPda(o.config, o.nonce), isSigner: false, isWritable: true },
    { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
  ] });
}

export function appendChunkIx(o: { proposer: PublicKey; config: PublicKey; nonce: bigint; offset: number; chunk: Uint8Array; finalize: boolean }): TransactionInstruction {
  return new TransactionInstruction({ programId: PQ_V4_PROGRAM_ID, data: Buffer.from(cat(Uint8Array.of(IX.APPEND_CHUNK, o.finalize ? 1 : 0), u32(o.offset), o.chunk)), keys: [
    { pubkey: o.proposer, isSigner: true, isWritable: false }, { pubkey: o.config, isSigner: false, isWritable: false },
    { pubkey: proposalPda(o.config, o.nonce), isSigner: false, isWritable: true }, { pubkey: bufferPda(o.config, o.nonce), isSigner: false, isWritable: true },
  ] });
}

/** A proposal as the transactions that carry it, to be sent in order: one when the payload fits, otherwise the rest
 *  follows in pieces and the last piece closes it. */
export function proposeTxs(o: { kind: number; proposer: PublicKey; config: PublicKey; nonce: bigint; validUntil: bigint; payload: Uint8Array }): TransactionInstruction[][] {
  const FIRST = 2_800, NEXT = 3_200, p = o.payload; // what a 4,096-byte transaction has room for
  const txs = [[proposeIx({ ...o, payloadLen: p.length, inline: p.subarray(0, FIRST), finalize: p.length <= FIRST })]];
  for (let at = FIRST; at < p.length; at += NEXT) txs.push([appendChunkIx({ proposer: o.proposer, config: o.config, nonce: o.nonce, offset: at, chunk: p.subarray(at, at + NEXT), finalize: at + NEXT >= p.length })]);
  return txs;
}

/** A member opens a settings change from a device that is not listed (program instruction 20): the proposal and that
 *  member's approval of it in one instruction, so without their one-time signature over exactly this change nothing
 *  is opened. `payer` is any funded address; it pays the proposal's rent and gets it back. Settings changes only.
 *  `replace` (upgraded program): the open proposal, which nobody has approved, whose place this change takes: its
 *  number and the device that paid for it (it gets that rent back). */
export function proposeConfigAsMemberIx(o: { payer: PublicKey; config: PublicKey; nonce: bigint; validUntil: bigint; payload: Uint8Array; slot: number; next: Uint8Array; signature: Uint8Array;
  replace?: { nonce: bigint; proposer: PublicKey } }): TransactionInstruction {
  const ix = proposeIx({ kind: KIND_CONFIG, proposer: o.payer, config: o.config, nonce: o.nonce, validUntil: o.validUntil, payloadLen: o.payload.length, inline: o.payload, finalize: true });
  ix.data = Buffer.from(cat(Uint8Array.of(IX.PROPOSE_CONFIG_AS_MEMBER, o.slot), o.next, o.signature, ix.data.subarray(1)));
  if (o.replace) ix.keys.push(...[proposalPda(o.config, o.replace.nonce), bufferPda(o.config, o.replace.nonce), o.replace.proposer].map((pubkey) => ({ pubkey, isSigner: false, isWritable: true })));
  return ix;
}

/** The proposal number inside a signed approval message. */
export const messageNonce = (message: Uint8Array) => dv(message).getBigUint64(DOMAIN_TAG.length + 96, true);

/** `next`: the link the seat moves to, as signed. The approval replaces the member's key in the vault the moment it counts. */
export function approveIx(config: PublicKey, nonce: bigint, slot: number, next: Uint8Array, signature: Uint8Array): TransactionInstruction {
  return new TransactionInstruction({ programId: PQ_V4_PROGRAM_ID, data: Buffer.from(cat(Uint8Array.of(IX.APPROVE, slot), next, signature)), keys: [
    { pubkey: config, isSigner: false, isWritable: true }, { pubkey: proposalPda(config, nonce), isSigner: false, isWritable: true },
  ] });
}

/** Move a seat off a key whose signature is public but never counted (its proposal was cancelled, replaced or expired
 *  first). Anyone can send it: `message` is the approval that key signed, and the seat moves to the link named in it.
 *  `open`: the open proposal, when the message carries its number without being its approval (a member signed to open
 *  a settings change and another proposal took the number); the program compares the two. */
export function retireIx(config: PublicKey, slot: number, signature: Uint8Array, message: Uint8Array, open?: PublicKey): TransactionInstruction {
  return new TransactionInstruction({ programId: PQ_V4_PROGRAM_ID, data: Buffer.from(cat(Uint8Array.of(IX.RETIRE, slot), signature, message)), keys: [
    { pubkey: config, isSigner: false, isWritable: true }, ...(open ? [{ pubkey: open, isSigner: false, isWritable: false }] : []),
  ] });
}

/** `fill`: the bytes for the payload's open stretches, one after another in the payload's order (version 2 only). */
export function executeExecIx(o: { config: PublicKey; vault: PublicKey; nonce: bigint; proposer: PublicKey; keys: PayloadKey[]; fill?: Uint8Array }): TransactionInstruction {
  return new TransactionInstruction({ programId: PQ_V4_PROGRAM_ID, data: Buffer.from(cat(Uint8Array.of(IX.EXECUTE_EXEC), u64(o.nonce), o.fill ?? new Uint8Array(0))), keys: [
    { pubkey: o.config, isSigner: false, isWritable: true }, { pubkey: proposalPda(o.config, o.nonce), isSigner: false, isWritable: true },
    { pubkey: bufferPda(o.config, o.nonce), isSigner: false, isWritable: true }, { pubkey: o.vault, isSigner: false, isWritable: false },
    { pubkey: o.proposer, isSigner: false, isWritable: true },
    ...o.keys.map((k) => ({ pubkey: k.pubkey, isSigner: false, isWritable: k.isWritable })),
    ...execGovTail(o.keys), // V7 r4: the governance pointer for a loader step, re-checked at execute (vault-sdk instructions.ts)
  ] });
}

export function executeConfigIx(o: { config: PublicKey; nonce: bigint; proposer: PublicKey }): TransactionInstruction {
  return new TransactionInstruction({ programId: PQ_V4_PROGRAM_ID, data: Buffer.from(cat(Uint8Array.of(IX.EXECUTE_CONFIG), u64(o.nonce))), keys: [
    { pubkey: o.config, isSigner: false, isWritable: true }, { pubkey: proposalPda(o.config, o.nonce), isSigner: false, isWritable: true },
    { pubkey: bufferPda(o.config, o.nonce), isSigner: false, isWritable: true }, { pubkey: o.proposer, isSigner: false, isWritable: true },
  ] });
}

export function cancelIx(o: { config: PublicKey; nonce: bigint; proposer: PublicKey; signer?: PublicKey }): TransactionInstruction {
  const keys = [
    { pubkey: o.config, isSigner: false, isWritable: true }, { pubkey: proposalPda(o.config, o.nonce), isSigner: false, isWritable: true },
    { pubkey: bufferPda(o.config, o.nonce), isSigner: false, isWritable: true }, { pubkey: o.proposer, isSigner: false, isWritable: true },
  ];
  if (o.signer) keys.push({ pubkey: o.signer, isSigner: true, isWritable: false });
  return new TransactionInstruction({ programId: PQ_V4_PROGRAM_ID, data: Buffer.from(cat(Uint8Array.of(IX.CANCEL), u64(o.nonce))), keys });
}

// ---- swap intents (src/intent.rs, src/instructions/swap.rs) ----
// Members approve TERMS (sell up to amountIn of inMint for at least minOut of outMint, only via these routers); the route
// is chosen at execute time and runs signed by a per-intent swap authority that never sees the vault.
export const swapAuthorityPda = (config: PublicKey, nonce: bigint) =>
  PublicKey.findProgramAddressSync([config.toBuffer(), u64(nonce), Buffer.from("swap")], PQ_V4_PROGRAM_ID)[0];

export function encodeIntentPayload(o: { inMint: PublicKey; outMint: PublicKey; inTokenProgram: PublicKey; outTokenProgram: PublicKey; amountIn: bigint; minOut: bigint; routers: PublicKey[] }): Uint8Array {
  if (o.routers.length < 1 || o.routers.length > 4) throw new Error("1-4 routers");
  return cat(Uint8Array.of(1), o.inMint.toBytes(), o.outMint.toBytes(), o.inTokenProgram.toBytes(), o.outTokenProgram.toBytes(),
    u64(o.amountIn), u64(o.minOut), Uint8Array.of(o.routers.length), ...o.routers.map((r) => r.toBytes()));
}

/** ExecuteIntent: `route` = the fresh route's instructions; they may only sign as the swap authority (or an outer signer). */
export function executeIntentIx(o: {
  config: PublicKey; vault: PublicKey; nonce: bigint; proposer: PublicKey; execMinOut: bigint;
  vaultIn: PublicKey; vaultOut: PublicKey; escrowIn: PublicKey; escrowOut: PublicKey;
  inMint: PublicKey; outMint: PublicKey; inTokenProgram: PublicKey; outTokenProgram: PublicKey; route: TransactionInstruction[];
  /** Version 2 only: the bytes for the pre block's open ranges, and the keys of the pre block and the deposit template, in order. */
  v2?: { fill: Uint8Array; preKeys: PayloadKey[]; templateKeys: TemplateKey[] };
}): TransactionInstruction {
  const swapAuth = swapAuthorityPda(o.config, o.nonce);
  const routeKeys: { pubkey: PublicKey; isSigner: boolean; isWritable: boolean }[] = [];
  // Inside a route only the swap authority signs, and the program gives it that by seeds: no route account is a
  // signer of the outer transaction, and a route instruction that needs any other signature fails.
  const at = (k: PublicKey, w: boolean) => {
    let i = routeKeys.findIndex((x) => x.pubkey.equals(k));
    if (i < 0) { routeKeys.push({ pubkey: k, isSigner: false, isWritable: false }); i = routeKeys.length - 1; }
    routeKeys[i]!.isWritable ||= w;
    return i;
  };
  const enc = o.route.map((ix) => {
    const bad = ix.keys.find((m) => m.isSigner && !m.pubkey.equals(swapAuth));
    if (bad) throw new Error(`a swap route cannot use the signature of ${bad.pubkey.toBase58()}: only the swap's own authority signs inside a route`);
    const accs = ix.keys.map((m) => at(m.pubkey, m.isWritable));
    const p = at(ix.programId, false);
    return cat(Uint8Array.of(p, accs.length), Uint8Array.from(accs), u32(ix.data.length), new Uint8Array(ix.data));
  });
  // Version 2: the program finds the System program and the Rings pool for its own calls anywhere in the list.
  refuseLoaderRouteKeys(routeKeys.map((k) => k.pubkey)); // V7 B1b: never the loader or V6's own ProgramData (program LoaderDenied)
  if (o.v2) { at(SystemProgram.programId, false); at(RINGS_POOL, false); }
  const data = cat(Uint8Array.of(IX.EXECUTE_INTENT), u64(o.nonce), u64(o.execMinOut), ...(o.v2 ? [u16(o.v2.fill.length), o.v2.fill] : []), Uint8Array.of(o.route.length), ...enc);
  const native = (k: PublicKey) => k.equals(o.vault); // a native-SOL side: the vault itself stands in for its token account
  const w = (pubkey: PublicKey) => ({ pubkey, isSigner: false, isWritable: true });
  const r = (pubkey: PublicKey) => ({ pubkey, isSigner: false, isWritable: false });
  return new TransactionInstruction({ programId: PQ_V4_PROGRAM_ID, data: Buffer.from(data), keys: [
    w(o.config), w(proposalPda(o.config, o.nonce)), w(bufferPda(o.config, o.nonce)), r(o.vault), w(o.proposer), r(swapAuth),
    w(o.vaultIn), w(o.vaultOut), w(o.escrowIn), w(o.escrowOut), r(o.inMint), r(o.outMint), r(o.inTokenProgram), r(o.outTokenProgram),
    ...(o.v2 ? [...o.v2.preKeys.map((k) => ({ pubkey: k.pubkey, isSigner: false, isWritable: k.isWritable })),
      ...o.v2.templateKeys.map((k) => ({ pubkey: k.pubkey, isSigner: false, isWritable: k.isWritable || native(k.pubkey) }))] : []),
    ...routeKeys,
  ] });
}

// ---- config-change payload (src/payload.rs ConfigChange): the whole resulting settings, not a diff ----
export type ConfigChangeView = { threshold: number; removeMask: number; add: { slot: number; leaf: Uint8Array }[]; timeLockSecs: number; flags: number; proposers: PublicKey[]; allowlist: PublicKey[] };
export function encodeConfigPayload(o: ConfigChangeView): Uint8Array {
  const add = [...o.add].sort((a, b) => a.slot - b.slot);
  const addMask = add.reduce((m, a) => m | (1 << a.slot), 0);
  return cat(Uint8Array.of(1, o.threshold, o.removeMask, addMask), ...add.map((a) => a.leaf), Uint8Array.from(add.map(() => SCHEME_WOTS_K256_W16)),
    u32(o.timeLockSecs), Uint8Array.of(o.flags, o.proposers.length), ...o.proposers.map((p) => p.toBytes()),
    Uint8Array.of(o.allowlist.length), ...o.allowlist.map((a) => a.toBytes()));
}
export function decodeConfigPayload(p: Uint8Array): ConfigChangeView {
  const slots = Array.from({ length: MAX_MEMBERS }, (_, i) => i).filter((i) => p[3]! & (1 << i));
  let o = 4;
  const add = slots.map((slot) => { const leaf = p.slice(o, o + 32); o += 32; return { slot, leaf }; });
  o += slots.length; // schemes
  const timeLockSecs = dv(p).getUint32(o, true), flags = p[o + 4]!, pc = p[o + 5]!; o += 6;
  const proposers = Array.from({ length: pc }, () => { const k = new PublicKey(p.slice(o, o + 32)); o += 32; return k; });
  const ac = p[o]!; o += 1;
  const allowlist = Array.from({ length: ac }, () => { const k = new PublicKey(p.slice(o, o + 32)); o += 32; return k; });
  return { threshold: p[1]!, removeMask: p[2]!, add, timeLockSecs, flags, proposers, allowlist };
}

const execBody = (payload: Uint8Array) => {
  const keys = payloadKeys(payload);
  let o = 2 + 33 * keys.length;
  const n = payload[o]!; o += 1;
  const ixs = Array.from({ length: n }, () => {
    const prog = payload[o]!, nAcc = payload[o + 1]!; o += 2;
    const accs = [...payload.slice(o, o + nAcc)]; o += nAcc;
    const len = dv(payload).getUint32(o, true); o += 4;
    const data = payload.slice(o, o + len); o += len;
    return new TransactionInstruction({ programId: keys[prog]!.pubkey, data: Buffer.from(data), keys: accs.map((i) => keys[i]!) });
  });
  return { ixs, end: o };
};
/** The instructions committed in an exec payload — what a member's screen must show before they sign. In a version 2
 *  payload the open stretches read as zeros; `execPayloadOpen` says where they are. */
export const decodeExecPayload = (payload: Uint8Array): TransactionInstruction[] => execBody(payload).ixs;
/** What a version 2 payload leaves open, and its annex. null = version 1: nothing is open. */
export function execPayloadOpen(payload: Uint8Array): PayloadOpen | null {
  const t = execTrailer(payload);
  return t && (payload[0] === 2 || t.open.fills.length) ? t.open : null; // a version 3 payload with nothing open: null, like version 1
}
const execTrailer = (payload: Uint8Array) => {
  if (payload[0] !== 2 && payload[0] !== 3) return null;
  let o = execBody(payload).end;
  const d = dv(payload), fills = Array.from({ length: payload[o++]! }, () => { const f = { ix: payload[o]!, offset: d.getUint16(o + 1, true), length: d.getUint16(o + 3, true) }; o += 5; return f; });
  const len = d.getUint16(o, true), annex = payload.slice(o + 2, o + 2 + len); o += 2 + len;
  const keys = payloadKeys(payload), limits = new Map<string, bigint>();
  if (payload[0] === 3) for (let k = 0, n = payload[o++]!; k < n; k++, o += 9) limits.set(keys[payload[o]!]!.pubkey.toBase58(), d.getBigUint64(o + 1, true));
  return { open: { fills, annex }, limits };
};
/** The spend limits a version 3 payload carries (address → most it may lose); null for versions 1 and 2, which allow
 *  no loss at all once the program has spend limits. */
export const execPayloadLimits = (payload: Uint8Array): Map<string, bigint> | null => (payload[0] === 3 ? execTrailer(payload)!.limits : null);
/** The instructions with the open stretches filled in: what the vault runs when `fill` is sent at execution. */
export function filledExecIxs(payload: Uint8Array, fill: Uint8Array): TransactionInstruction[] {
  const ixs = decodeExecPayload(payload); let at = 0;
  for (const f of execPayloadOpen(payload)?.fills ?? []) { ixs[f.ix]!.data.set(fill.subarray(at, at + f.length), f.offset); at += f.length; }
  if (at !== fill.length) throw new Error("the bytes do not match the payload's open stretches");
  return ixs;
}

export type IntentView = { inMint: PublicKey; outMint: PublicKey; inTokenProgram: PublicKey; outTokenProgram: PublicKey; amountIn: bigint; minOut: bigint; routers: PublicKey[];
  version: 1 | 2; flags: number; pre: Uint8Array | null; template: { keys: TemplateKey[]; data: Uint8Array } | null };

// ---- swap intent version 2 (src/intent.rs, program swap-v2): one proposal = one swap ----
// Flags: the in side is native SOL (the program wraps it) / the out side is native SOL (unwraps it) / the input comes
// from the private balance (the pre block, an exec payload run as the vault first) / the output goes into the private
// balance (the Rings deposit template, its amount written by the program = everything received).
export const IN_NATIVE = 1, OUT_NATIVE = 2, IN_PRIVATE = 4, OUT_PRIVATE = 8;
export const NATIVE_MINT = new PublicKey("So11111111111111111111111111111111111111112");
const RINGS_POOL = new PublicKey("ring1GaLCuJnkUMVkX2JeZLTTX17wKsV4fZmPVzXANW"); // the program writes deposits only to this one (src/state.rs)
/** Template flags are 1 = signer, 2 = writable (the reverse of an exec payload's key flags). */
export type TemplateKey = { pubkey: PublicKey; isSigner: boolean; isWritable: boolean };
export function encodeIntentV2(o: { flags: number; inMint: PublicKey; outMint: PublicKey; inTokenProgram: PublicKey; outTokenProgram: PublicKey;
  amountIn: bigint; minOut: bigint; routers: PublicKey[]; pre?: Uint8Array; template?: { keys: TemplateKey[]; data: Uint8Array } }): Uint8Array {
  if (o.routers.length < 1 || o.routers.length > 4) throw new Error("1-4 routers");
  if (!!(o.flags & IN_PRIVATE) !== !!o.pre || !!(o.flags & OUT_PRIVATE) !== !!o.template) throw new Error("the private sides and their blocks do not match");
  const tpl = o.template ? cat(Uint8Array.of(o.template.keys.length), ...o.template.keys.map((k) => cat(k.pubkey.toBytes(), Uint8Array.of((k.isSigner ? 1 : 0) | (k.isWritable ? 2 : 0)))),
    u16(o.template.data.length), o.template.data) : null;
  return cat(Uint8Array.of(2, o.flags), o.inMint.toBytes(), o.outMint.toBytes(), o.inTokenProgram.toBytes(), o.outTokenProgram.toBytes(),
    u64(o.amountIn), u64(o.minOut), Uint8Array.of(o.routers.length), ...o.routers.map((r) => r.toBytes()),
    ...(o.pre ? [u16(o.pre.length), o.pre] : []), ...(tpl ? [u16(tpl.length), tpl] : []));
}
export function decodeIntentPayload(p: Uint8Array): IntentView {
  const k = (o: number) => new PublicKey(p.slice(o, o + 32));
  if (p[0] === 1) return { inMint: k(1), outMint: k(33), inTokenProgram: k(65), outTokenProgram: k(97), amountIn: dv(p).getBigUint64(129, true), minOut: dv(p).getBigUint64(137, true),
    routers: Array.from({ length: p[145]! }, (_, i) => k(146 + 32 * i)), version: 1, flags: 0, pre: null, template: null };
  if (p[0] !== 2) throw new Error("a swap of an unknown version");
  const flags = p[1]!, n = p[146]!;
  let o = 147 + 32 * n;
  const take = () => { const len = dv(p).getUint16(o, true); const b = p.slice(o + 2, o + 2 + len); o += 2 + len; return b; };
  const pre = flags & IN_PRIVATE ? take() : null;
  let template: IntentView["template"] = null;
  if (flags & OUT_PRIVATE) {
    const t = take(), na = t[0]!;
    const keys = Array.from({ length: na }, (_, i) => ({ pubkey: new PublicKey(t.slice(1 + 33 * i, 33 + 33 * i)), isSigner: (t[33 + 33 * i]! & 1) !== 0, isWritable: (t[33 + 33 * i]! & 2) !== 0 }));
    const dl = dv(t).getUint16(1 + 33 * na, true);
    template = { keys, data: t.slice(3 + 33 * na, 3 + 33 * na + dl) };
  }
  if (o !== p.length) throw new Error("a swap payload with bytes left over");
  return { inMint: k(2), outMint: k(34), inTokenProgram: k(66), outTokenProgram: k(98), amountIn: dv(p).getBigUint64(130, true), minOut: dv(p).getBigUint64(138, true),
    routers: Array.from({ length: n }, (_, i) => k(147 + 32 * i)), version: 2, flags, pre, template };
}

// ---- events: the program logs `PQ4`, a tag, then fields ("Program data: <b64> <b64> …") ----
export const EVENT = { 1: "Vault created", 2: "Proposed", 3: "Proposal finalized", 4: "Approved", 5: "Executed", 6: "Settings changed", 7: "Cancelled", 8: "Swap executed", 9: "Key retired" } as const;
export type VaultEvent = { tag: number; name: string; nonce?: bigint; fields: Uint8Array[] };
export function parseEvents(logs: string[]): VaultEvent[] {
  const out: VaultEvent[] = [];
  for (const line of logs) {
    if (!line.startsWith("Program data: UFE0 ")) continue;
    const f = line.slice(14).split(" ").map((s) => Uint8Array.from(Buffer.from(s, "base64")));
    const tag = f[1]?.[0] ?? 0;
    out.push({ tag, name: EVENT[tag as keyof typeof EVENT] ?? `Event ${tag}`, nonce: tag !== 1 && f[2]?.length === 8 ? dv(f[2]).getBigUint64(0, true) : undefined, fields: f.slice(2) });
  }
  return out;
}
