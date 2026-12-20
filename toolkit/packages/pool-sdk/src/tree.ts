import { PublicKey, TransactionInstruction, type Connection } from "@solana/web3.js";
import { readU32, readU64 } from "./bytes.ts";
import { PoolError } from "./errors.ts";
import { readNoteTree, type NoteTreeView } from "./notetree.ts";
import { decodePauseState } from "./pause.ts";
import { lifecycleIx } from "./instructions.ts";
import { recordIx, type SessionFile, type SessionIx, type SessionTreeRouting } from "./session.ts";
import {
  CONFIG_FEE_DEST_OFF, NOTE_COUNT_OFFSET, OP_OPEN_NEXT_TREE, OP_SET_FEE_DESTINATION, POOL_ACTIVE_OFF, POOL_BYTES, SYSTEM_PROGRAM,
  configPda, notetreePda, poolPda,
} from "./layout.ts";

/**
 * V7 7.7 fee wallet and 7.8 note-tree rollover, client side (pool lifecycle.rs, commits 5e178b9 and c0551f4).
 * - Tree 0 is the legacy PDA; tree k >= 1 is [b"notetree-r4", k u32 LE]. Pool[100..104] is the active tree: op 41 and
 *   op 55 append there only (Custom 199 otherwise). Op 43 birth and op 40 accept any valid tree (the note's own tree).
 * - The append that would take a tree's last slot needs the next tree open first (standby_ready, Custom 194).
 *   Op 65 opens it (anyone, from 60% fill: 5 * next >= 3 * capacity); the payer pays its rent, no fee.
 * - Config[181..213] is the fee wallet (zero = the Float). Op 41 then passes it as a[14]; op 55 passes it as its fee sink.
 */

/** Rent of one 10,240-byte note tree account on mainnet and devnet (the payer of op 65 pays it): (10240 + 128 header
 *  bytes) * 2,575 lamports per byte, the live mainnet/devnet rate verified 2026-12-15. A local test validator at the
 *  default rent (6,960 per byte) charges 72,161,280. Callers that can read the chain use
 *  getMinimumBalanceForRentExemption(NOTETREE_BYTES) (the relayer's tree opener does). */
export const NOTETREE_RENT_LAMPORTS = 26_697_600n;
/** Failure-only alert floor for the tree opener's rent wallet (coordinator 12-11: 0.0267 SOL). */
export const RENT_WALLET_ALERT_LAMPORTS = 26_700_000n;

/** How an instruction names the trees and the fee wallet. Omitted fields are the legacy pool: tree 0, no fee wallet. */
export interface TreeRouting {
  /** The tree the spent note was born in (op 43 birth a[7], op 40 a[12]). */
  noteTree?: number;
  /** Pool.active: where op 41 and op 55 append (op 41 a[12] writable, op 55 trailing account when not 0). */
  activeTree?: number;
  /** Config's fee wallet, or null/undefined for the Float. */
  feeWallet?: PublicKey | null;
}

export interface PoolState { activeTree: number; noteCount: bigint }

/** Pool account: active tree and the all-tree note counter. Anything but a 104-byte version-1 Pool is refused. */
export function readPool(pool: Uint8Array): PoolState {
  if (pool.length !== POOL_BYTES || pool[0] !== 1) throw new PoolError("BAD_POOL_STATE", `The pool account is not a ${POOL_BYTES}-byte version-1 Pool.`, null, { length: pool.length });
  return { activeTree: readU32(pool, POOL_ACTIVE_OFF), noteCount: readU64(pool, NOTE_COUNT_OFFSET) };
}

/** Config's fee wallet (op 66), or null when fees go to the Float. Refuses a Config that is not 256 bytes version 2. */
export function readFeeDestination(config: Uint8Array): PublicKey | null {
  decodePauseState(config); // the same size and version check (BAD_CONFIG_STATE)
  const raw = config.subarray(CONFIG_FEE_DEST_OFF, CONFIG_FEE_DEST_OFF + 32);
  return raw.every((b) => b === 0) ? null : new PublicKey(raw);
}

/** lifecycle.rs may_open: op 65 is allowed from 60% fill while no next tree is open. */
export function mayOpenNextTree(t: Pick<NoteTreeView, "nextIndex" | "capacity" | "standbyReady" | "sealed">): boolean {
  return !t.sealed && !t.standbyReady && 5 * t.nextIndex >= 3 * t.capacity;
}

/** lifecycle.rs refund_open: op 56 refunds only at the active tree's last slot with no next tree open. */
export function refundOpen(t: Pick<NoteTreeView, "nextIndex" | "capacity" | "standbyReady">): boolean {
  return !t.standbyReady && t.nextIndex + 1 === t.capacity;
}

/** One reading of where things go now: the active tree's header and the fee wallet. */
export interface TreeStatus {
  activeTree: number;
  noteCount: bigint;
  tree: NoteTreeView;
  feeWallet: PublicKey | null;
}

export function treeStatusFrom(pool: Uint8Array, active: Uint8Array, config: Uint8Array): TreeStatus {
  const p = readPool(pool);
  const tree = readNoteTree(active);
  if (tree.id !== p.activeTree) throw new PoolError("NOT_ACTIVE_TREE", `The tree account is tree ${tree.id}; the pool's active tree is ${p.activeTree}.`, 199, { guard: 99 });
  return { activeTree: p.activeTree, noteCount: p.noteCount, tree, feeWallet: readFeeDestination(config) };
}

/** The routing for a new op 41 / op 55 / op 56 from a status reading (noteTree is the caller's). */
export function routingOf(s: Pick<TreeStatus, "activeTree" | "feeWallet">, noteTree?: number): TreeRouting {
  return { activeTree: s.activeTree, feeWallet: s.feeWallet, ...(noteTree === undefined ? {} : { noteTree }) };
}

/** Op 65: open tree active+1. Accounts [payer s/w, pool, active tree w, new tree w, System]. No fee; the payer pays
 *  the rent shortfall of the new 10,240-byte account. Custom 200 when not allowed yet, 201 for a wrong new account,
 *  199 when `activeTree` is not Pool.active or is sealed. */
export function openNextTreeIx(programId: PublicKey, payer: PublicKey, activeTree: number): TransactionInstruction {
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: poolPda(programId), isSigner: false, isWritable: false },
      { pubkey: notetreePda(programId, activeTree), isSigner: false, isWritable: true },
      { pubkey: notetreePda(programId, activeTree + 1), isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM, isSigner: false, isWritable: false },
    ],
    data: Buffer.from([OP_OPEN_NEXT_TREE]),
  });
}

/** Op 66's wallet policy (pool r28 L1), client side: a nonzero fee wallet must be a key-backed wallet, i.e. on the
 *  ed25519 curve (never a PDA: a session, tree k, pending, nullifier, the Float, the pool, Config), System-owned and
 *  data-less. The curve is checked here; `account` is the wallet as read from chain (null: no account yet, which is
 *  fine, a wallet with 0 lamports may take fees). The program refuses anything else with Custom 198. */
export function checkFeeWallet(destination: PublicKey, account?: { owner: PublicKey | string; data: Uint8Array } | null): void {
  const refuse = (why: string) => { throw new PoolError("FEE_DEST", `The fee wallet must be an ordinary wallet address: ${why}.`, 198, { guard: 98 }); };
  if (!PublicKey.isOnCurve(destination.toBytes())) refuse(`${destination.toBase58()} is a program-derived address, not a wallet`);
  if (!account) return;
  const owner = typeof account.owner === "string" ? account.owner : account.owner.toBase58();
  if (owner !== SYSTEM_PROGRAM.toBase58()) refuse(`${destination.toBase58()} is owned by ${owner}, not the System program`);
  if (account.data.length !== 0) refuse(`${destination.toBase58()} holds data`);
}

/** checkFeeWallet against the chain (`connection` at "confirmed"). */
export async function readFeeWalletCheck(connection: Pick<Connection, "getAccountInfo">, destination: PublicKey): Promise<void> {
  checkFeeWallet(destination);
  checkFeeWallet(destination, await connection.getAccountInfo(destination, "confirmed"));
}

/** Op 66, signed by the pool's governance vault (a vault proposal): set Config's fee wallet, effective when it lands.
 *  `destination` null clears it (fees go to the Float again): accounts [config w, governance vault signer]. Any other
 *  destination (r28): [config w, governance vault signer, the wallet read-only]; it must pass checkFeeWallet (the curve
 *  here; owner and data on chain, readFeeWalletCheck). Data 66 || address (32 bytes, zero for the Float). */
export function setFeeDestinationIx(programId: PublicKey, governanceVault: PublicKey, destination: PublicKey | null): TransactionInstruction {
  if (destination) checkFeeWallet(destination);
  const data = new Uint8Array(33);
  data[0] = OP_SET_FEE_DESTINATION;
  if (destination) data.set(destination.toBytes(), 1);
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: configPda(programId), isSigner: false, isWritable: true },
      { pubkey: governanceVault, isSigner: true, isWritable: false },
      ...(destination ? [{ pubkey: destination, isSigner: false, isWritable: false }] : []),
    ],
    data: Buffer.from(data),
  });
}

/** The record buildPlan / buildRelayPlan save in SessionFile.tree. */
export function routingRecord(r: TreeRouting): SessionTreeRouting {
  return { note: r.noteTree ?? 0, active: r.activeTree ?? 0, feeWallet: r.feeWallet ? r.feeWallet.toBase58() : null };
}

/** The routing a saved session's unlanded steps use now: the reviewed one (legacy when it has none), with a mid-job
 *  reroute's active tree and fee wallet over it. */
export function sessionRouting(session: Pick<SessionFile, "tree" | "reroute">): TreeRouting {
  const t = session.tree, r = session.reroute;
  const active = r ? r.active : t?.active ?? 0, fee = r ? r.feeWallet : t?.feeWallet ?? null;
  return { noteTree: t?.note ?? 0, activeTree: active, feeWallet: fee ? new PublicKey(fee) : null };
}

/** Status line while a job continues after a mid-job rollover or fee-wallet change (rerouteSession). */
export const ROUTING_MOVED_TEXT = "The pool moved to a new tree, continuing. Nothing was lost; only the payout step is re-planned.";

/** Custom 199 (op 41 named a tree that is no longer Pool.active) and 198 (not Config's fee wallet) change nothing on
 *  chain: the payout can be planned again with the routing read now. */
export function routingMoved(programCode: number | null | undefined, row: { ixs: { op: number }[] }): boolean {
  return (programCode === 199 || programCode === 198) && row.ixs.some((ix) => ix.op === 41);
}

/** Pool.active and Config's fee wallet as the chain holds them now (both accounts owned by the program). With
 *  `minContextSlot`, from a bank at least that new (reviewer r29 F1: after a refusal, never a view older than it). */
export async function readRouting(connection: Pick<Connection, "getMultipleAccountsInfo">, programId: PublicKey, minContextSlot?: number): Promise<Required<Pick<TreeRouting, "activeTree" | "feeWallet">>> {
  const [pool, config] = await connection.getMultipleAccountsInfo([poolPda(programId), configPda(programId)], minContextSlot === undefined ? "confirmed" : { commitment: "confirmed", minContextSlot });
  if (!pool || !pool.owner.equals(programId) || !config || !config.owner.equals(programId)) {
    throw new PoolError("BAD_POOL_STATE", "The pool or its Config is missing or not owned by the pool program.");
  }
  return { activeTree: readPool(new Uint8Array(pool.data)).activeTree, feeWallet: readFeeDestination(new Uint8Array(config.data)) };
}

/** One op 41 row rebuilt for `routing` from its own digest, nullifier hash, payer and recipient. */
function op41For(programId: PublicKey, row: SessionIx, r: { active: number; feeWallet: string | null }): SessionIx {
  const d = Buffer.from(row.dataB64, "base64");
  const ix = lifecycleIx(programId, new PublicKey(row.accounts[1]!.pubkey), d.subarray(1, 33), d.subarray(33, 65), new PublicKey(row.accounts[9]!.pubkey), 41,
    { activeTree: r.active, feeWallet: r.feeWallet ? new PublicKey(r.feeWallet) : null });
  return recordIx(row.name, ix);
}

const reviewedOf = (s: Pick<SessionFile, "tree">) => ({ active: s.tree?.active ?? 0, feeWallet: s.tree?.feeWallet ?? null });
const sameRow = (a: SessionIx, b: SessionIx) => JSON.stringify(a) === JSON.stringify(b);

/**
 * Mid-job rollover: the unlanded op 41 rows rebuilt for the routing `live` holds (readRouting). Every other row, and
 * the recipient, amount, digest and nullifier, stay as reviewed. Null when nothing would change (the refusal then
 * stands), the payout already landed, or a payout's signed bytes are still unresolved (`sent`): those are evidence
 * that may have landed, so they are reconciled by signature first and never discarded here (reviewer r29b M5). The
 * senders clear `sent` only after a landed refusal, a preflight refusal or blockhash expiry, then re-plan.
 */
export function rerouteSession(session: SessionFile, live: Pick<TreeRouting, "activeTree" | "feeWallet">): SessionFile | null {
  const to = { active: live.activeTree ?? 0, feeWallet: live.feeWallet ? live.feeWallet.toBase58() : null };
  const now = session.reroute ?? reviewedOf(session);
  if (now.active === to.active && now.feeWallet === to.feeWallet) return null;
  const programId = new PublicKey(session.programId);
  if (session.txs.some((t) => !t.signature && t.sent && t.ixs.some((ix) => ix.op === 41))) return null;
  let changed = false;
  const txs = session.txs.map((t) => {
    if (t.signature || !t.ixs.some((ix) => ix.op === 41)) return t;
    changed = true;
    return { ...t, ixs: t.ixs.map((ix) => (ix.op === 41 ? op41For(programId, ix, to) : ix)) };
  });
  if (!changed) return null;
  const reviewed = reviewedOf(session);
  const { reroute: _, ...rest } = session;
  return { ...rest, txs, ...(reviewed.active === to.active && reviewed.feeWallet === to.feeWallet ? {} : { reroute: to }) };
}

/** The rows planDigest hashes: with a reroute, its op 41 rows put back to the reviewed routing, but only when each
 *  is exactly the reviewed row rebuilt for the reroute; anything else is hashed as it is (so the digest differs). */
export function reviewedRows(session: SessionFile): SessionFile["txs"] {
  const r = session.reroute;
  if (!r) return session.txs;
  const programId = new PublicKey(session.programId), reviewed = reviewedOf(session);
  try {
    const back = session.txs.map((t) => ({ ...t, ixs: t.ixs.map((ix) => {
      if (ix.op !== 41) return ix;
      const orig = op41For(programId, ix, reviewed);
      if (!sameRow(op41For(programId, orig, r), ix)) throw new Error("not a reroute");
      return orig;
    }) }));
    return back;
  } catch {
    return session.txs;
  }
}
