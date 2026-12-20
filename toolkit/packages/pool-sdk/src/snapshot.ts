import { PublicKey } from "@solana/web3.js";
import { PoolError } from "./errors.ts";
import { verifyLeaves } from "./indexer.ts";
import { notetreePda, NOTETREE_BYTES } from "./layout.ts";
import { DIGEST_BYTES } from "./note.ts";
import { readNoteTree, ringSlot, rootInRing } from "./notetree.ts";
import { spendConnection, type SpendConnectionEnv } from "./relay.ts";
import type { PrivacyLevel } from "./privacy.ts";
import type { PoolCluster } from "./prover.ts";

export const SNAPSHOT_VERSION = 1 as const;
const VALID_CLUSTERS = new Set<PoolCluster>(["localnet", "devnet", "mainnet-beta"]);
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

/** Wire format v1 for the shared note-tree leaves snapshot served by GET /api/pool/leaves and CLI `leaves`. */
export interface LeavesSnapshotV1 {
  version: 1;
  cluster: PoolCluster;
  programId: string;
  slot: number;
  /** Note-tree account bytes (10,240 bytes), base64. */
  account: string;
  /** Ordered note-tree leaves (36-byte DIGEST_BYTES commitments), base64. */
  leaves: string[];
}

export interface DecodedSnapshot {
  version: 1;
  cluster: PoolCluster;
  programId: PublicKey;
  slot: number;
  account: Uint8Array;
  leaves: Uint8Array[];
}

export interface EncodeSnapshotInput {
  cluster: PoolCluster;
  programId: PublicKey | string;
  slot: number;
  account: Uint8Array;
  leaves: readonly Uint8Array[];
}

export interface DecodeSnapshotExpected {
  cluster?: PoolCluster;
  programId?: PublicKey | string;
}

export interface LoadedLeaves {
  leaves: Uint8Array[];
  root: Uint8Array;
  account: Uint8Array;
  /** The note tree these leaves are (from the account header; 0 = the legacy tree). A note proved here is born in it. */
  tree: number;
}

function toBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

function fromBase64Strict(text: unknown, label: string): Uint8Array {
  if (typeof text !== "string" || text.length === 0 || text.length % 4 !== 0 || !BASE64_RE.test(text)) {
    throw new PoolError("BAD_SNAPSHOT", `Snapshot ${label} is not valid base64.`);
  }
  if (typeof Buffer !== "undefined") {
    const buf = Buffer.from(text, "base64");
    const bytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    if (toBase64(bytes) !== text) {
      throw new PoolError("BAD_SNAPSHOT", `Snapshot ${label} is not canonical base64.`);
    }
    return bytes.slice();
  }
  let bin: string;
  try {
    bin = atob(text);
  } catch {
    throw new PoolError("BAD_SNAPSHOT", `Snapshot ${label} is not valid base64.`);
  }
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  if (toBase64(bytes) !== text) {
    throw new PoolError("BAD_SNAPSHOT", `Snapshot ${label} is not canonical base64.`);
  }
  return bytes;
}

function parseProgramId(raw: unknown, label: string): PublicKey {
  if (raw instanceof PublicKey) return raw;
  if (typeof raw !== "string" || raw.length === 0) {
    throw new PoolError("BAD_SNAPSHOT", `Snapshot ${label} must be a base58 public key.`);
  }
  let pk: PublicKey;
  try {
    pk = new PublicKey(raw);
  } catch {
    throw new PoolError("BAD_SNAPSHOT", `Snapshot ${label} is not a valid public key.`);
  }
  if (pk.toBase58() !== raw) {
    throw new PoolError("BAD_SNAPSHOT", `Snapshot ${label} is not canonical base58.`);
  }
  return pk;
}

function assertCluster(raw: unknown): PoolCluster {
  if (typeof raw !== "string" || !VALID_CLUSTERS.has(raw as PoolCluster)) {
    throw new PoolError("BAD_SNAPSHOT", "Snapshot cluster must be localnet, devnet, or mainnet-beta.");
  }
  return raw as PoolCluster;
}

/** Encode a note-tree leaves snapshot v1 as deterministic JSON. */
export function encodeSnapshot(input: EncodeSnapshotInput): string {
  const cluster = assertCluster(input.cluster);
  const programId = parseProgramId(input.programId, "programId");
  if (!Number.isSafeInteger(input.slot) || input.slot < 0) {
    throw new PoolError("BAD_SNAPSHOT", "Snapshot slot must be a non-negative integer.");
  }
  if (!(input.account instanceof Uint8Array) || input.account.length !== NOTETREE_BYTES) {
    throw new PoolError("BAD_SNAPSHOT", `Snapshot account must be ${NOTETREE_BYTES} bytes.`);
  }
  if (!Array.isArray(input.leaves)) {
    throw new PoolError("BAD_SNAPSHOT", "Snapshot leaves must be an array.");
  }
  const leaves: string[] = [];
  for (let i = 0; i < input.leaves.length; i++) {
    const leaf = input.leaves[i];
    if (!(leaf instanceof Uint8Array) || leaf.length !== DIGEST_BYTES) {
      throw new PoolError("BAD_SNAPSHOT", `Snapshot leaf ${i} must be ${DIGEST_BYTES} bytes.`);
    }
    leaves.push(toBase64(leaf));
  }
  const wire: LeavesSnapshotV1 = {
    version: SNAPSHOT_VERSION,
    cluster,
    programId: programId.toBase58(),
    slot: input.slot,
    account: toBase64(input.account),
    leaves,
  };
  return JSON.stringify(wire);
}

/** Strictly decode a leaves snapshot v1. Wrong version, cluster, program, or byte length throws PoolError("BAD_SNAPSHOT"). */
export function decodeSnapshot(raw: string | Uint8Array | unknown, expected?: DecodeSnapshotExpected): DecodedSnapshot {
  let obj: unknown = raw;
  if (raw instanceof Uint8Array) {
    try {
      obj = JSON.parse(new TextDecoder().decode(raw));
    } catch {
      throw new PoolError("BAD_SNAPSHOT", "Snapshot bytes are not valid JSON.");
    }
  } else if (typeof raw === "string") {
    try {
      obj = JSON.parse(raw);
    } catch {
      throw new PoolError("BAD_SNAPSHOT", "Snapshot text is not valid JSON.");
    }
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    throw new PoolError("BAD_SNAPSHOT", "Snapshot must be a JSON object.");
  }
  const rec = obj as Record<string, unknown>;
  if (rec.version !== SNAPSHOT_VERSION) {
    throw new PoolError("BAD_SNAPSHOT", `Unsupported snapshot version: ${String(rec.version)}.`);
  }
  const cluster = assertCluster(rec.cluster);
  const programId = parseProgramId(rec.programId, "programId");
  if (typeof rec.slot !== "number" || !Number.isSafeInteger(rec.slot) || rec.slot < 0) {
    throw new PoolError("BAD_SNAPSHOT", "Snapshot slot must be a non-negative integer.");
  }
  const account = fromBase64Strict(rec.account, "account");
  if (account.length !== NOTETREE_BYTES) {
    throw new PoolError("BAD_SNAPSHOT", `Snapshot account must be ${NOTETREE_BYTES} bytes.`);
  }
  if (!Array.isArray(rec.leaves)) {
    throw new PoolError("BAD_SNAPSHOT", "Snapshot leaves must be an array.");
  }
  const leaves: Uint8Array[] = [];
  for (let i = 0; i < rec.leaves.length; i++) {
    const leaf = fromBase64Strict(rec.leaves[i], `leaf[${i}]`);
    if (leaf.length !== DIGEST_BYTES) {
      throw new PoolError("BAD_SNAPSHOT", `Snapshot leaf ${i} must be ${DIGEST_BYTES} bytes.`);
    }
    leaves.push(leaf);
  }
  if (expected?.cluster !== undefined && cluster !== expected.cluster) {
    throw new PoolError("BAD_SNAPSHOT", `Snapshot cluster ${cluster} does not match expected ${expected.cluster}.`);
  }
  if (expected?.programId !== undefined) {
    const wantPid = parseProgramId(expected.programId, "expected.programId");
    if (!programId.equals(wantPid)) {
      throw new PoolError("BAD_SNAPSHOT", `Snapshot programId ${programId.toBase58()} does not match expected ${wantPid.toBase58()}.`);
    }
  }
  return { version: SNAPSHOT_VERSION, cluster, programId, slot: rec.slot, account, leaves };
}

/**
 * Trustless snapshot verification:
 * 1. Verifies the snapshot's leaves replay exactly to `snapshot.account` via `verifyLeaves`.
 * 2. Reads the snapshot's head root from `snapshot.account`.
 * 3. Requires that root to still be in `liveAccountBytes`'s 256-root ring; otherwise throws PoolError("STALE_SNAPSHOT").
 * Callers prove against the returned `root` and `account` (the snapshot's note-tree state).
 */
export function loadLeaves(
  snapshot: DecodedSnapshot | string | Uint8Array,
  liveAccountBytes: Uint8Array,
  expected?: DecodeSnapshotExpected,
): LoadedLeaves {
  const decoded = snapshot instanceof Uint8Array || typeof snapshot === "string"
    ? decodeSnapshot(snapshot, expected)
    : snapshot;
  if (!(snapshot instanceof Uint8Array) && typeof snapshot !== "string" && expected) {
    if (expected.cluster !== undefined && decoded.cluster !== expected.cluster) {
      throw new PoolError("BAD_SNAPSHOT", `Snapshot cluster ${decoded.cluster} does not match expected ${expected.cluster}.`);
    }
    if (expected.programId !== undefined) {
      const wantPid = parseProgramId(expected.programId, "expected.programId");
      if (!decoded.programId.equals(wantPid)) {
        throw new PoolError("BAD_SNAPSHOT", `Snapshot programId ${decoded.programId.toBase58()} does not match expected ${wantPid.toBase58()}.`);
      }
    }
  }
  verifyLeaves(decoded.account, decoded.leaves);
  const snapView = readNoteTree(decoded.account);
  const root = ringSlot(snapView, snapView.ringHead).slice();
  const liveView = readNoteTree(liveAccountBytes);
  // V7 rollover: the snapshot names its tree in its own header; the live account must be that same tree.
  if (liveView.id !== snapView.id) throw new PoolError("BAD_SNAPSHOT", `The snapshot is of note tree ${snapView.id}; the live account is tree ${liveView.id}.`);
  if (!rootInRing(liveView, root)) {
    throw new PoolError("STALE_SNAPSHOT", "The snapshot root is no longer in the live note-tree root ring.");
  }
  return { leaves: decoded.leaves, root, account: decoded.account, tree: snapView.id };
}

/** Fetch the live tree through the same privacy route as the spend, then verify the immutable snapshot. */
export async function loadLeavesOnChain(
  snapshot: DecodedSnapshot | string | Uint8Array,
  level: PrivacyLevel,
  env: SpendConnectionEnv,
  expected?: DecodeSnapshotExpected,
): Promise<LoadedLeaves> {
  const decoded = typeof snapshot === "string" || snapshot instanceof Uint8Array ? decodeSnapshot(snapshot, expected) : snapshot;
  const connection = spendConnection(level, env);
  const info = await connection.getAccountInfo(notetreePda(decoded.programId, readNoteTree(decoded.account).id), "confirmed");
  if (!info || !info.owner.equals(decoded.programId)) throw new PoolError("BAD_SNAPSHOT", "The live note tree is missing or has the wrong owner.");
  return loadLeaves(decoded, new Uint8Array(info.data), expected);
}
