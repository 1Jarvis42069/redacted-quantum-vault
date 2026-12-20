import { bytesEq, digestBytes, readU32 } from "./bytes.ts";
import { PoolError } from "./errors.ts";
import { P } from "./field.ts";
import {
  FRONTIER_OFF, NOTETREE_BYTES, NT_CAP_OFF, NT_ID_OFF, NT_SEALED_FULL, NT_SEALED_SLOT_OFF, NT_STANDBY_OFF, NT_STATE_OFF, RING_OFF, ROOT_RING_LEN, TREE_CAPACITY, TREE_DEPTH,
} from "./layout.ts";
import { DIGEST_BYTES } from "./note.ts";
import { compress } from "./poseidon.ts";

/** `hash_node(level, left, right)`: the same tag `compress` uses for block `6 + level`. */
export function hashNode(level: number, left: readonly number[], right: readonly number[]): number[] {
  return compress(6 + level, left, right);
}

const ZERO: number[][] = (() => {
  const z: number[][] = [new Array<number>(9).fill(0)];
  for (let level = 0; level < TREE_DEPTH; level++) z.push(hashNode(level, z[level]!, z[level]!));
  return z;
})();

export function emptyRootLimbs(): number[] {
  return ZERO[TREE_DEPTH]!.slice();
}

export function emptyRootBytes(): Uint8Array {
  return digestBytes(emptyRootLimbs());
}

export function limbsOf(bytes: Uint8Array): number[] {
  if (bytes.length !== DIGEST_BYTES) throw new PoolError("BAD_DEPOSIT", "A commitment is 36 bytes.");
  const out: number[] = [];
  for (let i = 0; i < 9; i++) out.push(readU32(bytes, i * 4));
  return out;
}

export function canonicalDigest(bytes: Uint8Array): boolean {
  if (bytes.length !== DIGEST_BYTES) return false;
  for (let i = 0; i < 9; i++) if (readU32(bytes, i * 4) >= P) return false;
  return true;
}

function writeU32(buf: Uint8Array, offset: number, value: number): void {
  new DataView(buf.buffer, buf.byteOffset, buf.byteLength).setUint32(offset, value, true);
}

export interface NoteTreeView {
  nextIndex: number;
  /** Op-53 deposits not yet appended by op 55 (header offset 16). */
  pending: number;
  ringHead: number;
  rootCount: number;
  /** V7 rollover header: tree id (0 on the legacy tree), sealed (state 1), standby_ready, capacity (0 stored = 2^20). */
  id: number;
  sealed: boolean;
  standbyReady: boolean;
  capacity: number;
  sealedSlot: bigint;
  data: Uint8Array;
}

/** Parse a 10,240-byte note tree account. The account holds the frontier and the root ring, not the leaves. */
export function readNoteTree(data: Uint8Array): NoteTreeView {
  if (data.length !== NOTETREE_BYTES) {
    throw new PoolError("BAD_NOTETREE", "The note tree account is not 10240 bytes.");
  }
  const ringLen = data[2]! | (data[3]! << 8);
  if (data[0] !== 1 || data[1] !== TREE_DEPTH || ringLen !== ROOT_RING_LEN) {
    throw new PoolError("BAD_NOTETREE", "The note tree must be version 1, depth 20, with a ring of 256.");
  }
  return {
    nextIndex: readU32(data, 4),
    pending: readU32(data, 16),
    ringHead: readU32(data, 8),
    rootCount: readU32(data, 12),
    id: readU32(data, NT_ID_OFF),
    sealed: data[NT_STATE_OFF] === NT_SEALED_FULL,
    standbyReady: data[NT_STANDBY_OFF] === 1,
    capacity: readU32(data, NT_CAP_OFF) || TREE_CAPACITY,
    sealedSlot: new DataView(data.buffer, data.byteOffset, data.byteLength).getBigUint64(NT_SEALED_SLOT_OFF, true),
    data,
  };
}

export function ringSlot(view: NoteTreeView, slot: number): Uint8Array {
  const off = RING_OFF + slot * DIGEST_BYTES;
  return view.data.subarray(off, off + DIGEST_BYTES);
}

export function frontierOf(view: NoteTreeView): Uint8Array {
  return view.data.subarray(FRONTIER_OFF, FRONTIER_OFF + TREE_DEPTH * DIGEST_BYTES);
}

/** Same scan as `notetree_contains_root`: the newest `min(count, 256)` roots, walking backward from the head. */
export function rootInRing(view: NoteTreeView, root: Uint8Array): boolean {
  const n = Math.min(view.rootCount, ROOT_RING_LEN);
  for (let i = 0; i < n; i++) {
    const slot = (view.ringHead + ROOT_RING_LEN - i) % ROOT_RING_LEN;
    if (bytesEq(ringSlot(view, slot), root)) return true;
  }
  return false;
}

export interface MerklePath {
  siblings: Uint8Array;
  root: Uint8Array;
  leafIndex: number;
}

/**
 * Client-side copy of `NoteTree`. Leaves are not on chain: the caller passes the ordered
 * 36-byte commitments. The account is checked against the replay before a path is returned.
 */
export class NoteTree {
  private readonly leaves: Uint8Array[] = [];
  private readonly frontier: Uint8Array[];
  private readonly ring: Uint8Array[];
  private root: Uint8Array;
  head = 0;
  rootCount = 1;

  private constructor() {
    this.frontier = Array.from({ length: TREE_DEPTH }, () => new Uint8Array(DIGEST_BYTES));
    this.ring = Array.from({ length: ROOT_RING_LEN }, () => new Uint8Array(DIGEST_BYTES));
    this.root = emptyRootBytes();
    this.ring[0] = this.root.slice();
  }

  static empty(): NoteTree {
    return new NoteTree();
  }

  static fromLeaves(leaves: readonly Uint8Array[]): NoteTree {
    const tree = NoteTree.empty();
    for (const leaf of leaves) tree.append(leaf);
    return tree;
  }

  len(): number {
    return this.leaves.length;
  }

  rootBytes(): Uint8Array {
    return this.root.slice();
  }

  frontierBytes(): Uint8Array {
    const out = new Uint8Array(TREE_DEPTH * DIGEST_BYTES);
    for (let i = 0; i < TREE_DEPTH; i++) out.set(this.frontier[i]!, i * DIGEST_BYTES);
    return out;
  }

  append(leaf: Uint8Array): number {
    const index = this.leaves.length;
    if (index >= TREE_CAPACITY) throw new PoolError("TREE_FULL", "The note tree is full.", 163, { guard: 63 });
    if (!canonicalDigest(leaf)) throw new PoolError("BAD_DEPOSIT", "The commitment is not a canonical digest.", 160, { guard: 60 });
    let cur = limbsOf(leaf);
    let idx = index;
    for (let level = 0; level < TREE_DEPTH; level++) {
      if ((idx & 1) === 0) {
        this.frontier[level] = digestBytes(cur);
        cur = hashNode(level, cur, ZERO[level]!);
      } else {
        const leftBytes = this.frontier[level]!;
        if (!canonicalDigest(leftBytes)) throw new PoolError("BAD_DEPOSIT", "The frontier is not canonical.", 160, { guard: 60 });
        cur = hashNode(level, limbsOf(leftBytes), cur);
      }
      idx >>= 1;
    }
    this.leaves.push(leaf.slice());
    this.root = digestBytes(cur);
    this.head = (this.head + 1) % ROOT_RING_LEN;
    this.ring[this.head] = this.root.slice();
    this.rootCount += 1;
    return index;
  }

  /** `NoteTree::proof`: sibling is the paired leaf when it exists, otherwise the zero hash at that level. */
  proof(leafIndex: number): MerklePath {
    if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= this.leaves.length) {
      throw new PoolError("BAD_LEAF_INDEX", "That leaf index is not in this tree.");
    }
    let layer = this.leaves.map((leaf) => limbsOf(leaf));
    const siblings = new Uint8Array(TREE_DEPTH * DIGEST_BYTES);
    let pos = leafIndex;
    for (let level = 0; level < TREE_DEPTH; level++) {
      const sibPos = pos ^ 1;
      const sib = sibPos < layer.length ? layer[sibPos]! : ZERO[level]!;
      siblings.set(digestBytes(sib), level * DIGEST_BYTES);
      const nextLen = Math.ceil(layer.length / 2);
      const next: number[][] = [];
      for (let pair = 0; pair < nextLen; pair++) {
        const left = layer[2 * pair]!;
        const right = 2 * pair + 1 < layer.length ? layer[2 * pair + 1]! : ZERO[level]!;
        next.push(hashNode(level, left, right));
      }
      layer = next;
      pos >>= 1;
    }
    return { siblings, root: digestBytes(layer[0]!), leafIndex };
  }

  /** Account bytes in the on-chain layout. Init writes the empty root at ring slot 0. */
  encodeAccount(): Uint8Array {
    const out = new Uint8Array(NOTETREE_BYTES);
    out[0] = 1;
    out[1] = TREE_DEPTH;
    out[2] = ROOT_RING_LEN & 0xff;
    out[3] = (ROOT_RING_LEN >> 8) & 0xff;
    writeU32(out, 4, this.leaves.length);
    writeU32(out, 8, this.head);
    writeU32(out, 12, this.rootCount);
    out.set(this.frontierBytes(), FRONTIER_OFF);
    for (let slot = 0; slot < ROOT_RING_LEN; slot++) out.set(this.ring[slot]!, RING_OFF + slot * DIGEST_BYTES);
    return out;
  }
}

/**
 * Replay `leaves` and return the path for `leafIndex` only when the account matches that replay
 * and the opened root is in the ring. A caller who knows only their own leaf cannot build a path.
 */
export function pathForNote(account: Uint8Array, leaves: readonly Uint8Array[], leafIndex: number): MerklePath {
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= leaves.length) {
    throw new PoolError("BAD_LEAF_INDEX", "That leaf index is not in the leaves you passed.");
  }
  const view = readNoteTree(account);
  const tree = NoteTree.fromLeaves(leaves);
  const same =
    view.nextIndex === tree.len() &&
    view.ringHead === tree.head &&
    view.rootCount === tree.rootCount &&
    bytesEq(frontierOf(view), tree.frontierBytes()) &&
    bytesEq(ringSlot(view, view.ringHead), tree.rootBytes());
  if (!same) throw new PoolError("TREE_MISMATCH", "These leaves do not replay to this note tree account.");
  const path = tree.proof(leafIndex);
  if (!rootInRing(view, path.root)) throw new PoolError("UNKNOWN_ROOT", "The opened root is not in the note tree ring.", 164, { guard: 64 });
  return path;
}

/** Fold a leaf and its siblings the way the statement opens a path. */
export function openRoot(leaf: readonly number[], siblings: Uint8Array, index: number): number[] {
  if (siblings.length !== TREE_DEPTH * DIGEST_BYTES) throw new PoolError("BAD_PROVE_REQUEST", "A Merkle path is 20 siblings of 36 bytes.");
  let cur = leaf.slice();
  let pos = index;
  for (let level = 0; level < TREE_DEPTH; level++) {
    const sib = siblings.subarray(level * DIGEST_BYTES, (level + 1) * DIGEST_BYTES);
    if (!canonicalDigest(sib)) throw new PoolError("PROVE_SIBLING", "A sibling is not a canonical digest.", -6);
    const sibLimbs = limbsOf(sib);
    cur = (pos & 1) === 1 ? hashNode(level, sibLimbs, cur) : hashNode(level, cur, sibLimbs);
    pos >>= 1;
  }
  return cur;
}
