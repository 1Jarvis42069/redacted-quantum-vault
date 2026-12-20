import { bytesEq, digestBytes, hex, readU32, sha256Bytes } from "./bytes.ts";
import { CREDIT_PROVER_SHA256 } from "./credit.ts";
import { PoolError } from "./errors.ts";
import { CAP_TREE_COUNT, QUERIES_T192 } from "./layout.ts";
import { canonicalDigest, openRoot, pathForNote, type MerklePath } from "./notetree.ts";
import { noteFromSeed } from "./note.ts";

/**
 * `wasm_prove_t192` takes a real Merkle path: 839 bytes, or 875 when `preOut` is set.
 * The path is built here from the note tree account and the caller's ordered leaves.
 */
export const LIVE_ROOT_SUPPORTED = true;

export interface WasmExports {
  wasm_alloc(len: number): number;
  wasm_dealloc(ptr: number, len: number): void;
  wasm_deposit_note(seedPtr: number, valueLo: number, valueHi: number, outPtr: number): number;
  wasm_prove_t192(reqPtr: number, reqLen: number, outPtrOut: number, outLenOut: number): number;
  /** Present in the browser prover build: the stock verifier for the same statement (0 = valid). */
  wasm_verify_t192?(proofPtr: number, proofLen: number, pubPtr: number, pubLen: number): number;
  /** Deployment domain metadata JSON (version, protocol, suite, queries, programIdHex, cluster, genesis, domain). */
  wasm_domain?(outPtrOut: number, outLenOut: number): number;
  memory: WebAssembly.Memory;
}

export type PoolCluster = "localnet" | "devnet" | "mainnet-beta";

/**
 * Protocol cluster genesis strings (Solana base58 ASCII) bound into `pool_dom_for`.
 * Localnet uses a fixed sentinel ("11111111111111111111111111111111"), not a live local validator's random genesis.
 */
export const CLUSTER_GENESIS: Record<PoolCluster, string> = {
  localnet: "11111111111111111111111111111111",
  devnet: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
  "mainnet-beta": "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
};

/**
 * Pinned SHA-256 of the pool spend prover WASM per cluster (apps/web/public/prover/pool-spend-<cluster>.wasm).
 * freeze-r8 fix (r8 L1): each built by the prover repo's scripts/build-wasm-pinned.sh <cluster> <pid hex> <out>
 * (path-independent; prover 7fdc313, pool 78de2c5): localnet pid 9e..9e (BgBhca…).
 * Devnet (owner decision 4c, 6qWSt retired): pid 84d9b169…71f5 (9wbM1GeY…), wasm =
 * freeze2/devnet-run-v7/artifacts/pool-spend-devnet-9wbM.wasm (`build-wasm-pinned.sh devnet 84d9b169…71f5`).
 * The localnet spend prover is the same program as the credit prover, so its sha equals CREDIT_PROVER_SHA256.
 * r18 (reviewer sign-off M2): mainnet-beta = audit-loop/r16/pool-mainnet-artifacts/prover-mainnet-build{1,2}.wasm, built
 * twice the same at prover f36e7f0 + pool 78de2c5 with `build-wasm-pinned.sh mainnet-beta 1c7434…df29` (pid 2v5B…,
 * r16/pool-mainnet-build.md). A pin alone does not let anyone spend: SPEND_ENABLED["mainnet-beta"] stays false.
 */
export const POOL_SPEND_PROVER_SHA256: Record<PoolCluster, string | null> = {
  localnet: "3cb6600073dfccf0098ab93a2c3e3f650449ad593f4547fc29faeb6aba0e7233",
  devnet: "45829b7a58d4d412562e376cd1114805e60f3ff9df3b2365bbd6b4f57c875cdb",
  "mainnet-beta": "62d724ac605a78121a7c4f55c21ae2cc9a3118d4d7e0c9b6d3f52e7a5a4df0ce",
};

/**
 * The pool program each live cluster's pinned prover is bound to (its wasm_domain programIdHex). Localnet: any id (a
 * test validator's). A site or CLI configured for devnet or mainnet-beta with another program id is refused
 * (poolProgramProblem), so a mistyped env never sends a deposit to a program the prover does not serve.
 */
export const POOL_PROGRAM_ID: Record<PoolCluster, string | null> = {
  localnet: null,
  devnet: "9wbM1GeY7ZB1ixBPLKJ2EjBRgBcX2NHQxxQkY4Eh2Xy6",
  "mainnet-beta": "2v5Bpm3wuVuFfUSvxPykxEY2mWLbVmMwryaVy6JkRLYg",
};
/** Why `programId` is not the pool program of `cluster` (POOL_PROGRAM_ID), or null when it is (or the cluster pins none). */
export function poolProgramProblem(programId: { toBase58(): string } | string, cluster: PoolCluster): string | null {
  const want = POOL_PROGRAM_ID[cluster], got = typeof programId === "string" ? programId : programId.toBase58();
  return want && got !== want ? `The pool program on ${cluster} is ${want}, not ${got}. Nothing was done.` : null;
}

function isLoopbackRpc(rpcEndpoint: string | undefined): boolean {
  if (!rpcEndpoint) return false;
  try {
    const u = new URL(rpcEndpoint);
    return u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "::1" || u.hostname === "[::1]");
  } catch {
    return false;
  }
}

/** Map a Solana genesis hash to a PoolCluster. Unknown hashes map to "localnet" only on a loopback HTTP RPC; otherwise null. */
export function clusterFromGenesis(genesis: string | null | undefined, rpcEndpoint?: string): PoolCluster | null {
  if (typeof genesis !== "string" || !genesis) return null;
  if (genesis === CLUSTER_GENESIS["mainnet-beta"]) return "mainnet-beta";
  if (genesis === CLUSTER_GENESIS.devnet) return "devnet";
  if (genesis === CLUSTER_GENESIS.localnet) return "localnet";
  if (isLoopbackRpc(rpcEndpoint)) return "localnet";
  return null;
}

export interface WasmDomain {
  version: 1;
  protocol: "QPOOL/v1";
  suite: "T192";
  queries: 42;
  programIdHex: string;
  cluster: PoolCluster;
  genesis: string;
  domain: string;
}

export interface DomainTarget {
  programId: Uint8Array | { toBytes(): Uint8Array };
  cluster: PoolCluster;
}

export function expectedDomain(target: DomainTarget): WasmDomain {
  const pidBytes = target.programId instanceof Uint8Array ? target.programId : target.programId.toBytes();
  if (pidBytes.length !== 32) {
    throw new PoolError("PROVER_DOMAIN_MISMATCH", "Target programId must be 32 bytes.");
  }
  const genesis = CLUSTER_GENESIS[target.cluster];
  if (!genesis) {
    throw new PoolError("PROVER_DOMAIN_MISMATCH", `Unsupported cluster ${String(target.cluster)}.`);
  }
  const programIdHex = hex(pidBytes);
  const domain = `QPOOL/v1|T192|SOL|fee0|pid=${programIdHex}|gen=${genesis}`;
  return { version: 1, protocol: "QPOOL/v1", suite: "T192", queries: 42, programIdHex, cluster: target.cluster, genesis, domain };
}

/** Read and validate the compiled deployment domain exported by `wasm_domain()` (A-D1). */
export function readWasmDomain(exp: WasmExports): WasmDomain {
  if (typeof exp.wasm_domain !== "function") {
    throw new PoolError("PROVER_DOMAIN_MISSING", "This prover wasm build does not export wasm_domain(). Nothing was proved.");
  }
  const ptrSlot = exp.wasm_alloc(4);
  const lenSlot = exp.wasm_alloc(4);
  let rc: number;
  try {
    rc = exp.wasm_domain(ptrSlot, lenSlot);
    if (rc !== 0) {
      throw new PoolError("PROVER_DOMAIN_MISSING", `wasm_domain() returned ${rc}. Nothing was proved.`, rc);
    }
    const outPtr = readU32(new Uint8Array(exp.memory.buffer, ptrSlot, 4), 0);
    const outLen = readU32(new Uint8Array(exp.memory.buffer, lenSlot, 4), 0);
    const raw = readMem(exp.memory, outPtr, outLen);
    exp.wasm_dealloc(outPtr, outLen);
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(new TextDecoder().decode(raw)) as Record<string, unknown>;
    } catch {
      throw new PoolError("PROVER_DOMAIN_MISSING", "wasm_domain() did not return valid JSON. Nothing was proved.");
    }
    const cluster = parsed.cluster as PoolCluster;
    const expectedGen = CLUSTER_GENESIS[cluster];
    const pidHex = typeof parsed.programIdHex === "string" ? parsed.programIdHex.toLowerCase() : "";
    const wantDom = expectedGen && /^[0-9a-f]{64}$/.test(pidHex)
      ? `QPOOL/v1|T192|SOL|fee0|pid=${pidHex}|gen=${expectedGen}`
      : "";
    if (
      parsed.version !== 1
      || parsed.protocol !== "QPOOL/v1"
      || parsed.suite !== "T192"
      || parsed.queries !== 42
      || !expectedGen
      || !/^[0-9a-f]{64}$/.test(pidHex)
      || parsed.genesis !== expectedGen
      || parsed.domain !== wantDom
    ) {
      throw new PoolError("PROVER_DOMAIN_MISSING", "wasm_domain() metadata is malformed or self-inconsistent. Nothing was proved.");
    }
    return {
      version: 1,
      protocol: "QPOOL/v1",
      suite: "T192",
      queries: 42,
      programIdHex: pidHex,
      cluster,
      genesis: expectedGen,
      domain: wantDom,
    };
  } finally {
    exp.wasm_dealloc(ptrSlot, 4);
    exp.wasm_dealloc(lenSlot, 4);
  }
}

/** Refuse a prover wasm whose compiled deployment domain does not match `target` (A-D1). */
export function checkWasmDomain(exp: WasmExports, target: DomainTarget): WasmDomain {
  const got = readWasmDomain(exp);
  const want = expectedDomain(target);
  if (
    got.programIdHex !== want.programIdHex
    || got.cluster !== want.cluster
    || got.genesis !== want.genesis
    || got.domain !== want.domain
  ) {
    throw new PoolError(
      "PROVER_DOMAIN_MISMATCH",
      `This prover wasm is built for ${got.cluster} (${got.programIdHex.slice(0, 12)}…), not ${want.cluster} (${want.programIdHex.slice(0, 12)}…). Nothing was proved.`,
      null,
      { expected: want, got },
    );
  }
  return got;
}

export interface ProveRequest {
  witnessSeed: Uint8Array;
  osRand: Uint8Array;
  recipient: Uint8Array;
  vIn: bigint;
  pubAmount: bigint;
  pubSign: 0 | 1;
  /** 1: a pool spend (the default). 2: an anonymous start credit (credit.ts). Absorbed into Fiat-Shamir, so a proof
   *  made in one mode never verifies in the other. */
  mode?: 1 | 2;
  includeBundle?: boolean;
  /** 36-byte pre-output. Omitted means the prover derives it from the witness seed. */
  preOut?: Uint8Array;
  /** 10,240-byte note tree account. Leaves are not stored in it. */
  noteTree?: Uint8Array;
  /** Ordered 36-byte commitments, leaf 0 first. The caller holds these. The chain does not. */
  leaves?: Uint8Array[];
  leafIndex?: number;
}

export interface SplitBundle {
  proof: Uint8Array;
  publicBin: Uint8Array;
  setupInput: Uint8Array;
  /** Kept so the caller can see it. The transaction plan does not upload it. */
  streamSetup: Uint8Array;
  /** 42 full unpruned queries: the direct full path (op 23). */
  queries: Uint8Array[];
  /** Freeze 2 capped wire (prover built on pool 9728fe8): 5 cap proofs (op 25) and 42 bottom queries (op 24). */
  capProofs: Uint8Array[];
  cappedQueries: Uint8Array[];
}

/** The 47 parts a capped relay upload carries: cap proofs, then bottom queries (relay-plan.ts). */
export const cappedParts = (b: Pick<SplitBundle, "capProofs" | "cappedQueries">): Uint8Array[] => [...b.capProofs, ...b.cappedQueries];

const REQ_LEN = 839;
const PRE_OUT_LEN = 875;

function merklePath(req: ProveRequest): MerklePath {
  if (!req.noteTree || !req.leaves || req.leafIndex === undefined) {
    throw new PoolError("NEED_MERKLE_PATH", "A spend needs the note tree account, the ordered commitments, and this note's leaf index. This caller did not pass them.");
  }
  const note = noteFromSeed(req.witnessSeed, req.vIn);
  const leaf = req.leaves[req.leafIndex];
  if (!leaf || !bytesEq(note.commitmentBytes, leaf)) {
    throw new PoolError("LEAF_MISMATCH", "This witness seed does not open the leaf at that index.");
  }
  const path = pathForNote(req.noteTree, req.leaves, req.leafIndex);
  if (!bytesEq(digestBytes(openRoot(note.commitment, path.siblings, req.leafIndex)), path.root)) {
    throw new PoolError("PATH_ROOT_MISMATCH", "The Merkle path does not open to its root.");
  }
  return path;
}

export function encodeProveRequest(req: ProveRequest): Uint8Array {
  if (req.witnessSeed.length !== 32 || req.osRand.length !== 32 || req.recipient.length !== 32) {
    throw new PoolError("BAD_PROVE_REQUEST", "Witness seed, os rand, and recipient are 32 bytes each.");
  }
  if (req.mode !== undefined && req.mode !== 1 && req.mode !== 2) throw new PoolError("BAD_PROVE_REQUEST", "Mode must be 1 or 2.");
  let vOut: bigint;
  if (req.pubSign === 0) {
    if (req.pubAmount > req.vIn) throw new PoolError("PROVE_AMOUNT", "An exit cannot pay more than the note.", -2);
    vOut = req.vIn - req.pubAmount;
  } else if (req.pubSign === 1) {
    vOut = req.vIn + req.pubAmount;
    if (vOut > 0xffffffffffffffffn) throw new PoolError("PROVE_AMOUNT", "The public amount overflowed the note value.", -2);
  } else {
    throw new PoolError("BAD_PROVE_REQUEST", "pubSign must be 0 or 1.");
  }
  const path = merklePath(req);
  const withPre = req.preOut !== undefined;
  if (vOut > 0n && !withPre) {
    throw new PoolError("PROVE_PRE_OUT", "Change (v_out > 0) requires preOut so the change note is spendable.", -8);
  }
  if (withPre && (req.preOut!.length !== 36 || !canonicalDigest(req.preOut!))) {
    throw new PoolError("PROVE_PRE_OUT", "pre_out is not a canonical 36-byte digest.", -7);
  }
  const out = new Uint8Array(withPre ? PRE_OUT_LEN : REQ_LEN);
  out.set(req.witnessSeed, 0);
  out.set(req.osRand, 32);
  out.set(req.recipient, 64);
  const view = new DataView(out.buffer);
  view.setBigUint64(96, req.vIn, true);
  view.setBigUint64(104, req.pubAmount, true);
  out[112] = req.pubSign;
  out[113] = req.mode ?? 1;
  out[114] = req.includeBundle === false ? 0 : 1;
  view.setUint32(115, req.leafIndex!, true);
  out.set(path.siblings, 119);
  if (withPre) out.set(req.preOut!, 839);
  return out;
}

function writeMem(memory: WebAssembly.Memory, ptr: number, bytes: Uint8Array): void {
  new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
}

function readMem(memory: WebAssembly.Memory, ptr: number, len: number): Uint8Array {
  return new Uint8Array(memory.buffer, ptr, len).slice();
}

/**
 * Call the wasm ABI. The returned object has no witness seed field.
 * Use exports returned by loadWasmFromBytes with the same SHA-256 pin. This function does not fetch.
 */
export function proveWithExports(exp: WasmExports, req: ProveRequest, opts: ProveOptions): SplitBundle {
  requireProverOptions(opts);
  if (opts.domain === null && req.mode !== 2) {
    throw new PoolError("PROVER_DOMAIN_MISSING", "A pool spend requires a deployment domain (programId + cluster). Nothing was proved.");
  }
  if (verifiedProverPins.get(exp) !== opts.expectedSha256.trim().toLowerCase()) {
    throw new PoolError("PROVER_WASM_PIN", "Load the prover exports with the same SHA-256 pin before proving. Nothing was proved.");
  }
  if (opts.domain) checkWasmDomain(exp, opts.domain);
  if (req.pubSign === 0 && req.pubAmount > req.vIn) throw new PoolError("PROVE_AMOUNT", "An exit cannot pay more than the note.", -2);
  const encoded = encodeProveRequest(req);
  const reqPtr = exp.wasm_alloc(encoded.length);
  writeMem(exp.memory, reqPtr, encoded);
  const ptrSlot = exp.wasm_alloc(4);
  const lenSlot = exp.wasm_alloc(4);
  const rc = exp.wasm_prove_t192(reqPtr, encoded.length, ptrSlot, lenSlot);
  exp.wasm_dealloc(reqPtr, encoded.length);
  if (rc === -1) throw new PoolError("PROVE_SHORT", "The prove request was shorter than 839 bytes.", rc);
  if (rc === -2) throw new PoolError("PROVE_AMOUNT", "The public amount overflowed the note value.", rc);
  if (rc === -3) throw new PoolError("PROVE_FAILED", "The prover returned -3.", rc);
  if (rc === -4) throw new PoolError("PROVE_BUNDLE", "The prover could not encode the bundle.", rc);
  if (rc === -5) throw new PoolError("PROVE_LEAF", "The leaf index is outside the tree capacity.", rc);
  if (rc === -6) throw new PoolError("PROVE_SIBLING", "A sibling is not a canonical digest.", rc);
  if (rc === -7) throw new PoolError("PROVE_PRE_OUT", "pre_out is not a canonical digest.", rc);
  if (rc === -8) throw new PoolError("PROVE_PRE_OUT", "Change (v_out > 0) requires preOut so the change note is spendable.", rc);
  if (rc !== 0) throw new PoolError("PROVE_FAILED", `The prover returned ${rc}.`, rc);
  const outPtr = readU32(new Uint8Array(exp.memory.buffer, ptrSlot, 4), 0);
  const outLen = readU32(new Uint8Array(exp.memory.buffer, lenSlot, 4), 0);
  const blob = readMem(exp.memory, outPtr, outLen);
  exp.wasm_dealloc(outPtr, outLen);
  exp.wasm_dealloc(ptrSlot, 4);
  exp.wasm_dealloc(lenSlot, 4);
  return req.includeBundle === false ? splitProofOnly(blob) : splitBundle(blob);
}

/** `include_bundle = 0`: the prover writes only the proof and public.bin (a credit is verified off chain). */
export function splitProofOnly(blob: Uint8Array): SplitBundle {
  const take = (o: number): [Uint8Array, number] => {
    if (o + 4 > blob.length) throw new PoolError("BAD_BUNDLE", "The proof ended inside a length prefix.");
    const n = readU32(blob, o);
    if (o + 4 + n > blob.length) throw new PoolError("BAD_BUNDLE", "The proof ended inside a section.");
    return [blob.slice(o + 4, o + 4 + n), o + 4 + n];
  };
  const [proof, o1] = take(0);
  const [publicBin, o2] = take(o1);
  if (o2 !== blob.length) throw new PoolError("BAD_BUNDLE", "The proof has trailing bytes.");
  return { proof, publicBin, setupInput: new Uint8Array(0), streamSetup: new Uint8Array(0), queries: [], capProofs: [], cappedQueries: [] };
}

/** The wasm's own verifier: true only for a proof of this statement under this build's domain. Copies in, frees after. */
export function verifyWithExports(exp: WasmExports, proof: Uint8Array, publicBin: Uint8Array): boolean {
  if (!verifiedProverPins.has(exp)) {
    throw new PoolError("PROVER_WASM_PIN", "Load the prover exports with a verified SHA-256 pin before verifying.");
  }
  if (typeof exp.wasm_verify_t192 !== "function") throw new PoolError("PROVER_WASM_MISSING", "This wasm build has no verifier export.");
  if (proof.length === 0 || publicBin.length === 0) return false;
  const a = exp.wasm_alloc(proof.length);
  writeMem(exp.memory, a, proof);
  const b = exp.wasm_alloc(publicBin.length);
  writeMem(exp.memory, b, publicBin);
  try { return exp.wasm_verify_t192(a, proof.length, b, publicBin.length) === 0; }
  finally { exp.wasm_dealloc(a, proof.length); exp.wasm_dealloc(b, publicBin.length); }
}

/** Length-prefixed bundle from `encode_bundle`. Does not contain the witness. */
export function splitBundle(blob: Uint8Array): SplitBundle {
  let o = 0;
  const take = (): Uint8Array => {
    if (o + 4 > blob.length) throw new PoolError("BAD_BUNDLE", "The bundle ended inside a length prefix.");
    const n = readU32(blob, o);
    o += 4;
    if (o + n > blob.length) throw new PoolError("BAD_BUNDLE", "The bundle ended inside a section.");
    const part = blob.subarray(o, o + n);
    o += n;
    return part.slice();
  };
  const proof = take();
  const publicBin = take();
  const setupInput = take();
  const streamSetup = take();
  if (o + 4 > blob.length) throw new PoolError("BAD_BUNDLE", "The bundle has no query count.");
  const nq = readU32(blob, o);
  o += 4;
  const queries: Uint8Array[] = [];
  for (let i = 0; i < nq; i++) queries.push(take());
  if (o !== blob.length) throw new PoolError("BAD_BUNDLE", "The bundle has trailing bytes.");
  // 42 full + 5 cap proofs + 42 capped (freeze2/prover on pool 9728fe8). Any other count is an older build.
  if (nq !== 2 * QUERIES_T192 + CAP_TREE_COUNT) throw new PoolError("BAD_BUNDLE", `The bundle has ${nq} query parts; this pool needs ${2 * QUERIES_T192 + CAP_TREE_COUNT}. Older prover build.`);
  return {
    proof, publicBin, setupInput, streamSetup,
    queries: queries.slice(0, QUERIES_T192),
    capProofs: queries.slice(QUERIES_T192, QUERIES_T192 + CAP_TREE_COUNT),
    cappedQueries: queries.slice(QUERIES_T192 + CAP_TREE_COUNT),
  };
}

/** Lowercase hex SHA-256 of prover wasm bytes. */
export const proverSha256 = (bytes: Uint8Array): string => hex(sha256Bytes(bytes));

/** Refuse prover wasm bytes whose SHA-256 does not equal `expectedSha256` (64 hex chars). */
export function verifyWasmPin(bytes: Uint8Array, expectedSha256: string): void {
  const expected = expectedSha256.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expected)) {
    throw new PoolError("PROVER_WASM_PIN", "Expected prover sha256 must be 64 hex characters. Nothing was proved.");
  }
  const got = proverSha256(bytes);
  if (got !== expected) {
    throw new PoolError("PROVER_WASM_PIN", "These prover bytes do not match the pinned sha256. Nothing was proved.", null, { expected, got });
  }
}

export interface ProveOptions {
  /** Required 64-hex SHA-256 pin for the prover wasm build. Checked before proving or posting to a worker. */
  expectedSha256: string;
  /** Expected pool deployment domain (programId + cluster), or `null` only for the pinned credit prover build. */
  domain: DomainTarget | null;
}

export type LoadWasmOptions = ProveOptions;

// Only exports returned by the loader have a verified byte pin.
const verifiedProverPins = new WeakMap<WasmExports, string>();

function requireProverOptions(opts: ProveOptions): void {
  if (!opts || typeof opts.expectedSha256 !== "string" || !opts.expectedSha256.trim()) {
    throw new PoolError("PROVER_WASM_PIN", "A pinned expectedSha256 is required before proving. Nothing was proved.");
  }
  if (opts.domain !== null && (!opts.domain?.programId || !opts.domain.cluster)) {
    throw new PoolError("PROVER_DOMAIN_MISSING", "A deployment domain (programId + cluster) is required before proving. Nothing was proved.");
  }
}

function requireCreditPinForNullDomain(opts: ProveOptions): void {
  if (opts.domain === null && opts.expectedSha256.trim().toLowerCase() !== CREDIT_PROVER_SHA256) {
    throw new PoolError("PROVER_DOMAIN_MISSING", "Only the pinned credit prover may prove without a deployment domain (programId + cluster). Nothing was proved.");
  }
}

/**
 * Enforce the per-cluster spend prover pin table for any pool spend (mode !== 2): a spend needs a deployment domain,
 * and the bytes must be the pin for that domain's cluster (wasm_domain() is checked against the domain on load).
 * The rule is about what the bytes are, not which file they came from: the localnet credit prover IS the localnet
 * spend prover (same program, same domain), so its sha is allowed there. Other clusters' pins differ by domain (r8 L2).
 */
function verifySpendProverPin(wasmBytes: Uint8Array, req: ProveRequest, opts: ProveOptions): void {
  if (req.mode === 2) return;
  const sha = proverSha256(wasmBytes);
  if (opts.domain === null) {
    throw new PoolError("PROVER_DOMAIN_MISSING", "A pool spend requires a deployment domain (programId + cluster). Nothing was proved.");
  }
  const clusterPin = POOL_SPEND_PROVER_SHA256[opts.domain.cluster];
  if (!clusterPin) {
    throw new PoolError("PROVER_WASM_PIN", `No spend prover wasm is pinned for ${opts.domain.cluster}. Nothing was proved.`, null, { cluster: opts.domain.cluster, got: sha });
  }
  if (sha !== clusterPin) {
    throw new PoolError("PROVER_WASM_PIN", `This prover wasm does not match the pinned spend prover for ${opts.domain.cluster}. Nothing was proved.`, null, { cluster: opts.domain.cluster, expected: clusterPin, got: sha });
  }
}

export async function loadWasmFromBytes(bytes: Uint8Array, opts: LoadWasmOptions): Promise<WasmExports> {
  requireProverOptions(opts);
  const { domain } = opts;
  const pin = opts.expectedSha256.trim().toLowerCase();
  const moduleBytes = new Uint8Array(bytes);
  verifyWasmPin(moduleBytes, pin);
  requireCreditPinForNullDomain({ domain, expectedSha256: pin });
  let instance: WebAssembly.Instance;
  try {
    const mod = await WebAssembly.compile(moduleBytes);
    // The prover gets no host functions at all, so it cannot reach the network, storage, or the page. A build that
    // asks for any import is refused rather than given one.
    if (WebAssembly.Module.imports(mod).length !== 0) throw new Error("imports");
    instance = await WebAssembly.instantiate(mod, {});
  } catch {
    throw new PoolError("PROVER_WASM_MISSING", "These bytes are not a wasm module with the pool prover exports. No file was fetched.");
  }
  const exp = instance.exports as Partial<WasmExports>;
  if (typeof exp.wasm_prove_t192 !== "function" || !(exp.memory instanceof WebAssembly.Memory)) {
    throw new PoolError("PROVER_WASM_MISSING", "The wasm module has no wasm_prove_t192 export. No file was fetched.");
  }
  const prover = exp as WasmExports;
  if (domain) checkWasmDomain(prover, domain);
  verifiedProverPins.set(prover, pin);
  return prover;
}

/** Node path: wasm bytes the caller already read from disk. Refuses unpinned or wrong-domain bytes before proving. */
export async function proveNode(wasmBytes: Uint8Array, req: ProveRequest, opts: ProveOptions): Promise<SplitBundle> {
  requireProverOptions(opts);
  verifyWasmPin(wasmBytes, opts.expectedSha256);
  requireCreditPinForNullDomain(opts);
  verifySpendProverPin(wasmBytes, req, opts);
  const exp = await loadWasmFromBytes(wasmBytes, opts);
  return proveWithExports(exp, req, opts);
}

export interface ProverWorker {
  postMessage(message: unknown): void;
  onmessage: ((ev: { data: unknown }) => void) | null;
}

/** Browser path. Checks the wasm sha256 pin and deployment domain before the witness reaches the worker. */
export async function proveInWorker(worker: ProverWorker, wasm: Uint8Array, req: ProveRequest, opts: ProveOptions): Promise<SplitBundle> {
  requireProverOptions(opts);
  verifyWasmPin(wasm, opts.expectedSha256);
  requireCreditPinForNullDomain(opts);
  verifySpendProverPin(wasm, req, opts);
  if (opts.domain !== null) {
    await loadWasmFromBytes(wasm, { expectedSha256: opts.expectedSha256, domain: opts.domain });
  }
  // The Merkle path is built once, in the worker (proveWithExports -> encodeProveRequest). Replaying up to 131,072
  // leaves here too froze the page for no gain: the worker returns the same coded errors.
  if (req.witnessSeed?.length !== 32 || req.osRand?.length !== 32 || req.recipient?.length !== 32) {
    throw new PoolError("BAD_PROVE_REQUEST", "Witness seed, os rand, and recipient are 32 bytes each.");
  }
  const wireDomain = opts.domain
    ? { programId: opts.domain.programId instanceof Uint8Array ? opts.domain.programId.slice() : opts.domain.programId.toBytes(), cluster: opts.domain.cluster }
    : null;
  return new Promise((resolve, reject) => {
    worker.onmessage = (ev) => {
      const data = ev.data as { ok: boolean; bundle?: SplitBundle; error?: { code: string; message: string; programCode?: number | null; details?: Record<string, unknown> } };
      if (data.ok && data.bundle) resolve(data.bundle);
      else reject(new PoolError(data.error?.code ?? "PROVE_FAILED", data.error?.message ?? "The worker failed.", data.error?.programCode ?? null, data.error?.details ?? {}));
    };
    worker.postMessage({
      wasm: wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength),
      request: req,
      expectedSha256: opts.expectedSha256,
      domain: wireDomain,
    });
  });
}
