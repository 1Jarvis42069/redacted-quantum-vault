// Reads: config layout 5 (1.3, 1.4) and proposal version 5 (1.6). A client must re-read these from chain before
// signing anything: the message is rebuilt from them, never from a proposer's description.
import { PublicKey } from "@solana/web3.js";
import { ASSET_LEN, C5, CONFIG5_SPACE, EXTRA_SLOT, LANE_BIT, MAX_MEMBERS, P5, PROGRAM_ID, PROPOSAL_SPACE, SCOPE_LEN, TYPE_CONFIG, TYPE_PROPOSAL } from "./constants.ts";
import { dv } from "./bytes.ts";
import { proposerAt, type PolicyFields, type ScopeRecord } from "./policy.ts";

export type SeatView = { seat: number; role: "human" | "agent"; shared: boolean; canVeto: boolean; link: Uint8Array; seatEpoch: number; laneOpen: boolean };
export type Config5View = {
  /** The vault's D2 guard in seconds (C_AUTH_MIN; 0 = off) and its flags (C_AUTH_FLAGS). Read with authMinWaitOf. */
  authMinWaitSecs: number; authFlags: number;
  version: number; vault: PublicKey; multisigId: Uint8Array; memberCount: number; settingsEpoch: number; digest: Uint8Array;
  lastNonce: bigint; head: bigint; headSince: bigint; lastLane: bigint; laneBits: number;
  policy: PolicyFields; seats: SeatView[]; proposerOpen: number[]; windows: { start: bigint; used: bigint[] }[];
};

export function decodeConfig5(d: Uint8Array): Config5View {
  if (d.length !== CONFIG5_SPACE || d[C5.TYPE] !== TYPE_CONFIG || d[C5.VERSION] !== 5) throw new Error("not a config of layout 5 (5,120 bytes, version 5)");
  const v = dv(d), key = (o: number) => d.slice(o, o + 32);
  const pc = Math.min(d[C5.PROPOSER_COUNT]!, 8), ac = Math.min(d[C5.ALLOWLIST_COUNT]!, 16), ec = Math.min(d[C5.EXTRA_COUNT]!, 16);
  const scopes: ScopeRecord[] = [], windows: Config5View["windows"] = [];
  for (let s = 0; s < MAX_MEMBERS; s++) {
    const r = C5.AGENT_SCOPE + SCOPE_LEN * s, n = Math.min(d[r + 1]!, 4);
    scopes.push({ kinds: d[r]!, extrasMask: v.getUint16(r + 2, true), periodSecs: v.getUint32(r + 4, true),
      assets: Array.from({ length: n }, (_, a) => { const o = r + 16 + ASSET_LEN * a; return { asset: key(o), maxPerProposal: v.getBigUint64(o + 32, true), budgetPerPeriod: v.getBigUint64(o + 40, true) }; }) });
    windows.push({ start: v.getBigInt64(r + 8, true), used: Array.from({ length: n }, (_, a) => v.getBigUint64(r + 16 + ASSET_LEN * a + 48, true)) });
  }
  const policy: PolicyFields = {
    threshold: d[C5.THRESHOLD]!, occupied: d[C5.MEMBER_MASK]!, flags: d[C5.FLAGS]!, timeLockSecs: v.getUint32(C5.TIME_LOCK, true),
    schemes: [...d.subarray(C5.SCHEME, C5.SCHEME + 8)],
    proposers: Array.from({ length: pc }, (_, j) => ({ key: key(proposerAt(j)), memberDevice: ((d[C5.MEMBER_DEVICE_MASK]! >> j) & 1) === 1, limit: d[C5.PROPOSER_LIMIT + j]! })),
    allowlist: Array.from({ length: ac }, (_, i) => key(C5.ALLOWLIST + 32 * i)),
    vetoThreshold: d[C5.VETO_THRESHOLD]!, humanFloor: d[C5.HUMAN_FLOOR]!, agentMask: d[C5.AGENT_MASK]!, agentVetoMask: d[C5.AGENT_VETO_MASK]!,
    sharedSeatMask: d[C5.SHARED_SEAT_MASK]!, extras: Array.from({ length: ec }, (_, i) => d.slice(C5.EXTRAS + EXTRA_SLOT * i, C5.EXTRAS + EXTRA_SLOT * (i + 1))), scopes,
    guard: { secs: v.getUint32(C5.AUTH_MIN, true), flags: d[C5.AUTH_FLAGS]! },
  };
  const seats: SeatView[] = [];
  for (let s = 0; s < MAX_MEMBERS; s++) {
    if (!((policy.occupied >> s) & 1)) continue;
    const agent = ((policy.agentMask >> s) & 1) === 1;
    seats.push({ seat: s, role: agent ? "agent" : "human", shared: ((policy.sharedSeatMask >> s) & 1) === 1, canVeto: !agent || ((policy.agentVetoMask >> s) & 1) === 1,
      link: key(C5.LEAVES + 32 * s), seatEpoch: v.getUint32(C5.SLOT_EPOCH + 4 * s, true), laneOpen: ((d[C5.LANE_BITS]! >> s) & 1) === 1 });
  }
  return {
    authMinWaitSecs: v.getUint32(C5.AUTH_MIN, true), authFlags: d[C5.AUTH_FLAGS]!,
    version: 5, vault: new PublicKey(key(C5.VAULT)), multisigId: key(C5.MULTISIG_ID), memberCount: d[C5.MEMBER_COUNT]!,
    settingsEpoch: v.getUint32(C5.SETTINGS_EPOCH, true), digest: key(C5.POLICY_DIGEST),
    lastNonce: v.getBigUint64(C5.LAST_NONCE, true), head: v.getBigUint64(C5.NEXT_EXEC, true), headSince: v.getBigInt64(C5.HEAD_SINCE, true),
    lastLane: v.getBigUint64(C5.LAST_LANE, true), laneBits: d[C5.LANE_BITS]!, policy, seats,
    proposerOpen: Array.from({ length: 8 }, (_, j) => v.getUint32(C5.PROPOSER_OPEN + 4 * j, true)), windows,
  };
}

export type Proposal5View = {
  idx: bigint; lane: boolean; kind: number; status: number; count: number; bitmap: number; vetoes: number; timeLockSecs: number;
  bufLen: number; bufWritten: number; createdAt: bigint; validUntil: bigint; thresholdAt: bigint; lastApproval: bigint;
  config: PublicKey; proposer: PublicKey; buffer: PublicKey; payloadHash: Uint8Array; version: number;
  admission: "queue" | "lane"; admissionSlot: number; agentTargets: number; klass: number; extrasUsed: number; epoch: number;
  vetoedAt: bigint; declaration: { asset: PublicKey; amount: bigint }[];
};

export function decodeProposal5(d: Uint8Array): Proposal5View {
  if (d.length !== PROPOSAL_SPACE || d[P5.TYPE] !== TYPE_PROPOSAL || d[P5.VERSION] !== 5) throw new Error("not a proposal of version 5");
  const v = dv(d), key = (o: number) => new PublicKey(d.slice(o, o + 32)), idx = v.getBigUint64(P5.NONCE, true);
  const nd = Math.min(d[P5.N_DECL]!, 4);
  return {
    idx, lane: (idx & LANE_BIT) !== 0n, kind: d[P5.KIND]!, status: d[P5.STATUS]!, count: d[P5.COUNT]!, bitmap: d[P5.BITMAP]!, vetoes: d[P5.VETOES]!,
    timeLockSecs: v.getUint32(P5.TIME_LOCK, true), bufLen: v.getUint32(P5.BUF_LEN, true), bufWritten: v.getUint32(P5.BUF_WRITTEN, true),
    createdAt: v.getBigInt64(P5.CREATED_AT, true), validUntil: v.getBigInt64(P5.VALID_UNTIL, true), thresholdAt: v.getBigInt64(P5.THRESHOLD_AT, true),
    lastApproval: v.getBigInt64(P5.LAST_APPROVAL, true), config: key(P5.CONFIG), proposer: key(P5.PROPOSER), buffer: key(P5.BUFFER),
    payloadHash: d.slice(P5.PAYLOAD_HASH, P5.PAYLOAD_HASH + 32), version: 5, admission: d[P5.ADMISSION] === 2 ? "lane" : "queue",
    admissionSlot: d[P5.ADMISSION_SLOT]!, agentTargets: d[P5.AGENT_TARGETS]!, klass: d[P5.CLASS]!, extrasUsed: v.getUint16(P5.EXTRAS_USED, true),
    epoch: v.getUint32(P5.EPOCH, true), vetoedAt: v.getBigInt64(P5.VETOED_AT, true),
    declaration: Array.from({ length: nd }, (_, k) => ({ asset: key(P5.DECL + 40 * k), amount: v.getBigUint64(P5.DECL + 40 * k + 32, true) })),
  };
}

/** The part of a web3.js Connection the reads need, so a test can pass a fake chain. */
export type AccountReader = { getAccountInfo(k: PublicKey, commitment?: "confirmed" | "finalized"): Promise<{ data: Uint8Array; owner: PublicKey } | null> };
export async function fetchConfig5(conn: AccountReader, config: PublicKey): Promise<Config5View> {
  const a = await conn.getAccountInfo(config);
  if (!a || !a.owner.equals(PROGRAM_ID)) throw new Error(`${config.toBase58()} is not an account of program ${PROGRAM_ID.toBase58()}`);
  return decodeConfig5(new Uint8Array(a.data));
}
/** null when the PDA is closed (resolved) or was never opened. */
export async function fetchProposal5(conn: AccountReader, address: PublicKey): Promise<Proposal5View | null> {
  const a = await conn.getAccountInfo(address);
  if (!a || a.data.length === 0) return null;
  if (!a.owner.equals(PROGRAM_ID)) throw new Error(`${address.toBase58()} is not an account of program ${PROGRAM_ID.toBase58()}`);
  return decodeProposal5(new Uint8Array(a.data));
}
/** The payload bytes of a proposal's buffer (or a bound draft): the 40-byte header, then the payload. */
export async function fetchPayload(conn: AccountReader, buffer: PublicKey): Promise<Uint8Array> {
  const a = await conn.getAccountInfo(buffer);
  if (!a || !a.owner.equals(PROGRAM_ID)) throw new Error(`${buffer.toBase58()} is not a buffer of program ${PROGRAM_ID.toBase58()}`);
  const d = new Uint8Array(a.data), len = dv(d).getUint32(4, true);
  if (d.length !== 40 + len) throw new Error("a buffer whose header and length disagree");
  return d.slice(40);
}
