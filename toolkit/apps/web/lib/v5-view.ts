// Read-only view of a vault on config layout 5 (program v5: a queue of proposals by index, member lanes for settings,
// veto, agent seats; ONE-PUSH-DESIGN-v4.md section 1). The formats come from packages/vault-sdk, never a second copy.
// What a proposal's state means is section 1.2 (quorum, resolved), 1.9 (who may clean up) and 2.4 (the veto window).
import type { PublicKey } from "@solana/web3.js";
import {
  C5, LANE_BIT, STATUS_UPLOADING, STATUS_VETOED, UPLOAD_WINDOW_SECS, decodeConfig5, decodeProposal5, popcount, proposalPda,
  type Config5View, type Proposal5View,
} from "@redacted-usd/vault-sdk";

/** The config's layout byte: 4 for the vaults the site has always shown, 5 for the new program's. */
export const layoutOf = (configData: Uint8Array) => configData[C5.VERSION];

/** At most this many queue indices are read from the head on (one getMultipleAccounts with the lanes). */
export const QUEUE_SHOWN = 24;
/** Lane indices read per page, back from the last one. The first page is always read (with the queue); paging goes on until every seat
 *  whose lane bit is set has its open lane in hand (laneBits), or lane 1 is reached, up to LANES_MAX back (audit r1: a fixed 16 could miss one). */
export const LANES_SCANNED = 16, LANES_MAX = 1024;
/** Queue indices below the head, read in pages back to #1 (the first page of BELOW_SCANNED with the queue): a settings change moves the head past the whole queue (to
 *  last + 1), leaving the proposals it made stale open below it, with their rent, until someone clears them (case O).
 *  Nothing on chain says how far back they go, so all of it is read, up to BELOW_MAX indices (audit r1: it was 20). */
export const BELOW_SCANNED = 60, BELOW_MAX = 2000;

/** One index of the queue or a lane. `p` null: no proposal there (closed: executed or cleared). */
export type Slot5 = { idx: bigint; address: PublicKey; p: Proposal5View | null; unreadable?: true };
/** `unscanned`: what the caps left unread (lanes: open lanes not found; below: indices not read); both 0 normally. */
export type V5View = { cfg: Config5View; queue: Slot5[]; more: bigint; lanes: Slot5[]; below: Slot5[]; unscanned: { lanes: number; below: bigint } };

type Reader = (keys: PublicKey[]) => Promise<({ data: Uint8Array } | null)[]>;

/** The deep scan below the head, once per (config, head) (audit r2, reviewer site M2): nothing can be opened below the head
 *  (propose5.rs: a new index is last + 1 >= head), so after one full scan only the open ones it found are read again
 *  (they can only close). Key: config base58 + ":" + head. Value: the open indices found below the first page. */
const belowFound = new Map<string, bigint[]>();
/** Forget the cache (tests). */
export const resetBelowCache = () => belowFound.clear();

/** A seat's lane bit is held by its one live lane: open, not vetoed, made under these settings (the bit clears on
 *  veto, cancel, retire and settings execute). A vetoed or stale lane further down does not satisfy it (audit r2, L3). */
const liveFor = (cfg: Config5View, lanes: Slot5[]) => new Set(lanes.filter((x) => x.p && x.p.status !== STATUS_VETOED && x.p.epoch === cfg.settingsEpoch
  && (cfg.laneBits >> x.p.admissionSlot) & 1).map((x) => x.p!.admissionSlot)).size;

async function slotsAt(read: Reader, config: PublicKey, idxs: bigint[]): Promise<Slot5[]> {
  const addrs = idxs.map((i) => proposalPda(config, i)), got = idxs.length ? await read(addrs) : [];
  return idxs.map((idx, n) => {
    const a = got[n], address = addrs[n]!;
    if (!a || a.data.length === 0) return { idx, address, p: null };
    try { return { idx, address, p: decodeProposal5(a.data) }; } catch { return { idx, address, p: null, unreadable: true }; }
  });
}

/** The vault's config plus every proposal from the head to the last index (up to QUEUE_SHOWN), its open lanes and the open proposals below the head. */
export async function readV5(read: Reader, config: PublicKey, configData: Uint8Array): Promise<V5View> {
  const cfg = decodeConfig5(configData);
  const end = cfg.lastNonce < cfg.head + BigInt(QUEUE_SHOWN) - 1n ? cfg.lastNonce : cfg.head + BigInt(QUEUE_SHOWN) - 1n;
  // One read in the usual case: the queue, the first lane page and the first page below the head together (at most
  // 24 + 16 + 60 = 100 keys, one getMultipleAccounts); further pages only when the first ones did not reach.
  const qIdx: bigint[] = [], lIdx: bigint[] = [], bIdx: bigint[] = [];
  for (let i = cfg.head; i <= end; i++) qIdx.push(i);
  let k = cfg.lastLane;
  for (; k >= 1n && lIdx.length < LANES_SCANNED; k--) lIdx.push(LANE_BIT | k);
  const floor = cfg.head - 1n > BigInt(BELOW_MAX) ? cfg.head - BigInt(BELOW_MAX) : 1n;
  let i = cfg.head - 1n;
  for (; i >= floor && bIdx.length < BELOW_SCANNED; i--) bIdx.push(i);
  const first = await slotsAt(read, config, [...qIdx, ...lIdx, ...bIdx]);
  const queue = first.slice(0, qIdx.length), want = popcount(cfg.laneBits);
  const lanes = first.slice(qIdx.length, qIdx.length + lIdx.length).filter((x) => x.p || x.unreadable);
  const below = first.slice(qIdx.length + lIdx.length).filter((x) => x.p);
  while (k >= 1n && cfg.lastLane - k < BigInt(LANES_MAX) && liveFor(cfg, lanes) < want) {
    const page: bigint[] = [];
    for (; k >= 1n && page.length < LANES_SCANNED; k--) page.push(LANE_BIT | k);
    lanes.push(...(await slotsAt(read, config, page)).filter((x) => x.p || x.unreadable));
  }
  const key = `${config.toBase58()}:${cfg.head}`, known = belowFound.get(key);
  if (known) {
    // Scanned already at this head: read again only what was open then (a page of 100 at a time).
    for (let n = 0; n < known.length; n += 100) below.push(...(await slotsAt(read, config, known.slice(n, n + 100))).filter((x) => x.p));
  } else if (i >= floor) {
    const deep: Slot5[] = [];
    while (i >= floor) {
      const page: bigint[] = [];
      for (; i >= floor && page.length < 100; i--) page.push(i);
      deep.push(...(await slotsAt(read, config, page)).filter((x) => x.p));
    }
    below.push(...deep);
    belowFound.set(key, deep.map((x) => x.idx));
  }
  return { cfg, queue, more: cfg.lastNonce > end ? cfg.lastNonce - end : 0n, lanes, below,
    unscanned: { lanes: Math.max(0, want - liveFor(cfg, lanes)), below: floor - 1n } };
}

/** Seats that count as people (role (b) agents are the only non-humans to the program). */
export const humanMask = (cfg: Config5View) => cfg.policy.occupied & ~cfg.policy.agentMask;
/** Member numbers as people read them (seat 0 is member 1). */
export const membersIn = (mask: number) => Array.from({ length: 8 }, (_, s) => s).filter((s) => (mask >> s) & 1).map((s) => s + 1);

export type State5 = {
  key: "vetoed" | "stale" | "expired" | "uploading" | "approving" | "locked" | "waiting" | "ready";
  tone: "error" | "warning" | "info" | "success";
  label: string;
  detail: string;
};

const at = (t: bigint) => new Date(Number(t) * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC";

/** Where a proposal stands, in plain words. `now` in unix seconds. The order is the program's: a vetoed, stale or
 *  expired proposal is resolved whatever its approvals (1.2), so those come first. */
export function state5(p: Proposal5View, cfg: Config5View, now: number): State5 {
  const M = cfg.policy.threshold, H = cfg.policy.humanFloor, V = cfg.policy.vetoThreshold;
  const total = popcount(p.bitmap), people = popcount(p.bitmap & humanMask(cfg)), t = BigInt(Math.floor(now));
  const clean = "Anyone can clean it up, which returns its rent to whoever opened it.";
  if (p.status === STATUS_VETOED) return { key: "vetoed", tone: "error", label: "Vetoed",
    detail: `Stopped by ${popcount(p.vetoes)} veto${popcount(p.vetoes) === 1 ? "" : "es"}${p.vetoedAt ? ` at ${at(p.vetoedAt)}` : ""}. It can never run. ${clean}` };
  if (p.epoch !== cfg.settingsEpoch) return { key: "stale", tone: "warning", label: "No longer valid",
    detail: `It was made before the vault's settings last changed, so it can no longer run. ${clean}` };
  if (t > p.validUntil) return { key: "expired", tone: "warning", label: "Expired", detail: `It was good until ${at(p.validUntil)} and can no longer run. ${clean}` };
  if (p.status === STATUS_UPLOADING) return { key: "uploading", tone: "info", label: "Uploading",
    detail: `Still being uploaded: ${p.bufWritten.toLocaleString("en-US")} of ${p.bufLen.toLocaleString("en-US")} bytes.${t > p.createdAt + BigInt(UPLOAD_WINDOW_SECS) ? ` Its upload hour is over: ${clean}` : " Nobody can approve it until the upload is finished."}` };
  if (total < M || people < H) return { key: "approving", tone: "info", label: `${total} of ${M} approvals`,
    detail: `It needs ${M} approval${M === 1 ? "" : "s"}, at least ${H} of them from ${H === 1 ? "a person" : "people"} (not an agent). So far ${total}, of which ${people} from ${people === 1 ? "a person" : "people"}.` };
  const unlock = p.thresholdAt + BigInt(p.timeLockSecs);
  if (t < unlock) return { key: "locked", tone: "info", label: "Approved, time lock running",
    detail: `It has its approvals. The time lock ends at ${at(unlock)}${V > 0 ? `; until then members can veto it (${V} veto${V === 1 ? "" : "es"} stop${V === 1 ? "s" : ""} it)` : ""}.` };
  if (!p.lane && p.idx > cfg.head) return { key: "waiting", tone: "success", label: `Waits for #${cfg.head}`,
    detail: `Approved and unlocked. Proposals run in order: #${cfg.head} has to be executed or cleared first.` };
  return { key: "ready", tone: "success", label: "Ready to execute", detail: "Approved and unlocked: anyone can execute it now." };
}

/** "#7" for a queue index, "settings change 3" for a lane. */
export const idxName = (idx: bigint) => (idx & LANE_BIT ? `settings change ${idx & ~LANE_BIT}` : `#${idx}`);
