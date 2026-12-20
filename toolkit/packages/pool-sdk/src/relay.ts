import { newSpendRecord, readSpendRecovery } from "./spend-progress.ts";
import { Connection, PublicKey, Transaction } from "@solana/web3.js";
import { assertSpendEnabled } from "./anon.ts";
import { base58 } from "./bytes.ts";
import { PoolError } from "./errors.ts";
import { ROUTING_MOVED_TEXT, readRouting, rerouteSession, type TreeRouting } from "./tree.ts";
import type { PrivacyLevel } from "./privacy.ts";
import type { PoolCluster } from "./prover.ts";
import { assertSameReview, buildStepTx, planDigest, reviewSession, type Review, type ReviewOptions } from "./review.ts";
import { confirmTx, instructionFromRecord, type SessionFile } from "./session.ts";
import { decodeV1Transaction, encodeV1Message } from "./v1.ts";
import { notetreePda } from "./layout.ts";

/**
 * Relay submission (council 2026-11-27, reviewer findings 3-4). A spend is about 100 timed transactions; sent from one
 * client they tie its IP to the recipient (TRAP: over 95% with 3-4 transactions). So at Medium and above the client
 * sends ONE padded upload to a relayer over the onion service, and the relayer pays the fees and streams the steps.
 * The user signs nothing on this path: the proof is the authorization, and the relayer is the session's fee payer.
 *
 * The client still reviews first: it builds the plan locally with the relayer's key as payer, reviews it from chain
 * state, and sends the plan digest with the upload. The relayer must stream exactly that plan. The client polls the
 * relayer (not an RPC) for the signed steps and checks every one against the reviewed plan: same instructions, same
 * accounts, the relayer's valid signature. A landed claim is checked on chain too when the caller gives a connection.
 *
 * STATUS: client side; the relayer is packages/pool-relayer (capped v1, buildRelayPlan). No program change is needed. Fees: fees.ts.
 */

export type Route = "direct" | "relay";

/**
 * Medium, High and Ultra spends (withdraw, transfer) go through the relay; Low sends directly unless `relay: true`
 * is passed (immediate relayed spend with 0 later notes required). A shield or top-up is paid by the wallet itself and
 * names it on chain anyway, so it is always direct. `directAcknowledged`: the caller named the exception and accepts
 * that this client's IP is tied to every step.
 */
export function routeFor(level: PrivacyLevel, kind: SessionFile["kind"], o: { directAcknowledged?: boolean; relay?: boolean } = {}): Route {
  if (kind === "shield" || kind === "topup" || kind === "float-topup") return "direct";
  if (o.directAcknowledged) return "direct";
  if (o.relay) return "relay";
  if (level === "low") return "direct";
  return "relay";
}

/** Upload sizes are padded to one bucket so the relayer and the network path see the same size for every spend. */
export const RELAY_BUCKET_BYTES = 1 << 20;

export interface RelayUpload {
  v: 1;
  kind: SessionFile["kind"];
  programId: string;
  recipient: string;
  /** The relayer's fee-payer key the client planned with. */
  relayer: string;
  planDigest: string;
  publicBin: Uint8Array;
  setupInput: Uint8Array;
  queries: Uint8Array[];
  /** V7 7.7 / 7.8: the routing the client planned with (the note's tree, Pool.active, Config's fee wallet). The
   *  relayer rebuilds the plan with it, so it is part of the plan digest. Absent = the legacy pool (tree 0, Float). */
  tree?: number;
  active?: number;
  feeWallet?: string | null;
  /** r29 P-6 / improvement 2: the privacy level the person chose. Scheduling only (not in the plan digest): the relayer
   *  waits a random RELAY_START_DELAY_MAX_MS[level] before the first step and adds step jitter from Medium up. */
  level?: PrivacyLevel;
}

/** Upper bound of the relayer's random wait before a job's first step, by level. The wait comes before the session is
 *  born on chain, so it does not draw on the session deadline (created slot + Config deadline). */
export const RELAY_START_DELAY_MAX_MS: Readonly<Record<PrivacyLevel, number>> = { low: 0, medium: 120_000, high: 600_000, ultra: 1_800_000 };
/** Random wait (0..max) before each new wave of steps from Medium up, never before the payout steps (op 40 onward). */
export const RELAY_STEP_JITTER_MAX_MS = 20_000;
/** The relayer's wait code while a job sits out its start delay; a follower polls again after retryAfterMs. */
export const RELAY_START_DELAY_CODE = "RELAY_START_DELAY";
/** All step jitter of one job together, so it can never eat the deadline (Config deadline is at least 750 slots). */
export const RELAY_STEP_JITTER_BUDGET_MS = 60_000;
const LEVELS: readonly PrivacyLevel[] = ["low", "medium", "high", "ultra"];

/** The upload header fields for a session's routing (none on a legacy plan). */
export function uploadRoutingOf(session: Pick<SessionFile, "tree">): Pick<RelayUpload, "tree" | "active" | "feeWallet"> {
  const t = session.tree;
  return t ? { tree: t.note, active: t.active, feeWallet: t.feeWallet } : {};
}

/** The plan routing an upload names (relay-plan buildRelayPlan `routing`). */
export function uploadRouting(u: Pick<RelayUpload, "tree" | "active" | "feeWallet">): TreeRouting {
  return { noteTree: u.tree ?? 0, activeTree: u.active ?? 0, feeWallet: u.feeWallet ? new PublicKey(u.feeWallet) : null };
}

/** Length-prefixed, then zero-padded to RELAY_BUCKET_BYTES. */
export function padUpload(u: RelayUpload): Uint8Array {
  const routing = { ...(u.tree ? { tree: u.tree } : {}), ...(u.active ? { active: u.active } : {}), ...(u.feeWallet ? { feeWallet: u.feeWallet } : {}), ...(u.level ? { level: u.level } : {}) };
  const head = new TextEncoder().encode(JSON.stringify({ v: u.v, kind: u.kind, programId: u.programId, recipient: u.recipient, relayer: u.relayer, planDigest: u.planDigest, queries: u.queries.length, ...routing }));
  const parts = [head, u.publicBin, u.setupInput, ...u.queries];
  const body = parts.reduce((n, p) => n + 4 + p.length, 0);
  if (body > RELAY_BUCKET_BYTES) throw new PoolError("RELAY_UPLOAD_TOO_BIG", "The proof upload is larger than one relay bucket.");
  const out = new Uint8Array(RELAY_BUCKET_BYTES);
  const view = new DataView(out.buffer);
  let o = 0;
  for (const p of parts) { view.setUint32(o, p.length, true); out.set(p, o + 4); o += 4 + p.length; }
  return out;
}

/** The relayer's side of padUpload. Exactly one bucket, and nothing but zeros after the last part. */
export function unpadUpload(body: Uint8Array): RelayUpload {
  const bad = (why: string) => new PoolError("RELAY_BAD_UPLOAD", `The upload is not a relay bucket: ${why}.`);
  if (body.length !== RELAY_BUCKET_BYTES) throw bad("wrong size");
  const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
  let o = 0;
  const part = () => {
    if (o + 4 > body.length) throw bad("cut short");
    const n = view.getUint32(o, true);
    if (o + 4 + n > body.length) throw bad("cut short");
    const p = body.slice(o + 4, o + 4 + n);
    o += 4 + n;
    return p;
  };
  let head: { v?: unknown; kind?: unknown; programId?: unknown; recipient?: unknown; relayer?: unknown; planDigest?: unknown; queries?: unknown; tree?: unknown; active?: unknown; feeWallet?: unknown; level?: unknown };
  try { head = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(part())); } catch (e) { if (e instanceof PoolError) throw e; throw bad("unreadable header"); }
  const str = (x: unknown) => typeof x === "string" && x.length > 0 && x.length < 128;
  if (head.v !== 1 || !["withdraw", "transfer", "topup", "shield"].includes(head.kind as string) || !str(head.programId) || !str(head.recipient) || !str(head.relayer)
    || typeof head.planDigest !== "string" || !/^[0-9a-f]{64}$/.test(head.planDigest) || !Number.isInteger(head.queries) || (head.queries as number) < 0 || (head.queries as number) > 64) throw bad("bad header");
  const treeId = (x: unknown) => x === undefined || (Number.isInteger(x) && (x as number) >= 1 && (x as number) <= 0xffffffff);
  if (!treeId(head.tree) || !treeId(head.active) || !(head.feeWallet === undefined || (str(head.feeWallet) && (() => { try { return new PublicKey(head.feeWallet as string).toBase58() === head.feeWallet; } catch { return false; } })()))) throw bad("bad tree routing");
  if (head.level !== undefined && !LEVELS.includes(head.level as PrivacyLevel)) throw bad("bad level");
  const publicBin = part(), setupInput = part();
  const queries: Uint8Array[] = [];
  for (let i = 0; i < (head.queries as number); i++) queries.push(part());
  for (let k = o; k < body.length; k++) if (body[k] !== 0) throw bad("bytes after the last part");
  return {
    v: 1, kind: head.kind as SessionFile["kind"], programId: head.programId as string, recipient: head.recipient as string, relayer: head.relayer as string, planDigest: head.planDigest, publicBin, setupInput, queries,
    ...(head.tree !== undefined ? { tree: head.tree as number } : {}), ...(head.active !== undefined ? { active: head.active as number } : {}), ...(head.feeWallet !== undefined ? { feeWallet: head.feeWallet as string } : {}),
    ...(head.level !== undefined ? { level: head.level as PrivacyLevel } : {}),
  };
}

/** One step as the relayer reports it: the exact signed bytes it sent, and whether it says they landed. */
export interface RelayStep {
  rawB64: string;
  landed: boolean;
}

export interface RelayStatus {
  state: "queued" | "streaming" | "done" | "failed" | "waiting";
  /** One entry per planned step, null until the relayer has signed it. */
  steps: (RelayStep | null)[];
  code?: string;
  message?: string;
  retryAfterMs?: number;
}

/** Transport over the onion service or the same-origin site relay route. */
export interface RelayTransport {
  submit(baseUrl: string, body: Uint8Array): Promise<{ jobId: string }>;
  /** `signer`: the job's fee payer (session.payer). The HTTP transports then return a status only if the relayer
   *  signed it with that key (reviewer r29 F5), so neither the onion path nor the site door can forge one. */
  poll(baseUrl: string, jobId: string, signer?: PublicKey): Promise<RelayStatus>;
}

/** The bytes the relayer signs for a status (pool-relayer report.ts, same tag and field order). */
function reportMessage(jobId: string, relayer: string, s: RelayStatus): Uint8Array<ArrayBuffer> {
  const body = { jobId, relayer, state: s.state, steps: s.steps, code: s.code ?? null, message: s.message ?? null, retryAfterMs: s.retryAfterMs ?? null };
  return new TextEncoder().encode(`pool-relayer-report-v1\n${JSON.stringify(body)}`);
}

/** reviewer r29 F5: a status is the relayer's only if its ed25519 report signature (WebCrypto) verifies under `signer`
 *  for this job id. Anything else throws RELAY_BAD_REPORT and is never acted on. */
export async function checkRelayReport(status: unknown, jobId: string, signer: PublicKey): Promise<RelayStatus> {
  const bad = () => new PoolError("RELAY_BAD_REPORT", "The relayer's status is not signed by this job's relayer key; it is not used.");
  const s = status as RelayStatus & { jobId?: unknown; relayer?: unknown; reportSig?: unknown };
  if (!s || typeof s !== "object" || s.jobId !== jobId || s.relayer !== signer.toBase58() || typeof s.reportSig !== "string") throw bad();
  let ok = false;
  try {
    const key = await globalThis.crypto.subtle.importKey("raw", Uint8Array.from(signer.toBytes()), { name: "Ed25519" }, false, ["verify"]);
    const sig = Uint8Array.from(atob(s.reportSig), (ch) => ch.charCodeAt(0));
    ok = sig.length === 64 && await globalThis.crypto.subtle.verify({ name: "Ed25519" }, key, sig, reportMessage(jobId, s.relayer, s));
  } catch { throw bad(); }
  if (!ok) throw bad();
  return s;
}

export type RelayTransportKind = "onion" | "site";
export type RelaySurface = "cli" | "mcp" | "site";

/** Same-origin base path for the site's plain relay route. */
export const SITE_RELAY_BASE_PATH = "/api/pool/relay/";

export interface RelayConfig {
  /** http://<56 chars>.onion/... Required for the onion route; rejected if non-onion. */
  onionUrl?: string;
  /** Same-origin site route base URL (e.g. "https://redacted-usd.xyz/api/pool/relay/" or "/api/pool/relay/"). */
  siteUrl?: string;
  relayer: PublicKey;
  /** All the relayer's fee-payer keys (GET /v1/info `relayers`), `relayer` among them. The relayer spreads its
   *  traffic over them (BRIEF10: one key signed up to 96 transactions in one slot); the client plans with one. */
  relayers?: PublicKey[];
}

export function isOnionHost(hostname: string): boolean {
  return /^[a-z2-7]{56}\.onion$/i.test(hostname);
}

/** Normalize and validate a site relay route base URL (must end in /api/pool/relay or /api/pool/relay/). */
export function checkSiteRelayUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) throw new PoolError("RELAY_BAD_SITE_URL", "The site relay URL is empty.");
  if (trimmed.startsWith("/")) {
    const clean = trimmed.replace(/\/+$/, "");
    if (clean !== "/api/pool/relay") {
      throw new PoolError("RELAY_BAD_SITE_URL", "The site relay path must be /api/pool/relay/.");
    }
    return SITE_RELAY_BASE_PATH;
  }
  let u: URL;
  try { u = new URL(trimmed); } catch {
    throw new PoolError("RELAY_BAD_SITE_URL", "The site relay URL is not a valid URL.");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new PoolError("RELAY_BAD_SITE_URL", "The site relay URL must be http or https.");
  }
  if (u.search || u.hash) {
    throw new PoolError("RELAY_BAD_SITE_URL", "The site relay URL must not contain a query or hash.");
  }
  const cleanPath = u.pathname.replace(/\/+$/, "");
  if (cleanPath !== "/api/pool/relay") {
    throw new PoolError("RELAY_BAD_SITE_URL", "The site relay URL path must be /api/pool/relay/.");
  }
  return `${u.origin}${SITE_RELAY_BASE_PATH}`;
}

export function checkOnionUrl(raw: string): string {
  let u: URL;
  try { u = new URL(raw); } catch {
    throw new PoolError("RELAY_NOT_ONION", "The relayer must be an onion address.");
  }
  if (u.protocol !== "http:" || !isOnionHost(u.hostname)) {
    throw new PoolError("RELAY_NOT_ONION", "The relayer must be an onion address.");
  }
  return u.href.endsWith("/") ? u.href : `${u.href}/`;
}

/** The fee-payer keys of this relayer config. */
export function relayKeysOf(c: RelayConfig): PublicKey[] {
  const keys = c.relayers?.length ? c.relayers : [c.relayer];
  return keys.some((k) => k.equals(c.relayer)) ? keys : [c.relayer, ...keys];
}

/** One fee-payer key, uniformly at random, to plan a spend with. */
export function pickRelayer(c: RelayConfig, random: (n: number) => number = (n) => Math.floor(Math.random() * n)): PublicKey {
  const keys = relayKeysOf(c);
  return keys[random(keys.length)]!;
}

const isRelayKey = (c: RelayConfig, payer: string) => relayKeysOf(c).some((k) => k.toBase58() === payer);

export function checkRelayConfig(c: RelayConfig | null): RelayConfig {
  if (!c) throw new PoolError("RELAY_NOT_DEPLOYED", "No relayer is configured yet. At this privacy level sending needs one; choose Low to send directly, or wait.");
  if (c.onionUrl !== undefined) {
    checkOnionUrl(c.onionUrl);
    return c;
  }
  if (c.siteUrl !== undefined) {
    checkSiteRelayUrl(c.siteUrl);
    return c;
  }
  throw new PoolError("RELAY_NOT_DEPLOYED", "No relayer is configured yet. At this privacy level sending needs one; choose Low to send directly, or wait.");
}

function relayBaseUrl(c: RelayConfig): string {
  if (c.onionUrl !== undefined) return checkOnionUrl(c.onionUrl);
  if (c.siteUrl !== undefined) return checkSiteRelayUrl(c.siteUrl);
  throw new PoolError("RELAY_NOT_DEPLOYED", "No relayer is configured yet.");
}

/** Stub transport until the relayer exists. Every call says so; nothing leaves the device. */
export const STUB_TRANSPORT: RelayTransport = {
  async submit() { throw new PoolError("RELAY_NOT_DEPLOYED", "The relayer endpoint is not deployed. Nothing was sent."); },
  async poll() { throw new PoolError("RELAY_NOT_DEPLOYED", "The relayer endpoint is not deployed."); },
};

/**
 * The only read-only JSON-RPC methods the relayer read door and site /api/pool/relay/v1/rpc allow.
 * Covers reviewSession (getMultipleAccounts), checkExitAccountOnChain & live note-tree (getAccountInfo),
 * relayFollow landed checks (getSignatureStatuses), assertSpendEnabled (getGenesisHash), and the anonymous-start
 * second opinion on a payment (getTransaction of one signature: r29 P-2).
 */
export const RELAY_READ_METHODS: readonly string[] = [
  "getMultipleAccounts",
  "getAccountInfo",
  "getSignatureStatuses",
  "getGenesisHash",
  "isBlockhashValid",
  "getBlockHeight",
  "getMinimumBalanceForRentExemption",
  "getTransaction",
];
export const RELAY_READ_MAX_KEYS = 16;
export const RELAY_READ_MAX_SIGNATURES = 256;
export const RELAY_RPC_MAX_BYTES = 64 * 1024;

export type RelayRpcValidation =
  | { ok: true; method: string }
  | { ok: false; status: 400 | 403; code: "RELAY_BAD_REQUEST" | "RELAY_RPC_METHOD"; message: string };

/** Strict allow-list check shared by the relayer's /v1/rpc and the site's /api/pool/relay/v1/rpc. */
export function validateRelayRpcRequest(body: string): RelayRpcValidation {
  let call: unknown;
  try { call = JSON.parse(body); } catch {
    return { ok: false, status: 400, code: "RELAY_BAD_REQUEST", message: "not JSON-RPC" };
  }
  if (!call || typeof call !== "object" || Array.isArray(call)) {
    return { ok: false, status: 403, code: "RELAY_RPC_METHOD", message: "Batch or non-object JSON-RPC is refused." };
  }
  const rec = call as { method?: unknown; params?: unknown };
  if (typeof rec.method !== "string" || !RELAY_READ_METHODS.includes(rec.method)) {
    return { ok: false, status: 403, code: "RELAY_RPC_METHOD", message: `The read door allows only: ${RELAY_READ_METHODS.join(", ")}.` };
  }
  const params = rec.params;
  if (rec.method === "getMultipleAccounts") {
    const keys = Array.isArray(params) ? params[0] : null;
    if (!Array.isArray(keys) || keys.length < 1 || keys.length > RELAY_READ_MAX_KEYS || !keys.every((k) => typeof k === "string" && k.length > 0)) {
      return { ok: false, status: 403, code: "RELAY_RPC_METHOD", message: `getMultipleAccounts requires 1 to ${RELAY_READ_MAX_KEYS} keys.` };
    }
    return { ok: true, method: rec.method };
  }
  if (rec.method === "getAccountInfo") {
    const key = Array.isArray(params) ? params[0] : null;
    if (typeof key !== "string" || key.length === 0) {
      return { ok: false, status: 403, code: "RELAY_RPC_METHOD", message: "getAccountInfo requires one account key." };
    }
    return { ok: true, method: rec.method };
  }
  if (rec.method === "getSignatureStatuses") {
    const sigs = Array.isArray(params) ? params[0] : null;
    if (!Array.isArray(sigs) || sigs.length < 1 || sigs.length > RELAY_READ_MAX_SIGNATURES || !sigs.every((s) => typeof s === "string" && s.length > 0)) {
      return { ok: false, status: 403, code: "RELAY_RPC_METHOD", message: `getSignatureStatuses requires 1 to ${RELAY_READ_MAX_SIGNATURES} signatures.` };
    }
    return { ok: true, method: rec.method };
  }
  if (rec.method === "getMinimumBalanceForRentExemption") {
    if (!Array.isArray(params) || params.length < 1 || params.length > 2
      || !Number.isSafeInteger(params[0]) || params[0] < 0 || params[0] > 10_485_760
      || (params[1] !== undefined && (params[1] === null || typeof params[1] !== "object" || Array.isArray(params[1])))) {
      return { ok: false, status: 403, code: "RELAY_RPC_METHOD", message: "Rent reads require an account size from 0 to 10485760 and an optional config object." };
    }
    return { ok: true, method: rec.method };
  }
  if (rec.method === "getBlockHeight") {
    if (params !== undefined && (!Array.isArray(params) || params.length > 1 || (params[0] !== undefined && (params[0] === null || typeof params[0] !== "object")))) {
      return { ok: false, status: 403, code: "RELAY_RPC_METHOD", message: "getBlockHeight takes only a config object." };
    }
    return { ok: true, method: rec.method };
  }
  if (rec.method === "isBlockhashValid") {
    if (!Array.isArray(params) || typeof params[0] !== "string" || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(params[0])) {
      return { ok: false, status: 403, code: "RELAY_RPC_METHOD", message: "isBlockhashValid requires a blockhash." };
    }
    return { ok: true, method: rec.method };
  }
  if (rec.method === "getTransaction") {
    if (!Array.isArray(params) || params.length < 1 || params.length > 2 || typeof params[0] !== "string" || !/^[1-9A-HJ-NP-Za-km-z]{64,88}$/.test(params[0])
      || (params[1] !== undefined && (params[1] === null || typeof params[1] !== "object" || Array.isArray(params[1])))) {
      return { ok: false, status: 403, code: "RELAY_RPC_METHOD", message: "getTransaction requires one signature and an optional config object." };
    }
    return { ok: true, method: rec.method };
  }
  if (rec.method === "getGenesisHash") {
    if (params !== undefined && (!Array.isArray(params) || params.length !== 0)) {
      return { ok: false, status: 403, code: "RELAY_RPC_METHOD", message: "getGenesisHash takes no parameters." };
    }
    return { ok: true, method: rec.method };
  }
  return { ok: false, status: 403, code: "RELAY_RPC_METHOD", message: "Method not allowed." };
}

/**
 * relayer2 L6: an onion URL is never fetched with the plain global fetch outside Tor Browser (in Node it would go
 * to local DNS and fail, or worse, a resolver that answers .onion). Node callers pass socksFetch.
 */
function refusePlainOnionFetch(url: string, fetchImpl: typeof fetch): void {
  if (fetchImpl !== globalThis.fetch) return;
  let host: string;
  try { host = new URL(url, "http://relative.invalid").hostname; } catch { return; }
  if (!isOnionHost(host)) return;
  const page = (globalThis as { location?: { hostname?: string } }).location?.hostname;
  if (page && isOnionHost(page)) return;   // Tor Browser on the onion site: its fetch is Tor
  throw new PoolError("RELAY_TOR_REQUIRED", "An onion relayer needs a Tor fetch (socksFetch). No request was made.");
}

function joinRelayUrl(base: string, rel: string): string {
  return base.startsWith("/") ? `${base.replace(/\/+$/, "")}/${rel}` : new URL(rel, base).href;
}

/**
 * Chain reads for a relay-route review or spend, sent through the relayer's RPC door (onion or site route)
 * instead of from this device to its direct RPC.
 */
export function relayReadConnection(config: RelayConfig, fetchImpl: typeof fetch = fetch): Connection {
  const c = checkRelayConfig(config);
  const base = relayBaseUrl(c);
  const endpoint = joinRelayUrl(base, "v1/rpc");
  refusePlainOnionFetch(endpoint, fetchImpl);
  const f = ((u: string, init?: RequestInit) => fetchImpl(u, { ...init, credentials: "omit", referrerPolicy: "no-referrer", cache: "no-store" })) as typeof fetch;
  const connection = new Connection(endpoint, { commitment: "confirmed", fetch: f, disableRetryOnRateLimit: true });
  spendConnections.add(connection);
  return connection;
}

/**
 * The relayer's wire format over HTTP: POST <base>/v1/jobs with the bucket, GET <base>/v1/jobs/<id>.
 * For onion, `fetchImpl` routes the onion host through Tor (Tor Browser's own fetch, or a SOCKS agent in Node).
 * No cookies, no credentials, no referrer.
 */
export function httpTransport(fetchImpl: typeof fetch = fetch): RelayTransport {
  const call = async (url: string, init: RequestInit) => {
    refusePlainOnionFetch(url, fetchImpl);
    const r = await fetchImpl(url, { ...init, credentials: "omit", referrerPolicy: "no-referrer", cache: "no-store" });
    const body = await r.json().catch(() => null) as Record<string, unknown> | null;
    // B3-D6 (R3-R1): keep the job id a 409 RELAY_DUPLICATE carries, so a client whose submit reply was lost finds its job.
    if (!r.ok || !body) throw new PoolError(typeof body?.code === "string" ? body.code : "RELAY_HTTP", typeof body?.message === "string" ? body.message : `The relayer answered ${r.status}.`, null, { httpStatus: r.status, ...(typeof body?.jobId === "string" ? { jobId: body.jobId } : {}), ...(typeof body?.planDigest === "string" ? { planDigest: body.planDigest } : {}), ...(typeof body?.retryAfterMs === "number" ? { retryAfterMs: body.retryAfterMs } : {}) });
    return body;
  };
  return {
    async submit(baseUrl, bytes) {
      const b = await call(joinRelayUrl(baseUrl, "v1/jobs"), { method: "POST", headers: { "content-type": "application/octet-stream" }, body: bytes as BodyInit });
      if (typeof b.jobId !== "string") throw new PoolError("RELAY_HTTP", "The relayer gave no job id.");
      return { jobId: b.jobId };
    },
    async poll(baseUrl, jobId, signer) {
      const body = await call(joinRelayUrl(baseUrl, `v1/jobs/${encodeURIComponent(jobId)}`), { method: "GET" });
      return signer ? await checkRelayReport(body, jobId, signer) : body as unknown as RelayStatus;
    },
  };
}

/** Explicit alias for the onion relay transport. */
export const onionTransport = httpTransport;

/**
 * Site-route relay transport: sends to the same-origin /api/pool/relay/v1/{jobs, jobs/:id} route over normal HTTPS.
 * Validates the base URL is a /api/pool/relay/ route and omits credentials and referrer.
 */
export function siteRouteTransport(fetchImpl: typeof fetch = fetch): RelayTransport {
  const inner = httpTransport(fetchImpl);
  return {
    async submit(siteUrl, bytes) {
      return inner.submit(checkSiteRelayUrl(siteUrl), bytes);
    },
    async poll(siteUrl, jobId, signer) {
      return inner.poll(checkSiteRelayUrl(siteUrl), jobId, signer);
    },
  };
}

export interface RelayTransportEnv {
  /** Calling surface: "cli" | "mcp" | "site". Defaults to "cli" (onion via Tor). */
  surface?: RelaySurface;
  /** Current page origin or hostname when surface === "site" (defaults to globalThis.location?.origin if present). */
  siteOrigin?: string;
  /** Onion base URL (http://<56 chars>.onion/). Required when the chosen transport is "onion". */
  onionUrl?: string;
  /** Explicit site route base URL (defaults to `${siteOrigin}/api/pool/relay/` on clearnet site). */
  siteUrl?: string;
  /** Custom fetch implementation (e.g. Tor SOCKS fetch in Node, or test stub). */
  fetchImpl?: typeof fetch;
}

export interface SelectedRelayTransport {
  kind: RelayTransportKind;
  baseUrl: string;
  rpcUrl: string;
  transport: RelayTransport;
}

function resolveSiteOrigin(env: Pick<RelayTransportEnv, "siteOrigin">): string {
  if (env.siteOrigin !== undefined) return env.siteOrigin.trim();
  const loc = (globalThis as { location?: { origin?: string; hostname?: string } }).location;
  if (loc?.origin && loc.origin !== "null") return loc.origin;
  if (loc?.hostname) return `http://${loc.hostname}`;
  return "";
}

/**
 * Pure transport kind selector shared by site, CLI, and MCP:
 * - CLI / MCP (default): "onion" (Tor by default, unchanged)
 * - Site on an .onion host: "onion"
 * - Site on clearnet: "site" (same-origin /api/pool/relay/v1/*)
 */
export function relayTransportKind(env: Pick<RelayTransportEnv, "surface" | "siteOrigin"> = {}): RelayTransportKind {
  const surface = env.surface ?? "cli";
  if (surface === "cli" || surface === "mcp") return "onion";
  const origin = resolveSiteOrigin(env);
  if (origin) {
    try {
      const u = new URL(origin.includes("://") ? origin : `https://${origin}`);
      if (isOnionHost(u.hostname)) return "onion";
    } catch { /* fall through to site */ }
  }
  return "site";
}

/**
 * One SDK function used by site, CLI, and MCP to pick the relay transport and URLs:
 * - CLI/MCP default = onion via Tor
 * - Site on clearnet = site route (/api/pool/relay/)
 * - Site on the onion host = onion
 */
export function selectRelayTransport(env: RelayTransportEnv = {}): SelectedRelayTransport {
  const kind = relayTransportKind(env);
  if (kind === "onion") {
    if (!env.onionUrl) {
      throw new PoolError("RELAY_NOT_DEPLOYED", "No onion relayer URL is configured.");
    }
    const baseUrl = checkOnionUrl(env.onionUrl);
    return {
      kind: "onion",
      baseUrl,
      rpcUrl: joinRelayUrl(baseUrl, "v1/rpc"),
      transport: onionTransport(env.fetchImpl),
    };
  }
  const origin = resolveSiteOrigin(env);
  const rawSite = env.siteUrl ?? (origin ? new URL(SITE_RELAY_BASE_PATH, origin).href : SITE_RELAY_BASE_PATH);
  const baseUrl = checkSiteRelayUrl(rawSite);
  if (origin && !baseUrl.startsWith("/") && new URL(baseUrl).origin !== new URL(origin).origin) {
    throw new PoolError("RELAY_BAD_SITE_URL", "The site relay must use the page origin.");
  }
  return {
    kind: "site",
    baseUrl,
    rpcUrl: joinRelayUrl(baseUrl, "v1/rpc"),
    transport: siteRouteTransport(env.fetchImpl),
  };
}

/** Environment shared by browser, CLI and MCP spend reads. Node callers supply their Tor fetch. */
export interface SpendConnectionEnv extends RelayTransportEnv {
  direct: Connection;
}

const spendConnections = new WeakSet<Connection>();
const spendRpcOrigins = new WeakMap<Connection, string>();

/** Check live genesis through the selected privacy route, retaining the loopback localnet hint. */
export async function assertRelaySpendEnabled(connection: Connection, cluster?: PoolCluster): Promise<void> {
  await assertSpendEnabled({ getGenesisHash: () => connection.getGenesisHash(), rpcEndpoint: spendRpcOrigins.get(connection) ?? connection.rpcEndpoint }, cluster);
}

/** Low may use direct RPC. Every Medium+ request uses the selected relay RPC door; no direct fallback. */
export function spendConnection(level: PrivacyLevel, env: SpendConnectionEnv): Connection {
  if (level === "low") return env.direct;
  if (spendConnections.has(env.direct)) return env.direct;
  const selected = selectRelayTransport(env);
  if (selected.kind === "onion" && env.surface !== "site" && !env.fetchImpl) {
    throw new PoolError("RELAY_TOR_REQUIRED", "Node spend reads require a Tor-capable fetch (socksFetch). No direct request was made.");
  }
  // web3.js requires an absolute endpoint even when browser fetch will use a relative same-origin path.
  const endpoint = selected.rpcUrl.startsWith("/") ? `http://same-origin.invalid${selected.rpcUrl}` : selected.rpcUrl;
  const relayFetch: typeof fetch = (async (_url, init) => {
    const check = validateRelayRpcRequest(String(init?.body ?? ""));
    if (!check.ok) throw new PoolError(check.code, check.message);
    const f = env.fetchImpl ?? fetch;
    refusePlainOnionFetch(selected.rpcUrl, f);
    return f(selected.rpcUrl, { ...init, credentials: "omit", referrerPolicy: "no-referrer", cache: "no-store", redirect: "error" });
  }) as typeof fetch;
  const connection = new Connection(endpoint, { commitment: "confirmed", fetch: relayFetch, disableRetryOnRateLimit: true });
  spendConnections.add(connection);
  spendRpcOrigins.set(connection, spendRpcOrigins.get(env.direct) ?? env.direct.rpcEndpoint);
  return connection;
}

/** Default Node configuration remains onion only. A SOCKS-capable fetch must be supplied by Node callers. */
export function defaultSpendEnv(direct: Connection): SpendConnectionEnv {
  return { direct, onionUrl: typeof process !== "undefined" ? process.env.POOL_RELAY_ONION : undefined };
}

/**
 * Hand a reviewed plan to the relayer. `session.payer` must be the relayer's key (the plan was built for it), and
 * the digest sent is the digest of the plan the person reviewed. The same session and bundle give the same bytes.
 */
export async function relaySubmit(o: {
  config: RelayConfig | null;
  transport?: RelayTransport;
  session: SessionFile;
  bundle: { publicBin: Uint8Array; setupInput: Uint8Array; queries: Uint8Array[] };
  level?: PrivacyLevel;
}): Promise<{ jobId: string; planDigest: string }> {
  const c = checkRelayConfig(o.config);
  if (!isRelayKey(c, o.session.payer)) throw new PoolError("RELAY_PAYER", "This plan was not built with the relayer as fee payer.");
  const digest = planDigest(o.session);
  const body = padUpload({
    v: 1, kind: o.session.kind, programId: o.session.programId, recipient: o.session.recipient, relayer: o.session.payer,
    planDigest: digest, publicBin: o.bundle.publicBin, setupInput: o.bundle.setupInput, queries: o.bundle.queries, ...uploadRoutingOf(o.session), ...(o.level ? { level: o.level } : {}),
  });
  const { jobId } = await submitRelayUpload(o.transport ?? STUB_TRANSPORT, relayBaseUrl(c), body, digest);
  return { jobId, planDigest: digest };
}

/** A step the relayer reports must be exactly the reviewed step, signed by the relayer (the plan's only signer). */
export async function checkRelayStep(session: SessionFile, index: number, step: RelayStep): Promise<string> {
  if (session.txs[index]?.txVersion === "v1") return await checkRelayStepV1(session, index, step);
  let tx: Transaction;
  try { tx = Transaction.from(Buffer.from(step.rawB64, "base64")); } catch { throw new PoolError("RELAY_BAD_STEP", "The relayer sent a step that is not a transaction.", null, { index }); }
  // Message bytes, not decoded instructions: a decoded message merges each account's flags across instructions.
  if (!tx.recentBlockhash || !Buffer.from(tx.serializeMessage()).equals(Buffer.from(buildStepTx(session, index, tx.recentBlockhash).serializeMessage()))) {
    throw new PoolError("REVIEW_MISMATCH", "A step from the relayer is not the reviewed step.", null, { index });
  }
  if (tx.signatures.length !== 1 || !tx.signature || !tx.verifySignatures()) throw new PoolError("RELAY_BAD_STEP", "A step from the relayer is not signed by the relayer alone.", null, { index });
  return base58(tx.signature);
}

/** reviewer r29 F3: a relayer step checked against the plan, or (an unlanded op 41 the relayer re-planned) against the
 *  reviewed row rebuilt for the routing its own bytes name. Anything else stands as REVIEW_MISMATCH.
 *  V7 r1 B-M2: the trees the step may name run from the reviewed one up to Pool.active as the chain holds it now
 *  (`liveActive`, read only when the plain check fails); note trees are u32 ids, not the proof's 5 cap trees. */
export async function checkRelayStepOrRerouted(session: SessionFile, index: number, step: RelayStep, liveActive: () => Promise<number>): Promise<string> {
  try { return await checkRelayStep(session, index, step); } catch (e) {
    const row = session.txs[index];
    if (!(e instanceof PoolError && e.code === "REVIEW_MISMATCH") || !row || row.signature || !row.ixs.some((ix) => ix.op === 41)) throw e;
    const own = stepRouting(session, index, step, await liveActive()), moved = own ? rerouteSession(session, own) : null;
    if (!moved) throw e;
    return await checkRelayStep(moved, index, step);
  }
}

/** reviewer r29b M6: the routing a relayer's payout step (op 41) names, read from its own signed bytes: its tree, only if it
 *  is one that was active between the review and now (trees only move forward), and its fee wallet as signed (the
 *  program checked it against Config when it landed). Null when the step names no such payout. The caller still
 *  requires the step to be exactly the reviewed row rebuilt for this routing and to show on chain as landed. */
function stepRouting(session: SessionFile, index: number, step: RelayStep, liveActive: number): Pick<TreeRouting, "activeTree" | "feeWallet"> | null {
  const programId = new PublicKey(session.programId), raw = Buffer.from(step.rawB64, "base64");
  let keys: PublicKey[];
  try {
    if (session.txs[index]?.txVersion === "v1") {
      const d = decodeV1Transaction(raw), ix = d.instructions.find((x) => d.addresses[x.programIndex]?.equals(programId) && x.data[0] === 41);
      if (!ix) return null;
      keys = ix.accounts.map((a) => d.addresses[a]!);
    } else {
      const ix = Transaction.from(raw).instructions.find((x) => x.programId.equals(programId) && x.data[0] === 41);
      if (!ix) return null;
      keys = ix.keys.map((k) => k.pubkey);
    }
  } catch { return null; }
  const from = session.tree?.active ?? 0;
  for (let k = Math.min(from, liveActive); k <= Math.max(from, liveActive); k++) {
    if (keys[12]?.equals(notetreePda(programId, k))) return { activeTree: k, feeWallet: keys.length === 16 ? keys[14] ?? null : null };
  }
  return null;
}

/** The relayer's one compute resend (pool-relayer send.ts) moves a step to this limit; nothing else may differ. */
const RELAY_CU_RESEND = 1_400_000;

/** A v1 step (review G1-12): the message bytes must be the reviewed row rebuilt with the step's own blockhash, at the
 *  planned compute limit or the relayer's one resend limit (the CU limit is the relayer's own cost, never the
 *  user's: no priority fee, and the K reimbursement counts signatures), signed by the relayer alone (Ed25519 via
 *  WebCrypto, so no extra dependency in the browser bundle). */
async function checkRelayStepV1(session: SessionFile, index: number, step: RelayStep): Promise<string> {
  const bad = () => new PoolError("RELAY_BAD_STEP", "A step from the relayer is not signed by the relayer alone.", null, { index });
  let d: ReturnType<typeof decodeV1Transaction>;
  try { d = decodeV1Transaction(Buffer.from(step.rawB64, "base64")); } catch { throw new PoolError("RELAY_BAD_STEP", "The relayer sent a step that is not a transaction.", null, { index }); }
  const row = session.txs[index]!, programId = new PublicKey(session.programId), payer = new PublicKey(session.payer);
  const cu = d.config.cuLimit;
  const want = cu === row.cuLimit || cu === RELAY_CU_RESEND
    ? encodeV1Message({ payer, blockhash: d.blockhash, ixs: row.ixs.map((r) => instructionFromRecord(programId, r)), config: { cuLimit: cu, heapBytes: row.heapBytes } }).messageBytes
    : null;
  if (!want || !Buffer.from(want).equals(Buffer.from(d.messageBytes))) throw new PoolError("REVIEW_MISMATCH", "A step from the relayer is not the reviewed step.", null, { index });
  if (d.numSigners !== 1 || d.signatures.length !== 1) throw bad();
  const key = await crypto.subtle.importKey("raw", new Uint8Array(payer.toBytes()), { name: "Ed25519" }, false, ["verify"]);
  if (!(await crypto.subtle.verify({ name: "Ed25519" }, key, new Uint8Array(d.signatures[0]!), new Uint8Array(d.messageBytes)))) throw bad();
  return base58(d.signatures[0]!);
}

/** Admission response for this request only. Never use it to cancel an earlier possible upload. */
export function isDefinitiveUploadRefusal(e: unknown): boolean {
  return e instanceof PoolError && (e.code === "RELAY_BUSY" || e.code === "FLOAT_SHORT");
}

/** Adopt only an explicitly matching plan. A different plan for the same nullifier must stay locked. */
export function duplicateJobId(e: PoolError, digest: string): string {
  if (typeof e.details.jobId !== "string" || e.details.planDigest !== digest) throw new PoolError("RELAY_PLAN_CHANGED", "The duplicate job does not name the approved plan digest.");
  return e.details.jobId;
}

/** Retry an admission race using identical bytes; never adopt another digest. No refusal cancels a prior POST. */
export async function submitRelayUpload(transport: RelayTransport, baseUrl: string, bytes: Uint8Array, digest: string): Promise<{ jobId: string }> {
  for (let attempt = 0; ; attempt++) {
    try { return await transport.submit(baseUrl, bytes); }
    catch (e) {
      if (!(e instanceof PoolError && e.code === "RELAY_DUPLICATE")) throw e;
      if (typeof e.details.jobId === "string") return { jobId: duplicateJobId(e, digest) };
      if (e.details.planDigest !== undefined && e.details.planDigest !== digest) throw new PoolError("RELAY_PLAN_CHANGED", "The duplicate is for another plan.");
      if (attempt >= 2) throw e; // A later explicit follow retries again, without unlocking Undo.
      await new Promise(r => setTimeout(r, 100));
    }
  }
}

export type RelayEvent = { type: "uploaded"; jobId: string } | { type: "confirmed"; index: number; signature: string }
  /** Mid-job rollover: the relayer re-planned the payout for the pool's new tree or fee wallet (ROUTING_MOVED_TEXT). */
  | { type: "rerouted"; index: number; message: string };

export type RelayResult =
  | { status: "done"; session: SessionFile }
  | { status: "paused"; session: SessionFile }
  | { status: "waiting"; code: string; message: string; retryAfterMs: number; session: SessionFile };

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
/** r29 improvement 8: a status poll waits 0.5x..1.5x its interval, so polls carry no fixed beat that ties reads together. */
export function pollJitter(ms: number, random: () => number = () => crypto.getRandomValues(new Uint32Array(1))[0]! / 2 ** 32): number {
  return Math.round(ms * (0.5 + random()));
}

/**
 * Follow a relay job until it is done. Every reported step is checked against the plan; a landed claim is checked on
 * chain when `connection` is given (route it through Tor too: a status read names the signatures). Confirmed steps
 * are saved, so a reopened tab resumes from them.
 */
export async function relayFollow(o: {
  config: RelayConfig | null;
  transport?: RelayTransport;
  session: SessionFile;
  save(session: SessionFile): void | Promise<void>;
  connection?: Connection;
  level?: PrivacyLevel;
  spendEnv?: Omit<SpendConnectionEnv, "direct">;
  pollMs?: number;
  /** Uniform [0, 1) for the poll jitter (tests inject one). */
  random?: () => number;
  /** Stop (as a closed tab would) after this many polls. */
  maxPolls?: number;
  onEvent?(e: RelayEvent): void;
  stallPolls?: number;
}): Promise<RelayResult> {
  const c = checkRelayConfig(o.config);
  const transport = o.transport ?? STUB_TRANSPORT;
  let session = o.session;
  const job = session.relay;
  if (!job || job.jobId === null) throw new PoolError("RELAY_NO_JOB", "This session has no relay job yet.");
  if (job.planDigest !== planDigest(session)) throw new PoolError("RELAY_PLAN_CHANGED", "The relay job is for another plan.");
  const chainFallback = async (): Promise<RelayResult> => {
    const record = { ...newSpendRecord({ id: job.jobId!, route: "relay", noteId: "recovery-input", changeId: "recovery-change", recipient: session.recipient, pubAmount: "0", now: 0 }),
      state: "JOB" as const, jobId: job.jobId!, planDigest: job.planDigest };
    const recovery = await readSpendRecovery({ connection: o.connection!, level: o.level ?? "medium", spendEnv: o.spendEnv, session, record });
    if (recovery.observedRootCount !== undefined && recovery.observedRootCount > (session.recoveryRootCount ?? 0)) {
      session = { ...session, recoveryRootCount: recovery.observedRootCount };
      await o.save(session);
    }
    if (recovery.state === "paid" && !recovery.sessionExists) return { status: "done", session };
    return { status: "waiting", session, code: "RECOVERY_REQUIRED", message: recovery.message, retryAfterMs: 30_000 };
  };
  let idle = 0;
  for (let n = 1; ; n++) {
    let st: RelayStatus;
    try {
      st = await transport.poll(relayBaseUrl(c), job.jobId!, new PublicKey(session.payer));
    } catch (e) {
      // 429: another tab or tool is reading the same job. Wait the relayer's hint and read again.
      if (!(e instanceof PoolError && e.code === "RELAY_SLOW_DOWN")) {
        if (!o.connection) throw e;
        return await chainFallback();
      }
      if (o.maxPolls !== undefined && n >= o.maxPolls) return { status: "paused", session };
      // R10-F2-L2 / R11-L4: a held read bucket is no progress either; count it toward the stall bound instead of
      // spinning forever, and if a chain connection is present (e.g. a forgotten/pruned job hitting the shared
      // unknown-id 429 bucket), run the chain fallback so paid/recovery is surfaced instead of stalling.
      if (++idle >= (o.stallPolls ?? 30)) {
        if (o.connection) return await chainFallback();
        return { status: "waiting", code: "RELAY_STALLED", message: "Relayer stalled. Follow again or check recovery; keep the saved note file.", retryAfterMs: 30_000, session };
      }
      const hint = typeof e.details.retryAfterMs === "number" ? e.details.retryAfterMs : 1000;
      await sleep(Math.min(Math.max(hint, pollJitter(o.pollMs ?? 1000, o.random)), 30_000));
      continue;
    }
    if (!Array.isArray(st?.steps) || st.steps.length !== session.txs.length) throw new PoolError("RELAY_BAD_STATUS", "The relayer reported a different number of steps than the plan has.");
    const landed: { i: number; sig: string }[] = [];
    for (const [i, step] of st.steps.entries()) {
      if (!step) continue;
      let sig = "";
      try {
        sig = await checkRelayStep(session, i, step);
      } catch (e) {
        // V7 mid-job rollover: the relayer re-planned an unlanded payout (op 41) after 199/198. Accept it only as the
        // reviewed row rebuilt for the routing the chain holds now (read on this spend's route); anything else stands.
        // A payout it reports landed may name an earlier routing (the pool moved again since, reviewer r29b M6): then the
        // routing its own bytes name (stepRouting), and the chain must show that signature landed before it is kept.
        const row = session.txs[i]!;
        if (!(e instanceof PoolError && e.code === "REVIEW_MISMATCH") || !o.connection || row.signature || !row.ixs.some((ix) => ix.op === 41)) throw e;
        const read = spendConnection(o.level ?? "medium", { ...defaultSpendEnv(o.connection), ...o.spendEnv, direct: o.connection });
        const live = await readRouting(read, new PublicKey(session.programId));
        const own = stepRouting(session, i, step, live.activeTree), hist = step.landed ? own : null;
        const moved = rerouteSession(session, hist ?? live);
        let ok = false;
        if (moved) { try { sig = await checkRelayStep(moved, i, step); ok = true; } catch (e2) { if (step.landed) throw e2; } }
        if (!ok) {
          // reviewer r29 F3: an unlanded payout the relayer built for an earlier routing (the pool moved again since) is
          // dead evidence: accept it if it is the reviewed row rebuilt for its own bytes' routing; the plan stays.
          const dead = !step.landed && own ? rerouteSession(session, own) : null;
          if (!dead) throw e;
          await checkRelayStep(dead, i, step);
          continue;
        }
        if (hist) {
          const s = (await read.getSignatureStatuses([sig], { searchTransactionHistory: true })).value[0];
          if (!s || s.err || (s.confirmationStatus !== "confirmed" && s.confirmationStatus !== "finalized")) {
            throw new PoolError("RELAY_NOT_LANDED", "The relayer says a step landed, and the chain does not show it.", null, { index: i });
          }
        }
        session = moved!;
        await o.save(session);
        o.onEvent?.({ type: "rerouted", index: i, message: ROUTING_MOVED_TEXT });
      }
      const have = session.txs[i]!.signature;
      if (have && have !== sig) throw new PoolError("SIGNATURE_MISMATCH", "The relayer reported another signature for a step already confirmed.", null, { index: i });
      if (step.landed && !have) landed.push({ i, sig });
    }
    if (landed.length > 0 && o.connection) {
      for (let k = 0; k < landed.length; k += 256) {
        const part = landed.slice(k, k + 256);
        const connection = spendConnection(o.level ?? "medium", { ...defaultSpendEnv(o.connection), ...o.spendEnv, direct: o.connection });
        const got = (await connection.getSignatureStatuses(part.map((x) => x.sig), { searchTransactionHistory: true })).value;
        part.forEach((x, j) => {
          const s = got[j];
          if (!s || s.err || (s.confirmationStatus !== "confirmed" && s.confirmationStatus !== "finalized")) {
            throw new PoolError("RELAY_NOT_LANDED", "The relayer says a step landed, and the chain does not show it.", null, { index: x.i });
          }
        });
      }
    }
    let next = session;
    for (const { i, sig } of landed) { next = confirmTx(next, i, sig); o.onEvent?.({ type: "confirmed", index: i, signature: sig }); }
    if (next !== session) { session = next; await o.save(session); }
    idle = landed.length > 0 ? 0 : idle + 1;
    if (st.state === "failed") throw new PoolError(st.code ?? "RELAY_FAILED", st.message ?? "The relayer stopped this job.");
    if (st.state === "waiting") return { status: "waiting", code: st.code ?? "RELAY_WAITING", message: st.message ?? "The relayer is waiting.", retryAfterMs: st.retryAfterMs ?? 30_000, session };
    if (st.state === "done") {
      if (session.txs.every((t) => t.signature)) return { status: "done", session };
      throw new PoolError("RELAY_INCOMPLETE", "The relayer says the job is done, and some steps have not landed.");
    }
    if (idle >= (o.stallPolls ?? 30)) return { status: "waiting", code: "RELAY_STALLED", message: "Relayer stalled. Follow again or check recovery; keep the saved note file.", retryAfterMs: 30_000, session };
    if (o.maxPolls !== undefined && n >= o.maxPolls) return { status: "paused", session };
    await sleep(pollJitter(o.pollMs ?? 1000, o.random));
  }
}

/**
 * The relay route end to end, from the click: read the chain again and compare with what was shown, upload once
 * (a reopened session follows its job instead), then follow. Nothing here signs.
 */
export async function relaySend(o: {
  connection: Connection;
  session: SessionFile;
  shown: Review;
  review: Omit<ReviewOptions, "connection" | "session">;
  config: RelayConfig | null;
  transport?: RelayTransport;
  bundle: { publicBin: Uint8Array; setupInput: Uint8Array; queries: Uint8Array[] };
  save(session: SessionFile): void | Promise<void>;
  /** Optional target cluster. Checked against SPEND_ENABLED and the connection's genesis hash. */
  cluster?: PoolCluster;
  /** Check landed claims on chain with this connection (see relayFollow). */
  verifyLanded?: boolean;
  pollMs?: number;
  maxPolls?: number;
  onEvent?(e: RelayEvent): void;
}): Promise<RelayResult> {
  const c = checkRelayConfig(o.config);
  let session = o.session;
  if (routeFor(o.review.level, session.kind) !== "relay") throw new PoolError("RELAY_NOT_ROUTE", "This session is sent directly, not through the relay.");
  if (!isRelayKey(c, session.payer)) throw new PoolError("RELAY_PAYER", "This plan was not built with the relayer as fee payer.");
  const connection = spendConnection(o.review.level, { ...defaultSpendEnv(o.connection), ...o.review.spendEnv, direct: o.connection });
  // The genesis travels through the relay. Keep the original endpoint only as the existing localnet
  // classification hint: a local validator has a random genesis, unlike devnet/mainnet.
  if (!session.relay?.jobId) await assertRelaySpendEnabled(connection, o.cluster);
  if (!session.relay) {
    const fresh = await reviewSession({ ...o.review, connection, session });
    assertSameReview(o.shown, fresh);
    const block = fresh.blockers.find((b) => b.kind === "block");
    if (block) throw new PoolError(block.code, block.message);
    const wait = fresh.blockers.find((b) => b.kind === "wait");
    if (wait) return { status: "waiting", code: wait.code, message: wait.message, retryAfterMs: 30_000, session };
    // B3-D6 (R3-R1): saved before the upload leaves, so a lost reply or a closed tab is known to have sent it. A resume
    // then sends the same bytes again without a new review: the relayer either takes them or names the job it already
    // has for this plan (409 RELAY_DUPLICATE with its jobId).
    const anchor = fresh.recoveryRootCount ?? o.shown.recoveryRootCount;
    const recoveryRootCount = anchor && Number.isSafeInteger(anchor) && anchor > 0
      ? Math.max(session.recoveryRootCount ?? 0, anchor)
      : session.recoveryRootCount;
    session = { ...session, ...(recoveryRootCount ? { recoveryRootCount } : {}), relay: { jobId: null, planDigest: planDigest(session) } };
    await o.save(session);
  }
  if (session.relay!.jobId === null) {
    const { jobId } = await relaySubmit({ config: c, transport: o.transport, session, bundle: o.bundle, level: o.review.level });
    session = { ...session, relay: { jobId, planDigest: session.relay!.planDigest } };
    await o.save(session);
    o.onEvent?.({ type: "uploaded", jobId });
  }
  return relayFollow({ config: c, transport: o.transport, session, save: o.save, connection: o.verifyLanded ? connection : undefined, level: o.review.level, spendEnv: o.review.spendEnv, pollMs: o.pollMs, maxPolls: o.maxPolls, onEvent: o.onEvent });
}
