// "Add an agent" (SITE-V5-PLAN.md S9, PLAN.md Track D1): the invite a member's site hands to the agent's own tool
// (CLI accept-invite / MCP vault_accept-invite), and the reply the tool hands back. Both are copy-paste text of PUBLIC
// values only: the site never holds an agent's keys and no relay carries them. The tool makes its keys on its own
// machine (an Ed25519 proposer/payer key in its Keychain, and for a seat a fresh WOTS chain in its key store) and
// answers with the two public values the settings change needs: the key's address and the chain's first link (which
// goes on chain as the seat's link anyway). Decoding is strict: an unknown field, a wrong type or an inconsistent power
// is an Error, so neither side ever carries anything it did not mean to.
import { sha256 } from "@noble/hashes/sha256";
import { PublicKey } from "@solana/web3.js";
import { CLUSTER, MAX_MEMBERS, type ClusterName } from "./constants.ts";
import { encodeScope, type ScopeRecord } from "./policy.ts";

export const INVITE_PREFIX = "pqv-agent-invite:", REPLY_PREFIX = "pqv-agent-reply:";
/** What the member lets the agent do. propose: a proposer-only entry (role a). execute: the tool's own setting
 *  (execute is permissionless on chain). approve: a seat of its own, role (b), counted only within `scope`. veto: that
 *  seat is in the agent veto mask (needs approve). */
export type AgentPowers = { propose: boolean; execute: boolean; approve: boolean; veto: boolean };
export type AgentInvite = { v: 1; id: string; cluster: ClusterName; config: string; seat: number | null; powers: AgentPowers; scope: ScopeRecord | null };
/** key: the tool's Ed25519 address (proposer entry if propose, and the payer of its transactions). link0: hex of the
 *  seat chain's first link, exactly when the invite names a seat. */
export type AgentReply = { v: 1; id: string; config: string; key: string; seat: number | null; link0: string | null };

// base64url of UTF-8 JSON, without Buffer (the site's browser build has no base64url in its Buffer).
const b64u = (s: string) => btoa(String.fromCharCode(...new TextEncoder().encode(s))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s: string) => {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("not base64url");
  return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)));
};
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fail = (what: string): never => { throw new Error(`not a valid agent ${what}`); };
function exact(o: unknown, keys: string[], what: string): Record<string, unknown> {
  if (!o || typeof o !== "object" || Array.isArray(o)) fail(what);
  const k = Object.keys(o as object).sort();
  if (k.length !== keys.length || k.some((x, i) => x !== [...keys].sort()[i])) fail(`${what} (fields: ${k.join(", ")})`);
  return o as Record<string, unknown>;
}
const isId = (x: unknown) => typeof x === "string" && /^[0-9a-f]{16}$/.test(x);
const isKey = (x: unknown) => { if (typeof x !== "string") return false; try { return new PublicKey(x).toBase58() === x; } catch { return false; } };
const isSeat = (x: unknown) => x === null || (Number.isInteger(x) && (x as number) >= 0 && (x as number) < MAX_MEMBERS);
const parse = (text: string, prefix: string, what: string) => {
  const t = text.trim();
  if (!t.startsWith(prefix)) fail(`${what}: it starts with ${prefix}`);
  try { return JSON.parse(unb64u(t.slice(prefix.length))); } catch { return fail(what); }
};

const scopeJson = (s: ScopeRecord) => ({ kinds: s.kinds, extrasMask: s.extrasMask, periodSecs: s.periodSecs,
  assets: s.assets.map((a) => ({ asset: new PublicKey(a.asset).toBase58(), maxPerProposal: a.maxPerProposal.toString(), budgetPerPeriod: a.budgetPerPeriod.toString() })) });
function scopeOf(o: unknown): ScopeRecord {
  const s = exact(o, ["kinds", "extrasMask", "periodSecs", "assets"], "invite scope");
  if (!Number.isInteger(s.kinds) || !Number.isInteger(s.extrasMask) || !Number.isInteger(s.periodSecs) || !Array.isArray(s.assets)) fail("invite scope");
  const r: ScopeRecord = { kinds: s.kinds as number, extrasMask: s.extrasMask as number, periodSecs: s.periodSecs as number, assets: (s.assets as unknown[]).map((x) => {
    const a = exact(x, ["asset", "maxPerProposal", "budgetPerPeriod"], "invite scope asset");
    if (!isKey(a.asset) || ![a.maxPerProposal, a.budgetPerPeriod].every((n) => typeof n === "string" && /^\d{1,20}$/.test(n))) fail("invite scope asset");
    return { asset: new PublicKey(a.asset as string), maxPerProposal: BigInt(a.maxPerProposal as string), budgetPerPeriod: BigInt(a.budgetPerPeriod as string) };
  }) };
  encodeScope(r); // the program's scope rules (invariant 38)
  return r;
}
function checkInvite(i: AgentInvite): AgentInvite {
  const p = i.powers;
  if (!p.propose && !p.execute && !p.approve) fail("invite: it gives the agent no power");
  if (p.veto && !p.approve) fail("invite: veto needs a seat of its own (approve)");
  if (p.approve !== (i.seat !== null) || p.approve !== (i.scope !== null)) fail("invite: a seat comes exactly with approve and a scope");
  if (i.scope) encodeScope(i.scope);
  return i;
}

export function encodeInvite(i: AgentInvite): string {
  checkInvite(i);
  return INVITE_PREFIX + b64u(JSON.stringify({ v: 1, id: i.id, cluster: i.cluster, config: i.config, seat: i.seat, powers: i.powers, scope: i.scope && scopeJson(i.scope) }));
}
export function decodeInvite(text: string): AgentInvite {
  const o = exact(parse(text, INVITE_PREFIX, "invite"), ["v", "id", "cluster", "config", "seat", "powers", "scope"], "invite");
  const pw = exact(o.powers, ["propose", "execute", "approve", "veto"], "invite powers");
  if (o.v !== 1 || !isId(o.id) || typeof o.cluster !== "string" || !(o.cluster in CLUSTER) || !isKey(o.config) || !isSeat(o.seat)
    || !Object.values(pw).every((x) => typeof x === "boolean")) fail("invite");
  return checkInvite({ v: 1, id: o.id as string, cluster: o.cluster as ClusterName, config: o.config as string, seat: o.seat as number | null,
    powers: pw as AgentPowers, scope: o.scope === null ? null : scopeOf(o.scope) });
}

function checkReply(r: AgentReply): AgentReply {
  if (r.v !== 1 || !isId(r.id) || !isKey(r.config) || !isKey(r.key) || !isSeat(r.seat)) fail("reply");
  if ((r.seat === null) !== (r.link0 === null)) fail("reply: a seat comes exactly with its first link");
  if (r.link0 !== null && (!/^[0-9a-f]{64}$/.test(r.link0) || /^0+$/.test(r.link0))) fail("reply: the first link is 32 bytes, not all zero");
  return r;
}
export function encodeReply(r: AgentReply): string {
  checkReply(r);
  return REPLY_PREFIX + b64u(JSON.stringify({ v: 1, id: r.id, config: r.config, key: r.key, seat: r.seat, link0: r.link0 }));
}
export function decodeReply(text: string): AgentReply {
  const o = exact(parse(text, REPLY_PREFIX, "reply"), ["v", "id", "config", "key", "seat", "link0"], "reply");
  return checkReply(o as unknown as AgentReply);
}
/** The reply's fingerprint, the same on the tool's screen and the site's: 16 hex digits in groups of four. */
export const replyPrint = (r: AgentReply) =>
  hex(sha256(new TextEncoder().encode(encodeReply(r)))).slice(0, 16).match(/.{4}/g)!.join(" ");
/** Does this reply answer this invite (same id, vault and seat; a key; a link exactly when a seat was asked)? */
export function replyFits(i: AgentInvite, r: AgentReply): string | null {
  if (r.id !== i.id) return "this reply answers another invite (its id differs): paste the reply to the invite shown here";
  if (r.config !== i.config) return "this reply is for another vault";
  if (r.seat !== i.seat) return `this reply is for ${r.seat === null ? "no seat" : `seat ${r.seat + 1}`}, the invite asked for ${i.seat === null ? "none" : `seat ${i.seat + 1}`}`;
  return null;
}
