import { VAULT_LOCALNET } from "../../../packages/vault-sdk/src/local-deployment.ts";
// Network plumbing shared by the v4 vault screens. One build serves two networks (NET in lib/pq-vault-v4).
// Devnet, on this Mac only: reads fall back to the public devnet endpoint, and the local relay hands out devnet SOL
// and test tokens and plays the market for swaps. Mainnet, everywhere else: no relay and no shared endpoint, every
// read and send goes through the member's own RPC. The members' keys and the vault's secrets are in lib/v4-session.
import { cool, coolFor, retryAfterMs } from "@/lib/rpc-cool";
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { getAssociatedTokenAddressSync } from "@solana/spl-token";
import * as v4 from "@/lib/pq-vault-v4";
import { VAULT_ERROR_TEXT, vaultErrorText } from "@redacted-usd/vault-sdk";
import { POOL_PROGRAM_ID, errorFromCustom } from "@redacted-usd/pool-sdk";
import { isAllowedRpcOverride } from "@/lib/env";
import { RPC_PROVIDER_NAMES } from "@/lib/rpc-hosts.mjs";

const MAIN = v4.NET === "mainnet";
const PUBLIC_RPC = VAULT_LOCALNET ? VAULT_LOCALNET.rpc : MAIN ? "" : "https://api.devnet.solana.com", RPC_KEY = `pq-v4:${v4.NET}:rpc`;
const GENESIS = VAULT_LOCALNET ? VAULT_LOCALNET.genesis : MAIN ? "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d" : "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
const savedRpc = () => { try { const u = window.localStorage.getItem(RPC_KEY); return u && (VAULT_LOCALNET ? u === VAULT_LOCALNET.rpc : isAllowedRpcOverride(u)) ? u : null; } catch { return null; } };
// Every read and send of the vault screens goes through this address: the one the member checked and saved on
// the Setup screen (kept in this browser only). A browser that has none saved reads through the public devnet endpoint;
// on mainnet there is no such fallback ("" here), and the screens ask for an RPC before anything else.
export let RPC = typeof window === "undefined" ? (VAULT_LOCALNET ? VAULT_LOCALNET.rpc : process.env.PQ_V4_RPC || PUBLIC_RPC) : savedRpc() ?? PUBLIC_RPC; // outside a browser a test can name its own RPC (a local validator): PQ_V4_RPC
export const ownRpc = savedRpc;
/** Use the member's own RPC from now on; null forgets it. The address must be on the site's
 *  allowed list and must answer for this network, so an address of the other network pasted by mistake is refused. */
export async function setOwnRpc(url: string | null) {
  if (url === null) { window.localStorage.removeItem(RPC_KEY); RPC = PUBLIC_RPC; return; }
  if (!(VAULT_LOCALNET ? url === VAULT_LOCALNET.rpc : isAllowedRpcOverride(url))) throw new Error(`Use an https address from one of these providers: ${RPC_PROVIDER_NAMES}`); // owner 11-22 item 4
  const hash = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getGenesisHash" }) })
    .then((r) => r.json()).then((j) => j.result as string | undefined).catch(() => undefined);
  if (!hash) throw new Error("That address did not answer. Check the address and its key");
  if (hash !== GENESIS) throw new Error(`That address answers for another network. ${MAIN ? "The vault runs on mainnet: use the mainnet" : "This copy runs on devnet: use the devnet"} address of your RPC`);
  window.localStorage.setItem(RPC_KEY, url); RPC = url;
}
export const ERR: Record<number, string> = VAULT_ERROR_TEXT;
export const errText = vaultErrorText;
export const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
export const unhex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
// Orb, Helius's explorer (owner 2026-11-12: "see which explorer is the best"): reads transactions in plain words, mainnet and devnet.
export const ex = (kind: "address" | "tx", v: string) => `https://orbmarkets.io/${kind}/${v}${MAIN ? "" : "?cluster=devnet"}`;
export const short = (k: PublicKey | string) => { const s = k.toString(); return `${s.slice(0, 4)}…${s.slice(-4)}`; };
export const u64At = (d: Uint8Array, o: number) => new DataView(d.buffer, d.byteOffset, d.byteLength).getBigUint64(o, true);
export const ata = (mint: PublicKey, owner: PublicKey, tokenProgram?: PublicKey) => getAssociatedTokenAddressSync(mint, owner, true, tokenProgram);
// The stand-in market (the relay) trades the two test tokens at fixed prices: 1 Test A = 0.6 Test B, 1 Test B = 1.6 Test A.
const PRICE = { A: [6n, 10n], B: [16n, 10n] } as const;
export const quote = (sell: "A" | "B", amountIn: bigint) => (amountIn * PRICE[sell][0]) / PRICE[sell][1];
export const slotsOf = (mask: number) => Array.from({ length: v4.MAX_MEMBERS }, (_, i) => i).filter((i) => mask & (1 << i));

// The page's one cool-down after a 429 (lib/rpc-cool), shared with lib/pq-tx's sends and reads.
export { retryAfterMs } from "@/lib/rpc-cool";
export async function rpc<T>(method: string, params: unknown[]): Promise<T> {
  if (!RPC) throw new Error("Connect your own RPC first");
  for (let a = 0; ; a++) {
    await cool();
    const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    if (r.status === 429) {
      const ms = retryAfterMs(r.headers.get("retry-after"), a);
      coolFor(ms);
      if (a < 4) continue; // a longer ask than COOL_MAX_MS is not retried early: the retry's cool() fails at once
      throw new Error("the RPC is refusing requests for now (429, too many requests): try again in a minute, or use your own RPC");
    }
    const j = await r.json();
    if (j.error) throw new Error(j.error.message);
    return j.result as T;
  }
}
type Acct = { data: [string, string]; lamports: number; owner: string } | null;
/** getMultipleAccounts in pieces of 100, the most one call takes. */
export async function accounts(keys: PublicKey[]) {
  const out: ({ lamports: number; owner: string; data: Uint8Array } | null)[] = [];
  for (let i = 0; i < keys.length; i += 100) {
    const v = (await rpc<{ value: Acct[] }>("getMultipleAccounts", [keys.slice(i, i + 100).map((k) => k.toBase58()), { encoding: "base64", commitment: "confirmed" }])).value;
    out.push(...v.map((a) => (a ? { lamports: a.lamports, owner: a.owner, data: Uint8Array.from(Buffer.from(a.data[0], "base64")) } : null)));
  }
  return out;
}

export async function relay(ixs: TransactionInstruction[]): Promise<string> {
  const r = await fetch("/api/devnet-relay", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ ixs: ixs.map((ix) => ({
    programId: ix.programId.toBase58(), data: Buffer.from(ix.data).toString("base64"),
    keys: ix.keys.map((k) => ({ pubkey: k.pubkey.toBase58(), isSigner: k.isSigner, isWritable: k.isWritable })) })) }) });
  const j = await r.json();
  if (!r.ok) { const n = Number(String(j.error).match(/program error (\d+)/)?.[1] ?? NaN); throw new Error(ERR[n] ? `${ERR[n]} (error ${n})` : j.error); }
  return j.signature as string;
}

// A send from this device that failed, as a sentence: the program's own error number where the logs carry one.
export function sendError(e: unknown, op?: number): Error {
  // the signature, where the send had one, stays on the error (audit r6, reviewers site L: the log's link)
  const meta = e as { sig?: string; failedOnChain?: boolean } | null;
  const sig = meta?.sig;
  const out = sentence(e, op);
  // Round 7 (reviewer S4-F7): when a landed failure carried transaction logs and resolved to a plain summary, keep the
  // signature in a Details suffix so the person gets both the plain summary and the explorer reference. Never infer
  // the CPI program from a Custom number alone when logs are absent.
  if (sig && meta?.failedOnChain && !out.message.includes(sig)) {
    const pc = (out as { poolCode?: number }).poolCode;
    out.message = `${out.message}. Details: transaction ${sig}${pc !== undefined ? `, pool error ${pc}` : ""}.`;
  }
  return sig ? Object.assign(out, { sig, ...(meta?.failedOnChain ? { failedOnChain: true as const } : {}) }) : out;
}
const isPoolProgram = (id: string) => Object.values(POOL_PROGRAM_ID).includes(id) || id === process.env.NEXT_PUBLIC_POOL_PROGRAM?.trim();
function sentence(e: unknown, op?: number): Error {
  const x = e as { message?: string; logs?: string[]; context?: { logs?: string[] }; cause?: { logs?: string[]; context?: { logs?: string[] } } };
  // The first program the logs show failing is the one that refused: a program the vault called fails before the vault program does,
  // and its numbers are its own.
  const [, by, code] = (x?.cause?.context?.logs ?? x?.context?.logs ?? x?.logs ?? x?.cause?.logs ?? []).join("\n").match(/Program (\w+) failed: custom program error: (0x[0-9a-f]+)/i) ?? [];
  const n = code ? parseInt(code, 16) : NaN, msg = String(x?.message ?? e);
  if (code && by === "11111111111111111111111111111111" && n === 1) return new Error("An account that has to pay for this holds too little SOL. Most often it is the vault itself: send the vault some SOL first");
  // Round 5 (reviewer L-2) / Round 6 (reviewer S1-04): the pool program's refusals in the pool's own words, with op context when known.
  if (code && by && isPoolProgram(by)) return Object.assign(new Error(`The pool refused it: ${errorFromCustom(n, op).message}`), { poolCode: n });
  if (code && by !== v4.PQ_V4_PROGRAM_ID.toBase58()) return new Error(`A program this calls (${by!.slice(0, 4)}…${by!.slice(-4)}) refused it with its own error ${n}`);
  if (code) return Object.assign(new Error(errText(n)), { programCode: n });
  return new Error(/no record of a prior credit|insufficient (funds|lamports)/i.test(msg) ? "This device's fee address has too little SOL: top it up first" : msg.slice(0, 300));
}
