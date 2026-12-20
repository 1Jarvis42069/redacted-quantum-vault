// Round 3 fault injection: the step-indexed driver, fault kinds, invariant checks and the expect-fail registry.
//
// A case is (flow, step k, fault). The driver runs the flow on a fresh ModelChain, injects the fault the first time
// step k is broadcast, then resumes the way the product resumes: a fresh process reads the saved session file
// (or journal / localStorage) and calls the same entry point again. It stops when the flow reports done, or after
// a bounded number of resumes, then checks the invariants on the chain and on storage.
//
// Fault kinds (all at the first broadcast of step k):
//   ERR    the RPC is down: that broadcast is not delivered and the next 2 RPC calls fail; nothing landed.
//   TLAND  the broadcast lands but the call times out, and the next status read fails once.
//   KILL   the broadcast lands and the process dies at once (no later save, no later RPC call); a new process
//          resumes from what was saved.
//   RELOAD (site only) the page reloads at that point; see apps/web/scripts/pool-fault-test.ts.
import { test } from "node:test";
import { createPrivateKey, sign } from "node:crypto";
import { Keypair, PublicKey, type Connection, type Transaction } from "@solana/web3.js";
import { assembleV1Transaction, decodeV1Transaction } from "../../src/v1.ts";
import type { V1Signer } from "../../src/send-v1.ts";
import type { PoolSigner } from "../../src/send.ts";
import type { SessionFile } from "../../src/session.ts";
import { ModelChain, type Proc, type SendFault, type SendInfo } from "./model-chain.ts";

export type Fault = "ERR" | "TLAND" | "KILL";
export const FAULTS: Fault[] = ["ERR", "TLAND", "KILL"];

/** Install `fault` on the first broadcast of `step` (of plan `digest`, or any plan when null). */
export function inject(chain: ModelChain, fault: Fault, step: number, digest: string | null, extra?: (i: SendInfo) => SendFault | undefined) {
  let fired = false;
  chain.onSend = (i) => {
    const hit = !fired && i.step === step && i.n === 0 && (digest === null || i.session === digest);
    if (!hit) return extra?.(i);
    fired = true;
    if (fault === "ERR") { chain.downCalls = 2; return "throw"; }
    if (fault === "TLAND") { chain.downCalls = 1; return "land-throw"; }
    return "land-kill";
  };
  return { fired: () => fired };
}

/** Race a process's work against its death. */
export async function untilDeath<T>(chain: ModelChain, proc: Proc, work: Promise<T>): Promise<{ killed: true } | { killed: false; value: T } | { killed: false; error: unknown }> {
  const death = chain.nextKill().then((p) => (p === proc ? { killed: true as const } : new Promise<never>(() => undefined)));
  return Promise.race([work.then((value) => ({ killed: false as const, value }), (error) => ({ killed: false as const, error })), death]);
}

export function v1SignerOf(kp: Keypair, count?: { n: number }): V1Signer {
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), kp.secretKey.subarray(0, 32)]), format: "der", type: "pkcs8" });
  return { publicKey: kp.publicKey, signV1: async (us) => { if (count) count.n += us.length; return us.map((u) => { const m = decodeV1Transaction(u).messageBytes; return assembleV1Transaction(m, [new Uint8Array(sign(null, m, key))]); }); } };
}

export function legacySignerOf(kp: Keypair, count?: { n: number }): PoolSigner {
  return { publicKey: kp.publicKey, async signAllTransactions<T extends Transaction>(txs: T[]) { if (count) count.n += txs.length; for (const tx of txs) tx.partialSign(kp); return txs; } };
}

/** A durable file as the CLI / site keeps it: every save is recorded, a dead process cannot save. */
export class SavedFile {
  history: SessionFile[] = [];
  current: SessionFile;
  constructor(current: SessionFile) { this.current = current; this.history.push(current); }
  saver(proc: Proc) { return (s: SessionFile) => { if (proc.dead) return new Promise<void>(() => undefined); this.current = s; this.history.push(s); }; }
}

export interface Violation { invariant: string; detail: string }

/** SAVED-NOT-REPLACED: one digest for the life of the file; a confirmed signature is never removed or changed. */
export function checkSavedFile(f: SavedFile): Violation[] {
  const out: Violation[] = [];
  const d = f.history[0]!.digestHex;
  const seen = new Map<number, string>();
  for (const s of f.history) {
    if (s.digestHex !== d) out.push({ invariant: "SAVED-NOT-REPLACED", detail: `the saved session's digest changed ${d.slice(0, 8)} -> ${s.digestHex.slice(0, 8)}` });
    s.txs.forEach((t, i) => {
      const was = seen.get(i);
      if (was && t.signature !== was) out.push({ invariant: "SAVED-NOT-REPLACED", detail: `step ${i}'s confirmed signature was ${t.signature ? "changed" : "dropped"}` });
      if (t.signature) seen.set(i, t.signature);
    });
  }
  return out.slice(0, 3);
}

// ---------------- the expect-fail registry ----------------
//
// Each id is "<flow>/<step>/<fault>/<INVARIANT>" (step "*" covers every step). A case whose run breaks an invariant
// listed here is a FINDING on freeze-r2 (8061cad): it runs as a node:test `todo` (reported, does not fail the
// suite). Set FAULT_STRICT=1 to run every case as a hard test. A listed case that starts passing is reported by
// the `registry` test at the end of each file so the entry can be removed.
export interface Known { finding: string; why: string }
export const KNOWN_FAILING = new Map<string, Known>();
export function known(id: string, finding: string, why: string) { KNOWN_FAILING.set(id, { finding, why }); }

const STRICT = process.env.FAULT_STRICT === "1";
export const results: { id: string; violations: Violation[]; expected: Known | null }[] = [];

function lookup(flow: string, step: number | string, fault: string, inv: string): Known | null {
  return KNOWN_FAILING.get(`${flow}/${step}/${fault}/${inv}`) ?? KNOWN_FAILING.get(`${flow}/*/${fault}/${inv}`) ?? null;
}

/** Declare one fault case. `run` returns the violations it found (empty when every invariant held). */
export function faultCase(flow: string, step: number | string, fault: string, run: () => Promise<Violation[]>, timeout = 60_000) {
  const name = `${flow} step ${step} ${fault}`;
  // Whether the case is listed is decided by its outcome, so the todo flag is set inside: a listed case reports
  // as a todo with its finding id; an unlisted violation fails.
  test(name, { timeout }, async (t) => {
    const v = await run();
    const unlisted = v.filter((x) => !lookup(flow, step, fault, x.invariant));
    const listed = v.filter((x) => lookup(flow, step, fault, x.invariant));
    results.push({ id: `${flow}/${step}/${fault}`, violations: v, expected: listed.length ? lookup(flow, step, fault, listed[0]!.invariant) : null });
    if (listed.length && !STRICT) {
      const k = lookup(flow, step, fault, listed[0]!.invariant)!;
      t.todo(`FINDING ${k.finding}: ${listed.map((x) => `${x.invariant} (${x.detail})`).join("; ")}`);
    }
    if (unlisted.length || (STRICT && listed.length)) {
      throw new Error(`${name}: ${(STRICT ? v : unlisted).map((x) => `${x.invariant}: ${x.detail}`).join("; ")}`);
    }
  });
}

/** Print the findings table at the end of a file (stdout, so `node --test` shows it). */
export function summary(label: string) {
  test(`${label}: findings summary`, () => {
    const hit = results.filter((r) => r.violations.length);
    const rows = hit.map((r) => `  ${r.id}  ${r.violations.map((v) => v.invariant).join(",")}  ${r.expected ? `[${r.expected.finding}]` : "[UNLISTED]"}`);
    console.log(`\n[fault] ${label}: ${results.length} cases, ${hit.length} broke an invariant\n${rows.join("\n")}`);
    const stale = [...KNOWN_FAILING.keys()].filter((id) => {
      const [flow, step, fault] = id.split("/");
      return !results.some((r) => r.id.startsWith(`${flow}/`) && (step === "*" || r.id === `${flow}/${step}/${fault}`) && r.id.endsWith(`/${fault}`) && r.violations.length);
    }).filter((id) => results.some((r) => r.id.startsWith(`${id.split("/")[0]}/`)));
    if (stale.length) console.log(`[fault] ${label}: listed but now passing (remove from KNOWN_FAILING): ${stale.join(", ")}`);
  });
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
export type { Connection, PublicKey };
