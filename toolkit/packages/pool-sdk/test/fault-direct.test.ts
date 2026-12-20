// Round 3 fault injection, SDK direct flows (AUDIT-PLAN "owner 2026-11-30" item 3; REVIEWER-METHOD-REVIEW §3.3).
// Flows: shield (op 53 + op 55), direct capped v1 withdrawal (70 steps, every step), direct full-path withdrawal and
// top-up/close (legacy, sampled steps), lost race + reclaim (op 45). Faults per step: ERR, TLAND, KILL (harness.ts).
// The chain is the stateful model in fault/model-chain.ts; its assumptions M1-M12 are listed there.
//
// Invariants checked after the resumes (a resume = a new process that reads the saved session file and calls the
// same sender again, as the CLI and the site do):
//   COMPLETES           the flow reaches "done" after a transient fault (at most 8 resumes)
//   PAID-ONCE           the payout (op 41) lands once and the recipient gets pubAmount once
//   STAKE-OWNER         one birth per note; the stake ends returned to its payer
//   PAY-ONCE            no resume review asks for more than the wallet still holds (PAYER_SHORT) when the wallet
//                       was funded with the first review's payerNeeds + 100,000 lamports; principal moves once
//   SAVED-NOT-REPLACED  the saved session keeps one digest and never loses a confirmed signature
import "./fault/fast-b58.ts";
import { Keypair, PublicKey } from "@solana/web3.js";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { PoolError } from "../src/errors.ts";
import { digestBytes } from "../src/bytes.ts";
import { reviewSession, type Review } from "../src/review.ts";
import { sendSession, type SendResult } from "../src/send.ts";
import { sendV1Session } from "../src/send-v1.ts";
import { reclaimLostRace } from "../src/race.ts";
import { buildRelayPlan } from "../src/relay-plan.ts";
import { buildDeposit, buildPlan } from "../src/plan.ts";
import { noteFromSeed } from "../src/note.ts";
import { publicFromSetupInput } from "../src/public.ts";
import { nullifierPda, poolPda, QUERIES_T192 } from "../src/layout.ts";
import type { SessionFile } from "../src/session.ts";
import { bundle, PROGRAM } from "./r1-chain.ts";
import { ModelChain, type Proc } from "./fault/model-chain.ts";
import { FAULTS, faultCase, inject, legacySignerOf, SavedFile, summary, untilDeath, v1SignerOf, checkSavedFile, type Fault, type Violation } from "./fault/harness.ts";

const SLACK = 100_000n;

// ---- plans (built once; every case gets a fresh chain) ----
const payer = Keypair.generate();
const capped = (() => { const f = bundle(); return { session: buildRelayPlan({ programId: PROGRAM, payer: payer.publicKey, kind: "withdraw", ...f }), root: digestBytes(publicFromSetupInput(f.setupInput).root) }; })();

function rewritten(path: string, to: PublicKey) {
  const input = Buffer.from(readFileSync(resolve(import.meta.dirname, "../../../../pool/out", path)));
  const raw = to.toBytes();
  for (let i = 0; i < 16; i++) input.writeUInt32LE(raw[i * 2]! | (raw[i * 2 + 1]! << 8), input.length - 196 + (18 + i) * 4);
  const publicBin = new Uint8Array(392), view = new DataView(publicBin.buffer);
  for (let i = 0; i < 49; i++) view.setBigUint64(i * 8, BigInt(input.readUInt32LE(input.length - 196 + i * 4)), true);
  return { setupInput: new Uint8Array(input), publicBin, root: digestBytes(publicFromSetupInput(new Uint8Array(input)).root) };
}
// The full path: the u0 fixture with its recipient limbs rewritten to the payer (the model does not verify proofs, M1).
// Freeze 2 (G1-14 / born_relayed): a direct full-path withdrawal is the wallet paying itself (DirectExit).
const full = (() => {
  const r = rewritten("conc-e2e/part-b/u0/cached/setup-input.bin", payer.publicKey);
  const queries = Array.from({ length: 42 }, (_, q) => new Uint8Array(readFileSync(resolve(import.meta.dirname, `../../../../pool/out/conc-e2e/part-b/u0/full/query-${String(q).padStart(2, "0")}.bin`))));
  return { session: buildPlan({ programId: PROGRAM, payer: payer.publicKey, recipient: payer.publicKey, kind: "withdraw", allowPayerRecipient: true, publicBin: r.publicBin, setupInput: r.setupInput, queries }), root: r.root };
})();
const topup = (() => {
  const r = rewritten("notetree-e2e/t192-topup/cached/setup-input.bin", payer.publicKey);
  return { session: buildPlan({ programId: PROGRAM, payer: payer.publicKey, recipient: payer.publicKey, kind: "topup", publicBin: r.publicBin, setupInput: r.setupInput, queries: Array.from({ length: QUERIES_T192 }, () => new Uint8Array([9, 8, 7])) }), root: r.root };
})();
const shieldNote = noteFromSeed(new Uint8Array(32).fill(0x31), 10_000_000n);
const shield = { session: buildDeposit({ programId: PROGRAM, payer: payer.publicKey, amount: 10_000_000n, pre: shieldNote.preBytes, commitment: shieldNote.commitmentBytes }), root: new Uint8Array(36) };

type Sender = "v1" | "legacy";
interface Run { chain: ModelChain; file: SavedFile; reviews: Review[]; errors: unknown[]; results: SendResult[]; start: bigint; quoted: bigint; done: boolean }

async function setup(plan: { session: SessionFile; root: Uint8Array }): Promise<Run> {
  const chain = new ModelChain({ programId: PROGRAM, roots: [plan.root] });
  chain.track(plan.session);
  chain.fund(payer.publicKey, 1n);
  const { connection } = chain.connection("quote");
  const first = await reviewSession({ connection, session: plan.session, level: "low" });
  const quoted = BigInt(first.payerNeedsLamports);
  chain.fund(payer.publicKey, quoted + SLACK);
  return { chain, file: new SavedFile(plan.session), reviews: [first], errors: [], results: [], start: quoted + SLACK, quoted, done: false };
}

/** Run, then resume from the saved file until done or 8 resumes. `stopOn` ends the loop on a given error code. */
async function drive(run: Run, sender: Sender, stopOn: (e: unknown) => boolean = () => false) {
  for (let r = 0; r < 8 && !run.done; r++) {
    const { connection, proc } = run.chain.connection(`p${r}`);
    const out = await untilDeath(run.chain, proc, (async () => {
      const shown = await reviewSession({ connection, session: run.file.current, level: "low" });
      run.reviews.push(shown);
      const o = { connection, session: run.file.current, shown, review: { level: "low" as const }, save: run.file.saver(proc), pollMs: 1 };
      return sender === "v1" ? sendV1Session({ ...o, signer: v1SignerOf(payer) }) : sendSession({ ...o, signer: legacySignerOf(payer) });
    })());
    if (out.killed) continue;
    if ("error" in out) { run.errors.push(out.error); if (stopOn(out.error)) return; continue; }
    run.results.push(out.value);
    if (out.value.status === "done") run.done = true;
  }
}

const code = (e: unknown) => (e instanceof PoolError ? e.code : String((e as Error)?.message ?? e).slice(0, 80));

function payOnce(run: Run): Violation[] {
  const short = run.reviews.slice(1).find((r) => r.blockers.some((b) => b.code === "PAYER_SHORT"));
  const out: Violation[] = [];
  if (short) out.push({ invariant: "PAY-ONCE", detail: `a resume review asked for ${short.payerNeedsLamports} lamports with ${run.chain.lamports(payer.publicKey)} left (PAYER_SHORT)` });
  const spent = run.start - run.chain.lamports(payer.publicKey);
  if (spent > run.quoted + SLACK) out.push({ invariant: "PAY-ONCE", detail: `the wallet paid ${spent}, more than the ${run.quoted} quoted` });
  return out;
}

function completes(run: Run, flow: string): Violation[] {
  return run.done ? [] : [{ invariant: "COMPLETES", detail: `${flow} did not finish after 8 resumes; errors: ${[...new Set(run.errors.map(code))].join(", ") || "none"}; last result: ${run.results.at(-1)?.status ?? "-"}` }];
}

function spendInvariants(run: Run, s: SessionFile): Violation[] {
  const v: Violation[] = [...completes(run, s.kind), ...payOnce(run), ...checkSavedFile(run.file)];
  const pays = run.chain.landedOps(s.digestHex, 41).length;
  if (pays > 1) v.push({ invariant: "PAID-ONCE", detail: `${pays} payouts landed` });
  if (s.kind === "withdraw" && s.recipient !== payer.publicKey.toBase58()) {
    const got = run.chain.lamports(s.recipient);
    const amount = run.chain.sessions.size ? [...run.chain.sessions.values()][0]!.pubAmount : 0n;
    if (run.done && got !== amount) v.push({ invariant: "PAID-ONCE", detail: `the recipient holds ${got}, expected ${amount}` });
  }
  const births = run.chain.births(s.nullifierHashHex);
  if (births.length > 1) v.push({ invariant: "STAKE-OWNER", detail: `${births.length} sessions born for one note` });
  const held = births.filter((b) => b.stakeFate !== "returned");
  if (run.done && held.length) v.push({ invariant: "STAKE-OWNER", detail: `stake ${held.map((b) => b.stakeFate).join(",")} after done` });
  if (!run.done && births.some((b) => b.stakeFate === "forfeited")) v.push({ invariant: "STAKE-OWNER", detail: "the stake was forfeited" });
  return v;
}

async function spendCase(plan: { session: SessionFile; root: Uint8Array }, sender: Sender, fault: Fault, k: number) {
  const run = await setup(plan);
  inject(run.chain, fault, k, plan.session.digestHex);
  await drive(run, sender);
  return spendInvariants(run, plan.session);
}

// ---- shield ----
for (const k of [0, 1]) for (const fault of FAULTS) {
  faultCase("sdk-shield", k, fault, async () => {
    const run = await setup(shield);
    inject(run.chain, fault, k, shield.session.digestHex);
    await drive(run, "legacy");
    const v: Violation[] = [...completes(run, "shield"), ...payOnce(run), ...checkSavedFile(run.file)];
    const deps = run.chain.deposits;
    if (deps.length !== 1) v.push({ invariant: "PAY-ONCE", detail: `${deps.length} deposits (op 53) landed` });
    if (run.done && !deps[0]?.appended) v.push({ invariant: "NOTE-USABLE", detail: "the deposit was never appended to the tree (note not spendable)" });
    return v;
  });
}

// ---- direct capped v1 withdrawal: every step ----
for (let k = 0; k < capped.session.txs.length; k++) for (const fault of FAULTS) {
  faultCase("sdk-direct-capped", k, fault, () => spendCase(capped, "v1", fault, k));
}

// ---- direct full path (legacy, 369 steps): sampled steps ----
const FULL_STEPS = [0, 1, 4, 21, 28, 29, 30, 37, 197, 365, 366, 367, 368];
for (const k of FULL_STEPS) for (const fault of FAULTS) {
  faultCase("sdk-direct-full", k, fault, () => spendCase(full, "legacy", fault, k), 120_000);
}

// ---- top-up and close (legacy full path, pub_sign 1): sampled steps ----
const n = topup.session.txs.length;
const TOPUP_STEPS = [0, 1, 4, 29, 30, Math.floor(n / 2), n - 4, n - 3, n - 2, n - 1];
for (const k of TOPUP_STEPS) for (const fault of FAULTS) {
  faultCase("sdk-topup-close", k, fault, () => spendCase(topup, "legacy", fault, k), 120_000);
}

// ---- lost race + reclaim (capped v1) ----
// Another session pays the note right after step k lands. The sender must stop signing past attach, attach if it was
// born and not attached, and stop with NOTE_PAID_ELSEWHERE; then reclaimLostRace sends op 45 with `fault` on that
// broadcast, and the user retries the reclaim (up to 4 times) as the CLI would.
const RACE_STEPS = [0, 6, 18, 19, 40];
for (const k of RACE_STEPS) for (const fault of FAULTS) {
  faultCase("sdk-lost-race-reclaim", k, fault, async () => {
    const s = capped.session;
    const run = await setup(capped);
    const nf = nullifierPda(PROGRAM, poolPda(PROGRAM), Buffer.from(s.nullifierHashHex, "hex")).key;
    let raced = false;
    run.chain.onSend = (i) => {
      if (!raced && i.step === k && i.session === s.digestHex) {
        raced = true;
        queueMicrotask(() => { const d = Buffer.alloc(33); d[0] = 2; Keypair.generate().publicKey.toBuffer().copy(d, 1); run.chain.put(nf, d, 1_120_560n); });
      }
      return "land";
    };
    await drive(run, "v1", (e) => e instanceof PoolError && (e.code === "NOTE_PAID_ELSEWHERE" || e.code === "NOTE_SPENT"));
    const stopped = run.errors.map(code);
    inject(run.chain, fault, -1, null);
    const reclaimErrors: string[] = [];
    for (let r = 0; r < 4; r++) {
      const sess = run.chain.sessionOf(payer.publicKey, s.digestHex);
      if (!sess || !sess.open) break;
      const { connection, proc } = run.chain.connection(`reclaim${r}`);
      const out = await untilDeath(run.chain, proc as Proc, reclaimLostRace({ connection, session: run.file.current, signer: legacySignerOf(payer) }));
      if (!out.killed && "error" in out) reclaimErrors.push(code(out.error));
    }
    const v: Violation[] = [...checkSavedFile(run.file)];
    const m = run.chain.sessionOf(payer.publicKey, s.digestHex);
    if (run.chain.landedOps(s.digestHex, 41).length) v.push({ invariant: "PAID-ONCE", detail: "this session paid a note already paid elsewhere" });
    if (!stopped.includes("NOTE_PAID_ELSEWHERE")) v.push({ invariant: "STAKE-OWNER", detail: `the sender did not stop with NOTE_PAID_ELSEWHERE (${stopped.join(",") || "no error"}, done=${run.done})` });
    if (m && m.stakeFate !== "returned") v.push({ invariant: "STAKE-OWNER", detail: `stake ${m.stakeFate} (attached ${m.attached}, late ${m.late}); reclaim errors: ${reclaimErrors.join(",") || "none"}` });
    return v;
  });
}

// ---- findings: none open. R3-S1 (shield resume after op 55 asked for the principal again) is fixed on
// r3-fix-offchain: review.ts reads op 53's seen marker (B3-D4); its cases sdk-shield/1/{TLAND,KILL} must pass. ----
summary("sdk direct");
