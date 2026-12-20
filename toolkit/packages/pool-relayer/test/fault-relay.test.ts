// Round 3 fault injection, relayed withdrawal (AUDIT-PLAN "owner 2026-11-30" item 3; REVIEWER-METHOD-REVIEW §3.3).
// The real relayer service (createRelayer + Journal on disk) runs against the stateful model chain
// (pool-sdk/test/fault/model-chain.ts, assumptions M1-M12). For each of the 70 steps of the capped v1 relay plan:
//   ERR    the broadcast of step k is not delivered and the next 2 RPC calls fail
//   TLAND  step k lands, the call times out, the next status read fails once
//   KILL   step k lands and the relayer process dies; a new relayer starts on the same journal directory
// Plus F-3 long outages, and client-side faults on the SDK's relaySend/relayFollow over the real HTTP door.
//
// Invariants:
//   COMPLETES           the job ends "done" after a transient fault
//   PAID-ONCE           one payout (op 41); the recipient gets pubAmount once
//   RELAYER-PAYS-ONCE   one session birth (one stake) per note while the note is unspent
//   STAKE-OWNER         the stake ends returned to the relayer, or the job is not terminal and has op 45 planned
//   NOTE-USABLE         if the note is not paid, the relayer admits it again (no RELAY_DUPLICATE lock-out)
//   SAVED-NOT-REPLACED  the journal's session keeps one digest and never loses a confirmed signature
//   RESUMABLE (client)  a client that lost its tab or a reply can still follow its job to the end
//
// Time is compressed for the outage cases: retryMs 5 ms stands for the default 30 s and stepMs 200 ms for 120 s,
// so maxWaits 10 (the default) is exhausted by an outage of ~1 s here, as by ~5 min in production.
import "../../pool-sdk/test/fault/fast-b58.ts";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after } from "node:test";
import { Keypair, PublicKey } from "@solana/web3.js";
import { PoolError, httpTransport, relaySend, relayFollow, reviewSession, digestBytes, publicFromSetupInput, type SessionFile } from "@redacted-usd/pool-sdk";
import { createRelayer, serveRelayer, type Relayer } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { fixture, PROGRAM } from "./fixtures.ts";
import { publicOf, upload } from "./chain-mock.ts";
import { mockSpendEnv } from "../../pool-sdk/test/spend-env.ts";
import { ModelChain, type Proc } from "../../pool-sdk/test/fault/model-chain.ts";
import { FAULTS, faultCase, inject, summary, untilDeath, type Fault, type Violation } from "../../pool-sdk/test/fault/harness.ts";

// ---- expected failures: none open on r3-fix-offchain ----
// R3-R1 (lost submit reply lost the job id) is fixed by B3-D6: relaySend saves relay.jobId = null before the upload and
// a resume takes the jobId from the 409 RELAY_DUPLICATE body (httpTransport keeps it). F-3 OUTAGE cases at steps
// 0..69 pass since the B2-F3 fix (reviewer-B D8), so their entries are gone and a regression fails without FAULT_STRICT.

const dirs: string[] = [];
const temp = () => { const d = mkdtempSync(join(tmpdir(), "f2-fault-relay-")); dirs.push(d); return d; };
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });
const verify = async () => ({ public: publicOf() });
const code = (e: unknown) => (e instanceof PoolError ? e.code : String((e as Error)?.message ?? e).slice(0, 80));

const kp = Keypair.generate();
const up = upload(kp);
// 14 earlier roots first, so the fixtures' roots hold 14+ leaves: a medium-privacy review (crowd 10 since leaf 0) passes.
const roots = [...Array.from({ length: 14 }, (_, i) => new Uint8Array(36).fill(i + 1)), ...Array.from({ length: 6 }, (_, i) => digestBytes(publicFromSetupInput(fixture(i).setupInput).root))];
const RELAYER_SOL = 4_000_000_000n; // covers the outlays (no balance cap since owner 2026-12-11)

/** A Journal that records every session it saves (SAVED-NOT-REPLACED). Same files on disk as the real one. */
class RecordingJournal extends Journal {
  saved: SessionFile[];
  constructor(dir: string, saved: SessionFile[] = []) { super(dir); this.saved = saved; }
  saveSession(id: string, s: SessionFile) { this.saved.push(s); return super.saveSession(id, s); }
}

interface World { chain: ModelChain; dir: string; journal: RecordingJournal; procs: { relayer: Relayer; proc: Proc }[] }

function world(): World {
  const chain = new ModelChain({ programId: PROGRAM, roots });
  chain.track(up.session);
  chain.fund(kp.publicKey, RELAYER_SOL);
  const dir = temp();
  return { chain, dir, journal: new RecordingJournal(dir), procs: [] };
}

async function start(w: World, extra: Record<string, unknown> = {}) {
  const { connection, proc } = w.chain.connection(`relayer${w.procs.length}`);
  // A restarted relayer reads the journal from disk again (a new Journal object on the same directory).
  const journal = w.procs.length === 0 ? w.journal : new RecordingJournal(w.dir, w.journal.saved);
  const relayer = await createRelayer({ connection, keypair: kp, programId: PROGRAM, journal, verify, pollMs: 1, retryMs: 5, stepMs: 200, random: () => 0, ...extra });
  w.procs.push({ relayer, proc });
  return w.procs.at(-1)!;
}

/** Run the job to a terminal state, restarting the relayer whenever its process is killed (at most 6 restarts). */
async function runJob(w: World, jobId: string, extra: Record<string, unknown> = {}) {
  for (let r = 0; r < 7; r++) {
    const cur = w.procs.at(-1)!;
    const out = await untilDeath(w.chain, cur.proc, cur.relayer.idle(jobId));
    if (!out.killed) return cur.relayer.status(jobId);
    cur.relayer.close();
    await start(w, extra);
  }
  return w.procs.at(-1)!.relayer.status(jobId);
}

function savedFile(w: World): Violation[] {
  const v: Violation[] = [];
  const seen = new Map<number, string>();
  for (const s of w.journal.saved) {
    if (s.digestHex !== up.session.digestHex) v.push({ invariant: "SAVED-NOT-REPLACED", detail: "the journal's session digest changed" });
    s.txs.forEach((t, i) => { const was = seen.get(i); if (was && t.signature !== was) v.push({ invariant: "SAVED-NOT-REPLACED", detail: `step ${i}'s confirmed signature was lost` }); if (t.signature) seen.set(i, t.signature); });
  }
  return v.slice(0, 2);
}

/** Every relayer-side invariant, after the job reached a terminal state (or the restarts ran out). */
async function relayerInvariants(w: World, jobId: string, transient: boolean): Promise<Violation[]> {
  const r = w.procs.at(-1)!.relayer;
  const st = r.status(jobId);
  const v: Violation[] = [...savedFile(w)];
  const s = up.session;
  const pays = w.chain.landedOps(s.digestHex, 41).length;
  const nf = w.chain.nullifier(s.nullifierHashHex);
  const paid = nf?.status === 2;
  const births = w.chain.births(s.nullifierHashHex);
  if (transient && st.state !== "done") v.push({ invariant: "COMPLETES", detail: `job ${st.state}${st.code ? ` ${st.code}` : ""}` });
  if (pays > 1) v.push({ invariant: "PAID-ONCE", detail: `${pays} payouts` });
  if (paid && w.chain.lamports(s.recipient) !== births[0]?.pubAmount) v.push({ invariant: "PAID-ONCE", detail: `recipient holds ${w.chain.lamports(s.recipient)}` });
  if (births.length > 1) v.push({ invariant: "RELAYER-PAYS-ONCE", detail: `${births.length} births (stakes) for one note` });
  const live = births.filter((b) => b.stakeFate === "held");
  const lost = births.filter((b) => b.stakeFate === "forfeited");
  if (lost.length) v.push({ invariant: "STAKE-OWNER", detail: "the relayer's stake was forfeited to the float" });
  if (live.length && (st.state === "done" || st.state === "failed")) v.push({ invariant: "STAKE-OWNER", detail: `job ${st.state}${st.code ? ` ${st.code}` : ""} with its session still open: no process owns the stake` });
  if (!paid && (st.state === "failed")) {
    // The note was not paid. A fresh upload of it must be admitted (or refused for a reason other than a lock-out).
    try { const again = await r.submit(up.body); await r.idle(again.jobId); }
    catch (e) { if (code(e) === "RELAY_DUPLICATE") v.push({ invariant: "NOTE-USABLE", detail: `job failed ${st.code}; the unpaid note is refused as RELAY_DUPLICATE` }); }
  }
  for (const p of w.procs) p.relayer.close();
  return v;
}

// ---------------- relayer service: every step x ERR / TLAND / KILL ----------------
for (let k = 0; k < up.session.txs.length; k++) for (const fault of FAULTS) {
  faultCase("relay-service", k, fault, async () => {
    const w = world();
    inject(w.chain, fault, k, up.session.digestHex);
    const first = await start(w);
    const { jobId } = await first.relayer.submit(up.body);
    await runJob(w, jobId);
    return relayerInvariants(w, jobId, true);
  });
}

// ---------------- F-3: a long RPC outage starting at step k ----------------
// Step k's broadcast is not delivered and every RPC call fails for 1.5 s (> maxWaits x retryMs). Then the RPC is back.
// The relayer is restarted once afterwards (as an operator would after an outage) and runs to a terminal state.
for (const k of [0, 1, 7, 19, 40, 67, 68, 69]) {
  faultCase("relay-service", k, "OUTAGE", async () => {
    const w = world();
    let fired = false;
    w.chain.onSend = (i) => { if (!fired && i.step === k && i.session === up.session.digestHex) { fired = true; w.chain.downUntil = Date.now() + 1500; return "throw"; } return undefined; };
    const first = await start(w);
    const { jobId } = await first.relayer.submit(up.body);
    await runJob(w, jobId);
    while (Date.now() < w.chain.downUntil) await new Promise((r) => setTimeout(r, 50));
    first.relayer.close();
    await start(w);
    await runJob(w, jobId);
    return relayerInvariants(w, jobId, false);
  });
}

// ---------------- client side: relaySend / relayFollow over the real HTTP door ----------------
const ONION = `http://${"a".repeat(56)}.onion/`;
async function door(w: World) {
  const { server, port } = await serveRelayer(w.procs.at(-1)!.relayer);
  const base = `http://127.0.0.1:${port}/`;
  const fetchImpl = ((url: string, init: RequestInit) => fetch(String(url).replace(ONION, base), init)) as typeof fetch;
  return { server, fetchImpl };
}

type ClientFault = "POLL-ERR" | "RELOAD" | "SUBMIT-TLAND" | "SUBMIT-KILL";
/** A client tab: session file in "localStorage", the relayer behind HTTP. The tab resumes the way the site does:
 *  relaySend again from the saved session (it follows the saved job id, or uploads when there is none). */
async function clientCase(k: number, fault: ClientFault): Promise<Violation[]> {
  const w = world();
  // Time compression: the client polls every 2 ms here (1 s by default), so the per-job read limit is raised to match.
  await start(w, { pollRate: { perSec: 5000, burst: 5000 } });
  const { server, fetchImpl } = await door(w);
  const config = { onionUrl: ONION, relayer: kp.publicKey };
  const base = httpTransport(fetchImpl);
  let saved: SessionFile = up.session;
  const history: SessionFile[] = [saved];
  let firedSubmit = false, firedPoll = false;
  let tabDead = false;
  const transport = {
    async submit(url: string, body: Uint8Array) {
      const r = await base.submit(url, body);
      if (!firedSubmit && fault === "SUBMIT-TLAND") { firedSubmit = true; throw new Error("fetch failed (reply lost after the relayer accepted the upload)"); }
      if (!firedSubmit && fault === "SUBMIT-KILL") { firedSubmit = true; tabDead = true; return new Promise<never>(() => undefined); }
      return r;
    },
    async poll(url: string, jobId: string) {
      const st = await base.poll(url, jobId);
      const reached = st.steps[k] !== null && st.steps[k] !== undefined;
      if (reached && !firedPoll && fault === "POLL-ERR") { firedPoll = true; throw new Error("fetch failed (poll)"); }
      if (reached && st.steps[k]!.landed && !firedPoll && fault === "RELOAD") { firedPoll = true; tabDead = true; return new Promise<never>(() => undefined); }
      return st;
    },
  };
  const errors: string[] = [];
  let done = false;
  const { connection } = w.chain.connection("client");
  const spendEnv = mockSpendEnv(connection);
  for (let tab = 0; tab < 6 && !done; tab++) {
    tabDead = false;
    // Each tab shows the person a fresh review (a reopened page reads the chain again) and they confirm it.
    let shown;
    try { shown = await reviewSession({ connection, spendEnv, session: saved, level: "medium", leafIndex: 0 }); } catch (e) { errors.push(code(e)); continue; }
    const save = (s: SessionFile) => { if (tabDead) return; saved = s; history.push(s); };
    const run = relaySend({ connection, session: saved, shown, review: { level: "medium", leafIndex: 0, spendEnv }, config, transport, bundle: { publicBin: fixture().publicBin, setupInput: fixture().setupInput, queries: fixture().queries }, save, pollMs: 2 })
      .then((r) => ({ r }), (e) => ({ e }));
    // A dead tab never resolves: wait for either its end or its death.
    let timer: NodeJS.Timeout | undefined;
    const out = await Promise.race([run, new Promise<{ dead: true }>((res) => { timer = setInterval(() => { if (tabDead) res({ dead: true }); }, 5); })]);
    clearInterval(timer);
    if ("dead" in out) continue;
    if ("e" in out) { errors.push(code(out.e)); if (code(out.e) === "RELAY_DUPLICATE") break; continue; }
    if (out.r.status === "done") done = true;
    else errors.push(`${out.r.status}${"code" in out.r ? `:${out.r.code}` : ""}`);
  }
  server.close();
  const v: Violation[] = [];
  const jobId = saved.relay?.jobId ?? null;
  // Whatever the client saw, let the relayer finish (or not) so the chain-side invariants are judged too.
  const r = w.procs.at(-1)!.relayer;
  const any = [...w.chain.sessions.values()].length;
  if (!done) v.push({ invariant: "RESUMABLE", detail: `the client could not follow its job to the end (errors: ${errors.join(",") || "none"}; saved job id: ${jobId ? "yes" : "no"}; sessions born on chain: ${any})` });
  if (history.some((s) => s.digestHex !== up.session.digestHex)) v.push({ invariant: "SAVED-NOT-REPLACED", detail: "the client's saved session changed digest" });
  if (jobId) await r.idle(jobId);
  const pays = w.chain.landedOps(up.session.digestHex, 41).length;
  if (pays > 1) v.push({ invariant: "PAID-ONCE", detail: `${pays} payouts` });
  if (w.chain.births(up.session.nullifierHashHex).length > 1) v.push({ invariant: "RELAYER-PAYS-ONCE", detail: "two births" });
  for (const p of w.procs) p.relayer.close();
  return v;
}

for (const k of [0, 19, 45, 68, 69]) for (const fault of ["POLL-ERR", "RELOAD"] as const) {
  faultCase("relay-client", k, fault, () => clientCase(k, fault));
}
faultCase("relay-client", "upload", "SUBMIT-TLAND", () => clientCase(0, "SUBMIT-TLAND"));
faultCase("relay-client", "upload", "SUBMIT-KILL", () => clientCase(0, "SUBMIT-KILL"));

summary("relay");
void PublicKey; void relayFollow; void (null as unknown as Fault);
