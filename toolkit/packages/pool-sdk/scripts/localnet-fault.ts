#!/usr/bin/env node
/**
 * Round 3 fault injection on a LOCAL validator (the three highest-value cases of test/fault-*.test.ts, on the real
 * program). Throwaway keys only; refuses any RPC that is not 127.0.0.1 and any devnet/mainnet genesis.
 *
 *   L1 sdk-shield step 1 KILL: op 55 lands, the process dies before saving; a new process resumes from the saved
 *      session with the wallet funded exactly as first quoted (+100,000). Model finding R3-S1 says the resume review
 *      asks for principal + rent again (PAYER_SHORT). Recorded as observed.
 *   L2 relay-service step 0 TLAND: the relayer's birth (op 43) lands but the send call fails and the next status read
 *      fails once. Expect: one birth, the job completes, recipient paid once, session closed (stake back), relayer net ~0.
 *   L3 relay-service step 68 KILL: the payout (op 41) lands and the relayer process dies; a new relayer over the same
 *      journal directory resumes. Expect: no second payout, close lands, stake back, relayer net ~0.
 *
 * Faults are a Proxy over the real Connection: the target broadcast is really sent, then the call fails (TLAND) or
 * every later call of that process hangs (KILL). Steps are matched by the program instructions' data, as in the model.
 *
 *   RPC_URL=http://127.0.0.1:28899 POOL_WASM=... OUT_DIR=... UPGRADE_KEY=... node scripts/localnet-fault.ts
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { Connection, Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram, Transaction, TransactionInstruction, sendAndConfirmRawTransaction, sendAndConfirmTransaction } from "@solana/web3.js";
import { PoolError } from "../src/errors.ts";
import { configPda, floatPda, notetreePda, nullifierPda, poolPda, rolePda } from "../src/layout.ts";
import { noteFromSeed } from "../src/note.ts";
import { readNoteTree } from "../src/notetree.ts";
import { buildDeposit } from "../src/plan.ts";
import { cappedParts, proveNode, proverSha256 } from "../src/prover.ts";
import { buildRelayPlan } from "../src/relay-plan.ts";
import { relaySubmit } from "../src/relay.ts";
import { buildStepTx, reviewSession, type Review } from "../src/review.ts";
import { sendSession, type PoolSigner } from "../src/send.ts";
import type { SessionFile } from "../src/session.ts";
import { decodeV1Transaction } from "../src/v1.ts";
import { createRelayer, type Relayer } from "../../pool-relayer/src/service.ts";
import { Journal } from "../../pool-relayer/src/journal.ts";

const RPC_URL = process.env.RPC_URL ?? "";
const WASM = process.env.POOL_WASM ?? "";
const OUT = process.env.OUT_DIR ?? "";
const UPGRADE_KEY = process.env.UPGRADE_KEY ?? "";
const PROGRAM = new PublicKey(new Uint8Array(32).fill(0x9e));
const url = new URL(RPC_URL);
if (url.hostname !== "127.0.0.1" || url.protocol !== "http:") { console.error("refusing: RPC_URL must be http://127.0.0.1"); process.exit(2); }
if (!WASM || !OUT || !UPGRADE_KEY) { console.error("set POOL_WASM, OUT_DIR and UPGRADE_KEY"); process.exit(2); }
mkdirSync(OUT, { recursive: true });
const conn = new Connection(RPC_URL, { commitment: "confirmed" });
const genesis = await conn.getGenesisHash();
if (["EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG", "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"].includes(genesis)) { console.error("refusing: not a local cluster"); process.exit(2); }

const u64 = (n: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(n); return b; };
const bal = async (k: PublicKey) => BigInt(await conn.getBalance(k, "confirmed"));
const code = (e: unknown) => (e instanceof PoolError ? e.code : String((e as Error)?.message ?? e).slice(0, 120));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const airdrop = async (k: PublicKey, lamports: bigint) => {
  const sig = await conn.requestAirdrop(k, Number(lamports));
  const bh = await conn.getLatestBlockhash();
  await conn.confirmTransaction({ signature: sig, ...bh }, "confirmed");
};
const signerOf = (kp: Keypair): PoolSigner => ({ publicKey: kp.publicKey, async signAllTransactions(txs) { for (const tx of txs) tx.partialSign(kp); return txs; } });

/** Step index of a raw transaction in `plan`, by its program instructions' data (the model's M-step matching). */
function stepIndex(plan: SessionFile) {
  const keys = new Map(plan.txs.map((t, i) => [t.ixs.map((ix) => ix.dataB64).join("|"), i]));
  return (raw: Uint8Array): number => {
    let ixs: { program: PublicKey; data: Uint8Array }[];
    if (raw[0] === 0x81) { const d = decodeV1Transaction(raw); ixs = d.instructions.map((ix) => ({ program: d.addresses[ix.programIndex]!, data: ix.data })); }
    else { const t = Transaction.from(raw); ixs = t.instructions.map((ix) => ({ program: ix.programId, data: ix.data })); }
    return keys.get(ixs.filter((x) => x.program.equals(PROGRAM)).map((x) => Buffer.from(x.data).toString("base64")).join("|")) ?? -1;
  };
}

/** The real connection with one fault on the first broadcast of `step`. */
function faulty(plan: SessionFile, step: number, mode: "KILL" | "TLAND") {
  const at = stepIndex(plan);
  let fired = false, dead = false, failReads = 0, landedSig = "";
  let died!: () => void;
  const death = new Promise<void>((r) => { died = r; });
  const connection = new Proxy(conn, {
    get(t, p) {
      const v = Reflect.get(t, p, t) as unknown;
      if (typeof v !== "function") return v;
      if (dead) return () => new Promise(() => undefined);
      if (p === "sendRawTransaction") return async (raw: Uint8Array, o?: unknown) => {
        const sig = await t.sendRawTransaction(raw as Buffer, o as never);
        if (fired || at(raw) !== step) return sig;
        fired = true; landedSig = sig;
        // Make sure it really landed before the process "dies" or the call "times out".
        for (let i = 0; i < 60; i++) { const s = (await t.getSignatureStatuses([sig])).value[0]; if (s?.confirmationStatus === "confirmed" || s?.confirmationStatus === "finalized") break; await sleep(250); }
        if (mode === "KILL") { dead = true; died(); return new Promise(() => undefined); }
        failReads = 1;
        throw new Error("fetch failed (timeout after the transaction landed)");
      };
      if (p === "getSignatureStatuses" && failReads > 0) return async () => { failReads--; throw new Error("fetch failed"); };
      return (v as (...a: unknown[]) => unknown).bind(t);
    },
  }) as Connection;
  return { connection, death, fired: () => fired, landedSig: () => landedSig };
}

// ---- pool bootstrap (as localnet-e2e.ts) ----
const admin = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(UPGRADE_KEY, "utf8")) as number[]));
await airdrop(admin.publicKey, 50n * BigInt(LAMPORTS_PER_SOL));
const sys = SystemProgram.programId;
const programData = PublicKey.findProgramAddressSync([PROGRAM.toBuffer()], new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111"))[0];
const adminIx = (data: Buffer, keys: PublicKey[]) => new TransactionInstruction({
  programId: PROGRAM, data,
  keys: [{ pubkey: admin.publicKey, isSigner: true, isWritable: true }, ...keys.map((pubkey) => ({ pubkey, isSigner: false, isWritable: !pubkey.equals(sys) && !pubkey.equals(programData) }))],
});
const pool = poolPda(PROGRAM), tree = notetreePda(PROGRAM);
await sendAndConfirmTransaction(conn, new Transaction().add(
  adminIx(Buffer.concat([Buffer.from([47]), Keypair.generate().publicKey.toBuffer(), u64(0n), u64(20n * BigInt(LAMPORTS_PER_SOL))]), [configPda(PROGRAM), floatPda(PROGRAM), sys, programData]),
  adminIx(Buffer.concat([Buffer.from([54]), u64(5n * BigInt(LAMPORTS_PER_SOL))]), [pool, tree, sys, programData]),
), [admin], { commitment: "confirmed" });

// The float fronts each relayed spend's phase 1 (relayer admission FLOAT_SHORT otherwise): admin top-up, op 48.
await sendAndConfirmTransaction(conn, new Transaction().add(adminIx(Buffer.concat([Buffer.from([48]), u64(3n * BigInt(LAMPORTS_PER_SOL))]), [floatPda(PROGRAM), sys])), [admin], { commitment: "confirmed" });
const report: Record<string, unknown> = { programId: PROGRAM.toBase58(), genesis };
const funder = Keypair.generate();
await airdrop(funder.publicKey, 20n * BigInt(LAMPORTS_PER_SOL));
async function depositPlain(amount: bigint) {
  const n = noteFromSeed(crypto.getRandomValues(new Uint8Array(32)), amount);
  const d = buildDeposit({ programId: PROGRAM, payer: funder.publicKey, amount, pre: n.preBytes, commitment: n.commitmentBytes });
  for (let i = 0; i < d.txs.length; i++) {
    const tx = buildStepTx(d, i, (await conn.getLatestBlockhash("confirmed")).blockhash);
    tx.sign(funder);
    await sendAndConfirmRawTransaction(conn, tx.serialize(), { commitment: "confirmed" });
  }
  return n;
}

// ---- notes for the relay cases, then a crowd of 11 so a Medium review is met ----
const V = 1_000_000_000n, PUB = 300_000_000n;
const seedA = crypto.getRandomValues(new Uint8Array(32)), seedB = crypto.getRandomValues(new Uint8Array(32));
const leaves: Uint8Array[] = [];
{
  for (const s of [seedA, seedB]) {
    const n = noteFromSeed(s, V);
    const d = buildDeposit({ programId: PROGRAM, payer: funder.publicKey, amount: V, pre: n.preBytes, commitment: n.commitmentBytes });
    for (let i = 0; i < d.txs.length; i++) {
      const tx = buildStepTx(d, i, (await conn.getLatestBlockhash("confirmed")).blockhash);
      tx.sign(funder);
      await sendAndConfirmRawTransaction(conn, tx.serialize(), { commitment: "confirmed" });
    }
    leaves.push(n.commitmentBytes);
  }
  for (let k = 0; k < 11; k++) leaves.push((await depositPlain(50_000_000n)).commitmentBytes);
}

// ---- L0 (probe): a wallet funded with exactly the review's payerNeeds + 100,000. A system account must stay rent
// exempt (or reach 0), and payerNeeds does not count the wallet's own floor, so op 53 may fail on chain. ----
const WALLET_FLOOR = BigInt(await conn.getMinimumBalanceForRentExemption(0));
{
  const w = Keypair.generate();
  const note = noteFromSeed(crypto.getRandomValues(new Uint8Array(32)), 10_000_000n);
  const plan = buildDeposit({ programId: PROGRAM, payer: w.publicKey, amount: 10_000_000n, pre: note.preBytes, commitment: note.commitmentBytes });
  // The quote does not depend on the balance, so read it once from an unfunded review, fund, then review again.
  const quote = BigInt((await reviewSession({ connection: conn, session: plan, level: "low" })).payerNeedsLamports);
  await airdrop(w.publicKey, quote + 100_000n);
  const first = await reviewSession({ connection: conn, session: plan, level: "low" });
  let saved: SessionFile = plan, outcome = "";
  const next0 = readNoteTree(new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data)).nextIndex;
  try { outcome = (await sendSession({ connection: conn, session: plan, shown: first, review: { level: "low" }, signer: signerOf(w), pollMs: 300, save: (s) => { saved = s; } })).status; }
  catch (e) { outcome = `error ${code(e)}`; }
  const sig = saved.txs[0]?.signature;
  const tx = sig ? await conn.getTransaction(sig, { commitment: "confirmed", maxSupportedTransactionVersion: 0 }) : null;
  report.L0 = { case: "sdk-shield funded payerNeeds+100k", canSign: first.blockers.length === 0, blockers: first.blockers.map((b) => b.code), payerNeedsLamports: first.payerNeedsLamports, walletFloorLamports: WALLET_FLOOR.toString(), outcome,
    step0Err: tx?.meta?.err ?? null, step0Logs: (tx?.meta?.logMessages ?? []).filter((l) => /rent|insufficient|failed/i.test(l)).slice(0, 4) };
  console.log("L0", JSON.stringify(report.L0));
  // Keep the client's leaf list equal to the tree (the relay proofs below open a path over it).
  if (readNoteTree(new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data)).nextIndex === next0 + 1) leaves.push(note.commitmentBytes);
}

// ---- L1: shield, KILL after op 55 lands (wallet funded payerNeeds + 100,000 + its own rent floor) ----
{
  const alice = Keypair.generate();
  const note = noteFromSeed(crypto.getRandomValues(new Uint8Array(32)), 10_000_000n);
  const plan = buildDeposit({ programId: PROGRAM, payer: alice.publicKey, amount: 10_000_000n, pre: note.preBytes, commitment: note.commitmentBytes });
  const quoted = BigInt((await reviewSession({ connection: conn, session: plan, level: "low" })).payerNeedsLamports);
  await airdrop(alice.publicKey, quoted + 100_000n + WALLET_FLOOR);
  const first = await reviewSession({ connection: conn, session: plan, level: "low" });
  const start = await bal(alice.publicKey);
  let saved: SessionFile = plan;
  let dead = false;
  const nextBefore = readNoteTree(new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data)).nextIndex;
  const f = faulty(plan, 1, "KILL");
  const run1 = sendSession({ connection: f.connection, session: plan, shown: first, review: { level: "low" }, signer: signerOf(alice), pollMs: 300,
    save: (s) => { if (dead) return new Promise<void>(() => undefined); saved = s; } });
  let run1Outcome = "killed";
  await Promise.race([run1.then((r) => { run1Outcome = r.status; }, (e) => { run1Outcome = `error ${code(e)}`; }), f.death]);
  dead = true;
  const treeAfter = readNoteTree(new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data));
  const leafAppended = treeAfter.nextIndex === nextBefore + 1;
  // A new process: reads the saved file, reviews again (what the person is shown), then sends.
  let resumeReview: Review | null = null, outcome = "";
  try {
    resumeReview = await reviewSession({ connection: conn, session: saved, level: "low" });
    const r = await sendSession({ connection: conn, session: saved, shown: resumeReview, review: { level: "low" }, signer: signerOf(alice), pollMs: 300, save: (s) => { saved = s; } });
    outcome = r.status;
  } catch (e) { outcome = `error ${code(e)}`; }
  const left = await bal(alice.publicKey);
  report.L1 = {
    case: "sdk-shield step 1 KILL", run1Outcome, killFired: f.fired(), op55Signature: f.landedSig(), leafAppended,
    quotedLamports: quoted.toString(), fundedLamports: (quoted + 100_000n + WALLET_FLOOR).toString(),
    savedStep1Signature: saved.txs[1]?.signature ?? null,
    resumeReview: resumeReview && { payerNeedsLamports: resumeReview.payerNeedsLamports, amountLamports: resumeReview.amountLamports, blockers: resumeReview.blockers.map((b) => `${b.kind}:${b.code}`) },
    resumeOutcome: outcome, walletSpentLamports: (start - left).toString(),
    verdict: resumeReview?.blockers.some((b) => b.code === "PAYER_SHORT") ? "R3-S1 CONFIRMED on the real program: resume review asks for the principal again (PAYER_SHORT)" : `R3-S1 not reproduced (outcome ${outcome})`,
  };
  if (leafAppended) leaves.push(note.commitmentBytes);
  console.log("L1", JSON.stringify(report.L1));
}

// ---- L2 / L3: the real relayer, one fault each ----
const wasm = new Uint8Array(readFileSync(WASM));
const treeData = new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data);
const ONION = `http://${"r".repeat(56)}.onion/`;

async function relayCase(label: string, seed: Uint8Array, leafIndex: number, step: number | "payout", mode: "KILL" | "TLAND") {
  const relayer = Keypair.generate();
  await airdrop(relayer.publicKey, 4n * BigInt(LAMPORTS_PER_SOL)); // covers the relayer's outlays (no balance cap since owner 2026-12-11)
  const recipient = Keypair.generate().publicKey;
  const change = noteFromSeed(crypto.getRandomValues(new Uint8Array(32)), V - PUB);
  const t0 = performance.now();
  const bundle = await proveNode(wasm, {
    witnessSeed: seed, osRand: crypto.getRandomValues(new Uint8Array(32)), recipient: recipient.toBytes(),
    vIn: V, pubAmount: PUB, pubSign: 0, preOut: change.preBytes, noteTree: treeData, leaves, leafIndex,
  }, { expectedSha256: process.env.POOL_WASM_SHA256 ?? proverSha256(wasm), domain: { programId: PROGRAM, cluster: "localnet" } });
  const proveMs = Math.round(performance.now() - t0);
  const rb = { publicBin: bundle.publicBin, setupInput: bundle.setupInput, queries: cappedParts(bundle) };
  const plan = buildRelayPlan({ programId: PROGRAM, payer: relayer.publicKey, recipient, kind: "withdraw", ...rb });
  const k = step === "payout" ? plan.txs.findIndex((t) => Buffer.from(t.ixs.at(-1)!.dataB64, "base64")[0] === 41) : step;
  const dir = `${OUT}/journal-${label}`;
  const f = faulty(plan, k, mode);
  // The stand-in proof checker returns the upload's own public values; the program verifies the proof on chain.
  const verify = async (o: { setupInput: Uint8Array }) => ({ public: Array.from({ length: 49 }, (_, i) => Number(new DataView(rb.publicBin.buffer, rb.publicBin.byteOffset).getBigUint64(i * 8, true))) });
  const mk = (connection: Connection) => createRelayer({ connection, keypair: relayer, programId: PROGRAM, journal: new Journal(dir), verify, pollMs: 300, retryMs: 2_000, stepMs: 60_000 });
  const relayer0 = await bal(relayer.publicKey);
  let r: Relayer = await mk(f.connection);
  const { jobId } = await relaySubmit({ config: { onionUrl: ONION, relayer: relayer.publicKey }, session: plan, bundle: rb,
    transport: { submit: (_u, b) => r.submit(b), poll: async () => { throw new Error("unused"); } } });
  let restarts = 0;
  const first = await Promise.race([r.idle(jobId).then(() => "idle"), f.death.then(() => "killed")]);
  if (first === "killed") { r.close(); restarts++; r = await mk(conn); await r.idle(jobId); }
  const st = r.status(jobId);
  r.close();
  await sleep(1500);
  const recv = await bal(recipient);
  const sessionKey = rolePda(PROGRAM, relayer.publicKey, Buffer.from(plan.digestHex, "hex"), "session").key;
  const sessionOpen = (await conn.getAccountInfo(sessionKey, "confirmed")) !== null;
  const nf = await conn.getAccountInfo(nullifierPda(PROGRAM, pool, Buffer.from(plan.nullifierHashHex, "hex")).key, "confirmed");
  const net = (await bal(relayer.publicKey)) - relayer0;
  const sigs = await conn.getSignaturesForAddress(recipient, { limit: 20 }, "confirmed");
  const out = {
    case: `relay-service step ${k} ${mode}`, proveMs, faultFired: f.fired(), restarts, state: st.state, code: (st as { code?: string }).code ?? null,
    // A relayed payout repays the relayer K out of the public amount (relayRepayLamports: record rent + 5,000 x steps),
    // so the recipient gets PUB - K once; a second payout would show as about 2 x PUB.
    recipientLamports: recv.toString(), pubAmount: PUB.toString(), keptAsK: (PUB - recv).toString(), recipientTxs: sigs.filter((s) => !s.err).length,
    sessionOpen, nullifierStatus: nf ? nf.data[0] : null, relayerNetLamports: net.toString(),
    holds: st.state === "done" && recv > 0n && recv <= PUB && PUB - recv < 5_000_000n && !sessionOpen && nf?.data[0] === 2 && net > -50_000n,
  };
  console.log(label, JSON.stringify(out));
  return out;
}
report.L2 = await relayCase("L2", seedA, 0, 0, "TLAND");
report.L3 = await relayCase("L3", seedB, 1, "payout", "KILL");
writeFileSync(`${OUT}/fault-report.json`, JSON.stringify(report, null, 2));
console.log("REPORT", JSON.stringify(report));
process.exit(0);
