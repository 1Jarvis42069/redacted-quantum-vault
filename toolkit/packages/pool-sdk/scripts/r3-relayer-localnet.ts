#!/usr/bin/env node
/**
 * r3 relayer x pool 990df24 (site r3-fix-offchain): the REAL relayer service, changed for the stake fix, against the
 * 990df24 prod ELF on a private local validator. Cases T1 (toggle), A1 (assign), A2 (drain at the 2,591,440 floor),
 * A2F (1,700,560, below the floor). No manual op 45: the relayer must clean up on its own (CLEANUP=0).
 * Based on audit-loop/r3-fix/stake-evidence/r3-stake-repro.ts (the stake fixer's repro).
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
import { createIx, lifecycleIx } from "../src/instructions.ts";
import { reclaimIxFor } from "../src/race.ts";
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


/** The real connection; `hook` runs once, just before the first broadcast whose plan step satisfies `when`; `beforeReclaim`
 *  runs once just before the relayer's own op 45 is broadcast. Every broadcast's first pool opcode is counted. */
function hooked(plan: SessionFile, when: (step: number) => boolean, hook: () => Promise<void>, beforeReclaim?: () => Promise<void>) {
  const at = stepIndex(plan);
  let fired = false, firedReclaim = false;
  let gate: Promise<void> | null = null;
  const ops: number[] = [];
  const opOf = (raw: Uint8Array) => { try { const d = decodeV1Transaction(raw); const ix = d.instructions.find((x) => d.addresses[x.programIndex]!.equals(PROGRAM)); return ix ? ix.data[0]! : -1; } catch { return -1; } };
  const connection = new Proxy(conn, {
    get(t, p) {
      const v = Reflect.get(t, p, t) as unknown;
      if (typeof v !== "function") return v;
      if (p === "sendRawTransaction") return async (raw: Uint8Array, o?: unknown) => {
        const op = opOf(raw);
        if (ops.at(-1) !== op || op !== 46) ops.push(op);
        if (!fired && when(at(raw))) { fired = true; gate = hook(); }
        if (op === 45 && beforeReclaim && !firedReclaim) { firedReclaim = true; await beforeReclaim(); }
        if (gate) await gate;
        return t.sendRawTransaction(raw as Buffer, o as never);
      };
      return (v as (...a: unknown[]) => unknown).bind(t);
    },
  }) as Connection;
  return { connection, fired: () => fired, firedReclaim: () => firedReclaim, ops };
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


const V = 1_000_000_000n;
const seeds = [0, 1, 2, 3, 4].map(() => crypto.getRandomValues(new Uint8Array(32)));
const leaves: Uint8Array[] = [];
for (const s of seeds) {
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
const wasm = new Uint8Array(readFileSync(WASM));
const treeData = new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data);
const ONION = `http://${"r".repeat(56)}.onion/`;
const RENT0 = BigInt(await conn.getMinimumBalanceForRentExemption(0));
const float = floatPda(PROGRAM);

async function prove(seed: Uint8Array, leafIndex: number, recipient: PublicKey, pub: bigint) {
  const change = noteFromSeed(crypto.getRandomValues(new Uint8Array(32)), V - pub);
  const bundle = await proveNode(wasm, {
    witnessSeed: seed, osRand: crypto.getRandomValues(new Uint8Array(32)), recipient: recipient.toBytes(),
    vIn: V, pubAmount: pub, pubSign: 0, preOut: change.preBytes, noteTree: treeData, leaves, leafIndex,
  }, { expectedSha256: process.env.POOL_WASM_SHA256 ?? proverSha256(wasm), domain: { programId: PROGRAM, cluster: "localnet" } });
  return { publicBin: bundle.publicBin, setupInput: bundle.setupInput, queries: cappedParts(bundle) };
}
type Rb = Awaited<ReturnType<typeof prove>>;
async function newRelayer() { const k = Keypair.generate(); await airdrop(k.publicKey, 4n * BigInt(LAMPORTS_PER_SOL)); return k; }
/** One relay job through the real relayer service. `when`/`hook` inject the outside event. */
async function relay(label: string, relayer: Keypair, recipient: PublicKey, rb: Rb, when: (k: number) => boolean, hook: () => Promise<void>, beforeReclaim?: () => Promise<void>) {
  const plan = buildRelayPlan({ programId: PROGRAM, payer: relayer.publicKey, recipient, kind: "withdraw", ...rb });
  const h = hooked(plan, when, hook, beforeReclaim);
  const alerts: string[] = [];
  const verify = async (_o: { setupInput: Uint8Array }) => ({ public: Array.from({ length: 49 }, (_, i) => Number(new DataView(rb.publicBin.buffer, rb.publicBin.byteOffset).getBigUint64(i * 8, true))) });
  const relayer0 = await bal(relayer.publicKey), float0 = await bal(float), recv0 = await bal(recipient);
  const r: Relayer = await createRelayer({ connection: h.connection, keypair: relayer, programId: PROGRAM, journal: new Journal(`${OUT}/journal-${label}`), verify, pollMs: 300, retryMs: 2_000, stepMs: 60_000, onAlert: (a) => alerts.push(a.code) });
  let submitErr: string | null = null, st: { state?: string; code?: string; message?: string } = {}, readmit: boolean | null = null, resubmit: string | null = null;
  const send = () => relaySubmit({ config: { onionUrl: ONION, relayer: relayer.publicKey }, session: plan, bundle: rb,
      transport: { submit: (_u, b) => r.submit(b), poll: async () => { throw new Error("unused"); } } });
  try {
    const { jobId } = await send();
    await r.idle(jobId);
    st = r.status(jobId) as typeof st;
    readmit = new Journal(`${OUT}/journal-${label}`).load().find((j) => j.meta.id === jobId)?.meta.readmit ?? null;
    // D7: what the same upload gets now (a refused readmit costs nothing; an admitted one is closed before it runs far).
    // Only a locked note is re-sent (it must come back RELAY_DUPLICATE, at no cost); a readmitted one would run again.
    if (st.state === "failed" && readmit === false) { try { await send(); resubmit = "ADMITTED (lock broken)"; } catch (e) { resubmit = code(e); } }
  } catch (e) { submitErr = code(e); }
  r.close();
  await sleep(1500);
  const key = (role: "session") => rolePda(PROGRAM, relayer.publicKey, Buffer.from(plan.digestHex, "hex"), role).key;
  const nf = await conn.getAccountInfo(nullifierPda(PROGRAM, pool, Buffer.from(plan.nullifierHashHex, "hex")).key, "confirmed");
  const dest = await conn.getAccountInfo(recipient, "confirmed");
  const out = {
    case: label, hookFired: h.fired(), reclaimHookFired: h.firedReclaim(), submitErr, alerts, readmit, resubmit,
    opsSent: h.ops.filter((o) => o !== 46 && o !== 24 && o !== 25).join(","), op42Sent: h.ops.includes(42), op45Sent: h.ops.filter((o) => o === 45).length, state: st.state ?? null, code: st.code ?? null, message: (st.message ?? "").slice(0, 200),
    relayerNetLamports: ((await bal(relayer.publicKey)) - relayer0).toString(), floatDeltaLamports: ((await bal(float)) - float0).toString(),
    recipientDeltaLamports: ((await bal(recipient)) - recv0).toString(), recipientOwner: dest ? dest.owner.toBase58() : null,
    nullifierStatus: nf ? nf.data[0] : null, sessionOpen: (await conn.getAccountInfo(key("session"), "confirmed")) !== null,
    planSteps: plan.txs.length, signedSteps: plan.txs.length,
  };
  // What a relayer that knows the r3 rule does next: its own payer-signed op 45 on the still-open session.
  let cleanup: Record<string, unknown> | null = null;
  if (out.sessionOpen && process.env.CLEANUP === "1") {
    const sess = await conn.getAccountInfo(key("session"), "confirmed");
    const flags = sess && sess.data.length === 14496 ? sess.data[14450]! : null;
    const destMid = await conn.getAccountInfo(recipient, "confirmed");
    const ix = reclaimIxFor(plan); ix.keys[1]!.isSigner = true;
    let err: string | null = null;
    try { await sendAndConfirmTransaction(conn, new Transaction().add(ix), [relayer], { commitment: "confirmed" }); }
    catch (e) { err = String((e as Error).message).replace(/\s+/g, " ").slice(0, 200); }
    const nf2 = await conn.getAccountInfo(nullifierPda(PROGRAM, pool, Buffer.from(plan.nullifierHashHex, "hex")).key, "confirmed");
    cleanup = { sessionFlagsByte: flags, recipientOwnerAtReclaim: destMid ? destMid.owner.toBase58() : "none (System, closed)", reclaimErr: err,
      relayerNetAfterReclaim: ((await bal(relayer.publicKey)) - relayer0).toString(), floatDeltaAfterReclaim: ((await bal(float)) - float0).toString(),
      sessionOpenAfterReclaim: (await conn.getAccountInfo(key("session"), "confirmed")) !== null, nullifierStatusAfterReclaim: nf2 ? nf2.data[0] : null };
  }
  const full = { ...out, cleanup };
  console.log(label, JSON.stringify(full));
  return full;
}
const afterBirth = (k: number) => k >= 1;
const want = (c: string) => !process.env.CASES || process.env.CASES.split(",").includes(c);

// ---- A1: the recipient's key holder assigns the recipient to the pool program right after the relayer's birth ----
if (want("A1")) {
  const relayer = await newRelayer(), rk = Keypair.generate();
  const rb = await prove(seeds[0]!, 0, rk.publicKey, 300_000_000n);
  report.A1 = await relay("A1-assign", relayer, rk.publicKey, rb, afterBirth, async () => {
    await sendAndConfirmTransaction(conn, new Transaction().add(
      SystemProgram.transfer({ fromPubkey: funder.publicKey, toPubkey: rk.publicKey, lamports: Number(RENT0) }),
      SystemProgram.assign({ accountPubkey: rk.publicKey, programId: PROGRAM })), [funder, rk], { commitment: "confirmed" });
  });
}
// ---- T1 (toggle): the recipient is a pool PDA the attacker controls (its own stake account for an unused digest).
// After the relayer's birth the attacker creates it (pool-owned). The relayer runs to op 41. Then the attacker takes
// its stake account back (System-owned again, closed) before the relayer's op 45.
if (want("T1")) {
  const relayer = await newRelayer(), attacker = Keypair.generate();
  await airdrop(attacker.publicKey, 1n * BigInt(LAMPORTS_PER_SOL));
  const digestX = crypto.getRandomValues(new Uint8Array(32));
  const X = rolePda(PROGRAM, attacker.publicKey, digestX, "query").key;
  const rb = await prove(seeds[3]!, 3, X, 300_000_000n);
  const att0 = await bal(attacker.publicKey);
  const toggle: Record<string, unknown> = { recipient: X.toBase58() };
  report.T1 = await relay("T1-toggle", relayer, X, rb, afterBirth, async () => {
    await sendAndConfirmTransaction(conn, new Transaction().add(createIx(PROGRAM, attacker.publicKey, digestX, "query", rb.setupInput.length)), [attacker], { commitment: "confirmed" });
    toggle.ownerAfterCreate = (await conn.getAccountInfo(X, "confirmed"))?.owner.toBase58() ?? null;
  }, async () => {
    const ix = lifecycleIx(PROGRAM, attacker.publicKey, digestX, crypto.getRandomValues(new Uint8Array(32)), attacker.publicKey, 45); ix.keys[1]!.isSigner = true;
    await sendAndConfirmTransaction(conn, new Transaction().add(ix), [attacker], { commitment: "confirmed" });
    toggle.ownerAfterSweep = (await conn.getAccountInfo(X, "confirmed"))?.owner.toBase58() ?? "none (System, closed)";
  });
  toggle.attackerNetLamports = ((await bal(attacker.publicKey)) - att0).toString();
  report.T1toggle = toggle;
  console.log("T1-toggle-probe", JSON.stringify(toggle));
}
// ---- A2: smallest relayed exit; the recipient holds 1,000,000 at admission and is drained to 0 after birth ----
if (want("A2")) {
  const relayer = await newRelayer(), rk = Keypair.generate();
  await sendAndConfirmTransaction(conn, new Transaction().add(SystemProgram.transfer({ fromPubkey: funder.publicKey, toPubkey: rk.publicKey, lamports: 1_000_000 })), [funder], { commitment: "confirmed" });
  const rb = await prove(seeds[1]!, 1, rk.publicKey, BigInt(process.env.A2_PUB ?? "1700560"));
  report.A2 = await relay("A2-drain", relayer, rk.publicKey, rb, afterBirth, async () => {
    await sendAndConfirmTransaction(conn, new Transaction().add(SystemProgram.transfer({ fromPubkey: rk.publicKey, toPubkey: funder.publicKey, lamports: 1_000_000 })), [funder, rk], { commitment: "confirmed" });
  });
}
// ---- A2F: the amount the old rule allowed (kmax + fee) is refused at birth by the r3 A2 floor (guard 95) ----
if (want("A2F")) {
  const relayer = await newRelayer(), rk = Keypair.generate();
  await sendAndConfirmTransaction(conn, new Transaction().add(SystemProgram.transfer({ fromPubkey: funder.publicKey, toPubkey: rk.publicKey, lamports: 1_000_000 })), [funder], { commitment: "confirmed" });
  const rb = await prove(seeds[4]!, 4, rk.publicKey, 1_700_560n);
  report.A2F = await relay("A2F-below-floor", relayer, rk.publicKey, rb, () => false, async () => undefined);
}
// ---- A4: relayer A is admitted, then the same note is paid by relayer B before A's birth is broadcast ----
if (want("A4")) {
  const relayerA = await newRelayer(), relayerB = await newRelayer(), recipient = Keypair.generate().publicKey;
  const rb = await prove(seeds[2]!, 2, recipient, 300_000_000n);
  let b: unknown = null;
  report.A4 = await relay("A4-born-after-paid", relayerA, recipient, rb, (k) => k === 0, async () => {
    b = await relay("A4-winner-B", relayerB, recipient, rb, () => false, async () => undefined);
  });
  report.A4winner = b;
}
// ---- A5: after birth the recipient's key holder System-allocates data on the (system-owned) recipient ----
// (a) without adding lamports, so the account would fall below its new rent minimum; (b) with the lamports added.
if (want("A5")) {
  const relayer = await newRelayer(), rk = Keypair.generate();
  await sendAndConfirmTransaction(conn, new Transaction().add(SystemProgram.transfer({ fromPubkey: funder.publicKey, toPubkey: rk.publicKey, lamports: Number(RENT0) })), [funder], { commitment: "confirmed" });
  const rb = await prove(seeds[3]!, 3, rk.publicKey, 300_000_000n);
  const SPACE = 10_000, rentN = await conn.getMinimumBalanceForRentExemption(SPACE);
  const probe: Record<string, unknown> = { space: SPACE, rentForSpace: rentN };
  const a5 = await relay("A5-allocate", relayer, rk.publicKey, rb, afterBirth, async () => {
    try { await sendAndConfirmTransaction(conn, new Transaction().add(SystemProgram.allocate({ accountPubkey: rk.publicKey, space: SPACE })), [funder, rk], { commitment: "confirmed" }); probe.allocateUnfunded = "LANDED"; }
    catch (e) { probe.allocateUnfunded = `refused: ${String((e as Error).message).replace(/\s+/g, " ").slice(0, 220)}`; }
    const mid = await conn.getAccountInfo(rk.publicKey, "confirmed");
    probe.afterUnfunded = { lamports: mid?.lamports ?? null, dataLen: mid?.data.length ?? null };
    try { await sendAndConfirmTransaction(conn, new Transaction().add(
      SystemProgram.transfer({ fromPubkey: funder.publicKey, toPubkey: rk.publicKey, lamports: rentN - Number(RENT0) }),
      SystemProgram.allocate({ accountPubkey: rk.publicKey, space: SPACE })), [funder, rk], { commitment: "confirmed" }); probe.allocateFunded = "LANDED"; }
    catch (e) { probe.allocateFunded = `refused: ${String((e as Error).message).replace(/\s+/g, " ").slice(0, 220)}`; }
    const end = await conn.getAccountInfo(rk.publicKey, "confirmed");
    probe.afterFunded = { lamports: end?.lamports ?? null, dataLen: end?.data.length ?? null, owner: end?.owner.toBase58() ?? null };
  });
  report.A5 = { ...a5, probe };
  console.log("A5-probe", JSON.stringify(probe));
}
writeFileSync(`${OUT}/stake-repro.json`, JSON.stringify(report, null, 2));
console.log("REPORT", JSON.stringify(report));
process.exit(0);
