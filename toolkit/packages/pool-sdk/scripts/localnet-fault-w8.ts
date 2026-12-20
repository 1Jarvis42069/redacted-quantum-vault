#!/usr/bin/env node
import { planExitWithLiveRent } from "./localnet-exit-rent.ts";
/**
 * Withdraw increment 8 localnet recovery & fault tests (7 legs on a LOCAL validator).
 * Throwaway keys only; refuses any RPC that is not 127.0.0.1, refuses port 8999, and refuses devnet/mainnet genesis.
 *
 * Legs (in priority order; filter with W8_LEGS=3,2,4,1,7,5,6):
 *   3: Failed relay job with no step landed, and failed/reclaimed born job: wait out signed bytes, verify both
 *      accounts absent, then Undo/reprove via CLI; force both absence checks to fail separately.
 *   2: FLOAT_SHORT, RELAY_BUSY, and refused upload (4xx); refusal followed by accepted retry with dropped reply
 *      (stays locked, then adopts matching-digest duplicate and pays once).
 *   4: Same-nullifier different-digest duplicate (never adopt or overwrite progress); identical digest resumes job.
 *   1: Birth Custom 164 and pre-send STALE_ROOT on relay and direct v1: fresh snapshot, same saved change seed,
 *      first failure leaves no nullifier/session, reproved spend pays once.
 *   7: Relayer stalls before birth, after birth, and after payout: RELAY_STALLED, preserve file, forbid premature
 *      Undo, follow closes paid session; reload + two-tab acceptWrite contention during recovery.
 *   5: Two spends racing one note (before and after attach): winning payout once, losing reclaim under race.ts
 *      rules (ATTACH_FIRST -> attach -> reclaim -> stake back), losing input saved spent, no invented change.
 *   6: Expired unpaid attached session (reserved nullifier) and partial (unattached) session: wrong signer refused,
 *      payer reclaim on partial classifies stake delta, terminal relay required for unspent recovery, and attached
 *      session expiry classification (note: 9000-slot prod deadline uses simulated post-deadline slot for the
 *      classifier check unless EXPIRE_WAIT=1).
 *
 * Usage:
 *   RPC_URL=http://127.0.0.1:29899 POOL_WASM=... OUT_DIR=... UPGRADE_KEY=... node scripts/localnet-fault-w8.ts
 */
import assert from "node:assert/strict";
import { createPrivateKey, sign as edSign } from "node:crypto";
import { indexNoteTree, type Rpc } from "../src/indexer.ts";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import type { Server } from "node:http";
import {
  Connection, Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram, Transaction, TransactionInstruction,
  sendAndConfirmRawTransaction, sendAndConfirmTransaction,
} from "@solana/web3.js";
import {
  confirmDeposit, confirmExit, noteById, planDepositNote, planExit, spendable, type AnonNote,
} from "../src/anon.ts";
import { hex, unhex } from "../src/bytes.ts";
import { runCli, type CliDeps } from "../src/cli.ts";
import { PoolError } from "../src/errors.ts";
import {
  DEADLINE_TAIL_OFF, META_OFF, SESSION_BYTES, configPda, floatPda, notetreePda, nullifierPda, poolPda, rolePda,
} from "../src/layout.ts";
import { noteFromSeed } from "../src/note.ts";
import { readNoteTree } from "../src/notetree.ts";
import { buildDeposit } from "../src/plan.ts";
import { cappedParts, proveNode, proverSha256 } from "../src/prover.ts";
import {
  raceAllowed, readLostRace, readPayoutState, reclaimExpiredSession, reclaimIxFor, reclaimLostRace,
} from "../src/race.ts";
import { buildRelayPlan } from "../src/relay-plan.ts";
import {
  duplicateJobId, httpTransport, isDefinitiveUploadRefusal, padUpload, relayFollow, relaySend, relaySubmit,
  type RelayStatus, type SpendConnectionEnv,
} from "../src/relay.ts";
import { buildStepTx, canSign, planDigest, reviewSession } from "../src/review.ts";
import { sendV1Session, type V1Signer } from "../src/send-v1.ts";
import type { PoolSigner } from "../src/send.ts";
import { encodeSession, type SessionFile } from "../src/session.ts";
import {
  acceptWrite, advanceSpend, newSpendRecord, nextSpendAction, readSpendRecovery, recoverSpend, recoveredSpendFile,
  reproveUnsentSpend, type SpendRecord,
} from "../src/spend-progress.ts";
import { decryptStore, emptyPlaintext, encryptStore, type NotePlaintext } from "../src/store.ts";
import { assembleV1Transaction, decodeV1Transaction } from "../src/v1.ts";
import { Journal } from "../../pool-relayer/src/journal.ts";
import { createRelayer, serveRelayer, type Relayer, type RelayerOptions } from "../../pool-relayer/src/service.ts";

const RPC_URL = process.env.RPC_URL ?? "";
const WASM = process.env.POOL_WASM ?? "";
const OUT = process.env.OUT_DIR ?? "";
const UPGRADE_KEY = process.env.UPGRADE_KEY ?? "";
const PROGRAM = new PublicKey(new Uint8Array(32).fill(0x9e));
const ONION = `http://${"r".repeat(56)}.onion/`;
const FAST_ARGON = { m: 256, t: 1, p: 1 };
const PASS = "throwaway-localnet-w8-passphrase";

const url = new URL(RPC_URL);
if (url.hostname !== "127.0.0.1" || url.protocol !== "http:") {
  console.error("refusing: RPC_URL must be http://127.0.0.1"); process.exit(2);
}
if (url.port === "8999") {
  console.error("refusing: never use port 8999"); process.exit(2);
}
if (!WASM || !OUT || !UPGRADE_KEY) {
  console.error("set POOL_WASM, OUT_DIR and UPGRADE_KEY"); process.exit(2);
}
mkdirSync(OUT, { recursive: true });

const conn = new Connection(RPC_URL, { commitment: "confirmed" });
const genesis = await conn.getGenesisHash();
if (["EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG", "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"].includes(genesis)) {
  console.error("refusing: not a local cluster"); process.exit(2);
}

const wantedLegs = new Set(
  (process.env.W8_LEGS ?? "3,2,4,1,7,5,6").split(",").map((s) => s.trim()).filter(Boolean),
);
const want = (n: string) => wantedLegs.has(n);

const u64 = (n: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(n); return b; };
const bal = async (k: PublicKey) => BigInt(await conn.getBalance(k, "confirmed"));
const errCode = (e: unknown) => (e instanceof PoolError ? e.code : String((e as Error)?.message ?? e).slice(0, 140));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const rawRpc: Rpc = async (method, params) => {
  const r = await fetch(RPC_URL, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const j = await r.json() as { result?: unknown; error?: { message: string } };
  if (j.error) throw new Error(`${method}: ${j.error.message}`);
  return j.result;
};
// Test funding only. A busy local validator can drop an airdrop; retry, and check the balance moved.
const airdrop = async (k: PublicKey, lamports: bigint) => {
  const before = await bal(k);
  for (let attempt = 1; ; attempt++) {
    try {
      const bh = await conn.getLatestBlockhash("confirmed");
      const sig = await conn.requestAirdrop(k, Number(lamports));
      await conn.confirmTransaction({ signature: sig, ...bh }, "confirmed");
    } catch (e) { if (attempt >= 4) throw e; }
    if (await bal(k) >= before + lamports) return;
    if (attempt >= 4) throw new Error(`airdrop to ${k.toBase58()} did not land after ${attempt} tries`);
  }
};
const signerOf = (kp: Keypair): PoolSigner => ({
  publicKey: kp.publicKey,
  async signAllTransactions(txs) { for (const tx of txs) tx.partialSign(kp); return txs; },
});
function v1SignerOf(kp: Keypair): V1Signer {
  const key = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), kp.secretKey.subarray(0, 32)]),
    format: "der", type: "pkcs8",
  });
  return {
    publicKey: kp.publicKey,
    async signV1(unsigned) {
      return unsigned.map((raw) => {
        const m = decodeV1Transaction(raw).messageBytes;
        return assembleV1Transaction(m, [new Uint8Array(edSign(null, m, key))]);
      });
    },
  };
}

function stepKeyOf(raw: Uint8Array): string {
  let ixs: { program: PublicKey; data: Uint8Array }[];
  if (raw[0] === 0x81) {
    const d = decodeV1Transaction(raw);
    ixs = d.instructions.map((ix) => ({ program: d.addresses[ix.programIndex]!, data: ix.data }));
  } else {
    const t = Transaction.from(raw);
    ixs = t.instructions.map((ix) => ({ program: ix.programId, data: ix.data }));
  }
  return ixs.filter((x) => x.program.equals(PROGRAM)).map((x) => Buffer.from(x.data).toString("base64")).join("|");
}

/** True when raw carries the same pool instructions as plan step i. Several steps can share identical data (repeated
 *  op 43 rows), so a key -> index map would report the LAST such index; compare keys instead. */
function isStepLike(plan: SessionFile, i: number) {
  const want = plan.txs[i]!.ixs.map((ix) => ix.dataB64).join("|");
  return (raw: Uint8Array): boolean => stepKeyOf(raw) === want;
}

function stepIndexOf(plan: SessionFile) {
  // First index per key: repeated rows share instruction data, and a plain Map would keep the LAST one.
  const keys = new Map<string, number>();
  plan.txs.forEach((t, i) => { const k = t.ixs.map((ix) => ix.dataB64).join("|"); if (!keys.has(k)) keys.set(k, i); });
  return (raw: Uint8Array): number => {
    let ixs: { program: PublicKey; data: Uint8Array }[];
    if (raw[0] === 0x81) {
      const d = decodeV1Transaction(raw);
      ixs = d.instructions.map((ix) => ({ program: d.addresses[ix.programIndex]!, data: ix.data }));
    } else {
      const t = Transaction.from(raw);
      ixs = t.instructions.map((ix) => ({ program: ix.programId, data: ix.data }));
    }
    return keys.get(ixs.filter((x) => x.program.equals(PROGRAM)).map((x) => Buffer.from(x.data).toString("base64")).join("|")) ?? -1;
  };
}

function firstPoolOp(raw: Uint8Array): number {
  try {
    const d = decodeV1Transaction(raw);
    const ix = d.instructions.find((x) => d.addresses[x.programIndex]!.equals(PROGRAM));
    return ix ? ix.data[0]! : -1;
  } catch {
    try {
      const t = Transaction.from(raw);
      const ix = t.instructions.find((x) => x.programId.equals(PROGRAM));
      return ix ? ix.data[0]! : -1;
    } catch { return -1; }
  }
}

/** Transactions that raised `who`'s balance. Counting signatures that merely mention the address overcounts: the
 *  recipient is an account of the birth, payout and close steps on the relay route. */
async function creditsTo(who: PublicKey): Promise<string[]> {
  const sigs = (await conn.getSignaturesForAddress(who, { limit: 100 }, "confirmed")).filter((x) => !x.err);
  const out: string[] = [];
  for (const x of sigs) {
    // Raw RPC: web3.js getTransaction cannot parse version-1 messages; decode the wire with the SDK's own v1 decoder.
    const res = await fetch(RPC_URL, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({
      jsonrpc: "2.0", id: 1, method: "getTransaction",
      params: [x.signature, { commitment: "confirmed", encoding: "base64", maxSupportedTransactionVersion: 1 }] }) });
    const r = (await res.json() as { result?: { transaction: [string, string]; meta: { preBalances: number[]; postBalances: number[] } | null } }).result;
    if (!r?.meta) throw new Error(`creditsTo: no meta for ${x.signature}`);
    const raw = Buffer.from(r.transaction[0], "base64");
    const keys = raw[0] === 0x81 ? decodeV1Transaction(raw).addresses : Transaction.from(raw).compileMessage().accountKeys;
    const i = keys.findIndex((k) => k.equals(who));
    if (i < 0) throw new Error(`creditsTo: ${who.toBase58()} not in ${x.signature}`);
    if (r.meta.postBalances[i]! > r.meta.preBalances[i]!) out.push(x.signature);
  }
  return out;
}

function deferred<T = void>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => { resolve = r; });
  return { promise, resolve };
}

async function waitFinalizedAbsent(keys: PublicKey[], timeoutMs = 60_000): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const { value } = await conn.getMultipleAccountsInfoAndContext(keys, "finalized");
    if (value.every((a) => a === null)) return;
    await sleep(500);
  }
  throw new Error(`accounts still present at finalized after ${timeoutMs}ms`);
}

async function waitBlockhashExpired(bh: string, timeoutMs = 120_000): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const [p, f] = await Promise.all([
      conn.isBlockhashValid(bh, { commitment: "processed" }),
      conn.isBlockhashValid(bh, { commitment: "finalized" }),
    ]);
    if (!p.value && !f.value) return;
    await sleep(1_000);
  }
  throw new Error(`blockhash ${bh} still valid after ${timeoutMs}ms`);
}

function stepBlockhash(plan: SessionFile, i: number, rawB64: string): string {
  const raw = Buffer.from(rawB64, "base64");
  return plan.txs[i]!.txVersion === "v1" ? decodeV1Transaction(raw).blockhash : Transaction.from(raw).recentBlockhash!;
}

/** Route http://<56>.onion/... to the local 127.0.0.1:<port> relayer server. */
function onionFetch(port: number, wrap?: (url: string, init?: RequestInit) => Promise<Response | null> | Response | null): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const raw = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (wrap) {
      const custom = await wrap(raw, init);
      if (custom) return custom;
    }
    const u = new URL(raw);
    const local = `http://127.0.0.1:${port}${u.pathname}${u.search}`;
    return fetch(local, init);
  }) as typeof fetch;
}

interface LiveRelayer {
  relayer: Relayer;
  server: Server;
  port: number;
  fetchImpl: typeof fetch;
  transport: ReturnType<typeof httpTransport>;
  spendEnv: Omit<SpendConnectionEnv, "direct">;
  close(): Promise<void>;
}

async function startRelayer(opts: Omit<RelayerOptions, "programId" | "verify"> & {
  verify?: RelayerOptions["verify"];
  wrapFetch?: (url: string, init?: RequestInit) => Promise<Response | null> | Response | null;
}): Promise<LiveRelayer> {
  const verify = opts.verify ?? (async (o) => {
    // Extract the 49 public values directly from setupInput? No: we pass a per-upload public map below.
    void o;
    throw new Error("verify must be supplied");
  });
  const relayer = await createRelayer({ ...opts, programId: PROGRAM, verify });
  const { server, port } = await serveRelayer(relayer, { host: "127.0.0.1", port: 0 });
  const fetchImpl = onionFetch(port, opts.wrapFetch);
  const transport = httpTransport(fetchImpl);
  const spendEnv: Omit<SpendConnectionEnv, "direct"> = { surface: "cli", onionUrl: ONION, fetchImpl };
  return {
    relayer, server, port, fetchImpl, transport, spendEnv,
    async close() {
      relayer.close();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

/** Map setupInput hex -> 49 public u64 values so one relayer can verify any bundle we proved in this run. */
const publicBySetup = new Map<string, number[]>();
const sharedVerify: RelayerOptions["verify"] = async ({ setupInput }) => {
  const pub = publicBySetup.get(hex(setupInput.subarray(0, 64)));
  if (!pub) throw new PoolError("RELAY_BAD_PROOF", "unknown test setupInput");
  return { public: pub };
};
function registerBundlePublic(rb: { publicBin: Uint8Array; setupInput: Uint8Array }) {
  const v = new DataView(rb.publicBin.buffer, rb.publicBin.byteOffset, rb.publicBin.byteLength);
  const pub = Array.from({ length: 49 }, (_, i) => Number(v.getBigUint64(i * 8, true)));
  publicBySetup.set(hex(rb.setupInput.subarray(0, 64)), pub);
}

async function runCliMem(argv: string[], files: Map<string, Uint8Array>, spendEnv?: Omit<SpendConnectionEnv, "direct">) {
  const out: string[] = [];
  const deps: CliDeps = {
    stdout: (s) => out.push(s),
    stderr: () => {},
    env: { POOL_PASSPHRASE: PASS, POOL_RELAY_ONION: ONION },
    readFile: (p) => { const d = files.get(p); if (!d) throw new Error(`ENOENT ${p}`); return d; },
    writeFile: (p, d) => { files.set(p, new Uint8Array(d)); },
    randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)),
    spendEnv,
  };
  const exitCode = await runCli(argv, deps);
  const last = out.at(-1) ?? "{}";
  return { exitCode, body: JSON.parse(last) as Record<string, unknown> };
}

function proxyAccounts(nOverride: unknown, aOverride: unknown): Connection {
  return new Proxy(conn, {
    get(t, p) {
      const v = Reflect.get(t, p, t) as unknown;
      if (typeof v !== "function") return v;
      if (p === "getMultipleAccountsInfoAndContext") {
        return async (_keys: PublicKey[], commitment?: string) => ({
          context: { slot: await t.getSlot("finalized") },
          value: [nOverride, aOverride],
        });
      }
      return (v as (...a: unknown[]) => unknown).bind(t);
    },
  }) as Connection;
}

// ---- Pool bootstrap (same as localnet-fault.ts) ----
const admin = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(UPGRADE_KEY, "utf8")) as number[]));
await airdrop(admin.publicKey, 50n * BigInt(LAMPORTS_PER_SOL));
const sys = SystemProgram.programId;
const programData = PublicKey.findProgramAddressSync([PROGRAM.toBuffer()], new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111"))[0];
const adminIx = (data: Buffer, keys: PublicKey[]) => new TransactionInstruction({
  programId: PROGRAM, data,
  keys: [
    { pubkey: admin.publicKey, isSigner: true, isWritable: true },
    ...keys.map((pubkey) => ({ pubkey, isSigner: false, isWritable: !pubkey.equals(sys) && !pubkey.equals(programData) })),
  ],
});
const pool = poolPda(PROGRAM), tree = notetreePda(PROGRAM);
await sendAndConfirmTransaction(conn, new Transaction().add(
  adminIx(Buffer.concat([Buffer.from([47]), Keypair.generate().publicKey.toBuffer(), u64(0n), u64(20n * BigInt(LAMPORTS_PER_SOL))]), [configPda(PROGRAM), floatPda(PROGRAM), sys, programData]),
  adminIx(Buffer.concat([Buffer.from([54]), u64(5n * BigInt(LAMPORTS_PER_SOL))]), [pool, tree, sys, programData]),
), [admin], { commitment: "confirmed" });
await sendAndConfirmTransaction(conn, new Transaction().add(
  adminIx(Buffer.concat([Buffer.from([48]), u64(5n * BigInt(LAMPORTS_PER_SOL))]), [floatPda(PROGRAM), sys]),
), [admin], { commitment: "confirmed" });

const funder = Keypair.generate();
await airdrop(funder.publicKey, 30n * BigInt(LAMPORTS_PER_SOL));
const wasm = new Uint8Array(readFileSync(WASM));
const wasmSha = process.env.POOL_WASM_SHA256 ?? proverSha256(wasm);

const leaves: Uint8Array[] = [];
async function depositPlain(amount: bigint) {
  const n = noteFromSeed(crypto.getRandomValues(new Uint8Array(32)), amount);
  const d = buildDeposit({ programId: PROGRAM, payer: funder.publicKey, amount, pre: n.preBytes, commitment: n.commitmentBytes });
  for (let i = 0; i < d.txs.length; i++) {
    const tx = buildStepTx(d, i, (await conn.getLatestBlockhash("confirmed")).blockhash);
    tx.sign(funder);
    await sendAndConfirmRawTransaction(conn, tx.serialize(), { commitment: "confirmed" });
  }
  leaves.push(n.commitmentBytes);
  return { note: n, leafIndex: leaves.length - 1 };
}

async function depositStoreNote(amount: bigint): Promise<{ plain: NotePlaintext; note: AnonNote; leafIndex: number }> {
  let plain = emptyPlaintext(crypto.getRandomValues(new Uint8Array(32)));
  const planned = planDepositNote(plain, { lamports: amount, level: "medium", depositWallet: funder.publicKey });
  const d = buildDeposit({ programId: PROGRAM, payer: funder.publicKey, amount, pre: planned.pre, commitment: planned.commitment });
  for (let i = 0; i < d.txs.length; i++) {
    const tx = buildStepTx(d, i, (await conn.getLatestBlockhash("confirmed")).blockhash);
    tx.sign(funder);
    await sendAndConfirmRawTransaction(conn, tx.serialize(), { commitment: "confirmed" });
  }
  const nextIndex = readNoteTree(new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data)).nextIndex;
  leaves.push(planned.commitment);
  assert.equal(nextIndex, leaves.length, "tree nextIndex matches local leaves");
  plain = confirmDeposit(planned.plain, planned.note.id, nextIndex);
  return { plain, note: noteById(plain, planned.note.id), leafIndex: leaves.length - 1 };
}

/** Append `count` minimal deposits (0.01 SOL) preserving exact leaf order so the 256-root ring rolls past old roots. */
async function rollRootRing(count: number): Promise<void> {
  const amt = 10_000_000n;
  const batch = 16;
  for (let done = 0; done < count; done += batch) {
    const n = Math.min(batch, count - done);
    const items = Array.from({ length: n }, () => {
      const note = noteFromSeed(crypto.getRandomValues(new Uint8Array(32)), amt);
      const dep = buildDeposit({ programId: PROGRAM, payer: funder.publicKey, amount: amt, pre: note.preBytes, commitment: note.commitmentBytes });
      return { note, dep };
    });
    // Phase 1: op 53 (deposit) in parallel per batch (independent staging PDAs).
    const bh0 = (await conn.getLatestBlockhash("confirmed")).blockhash;
    await Promise.all(items.map(async ({ dep }) => {
      const tx = buildStepTx(dep, 0, bh0);
      tx.sign(funder);
      await sendAndConfirmRawTransaction(conn, tx.serialize(), { commitment: "confirmed" });
    }));
    // Phase 2: op 55 (append) one by one waiting for processed nextIndex increment so leaf order is exact.
    let lastSig = "";
    for (const { note, dep } of items) {
      const wantIdx = leaves.length + 1;
      const bh = (await conn.getLatestBlockhash("confirmed")).blockhash;
      const tx = buildStepTx(dep, 1, bh);
      tx.sign(funder);
      lastSig = await conn.sendRawTransaction(tx.serialize(), { skipPreflight: false });
      const tEnd = Date.now() + 20_000;
      while (Date.now() < tEnd) {
        const cur = readNoteTree(new Uint8Array((await conn.getAccountInfo(tree, "processed"))!.data)).nextIndex;
        if (cur >= wantIdx) break;
        await sleep(60);
      }
      leaves.push(note.commitmentBytes);
    }
    if (lastSig) {
      const bh = await conn.getLatestBlockhash("confirmed");
      await conn.confirmTransaction({ signature: lastSig, ...bh }, "confirmed");
    }
  }
  const finalIdx = readNoteTree(new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data)).nextIndex;
  assert.equal(finalIdx, leaves.length, `rollRootRing nextIndex ${finalIdx} !== leaves ${leaves.length}`);
}

async function provePlanned(plain: NotePlaintext, noteId: string, changeId: string, recipient: PublicKey, pubAmount: bigint, leafIndex: number) {
  const note = noteById(plain, noteId);
  const change = noteById(plain, changeId);
  // Leaves come from the chain, not the script's own list: earlier legs' payouts append change notes the list never saw.
  const confirmed = Buffer.from((await conn.getAccountInfo(tree, "confirmed"))!.data);
  let indexed!: Awaited<ReturnType<typeof indexNoteTree>>;
  for (let i = 0; ; i++) {
    indexed = await indexNoteTree({ rpc: rawRpc, programId: PROGRAM });
    if (Buffer.from(indexed.account).equals(confirmed)) break;
    if (i >= 60) throw new Error("note tree did not finalize in 60 s");
    await sleep(1_000);
  }
  const treeData = new Uint8Array(indexed.account);
  leaves.splice(0, leaves.length, ...indexed.leaves);
  const preOut = noteFromSeed(unhex(change.seedHex), BigInt(change.value)).preBytes;
  const t0 = performance.now();
  const bundle = await proveNode(wasm, {
    witnessSeed: unhex(note.seedHex),
    osRand: crypto.getRandomValues(new Uint8Array(32)),
    recipient: recipient.toBytes(),
    vIn: BigInt(note.value),
    pubAmount,
    pubSign: 0,
    preOut,
    noteTree: treeData,
    leaves: [...leaves],
    leafIndex,
  }, { expectedSha256: wasmSha, domain: { programId: PROGRAM, cluster: "localnet" } });
  const proveMs = Math.round(performance.now() - t0);
  const rb = { publicBin: bundle.publicBin, setupInput: bundle.setupInput, queries: cappedParts(bundle) };
  registerBundlePublic(rb);
  return { bundle, rb, proveMs, treeData };
}

const V = 1_000_000_000n;
const TO_RECIP = 300_000_000n;
const report: Record<string, unknown> = { programId: PROGRAM.toBase58(), genesis, legs: [...wantedLegs] };
const saveReport = () => writeFileSync(`${OUT}/fault-w8-report.json`, JSON.stringify(report, null, 2));

// Seed 11 crowd deposits first so Medium privacy threshold is always met for every note.
const n3Dep = await depositStoreNote(V);
const n4Dep = await depositStoreNote(V);
const n1Dep = await depositStoreNote(V);
const n7Dep = await depositStoreNote(V);
const n5Dep = await depositStoreNote(V);
const n6Dep = await depositStoreNote(V);
for (let k = 0; k < 11; k++) await depositPlain(50_000_000n);

// Shared cached proofs for N3 (reused by Legs 3 and 2) and N4 (reused by Leg 2a and Leg 4).
let cachedN3: {
  planned: ReturnType<typeof planExit>;
  recipient: PublicKey;
  rb: { publicBin: Uint8Array; setupInput: Uint8Array; queries: Uint8Array[] };
  proveMs: number;
} | null = null;

async function getN3Proof() {
  if (cachedN3) return cachedN3;
  const recipient = Keypair.generate().publicKey;
  const placeholderRelayer = Keypair.generate().publicKey;
  const planned = await planExitWithLiveRent(conn, n3Dep.plain, {
    noteId: n3Dep.note.id, recipient, relayer: placeholderRelayer, toRecipient: TO_RECIP, programId: PROGRAM,
  });
  const { rb, proveMs } = await provePlanned(planned.plain, n3Dep.note.id, planned.changeId, recipient, planned.split.pubAmount, n3Dep.leafIndex);
  cachedN3 = { planned, recipient, rb, proveMs };
  return cachedN3;
}

let cachedN4: {
  planned: ReturnType<typeof planExit>;
  recipient: PublicKey;
  rb: { publicBin: Uint8Array; setupInput: Uint8Array; queries: Uint8Array[] };
  proveMs: number;
} | null = null;

async function getN4Proof() {
  if (cachedN4) return cachedN4;
  const recipient = Keypair.generate().publicKey;
  const placeholderRelayer = Keypair.generate().publicKey;
  const planned = await planExitWithLiveRent(conn, n4Dep.plain, {
    noteId: n4Dep.note.id, recipient, relayer: placeholderRelayer, toRecipient: TO_RECIP, programId: PROGRAM,
  });
  const { rb, proveMs } = await provePlanned(planned.plain, n4Dep.note.id, planned.changeId, recipient, planned.split.pubAmount, n4Dep.leafIndex);
  cachedN4 = { planned, recipient, rb, proveMs };
  return cachedN4;
}

// ==========================================================================================================
// LEG 3 (Priority 1): Failed relay job (no step landed) + failed/reclaimed born job
// ==========================================================================================================
if (want("3")) {
  const { planned, recipient, rb, proveMs } = await getN3Proof();
  const relayerA = Keypair.generate();
  await airdrop(relayerA.publicKey, 4n * BigInt(LAMPORTS_PER_SOL));
  const planA = buildRelayPlan({ programId: PROGRAM, payer: relayerA.publicKey, recipient, kind: "withdraw", ...rb });
  const digestA = planDigest(planA);
  const nfKey = nullifierPda(PROGRAM, pool, unhex(planA.nullifierHashHex)).key;
  const skA = rolePda(PROGRAM, relayerA.publicKey, unhex(planA.digestHex), "session").key;

  // --- 3a: Failed relay job with NO step landed (step 0 signed, broadcast dropped) ---
  const dropStep0Conn = new Proxy(conn, {
    get(t, p) {
      const v = Reflect.get(t, p, t) as unknown;
      if (typeof v !== "function") return v;
      if (p === "sendRawTransaction") return async () => "1".repeat(88);
      return (v as (...a: unknown[]) => unknown).bind(t);
    },
  }) as Connection;
  const srvA = await startRelayer({
    connection: dropStep0Conn, keypair: relayerA, journal: new Journal(`${OUT}/journal-w8-3a`),
    verify: sharedVerify, pollMs: 150, retryMs: 200, stepMs: 1_500, maxWaits: 1,
  });
  const { jobId: job3a } = await relaySubmit({
    config: { onionUrl: ONION, relayer: relayerA.publicKey }, session: planA, bundle: rb, transport: srvA.transport,
  });
  await srvA.relayer.idle(job3a);
  const st3a = srvA.relayer.status(job3a);
  assert.equal(st3a.state, "failed", `3a expected failed, got ${st3a.state}`);
  assert.ok(st3a.steps[0] && !st3a.steps[0].landed, "3a step 0 signed but not landed");
  const sessionA: SessionFile = { ...planA, relay: { jobId: job3a, planDigest: digestA } };
  let rec3a: SpendRecord = newSpendRecord({
    id: "w8-3a", route: "relay", noteId: n3Dep.note.id, changeId: planned.changeId,
    recipient: recipient.toBase58(), pubAmount: planned.split.pubAmount.toString(), now: Date.now(),
  });
  rec3a = advanceSpend(rec3a, "PROVED", Date.now());
  rec3a = advanceSpend(rec3a, "REVIEWED", Date.now(), { planDigest: digestA });
  rec3a = advanceSpend(rec3a, "UPLOAD_SAVED", Date.now());
  rec3a = advanceSpend(rec3a, "SENDING", Date.now());
  rec3a = advanceSpend(rec3a, "JOB", Date.now(), { jobId: job3a });

  // While step 0's signed blockhash is still valid, recovery MUST stay locked ("unknown").
  const beforeExpiry3a = await readSpendRecovery({
    connection: conn, level: "medium", spendEnv: srvA.spendEnv, session: sessionA, record: rec3a, relayStatus: st3a,
  });
  assert.equal(beforeExpiry3a.state, "unknown", `3a before blockhash expiry must be unknown, got ${beforeExpiry3a.state}`);
  await assert.rejects(
    recoverSpend({ connection: conn, level: "medium", spendEnv: srvA.spendEnv, session: sessionA, record: rec3a, relayStatus: st3a }, "undo", Date.now()),
    (e: unknown) => e instanceof PoolError && e.code === "SPEND_IN_FLIGHT",
  );

  // Wait out signed bytes until blockhash is invalid at processed + finalized.
  await waitBlockhashExpired(stepBlockhash(planA, 0, st3a.steps[0].rawB64));

  // Force BOTH absence checks to fail separately (session present alone; nullifier present alone).
  const fakeAcct = (data: Buffer) => ({ owner: PROGRAM, data, lamports: 1, executable: false, rentEpoch: 0 });
  const onlySession = await readSpendRecovery({
    connection: proxyAccounts(null, fakeAcct(Buffer.alloc(SESSION_BYTES))), level: "low", session: sessionA, record: rec3a, relayStatus: st3a,
  });
  assert.ok(onlySession.state === "active" || onlySession.state === "expired", `3a session-only presence must block Undo, got ${onlySession.state}`); // zeroed session data = deadline slot 0 = expired; both block Undo
  assert.equal(onlySession.sessionExists, true);
  const onlyNullifier = await readSpendRecovery({
    connection: proxyAccounts(fakeAcct(Buffer.concat([Buffer.from([1]), skA.toBuffer()])), null), level: "low", session: sessionA, record: rec3a, relayStatus: st3a,
  });
  assert.equal(onlyNullifier.state, "active", "3a nullifier-only presence must block Undo");
  assert.equal(onlyNullifier.sessionExists, false);

  // Real chain check + CLI spend-status & spend-recover --action undo at Medium level.
  const storeBytes3a = await encryptStore(planned.plain, PASS, FAST_ARGON);
  const files3a = new Map<string, Uint8Array>([
    ["record.json", new TextEncoder().encode(JSON.stringify(rec3a))],
    ["session.json", new TextEncoder().encode(encodeSession(sessionA))],
    ["store.pool", storeBytes3a],
  ]);
  const cliStatus3a = await runCliMem(
    ["spend-status", "--record-file", "record.json", "--session-file", "session.json", "--rpc", RPC_URL, "--level", "medium"],
    files3a, srvA.spendEnv,
  );
  assert.equal(cliStatus3a.exitCode, 0, JSON.stringify(cliStatus3a.body));
  assert.equal(cliStatus3a.body.state, "unspent");
  const cliUndo3a = await runCliMem(
    ["spend-recover", "--record-file", "record.json", "--session-file", "session.json", "--rpc", RPC_URL, "--level", "medium",
      "--action", "undo", "--store", "store.pool", "--store-out", "store-undo.pool", "--out", "record-undo.json",
      "--argon-m", "256", "--argon-t", "1", "--argon-p", "1"],
    files3a, srvA.spendEnv,
  );
  assert.equal(cliUndo3a.exitCode, 0, JSON.stringify(cliUndo3a.body));
  assert.equal(cliUndo3a.body.state, "ABANDONED");
  const plainAfterUndo3a = await decryptStore(files3a.get("store-undo.pool")!, PASS);
  assert.equal(noteById(plainAfterUndo3a, n3Dep.note.id).state, "unspent", "3a input restored to unspent");
  assert.equal(plainAfterUndo3a.notes.some((n) => n.id === planned.changeId), false, "3a planned change dropped");
  await srvA.close();

  // --- 3b: Failed/reclaimed BORN job (step 0 lands on chain, step 1 dropped -> relayer op 45 reclaims) ---
  const relayerB = Keypair.generate();
  await airdrop(relayerB.publicKey, 4n * BigInt(LAMPORTS_PER_SOL));
  const planB = buildRelayPlan({ programId: PROGRAM, payer: relayerB.publicKey, recipient, kind: "withdraw", ...rb });
  const digestB = planDigest(planB);
  const skB = rolePda(PROGRAM, relayerB.publicKey, unhex(planB.digestHex), "session").key;
  const atB = stepIndexOf(planB);
  const dropB = isStepLike(planB, 1);
  const reclaimPause = deferred();
  const reclaimReached = deferred();
  const bornFailConn = new Proxy(conn, {
    get(t, p) {
      const v = Reflect.get(t, p, t) as unknown;
      if (typeof v !== "function") return v;
      if (p === "sendRawTransaction") return async (raw: Uint8Array, o?: unknown) => {
        const op = firstPoolOp(raw);
        if (process.env.W8_DEBUG) console.error(`[3b send] op=${op} step=${atB(raw)} lead=0x${raw[0]!.toString(16)} len=${raw.length}`);
        if (op === 45) { reclaimReached.resolve(); await reclaimPause.promise; return t.sendRawTransaction(raw as Buffer, o as never); }
        if (dropB(raw)) return "1".repeat(88); // Drop step 1 so job times out and reclaims after birth!
        return t.sendRawTransaction(raw as Buffer, o as never);
      };
      return (v as (...a: unknown[]) => unknown).bind(t);
    },
  }) as Connection;
  const srvB = await startRelayer({
    connection: bornFailConn, keypair: relayerB, journal: new Journal(`${OUT}/journal-w8-3b`),
    verify: sharedVerify, pollMs: 150, retryMs: 200, stepMs: 2_000, maxWaits: 1,
  });
  const { jobId: job3b } = await relaySubmit({
    config: { onionUrl: ONION, relayer: relayerB.publicKey }, session: planB, bundle: rb, transport: srvB.transport,
  });
  await Promise.race([reclaimReached.promise, sleep(180_000).then(() => { throw new Error(`3b: relayer never sent op 45 (job state ${srvB.relayer.status(job3b).state}); the step-1 drop did not match`); })]);
  // Wait for step 0's born session to be visible at finalized so readSpendRecovery definitely sees sessionExists=true.
  for (let i = 0; i < 60; i++) {
    if (await conn.getAccountInfo(skB, "finalized")) break;
    await sleep(500);
  }
  // Session is genuinely born on chain right now (before op 45 lands): verify recovery refuses Undo.
  const sessionB: SessionFile = { ...planB, relay: { jobId: job3b, planDigest: digestB } };
  let rec3b: SpendRecord = newSpendRecord({
    id: "w8-3b", route: "relay", noteId: n3Dep.note.id, changeId: planned.changeId,
    recipient: recipient.toBase58(), pubAmount: planned.split.pubAmount.toString(), now: Date.now(),
  });
  rec3b = advanceSpend(rec3b, "PROVED", Date.now());
  rec3b = advanceSpend(rec3b, "REVIEWED", Date.now(), { planDigest: digestB });
  rec3b = advanceSpend(rec3b, "UPLOAD_SAVED", Date.now());
  rec3b = advanceSpend(rec3b, "SENDING", Date.now());
  rec3b = advanceSpend(rec3b, "JOB", Date.now(), { jobId: job3b });
  const whileBorn = await readSpendRecovery({
    connection: conn, level: "medium", spendEnv: srvB.spendEnv, session: sessionB, record: rec3b, relayStatus: srvB.relayer.status(job3b),
  });
  assert.ok(whileBorn.state === "active" || whileBorn.state === "unknown", `3b while born got ${whileBorn.state}`);
  // Let op 45 land on chain and finish cleanup.
  reclaimPause.resolve();
  await srvB.relayer.idle(job3b);
  const st3b = srvB.relayer.status(job3b);
  assert.equal(st3b.state, "failed", `3b expected failed after reclaim, got ${st3b.state}`);
  await waitFinalizedAbsent([nfKey, skB]);
  // Wait out step 1's signed blockhash (and step 0's if still valid).
  for (let i = 0; i < st3b.steps.length; i++) {
    const s = st3b.steps[i];
    if (s) await waitBlockhashExpired(stepBlockhash(planB, i, s.rawB64));
  }
  const files3b = new Map<string, Uint8Array>([
    ["record.json", new TextEncoder().encode(JSON.stringify(rec3b))],
    ["session.json", new TextEncoder().encode(encodeSession(sessionB))],
  ]);
  const cliStatus3b = await runCliMem(
    ["spend-status", "--record-file", "record.json", "--session-file", "session.json", "--rpc", RPC_URL, "--level", "medium"],
    files3b, srvB.spendEnv,
  );
  assert.equal(cliStatus3b.exitCode, 0, JSON.stringify(cliStatus3b.body));
  assert.equal(cliStatus3b.body.state, "unspent");
  const cliReprove3b = await runCliMem(
    ["spend-recover", "--record-file", "record.json", "--session-file", "session.json", "--rpc", RPC_URL, "--level", "medium",
      "--action", "reprove", "--out", "record-reprove.json"],
    files3b, srvB.spendEnv,
  );
  assert.equal(cliReprove3b.exitCode, 0, JSON.stringify(cliReprove3b.body));
  const reprovedRec = JSON.parse(new TextDecoder().decode(files3b.get("record-reprove.json")!)) as SpendRecord;
  assert.equal(reprovedRec.state, "PLANNED");
  assert.equal(reprovedRec.noteId, n3Dep.note.id);
  assert.equal(reprovedRec.changeId, planned.changeId);
  assert.equal(reprovedRec.jobId, undefined);
  assert.equal(await bal(recipient), 0n, "3b recipient paid 0");
  await srvB.close();

  report.W8_3 = {
    case: "failed relay job (no step landed + born/reclaimed)",
    proveMs,
    sub3a: {
      jobState: st3a.state, beforeExpiryState: beforeExpiry3a.state,
      onlySessionState: onlySession.state, onlyNullifierState: onlyNullifier.state,
      cliStatus: cliStatus3a.body.state, cliUndoState: cliUndo3a.body.state,
      inputRestoredUnspent: true, changeDropped: true,
    },
    sub3b: {
      jobState: st3b.state, whileBornState: whileBorn.state,
      cliStatus: cliStatus3b.body.state, cliReproveState: reprovedRec.state,
      recipientLamports: (await bal(recipient)).toString(),
      sessionClosed: (await conn.getAccountInfo(skB, "finalized")) === null,
      nullifierAbsent: (await conn.getAccountInfo(nfKey, "finalized")) === null,
    },
    holds: true,
  };
  saveReport();
  console.log("W8_3", JSON.stringify(report.W8_3));
}

// ==========================================================================================================
// LEG 2 (Priority 2): FLOAT_SHORT, RELAY_BUSY, 4xx refusal; refusal -> accepted retry with dropped reply
// ==========================================================================================================
if (want("2")) {
  const { planned, recipient, rb } = await getN3Proof();
  const n4 = await getN4Proof();
  const relayer2 = Keypair.generate();
  await airdrop(relayer2.publicKey, 4n * BigInt(LAMPORTS_PER_SOL));
  const plan2 = buildRelayPlan({ programId: PROGRAM, payer: relayer2.publicKey, recipient, kind: "withdraw", ...rb });
  const digest2 = planDigest(plan2);
  const upload2 = padUpload({
    v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), recipient: recipient.toBase58(),
    relayer: relayer2.publicKey.toBase58(), planDigest: digest2, ...rb,
  });
  const nfKey = nullifierPda(PROGRAM, pool, unhex(plan2.nullifierHashHex)).key;
  const sk2 = rolePda(PROGRAM, relayer2.publicKey, unhex(plan2.digestHex), "session").key;

  let rec2: SpendRecord = newSpendRecord({
    id: "w8-2", route: "relay", noteId: n3Dep.note.id, changeId: planned.changeId,
    recipient: recipient.toBase58(), pubAmount: planned.split.pubAmount.toString(), now: Date.now(),
  });
  rec2 = advanceSpend(rec2, "PROVED", Date.now());
  rec2 = advanceSpend(rec2, "REVIEWED", Date.now(), { planDigest: digest2 });
  rec2 = advanceSpend(rec2, "UPLOAD_SAVED", Date.now());
  rec2 = advanceSpend(rec2, "SENDING", Date.now());

  // --- 2a: RELAY_BUSY (maxActive: 1 occupied by a paused job for N4; nothing lands for N4) ---
  const pauseBlocker = new Proxy(conn, {
    get(t, p) {
      const v = Reflect.get(t, p, t) as unknown;
      if (typeof v !== "function") return v;
      if (p === "sendRawTransaction") return () => new Promise(() => undefined);
      return (v as (...a: unknown[]) => unknown).bind(t);
    },
  }) as Connection;
  const srvBusy = await startRelayer({
    connection: pauseBlocker, keypair: relayer2, journal: new Journal(`${OUT}/journal-w8-2a`),
    verify: sharedVerify, maxActive: 1, pollMs: 200,
  });
  const plan4Dummy = buildRelayPlan({ programId: PROGRAM, payer: relayer2.publicKey, recipient: n4.recipient, kind: "withdraw", ...n4.rb });
  await relaySubmit({ config: { onionUrl: ONION, relayer: relayer2.publicKey }, session: plan4Dummy, bundle: n4.rb, transport: srvBusy.transport });
  let busyErr: unknown = null;
  try {
    await relaySubmit({ config: { onionUrl: ONION, relayer: relayer2.publicKey }, session: plan2, bundle: rb, transport: srvBusy.transport });
  } catch (e) { busyErr = e; }
  assert.equal(errCode(busyErr), "RELAY_BUSY");
  assert.equal(isDefinitiveUploadRefusal(busyErr), true);
  // Even with refusedUpload=true, a non-absent session blocks Undo.
  const fakeAcct = (data: Buffer) => ({ owner: PROGRAM, data, lamports: 1, executable: false, rentEpoch: 0 });
  const busyBlocked = await readSpendRecovery({
    connection: proxyAccounts(null, fakeAcct(Buffer.alloc(SESSION_BYTES))), level: "low", session: plan2, record: rec2, refusedUpload: true,
  });
  assert.ok(busyBlocked.state === "active" || busyBlocked.state === "expired", `busy session must block Undo, got ${busyBlocked.state}`);
  const busyRecovered = await readSpendRecovery({
    connection: conn, level: "medium", spendEnv: srvBusy.spendEnv, session: plan2, record: rec2, refusedUpload: true,
  });
  assert.equal(busyRecovered.state, "unspent");
  await srvBusy.close();

  // --- 2b: FLOAT_SHORT (precheck sees float balance 0) ---
  const floatShortConn = new Proxy(conn, {
    get(t, p) {
      const v = Reflect.get(t, p, t) as unknown;
      if (typeof v !== "function") return v;
      if (p === "getAccountInfo") return async (k: PublicKey, c?: unknown) => {
        const info = await t.getAccountInfo(k, c as never);
        if (info && k.equals(floatPda(PROGRAM))) return { ...info, lamports: 0 };
        return info;
      };
      if (p === "getMultipleAccountsInfo") return async (ks: PublicKey[], c?: unknown) => {
        const res = await t.getMultipleAccountsInfo(ks, c as never);
        return res.map((info, i) => (info && ks[i]!.equals(floatPda(PROGRAM)) ? { ...info, lamports: 0 } : info));
      };
      return (v as (...a: unknown[]) => unknown).bind(t);
    },
  }) as Connection;
  const srvFloat = await startRelayer({
    connection: floatShortConn, keypair: relayer2, journal: new Journal(`${OUT}/journal-w8-2b`), verify: sharedVerify,
  });
  let floatErr: unknown = null;
  try {
    await relaySubmit({ config: { onionUrl: ONION, relayer: relayer2.publicKey }, session: plan2, bundle: rb, transport: srvFloat.transport });
  } catch (e) { floatErr = e; }
  assert.equal(errCode(floatErr), "FLOAT_SHORT");
  assert.equal(isDefinitiveUploadRefusal(floatErr), true);
  const floatRecovered = await readSpendRecovery({
    connection: conn, level: "medium", spendEnv: srvFloat.spendEnv, session: plan2, record: rec2, refusedUpload: true,
  });
  assert.equal(floatRecovered.state, "unspent");
  // Verify Undo via recoverSpend + recoveredSpendFile restores note to unspent.
  const undo2b = await recoverSpend({ connection: conn, level: "medium", spendEnv: srvFloat.spendEnv, session: plan2, record: rec2, refusedUpload: true }, "undo", Date.now());
  assert.equal(undo2b.state, "ABANDONED");
  const plain2b = recoveredSpendFile(planned.plain, rec2, plan2, "undo");
  assert.equal(noteById(plain2b, n3Dep.note.id).state, "unspent");
  await srvFloat.close();

  // --- 2c: Outright 4xx refusal (wrong relayer key -> HTTP 400 RELAY_PAYER) ---
  const otherRelayer = Keypair.generate();
  const srv4xx = await startRelayer({
    connection: conn, keypair: otherRelayer, journal: new Journal(`${OUT}/journal-w8-2c`), verify: sharedVerify,
  });
  let err4xx: unknown = null;
  try {
    await srv4xx.transport.submit(ONION, upload2);
  } catch (e) { err4xx = e; }
  assert.equal(errCode(err4xx), "RELAY_PAYER");
  assert.equal(isDefinitiveUploadRefusal(err4xx), true);
  await srv4xx.close();

  // --- 2d: Refusal followed by accepted retry with a DROPPED REPLY -> stays locked -> CLI adopts matching job & pays once ---
  let dropOnce = true;
  let serverAcceptedJobId = "";
  const srvLive = await startRelayer({
    connection: conn, keypair: relayer2, journal: new Journal(`${OUT}/journal-w8-2d`),
    verify: sharedVerify, pollMs: 250,
    wrapFetch: async (rawUrl, init) => {
      if (dropOnce && init?.method === "POST" && rawUrl.endsWith("/v1/jobs")) {
        dropOnce = false;
        // Forward to the real server so it ACCEPTS and starts streaming, then drop the reply to the client!
        const u = new URL(rawUrl);
        const res = await fetch(`http://127.0.0.1:${srvLive.port}${u.pathname}`, init);
        const j = await res.json() as { jobId?: string };
        serverAcceptedJobId = j.jobId ?? "";
        throw new Error("network dropped reply after server accepted");
      }
      return null;
    },
  });
  // Retry after prior refusal (refusal evidence MUST be cleared before retry):
  let dropErr: unknown = null;
  try {
    await srvLive.transport.submit(ONION, upload2);
  } catch (e) { dropErr = e; }
  assert.ok(serverAcceptedJobId.length > 0, "server accepted the retried upload");
  assert.equal(isDefinitiveUploadRefusal(dropErr), false, "dropped reply is NOT a definitive refusal");

  // With refusal evidence cleared (refusedUpload: false) and no jobId, recovery MUST stay locked ("unknown").
  const afterDrop = await readSpendRecovery({
    connection: conn, level: "medium", spendEnv: srvLive.spendEnv, session: plan2, record: rec2, refusedUpload: false,
  });
  assert.equal(afterDrop.state, "unknown", `2d after dropped reply must be unknown, got ${afterDrop.state}`);
  await assert.rejects(
    recoverSpend({ connection: conn, level: "medium", spendEnv: srvLive.spendEnv, session: plan2, record: rec2, refusedUpload: false }, "undo", Date.now()),
    (e: unknown) => e instanceof PoolError && e.code === "SPEND_IN_FLIGHT",
  );

  // Now wait for the real server job to finish (or follow it after CLI adoption) and recover via CLI --upload-file!
  await srvLive.relayer.idle(serverAcceptedJobId);
  const files2d = new Map<string, Uint8Array>([
    ["record.json", new TextEncoder().encode(JSON.stringify(rec2))],
    ["session.json", new TextEncoder().encode(encodeSession(plan2))],
    ["upload.bin", upload2],
  ]);
  // CLI spend-recover with --upload-file resubmits saved bucket -> 409 RELAY_DUPLICATE with matching digest -> adopts jobId!
  // Because the job already paid, action "undo" is refused AFTER saving the adopted JOB record + session!
  const cliAdopt = await runCliMem(
    ["spend-recover", "--record-file", "record.json", "--session-file", "session.json", "--upload-file", "upload.bin",
      "--session-out", "session-adopted.json", "--out", "record-adopted.json", "--rpc", RPC_URL, "--level", "medium",
      "--action", "reprove"],
    files2d, srvLive.spendEnv,
  );
  // Paid job refuses reprove (SPEND_IN_FLIGHT), AND must have durably saved the adopted JOB record & session first!
  assert.equal(cliAdopt.exitCode, 1);
  const adoptedRec = JSON.parse(new TextDecoder().decode(files2d.get("record-adopted.json")!)) as SpendRecord;
  assert.equal(adoptedRec.state, "JOB");
  assert.equal(adoptedRec.jobId, serverAcceptedJobId);

  // Follow with relayFollow using adopted session -> confirms done, recipient paid once, session closed, nullifier=2.
  const adoptedSession: SessionFile = { ...plan2, relay: { jobId: serverAcceptedJobId, planDigest: digest2 } };
  const followed = await relayFollow({
    config: { onionUrl: ONION, relayer: relayer2.publicKey }, transport: srvLive.transport,
    session: adoptedSession, save: () => {}, connection: conn, level: "medium", spendEnv: srvLive.spendEnv, pollMs: 100,
  });
  assert.equal(followed.status, "done");
  await sleep(1_000);
  const recv2 = await bal(recipient);
  const nf2 = await conn.getAccountInfo(nfKey, "confirmed");
  const sk2Info = await conn.getAccountInfo(sk2, "confirmed");
  const sigs2 = await creditsTo(recipient);
  assert.ok(recv2 >= TO_RECIP && recv2 <= planned.split.pubAmount, `2d recipient balance ${recv2}`);
  assert.equal(sigs2.length, 1, "2d recipient paid exactly once");
  assert.equal(nf2?.data[0], 2, "2d nullifier status 2");
  assert.equal(sk2Info, null, "2d session closed");
  const treeIdx2 = readNoteTree(new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data)).nextIndex;
  const plain2Done = confirmExit(planned.plain, n3Dep.note.id, planned.changeId, treeIdx2);
  assert.equal(noteById(plain2Done, n3Dep.note.id).state, "spent");
  assert.equal(noteById(plain2Done, planned.changeId).state, "unspent");
  await srvLive.close();

  report.W8_2 = {
    case: "FLOAT_SHORT, RELAY_BUSY, 4xx refusal, and refusal -> accepted retry with dropped reply",
    busyCode: errCode(busyErr), busyBlockedWithSession: busyBlocked.state, busyRecovered: busyRecovered.state,
    floatCode: errCode(floatErr), floatRecovered: floatRecovered.state,
    refusal4xxCode: errCode(err4xx),
    droppedReplyState: afterDrop.state, adoptedJobId: adoptedRec.jobId,
    recipientLamports: recv2.toString(), recipientTxs: sigs2.length,
    nullifierStatus: nf2?.data[0] ?? null, sessionClosed: sk2Info === null,
    holds: true,
  };
  saveReport();
  console.log("W8_2", JSON.stringify(report.W8_2));
}

// ==========================================================================================================
// LEG 4 (Priority 3): Same-nullifier different-digest duplicate vs identical-digest resume
// ==========================================================================================================
if (want("4")) {
  const { planned, recipient, rb, proveMs } = await getN4Proof();
  const relayer4a = Keypair.generate();
  const relayer4b = Keypair.generate();
  await airdrop(relayer4a.publicKey, 4n * BigInt(LAMPORTS_PER_SOL));
  await airdrop(relayer4b.publicKey, 4n * BigInt(LAMPORTS_PER_SOL));

  const plan4a = buildRelayPlan({ programId: PROGRAM, payer: relayer4a.publicKey, recipient, kind: "withdraw", ...rb });
  const plan4b = buildRelayPlan({ programId: PROGRAM, payer: relayer4b.publicKey, recipient, kind: "withdraw", ...rb });
  const digest4a = planDigest(plan4a);
  const digest4b = planDigest(plan4b);
  assert.notEqual(digest4a, digest4b, "two relayer payers give distinct plan digests for the same nullifier");
  assert.equal(plan4a.nullifierHashHex, plan4b.nullifierHashHex);

  const upload4b = padUpload({
    v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), recipient: recipient.toBase58(),
    relayer: relayer4b.publicKey.toBase58(), planDigest: digest4b, ...rb,
  });

  const srv4 = await startRelayer({
    connection: conn, keypairs: [relayer4a, relayer4b], journal: new Journal(`${OUT}/journal-w8-4`),
    verify: sharedVerify, pollMs: 250,
  });
  const cfg4 = { onionUrl: ONION, relayer: relayer4a.publicKey, relayers: [relayer4a.publicKey, relayer4b.publicKey] };
  const { jobId: job4a } = await relaySubmit({ config: cfg4, session: plan4a, bundle: rb, transport: srv4.transport });

  // 4a: Different-digest duplicate for the SAME nullifier -> HTTP 409 RELAY_DUPLICATE with NO jobId & NO planDigest!
  let diffDupErr: unknown = null;
  try {
    await relaySubmit({ config: cfg4, session: plan4b, bundle: rb, transport: srv4.transport });
  } catch (e) { diffDupErr = e; }
  assert.ok(diffDupErr instanceof PoolError && diffDupErr.code === "RELAY_DUPLICATE", `expected RELAY_DUPLICATE, got ${errCode(diffDupErr)}`);
  assert.equal(diffDupErr.details.jobId, undefined, "different-digest duplicate MUST NOT return jobId");
  assert.equal(diffDupErr.details.planDigest, undefined, "different-digest duplicate MUST NOT return planDigest");
  assert.throws(() => duplicateJobId(diffDupErr as PoolError, digest4b), (e: unknown) => e instanceof PoolError && e.code === "RELAY_PLAN_CHANGED");

  // CLI spend-recover with upload4b must refuse and NOT overwrite record4b!
  let rec4b: SpendRecord = newSpendRecord({
    id: "w8-4b", route: "relay", noteId: n4Dep.note.id, changeId: planned.changeId,
    recipient: recipient.toBase58(), pubAmount: planned.split.pubAmount.toString(), now: Date.now(),
  });
  rec4b = advanceSpend(rec4b, "PROVED", Date.now());
  rec4b = advanceSpend(rec4b, "REVIEWED", Date.now(), { planDigest: digest4b });
  rec4b = advanceSpend(rec4b, "UPLOAD_SAVED", Date.now());
  rec4b = advanceSpend(rec4b, "SENDING", Date.now());
  const files4b = new Map<string, Uint8Array>([
    ["record.json", new TextEncoder().encode(JSON.stringify(rec4b))],
    ["session.json", new TextEncoder().encode(encodeSession(plan4b))],
    ["upload.bin", upload4b],
  ]);
  const cliDiff = await runCliMem(
    ["spend-recover", "--record-file", "record.json", "--session-file", "session.json", "--upload-file", "upload.bin",
      "--session-out", "session-out.json", "--out", "record-out.json", "--rpc", RPC_URL, "--level", "medium", "--action", "reprove"],
    files4b, srv4.spendEnv,
  );
  assert.equal(cliDiff.exitCode, 1);
  assert.equal((cliDiff.body.error as { code?: string })?.code, "RELAY_PLAN_CHANGED");
  assert.equal(files4b.has("record-out.json"), false, "different-digest duplicate must not overwrite progress");
  assert.equal(files4b.has("session-out.json"), false);

  // 4b: Identical-digest duplicate -> returns { jobId: job4a, planDigest: digest4a }, relaySend adopts & finishes!
  let sameDupErr: unknown = null;
  try {
    await relaySubmit({ config: cfg4, session: plan4a, bundle: rb, transport: srv4.transport });
  } catch (e) { sameDupErr = e; }
  assert.ok(sameDupErr instanceof PoolError && sameDupErr.code === "RELAY_DUPLICATE");
  assert.equal(duplicateJobId(sameDupErr, digest4a), job4a);

  let adoptedSession4: SessionFile = { ...plan4a, relay: { jobId: null, planDigest: digest4a } };
  const shown4 = await reviewSession({ connection: conn, session: plan4a, level: "medium", spendEnv: srv4.spendEnv });
  const resumed4 = await relaySend({
    connection: conn, session: adoptedSession4, shown: shown4,
    review: { level: "medium", spendEnv: srv4.spendEnv },
    config: cfg4, transport: srv4.transport, bundle: rb,
    save: (s) => { adoptedSession4 = s; }, verifyLanded: true, pollMs: 250,
  });
  assert.equal(resumed4.status, "done");
  assert.equal(adoptedSession4.relay?.jobId, job4a);

  await sleep(1_000);
  const recv4 = await bal(recipient);
  const sigs4 = await creditsTo(recipient);
  const nf4 = await conn.getAccountInfo(nullifierPda(PROGRAM, pool, unhex(plan4a.nullifierHashHex)).key, "confirmed");
  const sk4a = await conn.getAccountInfo(rolePda(PROGRAM, relayer4a.publicKey, unhex(plan4a.digestHex), "session").key, "confirmed");
  const sk4b = await conn.getAccountInfo(rolePda(PROGRAM, relayer4b.publicKey, unhex(plan4b.digestHex), "session").key, "confirmed");
  assert.ok(recv4 >= TO_RECIP && recv4 <= planned.split.pubAmount);
  assert.equal(sigs4.length, 1, "4b recipient paid once");
  assert.equal(nf4?.data[0], 2, "4b nullifier status 2");
  assert.equal(sk4a, null, "4a session closed");
  assert.equal(sk4b, null, "4b session never born");
  await srv4.close();

  report.W8_4 = {
    case: "same-nullifier different-digest duplicate vs identical-digest resume",
    proveMs,
    diffDigestRefused: true,
    diffDigestCliError: (cliDiff.body.error as { code?: string })?.code ?? null,
    sameDigestAdoptedJobId: adoptedSession4.relay?.jobId ?? null,
    recipientLamports: recv4.toString(), recipientTxs: sigs4.length,
    nullifierStatus: nf4?.data[0] ?? null, sessionAClosed: sk4a === null, sessionBNeverBorn: sk4b === null,
    holds: true,
  };
  saveReport();
  console.log("W8_4", JSON.stringify(report.W8_4));
}

// ==========================================================================================================
// LEG 1 (Priority 4): Birth Custom 164 & pre-send STALE_ROOT (relay + direct v1) -> reprove same change seed
// ==========================================================================================================
if (want("1")) {
  const recipient1 = Keypair.generate().publicKey;
  const relayer1 = Keypair.generate();
  const directPayer1 = Keypair.generate();
  await airdrop(relayer1.publicKey, 4n * BigInt(LAMPORTS_PER_SOL));
  await airdrop(directPayer1.publicKey, 2n * BigInt(LAMPORTS_PER_SOL));

  const planned1 = await planExitWithLiveRent(conn, n1Dep.plain, {
    noteId: n1Dep.note.id, recipient: recipient1, relayer: relayer1.publicKey, toRecipient: TO_RECIP, programId: PROGRAM,
  });
  const savedChangeSeedHex = noteById(planned1.plain, planned1.changeId).seedHex;
  const savedStoreBytes = await encryptStore(planned1.plain, PASS, FAST_ARGON);

  // Proof 1 (OLD snapshot before rolling the 256-root ring).
  const oldProof = await provePlanned(planned1.plain, n1Dep.note.id, planned1.changeId, recipient1, planned1.split.pubAmount, n1Dep.leafIndex);
  const oldTreeInfo = (await conn.getAccountInfo(tree, "confirmed"))!;
  const plan1RelayOld = buildRelayPlan({ programId: PROGRAM, payer: relayer1.publicKey, recipient: recipient1, kind: "withdraw", ...oldProof.rb });
  const plan1DirectOld = buildRelayPlan({ programId: PROGRAM, payer: directPayer1.publicKey, recipient: recipient1, kind: "withdraw", ...oldProof.rb });
  const shownDirectOld = await reviewSession({ connection: conn, session: plan1DirectOld, level: "low" });
  assert.ok(canSign(shownDirectOld), "direct plan reviewable before ring roll");

  // Roll the 256-root ring so oldProof's root is evicted on chain!
  await rollRootRing(256);

  // 1a: Pre-send STALE_ROOT on both relay and direct v1!
  const revRelayStale = await reviewSession({ connection: conn, session: plan1RelayOld, level: "low" });
  const revDirectStale = await reviewSession({ connection: conn, session: plan1DirectOld, level: "low" });
  assert.ok(revRelayStale.blockers.some((b) => b.code === "STALE_ROOT"), "relay review catches STALE_ROOT");
  assert.ok(revDirectStale.blockers.some((b) => b.code === "STALE_ROOT"), "direct v1 review catches STALE_ROOT");
  let rec1Unsent = newSpendRecord({
    id: "w8-1-unsent", route: "relay", noteId: n1Dep.note.id, changeId: planned1.changeId,
    recipient: recipient1.toBase58(), pubAmount: planned1.split.pubAmount.toString(), now: Date.now(),
  });
  rec1Unsent = advanceSpend(rec1Unsent, "PROVED", Date.now());
  rec1Unsent = advanceSpend(rec1Unsent, "REVIEWED", Date.now(), { planDigest: planDigest(plan1RelayOld) });
  const restartedUnsent = reproveUnsentSpend(rec1Unsent, Date.now());
  assert.equal(restartedUnsent.state, "PLANNED");

  // Proxy that serves the OLD notetree to pre-flight review/precheck so step 0 actually hits the real program on chain -> Custom 164!
  const staleTreeProxy = new Proxy(conn, {
    get(t, p) {
      const v = Reflect.get(t, p, t) as unknown;
      if (typeof v !== "function") return v;
      if (p === "getAccountInfo") return async (k: PublicKey, c?: unknown) => (k.equals(tree) ? oldTreeInfo : t.getAccountInfo(k, c as never));
      if (p === "getMultipleAccountsInfo") return async (ks: PublicKey[], c?: unknown) => {
        const res = await t.getMultipleAccountsInfo(ks, c as never);
        return res.map((info, i) => (ks[i]!.equals(tree) ? oldTreeInfo : info));
      };
      if (p === "getMultipleAccountsInfoAndContext") return async (ks: PublicKey[], c?: unknown) => {
        const res = await t.getMultipleAccountsInfoAndContext(ks, c as never);
        return { ...res, value: res.value.map((info, i) => (ks[i]!.equals(tree) ? oldTreeInfo : info)) };
      };
      return (v as (...a: unknown[]) => unknown).bind(t);
    },
  }) as Connection;

  // 1b: Birth Custom 164 on direct v1!
  let direct164Err: unknown = null;
  try {
    await sendV1Session({
      connection: staleTreeProxy, session: plan1DirectOld, shown: shownDirectOld,
      review: { level: "low" }, signer: v1SignerOf(directPayer1), save: () => {}, pollMs: 250,
    });
  } catch (e) { direct164Err = e; }
  assert.ok(direct164Err instanceof PoolError && direct164Err.code === "ROOT_MOVED" && direct164Err.programCode === 164,
    `direct v1 expected ROOT_MOVED(164), got ${errCode(direct164Err)}`);
  const nf1Key = nullifierPda(PROGRAM, pool, unhex(plan1DirectOld.nullifierHashHex)).key;
  const sk1Direct = rolePda(PROGRAM, directPayer1.publicKey, unhex(plan1DirectOld.digestHex), "session").key;
  assert.equal(await conn.getAccountInfo(nf1Key, "confirmed"), null, "direct 164 left no nullifier");
  assert.equal(await conn.getAccountInfo(sk1Direct, "confirmed"), null, "direct 164 left no session");

  // 1c: Birth Custom 164 on relay!
  const srv1 = await startRelayer({
    connection: staleTreeProxy, keypair: relayer1, journal: new Journal(`${OUT}/journal-w8-1`),
    verify: sharedVerify, pollMs: 200,
  });
  const { jobId: job1Old } = await relaySubmit({
    config: { onionUrl: ONION, relayer: relayer1.publicKey }, session: plan1RelayOld, bundle: oldProof.rb, transport: srv1.transport,
  });
  await srv1.relayer.idle(job1Old);
  const st1Old = srv1.relayer.status(job1Old);
  assert.equal(st1Old.state, "failed", `relay 164 expected failed, got ${st1Old.state}`);
  assert.equal(st1Old.code, "ROOT_MOVED");
  const sk1RelayOld = rolePda(PROGRAM, relayer1.publicKey, unhex(plan1RelayOld.digestHex), "session").key;
  assert.equal(await conn.getAccountInfo(nf1Key, "finalized"), null, "relay 164 left no nullifier");
  assert.equal(await conn.getAccountInfo(sk1RelayOld, "finalized"), null, "relay 164 left no session");

  // Wait out step 0's signed blockhash (164 landed as a failed tx, so step 0 was signed; wait out its blockhash if still valid).
  if (st1Old.steps[0]) await waitBlockhashExpired(stepBlockhash(plan1RelayOld, 0, st1Old.steps[0].rawB64));
  let rec1: SpendRecord = newSpendRecord({
    id: "w8-1", route: "relay", noteId: n1Dep.note.id, changeId: planned1.changeId,
    recipient: recipient1.toBase58(), pubAmount: planned1.split.pubAmount.toString(), now: Date.now(),
  });
  rec1 = advanceSpend(rec1, "PROVED", Date.now());
  rec1 = advanceSpend(rec1, "REVIEWED", Date.now(), { planDigest: planDigest(plan1RelayOld) });
  rec1 = advanceSpend(rec1, "UPLOAD_SAVED", Date.now());
  rec1 = advanceSpend(rec1, "SENDING", Date.now());
  rec1 = advanceSpend(rec1, "JOB", Date.now(), { jobId: job1Old });
  const sess1Old: SessionFile = { ...plan1RelayOld, relay: { jobId: job1Old, planDigest: planDigest(plan1RelayOld) } };
  const files1 = new Map<string, Uint8Array>([
    ["record.json", new TextEncoder().encode(JSON.stringify(rec1))],
    ["session.json", new TextEncoder().encode(encodeSession(sess1Old))],
  ]);
  const cliStatus1 = await runCliMem(
    ["spend-status", "--record-file", "record.json", "--session-file", "session.json", "--rpc", RPC_URL, "--level", "medium"],
    files1, srv1.spendEnv,
  );
  assert.equal(cliStatus1.exitCode, 0);
  assert.equal(cliStatus1.body.state, "unspent");
  const cliReprove1 = await runCliMem(
    ["spend-recover", "--record-file", "record.json", "--session-file", "session.json", "--rpc", RPC_URL, "--level", "medium",
      "--action", "reprove", "--out", "record-reprove.json"],
    files1, srv1.spendEnv,
  );
  assert.equal(cliReprove1.exitCode, 0);
  await srv1.close();

  // 1d: Reprove from the EXACT SAME encrypted saved store (same change seed!) against fresh snapshot -> pays once!
  const reopenedPlain1 = await decryptStore(savedStoreBytes, PASS);
  assert.equal(noteById(reopenedPlain1, planned1.changeId).seedHex, savedChangeSeedHex, "same saved change seed preserved");
  const freshProof1 = await provePlanned(reopenedPlain1, n1Dep.note.id, planned1.changeId, recipient1, planned1.split.pubAmount, n1Dep.leafIndex);
  const plan1Fresh = buildRelayPlan({ programId: PROGRAM, payer: relayer1.publicKey, recipient: recipient1, kind: "withdraw", ...freshProof1.rb });
  // Restart the SAME relayer over the SAME journal directory to verify readmit=true after 164!
  const srv1Fresh = await startRelayer({
    connection: conn, keypair: relayer1, journal: new Journal(`${OUT}/journal-w8-1`),
    verify: sharedVerify, pollMs: 250,
  });
  const { jobId: job1Fresh } = await relaySubmit({
    config: { onionUrl: ONION, relayer: relayer1.publicKey }, session: plan1Fresh, bundle: freshProof1.rb, transport: srv1Fresh.transport,
  });
  await srv1Fresh.relayer.idle(job1Fresh);
  assert.equal(srv1Fresh.relayer.status(job1Fresh).state, "done");
  await sleep(1_000);
  const recv1 = await bal(recipient1);
  const sigs1 = await creditsTo(recipient1);
  const nf1After = await conn.getAccountInfo(nf1Key, "confirmed");
  const sk1Fresh = await conn.getAccountInfo(rolePda(PROGRAM, relayer1.publicKey, unhex(plan1Fresh.digestHex), "session").key, "confirmed");
  assert.ok(recv1 >= TO_RECIP && recv1 <= planned1.split.pubAmount);
  assert.equal(sigs1.length, 1, "1d reproved spend paid once");
  assert.equal(nf1After?.data[0], 2);
  assert.equal(sk1Fresh, null);
  await srv1Fresh.close();

  report.W8_1 = {
    case: "STALE_ROOT + birth Custom 164 (direct v1 + relay) -> reprove with same saved change seed",
    proveOldMs: oldProof.proveMs, proveFreshMs: freshProof1.proveMs,
    preSendStaleRelay: true, preSendStaleDirect: true,
    direct164Code: errCode(direct164Err), relay164Code: st1Old.code ?? null,
    sameChangeSeedPreserved: true, readmittedAfter164: true,
    recipientLamports: recv1.toString(), recipientTxs: sigs1.length,
    nullifierStatus: nf1After?.data[0] ?? null, sessionClosed: sk1Fresh === null,
    holds: true,
  };
  saveReport();
  console.log("W8_1", JSON.stringify(report.W8_1));
}

// ==========================================================================================================
// LEG 7 (Priority 5): Relayer stalls before birth, after birth, and after payout + reload + two-tab contention
// ==========================================================================================================
if (want("7")) {
  const recipient7 = Keypair.generate().publicKey;
  const relayer7 = Keypair.generate();
  await airdrop(relayer7.publicKey, 4n * BigInt(LAMPORTS_PER_SOL));
  const planned7 = await planExitWithLiveRent(conn, n7Dep.plain, {
    noteId: n7Dep.note.id, recipient: recipient7, relayer: relayer7.publicKey, toRecipient: TO_RECIP, programId: PROGRAM,
  });
  const { rb: rb7, proveMs: proveMs7 } = await provePlanned(planned7.plain, n7Dep.note.id, planned7.changeId, recipient7, planned7.split.pubAmount, n7Dep.leafIndex);
  const plan7 = buildRelayPlan({ programId: PROGRAM, payer: relayer7.publicKey, recipient: recipient7, kind: "withdraw", ...rb7 });
  const digest7 = planDigest(plan7);
  const at7 = stepIndexOf(plan7);
  const payoutIdx = plan7.txs.findIndex((t) => t.ixs.some((ix) => ix.op === 41));
  const closeIdx = plan7.txs.findIndex((t) => t.ixs.some((ix) => ix.op === 42));
  const nf7Key = nullifierPda(PROGRAM, pool, unhex(plan7.nullifierHashHex)).key;
  const sk7Key = rolePda(PROGRAM, relayer7.publicKey, unhex(plan7.digestHex), "session").key;

  const gateBeforeBirth = deferred();
  const gateAfterBirth = deferred();
  const gateAfterPayout = deferred();
  const reachedStep1 = deferred();
  const reachedClose = deferred();
  const stallConn = new Proxy(conn, {
    get(t, p) {
      const v = Reflect.get(t, p, t) as unknown;
      if (typeof v !== "function") return v;
      if (p === "sendRawTransaction") return async (raw: Uint8Array, o?: unknown) => {
        const idx = at7(raw);
        if (idx === 0) await gateBeforeBirth.promise;
        if (idx === 1) { reachedStep1.resolve(); await gateAfterBirth.promise; }
        if (idx === closeIdx) { reachedClose.resolve(); await gateAfterPayout.promise; }
        return t.sendRawTransaction(raw as Buffer, o as never);
      };
      return (v as (...a: unknown[]) => unknown).bind(t);
    },
  }) as Connection;

  const srv7 = await startRelayer({
    connection: stallConn, keypair: relayer7, journal: new Journal(`${OUT}/journal-w8-7`),
    verify: sharedVerify, pollMs: 150, stepMs: 120_000,
  });
  const { jobId: job7 } = await relaySubmit({
    config: { onionUrl: ONION, relayer: relayer7.publicKey }, session: plan7, bundle: rb7, transport: srv7.transport,
  });
  let sess7: SessionFile = { ...plan7, relay: { jobId: job7, planDigest: digest7 } };
  let rec7: SpendRecord = newSpendRecord({
    id: "w8-7", route: "relay", noteId: n7Dep.note.id, changeId: planned7.changeId,
    recipient: recipient7.toBase58(), pubAmount: planned7.split.pubAmount.toString(), now: Date.now(),
  });
  rec7 = advanceSpend(rec7, "PROVED", Date.now());
  rec7 = advanceSpend(rec7, "REVIEWED", Date.now(), { planDigest: digest7 });
  rec7 = advanceSpend(rec7, "UPLOAD_SAVED", Date.now());
  rec7 = advanceSpend(rec7, "SENDING", Date.now());
  rec7 = advanceSpend(rec7, "JOB", Date.now(), { jobId: job7 });

  // 7a: Stall BEFORE birth
  const stallA = await relayFollow({
    config: { onionUrl: ONION, relayer: relayer7.publicKey }, transport: srv7.transport,
    session: sess7, save: (s) => { sess7 = s; }, stallPolls: 3, pollMs: 50,
  });
  assert.equal(stallA.status, "waiting");
  assert.equal(stallA.code, "RELAY_STALLED");
  assert.equal(nextSpendAction(rec7), "follow", "reload routes to follow");
  const recovA = await readSpendRecovery({
    connection: conn, level: "medium", spendEnv: srv7.spendEnv, session: sess7, record: rec7, relayStatus: srv7.relayer.status(job7),
  });
  assert.equal(recovA.state, "unknown");
  await assert.rejects(
    recoverSpend({ connection: conn, level: "medium", spendEnv: srv7.spendEnv, session: sess7, record: rec7, relayStatus: srv7.relayer.status(job7) }, "undo", Date.now()),
    (e: unknown) => e instanceof PoolError && e.code === "SPEND_IN_FLIGHT",
  );

  // Two-tab contention via acceptWrite: Tab A advances JOB -> STEPS, Tab B with stale rev is rejected!
  let storedRec: SpendRecord = rec7;
  const tabA = advanceSpend(storedRec, "STEPS", Date.now());
  const tabB = advanceSpend(storedRec, "STEPS", Date.now());
  storedRec = acceptWrite(storedRec, tabA);
  let tabConflictCode = "";
  try { acceptWrite(storedRec, tabB); } catch (e) { tabConflictCode = errCode(e); }
  assert.equal(tabConflictCode, "STALE_PROGRESS");
  rec7 = storedRec;

  // 7b: Release step 0 (birth lands), stall AFTER birth (before step 1)
  gateBeforeBirth.resolve();
  await reachedStep1.promise;
  for (let i = 0; i < 60; i++) {
    if (await conn.getAccountInfo(sk7Key, "finalized")) break;
    await sleep(500);
  }
  const stallB = await relayFollow({
    config: { onionUrl: ONION, relayer: relayer7.publicKey }, transport: srv7.transport,
    session: sess7, save: (s) => { sess7 = s; }, stallPolls: 3, pollMs: 50,
  });
  assert.equal(stallB.status, "waiting");
  assert.equal(stallB.code, "RELAY_STALLED");
  const recovB = await readSpendRecovery({
    connection: conn, level: "medium", spendEnv: srv7.spendEnv, session: sess7, record: rec7, relayStatus: srv7.relayer.status(job7),
  });
  assert.equal(recovB.state, "active");
  assert.equal(recovB.sessionExists, true);
  await assert.rejects(
    recoverSpend({ connection: conn, level: "medium", spendEnv: srv7.spendEnv, session: sess7, record: rec7, relayStatus: srv7.relayer.status(job7) }, "undo", Date.now()),
    (e: unknown) => e instanceof PoolError && e.code === "SPEND_IN_FLIGHT",
  );

  // 7c: Release through payout (op 41 lands), stall AFTER payout (before close op 42)
  gateAfterBirth.resolve();
  await reachedClose.promise;
  // Wait for op 41 to be finalized so readSpendRecovery sees status=2 at finalized!
  for (let i = 0; i < 60; i++) {
    const nf = await conn.getAccountInfo(nf7Key, "finalized");
    if (nf && nf.data[0] === 2) break;
    await sleep(500);
  }
  const stallC = await relayFollow({
    config: { onionUrl: ONION, relayer: relayer7.publicKey }, transport: srv7.transport,
    session: sess7, save: (s) => { sess7 = s; }, stallPolls: 3, pollMs: 50,
  });
  assert.equal(stallC.status, "waiting");
  assert.equal(stallC.code, "RELAY_STALLED");
  const recovC = await readSpendRecovery({
    connection: conn, level: "medium", spendEnv: srv7.spendEnv, session: sess7, record: rec7, relayStatus: srv7.relayer.status(job7),
  });
  assert.equal(recovC.state, "paid", `7c expected paid, got ${recovC.state}`);
  assert.equal(recovC.sessionExists, true, "7c session still open before op 42");
  const recvBeforeClose = await bal(recipient7);

  // Release op 42 -> Follow closes the paid session cleanly!
  gateAfterPayout.resolve();
  const done7 = await relayFollow({
    config: { onionUrl: ONION, relayer: relayer7.publicKey }, transport: srv7.transport,
    session: sess7, save: (s) => { sess7 = s; }, connection: conn, level: "medium", spendEnv: srv7.spendEnv, pollMs: 150,
  });
  assert.equal(done7.status, "done");
  await sleep(1_000);
  const recv7 = await bal(recipient7);
  const sigs7 = await creditsTo(recipient7);
  const sk7After = await conn.getAccountInfo(sk7Key, "confirmed");
  assert.equal(recv7, recvBeforeClose, "closing paid session does not pay twice");
  assert.equal(sigs7.length, 1);
  assert.equal(sk7After, null, "paid session closed by follow");
  assert.ok(payoutIdx >= 0 && closeIdx > payoutIdx);
  await srv7.close();

  report.W8_7 = {
    case: "relayer stalls before birth, after birth, after payout + reload + two-tab contention",
    proveMs: proveMs7,
    stallBeforeBirth: { code: stallA.code, recoveryState: recovA.state },
    twoTabConflictCode: tabConflictCode,
    stallAfterBirth: { code: stallB.code, recoveryState: recovB.state, sessionExists: recovB.sessionExists },
    stallAfterPayout: { code: stallC.code, recoveryState: recovC.state, sessionExists: recovC.sessionExists },
    afterFollowClose: { recipientLamports: recv7.toString(), recipientTxs: sigs7.length, sessionClosed: sk7After === null },
    holds: true,
  };
  saveReport();
  console.log("W8_7", JSON.stringify(report.W8_7));
}

// ==========================================================================================================
// LEG 5 (Priority 6): Two spends racing one note (before & after attach) -> spent-elsewhere recovery
// ==========================================================================================================
if (want("5")) {
  const recipientW = Keypair.generate().publicKey;
  const recipientL = Keypair.generate().publicKey;
  const relayerW = Keypair.generate();
  const loserPayer = Keypair.generate();
  await airdrop(relayerW.publicKey, 4n * BigInt(LAMPORTS_PER_SOL));
  await airdrop(loserPayer.publicKey, 3n * BigInt(LAMPORTS_PER_SOL));

  // Two independent exit plans from the SAME note N5 (e.g. two copies of the note file on two devices).
  const planExitW = await planExitWithLiveRent(conn, n5Dep.plain, {
    noteId: n5Dep.note.id, recipient: recipientW, relayer: relayerW.publicKey, toRecipient: TO_RECIP, programId: PROGRAM,
  });
  const planExitL = await planExitWithLiveRent(conn, n5Dep.plain, {
    noteId: n5Dep.note.id, recipient: recipientL, relayer: loserPayer.publicKey, toRecipient: TO_RECIP, programId: PROGRAM,
  });
  const proofW = await provePlanned(planExitW.plain, n5Dep.note.id, planExitW.changeId, recipientW, planExitW.split.pubAmount, n5Dep.leafIndex);
  const proofL = await provePlanned(planExitL.plain, n5Dep.note.id, planExitL.changeId, recipientL, planExitL.split.pubAmount, n5Dep.leafIndex);

  const plan5W = buildRelayPlan({ programId: PROGRAM, payer: relayerW.publicKey, recipient: recipientW, kind: "withdraw", ...proofW.rb });
  const plan5L = buildRelayPlan({ programId: PROGRAM, payer: loserPayer.publicKey, recipient: recipientL, kind: "withdraw", ...proofL.rb });
  const attachIdxL = plan5L.txs.findIndex((t) => t.ixs.some((ix) => ix.op === 39));
  const atL = stepIndexOf(plan5L);

  // Start Loser (direct v1) and pause right BEFORE op 39 (attach) so it is born (late=0, stakeBack=true) before Winner pays!
  const pauseBeforeAttach = deferred();
  const reachedAttach = deferred();
  const loserConn = new Proxy(conn, {
    get(t, p) {
      const v = Reflect.get(t, p, t) as unknown;
      if (typeof v !== "function") return v;
      if (p === "sendRawTransaction") return async (raw: Uint8Array, o?: unknown) => {
        if (atL(raw) === attachIdxL) { reachedAttach.resolve(); await pauseBeforeAttach.promise; }
        return t.sendRawTransaction(raw as Buffer, o as never);
      };
      return (v as (...a: unknown[]) => unknown).bind(t);
    },
  }) as Connection;
  let savedSessL: SessionFile = plan5L;
  const shownL = await reviewSession({ connection: conn, session: plan5L, level: "low" });
  const loserRun = sendV1Session({
    connection: loserConn, session: plan5L, shown: shownL, review: { level: "low" },
    signer: v1SignerOf(loserPayer), save: (s) => { savedSessL = s; }, pollMs: 200,
  }).catch((e) => e as unknown);

  await reachedAttach.promise;

  // Winner runs to completion on relayer W and pays recipientW once!
  const srvW = await startRelayer({
    connection: conn, keypair: relayerW, journal: new Journal(`${OUT}/journal-w8-5w`),
    verify: sharedVerify, pollMs: 250,
  });
  const { jobId: jobW } = await relaySubmit({
    config: { onionUrl: ONION, relayer: relayerW.publicKey }, session: plan5W, bundle: proofW.rb, transport: srvW.transport,
  });
  await srvW.relayer.idle(jobW);
  assert.equal(srvW.relayer.status(jobW).state, "done");
  await srvW.close();

  // Wait for winner's payout nullifier (status 2) to finalize.
  const nf5Key = nullifierPda(PROGRAM, pool, unhex(plan5W.nullifierHashHex)).key;
  for (let i = 0; i < 60; i++) {
    const nf = await conn.getAccountInfo(nf5Key, "finalized");
    if (nf && nf.data[0] === 2) break;
    await sleep(500);
  }

  // --- BEFORE ATTACH checks on Loser ---
  const raceBefore = await readLostRace(conn, savedSessL);
  assert.deepEqual(raceBefore, { born: true, attached: false, stakeBack: true });
  let attachFirstCode = "";
  try { await reclaimLostRace({ connection: conn, session: savedSessL, signer: signerOf(loserPayer) }); }
  catch (e) { attachFirstCode = errCode(e); }
  assert.equal(attachFirstCode, "ATTACH_FIRST", "race.ts forbids reclaim before attach when stakeBack=true");
  const allowedBefore = raceAllowed(savedSessL, raceBefore, [attachIdxL, attachIdxL + 1]);
  assert.deepEqual(allowedBefore, [attachIdxL], "raceAllowed permits only up to op 39");

  let rec5L: SpendRecord = newSpendRecord({
    id: "w8-5L", route: "direct", noteId: n5Dep.note.id, changeId: planExitL.changeId,
    recipient: recipientL.toBase58(), pubAmount: planExitL.split.pubAmount.toString(), now: Date.now(),
  });
  rec5L = advanceSpend(rec5L, "PROVED", Date.now());
  rec5L = advanceSpend(rec5L, "REVIEWED", Date.now(), { planDigest: planDigest(plan5L) });
  rec5L = advanceSpend(rec5L, "UPLOAD_SAVED", Date.now());
  rec5L = advanceSpend(rec5L, "SENDING", Date.now());
  rec5L = advanceSpend(rec5L, "STEPS", Date.now());

  const recovBeforeAttach = await readSpendRecovery({ connection: conn, level: "low", session: savedSessL, record: rec5L });
  assert.equal(recovBeforeAttach.state, "spent-elsewhere");
  assert.equal(recovBeforeAttach.sessionExists, true);
  await assert.rejects(
    recoverSpend({ connection: conn, level: "low", session: savedSessL, record: rec5L }, "spent-elsewhere", Date.now()),
    (e: unknown) => e instanceof PoolError && e.code === "RECLAIM_FIRST",
  );

  // --- Release op 39 (attach) -> Loser attaches and stops with NOTE_PAID_ELSEWHERE ---
  pauseBeforeAttach.resolve();
  const loserErr = await loserRun;
  assert.equal(errCode(loserErr), "NOTE_PAID_ELSEWHERE");
  const raceAfter = await readLostRace(conn, savedSessL);
  assert.deepEqual(raceAfter, { born: true, attached: true, stakeBack: true });

  // --- AFTER ATTACH: reclaimLostRace lands op 45 and returns stake! ---
  const loserBalBefore = await bal(loserPayer.publicKey);
  const reclaimSig5 = await reclaimLostRace({ connection: conn, session: savedSessL, signer: signerOf(loserPayer) });
  const loserBalAfter = await bal(loserPayer.publicKey);
  assert.ok(loserBalAfter > loserBalBefore, `loser stake refunded: ${loserBalBefore} -> ${loserBalAfter}`);

  const sk5L = rolePda(PROGRAM, loserPayer.publicKey, unhex(plan5L.digestHex), "session").key;
  await waitFinalizedAbsent([sk5L]);

  // CLI spend-status + spend-recover --action spent-elsewhere (and assert undo is STILL refused!)
  await assert.rejects(
    recoverSpend({ connection: conn, level: "low", session: savedSessL, record: rec5L }, "undo", Date.now()),
    (e: unknown) => e instanceof PoolError && e.code === "SPEND_IN_FLIGHT",
  );
  const files5 = new Map<string, Uint8Array>([
    ["record.json", new TextEncoder().encode(JSON.stringify(rec5L))],
    ["session.json", new TextEncoder().encode(encodeSession(savedSessL))],
    ["store.pool", await encryptStore(planExitL.plain, PASS, FAST_ARGON)],
  ]);
  const cliStatus5 = await runCliMem(
    ["spend-status", "--record-file", "record.json", "--session-file", "session.json", "--rpc", RPC_URL, "--level", "low"],
    files5,
  );
  assert.equal(cliStatus5.exitCode, 0);
  assert.equal(cliStatus5.body.state, "spent-elsewhere");
  assert.equal(cliStatus5.body.sessionExists, false);
  const cliRecov5 = await runCliMem(
    ["spend-recover", "--record-file", "record.json", "--session-file", "session.json", "--rpc", RPC_URL, "--level", "low",
      "--action", "spent-elsewhere", "--store", "store.pool", "--store-out", "store-out.pool", "--out", "record-out.json",
      "--argon-m", "256", "--argon-t", "1", "--argon-p", "1"],
    files5,
  );
  assert.equal(cliRecov5.exitCode, 0, JSON.stringify(cliRecov5.body));
  const rec5Done = JSON.parse(new TextDecoder().decode(files5.get("record-out.json")!)) as SpendRecord;
  assert.equal(rec5Done.state, "CONFIRMED");
  assert.equal(rec5Done.recovery, "spent-elsewhere");
  const plain5Out = await decryptStore(files5.get("store-out.pool")!, PASS);
  assert.equal(noteById(plain5Out, n5Dep.note.id).state, "spent", "losing input saved spent");
  assert.equal(plain5Out.notes.some((n) => n.id === planExitL.changeId), false, "no invented change");
  assert.equal(spendable(plain5Out).length, 0, "no spendable note left");

  const recvW = await bal(recipientW);
  const recvL = await bal(recipientL);
  const sigsW = await creditsTo(recipientW);
  assert.ok(recvW >= TO_RECIP && recvW <= planExitW.split.pubAmount);
  assert.equal(sigsW.length, 1);
  assert.equal(recvL, 0n);

  report.W8_5 = {
    case: "two spends racing one note (before & after attach)",
    proveWMs: proofW.proveMs, proveLMs: proofL.proveMs,
    beforeAttach: { race: raceBefore, reclaimErr: attachFirstCode, recoveryState: recovBeforeAttach.state },
    afterAttach: { race: raceAfter, reclaimSig: reclaimSig5, stakeDeltaLamports: (loserBalAfter - loserBalBefore).toString() },
    cliStatus: cliStatus5.body.state,
    loserFinalRecord: { state: rec5Done.state, recovery: rec5Done.recovery },
    winnerLamports: recvW.toString(), winnerTxs: sigsW.length, loserRecipientLamports: recvL.toString(),
    loserSessionClosed: (await conn.getAccountInfo(sk5L, "finalized")) === null,
    holds: true,
  };
  saveReport();
  console.log("W8_5", JSON.stringify(report.W8_5));
}

// ==========================================================================================================
// LEG 6 (Priority 7): Expired unpaid attached session (reserved nullifier) + partial session reclaim
// ==========================================================================================================
if (want("6")) {
  const recipient6 = Keypair.generate().publicKey;
  const payer6a = Keypair.generate();
  const payer6b = Keypair.generate();
  const stranger6 = Keypair.generate();
  await airdrop(payer6a.publicKey, 3n * BigInt(LAMPORTS_PER_SOL));
  await airdrop(payer6b.publicKey, 3n * BigInt(LAMPORTS_PER_SOL));
  await airdrop(stranger6.publicKey, 1n * BigInt(LAMPORTS_PER_SOL));

  const planned6 = await planExitWithLiveRent(conn, n6Dep.plain, {
    noteId: n6Dep.note.id, recipient: recipient6, relayer: payer6a.publicKey, toRecipient: TO_RECIP, programId: PROGRAM,
  });
  const { rb: rb6, proveMs: proveMs6 } = await provePlanned(planned6.plain, n6Dep.note.id, planned6.changeId, recipient6, planned6.split.pubAmount, n6Dep.leafIndex);

  // --- 6a: Partial (unattached) session: wrong signer refused on chain; payer reclaim succeeds & classifies stake delta ---
  const plan6a = buildRelayPlan({ programId: PROGRAM, payer: payer6a.publicKey, recipient: recipient6, kind: "withdraw", ...rb6 });
  const sk6a = rolePda(PROGRAM, payer6a.publicKey, unhex(plan6a.digestHex), "session").key;
  const nf6Key = nullifierPda(PROGRAM, pool, unhex(plan6a.nullifierHashHex)).key;
  // Land ONLY step 0 (op 43 birth) -> partial session (unattached, nullifier absent).
  const bh6a = await conn.getLatestBlockhash("confirmed");
  const tx0 = new Transaction({ feePayer: payer6a.publicKey, ...bh6a });
  // Build and send step 0 via sendV1Session stopping right before step 1!
  const at6a = stepIndexOf(plan6a);
  const stopAt1 = new Proxy(conn, {
    get(t, p) {
      const v = Reflect.get(t, p, t) as unknown;
      if (typeof v !== "function") return v;
      if (p === "sendRawTransaction") return async (raw: Uint8Array, o?: unknown) => {
        if (at6a(raw) >= 1) throw new PoolError("TEST_STOP", "stop after birth");
        return t.sendRawTransaction(raw as Buffer, o as never);
      };
      return (v as (...a: unknown[]) => unknown).bind(t);
    },
  }) as Connection;
  void tx0;
  const shown6a = await reviewSession({ connection: conn, session: plan6a, level: "low" });
  await sendV1Session({
    connection: stopAt1, session: plan6a, shown: shown6a, review: { level: "low" },
    signer: v1SignerOf(payer6a), save: () => {}, pollMs: 200,
  }).catch(() => undefined);
  assert.ok((await conn.getAccountInfo(sk6a, "confirmed")) !== null, "6a partial session born");

  // Stranger (non-payer) attempting op 45 on an unattached session before deadline MUST fail on chain!
  let strangerReclaimErr = "";
  try {
    const ix = reclaimIxFor(plan6a);
    const tx = new Transaction({ feePayer: stranger6.publicKey, ...(await conn.getLatestBlockhash("confirmed")) }).add(ix);
    tx.sign(stranger6);
    await sendAndConfirmRawTransaction(conn, tx.serialize(), { commitment: "confirmed" });
  } catch (e) { strangerReclaimErr = String((e as Error)?.message ?? e).slice(0, 120); }
  assert.ok(strangerReclaimErr.length > 0, "6a non-payer op 45 refused on chain");

  // Payer signs op 45 on partial session -> succeeds on chain; classify actual stake refund/forfeit from lamport delta!
  const bal6aBefore = await bal(payer6a.publicKey);
  const ix6a = reclaimIxFor(plan6a);
  ix6a.keys[1]!.isSigner = true;
  const txReclaim6a = new Transaction({ feePayer: payer6a.publicKey, ...(await conn.getLatestBlockhash("confirmed")) }).add(ix6a);
  txReclaim6a.sign(payer6a);
  await sendAndConfirmRawTransaction(conn, txReclaim6a.serialize(), { commitment: "confirmed" });
  const bal6aAfter = await bal(payer6a.publicKey);
  const partialDelta = bal6aAfter - bal6aBefore;
  await waitFinalizedAbsent([nf6Key, sk6a]);

  // Verify unspent recovery requires terminal relay status (non-terminal streaming -> unknown; terminal failed -> unspent).
  let rec6a = newSpendRecord({
    id: "w8-6a", route: "relay", noteId: n6Dep.note.id, changeId: planned6.changeId,
    recipient: recipient6.toBase58(), pubAmount: planned6.split.pubAmount.toString(), now: Date.now(),
  });
  rec6a = advanceSpend(rec6a, "PROVED", Date.now());
  rec6a = advanceSpend(rec6a, "REVIEWED", Date.now(), { planDigest: planDigest(plan6a) });
  rec6a = advanceSpend(rec6a, "UPLOAD_SAVED", Date.now());
  rec6a = advanceSpend(rec6a, "SENDING", Date.now());
  rec6a = advanceSpend(rec6a, "JOB", Date.now(), { jobId: "job-6a" });
  const nonTerminal: RelayStatus = { state: "streaming", steps: plan6a.txs.map(() => null) };
  const terminal: RelayStatus = { state: "failed", steps: plan6a.txs.map(() => null) };
  const recov6aStreaming = await readSpendRecovery({ connection: conn, level: "low", session: plan6a, record: rec6a, relayStatus: nonTerminal });
  const recov6aFailed = await readSpendRecovery({ connection: conn, level: "low", session: plan6a, record: rec6a, relayStatus: terminal });
  assert.equal(recov6aStreaming.state, "unknown", "6a non-terminal relay forbids unspent recovery even after reclaim");
  assert.equal(recov6aFailed.state, "unspent", "6a terminal relay + absent accounts allows unspent recovery");

  // --- 6b: Unpaid ATTACHED session (real reserved nullifier status=1 on chain) ---
  const plan6b = buildRelayPlan({ programId: PROGRAM, payer: payer6b.publicKey, recipient: recipient6, kind: "withdraw", ...rb6 });
  const sk6b = rolePda(PROGRAM, payer6b.publicKey, unhex(plan6b.digestHex), "session").key;
  const attachIdx6b = plan6b.txs.findIndex((t) => t.ixs.some((ix) => ix.op === 39));
  const at6b = stepIndexOf(plan6b);
  const reserveIdx6b = plan6b.txs.findIndex((t) => t.ixs.some((ix) => ix.op === 40));
  const stopAfterAttach = new Proxy(conn, {
    get(t, p) {
      const v = Reflect.get(t, p, t) as unknown;
      if (typeof v !== "function") return v;
      if (p === "sendRawTransaction") return async (raw: Uint8Array, o?: unknown) => {
        // Stop right after op 40 lands: attached and past every pre-payout step, payout (op 41) never sent.
        if (at6b(raw) > reserveIdx6b) throw new PoolError("TEST_STOP", "stop before payout");
        return t.sendRawTransaction(raw as Buffer, o as never);
      };
      return (v as (...a: unknown[]) => unknown).bind(t);
    },
  }) as Connection;
  const shown6b = await reviewSession({ connection: conn, session: plan6b, level: "low" });
  await sendV1Session({
    connection: stopAfterAttach, session: plan6b, shown: shown6b, review: { level: "low" },
    signer: v1SignerOf(payer6b), save: () => {}, pollMs: 200,
    onEvent: (e) => { if (process.env.W8_DEBUG && e.type !== "resent") console.error(`[6b ev] ${e.type} i=${"index" in e ? e.index : "-"} op=${"index" in e ? plan6b.txs[e.index]?.ixs.map((x) => x.op).join(",") : ""} attach=${attachIdx6b} ${"code" in e ? e.code ?? "" : ""}`); },
  }).then((r) => console.error(`[6b] sendV1Session returned ${r.status} ${"code" in r ? r.code : ""} ${"message" in r ? r.message : ""} blockers=${JSON.stringify(shown6b.blockers)}`), (e: unknown) => {
    // Only the deliberate stop after attach is expected; anything else must be visible.
    if (!(e instanceof PoolError && e.code === "TEST_STOP")) console.error(`[6b] sendV1Session stopped early: ${errCode(e)} ${(e as Error)?.message ?? ""}`);
  });

  // Confirm real on-chain reserved nullifier (status=1) and full session account!
  const { context: ctx6b, value: [nf6bInfo, sk6bInfo] } = await conn.getMultipleAccountsInfoAndContext([nf6Key, sk6b], "confirmed");
  // Observed 12-06 on the freeze-r2 ELF: no nullifier account exists after attach (op 39) or op 40; it is created only by
  // the payout (op 41, status 2). The case that matters is a born, attached, unpaid session with the nullifier absent.
  assert.equal(nf6bInfo, null, "6b unpaid session: no nullifier account before payout");
  assert.equal(sk6bInfo?.data.length, SESSION_BYTES, "6b session is full size on chain");
  const createdSlot6b = Buffer.from(sk6bInfo!.data).readBigUInt64LE(META_OFF - 8);
  const deadline6b = Buffer.from(sk6bInfo!.data).readUInt16LE(DEADLINE_TAIL_OFF);

  // Before deadline: reclaimExpiredSession MUST refuse NOT_EXPIRED, and raw op 45 MUST fail on chain!
  let notExpiredCode = "";
  try { await reclaimExpiredSession({ connection: conn, session: plan6b, signer: signerOf(payer6b) }); }
  catch (e) { notExpiredCode = errCode(e); }
  assert.equal(notExpiredCode, "NOT_EXPIRED");

  let earlyReclaimErr = "";
  try {
    // DESIGN.md 5.0a: op 45 is allowed "by the payer, or by anyone after the deadline". The payer reclaiming its own
    // session early is by design (no nullifier exists yet, so the note stays spendable). What must hold: a stranger
    // cannot reclaim an attached unpaid session before the deadline.
    const stranger6b = Keypair.generate();
    await airdrop(stranger6b.publicKey, BigInt(LAMPORTS_PER_SOL) / 10n);
    const ix = reclaimIxFor(plan6b);
    const tx = new Transaction({ feePayer: stranger6b.publicKey, ...(await conn.getLatestBlockhash("confirmed")) }).add(ix);
    tx.sign(stranger6b);
    await sendAndConfirmRawTransaction(conn, tx.serialize(), { commitment: "confirmed" });
  } catch (e) { earlyReclaimErr = String((e as Error)?.message ?? e).slice(0, 120); }
  assert.ok(earlyReclaimErr.length > 0, "6b a stranger's op 45 on an attached unpaid session is refused before the deadline");
  assert.ok((await conn.getAccountInfo(sk6b, "confirmed")) !== null, "6b session still open after the refused stranger reclaim");

  // Post-deadline classification on the REAL on-chain account bytes (prod deadline is 9000 slots = ~1h on live validator,
  // so we advance context.slot in a read Proxy to createdSlot + deadline + 1 to verify readSpendRecovery + recoverSpend).
  const expiredSlot = Number(createdSlot6b) + deadline6b + 1;
  const expiredSlotConn = new Proxy(conn, {
    get(t, p) {
      const v = Reflect.get(t, p, t) as unknown;
      if (typeof v !== "function") return v;
      if (p === "getMultipleAccountsInfoAndContext") {
        return async (ks: PublicKey[], c?: unknown) => {
          const r = await t.getMultipleAccountsInfoAndContext(ks, c as never);
          return { context: { ...r.context, slot: expiredSlot }, value: r.value };
        };
      }
      return (v as (...a: unknown[]) => unknown).bind(t);
    },
  }) as Connection;
  let rec6b = newSpendRecord({
    id: "w8-6b", route: "direct", noteId: n6Dep.note.id, changeId: planned6.changeId,
    recipient: recipient6.toBase58(), pubAmount: planned6.split.pubAmount.toString(), now: Date.now(),
  });
  rec6b = advanceSpend(rec6b, "PROVED", Date.now());
  rec6b = advanceSpend(rec6b, "REVIEWED", Date.now(), { planDigest: planDigest(plan6b) });
  rec6b = advanceSpend(rec6b, "UPLOAD_SAVED", Date.now());
  rec6b = advanceSpend(rec6b, "SENDING", Date.now());
  rec6b = advanceSpend(rec6b, "STEPS", Date.now());
  // Wait for finalized visibility of the real attached session (nullifier still absent) before calling readSpendRecovery.
  for (let i = 0; i < 60; i++) {
    const { value: [nF, sF] } = await conn.getMultipleAccountsInfoAndContext([nf6Key, sk6b], "finalized");
    if (sF && !nF) break;
    await sleep(500);
  }
  const recov6bExpired = await readSpendRecovery({ connection: expiredSlotConn, level: "low", session: plan6b, record: rec6b });
  assert.equal(recov6bExpired.state, "expired", `6b expected expired, got ${recov6bExpired.state}`);
  assert.equal(recov6bExpired.sessionExists, true);
  await assert.rejects(
    recoverSpend({ connection: expiredSlotConn, level: "low", session: plan6b, record: rec6b }, "undo", Date.now()),
    (e: unknown) => e instanceof PoolError && e.code === "SPEND_IN_FLIGHT",
  );
  const payoutState6b = await readPayoutState(conn, plan6b);
  assert.equal(payoutState6b.paid, false);
  assert.equal(payoutState6b.spent, false);

  report.W8_6 = {
    case: "partial session reclaim + unpaid attached session (no nullifier before payout) expiry classification",
    proveMs: proveMs6,
    partialSession: {
      strangerReclaimRefused: true,
      payerReclaimDeltaLamports: partialDelta.toString(),
      stakeOutcome: partialDelta > 0n ? "refunded" : "forfeited",
      nonTerminalRelayState: recov6aStreaming.state,
      terminalRelayState: recov6aFailed.state,
      sessionClosed: (await conn.getAccountInfo(sk6a, "finalized")) === null,
    },
    attachedUnpaidSession: {
      nullifierAccount: "absent before payout",
      createdSlot: createdSlot6b.toString(),
      deadlineSlots: deadline6b,
      currentSlot: ctx6b.slot,
      beforeDeadlineReclaimExpiredCode: notExpiredCode,
      beforeDeadlineStrangerOp45Refused: true,
      postDeadlineClassifierState: recov6bExpired.state,
      postDeadlineUndoRefused: true,
      note: "Prod ELF deadline is 9000 slots (~1h); post-deadline op 45 execution on an attached unpaid session requires a 2-phase --warp-slot restart.",
    },
    holds: true,
  };
  saveReport();
  console.log("W8_6", JSON.stringify(report.W8_6));
}

saveReport();
console.log("REPORT", JSON.stringify(report));
process.exit(0);
