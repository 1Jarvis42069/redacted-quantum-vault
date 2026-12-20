import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, Transaction, SystemProgram, SYSVAR_RENT_PUBKEY, type Connection } from "@solana/web3.js";
import { PoolError } from "../src/errors.ts";
import { configPda, floatPda, notetreePda, poolPda } from "../src/layout.ts";
import { noteFromSeed } from "../src/note.ts";
import { buildDeposit } from "../src/plan.ts";
import { CLUSTER_GENESIS, loadWasmFromBytes, proverSha256 } from "../src/prover.ts";
import { checkRelayConfig, padUpload, RELAY_BUCKET_BYTES, routeFor } from "../src/relay.ts";
import { assertSameReview, assertStepTx, buildStepTx, canSign, reviewSession, type Review } from "../src/review.ts";
import { sendSession, type PoolSigner } from "../src/send.ts";
import type { SessionFile } from "../src/session.ts";
import { lockdownWorker } from "../src/worker.ts";

const programId = new PublicKey(new Uint8Array(32).fill(0x9e));
/** Rent of the 33-byte seen marker op 53 opens, at the mock rent (3,480 x 2 per byte-year). */
const SEEN_RENT = (128n + 33n) * 3480n * 2n;
const BH = [new PublicKey(new Uint8Array(32).fill(7)).toBase58(), new PublicKey(new Uint8Array(32).fill(8)).toBase58()];

interface Chain {
  height: number;
  status: ((sig: string) => unknown) | null;
  sent: { raw: string; skipPreflight: boolean }[];
  preflight: ((raw: Buffer) => Error | null) | null;
  bh: number;
  payerLamports: number;
}

function mockChain(payer: PublicKey): { conn: Connection; chain: Chain } {
  const chain: Chain = { height: 10, status: null, sent: [], preflight: null, bh: 0, payerLamports: 5e9 };
  const acct = (lamports: number, data: Uint8Array) => ({ lamports, data: Buffer.from(data), owner: programId, executable: false, rentEpoch: 0 });
  const config = new Uint8Array(128);
  new DataView(config.buffer).setBigUint64(48, 10n ** 15n, true);
  config[74] = 0; config[75] = 12;
  const tree = new Uint8Array(10240);
  tree[0] = 1; tree[1] = 20; tree[2] = 0; tree[3] = 1;
  const conn = {
    async getMultipleAccountsInfoAndContext(keys: PublicKey[]) {
      const by = (k: PublicKey) => {
        if (k.equals(poolPda(programId))) return acct(1e9, new Uint8Array(96));
        if (k.equals(notetreePda(programId))) return acct(1e8, tree);
        if (k.equals(floatPda(programId))) return acct(1e7, new Uint8Array(64));
        if (k.equals(configPda(programId))) return acct(1e7, config);
        if (k.equals(payer)) return { ...acct(chain.payerLamports, new Uint8Array()), owner: SystemProgram.programId };
        if (k.equals(SYSVAR_RENT_PUBKEY)) { const r = new Uint8Array(17), v = new DataView(r.buffer); v.setBigUint64(0, 3480n, true); v.setFloat64(8, 2, true); return acct(1, r); }
        return null;
      };
      return { context: { slot: 1 }, value: keys.map(by) };
    },
    async getGenesisHash() { return CLUSTER_GENESIS.localnet; },
    async getLatestBlockhash() { return { blockhash: BH[chain.bh % 2]!, lastValidBlockHeight: chain.height + 150 }; },
    async getBlockHeight() { return chain.height; },
    async getSignatureStatuses(sigs: string[]) { return { context: { slot: 1 }, value: sigs.map((s) => chain.status?.(s) ?? null) }; },
    async sendRawTransaction(raw: Buffer, opts: { skipPreflight?: boolean }) {
      const e = !opts.skipPreflight && chain.preflight ? chain.preflight(raw) : null;
      if (e) throw e;
      chain.sent.push({ raw: Buffer.from(raw).toString("base64"), skipPreflight: !!opts.skipPreflight });
      return "sig";
    },
  } as unknown as Connection;
  return { conn, chain };
}

function signerOf(kp: Keypair, log: { calls: number }, alter?: (tx: Transaction) => void): PoolSigner {
  return {
    publicKey: kp.publicKey,
    async signAllTransactions(txs) { log.calls++; for (const tx of txs) { alter?.(tx); tx.partialSign(kp); } return txs; },
  };
}

async function shield() {
  const kp = Keypair.generate();
  const note = noteFromSeed(new Uint8Array(32).fill(1), 10_000_000n);
  const session = buildDeposit({ programId, payer: kp.publicKey, amount: 10_000_000n, pre: note.preBytes, commitment: note.commitmentBytes });
  const { conn, chain } = mockChain(kp.publicKey);
  const shown = await reviewSession({ connection: conn, session, level: "low" });
  return { kp, note, session, conn, chain, shown };
}

test("shield review reads amount, destination, fee and pending fees from the signed bytes and chain", async () => {
  const { shown, note } = await shield();
  assert.ok(canSign(shown), JSON.stringify(shown.blockers));
  assert.equal(shown.amountLamports, "10000000");
  assert.equal(shown.destination, poolPda(programId).toBase58());
  assert.equal(shown.asset, "SOL");
  assert.equal(shown.networkFeeLamports, "10000", "two steps: op 53, then op 55, one signature each");
  assert.equal(shown.floatContribution.status, "live");
  assert.equal(shown.floatContribution.lamports, "0", "a shield is not an exit");
  assert.equal("relayFee" in shown, false, "no user-set relay fee");
  assert.equal(shown.cost.lamports, (10_000n + SEEN_RENT).toString(), "a direct shield: its network fees and the permanent seen marker's rent");
  assert.equal(shown.cost.paidBy, "wallet");
  assert.equal(shown.newNoteCommitment, Buffer.from(note.commitmentBytes).toString("hex"));
});

test("a shown value that differs from a fresh read blocks signing, naming the field", async () => {
  const { shown } = await shield();
  for (const [field, lie] of [["amountLamports", "1"], ["destination", Keypair.generate().publicKey.toBase58()], ["networkFeeLamports", "1"]] as const) {
    const bad = { ...shown, [field]: lie } as Review;
    assert.throws(() => assertSameReview(bad, shown), (e: unknown) => e instanceof PoolError && e.code === "REVIEW_MISMATCH" && (e.details.fields as string[]).includes(field));
  }
  const level = { ...shown, privacy: { ...shown.privacy, level: "high" as const } };
  assert.throws(() => assertSameReview(level, shown), (e: unknown) => e instanceof PoolError && e.code === "REVIEW_MISMATCH");
  assertSameReview(shown, shown);
});

test("a built transaction that is not the reviewed step is refused", async () => {
  const { session } = await shield();
  const tx = buildStepTx(session, 0, BH[0]!);
  assertStepTx(session, 0, tx);
  const extra = buildStepTx(session, 0, BH[0]!).add(SystemProgram.transfer({ fromPubkey: new PublicKey(session.payer), toPubkey: Keypair.generate().publicKey, lamports: 1 }));
  assert.throws(() => assertStepTx(session, 0, extra), (e: unknown) => e instanceof PoolError && e.code === "REVIEW_MISMATCH");
  const data = buildStepTx(session, 0, BH[0]!);
  const ix = data.instructions.at(-1)!;
  ix.data = Buffer.from(ix.data); ix.data[1] = ix.data[1]! ^ 1;
  assert.throws(() => assertStepTx(session, 0, data), (e: unknown) => e instanceof PoolError && e.code === "REVIEW_MISMATCH");
});

test("a plan changed after review (amount in the instruction) is refused at click time", async () => {
  const { kp, session, conn, chain, shown } = await shield();
  const bad: SessionFile = structuredClone(session);
  const d = Buffer.from(bad.txs[0]!.ixs[0]!.dataB64, "base64"); d.writeBigUInt64LE(9_000_000n, 1); bad.txs[0]!.ixs[0]!.dataB64 = d.toString("base64");
  const log = { calls: 0 };
  await assert.rejects(sendSession({ connection: conn, session: bad, shown, review: { level: "low" }, signer: signerOf(kp, log), save: () => undefined }),
    (e: unknown) => e instanceof PoolError && e.code === "REVIEW_MISMATCH");
  assert.equal(log.calls, 0); assert.equal(chain.sent.length, 0);
});

test("a wallet that changes the message is refused and nothing is broadcast", async () => {
  const { kp, session, conn, chain, shown } = await shield();
  const log = { calls: 0 };
  const signer = signerOf(kp, log, (tx) => tx.add(SystemProgram.transfer({ fromPubkey: kp.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 1 })));
  await assert.rejects(sendSession({ connection: conn, session, shown, review: { level: "low" }, signer, save: () => undefined }),
    (e: unknown) => e instanceof PoolError && e.code === "WALLET_ALTERED_TX");
  assert.equal(chain.sent.length, 0);
});

test("closed tab after signing: resume resends the exact saved bytes and signs nothing new", async () => {
  const { kp, session, conn, chain, shown } = await shield();
  const log = { calls: 0 };
  let file = session;
  const save = (s: SessionFile) => { file = s; };
  const r1 = await sendSession({ connection: conn, session, shown, review: { level: "low" }, signer: signerOf(kp, log), save, stopBeforeBroadcast: true });
  assert.equal(r1.status, "paused");
  const saved = file.txs[0]!.sent!;
  assert.ok(saved.rawB64 && saved.signature);
  assert.equal(chain.sent.length, 0);
  let polls = 0;
  chain.status = (sig) => (sig === saved.signature && ++polls > 1 ? { slot: 2, confirmations: 1, err: null, confirmationStatus: "confirmed" } : null);
  // The shield is two steps (op 53, then op 55 in the next wave); this test is about step 0, so it stops once it lands.
  const r2 = await sendSession({ connection: conn, session: file, shown: await reviewSession({ connection: conn, session: file, level: "low" }), review: { level: "low" }, signer: signerOf(kp, log), save, pollMs: 1, stopAfterConfirmed: 1 });
  assert.equal(r2.status, "paused");
  assert.equal(log.calls, 1, "no second signature");
  assert.ok(chain.sent.length >= 1 && chain.sent.every((s) => s.raw === saved.rawB64), "only the saved bytes went out");
  assert.equal(file.txs[0]!.signature, saved.signature);
});

test("an expired, unlanded step is signed again; three expiries report the tree as busy", async () => {
  const { kp, session, conn, chain, shown } = await shield();
  const log = { calls: 0 };
  let file = session;
  await sendSession({ connection: conn, session, shown, review: { level: "low" }, signer: signerOf(kp, log), save: (s) => { file = s; }, stopBeforeBroadcast: true });
  const first = file.txs[0]!.sent!;
  chain.height = first.lastValidBlockHeight + 1;
  chain.bh = 1;
  const orig = conn.getLatestBlockhash.bind(conn);
  (conn as unknown as { getLatestBlockhash: () => Promise<unknown> }).getLatestBlockhash = async () => { const r = await orig(); chain.height = (r as { lastValidBlockHeight: number }).lastValidBlockHeight + 1; return r; };
  const r = await sendSession({ connection: conn, session: file, shown, review: { level: "low" }, signer: signerOf(kp, log), save: (s) => { file = s; }, pollMs: 1 });
  assert.equal(r.status, "waiting");
  assert.equal((r as { code: string }).code, "TREE_BUSY");
  assert.ok(log.calls >= 3, "each expiry was signed again");
});

test("a landed status is checked before a step is called expired", async () => {
  const { kp, session, conn, chain, shown } = await shield();
  const log = { calls: 0 };
  let file = session;
  await sendSession({ connection: conn, session, shown, review: { level: "low" }, signer: signerOf(kp, log), save: (s) => { file = s; }, stopBeforeBroadcast: true });
  const sent = file.txs[0]!.sent!;
  chain.height = sent.lastValidBlockHeight + 5;
  chain.status = (sig) => (sig === sent.signature ? { slot: 2, confirmations: 1, err: null, confirmationStatus: "finalized" } : null);
  const r = await sendSession({ connection: conn, session: file, shown, review: { level: "low" }, signer: signerOf(kp, log), save: (s) => { file = s; }, pollMs: 1, stopAfterConfirmed: 1 });
  assert.equal(r.status, "paused", "step 0 landed; the append (op 55) is the next wave");
  assert.ok(file.txs[0]!.signature);
  assert.equal(log.calls, 1, "a landed step is never signed twice");
});

test("Custom 146 at preflight is an honest wait and clears the dead signature", async () => {
  const { kp, session, conn, chain, shown } = await shield();
  chain.preflight = () => Object.assign(new Error("Transaction simulation failed: Error processing Instruction 2: custom program error: 0x92"), {});
  let file = session;
  const r = await sendSession({ connection: conn, session, shown, review: { level: "low" }, signer: signerOf(kp, { calls: 0 }), save: (s) => { file = s; } });
  assert.equal(r.status, "waiting");
  assert.equal((r as { code: string }).code, "FLOAT_SHORT");
  assert.equal(file.txs[0]!.sent, null);
});

test("a spend at Medium or above goes through the relay unless the exception is named", async () => {
  const { kp, session, conn, shown } = await shield();
  const spend = { ...session, kind: "transfer" as const };
  const log = { calls: 0 };
  for (const level of ["medium", "high", "ultra"] as const) {
    await assert.rejects(sendSession({ connection: conn, session: spend, shown, review: { level }, signer: signerOf(kp, log), save: () => undefined }),
      (e: unknown) => e instanceof PoolError && e.code === "RELAY_REQUIRED");
  }
  assert.equal(log.calls, 0);
  assert.equal(routeFor("low", "transfer"), "direct");
  assert.equal(routeFor("medium", "transfer"), "relay");
  assert.equal(routeFor("medium", "transfer", { directAcknowledged: true }), "direct");
  assert.throws(() => checkRelayConfig(null), (e: unknown) => e instanceof PoolError && e.code === "RELAY_NOT_DEPLOYED");
  assert.throws(() => checkRelayConfig({ onionUrl: "https://relay.example.com/", relayer: kp.publicKey }), (e: unknown) => e instanceof PoolError && e.code === "RELAY_NOT_ONION");
  const a = padUpload({ v: 1, kind: "withdraw", programId: programId.toBase58(), recipient: kp.publicKey.toBase58(), relayer: kp.publicKey.toBase58(), planDigest: "00", publicBin: new Uint8Array(10), setupInput: new Uint8Array(100), queries: [] });
  const b = padUpload({ v: 1, kind: "withdraw", programId: programId.toBase58(), recipient: kp.publicKey.toBase58(), relayer: kp.publicKey.toBase58(), planDigest: "00", publicBin: new Uint8Array(10), setupInput: new Uint8Array(9000), queries: [new Uint8Array(4000)] });
  assert.equal(a.length, RELAY_BUCKET_BYTES); assert.equal(b.length, RELAY_BUCKET_BYTES);
});

test("the prover worker loses its network globals, and a wasm with any import is refused", async () => {
  const g: Record<string, unknown> = { fetch: () => 1, XMLHttpRequest: class {}, WebSocket: class {}, importScripts: () => 1, postMessage: () => 1 };
  const gone = lockdownWorker(g);
  assert.deepEqual(gone.sort(), ["WebSocket", "XMLHttpRequest", "fetch", "importScripts"]);
  assert.equal(g.fetch, undefined); assert.equal(typeof g.postMessage, "function");
  // (module (import "env" "f" (func)))
  const withImport = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 2, 9, 1, 3, 101, 110, 118, 1, 102, 0, 0]);
  await assert.rejects(loadWasmFromBytes(withImport, { expectedSha256: proverSha256(withImport), domain: { programId, cluster: "localnet" } }), (e: unknown) => e instanceof PoolError && e.code === "PROVER_WASM_MISSING");
});
