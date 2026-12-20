#!/usr/bin/env node
/**
 * End-to-end on a LOCAL validator only: a real deposit, a real wasm proof against the live note-tree root,
 * and a withdrawal with change, sent through reviewSession + sendSession with a test signer standing in
 * for the wallet. Throwaway keys from Keypair.generate(). Refuses any RPC that is not 127.0.0.1 and any
 * cluster whose genesis is devnet or mainnet-beta.
 *
 *   RPC_URL=http://127.0.0.1:27899 POOL_WASM=... OUT_DIR=... node scripts/localnet-e2e.ts
 */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { Connection, Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram, SYSVAR_RENT_PUBKEY, Transaction, TransactionInstruction, sendAndConfirmRawTransaction, sendAndConfirmTransaction } from "@solana/web3.js";
import { bytesEq, hex, readU64, sha256Bytes, unhex } from "../src/bytes.ts";
import { indexNoteTree, verifyLeaves, type Rpc } from "../src/indexer.ts";
import { decodeSnapshot, encodeSnapshot, loadLeaves } from "../src/snapshot.ts";
import { runCli, type CliDeps } from "../src/cli.ts";
import { confirmDeposit, planDepositNote } from "../src/anon.ts";
import { decryptStore, emptyPlaintext, encryptStore } from "../src/store.ts";
import { PoolError } from "../src/errors.ts";
import { configPda, floatPda, notetreePda, nullifierPda, poolPda, rolePda, ROLES } from "../src/layout.ts";
import { noteFromSeed } from "../src/note.ts";
import { NoteTree, pathForNote, readNoteTree } from "../src/notetree.ts";
import { buildDeposit, buildPlan } from "../src/plan.ts";
import { proveNode, proverSha256 } from "../src/prover.ts";
import { programSignatureUnits, relayRepayLamports } from "../src/fees.ts";
import { CAP_TX_FULL_T192 } from "../src/layout.ts";
import { cappedParts } from "../src/prover.ts";
import { buildRelayPlan } from "../src/relay-plan.ts";
// The real relayer (Freeze 2 C2): its service, journal, native checker and v1 signer.
import { createRelayer, serveRelayer as serveRealRelayer } from "../../pool-relayer/src/service.ts";
import { Journal } from "../../pool-relayer/src/journal.ts";
import { nativeVerifier } from "../../pool-relayer/src/verify.ts";
import { assertSameReview, canSign, intentOf, rentExempt, reviewSession, stepFeeLamports, type Review } from "../src/review.ts";
import { sendSession, type PoolSigner, type SendEvent } from "../src/send.ts";
import { confirmTx, decodeSession, encodeSession, type SessionFile } from "../src/session.ts";
import { buildStepTx } from "../src/review.ts";
import { QUERY_MODE_UNSET } from "../src/layout.ts";
import { V1_OR_RELAY_NOTICE, assembleV1Transaction, decodeV1Transaction, fullPathAllowed, getV1Transaction, route, tryDirectV1OrFallback, walletAdvertisesV1 } from "../src/v1.ts";
import { sendV1Session, v1SignerFromWallet } from "../src/send-v1.ts";
import { createPrivateKey, sign as edSign } from "node:crypto";
import { RELAY_BUCKET_BYTES, httpTransport, relayReadConnection, relaySend, routeFor, type RelayTransport } from "../src/relay.ts";
import { socksFetch } from "./socks-fetch.ts";

/** The payout's return data (set_payout_return): tx count u16 LE || K u64 LE. web3.js types omit returnData. */
const returnBytes = (tx: unknown) => Buffer.from((tx as { meta: { returnData: { data: [string, string] } } }).meta.returnData.data[0], "base64");
const s0Indices = (s: SessionFile, wave: number) => s.txs.map((x, i) => ({ x, i })).filter(({ x }) => x.wave === wave).map(({ i }) => i);

const RPC_URL = process.env.RPC_URL ?? "";
const WASM = process.env.POOL_WASM ?? "";
const OUT = process.env.OUT_DIR ?? "";
const PROGRAM = new PublicKey(new Uint8Array(32).fill(0x9e));
const GENESIS_DEVNET = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
const GENESIS_MAINNET = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";

const url = new URL(RPC_URL);
if (url.hostname !== "127.0.0.1" || url.protocol !== "http:") { console.error("refusing: RPC_URL must be http://127.0.0.1"); process.exit(2); }
if (!WASM || !OUT) { console.error("set POOL_WASM and OUT_DIR"); process.exit(2); }
mkdirSync(OUT, { recursive: true });

const conn = new Connection(RPC_URL, { commitment: "confirmed" });
const genesis = await conn.getGenesisHash();
if (genesis === GENESIS_DEVNET || genesis === GENESIS_MAINNET) { console.error("refusing: not a local cluster"); process.exit(2); }

const times: Record<string, number> = {};
const t = async <T>(name: string, f: () => Promise<T>): Promise<T> => {
  const t0 = performance.now();
  try { return await f(); } finally { times[name] = Math.round(performance.now() - t0); }
};
const u64 = (n: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(n); return b; };
const bal = async (k: PublicKey) => BigInt(await conn.getBalance(k, "confirmed"));
const airdrop = async (k: PublicKey, sol: number) => {
  const sig = await conn.requestAirdrop(k, sol * LAMPORTS_PER_SOL);
  const bh = await conn.getLatestBlockhash();
  await conn.confirmTransaction({ signature: sig, ...bh }, "confirmed");
};

/** Wallet Standard stand-in for a v1-capable wallet (G1-10): solana:signTransaction over v1 wire bytes, throwaway key. */
function v1Wallet(kp: Keypair, log: { prompts: number; signed: number }, versions: (string | number)[] = ["legacy", 0, 1]) {
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), kp.secretKey.subarray(0, 32)]), format: "der", type: "pkcs8" });
  return { features: { "solana:signTransaction": { supportedTransactionVersions: versions,
    async signTransaction(...inputs: { transaction: Uint8Array }[]) {
      log.prompts++; log.signed += inputs.length;
      return inputs.map(({ transaction }) => { const m = decodeV1Transaction(transaction).messageBytes; return { signedTransaction: assembleV1Transaction(m, [new Uint8Array(edSign(null, m, key))]) }; });
    } } } };
}

/** Wallet stand-in. Counts prompts and signatures; never alters the message. */
function testSigner(kp: Keypair, log: { prompts: number; signed: number }): PoolSigner {
  return {
    publicKey: kp.publicKey,
    async signAllTransactions(txs) {
      log.prompts++;
      log.signed += txs.length;
      for (const tx of txs) tx.partialSign(kp);
      return txs;
    },
  };
}

// ---- pool bootstrap (governance ops, throwaway admin) ----
// Init (ops 47/54) must be signed by the upgrade authority: run-e2e.sh makes a throwaway localnet key for it.
const UPGRADE_KEY = process.env.UPGRADE_KEY ?? "";
if (!UPGRADE_KEY) { console.error("set UPGRADE_KEY (run-e2e.sh makes a throwaway one)"); process.exit(2); }
const admin = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(UPGRADE_KEY, "utf8")) as number[]));
await airdrop(admin.publicKey, 50);
const sys = SystemProgram.programId;
const programData = PublicKey.findProgramAddressSync([PROGRAM.toBuffer()], new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111"))[0];
const adminIx = (data: Buffer, keys: PublicKey[]) => new TransactionInstruction({
  programId: PROGRAM, data,
  keys: [{ pubkey: admin.publicKey, isSigner: true, isWritable: true }, ...keys.map((pubkey) => ({ pubkey, isSigner: false, isWritable: !pubkey.equals(sys) && !pubkey.equals(programData) }))],
});
const pool = poolPda(PROGRAM);
const tree = notetreePda(PROGRAM);
const float = floatPda(PROGRAM);
const config = configPda(PROGRAM);
await sendAndConfirmTransaction(conn, new Transaction().add(
  adminIx(Buffer.concat([Buffer.from([47]), Keypair.generate().publicKey.toBuffer(), u64(0n), u64(20n * BigInt(LAMPORTS_PER_SOL))]), [config, float, sys, programData]),
  adminIx(Buffer.concat([Buffer.from([54]), u64(5n * BigInt(LAMPORTS_PER_SOL))]), [pool, tree, sys, programData]),
), [admin], { commitment: "confirmed" });
// The float holds only its rent floor, so the first spend must hit the honest wait (Custom 146).

const report: Record<string, unknown> = { programId: PROGRAM.toBase58(), genesis };

// ---- 1. shield: a real deposit ----
const alice = Keypair.generate();
await airdrop(alice.publicKey, 10);
const seed1 = crypto.getRandomValues(new Uint8Array(32));
const V_IN = 1_000_000_000n;
const note1 = noteFromSeed(seed1, V_IN);
const dep = buildDeposit({ programId: PROGRAM, payer: alice.publicKey, amount: V_IN, pre: note1.preBytes, commitment: note1.commitmentBytes });
const depReview = await t("shield.review", () => reviewSession({ connection: conn, session: dep, level: "low" }));
assert.ok(canSign(depReview), JSON.stringify(depReview.blockers));
assert.equal(depReview.amountLamports, V_IN.toString());
assert.equal(depReview.destination, pool.toBase58());
const aliceLog = { prompts: 0, signed: 0 };
const pool0 = await bal(pool);
const alice0 = await bal(alice.publicKey);
const floatDep0 = await bal(float);
let depSession: SessionFile = dep;
const depOut = await t("shield.send", () => sendSession({
  connection: conn, session: dep, shown: depReview, review: { level: "low" }, signer: testSigner(alice, aliceLog),
  save: (s) => { depSession = s; },
}));
assert.equal(depOut.status, "done");
const depSig = depSession.txs[0]!.signature!;
const depTx = await conn.getTransaction(depSig, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
// Two steps (op 53, op 55). The pending deposit's rent comes back at op 55; the 33-byte seen marker's rent stays.
const appTx = await conn.getTransaction(depSession.txs[1]!.signature!, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
const depFees = BigInt(depTx!.meta!.fee) + BigInt(appTx!.meta!.fee);
assert.equal(depFees, BigInt(depReview.networkFeeLamports), "shield fee shown = fees landed");
assert.equal((await bal(pool)) - pool0, V_IN, "pool got exactly the shown amount");
const seenRent = BigInt(await conn.getMinimumBalanceForRentExemption(33));
assert.equal(depReview.permanentRentLamports, seenRent.toString(), "seen marker rent shown");
const depFloat = (await bal(float)) - floatDep0;
assert.equal(depFloat, 100_000n, "Freeze 2: a self-paid deposit pays 100,000 to the float");
assert.equal(alice0 - (await bal(alice.publicKey)), V_IN + depFees + seenRent + depFloat, "wallet paid amount + fees + seen marker rent + float");
const landedDep = Buffer.from(depTx!.transaction.message.compiledInstructions.at(-1)!.data);
assert.equal(readU64(landedDep, 1).toString(), depReview.amountLamports, "landed deposit amount = shown");
assert.equal(hex(landedDep.subarray(45, 81)), depReview.newNoteCommitment);
report.shield = { floatLamports: depFloat.toString(), signature: depSig, feeLamports: depTx!.meta!.fee, cu: depTx!.meta!.computeUnitsConsumed, prompts: aliceLog.prompts };

// ---- 2. a real proof against the live root ----
const treeData = new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data);
const leaves = [note1.commitmentBytes];
const path = pathForNote(treeData, leaves, 0);
const poolData = new Uint8Array((await conn.getAccountInfo(pool, "confirmed"))!.data);
assert.ok(bytesEq(path.root, poolData.subarray(4, 40)), "path opens to the live pool root");
const fresh = Keypair.generate().publicKey;
// Freeze 2 (9728fe8 born_relayed): a withdrawal to another address is born capped, so the direct full path is the
// wallet paying itself. The direct leg here is that self-exit (DirectExit: K = 0, the wallet pays fees and rent).
const bob = Keypair.generate();
await airdrop(bob.publicKey, 5);
const recipient = bob.publicKey;
const PUB = 400_000_000n;
const seed2 = crypto.getRandomValues(new Uint8Array(32));
const change = noteFromSeed(seed2, V_IN - PUB);
const wasm = new Uint8Array(readFileSync(WASM));
const wasmPin = process.env.POOL_WASM_SHA256 ?? proverSha256(wasm);
{ // Review G1-14: a full-path plan to another address is refused at review, before anything is signed.
  const toFresh = await t("prove.wasm.fresh", () => proveNode(wasm, {
    witnessSeed: seed1, osRand: crypto.getRandomValues(new Uint8Array(32)), recipient: fresh.toBytes(),
    vIn: V_IN, pubAmount: PUB, pubSign: 0, preOut: change.preBytes, noteTree: treeData, leaves, leafIndex: 0,
  }, { expectedSha256: wasmPin, domain: { programId: PROGRAM, cluster: "localnet" } }));
  const p = buildPlan({ programId: PROGRAM, payer: bob.publicKey, recipient: fresh, kind: "withdraw", publicBin: toFresh.publicBin, setupInput: toFresh.setupInput, queries: toFresh.queries, noteNullifierHash: note1.nullifierHash });
  const r = await reviewSession({ connection: conn, session: p, level: "low", leafIndex: 0 });
  assert.ok(r.blockers.some((b) => b.code === "FULL_PATH_NEEDS_SELF"), JSON.stringify(r.blockers));
  assert.equal(canSign(r), false);
  report.fullPathToOtherAddress = "refused at review (FULL_PATH_NEEDS_SELF), nothing signed";
}
const bundle = await t("prove.wasm", () => proveNode(wasm, {
  witnessSeed: seed1, osRand: crypto.getRandomValues(new Uint8Array(32)), recipient: recipient.toBytes(),
  vIn: V_IN, pubAmount: PUB, pubSign: 0, preOut: change.preBytes, noteTree: treeData, leaves, leafIndex: 0,
}, { expectedSha256: wasmPin, domain: { programId: PROGRAM, cluster: "localnet" } }));
writeFileSync(`${OUT}/setup-input.bin`, bundle.setupInput);

// ---- 3. direct withdraw with change: the wallet pays and receives (full path, legacy transactions) ----
let plan = buildPlan({
  programId: PROGRAM, payer: bob.publicKey, recipient, kind: "withdraw", allowPayerRecipient: true,
  publicBin: bundle.publicBin, setupInput: bundle.setupInput, queries: bundle.queries, noteNullifierHash: note1.nullifierHash,
});
const sessionFile = `${OUT}/withdraw.session.json`;
const persist = (s: SessionFile) => writeFileSync(sessionFile, encodeSession(s));
persist(plan);
const reviewOpts = { level: "low" as const, leafIndex: 0, outputNote: { seed: seed2, value: V_IN - PUB } };
const bobLog = { prompts: 0, signed: 0 };
const events: SendEvent[] = [];
const onEvent = (e: SendEvent) => events.push(e);

// 3a. the float is short: honest wait, nothing signed
const shortReview = await reviewSession({ connection: conn, session: plan, ...reviewOpts });
assert.deepEqual(shortReview.blockers.map((b) => [b.kind, b.code]), [["wait", "FLOAT_SHORT"]]);
assert.equal(canSign(shortReview), false);
const waited = await sendSession({ connection: conn, session: plan, shown: shortReview, review: reviewOpts, signer: testSigner(bob, bobLog), save: persist });
assert.equal(waited.status, "waiting");
assert.equal(bobLog.signed, 0, "nothing signed while waiting");
report.floatShort = { status: waited.status, code: (waited as { code: string }).code, signed: bobLog.signed };

// 3a'. the same wait from the program itself: the stake (query buffer) and the birth share wave 0's one transaction,
// which the float must front. Expect Custom 146 (0x92), and the stake rolls back with it: the query buffer stays empty.
{
  const w0 = s0Indices(plan, 0);
  assert.equal(w0.length, 1, "stake and birth are one transaction");
  const tx = buildStepTx(plan, w0[0]!, (await conn.getLatestBlockhash("confirmed")).blockhash);
  tx.sign(bob);
  const sim = await conn.simulateTransaction(tx);
  const err = JSON.stringify(sim.value.err);
  assert.match(err, /"Custom":146/, `stake+birth simulation: ${err}`);
  const sent = await conn.sendRawTransaction(tx.serialize(), { skipPreflight: true });
  await conn.confirmTransaction(sent, "confirmed").catch(() => undefined);
  const query = rolePda(PROGRAM, bob.publicKey, Buffer.from(plan.digestHex, "hex"), "query").key;
  assert.equal(await conn.getAccountInfo(query, "confirmed"), null, "a birth refused with 146 leaves no stake behind");
  report.custom146 = `stake+birth: ${err}; query buffer not created`;
}

// 3b. top up the float, review again: now nothing blocks
await sendAndConfirmTransaction(conn, new Transaction().add(adminIx(Buffer.concat([Buffer.from([48]), u64(3n * BigInt(LAMPORTS_PER_SOL))]), [float, sys])), [admin], { commitment: "confirmed" });
const float0 = await bal(float);
const pool1 = await bal(pool);
const bob0 = await bal(bob.publicKey);

let s1 = decodeSession(readFileSync(sessionFile, "utf8"));
const shown1 = await t("withdraw.review", () => reviewSession({ connection: conn, session: s1, ...reviewOpts }));
assert.ok(canSign(shown1), JSON.stringify(shown1.blockers));
assert.equal(shown1.amountLamports, PUB.toString(), "review amount = proof public amount");
assert.equal(shown1.destination, recipient.toBase58(), "review destination = proof recipient");
assert.equal(shown1.changeChecked, "matches");
assert.equal(shown1.changeLamports, (V_IN - PUB).toString());
assert.equal(shown1.newNoteCommitment, hex(change.commitmentBytes));
assert.equal(shown1.floatContribution.status, "live");
{ // The review computes rent and fees locally (one read); check both against this validator's own answers.
  const sysvar = new Uint8Array((await conn.getAccountInfo(SYSVAR_RENT_PUBKEY))!.data);
  for (const n of [0, 33, 165, 10240]) assert.equal(rentExempt(sysvar, n), BigInt(await conn.getMinimumBalanceForRentExemption(n)), `rent for ${n} bytes`);
  const { blockhash } = await conn.getLatestBlockhash();
  for (const i of [0, Math.floor(s1.txs.length / 2), s1.txs.length - 1]) {
    assert.equal(stepFeeLamports(s1, i), BigInt((await conn.getFeeForMessage(buildStepTx(s1, i, blockhash).compileMessage())).value!), `fee for step ${i}`);
  }
}
assert.equal(shown1.privacy.countedAt, "proof-root");
assert.equal(shown1.privacy.crowd, "1", "crowd counted at the proof's root (one leaf), not the live tree");
assert.equal(shown1.privacy.since, "0");
assert.equal(shown1.floatContribution.lamports, "100000");

// 3c. a tampered plan is refused before signing
{
  const bad = structuredClone(s1);
  const payout = bad.txs.find((x) => x.ixs[0]!.op === 41)!;
  payout.ixs[0]!.accounts[9]!.pubkey = admin.publicKey.toBase58();
  assert.throws(() => intentOf(bad), (e: unknown) => e instanceof PoolError && e.code === "REVIEW_MISMATCH");
  const lied: Review = { ...shown1, amountLamports: "1" };
  assert.throws(() => assertSameReview(lied, shown1), (e: unknown) => e instanceof PoolError && e.code === "REVIEW_MISMATCH");
  const altering: PoolSigner = {
    publicKey: bob.publicKey,
    async signAllTransactions(txs) {
      for (const tx of txs) { tx.add(SystemProgram.transfer({ fromPubkey: bob.publicKey, toPubkey: admin.publicKey, lamports: 1 })); tx.partialSign(bob); }
      return txs;
    },
  };
  const r = await sendSession({ connection: conn, session: s1, shown: shown1, review: reviewOpts, signer: altering, save: () => undefined }).catch((e: unknown) => e);
  assert.ok(r instanceof PoolError && r.code === "WALLET_ALTERED_TX", String(r));
  report.refusals = ["REVIEW_MISMATCH (payout recipient swapped)", "REVIEW_MISMATCH (shown amount differs)", "WALLET_ALTERED_TX (wallet appended a transfer)"];
}

// 3d. first run: stop after 30 confirmations, as a closed tab would
const r1 = await t("withdraw.send.run1", () => sendSession({
  connection: conn, session: s1, shown: shown1, review: reviewOpts, signer: testSigner(bob, bobLog), save: persist, onEvent, stopAfterConfirmed: 30,
}));
assert.equal(r1.status, "paused");

// 3e. reopen from the file, review again (what remains), sign one batch and "close the tab" before broadcast
let s2 = decodeSession(readFileSync(sessionFile, "utf8"));
const shown2 = await reviewSession({ connection: conn, session: s2, ...reviewOpts });
assert.ok(canSign(shown2));
assert.ok(shown2.transactions < shown1.transactions);
const r2 = await sendSession({ connection: conn, session: s2, shown: shown2, review: reviewOpts, signer: testSigner(bob, bobLog), save: persist, onEvent, stopBeforeBroadcast: true });
assert.equal(r2.status, "paused");
const s3 = decodeSession(readFileSync(sessionFile, "utf8"));
const savedSigned = s3.txs.map((x, i) => ({ i, sig: x.sent?.signature })).filter((x) => x.sig);
const savedRaw = s3.txs.map((x, i) => ({ i, raw: x.sent?.rawB64 ?? "" })).filter((x) => x.raw);
assert.ok(savedSigned.length > 0, "signed-not-sent steps were saved");

// 3f. reopen again: the saved bytes go out with the same signatures, then the rest
const shown3 = await reviewSession({ connection: conn, session: s3, ...reviewOpts });
const signedBefore = bobLog.signed;
const r3 = await t("withdraw.send.run3", () => sendSession({
  connection: conn, session: s3, shown: shown3, review: reviewOpts, signer: testSigner(bob, bobLog), save: persist, onEvent,
}));
assert.equal(r3.status, "done");
const done = decodeSession(readFileSync(sessionFile, "utf8"));
for (const { i, sig } of savedSigned) assert.equal(done.txs[i]!.signature, sig, `step ${i} landed with the saved signature`);
report.resume = { pausedAfterConfirmed: 30, savedUnbroadcast: savedSigned.length, sameSignatureLanded: savedSigned.length, signedOnResume: bobLog.signed - signedBefore };

// 3g. the exact signed bytes of a landed step, sent again, do not run twice
const recipientDone = await bal(recipient);
{
  const { i, raw } = savedRaw[0]!;
  const again = await conn.sendRawTransaction(Buffer.from(raw, "base64"), { skipPreflight: true, maxRetries: 0 }).catch((e: unknown) => `rejected: ${String((e as Error).message).slice(0, 120)}`);
  await new Promise((r) => setTimeout(r, 2000));
  assert.equal(await bal(recipient), recipientDone, "a resend changed nothing");
  report.exactResend = { step: i, savedSignature: done.txs[i]!.signature, resendResult: again };
}

// ---- 4. what landed equals what was shown ----
const fees: bigint[] = [];
const cus: Record<string, number> = {};
for (const x of done.txs) {
  const got = await conn.getTransaction(x.signature!, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
  assert.equal(got!.meta!.err, null);
  fees.push(BigInt(got!.meta!.fee));
  const name = x.ixs[0]!.name.replace(/-\d+$/, "");
  cus[name] = Math.max(cus[name] ?? 0, got!.meta!.computeUnitsConsumed ?? 0);
}
const feeTotal = fees.reduce((a, b) => a + b, 0n);
// The program's payout (be7608c): recipient != payer, so the note repays the payer K and pays the contribution.
// Return data: tx count (u16 LE) || K (u64 LE).
const payoutRow = done.txs.find((x) => x.ixs.some((ix) => ix.op === 41))!;
const payoutTx = await conn.getTransaction(payoutRow.signature!, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
const ret = returnBytes(payoutTx);
const payoutTxCount = ret.readUInt16LE(0);
const K = ret.readBigUInt64LE(2);
const CONTRIB = BigInt(shown1.floatContribution.lamports);
assert.equal(programSignatureUnits(s1), payoutTxCount, "the SDK's count before sending = the program's count in the payout's return data");
assert.ok(payoutTxCount + 1 <= CAP_TX_FULL_T192, "the full path stays under its 500 cap");
assert.equal(pool1 - (await bal(pool)), PUB, "pool paid exactly the shown amount");
const nf = await conn.getAccountInfo(nullifierPda(PROGRAM, pool, note1.nullifierHash).key, "confirmed");
assert.equal(nf!.data[0], 2, "nullifier paid");
assert.equal(await bal(float), float0 + CONTRIB, "float got every fronted lamport back, plus the contribution");
for (const role of ROLES) assert.equal(await conn.getAccountInfo(rolePda(PROGRAM, bob.publicKey, Buffer.from(done.digestHex, "hex"), role).key, "confirmed"), null, `${role} closed`);
const bobSpent = bob0 - (await bal(bob.publicKey));
const nfRent = BigInt(await conn.getMinimumBalanceForRentExemption(33));
// The stake and the birth are one wave-0 transaction, sent after bob0 was read: every fee counts, and the stake
// paid there comes back at close (net zero).
// DirectExit (payer = recipient): no K; the note pays the wallet the amount less the contribution.
assert.equal(bobSpent, feeTotal + nfRent - (PUB - CONTRIB), "wallet paid fees + spent-marker rent, got amount - contribution; stake came back");
assert.equal(shown1.cost.lamports, (feeTotal + nfRent).toString(), "the review's wallet cost = fees + record rent landed");
assert.equal(shown1.cost.paidBy, "wallet");
assert.equal(BigInt(shown1.networkFeeLamports), feeTotal, "network fee shown at click = fees landed for those steps");
assert.equal(shown1.permanentRentLamports, nfRent.toString());
const treeAfter = readNoteTree(new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data));
assert.equal(treeAfter.nextIndex, 2);
const replay = NoteTree.fromLeaves([note1.commitmentBytes, change.commitmentBytes]);
assert.ok(bytesEq(replay.rootBytes(), new Uint8Array((await conn.getAccountInfo(pool, "confirmed"))!.data).subarray(4, 40)), "change note is leaf 1 of the live tree");
const changePath = pathForNote(new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data), [note1.commitmentBytes, change.commitmentBytes], 1);

const parallel = new Map<number, number>();
for (const e of events) if (e.type === "sent") { const w = done.txs[e.index]!.wave; parallel.set(w, (parallel.get(w) ?? 0) + 1); }
report.withdraw = {
  transactions: done.txs.length, prompts: bobLog.prompts, signed: bobLog.signed,
  feeShownFirstClick: shown1.networkFeeLamports, feeLanded: feeTotal.toString(),
  costShown: shown1.cost.lamports, programK: K.toString(), selfExit: true, programTxCount: payoutTxCount, sdkTxCount: programSignatureUnits(s1), planTxCount: done.txs.length, contribution: CONTRIB.toString(),
  nullifierRent: nfRent.toString(), changeLeafIndex: changePath.leafIndex,
  maxSentInOneWave: Math.max(...parallel.values()), cuMaxByStep: cus,
  expired: events.filter((e) => e.type === "expired").length, resent: events.filter((e) => e.type === "resent").length,
};
let leg6: { crowd: Uint8Array[]; seed: Uint8Array; note: ReturnType<typeof noteFromSeed>; value: bigint } | null = null;
// ---- 5. Medium: the relay route. One padded upload; the real pool-relayer checks the proof, pays and streams v1 steps; this client signs nothing ----
{
  // Eleven other notes after the change note, so Medium (10) is met at the proof's root.
  const crowd = [note1.commitmentBytes, change.commitmentBytes];
  for (let k = 0; k < 11; k++) {
    const n = noteFromSeed(crypto.getRandomValues(new Uint8Array(32)), 50_000_000n);
    const d = buildDeposit({ programId: PROGRAM, payer: alice.publicKey, amount: 50_000_000n, pre: n.preBytes, commitment: n.commitmentBytes });
    for (let i = 0; i < d.txs.length; i++) { // op 53, then op 55
      const tx = buildStepTx(d, i, (await conn.getLatestBlockhash("confirmed")).blockhash);
      tx.sign(alice);
      await sendAndConfirmRawTransaction(conn, tx.serialize(), { commitment: "confirmed" });
    }
    crowd.push(n.commitmentBytes);
  }
  const tree2 = new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data);
  const recipient2 = Keypair.generate().publicKey;
  const PUB2 = 200_000_000n, V2 = V_IN - PUB;
  const seed3 = crypto.getRandomValues(new Uint8Array(32));
  const change2 = noteFromSeed(seed3, V2 - PUB2);
  const bundle2 = await t("relay.prove.wasm", () => proveNode(wasm, {
    witnessSeed: seed2, osRand: crypto.getRandomValues(new Uint8Array(32)), recipient: recipient2.toBytes(),
    vIn: V2, pubAmount: PUB2, pubSign: 0, preOut: change2.preBytes, noteTree: tree2, leaves: crowd, leafIndex: 1,
  }, { expectedSha256: wasmPin, domain: { programId: PROGRAM, cluster: "localnet" } }));
  const relayer = Keypair.generate();
  await airdrop(relayer.publicKey, 4); // covers the relayer's outlays (no balance cap since owner 2026-12-11)
  const pin = JSON.parse(readFileSync(new URL("../../pool-relayer/native/PIN.json", import.meta.url), "utf8")) as { checkerSha256: string };
  const real = await createRelayer({
    connection: conn, keypair: relayer, programId: PROGRAM, pollMs: 300,
    journal: new Journal(`${OUT}/relayer-journal`),
    verify: nativeVerifier({ bin: new URL("../../pool-relayer/native/target/release/pool-relay-verify", import.meta.url).pathname, sha256: pin.checkerSha256, cluster: "localnet" }),
  });
  const { server, port } = await serveRealRelayer(real);
  try {
    const ONION = `http://${"r".repeat(56)}.onion/`;
    // Tor stand-in: the onion host is reached at the stub's 127.0.0.1 door.
    const viaTor: typeof fetch = (u, init) => fetch(String(u).replace(ONION, `http://127.0.0.1:${port}/`), init);
    const http = httpTransport(viaTor);
    const uploads: number[] = [];
    const transport: RelayTransport = { submit: (u, b) => { uploads.push(b.length); return http.submit(u, b); }, poll: (u, j) => http.poll(u, j) };
    const config = { onionUrl: ONION, relayer: relayer.publicKey };
    // The capped v1 plan the relayer rebuilds: five cap proofs and 42 bottom queries from the same prover output.
    const relayBundle = { publicBin: bundle2.publicBin, setupInput: bundle2.setupInput, queries: cappedParts(bundle2) };
    const plan2 = buildRelayPlan({ programId: PROGRAM, payer: relayer.publicKey, recipient: recipient2, kind: "withdraw", ...relayBundle });
    const file2 = `${OUT}/relay.session.json`;
    const persist2 = (s: SessionFile) => writeFileSync(file2, encodeSession(s));
    persist2(plan2);
    const opts2 = { spendEnv: { onionUrl: ONION, fetchImpl: viaTor }, level: "medium" as const, leafIndex: 1, outputNote: { seed: seed3, value: V2 - PUB2 } };
    const shownR = await reviewSession({ connection: conn, session: plan2, ...opts2 });
    assert.ok(canSign(shownR), JSON.stringify(shownR.blockers));
    assert.equal(shownR.privacy.since, "11");
    assert.equal(shownR.privacy.met, true);
    assert.equal(shownR.payer, relayer.publicKey.toBase58(), "the relayer is the fee payer the person sees");
    // owner 11-27: the review's reads over Tor (through the relayer's onion read door), timed against the local relay stand-in.
    // Runs only with a local Tor: POOL_TOR_SOCKS=127.0.0.1:port and POOL_TOR_ONION=<the relayer's onion host>.
    if (process.env.POOL_TOR_SOCKS && process.env.POOL_TOR_ONION) {
      let calls = 0;
      const sf = socksFetch(process.env.POOL_TOR_SOCKS);
      const counted = ((u: string, init?: RequestInit) => { calls++; return sf(u, init); }) as typeof fetch;
      const torConn = relayReadConnection({ onionUrl: `http://${process.env.POOL_TOR_ONION}/`, relayer: relayer.publicKey }, counted);
      const runs = Number(process.env.POOL_TOR_RUNS ?? 5);
      const once = async (c: Connection) => { const t0 = performance.now(); const r = await reviewSession({ connection: c, session: plan2, ...opts2 }); return { ms: Math.round(performance.now() - t0), r }; };
      await once(torConn); // the first call builds the circuit; a page would have it open by the review step
      calls = 0;
      const localRelayMs: number[] = [], torMs: number[] = [];
      for (let k = 0; k < runs; k++) {
        localRelayMs.push((await once(conn)).ms);
        const t = await once(torConn);
        torMs.push(t.ms);
        assert.equal(t.r.bindingDigest, shownR.bindingDigest, "the same review over Tor");
      }
      const med = (a: number[]) => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)]!;
      report.reviewOverTor = { runs, steps: plan2.txs.length, rpcCallsPerReview: calls / runs, localRelayMs, torMs, medianLocalRelayMs: med(localRelayMs), medianTorMs: med(torMs) };
      console.log("review over Tor", JSON.stringify(report.reviewOverTor));
    }
    // The direct sender refuses a Medium spend.
    const refused = await sendSession({ connection: conn, session: plan2, shown: shownR, review: opts2, signer: testSigner(relayer, { prompts: 0, signed: 0 }), save: () => undefined }).catch((e: unknown) => e);
    assert.ok(refused instanceof PoolError && refused.code === "RELAY_REQUIRED", String(refused));
    const rec0 = await bal(recipient2), relayer0 = await bal(relayer.publicKey);
    // First run: three polls, then "close the tab".
    const p1 = await t("relay.run1", () => relaySend({ connection: conn, session: plan2, shown: shownR, review: opts2, config, transport, bundle: relayBundle, save: persist2, verifyLanded: true, pollMs: 500, maxPolls: 3 }));
    // Reopen from the file: it follows the same job, with no second upload.
    const reopened = decodeSession(readFileSync(file2, "utf8"));
    assert.ok(reopened.relay?.jobId, "the job id was saved");
    const p2 = p1.status === "done" ? p1 : await t("relay.run2", () => relaySend({ connection: conn, session: reopened, shown: shownR, review: opts2, config, transport, bundle: relayBundle, save: persist2, verifyLanded: true, pollMs: 500 }));
    assert.equal(p2.status, "done", JSON.stringify(p2));
    assert.deepEqual(uploads, [RELAY_BUCKET_BYTES], "exactly one padded upload");
    const doneR = decodeSession(readFileSync(file2, "utf8"));
    let relayFees = 0n;
    for (const x of doneR.txs) { // v1 rows: web3.js cannot decode them, so read them raw (maxSupportedTransactionVersion 1)
      const got = await getV1Transaction(RPC_URL, x.signature!) as { meta: { err: unknown; fee: number }; transaction: [string, string] };
      assert.equal(got.meta.err, null);
      const wire = decodeV1Transaction(Buffer.from(got.transaction[0], "base64"));
      assert.equal(wire.numSigners, 1);
      assert.equal(wire.addresses[0]!.toBase58(), relayer.publicKey.toBase58(), "every step paid and signed by the relayer");
      relayFees += BigInt(got.meta.fee);
    }
    // The relayer is the payer and not the recipient: the note repays it K and pays the contribution (be7608c).
    const payR = doneR.txs.find((x) => x.ixs.some((ix) => ix.op === 41))!;
    const retR = returnBytes(await getV1Transaction(RPC_URL, payR.signature!));
    const KR = retR.readBigUInt64LE(2);
    assert.equal(KR, relayRepayLamports(BigInt(await conn.getMinimumBalanceForRentExemption(33)), retR.readUInt16LE(0)), "relay K = record rent + 5,000 x min(tx + close, 96)");
    assert.equal(programSignatureUnits(plan2), retR.readUInt16LE(0), "relay: the SDK's count before sending = the program's count");
    assert.equal(shownR.cost.lamports, KR.toString(), "relay: the review showed exactly the K the program charged");
    assert.equal((await bal(recipient2)) - rec0, PUB2 - KR - BigInt(shownR.floatContribution.lamports), "recipient got the amount less K and the contribution");
    const nf2 = await conn.getAccountInfo(nullifierPda(PROGRAM, pool, change.nullifierHash).key, "confirmed");
    assert.equal(nf2!.data[0], 2, "change note spent");
    report.relay = {
      level: "medium", crowdSince: shownR.privacy.since, uploads: uploads.length, uploadBytes: uploads[0], firstRun: p1.status,
      transactions: doneR.txs.length,
      relayerPaidLamports: (relayer0 - (await bal(relayer.publicKey))).toString(), relayerFeesLamports: relayFees.toString(), relayerRepaidK: KR.toString(), clientSignatures: 0,
    };
    leg6 = { crowd, seed: seed3, note: change2, value: V2 - PUB2 };
  } finally { real.close(); server.close(); }
}

// ---- 6. Low, direct capped v1 (review G1-10): a fresh-address withdrawal signed by a v1-capable wallet ----
{
  const { crowd, seed, note, value } = leg6!;
  const leaves6 = [...crowd, note.commitmentBytes];
  const tree3 = new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data);
  const leafIndex = leaves6.length - 1;
  const path3 = pathForNote(tree3, leaves6, leafIndex);
  assert.ok(bytesEq(path3.root, new Uint8Array((await conn.getAccountInfo(pool, "confirmed"))!.data).subarray(4, 40)), "leg 6 path opens to the live root");
  const carol = Keypair.generate();
  await airdrop(carol.publicKey, 2);
  const recipient3 = Keypair.generate().publicKey; // a fresh address: the program births this session capped
  const PUB3 = 100_000_000n, seed4 = crypto.getRandomValues(new Uint8Array(32)), change3 = noteFromSeed(seed4, value - PUB3);
  const bundle3 = await t("v1.prove.wasm", () => proveNode(wasm, {
    witnessSeed: seed, osRand: crypto.getRandomValues(new Uint8Array(32)), recipient: recipient3.toBytes(),
    vIn: value, pubAmount: PUB3, pubSign: 0, preOut: change3.preBytes, noteTree: tree3, leaves: leaves6, leafIndex,
  }, { expectedSha256: wasmPin, domain: { programId: PROGRAM, cluster: "localnet" } }));
  const fullOk = fullPathAllowed("withdraw", carol.publicKey, recipient3);
  assert.equal(fullOk, false, "a fresh-address withdrawal cannot take the full path");
  const relayed = routeFor("low", "withdraw") === "relay";
  // A wallet without v1 is pointed to the relay, with the notice, and gets no v1 signer.
  const plainLog = { prompts: 0, signed: 0 }, plain = v1Wallet(carol, plainLog, ["legacy", 0]);
  const rPlain = route(walletAdvertisesV1(plain), true, relayed, fullOk);
  assert.deepEqual([rPlain.transport, rPlain.queryMode, rPlain.notice], ["relayed", "capped", V1_OR_RELAY_NOTICE]);
  assert.equal(v1SignerFromWallet(plain, carol.publicKey), null);
  // A v1-capable wallet goes direct, capped, v1.
  const v1Log = { prompts: 0, signed: 0 }, capable = v1Wallet(carol, v1Log);
  const rV1 = route(walletAdvertisesV1(capable), true, relayed, fullOk);
  assert.deepEqual([rV1.transport, rV1.txVersion, rV1.queryMode], ["direct", "v1", "capped"]);
  const plan3 = buildRelayPlan({ programId: PROGRAM, payer: carol.publicKey, recipient: recipient3, kind: "withdraw", publicBin: bundle3.publicBin, setupInput: bundle3.setupInput, queries: cappedParts(bundle3) });
  const opts3 = { level: "low" as const, leafIndex, outputNote: { seed: seed4, value: value - PUB3 } };
  const shown3 = await reviewSession({ connection: conn, session: plan3, ...opts3 });
  assert.ok(canSign(shown3), JSON.stringify(shown3.blockers));
  const file3 = `${OUT}/v1-direct.session.json`;
  const rec0 = await bal(recipient3);
  let done3: SessionFile | null = null;
  const fb = await t("v1.direct.send", () => tryDirectV1OrFallback({
    sessionMode: QUERY_MODE_UNSET, fullPathOk: fullOk,
    readSessionMode: async () => { throw new Error("read only after a failure"); },
    tryV1: async () => {
      const r = await sendV1Session({ connection: conn, session: plan3, shown: shown3, review: opts3, signer: v1SignerFromWallet(capable, carol.publicKey)!, save: (x) => writeFileSync(file3, encodeSession(x)), pollMs: 300 });
      assert.equal(r.status, "done", JSON.stringify(r));
      done3 = r.session;
    },
    runFullFallback: async () => { assert.fail("the full path is not a fallback for a fresh-address withdrawal"); },
  }));
  assert.deepEqual([fb.queryMode, fb.txVersion, fb.fellBack], ["capped", "v1", false]);
  let v1Fees = 0n;
  for (const x of done3!.txs) {
    const got = await getV1Transaction(RPC_URL, x.signature!) as { meta: { err: unknown; fee: number }; transaction: [string, string] };
    assert.equal(got.meta.err, null);
    const wire = decodeV1Transaction(Buffer.from(got.transaction[0], "base64"));
    assert.equal(wire.prefix, 0x81, "v1 on the wire");
    assert.equal(wire.numSigners, 1);
    assert.equal(wire.addresses[0]!.toBase58(), carol.publicKey.toBase58(), "every step paid and signed by the wallet");
    v1Fees += BigInt(got.meta.fee);
  }
  const pay3 = done3!.txs.find((x) => x.ixs.some((ix) => ix.op === 41))!;
  const ret3 = returnBytes(await getV1Transaction(RPC_URL, pay3.signature!));
  const K3 = ret3.readBigUInt64LE(2);
  assert.equal(K3, relayRepayLamports(BigInt(await conn.getMinimumBalanceForRentExemption(33)), ret3.readUInt16LE(0)), "capped K repaid to the wallet");
  assert.equal(shown3.cost.lamports, K3.toString(), "v1 direct: the review showed the K the program charged");
  assert.equal((await bal(recipient3)) - rec0, PUB3 - K3 - BigInt(shown3.floatContribution.lamports), "fresh address got the amount less K and the contribution");
  assert.equal((await conn.getAccountInfo(nullifierPda(PROGRAM, pool, note.nullifierHash).key, "confirmed"))!.data[0], 2, "note spent");
  assert.equal(v1Log.signed, done3!.txs.length, "the wallet signed every step once");
  report.v1Direct = { level: "low", recipient: "fresh", transactions: done3!.txs.length, walletPrompts: v1Log.prompts, K: K3.toString(), feesLamports: v1Fees.toString(), nonV1Route: rPlain.transport };

  // ---- 7. Withdraw-3: B10 foreign-program op-46 tx + indexNoteTree + verifyLeaves + snapshot roundtrip ----
  const knownLeaves = [...leaves6, change3.commitmentBytes];
  const pay3InputPda = rolePda(PROGRAM, carol.publicKey, sha256Bytes(bundle3.setupInput), "input").key;
  const MEMO_V2 = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
  const b10Payer = Keypair.generate();
  await airdrop(b10Payer.publicKey, 1);
  // Foreign program (SPL Memo v2) instruction whose first data byte is 46 (0x2e = '.'),
  // bundled in the same transaction with transfers touching both the note tree PDA and pay3's input PDA.
  const b10Data = Buffer.from(".B10-foreign-program-op46-payload-touching-pool", "utf8");
  assert.equal(b10Data[0], 46);
  const b10Tx = new Transaction().add(
    new TransactionInstruction({ programId: MEMO_V2, keys: [{ pubkey: b10Payer.publicKey, isSigner: true, isWritable: false }], data: b10Data }),
    SystemProgram.transfer({ fromPubkey: b10Payer.publicKey, toPubkey: tree, lamports: 1 }),
    SystemProgram.transfer({ fromPubkey: b10Payer.publicKey, toPubkey: pay3InputPda, lamports: Number(await conn.getMinimumBalanceForRentExemption(0)) }),
  );
  const b10Sig = await sendAndConfirmTransaction(conn, b10Tx, [b10Payer], { commitment: "confirmed" });

  // Wait for finalized commitment on both the note tree and the B10 transaction so indexNoteTree sees all of them.
  const rpc: Rpc = async (method, params) => {
    const res = await fetch(RPC_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
    const body = (await res.json()) as { result?: unknown; error?: { message?: string } };
    if (body.error) throw new Error(body.error.message || "RPC error");
    return body.result;
  };
  await t("indexer.waitFinalized", async () => {
    for (let i = 0; i < 120; i++) {
      const [treeAcc, b10TxFin] = await Promise.all([
        conn.getAccountInfo(tree, "finalized"),
        rpc("getTransaction", [b10Sig, { commitment: "finalized", encoding: "base64", maxSupportedTransactionVersion: 1 }]),
      ]);
      if (treeAcc && readNoteTree(new Uint8Array(treeAcc.data)).nextIndex === knownLeaves.length && b10TxFin) return;
      await new Promise((r) => setTimeout(r, 500));
    }
    throw new Error("timed out waiting for finalized note tree and B10 tx");
  });

  // Confirm the B10 foreign-op-46 tx is present in both finalized histories scanned by indexNoteTree.
  const treeSigs = (await rpc("getSignaturesForAddress", [tree.toBase58(), { limit: 1000, commitment: "finalized" }])) as { signature: string }[];
  const inputSigs = (await rpc("getSignaturesForAddress", [pay3InputPda.toBase58(), { limit: 1000, commitment: "finalized" }])) as { signature: string }[];
  assert.ok(treeSigs.some((s) => s.signature === b10Sig), "B10 foreign op-46 tx must appear in note-tree history");
  assert.ok(inputSigs.some((s) => s.signature === b10Sig), "B10 foreign op-46 tx must appear in input-PDA history");

  const indexed = await t("indexer.indexNoteTree", () => indexNoteTree({ rpc, programId: PROGRAM }));
  assert.equal(indexed.leaves.length, knownLeaves.length, `indexed leaf count (${indexed.leaves.length}) !== known (${knownLeaves.length})`);
  for (let i = 0; i < knownLeaves.length; i++) {
    assert.ok(bytesEq(indexed.leaves[i]!, knownLeaves[i]!), `indexed leaf[${i}] matches e2e known leaf`);
  }
  verifyLeaves(indexed.account, indexed.leaves);
  const snapJson = encodeSnapshot({ cluster: "localnet", programId: PROGRAM, slot: indexed.slot, account: indexed.account, leaves: indexed.leaves });
  const snapDecoded = decodeSnapshot(snapJson, { cluster: "localnet", programId: PROGRAM });
  const loaded = loadLeaves(snapDecoded, indexed.account, { cluster: "localnet", programId: PROGRAM });
  assert.equal(loaded.leaves.length, knownLeaves.length);
  report.indexer = {
    leaves: indexed.leaves.length,
    slot: indexed.slot,
    snapshotBytes: snapJson.length,
    b10ForeignOp46Sig: b10Sig,
    b10InTreeHistory: true,
    b10InInputHistory: true,
    verifyLeavesPassed: true,
  };
}

// ---- 8. Withdraw-4 / D18: a saved note file -> CLI anon-exit (change saved) -> CLI prove -> CLI withdraw -> v1 send ->
// funds arrive -> CLI anon-confirm -> the change note is spent again the same way. Real wasm proofs, real validator.
{
  const D = `${OUT}/d18`;
  mkdirSync(D, { recursive: true });
  const PASS = "d18-localnet-only";
  const lines: string[] = [];
  const deps: CliDeps = {
    stdout: (l) => lines.push(l), stderr: (l) => lines.push(l), env: { POOL_PASSPHRASE: PASS },
    readFile: (f) => new Uint8Array(readFileSync(f)),
    writeFile: (f, d) => { mkdirSync(f.slice(0, f.lastIndexOf("/")), { recursive: true }); writeFileSync(f, d); },
    randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)),
  };
  const cli = async (argv: string[]) => {
    lines.length = 0;
    const code = await runCli(argv, deps);
    const out = JSON.parse(lines[lines.length - 1]!) as Record<string, unknown>;
    assert.equal(code, 0, `${argv[0]}: ${lines.join("\n")}`);
    return out;
  };
  const rpcD: Rpc = async (method, params) => {
    const res = await fetch(RPC_URL, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    const body = (await res.json()) as { result?: unknown; error?: { message?: string } };
    if (body.error) throw new Error(body.error.message || "RPC error");
    return body.result;
  };
  const dave = Keypair.generate();
  await airdrop(dave.publicKey, 5);
  const store = `${D}/notes.pool`;
  // The site's note file: one note, saved before its deposit is built.
  const dep = planDepositNote(emptyPlaintext(crypto.getRandomValues(new Uint8Array(32))), { lamports: 1_000_000_000n, level: "low", depositWallet: dave.publicKey });
  writeFileSync(store, await encryptStore(dep.plain, PASS, { m: 64, t: 1, p: 1 }));
  const d = buildDeposit({ programId: PROGRAM, payer: dave.publicKey, amount: 1_000_000_000n, pre: dep.pre, commitment: dep.commitment });
  for (let i = 0; i < d.txs.length; i++) {
    const tx = buildStepTx(d, i, (await conn.getLatestBlockhash("confirmed")).blockhash);
    tx.sign(dave);
    await sendAndConfirmRawTransaction(conn, tx.serialize(), { commitment: "confirmed" });
  }
  const nextNow = async () => readNoteTree(new Uint8Array((await conn.getAccountInfo(tree, "confirmed"))!.data)).nextIndex;
  writeFileSync(store, await encryptStore(confirmDeposit(dep.plain, dep.note.id, await nextNow()), PASS, { m: 64, t: 1, p: 1 }));
  const finalSnapshot = async (file: string) => {
    const want = await nextNow();
    for (let i = 0; i < 120; i++) {
      const acc = await conn.getAccountInfo(tree, "finalized");
      if (acc && readNoteTree(new Uint8Array(acc.data)).nextIndex === want) break;
      await new Promise((r) => setTimeout(r, 500));
    }
    const ix = await indexNoteTree({ rpc: rpcD, programId: PROGRAM });
    assert.equal(ix.leaves.length, want, "snapshot holds every leaf");
    writeFileSync(file, encodeSnapshot({ cluster: "localnet", programId: PROGRAM, slot: ix.slot, account: ix.account, leaves: ix.leaves }));
  };
  const spendOnce = async (tag: string, noteId: string) => {
    const recipient = Keypair.generate().publicKey;
    const acct = `${D}/${tag}-recipient.json`;
    writeFileSync(acct, "null");
    const ex = await cli(["anon-exit", "--store", store, "--note", noteId, "--recipient", recipient.toBase58(), "--recipient-account-file", acct,
      "--relayer", dave.publicKey.toBase58(), "--lamports", "100000000", "--program", PROGRAM.toBase58(), "--intent-out", `${D}/${tag}-intent.json`, "--cluster", "localnet"]);
    const changeId = String(ex.change), pubAmount = String((ex.split as { pubAmount: string }).pubAmount);
    // Change saved first: the saved file already holds it before any proof exists.
    const saved = await decryptStore(new Uint8Array(readFileSync(store)), PASS);
    const changeRec = saved.notes.find((n) => n.id === changeId)!;
    assert.equal((changeRec as { state?: string }).state, "change-planned", "change note saved before proving");
    const snap = `${D}/${tag}-snapshot.json`;
    await finalSnapshot(snap);
    const proofDir = `${D}/${tag}-proof`;
    const pr = await t(`d18.${tag}.prove`, () => cli(["prove", "--store", store, "--note", noteId, "--change", changeId, "--recipient", recipient.toBase58(),
      "--lamports", pubAmount, "--snapshot-file", snap, "--wasm", WASM, "--program", PROGRAM.toBase58(), "--cluster", "localnet", "--out", proofDir]));
    const sessFile = `${D}/${tag}.session.json`;
    await cli(["withdraw", "--program", PROGRAM.toBase58(), "--payer", dave.publicKey.toBase58(), "--recipient", recipient.toBase58(), "--lamports", pubAmount,
      "--public-bin", `${proofDir}/public.bin`, "--setup-input", `${proofDir}/setup-input.bin`, "--queries-dir", proofDir, "--session-out", sessFile,
      "--level", "low", "--capped", "--snapshot-file", snap, "--cluster", "localnet"]);
    const session = decodeSession(readFileSync(sessFile, "utf8"));
    const review = { level: "low" as const, leafIndex: Number(pr.leafIndex), outputNote: { seed: unhex(changeRec.seedHex), value: BigInt(changeRec.value) } };
    const shown = await reviewSession({ connection: conn, session, ...review });
    assert.ok(canSign(shown), JSON.stringify(shown.blockers));
    assert.equal(shown.changeChecked, "matches", "review: the proof's new note is the saved change");
    const log = { prompts: 0, signed: 0 };
    const r0 = await bal(recipient);
    const sent = await t(`d18.${tag}.send`, () => sendV1Session({ connection: conn, session, shown, review, signer: v1SignerFromWallet(v1Wallet(dave, log), dave.publicKey)!, save: (x) => writeFileSync(sessFile, encodeSession(x)), pollMs: 300 }));
    assert.equal(sent.status, "done", JSON.stringify(sent));
    const got = (await bal(recipient)) - r0;
    assert.ok(got >= 100_000_000n, `${tag}: recipient got ${got}, at least the 0.1 SOL asked for`);
    const spent = saved.notes.find((n) => n.id === noteId)!;
    assert.equal((await conn.getAccountInfo(nullifierPda(PROGRAM, pool, noteFromSeed(unhex(spent.seedHex), BigInt(spent.value)).nullifierHash).key, "confirmed"))!.data[0], 2, `${tag}: note spent`);
    await cli(["anon-confirm", "--store", store, "--note", noteId, "--change", changeId, "--next-index", String(await nextNow()), "--cluster", "localnet"]);
    return { changeId, received: got.toString(), proveMs: pr.proveMs, leafIndex: pr.leafIndex, txs: sent.session.txs.length };
  };
  const first = await spendOnce("first", dep.note.id);
  const second = await spendOnce("change", first.changeId);
  const after = await decryptStore(new Uint8Array(readFileSync(store)), PASS);
  assert.equal(after.notes.filter((n) => (n as { state?: string }).state === "spent").length, 2, "both spent notes marked spent");
  assert.equal(after.notes.filter((n) => (n as { state?: string }).state === "unspent").length, 1, "one spendable change note left");
  report.d18 = { first, second };
}

report.timesMs = times;
writeFileSync(`${OUT}/e2e-report.json`, JSON.stringify(report, null, 2));
console.log(JSON.stringify({ ok: true, ...report }, null, 2));
