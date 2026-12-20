#!/usr/bin/env node
/**
 * V7 r1 B-R1-03 (localnet only, real frozen pool ELF): does a real op 41 transaction carry the inner System Allocate +
 * Assign of the nullifier that the B-M1 indexer fix (indexer.ts paidHere / allocatedIn) counts as the payment?
 *
 * 1. Bootstrap as localnet-e2e.ts (ops 47, 54, 48, six op 53 + op 55 deposits from pool-harness deposit-pres).
 * 2. User 0 withdraws through the relayer service (real payout, op 41 pays and appends its change note).
 * 3. User 1 withdraws, self-sent up to op 41, to a recipient the validator preloads as owned by the pool program
 *    (run-op41-index.sh --account): op 41 lands Ok, records UNPAYABLE_BIT, pays nothing, creates no nullifier.
 *    That is the B-M1 refusal case. A paused top-up refusal (PAUSE_REFUSED_BIT) needs a top-up proof bound to this
 *    tree; the conc-e2e fixtures are all exits, so this harness cannot run that one (see the report).
 * 4. indexNoteTree (finalized) rebuilds the leaves from chain history and verifyLeaves checks them against the
 *    note-tree account; the script also checks the root explicitly and that counting user 1's op 41 would not replay.
 * Run via run-op41-index.sh.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Connection, Keypair, PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import {
  configPda, floatPda, poolPda, notetreePda, depositIx, appendIx, padUpload, planDigest, nullifierPda, buildRelayPlan, base58,
  indexNoteTree, fetchChainTx, allocatedIn, poolInstructions, inputOfPayout, fetchHistory, changeLeafFrom, verifyLeaves,
  readNoteTree, ringSlot, NoteTree, instructionFromRecord, type Rpc,
} from "@redacted-usd/pool-sdk";
import { signV1 } from "../src/signer.ts";
import { nativeVerifier } from "../src/verify.ts";
import { createRelayer, serveRelayer } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { fixture, POOL, BIN, PROGRAM } from "../test/fixtures.ts";

const RPC = process.env.RPC_URL ?? "http://127.0.0.1:29899";
const url = new URL(RPC); assert.equal(url.hostname, "127.0.0.1"); assert.equal(url.protocol, "http:");
const connection = new Connection(RPC, "confirmed");
const genesis = await connection.getGenesisHash();
assert.ok(!["EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG", "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"].includes(genesis));
const rpc: Rpc = async (method, params) => {
  const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const j = await r.json() as { result?: unknown; error?: unknown };
  if (j.error) throw Error(`${method}: ${JSON.stringify(j.error)}`);
  return j.result;
};
const admin = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(process.env.UPGRADE_KEY!, "utf8"))));
const payer = Keypair.generate(), payer1 = Keypair.generate();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const air = await connection.requestAirdrop(admin.publicKey, 50e9);
for (let i = 0; i < 120 && !(await connection.getSignatureStatuses([air])).value[0]; i++) await sleep(100);

/** Sign (v1, as the relayer does), send, wait for confirmed; returns the signature. */
const sendAs = async (kp: Keypair, ixs: TransactionInstruction[], cu = 1_400_000, heap: number | null = 256 * 1024) => {
  const bh = await connection.getLatestBlockhash("confirmed");
  const { raw, signature } = await signV1(kp, bh.blockhash, ixs, cu, heap);
  await connection.sendRawTransaction(raw, { skipPreflight: true });
  for (let i = 0; i < 150; i++) {
    const st = (await connection.getSignatureStatuses([signature])).value[0];
    if (st?.err) throw Error(`${signature}: ${JSON.stringify(st.err)}`);
    if (st?.confirmationStatus === "confirmed" || st?.confirmationStatus === "finalized") return signature;
    await sleep(200);
  }
  throw Error("send timeout");
};
const pd = PublicKey.findProgramAddressSync([PROGRAM.toBuffer()], new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111"))[0];
const u64 = (n: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(n); return b; };
const init = (data: Buffer, keys: PublicKey[]) => new TransactionInstruction({ programId: PROGRAM, data, keys: [{ pubkey: admin.publicKey, isSigner: true, isWritable: true }, ...keys.map((pubkey) => ({ pubkey, isSigner: false, isWritable: !pubkey.equals(pd) && !pubkey.equals(SystemProgram.programId) }))] });
await sendAs(admin, [init(Buffer.concat([Buffer.from([47]), Keypair.generate().publicKey.toBuffer(), u64(0n), u64(20_000_000_000n)]), [configPda(PROGRAM), floatPda(PROGRAM), SystemProgram.programId, pd])]);
await sendAs(admin, [init(Buffer.concat([Buffer.from([54]), u64(2_000_000_000n)]), [poolPda(PROGRAM), notetreePda(PROGRAM), SystemProgram.programId, pd])]);
await sendAs(admin, [init(Buffer.concat([Buffer.from([48]), u64(4_000_000_000n)]), [floatPda(PROGRAM), SystemProgram.programId])]);
const harness = process.env.POOL_HARNESS ?? `${POOL}/pool/harness/target/release/pool-harness`;
const pres = execFileSync(harness, ["deposit-pres"], { encoding: "utf8" });
const manifest = JSON.parse(readFileSync(`${POOL}/out/conc-e2e/part-b/manifest.json`, "utf8")) as { initial_deposits: { user: number; commitment: string }[] };
let deposits = 0;
for (const line of pres.split("\n")) {
  const m = /^user=(\d+) amount=(\d+) pre=([0-9a-f]+) cm=([0-9a-f]+)$/.exec(line); if (!m || Number(m[1]) >= 6) continue;
  assert.equal(m[4], manifest.initial_deposits[Number(m[1])]!.commitment, "deposit-pres matches the fixture manifest");
  await sendAs(admin, [depositIx(PROGRAM, admin.publicKey, BigInt(m[2]!), Buffer.from(m[3]!, "hex"))]);
  await sendAs(admin, [appendIx(PROGRAM, admin.publicKey, Buffer.from(m[4]!, "hex"))]);
  deposits++;
}
assert.equal(deposits, 6);
await sendAs(admin, [SystemProgram.transfer({ fromPubkey: admin.publicKey, toPubkey: payer.publicKey, lamports: 4e9 }), SystemProgram.transfer({ fromPubkey: admin.publicKey, toPubkey: payer1.publicKey, lamports: 4e9 })]);

// ---- 2. user 0: a real payout through the relayer service
const b0 = fixture(0), s0 = buildRelayPlan({ programId: PROGRAM, payer: payer.publicKey, kind: "withdraw", ...b0 });
const pin = JSON.parse(readFileSync(new URL("../native/PIN.json", import.meta.url), "utf8"));
const relay = await createRelayer({ connection, keypair: payer, programId: PROGRAM, journal: new Journal(mkdtempSync(join(tmpdir(), "op41-index-journal-"))), verify: nativeVerifier({ bin: BIN, sha256: pin.checkerSha256, cluster: "localnet" }), pollMs: 200 });
const { server, port } = await serveRelayer(relay);
let paySig0: string;
try {
  const body = padUpload({ v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), recipient: b0.recipient.toBase58(), relayer: payer.publicKey.toBase58(), planDigest: planDigest(s0), publicBin: b0.publicBin, setupInput: b0.setupInput, queries: b0.queries });
  const response = await fetch(`http://127.0.0.1:${port}/v1/jobs`, { method: "POST", body: Buffer.from(body) });
  const result = await response.json() as { jobId: string }; assert.equal(response.status, 200, JSON.stringify(result));
  await relay.idle(result.jobId);
  const status = relay.status(result.jobId); assert.equal(status.state, "done", JSON.stringify(status));
  const payIndex = s0.txs.findIndex((t) => t.ixs[0]!.op === 41), raw = Buffer.from(status.steps[payIndex]!.rawB64, "base64");
  paySig0 = base58(raw.subarray(raw.length - 64));
} finally { relay.close(); server.close(); }
const nf0 = nullifierPda(PROGRAM, poolPda(PROGRAM), Buffer.from(s0.nullifierHashHex, "hex")).key;
assert.equal((await connection.getAccountInfo(nf0))!.data[0], 2, "user 0 nullifier status 2 (paid)");

// ---- 3. user 1: the same flow, self-sent up to op 41, to a recipient the pool program owns (preloaded)
const b1 = fixture(1), s1 = buildRelayPlan({ programId: PROGRAM, payer: payer1.publicKey, kind: "withdraw", ...b1 });
const rec1 = await connection.getAccountInfo(b1.recipient);
assert.ok(rec1 && rec1.owner.equals(PROGRAM), `user 1 recipient ${b1.recipient.toBase58()} must be preloaded as pool-owned (run-op41-index.sh)`);
const rec1Before = rec1.lamports;
const pay1 = s1.txs.findIndex((t) => t.ixs[0]!.op === 41);
assert.ok(pay1 > 0);
let paySig1 = "";
const nf1 = nullifierPda(PROGRAM, poolPda(PROGRAM), Buffer.from(s1.nullifierHashHex, "hex")).key;
// V7 r2 F-1 (reviewer B): user 1 also puts an unsigned System Assign(nullifier -> System) in front of the refused op 41.
// Assign to the current owner needs no signature, so it lands. The indexer must still not count the refusal as paid.
const freeAssign = new TransactionInstruction({ programId: SystemProgram.programId, keys: [{ pubkey: nf1, isSigner: false, isWritable: true }], data: Buffer.concat([Buffer.from([1, 0, 0, 0]), SystemProgram.programId.toBuffer()]) });
for (let i = 0; i <= pay1; i++) {
  const t = s1.txs[i]!;
  const ixs = t.ixs.map((ix) => instructionFromRecord(PROGRAM, ix));
  const sig = await sendAs(payer1, i === pay1 ? [freeAssign, ...ixs] : ixs, t.cuLimit ?? 1_400_000, t.heapBytes ?? null);
  if (i === pay1) paySig1 = sig;
}
assert.equal(await connection.getAccountInfo(nf1), null, "user 1 op 41 created no nullifier (refusal recorded)");
assert.equal((await connection.getAccountInfo(b1.recipient))!.lamports, rec1Before, "user 1 recipient not paid");

// ---- 4. wait for finality, then index
const last = (await connection.getSignatureStatuses([paySig1], { searchTransactionHistory: true })).value[0]!.slot;
for (let i = 0; i < 300 && (await connection.getSlot("finalized")) < last + 1; i++) await sleep(250);
const tx0 = (await fetchChainTx(rpc, paySig0))!, tx1 = (await fetchChainTx(rpc, paySig1))!;
/** Independent of the indexer's decoder: the node's own parse of the inner System instructions (jsonParsed). */
const systemKinds = async (sig: string) => {
  const r = await rpc("getTransaction", [sig, { commitment: "finalized", encoding: "jsonParsed", maxSupportedTransactionVersion: 1 }]) as
    { meta: { innerInstructions: { index: number; instructions: { program?: string; parsed?: { type: string; info: Record<string, unknown> } }[] }[] } };
  return r.meta.innerInstructions.flatMap((g) => g.instructions.filter((ix) => ix.program === "system").map((ix) => ({ type: ix.parsed!.type, account: String(ix.parsed!.info.account ?? ix.parsed!.info.destination ?? ix.parsed!.info.newAccount) })));
};
const kinds0 = await systemKinds(paySig0), kinds1 = await systemKinds(paySig1);
assert.ok(allocatedIn(tx0).has(nf0.toBase58()), `user 0 op 41 inner System instructions name the nullifier: ${JSON.stringify(kinds0)}`);
assert.ok(kinds0.some((k) => k.type === "allocate" && k.account === nf0.toBase58()) && kinds0.some((k) => k.type === "assign" && k.account === nf0.toBase58()), "Allocate (8) and Assign (1) of the nullifier");
assert.ok(!allocatedIn(tx1).has(nf1.toBase58()) && !kinds1.some((k) => k.account === nf1.toBase58()), `user 1 refusal allocates nothing: ${JSON.stringify(kinds1)}`);
assert.equal(tx1.err, null, "user 1 op 41 landed Ok");
assert.ok(poolInstructions(PROGRAM, tx1).some((x) => x.op === 41 && x.created.size === 0), "user 1's op 41 created nothing");
const top1 = (await rpc("getTransaction", [paySig1, { commitment: "finalized", encoding: "jsonParsed", maxSupportedTransactionVersion: 1 }]) as { transaction: { message: { instructions: { program?: string; parsed?: { type: string; info: Record<string, unknown> } }[] } } }).transaction.message.instructions;
assert.ok(top1.some((ix) => ix.program === "system" && ix.parsed?.type === "assign" && String(ix.parsed.info.account) === nf1.toBase58()), "the free Assign of the nullifier landed in user 1's op 41 transaction");

const tree = notetreePda(PROGRAM, 0);
const history = await fetchHistory(rpc, tree);
assert.ok(history.some((t) => t.signature === paySig1), "user 1's refused op 41 is in the note tree's history (it names the tree)");
const idx = await indexNoteTree({ rpc, programId: PROGRAM });
const view = readNoteTree(idx.account), rebuilt = NoteTree.fromLeaves(idx.leaves);
const chainRoot = Buffer.from(ringSlot(view, view.ringHead)).toString("hex"), rebuiltRoot = Buffer.from(rebuilt.rootBytes()).toString("hex");
assert.equal(rebuiltRoot, chainRoot, "rebuilt root == on-chain root");
assert.equal(idx.leaves.length, 7, "6 deposits + user 0's change note; user 1's refusal adds nothing");
assert.equal(view.nextIndex, 7);

// Negative control: the pre-fix rule (every successful op 41 pays) would add user 1's change note and not replay.
const in1 = inputOfPayout(PROGRAM, poolInstructions(PROGRAM, tx1).find((x) => x.op === 41)!);
const leaf1 = changeLeafFrom(PROGRAM, in1.digest, await fetchHistory(rpc, in1.input), in1.input);
assert.throws(() => verifyLeaves(idx.account, [...idx.leaves, leaf1]), /TREE_MISMATCH|do not replay/, "counting the refusal breaks the replay");

const report = {
  ok: true, poolCommit: pin.poolCommit, elfSha256: pin.programElfSha256, deposits,
  payout: { user: 0, signature: paySig0, nullifier: nf0.toBase58(), innerSystem: kinds0 },
  refusal: { user: 1, kind: "UNPAYABLE (recipient owned by the pool program) + unsigned System Assign of the nullifier (V7 r2 F-1)", signature: paySig1, nullifierCreated: false, innerSystem: kinds1, inTreeHistory: true },
  index: { leaves: idx.leaves.length, nextIndex: view.nextIndex, slot: idx.slot, chainRoot, rebuiltRoot, rootsEqual: rebuiltRoot === chainRoot, refusalCountedWouldMismatch: true },
  pausedTopUp: "not run: no top-up proof fixture bound to this tree (conc-e2e part-b holds exits only)",
};
writeFileSync(process.env.REPORT_PATH ?? "/tmp/op41-index.json", JSON.stringify(report, null, 2));
console.log(JSON.stringify(report));
