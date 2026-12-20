#!/usr/bin/env node
/** Localnet-only, real 9728fe8 ELF + native checker + service + v1 withdrawal. Run via run-e2e.sh. */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Connection, Keypair, PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import { configPda, floatPda, poolPda, notetreePda, depositIx, appendIx, padUpload, planDigest, publicFromSetupInput, nullifierPda } from "@redacted-usd/pool-sdk";
import { buildRelayPlan } from "@redacted-usd/pool-sdk";
import { signV1 } from "../src/signer.ts";
import { nativeVerifier } from "../src/verify.ts";
import { createRelayer, serveRelayer } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { checkStatus } from "../src/report.ts";
import { fixture, POOL, BIN, PROGRAM } from "../test/fixtures.ts";
const RPC = process.env.RPC_URL ?? "http://127.0.0.1:28899";
const url = new URL(RPC); assert.equal(url.hostname, "127.0.0.1"); assert.equal(url.protocol, "http:");
const connection = new Connection(RPC, "confirmed");
const genesis = await connection.getGenesisHash();
assert.ok(!["EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG", "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"].includes(genesis));
const admin = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(process.env.UPGRADE_KEY!, "utf8"))));
const payer = Keypair.generate();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const air = await connection.requestAirdrop(admin.publicKey, 50e9);
for (let i = 0; i < 120 && !(await connection.getSignatureStatuses([air])).value[0]; i++) await sleep(100);
let bootstrapTxs = 0;
const send = async (ix: TransactionInstruction) => {
  const bh = await connection.getLatestBlockhash("confirmed");
  const { raw, signature } = await signV1(admin, bh.blockhash, [ix], 1_400_000, 256 * 1024);
  await connection.sendRawTransaction(raw, { skipPreflight: true });
  for (let i = 0; i < 120; i++) {
    const st = (await connection.getSignatureStatuses([signature])).value[0];
    if (st?.err) throw Error(JSON.stringify(st.err));
    if (st?.confirmationStatus === "confirmed" || st?.confirmationStatus === "finalized") { bootstrapTxs++; return; }
    await sleep(200);
  }
  throw Error("bootstrap timeout");
};
const pd = PublicKey.findProgramAddressSync([PROGRAM.toBuffer()], new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111"))[0];
const u64 = (n: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(n); return b; };
const init = (data: Buffer, keys: PublicKey[]) => new TransactionInstruction({ programId: PROGRAM, data, keys: [{ pubkey: admin.publicKey, isSigner: true, isWritable: true }, ...keys.map((pubkey) => ({ pubkey, isSigner: false, isWritable: !pubkey.equals(pd) && !pubkey.equals(SystemProgram.programId) }))] });
await send(init(Buffer.concat([Buffer.from([47]), Keypair.generate().publicKey.toBuffer(), u64(0n), u64(20_000_000_000n)]), [configPda(PROGRAM), floatPda(PROGRAM), SystemProgram.programId, pd]));
await send(init(Buffer.concat([Buffer.from([54]), u64(2_000_000_000n)]), [poolPda(PROGRAM), notetreePda(PROGRAM), SystemProgram.programId, pd]));
await send(init(Buffer.concat([Buffer.from([48]), u64(4_000_000_000n)]), [floatPda(PROGRAM), SystemProgram.programId]));
const pres = execFileSync(`${POOL}/pool/harness/target/release/pool-harness`, ["deposit-pres"], { encoding: "utf8" });
let deposits = 0;
for (const line of pres.split("\n")) {
  const m = /^user=(\d+) amount=(\d+) pre=([0-9a-f]+) cm=([0-9a-f]+)$/.exec(line); if (!m || Number(m[1]) >= 6) continue;
  await send(depositIx(PROGRAM, admin.publicKey, BigInt(m[2]!), Buffer.from(m[3]!, "hex")));
  const append = appendIx(PROGRAM, admin.publicKey, Buffer.from(m[4]!, "hex"));
  await send(append); deposits++;
}
assert.equal(deposits, 6);
await send(SystemProgram.transfer({ fromPubkey: admin.publicKey, toPubkey: payer.publicKey, lamports: 4e9 }));
const b = fixture(), st = publicFromSetupInput(b.setupInput), session = buildRelayPlan({ programId: PROGRAM, payer: payer.publicKey, kind: "withdraw", ...b });
const pin = JSON.parse(readFileSync(new URL("../native/PIN.json", import.meta.url), "utf8"));
const relay = await createRelayer({ connection, keypair: payer, programId: PROGRAM, journal: new Journal(mkdtempSync(join(tmpdir(), "f2-c2-e2e-journal-"))), verify: nativeVerifier({ bin: BIN, sha256: pin.checkerSha256, cluster: "localnet" }), pollMs: 200 });
const { server, port } = await serveRelayer(relay);
try {
  const body = padUpload({ v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), recipient: b.recipient.toBase58(), relayer: payer.publicKey.toBase58(), planDigest: planDigest(session), publicBin: b.publicBin, setupInput: b.setupInput, queries: b.queries });
  const before = { payer: await connection.getBalance(payer.publicKey), recipient: await connection.getBalance(b.recipient), contrib: (await connection.getAccountInfo(floatPda(PROGRAM)))!.data.readBigUInt64LE(17) };
  const response = await fetch(`http://127.0.0.1:${port}/v1/jobs`, { method: "POST", body: Buffer.from(body) });
  const result = await response.json() as { jobId: string }; assert.equal(response.status, 200, JSON.stringify(result));
  await relay.idle(result.jobId);
  const status = relay.status(result.jobId); assert.equal(status.state, "done", JSON.stringify(status)); assert.ok(checkStatus(payer.publicKey, status));
  const tombstone = (await connection.getAccountInfo(nullifierPda(PROGRAM, poolPda(PROGRAM), Buffer.from(session.nullifierHashHex, "hex")).key))!;
  assert.equal(tombstone.data[0], 2);
  const payIndex = session.txs.findIndex((t) => t.ixs[0]!.op === 41), raw = Buffer.from(status.steps[payIndex]!.rawB64, "base64");
  const { base58 } = await import("@redacted-usd/pool-sdk");
  const paySig = base58(raw.subarray(raw.length - 64));
  const txResponse = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getTransaction", params: [paySig, { encoding: "base64", commitment: "confirmed", maxSupportedTransactionVersion: 1 }] }) }).then((r) => r.json()) as any;
  assert.equal(txResponse.result.meta.err, null);
  const ret = Buffer.from(txResponse.result.meta.returnData.data[0], "base64"), count = ret.readUInt16LE(0), k = ret.readBigUInt64LE(2);
  const rent = BigInt(await connection.getMinimumBalanceForRentExemption(33));
  assert.equal(k, rent + 5000n * BigInt(Math.min(96, count + 1))); // +1: the program pays ahead for the close transaction (lifecycle.rs CLOSE_SIGS)
  assert.equal(BigInt(await connection.getBalance(b.recipient) - before.recipient), st.pubAmount - 100000n - k);
  assert.equal((await connection.getAccountInfo(floatPda(PROGRAM)))!.data.readBigUInt64LE(17) - before.contrib, 100000n);
  assert.equal(BigInt(before.payer - await connection.getBalance(payer.publicKey)), BigInt(session.txs.length) * 5000n + rent - k);
  const report = { ok: true, poolCommit: pin.poolCommit, elfSha256: pin.programElfSha256, bootstrapTxs, relayedSteps: session.txs.length, countedSignatures: count, reimbursement: String(k), fee: "100000", paySig };
  writeFileSync(process.env.REPORT_PATH ?? "/tmp/f2-c2-localnet.json", JSON.stringify(report, null, 2)); console.log(JSON.stringify(report));
} finally { relay.close(); server.close(); }
