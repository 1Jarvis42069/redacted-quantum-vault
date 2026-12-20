// Audit r2 (reviewer M3): a legacy transaction that lands and fails is a failure, never a returned signature.
// A fake connection and a throwaway in-memory key; no network, no key file.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ComputeBudgetProgram, Keypair, PublicKey, SystemProgram, Transaction } from "@solana/web3.js";
import { base58, programError, sendLegacy } from "../src/cli.ts";

const kp = Keypair.fromSeed(new Uint8Array(32).fill(7));
const ix = SystemProgram.transfer({ fromPubkey: kp.publicKey, toPubkey: kp.publicKey, lamports: 1 });
const fake = (errs: (object | null)[]) => {
  let n = 0;
  return { sent: () => n, getLatestBlockhash: async () => ({ blockhash: "11111111111111111111111111111111", lastValidBlockHeight: 1 }),
    // answers as an honest RPC does: the transaction's own signature (sendLegacy refuses any other, audit r6)
    sendRawTransaction: async (b: Buffer) => (n++, base58(Transaction.from(b).signature!)), confirmTransaction: async () => ({ context: { slot: 1 }, value: { err: errs[n - 1] ?? null } }) } as any;
};

// every test transaction below is the same one (one key, one blockhash, no priority fee): one signature
const SIG = (await sendLegacy(fake([null]), kp, [[ix]]))[0]!;
test("sendLegacy returns every signature when each lands without error", async () => {
  assert.deepEqual(await sendLegacy(fake([null, null]), kp, [[ix], [ix]]), [SIG, SIG]);
});

test("sendLegacy throws on a landed transaction with an error, and stops the upload there", async () => {
  const c = fake([null, { InstructionError: [0, { Custom: 17 }] }, null]);
  await assert.rejects(sendLegacy(c, kp, [[ix], [ix], [ix]]), new RegExp(`${SIG} failed on chain: .*Custom.*17.*after 1 that landed: ${SIG}`));
  assert.equal(c.sent(), 2, "the third is never sent");
});

test("audit r4: sendLegacy sets a priority fee from recent fees, between the site's floor and cap", async () => {
  const sent: Buffer[] = [];
  const price = (tx: Buffer) => Transaction.from(tx).instructions.filter((i) => i.programId.equals(ComputeBudgetProgram.programId) && i.data[0] === 3).map((i) => i.data.readBigUInt64LE(1));
  for (const [fees, want] of [[[1, 900_000, 900_000, 900_000], 416_666n], [[0, 0], 8_334n], [[50_000, 60_000, 70_000, 80_000], 70_000n]] as const) {
    const c = { ...fake([null]), sendRawTransaction: async (b: Buffer) => { sent.push(b); return base58(Transaction.from(b).signature!); }, getRecentPrioritizationFees: async () => fees.map((f) => ({ slot: 1, prioritizationFee: f })) };
    await sendLegacy(c, kp, [[ix]]);
    assert.deepEqual(price(sent.at(-1)!), [want], `fees ${fees}`);
  }
  const plain = { ...fake([null]), sendRawTransaction: async (b: Buffer) => { sent.push(b); return base58(Transaction.from(b).signature!); } };
  await sendLegacy(plain, kp, [[ix]]);
  assert.deepEqual(price(sent.at(-1)!), [], "a connection that cannot tell sets none");
});

test("audit r4 (reviewer client L): what legacySize lets through as legacy, sendLegacy can send with its priority fee", async () => {
  const { legacySize, LEGACY_MAX } = await import("../src/size.ts");
  const { TransactionInstruction, PublicKey } = await import("@solana/web3.js");
  const big = (n: number) => new TransactionInstruction({ programId: new PublicKey(new Uint8Array(32).fill(9)), keys: [{ pubkey: kp.publicKey, isSigner: true, isWritable: true }], data: Buffer.alloc(n) });
  let n = 1000; while (legacySize(kp.publicKey, [big(n + 1)]) <= LEGACY_MAX) n++;
  assert.equal(legacySize(kp.publicKey, [big(n)]), LEGACY_MAX, "the largest legacy fit");
  const c = { ...fake([null]), getRecentPrioritizationFees: async () => [{ slot: 1, prioritizationFee: 50_000 }] };
  assert.equal((await sendLegacy(c, kp, [[big(n)]])).length, 1, "it serializes (no 'Transaction too large')");
});

test("audit r4 (reviewer client L): a confirmation that throws is followed by a read of the signature before anything is said", async () => {
  const expired = { confirmTransaction: async () => { throw new Error("block height exceeded"); } };
  const st = (v: object | null) => ({ getSignatureStatuses: async () => ({ context: { slot: 1 }, value: [v] }) });
  assert.deepEqual(await sendLegacy({ ...fake([null]), ...expired, ...st({ confirmationStatus: "confirmed", err: null }) }, kp, [[ix]], 1), [SIG], "landed late: returned, not an error to retry");
  await assert.rejects(sendLegacy({ ...fake([null]), ...expired, ...st({ confirmationStatus: "confirmed", err: { Custom: 3 } }) }, kp, [[ix]], 1), new RegExp(`${SIG} failed on chain`));
  await assert.rejects(sendLegacy({ ...fake([null]), ...expired, ...st(null) }, kp, [[ix]], 1), new RegExp(`block height exceeded — check ${SIG} in an explorer before retrying`));
  // audit r10 (all reviewers): the unknown carries its signature, so sendAll says it may still land
  await assert.rejects(sendLegacy({ ...fake([null]), ...expired, ...st(null) }, kp, [[ix]], 1), (e: { sig?: string }) => e.sig === SIG);
  await assert.rejects(sendLegacy({ ...fake([null]), ...expired, ...st({ confirmationStatus: "processed", err: null }) }, kp, [[ix]], 1), new RegExp(`check ${SIG}`), "processed is not landed");
  let reads = 0;
  const second = { getSignatureStatuses: async () => ({ context: { slot: 1 }, value: [reads++ ? { confirmationStatus: "confirmed", err: null } : null] }) };
  assert.deepEqual(await sendLegacy({ ...fake([null]), ...expired, ...second }, kp, [[ix]], 1), [SIG], "nothing on the first read, landed on the second");
  assert.equal(reads, 2);
});

// audit r5 (reviewers L): a send that throws after broadcast is read too; a refusal by the node is not
test("base58 matches web3's encoding", async () => {
  const { base58 } = await import("../src/cli.ts");
  for (const k of [kp.publicKey, Keypair.generate().publicKey, new (await import("@solana/web3.js")).PublicKey(new Uint8Array(32))]) assert.equal(base58(k.toBytes()), k.toBase58());
});
test("sendLegacy: the send throws, the transaction landed: its signature is returned", async () => {
  const c = { ...fake([null]), sendRawTransaction: async () => { throw new Error("fetch failed"); }, getSignatureStatuses: async (s: string[]) => ({ value: [s[0] ? { confirmationStatus: "confirmed", err: null } : null] }) };
  const [sig] = await sendLegacy(c, kp, [[ix]], 1);
  assert.match(sig!, /^[1-9A-HJ-NP-Za-km-z]{80,90}$/);
});
// audit r6 (reviewer SDK L, reviewer L, reviewer client L): the real class, as web3 throws it for a preflight refusal
test("sendLegacy: the node refused it: its own error, after two status reads find nothing (audit r7, r8)", async () => {
  const { SendTransactionError } = await import("@solana/web3.js");
  let reads = 0;
  const refusal = new SendTransactionError({ action: "simulate", signature: "", transactionMessage: "Transaction simulation failed: Error processing Instruction 1: custom program error: 0x4f", logs: ["Program 71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK failed: custom program error: 0x4f"] });
  const c = { ...fake([null]), sendRawTransaction: async () => { throw refusal; }, getSignatureStatuses: async () => { reads++; return { value: [null] }; } };
  await assert.rejects(sendLegacy(c, kp, [[ix]], 1), (e: Error) => e === refusal);
  assert.equal(reads, 2, "two answered reads, a poll apart (audit r8)");
  // audit r8 (reviewer SDK PoC, reviewer): the forward lands a slot later: seen at the second read, its signature returned
  let n = 0;
  const late = { ...fake([null]), sendRawTransaction: async () => { throw refusal; }, getSignatureStatuses: async () => ({ value: [n++ ? { confirmationStatus: "confirmed", err: null } : null] }) };
  assert.equal((await sendLegacy(late as never, kp, [[ix]], 1)).length, 1);
  // audit r8 (reviewer M, reviewer L): a read that fails is an unknown, not a refusal
  for (const fail of [[true, true], [false, true], [true, false]]) {
    let k = 0;
    const down = { ...fake([null]), sendRawTransaction: async () => { throw refusal; }, getSignatureStatuses: async () => { if (fail[k++]) throw new Error("rpc down"); return { value: [null] }; } };
    await assert.rejects(sendLegacy(down as never, kp, [[ix]], 1), (x: Error) => x !== refusal && /check \w+ in an explorer before retrying/.test(x.message), `fail ${fail}`);
  }
  // the chain has it after all: landed (its signature returned), not a refusal
  const landed = { ...fake([null]), sendRawTransaction: async () => { throw refusal; }, getSignatureStatuses: async () => ({ value: [{ confirmationStatus: "confirmed", err: null }] }) };
  assert.equal((await sendLegacy(landed as never, kp, [[ix]], 1)).length, 1);
  assert.match(programError(refusal), /Batch instruction.*\(vault program error 79\)$/);
});
test("sendLegacy: web3's class for another JSON-RPC error, or AlreadyProcessed: read, not taken as a refusal", async () => {
  const { SendTransactionError } = await import("@solana/web3.js");
  for (const m of ["Node is behind by 42 slots", "Transaction simulation failed: This transaction has already been processed"]) {
    let reads = 0;
    const e = new SendTransactionError({ action: "simulate", signature: "", transactionMessage: m }); // as web3 throws it with preflight on
    const c = { ...fake([null]), sendRawTransaction: async () => { throw e; }, getSignatureStatuses: async () => { reads++; return { value: [null] }; } };
    await assert.rejects(sendLegacy(c, kp, [[ix]], 1), (x: Error) => /check \w+ in an explorer before retrying/.test(x.message));
    assert.equal(reads, 2, m);
  }
});
// audit r7 (reviewer SDK L): kit's AlreadyProcessed, recognised by its code (a production build's messages carry no text)
test("refusedByNode: kit's AlreadyProcessed code anywhere in the causes is not a refusal", async () => {
  const { refusedByNode } = await import("../src/cli.ts");
  const kit = (code: number) => Object.assign(new Error("Solana error #-32002; Decode this error by running `npx @solana/errors decode -- -32002`"), { context: { __code: -32002 }, cause: Object.assign(new Error(`Solana error #${code}`), { context: { __code: code } }) });
  assert.equal(refusedByNode(kit(7050007)), false);
  assert.equal(refusedByNode(kit(7050001)), true);
});
test("sendLegacy: an RPC answering with another signature is not believed", async () => {
  const c = { ...fake([null]), sendRawTransaction: async () => "1111111111111111111111111111111111111111111111111111111111111111", getSignatureStatuses: async () => ({ value: [null] }) };
  await assert.rejects(sendLegacy(c, kp, [[ix]], 1), (x: Error) => /answered with signature 1111/.test(x.message) && /check \w+ in an explorer/.test(x.message));
});

// Round 5 (reviewer L-2): a pool refusal (a governance step the vault ran) prints in the pool's words.
test("programError words a pool program refusal", async () => {
  const { PROGRAM_ID } = await import("../src/constants.ts");
  const e = { logs: ["Program 2v5Bpm3wuVuFfUSvxPykxEY2mWLbVmMwryaVy6JkRLYg failed: custom program error: 0x99"] };
  assert.match(programError(e), /The pool refused it: .*scheduled change.*\(pool error 153\)$/);
  // Round 6 (reviewer S1-04 / reviewer S4-R6-4): op-specific 153/154 and vault errors 32, 49, 83-86
  assert.match(programError(e, 51), /Float withdrawal.*\(pool error 153\)$/);
  const e154 = { logs: ["Program 2v5Bpm3wuVuFfUSvxPykxEY2mWLbVmMwryaVy6JkRLYg failed: custom program error: 0x9a"] };
  assert.doesNotMatch(programError(e154), /value-cap raise/);
  assert.match(programError(e154, 63), /session deadline change.*48-hour timelock.*\(pool error 154\)$/);
  const v = (code: number) => ({ logs: [`Program ${PROGRAM_ID.toBase58()} failed: custom program error: 0x${code.toString(16)}`] });
  assert.match(programError(v(32)), /program-loader step.*\(vault program error 32\)$/);
  assert.match(programError(v(49)), /retired.*governance-handover --step.*\(vault program error 49\)$/);
  assert.match(programError(v(84)), /governance pointer.*after a hand-back.*\(vault program error 84\)$/);
  assert.match(programError(v(86)), /only one handover step.*\(vault program error 86\)$/);
});

test("R7-S1-04: CLI execute passes the proposal's pool op into programError (op 63 + pool 0x9a names session deadline change)", async () => {
  const { runCli } = await import("../src/cli.ts");
  const sdk = await import("../src/index.ts");
  const { deadlineIx } = await import("../../pool-sdk/src/admin.ts");
  const { createHash } = await import("node:crypto");
  const agent = Keypair.fromSeed(new Uint8Array(32).fill(7)).publicKey;
  const config = sdk.configPda(new Uint8Array(32).fill(8)), vault = sdk.vaultPda(config);
  const POOL = new PublicKey("2v5Bpm3wuVuFfUSvxPykxEY2mWLbVmMwryaVy6JkRLYg");
  const c = new Uint8Array(sdk.CONFIG5_SPACE), dv = new DataView(c.buffer);
  c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 1; c[sdk.C5.MEMBER_MASK] = 0b11; c[sdk.C5.MEMBER_COUNT] = 2; c[sdk.C5.HUMAN_FLOOR] = 1; c[sdk.C5.FLAGS] = sdk.FLAG_OPEN_MODE;
  c.set(vault.toBytes(), sdk.C5.VAULT);
  for (let s = 0; s < 2; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(new Uint8Array(32).fill(0x50 + s), sdk.C5.LEAVES + 32 * s); }
  c[sdk.C5.PROPOSER_COUNT] = 1; c.set(agent.toBytes(), sdk.C5.PROPOSERS); c[sdk.C5.PROPOSER_LIMIT] = 2;
  dv.setBigUint64(sdk.C5.LAST_NONCE, 1n, true); dv.setBigUint64(sdk.C5.NEXT_EXEC, 1n, true);
  c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
  const ix63 = deadlineIx(POOL, vault, 1, 4500);
  const payload = sdk.encodeExecPayload5(vault, [ix63]).payload;
  const bufPda = Keypair.generate().publicKey, propPda = sdk.proposalPda(config, 1n);
  const p = new Uint8Array(sdk.PROPOSAL_SPACE), pdv = new DataView(p.buffer);
  p[sdk.P5.TYPE] = sdk.TYPE_PROPOSAL; p[sdk.P5.VERSION] = 5; p[sdk.P5.KIND] = sdk.KIND_EXEC; p[sdk.P5.STATUS] = sdk.STATUS_ACTIVE;
  p[sdk.P5.COUNT] = 1; p[sdk.P5.BITMAP] = 1;
  pdv.setBigUint64(sdk.P5.NONCE, 1n, true); pdv.setBigInt64(sdk.P5.CREATED_AT, 100n, true); pdv.setBigInt64(sdk.P5.VALID_UNTIL, 9_000_000n, true);
  pdv.setBigInt64(sdk.P5.THRESHOLD_AT, 100n, true); pdv.setUint32(sdk.P5.BUF_LEN, payload.length, true); pdv.setUint32(sdk.P5.BUF_WRITTEN, payload.length, true);
  p.set(agent.toBytes(), sdk.P5.PROPOSER); p.set(bufPda.toBytes(), sdk.P5.BUFFER);
  p.set(createHash("sha256").update(payload).digest(), sdk.P5.PAYLOAD_HASH);
  const b = new Uint8Array(40 + payload.length);
  new DataView(b.buffer).setUint32(4, payload.length, true);
  b.set(payload, 40);
  const cfgPool = new Uint8Array(256), cv = new DataView(cfgPool.buffer);
  cfgPool[0] = 2; cfgPool.set(vault.toBytes(), 8); cv.setUint16(168, 9000, true); cv.setUint16(170, 4500, true); cv.setBigInt64(172, 2_000_000n, true);
  const accs = new Map<string, { data: Buffer; owner: PublicKey; lamports: number }>([
    [config.toBase58(), { data: Buffer.from(c), owner: sdk.PROGRAM_ID, lamports: 1 }],
    [propPda.toBase58(), { data: Buffer.from(p), owner: sdk.PROGRAM_ID, lamports: 1 }],
    [bufPda.toBase58(), { data: Buffer.from(b), owner: sdk.PROGRAM_ID, lamports: 1 }],
    [sdk.poolConfigPda(POOL).toBase58(), { data: Buffer.from(cfgPool), owner: POOL, lamports: 1 }],
  ]);
  const out: string[] = [];
  const code = await runCli(["execute", "--yes"], {
    conn: { getAccountInfo: async (k: PublicKey) => accs.get(k.toBase58()) ?? null, getBalance: async () => 10_000_000_000, getMinimumBalanceForRentExemption: async () => 1_000_000 },
    settings: { role: "propose-execute", config: config.toBase58(), proposer: agent.toBase58(), cluster: "mainnet", rpc: "https://example.invalid", keychainAccount: "AGENT", pool: { program: POOL.toBase58() } },
    out: (l: string) => out.push(l),
    now: () => 1_000_000,
    key: async () => ({
      publicKey: agent,
      send: async () => { throw Object.assign(new Error("Transaction simulation failed"), { logs: [`Program ${POOL.toBase58()} failed: custom program error: 0x9a`] }); },
      sendV1: async () => { throw Object.assign(new Error("Transaction simulation failed"), { logs: [`Program ${POOL.toBase58()} failed: custom program error: 0x9a`] }); },
    }),
  });
  assert.equal(code, 1);
  assert.match(out.join("\n"), /session deadline change.*48-hour timelock.*\(pool error 154\)/);
});

test("R8-S1-01: CLI execute with multiple distinct pool ops uses generic pool wording instead of blaming the first op", async () => {
  const { runCli } = await import("../src/cli.ts");
  const sdk = await import("../src/index.ts");
  const { deadlineIx, valueCapIx } = await import("../../pool-sdk/src/admin.ts");
  const { createHash } = await import("node:crypto");
  const agent = Keypair.fromSeed(new Uint8Array(32).fill(7)).publicKey;
  const config = sdk.configPda(new Uint8Array(32).fill(8)), vault = sdk.vaultPda(config);
  const POOL = new PublicKey("2v5Bpm3wuVuFfUSvxPykxEY2mWLbVmMwryaVy6JkRLYg");
  const c = new Uint8Array(sdk.CONFIG5_SPACE), dv = new DataView(c.buffer);
  c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 1; c[sdk.C5.MEMBER_MASK] = 0b11; c[sdk.C5.MEMBER_COUNT] = 2; c[sdk.C5.HUMAN_FLOOR] = 1; c[sdk.C5.FLAGS] = sdk.FLAG_OPEN_MODE;
  c.set(vault.toBytes(), sdk.C5.VAULT);
  for (let s = 0; s < 2; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(new Uint8Array(32).fill(0x50 + s), sdk.C5.LEAVES + 32 * s); }
  c[sdk.C5.PROPOSER_COUNT] = 1; c.set(agent.toBytes(), sdk.C5.PROPOSERS); c[sdk.C5.PROPOSER_LIMIT] = 2;
  dv.setBigUint64(sdk.C5.LAST_NONCE, 1n, true); dv.setBigUint64(sdk.C5.NEXT_EXEC, 1n, true);
  c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
  const ix50 = valueCapIx(POOL, vault, 0, 90_000_000_000n);
  const ix63 = deadlineIx(POOL, vault, 1, 4500);
  const payload = sdk.encodeExecPayload5(vault, [ix50, ix63]).payload;
  const bufPda = Keypair.generate().publicKey, propPda = sdk.proposalPda(config, 1n);
  const p = new Uint8Array(sdk.PROPOSAL_SPACE), pdv = new DataView(p.buffer);
  p[sdk.P5.TYPE] = sdk.TYPE_PROPOSAL; p[sdk.P5.VERSION] = 5; p[sdk.P5.KIND] = sdk.KIND_EXEC; p[sdk.P5.STATUS] = sdk.STATUS_ACTIVE;
  p[sdk.P5.COUNT] = 1; p[sdk.P5.BITMAP] = 1;
  pdv.setBigUint64(sdk.P5.NONCE, 1n, true); pdv.setBigInt64(sdk.P5.CREATED_AT, 100n, true); pdv.setBigInt64(sdk.P5.VALID_UNTIL, 9_000_000n, true);
  pdv.setBigInt64(sdk.P5.THRESHOLD_AT, 100n, true); pdv.setUint32(sdk.P5.BUF_LEN, payload.length, true); pdv.setUint32(sdk.P5.BUF_WRITTEN, payload.length, true);
  p.set(agent.toBytes(), sdk.P5.PROPOSER); p.set(bufPda.toBytes(), sdk.P5.BUFFER);
  p.set(createHash("sha256").update(payload).digest(), sdk.P5.PAYLOAD_HASH);
  const b = new Uint8Array(40 + payload.length);
  new DataView(b.buffer).setUint32(4, payload.length, true);
  b.set(payload, 40);
  const accs = new Map<string, { data: Buffer; owner: PublicKey; lamports: number }>([
    [config.toBase58(), { data: Buffer.from(c), owner: sdk.PROGRAM_ID, lamports: 1 }],
    [propPda.toBase58(), { data: Buffer.from(p), owner: sdk.PROGRAM_ID, lamports: 1 }],
    [bufPda.toBase58(), { data: Buffer.from(b), owner: sdk.PROGRAM_ID, lamports: 1 }],
  ]);
  const out: string[] = [];
  const code = await runCli(["execute", "--yes"], {
    conn: { getAccountInfo: async (k: PublicKey) => accs.get(k.toBase58()) ?? null, getBalance: async () => 10_000_000_000, getMinimumBalanceForRentExemption: async () => 1_000_000 },
    settings: { role: "propose-execute", config: config.toBase58(), proposer: agent.toBase58(), cluster: "mainnet", rpc: "https://example.invalid", keychainAccount: "AGENT", pool: { program: POOL.toBase58() } },
    out: (l: string) => out.push(l),
    now: () => 1_000_000,
    key: async () => ({
      publicKey: agent,
      send: async () => { throw Object.assign(new Error("Transaction simulation failed"), { logs: [`Program ${POOL.toBase58()} failed: custom program error: 0x9a`] }); },
      sendV1: async () => { throw Object.assign(new Error("Transaction simulation failed"), { logs: [`Program ${POOL.toBase58()} failed: custom program error: 0x9a`] }); },
    }),
  });
  assert.equal(code, 1);
  assert.match(out.join("\n"), /This scheduled pool change is still inside its 48-hour timelock.*\(pool error 154\)/);
  assert.doesNotMatch(out.join("\n"), /value cap raise/);
});

test("reviewer S4-F10: vault CLI programError and vaultErrorRegistry give recovery hints for 31, 40, 69, 72", async () => {
  const { PROGRAM_ID, vaultErrorRegistry } = await import("../src/index.ts");
  const reg = vaultErrorRegistry();
  for (const [n, re] of [[31, /allowed list/i], [40, /time lock/i], [69, /buffer.*hash/i], [72, /head of the line/i]] as const) {
    const entry = reg.find((e) => e.code === n);
    assert.ok(entry && re.test(entry.message), `registry ${n}: ${entry?.message}`);
    const out = programError({ logs: [`Program ${PROGRAM_ID.toBase58()} failed: custom program error: 0x${n.toString(16)}`] });
    assert.match(out, re, `CLI programError ${n}: ${out}`);
  }
});
