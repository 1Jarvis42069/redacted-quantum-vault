import { mockSpendEnv } from "./spend-env.ts";
import { test } from "node:test";
import assert from "node:assert/strict";
import { Connection, Keypair, PublicKey } from "@solana/web3.js";
import { PoolError } from "../src/errors.ts";
import { QUERIES_T192 } from "../src/layout.ts";
import { noteFromSeed } from "../src/note.ts";
import { buildPlan } from "../src/plan.ts";
import {
  RELAY_BUCKET_BYTES, checkRelayStep, padUpload, relayFollow, relaySubmit, routeFor, unpadUpload,
  type RelayConfig, type RelayStatus, type RelayTransport,
} from "../src/relay.ts";
import { buildStepTx, planDigest } from "../src/review.ts";
import type { SessionFile } from "../src/session.ts";

const programId = new PublicKey(new Uint8Array(32).fill(0x9e));
const fresh = new PublicKey(new Uint8Array(32).fill(4));
const ONION = `http://${"a".repeat(56)}.onion/`;
const BH = new PublicKey(new Uint8Array(32).fill(7)).toBase58();

function publicBin(recipient: PublicKey, amount: bigint, nullifier: number[]): Uint8Array {
  const bin = new Uint8Array(49 * 8);
  const view = new DataView(bin.buffer);
  const set = (i: number, n: number) => view.setBigUint64(i * 8, BigInt(n), true);
  for (let i = 0; i < 9; i++) set(9 + i, nullifier[i] ?? 0);
  const raw = recipient.toBytes();
  for (let i = 0; i < 16; i++) set(18 + i, raw[i * 2]! | (raw[i * 2 + 1]! << 8));
  set(34, 1);
  let left = amount;
  for (let j = 0; j < 4; j++) { set(44 + j, Number(left & 0xffffn)); left >>= 16n; }
  return bin;
}

function spend(relayer: PublicKey) {
  const note = noteFromSeed(new Uint8Array(32).fill(0x11), 1_000_000_000n);
  const bundle = {
    publicBin: publicBin(fresh, 500_000n, note.nullifier),
    setupInput: new Uint8Array(64).fill(7),
    queries: Array.from({ length: QUERIES_T192 }, () => new Uint8Array([9, 8, 7])),
  };
  const session = buildPlan({ programId, payer: relayer, recipient: fresh, kind: "withdraw", ...bundle });
  return { bundle, session };
}

const signed = (session: SessionFile, i: number, kp: Keypair) => { const tx = buildStepTx(session, i, BH); tx.sign(kp); return Buffer.from(tx.serialize()).toString("base64"); };

function fakeRelayer(states: RelayStatus[]): RelayTransport & { uploads: Uint8Array[]; polls: number } {
  const t = {
    uploads: [] as Uint8Array[], polls: 0,
    async submit(_u: string, body: Uint8Array) { t.uploads.push(body); return { jobId: "j1" }; },
    async poll() { return states[Math.min(t.polls++, states.length - 1)]!; },
  };
  return t;
}

test("relay is the default route for Medium, High and Ultra spends; Low, shields and top-ups go direct", () => {
  for (const level of ["medium", "high", "ultra"] as const) {
    assert.equal(routeFor(level, "withdraw"), "relay");
    assert.equal(routeFor(level, "transfer"), "relay");
    assert.equal(routeFor(level, "topup"), "direct");
    assert.equal(routeFor(level, "shield"), "direct");
    assert.equal(routeFor(level, "withdraw", { directAcknowledged: true }), "direct");
  }
  assert.equal(routeFor("low", "withdraw"), "direct");
});

test("one padded upload: same size every time, round-trips, and refuses extra bytes", async () => {
  const relayer = Keypair.generate();
  const { bundle, session } = spend(relayer.publicKey);
  const t = fakeRelayer([]);
  const config: RelayConfig = { onionUrl: ONION, relayer: relayer.publicKey };
  const a = await relaySubmit({ config, transport: t, session, bundle });
  const b = await relaySubmit({ config, transport: t, session, bundle });
  assert.equal(t.uploads.length, 2);
  assert.equal(t.uploads[0]!.length, RELAY_BUCKET_BYTES);
  assert.deepEqual(t.uploads[0], t.uploads[1], "the same session gives the same bytes");
  assert.equal(a.planDigest, planDigest(session)); assert.equal(b.planDigest, a.planDigest);
  const u = unpadUpload(t.uploads[0]!);
  assert.deepEqual(u.setupInput, bundle.setupInput);
  assert.equal(u.queries.length, QUERIES_T192);
  assert.equal(u.relayer, relayer.publicKey.toBase58());
  const tampered = t.uploads[0]!.slice(); tampered[RELAY_BUCKET_BYTES - 1] = 1;
  assert.throws(() => unpadUpload(tampered), (e: unknown) => e instanceof PoolError && e.code === "RELAY_BAD_UPLOAD");
  assert.throws(() => unpadUpload(t.uploads[0]!.slice(1)), (e: unknown) => e instanceof PoolError && e.code === "RELAY_BAD_UPLOAD");
  // A plan built with the wallet as payer is never uploaded.
  const other = spend(Keypair.generate().publicKey);
  await assert.rejects(relaySubmit({ config, transport: t, session: other.session, bundle }), (e: unknown) => e instanceof PoolError && e.code === "RELAY_PAYER");
  assert.equal(t.uploads.length, 2);
});

test("the client checks every step the relayer reports against the reviewed plan", async () => {
  const relayer = Keypair.generate();
  const { session } = spend(relayer.publicKey);
  const job = { ...session, relay: { jobId: "j1", planDigest: planDigest(session) } };
  const config: RelayConfig = { onionUrl: ONION, relayer: relayer.publicKey };
  const n = session.txs.length;
  const all = (landed: boolean): RelayStatus => ({ state: landed ? "done" : "streaming", steps: session.txs.map((_, i) => ({ rawB64: signed(session, i, relayer), landed })) });

  // Honest: a streaming poll, then done. Resumes from the saved session after a pause.
  const saves: SessionFile[] = [];
  const t = fakeRelayer([{ state: "streaming", steps: session.txs.map(() => null) }, all(true)]);
  const paused = await relayFollow({ config, transport: t, session: job, save: (s) => { saves.push(s); }, pollMs: 1, maxPolls: 1 });
  assert.equal(paused.status, "paused");
  const done = await relayFollow({ config, transport: t, session: paused.session, save: (s) => { saves.push(s); }, pollMs: 1 });
  assert.equal(done.status, "done");
  assert.equal(done.session.txs.filter((x) => x.signature).length, n);
  assert.equal(saves.length, 1);

  // A step with a bad signature, or another step's bytes in its place, is refused.
  const forged = Buffer.from(signed(session, 0, relayer), "base64"); forged[1]! ^= 1;
  const wrongSigner = { state: "streaming" as const, steps: session.txs.map((_, i) => (i === 0 ? { rawB64: forged.toString("base64"), landed: false } : null)) };
  await assert.rejects(relayFollow({ config, transport: fakeRelayer([wrongSigner]), session: job, save: () => undefined, pollMs: 1 }),
    (e: unknown) => e instanceof PoolError && e.code === "RELAY_BAD_STEP");
  const swapped = { state: "streaming" as const, steps: session.txs.map((_, i) => (i === 0 ? { rawB64: signed(session, 1, relayer), landed: false } : null)) };
  await assert.rejects(relayFollow({ config, transport: fakeRelayer([swapped]), session: job, save: () => undefined, pollMs: 1 }),
    (e: unknown) => e instanceof PoolError && e.code === "REVIEW_MISMATCH");
  await assert.rejects(checkRelayStep(session, 0, { rawB64: "AAAA", landed: false }), (e: unknown) => e instanceof PoolError && e.code === "RELAY_BAD_STEP");

  // "Done" with steps missing, and a landed claim the chain does not show, are both refused.
  await assert.rejects(relayFollow({ config, transport: fakeRelayer([{ state: "done", steps: session.txs.map(() => null) }]), session: job, save: () => undefined }),
    (e: unknown) => e instanceof PoolError && e.code === "RELAY_INCOMPLETE");
  const noChain = { async getSignatureStatuses(s: string[]) { return { context: { slot: 1 }, value: s.map(() => null) }; } } as unknown as Connection;
  await assert.rejects(relayFollow({ config, transport: fakeRelayer([all(true)]), session: job, save: () => undefined, connection: noChain, spendEnv: mockSpendEnv(noChain) }),
    (e: unknown) => e instanceof PoolError && e.code === "RELAY_NOT_LANDED");
  // A different count of steps is a different plan.
  await assert.rejects(relayFollow({ config, transport: fakeRelayer([{ state: "streaming", steps: [] }]), session: job, save: () => undefined }),
    (e: unknown) => e instanceof PoolError && e.code === "RELAY_BAD_STATUS");
});

test("fees: the program's K and 0.0001 SOL on an exit, in one line (reviewer-poolfix be7608c + BRIEF6 G12)", async () => {
  const { feeLines, relayRepayLamports, depositRepayLamports } = await import("../src/fees.ts");
  // An exit to an address other than the payer: the note repays the payer K = record rent funded + 5,000 x min(units + 1, 384),
  // the + 1 being the payer's own close (G12).
  const direct = feeLines({ kind: "withdraw", route: "direct", networkFeeLamports: 1_635_000n, recordRentLamports: 1_120_560n, txCount: 70 });
  assert.equal(direct.cost.lamports, "1475560", "T192 capped: 70 units + close = 71 -> 1,120,560 + 355,000"); assert.equal(direct.cost.paidBy, "note"); assert.equal(direct.cost.status, "live");
  assert.equal(direct.feeLine, "Record rent 0.00112056 SOL + network fees 0.000355 SOL + 0.0001 SOL to grow the pool");
  const relayed = feeLines({ kind: "withdraw", route: "relay", networkFeeLamports: 1n, recordRentLamports: 1_120_560n, txCount: 70 });
  assert.equal(relayed.cost.lamports, (1_120_560n + 5_000n * 71n).toString()); assert.equal(relayed.cost.paidBy, "note");
  assert.equal(relayRepayLamports(0n, 2), 15_000n, "two units and the close");
  assert.equal(relayRepayLamports(0n, 95), 5_000n * 96n);
  assert.equal(relayRepayLamports(0n, 400), 5_000n * 96n, "capped at the T192 capped cap (96)");
  assert.equal(relayRepayLamports(0n, 400, 72), 5_000n * 72n, "capped at the T128 capped cap (72)");
  // An exit to the payer itself gets no K: the wallet pays its own costs.
  const self = feeLines({ kind: "withdraw", route: "direct", networkFeeLamports: 335_000n, recordRentLamports: 1_120_560n, txCount: 67, payerIsRecipient: true });
  assert.equal(self.cost.paidBy, "wallet"); assert.equal(self.cost.lamports, "1455560"); assert.equal(self.floatContribution.lamports, "100000");
  // Freeze 2 P3a/P3b: private transfer pays 0.0001 SOL; relayed fee-only repays K from note.
  const transfer = feeLines({ kind: "transfer", route: "direct", networkFeeLamports: 335_000n, recordRentLamports: 1_120_560n, txCount: 67 });
  assert.equal(transfer.floatContribution.lamports, "100000", "direct private transfer pays 0.0001 SOL");
  assert.equal(transfer.cost.paidBy, "wallet");
  assert.equal(transfer.breakdown.totalLamports, "1555560");
  const transferRelayed = feeLines({ kind: "transfer", route: "relay", networkFeeLamports: 0n, recordRentLamports: 1_120_560n, txCount: 70, feeOnlyRelayed: true });
  assert.equal(transferRelayed.cost.paidBy, "note");
  assert.equal(transferRelayed.floatContribution.lamports, "100000");
  // S2-R8-01: relayed fee-only transfer feeLine discloses the unused cost reserve going to the pool
  assert.match(transferRelayed.feeLine, /\+ 0\.000125 SOL unused cost reserve to the pool$/);
  assert.equal(transferRelayed.breakdown.totalLamports, "1700560");
  const set = feeLines({ kind: "withdraw", route: "relay", networkFeeLamports: 0n, recordRentLamports: 0n, txCount: 1, contributionLamports: 0n });
  assert.equal(set.floatContribution.lamports, "0", "Config contrib read from chain"); assert.equal(set.feeLine, "Record rent 0 SOL + network fees 0.00001 SOL", "one unit and the close");
  // Freeze 2 P3a: both self-paid and relayed deposits pay 0.0001 SOL; only op 48 float-topup is free.
  const own = feeLines({ kind: "shield", route: "direct", networkFeeLamports: 5_000n, recordRentLamports: 0n, txCount: 1 });
  assert.equal(own.floatContribution.lamports, "100000"); assert.equal(own.cost.status, "live"); assert.equal(own.feeLine, "Record rent 0 SOL + network fees 0.000005 SOL + 0.0001 SOL to grow the pool");
  const topup = feeLines({ kind: "topup", route: "direct", networkFeeLamports: 335_000n, recordRentLamports: 1_120_560n, txCount: 67 });
  assert.equal(topup.floatContribution.lamports, "100000", "note top-up pays 0.0001 SOL");
  const floatFree = feeLines({ kind: "float-topup", route: "direct", networkFeeLamports: 5_000n, recordRentLamports: 0n, txCount: 1 });
  assert.equal(floatFree.floatContribution.lamports, "0", "op 48 float top-up is free");
  const helped = feeLines({ kind: "shield", route: "direct", networkFeeLamports: 5_000n, recordRentLamports: 1_000_000n, txCount: 2, sponsored: true });
  assert.equal(helped.floatContribution.lamports, "100000"); assert.equal(helped.cost.lamports, "1010000"); assert.equal(helped.cost.paidBy, "deposit");
  assert.equal(helped.feeLine, "Record rent 0.001 SOL + network fees 0.00001 SOL + 0.0001 SOL to grow the pool");
  assert.equal(depositRepayLamports(1_120_560n, 4), 1_120_560n + 20_000n, "the most an append that lands can count");
});

test("fees: programSignatureUnits counts exactly what lifecycle.rs (8a96b14) counts", async () => {
  const { programSignatureUnits } = await import("../src/fees.ts");
  const P = "Payer1111111111111111111111111111111111111", R = "Relay1111111111111111111111111111111111111";
  const acc = (...signers: string[]) => [...signers.map((pubkey) => ({ pubkey, isSigner: true, isWritable: true })), { pubkey: "Acct1111111111111111111111111111111111111", isSigner: false, isWritable: true }];
  const c43 = (role: number, who = [P]) => ({ name: "create", op: 43, dataB64: Buffer.from([43, ...new Array(32).fill(7), role, 0, 0]).toString("base64"), accounts: acc(...who) });
  const up = (role: number, offset: number, bytes: number[]) => { const d = Buffer.alloc(38 + bytes.length); d[0] = 46; d[33] = role; d.writeUInt32LE(offset, 34); Buffer.from(bytes).copy(d, 38); return { name: "upload", op: 46, dataB64: d.toString("base64"), accounts: acc(P) }; };
  const op = (n: number, who = [P]) => ({ name: `op${n}`, op: n, dataB64: Buffer.from([n]).toString("base64"), accounts: acc(...who) });
  const tx = (...ixs: ReturnType<typeof op>[]) => ({ wave: 0, lane: 0, ixs, signature: null, cuLimit: null, heapBytes: null, sent: null });
  const units = (...txs: ReturnType<typeof tx>[]) => programSignatureUnits({ txs });
  assert.equal(units(tx(c43(5))), 0, "the stake (query buffer) create counts nothing");
  assert.equal(units(tx(c43(5)), tx(c43(3), c43(3))), 2, "birth after a separate stake tx: its signer + 1; the grow in the same tx adds nothing");
  assert.equal(units(tx(c43(5), c43(3))), 1, "birth with the stake create earlier in the same tx: no + 1");
  assert.equal(units(tx(c43(3), c43(3)), tx(c43(0), c43(0)), tx(c43(4), c43(4), c43(4))), 4, "other creates count once per tx");
  assert.equal(units(tx(c43(3)), tx(op(30, [P, R]))), 4, "two distinct signers count two");
  assert.equal(units(tx(c43(3)), tx(up(0, 0, [0, 0, 0]))), 2, "an all-zero chunk to a fresh account is an identical write: free");
  assert.equal(units(tx(c43(3)), tx(up(5, 0, [1, 2])), tx(op(23)), tx(up(5, 0, [1, 2])), tx(up(5, 2, [9])), tx(op(23))), 6,
    "the next query's chunk equal to the previous query's bytes there is free; a different one counts");
  assert.equal(units(tx(c43(3)), tx(op(39)), tx(op(40)), tx(op(41)), tx(op(42)), tx(op(41))), 5, "attach, finalize, payout count; the count stops at the payout, the close is not in it");
  assert.equal(units(tx(c43(3)), tx(op(42)), tx(op(45))), 2, "close and reclaim never count");
});

test("review G1-12: v1 relay steps are checked by message bytes and the relayer's Ed25519 signature", async () => {
  const { createPrivateKey, sign } = await import("node:crypto");
  const { buildSignedV1 } = await import("../src/v1.ts");
  const relayer = Keypair.generate();
  const base = spend(relayer.publicKey).session;
  const session: SessionFile = { ...base, txs: base.txs.map((t) => ({ ...t, txVersion: "v1" as const, cuLimit: t.cuLimit ?? 200_000 })) };
  const pk = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(relayer.secretKey.subarray(0, 32))]), format: "der", type: "pkcs8" });
  const signer = (kp: Keypair, key = pk) => ({ publicKey: kp.publicKey, signMessage: (m: Uint8Array) => new Uint8Array(sign(null, m, key)) });
  const programId = new PublicKey(session.programId);
  const { instructionFromRecord } = await import("../src/session.ts");
  const step = async (i: number, cuLimit = session.txs[i]!.cuLimit!, s = signer(relayer)) => {
    const r = await buildSignedV1({ signer: s, blockhash: BH, ixs: session.txs[i]!.ixs.map((x) => instructionFromRecord(programId, x)), cuLimit, heapBytes: session.txs[i]!.heapBytes });
    return { rawB64: Buffer.from(r.raw).toString("base64"), landed: false, signature: r.signature };
  };
  const ok = await step(0);
  assert.equal(await checkRelayStep(session, 0, ok), ok.signature);
  const resent = await step(0, 1_400_000);
  assert.equal(await checkRelayStep(session, 0, resent), resent.signature, "the relayer's one 1.4M resend is accepted");
  await assert.rejects(checkRelayStep(session, 0, await step(0, 999_999)), (e: unknown) => e instanceof PoolError && e.code === "REVIEW_MISMATCH");
  await assert.rejects(checkRelayStep(session, 0, await step(1)), (e: unknown) => e instanceof PoolError && e.code === "REVIEW_MISMATCH");
  const forged = Buffer.from(ok.rawB64, "base64"); forged[forged.length - 1]! ^= 1;
  await assert.rejects(checkRelayStep(session, 0, { rawB64: forged.toString("base64"), landed: false }), (e: unknown) => e instanceof PoolError && e.code === "RELAY_BAD_STEP");
  await assert.rejects(checkRelayStep(session, 0, { rawB64: Buffer.from([0x81, 1, 2]).toString("base64"), landed: false }), (e: unknown) => e instanceof PoolError && e.code === "RELAY_BAD_STEP");
});
