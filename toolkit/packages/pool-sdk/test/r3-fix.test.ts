// r3 fixes on the SDK side (reviewer-B D2, D4, D5, D6; reviewer-D D3-2). Each test fails on freeze-r3 bd6e312.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, SystemProgram } from "@solana/web3.js";
import { rig, PROGRAM } from "./r1-chain.ts";
import { reviewSession } from "../src/review.ts";
import { confirmSentSteps, sendSession } from "../src/send.ts";
import { buildRelayPlan } from "../src/relay-plan.ts";
import { buildDeposit } from "../src/plan.ts";
import { noteFromSeed } from "../src/note.ts";
import { httpTransport, relaySend } from "../src/relay.ts";
import { planDigest } from "../src/review.ts";
import { PoolError } from "../src/errors.ts";
import type { SessionFile } from "../src/session.ts";

const ONION = `http://${"a".repeat(56)}.onion/`;
const RENT0 = 128n * 6960n; // the rig's Rent sysvar: 3,480 lamports/byte-year x 2 years
const withAmount = <T extends { setupInput: Uint8Array; publicBin: Uint8Array }>(b: T, amount: bigint): T => {
  const out = { ...b, setupInput: Buffer.from(b.setupInput), publicBin: Buffer.from(b.publicBin) };
  for (let j = 0; j < 4; j++) { const limb = (amount >> BigInt(16 * j)) & 65535n; out.publicBin.writeBigUInt64LE(limb, (44 + j) * 8); out.setupInput.writeUInt32LE(Number(limb), out.setupInput.length - 196 + (44 + j) * 4); }
  return out;
};

test("B3-D2 review: a pre-funded recipient does not lift a small exit over the rent rule (same as admission)", async () => {
  const c = rig();
  const kmax = 1_120_560n + 96n * 5000n, edge = RENT0 + 100_000n + kmax;
  for (const [amount, blocked] of [[1_700_560n, true], [edge - 1n, true], [edge, false]] as const) {
    const session = buildRelayPlan({ programId: PROGRAM, payer: c.kp.publicKey, kind: "withdraw", ...withAmount(c.f, amount) });
    c.overrides.set(session.recipient, c.acct(Buffer.alloc(0), 1_000_000_000, SystemProgram.programId));
    const r = await reviewSession({ connection: c.connection, session, level: "low" });
    assert.equal(r.blockers.some((b) => b.code === "DESTINATION_BELOW_RENT"), blocked, `amount ${amount}`);
  }
});

const shieldNote = noteFromSeed(new Uint8Array(32).fill(0x31), 10_000_000n);
const shieldPlan = (payer: PublicKey) => buildDeposit({ programId: PROGRAM, payer, amount: 10_000_000n, pre: shieldNote.preBytes, commitment: shieldNote.commitmentBytes });

test("B3-D5 the quote includes the wallet's own rent floor (R3-S2: exact quote failed InsufficientFundsForRent)", async () => {
  const c = rig({ plan: shieldPlan });
  const r = await reviewSession({ connection: c.connection, session: c.session, level: "low" });
  const costs = BigInt(r.networkFeeLamports) + BigInt(r.refundableRentLamports) + BigInt(r.permanentRentLamports) + 100_000n + 10_000_000n;
  assert.equal(BigInt(r.payerNeedsLamports), costs + RENT0);
  const short = rig({ plan: shieldPlan, payerLamports: Number(costs) });
  const s = await reviewSession({ connection: short.connection, session: shieldPlan(short.kp.publicKey), level: "low" });
  assert.ok(s.blockers.some((b) => b.code === "PAYER_SHORT"), "a wallet holding exactly the costs would fall below its rent floor");
  const ok = rig({ plan: shieldPlan, payerLamports: Number(costs + RENT0) });
  assert.deepEqual((await reviewSession({ connection: ok.connection, session: shieldPlan(ok.kp.publicKey), level: "low" })).blockers, []);
});

test("B3-D4 a shield whose op 55 landed (seen marker, no pending deposit) asks for nothing and signs nothing", async () => {
  // The wallet holds what op 53 left: far less than the amount again.
  const c = rig({ plan: shieldPlan, payerLamports: 2_000_000 });
  const op53 = c.session.txs.flatMap((t) => t.ixs).find((ix) => ix.op === 53)!;
  c.overrides.set(op53.accounts[6]!.pubkey, c.acct(Buffer.alloc(33), 1_120_560)); // seen marker, program-owned
  const sent = { ...c.session, txs: c.session.txs.map((t, i) => (i === 0 ? { ...t, signature: "1".repeat(64) } : t)) } as SessionFile;
  const r = await reviewSession({ connection: c.connection, session: sent, level: "low" });
  assert.equal(r.payerNeedsLamports, "0");
  assert.deepEqual(r.blockers, []);
  assert.ok(r.warnings.some((w) => w.code === "SHIELD_COMPLETE"));
  const out = await sendSession({ connection: c.connection, session: sent, shown: r, review: { level: "low" }, signer: { publicKey: c.kp.publicKey, signAllTransactions: async () => { throw new Error("must not sign"); } }, save: () => undefined, pollMs: 1 });
  assert.equal(out.status, "done");
  assert.equal(c.sends.length, 0, "nothing is broadcast");
});

test("B3-D6 httpTransport keeps the job id a 409 RELAY_DUPLICATE carries; relaySend follows it", async () => {
  const fetch409 = (async () => new Response(JSON.stringify({ code: "RELAY_DUPLICATE", message: "dup", jobId: "job-7" }), { status: 409 })) as typeof fetch;
  const e = await httpTransport(fetch409).submit(ONION, new Uint8Array(1)).catch((x) => x);
  assert.ok(e instanceof PoolError && e.code === "RELAY_DUPLICATE");
  assert.equal(e.details.jobId, "job-7");

  const c = rig();
  const relayer = c.kp.publicKey;
  const session = { ...c.session, relay: { jobId: null, planDigest: planDigest(c.session) } } as SessionFile;
  const saved: SessionFile[] = [];
  let polled: string | null = null;
  const transport = {
    async submit() { throw new PoolError("RELAY_DUPLICATE", "dup", null, { jobId: "job-7", planDigest: planDigest(session) }); },
    async poll(_u: string, id: string) { polled = id; return { state: "waiting", steps: session.txs.map(() => null), code: "W", message: "w" } as never; },
  };
  const out = await relaySend({ connection: c.connection, session, shown: null as never, review: { spendEnv: c.spendEnv, level: "medium" }, config: { onionUrl: ONION, relayer }, transport, bundle: { publicBin: c.f.publicBin, setupInput: c.f.setupInput, queries: c.f.queries }, save: (s) => { saved.push(s); }, pollMs: 1 });
  assert.equal(out.status, "waiting");
  assert.equal(polled, "job-7");
  assert.equal(saved.at(-1)!.relay!.jobId, "job-7");
});

test("B3-D6 relaySend saves the upload as sent (jobId null) before the upload leaves", async () => {
  const c = rig();
  c.tree.writeUInt32LE(20, 4); c.tree.writeUInt32LE(21, 12); // 20 leaves at the proof's root: Medium's crowd is met
  const order: string[] = [];
  const transport = {
    async submit() { order.push("submit"); throw new Error("fetch failed (reply lost)"); },
    async poll() { throw new Error("unused"); },
  };
  const shown = await reviewSession({ connection: c.connection, session: c.session, spendEnv: c.spendEnv, level: "medium", leafIndex: 0 });
  let last: SessionFile | null = null;
  await relaySend({ connection: c.connection, session: c.session, shown, review: { spendEnv: c.spendEnv, level: "medium", leafIndex: 0 }, config: { onionUrl: ONION, relayer: c.kp.publicKey }, transport, bundle: { publicBin: c.f.publicBin, setupInput: c.f.setupInput, queries: c.f.queries }, save: (s) => { order.push("save"); last = s; } }).catch(() => undefined);
  assert.deepEqual(order.slice(0, 2), ["save", "submit"]);
  assert.equal(last!.relay?.jobId, null);
});

test("r3 D3-2 confirmSentSteps confirms a saved step that landed, and only that", async () => {
  const c = rig({ plan: shieldPlan });
  const sent = (sig: string) => ({ rawB64: "", signature: sig, blockhash: "x", lastValidBlockHeight: 1 });
  const s = { ...c.session, txs: c.session.txs.map((t, i) => ({ ...t, signature: i === 0 ? "a".repeat(64) : null, sent: i === 1 ? sent("b".repeat(64)) : null })) } as SessionFile;
  assert.equal(await confirmSentSteps(c.connection, s), s, "no status: unchanged");
  c.statuses.set("b".repeat(64), { err: { Custom: 1 }, confirmationStatus: "confirmed" });
  assert.equal(await confirmSentSteps(c.connection, s), s, "failed on chain: unchanged");
  c.statuses.set("b".repeat(64), { err: null, confirmationStatus: "confirmed" });
  const n = await confirmSentSteps(c.connection, s);
  assert.equal(n.txs[1]!.signature, "b".repeat(64));
  assert.equal(n.txs[1]!.sent, null);
  void Keypair;
});

// ---- pool r3-fix-stake 990df24: the session flags byte and the payout evidence (race.ts).
import { lostRaceOf, recordedUnpayable, paidBySession, sessionSlotsLeft } from "../src/race.ts";
import { DEADLINE_TAIL_OFF, LATE_ATTACH_OFF, META_ATTACHED_OFF, META_OFF, SESSION_BYTES, rolePda } from "../src/layout.ts";
import { unhex } from "../src/bytes.ts";

test("990df24 race.ts: bit 1 (recorded unpayable) does not make a lost race look late; the readers read the right bits", () => {
  const c = rig();
  const pid = new PublicKey(c.session.programId);
  const sKey = rolePda(pid, c.kp.publicKey, unhex(c.session.digestHex), "session").key;
  const sess = Buffer.alloc(SESSION_BYTES); sess[META_ATTACHED_OFF] = 1; sess[LATE_ATTACH_OFF] = 2;
  const other = { owner: pid, data: Buffer.concat([Buffer.from([2]), Keypair.generate().publicKey.toBuffer()]) };
  assert.equal(lostRaceOf(c.session, other, { owner: pid, data: sess })!.stakeBack, true, "flags 2: born before the payout");
  sess[LATE_ATTACH_OFF] = 3;
  assert.equal(lostRaceOf(c.session, other, { owner: pid, data: sess })!.stakeBack, false, "flags 3: late");
  sess[LATE_ATTACH_OFF] = 2;
  assert.equal(recordedUnpayable(pid, { owner: pid, data: sess }), false, "not finalized here");
  sess[META_OFF + 159] = 1;
  assert.equal(recordedUnpayable(pid, { owner: pid, data: sess }), true);
  sess[LATE_ATTACH_OFF] = 1;
  assert.equal(recordedUnpayable(pid, { owner: pid, data: sess }), false, "bit 0 only");
  assert.equal(recordedUnpayable(pid, { owner: SystemProgram.programId, data: Buffer.from(sess.map(() => 0)) }), false);
  const mine = { owner: pid, data: Buffer.concat([Buffer.from([2]), sKey.toBuffer()]) };
  assert.equal(paidBySession(pid, sKey, mine), true);
  assert.equal(paidBySession(pid, sKey, { ...mine, data: Buffer.concat([Buffer.from([1]), sKey.toBuffer()]) }), false, "reserved is not paid");
  assert.equal(paidBySession(pid, sKey, other), false, "paid by another session");
  sess.writeBigUInt64LE(1000n, META_OFF - 8); sess.writeUInt16LE(9000, DEADLINE_TAIL_OFF);
  assert.equal(sessionSlotsLeft(pid, { owner: pid, data: sess }, 9_700), 300);
  assert.equal(sessionSlotsLeft(pid, { owner: pid, data: Buffer.alloc(10) }, 1), null);
});
