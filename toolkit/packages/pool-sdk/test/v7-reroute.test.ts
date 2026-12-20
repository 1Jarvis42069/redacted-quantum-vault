// V7 mid-job rollover: a payout (op 41) refused with Custom 199 (the pool rolled to a new tree) or 198 (the fee wallet
// changed) changed nothing, so the unlanded payout is re-planned for the routing the chain holds now and the job goes
// on. The rig chain below plays the program's op 41 guard (lifecycle.rs: a[12] must be Pool.active, a[14] Config's fee
// wallet while one is set) and lands the rollover between op 40 and op 41.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey } from "@solana/web3.js";
import {
  CONFIG_FEE_DEST_OFF, POOL_ACTIVE_OFF, ROUTING_MOVED_TEXT, decodeV1Transaction, instructionFromRecord, notetreePda, planDigest,
  readRouting, relayFollow, rerouteSession, reviewSession, routingMoved, sendV1Session, sessionRouting, unsignedV1, type SessionFile,
} from "../src/index.ts";
import { buildRelayPlan } from "../src/relay-plan.ts";
import { bundle, rig, PROGRAM, type Outcome } from "./r1-chain.ts";

const FEE = new PublicKey(new Uint8Array(32).fill(0x44));
const op41Row = (s: SessionFile) => s.txs.findIndex((t) => t.ixs.some((ix) => ix.op === 41));
const op41Accounts = (s: SessionFile) => s.txs[op41Row(s)]!.ixs.find((ix) => ix.op === 41)!.accounts.map((a) => a.pubkey);

/** lifecycle.rs op 41 guard on a v1 wire transaction: 199 unless a[12] is the active tree, 198 unless the fee wallet
 *  (a[14] before the instructions sysvar) is exactly Config's. */
function payoutGuard(raw: Uint8Array, pool: Buffer, cfg: Buffer): Outcome | null {
  const d = decodeV1Transaction(raw), ix = d.instructions.find((i) => i.data[0] === 41);
  if (!ix) return null;
  const key = (k: number) => d.addresses[ix.accounts[k]!]!;
  if (!key(12).equals(notetreePda(PROGRAM, pool.readUInt32LE(POOL_ACTIVE_OFF)))) return { err: { InstructionError: [0, { Custom: 199 }] } };
  const raw32 = cfg.subarray(CONFIG_FEE_DEST_OFF, CONFIG_FEE_DEST_OFF + 32), fee = raw32.every((b) => b === 0) ? null : new PublicKey(raw32);
  const named = ix.accounts.length === 16 ? key(14) : null;
  if ((fee === null) !== (named === null) || (fee && !fee.equals(named!))) return { err: { InstructionError: [0, { Custom: 198 }] } };
  return null;
}

/** The rollover lands between steps: when op 40 lands, Pool.active becomes 1 and (optionally) a fee wallet is set. */
function rolloverRig(o: { fee?: boolean; roll?: boolean } = {}) {
  let c!: ReturnType<typeof rig>;
  c = rig({
    plan: (payer) => buildRelayPlan({ programId: PROGRAM, payer, kind: "withdraw", ...bundle(), routing: { noteTree: 0, activeTree: 0, feeWallet: null } }),
    outcome: (op, n) => {
      if (op === 40 && n === 0) {
        if (o.roll !== false) c.pool.writeUInt32LE(1, POOL_ACTIVE_OFF);
        if (o.fee) FEE.toBuffer().copy(c.cfg, CONFIG_FEE_DEST_OFF);
      }
      return payoutGuard(c.sends.at(-1)!.raw, c.pool, c.cfg) ?? "ok";
    },
  });
  return c;
}

test("rerouteSession: only unlanded op 41 rows move, to the live tree and fee wallet; the reviewed digest stays", () => {
  const c = rig({ plan: (payer) => buildRelayPlan({ programId: PROGRAM, payer, kind: "withdraw", ...bundle(), routing: { noteTree: 0, activeTree: 0, feeWallet: null } }) });
  const s = c.session, digest = planDigest(s);
  assert.equal(rerouteSession(s, { activeTree: 0, feeWallet: null }), null, "nothing moved: the refusal stands");
  const r = rerouteSession(s, { activeTree: 1, feeWallet: FEE })!;
  assert.deepEqual(r.reroute, { active: 1, feeWallet: FEE.toBase58() });
  assert.deepEqual(r.tree, s.tree, "the reviewed routing is kept");
  const acc = op41Accounts(r);
  assert.equal(acc[12], notetreePda(PROGRAM, 1).toBase58());
  assert.equal(acc[14], FEE.toBase58());
  assert.equal(acc.length, op41Accounts(s).length + 1);
  r.txs.forEach((t, i) => { if (i !== op41Row(s)) assert.deepEqual(t, s.txs[i], `row ${i} unchanged`); });
  assert.equal(planDigest(r), digest, "same reviewed digest");
  const rr = sessionRouting(r);
  assert.deepEqual([rr.noteTree, rr.activeTree, rr.feeWallet!.toBase58()], [0, 1, FEE.toBase58()]);
  // Back to the reviewed routing: the reroute disappears and the rows are the reviewed ones again.
  const back = rerouteSession(r, { activeTree: 0, feeWallet: null })!;
  assert.equal(back.reroute, undefined);
  assert.deepEqual(back.txs.map((t) => t.ixs), s.txs.map((t) => t.ixs));
  // A landed payout is never re-planned.
  const landed = { ...s, txs: s.txs.map((t, i) => (i === op41Row(s) ? { ...t, signature: "1".repeat(64) } : t)) };
  assert.equal(rerouteSession(landed, { activeTree: 1, feeWallet: null }), null);
  assert.equal(routingMoved(199, s.txs[op41Row(s)]!), true);
  assert.equal(routingMoved(198, s.txs[op41Row(s)]!), true);
  assert.equal(routingMoved(199, s.txs[0]!), false, "only a payout row");
  assert.equal(routingMoved(164, s.txs[op41Row(s)]!), false);
});

test("planDigest binds a reroute exactly: another recipient, tree or fee wallet on the moved row changes the digest", () => {
  const c = rig({ plan: (payer) => buildRelayPlan({ programId: PROGRAM, payer, kind: "withdraw", ...bundle(), routing: {} }) });
  const s = c.session, digest = planDigest(s), r = rerouteSession(s, { activeTree: 2, feeWallet: FEE })!, i = op41Row(r);
  const edit = (k: number, key: string) => ({ ...r, txs: r.txs.map((t, j) => (j === i ? { ...t, ixs: t.ixs.map((ix) => (ix.op === 41 ? { ...ix, accounts: ix.accounts.map((a, n) => (n === k ? { ...a, pubkey: key } : a)) } : ix)) } : t)) });
  const other = Keypair.generate().publicKey.toBase58();
  assert.notEqual(planDigest(edit(9, other)), digest, "recipient");
  assert.notEqual(planDigest(edit(12, notetreePda(PROGRAM, 5).toBase58())), digest, "a tree the reroute does not name");
  assert.notEqual(planDigest(edit(14, other)), digest, "a fee wallet the reroute does not name");
  assert.notEqual(planDigest({ ...r, reroute: { active: 3, feeWallet: FEE.toBase58() } }), digest, "a reroute record the rows do not match");
  assert.equal(planDigest(r), digest);
});

test("direct v1 send: the pool rolls to tree 1 between op 40 and op 41; 199, re-planned, done, and the event says so", { timeout: 60_000 }, async () => {
  const c = rolloverRig();
  const shown = await reviewSession({ connection: c.connection, session: c.session, level: "low" });
  const events: { type: string; message?: string }[] = [];
  let saved: SessionFile = c.session;
  const r = await sendV1Session({ connection: c.connection, session: c.session, shown, review: { level: "low" }, signer: c.v1Signer, save: (s) => { saved = s; }, pollMs: 1, onEvent: (e) => events.push(e) });
  assert.equal(r.status, "done");
  const payouts = c.sends.filter((s) => s.ops.includes(41));
  assert.equal(payouts.length, 2, "the refused payout and the re-planned one");
  const second = decodeV1Transaction(payouts[1]!.raw), ix = second.instructions.find((x) => x.data[0] === 41)!;
  assert.ok(second.addresses[ix.accounts[12]!]!.equals(notetreePda(PROGRAM, 1)), "the second payout names tree 1");
  const moved = events.filter((e) => e.type === "rerouted");
  assert.equal(moved.length, 1);
  assert.equal(moved[0]!.message, ROUTING_MOVED_TEXT);
  assert.deepEqual(saved.reroute, { active: 1, feeWallet: null });
  assert.equal(planDigest(saved), planDigest(c.session), "the saved session keeps the reviewed digest");
  assert.equal(sessionRouting(saved).activeTree, 1, "the change note's tree is the one the payout named");
});

test("direct v1 send: the fee wallet changes (198) and the pool rolls at once; one re-plan covers both", { timeout: 60_000 }, async () => {
  const c = rolloverRig({ fee: true });
  const shown = await reviewSession({ connection: c.connection, session: c.session, level: "low" });
  const r = await sendV1Session({ connection: c.connection, session: c.session, shown, review: { level: "low" }, signer: c.v1Signer, save: () => undefined, pollMs: 1 });
  assert.equal(r.status, "done");
  const last = c.sends.filter((s) => s.ops.includes(41)).at(-1)!, d = decodeV1Transaction(last.raw), ix = d.instructions.find((x) => x.data[0] === 41)!;
  assert.ok(d.addresses[ix.accounts[14]!]!.equals(FEE));
  assert.equal(c.sends.filter((s) => s.ops.includes(41)).length, 2);
});

test("direct v1 send: a 199 with nothing moved on chain still stands (no loop, no second payout)", { timeout: 60_000 }, async () => {
  let c!: ReturnType<typeof rig>;
  c = rig({ outcome: (op) => (op === 41 ? { err: { InstructionError: [0, { Custom: 199 }] } } : "ok") });
  const shown = await reviewSession({ connection: c.connection, session: c.session, level: "low" });
  await assert.rejects(sendV1Session({ connection: c.connection, session: c.session, shown, review: { level: "low" }, signer: c.v1Signer, save: () => undefined, pollMs: 1 }),
    (e: unknown) => (e as { programCode?: number }).programCode === 199);
  assert.equal(c.sends.filter((s) => s.ops.includes(41)).length, 1);
});

test("a reopened direct spend whose pool rolled while it waited (TREE_ROUTING_STALE) is re-planned before signing", { timeout: 60_000 }, async () => {
  const c = rolloverRig({ roll: false });
  const shown = await reviewSession({ connection: c.connection, session: c.session, level: "low" });
  c.pool.writeUInt32LE(1, POOL_ACTIVE_OFF); // rolled before the click
  const events: string[] = [];
  const r = await sendV1Session({ connection: c.connection, session: c.session, shown, review: { level: "low" }, signer: c.v1Signer, save: () => undefined, pollMs: 1, onEvent: (e) => events.push(e.type) });
  assert.equal(r.status, "done");
  assert.equal(events[0], "rerouted");
  assert.equal(c.sends.filter((s) => s.ops.includes(41)).length, 1, "the first payout already names tree 1");
});

test("relay follow: a re-planned payout is adopted only when it names what the chain holds now; an unlanded one for an earlier routing is dead evidence (reviewer r29 F3)", async () => {
  for (const [live, ok, to] of [[1, true, 1], [2, false, 1], [2, false, 3]] as const) {
    const c = rig({ plan: (payer) => buildRelayPlan({ programId: PROGRAM, payer, kind: "withdraw", ...bundle(), routing: {} }) });
    const session = { ...c.session, relay: { jobId: "job", planDigest: planDigest(c.session) } };
    c.pool.writeUInt32LE(live, POOL_ACTIVE_OFF);
    assert.equal((await readRouting(c.connection, PROGRAM)).activeTree, live);
    // The relayer moved the payout to tree 1 (what it read when op 41 was refused with 199) and signed it.
    const moved = rerouteSession(session, { activeTree: to, feeWallet: null })!, i = op41Row(moved), row = moved.txs[i]!;
    const unsigned = unsignedV1({ payer: c.kp.publicKey, blockhash: new PublicKey(new Uint8Array(32).fill(7)).toBase58(), ixs: row.ixs.map((x) => instructionFromRecord(PROGRAM, x)), cuLimit: row.cuLimit!, heapBytes: row.heapBytes });
    const [signed] = await c.v1Signer.signV1([unsigned]);
    const steps = session.txs.map((_t, k) => (k === i ? { rawB64: Buffer.from(signed!).toString("base64"), landed: false } : null));
    const events: string[] = [];
    let saved: SessionFile | null = null;
    const run = relayFollow({
      config: { siteUrl: "https://site.test/api/pool/relay/", relayer: c.kp.publicKey },
      transport: { submit: async () => ({ jobId: "job" }), poll: async () => ({ state: "streaming", steps }) as never },
      session, connection: c.connection, level: "low", save: (s) => { saved = s; }, pollMs: 1, maxPolls: 1, onEvent: (e) => events.push(e.type),
    });
    if (ok) {
      assert.equal((await run).status, "paused");
      assert.deepEqual(events, ["rerouted"]);
      assert.deepEqual(saved!.reroute, { active: 1, feeWallet: null });
      assert.equal(planDigest(saved!), session.relay.planDigest, "the job's approved digest still matches");
    } else if (to === 1) {
      // The pool moved on to tree 2 after the relayer re-planned to tree 1 and that send died: evidence, not the plan.
      assert.equal((await run).status, "paused");
      assert.deepEqual(events, []);
      assert.equal(saved, null, "the plan is not moved to a routing that is no longer live");
    } else {
      // Tree 3 was never active between the review and now: not a routing the relayer could have read.
      await assert.rejects(run, (e: unknown) => (e as { code?: string }).code === "REVIEW_MISMATCH");
      assert.equal(saved, null, "nothing saved");
    }
  }
});

test("reviewer r29 F3: recovery accepts a dead payout the relayer re-planned, and still refuses a step that is not this plan's", async () => {
  const { readSpendRecovery, newSpendRecord } = await import("../src/index.ts");
  const c = rig({ plan: (payer) => buildRelayPlan({ programId: PROGRAM, payer, kind: "withdraw", ...bundle(), routing: {} }) });
  c.connection.isBlockhashValid = async () => ({ context: { slot: 100 }, value: false });
  c.pool.writeUInt32LE(1, POOL_ACTIVE_OFF); // the relayer re-planned because the pool rolled to tree 1 (V7 r1 B-M2: recovery reads it)
  const i = op41Row(c.session), dead = rerouteSession(c.session, { activeTree: 1, feeWallet: null })!, row = dead.txs[i]!;
  const unsigned = unsignedV1({ payer: c.kp.publicKey, blockhash: new PublicKey(new Uint8Array(32).fill(7)).toBase58(), ixs: row.ixs.map((x) => instructionFromRecord(PROGRAM, x)), cuLimit: row.cuLimit!, heapBytes: row.heapBytes });
  const step = { rawB64: Buffer.from((await c.v1Signer.signV1([unsigned]))[0]!).toString("base64"), landed: false };
  const record = { ...newSpendRecord({ id: "x", route: "relay", noteId: "input", changeId: "change", recipient: c.session.recipient!, pubAmount: "100", now: 1 }), state: "JOB" as const, planDigest: planDigest(c.session), jobId: "job" };
  const read = (at: number) => readSpendRecovery({ connection: c.connection, session: c.session, record, level: "low", relayStatus: { state: "failed", code: "RELAY_FAILED", steps: c.session.txs.map((_t, k) => (k === at ? step : null)) } });
  assert.equal((await read(i)).state, "unspent", "the dead re-planned payout is evidence; the failed job lets the note go back");
  // The same bytes reported for another row of the plan are not that row: refused.
  await assert.rejects(read(0), (e: unknown) => (e as { code?: string }).code === "REVIEW_MISMATCH");
});

test("V7-B: recovery accepts an otherwise identical dead payout rerouted to note tree 5 (B-M2: not the 5 cap trees)", async () => {
  const { readSpendRecovery, newSpendRecord } = await import("../src/index.ts");
  for (const [tree, live, want] of [[5, 5, "unspent"], [5, 4, "REVIEW_MISMATCH"], [100, 100, "unspent"]] as const) {
    const c = rig({ plan: (payer) => buildRelayPlan({ programId: PROGRAM, payer, kind: "withdraw", ...bundle(), routing: {} }) });
    c.connection.isBlockhashValid = async () => ({ context: { slot: 100 }, value: false });
    c.pool.writeUInt32LE(live, POOL_ACTIVE_OFF); // Pool.active as the chain holds it now
    const i = op41Row(c.session), dead = rerouteSession(c.session, { activeTree: tree, feeWallet: null })!, row = dead.txs[i]!;
    const unsigned = unsignedV1({ payer: c.kp.publicKey, blockhash: new PublicKey(new Uint8Array(32).fill(7)).toBase58(), ixs: row.ixs.map((x) => instructionFromRecord(PROGRAM, x)), cuLimit: row.cuLimit!, heapBytes: row.heapBytes });
    const step = { rawB64: Buffer.from((await c.v1Signer.signV1([unsigned]))[0]!).toString("base64"), landed: false };
    const record = { ...newSpendRecord({ id: "x", route: "relay", noteId: "input", changeId: "change", recipient: c.session.recipient!, pubAmount: "100", now: 1 }), state: "JOB" as const, planDigest: planDigest(c.session), jobId: "job" };
    const r = readSpendRecovery({ connection: c.connection, session: c.session, record, level: "low", relayStatus: { state: "failed", code: "RELAY_FAILED", steps: c.session.txs.map((_t, k) => (k === i ? step : null)) } });
    if (want === "unspent") assert.equal((await r).state, "unspent", `tree ${tree}, live ${live}`);
    else await assert.rejects(r, (e: unknown) => (e as { code?: string }).code === want, `tree ${tree} beyond live ${live}: not a routing the pool ever had`);
  }
});

test("r29b M5: a resumed payout whose signed bytes were sent is reconciled by signature first; a pool that rolled since never erases them", { timeout: 60_000 }, async () => {
  // A whole direct send at tree 0, then the confirmation of the payout is "lost": its row keeps only `sent`.
  const c = rolloverRig({ roll: false });
  const shown0 = await reviewSession({ connection: c.connection, session: c.session, level: "low" });
  let done: SessionFile = c.session;
  await sendV1Session({ connection: c.connection, session: c.session, shown: shown0, review: { level: "low" }, signer: c.v1Signer, save: (s) => { done = s; }, pollMs: 1 });
  const i = op41Row(done), landedSig = done.txs[i]!.signature!;
  const raw = c.sends.find((x) => x.ops.includes(41))!.raw;
  assert.ok(landedSig, "the payout landed at tree 0");
  const sent = { rawB64: Buffer.from(raw).toString("base64"), signature: landedSig, blockhash: "1".repeat(32), lastValidBlockHeight: 1e9 };
  const lost: SessionFile = { ...done, txs: done.txs.map((t, k) => (k === i ? { ...t, signature: null, sent } : t)) };
  c.pool.writeUInt32LE(1, POOL_ACTIVE_OFF); // the pool rolled after that payout landed, before the tab came back
  const review = await reviewSession({ connection: c.connection, session: lost, level: "low" });
  assert.ok(!review.blockers.some((b) => b.code === "TREE_ROUTING_STALE"), "unresolved sent bytes are not stale: they may have landed");
  assert.equal(rerouteSession(lost, { activeTree: 1, feeWallet: null }), null, "never discards the signed payout");
  const before = c.sends.length, events: string[] = [];
  let saved: SessionFile = lost;
  const r = await sendV1Session({ connection: c.connection, session: lost, shown: review, review: { level: "low" }, signer: c.v1Signer, save: (s) => { saved = s; }, pollMs: 1, onEvent: (e) => events.push(e.type) });
  assert.equal(r.status, "done");
  assert.equal(saved.txs[i]!.signature, landedSig, "confirmed from its own signature");
  assert.equal(c.sends.slice(before).filter((s) => s.ops.includes(41)).length, 0, "no second payout signed or sent");
  assert.ok(!events.includes("rerouted"));
  assert.equal(saved.reroute, undefined);
  assert.equal(sessionRouting(saved).activeTree, 0, "the change note's tree is the tree the landed payout named");
});

test("r29b M6: a payout the relayer re-planned to tree 1 and reports landed stays followable after the pool moved on to tree 2", async () => {
  for (const [chain, want] of [["ok", "kept"], ["missing", "RELAY_NOT_LANDED"], ["failed", "RELAY_NOT_LANDED"], ["tree3", "REVIEW_MISMATCH"]] as const) {
    const c = rig({ plan: (payer) => buildRelayPlan({ programId: PROGRAM, payer, kind: "withdraw", ...bundle(), routing: {} }) });
    const at = op41Row(c.session), earlier = { ...c.session, txs: c.session.txs.map((t, k) => (k < at ? { ...t, signature: `s${k}` } : t)) }; // steps before the payout already confirmed
    const session = { ...earlier, relay: { jobId: "job", planDigest: planDigest(earlier) } };
    c.pool.writeUInt32LE(2, POOL_ACTIVE_OFF); // after the tree-1 payout landed, the pool moved on to tree 2
    // tree3: a tree that was never active between the review and now (not a historical routing)
    const moved = rerouteSession(session, { activeTree: chain === "tree3" ? 3 : 1, feeWallet: null })!, i = op41Row(moved), row = moved.txs[i]!;
    const unsigned = unsignedV1({ payer: c.kp.publicKey, blockhash: new PublicKey(new Uint8Array(32).fill(7)).toBase58(), ixs: row.ixs.map((x) => instructionFromRecord(PROGRAM, x)), cuLimit: row.cuLimit!, heapBytes: row.heapBytes });
    const [signed] = await c.v1Signer.signV1([unsigned]);
    const sig = decodeV1Transaction(signed!).signatures[0]!;
    const { base58 } = await import("../src/bytes.ts");
    if (chain === "ok" || chain === "tree3") c.statuses.set(base58(sig), { err: null, confirmationStatus: "confirmed" });
    if (chain === "failed") c.statuses.set(base58(sig), { err: { InstructionError: [0, { Custom: 199 }] }, confirmationStatus: "confirmed" });
    const steps = session.txs.map((_t, k) => (k === i ? { rawB64: Buffer.from(signed!).toString("base64"), landed: true } : null));
    let saved: SessionFile | null = null;
    const run = relayFollow({
      config: { siteUrl: "https://site.test/api/pool/relay/", relayer: c.kp.publicKey },
      transport: { submit: async () => ({ jobId: "job" }), poll: async () => ({ state: "streaming", steps }) as never },
      session, connection: c.connection, level: "low", save: (s) => { saved = s; }, pollMs: 1, maxPolls: 1,
    });
    if (want === "kept") {
      assert.equal((await run).status, "paused");
      assert.deepEqual(saved!.reroute, { active: 1, feeWallet: null }, "the routing the landed payout named, not today's");
      assert.equal(saved!.txs[i]!.signature, base58(sig), "confirmed");
      assert.equal(sessionRouting(saved!).activeTree, 1, "the change note's tree is the one the payout named");
      assert.equal(planDigest(saved!), session.relay.planDigest);
    } else {
      await assert.rejects(run, (e: unknown) => (e as { code?: string }).code === want, chain);
      assert.equal(saved, null, `${chain}: nothing saved`);
    }
  }
});
