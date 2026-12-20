import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PublicKey } from "@solana/web3.js";
import { NOTETREE_BYTES, ROOT_RING_LEN, TREE_DEPTH, notetreePda } from "../src/layout.ts";
import {
  TREE_ALARM_FAIL_GRACE_MS, TREE_ALARM_FAIL_REPEAT_MS, TREE_ALARM_STALE_MS, emptyTreeAlarmState, readTreeCount, runTreeAlarm, treeAlarmStep,
} from "../src/tree-alarm.ts";
import type { Rpc } from "../src/indexer.ts";

const program = new PublicKey(new Uint8Array(32).fill(0x9e));
const MIN = 60_000;

function treeAccount(leaves: number, pending = 0): string {
  const d = new Uint8Array(NOTETREE_BYTES);
  d[0] = 1; d[1] = TREE_DEPTH; d[2] = ROOT_RING_LEN & 255; d[3] = ROOT_RING_LEN >> 8;
  const v = new DataView(d.buffer);
  v.setUint32(4, leaves, true); v.setUint32(16, pending, true);
  return Buffer.from(d).toString("base64");
}

/** In-memory RPC: the note tree account at `leaves`, at a slot that moves forward unless frozen. */
function chain() {
  const c = { leaves: 0, pending: 0, slot: 100, down: false, owner: program.toBase58(), calls: 0 };
  const rpc: Rpc = async (method, params) => {
    c.calls++;
    assert.equal(method, "getAccountInfo");
    assert.equal(params[0], notetreePda(program).toBase58());
    assert.equal((params[1] as { commitment: string }).commitment, "finalized");
    if (c.down) throw new Error("connect ECONNREFUSED");
    return { context: { slot: c.slot }, value: { data: [treeAccount(c.leaves, c.pending), "base64"], owner: c.owner } };
  };
  return { c, rpc };
}

test("tree alarm: silent below 65,536, alerts once at 65,536 and once at 131,072, counting pending deposits", async () => {
  const { c, rpc } = chain();
  let s = emptyTreeAlarmState(), t = 0;
  const step = async (leaves: number, pending = 0) => {
    c.leaves = leaves; c.pending = pending; c.slot += 10; t += 15 * MIN;
    const r = treeAlarmStep(s, await readTreeCount(rpc, program), t);
    s = r.state;
    return r.messages;
  };
  assert.deepEqual(await step(0), []);
  assert.deepEqual(await step(65_535), [], "one below the first threshold is silent");
  const first = await step(65_535, 1);
  assert.equal(first.length, 1, "65,535 leaves + 1 pending deposit reaches 65,536");
  assert.match(first[0]!, /65,536/);
  assert.deepEqual(await step(65_536), [], "no repeat at the same threshold");
  assert.deepEqual(await step(131_071), [], "one below the second threshold is silent");
  const second = await step(131_072);
  assert.equal(second.length, 1);
  assert.match(second[0]!, /131,072/);
  assert.deepEqual(await step(200_000), []);
  assert.deepEqual(s.alerted, [65_536, 131_072]);
  // A fresh state that is already past both thresholds reports both at once.
  const both = treeAlarmStep(emptyTreeAlarmState(), { ok: true, leaves: 140_000, pending: 0, slot: 1 }, 0).messages;
  assert.equal(both.length, 2);
});

test("tree alarm: survives a restart (state file), retries a failed delivery, and a lost state fails toward alerting", async () => {
  const dir = mkdtempSync(join(tmpdir(), "tree-alarm-test-"));
  const statePath = join(dir, "state.json");
  const { c, rpc } = chain();
  const sent: string[] = [];
  const run = (now: number, notify = async (m: string) => { sent.push(m); }) => runTreeAlarm({ rpc, programId: program, statePath, notify, now });

  c.leaves = 10; assert.deepEqual(await run(0), []);
  c.leaves = 70_000; c.slot++;
  // Delivery fails: the run throws and the state is not advanced, so the next run (a new process) sends it again.
  await assert.rejects(run(MIN, async () => { throw new Error("telegram refused: 502"); }), /telegram refused/);
  assert.deepEqual(JSON.parse(readFileSync(statePath, "utf8")).alerted, []);
  c.slot++;
  assert.equal((await run(2 * MIN)).length, 1);
  assert.equal(sent.length, 1);
  // Restart: each run re-reads the file; nothing repeats.
  for (let i = 3; i < 6; i++) { c.slot++; assert.deepEqual(await run(i * MIN), []); }
  assert.deepEqual(JSON.parse(readFileSync(statePath, "utf8")).alerted, [65_536]);
  // A corrupt state file: say so, and re-report the threshold rather than stay silent.
  writeFileSync(statePath, "{not json");
  c.slot++;
  const again = await run(7 * MIN);
  assert.equal(again.length, 2);
  assert.match(again[0]!, /unreadable/);
  assert.match(again[1]!, /65,536/);
});

test("tree alarm: an RPC failure or a stuck slot is reported (after a grace period), repeated daily, and cleared by a good read", async () => {
  const { c, rpc } = chain();
  let s = emptyTreeAlarmState();
  const at = async (t: number) => { const r = treeAlarmStep(s, await readTreeCount(rpc, program), t); s = r.state; return r.messages; };
  c.leaves = 5; assert.deepEqual(await at(0), []);
  c.down = true;
  assert.deepEqual(await at(15 * MIN), [], "one failed read is inside the grace period");
  const fail = await at(15 * MIN + TREE_ALARM_FAIL_GRACE_MS);
  assert.equal(fail.length, 1);
  assert.match(fail[0]!, /failing since .*ECONNREFUSED/);
  assert.deepEqual(await at(TREE_ALARM_FAIL_REPEAT_MS), [], "no repeat inside a day");
  assert.equal((await at(15 * MIN + TREE_ALARM_FAIL_GRACE_MS + TREE_ALARM_FAIL_REPEAT_MS)).length, 1, "repeated after a day");
  c.down = false; c.slot++;
  const t0 = 3 * TREE_ALARM_FAIL_REPEAT_MS;
  assert.deepEqual(await at(t0), [], "a good read is silent and clears the failure");
  assert.equal(s.failingSince, null);
  // Stuck RPC: the finalized slot stops moving. Silent until it is stale, then reported once the grace has passed.
  assert.deepEqual(await at(t0 + 5 * MIN), []);
  assert.deepEqual(await at(t0 + TREE_ALARM_STALE_MS), [], "stale, but inside the grace period");
  const stale = await at(t0 + TREE_ALARM_STALE_MS + TREE_ALARM_FAIL_GRACE_MS);
  assert.equal(stale.length, 1);
  assert.match(stale[0]!, /stale: the RPC's finalized slot has not moved/);
  // Stuck at a high count does not hide a threshold forever: once the slot moves the count is read again.
  c.slot++; c.leaves = 65_536;
  const back = await at(t0 + TREE_ALARM_STALE_MS + TREE_ALARM_FAIL_GRACE_MS + MIN);
  assert.equal(back.length, 1);
  assert.match(back[0]!, /65,536/);
});

test("tree alarm: wrong account, wrong owner and a shrinking tree are failures, never a quiet tree", async () => {
  const { c, rpc } = chain();
  c.owner = new PublicKey(new Uint8Array(32).fill(1)).toBase58();
  assert.deepEqual(await readTreeCount(rpc, program), { ok: false, error: "the note tree account is not owned by the pool program" });
  const none: Rpc = async () => ({ context: { slot: 1 }, value: null });
  assert.equal((await readTreeCount(none, program)).ok, false);
  const short: Rpc = async () => ({ context: { slot: 1 }, value: { data: [Buffer.alloc(10).toString("base64"), "base64"], owner: program.toBase58() } });
  assert.match((await readTreeCount(short, program) as { error: string }).error, /10240/);
  // A count that goes down (another program or cluster behind the RPC) alerts on the first run, no grace.
  let s = treeAlarmStep(emptyTreeAlarmState(), { ok: true, leaves: 500, pending: 0, slot: 10 }, 0).state;
  const down = treeAlarmStep(s, { ok: true, leaves: 400, pending: 0, slot: 11 }, MIN);
  assert.equal(down.messages.length, 1);
  assert.match(down.messages[0]!, /went down from 500 to 400/);
  s = down.state;
  assert.equal(s.lastLeaves, 500, "the bad reading is not taken as the new count");
});

test("tree alarm: same-PDA nextIndex reset re-arms thresholds on confirmed lower reading; program id change re-arms", async () => {
  // Cross both thresholds first.
  let s = treeAlarmStep(emptyTreeAlarmState(), { ok: true, leaves: 140_000, pending: 0, slot: 10 }, 0).state;
  assert.deepEqual(s.alerted, [65_536, 131_072]);

  // First lower finalized reading: alerts immediately, does NOT adopt or clear alerted yet (guards against a single bad RPC).
  const firstDrop = treeAlarmStep(s, { ok: true, leaves: 10, pending: 0, slot: 11 }, MIN);
  assert.equal(firstDrop.messages.length, 1);
  assert.match(firstDrop.messages[0]!, /went down from 140,000 to 10/);
  assert.equal(firstDrop.state.lastLeaves, 140_000);
  assert.deepEqual(firstDrop.state.alerted, [65_536, 131_072]);

  // R10-F2-M1: a flat second advancing reading (a wrong but well-formed account repeating its count) does NOT confirm:
  // it stays a shrink, keeps both thresholds alerted and keeps the old count.
  const flat = treeAlarmStep(firstDrop.state, { ok: true, leaves: 10, pending: 0, slot: 12 }, 2 * MIN);
  assert.equal(flat.messages.some((m) => /confirmed leaf count reset/.test(m)), false, "flat 10-then-10 must not confirm a reset");
  assert.equal(flat.state.lastLeaves, 140_000);
  assert.deepEqual(flat.state.alerted, [65_536, 131_072]);
  assert.deepEqual(flat.state.shrinkPending, { leaves: 10, slot: 12 });

  // A later advancing reading that GREW past the lower count confirms the same-PDA reset and re-arms.
  const confirmed = treeAlarmStep(flat.state, { ok: true, leaves: 11, pending: 0, slot: 13 }, 3 * MIN);
  assert.equal(confirmed.messages.length, 1);
  assert.match(confirmed.messages[0]!, /confirmed leaf count reset from 140,000 to 11; re-armed/);
  assert.equal(confirmed.state.lastLeaves, 11);
  assert.deepEqual(confirmed.state.alerted, []);

  // Thresholds fire again on the reset tree.
  const reFirst = treeAlarmStep(confirmed.state, { ok: true, leaves: 65_536, pending: 0, slot: 14 }, 4 * MIN);
  assert.equal(reFirst.messages.length, 1);
  assert.match(reFirst.messages[0]!, /65,536/);
  const reSecond = treeAlarmStep(reFirst.state, { ok: true, leaves: 131_072, pending: 0, slot: 15 }, 5 * MIN);
  assert.equal(reSecond.messages.length, 1);
  assert.match(reSecond.messages[0]!, /131,072/);

  // Program id change in persisted state file also re-arms.
  const dir = mkdtempSync(join(tmpdir(), "tree-alarm-pid-"));
  const statePath = join(dir, "state.json");
  const progA = new PublicKey(new Uint8Array(32).fill(0x9e));
  const progB = new PublicKey(new Uint8Array(32).fill(0xbb));
  const rpcFor = (pid: PublicKey, leaves: number, slot: number): Rpc => async () => ({
    context: { slot },
    value: { data: [treeAccount(leaves, 0), "base64"], owner: pid.toBase58() },
  });
  const sentA: string[] = [];
  await runTreeAlarm({ rpc: rpcFor(progA, 70_000, 10), programId: progA, statePath, notify: async (m) => { sentA.push(m); }, now: 0 });
  assert.equal(sentA.length, 1);
  assert.equal(JSON.parse(readFileSync(statePath, "utf8")).programId, progA.toBase58());

  const sentB: string[] = [];
  await runTreeAlarm({ rpc: rpcFor(progB, 70_000, 11), programId: progB, statePath, notify: async (m) => { sentB.push(m); }, now: MIN });
  assert.equal(sentB.length, 2, "program change notice + re-armed 65,536 threshold");
  assert.match(sentB[0]!, /program id changed/);
  assert.match(sentB[1]!, /65,536/);
  assert.equal(JSON.parse(readFileSync(statePath, "utf8")).programId, progB.toBase58());
});

test("R10-F2-M1: 70000-then-70000 after 140000 does not confirm a reset; 131,072 stays alerted", () => {
  const s = treeAlarmStep(emptyTreeAlarmState(), { ok: true, leaves: 140_000, pending: 0, slot: 10 }, 0).state;
  const a = treeAlarmStep(s, { ok: true, leaves: 70_000, pending: 0, slot: 11 }, MIN);
  assert.match(a.messages[0]!, /went down from 140,000 to 70,000/);
  const b = treeAlarmStep(a.state, { ok: true, leaves: 70_000, pending: 0, slot: 12 }, 2 * MIN);
  assert.equal(b.messages.some((m) => /confirmed leaf count reset/.test(m) || /reached 65,536/.test(m)), false,
    "no confirm line and no false 65,536 alarm");
  assert.deepEqual(b.state.alerted, [65_536, 131_072], "131,072 stays alerted");
  assert.equal(b.state.lastLeaves, 140_000);
});

test("R10-F2-L5: a legacy state file with no programId re-arms with a notice", async () => {
  const dir = mkdtempSync(join(tmpdir(), "tree-alarm-legacy-"));
  const statePath = join(dir, "state.json");
  writeFileSync(statePath, JSON.stringify({ v: 1, alerted: [65_536, 131_072], lastLeaves: 140_000, lastSlot: 10,
    lastOkAt: 0, failingSince: null, failAlertedAt: null }));
  const rpc: Rpc = async () => ({ context: { slot: 11 }, value: { data: [treeAccount(70_000, 0), "base64"], owner: program.toBase58() } });
  const sent: string[] = [];
  await runTreeAlarm({ rpc, programId: program, statePath, notify: async (m) => { sent.push(m); }, now: MIN });
  assert.equal(sent.length, 2, "no-program-id notice + the 65,536 threshold on the re-armed state (no shrink error)");
  assert.match(sent[0]!, /state file had no program id; re-armed/);
  assert.match(sent[1]!, /reached 65,536/);
  const saved = JSON.parse(readFileSync(statePath, "utf8"));
  assert.equal(saved.programId, program.toBase58());
  assert.deepEqual(saved.alerted, [65_536]);
  assert.equal(saved.lastLeaves, 70_000);
});
