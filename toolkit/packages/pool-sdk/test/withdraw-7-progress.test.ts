// Withdraw increment 7: saved spend progress. Funds rule: once anything may have left the device, Undo is refused.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PoolError } from "../src/errors.ts";
import { SPEND_STATES, acceptWrite, advanceSpend, canUndoSpend, markReclaimed, newSpendRecord, nextSpendAction, type SpendRecord, type SpendState } from "../src/spend-progress.ts";

const isCode = (code: string) => (e: unknown) => e instanceof PoolError && e.code === code;
const base = (route: "direct" | "relay" = "relay") => newSpendRecord({ id: "s1", route, noteId: "n1", changeId: "c1", recipient: "R", pubAmount: "1", now: 0 });

function walk(route: "direct" | "relay", to: SpendState): SpendRecord {
  let p = base(route);
  const path: SpendState[] = route === "relay"
    ? ["PROVED", "REVIEWED", "UPLOAD_SAVED", "SENDING", "JOB", "STEPS", "DONE", "CONFIRMED"]
    : ["PROVED", "REVIEWED", "UPLOAD_SAVED", "SENDING", "STEPS", "DONE", "CONFIRMED"];
  for (const s of path) {
    if (p.state === to) break;
    p = advanceSpend(p, s, 1, s === "REVIEWED" ? { planDigest: "d" } : s === "JOB" ? { jobId: "j" } : {});
  }
  assert.equal(p.state, to);
  return p;
}

test("happy paths, relay and direct, end CONFIRMED with rev counting every write", () => {
  const r = walk("relay", "CONFIRMED");
  assert.equal(r.rev, 9);
  assert.equal(r.jobId, "j");
  const d = walk("direct", "CONFIRMED");
  assert.equal(d.rev, 8);
});

test("Undo allowed before sending, refused from SENDING on (lost reply may have moved funds)", () => {
  for (const s of ["PLANNED", "PROVED", "REVIEWED", "UPLOAD_SAVED"] as const) {
    const p = walk("relay", s);
    assert.equal(canUndoSpend(p), true, s);
    assert.equal(advanceSpend(p, "ABANDONED", 2).state, "ABANDONED");
  }
  for (const s of ["SENDING", "JOB", "STEPS", "DONE", "CONFIRMED"] as const) {
    const p = walk("relay", s);
    assert.equal(canUndoSpend(p), false, s);
    assert.throws(() => advanceSpend(p, "ABANDONED", 2), isCode("SPEND_IN_FLIGHT"), s);
  }
});

test("a reclaim receipt alone cannot authorize Undo", () => {
  for (const state of ["SENDING", "JOB", "STEPS"] as const) {
    const p = walk("relay", state);
    assert.throws(() => markReclaimed(p, 3), isCode("CHAIN_CHECK_REQUIRED"));
    assert.equal(canUndoSpend({ ...p, reclaimed: true }), false);
    assert.throws(() => advanceSpend({ ...p, reclaimed: true }, "ABANDONED", 4), isCode("SPEND_IN_FLIGHT"));
  }
});

test("no skipping: every transition outside the table is refused", () => {
  const legal: Record<string, string[]> = {
    PLANNED: ["PROVED", "ABANDONED"], PROVED: ["PROVED", "REVIEWED", "ABANDONED"], REVIEWED: ["PROVED", "UPLOAD_SAVED", "ABANDONED"],
    UPLOAD_SAVED: ["SENDING", "ABANDONED"], SENDING: ["JOB", "STEPS", "DONE"], JOB: ["STEPS", "DONE"], STEPS: ["DONE"], DONE: ["CONFIRMED"],
  };
  for (const from of Object.keys(legal) as SpendState[]) {
    const p = walk("relay", from);
    for (const to of SPEND_STATES) {
      if (legal[from]!.includes(to)) continue;
      assert.throws(() => advanceSpend(p, to, 9, { planDigest: "d", jobId: "j" }), (e: unknown) => e instanceof PoolError && ["BAD_PROGRESS", "SPEND_IN_FLIGHT"].includes(e.code), `${from}->${to}`);
    }
  }
  for (const end of ["CONFIRMED", "ABANDONED"] as const) {
    const p = end === "CONFIRMED" ? walk("relay", end) : advanceSpend(base(), "ABANDONED", 1);
    for (const to of SPEND_STATES) assert.throws(() => advanceSpend(p, to, 9, { planDigest: "d", jobId: "j" }), PoolError, `${end}->${to}`);
  }
});

test("REVIEWED needs the digest, JOB needs an id and a relay route; reproving clears the old digest", () => {
  const proved = walk("relay", "PROVED");
  assert.throws(() => advanceSpend(proved, "REVIEWED", 1), isCode("BAD_PROGRESS"));
  const sending = walk("relay", "SENDING");
  assert.throws(() => advanceSpend(sending, "JOB", 1), isCode("BAD_PROGRESS"));
  assert.throws(() => advanceSpend(walk("direct", "SENDING"), "JOB", 1, { jobId: "j" }), isCode("BAD_PROGRESS"));
  const reproved = advanceSpend(walk("relay", "REVIEWED"), "PROVED", 1);
  assert.equal(reproved.planDigest, undefined);
});

test("two tabs: only the direct successor write is kept; another spend is refused", () => {
  const a = base();
  assert.equal(acceptWrite(null, a), a);
  assert.throws(() => acceptWrite(null, advanceSpend(a, "PROVED", 1)), isCode("STALE_PROGRESS"));
  const b = advanceSpend(a, "PROVED", 1);
  assert.equal(acceptWrite(a, b), b);
  assert.throws(() => acceptWrite(b, b), isCode("STALE_PROGRESS"), "same rev twice");
  assert.throws(() => acceptWrite(b, advanceSpend(a, "ABANDONED", 1)), isCode("STALE_PROGRESS"), "stale tab abandons after the other tab proved");
  assert.throws(() => acceptWrite(b, { ...advanceSpend(b, "REVIEWED", 2, { planDigest: "d" }), id: "s2" }), isCode("STALE_PROGRESS"));
});

test("reopen: the next action never plans again once sent", () => {
  const want: Record<SpendState, string> = {
    PLANNED: "prove", PROVED: "review", REVIEWED: "save-upload", UPLOAD_SAVED: "send", SENDING: "follow", JOB: "follow", STEPS: "follow",
    DONE: "confirm-file", CONFIRMED: "finished", ABANDONED: "abandoned",
  };
  for (const s of SPEND_STATES) {
    const p = s === "ABANDONED" ? advanceSpend(base(), "ABANDONED", 1) : walk("relay", s);
    assert.equal(nextSpendAction(p), want[s], s);
  }
});
