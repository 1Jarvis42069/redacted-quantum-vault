// Owner 2026-12-20 "downloads need to be like clear signing": the save and reopen lines say exactly what the file holds.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import { hex } from "../src/bytes.ts";
import { noteFileHolds, noteFileOpened, noteFileSummary } from "../src/note-summary.ts";
import { solWords } from "../src/admin.ts";

const base = { v: 1 as const, masterSeedHex: "00".repeat(32) };
const note = (id: string, lamports: bigint, state?: string, extra: object = {}) => ({ id, seedHex: "11".repeat(32), value: lamports.toString(), birthCount: null, ...(state ? { state } : {}), ...extra });
const to = new PublicKey("8UMxvYdwrtQ6bP9iBFqDaFPWWmHWVLK2DNcmfH4ozMh7");

test("SOL in plain words, no trailing zeros", () => {
  assert.equal(solWords(500_000_000n), "0.5 SOL");
  assert.equal(solWords(9_005_425n), "0.009005425 SOL");
  assert.equal(solWords(2_000_000_000n), "2 SOL");
});
test("an exit in progress: the input is locked for the payment (with its recipient), the change waits", () => {
  const plan = { ...base, notes: [note("a", 500_000_000n, "change-planned"), note("c", 9_005_425n, "change-planned", { parent: "a", exitRecipientHex: hex(to.toBytes()) })] };
  assert.equal(noteFileHolds(plan), "2 notes: 0.5 SOL locked for a payment in progress to 8UMx…zMh7, 0.009005425 SOL change waiting for its payment to land");
  const before = { ...base, notes: [note("a", 500_000_000n, "unspent")] };
  assert.match(noteFileSummary(plan, before), /it locks the 0\.5 SOL note for a payment; adds 0\.009005425 SOL change \(planned\)\. Keep this file/);
});
test("after the payout lands: one note ready, the spent one kept as a record", () => {
  const plan = { ...base, notes: [note("a", 500_000_000n, "change-planned"), note("c", 9_005_425n, "change-planned", { parent: "a" })] };
  const done = { ...base, notes: [note("a", 500_000_000n, "spent"), note("c", 9_005_425n, "unspent", { parent: "a" })] };
  assert.equal(noteFileSummary(done, plan), "This file holds 1 note: 0.009005425 SOL ready to spend, 1 note already spent (kept as a record). Compared with the file it replaces, it marks the 0.5 SOL note spent; makes the 0.009005425 SOL note ready to spend. Keep this file: an older one does not have these changes.");
  assert.equal(noteFileOpened(done), "Opened: 1 note: 0.009005425 SOL ready to spend, 1 note already spent (kept as a record). It matches the file just saved.");
});
test("a new deposit, an empty file, nothing changed", () => {
  const dep = { ...base, notes: [note("d", 500_000_000n, "deposit-planned")] };
  assert.match(noteFileSummary(dep, { ...base, notes: [] }), /0\.5 SOL in a deposit not yet confirmed.*adds a planned deposit of 0\.5 SOL/);
  assert.equal(noteFileSummary({ ...base, notes: [] }), "This file holds no notes yet.");
  assert.match(noteFileSummary(dep, dep), /Nothing changed from the file it replaces/);
});
test("a /pool note with no state: its amount, no claim that it is ready", () => {
  const f = { ...base, notes: [note("p", 250_000_000n)] };
  assert.equal(noteFileSummary(f, { ...base, notes: [] }), "This file holds 1 note: 0.25 SOL. Compared with the file it replaces, it adds a note of 0.25 SOL. Keep this file: an older one does not have these changes.");
});
