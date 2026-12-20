// V7 r2 reviewer L5: the op 55 account counts and the op 66 fee wallet rule in the error text match the program
// (lifecycle.rs append_pending: 7/8 self-paid, 9/10 relayed; fee_wallet_ok: on curve, System-owned, no data).
import { test } from "node:test";
import assert from "node:assert/strict";
import { errorFromCustom, errorFromProgram, poolErrorRegistry } from "../src/errors.ts";

test("V7 r2 L5: Custom 198 states the fee wallet rule; Custom 160 the op 55 account counts", () => {
  const fee = errorFromCustom(198).message, dep = errorFromCustom(160).message;
  for (const w of ["curve", "System", "no data"]) assert.ok(fee.includes(w), `198: ${w}`);
  assert.ok(!/named the program, the pool, Config/.test(fee), "the old block list is gone");
  assert.ok(dep.includes("7 self-paid") && dep.includes("9 relayed") && dep.includes("the Float"), dep);
});

test("reviewer S4-R6-1 / S4-R6-7: Custom 203 names reserved-zero rule and retired guards 16/34/35 use RETIRED_GUARD", () => {
  assert.match(errorFromCustom(203).message, /reserved bytes zero/);
  for (const g of [16, 32, 34, 35, 71, 77, 83]) {
    const e = errorFromCustom(100 + g);
    assert.equal(e.code, "RETIRED_GUARD", `guard ${g}`);
    assert.match(e.message, /never returns guard/);
  }
});

test("reviewer S4-F10: UnsupportedSysvar is decoded and poolErrorRegistry exposes key codes", () => {
  const sys = errorFromProgram("UnsupportedSysvar");
  assert.equal(sys.code, "UNSUPPORTED_SYSVAR");
  assert.equal(sys.message, "Rebuild the transaction with the instructions sysvar.");
  const reg = poolErrorRegistry();
  for (const code of [146, 153, 154, 166, 193, "UnsupportedSysvar"]) {
    assert.ok(reg.some((e) => e.code === code && e.message.length > 0), `registry missing ${code}`);
  }
});
