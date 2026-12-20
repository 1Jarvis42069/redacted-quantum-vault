// D2 guard (V6 ce03cfb): which proposals wait max(lock, guard) when the guard is on, and the validity clients name.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import * as sdk from "../src/index.ts";

const vault = new PublicKey(new Uint8Array(32).fill(0x22)), other = new PublicKey(new Uint8Array(32).fill(0x33));
const ix = (programId: PublicKey, data: number[], signer?: PublicKey) =>
  new TransactionInstruction({ programId, data: Buffer.from(data), keys: [{ pubkey: vault, isSigner: true, isWritable: true }, { pubkey: other, isSigner: false, isWritable: true },
    ...(signer ? [{ pubkey: signer, isSigner: true, isWritable: false }] : [])] });
const exec = (i: TransactionInstruction) => sdk.encodeExecPayload5(vault, [i]).payload;
const STAKE = new PublicKey("Stake11111111111111111111111111111111111111");

test("which steps wait 24 h: as propose5.rs moves_authority", () => {
  const moves = (i: TransactionInstruction) => sdk.waitsAuthorityLock(sdk.KIND_EXEC, exec(i), vault);
  assert.equal(moves(SystemProgram.transfer({ fromPubkey: vault, toPubkey: other, lamports: 5 })), false, "a plain SOL payment");
  assert.equal(moves(ix(sdk.TOKEN_PROGRAM, [3, 1, 0, 0, 0, 0, 0, 0, 0])), false, "a token transfer");
  assert.equal(moves(ix(sdk.TOKEN_PROGRAM, [6, 0])), true, "SetAuthority");
  assert.equal(moves(ix(sdk.TOKEN_2022_PROGRAM, [6, 0])), true, "Token-2022 SetAuthority");
  assert.equal(moves(ix(sdk.TOKEN_2022_PROGRAM, [25])), true, "a Token-2022 extension instruction");
  assert.equal(sdk.waitsAuthorityLock(sdk.KIND_EXEC, exec(ix(sdk.TOKEN_2022_PROGRAM, [25])), vault, sdk.PROGRAM_ID, false), false, "not when the vault exempts them (AUTH_T22_EXEMPT)");
  assert.equal(sdk.waitsAuthorityLock(sdk.KIND_EXEC, exec(ix(sdk.TOKEN_2022_PROGRAM, [6, 0])), vault, sdk.PROGRAM_ID, false), true, "SetAuthority counts even then");
  assert.equal(sdk.t22CountsOf({ authFlags: 0 }), true); assert.equal(sdk.t22CountsOf({ authFlags: sdk.AUTH_T22_EXEMPT }), false);
  assert.equal(moves(ix(sdk.TOKEN_2022_PROGRAM, [12])), false, "TransferChecked");
  for (const t of [1, 8, 10, 11]) assert.equal(moves(ix(STAKE, [t, 0, 0, 0])), true, `stake ${t}`);
  assert.equal(moves(ix(STAKE, [2, 0, 0, 0])), false, "stake DelegateStake");
  // A step the issuer PDA signs (the SDK encoder builds vault-signed steps only, so the flag is set in the bytes, as the program reads them).
  const issuer = sdk.issuerPda(vault), withIssuer = ix(sdk.TOKEN_PROGRAM, [7, 1, 0, 0, 0, 0, 0, 0, 0]);
  withIssuer.keys.push({ pubkey: issuer, isSigner: false, isWritable: false });
  const pl = exec(withIssuer), n = pl[1]!, at = [...Array(n).keys()].find((i) => new PublicKey(pl.slice(2 + 32 * i, 34 + 32 * i)).equals(issuer))!;
  assert.equal(sdk.waitsAuthorityLock(sdk.KIND_EXEC, pl, vault), false, "the issuer named but not signing");
  pl[2 + 32 * n + at]! |= 2;
  assert.equal(sdk.waitsAuthorityLock(sdk.KIND_EXEC, pl, vault), true, "a step the issuer signs");
  assert.equal(sdk.waitsAuthorityLock(sdk.KIND_CONFIG, new Uint8Array(9), vault), true, "every settings change");
  assert.equal(sdk.waitsAuthorityLock(sdk.KIND_CONFIG, sdk.MIGRATE_PAYLOAD, vault), true, "the v4 migration");
  assert.equal(sdk.waitsAuthorityLock(sdk.KIND_EXEC, Uint8Array.of(9, 9), vault), true, "a payload that does not decode: the longer validity");
  assert.equal(sdk.waitsAuthorityLock(sdk.KIND_INTENT, new Uint8Array(4), vault), false, "a swap intent keeps its window");
});

test("validity (C-03 + V1): effectiveLock > 0 adds 24 h approval day; 24 h lock payment, 24 h guard authority, and guard-0 tag-7 hatch all >= 48 h", () => {
  const now = 1_000_000;
  for (const [lock, guard] of [[0, 86_400], [600, 86_400], [86_400, 86_400], [3 * 86_400, 86_400], [14 * 86_400, 86_400], [600, 14 * 86_400]] as const) {
    const v = Number(sdk.proposalValidUntil(now, lock, true, guard));
    assert.equal(v, now + 86_400 + Math.max(lock, guard) + 3_600, `lock ${lock}, guard ${guard}`);
    assert.ok(v >= now + Math.max(lock, guard) + sdk.MIN_EXEC_WINDOW_SECS && v <= now + sdk.MAX_VALIDITY_SECS, "inside the program's bounds");
    const payV = Number(sdk.proposalValidUntil(now, lock, false, guard));
    const wantPay = lock > 0 ? Math.min(86_400 + lock + sdk.MIN_EXEC_WINDOW_SECS, sdk.MAX_VALIDITY_SECS) : 86_400;
    assert.equal(payV, now + wantPay, `C-03 payment lock=${lock}`);
    assert.equal(sdk.guardValidUntil(now, lock, false, guard), null);
  }
  // C-03 named assertions: 24 h-lock payment and 24 h-guard authority move both have validUntil - now >= 48 h
  assert.ok(Number(sdk.proposalValidUntil(now, 86_400, false, 0)) - now >= 48 * 3600, "24 h-lock payment >= 48 h");
  assert.ok(Number(sdk.proposalValidUntil(now, 0, true, 86_400)) - now >= 48 * 3600, "24 h-guard authority >= 48 h");
  // V1 tag-7 hatch on a guard-0, lock-0 v5 vault still gets 24 h wait -> >= 48 h validity
  assert.ok(Number(sdk.proposalValidUntil(now, 0, false, 0, true)) - now >= 48 * 3600, "V1 tag-7 hatch guard-0 >= 48 h");
  assert.equal(sdk.waitSummary(86_400), "24 h wait + 24 h to approve = 48 h");
  assert.equal(sdk.waitSummary(0, 86_400, true), "24 h wait + 24 h to approve = 48 h");
  assert.equal(sdk.waitSummary(0, 0, false, true), "24 h wait + 24 h to approve = 48 h");
  const hatch = sdk.hatchOutPayload5({ programData: sdk.programDataPda(other), vault, target: other });
  assert.equal(hatch.waitSecs, 86_400);
  assert.equal(hatch.waitSummary, "24 h wait + 24 h to approve = 48 h");
  assert.equal(sdk.hasTag7Hatch(hatch.payload), true);

  assert.equal(Number(sdk.proposalValidUntil(now, 40 * 86_400, true, 86_400)), now + sdk.MAX_VALIDITY_SECS, "never past the program's cap");
  // The longer of the two windows (owner 11-27): the guard's when it is longer, the normal one when that is.
  assert.equal(sdk.longer(BigInt(now + 9), BigInt(now + 5)), BigInt(now + 9), "guard longer: the guard's");
  assert.equal(sdk.longer(BigInt(now + 5), BigInt(now + 9)), BigInt(now + 9), "normal longer: the normal one");
  assert.equal(sdk.longer(null, BigInt(now + 9)), BigInt(now + 9), "no guard: the normal one");
  // An OpenConfig5 can land until its validity less max(lock, guard) and the window (lane5.rs).
  assert.equal(sdk.openingDeadline(BigInt(now + 200_000), 0, 86_400), BigInt(now + 200_000 - 86_400 - 3_600));
  assert.equal(sdk.openingDeadline(BigInt(now + 200_000), 100_000, 86_400), BigInt(now + 200_000 - 100_000 - 3_600));
});

test("the guard is the vault's own: 0 (off) when the config does not say, the rules before D2", () => {
  const now = 1_000_000;
  assert.equal(sdk.authMinWaitOf({}), 0, "no guard (a v4 vault, or a v5 vault created without one)");
  assert.equal(sdk.authMinWaitOf({ authMinWaitSecs: 3 * 86_400 }), 3 * 86_400);
  assert.equal(sdk.DEFAULT_AUTH_MIN_WAIT_SECS, 86_400, "our vaults: 24 h");
  assert.equal(sdk.proposalValidUntil(now, 600, true, 0), sdk.proposalValidUntil(now, 600, false, 0), "off: the ordinary window");
  assert.equal(sdk.guardValidUntil(now, 600, true, 0), null);
  assert.equal(sdk.openingDeadline(BigInt(now + 200_000), 600, 0), BigInt(now + 200_000 - 600 - 3_600));
  assert.equal(sdk.authLockSecs(5 * 86_400, 86_400), 5 * 86_400, "a lock above the guard is kept");
});

test("GUARD section: mask 0x80, u32 + flags u8, checked as validate5; create 0x7F off, 0xFF on", () => {
  const base = { members: [{ seat: 0, link: new Uint8Array(32).fill(1), role: "human" as const, shared: false }], threshold: 1, humanFloor: 1, openMode: false,
    timeLockSecs: 0, vetoThreshold: 0, agentVetoMask: 0, proposers: [{ key: new Uint8Array(32).fill(2), memberDevice: true, limit: 1 }], allowlist: [] };
  assert.equal(sdk.encodeCreatePolicy(base)[1], 0x7f);
  const on = sdk.encodeCreatePolicy({ ...base, guard: { secs: 86_400, flags: 0 } });
  assert.equal(on[1], 0xff);
  assert.deepEqual([...on.slice(-5)], [0x80, 0x51, 0x01, 0x00, 0x00], "u32 LE 86,400 then flags");
  assert.deepEqual(sdk.decodeConfigChange(on).guard, { secs: 86_400, flags: 0 });
  const raise = sdk.encodeConfigChange({ guard: { secs: 2 * 86_400, flags: sdk.AUTH_T22_EXEMPT } });
  assert.deepEqual([...raise], [3, 0x80, 0x00, 0xa3, 0x02, 0x00, 1]);
  assert.deepEqual(sdk.decodeConfigChange(raise).guard, { secs: 172_800, flags: 1 });
  assert.throws(() => sdk.encodeConfigChange({ guard: { secs: 14 * 86_400 + 1, flags: 0 } }), /14 days/);
  assert.throws(() => sdk.encodeConfigChange({ guard: { secs: 0, flags: 1 } }), /off/);
  assert.throws(() => sdk.encodeConfigChange({ guard: { secs: 60, flags: 2 } }), /only flag/);
  assert.throws(() => sdk.decodeConfigChange(Uint8Array.of(3, 0x80, 0, 0, 0, 0, 1)), /off/);
});
