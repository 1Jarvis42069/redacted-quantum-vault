// Migration (1.16; program execute.rs migrate, payload.rs is_migration): the six-account legacy ExecuteConfig, the
// one-byte payload, and the layout 5 bytes the program writes from a v4 config.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey, SystemProgram } from "@solana/web3.js";
import * as sdk from "../src/index.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const config = pk(0x11), recipient = pk(0x22), payer = pk(0x44);
const metas = (ix: { keys: { pubkey: PublicKey; isSigner: boolean; isWritable: boolean }[] }) => ix.keys.map((k) => [k.pubkey.toBase58(), k.isSigner, k.isWritable]);

test("the payload is exactly 0x80; longer is malformed; anything else is another settings change", () => {
  assert.deepEqual([...sdk.MIGRATE_PAYLOAD], [0x80]);
  assert.equal(sdk.migrationPayload(Uint8Array.of(0x80)), "migration");
  assert.equal(sdk.migrationPayload(Uint8Array.of(0x80, 0)), "malformed");
  assert.equal(sdk.migrationPayload(Uint8Array.of(1, 2, 0, 0)), "other");
  assert.equal(sdk.migrationPayload(new Uint8Array(0)), "other");
});

test("the migration execute: legacy tag 16 ‖ nonce; config, proposal, buffer, recipient, payer (signer), System (PROGRESS 62)", () => {
  const ix = sdk.migrateExecuteIx({ config, nonce: 7n, recipient, payer });
  assert.equal(ix.programId.toBase58(), sdk.PROGRAM_ID.toBase58());
  assert.deepEqual([...ix.data], [16, 7, 0, 0, 0, 0, 0, 0, 0]);
  assert.deepEqual(metas(ix), [[config.toBase58(), false, true], [sdk.proposalPda(config, 7n).toBase58(), false, true], [sdk.bufferPda(config, 7n).toBase58(), false, true],
    [recipient.toBase58(), false, true], [payer.toBase58(), true, true], [SystemProgram.programId.toBase58(), false, false]]);
});

// A v4 config as the program lays it out (state.rs): 2 of 3, lock 1 h, two proposers, Rings-free allowlist of 2,
// last number 9 and #9 open (the migration proposal), settings epoch 4, and junk where v4 never writes (1036..1088).
const v4cfg = () => {
  const d = new Uint8Array(sdk.CONFIG4_SPACE), v = new DataView(d.buffer);
  d.fill(0x5c);
  d[0] = 1; d[1] = 4; d[2] = 254; d[3] = 253; d[4] = 2; d[5] = 3; d[6] = 0b111; d[7] = 0; d[8] = 2; d[9] = 2;
  v.setUint32(12, 3600, true); v.setBigUint64(16, 9n, true); v.setBigUint64(24, 9n, true); v.setUint32(1032, 4, true);
  return d;
};

test("migratedConfig5: what the program writes (1.16, PROGRESS 64), unchanged bytes 2..16 and 24..1032", () => {
  const before = v4cfg(), d = sdk.migratedConfig5(before, 1_700_000_000n), v = new DataView(d.buffer);
  assert.equal(d.length, 5120);
  assert.deepEqual(d.subarray(2, 16), before.subarray(2, 16));
  assert.deepEqual(d.subarray(24, 1032), before.subarray(24, 1032));
  assert.equal(d[1], 5);
  assert.equal(v.getBigUint64(16, true), 0n, "the open number: the migration proposal closes with it");
  assert.equal(v.getUint32(1032, true), 5, "settings epoch + 1");
  const c = sdk.decodeConfig5(d);
  assert.equal(c.head, 10n); assert.equal(c.headSince, 1_700_000_000n); assert.equal(c.lastLane, 0n); assert.equal(c.laneBits, 0);
  assert.equal(c.policy.vetoThreshold, 0); assert.equal(c.policy.humanFloor, 1); assert.equal(c.policy.agentMask, 0); assert.equal(c.policy.agentVetoMask, 0);
  assert.equal(c.policy.sharedSeatMask, 0); assert.equal(c.policy.extras.length, 0); assert.ok(c.policy.scopes.every((s) => s.kinds === 0 && s.assets.length === 0));
  assert.deepEqual(c.policy.proposers.map((p) => [p.memberDevice, p.limit]), [[true, 1], [true, 1]]);
  assert.equal(d[sdk.C5.PROPOSER_LIMIT + 2], 0, "unused entries limit 0");
  assert.equal(d[sdk.C5.MEMBER_DEVICE_MASK], 0b11);
  assert.deepEqual(c.digest, sdk.policyDigestOfConfig(d));
  // Every byte from 1036 on that the migration does not set is 0 (the v4 junk is gone, the new bytes are zero).
  const set = new Set([sdk.C5.HUMAN_FLOOR, sdk.C5.MEMBER_DEVICE_MASK, sdk.C5.PROPOSER_LIMIT, sdk.C5.PROPOSER_LIMIT + 1,
    ...Array.from({ length: 8 }, (_, i) => sdk.C5.NEXT_EXEC + i), ...Array.from({ length: 8 }, (_, i) => sdk.C5.HEAD_SINCE + i), ...Array.from({ length: 32 }, (_, i) => sdk.C5.POLICY_DIGEST + i)]);
  for (let i = 1036; i < 5120; i++) if (!set.has(i)) assert.equal(d[i], 0, `byte ${i}`);
});

test("migratedConfig5 refuses anything but a v4 config", () => {
  assert.throws(() => sdk.migratedConfig5(new Uint8Array(5120), 0n), /not a v4 config/);
  const x = v4cfg(); x[1] = 5;
  assert.throws(() => sdk.migratedConfig5(x, 0n), /not a v4 config/);
});

test("audit r1: migratedConfig5 sorts the allowlist like the program, and refuses a counter at its maximum", () => {
  const before = v4cfg();
  before.fill(0xb0, sdk.C5.ALLOWLIST, sdk.C5.ALLOWLIST + 32); before.fill(0x0a, sdk.C5.ALLOWLIST + 32, sdk.C5.ALLOWLIST + 64); // out of order
  const d = sdk.migratedConfig5(before, 1n);
  assert.deepEqual([d[sdk.C5.ALLOWLIST], d[sdk.C5.ALLOWLIST + 32]], [0x0a, 0xb0]);
  assert.deepEqual(sdk.decodeConfig5(d).digest, sdk.policyDigestOfConfig(d));
  const top = v4cfg(); new DataView(top.buffer).setUint32(1032, 0xffff_ffff, true);
  assert.throws(() => sdk.migratedConfig5(top, 1n), /at its maximum/);
  const last = v4cfg(); new DataView(last.buffer).setBigUint64(24, 0xffff_ffff_ffff_ffffn, true);
  assert.throws(() => sdk.migratedConfig5(last, 1n), /at its maximum/);
});
