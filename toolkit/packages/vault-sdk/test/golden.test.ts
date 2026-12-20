// Golden vectors copied byte for byte from the program (~/redacted-pq-vault-onepush, branch one-push):
//   src/tests_v5.rs GOLDEN_V6 (test-fixtures/golden/vote_message_v6.py) and GOLDEN_A / GOLDEN_B
//   (test-fixtures/golden/policy_digest.py). Change them only together with the program.
import { test } from "node:test";
import assert from "node:assert/strict";
import { voteMessage, policyDigest, policyDigestOfConfig, decodeConfig5, PROGRAM_ID, LANE_BIT, C5, CONFIG5_SPACE, SYSTEM_PROGRAM, TOKEN_PROGRAM, type PolicyFields, type ScopeRecord } from "../src/index.ts";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const fill = (v: number, n = 32) => new Uint8Array(n).fill(v);

const GOLDEN_V6 = "72656461637465642d70712d7661756c743a766f74653a763601594b170036b5e9b05b94dfc6a0e1c00b3f9c6660c240cd6b3f564a699e7815e21111111111111111111111111111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222200040302013333333333333333333333333333333333333333333333333333333333333333050000000000008000444444444444444444444444444444444444444444444444444444444444444400f1536500000000060d0c0b0a5555555555555555555555555555555555555555555555555555555555555555";
const GOLDEN_A = "bded0d93ab472bec8ecc6930b3239a76b6e40036a40631fa50c28583f47ae0ff";
const GOLDEN_B = "509e1101ff9c64ad095d766a792256d999326d23499b31043b39bd8397173aed";

test("v6 vote message: the program's golden vector (APPROVE of lane index 5)", () => {
  const m = voteMessage({ action: 1, program: PROGRAM_ID, config: fill(0x11), vault: fill(0x22), cluster: 0, epoch: 0x0102_0304,
    digest: fill(0x33), idx: LANE_BIT | 5n, kind: 0, payloadHash: fill(0x44), validUntil: 1_700_000_000n, seat: 6, seatEpoch: 0x0a0b_0c0d, next: fill(0x55) });
  assert.equal(m.length, 245);
  assert.equal(hex(m), GOLDEN_V6);
});

test("policy digest, vector A: from field values (the program's create test vault)", () => {
  const none: ScopeRecord = { kinds: 0, extrasMask: 0, periodSecs: 0, assets: [] };
  const f: PolicyFields = {
    threshold: 2, occupied: 0b111, flags: 0, timeLockSecs: 3600, schemes: [2, 2, 2, 0, 0, 0, 0, 0],
    proposers: [{ key: fill(0xa1), memberDevice: true, limit: 1 }, { key: fill(0xb2), memberDevice: false, limit: 2 }],
    allowlist: [SYSTEM_PROGRAM.toBytes(), TOKEN_PROGRAM.toBytes()],
    vetoThreshold: 0, humanFloor: 1, agentMask: 0, agentVetoMask: 0, sharedSeatMask: 0b010, extras: [], scopes: Array(8).fill(none),
  };
  assert.equal(hex(policyDigest(f)), GOLDEN_A);
});

test("policy digest, vector B: from config bytes at their 1.3 / 1.4 offsets, every input non-zero", () => {
  const c = new Uint8Array(CONFIG5_SPACE), dv = new DataView(c.buffer);
  c[0] = 1; c[1] = 5;
  c[C5.THRESHOLD] = 3; c[C5.MEMBER_MASK] = 0b0010_1111; c[C5.FLAGS] = 1;
  dv.setUint32(C5.TIME_LOCK, 0x0102_0304, true);
  c.set([2, 2, 2, 2, 0, 2, 0, 0], C5.SCHEME);
  c[C5.PROPOSER_COUNT] = 8;
  for (let j = 0; j < 8; j++) { c.set(fill(0x10 + j), j < 4 ? C5.PROPOSERS + 32 * j : C5.PROPOSERS_HI + 32 * (j - 4)); c[C5.PROPOSER_LIMIT + j] = j + 1; }
  c[C5.MEMBER_DEVICE_MASK] = 0xa5;
  c[C5.ALLOWLIST_COUNT] = 16;
  for (let i = 0; i < 16; i++) c.set(fill(0x40 + i), C5.ALLOWLIST + 32 * i);
  c[C5.VETO_THRESHOLD] = 2; c[C5.HUMAN_FLOOR] = 2; c[C5.AGENT_MASK] = 0x05; c[C5.AGENT_VETO_MASK] = 0x01; c[C5.SHARED_SEAT_MASK] = 0x02;
  c[C5.EXTRA_COUNT] = 3;
  for (let i = 0; i < 3; i++) for (let k = 0; k < 96; k++) c[C5.EXTRAS + 96 * i + k] = (96 * i + k) % 251;
  for (let s = 0; s < 8; s++) {
    const r = C5.AGENT_SCOPE + 240 * s, n = (s % 4) + 1;
    c[r] = s + 1; c[r + 1] = n; dv.setUint16(r + 2, 0x0100 + s, true); dv.setUint32(r + 4, 3600 + s, true);
    for (let a = 0; a < n; a++) {
      const o = r + 16 + 56 * a;
      c.set(fill(0x80 + 4 * s + a), o);
      dv.setBigUint64(o + 32, BigInt(1000 * s + a + 1), true);
      dv.setBigUint64(o + 40, BigInt(2000 * s + a + 1), true);
    }
  }
  assert.equal(hex(policyDigestOfConfig(c)), GOLDEN_B);
  // What 1.5 leaves out changes nothing: links, seat epochs, counters, lane bits, head, last, window state.
  const x = c.slice();
  x.set(fill(0x99), C5.LEAVES); dv.setUint32(C5.SLOT_EPOCH, 7, true);
  const xv = new DataView(x.buffer);
  xv.setBigUint64(C5.LAST_NONCE, 9n, true); xv.setBigUint64(C5.NEXT_EXEC, 4n, true); xv.setBigUint64(C5.LAST_LANE, 3n, true);
  x[C5.LANE_BITS] = 0xff; xv.setUint32(C5.PROPOSER_OPEN, 5, true); xv.setBigUint64(C5.AGENT_SCOPE + 8, 77n, true); xv.setBigUint64(C5.AGENT_SCOPE + 16 + 48, 66n, true);
  assert.equal(hex(policyDigestOfConfig(x)), GOLDEN_B);
  // And the decoder reads the same policy.
  assert.equal(hex(policyDigest(decodeConfig5(c).policy)), GOLDEN_B);
});

// Vector C (new with ce03cfb; the program has no guard-on golden yet): vector A's policy with a 24 h guard, flags 0,
// computed from the bytes policy_digest.py hashes for A plus the 5 guard bytes (scratch goldc.py), not from this SDK.
// The digest takes the 5 guard bytes after the 79 slices only when the guard is on (v5.rs policy_digest).
const GOLDEN_C = "caf4c4d7caf623e7c315df3c1bb49d81713966622e1ab423ae4566403abb08c7";
test("policy digest, vector C: the guard is in the digest only when on", () => {
  const none: ScopeRecord = { kinds: 0, extrasMask: 0, periodSecs: 0, assets: [] };
  const f: PolicyFields = {
    threshold: 2, occupied: 0b111, flags: 0, timeLockSecs: 3600, schemes: [2, 2, 2, 0, 0, 0, 0, 0],
    proposers: [{ key: fill(0xa1), memberDevice: true, limit: 1 }, { key: fill(0xb2), memberDevice: false, limit: 2 }],
    allowlist: [SYSTEM_PROGRAM.toBytes(), TOKEN_PROGRAM.toBytes()],
    vetoThreshold: 0, humanFloor: 1, agentMask: 0, agentVetoMask: 0, sharedSeatMask: 0b010, extras: [], scopes: Array(8).fill(none),
  };
  assert.equal(hex(policyDigest({ ...f, guard: { secs: 0, flags: 0 } })), GOLDEN_A, "guard off: vector A unchanged");
  assert.equal(hex(policyDigest({ ...f, guard: { secs: 86_400, flags: 0 } })), GOLDEN_C);
  assert.notEqual(hex(policyDigest({ ...f, guard: { secs: 86_400, flags: 1 } })), GOLDEN_C, "the flag byte counts");
  const c = new Uint8Array(CONFIG5_SPACE); c[0] = 1; c[1] = 5;
  new DataView(c.buffer).setUint32(C5.AUTH_MIN, 86_400, true);
  assert.equal(decodeConfig5(c).authMinWaitSecs, 86_400);
  assert.deepEqual(decodeConfig5(c).policy.guard, { secs: 86_400, flags: 0 });
});

test("kb takes a PublicKey from another copy of @solana/web3.js", async () => {
  const { kb } = await import("../src/bytes.ts");
  const bytes = new Uint8Array(32).fill(7);
  const foreign = { toBytes: () => bytes }; // what instanceof misses: same shape, another class
  assert.deepEqual(kb(foreign as never), bytes);
  assert.throws(() => kb(new Uint8Array(31)));
});
