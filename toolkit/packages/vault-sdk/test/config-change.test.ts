// ConfigChange v3 (ONE-PUSH-DESIGN-v4.md 1.15), the encoding CreateMultisig5 and the lane both carry. Expected bytes
// are written out by hand from the 1.15 table and the program's test encoder (tests_v5.rs `Pol::bytes`).
import { test } from "node:test";
import assert from "node:assert/strict";
import { decodeConfigChange, encodeConfigChange, encodeCreatePolicy, NATIVE_MINT, SYSTEM_PROGRAM, TOKEN_PROGRAM, type CreatePolicy } from "../src/index.ts";

const fill = (v: number, n = 32) => new Uint8Array(n).fill(v);
const u32 = (v: number) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); return [...b]; };
const u64 = (v: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, v, true); return [...b]; };

// The program's golden_policy (tests_v5.rs): 3 human seats, seat 1 shared, M 2, H 1, lock 3,600, V 0;
// [0xA1]*32 member device limit 1, [0xB2]*32 proposer-only limit 2; System and Token allowed.
const golden: CreatePolicy = {
  members: [0, 1, 2].map((seat) => ({ seat, link: fill(0x30 + seat), role: "human" as const, shared: seat === 1 })),
  threshold: 2, humanFloor: 1, openMode: false, timeLockSecs: 3600, vetoThreshold: 0, agentVetoMask: 0,
  proposers: [{ key: fill(0xa1), memberDevice: true, limit: 1 }, { key: fill(0xb2), memberDevice: false, limit: 2 }],
  allowlist: [TOKEN_PROGRAM, SYSTEM_PROGRAM], // any order in; strictly ascending out
};

test("create policy: all seven sections, 1.15 order, exact bytes", () => {
  const b = encodeCreatePolicy(golden);
  const want = [3, 0x7f,
    0, 0b111, ...fill(0x30), 2, 0, 0, ...fill(0x31), 2, 0, 1, ...fill(0x32), 2, 0, 0, // MEMBERS
    2, 1, 0, ...u32(3600), // RULES
    0, 0, // VETO
    2, ...fill(0xa1), 1, 1, ...fill(0xb2), 0, 2, // PROPOSERS
    2, ...SYSTEM_PROGRAM.toBytes(), ...TOKEN_PROGRAM.toBytes(), // ALLOWLIST ascending
    0, // EXTRAS count 0
    0, // ROLES: no staying seat at creation
  ];
  assert.deepEqual([...b], want);
});

test("an agent seat carries its SCOPE; assets ascending; window state never in the payload", () => {
  const usdc = fill(0xee);
  const b = encodeConfigChange({ members: { remove: 0, add: [{ seat: 3, link: fill(0x44), role: "agent", shared: false,
    scope: { kinds: 1, extrasMask: 0, periodSecs: 86_400, assets: [{ asset: usdc, maxPerProposal: 10n, budgetPerPeriod: 20n }, { asset: NATIVE_MINT, maxPerProposal: 1n, budgetPerPeriod: 2n }] } }] } });
  const want = [3, 0x01, 0, 0b1000, ...fill(0x44), 2, 1, 0,
    1, 2, 0, 0, ...u32(86_400), ...NATIVE_MINT.toBytes(), ...u64(1n), ...u64(2n), ...usdc, ...u64(10n), ...u64(20n)];
  assert.deepEqual([...b], want);
});

test("ROLES and RULES only, sections ascending", () => {
  const b = encodeConfigChange({ rules: { threshold: 2, humanFloor: 2, openMode: true, timeLockSecs: 7 }, roles: [{ seat: 1, role: "human", shared: true }] });
  assert.deepEqual([...b], [3, 0b100_0010, 2, 2, 1, ...u32(7), 0b10, 0, 1]);
});

test("refused before it costs anything", () => {
  assert.throws(() => encodeConfigChange({}), /no section/);
  assert.throws(() => encodeConfigChange({ members: { remove: 1, add: [] }, rules: { threshold: 1, humanFloor: 1, openMode: false, timeLockSecs: 0 } }), /membership-only/);
  assert.throws(() => encodeConfigChange({ roles: [{ seat: 0, role: "agent", shared: true, scope: { kinds: 1, extrasMask: 0, periodSecs: 3600, assets: [{ asset: fill(1), maxPerProposal: 1n, budgetPerPeriod: 1n }] } }] }), /shared/);
  assert.throws(() => encodeConfigChange({ extras: [fill(0, 96)] }), /extra/);
  assert.throws(() => encodeConfigChange({ proposers: Array.from({ length: 9 }, (_, i) => ({ key: fill(i + 1), memberDevice: false, limit: 0 })) }), /8 proposers/);
  assert.throws(() => encodeConfigChange({ allowlist: [SYSTEM_PROGRAM, SYSTEM_PROGRAM] }), /twice/);
  assert.throws(() => encodeConfigChange({ roles: [{ seat: 2, role: "agent", shared: false, scope: { kinds: 1, extrasMask: 0, periodSecs: 60, assets: [{ asset: fill(1), maxPerProposal: 1n, budgetPerPeriod: 1n }] } }] }), /3,600/);
  assert.throws(() => encodeConfigChange({ roles: [{ seat: 2, role: "agent", shared: false, scope: { kinds: 1, extrasMask: 0, periodSecs: 3600, assets: [{ asset: fill(1), maxPerProposal: 2n, budgetPerPeriod: 1n }] } }] }), /budget/);
});

// ---- decodeConfigChange: the reader a member's approval card uses ----
// Bytes as the program's own tests write them (tests_v5.rs): `rules(m, lock)`, the member recovery `rec`, and the
// ROLES change that makes seat 2 an agent; plus the golden create policy above. Each is a change the program takes.
const scopeBytes = (kinds: number, period: number, assets: [Uint8Array, bigint, bigint][]) => [kinds, assets.length, 0, 0, ...u32(period),
  ...assets.flatMap(([a, m, b]) => [...a, ...u64(m), ...u64(b)])];
const bin = (c: Parameters<typeof encodeConfigChange>[0]) => [...encodeConfigChange(c)];
const norm = (c: unknown): unknown => JSON.parse(JSON.stringify(c, (_, x) => (typeof x === "bigint" ? `${x}n` : x instanceof Uint8Array ? [...x] : x)));

test("decode: the program's own test changes read back field by field", () => {
  assert.deepEqual(norm(decodeConfigChange(Uint8Array.from([3, 0b10, 2, 1, 0, ...u32(3600)]))), norm({ rules: { threshold: 2, humanFloor: 1, openMode: false, timeLockSecs: 3600 } }));
  assert.deepEqual(norm(decodeConfigChange(Uint8Array.from([3, 0b1, 0b100, 0b100, ...fill(0x66), 2, 0, 0]))),
    norm({ members: { remove: 0b100, add: [{ seat: 2, link: fill(0x66), role: "human", shared: false }] } }));
  const mintA = fill(0x0a);
  const ch = decodeConfigChange(Uint8Array.from([3, 0b100_0000, 0b100, 1, 0, ...scopeBytes(1, 3600, [[mintA, 5n, 9n]])]));
  assert.deepEqual(norm(ch), norm({ roles: [{ seat: 2, role: "agent", shared: false, scope: { kinds: 1, extrasMask: 0, periodSecs: 3600, assets: [{ asset: mintA, maxPerProposal: 5n, budgetPerPeriod: 9n }] } }] }));
  const create = decodeConfigChange(encodeCreatePolicy(golden));
  assert.equal(create.members!.add.length, 3);
  assert.equal(create.members!.add[1]!.shared, true);
  assert.deepEqual(norm(create.proposers), norm(golden.proposers));
  assert.deepEqual(norm(create.allowlist), norm([SYSTEM_PROGRAM.toBytes(), TOKEN_PROGRAM.toBytes()])); // ascending, as on the wire
  assert.deepEqual(create.roles, []); assert.deepEqual(create.extras, []);
});

test("decode ∘ encode is the identity on every section, and encode ∘ decode on the bytes", () => {
  const usdc = fill(0xee);
  const changes: Parameters<typeof encodeConfigChange>[0][] = [
    { members: { remove: 0, add: golden.members }, rules: { threshold: 2, humanFloor: 1, openMode: true, timeLockSecs: 1 }, veto: { vetoThreshold: 2, agentVetoMask: 0b1000 }, proposers: golden.proposers, allowlist: [SYSTEM_PROGRAM.toBytes(), TOKEN_PROGRAM.toBytes()].sort((a, b) => Buffer.compare(a, b)), extras: [], roles: [] },
    { members: { remove: 0, add: [{ seat: 3, link: fill(0x44), role: "agent", shared: false, scope: { kinds: 3, extrasMask: 0, periodSecs: 86_400, assets: [{ asset: NATIVE_MINT.toBytes(), maxPerProposal: 1n, budgetPerPeriod: 2n }, { asset: usdc, maxPerProposal: 10n, budgetPerPeriod: 20n }].sort((a, b) => Buffer.compare(a.asset, b.asset)) } }] },
      roles: [{ seat: 0, role: "human", shared: true }, { seat: 5, role: "agent", shared: false, scope: { kinds: 2, extrasMask: 0, periodSecs: 7200, assets: [{ asset: usdc, maxPerProposal: 3n, budgetPerPeriod: 3n }] } }] },
    { members: { remove: 0b110, add: [{ seat: 1, link: fill(0x51), role: "human", shared: false }] } },
    { proposers: [] }, { allowlist: [] }, { veto: { vetoThreshold: 0, agentVetoMask: 0 } },
  ];
  for (const c of changes) {
    const b = encodeConfigChange(c);
    // the seat-0 and seat-5 ROLES entries come back in seat order with the seat named, as given
    assert.deepEqual(norm(decodeConfigChange(b)), norm(c));
    assert.deepEqual([...encodeConfigChange(decodeConfigChange(b))], [...b]);
  }
});

test("decode refuses what the program refuses, never guesses", () => {
  const ok = bin({ rules: { threshold: 2, humanFloor: 1, openMode: false, timeLockSecs: 0 } });
  assert.throws(() => decodeConfigChange(Uint8Array.from([2, ...ok.slice(1)])), /version 3/);
  assert.throws(() => decodeConfigChange(Uint8Array.from([3, 0x80])), /cut short/); // 0x80 is GUARD since V6 ce03cfb: 5 bytes must follow
  assert.throws(() => decodeConfigChange(Uint8Array.from([3, 0])), /no section/);
  assert.throws(() => decodeConfigChange(Uint8Array.from(ok.slice(0, -1))), /cut short/);
  assert.throws(() => decodeConfigChange(Uint8Array.from([...ok, 0])), /left over/);
  assert.throws(() => decodeConfigChange(Uint8Array.from([3, 0b10, 2, 1, 2, ...u32(0)])), /open mode/);
  assert.throws(() => decodeConfigChange(Uint8Array.from([3, 0b1, 0, 0b1, ...fill(0x66), 1, 0, 0])), /scheme/);
  assert.throws(() => decodeConfigChange(Uint8Array.from([3, 0b1, 0, 0b1, ...fill(0x66), 2, 1, 1])), /role/);
  assert.throws(() => decodeConfigChange(Uint8Array.from([3, 0b1000, 1, ...fill(1), 2, 0])), /proposer kind/);
  assert.throws(() => decodeConfigChange(Uint8Array.from([3, 0b10_0000, 1])), /extra/);
  assert.throws(() => decodeConfigChange(Uint8Array.from([3, 0b100_0000, 1, 1, 0, 1, 0, 0, 0, ...u32(3600)])), /1 to 4/);
});

test("decode: a change the devnet program executed (flows run 4, vault config Bg1gMF77…, lane 1, DraftWrite5 tx 2uGUrq1tHEMR…)", () => {
  const hex = "0301040440d4a0fd0bde4cf03c6234fd0ce68c5cefd5a987773bdaa6bd930f83857f991f020000";
  const b = Uint8Array.from(Buffer.from(hex, "hex")), ch = decodeConfigChange(b);
  assert.deepEqual(norm(ch), norm({ members: { remove: 0b100, add: [{ seat: 2, link: b.slice(4, 36), role: "human", shared: false }] } })); // seat 2's recovery
  assert.equal(Buffer.from(encodeConfigChange(ch)).toString("hex"), hex);
});

test("audit r2: a proposer limit outside 1..255 is never encoded (the program refuses 0 since validate5 r1)", () => {
  for (const limit of [0, 256, 1.5]) assert.throws(() => encodeConfigChange({ proposers: [{ key: fill(0xa1), memberDevice: true, limit }] }), /1 to 255/, String(limit));
  assert.deepEqual([...encodeConfigChange({ proposers: [{ key: fill(0xa1), memberDevice: false, limit: 255 }] }).slice(-2)], [0, 255]);
});

test("audit r3 (reviewer client M): a change whose proposer has limit 0 never decodes (the program refuses it)", () => {
  const ok = encodeConfigChange({ proposers: [{ key: fill(0xa1), memberDevice: false, limit: 1 }] });
  assert.equal(decodeConfigChange(ok).proposers![0]!.limit, 1);
  const zero = Uint8Array.from(ok); zero[zero.length - 1] = 0; // the entry's limit byte is the last one
  assert.throws(() => decodeConfigChange(zero), /the program refuses 0/);
});
