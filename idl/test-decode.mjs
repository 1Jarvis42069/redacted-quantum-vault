#!/usr/bin/env node
/**
 * Decodes real Redacted PQ Vault (V6) instruction bytes using idl/redacted-pq-vault.codama.json
 * and verifies every field + sRFC 39 clear-signing display output across all 27 active instructions,
 * on synthetic layout vectors and on real instruction bytes logged from the program's own tests (vectors-v6.json).
 *
 * Zero external dependencies — pure Node.js ESM.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const idlPath = path.join(__dirname, "redacted-pq-vault.codama.json");
const idl = JSON.parse(fs.readFileSync(idlPath, "utf8"));

assert.equal(idl.kind, "rootNode");
assert.equal(idl.standard, "codama");
assert.equal(idl.program.publicKey, "71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK");

// 1. Cross-check all active instruction tags against src/lib.rs
const libRs = fs.readFileSync(path.join(repoRoot, "src/lib.rs"), "utf8");
const rustTags = new Map();
for (const m of libRs.matchAll(/pub const ([A-Z0-9_]+): u8 = (\d+);/g)) {
  const [, name, num] = m;
  if (name === "CREATE_MULTISIG") continue; // retired (src/lib.rs:36,100)
  rustTags.set(Number(num), name);
}
assert.equal(rustTags.size, 29, `Expected 29 active tags in src/lib.rs, found ${rustTags.size}`);

const byTag = new Map();
for (const ix of idl.program.instructions) {
  assert.equal(ix.kind, "instructionNode");
  assert.equal(ix.discriminators.length, 1);
  assert.equal(ix.discriminators[0].kind, "fieldDiscriminatorNode");
  assert.equal(ix.discriminators[0].offset, 0);
  const discArg = ix.arguments[0];
  assert.equal(discArg.name, "discriminator");
  const tag = discArg.defaultValue.number;
  assert.ok(!byTag.has(tag), `Duplicate discriminator tag ${tag}`);
  byTag.set(tag, ix);

  // sRFC 39 checks
  assert.ok(ix.display && ix.display.kind === "instructionDisplayNode", `${ix.name}: missing instructionDisplayNode`);
  assert.ok(ix.display.intent && ix.display.intent.length > 0, `${ix.name}: empty intent`);
  assert.ok(ix.display.interpolatedIntent && ix.display.interpolatedIntent.length > 0, `${ix.name}: empty interpolatedIntent`);

  // sRFC 39 §Interpolation MUST NOT: account names and argument names must not collide
  const accNames = new Set(ix.accounts.map((a) => a.name));
  const argNames = new Set(ix.arguments.map((a) => a.name));
  for (const a of accNames) {
    assert.ok(!argNames.has(a), `${ix.name}: account/argument name collision '${a}' violates sRFC 39`);
  }
  // Every {placeholder} in interpolatedIntent must resolve to an account or argument
  for (const pm of ix.display.interpolatedIntent.matchAll(/\{([a-zA-Z0-9_]+)\}/g)) {
    const key = pm[1];
    assert.ok(accNames.has(key) || argNames.has(key), `${ix.name}: unresolved placeholder {${key}}`);
  }
}

for (const [tag, rustName] of rustTags) {
  assert.ok(byTag.has(tag), `Missing IDL instruction for src/lib.rs ix::${rustName} (${tag})`);
}
assert.equal(byTag.size, rustTags.size, "IDL instruction count must match src/lib.rs active tags");

// 2. Cross-check all 80 VaultError codes against src/error.rs
const errorRs = fs.readFileSync(path.join(repoRoot, "src/error.rs"), "utf8");
const rustErrors = [...errorRs.matchAll(/^\s*([A-Z][A-Za-z0-9]+)\s*=\s*(\d+),/gm)].map((m) => [m[1], Number(m[2])]);
assert.equal(idl.program.errors.length, rustErrors.length, "IDL error count must match src/error.rs");
for (const [name, code] of rustErrors) {
  const e = idl.program.errors.find((x) => x.code === code);
  assert.ok(e && e.message === name, `Error mismatch for ${name}=${code}`);
}

// 3. Generic Codama IDL binary decoder
const definedTypes = new Map(idl.program.definedTypes.map((t) => [t.name, t.type]));

function decodeType(typeNode, buf, off) {
  switch (typeNode.kind) {
    case "numberTypeNode": {
      const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      const le = typeNode.endian !== "be";
      switch (typeNode.format) {
        case "u8": return [dv.getUint8(off), off + 1];
        case "u16": return [dv.getUint16(off, le), off + 2];
        case "u32": return [dv.getUint32(off, le), off + 4];
        case "u64": return [dv.getBigUint64(off, le), off + 8];
        case "i64": return [dv.getBigInt64(off, le), off + 8];
        default: throw new Error(`Unsupported number format: ${typeNode.format}`);
      }
    }
    case "fixedSizeTypeNode": {
      assert.equal(typeNode.type.kind, "bytesTypeNode");
      const end = off + typeNode.size;
      assert.ok(end <= buf.length, `Buffer underflow: need ${end}, have ${buf.length}`);
      return [buf.subarray(off, end), end];
    }
    case "bytesTypeNode": {
      // Remainder bytes (hand-packed tail)
      return [buf.subarray(off), buf.length];
    }
    case "definedTypeLinkNode": {
      const def = definedTypes.get(typeNode.name);
      assert.ok(def, `Unknown defined type: ${typeNode.name}`);
      if (def.kind === "enumTypeNode") {
        const [disc, next] = decodeType(def.size, buf, off);
        const variant = def.variants[Number(disc)];
        assert.ok(variant, `Invalid enum discriminant ${disc} for ${typeNode.name}`);
        return [{ variant: variant.name, value: Number(disc), label: variant.formatter?.variantLabel ?? variant.name }, next];
      }
      throw new Error(`Unsupported defined type kind: ${def.kind}`);
    }
    default:
      throw new Error(`Unsupported Codama typeNode kind: ${typeNode.kind}`);
  }
}

function decodeInstruction(raw) {
  assert.ok(raw.length >= 1, "Empty instruction data");
  const tag = raw[0];
  const ix = byTag.get(tag);
  assert.ok(ix, `Unknown instruction tag ${tag}`);
  let off = 0;
  const fields = {};
  for (const arg of ix.arguments) {
    const [val, next] = decodeType(arg.type, raw, off);
    fields[arg.name] = val;
    off = next;
  }
  assert.equal(off, raw.length, `${ix.name}: unconsumed trailing bytes (${raw.length - off})`);
  return { ix, fields };
}

function renderClearSign(ix, accountsMap, fields) {
  return ix.display.interpolatedIntent.replace(/\{([a-zA-Z0-9_]+)\}/g, (_, key) => {
    if (key in accountsMap) return accountsMap[key];
    const arg = ix.arguments.find((a) => a.name === key);
    const val = fields[key];
    if (val && typeof val === "object" && "label" in val) return val.label;
    const fmt = arg?.display?.formatter;
    if (fmt?.kind === "dateTimeFormatterNode") {
      return new Date(Number(val) * 1000).toISOString().replace(".000Z", "Z");
    }
    if (fmt?.kind === "stringFormatterNode" && fmt.encoding === "hex" && val instanceof Uint8Array) {
      const end = fmt.slice?.end ?? val.length;
      return Buffer.from(val.subarray(0, end)).toString("hex");
    }
    if (fmt?.kind === "amountFormatterNode") {
      return `${val.toString()} (base units of ${accountsMap[fmt.token] ?? fmt.token})`;
    }
    return String(val);
  });
}

// Helpers matching src/tests.rs & src/tests_v5.rs wire builders
const u8 = (n) => Buffer.from([n]);
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const i64 = (n) => { const b = Buffer.alloc(8); b.writeBigInt64LE(BigInt(n)); return b; };
const cat = (...parts) => Buffer.concat(parts);

const sig2144 = Buffer.alloc(2144, 0xab);
const link32 = Buffer.alloc(32, 0xcd);
const id32 = Buffer.alloc(32, 0x11);
const salt32 = Buffer.alloc(32, 0x22);
const msg211 = Buffer.alloc(211, 0x33);
const msg245 = Buffer.alloc(245, 0x44);
const samplePayload = Buffer.from([5, 1, 2, 3, 4, 5, 6, 7, 8]);
const sampleFill = u64(7);
const sampleRouteV1 = cat(u8(1), u8(0), u8(2), u8(0), u8(1), u32(4), Buffer.from([1, 2, 3, 4]));
// The program rejects a v2 fill_len other than 0 (MalformedData). This sample still carries an 8-byte fill so the
// remainder decoder is checked against the old wire shape; acceptance is a program rule, not a Codama rule.
const sampleRouteV2 = cat(u16(8), u64(1234), sampleRouteV1);
const validUntil = 1796000000n;
const laneIdx = (1n << 63n) | 1n;

const demoAccounts = {
  config: "Cfg11...Vault",
  proposal: "Prop1...PDA",
  vault: "Vlt11...Safe",
  rentRecipient: "PropP...ayer",
  payer: "Payer...Key1",
  vaultOut: "OutAT...Dest",
  outMint: "USDCm...Mint",
  newConfig: "NewCf...Vault",
};

// 4. Synthetic layout vectors for ALL 29 active instructions (plus v1/v2 & 211/245 variants)
const cases = [
  // Legacy V4 (12)
  {
    name: "approve",
    bytes: cat(u8(5), u8(2), link32, sig2144),
    expect: { discriminator: 5, seat: 2, nextLink: link32, wotsSignature: sig2144 },
  },
  {
    name: "cancel",
    bytes: cat(u8(8), u64(42)),
    expect: { discriminator: 8, nonce: 42n },
  },
  {
    name: "proposeExec",
    bytes: cat(u8(11), u64(1), i64(validUntil), u32(samplePayload.length), u8(1), samplePayload),
    expect: { discriminator: 11, nonce: 1n, validUntil, payloadLen: samplePayload.length, flags: 1, inlinePayload: samplePayload },
  },
  {
    name: "appendChunk",
    bytes: cat(u8(12), u8(1), u32(64), Buffer.from([9, 8, 7])),
    expect: { discriminator: 12, flags: 1, offset: 64, chunk: Buffer.from([9, 8, 7]) },
  },
  {
    name: "finalize",
    bytes: u8(13),
    expect: { discriminator: 13 },
  },
  {
    name: "executeExec",
    bytes: cat(u8(14), u64(9), sampleFill),
    expect: { discriminator: 14, nonce: 9n, fillBytes: sampleFill },
  },
  {
    name: "proposeConfig",
    bytes: cat(u8(15), u64(2), i64(validUntil), u32(samplePayload.length), u8(1), samplePayload),
    expect: { discriminator: 15, nonce: 2n, validUntil, payloadLen: samplePayload.length, flags: 1, inlinePayload: samplePayload },
  },
  {
    name: "executeConfig",
    bytes: cat(u8(16), u64(2)),
    expect: { discriminator: 16, nonce: 2n },
  },
  {
    name: "proposeIntent",
    bytes: cat(u8(17), u64(3), i64(validUntil), u32(samplePayload.length), u8(1), samplePayload),
    expect: { discriminator: 17, nonce: 3n, validUntil, payloadLen: samplePayload.length, flags: 1, inlinePayload: samplePayload },
  },
  {
    name: "executeIntent (v1)",
    bytes: cat(u8(18), u64(3), u64(600), sampleRouteV1),
    expect: { discriminator: 18, nonce: 3n, execMinOut: 600n, routePayload: sampleRouteV1 },
  },
  {
    name: "executeIntent (v2)",
    bytes: cat(u8(18), u64(3), u64(600), sampleRouteV2),
    expect: { discriminator: 18, nonce: 3n, execMinOut: 600n, routePayload: sampleRouteV2 },
  },
  {
    name: "retire",
    bytes: cat(u8(19), u8(1), sig2144, msg211),
    expect: { discriminator: 19, seat: 1, wotsSignature: sig2144, signedMessage: msg211 },
  },
  {
    name: "proposeConfigAsMember",
    bytes: cat(u8(20), u8(0), link32, sig2144, u64(4), i64(validUntil), u32(samplePayload.length), u8(1), samplePayload),
    expect: { discriminator: 20, seat: 0, nextLink: link32, wotsSignature: sig2144, nonce: 4n, validUntil, payloadLen: samplePayload.length, flags: 1, inlinePayload: samplePayload },
  },
  // V5 / V6 (15)
  {
    name: "propose5 (KIND_EXEC)",
    bytes: cat(u8(21), u8(0), u64(1), i64(validUntil), u32(samplePayload.length), u8(1), samplePayload),
    expect: { discriminator: 21, proposalKind: { variant: "exec", value: 0, label: "Execute" }, proposalIndex: 1n, validUntil, payloadLen: samplePayload.length, flags: 1, inlinePayload: samplePayload },
  },
  {
    name: "propose5 (KIND_INTENT)",
    bytes: cat(u8(21), u8(2), u64(2), i64(validUntil), u32(samplePayload.length), u8(0), samplePayload.subarray(0, 4)),
    expect: { discriminator: 21, proposalKind: { variant: "intent", value: 2, label: "Swap" }, proposalIndex: 2n, validUntil, payloadLen: samplePayload.length, flags: 0, inlinePayload: samplePayload.subarray(0, 4) },
  },
  {
    name: "append5",
    bytes: cat(u8(22), u8(1), u32(4), samplePayload.subarray(4)),
    expect: { discriminator: 22, flags: 1, offset: 4, chunk: samplePayload.subarray(4) },
  },
  {
    name: "finalize5",
    bytes: u8(23),
    expect: { discriminator: 23 },
  },
  {
    name: "approve5",
    bytes: cat(u8(24), u8(0), link32, sig2144),
    expect: { discriminator: 24, seat: 0, nextLink: link32, wotsSignature: sig2144 },
  },
  {
    name: "veto5",
    bytes: cat(u8(25), u8(1), link32, sig2144),
    expect: { discriminator: 25, seat: 1, nextLink: link32, wotsSignature: sig2144 },
  },
  {
    name: "openConfig5",
    bytes: cat(u8(26), u8(0), link32, sig2144, i64(validUntil), u32(7)),
    expect: { discriminator: 26, seat: 0, nextLink: link32, wotsSignature: sig2144, validUntil, draftId: 7 },
  },
  {
    name: "executeExec5",
    bytes: cat(u8(27), u64(5), sampleFill),
    expect: { discriminator: 27, proposalIndex: 5n, fillBytes: sampleFill },
  },
  {
    name: "executeConfig5",
    bytes: cat(u8(28), u64(laneIdx)),
    expect: { discriminator: 28, laneIndex: laneIdx },
  },
  {
    name: "executeIntent5",
    bytes: cat(u8(29), u64(6), u64(600), sampleRouteV2),
    expect: { discriminator: 29, proposalIndex: 6n, execMinOut: 600n, routePayload: sampleRouteV2 },
  },
  {
    name: "cancel5",
    bytes: cat(u8(30), u64(6)),
    expect: { discriminator: 30, proposalIndex: 6n },
  },
  {
    name: "retire5 (v6 245B msg)",
    bytes: cat(u8(31), u8(3), sig2144, msg245),
    expect: { discriminator: 31, seat: 3, wotsSignature: sig2144, signedMessage: msg245 },
  },
  {
    name: "retire5 (legacy 211B msg)",
    bytes: cat(u8(31), u8(3), sig2144, msg211),
    expect: { discriminator: 31, seat: 3, wotsSignature: sig2144, signedMessage: msg211 },
  },
  {
    name: "advance5",
    bytes: u8(32),
    expect: { discriminator: 32 },
  },
  {
    name: "createMultisig5",
    bytes: cat(u8(33), id32, salt32, samplePayload),
    expect: { discriminator: 33, multisigId: id32, salt: salt32, initialPolicy: samplePayload },
  },
  {
    name: "draftWrite5",
    bytes: cat(u8(34), u32(7), u32(0), u32(samplePayload.length), samplePayload),
    expect: { discriminator: 34, draftId: 7, offset: 0, totalLen: samplePayload.length, chunk: samplePayload },
  },
  {
    name: "draftClose5",
    bytes: cat(u8(35), u32(7)),
    expect: { discriminator: 35, draftId: 7 },
  },
  // GOV-POINTER, DESIGN-HANDOVER-SIMPLE.md (2; 38-40 retired)
  { name: "initGovernance", bytes: u8(36), expect: { discriminator: 36 } },
  { name: "setGovernance", bytes: u8(37), expect: { discriminator: 37 } },
];

const seenTags = new Set();
for (const c of cases) {
  const { ix, fields } = decodeInstruction(c.bytes);
  seenTags.add(fields.discriminator);
  for (const [k, want] of Object.entries(c.expect)) {
    const got = fields[k];
    if (want instanceof Uint8Array) {
      assert.ok(got instanceof Uint8Array, `${c.name}.${k}: expected Uint8Array`);
      assert.equal(Buffer.compare(Buffer.from(got), Buffer.from(want)), 0, `${c.name}.${k}: bytes mismatch`);
    } else {
      assert.deepEqual(got, want, `${c.name}.${k}: value mismatch`);
    }
  }
  const rendered = renderClearSign(ix, demoAccounts, fields);
  assert.ok(!rendered.includes("{") && !rendered.includes("}"), `${c.name}: uninterpolated placeholder in '${rendered}'`);
  if (c.expectText) {
    assert.equal(rendered, c.expectText, `${c.name}: rendered text mismatch`);
  }
  console.log(`PASS [${String(fields.discriminator).padStart(2)}] ${c.name.padEnd(28)} -> "${rendered}"`);
}

assert.equal(seenTags.size, 29, `Expected all 29 instruction tags tested, got ${seenTags.size}`);
console.log(`\nSynthetic layout vectors: ${cases.length} covering ${seenTags.size}/29 instructions.\n`);

// Expected clear-signing sentences for the real vectors, with the real addresses the tests used (key = tag:test).
const EXPECTED_SENTENCES = [
  ["5:v4_vaults_have_no_guard", "Approve the open proposal on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m as seat 0. Its content is not shown here: check it in the app first. Once approved it runs after the vault's time lock."],
  ["8:a_listed_device_cancels_an_unapproved_proposal_only_once_it_is_two_minutes_old", "Cancel proposal #1 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m. Nothing in it will run. Its rent goes to Bswb3UyeD1pUTaGiE6WvqwFpJZsQSEY1xhJePCDTHdvp."],
  ["11:v4_vaults_have_no_guard", "Propose action #1 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m, open until 1970-02-11T13:46:40Z. Its steps are uploaded data, not shown here. After approval it waits the vault's time lock."],
  ["12:upload_in_chunks_then_finalize", "Upload part of proposal 5PTcjPeD1vs9PB7hiFUyXtNh6Ex3EWaqfg78CJMQsSP1 at byte 40 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m. Moves no funds. This data is not shown here: check the full proposal in the app."],
  ["13:v5_handlers_refuse_v4_accounts_and_back", "Freeze proposal 5PTcjPeD1vs9PB7hiFUyXtNh6Ex3EWaqfg78CJMQsSP1 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m so members can approve it. Moves no funds."],
  ["14:v4_vaults_have_no_guard", "Run approved proposal #1 from vault GpxqZcAXgjVfMGqYKryGC7tYU3DDqWghUGRChDqQB7p9. Its steps (payments, authority changes) are not shown here. Rent goes to Bswb3UyeD1pUTaGiE6WvqwFpJZsQSEY1xhJePCDTHdvp."],
  ["15:a_seat_runs_out_after_its_last_key_and_is_renewed_by_the_members", "Propose settings change #6 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m, open until 1970-02-11T13:46:40Z. Not shown here: it can replace members, thresholds and the time lock. After approval it waits the time lock."],
  ["16:a_member_open_replaces_an_unapproved_proposal_so_a_stolen_device_cannot_hold_the_slot", "Apply approved settings change #3 to vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m. It can replace members, thresholds and the time lock. The change is not shown here. Rent goes to 111S1d9dJA6NS2j95MQ7A2eDjAgdAKXDjvxQg5d8pa."],
  ["17:a_nonempty_v2_fill_is_malformed", "Propose swap #1 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m, open until 1970-02-11T13:46:40Z. The tokens and amounts are uploaded data, not shown here."],
  ["18:a_nonempty_v2_fill_is_malformed", "Execute approved swap #1 from vault GpxqZcAXgjVfMGqYKryGC7tYU3DDqWghUGRChDqQB7p9: receive at least 600 (base units of 1112bcHw8yt5Gf6V5DSN2hmF28y1GTNVcZhqdo6sMN4) into 2DgBRAfXgduwyarHecTbpvmahFxFpNuyKtcXWabL3q3P."],
  ["19:a_member_signature_under_the_open_number_that_is_not_its_approval_is_retired", "Retire the unused post-quantum key of seat 1 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m. Moves no funds."],
  ["20:a_member_open_replaces_an_unapproved_proposal_so_a_stolen_device_cannot_hold_the_slot", "As seat 1, open and approve settings change #3 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m, open until 1970-01-13T13:46:40Z. Not shown here: it can replace members, thresholds and the time lock."],
  ["21:a_guard_raise_ends_authority_moves_already_open", "Propose Execute #1 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m, open until 1970-01-13T15:46:40Z. Content is uploaded data, not shown here. If the vault's authority guard is on, a step that moves an authority waits the guard after approval. Handing a program's upgrade key to an outside wallet (loader tag 7) waits at least 24 h, guard on or off; moving it to another vault of this program (loader tag 4) waits this vault's own time lock and authority guard."],
  ["21:agent_approval_is_structurally_in_scope", "Propose Swap #3 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m, open until 1970-01-12T15:46:40Z. Content is uploaded data, not shown here. If the vault's authority guard is on, a step that moves an authority waits the guard after approval. Handing a program's upgrade key to an outside wallet (loader tag 7) waits at least 24 h, guard on or off; moving it to another vault of this program (loader tag 4) waits this vault's own time lock and authority guard."],
  ["22:append5_and_finalize5_upload_and_freeze", "Upload part of proposal 5PTcjPeD1vs9PB7hiFUyXtNh6Ex3EWaqfg78CJMQsSP1 at byte 20 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m. Moves no funds. This data is not shown here: check the full proposal in the app."],
  ["23:append5_and_finalize5_upload_and_freeze", "Freeze proposal 5PTcjPeD1vs9PB7hiFUyXtNh6Ex3EWaqfg78CJMQsSP1 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m so members can approve it. Moves no funds. With the authority guard on, a step that moves an authority (upgrade, token, stake or issuer authority) waits the guard after approval. Handing a program's upgrade key to an outside wallet (loader tag 7) waits at least 24 h, guard on or off; moving it to another vault of this program (loader tag 4) waits this vault's own time lock and authority guard."],
  ["24:a_guard_raise_ends_authority_moves_already_open", "Approve proposal 5PTcjPeD1vs9PB7hiFUyXtNh6Ex3EWaqfg78CJMQsSP1 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m as seat 0. Its content is not shown here: check it in the app first. Once approved it runs after its wait: the time lock, or the authority guard for authority moves and settings changes. Handing a program's upgrade key to an outside wallet waits at least 24 h; moving it to another vault of this program (loader tag 4) waits this vault's own time lock and authority guard."],
  ["25:a_veto_cancels_an_authority_move_during_the_guard_wait", "Veto proposal 5PTcjPeD1vs9PB7hiFUyXtNh6Ex3EWaqfg78CJMQsSP1 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m as seat 2. A veto counts only during the proposal's wait after approval, including an authority-guard wait and the 24 h wait of an upgrade key handover to an outside wallet."],
  ["26:a_guard_raise_ends_authority_moves_already_open", "As seat 0, open settings change from draft #3683390742 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m, open until 1970-01-19T13:46:40Z. Not shown here: it can replace members and thresholds, lower the time lock, or lower or turn off the authority guard. Lowering or turning off the guard still waits the current guard."],
  ["27:a_veto_cancels_an_authority_move_during_the_guard_wait", "Run approved proposal #1 from vault GpxqZcAXgjVfMGqYKryGC7tYU3DDqWghUGRChDqQB7p9. Its steps (payments, authority changes) are not shown here. If it hands a program's upgrade key to an outside wallet (loader tag 7), that wallet signs this too and so accepts the key; a move to another vault of this program (loader tag 4) needs no signature or acceptance from the receiving vault. Rent goes to Bswb3UyeD1pUTaGiE6WvqwFpJZsQSEY1xhJePCDTHdvp."],
  ["28:a_guard_raise_ends_authority_moves_already_open", "Apply approved settings change 9223372036854775809 to vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m. It can change members, thresholds, the time lock and the authority guard, including turning the guard off. It ends every other open proposal. Rent goes to Bswb3UyeD1pUTaGiE6WvqwFpJZsQSEY1xhJePCDTHdvp."],
  ["29:execute_intent5_agent_swap_charges_amount_in", "Execute approved swap #1 from vault GpxqZcAXgjVfMGqYKryGC7tYU3DDqWghUGRChDqQB7p9: receive at least 600 (base units of 11MPYNex8J6qHdMgz6debPQcQhJUxEbPsefDyfMSnK) into Evtgd9S2Byiip79GS6VG7yFS4VR7K2XWyBoWVdrdjmat."],
  ["30:human_target_can_veto_own_removal_and_replacement", "Cancel proposal #9223372036854775809 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m. Nothing in it will run. Its rent goes to Bswb3UyeD1pUTaGiE6WvqwFpJZsQSEY1xhJePCDTHdvp."],
  ["31:agent_target_veto_never_counts", "Retire the dead post-quantum key of seat 3 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m. Moves no funds."],
  ["31:legacy_pending_signature_retires_after_migration", "Retire the dead post-quantum key of seat 2 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m. Moves no funds."],
  ["32:vetoed_proposal_never_executes_and_head_skips_it", "Skip closed, vetoed, outdated or expired proposals at the head of vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m's queue. Moves no funds."],
  ["33:a_guard_raise_ends_authority_moves_already_open", "Create post-quantum vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m; Bswb3UyeD1pUTaGiE6WvqwFpJZsQSEY1xhJePCDTHdvp pays its rent. The members, thresholds, time lock and authority guard (on or off) are in the initial policy, not shown here."],
  ["33:a_veto_cancels_an_authority_move_during_the_guard_wait", "Create post-quantum vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m; Bswb3UyeD1pUTaGiE6WvqwFpJZsQSEY1xhJePCDTHdvp pays its rent. The members, thresholds, time lock and authority guard (on or off) are in the initial policy, not shown here."],
  ["34:a_guard_raise_ends_authority_moves_already_open", "Write 7-byte settings draft #3683390742 at byte 0 for vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m; Bswb3UyeD1pUTaGiE6WvqwFpJZsQSEY1xhJePCDTHdvp pays rent. Nothing changes until a member opens it and the vault approves it."],
  ["35:draft_write5_creates_writes_and_closes", "Close settings draft #7 on vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m. Its rent goes back to Bswb3UyeD1pUTaGiE6WvqwFpJZsQSEY1xhJePCDTHdvp."],
  ["36:gov_init_once_by_the_upgrade_authority_only", "Name vault 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m as the governance vault of this program, once. 111WRtzL16SDQNnFFxBJDWKZnYSrdmM9rjhXo9crV4 must be the program's upgrade authority and pays the pointer's rent. Moves no funds."],
  ["37:gov_set_governance_guard_unsigned_vault_and_lookalike_pointer", "Make the vault of 3Sh9fpAdJ8PkM2c4mvFmpvwsYUv33wjWE1aRshkR7n5m the governance vault: from then on only its proposals may upgrade the programs or move the vault program's key; the old vault 111MqiH3tDg8KtkQYkCteems4APA9GgUsEFQavs8Vb stops governing. Moves no funds and no keys."],
];

// 5. Real instruction bytes logged from the program's own tests (vectors-v6.json, ce03cfb, see its "source").
const real = JSON.parse(fs.readFileSync(path.join(__dirname, "vectors-v6.json"), "utf8"));
assert.equal(real.program, idl.program.publicKey);
const RETIRED = new Set([3, 4, 6, 7, 9, 10, 38, 39, 40, 200]);
const SENTENCES = new Map(EXPECTED_SENTENCES);
const realTags = new Set();
const writableNotes = new Set(), overAsked = new Set();
let realCount = 0;
for (const v of real.vectors) {
  const raw = Buffer.from(v.data, "hex");
  if (RETIRED.has(v.tag)) {
    assert.ok(!byTag.has(raw[0]), `retired tag ${v.tag} must have no descriptor`);
    assert.equal(v.accepted, false, `retired tag ${v.tag} was accepted by the program`);
    console.log(`REFUSED [${String(v.tag).padStart(3)}] retired tag, no descriptor (${v.test})`);
    continue;
  }
  const { ix, fields } = decodeInstruction(raw);
  // The fixed accounts, in IDL order, carry the signer/writable flags the program's tests used.
  assert.ok(v.accounts.length >= ix.accounts.length, `${ix.name}: test sent ${v.accounts.length} accounts, IDL names ${ix.accounts.length}`);
  const accountsMap = {};
  ix.accounts.forEach((a, i) => {
    const sent = v.accounts[i];
    accountsMap[a.name] = sent.pubkey;
    if (a.isSigner) assert.ok(sent.signer, `${ix.name}.${a.name}: IDL says signer, test did not sign`);
    // An accepted vector that sent a slot read-only proves the program does not need it writable: the IDL must not
    // ask for more (reviewer S4-03). A test that sent a read-only slot writable only over-asked; that is reported.
    if (!a.isWritable && sent.writable && v.accepted) overAsked.add(`${ix.name}.${a.name}`);
    if (a.isWritable && !sent.writable && v.accepted) writableNotes.add(`${ix.name}.${a.name}: IDL ${a.isWritable ? "writable" : "read-only"}, accepted test sent ${sent.writable ? "writable" : "read-only"}`);
  });
  const rendered = renderClearSign(ix, accountsMap, fields);
  const key = `${v.tag}:${v.test}`;
  assert.ok(SENTENCES.has(key), `no expected sentence for ${key}: got "${rendered}"`);
  assert.equal(rendered, SENTENCES.get(key), `${key}: rendered text mismatch`);
  if (v.accepted) realTags.add(v.tag);
  realCount++;
  console.log(`REAL [${String(v.tag).padStart(2)}] ${ix.name.padEnd(22)} ${v.accepted ? "accepted" : "refused "} (${v.test})\n      -> "${rendered}"`);
}
// Finalize (13, legacy v4) is only ever sent refused in the tests: v4 proposals finalize through appendChunk's flag.
// Step 37 is signed by a vault PDA, so it is accepted only as a call inside an executed proposal (tests_gov.rs);
// sent alone, as logged, it is refused.
for (const tag of byTag.keys()) {
  if (tag === 13 || tag === 37) continue;
  assert.ok(realTags.has(tag), `tag ${tag}: no accepted real vector`);
}

// V7 r5 (reviewer S4-03): an accepted vector's fixed accounts carry the IDL's writable flags exactly (the base vault of
// 14/18/27/29 is read-only: it names the vault; a step that moves its SOL marks it writable among the committed keys).
for (const n of overAsked) console.log(`NOTE a test sent read-only ${n} writable (accepted either way)`);
assert.equal(writableNotes.size, 0, `IDL writable flags differ from accepted vectors: ${[...writableNotes].join("; ")}`);
for (const tag of [14, 18, 27, 29]) {
  const v = byTag.get(tag).accounts.find((a) => a.name === "vault");
  assert.ok(v && !v.isWritable && !v.isSigner, `tag ${tag}: the base vault account is read-only, not a signer`);
}

// 6. D2 guard facts the sentences rely on, checked on the real bytes.
const policyMasks = real.vectors.filter((v) => v.tag === 33).map((v) => Buffer.from(v.data, "hex")[66]);
assert.ok(policyMasks.includes(0x7f) && policyMasks.includes(0xff), "createMultisig5 vectors must include a guard-off (0x7F) and a guard-on (0xFF) policy");
const say = (name) => byTag.get([...byTag.values()].find((i) => i.name === name).arguments[0].defaultValue.number).display.interpolatedIntent;
assert.match(say("openConfig5"), /lower or turn off the authority guard/);
assert.match(say("openConfig5"), /still waits the current guard/);
assert.match(say("executeConfig5"), /turning the guard off/);
assert.match(say("finalize5"), /waits the guard/);
assert.match(say("veto5"), /authority-guard wait/);
assert.match(say("approve5"), /not shown here/);
assert.match(say("createMultisig5"), /authority guard \(on or off\)/);
// Audit round 1, C1-06: Freeze 2 V1. Handing over a program's upgrade key (loader tag 7) waits at least 24 h with the
// guard on or off (state.rs AUTH_MIN_LOCK_SECS, propose5.rs), and its execute carries the new authority's signature.
assert.match(fs.readFileSync(path.join(repoRoot, "src/state.rs"), "utf8"), /AUTH_MIN_LOCK_SECS: u32 = 86_400;/, "the 24 h the sentences state");
for (const name of ["propose5", "finalize5", "approve5"]) assert.match(say(name), /upgrade key to an outside wallet (\(loader tag 7\) )?waits at least 24 h/, `${name} states the 24 h wait of an upgrade-key handover to a wallet`);
// V7 r5 (reviewer S4-01): a key move to another vault (loader tag 4) waits the vault's own lock and guard, no 24 h floor,
// and the receiving vault neither signs nor accepts; the tag 7 wording keeps the 24 h and the wallet's signature.
for (const name of ["propose5", "finalize5", "approve5"]) assert.match(say(name), /another vault of this program \(loader tag 4\) waits this vault's own time lock and authority guard/, `${name}: the tag 4 wait`);
assert.match(say("veto5"), /the 24 h wait of an upgrade key handover to an outside wallet/);
for (const name of ["propose5", "finalize5"]) assert.match(say(name), /guard on or off/, `${name}: the 24 h holds with the guard off`);
assert.match(say("executeExec5"), /outside wallet \(loader tag 7\), that wallet signs this too/);
assert.match(say("executeExec5"), /\(loader tag 4\) needs no signature or acceptance from the receiving vault/);
assert.doesNotMatch(say("executeExec5"), /the new authority signs this too, and signing accepts/, "no blanket acceptance claim");
assert.doesNotMatch(JSON.stringify(idl), /Handing over a program's upgrade key waits at least 24 h/, "no unqualified 24 h claim left");
// V7 r5 (reviewer S4-14): every instruction that may finalize (src split_gov: 11, 12, 13 and 21, 22, 23) names the
// optional read-only governance pointer as its last account.
const GOV_POINTER = "GFeU6gtsym7gXLSmAVqLCt44sNQN6pm9nacKuZ5kScQx";
const splitGov = ["src/instructions/propose.rs", "src/instructions/propose5.rs"].map((f) => (fs.readFileSync(path.join(repoRoot, f), "utf8").match(/= split_gov\(accounts\)/g) ?? []).length);
assert.deepEqual(splitGov, [3, 3], "propose.rs and propose5.rs each split the pointer in three instructions");
for (const tag of [11, 12, 13, 21, 22, 23]) {
  const r = byTag.get(tag).remainingAccounts ?? [];
  assert.ok(r.length === 1 && r[0].isOptional && !r[0].isWritable && !r[0].isSigner && r[0].docs.join(" ").includes(GOV_POINTER),
    `tag ${tag}: the optional read-only governance pointer tail`);
}
for (const v of real.vectors) {
  if (![11, 12, 13, 21, 22, 23].includes(v.tag) || v.accounts.length <= byTag.get(v.tag).accounts.length) continue;
  const last = v.accounts.at(-1);
  assert.ok(last.pubkey === GOV_POINTER && !last.writable && !last.signer, `tag ${v.tag} (${v.test}): an extra account is the read-only pointer`);
}
const docsOf = (name) => JSON.stringify([...byTag.values()].find((i) => i.name === name));
for (const name of ["propose5", "finalize5", "openConfig5"]) if (/validUntil must cover that wait plus 3600 s/.test(docsOf(name))) assert.match(docsOf(name), /at least 86400 s with the guard on or off/, `${name}: the validUntil note names the 24 h hatch floor`);
for (const legacy of ["proposeConfig", "executeConfig", "proposeConfigAsMember", "approve"]) {
  assert.doesNotMatch(say(legacy), /guard/, `${legacy} is layout 4, which has no guard`);
}

console.log(`\nALL CHECKS PASSED: ${cases.length} synthetic + ${realCount} real vectors; ${realTags.size}/29 instructions accepted on real bytes (finalize 13 and the in-proposal step 37 only refused when sent alone); ${idl.program.errors.length}/${rustErrors.length} errors.`);
