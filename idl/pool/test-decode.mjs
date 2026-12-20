#!/usr/bin/env node
/**
 * Decodes privacy pool instructions with redacted-pq-pool.codama.json and checks the sRFC 39 sentences.
 *   1. sRFC 39 structure: one display node per instruction, no account/argument name collision, every placeholder resolves.
 *   2. Source cross-check (when ../../../pool or ../../../integrate/pool exists): the dispatched op set, each op's data length and account
 *      count, and every named guard, read from the recorded commit with `git show`. A moved HEAD or a dirty tree is
 *      reported, not failed.
 *   3. Vectors: every instruction encoded as pool/harness/src/lifecycle.rs builds it, with the proof fields (input digest,
 *      nullifier hash, root, recipient, amount) taken from the real proof bundle out/t192-exit/cached/setup-input.bin.
 * Zero dependencies.
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const idl = JSON.parse(fs.readFileSync(path.join(here, "redacted-pq-pool.codama.json"), "utf8"));
// V7 pool v7r4-simple (op 67 per DESIGN-HANDOVER-SIMPLE.md; v7-unified/pool, next to this repo).
const SOURCE_COMMIT = "66e718807fcf5faf86b6db083330f6ee04c98cb9";
const POOL_REPO = ["../../../pool", "../../../integrate/pool"].map((r) => path.resolve(here, r)).find((r) => fs.existsSync(path.join(r, ".git"))) ?? path.resolve(here, "../../../pool");
const IX_SYSVAR = "Sysvar1nstructions1111111111111111111111111";
assert.equal(idl.kind, "rootNode");
assert.equal(idl.standard, "codama");
assert.ok(idl.program.docs.some((d) => d.includes(SOURCE_COMMIT)), "IDL must name the source commit");

// ---------- base58 ----------
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function b58(bytes) {
  let n = BigInt("0x" + (Buffer.from(bytes).toString("hex") || "0"));
  let s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const b of bytes) { if (b !== 0) break; s = "1" + s; }
  return s;
}
assert.equal(b58(Buffer.alloc(32, 0x9e)), idl.program.publicKey, "publicKey must be POOL_PROGRAM_ID [0x9e; 32] until a deploy ID is chosen");

// ---------- 1. sRFC 39 structure ----------
// Op 43 has two nodes, told apart by data size (36 B roles 0, 1, 2, 5; 145 B role 3). Op 55 has two nodes with the
// same data, told apart by account count (self-paid 7-8, relayed 9-10). Every other op has one.
const byTag = new Map();
const sizeOf = (ix) => ix.discriminators.find((d) => d.kind === "sizeDiscriminatorNode")?.size ?? null;
const accRange = (ix) => [ix.accounts.filter((a) => !a.isOptional).length, ix.accounts.length];
const disjoint = (x, y) => { const [a, b] = [accRange(x), accRange(y)]; return a[1] < b[0] || b[1] < a[0]; };
for (const ix of idl.program.instructions) {
  assert.equal(ix.discriminators[0].kind, "fieldDiscriminatorNode");
  const tag = ix.arguments[0].defaultValue.number;
  const list = byTag.get(tag) ?? [];
  for (const other of list) {
    const bySize = sizeOf(ix) !== null && sizeOf(other) !== null && sizeOf(ix) !== sizeOf(other);
    assert.ok(bySize || (sizeOf(ix) === null && sizeOf(other) === null && disjoint(ix, other)), `duplicate op ${tag} without distinct size discriminators or disjoint account counts`);
  }
  list.push(ix);
  byTag.set(tag, list);
  let seenOptional = false;
  for (const a of ix.accounts) {
    if (a.isOptional) { seenOptional = true; assert.equal(ix.optionalAccountStrategy, "omitted", `${ix.name}: optional accounts must be omitted, never replaced`); }
    // The one exception: op 41's optional fee wallet sits before the required trailing instructions sysvar
    // (process: base = len - trailing sysvar). One optional slot, so the account count still places it.
    else assert.ok(!seenOptional || (a.name === "instructionsSysvar" && ix.accounts.filter((x) => x.isOptional).length === 1), `${ix.name}: a required account follows an optional one`);
    if (a.name === "instructionsSysvar") assert.equal(a.defaultValue?.publicKey, IX_SYSVAR);
  }
  assert.equal(ix.display?.kind, "instructionDisplayNode", `${ix.name}: no display node`);
  assert.ok(ix.display.intent && ix.display.interpolatedIntent, `${ix.name}: empty intent`);
  const accs = new Set(ix.accounts.map((a) => a.name));
  const args = new Set(ix.arguments.map((a) => a.name));
  for (const a of accs) assert.ok(!args.has(a), `${ix.name}: '${a}' is both an account and an argument (sRFC 39 MUST NOT)`);
  for (const m of ix.display.interpolatedIntent.matchAll(/\{([a-zA-Z0-9_]+)\}/g)) {
    assert.ok(accs.has(m[1]) || args.has(m[1]), `${ix.name}: unresolved {${m[1]}}`);
  }
}
const PRODUCTION_OPS = [23, 24, 25, 30, 31, 32, 33, 34, 35, 36, 37, 39, 40, 41, 42, 43, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 60, 61, 62, 63, 65, 66, 67];
assert.deepEqual([...byTag.keys()].sort((a, b) => a - b), PRODUCTION_OPS, "IDL ops must be the production op set");

// Per IDL node: data length (null = variable), required accounts, all accounts (lifecycle.rs / lib.rs at SOURCE_COMMIT).
// Counted session ops list the instructions sysvar last (harness attach_sysvar); account_len(a, n) accepts n or n + 1.
// Op 41: 14 + the optional fee wallet + the sysvar. Op 55 nodes are keyed by name (same data).
const SHAPE = {
  23: [null, 4, 4], 24: [null, 4, 4], 25: [null, 4, 4],
  39: [65, 15, 15], 40: [65, 15, 15], 41: [65, 15, 16], 42: [65, 15, 15], 45: [65, 15, 15],
  "43/36": [36, 7, 7], "43/145": [145, 10, 10], 46: [null, 5, 5],
  47: [49, 5, 5], 48: [9, 3, 3], 49: [10, 2, 2], 50: [10, 2, 2], 51: [10, 4, 4], 52: [6, 2, 2], 53: [81, 7, 8], 54: [9, 5, 5],
  appendDeposit: [1, 7, 8], appendRelayedDeposit: [1, 9, 10], 56: [1, 4, 6], 57: [1, 2, 2], 58: [1, 2, 2],
  60: [10, 2, 2], 61: [2, 4, 4], 62: [2, 5, 5], 63: [4, 2, 2], 65: [1, 5, 5], 66: [33, 2, 3], 67: [33, 3, 3],
};
for (let op = 30; op <= 37; op++) SHAPE[op] = [33, 6, 6];
const shapeKey = (ix) => { const t = ix.arguments[0].defaultValue.number; return ix.name in SHAPE ? ix.name : sizeOf(ix) === null ? String(t) : `${t}/${sizeOf(ix)}`; };
for (const ix of idl.program.instructions) {
  const want = SHAPE[shapeKey(ix)];
  assert.ok(want, `${ix.name}: no SHAPE entry ${shapeKey(ix)}`);
  const req = ix.accounts.filter((a) => !a.isOptional).length;
  assert.deepEqual([req, ix.accounts.length], want.slice(1), `${ix.name}: IDL names ${req}/${ix.accounts.length} accounts, program needs ${want[1]}/${want[2]}`);
  if (sizeOf(ix) !== null) assert.equal(sizeOf(ix), want[0]);
}

// ---------- 2. source cross-check ----------
let sourceChecked = false;
if (fs.existsSync(path.join(POOL_REPO, ".git"))) {
  const show = (f) => execFileSync("git", ["-C", POOL_REPO, "show", `${SOURCE_COMMIT}:pool/program/src/${f}`], { encoding: "utf8" });
  const lib = show("lib.rs");
  const lc = show("lifecycle.rs");
  assert.ok(lib.includes("fn lifecycle_op(op:u8)->bool {matches!(op,39..=43|45..=58|60..=63|65..=67)}"), "lib.rs lifecycle dispatch changed");
  assert.ok(lib.includes("Some(30..=37)"), "lib.rs setup dispatch changed");
  assert.ok(lib.includes("if matches!(data.first(), Some(23)) { return query_full(_pid, accounts, data); }"), "lib.rs op 23 dispatch changed");
  assert.ok(lib.includes("if matches!(data.first(), Some(24 | 25)) { return query_cap(_pid, accounts, data); }"), "lib.rs ops 24, 25 dispatch changed");
  assert.ok(!/Some\(20 \| 21 \| 22\)|Some\(22\)/.test(lib), "op 22 is retired");
  assert.equal((lib.match(/lifecycle::note_tx\(pid,session,accounts\)\?;/g) ?? []).length, 3, "ops 23, 24/25 and 30-37 count transactions (need the sysvar)");
  for (const c of [20, 23, 24, 25, 30]) assert.ok(lib.includes(`Custom(${c})`) || (c >= 24 && lib.includes("Custom(op as u32)")), `lib.rs Custom(${c})`);
  const lcDispatch = [...lc.matchAll(/Some\(&(\d+)\) => return /g)].map((m) => Number(m[1]));
  assert.deepEqual(lcDispatch, [43, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 60, 61, 62, 63, 65, 66, 67], "lifecycle.rs process dispatch changed");
  const fnOp = { init_config_and_float: 47, top_up_float: 48, set_float_target: 49, update_value_cap: 50, withdraw_float: 51, set_contribution: 60, set_security_suite: 52, init_pool_and_tree: 54, set_session_deadline: 63, set_paused: 57, open_next_tree: 65, hand_over_governance: 67 };
  let plain = 0;
  for (const m of lc.matchAll(/fn ([a-z_]+)\(pid:&Address,a:&\[AccountView\],data:&\[u8\][^)]*\)->ProgramResult \{\n\s*check\(G_[A-Z_]+,data\.len\(\)==(\d+) && a\.len\(\)==(\d+)\)/g)) {
    const op = fnOp[m[1]];
    assert.ok(op, `unmapped handler ${m[1]}`);
    assert.deepEqual([Number(m[2]), Number(m[3]), Number(m[3])], SHAPE[op], `${m[1]} (op ${op}) shape`);
    if (op === 57) assert.deepEqual(SHAPE[58], SHAPE[57], "op 58 shares set_paused");
    plain++;
  }
  assert.equal(plain, Object.keys(fnOp).length, "every fixed-shape handler was found");
  const exact = [
    ["fn account_len(a:&[AccountView],n:usize)->bool {a.len()==n || (a.len()==n+1 && trailing_ix_sysvar(a))}", "account_len"],
    ["let base=a.len()-trailing_ix_sysvar(a) as usize;", "session ops: base count"],
    ["let fee_acc=if base==15 && data.first()==Some(&41) {Some(&a[14])} else {None};", "op 41 fee wallet a[14]"],
    ["check(1,data.len()==65 && (base==14 || fee_acc.is_some()))?;", "session ops 39-42, 45"],
    ["let pin_only=data[0]==40 || data[0]==41;", "ops 40, 41 pin only session and stake"],
    ["let tree_id=check_tree(pid,&a[12],data[0]==41)?;", "a[12] writable on op 41 only"],
    ["check(G_NOT_ACTIVE_TREE,data[0]==40 || rd_u32(&pool_data,POOL_ACTIVE_OFF)==tree_id)?;", "op 41 a[12] is the active tree"],
    ["if data[0]==39 || data[0]==40 || data[0]==41 {note_tx(pid,&a[5],a)?;}", "ops 39-41 counted"],
    ["const SESSION_IX_BYTES:usize=145;", "op 43 role 3 length"],
    ["check(26,data.len()==SESSION_IX_BYTES && account_len(a,9))?;", "op 43 role 3 shape"],
    ["check(G_BIRTH_NULLIFIER,a[8].address()==&key)?;", "op 43 role 3 nullifier account (G17)"],
    ["check(26,data.len()==36 && account_len(a,6))?;", "op 43 other roles shape"],
    ["check(37,data.len()>38 && account_len(a,4))?;", "op 46 shape"],
    ["check(G_BAD_DEPOSIT,data.len()==81 && (a.len()==7 || a.len()==8))?;", "op 53 shape"],
    ["let self_paid=a.len()==7 || a.len()==8;", "op 55 self-paid 7/8"],
    ["let trailing_tree=a.len()==8 || a.len()==10;", "op 55 trailing tree"],
    ["check(G_BAD_DEPOSIT,data.len()==1 && (7..=10).contains(&a.len()))?;", "op 55 shape"],
    ["let si=if self_paid {4} else {5};", "op 55 fee sink index"],
    ["check(G_BAD_DEPOSIT,data.len()==1 && (4..=6).contains(&a.len()))?;", "op 56 shape"],
    ["let base=a.len()-(active!=0) as usize;", "op 56 trailing tree"],
    ["check(G_BAD_GOV_DATA,data.len()==33)?;", "op 66 data"],
    ["check(G_BAD_GOV_DATA,a.len()==(if zero32(dest) {2} else {3}))?;", "op 66 accounts"],
    ["Some(&57) => return set_paused(pid,a,data,true),", "op 57 pause"],
    ["Some(&58) => return set_paused(pid,a,data,false),", "op 58 unpause"],
    ["const PAUSED_OFF:usize=CONFIG_RESERVED_OFF;", "paused byte"],
    ["const CONFIG_RESERVED_OFF:usize=180;", "paused offset"],
    ["check(27,role<6 && role!=4)?;", "op 43 role 4 retired"],
    ["check(G_BAD_GOV_DATA,data.len()==2 && a.len()==(if kind==62 {5} else {4}) && (kind==61 || kind==62))?;", "ops 61, 62 shape"],
    ["pub const POOL_BYTES:usize=104;", "pool size"],
    ["pub const PENDING_BYTES:usize=136;", "pending size"],
    ["pub const SEEN_BYTES:usize=33;", "seen size"],
    ["pub const CONFIG_BYTES:usize=256;", "config size"],
    ["const CONTRIB_OFF:usize=104;", "contribution offset"],
    ["const POOL_TRACKED_OFF:usize=92;", "tracked deposits offset"],
    ["const FLOAT_WITHDRAW_OFF:usize=25;", "op 51 pending amount offset"],
  ];
  for (const [needle, what] of exact) assert.ok(lc.includes(needle), `lifecycle.rs changed: ${what}`);
  const codes = new Set(idl.program.errors.map((e) => e.code));
  for (const m of lc.matchAll(/const (G_[A-Z_]+):u32=(\d+);/g)) assert.ok(codes.has(100 + Number(m[2])), `${m[1]} missing from errors`);
  const literal = new Set([...lc.matchAll(/check\((\d+),/g)].map((m) => 100 + Number(m[1])));
  const named = new Set([...lc.matchAll(/const (G_[A-Z_]+):u32=(\d+);/g)].map((m) => 100 + Number(m[2])));
  for (const c of literal) assert.ok(codes.has(c), `guard ${c - 100} missing from errors`);
  // Exact: every Custom(100+) code in the IDL is a guard the source still raises.
  for (const c of codes) if (c >= 100) assert.ok(literal.has(c) || named.has(c), `error ${c} is not raised at ${SOURCE_COMMIT.slice(0, 7)}`);
  assert.ok(lc.includes("ProgramError::Custom(144)"), "Custom(144) bump note");
  // V7 r5 (reviewer S4-04): the op 43 prerequisite slot is writable only for roles 0, 1, 2; op 46 needs only the payer's signature.
  assert.ok(lc.includes("if role!=STAKE_ROLE && role!=SESSION_ROLE {check(36,a[4].is_writable())?;}"), "op 43: only roles 0, 1, 2 need the prerequisite writable");
  const up = lc.slice(lc.indexOf("fn upload(pid:&Address"), lc.indexOf("fn upload(pid:&Address") + 900);
  assert.ok(up.includes("check(2,a[0].is_signer())?;") && !up.includes("a[0].is_writable()"), "op 46: the payer signs; its writability is not checked");
  sourceChecked = true;
  const head = execFileSync("git", ["-C", POOL_REPO, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  const dirty = execFileSync("git", ["-C", POOL_REPO, "status", "--porcelain", "pool/program/src"], { encoding: "utf8" }).trim();
  if (head !== SOURCE_COMMIT) console.log(`NOTE pool HEAD is ${head.slice(0, 7)}, IDL read ${SOURCE_COMMIT.slice(0, 7)}: rebuild the IDL against the new HEAD.`);
  if (dirty) console.log(`NOTE pool program has uncommitted changes (not described):\n${dirty}`);
} else {
  console.log(`NOTE ${POOL_REPO} not found: source cross-check skipped.`);
}

// ---------- decoder ----------
const types = new Map(idl.program.definedTypes.map((t) => [t.name, t.type]));
function decodeType(t, buf, off) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  switch (t.kind) {
    case "numberTypeNode":
      switch (t.format) {
        case "u8": return [dv.getUint8(off), off + 1];
        case "u16": return [dv.getUint16(off, true), off + 2];
        case "u32": return [dv.getUint32(off, true), off + 4];
        case "u64": return [dv.getBigUint64(off, true), off + 8];
        default: throw new Error(t.format);
      }
    case "fixedSizeTypeNode": assert.ok(off + t.size <= buf.length, "underflow"); return [buf.subarray(off, off + t.size), off + t.size];
    case "publicKeyTypeNode": assert.ok(off + 32 <= buf.length, "underflow"); return [b58(buf.subarray(off, off + 32)), off + 32];
    case "bytesTypeNode": return [buf.subarray(off), buf.length];
    case "definedTypeLinkNode": {
      const e = types.get(t.name);
      const [d, next] = decodeType(e.size, buf, off);
      const v = e.variants[d];
      assert.ok(v, `${t.name}: bad variant ${d}`);
      return [{ variant: v.name, label: v.formatter.variantLabel }, next];
    }
    default: throw new Error(t.kind);
  }
}
// nAcc: the instruction's account count, needed only for op 55 (two nodes with the same data).
function decode(raw, nAcc) {
  const list = byTag.get(raw[0]);
  assert.ok(list, `unknown op ${raw[0]}`);
  const fits = (x) => { const [lo, hi] = accRange(x); return nAcc >= lo && nAcc <= hi; };
  const ix = list.length === 1 ? list[0] : list.find((x) => sizeOf(x) !== null && sizeOf(x) === raw.length) ?? list.find((x) => sizeOf(x) === null && nAcc !== undefined && fits(x));
  assert.ok(ix, `op ${raw[0]}: no instruction for ${raw.length} bytes${nAcc === undefined ? "" : ` and ${nAcc} accounts`}`);
  const fields = {};
  let off = 0;
  for (const a of ix.arguments) { const [v, n] = decodeType(a.type, raw, off); fields[a.name] = v; off = n; }
  assert.equal(off, raw.length, `${ix.name}: trailing bytes`);
  return { ix, fields };
}
function sol(lamports) {
  const s = (lamports / 1_000_000_000n).toString();
  const frac = (lamports % 1_000_000_000n).toString().padStart(9, "0").replace(/0+$/, "");
  return `${s}${frac ? "." + frac : ""} SOL`;
}
function render(ix, accounts, fields) {
  return ix.display.interpolatedIntent.replace(/\{([a-zA-Z0-9_]+)\}/g, (_, k) => {
    if (k in accounts) return accounts[k];
    const v = fields[k];
    const fmt = ix.arguments.find((a) => a.name === k).display?.formatter;
    if (v && typeof v === "object" && "label" in v) return v.label;
    if (fmt?.kind === "amountFormatterNode" && fmt.isNative) return sol(v);
    return String(v);
  });
}

// ---------- 3. vectors (harness encodings, real proof fields) ----------
const proof = JSON.parse(fs.readFileSync(path.join(here, "proof-fields.json"), "utf8"));
const bundle = path.join(POOL_REPO, "out/t192-exit/cached/setup-input.bin");
if (fs.existsSync(bundle)) {
  // parse_bundle (harness lifecycle.rs): public values are the last 49 u32s, after a u16 count.
  const input = fs.readFileSync(bundle);
  assert.equal(input.readUInt16LE(input.length - 49 * 4 - 2), 49);
  const pub = [...Array(49)].map((_, i) => input.readUInt32LE(input.length - 49 * 4 + 4 * i));
  const le = (vals) => Buffer.concat(vals.map((v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; }));
  const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
  const recipient = Buffer.concat(pub.slice(18, 34).map((v) => { const b = Buffer.alloc(2); b.writeUInt16LE(v); return b; }));
  const amount = BigInt(pub[44]) | (BigInt(pub[45]) << 16n) | (BigInt(pub[46]) << 32n) | (BigInt(pub[47]) << 48n);
  assert.equal(sha(input), proof.inputDigest, "bundle input digest");
  assert.equal(sha(le(pub.slice(9, 18))), proof.nullifierHash, "bundle nullifier hash");
  assert.equal(le(pub.slice(0, 9)).toString("hex"), proof.root, "bundle root");
  assert.equal(b58(recipient), proof.recipient, "bundle recipient");
  assert.equal(amount.toString(), proof.amountLamports, "bundle amount");
  assert.equal(pub[48], proof.sign, "bundle sign");
  console.log("Proof fields match the real bundle out/t192-exit/cached/setup-input.bin.");
} else {
  console.log("NOTE real bundle not found; using the recorded proof-fields.json.");
}

const H = (h) => Buffer.from(h, "hex");
const u8 = (n) => Buffer.from([n]);
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const cat = (...p) => Buffer.concat(p);
const digest = H(proof.inputDigest);
const nfhash = H(proof.nullifierHash);
const root = H(proof.root);
const gov = Buffer.alloc(32, 0x47);
const leaf = Buffer.alloc(36, 0x5a);
const pre = Buffer.alloc(36, 0x3c);
const fee = Buffer.alloc(32, 0x66);

const A = {
  payer: "Payer...Wallet", session: "Sess1...PDA", recipient: proof.recipient, pending: "Pend1...PDA",
  governanceVault: b58(gov), destination: "Dest1...Addr", float: "Float...PDA", feeSink: "Fee1...Wallet", relayer: "Relay...Wallet",
};
const accountsFor = (ix) => Object.fromEntries(ix.accounts.map((a) => [a.name, A[a.name] ?? `${a.name}...`]));

function unb58(s) {
  let n = 0n;
  for (const c of s) { const i = B58.indexOf(c); assert.ok(i >= 0, "bad base58"); n = n * 58n + BigInt(i); }
  const hex = n.toString(16).padStart(64, "0");
  return Buffer.from(hex, "hex");
}
const recipientBytes = unb58(proof.recipient);
assert.equal(b58(recipientBytes), proof.recipient);
const R = proof.recipient;
const STAKE = "Payer...Wallet pays only the query-buffer stake (returned after payout, lost if the session times out unpaid); the pool float fronts the other rent.";
const NOT = "The amount and destination are inside the proof and are not shown here.";
const MOVE_SLOT = "Only one of these moves (principal, contributions, whole float) can be scheduled at a time.";
// The session-birth declaration as pool/harness/src/concurrency.rs create_ix builds it: root || sign || recipient || amount || nfhash.
const birth = (sign, recip, amount) => cat(u8(43), digest, u8(3), u16(0), root, u8(sign), recip, u64(amount), nfhash);

const cases = [
  [cat(u8(53), u64(1_000_000_000), pre, leaf), "Deposit 1 SOL into the privacy pool from Payer...Wallet. Payer...Wallet also pays rent for a pending account (returned when it is added) and a permanent marker (not returned), and sets aside the pool contribution (at most 0.001 SOL), taken when the deposit is added. Minimum 0.01 SOL. If a relayer signs as an eighth account, the relayer pays both rents instead, and Payer...Wallet also sets aside a fee allowance of the marker rent plus 0.00002 SOL; what the relayer is not owed comes back when the deposit is added."],
  [u8(55), "Add pending deposit Pend1...PDA to the pool's note tree and return its rent to Payer...Wallet. Its contribution goes to Fee1...Wallet: the fee wallet the Config names, or the pool float when none is set. Moves no deposit funds. Anyone may send this.", 7],
  [u8(55), null, 8],
  [u8(55), "Add relayed pending deposit Pend1...PDA to the pool's note tree. The relayer Relay...Wallet gets the rent back with the marker rent and counted signature fees, the contribution goes to Fee1...Wallet (the fee wallet the Config names, or the pool float when none is set), and the rest of the allowance returns to Payer...Wallet. Moves no deposit funds. Anyone may send this.", 9],
  [u8(55), null, 10],
  [u8(56), "Refund pending deposit Pend1...PDA to Payer...Wallet. Allowed only when the active note tree is at its last slot and the next tree is not open yet. The amount is the one stored at deposit, not shown here. For a relayed deposit, the relayer gets the rent and counted signature fees, no contribution is taken, and the rest of the allowance returns to Payer...Wallet."],
  [cat(u8(48), u64(250_000_000)), "Give 0.25 SOL to the pool float from Payer...Wallet. This is not a deposit: you cannot withdraw it."],
  [cat(u8(43), digest, u8(5), u16(0)), `Create or grow the query buffer (stake) account of your private pool session. ${STAKE} ${NOT}`],
  [cat(u8(43), digest, u8(0), u16(12419)), null],
  [cat(u8(43), digest, u8(1), u16(0)), `Create or grow the setup progress account of your private pool session. ${STAKE} ${NOT}`],
  [birth(proof.sign, recipientBytes, proof.amountLamports), `Open or grow your private pool session for a public exit of 0.5 SOL to ${R}. The proof must match these at attach, so they cannot change later. An amount of 0 is a private transfer. A public exit to an address other than Payer...Wallet also repays Payer...Wallet for the session's counted signature fees (and its own close, paid in advance) and the nullifier rent, out of the amount. ${STAKE}`],
  [birth(1, recipientBytes, 250_000_000), `Open or grow your private pool session for a top-up from the session payer of 0.25 SOL to ${R}. The proof must match these at attach, so they cannot change later. An amount of 0 is a private transfer. A public exit to an address other than Payer...Wallet also repays Payer...Wallet for the session's counted signature fees (and its own close, paid in advance) and the nullifier rent, out of the amount. ${STAKE}`],
  [cat(u8(46), digest, u8(0), u32(3600), Buffer.alloc(3600, 7)), "Upload proof data at byte 3600 to your private pool session. Moves no funds. Private by design: this data cannot show the amount or the destination."],
  [cat(u8(46), digest, u8(5), u32(0), Buffer.alloc(1204, 9)), null],
  ...[...Array(8)].map((_, s) => [cat(u8(30 + s), digest), `Run proof setup step ${s + 1} of 8 for your private pool session. Moves no funds. ${NOT}`]),
  [cat(u8(23), u8(41), digest, u8(254), u8(253), Buffer.alloc(900, 3)), `Check proof part 41 for your private pool session. Moves no funds. ${NOT}`],
  [cat(u8(23), u8(0), digest, u8(254), u8(253)), null],
  [cat(u8(24), u8(7), digest, u8(254), u8(253), Buffer.alloc(700, 4)), `Check capped proof part 7 for your private pool session. Moves no funds. ${NOT}`],
  [cat(u8(25), u8(4), digest, u8(254), u8(253), Buffer.alloc(32 * 6, 5)), `Seal proof cap tree 4 of 5 into your private pool session. Moves no funds. ${NOT}`],
  [cat(u8(39), digest, nfhash), "Attach your checked proof setup to private pool session Sess1...PDA. Moves no funds; setup rent returns to the pool float. The proof's amount and destination must equal those declared when the session opened."],
  [cat(u8(40), digest, nfhash), `Mark your private pool session ready to pay out to ${R}, checked against the proof. Moves no funds.`],
  [cat(u8(41), digest, nfhash), `Complete your private pool session: pay the proven amount to ${R}, less the pool contribution fixed when the session opened (at most 0.001 SOL); when ${R} is not Payer...Wallet, also less Payer...Wallet's counted signature fees (and its own close, paid in advance) and the nullifier rent, which go to Payer...Wallet. For a top-up, move the proven amount and the contribution from Payer...Wallet into the pool; while the pool is paused a top-up moves nothing. The contribution goes to the fee wallet the Config names, or to the pool float when none is set. The amount is fixed by the proof and not shown here. Payer...Wallet pays the nullifier rent.`, 15],
  [cat(u8(41), digest, nfhash), null, 16],
  [cat(u8(42), digest, nfhash), "Close your private pool session Sess1...PDA after its note was paid. The stake returns to Payer...Wallet; fronted rent returns to the pool float. Moves no pool funds."],
  [cat(u8(45), digest, Buffer.alloc(32)), "Reclaim the private pool session of Payer...Wallet that timed out or lost the race to another session. If the note was paid, or another session took it after this one attached, or the payout was refused (a top-up while paused, or a destination this program owns), the stake returns to Payer...Wallet; if the session is unpaid, the stake goes to the pool float. Before the session's deadline (at most about 1 h), unless the session lost the race, only Payer...Wallet, signing, may send this; after it, anyone may."],
  [cat(u8(47), gov, u64(5_000_000_000), u64(100_000_000_000)), `Initialize the pool settings (upgrade authority only): governance vault ${b58(gov)}, float target 5 SOL, pool value cap 100 SOL, contribution 0.0001 SOL, T192 security suite. Payer...Wallet pays the rent.`],
  [cat(u8(54), u64(10_000_000_000)), "Initialize the pool and its note tree (upgrade authority only), with a largest single exit of 10 SOL. Payer...Wallet pays the rent."],
  [cat(u8(49), u8(0), u64(2_000_000_000)), "Pool governance: Set or schedule float target 2 SOL. A higher target applies now; a lower one waits 48 h (schedule, then activate after the wait). Cancel clears a scheduled lowering."],
  [cat(u8(50), u8(1), u64(200_000_000_000)), "Pool governance: Activate scheduled pool value cap 200 SOL. A lower cap applies now; a higher one waits 48 h (schedule, then activate after the wait). Cancel clears a scheduled raise."],
  [cat(u8(51), u8(0), u64(1_500_000_000)), `Pool governance: Schedule withdrawal of 1.5 SOL from the pool float to Dest1...Addr. Schedule starts a 48 h wait; activate pays after it, the same amount to the same destination; cancel clears it. ${MOVE_SLOT} It cannot take session reserves or collected contributions.`],
  [cat(u8(52), u8(0), u8(3), u8(28), u16(0)), "Pool governance: Set or schedule security suite 3 (28 proof queries, 0 cache slots). More queries apply now; fewer queries wait 48 h."],
  [cat(u8(60), u8(2), u64(0)), "Pool governance: Cancel scheduled per-exit contribution 0 SOL (at most 0.001 SOL). A lower one, or zero, applies now; a higher one waits 48 h."],
  [cat(u8(61), u8(0)), `Pool governance: Schedule withdrawal of collected exit contributions to Dest1...Addr. Schedule starts a 48 h wait; activate pays after it, to the same destination; cancel clears it. ${MOVE_SLOT}`],
  [cat(u8(62), u8(1)), `Pool governance: Activate moving all of the pool float above rent, principal and contributions, and any pool lamports above rent and tracked deposits, to Dest1...Addr. Schedule starts a 48 h wait; activate needs no open sessions and the same destination; cancel clears it. ${MOVE_SLOT} User deposits stay in the pool.`],
  [u8(57), "Pool governance: pause new value entering the pool, starting now. New deposits and top-ups are refused until governance unpauses; withdrawals and refunds keep working. No funds move."],
  [u8(58), "Pool governance: end the pause, starting now. New deposits and top-ups are accepted again. No funds move."],
  [cat(u8(63), u8(0), u16(750)), "Pool governance: Schedule session deadline 750 slots (750 to 9,000, about 5 minutes to 1 hour). Every change waits 48 h, shorter or longer. Sessions keep the deadline they were born with."],
  [u8(65), "Open the next note tree (the one after the active tree) as its standby. Payer...Wallet pays its rent; no fee, nothing is paid back. Allowed once the active tree is at least 60% full and no next tree exists. Moves no pool funds. Anyone may send this."],
  [cat(u8(66), fee), `Pool governance: make ${b58(fee)} the fee wallet the Config names, starting now. Fees taken after this go there; no stored funds move. The all-zero address (11111111111111111111111111111111) sends fees to the pool float again.`, 3],
  [cat(u8(66), Buffer.alloc(32)), "Pool governance: make 11111111111111111111111111111111 the fee wallet the Config names, starting now. Fees taken after this go there; no stored funds move. The all-zero address (11111111111111111111111111111111) sends fees to the pool float again.", 2],
  [cat(u8(67), fee), `Hand the pool's governance to vault ${b58(fee)} (settings newConfig...), signed by the governance vault governance.... Pending pool schedules are cancelled. No funds move.`, 3],
];

const seen = new Set();
const seenNodes = new Set();
for (const [raw, want, nAcc] of cases) {
  const { ix, fields } = decode(raw, nAcc);
  if (nAcc !== undefined) { const [lo, hi] = accRange(ix); assert.ok(nAcc >= lo && nAcc <= hi, `${ix.name}: ${nAcc} accounts outside ${lo}..${hi}`); }
  const op = raw[0];
  const len = SHAPE[shapeKey(ix)][0];
  if (len !== null) assert.equal(raw.length, len, `op ${op}: ${raw.length} bytes, program needs ${len}`);
  if (op === 43) assert.equal(fields.role.variant === "session", raw.length === 145, "op 43: role 3 is exactly the 145-byte form");
  if (op >= 23 && op <= 25) assert.ok(raw.length >= 36, "ops 23-25 carry digest and two bumps");
  const text = render(ix, accountsFor(ix), fields);
  assert.ok(!/[{}]/.test(text), `${ix.name}: placeholder left in "${text}"`);
  if (want) assert.equal(text, want, `${ix.name}: sentence`);
  seen.add(op);
  seenNodes.add(ix.name);
  console.log(`PASS [${String(op).padStart(2)}] ${ix.name.padEnd(22)} -> "${text}"`);
}
assert.deepEqual([...seen].sort((a, b) => a - b), PRODUCTION_OPS, "every op needs a vector");
assert.equal(seenNodes.size, idl.program.instructions.length, "every IDL instruction needs a vector");

// Decoder refuses what the program refuses on shape.
assert.throws(() => decode(cat(u8(53), u64(1))), /underflow|trailing|RangeError|Offset/i);
assert.throws(() => decode(cat(u8(49), u8(3), u64(1))), /bad variant/);
assert.throws(() => decode(u8(44)), /unknown op/);
assert.throws(() => decode(cat(u8(43), digest, u8(3), u16(0), root)), /no instruction for 72 bytes/, "the old 72-byte session birth is gone");
assert.throws(() => decode(cat(u8(43), digest, u8(3), u16(0), root, u8(0), recipientBytes, u64(1))), /no instruction for 113 bytes/, "the 113-byte birth without a nullifier hash is gone (G17)");
assert.throws(() => decode(birth(2, recipientBytes, 1)), /bad variant/, "sign above 1 is not a proof sign");
assert.throws(() => decode(cat(u8(51), u64(1_500_000_000))), /underflow|trailing|RangeError|Offset|bad variant/i, "the old 9-byte op 51 is gone");

assert.throws(() => decode(cat(u8(22), u8(0), digest)), /unknown op 22/, "the cached op 22 is retired");
assert.throws(() => decode(u8(55)), /no instruction for 1 bytes/, "op 55 needs the account count");
assert.throws(() => decode(u8(55), 6), /and 6 accounts/, "the r27 six-account append is refused");
assert.throws(() => decode(u8(55), 11), /and 11 accounts/);

// V7 account layouts (lifecycle.rs at SOURCE_COMMIT): names, writable, signer, optional, in order.
const node = (name) => idl.program.instructions.find((x) => x.name === name) ?? assert.fail(`no ${name}`);
const layout = (name) => node(name).accounts.map((a) => `${a.name}${a.isWritable ? ":w" : ""}${a.isSigner === true ? ":s" : a.isSigner === "either" ? ":s?" : ""}${a.isOptional ? ":opt" : ""}`).join(" ");
const sess = (r, tree, extra) => `pool:w payer:w:s input${r} progress${r} output${r} session:w cache${r} queryBuffer:w nullifier:w recipient:w systemProgram float:w notetree${tree} config${extra}`;
assert.equal(layout("attachProof"), sess(":w", "", " instructionsSysvar"));
assert.equal(layout("finalizeSession"), sess("", "", " instructionsSysvar"), "op 40: slots 2, 3, 4, 6 and the tree read-only");
assert.equal(layout("payout"), sess("", ":w", " feeWallet:w:opt instructionsSysvar"), "op 41: active tree writable at 12, fee wallet at 14, sysvar last");
assert.equal(layout("closeSession"), sess(":w", "", " instructionsSysvar:opt").replace("instructionsSysvar:opt", "instructionsSysvar"));
assert.equal(layout("reclaimSession"), sess(":w", "", " instructionsSysvar").replace("payer:w:s", "payer:w:s?"));
assert.equal(layout("appendDeposit"), "pending:w pool:w notetree:w payer:w feeSink:w config float:w activeTree:w:opt");
assert.equal(layout("appendRelayedDeposit"), "pending:w pool:w notetree:w payer:w relayer:w:s? feeSink:w config float:w instructionsSysvar activeTree:w:opt");
assert.equal(layout("refundDeposit"), "pending:w pool:w notetree:w payer:w:s relayer:w:s?:opt activeTree:opt");
assert.equal(layout("queryFull"), "session:w queryBuffer payer:s instructionsSysvar");
assert.equal(layout("queryCapped"), "session:w queryBuffer payer:s instructionsSysvar");
assert.equal(layout("sealCap"), "session:w queryBuffer:w payer:s instructionsSysvar");
for (const n of ["pause", "unpause", "setSessionDeadline"]) assert.equal(layout(n), "config:w governance:s");
assert.equal(layout("openNextTree"), "payer:w:s pool activeTree:w newTree:w systemProgram");
assert.equal(layout("setFeeDestination"), "config:w governance:s feeWallet:opt");
assert.equal(layout("handOverGovernance"), "config:w governance:s newConfig", "op 67 (V7 r4 simple): the new vault's settings, no pointer, no ProgramData");
assert.equal(layout("createSessionAccount"), "float:w payer:w:s target:w systemProgram prerequisite:w config instructionsSysvar");
assert.equal(layout("openSession"), "float:w payer:w:s target:w systemProgram prerequisite config pool notetree nullifier instructionsSysvar");
const errCodes = new Set(idl.program.errors.map((e) => e.code));
for (let c = 187; c <= 202; c++) assert.ok(errCodes.has(c), `V7 error ${c}`);
for (const c of [20, 23, 24, 25, 30]) assert.ok(errCodes.has(c), `lib.rs error ${c}`);
for (const c of [116, 177, 183]) assert.ok(!errCodes.has(c), `error ${c} is no longer raised`);

// Privacy facts the sentences state.
const say = (op, size) => (size ? byTag.get(op).find((x) => sizeOf(x) === size) : byTag.get(op)[0]).display.interpolatedIntent;
assert.doesNotMatch(say(39), /\{recipient\}/, "op 39 does not check the recipient account, so it must not show one");
assert.match(say(41), /\{recipient\}/);
assert.match(say(43, 145), /\{recipient\}/, "session birth declares the destination");
assert.match(say(43, 145), /\{pubAmount\}/, "session birth declares the amount");
assert.match(say(43, 36), /not shown/);
assert.match(say(46), /cannot show the amount or the destination/);
for (const op of [49, 50, 51, 52, 60, 61, 62, 63]) assert.match(say(op), /48 h/, `op ${op} must state its timelock`);
assert.match(say(66), /the fee wallet the Config names/);
assert.match(say(41), /the fee wallet the Config names/);
for (const op of [57, 58, 66]) assert.match(say(op), /starting now/, `op ${op} applies at once`);
for (const op of [51, 61, 62]) assert.match(say(op), /Only one of these moves/, `op ${op} must state the shared move slot`);

// V7 r5 (reviewer S4-04): the IDL tells the op 43 variants apart and states op 46's program minimum against the SDK's convention.
{
  const csa = idl.program.instructions.find((i) => i.name === "createSessionAccount");
  const pre = csa.accounts.find((a) => a.name === "prerequisite").docs.join(" ");
  assert.match(pre, /Roles 0, 1, 2: this session's PDA, writable \(guard 36/, "op 43 roles 0-2: prerequisite writable");
  assert.match(pre, /Role 5: the stake \(query-buffer\) PDA again, the same key as account 2/, "op 43 role 5: the stake again");
  const role = csa.arguments.find((a) => a.name === "role").docs.join(" ");
  assert.doesNotMatch(role, /Role 0, 1, 2, 4 or 5/, "the retired role 4 is not offered");
  assert.match(role, /4 \(cache\) is retired/);
  const upl = idl.program.instructions.find((i) => i.name === "uploadProofData").accounts.find((a) => a.name === "payer");
  assert.ok(upl.isSigner && !upl.isWritable, "op 46 payer: a read-only signer is the program's minimum");
  assert.match(upl.docs.join(" "), /the SDK sends it writable because it is normally also the fee payer/);
}
console.log(`\nALL CHECKS PASSED: ${idl.program.instructions.length} instructions covering ${PRODUCTION_OPS.length}/${PRODUCTION_OPS.length} production ops, ${cases.length} vectors, ${idl.program.errors.length} errors, source cross-check ${sourceChecked ? `at ${SOURCE_COMMIT.slice(0, 7)}` : "skipped"}.`);
