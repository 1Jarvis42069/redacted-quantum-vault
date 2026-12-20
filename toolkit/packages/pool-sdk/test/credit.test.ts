// Anonymous start credits as hash notes (src/credit.ts). The full prove + verify runs only when POOL_WASM names the
// pinned prover build (about 45 s): POOL_WASM=… node --test test/credit.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PublicKey } from "@solana/web3.js";
import { hex, unhex } from "../src/bytes.ts";
import { runCli, type CliDeps } from "../src/cli.ts";
import {
  CREDIT_MODE, CREDIT_PROVER_SHA256, checkProverBytes, commitmentFromMemo, creditFromSeed, creditProveRequest, creditRoots, digestFromHex,
  encodeCreditCode, leafPaymentOk, parseCreditCode, parseCreditPublic,
} from "../src/credit.ts";
import { argvOf, handler, tools } from "../src/mcp.ts";
import { NoteTree } from "../src/notetree.ts";
import { encodeProveRequest, loadWasmFromBytes, proveWithExports, splitProofOnly, verifyWithExports } from "../src/prover.ts";

const seed = (n: number) => new Uint8Array(32).fill(n);
const leavesOf = (...ns: number[]) => ns.map((n) => creditFromSeed(seed(n)).note.commitmentBytes);

test("a credit: memo nt1:<72 hex>, code nt1.<64 hex>, both round-trip; the memo carries neither the seed nor the nullifier", () => {
  const c = creditFromSeed(seed(7));
  assert.match(c.memo, /^nt1:[0-9a-f]{72}$/);
  assert.deepEqual(commitmentFromMemo(c.memo), c.note.commitmentBytes);
  assert.deepEqual(parseCreditCode(encodeCreditCode(seed(7))), seed(7));
  assert.ok(!c.memo.includes(hex(seed(7))) && !c.memo.includes(c.nullifierHex));
  assert.notEqual(c.commitmentHex, creditFromSeed(seed(8)).commitmentHex);
});

test("memos and codes are strict: uppercase, short, non-canonical limbs and the old rq1 form are refused", () => {
  const c = creditFromSeed(seed(1));
  assert.equal(commitmentFromMemo(c.memo.toUpperCase()), null);
  assert.equal(commitmentFromMemo(c.memo.slice(0, -2)), null);
  assert.equal(commitmentFromMemo("rq1:" + c.commitmentHex), null);
  assert.equal(digestFromHex("ff".repeat(36)), null, "limbs at or above p");
  assert.throws(() => parseCreditCode("rq1.AAAA.BBBB"), /not an anonymous start code/);
  assert.throws(() => parseCreditCode("nt1." + "A".repeat(64)), /not an anonymous start code/);
});

test("creditRoots: one root per prefix, the last equals the note tree's root", () => {
  const leaves = leavesOf(1, 2, 3);
  const roots = creditRoots(leaves);
  assert.equal(roots.length, 3);
  assert.equal(roots[2], hex(NoteTree.fromLeaves(leaves).rootBytes()));
  assert.equal(roots[0], hex(NoteTree.fromLeaves(leaves.slice(0, 1)).rootBytes()));
  assert.equal(new Set(roots).size, 3);
});

test("the prove request is mode 2, one credit in and out, no bundle; a credit not in the tree is refused", () => {
  const leaves = leavesOf(1, 2, 3), dev = new PublicKey(seed(9)).toBytes();
  const req = creditProveRequest(seed(2), leaves, dev, seed(5));
  assert.equal(req.leafIndex, 1);
  const enc = encodeProveRequest(req);
  assert.equal(enc[113], CREDIT_MODE);
  assert.equal(enc[114], 0);
  assert.equal(new DataView(enc.buffer).getBigUint64(96, true), 1n);
  assert.equal(new DataView(enc.buffer).getBigUint64(104, true), 1n);
  assert.throws(() => creditProveRequest(seed(4), leaves, dev, seed(5)), /not in the server's credit tree/);
  assert.equal(encodeProveRequest({ ...req, mode: undefined })[113], 1, "a pool spend is still mode 1");
});

const pub = (mode: number, amount: number, sign: number) => {
  const b = new Uint8Array(49 * 8), v = new DataView(b.buffer);
  v.setBigUint64(34 * 8, BigInt(mode), true); v.setBigUint64(44 * 8, BigInt(amount), true); v.setBigUint64(48 * 8, BigInt(sign), true);
  return b;
};
test("parseCreditPublic refuses a pool statement (mode 1), more than one credit, and a top-up sign", () => {
  assert.doesNotThrow(() => parseCreditPublic(pub(2, 1, 0)));
  assert.throws(() => parseCreditPublic(pub(1, 1, 0)), /not a credit redeem/);
  assert.throws(() => parseCreditPublic(pub(2, 2, 0)), /exactly one credit/);
  assert.throws(() => parseCreditPublic(pub(2, 1, 1)), /exactly one credit/);
  assert.throws(() => parseCreditPublic(new Uint8Array(10)), /must be 392 bytes/);
});

test("leafPaymentOk: finalized, enough to the relayer, and this exact memo", () => {
  const c = creditFromSeed(seed(3));
  assert.ok(leafPaymentOk({ failed: false, lamportsToRelayer: 50n, memos: [c.memo] }, c.commitmentHex, 50n));
  assert.ok(!leafPaymentOk(null, c.commitmentHex, 50n));
  assert.ok(!leafPaymentOk({ failed: true, lamportsToRelayer: 50n, memos: [c.memo] }, c.commitmentHex, 50n));
  assert.ok(!leafPaymentOk({ failed: false, lamportsToRelayer: 49n, memos: [c.memo] }, c.commitmentHex, 50n));
  assert.ok(!leafPaymentOk({ failed: false, lamportsToRelayer: 50n, memos: [] }, c.commitmentHex, 50n));
});

test("splitProofOnly reads [len proof][len public] and nothing else", () => {
  const blob = new Uint8Array([2, 0, 0, 0, 9, 9, 1, 0, 0, 0, 7]);
  const s = splitProofOnly(blob);
  assert.deepEqual([...s.proof], [9, 9]); assert.deepEqual([...s.publicBin], [7]);
  assert.throws(() => splitProofOnly(new Uint8Array([...blob, 0])), /trailing/);
});

function memDeps(files: Map<string, Uint8Array>, out: string[]): CliDeps {
  let n = 0;
  return {
    stdout: (l) => out.push(l), stderr: () => {}, env: {},
    readFile: (p) => { const f = files.get(p); if (!f) throw new Error("no file"); return f; },
    writeFile: (p, d) => { files.set(p, d); },
    randomBytes: (k) => new Uint8Array(k).fill(++n),
  };
}
test("CLI credit-new writes the code to a file and prints only the memo; credit-check finds it in a leaves file", async () => {
  const files = new Map<string, Uint8Array>(), out: string[] = [];
  assert.equal(await runCli(["credit-new", "--out", "code"], memDeps(files, out)), 0);
  const r = JSON.parse(out[0]!), code = new TextDecoder().decode(files.get("code")!).trim();
  assert.match(code, /^nt1\.[0-9a-f]{64}$/);
  assert.ok(!out[0]!.includes(code.slice(4)), "the seed is never printed");
  files.set("leaves", new TextEncoder().encode(JSON.stringify({ leaves: [{ c: hex(leavesOf(9)[0]!) }, { c: r.commitment }] })));
  out.length = 0;
  assert.equal(await runCli(["credit-check", "--code-file", "code", "--leaves-file", "leaves"], memDeps(files, out)), 0);
  const ck = JSON.parse(out[0]!);
  assert.equal(ck.inTree, true); assert.equal(ck.leafIndex, 1); assert.equal(ck.treeSize, 2);
  out.length = 0;
  files.set("wasm", new Uint8Array([0, 97, 115, 109]));
  assert.equal(await runCli(["credit-prove", "--code-file", "code", "--leaves-file", "leaves", "--recipient", new PublicKey(seed(9)).toBase58(), "--wasm", "wasm", "--out", "body"], memDeps(files, out)), 1);
  assert.equal(JSON.parse(out[0]!).error.code, "PROVER_WASM_PIN", "an unpinned prover is refused before anything runs");
});

test("MCP lists the credit tools and maps them to the CLI", async () => {
  const names = tools().map((t) => t.name);
  for (const n of ["pool_credit_new", "pool_credit_check", "pool_credit_prove"]) assert.ok(names.includes(n), n);
  assert.deepEqual(argvOf("credit-new", { out: "x" }), ["credit-new", "--out", "x"]);
  assert.throws(() => argvOf("credit-prove", { code: "nt1.00" }), /unknown argument/);
  const files = new Map<string, Uint8Array>(), out: string[] = [];
  const h = handler((stdout) => ({ ...memDeps(files, out), stdout }));
  const r = await h({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pool_credit_new", arguments: { out: "c" } } }) as { result: { isError: boolean } };
  assert.equal(r.result.isError, false);
  assert.match(new TextDecoder().decode(files.get("c")!), /^nt1\./);
});

const WASM = process.env.POOL_WASM;
test("real proof (POOL_WASM): verifies; a flipped byte, another device, mode 1 or another root does not", { skip: !WASM }, async () => {
  const wasm = new Uint8Array(readFileSync(WASM!));
  checkProverBytes(wasm);
  const opts = { expectedSha256: CREDIT_PROVER_SHA256, domain: null };
  const exp = await loadWasmFromBytes(wasm, opts), leaves = leavesOf(1, 2, 3, 4, 5), dev = new PublicKey(seed(9)).toBytes();
  const b = proveWithExports(exp, creditProveRequest(seed(4), leaves, dev, crypto.getRandomValues(new Uint8Array(32))), opts);
  const st = parseCreditPublic(b.publicBin);
  assert.equal(st.rootHex, creditRoots(leaves)[4]);
  assert.equal(st.nullifierHex, creditFromSeed(seed(4)).nullifierHex);
  assert.deepEqual(st.recipient, dev);
  assert.ok(verifyWithExports(exp, b.proof, b.publicBin));
  const flip = (a: Uint8Array, i: number) => { const c = a.slice(); c[i]! ^= 1; return c; };
  assert.ok(!verifyWithExports(exp, flip(b.proof, b.proof.length >> 1), b.publicBin), "forged proof");
  assert.ok(!verifyWithExports(exp, b.proof, flip(b.publicBin, 18 * 8)), "recipient changed");
  assert.ok(!verifyWithExports(exp, b.proof, flip(b.publicBin, 0)), "root changed");
  const m1 = b.publicBin.slice(); m1[34 * 8] = 1;
  assert.ok(!verifyWithExports(exp, b.proof, m1), "replayed as a pool spend (mode 1)");
  assert.equal(unhex(st.nullifierHex).length, 36);
});
