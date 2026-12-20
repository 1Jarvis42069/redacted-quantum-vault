// Withdraw increment 4: prove only from the saved file; the proof must open to the saved change note.
import { SPEND_ENABLED } from "../src/anon.ts";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey } from "@solana/web3.js";
import { argon2id } from "../src/argon2.ts";
import { confirmDeposit, planDepositNote, planExit } from "../src/anon.ts";
import { HELP, runCli, type CliDeps } from "../src/cli.ts";
import { handler, tools } from "../src/mcp.ts";
import { noteFromSeed } from "../src/note.ts";
import { NoteTree } from "../src/notetree.ts";
import { PoolError } from "../src/errors.ts";
import { proveInWorker, POOL_SPEND_PROVER_SHA256, type ProverWorker, type ProveRequest, type SplitBundle } from "../src/prover.ts";
import { checkSpendOutput, proveSpend, spendBundleFiles, spendRequestFromSaved } from "../src/spend.ts";
import { encodeSnapshot } from "../src/snapshot.ts";
import { handleWorkerMessage } from "../src/worker.ts";
import { emptyPlaintext, encryptStore } from "../src/store.ts";

const ARGON = { m: 32, t: 1, p: 1 };
const PROG = new PublicKey(new Uint8Array(32).fill(0x9e));
const SOL = 1_000_000_000n;
const isCode = (code: string) => (e: unknown) => e instanceof PoolError && e.code === code;

let ctr = 0;
const random = (n: number) => { const b = new Uint8Array(n); b.fill(++ctr & 0xff); b[0] = ctr >> 8; return b; };

function u32s(b: Uint8Array): number[] {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  return Array.from({ length: 9 }, (_, i) => v.getUint32(i * 4, true));
}

/** public.bin for a statement: root, nullifier, recipient limbs, mode, c_out, amount limbs, sign. */
function publicBin(root: Uint8Array, nf: Uint8Array, recipient: Uint8Array, cOut: Uint8Array, amount: bigint): Uint8Array {
  const els: number[] = [...u32s(root), ...u32s(nf)];
  const rv = new DataView(recipient.buffer, recipient.byteOffset, 32);
  for (let i = 0; i < 16; i++) els.push(rv.getUint16(i * 2, true));
  els.push(1, ...u32s(cOut));
  for (let j = 0; j < 4; j++) els.push(Number((amount >> BigInt(16 * j)) & 0xffffn));
  els.push(0);
  const out = new Uint8Array(els.length * 8);
  const v = new DataView(out.buffer);
  els.forEach((e, i) => v.setBigUint64(i * 8, BigInt(e), true));
  return out;
}

async function fixture() {
  const p = planDepositNote(emptyPlaintext(new Uint8Array(32)), { lamports: SOL, level: "medium", random });
  const plain = confirmDeposit(p.plain, p.note.id, 3);
  const other = (i: number) => noteFromSeed(new Uint8Array(32).fill(0x40 + i), SOL).commitmentBytes;
  const leaves = [other(0), other(1), p.commitment, other(2)];
  const tree = NoteTree.fromLeaves(leaves);
  const recipient = Keypair.generate().publicKey;
  const ex = planExit(plain, { noteId: p.note.id, recipient, relayer: Keypair.generate().publicKey, toRecipient: 100_000_000n, programId: PROG, recordRentLamports: 414_575n, emptyAccountRentLamports: 329_600n, random });
  const before = await encryptStore(plain, "pw", ARGON);
  const saved = await encryptStore(ex.plain, "pw", ARGON);
  const base = {
    passphrase: "pw", noteId: p.note.id, changeId: ex.changeId, recipient: recipient.toBytes(), pubAmount: ex.split.pubAmount,
    noteTree: tree.encodeAccount(), leaves, root: tree.rootBytes(), osRand: new Uint8Array(32).fill(7),
  };
  return { p, ex, before, saved, base, tree, recipient };
}

test("request comes from the saved file: right leaf, change pre-output, value", async () => {
  const { saved, base, ex } = await fixture();
  const r = await spendRequestFromSaved({ ...base, savedStore: saved });
  assert.equal(r.leafIndex, 2);
  assert.deepEqual(r.req.preOut, ex.preOut);
  assert.equal(r.req.vIn - r.req.pubAmount, ex.split.change);
  assert.equal(r.req.pubSign, 0);
});

test("a file saved before the exit plan cannot be proved (change not saved first)", async () => {
  const { before, base } = await fixture();
  await assert.rejects(spendRequestFromSaved({ ...base, savedStore: before }), isCode("CHANGE_NOT_SAVED"));
});

test("an amount that does not match the saved change is refused", async () => {
  const { saved, base } = await fixture();
  await assert.rejects(spendRequestFromSaved({ ...base, savedStore: saved, pubAmount: base.pubAmount + 1n }), isCode("CHANGE_NOT_SAVED"));
});

test("a change id that is not this note's change is refused", async () => {
  const { saved, base, p } = await fixture();
  await assert.rejects(spendRequestFromSaved({ ...base, savedStore: saved, changeId: p.note.id }), isCode("CHANGE_NOT_SAVED"));
});

test("a note that is not in the leaves is refused", async () => {
  const { saved, base } = await fixture();
  await assert.rejects(spendRequestFromSaved({ ...base, savedStore: saved, leaves: base.leaves.filter((_, i) => i !== 2) }), isCode("NOTE_NOT_IN_LEAVES"));
});

test("wrong passphrase is refused before any proving", async () => {
  const { saved, base } = await fixture();
  await assert.rejects(spendRequestFromSaved({ ...base, savedStore: saved, passphrase: "nope" }), isCode("BAD_PASSPHRASE"));
});

function setupFor(pub: Uint8Array): Uint8Array {
  // Minimal binwire structure, followed by the 49 public u32s that attach reads.
  const header = new Uint8Array(30);
  header[0] = 0xb1; header[3] = 1; header[23] = 12; header[28] = 49;
  const out = new Uint8Array(header.length + 49 * 4);
  out.set(header);
  const v = new DataView(out.buffer), src = new DataView(pub.buffer, pub.byteOffset, pub.byteLength);
  for (let i = 0; i < 49; i++) v.setUint32(header.length + i * 4, Number(src.getBigUint64(i * 8, true)), true);
  return out;
}

function fakeBundle(pub: Uint8Array): SplitBundle {
  const z = (n: number) => Array.from({ length: n }, () => new Uint8Array(1));
  return { proof: new Uint8Array(1), publicBin: pub, setupInput: setupFor(pub), streamSetup: new Uint8Array(1), queries: z(42), capProofs: z(5), cappedQueries: z(42) };
}

test("proveSpend: output checked against the saved change, recipient, amount, nullifier, root", async () => {
  const { saved, base, p, ex } = await fixture();
  const opened = noteFromSeed(new Uint8Array(Buffer.from(p.note.seedHex, "hex")), SOL);
  const change = noteFromSeed(new Uint8Array(Buffer.from(ex.plain.notes.find((n) => n.id === ex.changeId)!.seedHex, "hex")), ex.split.change);
  const good = publicBin(base.root, opened.nullifierBytes, base.recipient, change.commitmentBytes, base.pubAmount);
  const opts = { expectedSha256: "00".repeat(32), domain: { programId: PROG, cluster: "localnet" as const } };
  let seen: ProveRequest | null = null;
  const ok = await proveSpend(new Uint8Array(1), { ...base, savedStore: saved }, opts, async (_w, req) => { seen = req; return fakeBundle(good); });
  assert.equal(ok.leafIndex, 2);
  assert.ok(seen);
  assert.equal(Object.keys(spendBundleFiles(ok.bundle)).length, 3 + 42 + 5 + 42);
  const bad: [string, Uint8Array][] = [
    ["c_out", publicBin(base.root, opened.nullifierBytes, base.recipient, opened.commitmentBytes, base.pubAmount)],
    ["recipient", publicBin(base.root, opened.nullifierBytes, new Uint8Array(32).fill(3), change.commitmentBytes, base.pubAmount)],
    ["amount", publicBin(base.root, opened.nullifierBytes, base.recipient, change.commitmentBytes, base.pubAmount - 1n)],
    ["nullifier", publicBin(base.root, change.nullifierBytes, base.recipient, change.commitmentBytes, base.pubAmount)],
    ["root", publicBin(base.leaves[0]!, opened.nullifierBytes, base.recipient, change.commitmentBytes, base.pubAmount)],
  ];
  const signed = good.slice();
  new DataView(signed.buffer).setBigUint64(48 * 8, 1n, true);
  bad.push(["sign", signed]);
  for (const [what, pub] of bad) {
    await assert.rejects(proveSpend(new Uint8Array(1), { ...base, savedStore: saved }, opts, async () => fakeBundle(pub)), isCode("OUTPUT_NOTE_MISMATCH"), what);
  }
  assert.throws(() => checkSpendOutput(bad[0]![1], { changeCommitment: change.commitmentBytes, nullifier: opened.nullifierBytes, root: base.root, recipient: base.recipient, pubAmount: base.pubAmount }), isCode("OUTPUT_NOTE_MISMATCH"));
  await assert.rejects(proveSpend(new Uint8Array(1), { ...base, savedStore: saved }, { ...opts, domain: null }, async () => fakeBundle(good)), isCode("PROVER_DOMAIN_MISMATCH"));
});

test("CLI prove and MCP pool_prove exist; prove refuses mainnet while its switch is off", async (t) => {
  // Spends are ON for mainnet-beta since launch (2026-12-20). This test keeps checking the fail-closed path: switch off here, restored after.
  const wasOn = SPEND_ENABLED["mainnet-beta"]; SPEND_ENABLED["mainnet-beta"] = false; t.after(() => { SPEND_ENABLED["mainnet-beta"] = wasOn; });
  assert.ok(HELP.prove);
  assert.ok(tools().some((t: { name: string }) => t.name === "pool_prove"));
  const { runCli } = await import("../src/cli.ts");
  const lines: string[] = [];
  const deps = {
    stdout: (l: string) => lines.push(l), stderr: (l: string) => lines.push(l), env: {}, readFile: (): Uint8Array => { throw new Error("no read"); },
    writeFile: () => { throw new Error("no write"); }, randomBytes: (n: number) => new Uint8Array(n),
  };
  // r18: the mainnet pool program (2v5B…) reaches the spend switch, which is off; any other id is refused before it
  const code = await runCli(["prove", "--cluster", "mainnet-beta", "--program", "2v5Bpm3wuVuFfUSvxPykxEY2mWLbVmMwryaVy6JkRLYg"], deps);
  assert.notEqual(code, 0);
  assert.match(lines.join("\n"), /SPEND_OFF/);
  lines.length = 0;
  assert.notEqual(await runCli(["prove", "--cluster", "mainnet-beta", "--program", PROG.toBase58()], deps), 0);
  assert.match(lines.join("\n"), /BAD_PROGRAM/);
});

test("input not in change-planned state is refused even if a change note exists", async () => {
  const { ex, base } = await fixture();
  const plain = { ...ex.plain, notes: ex.plain.notes.map((n) => (n.id === base.noteId ? { ...n, state: "spent" } : n)) };
  await assert.rejects(spendRequestFromSaved({ ...base, savedStore: await encryptStore(plain, "pw", ARGON) }), isCode("CHANGE_NOT_SAVED"));
});

test("a change note that belongs to another note is refused", async () => {
  const { ex, base } = await fixture();
  const plain = { ...ex.plain, notes: ex.plain.notes.map((n) => (n.id === base.changeId ? { ...n, parent: "someone-else" } : n)) };
  await assert.rejects(spendRequestFromSaved({ ...base, savedStore: await encryptStore(plain, "pw", ARGON) }), isCode("CHANGE_NOT_SAVED"));
  const landed = { ...ex.plain, notes: ex.plain.notes.map((n) => (n.id === base.changeId ? { ...n, state: "unspent" } : n)) };
  await assert.rejects(spendRequestFromSaved({ ...base, savedStore: await encryptStore(landed, "pw", ARGON) }), isCode("CHANGE_NOT_SAVED"));
});


test("saved exit binds its planned recipient before proving", async () => {
  const { saved, base } = await fixture();
  await assert.rejects(spendRequestFromSaved({ ...base, savedStore: saved, recipient: Keypair.generate().publicKey.toBytes() }), isCode("CHANGE_NOT_SAVED"));
});

test("proveSpend checks the actual chain setup statement even when public.bin is correct", async () => {
  const { saved, base } = await fixture();
  const r = await spendRequestFromSaved({ ...base, savedStore: saved });
  const good = publicBin(r.root, r.nullifier, base.recipient, r.changeCommitment, base.pubAmount);
  for (const index of [0, 9, 18, 35, 44, 48]) {
    const bad = good.slice();
    const v = new DataView(bad.buffer);
    v.setBigUint64(index * 8, v.getBigUint64(index * 8, true) === 0n ? 1n : 0n, true);
    await assert.rejects(proveSpend(new Uint8Array(), { ...base, savedStore: saved },
      { expectedSha256: "00".repeat(32), domain: { programId: PROG, cluster: "localnet" } },
      async () => ({ ...fakeBundle(good), setupInput: setupFor(bad) })), isCode("OUTPUT_NOTE_MISMATCH"), `setup field ${index}`);
  }
});

test("malformed encrypted note values cannot leak note seeds in errors", async () => {
  const { ex, base, p } = await fixture();
  for (const id of [base.noteId, base.changeId]) {
    const plain = { ...ex.plain, notes: ex.plain.notes.map((n) => n.id === id ? { ...n, value: p.note.seedHex } : n) };
    await assert.rejects(spendRequestFromSaved({ ...base, savedStore: await encryptStore(plain, "pw", ARGON) }), (e: unknown) => {
      assert.ok(e instanceof PoolError);
      assert.equal(e.code, "BAD_STORE");
      assert.ok(!JSON.stringify(e.toJSON()).includes(p.note.seedHex));
      return true;
    });
  }
});


test("request guards reject malformed addresses, nonpositive/excess amounts and duplicate leaves", async () => {
  const { saved, base, p } = await fixture();
  for (const length of [0, 31, 33]) await assert.rejects(spendRequestFromSaved({ ...base, savedStore: saved, recipient: new Uint8Array(length) }), isCode("BAD_PROVE_REQUEST"));
  for (const pubAmount of [0n, -1n]) await assert.rejects(spendRequestFromSaved({ ...base, savedStore: saved, pubAmount }), isCode("BAD_PROVE_REQUEST"));
  await assert.rejects(spendRequestFromSaved({ ...base, savedStore: saved, pubAmount: SOL + 1n }), isCode("PROVE_AMOUNT"));
  await assert.rejects(spendRequestFromSaved({ ...base, savedStore: saved, leaves: [...base.leaves, base.leaves[2]!] }), isCode("NOTE_NOT_IN_LEAVES"));
  const r = await spendRequestFromSaved({ ...base, savedStore: saved });
  assert.deepEqual(r.req.witnessSeed, new Uint8Array(Buffer.from(p.note.seedHex, "hex")));
  assert.deepEqual(r.req.recipient, base.recipient);
  assert.deepEqual(r.req.noteTree, base.noteTree);
  assert.deepEqual(r.req.leaves, base.leaves);
  assert.deepEqual(r.req.osRand, base.osRand);
  assert.deepEqual(r.root, base.root);
  assert.deepEqual(r.nullifier, noteFromSeed(r.req.witnessSeed, SOL).nullifierBytes);
  assert.equal(r.req.leafIndex, 2);
  assert.equal(r.req.mode, 1);
  assert.equal(r.req.includeBundle, true);
});

test("every unavailable input state and old exit plans fail closed", async () => {
  const { ex, base } = await fixture();
  for (const state of [undefined, "deposit-planned", "unspent", "spent"]) {
    const plain = { ...ex.plain, notes: ex.plain.notes.map((n) => n.id === base.noteId ? { ...n, state } : n) };
    await assert.rejects(spendRequestFromSaved({ ...base, savedStore: await encryptStore(plain, "pw", ARGON) }), isCode("CHANGE_NOT_SAVED"));
  }
  const plain = { ...ex.plain, notes: ex.plain.notes.map((n) => ({ ...n, exitRecipientHex: undefined })) };
  await assert.rejects(spendRequestFromSaved({ ...base, savedStore: await encryptStore(plain, "pw", ARGON) }), isCode("CHANGE_NOT_SAVED"));
});

test("bundle file layout is exact and each missing parts group is refused", () => {
  const b = fakeBundle(publicBin(new Uint8Array(36), new Uint8Array(36), new Uint8Array(32), new Uint8Array(36), 1n));
  const files = spendBundleFiles(b);
  assert.deepEqual(Object.keys(files), ["public.bin", "setup-input.bin", "proof.bin",
    ...Array.from({ length: 42 }, (_, i) => `query-${String(i).padStart(2, "0")}.bin`),
    ...Array.from({ length: 5 }, (_, i) => `cap/tree-${i}.bin`),
    ...Array.from({ length: 42 }, (_, i) => `capped/query-${String(i).padStart(2, "0")}.bin`)]);
  assert.equal(files["setup-input.bin"], b.setupInput);
  assert.equal(files["public.bin"], b.publicBin);
  assert.equal(files["proof.bin"], b.proof);
  b.queries.forEach((q, i) => assert.equal(files[`query-${String(i).padStart(2, "0")}.bin`], q));
  b.capProofs.forEach((q, i) => assert.equal(files[`cap/tree-${i}.bin`], q));
  b.cappedQueries.forEach((q, i) => assert.equal(files[`capped/query-${String(i).padStart(2, "0")}.bin`], q));
  for (const group of ["queries", "capProofs", "cappedQueries"] as const) {
    for (const n of [b[group].length - 1, b[group].length + 1]) {
      assert.throws(() => spendBundleFiles({ ...b, [group]: Array.from({ length: n }, () => new Uint8Array()) }), isCode("PROVE_BUNDLE"));
    }
  }
});

test("worker retains validation and coded errors with no main-thread Merkle replay", async () => {
  const { saved, base } = await fixture();
  const r = await spendRequestFromSaved({ ...base, savedStore: saved });
  const wasm = new Uint8Array(readFileSync(new URL("../../../apps/web/public/prover/pool-spend-localnet.wasm", import.meta.url)));
  const opts = { expectedSha256: POOL_SPEND_PROVER_SHA256.localnet!, domain: { programId: new PublicKey("BgBhcaacS7vo3JXBvCYAyJwXa6EoR3UZHUJgD45f3dxh"), cluster: "localnet" as const } };
  // Keep worker-invalid cases independent of mutations in the request builder.
  const workerReq: ProveRequest = { ...r.req, pubSign: 0, mode: 1, vIn: SOL, pubAmount: base.pubAmount };
  let posts = 0;
  const worker: ProverWorker = {
    onmessage: null,
    postMessage(message) {
      posts++;
      void handleWorkerMessage(message as Parameters<typeof handleWorkerMessage>[0]).then((reply) => worker.onmessage?.({ data: reply }));
    },
  };
  for (const [patch, code] of [
    [{ pubAmount: SOL + 1n }, "PROVE_AMOUNT"],
    [{ pubSign: 3 }, "BAD_PROVE_REQUEST"],
    [{ mode: 3 }, "BAD_PROVE_REQUEST"],
    [{ noteTree: undefined }, "NEED_MERKLE_PATH"],
    [{ leafIndex: 0 }, "LEAF_MISMATCH"],
    [{ preOut: undefined }, "PROVE_PRE_OUT"],
    [{ preOut: new Uint8Array(35) }, "PROVE_PRE_OUT"],
  ] as const) {
    const before = posts;
    await assert.rejects(proveInWorker(worker, wasm, { ...workerReq, ...patch } as ProveRequest, opts), (e: unknown) => {
      assert.ok(isCode(code)(e));
      if (code === "PROVE_AMOUNT") assert.equal((e as PoolError).programCode, -2);
      return true;
    });
    assert.equal(posts, before + 1, `${code} must be checked in the worker`);
  }
  for (const field of ["witnessSeed", "osRand", "recipient"] as const) {
    const before = posts;
    await assert.rejects(proveInWorker(worker, wasm, { ...workerReq, [field]: new Uint8Array(31) }, opts), isCode("BAD_PROVE_REQUEST"));
    assert.equal(posts, before, `${field} length must be checked before posting`);
  }
});


test("CLI and MCP prove reject secret-bearing invalid state without writing or logging plaintext", async () => {
  const { ex, base, p } = await fixture();
  const plain = { ...ex.plain, notes: ex.plain.notes.map((n) => n.id === base.noteId ? { ...n, state: p.note.seedHex } : n) };
  const saved = await encryptStore(plain, "pw", ARGON);
  const files: Record<string, Uint8Array> = {
    store: saved, wasm: new Uint8Array(),
    snapshot: new TextEncoder().encode(encodeSnapshot({ cluster: "localnet", programId: PROG, slot: 1, account: base.noteTree, leaves: base.leaves })),
  };
  const logs: string[] = [], writes: string[] = [];
  const deps = (stdout: (l: string) => void): CliDeps => ({
    stdout, stderr: (l) => logs.push(l), env: { POOL_PASSPHRASE: "pw" },
    readFile: (f) => files[f]!, writeFile: (f) => { writes.push(f); }, randomBytes: (n) => new Uint8Array(n),
  });
  const args = { program: PROG.toBase58(), cluster: "localnet", store: "store", note: base.noteId, change: base.changeId,
    recipient: new PublicKey(base.recipient).toBase58(), lamports: base.pubAmount.toString(), "snapshot-file": "snapshot", wasm: "wasm", out: "proof" };
  assert.equal(await runCli(["prove", ...Object.entries(args).flatMap(([k, v]) => [`--${k}`, v])], deps((l) => logs.push(l))), 1);
  const reply = await handler(deps)({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pool_prove", arguments: args } });
  assert.equal((reply!.result as { isError: boolean }).isError, true);
  logs.push(JSON.stringify(reply));
  assert.match(logs.join("\n"), /CHANGE_NOT_SAVED/);
  assert.ok(!logs.join("\n").includes(p.note.seedHex));
  assert.deepEqual(writes, []);
});

test("saved note field validation refuses malformed seeds and u64 values", async () => {
  const { ex, base } = await fixture();
  for (const patch of [{ seedHex: "ab" }, { seedHex: "g".repeat(64) }, { seedHex: 12 },
    { value: "-1" }, { value: "18446744073709551616" }, { value: 1 }, { value: "garbage" }]) {
    const plain = { ...ex.plain, notes: ex.plain.notes.map((n) => n.id === base.changeId ? { ...n, ...patch } : n) };
    await assert.rejects(spendRequestFromSaved({ ...base, savedStore: await encryptStore(plain as never, "pw", ARGON) }), isCode("BAD_STORE"));
  }
});


test("proveSpend checks public.bin independently of correct chain setup", async () => {
  const { saved, base } = await fixture();
  const r = await spendRequestFromSaved({ ...base, savedStore: saved });
  const good = publicBin(r.root, r.nullifier, base.recipient, r.changeCommitment, base.pubAmount);
  const bad = publicBin(r.root, r.nullifier, base.recipient, r.changeCommitment, base.pubAmount - 1n);
  await assert.rejects(proveSpend(new Uint8Array(), { ...base, savedStore: saved },
    { expectedSha256: "00".repeat(32), domain: { programId: PROG, cluster: "localnet" } },
    async () => ({ ...fakeBundle(good), publicBin: bad })), isCode("OUTPUT_NOTE_MISMATCH"));
});


test("authenticated malformed store JSON is reported without plaintext excerpts", async () => {
  const { saved, base, p } = await fixture();
  const header = saved.slice(0, 50);
  const keyBytes = argon2id(new TextEncoder().encode("pw"), header.slice(22, 38), { ...ARGON, tagLength: 32 });
  const key = await crypto.subtle.importKey("raw", new Uint8Array(keyBytes), "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: header.slice(38, 50) }, key,
    new TextEncoder().encode(`{"masterSeedHex":"${p.note.seedHex}", invalid`)));
  const malformed = new Uint8Array(header.length + ct.length);
  malformed.set(header); malformed.set(ct, header.length);
  await assert.rejects(spendRequestFromSaved({ ...base, savedStore: malformed }), (e: unknown) => {
    assert.ok(e instanceof PoolError);
    assert.equal(e.code, "BAD_STORE");
    assert.ok(!e.message.includes(p.note.seedHex.slice(0, 16)));
    return true;
  });
});
