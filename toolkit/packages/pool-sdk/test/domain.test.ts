import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PublicKey } from "@solana/web3.js";
import { PoolError } from "../src/errors.ts";
import { hex } from "../src/bytes.ts";
import { CREDIT_PROVER_SHA256 } from "../src/credit.ts";
import { runCli, type CliDeps } from "../src/cli.ts";
import { argvOf, tools } from "../src/mcp.ts";
import { noteFromSeed } from "../src/note.ts";
import { NoteTree } from "../src/notetree.ts";
import {
  CLUSTER_GENESIS,
  checkWasmDomain,
  expectedDomain,
  loadWasmFromBytes,
  proveInWorker,
  proveNode,
  proveWithExports,
  proverSha256,
  POOL_SPEND_PROVER_SHA256,
  readWasmDomain,
  type DomainTarget,
  type PoolCluster,
  type ProveOptions,
  type ProveRequest,
  type WasmExports,
} from "../src/prover.ts";
import { handleWorkerMessage } from "../src/worker.ts";

function fakeExports(domainJson: string | null, onProve: () => void): WasmExports {
  const memory = new WebAssembly.Memory({ initial: 1 });
  let cursor = 64;
  const exp: WasmExports = {
    memory,
    wasm_alloc(len: number) { const p = cursor; cursor += len; return p; },
    wasm_dealloc() {},
    wasm_deposit_note() { return 0; },
    wasm_prove_t192() { onProve(); return -3; },
  };
  if (domainJson !== null) {
    exp.wasm_domain = (outPtrOut: number, outLenOut: number) => {
      const bytes = new TextEncoder().encode(domainJson);
      const ptr = cursor; cursor += bytes.length;
      new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
      new DataView(memory.buffer).setUint32(outPtrOut, ptr, true);
      new DataView(memory.buffer).setUint32(outLenOut, bytes.length, true);
      return 0;
    };
  }
  return exp;
}

function sampleReq() {
  const seed = new Uint8Array(32).fill(0x11);
  const note = noteFromSeed(seed, 10n);
  const tree = NoteTree.empty();
  tree.append(note.commitmentBytes);
  return {
    witnessSeed: seed,
    osRand: new Uint8Array(32).fill(2),
    recipient: new Uint8Array(32).fill(3),
    vIn: 10n,
    pubAmount: 10n,
    pubSign: 0 as const,
    noteTree: tree.encodeAccount(),
    leaves: [note.commitmentBytes],
    leafIndex: 0,
  };
}

const missingOptions = [
  [{ domain: { programId: PublicKey.default, cluster: "localnet" } }, "PROVER_WASM_PIN"],
  [{ expectedSha256: proverSha256(new Uint8Array()) }, "PROVER_DOMAIN_MISSING"],
] as const;
const hasCode = (code: string) => (e: unknown) => e instanceof PoolError && e.code === code;

test("A13: loadWasmFromBytes requires the pin and domain before loading", async () => {
  for (const [options, code] of missingOptions) {
    await assert.rejects(loadWasmFromBytes(new Uint8Array(), options as ProveOptions), hasCode(code));
  }
});

test("A13: proveWithExports requires the pin and domain before touching exports", () => {
  const invalidRequest = {} as ProveRequest;
  for (const [options, code] of missingOptions) {
    assert.throws(() => proveWithExports({} as WasmExports, invalidRequest, options as ProveOptions), hasCode(code));
  }
});

test("A13: handleWorkerMessage requires the pin and domain before loading", async () => {
  for (const [options, code] of missingOptions) {
    const result = await handleWorkerMessage({ ...options as ProveOptions, wasm: new ArrayBuffer(0), request: {} as ProveRequest });
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.error.code, code);
  }
});

test("wrong_program_or_cluster_rejected_before_prove_and_sign (exports)", () => {
  const pidA = new Uint8Array(32).fill(0xaa);
  const pidB = new Uint8Array(32).fill(0xbb);
  const domA = expectedDomain({ programId: pidA, cluster: "localnet" });
  assert.equal(domA.genesis, CLUSTER_GENESIS.localnet);
  assert.equal(domA.genesis, "11111111111111111111111111111111");
  assert.equal(domA.domain, `QPOOL/v1|T192|SOL|fee0|pid=${hex(pidA)}|gen=11111111111111111111111111111111`);

  let proveCalls = 0;
  const expA = fakeExports(JSON.stringify(domA), () => { proveCalls++; });
  assert.deepEqual(readWasmDomain(expA), domA);
  assert.deepEqual(checkWasmDomain(expA, { programId: pidA, cluster: "localnet" }), domA);

  // Program-only mismatch
  assert.throws(
    () => checkWasmDomain(expA, { programId: pidB, cluster: "localnet" }),
    (e: unknown) => e instanceof PoolError && e.code === "PROVER_DOMAIN_MISMATCH",
  );
  // Cluster-only mismatch
  assert.throws(
    () => checkWasmDomain(expA, { programId: pidA, cluster: "devnet" }),
    (e: unknown) => e instanceof PoolError && e.code === "PROVER_DOMAIN_MISMATCH",
  );
  // Missing wasm_domain() export
  const expMissing = fakeExports(null, () => { proveCalls++; });
  assert.throws(
    () => checkWasmDomain(expMissing, { programId: pidA, cluster: "localnet" }),
    (e: unknown) => e instanceof PoolError && e.code === "PROVER_DOMAIN_MISSING",
  );
  assert.equal(proveCalls, 0, "prover must never be invoked on domain mismatch or missing domain");
});

test("A13: proving requires exports verified against the requested pin and domain", async () => {
  const wasm = new Uint8Array(readFileSync(new URL("../../../apps/web/public/prover/pool-spend-localnet.wasm", import.meta.url)));
  const domain = { programId: new Uint8Array(32).fill(0x9e), cluster: "localnet" as const };
  const opts = { expectedSha256: POOL_SPEND_PROVER_SHA256.localnet!, domain };
  const exp = await loadWasmFromBytes(wasm, opts);
  const invalid = {} as ProveRequest;
  assert.throws(() => proveWithExports({ ...exp }, invalid, opts), hasCode("PROVER_WASM_PIN"));
  assert.throws(() => proveWithExports(exp, invalid, { ...opts, expectedSha256: "00".repeat(32) }), hasCode("PROVER_WASM_PIN"));
  assert.throws(() => proveWithExports(exp, invalid, { ...opts, domain: { ...domain, programId: PublicKey.default } }), hasCode("PROVER_DOMAIN_MISMATCH"));
  assert.throws(() => proveWithExports(exp, invalid, { ...opts, domain: null }), hasCode("PROVER_DOMAIN_MISSING"));
  // reviewer CC7-02: verifyWithExports also requires exports verified by loadWasmFromBytes (refuses spread/forged exports)
  const { verifyWithExports } = await import("../src/prover.ts");
  assert.throws(() => verifyWithExports({ ...exp }, new Uint8Array([1]), new Uint8Array([1])), hasCode("PROVER_WASM_PIN"));
  const forged = { ...exp, wasm_verify_t192: () => 0 };
  assert.throws(() => verifyWithExports(forged, new Uint8Array([1]), new Uint8Array([1])), hasCode("PROVER_WASM_PIN"));
});

test("CLI prover-check and MCP pool_prover_check are wired together", async () => {
  const names = tools().map((t) => t.name);
  assert.ok(names.includes("pool_prover_check"), "MCP must expose pool_prover_check");
  assert.deepEqual(
    argvOf("prover-check", { wasm: "p.wasm", program: new PublicKey(new Uint8Array(32).fill(0xaa)).toBase58(), cluster: "localnet" }),
    ["prover-check", "--wasm", "p.wasm", "--program", new PublicKey(new Uint8Array(32).fill(0xaa)).toBase58(), "--cluster", "localnet"],
  );
  const out: string[] = [];
  const deps: CliDeps = {
    stdout: (l) => out.push(l), stderr: () => {}, env: {},
    readFile: () => new Uint8Array([0, 97, 115, 109]),
    writeFile: () => {},
    randomBytes: (n) => new Uint8Array(n),
  };
  const rc = await runCli(
    ["prover-check", "--wasm", "p.wasm", "--program", new PublicKey(new Uint8Array(32).fill(0xaa)).toBase58(), "--cluster", "localnet", "--sha256", "00".repeat(32)],
    deps,
  );
  assert.equal(rc, 1);
  assert.equal(JSON.parse(out[0]!).error.code, "PROVER_WASM_PIN");
});

test("genuine two-build wasm domain preflight (POOL_WASM_A + POOL_WASM_B)", async (t) => {
  const pathA = process.env.POOL_WASM_A;
  const pathB = process.env.POOL_WASM_B;
  if (!pathA || !pathB) {
    t.skip("set POOL_WASM_A and POOL_WASM_B to run genuine two-build wasm check");
    return;
  }
  const pidA = new PublicKey(process.env.POOL_PID_A!);
  const clusterA = (process.env.POOL_CLUSTER_A ?? "localnet") as PoolCluster;
  const pidB = new PublicKey(process.env.POOL_PID_B!);
  const clusterB = (process.env.POOL_CLUSTER_B ?? "devnet") as PoolCluster;

  const wasmA = new Uint8Array(readFileSync(pathA));
  const wasmB = new Uint8Array(readFileSync(pathB));
  const shaA = proverSha256(wasmA);
  const shaB = proverSha256(wasmB);
  assert.notEqual(shaA, shaB, "two domain builds must produce distinct wasm bytes");

  const expA = await loadWasmFromBytes(wasmA, { expectedSha256: shaA, domain: { programId: pidA, cluster: clusterA } });
  const expB = await loadWasmFromBytes(wasmB, { expectedSha256: shaB, domain: { programId: pidB, cluster: clusterB } });
  assert.equal(readWasmDomain(expA).programIdHex, hex(pidA.toBytes()));
  assert.equal(readWasmDomain(expA).cluster, clusterA);
  assert.equal(readWasmDomain(expB).programIdHex, hex(pidB.toBytes()));
  assert.equal(readWasmDomain(expB).cluster, clusterB);

  const req = sampleReq();
  // Domain layer: each build refuses the other program and the other cluster (program-only and cluster-only mismatch).
  // proveNode/proveInWorker reach this layer only for a pinned spend wasm (withdraw-2 pin check runs first); that path is
  // tested with the committed wasm in "pinned spend wasm still refuses a wrong program".
  await assert.rejects(
    loadWasmFromBytes(wasmA, { expectedSha256: shaA, domain: { programId: pidB, cluster: clusterA } }),
    (e: unknown) => e instanceof PoolError && e.code === "PROVER_DOMAIN_MISMATCH",
  );
  await assert.rejects(
    loadWasmFromBytes(wasmA, { expectedSha256: shaA, domain: { programId: pidA, cluster: clusterB } }),
    (e: unknown) => e instanceof PoolError && e.code === "PROVER_DOMAIN_MISMATCH",
  );
  // A gate build is not the pinned spend prover: proveNode refuses it before proving.
  await assert.rejects(
    proveNode(wasmA, req, { expectedSha256: shaA, domain: { programId: pidA, cluster: clusterA } }),
    (e: unknown) => e instanceof PoolError && e.code === "PROVER_WASM_PIN",
  );
  await assert.rejects(
    proveNode(wasmA, req, { expectedSha256: shaB, domain: { programId: pidA, cluster: clusterA } }),
    (e: unknown) => e instanceof PoolError && e.code === "PROVER_WASM_PIN",
  );

  // Worker path: must reject BEFORE postMessage (witness never handed to worker)
  let workerPosts = 0;
  const worker = {
    onmessage: null as ((ev: { data: unknown }) => void) | null,
    postMessage() { workerPosts++; },
  };
  const badTargets: DomainTarget[] = [
    { programId: pidB, cluster: clusterA },
    { programId: pidA, cluster: clusterB },
  ];
  for (const domain of badTargets) {
    await assert.rejects(
      proveInWorker(worker, wasmA, req, { expectedSha256: shaA, domain }),
      (e: unknown) => e instanceof PoolError && (e.code === "PROVER_DOMAIN_MISMATCH" || e.code === "PROVER_WASM_PIN"),
    );
  }
  assert.equal(workerPosts, 0, "witness must not reach worker on domain mismatch");

  // Worker handler itself also enforces domain
  const reply = await handleWorkerMessage({
    wasm: wasmA.buffer.slice(wasmA.byteOffset, wasmA.byteOffset + wasmA.byteLength),
    request: req,
    expectedSha256: shaA,
    domain: { programId: pidB, cluster: clusterA },
  });
  assert.equal(reply.ok, false);
  if (!reply.ok) assert.equal(reply.error.code, "PROVER_DOMAIN_MISMATCH");

  // CLI prover-check is pin-first (withdraw-2): a gate build is not the pinned spend prover, so it is refused
  // by the pin before the domain is read. The pinned paths are in withdraw-2.test.ts and the test below.
  const out: string[] = [];
  const deps: CliDeps = {
    stdout: (l) => out.push(l), stderr: () => {}, env: {},
    readFile: (p) => (p === "a.wasm" ? wasmA : wasmB),
    writeFile: () => {},
    randomBytes: (n) => new Uint8Array(n),
  };
  assert.equal(await runCli(["prover-check", "--wasm", "a.wasm", "--program", pidA.toBase58(), "--cluster", clusterA, "--sha256", shaA], deps), 1);
  assert.equal(JSON.parse(out[0]!).error.code, "PROVER_WASM_PIN");
  out.length = 0;
  assert.equal(await runCli(["prover-check", "--wasm", "a.wasm", "--program", pidB.toBase58(), "--cluster", clusterA, "--sha256", shaA], deps), 1);
  assert.equal(JSON.parse(out[0]!).error.code, "PROVER_WASM_PIN");
});

test("A2-L3: domain null (skip the domain check) is accepted only with the pinned credit prover", async () => {
  let posts = 0;
  const worker = {
    onmessage: null as ((ev: { data: unknown }) => void) | null,
    postMessage() { posts++; this.onmessage?.({ data: { ok: true, bundle: { proof: new Uint8Array(), publicBin: new Uint8Array(), setupInput: new Uint8Array(), streamSetup: new Uint8Array(), queries: [] } } }); },
  };
  const missing = (e: unknown) => e instanceof PoolError && e.code === "PROVER_DOMAIN_MISSING";
  const req = sampleReq();
  // Any other build, correctly pinned by its own sha: refused on both paths, and the witness never reaches the worker.
  const other = new Uint8Array([0, 97, 115, 109]);
  await assert.rejects(proveNode(other, req, { expectedSha256: proverSha256(other), domain: null }), missing);
  await assert.rejects(proveInWorker(worker, other, req, { expectedSha256: proverSha256(other), domain: null }), missing);
  assert.equal(posts, 0, "witness must not reach the worker without a domain check");
  // The rule is about null only: the same bytes with a real domain get past null-domain check (and fail on spend pin).
  await assert.rejects(proveNode(other, req, { expectedSha256: proverSha256(other), domain: { programId: new Uint8Array(32).fill(0xaa), cluster: "localnet" } }), (e: unknown) => e instanceof PoolError && e.code === "PROVER_WASM_PIN");
  // The pinned credit prover (the file the web app serves): null passes the gate on both paths for credit proofs (mode 2).
  const credit = new Uint8Array(readFileSync(new URL("../../../apps/web/public/prover/pool-prover.wasm", import.meta.url)));
  assert.equal(proverSha256(credit), CREDIT_PROVER_SHA256);
  await proveInWorker(worker, credit, { ...req, mode: 2 }, { expectedSha256: CREDIT_PROVER_SHA256.toUpperCase(), domain: null });
  assert.equal(posts, 1);
  // Node path: past the gate, the request itself is refused (no Merkle path), so nothing is proved here.
  const { noteTree: _t, leaves: _l, leafIndex: _i, ...noPath } = req;
  await assert.rejects(proveNode(credit, { ...noPath, mode: 2 }, { expectedSha256: CREDIT_PROVER_SHA256, domain: null }), (e: unknown) => e instanceof PoolError && e.code === "NEED_MERKLE_PATH");
});

test("pinned spend wasm still refuses a wrong program (domain check behind the pin check)", async () => {
  // The committed localnet spend wasm passes the localnet pin, so the deployment-domain check is what refuses it here.
  const wasm = new Uint8Array(readFileSync(new URL("../../../apps/web/public/prover/pool-spend-localnet.wasm", import.meta.url)));
  const sha = proverSha256(wasm);
  const other = new PublicKey(new Uint8Array(32).fill(0xbb));
  let posts = 0;
  const worker = { onmessage: null as ((ev: { data: unknown }) => void) | null, postMessage() { posts++; } };
  await assert.rejects(
    proveNode(wasm, sampleReq(), { expectedSha256: sha, domain: { programId: other, cluster: "localnet" } }),
    (e: unknown) => e instanceof PoolError && e.code === "PROVER_DOMAIN_MISMATCH",
  );
  await assert.rejects(
    proveInWorker(worker, wasm, sampleReq(), { expectedSha256: sha, domain: { programId: other, cluster: "localnet" } }),
    (e: unknown) => e instanceof PoolError && e.code === "PROVER_DOMAIN_MISMATCH",
  );
  assert.equal(posts, 0, "witness must not reach the worker");
  // CLI prover-check: same pinned file, wrong program on localnet -> domain mismatch (not the pin).
  const out: string[] = [];
  const deps: CliDeps = { stdout: (l) => out.push(l), stderr: () => {}, env: {}, readFile: () => wasm, writeFile: () => {}, randomBytes: (n) => new Uint8Array(n) };
  assert.equal(await runCli(["prover-check", "--wasm", "l.wasm", "--program", other.toBase58(), "--cluster", "localnet"], deps), 1);
  assert.equal(JSON.parse(out[0]!).error.code, "PROVER_DOMAIN_MISMATCH");
});
