import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PublicKey } from "@solana/web3.js";
import { hex } from "../src/bytes.ts";
import { runCli, type CliDeps } from "../src/cli.ts";
import { CREDIT_MODE, CREDIT_PROVER_SHA256 } from "../src/credit.ts";
import { PoolError } from "../src/errors.ts";
import { handler } from "../src/mcp.ts";
import { noteFromSeed } from "../src/note.ts";
import { NoteTree } from "../src/notetree.ts";
import {
  CLUSTER_GENESIS,
  POOL_SPEND_PROVER_SHA256,
  loadWasmFromBytes,
  proveInWorker,
  proveNode,
  proverSha256,
  readWasmDomain,
} from "../src/prover.ts";

const LOCALNET_PID = new PublicKey("BgBhcaacS7vo3JXBvCYAyJwXa6EoR3UZHUJgD45f3dxh");
const DEVNET_PID = new PublicKey("9wbM1GeY7ZB1ixBPLKJ2EjBRgBcX2NHQxxQkY4Eh2Xy6");
const MAINNET_PID = new PublicKey("2v5Bpm3wuVuFfUSvxPykxEY2mWLbVmMwryaVy6JkRLYg");

const PROVER_DIR = new URL("../../../apps/web/public/prover/", import.meta.url);
const LOCALNET_WASM = new Uint8Array(readFileSync(new URL("pool-spend-localnet.wasm", PROVER_DIR)));
const DEVNET_WASM = new Uint8Array(readFileSync(new URL("pool-spend-devnet.wasm", PROVER_DIR)));
const CREDIT_WASM = new Uint8Array(readFileSync(new URL("pool-prover.wasm", PROVER_DIR)));
const MAINNET_WASM = new Uint8Array(readFileSync(new URL("pool-spend-mainnet-beta.wasm", PROVER_DIR)));

function sampleSpendReq() {
  const seed = new Uint8Array(32).fill(0x22);
  const note = noteFromSeed(seed, 10n);
  const tree = NoteTree.empty();
  tree.append(note.commitmentBytes);
  return {
    witnessSeed: seed,
    osRand: new Uint8Array(32).fill(3),
    recipient: new Uint8Array(32).fill(4),
    vIn: 10n,
    pubAmount: 10n,
    pubSign: 0 as const,
    noteTree: tree.encodeAccount(),
    leaves: [note.commitmentBytes],
    leafIndex: 0,
  };
}

function makeDeps(out: string[]): CliDeps {
  const files: Record<string, Uint8Array> = {
    "localnet.wasm": LOCALNET_WASM,
    "devnet.wasm": DEVNET_WASM,
    "credit.wasm": CREDIT_WASM,
    "mainnet.wasm": MAINNET_WASM,
  };
  return {
    stdout: (l) => out.push(l),
    stderr: () => {},
    env: {},
    readFile: (p) => {
      const f = files[p];
      if (!f) throw new Error(`missing ${p}`);
      return f;
    },
    writeFile: () => {},
    randomBytes: (n) => new Uint8Array(n),
  };
}

test("withdraw-2: POOL_SPEND_PROVER_SHA256 pins localnet, devnet and (r18) mainnet-beta; localnet spend = credit build (r8 L2)", () => {
  assert.equal(POOL_SPEND_PROVER_SHA256["mainnet-beta"], proverSha256(MAINNET_WASM));
  assert.equal(POOL_SPEND_PROVER_SHA256["mainnet-beta"], "62d724ac605a78121a7c4f55c21ae2cc9a3118d4d7e0c9b6d3f52e7a5a4df0ce");
  assert.equal(POOL_SPEND_PROVER_SHA256.localnet, proverSha256(LOCALNET_WASM));
  assert.equal(POOL_SPEND_PROVER_SHA256.devnet, proverSha256(DEVNET_WASM));
  assert.equal(proverSha256(CREDIT_WASM), CREDIT_PROVER_SHA256);
  assert.notEqual(POOL_SPEND_PROVER_SHA256.localnet, POOL_SPEND_PROVER_SHA256.devnet);
  // build-wasm-pinned.sh makes one localnet program for both roles: same crate, commits, cluster and program id.
  assert.equal(POOL_SPEND_PROVER_SHA256.localnet, CREDIT_PROVER_SHA256);
  assert.notEqual(POOL_SPEND_PROVER_SHA256.devnet, CREDIT_PROVER_SHA256);
});

test("withdraw-2: wasm_domain() of localnet and devnet spend files names the right program id and cluster", async () => {
  const expLocal = await loadWasmFromBytes(LOCALNET_WASM, {
    expectedSha256: POOL_SPEND_PROVER_SHA256.localnet!,
    domain: { programId: LOCALNET_PID, cluster: "localnet" },
  });
  const domLocal = readWasmDomain(expLocal);
  assert.equal(domLocal.cluster, "localnet");
  assert.equal(domLocal.genesis, CLUSTER_GENESIS.localnet);
  assert.equal(domLocal.programIdHex, hex(LOCALNET_PID.toBytes()));

  const expDev = await loadWasmFromBytes(DEVNET_WASM, {
    expectedSha256: POOL_SPEND_PROVER_SHA256.devnet!,
    domain: { programId: DEVNET_PID, cluster: "devnet" },
  });
  const domDev = readWasmDomain(expDev);
  assert.equal(domDev.cluster, "devnet");
  assert.equal(domDev.genesis, CLUSTER_GENESIS.devnet);
  assert.equal(domDev.programIdHex, hex(DEVNET_PID.toBytes()));
});

test("withdraw-2: CLI prover-check and MCP pool_prover_check pass per cluster and fail across clusters, credit wasm, and mainnet", async () => {
  const out: string[] = [];
  const deps = makeDeps(out);

  // CLI: localnet passes
  assert.equal(await runCli(["prover-check", "--wasm", "localnet.wasm", "--program", LOCALNET_PID.toBase58(), "--cluster", "localnet"], deps), 0);
  const locRes = JSON.parse(out.pop()!);
  assert.equal(locRes.ok, true);
  assert.equal(locRes.sha256, POOL_SPEND_PROVER_SHA256.localnet);
  assert.equal(locRes.domain.cluster, "localnet");
  assert.equal(locRes.domain.programIdHex, hex(LOCALNET_PID.toBytes()));

  // CLI: devnet passes
  assert.equal(await runCli(["prover-check", "--wasm", "devnet.wasm", "--program", DEVNET_PID.toBase58(), "--cluster", "devnet"], deps), 0);
  const devRes = JSON.parse(out.pop()!);
  assert.equal(devRes.ok, true);
  assert.equal(devRes.sha256, POOL_SPEND_PROVER_SHA256.devnet);
  assert.equal(devRes.domain.cluster, "devnet");
  assert.equal(devRes.domain.programIdHex, hex(DEVNET_PID.toBytes()));

  // CLI: cross-cluster fails
  assert.equal(await runCli(["prover-check", "--wasm", "localnet.wasm", "--program", DEVNET_PID.toBase58(), "--cluster", "devnet"], deps), 1);
  assert.equal(JSON.parse(out.pop()!).error.code, "PROVER_WASM_PIN");

  assert.equal(await runCli(["prover-check", "--wasm", "devnet.wasm", "--program", LOCALNET_PID.toBase58(), "--cluster", "localnet"], deps), 1);
  assert.equal(JSON.parse(out.pop()!).error.code, "PROVER_WASM_PIN");

  // CLI: the credit file is the localnet spend program (passes there), and is refused for devnet by the devnet pin
  assert.equal(await runCli(["prover-check", "--wasm", "credit.wasm", "--program", LOCALNET_PID.toBase58(), "--cluster", "localnet"], deps), 0);
  assert.equal(JSON.parse(out.pop()!).domain.cluster, "localnet");
  assert.equal(await runCli(["prover-check", "--wasm", "credit.wasm", "--program", DEVNET_PID.toBase58(), "--cluster", "devnet"], deps), 1);
  assert.equal(JSON.parse(out.pop()!).error.code, "PROVER_WASM_PIN");

  // CLI: mainnet-beta (r18): its pinned file on 2v5B passes; another file is refused by the pin, another program by the
  // program pin (POOL_PROGRAM_ID) before any file is read
  assert.equal(await runCli(["prover-check", "--wasm", "mainnet.wasm", "--program", MAINNET_PID.toBase58(), "--cluster", "mainnet-beta"], deps), 0);
  const mainRes = JSON.parse(out.pop()!);
  assert.equal(mainRes.domain.cluster, "mainnet-beta");
  assert.equal(mainRes.domain.programIdHex, hex(MAINNET_PID.toBytes()));
  assert.equal(await runCli(["prover-check", "--wasm", "localnet.wasm", "--program", MAINNET_PID.toBase58(), "--cluster", "mainnet-beta"], deps), 1);
  assert.equal(JSON.parse(out.pop()!).error.code, "PROVER_WASM_PIN");
  assert.equal(await runCli(["prover-check", "--wasm", "mainnet.wasm", "--program", LOCALNET_PID.toBase58(), "--cluster", "mainnet-beta"], deps), 1);
  assert.equal(JSON.parse(out.pop()!).error.code, "BAD_PROGRAM");
  assert.equal(await runCli(["prover-check", "--wasm", "mainnet.wasm", "--program", MAINNET_PID.toBase58(), "--cluster", "devnet"], deps), 1);
  assert.equal(JSON.parse(out.pop()!).error.code, "BAD_PROGRAM");

  // MCP: pool_prover_check mirrors CLI for both clusters and fails across clusters
  const mcp = handler((line) => ({ ...makeDeps([]), stdout: line }));
  const mcpOkLocal = await mcp({
    jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: "pool_prover_check", arguments: { wasm: "localnet.wasm", program: LOCALNET_PID.toBase58(), cluster: "localnet" } },
  });
  const mcpLocalBody = JSON.parse(((mcpOkLocal as { result: { content: { text: string }[] } }).result.content[0]!).text);
  assert.equal(mcpLocalBody.ok, true);
  assert.equal(mcpLocalBody.domain.cluster, "localnet");

  const mcpOkDev = await mcp({
    jsonrpc: "2.0", id: 2, method: "tools/call",
    params: { name: "pool_prover_check", arguments: { wasm: "devnet.wasm", program: DEVNET_PID.toBase58(), cluster: "devnet" } },
  });
  const mcpDevBody = JSON.parse(((mcpOkDev as { result: { content: { text: string }[] } }).result.content[0]!).text);
  assert.equal(mcpDevBody.ok, true);
  assert.equal(mcpDevBody.domain.cluster, "devnet");

  const mcpCross = await mcp({
    jsonrpc: "2.0", id: 3, method: "tools/call",
    params: { name: "pool_prover_check", arguments: { wasm: "localnet.wasm", program: DEVNET_PID.toBase58(), cluster: "devnet" } },
  });
  assert.equal((mcpCross as { result: { isError: boolean } }).result.isError, true);
});

test("withdraw-2: proveNode and proveInWorker enforce cluster pin and domain for a spend; credit bytes only where they are that cluster's pin", async () => {
  let posts = 0;
  const worker = {
    onmessage: null as ((ev: { data: unknown }) => void) | null,
    postMessage() {
      posts++;
      this.onmessage?.({
        data: {
          ok: true,
          bundle: {
            proof: new Uint8Array(), publicBin: new Uint8Array(), setupInput: new Uint8Array(),
            streamSetup: new Uint8Array(), queries: [], capProofs: [], cappedQueries: [],
          },
        },
      });
    },
  };
  const req = sampleSpendReq();
  const isPinErr = (e: unknown) => e instanceof PoolError && e.code === "PROVER_WASM_PIN";
  const isDomainErr = (e: unknown) => e instanceof PoolError && e.code === "PROVER_DOMAIN_MISSING";

  // A spend never proves without a domain, whatever the bytes (mode undefined and mode 1)
  for (const r of [req, { ...req, mode: 1 as const }]) {
    await assert.rejects(proveNode(CREDIT_WASM, r, { expectedSha256: CREDIT_PROVER_SHA256, domain: null }), isDomainErr);
    await assert.rejects(proveInWorker(worker, CREDIT_WASM, r, { expectedSha256: CREDIT_PROVER_SHA256, domain: null }), isDomainErr);
    // The credit file on another cluster: refused by that cluster's pin before any wasm call
    await assert.rejects(
      proveNode(CREDIT_WASM, r, { expectedSha256: CREDIT_PROVER_SHA256, domain: { programId: DEVNET_PID, cluster: "devnet" } }),
      isPinErr,
    );
    await assert.rejects(
      proveInWorker(worker, CREDIT_WASM, r, { expectedSha256: CREDIT_PROVER_SHA256, domain: { programId: DEVNET_PID, cluster: "devnet" } }),
      isPinErr,
    );
    // Right pin, wrong program id in the domain: wasm_domain() refuses it
    await assert.rejects(
      proveInWorker(worker, LOCALNET_WASM, r, { expectedSha256: POOL_SPEND_PROVER_SHA256.localnet!, domain: { programId: DEVNET_PID, cluster: "localnet" } }),
      (e: unknown) => e instanceof PoolError && e.code !== "PROVER_WASM_PIN" && /domain|program/i.test(`${e.code} ${e.message}`),
    );
  }

  // Wrong-cluster wasm refused even when caller passes that wasm's own sha as expectedSha256
  await assert.rejects(
    proveNode(LOCALNET_WASM, req, { expectedSha256: POOL_SPEND_PROVER_SHA256.localnet!, domain: { programId: DEVNET_PID, cluster: "devnet" } }),
    isPinErr,
  );
  await assert.rejects(
    proveInWorker(worker, LOCALNET_WASM, req, { expectedSha256: POOL_SPEND_PROVER_SHA256.localnet!, domain: { programId: DEVNET_PID, cluster: "devnet" } }),
    isPinErr,
  );
  await assert.rejects(
    proveNode(DEVNET_WASM, req, { expectedSha256: POOL_SPEND_PROVER_SHA256.devnet!, domain: { programId: LOCALNET_PID, cluster: "localnet" } }),
    isPinErr,
  );
  await assert.rejects(
    proveInWorker(worker, DEVNET_WASM, req, { expectedSha256: POOL_SPEND_PROVER_SHA256.devnet!, domain: { programId: LOCALNET_PID, cluster: "localnet" } }),
    isPinErr,
  );

  // Mainnet-beta has null pin -> refused
  await assert.rejects(
    proveNode(LOCALNET_WASM, req, { expectedSha256: POOL_SPEND_PROVER_SHA256.localnet!, domain: { programId: LOCALNET_PID, cluster: "mainnet-beta" } }),
    isPinErr,
  );
  await assert.rejects(
    proveInWorker(worker, LOCALNET_WASM, req, { expectedSha256: POOL_SPEND_PROVER_SHA256.localnet!, domain: { programId: LOCALNET_PID, cluster: "mainnet-beta" } }),
    isPinErr,
  );

  assert.equal(posts, 0, "witness must never reach worker on any pin/cluster/domain refusal");

  // r8 L2: the credit file with the localnet domain is exactly the localnet spend pin, so it reaches the worker
  // (only after the domain check), and the Node path gets past every pin check to the request check (no proof made).
  await proveInWorker(worker, CREDIT_WASM, req, { expectedSha256: CREDIT_PROVER_SHA256, domain: { programId: LOCALNET_PID, cluster: "localnet" } });
  assert.equal(posts, 1);
  await assert.rejects(
    proveNode(CREDIT_WASM, { ...req, witnessSeed: new Uint8Array(31) }, { expectedSha256: CREDIT_PROVER_SHA256, domain: { programId: LOCALNET_PID, cluster: "localnet" } }),
    (e: unknown) => e instanceof Error && !isPinErr(e) && !isDomainErr(e),
  );

  // Matching cluster pin passes proveInWorker
  await proveInWorker(worker, LOCALNET_WASM, req, {
    expectedSha256: POOL_SPEND_PROVER_SHA256.localnet!,
    domain: { programId: LOCALNET_PID, cluster: "localnet" },
  });
  await proveInWorker(worker, DEVNET_WASM, req, {
    expectedSha256: POOL_SPEND_PROVER_SHA256.devnet!,
    domain: { programId: DEVNET_PID, cluster: "devnet" },
  });
  // Credit wasm still works for a credit proof (mode 2)
  await proveInWorker(worker, CREDIT_WASM, { ...req, mode: CREDIT_MODE }, {
    expectedSha256: CREDIT_PROVER_SHA256,
    domain: null,
  });
  assert.equal(posts, 4);
});
