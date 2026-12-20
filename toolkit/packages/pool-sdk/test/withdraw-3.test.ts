// Withdraw increment 3: trustless leaves snapshot (SDK + CLI + MCP).
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, Transaction, TransactionInstruction } from "@solana/web3.js";
import { base58, bytesEq, hex } from "../src/bytes.ts";
import { runCli, type CliDeps } from "../src/cli.ts";
import { PoolError } from "../src/errors.ts";
import { appendIx, depositIx } from "../src/instructions.ts";
import { floatPda, notetreePda } from "../src/layout.ts";
import { argvOf, handler, tools } from "../src/mcp.ts";
import { noteFromSeed } from "../src/note.ts";
import { NoteTree, pathForNote } from "../src/notetree.ts";
import { CLUSTER_GENESIS, POOL_PROGRAM_ID } from "../src/prover.ts";
import { decodeSnapshot, encodeSnapshot, loadLeaves } from "../src/snapshot.ts";
import { cappedFiles, patchProofRoot } from "./capped-fixture.ts";

const PROGRAM = new PublicKey(new Uint8Array(32).fill(0x9e));
const OTHER_PROGRAM = new PublicKey(new Uint8Array(32).fill(0x77));
const BH = "11111111111111111111111111111111";

function makeLeaf(n: number): Uint8Array {
  const seed = new Uint8Array(32);
  new DataView(seed.buffer).setUint32(0, n + 1, true);
  return noteFromSeed(seed, 10_000_000n).commitmentBytes;
}

function makeSnapshotFixture(leafCount = 3) {
  const leaves = Array.from({ length: leafCount }, (_, i) => makeLeaf(i));
  const tree = NoteTree.fromLeaves(leaves);
  const account = tree.encodeAccount();
  const root = tree.rootBytes();
  const encoded = encodeSnapshot({
    cluster: "localnet",
    programId: PROGRAM,
    slot: 1234,
    account,
    leaves,
  });
  return { leaves, tree, account, root, encoded };
}

test("snapshot encode/decode strictness: wrong version, cluster, program, or byte length refused with BAD_SNAPSHOT", () => {
  const f = makeSnapshotFixture(2);
  const decoded = decodeSnapshot(f.encoded, { cluster: "localnet", programId: PROGRAM });
  assert.equal(decoded.version, 1);
  assert.equal(decoded.cluster, "localnet");
  assert.equal(decoded.programId.toBase58(), PROGRAM.toBase58());
  assert.equal(decoded.slot, 1234);
  assert.equal(decoded.leaves.length, 2);
  assert.ok(bytesEq(decoded.account, f.account));

  const parsed = JSON.parse(f.encoded) as Record<string, unknown>;
  // Wrong version
  assert.throws(
    () => decodeSnapshot(JSON.stringify({ ...parsed, version: 2 })),
    (e: unknown) => e instanceof PoolError && e.code === "BAD_SNAPSHOT",
  );
  // Unknown cluster
  assert.throws(
    () => decodeSnapshot(JSON.stringify({ ...parsed, cluster: "testnet" })),
    (e: unknown) => e instanceof PoolError && e.code === "BAD_SNAPSHOT",
  );
  // Wrong expected cluster
  assert.throws(
    () => decodeSnapshot(f.encoded, { cluster: "devnet" }),
    (e: unknown) => e instanceof PoolError && e.code === "BAD_SNAPSHOT",
  );
  // Wrong expected program
  assert.throws(
    () => decodeSnapshot(f.encoded, { programId: OTHER_PROGRAM }),
    (e: unknown) => e instanceof PoolError && e.code === "BAD_SNAPSHOT",
  );
  // Wrong account length
  assert.throws(
    () => decodeSnapshot(JSON.stringify({ ...parsed, account: Buffer.alloc(100).toString("base64") })),
    (e: unknown) => e instanceof PoolError && e.code === "BAD_SNAPSHOT",
  );
  // Wrong leaf length (32 bytes instead of 36)
  assert.throws(
    () => decodeSnapshot(JSON.stringify({ ...parsed, leaves: [Buffer.alloc(32).toString("base64")] })),
    (e: unknown) => e instanceof PoolError && e.code === "BAD_SNAPSHOT",
  );
});

test("loadLeaves refuses changed, reordered, or missing leaves", () => {
  const f = makeSnapshotFixture(3);

  // Changed leaf (flip one bit in leaf 1)
  const changed = f.leaves.map((l) => l.slice());
  changed[1]![0] = (changed[1]![0]! ^ 1) & 0xff;
  const changedSnap = encodeSnapshot({ cluster: "localnet", programId: PROGRAM, slot: 1234, account: f.account, leaves: changed });
  assert.throws(
    () => loadLeaves(changedSnap, f.account, { cluster: "localnet", programId: PROGRAM }),
    (e: unknown) => e instanceof PoolError && (e.code === "TREE_MISMATCH" || e.code === "BAD_DEPOSIT"),
  );

  // Reordered leaves (swap 0 and 1)
  const reordered = [f.leaves[1]!, f.leaves[0]!, f.leaves[2]!];
  const reorderedSnap = encodeSnapshot({ cluster: "localnet", programId: PROGRAM, slot: 1234, account: f.account, leaves: reordered });
  assert.throws(
    () => loadLeaves(reorderedSnap, f.account, { cluster: "localnet", programId: PROGRAM }),
    (e: unknown) => e instanceof PoolError && e.code === "TREE_MISMATCH",
  );

  // Missing leaf (drop last leaf)
  const missing = f.leaves.slice(0, 2);
  const missingSnap = encodeSnapshot({ cluster: "localnet", programId: PROGRAM, slot: 1234, account: f.account, leaves: missing });
  assert.throws(
    () => loadLeaves(missingSnap, f.account, { cluster: "localnet", programId: PROGRAM }),
    (e: unknown) => e instanceof PoolError && e.code === "TREE_MISMATCH",
  );
});

test("loadLeaves accepts a snapshot root still in the live ring and refuses a root evicted from the ring", () => {
  const f = makeSnapshotFixture(3);
  const liveTree = NoteTree.fromLeaves(f.leaves);

  // Append 10 more leaves -> snapshot root is still inside the 256-root ring
  for (let i = 0; i < 10; i++) liveTree.append(makeLeaf(100 + i));
  const liveInRing = liveTree.encodeAccount();
  const loaded = loadLeaves(f.encoded, liveInRing, { cluster: "localnet", programId: PROGRAM });
  assert.equal(loaded.leaves.length, 3);
  assert.ok(bytesEq(loaded.root, f.root));
  assert.ok(bytesEq(loaded.account, f.account));
  // Proofs built from the loaded snapshot open to the snapshot root
  const path = pathForNote(loaded.account, loaded.leaves, 1);
  assert.ok(bytesEq(path.root, loaded.root));

  // Append 246 more leaves (total 256 appends after snapshot) -> snapshot root evicted from 256-slot ring
  for (let i = 10; i < 256; i++) liveTree.append(makeLeaf(100 + i));
  const liveEvicted = liveTree.encodeAccount();
  assert.throws(
    () => loadLeaves(f.encoded, liveEvicted, { cluster: "localnet", programId: PROGRAM }),
    (e: unknown) => e instanceof PoolError && e.code === "STALE_SNAPSHOT",
  );

  // Wrong cluster or program on decoded snapshot is also refused by loadLeaves
  const decoded = decodeSnapshot(f.encoded);
  assert.throws(
    () => loadLeaves(decoded, liveInRing, { cluster: "devnet", programId: PROGRAM }),
    (e: unknown) => e instanceof PoolError && e.code === "BAD_SNAPSHOT",
  );
  assert.throws(
    () => loadLeaves(decoded, liveInRing, { cluster: "localnet", programId: OTHER_PROGRAM }),
    (e: unknown) => e instanceof PoolError && e.code === "BAD_SNAPSHOT",
  );
});

test("CLI and MCP: leaves --snapshot-file from --rpc, and withdraw/transfer --snapshot-file", async () => {
  const payer = Keypair.generate().publicKey;
  const noteA = noteFromSeed(new Uint8Array(32).fill(11), 20_000_000n);
  const noteB = noteFromSeed(new Uint8Array(32).fill(22), 30_000_000n);
  const depA = depositIx(PROGRAM, payer, 20_000_000n, noteA.preBytes);
  const depB = depositIx(PROGRAM, payer, 30_000_000n, noteB.preBytes);
  const leafA = depA.data.subarray(45, 81);
  const leafB = depB.data.subarray(45, 81);

  let seq = 0;
  const mkTx = (ix: TransactionInstruction) => {
    const t = new Transaction({ feePayer: payer, recentBlockhash: BH }).add(ix);
    return {
      signature: `sig${++seq}`,
      slot: 100 + seq,
      wire: t.serialize({ requireAllSignatures: false, verifySignatures: false }),
      err: null,
    };
  };
  const txs = [mkTx(depA), mkTx(appendIx(PROGRAM, payer, leafA)), mkTx(depB), mkTx(appendIx(PROGRAM, payer, leafB))];
  const treeAcc = NoteTree.fromLeaves([leafA, leafB]).encodeAccount();
  const anchorSlot = txs.at(-1)!.slot;
  const treePda = notetreePda(PROGRAM).toBase58();

  const mockRpc = async (method: string, params: unknown[]): Promise<unknown> => {
    if (method === "getGenesisHash") return CLUSTER_GENESIS.localnet;
    if (method === "getAccountInfo" && params[0] === treePda) {
      return { context: { slot: anchorSlot }, value: { data: [Buffer.from(treeAcc).toString("base64"), "base64"] } };
    }
    if (method === "getSignaturesForAddress" && params[0] === treePda) {
      return [...txs].reverse().map((t) => ({ signature: t.signature, err: t.err, slot: t.slot }));
    }
    if (method === "getTransaction") {
      const t = txs.find((x) => x.signature === params[0])!;
      return {
        slot: t.slot,
        transaction: [Buffer.from(t.wire).toString("base64"), "base64"],
        meta: { err: t.err, innerInstructions: [] },
      };
    }
    throw new Error(`unexpected rpc: ${method}`);
  };

  const files: Record<string, Uint8Array> = {};
  const out: string[] = [];
  const deps: CliDeps = {
    stdout: (l) => out.push(l),
    stderr: () => undefined,
    env: {},
    readFile: (p) => {
      const f = files[p];
      if (!f) throw new Error(`ENOENT: ${p}`);
      return f;
    },
    writeFile: (p, d) => { files[p] = d; },
    randomBytes: (k) => new Uint8Array(k).fill(1),
    rpc: () => mockRpc,
  };

  // CLI leaves --snapshot-file --rpc
  const rc1 = await runCli(["leaves", "--program", PROGRAM.toBase58(), "--rpc", "http://127.0.0.1:27899", "--snapshot-file", "/snap.json"], deps);
  assert.equal(rc1, 0, out.at(-1));
  const res1 = JSON.parse(out.at(-1)!);
  assert.equal(res1.ok, true);
  assert.equal(res1.leaves, 2);
  assert.equal(res1.cluster, "localnet");
  assert.equal(res1.slot, anchorSlot);

  const loaded = loadLeaves(files["/snap.json"]!, treeAcc, { cluster: "localnet", programId: PROGRAM });
  assert.equal(loaded.leaves.length, 2);
  assert.ok(bytesEq(loaded.leaves[0]!, leafA));
  assert.ok(bytesEq(loaded.leaves[1]!, leafB));

  // MCP pool_leaves mirrors --snapshot-file and --rpc
  const mcp = handler(() => deps);
  const mcpLeaves = await mcp({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "pool_leaves", arguments: { program: PROGRAM.toBase58(), rpc: "http://127.0.0.1:27899", "snapshot-file": "/snap-mcp.json" } },
  }) as { result: { isError: boolean } };
  assert.equal(mcpLeaves.result.isError, false);
  assert.ok(bytesEq(files["/snap-mcp.json"]!, files["/snap.json"]!));

  // withdraw and transfer accept --snapshot-file (and refuse tampered/stale snapshots)
  const cap = cappedFiles(0);
  const patchedCap = patchProofRoot(cap.files["/pub"]!, cap.files["/setup"]!, loaded.root);
  Object.assign(files, cap.files, { "/pub": patchedCap.publicBin, "/setup": patchedCap.setupInput });
  files["/live"] = treeAcc;
  const relayer = Keypair.generate().publicKey;
  const rcW = await runCli([
    "withdraw", "--program", PROGRAM.toBase58(), "--recipient", cap.recipient.toBase58(),
    "--public-bin", "/pub", "--setup-input", "/setup", "--queries-dir", "/q",
    "--session-out", "/sess-w", "--upload-out", "/up-w", "--level", "medium", "--relayer", relayer.toBase58(),
    "--snapshot-file", "/snap.json", "--notetree-file", "/live", "--cluster", "localnet",
  ], deps);
  assert.equal(rcW, 0, out.at(-1));
  const resW = JSON.parse(out.at(-1)!);
  assert.equal(resW.snapshot.leaves, 2);
  assert.equal(resW.snapshot.root, hex(loaded.root));

  // Tampered snapshot refused by withdraw
  const badParsed = JSON.parse(new TextDecoder().decode(files["/snap.json"]!)) as { leaves: string[] };
  badParsed.leaves = [badParsed.leaves[1]!, badParsed.leaves[0]!];
  files["/bad-snap.json"] = new TextEncoder().encode(JSON.stringify(badParsed));
  const rcBad = await runCli([
    "withdraw", "--program", PROGRAM.toBase58(), "--recipient", cap.recipient.toBase58(),
    "--public-bin", "/pub", "--setup-input", "/setup", "--queries-dir", "/q",
    "--session-out", "/sess-w2", "--upload-out", "/up-w2", "--level", "medium", "--relayer", relayer.toBase58(),
    "--snapshot-file", "/bad-snap.json", "--notetree-file", "/live", "--cluster", "localnet",
  ], deps);
  assert.equal(rcBad, 1);
  assert.equal(JSON.parse(out.at(-1)!).error.code, "TREE_MISMATCH");

  // MCP mirrors snapshot-file on pool_withdraw and pool_transfer and refuses rpc on withdraw
  assert.ok(tools().find((t) => t.name === "pool_withdraw")!.inputSchema.properties && "snapshot-file" in (tools().find((t) => t.name === "pool_withdraw")!.inputSchema.properties as Record<string, unknown>));
  assert.ok("snapshot-file" in (tools().find((t) => t.name === "pool_transfer")!.inputSchema.properties as Record<string, unknown>));
  assert.throws(() => argvOf("withdraw", { rpc: "http://127.0.0.1:27899" }), /does not send or open a connection/);

  // Verify transfer --snapshot-file rejects wrong cluster (audit r18 reviewer M2 L2: devnet's pinned program, so the plan
  // gets past the program pin to the snapshot check; another program on devnet is BAD_PROGRAM before it)
  const DEVNET_POOL = new PublicKey(POOL_PROGRAM_ID.devnet!);
  const rcTBad = await runCli([
    "transfer", "--program", DEVNET_POOL.toBase58(), "--payer", payer.toBase58(), "--recipient", floatPda(DEVNET_POOL).toBase58(),
    "--public-bin", "/pub", "--setup-input", "/setup", "--queries-dir", "/q",
    "--session-out", "/sess-t", "--level", "low", "--capped",
    "--snapshot-file", "/snap.json", "--cluster", "devnet",
  ], deps);
  assert.equal(rcTBad, 1);
  assert.equal(JSON.parse(out.at(-1)!).error.code, "BAD_SNAPSHOT");
});
