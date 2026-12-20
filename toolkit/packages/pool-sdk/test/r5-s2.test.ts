// V7 round 5 (audit-loop/v7-r5/reviewer-S2.md S2-M1, S2-M2, S2-L3, S2-L4; reviewer-S4.md S4-02, S4-07): every deposit and
// note top-up planner takes the V7 routing (active tree, fee wallet) on the CLI and MCP; the relay route keeps the
// direct planner's checks; help names the fee wallet.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { Keypair, PublicKey } from "@solana/web3.js";
import { CONFIG_BYTES, CONFIG_FEE_DEST_OFF, CONFIG_GOVERNANCE_OFF, POOL_ACTIVE_OFF, floatPda, notetreePda } from "../src/index.ts";
import { HELP, ROUTING_TEXT, runCli, type CliDeps } from "../src/cli.ts";
import { argvOf } from "../src/mcp.ts";
import { decodeSession } from "../src/session.ts";
import { buildRelayPlan } from "../src/relay-plan.ts";
import { bundle, PROGRAM } from "./r1-chain.ts";

const FEE = Keypair.fromSeed(new Uint8Array(32).fill(0x44)).publicKey;
const GOV = new PublicKey(new Uint8Array(32).fill(0x77));

function poolAcct(active: number): Uint8Array {
  const p = new Uint8Array(104), v = new DataView(p.buffer);
  p[0] = 1; v.setUint32(POOL_ACTIVE_OFF, active, true);
  return p;
}
function configAcct(fee: PublicKey): Uint8Array {
  const c = new Uint8Array(CONFIG_BYTES);
  c[0] = 2; c.set(GOV.toBytes(), CONFIG_GOVERNANCE_OFF); c.set(fee.toBytes(), CONFIG_FEE_DEST_OFF);
  return c;
}
function mem(files: Record<string, Uint8Array>) {
  const out: string[] = [];
  let k = 0;
  const deps: CliDeps = {
    stdout: (l) => out.push(l), stderr: () => {}, env: { POOL_PASSPHRASE: "pw" },
    readFile: (p) => { const f = files[p]; if (!f) throw new Error(`missing ${p}`); return f; },
    writeFile: (p, d) => { files[p] = d; }, randomBytes: (n) => new Uint8Array(n).fill(++k),
  };
  return { deps, out };
}

test("S2-M1: anon-deposit takes --pool-file and --config-file: op 55 names the fee wallet and the active tree", async () => {
  const programId = new PublicKey(new Uint8Array(32).fill(0x9e)), payer = Keypair.generate().publicKey;
  const files: Record<string, Uint8Array> = { "/pool": poolAcct(1), "/cfg": configAcct(FEE) };
  const { deps, out } = mem(files);
  const argv = ["anon-deposit", "--init", "--store", "/s", "--words-out", "/w", "--program", programId.toBase58(), "--payer", payer.toBase58(),
    "--session-out", "/dep", "--pool-file", "/pool", "--config-file", "/cfg", "--argon-m", "32", "--argon-t", "1", "--argon-p", "1"];
  assert.equal(await runCli(argv, deps), 0, out.at(-1));
  const s = decodeSession(new TextDecoder().decode(files["/dep"]!));
  const append = s.txs.flatMap((t) => t.ixs).find((ix) => ix.op === 55)!;
  assert.equal(append.accounts.length, 8, "self-paid, routed: 8 accounts");
  assert.equal(append.accounts[4]!.pubkey, FEE.toBase58(), "the fee wallet is the fee sink");
  assert.equal(append.accounts[7]!.pubkey, notetreePda(programId, 1).toBase58(), "the active tree trails");
  assert.doesNotThrow(() => argvOf("anon-deposit", { store: "/s", "pool-file": "/pool", "config-file": "/cfg" }));
  assert.match(HELP["anon-deposit"]!, /--pool-file .*--config-file/);
});

test("S2-M2: MCP topup takes pool-file, config-file and note-tree; topup help carries the routing text", () => {
  assert.doesNotThrow(() => argvOf("topup", { program: PROGRAM.toBase58(), "pool-file": "/p", "config-file": "/c", "note-tree": "1" }));
  assert.ok(HELP.topup!.includes(ROUTING_TEXT));
});

test("S2-L4 / S4-02: topup and withdraw help name the fee wallet, not only the Float", () => {
  for (const c of ["topup", "withdraw"]) {
    assert.doesNotMatch(HELP[c]!, /Pays 0\.0001 SOL to the float/, c);
    assert.match(HELP[c]!, /fee wallet, or the Float while none is set/, c);
  }
});

test("S2-L3: the relay route checks --note-nullifier and the private-transfer recipient like the direct planner", () => {
  const payer = Keypair.generate().publicKey, b = bundle();
  assert.throws(() => buildRelayPlan({ programId: PROGRAM, payer, kind: "withdraw", ...b, noteNullifierHash: new Uint8Array(32).fill(9) }), /PROOF_NULLIFIER_MISMATCH|nullifier hash/);
  assert.doesNotThrow(() => buildRelayPlan({ programId: PROGRAM, payer, kind: "withdraw", ...b }));
  assert.throws(() => buildRelayPlan({ programId: PROGRAM, payer, kind: "transfer", ...b }), (e: { code?: string }) => e.code === "FEE_ONLY_ACCOUNT");
  assert.notEqual(b.recipient.toBase58(), floatPda(PROGRAM).toBase58());
});

// The relayer rebuilds the plan with no contribution and checks the amount against the live Config (admission.ts
// RELAY_BIRTH), so the planner's amount floor applies only when the caller passes the Config's contribution: a lowered
// op 60 contribution must not be refused with the launch default.
test("S2-L3: the relay amount floor uses the contribution the caller passes, never a default", () => {
  const payer = Keypair.generate().publicKey, b = bundle();
  const pub = b.publicBin.slice(), setup = b.setupInput.slice(), pv = new DataView(pub.buffer), sv = new DataView(setup.buffer);
  for (let j = 0; j < 4; j++) { const limb = Number((60_000n >> BigInt(16 * j)) & 65535n); pv.setBigUint64((44 + j) * 8, BigInt(limb), true); sv.setUint32(setup.length - 196 + (44 + j) * 4, limb, true); }
  const small = { ...b, publicBin: pub, setupInput: setup };
  assert.doesNotThrow(() => buildRelayPlan({ programId: PROGRAM, payer, kind: "withdraw", ...small }));
  assert.doesNotThrow(() => buildRelayPlan({ programId: PROGRAM, payer, kind: "withdraw", ...small, contributionLamports: 50_000n }));
  assert.throws(() => buildRelayPlan({ programId: PROGRAM, payer, kind: "withdraw", ...small, contributionLamports: 100_000n }), (e: { code?: string }) => e.code === "BELOW_MIN_EXIT");
});

// S2-F2: derive the live guard ids from the checked-in Codama IDL (and from pool/program/src/lifecycle.rs whenever present)
// instead of maintaining a hand-copied list.
function liveGuardsFromIdlAndSource(): number[] {
  const idlPath = resolve(import.meta.dirname, "../idl/redacted-pq-pool.codama.json");
  const idl = JSON.parse(readFileSync(idlPath, "utf8")) as { program: { errors: { code: number }[] } };
  const guards = new Set<number>(idl.program.errors.map((e) => e.code).filter((c) => c > 100).map((c) => c - 100));
  assert.ok(guards.size >= 90, `expected live guards from ${idlPath}, got ${guards.size}`);
  const srcPath = process.env.POOL_LIFECYCLE_RS ?? resolve(import.meta.dirname, "../../../../pool/program/src/lifecycle.rs");
  if (existsSync(srcPath)) {
    const src = readFileSync(srcPath, "utf8");
    const named = [...src.matchAll(/const\s+G_[A-Z0-9_]+\s*:\s*u32\s*=\s*(\d+)\s*;/g)].map((m) => Number(m[1]));
    assert.ok(named.length >= 50, `expected const G_* guards from ${srcPath}, got ${named.length}`);
    for (const g of named) guards.add(g);
  }
  return [...guards].sort((a, b) => a - b);
}

test("S2-L1 / S2-F2 / S4-10 / reviewer L-2: every live pool guard decodes to its own name and words, guard 53 per op, retired ids say so", async () => {
  const { errorFromCustom } = await import("../src/errors.ts");
  for (const g of liveGuardsFromIdlAndSource()) {
    const e = errorFromCustom(100 + g);
    assert.notEqual(e.code, "PROGRAM_GUARD", `guard ${g}`);
    assert.doesNotMatch(e.message, /Custom\(\d+\), guard/, `guard ${g}`);
  }
  for (const g of [16, 32, 34, 35, 71, 77, 83]) assert.equal(errorFromCustom(100 + g).code, "RETIRED_GUARD", `guard ${g}`);
  assert.match(errorFromCustom(153, 51).message, /Float withdrawal/);
  assert.match(errorFromCustom(153, 50).message, /value cap raise/);
  assert.match(errorFromCustom(137).message, /4 accounts/);
  assert.doesNotMatch(errorFromCustom(168).message, /9000 slots/);
});

test("S2-L4: splitExit and checkExitIntent use the pool's contribution when given (op 60 may change it)", async () => {
  const { splitExit } = await import("../src/anon.ts");
  const rent = { recordRentLamports: 1_120_560n, emptyAccountRentLamports: 890_880n };
  const base = splitExit(1_000_000_000n, 100_000_000n, rent);
  assert.equal(base.floatFee, 100_000n);
  const raised = splitExit(1_000_000_000n, 100_000_000n, { ...rent, contributionLamports: 250_000n });
  assert.equal(raised.floatFee, 250_000n);
  assert.equal(raised.pubAmount - base.pubAmount, 150_000n);
});

// Round 5 (reviewer S4-09): a docs/plan contract with a Config whose fee is not the launch value: anon-exit plans with it,
// and the help says the launch value is a launch value.
test("S4-09: anon-exit --config-file plans with the pool's configured note action fee", async () => {
  const { planDepositNote, emptyPlaintext, confirmDeposit, encryptStore, CONFIG_CONTRIB_OFF, NOTE_ACTION_FEE_TEXT } = await import("../src/index.ts");
  const random = (n: number) => new Uint8Array(n).fill(7);
  const dep = planDepositNote(emptyPlaintext(new Uint8Array(32).fill(6)), { lamports: 1_000_000_000n, level: "low", depositWallet: new PublicKey(new Uint8Array(32).fill(21)), random });
  const cfg = configAcct(FEE); new DataView(cfg.buffer).setBigUint64(CONFIG_CONTRIB_OFF, 250_000n, true);
  const files: Record<string, Uint8Array> = { "/s": await encryptStore(confirmDeposit(dep.plain, dep.note.id, 1), "pw", { m: 32, t: 1, p: 1 }), "/acct": new TextEncoder().encode("null"), "/cfg": cfg };
  const run = async (extra: Record<string, string>) => {
    let out = "";
    const code = await runCli(argvOf("anon-exit", { store: "/s", note: dep.note.id, recipient: new PublicKey(new Uint8Array(32).fill(31)).toBase58(), "recipient-account-file": "/acct",
      relayer: new PublicKey(new Uint8Array(32).fill(41)).toBase58(), lamports: "100000000", program: PROGRAM.toBase58(), "intent-out": "/i", "record-rent": "1120560", "empty-rent": "890880", ...extra }), {
      stdout: (l) => { out = l; }, stderr: () => {}, env: { POOL_PASSPHRASE: "pw" },
      readFile: (p) => { if (!files[p]) throw new Error(`missing ${p}`); return files[p]!; }, writeFile: (p, d) => { files[p] = d; }, randomBytes: random });
    return { code, body: code === 0 ? JSON.parse(out) : null, intent: code === 0 ? JSON.parse(new TextDecoder().decode(files["/i"]!)) : out };
  };
  const launch = await run({});
  assert.equal(launch.code, 0, String(launch.intent)); assert.equal(launch.intent.floatFee, "100000");
  assert.equal(launch.body.floatFeeLamports, "100000");
  files["/s"] = await encryptStore(confirmDeposit(dep.plain, dep.note.id, 1), "pw", { m: 32, t: 1, p: 1 });
  const set = await run({ "config-file": "/cfg" });
  assert.equal(set.code, 0, String(set.intent)); assert.equal(set.intent.floatFee, "250000");
  assert.equal(set.body.floatFeeLamports, "250000");
  assert.equal(set.body.noteActionFeeLamports, "250000");
  assert.equal(set.body.split.floatFee, "250000");
  assert.match(NOTE_ACTION_FEE_TEXT, /^At launch, 0\.0001 SOL per note action/);
  assert.match(HELP["anon-exit"]!, /0\.0001 SOL at launch; pass --config-file/);
});

test("S2-F1: withdraw (direct & relay) and shield read live Config contribution from --config-file", async () => {
  const { CONFIG_CONTRIB_OFF } = await import("../src/index.ts");
  const payer = Keypair.generate().publicKey, b = bundle();
  const cfg = configAcct(FEE);
  new DataView(cfg.buffer).setBigUint64(CONFIG_CONTRIB_OFF, 250_000n, true);
  const mkPub = (amt: bigint) => {
    const pub = b.publicBin.slice(), setup = b.setupInput.slice();
    const pv = new DataView(pub.buffer), sv = new DataView(setup.buffer);
    for (let j = 0; j < 4; j++) {
      const limb = Number((amt >> BigInt(16 * j)) & 65535n);
      pv.setBigUint64((44 + j) * 8, BigInt(limb), true);
      sv.setUint32(setup.length - 196 + (44 + j) * 4, limb, true);
    }
    return { pub, setup };
  };
  const runWithdraw = async (amt: bigint, extra: string[] = []) => {
    const { pub, setup } = mkPub(amt);
    const files: Record<string, Uint8Array> = { "/pub": pub, "/setup": setup, "/cfg": cfg };
    for (let i = 0; i < 42; i++) files[`/q/query-${String(i).padStart(2, "0")}.bin`] = new Uint8Array(64).fill(1);
    for (let t = 0; t < 5; t++) files[`/q/cap/tree-${t}.bin`] = b.queries[t]!;
    for (let i = 0; i < 42; i++) files[`/q/capped/query-${String(i).padStart(2, "0")}.bin`] = b.queries[5 + i]!;
    const { deps, out } = mem(files);
    const code = await runCli([
      "withdraw", "--program", PROGRAM.toBase58(), "--payer", payer.toBase58(), "--recipient", b.recipient.toBase58(),
      "--public-bin", "/pub", "--setup-input", "/setup", "--queries-dir", "/q", "--session-out", "/out",
      "--level", "low", "--config-file", "/cfg", ...extra,
    ], deps);
    return { code, body: JSON.parse(out.at(-1)!) };
  };
  // Direct withdraw with 150,000 against 250,000 Config is BELOW_MIN_EXIT; 250,000 plans.
  const lowDirect = await runWithdraw(150_000n);
  assert.equal(lowDirect.code, 1);
  assert.equal(lowDirect.body.error.code, "BELOW_MIN_EXIT");
  const okDirect = await runWithdraw(250_000n);
  assert.equal(okDirect.code, 0, JSON.stringify(okDirect.body));
  // Capped (relay-plan) withdraw with 150,000 against 250,000 Config is also BELOW_MIN_EXIT; 250,000 plans.
  const lowCapped = await runWithdraw(150_000n, ["--capped"]);
  assert.equal(lowCapped.code, 1);
  assert.equal(lowCapped.body.error.code, "BELOW_MIN_EXIT");
  const okCapped = await runWithdraw(250_000n, ["--capped"]);
  assert.equal(okCapped.code, 0, JSON.stringify(okCapped.body));
  // shield reports the live Config escrow/noteActionFeeLamports.
  const files: Record<string, Uint8Array> = { "/cfg": cfg };
  const { deps, out } = mem(files);
  const sh = await runCli(["shield", "--program", PROGRAM.toBase58(), "--payer", payer.toBase58(), "--lamports", "100000000", "--pre", "11".repeat(36), "--session-out", "/s", "--config-file", "/cfg"], deps);
  assert.equal(sh, 0, out.at(-1));
  const shBody = JSON.parse(out.at(-1)!);
  assert.equal(shBody.noteActionFeeLamports, "250000");
  assert.equal(shBody.escrowLamports, "250000");
  assert.match(ROUTING_TEXT, /launch 0\.0001 SOL note action fee/);
});

test("S2-03: CLI and MCP support immediate relayed withdrawal (--level low --relay) with 0 later notes and plain privacy text", async () => {
  const { routeFor } = await import("../src/relay.ts");
  const { encodeSnapshot } = await import("../src/snapshot.ts");
  const { NoteTree } = await import("../src/notetree.ts");
  const { patchProofRoot } = await import("./capped-fixture.ts");
  assert.equal(routeFor("low", "withdraw", { relay: true }), "relay");
  assert.equal(routeFor("low", "withdraw"), "direct");
  const relayer = Keypair.generate().publicKey, b = bundle();
  // Build a 1-leaf note tree (0 notes after leaf 0) containing the proof's root
  const leaf = new Uint8Array(36).fill(0x22);
  const nt = NoteTree.fromLeaves([leaf]);
  const { publicBin: pub, setupInput: setup } = patchProofRoot(b.publicBin, b.setupInput, nt.rootBytes());
  const snap = new TextEncoder().encode(encodeSnapshot({ cluster: "localnet", programId: PROGRAM, slot: 10, leaves: [leaf], account: nt.encodeAccount() }));
  const files: Record<string, Uint8Array> = { "/pub": pub, "/setup": setup, "/snap": snap };
  for (let t = 0; t < 5; t++) files[`/q/cap/tree-${t}.bin`] = b.queries[t]!;
  for (let i = 0; i < 42; i++) files[`/q/capped/query-${String(i).padStart(2, "0")}.bin`] = b.queries[5 + i]!;
  const { deps, out } = mem(files);
  const argv = argvOf("withdraw", {
    program: PROGRAM.toBase58(), recipient: b.recipient.toBase58(),
    "public-bin": "/pub", "setup-input": "/setup", "queries-dir": "/q",
    "session-out": "/out", "upload-out": "/up", "snapshot-file": "/snap",
    relayer: relayer.toBase58(), level: "low", relay: true,
  });
  assert.equal(await runCli(argv, deps), 0, out.at(-1));
  const body = JSON.parse(out.at(-1)!);
  assert.equal(body.route, "relay");
  assert.equal(body.level, "low");
  assert.ok(files["/up"]?.length, "relay upload written");
  assert.match(body.immediateRelay ?? "", /low.*0 later notes/i);
  assert.equal(body.lowLevel, undefined, "relayed low does not print the direct-IP warning");
  assert.equal(body.relayedTransferLeftover, undefined, "relayed withdrawal does not carry transfer leftover text");
});

test("S2-R8-01: relayed private transfer CLI/MCP plan output includes relayedTransferLeftover", async () => {
  const { RELAYED_TRANSFER_LEFTOVER_TEXT } = await import("../src/fees.ts");
  const { encodeSnapshot } = await import("../src/snapshot.ts");
  const { NoteTree } = await import("../src/notetree.ts");
  const { patchProofRoot } = await import("./capped-fixture.ts");
  const { floatPda } = await import("../src/layout.ts");
  const relayer = Keypair.generate().publicKey, b = bundle();
  const leaf = new Uint8Array(36).fill(0x23);
  const nt = NoteTree.fromLeaves([leaf]);
  const { publicBin: pub0, setupInput: setup } = patchProofRoot(b.publicBin, b.setupInput, nt.rootBytes());
  // Planning fixture only: make the statement a fee-only transfer (recipient = Float, amount = contrib + kmax) in both
  // public encodings, as r12-reviewer R11-D does: publicBin holds one u64 per value (recipient limbs 18..33, amount limbs
  // 44..47); the setup input ends with the same 49 values as u32.
  const pub = new Uint8Array(pub0), setupP = new Uint8Array(setup);
  const fBytes = floatPda(PROGRAM).toBytes();
  const dv = new DataView(pub.buffer, pub.byteOffset, pub.byteLength);
  const sv = new DataView(setupP.buffer, setupP.byteOffset, setupP.byteLength);
  const put = (idx: number, v: number) => { dv.setBigUint64(idx * 8, BigInt(v), true); sv.setUint32(setupP.length - 196 + idx * 4, v, true); };
  for (let i = 0; i < 16; i++) put(18 + i, fBytes[2 * i]! | (fBytes[2 * i + 1]! << 8));
  const amt = 100_000n + 414_575n + 5_000n * 96n; // contrib + kmax at mainnet/devnet rent(33)
  for (let i = 0; i < 4; i++) put(44 + i, Number((amt >> BigInt(16 * i)) & 0xffffn));
  const snap = new TextEncoder().encode(encodeSnapshot({ cluster: "localnet", programId: PROGRAM, slot: 10, leaves: [leaf], account: nt.encodeAccount() }));
  const files: Record<string, Uint8Array> = { "/pub": pub, "/setup": setupP, "/snap": snap };
  for (let t = 0; t < 5; t++) files[`/q/cap/tree-${t}.bin`] = b.queries[t]!;
  for (let i = 0; i < 42; i++) files[`/q/capped/query-${String(i).padStart(2, "0")}.bin`] = b.queries[5 + i]!;
  const { deps, out } = mem(files);
  const argv = argvOf("transfer", {
    program: PROGRAM.toBase58(), recipient: floatPda(PROGRAM).toBase58(),
    "public-bin": "/pub", "setup-input": "/setup", "queries-dir": "/q",
    "session-out": "/out", "upload-out": "/up", "snapshot-file": "/snap",
    relayer: relayer.toBase58(), level: "low", relay: true, "record-rent": "414575",
  });
  assert.equal(await runCli(argv, deps), 0, out.at(-1));
  const body = JSON.parse(out.at(-1)!);
  assert.equal(body.relayedTransferLeftover, RELAYED_TRANSFER_LEFTOVER_TEXT);
  // S2-R9-01: with --record-rent, CLI/MCP reports the numeric breakdown summing to maxNoteDebitLamports
  const est = body.relayedTransferEstimate;
  assert.equal(est.status, "estimated");
  assert.equal(est.maxNoteDebitLamports, amt.toString());
  assert.equal(BigInt(est.contributionLamports) + BigInt(est.estimatedReimbursementLamports) + BigInt(est.estimatedLeftoverLamports), amt);
  assert.ok(BigInt(est.estimatedLeftoverLamports) > 0n);
  // Without --record-rent, CLI/MCP still gives maxNoteDebitLamports and names the missing input
  const noRent = argvOf("transfer", {
    program: PROGRAM.toBase58(), recipient: floatPda(PROGRAM).toBase58(),
    "public-bin": "/pub", "setup-input": "/setup", "queries-dir": "/q",
    "session-out": "/out", "upload-out": "/up", "snapshot-file": "/snap",
    relayer: relayer.toBase58(), level: "low", relay: true,
  });
  assert.equal(await runCli(noRent, deps), 0, out.at(-1));
  const missing = JSON.parse(out.at(-1)!).relayedTransferEstimate;
  assert.equal(missing.status, "missing_inputs");
  assert.equal(missing.maxNoteDebitLamports, amt.toString());
  assert.deepEqual(missing.missingInputs, ["record-rent"]);
  // Clamped row: A = 600,000 < contrib + K -> reimbursement capped at 500,000, leftover 0
  const clampAmt = 600_000n;
  for (let i = 0; i < 4; i++) put(44 + i, Number((clampAmt >> BigInt(16 * i)) & 0xffffn));
  files["/pub"] = pub; files["/setup"] = setupP;
  assert.equal(await runCli(argv, deps), 0, out.at(-1));
  const estClamped = JSON.parse(out.at(-1)!).relayedTransferEstimate;
  assert.equal(estClamped.status, "estimated");
  assert.equal(estClamped.maxNoteDebitLamports, "600000");
  assert.equal(estClamped.estimatedReimbursementLamports, "500000");
  // RENT-9: --record-rent on the relay route rejects 0, negative, non-integer, and missing values
  for (const bad of ["0", "-1", "-414575", "1.5", "abc"]) {
    const badArgv = argvOf("transfer", {
      program: PROGRAM.toBase58(), recipient: floatPda(PROGRAM).toBase58(),
      "public-bin": "/pub", "setup-input": "/setup", "queries-dir": "/q",
      "session-out": "/out", "upload-out": "/up", "snapshot-file": "/snap",
      relayer: relayer.toBase58(), level: "low", relay: true, "record-rent": bad,
    });
    const code = await runCli(badArgv, deps);
    assert.equal(code, 1, `expected failure for --record-rent=${bad}`);
    const parsed = JSON.parse(out.at(-1)!);
    const err = parsed.error ?? parsed;
    assert.equal(err.code, "BAD_FLAG");
    assert.match(err.message, /--record-rent must be a positive integer/);
  }
  assert.equal(await runCli([...noRent, "--record-rent"], deps), 1, "bare --record-rent must fail");
  assert.equal(estClamped.estimatedLeftoverLamports, "0");
});

test("S2-01: anon-deposit, anon-exit and top-up review emit live Config contribution and fee wallet everywhere", async () => {
  const { CONFIG_CONTRIB_OFF, configPda, buildPlan, reviewSession } = await import("../src/index.ts");
  const { rig } = await import("./r1-chain.ts");
  const payer = Keypair.generate().publicKey, b = bundle();
  const cfg = configAcct(FEE);
  new DataView(cfg.buffer).setBigUint64(CONFIG_CONTRIB_OFF, 250_000n, true);
  // 1. anon-deposit emits consistent floatFeeLamports === noteActionFeeLamports === escrowLamports === "250000"
  const files: Record<string, Uint8Array> = { "/cfg": cfg };
  const { deps, out } = mem(files);
  const depCode = await runCli([
    "anon-deposit", "--store", "/s", "--init", "--words-out", "/w",
    "--program", PROGRAM.toBase58(), "--payer", payer.toBase58(), "--lamports", "500000000",
    "--session-out", "/sess", "--config-file", "/cfg", "--argon-m", "32", "--argon-t", "1", "--argon-p", "1",
  ], { ...deps, env: { POOL_PASSPHRASE: "pw" } });
  assert.equal(depCode, 0, out.at(-1));
  const depBody = JSON.parse(out.at(-1)!);
  assert.equal(depBody.floatFeeLamports, "250000");
  assert.equal(depBody.noteActionFeeLamports, "250000");
  assert.equal(depBody.escrowLamports, "250000");
  // 2. reviewSession on a top-up uses live Config contribution (0.00025 SOL) and fee wallet in destinationLabel
  const r = rig({
    plan: (p) => {
      const pub = b.publicBin.slice(), setup = b.setupInput.slice();
      const pv = new DataView(pub.buffer), sv = new DataView(setup.buffer);
      pv.setBigUint64(48 * 8, 1n, true);
      sv.setUint32(setup.length - 196 + 48 * 4, 1, true);
      const pb = p.toBytes();
      for (let j = 0; j < 16; j++) {
        const limb = pb[j * 2]! | (pb[j * 2 + 1]! << 8);
        pv.setBigUint64((18 + j) * 8, BigInt(limb), true);
        sv.setUint32(setup.length - 196 + (18 + j) * 4, limb, true);
      }
      const fullQueries = Array.from({ length: 42 }, () => new Uint8Array(64).fill(1));
      return buildPlan({
        programId: PROGRAM, payer: p, recipient: p, kind: "topup",
        publicBin: pub, setupInput: setup, queries: fullQueries,
        routing: { noteTree: 0, activeTree: 0, feeWallet: FEE }, contributionLamports: 250_000n,
      });
    },
  });
  r.overrides.set(configPda(PROGRAM).toBase58(), { data: Buffer.from(cfg), lamports: 4e9, owner: PROGRAM, executable: false, rentEpoch: 0 });
  const rev = await reviewSession({ connection: r.connection, session: r.session, level: "low" });
  assert.match(rev.destinationLabel, /0\.00025 SOL/);
  assert.match(rev.destinationLabel, /fee wallet/i);
  assert.doesNotMatch(rev.destinationLabel, /0\.0001 SOL/);
});

test("S2-07: CLI and MCP help explicitly label CLI/MCP-only and SDK/operator-only money modes", async () => {
  const { tools } = await import("../src/mcp.ts");
  const toolNames = new Set(tools().map((t) => t.name));
  // Every SDK money entry point is represented in MCP
  for (const name of ["pool_shield", "pool_anon_deposit", "pool_topup", "pool_withdraw", "pool_transfer", "pool_float_topup"]) {
    assert.ok(toolNames.has(name), `missing MCP tool ${name}`);
  }
  assert.match(HELP.shield!, /SDK\/operator-only|self-paid/i);
  assert.match(HELP.topup!, /CLI\/MCP-only|no site wizard/i);
  assert.match(HELP.transfer!, /CLI\/MCP-only|no site wizard/i);
  assert.match(HELP["float-topup"]!, /operator|CLI\/MCP-only/i);
  const shieldTool = tools().find((t) => t.name === "pool_shield")!;
  assert.match(shieldTool.description, /sponsored deposits? .*SDK\/operator-only/i);
});

test("S4-F3 / S4-F6: DESTINATION_BELOW_RENT_TEXT names the current note action fee; reclaim help matches Custom 193 birth refusal", async () => {
  const { DESTINATION_BELOW_RENT_TEXT } = await import("../src/errors.ts");
  assert.match(DESTINATION_BELOW_RENT_TEXT, /the current note action fee/);
  assert.doesNotMatch(DESTINATION_BELOW_RENT_TEXT, /the 0\.0001 SOL fee/);
  assert.match(HELP.reclaim!, /no session was created and there is nothing to reclaim/);
  assert.doesNotMatch(HELP.reclaim!, /session opened after the note was paid loses it/);
});
