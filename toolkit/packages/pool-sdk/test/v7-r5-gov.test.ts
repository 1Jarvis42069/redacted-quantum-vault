// V7 r5 (reviewer S1 M-1, M-2; reviewer S4-05): the pool's other governance ops (49-52, 60-63) get builders, CLI and MCP
// commands, and a pending-changes reader; every governance *-ix writes the vault's propose-ixs input. Byte layouts and
// account lists are lifecycle.rs's (set_float_target :1153, update_value_cap :1196, withdraw_float :1243,
// set_contribution :1292, set_session_deadline :1332, move_float :1490, set_security_suite :1561).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { Keypair, PublicKey } from "@solana/web3.js";
import {
  CONFIG_BYTES, CONFIG_GOVERNANCE_OFF, configPda, floatPda, poolPda, pauseIx, setFeeDestinationIx, floatTargetIx, valueCapIx, contributionIx, deadlineIx,
  suiteIx, floatWithdrawIx, floatMoveIx, readGovSchedules, pendingLines, readAdminStep, adminStepWords, GOV_SET, GOV_ACTIVATE, GOV_CANCEL,
} from "../src/index.ts";
import { HELP, runCli } from "../src/cli.ts";
import { argvOf, handler, tools } from "../src/mcp.ts";
import { parseIxsJson } from "../../vault-sdk/src/defi.ts";

const PROGRAM = new PublicKey(new Uint8Array(32).fill(0x21));
const GOV = new PublicKey(new Uint8Array(32).fill(0x77));
const TO = Keypair.fromSeed(new Uint8Array(32).fill(0x45)).publicKey;
const NOW = 1_800_000_000;

function mem() {
  const files = new Map<string, Uint8Array>(), out: string[] = [];
  return { files, out, deps: { stdout: (l: string) => out.push(l), stderr: (l: string) => out.push(l), env: {}, readFile: (p: string) => { const f = files.get(p); if (!f) throw new Error(`no file ${p}`); return f; }, writeFile: (p: string, d: Uint8Array) => { files.set(p, d); }, randomBytes: (n: number) => new Uint8Array(n) } };
}
function cfg(set: (v: DataView, c: Uint8Array) => void = () => {}): Uint8Array {
  const c = new Uint8Array(CONFIG_BYTES), v = new DataView(c.buffer);
  c[0] = 2; c.set(GOV.toBytes(), CONFIG_GOVERNANCE_OFF);
  v.setBigUint64(40, 5_000_000_000n, true); v.setBigUint64(48, 100_000_000_000n, true); c[72] = 4; c[73] = 42; v.setBigUint64(104, 100_000n, true); v.setUint16(168, 9000, true);
  set(v, c);
  return c;
}

test("builders: data bytes and accounts as lifecycle.rs takes them", () => {
  const head = (ix: ReturnType<typeof pauseIx>) => ix.keys.map((k) => [k.pubkey.toBase58(), k.isWritable, k.isSigner]);
  const two = [[configPda(PROGRAM).toBase58(), true, false], [GOV.toBase58(), false, true]];
  for (const [ix, op] of [[floatTargetIx(PROGRAM, GOV, GOV_SET, 7n), 49], [valueCapIx(PROGRAM, GOV, GOV_ACTIVATE, 7n), 50], [contributionIx(PROGRAM, GOV, GOV_CANCEL, 7n), 60]] as const) {
    assert.equal(ix.data.length, 10); assert.equal(ix.data[0], op); assert.equal(ix.data.readBigUInt64LE(2), 7n); assert.deepEqual(head(ix), two);
  }
  assert.deepEqual([...deadlineIx(PROGRAM, GOV, GOV_SET, 750).data], [63, 0, 0xee, 0x02]);
  assert.deepEqual([...suiteIx(PROGRAM, GOV, GOV_SET, 3).data], [52, 0, 3, 28, 0, 0]);
  assert.deepEqual([...suiteIx(PROGRAM, GOV, GOV_CANCEL, 0).data], [52, 2, 0, 0, 0, 0]);
  const w = floatWithdrawIx(PROGRAM, GOV, GOV_SET, 9n, TO);
  assert.deepEqual(head(w), [[configPda(PROGRAM).toBase58(), true, false], [floatPda(PROGRAM).toBase58(), true, false], [GOV.toBase58(), false, true], [TO.toBase58(), true, false]]);
  assert.equal(w.data[0], 51); assert.equal(w.data.length, 10);
  assert.equal(floatMoveIx(PROGRAM, GOV, 61, GOV_SET, TO).keys.length, 4);
  const m = floatMoveIx(PROGRAM, GOV, 62, GOV_ACTIVATE, TO);
  assert.equal(m.keys.length, 5); assert.ok(m.keys[4]!.pubkey.equals(poolPda(PROGRAM)) && m.keys[4]!.isWritable); assert.deepEqual([...m.data], [62, 1]);
  // Refusals the program would make, said before anything is built.
  assert.throws(() => contributionIx(PROGRAM, GOV, GOV_SET, 1_000_001n), /CONTRIB_CAP|at most/);
  assert.throws(() => deadlineIx(PROGRAM, GOV, GOV_SET, 749), /750 to 9000/);
  assert.throws(() => suiteIx(PROGRAM, GOV, GOV_SET, 1), /suite is 3/);
  assert.throws(() => floatWithdrawIx(PROGRAM, GOV, GOV_SET, 1n, floatPda(PROGRAM)), /Float/);
  assert.throws(() => floatMoveIx(PROGRAM, GOV, 62, GOV_SET, poolPda(PROGRAM)), /pool/);
  // Every builder's step reads back as itself.
  for (const ix of [floatTargetIx(PROGRAM, GOV, 0, 1n), suiteIx(PROGRAM, GOV, 0, 4), w, m, deadlineIx(PROGRAM, GOV, 1, 9000)]) assert.notEqual(typeof readAdminStep(ix, GOV), "string");
});

test("reviewer M-2 / reviewer S4-05: pause-ix, fee-destination-ix and every new *-ix write a file the vault's propose-ixs takes", async () => {
  const m = mem(), base = ["--program", PROGRAM.toBase58(), "--signer", GOV.toBase58(), "--out", "ix"];
  const runs: [string[], ReturnType<typeof pauseIx>][] = [
    [["pause-ix", ...base, "--action", "pause"], pauseIx(PROGRAM, GOV)],
    [["fee-destination-ix", ...base, "--destination", TO.toBase58()], setFeeDestinationIx(PROGRAM, GOV, TO)],
    [["value-cap-ix", ...base, "--action", "set", "--lamports", "200000000000"], valueCapIx(PROGRAM, GOV, 0, 200_000_000_000n)],
    [["float-target-ix", ...base, "--action", "activate", "--lamports", "1"], floatTargetIx(PROGRAM, GOV, 1, 1n)],
    [["contribution-ix", ...base, "--action", "cancel", "--lamports", "0"], contributionIx(PROGRAM, GOV, 2, 0n)],
    [["deadline-ix", ...base, "--action", "schedule", "--slots", "4500"], deadlineIx(PROGRAM, GOV, 0, 4500)],
    [["suite-ix", ...base, "--action", "set", "--suite", "3"], suiteIx(PROGRAM, GOV, 0, 3)],
    [["float-withdraw-ix", ...base, "--action", "set", "--lamports", "100000000", "--recipient", TO.toBase58()], floatWithdrawIx(PROGRAM, GOV, 0, 100_000_000n, TO)],
    [["fees-withdraw-ix", ...base, "--action", "set", "--destination", TO.toBase58()], floatMoveIx(PROGRAM, GOV, 61, 0, TO)],
    [["float-migrate-ix", ...base, "--action", "cancel", "--destination", TO.toBase58()], floatMoveIx(PROGRAM, GOV, 62, 2, TO)],
  ];
  for (const [argv, want] of runs) {
    assert.equal(await runCli(argv, m.deps), 0, argv[0]);
    const r = JSON.parse(m.out.at(-1)!);
    assert.equal(r.sent, false); assert.equal(r.next, "pq-vault propose-ixs --ixs @ix", argv[0]); assert.match(r.message, /pq-vault propose-ixs --ixs @ix/);
    const ixs = parseIxsJson(new TextDecoder().decode(m.files.get("ix")!), GOV); // the vault's own parser
    assert.equal(ixs.length, 1, argv[0]);
    assert.ok(ixs[0]!.programId.equals(want.programId)); assert.deepEqual([...ixs[0]!.data], [...want.data], argv[0]);
    assert.deepEqual(ixs[0]!.keys.map((k) => [k.pubkey.toBase58(), k.isSigner, k.isWritable]), want.keys.map((k) => [k.pubkey.toBase58(), k.isSigner, k.isWritable]), argv[0]);
  }
  assert.equal(await runCli(["value-cap-ix", ...base, "--action", "raise", "--lamports", "1"], m.deps), 1);
  assert.match(m.out.at(-1)!, /BAD_ACTION/);
  assert.equal(await runCli(["value-cap-ix", ...base, "--action", "set", "--lamports", "1", "--cluster", "mainnet-beta"], m.deps), 1);
  assert.match(m.out.at(-1)!, /BAD_PROGRAM/);
});

test("reviewer S1-01: AGENT-GUIDE float-withdraw/fees/migrate flags match CLI parser and MCP schema", async () => {
  const guide = readFileSync(resolve(import.meta.dirname, "../../../docs/AGENT-GUIDE.md"), "utf8");
  assert.doesNotMatch(guide, /float-withdraw-ix[^\n]*--to\b/);
  assert.doesNotMatch(guide, /fees-withdraw-ix[^\n]*--to\b/);
  assert.doesNotMatch(guide, /float-migrate-ix[^\n]*--to\b/);
  assert.doesNotMatch(guide, /default set;/);
  assert.match(guide, /float-withdraw-ix --lamports --recipient/);
  assert.match(guide, /fees-withdraw-ix --destination/);
  assert.match(guide, /float-migrate-ix --destination/);
  assert.match(guide, /eligible surplus/);
  const m = mem();
  for (const [cmd, args] of [
    ["float-withdraw-ix", { program: PROGRAM.toBase58(), signer: GOV.toBase58(), action: "set", lamports: "100", recipient: TO.toBase58(), out: "o" }],
    ["fees-withdraw-ix", { program: PROGRAM.toBase58(), signer: GOV.toBase58(), action: "set", destination: TO.toBase58(), out: "o" }],
    ["float-migrate-ix", { program: PROGRAM.toBase58(), signer: GOV.toBase58(), action: "set", destination: TO.toBase58(), out: "o" }],
  ] as const) {
    assert.equal(await runCli(argvOf(cmd, args), m.deps), 0, cmd);
  }
});

test("reviewer M-2: pause-ix help says what --program does (required; pinned on devnet and mainnet-beta)", () => {
  assert.match(HELP["pause-ix"]!, /--program is required/);
  assert.doesNotMatch(HELP["pause-ix"]!, /--program \(pinned per/);
});

test("gov-pending: every pending change in plain words, with the time left; none = says so", async () => {
  const m = mem();
  m.files.set("cfg", cfg());
  assert.equal(await runCli(["gov-pending", "--config-file", "cfg", "--at", String(NOW)], m.deps), 0);
  assert.deepEqual(JSON.parse(m.out.at(-1)!).pending, []);
  assert.match(JSON.parse(m.out.at(-1)!).message, /No pool change is pending/);
  const busy = cfg((v, c) => {
    v.setBigUint64(56, 150_000_000_000n, true); v.setBigInt64(64, BigInt(NOW + 27 * 3600), true); // value cap raise
    v.setUint16(170, 4500, true); v.setBigInt64(172, BigInt(NOW - 1), true); // deadline: due
    c[1] = 51; c.set(TO.toBytes(), 128); v.setBigInt64(160, BigInt(NOW + 3600), true); // Float withdrawal
  });
  const float = new Uint8Array(64); new DataView(float.buffer).setBigUint64(25, 250_000_000n, true);
  m.files.set("cfg", busy); m.files.set("float", float);
  assert.equal(await runCli(["gov-pending", "--config-file", "cfg", "--float-file", "float", "--at", String(NOW)], m.deps), 0);
  const outJson = JSON.parse(m.out.at(-1)!);
  const p = outJson.pending as string[];
  assert.deepEqual(p, [
    `Value cap raise to 150 SOL (now 100 SOL): can be activated in about 1 day 3 h (at ${new Date((NOW + 27 * 3600) * 1000).toISOString().replace(".000Z", "Z")}, unix ${NOW + 27 * 3600})`,
    "Session deadline change to 4500 slots (now 9000): waiting period ended (op 63, action activate)",
    `Take 0.25 SOL out of the Float to ${TO.toBase58()}: can be activated in about 1 h (at ${new Date((NOW + 3600) * 1000).toISOString().replace(".000Z", "Z")}, unix ${NOW + 3600})`,
  ]);
  assert.deepEqual(outJson.pendingEtas.map((x: { op: number; eta: number }) => [x.op, x.eta]), [[50, NOW + 27 * 3600], [63, NOW - 1], [51, NOW + 3600]]);
  // L-5: after a handover (op 67 clears the move slot) the Float amount outlives it; the slot decides.
  const cleared = cfg(); m.files.set("cfg", cleared);
  assert.equal(await runCli(["gov-pending", "--config-file", "cfg", "--float-file", "float", "--at", String(NOW)], m.deps), 0);
  assert.deepEqual(JSON.parse(m.out.at(-1)!).pending, []);
  assert.throws(() => readGovSchedules(new Uint8Array(255)), /BAD_CONFIG_STATE|256-byte/);
  assert.equal(pendingLines(readGovSchedules(busy), NOW).length, 3);
  // S4-R9-04: elapsed op 61 with zero collected fees says "waiting period ended" (not "can be activated now") + readiness reason;
  // elapsed op 62 includes its estimate/readiness reason too.
  const c61 = cfg((v, d) => { d[1] = 61; d.set(TO.toBytes(), 128); v.setBigInt64(160, BigInt(NOW - 5), true); });
  m.files.set("cfg61", c61); m.files.set("fl0", new Uint8Array(64));
  assert.equal(await runCli(["gov-pending", "--config-file", "cfg61", "--float-file", "fl0", "--at", String(NOW)], m.deps), 0);
  const p61 = (JSON.parse(m.out.at(-1)!).pending as string[])[0]!;
  assert.match(p61, /0 SOL collected \(nothing to collect yet\)/);
  assert.match(p61, /waiting period ended \(op 61, action activate\)/);
  assert.doesNotMatch(p61, /can be activated now|ready to activate now/);
  const c62 = cfg((v, d) => { d[1] = 62; d.set(TO.toBytes(), 128); v.setBigInt64(160, BigInt(NOW - 5), true); });
  const flActive = new Uint8Array(64); new DataView(flActive.buffer).setBigUint64(1, 100n, true);
  const p62 = pendingLines(readGovSchedules(c62, flActive), NOW)[0]!;
  assert.match(p62, /open spend sessions are still active/);
  assert.match(p62, /waiting period ended \(op 62, action activate\)/);
  // reviewer S1-02: reject non-finite / invalid --at values in both CLI and MCP
  for (const badAt of ["tomorrow", "NaN", "-5", "12.5"]) {
    assert.equal(await runCli(["gov-pending", "--config-file", "cfg", "--at", badAt], m.deps), 1, badAt);
    assert.match(m.out.at(-1)!, /BAD_ARGV.*finite Unix timestamp/);
    assert.equal(await runCli(argvOf("gov-pending", { "config-file": "cfg", at: badAt }), m.deps), 1, `mcp ${badAt}`);
  }
});

test("adminStepWords: current and new value, at once or after 48 h, refusals the pool would make", () => {
  const s = readGovSchedules(cfg((v) => { v.setBigUint64(56, 150_000_000_000n, true); v.setBigInt64(64, BigInt(NOW + 3600), true); }));
  const w = (ix: ReturnType<typeof pauseIx>) => adminStepWords(readAdminStep(ix, GOV) as never, s, NOW);
  assert.match(w(valueCapIx(PROGRAM, GOV, 0, 90_000_000_000n)).words, /100 SOL to 90 SOL, at once/);
  assert.match(w(valueCapIx(PROGRAM, GOV, 0, 200_000_000_000n)).words, /100 SOL to 200 SOL, after 48 h/);
  const early = w(valueCapIx(PROGRAM, GOV, 1, 150_000_000_000n));
  assert.equal(early.problem, null); assert.match(early.note!, /Custom 154/);
  assert.match(w(valueCapIx(PROGRAM, GOV, 1, 1n)).problem!, /Custom 153/);
  assert.match(w(floatTargetIx(PROGRAM, GOV, 0, 1_000_000_000n)).words, /5 SOL to 1 SOL, after 48 h/);
  assert.match(w(suiteIx(PROGRAM, GOV, 0, 3)).words, /fewer queries/);
  assert.match(w(floatMoveIx(PROGRAM, GOV, 61, 0, TO)).words, new RegExp(`collected fees out of the Float to ${TO.toBase58()}, after 48 h`));
  assert.equal(readAdminStep({ ...valueCapIx(PROGRAM, GOV, 0, 1n), keys: valueCapIx(PROGRAM, GOV, 0, 1n).keys.slice(0, 1) } as never, GOV), "shape");
});

test("MCP: one tool per new command, offline only, through the CLI", async () => {
  const names = ["pool_float_target_ix", "pool_value_cap_ix", "pool_suite_ix", "pool_contribution_ix", "pool_deadline_ix", "pool_float_withdraw_ix", "pool_fees_withdraw_ix", "pool_float_migrate_ix", "pool_gov_pending"];
  for (const n of names) assert.ok(tools().some((t) => t.name === n), n);
  for (const c of ["float-target-ix", "value-cap-ix", "suite-ix", "contribution-ix", "deadline-ix", "float-withdraw-ix", "fees-withdraw-ix", "float-migrate-ix", "gov-pending"]) assert.ok(HELP[c], c);
  assert.throws(() => argvOf("value-cap-ix", { lamports: "1", rpc: "http://x" }), /does not send|unknown argument/);
  const m = mem();
  const h = handler(() => m.deps);
  const r = await h({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pool_value_cap_ix", arguments: { program: PROGRAM.toBase58(), signer: GOV.toBase58(), action: "set", lamports: "5", out: "ix" } } }) as { result: { isError: boolean } };
  assert.equal(r.result.isError, false);
  assert.equal(parseIxsJson(new TextDecoder().decode(m.files.get("ix")!), GOV)[0]!.data[0], 50);
});

test("R7-S1-03: every Custom NNN in CLI/MCP help exists in errors.ts as a live guard (float-withdraw-ix names Custom 155, not 171)", async () => {
  const { errorFromCustom } = await import("../src/errors.ts");
  for (const [cmd, text] of Object.entries(HELP)) {
    for (const m of text.matchAll(/Custom (\d+)/g)) {
      const code = Number(m[1]);
      const err = errorFromCustom(code);
      assert.ok(err, `${cmd}: Custom ${code} missing from errors.ts`);
      assert.notEqual(err.code, "RETIRED_GUARD", `${cmd}: Custom ${code} is a retired guard in errors.ts`);
    }
  }
  assert.match(HELP["float-withdraw-ix"]!, /Custom 155/);
  assert.doesNotMatch(HELP["float-withdraw-ix"]!, /Custom 171/);
});

test("R8-S1-05: timeLeftWords rounds up at 7,199 / 86,399 / 86,401 s and exact deadline; pendingLines includes UTC + Unix ETA", async () => {
  const { timeLeftWords, etaUtcWords } = await import("../src/admin.ts");
  assert.equal(timeLeftWords(NOW + 7199, NOW), "in about 2 h");
  assert.equal(timeLeftWords(NOW + 86_399, NOW), "in about 1 day");
  assert.equal(timeLeftWords(NOW + 86_401, NOW), "in about 1 day 1 min");
  assert.equal(timeLeftWords(NOW, NOW), "now");
  const eta = NOW + 86_401;
  const c = cfg((v) => { v.setBigUint64(56, 150_000_000_000n, true); v.setBigInt64(64, BigInt(eta), true); });
  const line = pendingLines(readGovSchedules(c), NOW)[0]!;
  assert.match(line, new RegExp(`in about 1 day 1 min \\(at ${etaUtcWords(eta)}, unix ${eta}\\)`));
});
