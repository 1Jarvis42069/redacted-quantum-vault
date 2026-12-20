// V7 B2 (DESIGN-V7 3.2, owner 12-10 scope): the pool's entry pause on the SDK, CLI and MCP surfaces. The program side
// (op 57 pause and op 58 unpause by the governance vault, the refusals at op 53 and op 43 sign 1, the recorded and
// final refusal at op 41 on a top-up with the stake returned by op 45, every exit unchanged while paused) is tested on the ELF by the pool harness lifecycle rows and the localnet vault run (b2-pool-pause.md);
// these tests pin the client to the same bytes.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import {
  CONFIG_BYTES, CONFIG_GOVERNANCE_OFF, CONFIG_PAUSED_OFF, LATE_ATTACH_OFF, META_OFF, OP_PAUSE, OP_UNPAUSE, PAUSE_REFUSED_BIT, POOL_PROGRAM_ID, SESSION_BYTES, UNPAYABLE_BIT,
  configPda, decodePauseState, errorFromCustom, errorFromProgram, pauseIx, recordedPauseRefused, recordedUnpayable, unpauseIx,
} from "../src/index.ts";
import { HELP, runCli } from "../src/cli.ts";
import { argvOf, handler, tools } from "../src/mcp.ts";

const PROGRAM = new PublicKey(new Uint8Array(32).fill(0x21));
const GOV = new PublicKey(new Uint8Array(32).fill(0x77));

function config(b: number): Uint8Array {
  const c = new Uint8Array(CONFIG_BYTES);
  c[0] = 2;
  c[CONFIG_PAUSED_OFF] = b;
  c.set(GOV.toBytes(), CONFIG_GOVERNANCE_OFF);
  return c;
}

test("layout and ops match the program (lifecycle.rs v7_pause_tests pins the same numbers)", () => {
  assert.deepEqual([CONFIG_PAUSED_OFF, CONFIG_GOVERNANCE_OFF, OP_PAUSE, OP_UNPAUSE], [180, 8, 57, 58]); // check_governance reads cfg[8..40]
});

test("instruction bytes: config writable, the governance vault signs, data is the op byte", () => {
  for (const [ix, op] of [[pauseIx(PROGRAM, GOV), 57], [unpauseIx(PROGRAM, GOV), 58]] as const) {
    assert.ok(ix.programId.equals(PROGRAM));
    assert.equal(ix.keys.length, 2);
    assert.ok(ix.keys[0]!.pubkey.equals(configPda(PROGRAM)) && ix.keys[0]!.isWritable && !ix.keys[0]!.isSigner);
    assert.ok(ix.keys[1]!.pubkey.equals(GOV) && ix.keys[1]!.isSigner && !ix.keys[1]!.isWritable);
    assert.deepEqual([...ix.data], [op]);
  }
});

test("decodePauseState: 0 open, any nonzero paused (as the program reads it), wrong size or version refused", () => {
  const gov = GOV.toBase58();
  assert.deepEqual(decodePauseState(config(0)), { paused: false, governance: gov });
  for (const b of [1, 2, 255]) assert.deepEqual(decodePauseState(config(b)), { paused: true, governance: gov });
  const other = new Uint8Array(CONFIG_BYTES).fill(0xff); other[0] = 2; other[CONFIG_PAUSED_OFF] = 0;
  assert.equal(decodePauseState(other).paused, false, "only byte 180 counts");
  const bad = (e: unknown) => (e as { code?: string }).code === "BAD_CONFIG_STATE";
  assert.throws(() => decodePauseState(new Uint8Array(255)), bad);
  // V7 round 2 (reviewer SDK F1): a 256-byte account that is not a version-2 Config (zeroed, older, newer, garbage) fails
  // closed, as check_config does (lifecycle.rs), even with byte 180 at 0.
  for (const v of [0, 1, 3, 0xff]) {
    const c = config(0); c[0] = v;
    assert.throws(() => decodePauseState(c), bad, `version ${v}`);
  }
});

test("error 196 names the pause; 197 is the final pause refusal of a top-up, with the stake returned; 198 is the V7 7.7 fee wallet", () => {
  assert.equal(errorFromCustom(196).code, "PAUSED");
  assert.match(errorFromCustom(196).message, /Withdrawals and private transfers still work/);
  assert.equal(errorFromCustom(197).code, "PAUSE_REFUSED");
  assert.match(errorFromCustom(197).message, /stake comes back to the payer/);
  assert.doesNotMatch(errorFromCustom(196).message + errorFromCustom(197).message, /goes to the float/);
  assert.equal(errorFromCustom(198).code, "FEE_DEST");
  assert.equal(errorFromProgram({ InstructionError: [1, { Custom: 196 }] }).code, "PAUSED");
});

test("recordedPauseRefused reads bit 2 of the session flags (lifecycle.rs PAUSE_REFUSED_BIT), finalized only", () => {
  assert.equal(PAUSE_REFUSED_BIT, 4);
  const sess = new Uint8Array(SESSION_BYTES);
  const acc = { owner: PROGRAM, data: sess };
  sess[LATE_ATTACH_OFF] = PAUSE_REFUSED_BIT;
  assert.equal(recordedPauseRefused(PROGRAM, acc), false, "not finalized here");
  sess[META_OFF + 159] = 1;
  assert.equal(recordedPauseRefused(PROGRAM, acc), true);
  assert.equal(recordedUnpayable(PROGRAM, acc), false, "bit 2 is not the unpayable bit");
  sess[LATE_ATTACH_OFF] = UNPAYABLE_BIT | 1;
  assert.equal(recordedPauseRefused(PROGRAM, acc), false, "bits 0 and 1 only");
  sess[LATE_ATTACH_OFF] = PAUSE_REFUSED_BIT;
  assert.equal(recordedPauseRefused(GOV, acc), false, "wrong owner");
  assert.equal(recordedPauseRefused(PROGRAM, { owner: PROGRAM, data: sess.subarray(1) }), false, "wrong size");
  assert.equal(recordedPauseRefused(PROGRAM, null), false);
});

const mem = () => {
  const files = new Map<string, Uint8Array>(), out: string[] = [];
  return {
    files, out,
    deps: {
      stdout: (l: string) => out.push(l), stderr: (l: string) => out.push(l), env: {} as Record<string, string>,
      readFile: (p: string) => { const f = files.get(p); if (!f) throw new Error("no file"); return f; },
      writeFile: (p: string, d: Uint8Array) => { files.set(p, d); }, randomBytes: (n: number) => new Uint8Array(n),
    },
  };
};

test("CLI pause-status reads a Config file; opens no connection", async () => {
  const m = mem();
  m.files.set("cfg", config(1));
  assert.equal(await runCli(["pause-status", "--config-file", "cfg"], m.deps), 0);
  const r = JSON.parse(m.out.at(-1)!);
  assert.equal(r.paused, true); assert.equal(r.sent, false); assert.match(r.message, /still work/);
  assert.equal(r.governance, GOV.toBase58(), "V7 D1: the governance vault the pool accepts, Config[8..40]");
  m.files.set("cfg", config(0));
  assert.equal(await runCli(["pause-status", "--config-file", "cfg"], m.deps), 0);
  assert.equal(JSON.parse(m.out.at(-1)!).paused, false);
  assert.equal(await runCli(["pause-status", "--config-file", "cfg", "--rpc", "http://x"], m.deps), 1);
  assert.equal(await runCli(["pause-status", "--config-file", "cfg", "--now", "1"], m.deps), 1);
  // V7 round 2 (reviewer SDK F1): a 256-byte file that is not a version-2 Config fails closed, not "open".
  const zeroed = new Uint8Array(CONFIG_BYTES); m.files.set("cfg", zeroed);
  assert.equal(await runCli(["pause-status", "--config-file", "cfg"], m.deps), 1);
  assert.match(m.out.at(-1)!, /BAD_CONFIG_STATE/);
  assert.match(HELP["pause-status"]!, /BAD_CONFIG_STATE/);
});

test("CLI pause-ix writes each op unsigned; bad action refused; program pinned per cluster; never sends", async () => {
  const m = mem();
  const base = ["pause-ix", "--program", PROGRAM.toBase58(), "--out", "ix", "--signer", GOV.toBase58()];
  for (const [action, op] of [["pause", 57], ["unpause", 58]] as const) {
    assert.equal(await runCli([...base, "--action", action], m.deps), 0, action);
    const f = JSON.parse(new TextDecoder().decode(m.files.get("ix")!));
    // V7 r5 (reviewer M-2): the vault's propose-ixs shape, [{ programId, keys, data }]
    assert.deepEqual([...Buffer.from(f[0].data, "base64")], [op]);
    assert.deepEqual(f[0].keys.map((a: { isSigner: boolean }) => a.isSigner), [false, true]);
    assert.equal(f[0].keys[1].pubkey, GOV.toBase58());
  }
  for (const action of ["lift", "stop"]) {
    assert.equal(await runCli([...base, "--action", action], m.deps), 1);
    assert.match(m.out.at(-1)!, /BAD_ACTION/);
  }
  assert.equal(await runCli([...base, "--action", "pause", "--guardian", GOV.toBase58()], m.deps), 1);
  assert.equal(await runCli([...base, "--action", "pause", "--cluster", "mainnet-beta"], m.deps), 1);
  assert.match(m.out.at(-1)!, /BAD_PROGRAM/);
  assert.equal(await runCli(["pause-ix", "--program", POOL_PROGRAM_ID["mainnet-beta"]!, "--out", "ix", "--action", "pause", "--signer", GOV.toBase58(), "--cluster", "mainnet-beta"], m.deps), 0);
  assert.equal(await runCli([...base, "--action", "pause", "--send"], m.deps), 1);
});

test("MCP: pool_pause_status and pool_pause_ix exist, take only their flags, and run through the CLI", async () => {
  for (const name of ["pool_pause_status", "pool_pause_ix"]) assert.ok(tools().some((t) => t.name === name), name);
  assert.match(HELP["pause-ix"]!, /every exit keeps working/);
  assert.match(HELP["pause-ix"]!, /NOT_GOVERNANCE, Custom 151/, "V7 round 2 (reviewer SDK F4): the governance-only refusal by name and number");
  assert.equal(errorFromCustom(151).code, "NOT_GOVERNANCE");
  assert.throws(() => argvOf("pause-ix", { action: "pause", rpc: "http://x" }), /does not send or open a connection/);
  assert.throws(() => argvOf("pause-ix", { action: "pause", guardian: "x" }), /unknown argument/);
  assert.throws(() => argvOf("pause-status", { now: "1" }), /unknown argument/);
  const m = mem();
  m.files.set("cfg", config(1));
  const h = handler((stdout) => ({ ...m.deps, stdout }));
  const r = await h({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pool_pause_status", arguments: { "config-file": "cfg" } } }) as { result: { isError: boolean; content: { text: string }[] } };
  assert.equal(r.result.isError, false);
  assert.equal(JSON.parse(r.result.content[0]!.text).paused, true);
  assert.equal(JSON.parse(r.result.content[0]!.text).governance, GOV.toBase58());
  const v1 = config(0); v1[0] = 1; m.files.set("cfg", v1);
  const bad = await h({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "pool_pause_status", arguments: { "config-file": "cfg" } } }) as { result: { isError: boolean; content: { text: string }[] } };
  assert.equal(bad.result.isError, true, "V7 round 2 (reviewer SDK F1): a version-1 Config is refused over MCP");
  assert.match(bad.result.content[0]!.text, /BAD_CONFIG_STATE/);
});
