// The governance pointer (GOV-POINTER.md) and the simple handover (V7 r4, DESIGN-HANDOVER-SIMPLE.md; owner 12-13: one
// item at a time): the pointer's address and bytes as read, the byte layout of instruction 36, SetGovernance (37), the
// loader key move (tag 4) and pool op 67 (as gov.rs, payload.rs loader_shape and pool lifecycle.rs hand_over_governance
// parse them), the pointer as the finalize tail, the card's words, the receiving vault read from chain (D4-M2), the ✗
// rules, and the CLI's per-step command on a fake chain (no network, no real key).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { Keypair, PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import * as sdk from "../src/index.ts";
import { OPERATOR_ONLY, OPTIONS, runCli, type AgentSettings, type CliDeps } from "../src/cli.ts";
import { handler, tools } from "../../vault-mcp/src/server.ts";
import { OP_HAND_OVER_GOVERNANCE, VAULT_PROGRAM, governanceHandoverIx, vaultOfConfig } from "../../pool-sdk/src/pause.ts";
import { configPda as poolConfigPda } from "../../pool-sdk/src/layout.ts";
import { errorFromCustom } from "../../pool-sdk/src/errors.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const flags = (ix: TransactionInstruction) => ix.keys.map((k) => `${k.isSigner ? "s" : "-"}${k.isWritable ? "w" : "r"}`).join(" ");
const A = sdk.configPda(new Uint8Array(32).fill(8)), VA = sdk.vaultPda(A), B = sdk.configPda(new Uint8Array(32).fill(9)), VB = sdk.vaultPda(B);
const POOL = pk(0x2b);

/** A 452-byte pointer naming `config`; `junk` fills the reserved bytes as a pointer made before r4 may hold them. */
function pointer(o: { config: PublicKey; junk?: boolean }) {
  const d = new Uint8Array(sdk.GOV_SPACE);
  if (o.junk) d.fill(0xee);
  d[0] = sdk.TYPE_GOV; d[1] = 250;
  d.set(o.config.toBytes(), 4); d.set(sdk.vaultPda(o.config).toBytes(), 36);
  return d;
}
const agentKp = Keypair.fromSeed(new Uint8Array(32).fill(7)), agent = agentKp.publicKey;
type Acc = { data: Buffer; owner: PublicKey; lamports: number };
/** A layout-5 config whose id is fill(`id`) (so it is configPda of that id), 1 of 2 people, open mode. */
function config5(id: number, o: { lock?: number; guard?: number } = {}) {
  const c = new Uint8Array(sdk.CONFIG5_SPACE), cfg = sdk.configPda(new Uint8Array(32).fill(id));
  c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 1; c[sdk.C5.MEMBER_MASK] = 0b11; c[sdk.C5.MEMBER_COUNT] = 2; c[sdk.C5.HUMAN_FLOOR] = 1; c[sdk.C5.FLAGS] = sdk.FLAG_OPEN_MODE;
  c.set(new Uint8Array(32).fill(id), sdk.C5.MULTISIG_ID); c.set(sdk.vaultPda(cfg).toBytes(), sdk.C5.VAULT);
  const v = new DataView(c.buffer);
  v.setUint32(sdk.C5.TIME_LOCK, o.lock ?? 0, true); v.setUint32(sdk.C5.AUTH_MIN, o.guard ?? 0, true);
  for (let s = 0; s < 2; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(new Uint8Array(32).fill(0x50 + s), sdk.C5.LEAVES + 32 * s); }
  c[sdk.C5.PROPOSER_COUNT] = 1; c.set(agent.toBytes(), sdk.C5.PROPOSERS); c[sdk.C5.PROPOSER_LIMIT] = 2;
  v.setBigUint64(sdk.C5.NEXT_EXEC, 1n, true);
  c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
  return { data: Buffer.from(c), owner: sdk.PROGRAM_ID, lamports: 1 };
}
/** A ProgramData account whose upgrade authority is `auth`. */
function programData(auth: PublicKey) {
  const d = new Uint8Array(45); d[0] = 3; d[12] = 1; d.set(auth.toBytes(), 13);
  return { data: Buffer.from(d), owner: sdk.LOADER_UPGRADEABLE, lamports: 1 };
}
function poolConfig(gov: PublicKey) { const c = new Uint8Array(256); c[0] = 2; c.set(gov.toBytes(), 8); return { data: Buffer.from(c), owner: POOL, lamports: 1 }; }

test("GOV_POINTER is PDA [\"governance\"] of the vault program: GFeU…kScQx, bump 250; the pool names the same vault program", () => {
  assert.equal(sdk.GOV_POINTER.toBase58(), "GFeU6gtsym7gXLSmAVqLCt44sNQN6pm9nacKuZ5kScQx");
  assert.ok(VAULT_PROGRAM.equals(sdk.PROGRAM_ID) && vaultOfConfig(B).equals(VB));
  assert.equal(PublicKey.findProgramAddressSync([Buffer.from("governance")], sdk.PROGRAM_ID)[1], 250);
  assert.deepEqual(sdk.G, { TYPE: 0, BUMP: 1, CONFIG: 4, VAULT: 36 });
  assert.equal(sdk.GOV_SPACE, 452);
  assert.deepEqual(sdk.GOV_IX, { INIT: 36, SET_GOVERNANCE: 37 });
  for (const gone of ["offerGovernanceIx", "cancelGovernanceOfferIx", "acceptGovernanceIx", "claimUpgradeAuthorityIx", "claimFrom", "handOverGovernanceIx", "MAX_GOV_PROGRAMS"]) assert.equal(gone in sdk, false, gone);
  assert.equal(sdk.HANDOVER_ORDER.length, 5);
  assert.match(sdk.HANDOVER_ORDER[0]!.step, /^assets/); assert.match(sdk.HANDOVER_ORDER[4]!.step, /^the pointer/);
  for (const o of sdk.HANDOVER_ORDER) assert.ok(o.why.length > 10, o.step);
});

test("decodeGovernance / governanceOf / readGovernance read the pointer's bytes (reserved bytes ignored)", async () => {
  const g = sdk.decodeGovernance(pointer({ config: A, junk: true }));
  assert.ok(g.config.equals(A) && g.vault.equals(VA));
  assert.deepEqual(Object.keys(g).sort(), ["config", "vault"]);
  assert.throws(() => sdk.decodeGovernance(new Uint8Array(323)), /not the governance pointer/);
  assert.throws(() => sdk.decodeGovernance(new Uint8Array(324)), /not the governance pointer/, "the round-2 324-byte layout");
  const wrong = pointer({ config: A }); wrong[0] = 1;
  assert.throws(() => sdk.decodeGovernance(wrong), /not the governance pointer/);
  assert.equal(sdk.governanceOf(null), null);
  assert.equal(sdk.governanceOf({ owner: sdk.SYSTEM_PROGRAM, data: new Uint8Array(0) }), null, "not the program's: no governance yet");
  assert.ok(sdk.governanceOf({ owner: sdk.PROGRAM_ID.toBase58(), data: pointer({ config: A }) })!.config.equals(A), "an owner as a string (the site's reader)");
  const conn = { getAccountInfo: async (k: PublicKey) => (k.equals(sdk.GOV_POINTER) ? { owner: sdk.PROGRAM_ID, data: pointer({ config: A }) } : null) };
  const read = await sdk.readGovernance(conn);
  assert.ok(sdk.isGovernanceConfig(read, A) && !sdk.isGovernanceConfig(read, B) && !sdk.isGovernanceConfig(null, A));
  assert.equal(await sdk.readGovernance({ getAccountInfo: async () => null }), null);
});

test("instruction 36, SetGovernance 37 and the key move (loader tag 4): data and accounts as the program parses them", () => {
  const auth = pk(0x31), pd = sdk.programDataPda(sdk.PROGRAM_ID);
  const init = sdk.initGovernanceIx({ authority: auth, config: A });
  assert.deepEqual([...init.data], [36]);
  assert.deepEqual(init.keys.map((k) => k.pubkey.toBase58()), [auth, sdk.GOV_POINTER, pd, A, sdk.SYSTEM_PROGRAM].map(String));
  assert.equal(flags(init), "sw -w -r -r -r");
  const sg = sdk.setGovernanceIx({ vault: VA, newConfig: B });
  assert.ok(sg.programId.equals(sdk.PROGRAM_ID)); assert.deepEqual([...sg.data], [37]);
  assert.deepEqual(sg.keys.map((k) => k.pubkey.toBase58()), [sdk.GOV_POINTER, VA, B].map(String));
  assert.equal(flags(sg), "-w sr -r");
  assert.throws(() => sdk.setGovernanceIx({ vault: VA, newConfig: A }), /this vault/);
  for (const program of [sdk.PROGRAM_ID, POOL]) {
    const mv = sdk.moveUpgradeKeyIx({ program, vault: VA, newConfig: B });
    assert.ok(mv.programId.equals(sdk.LOADER_UPGRADEABLE)); assert.deepEqual([...mv.data], [4, 0, 0, 0]);
    assert.deepEqual(mv.keys.map((k) => k.pubkey.toBase58()), [sdk.programDataPda(program), VA, VB, B].map(String));
    assert.equal(flags(mv), "-w sr -r -r");
    assert.ok(sdk.isKeyMoveShape(mv, VA) && !sdk.isKeyMoveShape(mv, VB));
  }
  assert.throws(() => sdk.moveUpgradeKeyIx({ program: POOL, vault: VA, newConfig: A }), /this vault/);
  const mv = sdk.moveUpgradeKeyIx({ program: POOL, vault: VA, newConfig: B });
  const bent = (f: (k: TransactionInstruction["keys"]) => TransactionInstruction["keys"], data = mv.data) => new TransactionInstruction({ programId: mv.programId, data, keys: f(mv.keys.map((k) => ({ ...k }))) });
  assert.ok(!sdk.isKeyMoveShape(bent((k) => k.slice(0, 3)), VA), "3 accounts: could make the program immutable");
  assert.ok(!sdk.isKeyMoveShape(bent((k) => { k[2]!.isSigner = true; return k; }), VA));
  assert.ok(!sdk.isKeyMoveShape(bent((k) => { k[3]!.pubkey = VB; return k; }), VA), "accounts must be distinct");
  assert.ok(!sdk.isKeyMoveShape(bent((k) => k, Buffer.from([4, 0, 0, 0, 0])), VA));
});

test("pool op 67: data [67, new vault 32], accounts [Config w, governance s, the new vault's settings]", () => {
  const ix = governanceHandoverIx(POOL, VA, B);
  assert.deepEqual([...ix.data], [67, ...VB.toBytes()]);
  assert.deepEqual(ix.keys.map((k) => k.pubkey.toBase58()), [poolConfigPda(POOL), VA, B].map(String));
  assert.equal(flags(ix), "-w sr -r");
  assert.throws(() => governanceHandoverIx(POOL, VA, A), /another vault/);
  assert.equal(OP_HAND_OVER_GOVERNANCE, 67);
  assert.equal(errorFromCustom(203).code, "GOV_DEST_NOT_VAULT");
  assert.equal(errorFromCustom(204).code === "GOV_KEY_NOT_MOVED", false);
  assert.equal(errorFromCustom(151).code, "NOT_GOVERNANCE");
  assert.match(errorFromCustom(151).message, /propose it from that vault/);
  assert.match(errorFromCustom(152).message, /build it again/);
});

test("the finalize tail: the pointer read-only, last, only on an instruction that finalizes, only with gov", () => {
  const payload = new Uint8Array(7_000).fill(1);
  const plain = sdk.propose5Txs({ kind: sdk.KIND_EXEC, proposer: pk(1), config: A, idx: 1n, validUntil: 9n, payload });
  const gov = sdk.propose5Txs({ kind: sdk.KIND_EXEC, proposer: pk(1), config: A, idx: 1n, validUntil: 9n, payload, gov: true });
  assert.equal(gov.length, 3);
  for (let i = 0; i < 3; i++) {
    const g = gov[i]![0]!, p = plain[i]![0]!, last = i === 2;
    assert.equal(g.keys.length, p.keys.length + (last ? 1 : 0), `tx ${i}`);
    if (last) { const t = g.keys.at(-1)!; assert.ok(t.pubkey.equals(sdk.GOV_POINTER) && !t.isSigner && !t.isWritable); }
  }
  const small = sdk.propose5Txs({ kind: sdk.KIND_EXEC, proposer: pk(1), config: A, idx: 1n, validUntil: 9n, payload: new Uint8Array(10), gov: true });
  assert.ok(small[0]![0]!.keys.at(-1)!.pubkey.equals(sdk.GOV_POINTER));
  const fin = sdk.finalize5Ix({ proposer: pk(1), config: A, idx: 1n, gov: true });
  assert.ok(fin.keys.at(-1)!.pubkey.equals(sdk.GOV_POINTER)); assert.equal(sdk.finalize5Ix({ proposer: pk(1), config: A, idx: 1n }).keys.length, fin.keys.length - 1);
});

test("each step is its own proposal: authority moves without the 24 h floor; the card's words and ✗ rules", () => {
  const pay = (ixs: TransactionInstruction[]) => sdk.encodeExecPayload5(VA, ixs).payload;
  const sg = sdk.setGovernanceIx({ vault: VA, newConfig: B }), kv = sdk.moveUpgradeKeyIx({ program: sdk.PROGRAM_ID, vault: VA, newConfig: B });
  const kp = sdk.moveUpgradeKeyIx({ program: POOL, vault: VA, newConfig: B }), p67 = governanceHandoverIx(POOL, VA, B);
  for (const ix of [sg, kv, kp]) { assert.ok(sdk.movesAuthority(pay([ix]), VA)); assert.equal(sdk.hasTag7Hatch(pay([ix])), false, "no 24 h floor: the vault's own lock and guard"); }
  const read = (ixs: TransactionInstruction[], pool: PublicKey | null = POOL) => sdk.describeExecSteps(sdk.decodeExecPayload5(pay(ixs)), VA, { poolProgram: pool });
  for (const ix of [sg, kv, kp, p67]) assert.equal(read([ix]).unread, 0, read([ix]).steps.join("\n"));
  assert.equal(read([sg]).steps[0], `step 1: Make vault ${VB} (settings ${B}) the governance vault: from then on only its proposals may upgrade the programs or move the vault program's key, and this vault may do neither. Move the program keys before this step`);
  assert.match(read([kv]).steps[0]!, new RegExp(`^step 1: MOVE KEY: hand the upgrade authority of .* from this vault to vault ${VB} \\(settings ${B}\\)`));
  assert.equal(read([p67]).steps[0], `step 1: Hand the pool's governance to vault ${VB} (settings ${B}, pool program ${POOL}): from then on only it may pause, resume or change the pool's settings; the pool's pending schedules are cancelled`);
  assert.equal(read([p67], null).unread, 1, "without the pool program the card cannot read op 67");
  // ✗: refused shapes, retired steps
  const x = (ix: TransactionInstruction, why: RegExp) => { const r = read([ix]); assert.ok(r.unread > 0, r.steps.join("\n")); assert.match(r.steps.join("\n"), why); };
  const keysOf = (ix: TransactionInstruction, f: (k: TransactionInstruction["keys"]) => TransactionInstruction["keys"], data = ix.data) => new TransactionInstruction({ programId: ix.programId, data, keys: f(ix.keys.map((k) => ({ ...k }))) });
  x(keysOf(sg, (k) => { k[0]!.isWritable = false; return k; }), /changes who governs, but it is not in the one form.*SetGovernance, 37, not in its one shape/);
  x(keysOf(sg, (k) => k, Buffer.from([37, 0])), /not in its one shape/);
  x(keysOf(kp, (k) => k.slice(0, 3)), /tag 4\) not in the one shape/);
  x(keysOf(p67, (k) => [...k, { pubkey: sdk.programDataPda(POOL), isSigner: false, isWritable: false }]), /op 67\) not in its one shape/);
  x(keysOf(p67, (k) => { k[2]!.pubkey = A; return k; }), /op 67\) not in its one shape/);
  assert.match(sdk.govStepWords(sg, VB)!, /^✗/, "signed by another vault");
  for (const t of [38, 39, 40]) assert.match(sdk.govStepWords(new TransactionInstruction({ programId: sdk.PROGRAM_ID, data: Buffer.from([t]), keys: [] }), VA)!, /retired/);
  assert.equal(sdk.govStepWords(p67, VA), null); assert.equal(sdk.keyMoveWords(sg, VA), null);
  assert.equal(sdk.poolHandoverWords(p67, VA, null), null);
  // the receiving vault each step names (D4-M2)
  for (const ix of [sg, kv, p67]) { const r = sdk.handoverReceiver(ix, VA, POOL)!; assert.ok(r.config.equals(B) && r.vault.equals(VB)); }
  assert.equal(sdk.handoverReceiver(keysOf(kp, (k) => k.slice(0, 3)), VA, POOL), null);
});

test("receiverWords: the receiving vault's approvals and waits from its settings; ✗ for anything the program refuses", () => {
  const b = config5(9, { lock: 3 * 86_400, guard: 7 * 86_400 });
  assert.deepEqual(sdk.receiverWords(B, VB, b), { ok: true, words: "The receiving vault, read from chain just now: 1 of its 2 people must approve; time lock 3 days; moving a key or the governance waits 7 days" });
  assert.equal(sdk.receiverWords(B, VB, config5(9)).words, "The receiving vault, read from chain just now: 1 of its 2 people must approve; time lock none");
  const no = (a: Parameters<typeof sdk.receiverWords>[2], why: RegExp, cfg = B, vault = VB) => { const r = sdk.receiverWords(cfg, vault, a); assert.equal(r.ok, false); assert.match(r.words, why); assert.match(r.words, /^✗/); };
  no(null, /do not exist on chain/);
  no({ ...b, owner: sdk.SYSTEM_PROGRAM }, /not the vault program's/);
  no({ ...b, data: Buffer.alloc(sdk.CONFIG4_SPACE) }, /current layout \(5\)/);
  no(config5(10), /do not belong to vault/, B, VB);
  no(b, /do not belong to vault/, B, VA);
  assert.match(sdk.HANDOVER_FINAL, /cannot undo/);
  // reviewer S3-L3: closed-mode receiver missing pool or loader warns before handover
  const closed = config5(9);
  closed.data[sdk.C5.FLAGS] = 0;
  const cw = sdk.receiverWords(B, VB, closed, POOL);
  assert.equal(cw.ok, true);
  assert.match(cw.words, /closed mode: it cannot yet run the pool \/ upgrade a program \/ return the vault program's key: add them to its allowed list first/);
});

// ---- the CLI ----
function cli(me: PublicKey, ptr: Uint8Array | null, extra: [PublicKey, Acc][] = []) {
  const accounts = new Map<string, Acc>([[A.toBase58(), config5(8)], [B.toBase58(), config5(9)], ...extra.map(([k, a]) => [k.toBase58(), a] as [string, Acc])]);
  if (ptr) accounts.set(sdk.GOV_POINTER.toBase58(), { data: Buffer.from(ptr), owner: sdk.PROGRAM_ID, lamports: 1 });
  const out: string[] = [], sent: TransactionInstruction[][] = [];
  const d: CliDeps = {
    conn: { getAccountInfo: async (k: PublicKey) => accounts.get(k.toBase58()) ?? null, getMinimumBalanceForRentExemption: async (n: number) => (128 + n) * 6960, getBalance: async () => 10_000_000_000 },
    settings: { role: "propose-execute", config: me.toBase58(), proposer: agent.toBase58(), cluster: "mainnet", rpc: "https://example.invalid", keychainAccount: "AGENT" } as AgentSettings,
    out: (l: string) => out.push(l), now: () => 1_000_000,
    key: async () => ({ publicKey: agent, send: async (txs) => { sent.push(...txs); return txs.map(() => "sig"); }, sendV1: async (ixs) => { sent.push(ixs); return "v1"; } }),
  };
  return { d, sent, text: () => out.join("\n"), accounts };
}

test("CLI governance: shows the pointer and the pool's governance; reads only", async () => {
  const none = cli(A, null);
  assert.equal(await runCli(["governance"], none.d), 0); assert.match(none.text(), /does not exist yet/);
  const cfg = new Uint8Array(256); cfg[0] = 2; cfg.set(VA.toBytes(), 8);
  const t = cli(A, pointer({ config: A }), [[poolConfigPda(POOL), { data: Buffer.from(cfg), owner: POOL, lamports: 1 }]]);
  assert.equal(await runCli(["governance", "--pool", POOL.toBase58()], t.d), 0, t.text());
  assert.match(t.text(), new RegExp(`pool ${POOL}: governance vault ${VA} \\(this vault\\)$`, "m"));
  assert.match(t.text(), new RegExp(`governance vault ${VA} \\(settings ${A}\\) \\(this vault\\)`));
  assert.doesNotMatch(t.text(), /offer/); assert.equal(t.sent.length, 0);
});

test("CLI governance-handover: one item per proposal, in the guide's order, each with the receiving vault's policy", async () => {
  const p = pointer({ config: A });
  const world = (o: { poolGov?: PublicKey; poolKey?: PublicKey; vaultKey?: PublicKey } = {}): [PublicKey, Acc][] => [
    [poolConfigPda(POOL), poolConfig(o.poolGov ?? VA)], [sdk.programDataPda(POOL), programData(o.poolKey ?? VA)], [sdk.programDataPda(sdk.PROGRAM_ID), programData(o.vaultKey ?? VA)]];
  const args = (step?: string) => ["governance-handover", "--config", B.toBase58(), "--pool", POOL.toBase58(), ...(step ? ["--step", step] : [])];
  // no step: where each item is, and the order with its reasons; nothing sent
  const guide = cli(A, p, world({ poolGov: VB }));
  assert.equal(await runCli(args(), guide.d), 0, guide.text());
  assert.match(guide.text(), new RegExp(`Handover from vault ${VA} to vault ${VB}`));
  for (const [i, o] of sdk.HANDOVER_ORDER.entries()) assert.ok(guide.text().includes(`${i + 1}. ${o.step}: ${o.why}`), o.step);
  assert.match(guide.text(), /the pool's governance: the new vault; the pool's key: this vault/);
  assert.match(guide.text(), /the pointer names this vault; the vault program's key: this vault/);
  assert.equal(guide.sent.length, 0);
  // each step: its words, the receiving vault read from chain, the cannot-undo line; dry run
  const steps: [string, RegExp][] = [["pool-governance", /Hand the pool's governance to vault/], ["pool-key", /MOVE KEY: hand the upgrade authority/], ["vault-key", /MOVE KEY: hand the upgrade authority/]];
  for (const [step, words] of steps) {
    const t = cli(A, p, world());
    assert.equal(await runCli(args(step), t.d), 0, t.text());
    assert.match(t.text(), words); assert.match(t.text(), /The receiving vault, read from chain just now: 1 of its 2 people must approve; time lock none/);
    assert.ok(t.text().includes(sdk.HANDOVER_FINAL), step); assert.match(t.text(), /Dry run/); assert.equal(t.sent.length, 0, step);
    assert.match(t.text(), /timing: no wait/, `${step}: no 24 h floor (the vault's own lock 0)`); assert.doesNotMatch(t.text(), /at least 24 h/);
  }
  // the pointer: refused while the vault program's key is still here (P11 would strand it); then fine, and sent
  const early = cli(A, p, world());
  assert.equal(await runCli(args("pointer"), early.d), 1); assert.match(early.text(), /still with this vault: move it first \(--step vault-key\)/);
  // H-F5 (V7 r4b): "ready" only when the key is confirmed with the new vault: a third holder or an unread ProgramData is not
  const third = cli(A, p, world({ vaultKey: pk(0x7c) }));
  assert.equal(await runCli(args("pointer"), third.d), 1); assert.match(third.text(), /not confirmed with the new vault .*: not ready for the pointer/);
  const unread = cli(A, p, world({ vaultKey: VB }));
  unread.accounts.delete(sdk.programDataPda(sdk.PROGRAM_ID).toBase58());
  assert.equal(await runCli(args("pointer"), unread.d), 1); assert.match(unread.text(), /with nobody \(or unreadable\), not confirmed with the new vault/);
  assert.equal(third.sent.length + unread.sent.length, 0);
  const last = cli(A, p, world({ poolGov: VB, poolKey: VB, vaultKey: VB }));
  assert.equal(await runCli([...args("pointer"), "--yes"], last.d), 0, last.text());
  assert.match(last.text(), new RegExp(`Make vault ${VB} \\(settings ${B}\\) the governance vault`));
  const fin = last.sent.flat().find((ix) => ix.programId.equals(sdk.PROGRAM_ID) && ix.data[0] === sdk.IX5.PROPOSE5)!;
  assert.ok(fin.keys.at(-1)!.pubkey.equals(sdk.GOV_POINTER), "the governance vault's finalize carries the pointer");
  // refusals before anything is built
  const r = async (who: PublicKey, a: string[], why: RegExp, w = world(), ptr: Uint8Array | null = p) => { const t = cli(who, ptr, w); assert.equal(await runCli(a, t.d), 1, t.text()); assert.match(t.text(), why); assert.equal(t.sent.length, 0); };
  await r(A, args("pool-governance"), /the pool's governance is the new vault, not this vault/, world({ poolGov: VB }));
  await r(A, args("pool-key"), /is with the new vault, not this vault/, world({ poolKey: VB }));
  await r(B, ["governance-handover", "--config", A.toBase58(), "--step", "vault-key"], /not the governance vault/);
  await r(B, ["governance-handover", "--config", A.toBase58(), "--step", "pointer"], /not the governance vault/);
  await r(A, ["governance-handover", "--config", B.toBase58(), "--step", "pool-key"], /--pool <pool program> is required/);
  await r(A, args("everything"), /--step must be/);
  await r(A, ["governance-handover", "--config", A.toBase58(), "--step", "pointer"], /HandoverToSelf/);
  await r(A, ["governance-handover", "--config", pk(0x77).toBase58(), "--step", "vault-key"], /live layout-5 vault/, [...world(), [pk(0x77), { data: Buffer.alloc(sdk.CONFIG4_SPACE), owner: sdk.PROGRAM_ID, lamports: 1 }]]);
  await r(A, ["governance-handover", "--config", pk(0x78).toBase58(), "--step", "vault-key"], /live layout-5 vault/);
  // a config that decodes as layout 5 but is not the vault program's PDA of its id: the card's receiver check refuses
  await r(A, ["governance-handover", "--config", pk(0x79).toBase58(), "--step", "pool-key", "--pool", POOL.toBase58()], /do not belong to vault/, [...world(), [pk(0x79), config5(9)]]);
  for (const gone of ["governance-offer", "governance-cancel", "governance-accept", "governance-claim"]) { const t = cli(A, p); assert.equal(await runCli([gone], t.d), 1, gone); assert.equal(OPTIONS[gone], undefined, gone); }
  // B4b-L1 (V7 r4b): op 67's authority is the pool's Config, so the pool steps (and the guide) go without the pointer;
  // the vault program's key and the pointer still need it
  for (const step of ["pool-governance", "pool-key", undefined]) {
    const t = cli(A, null, world());
    assert.equal(await runCli(args(step), t.d), 0, `${step}: ${t.text()}`); assert.equal(t.sent.length, 0);
    if (!step) assert.match(t.text(), /the pointer names nothing \(no pointer yet\)/);
  }
  for (const step of ["vault-key", "pointer"]) await r(A, args(step), /there is no governance pointer yet/, world(), null);
  // ... and through the MCP tool (server.ts forwards to the CLI)
  const m = cli(A, null, world());
  const res = await handler((out) => ({ ...m.d, out }))({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "vault_governance-handover", arguments: { config: B.toBase58(), pool: POOL.toBase58(), step: "pool-governance" } } }) as { result: { isError: boolean; content: { text: string }[] } };
  assert.equal(res.result.isError, false, res.result.content[0]!.text); assert.match(res.result.content[0]!.text, /Hand the pool's governance to vault/);
});

test("CLI governance-init; MCP tools for governance and governance-handover, not governance-init", async () => {
  const exists = cli(A, pointer({ config: A }));
  assert.equal(await runCli(["governance-init", "--config", A.toBase58()], exists.d), 1); assert.match(exists.text(), /exists already/);
  const pd = new Uint8Array(45); pd[0] = 3; pd[12] = 1; pd.set(agent.toBytes(), 13); // ProgramData: tag 3, slot, Some(authority)
  const init = cli(A, null, [[sdk.programDataPda(sdk.PROGRAM_ID), { data: Buffer.from(pd), owner: sdk.LOADER_UPGRADEABLE, lamports: 1 }]]);
  assert.equal(await runCli(["governance-init", "--config", A.toBase58(), "--yes"], init.d), 0, init.text());
  assert.deepEqual([...init.sent.flat().find((ix) => ix.programId.equals(sdk.PROGRAM_ID))!.data], [36]);
  const other = new Uint8Array(pd); other.set(pk(5).toBytes(), 13);
  const notAuth = cli(A, null, [[sdk.programDataPda(sdk.PROGRAM_ID), { data: Buffer.from(other), owner: sdk.LOADER_UPGRADEABLE, lamports: 1 }]]);
  assert.equal(await runCli(["governance-init", "--config", A.toBase58(), "--yes"], notAuth.d), 1); assert.match(notAuth.text(), /not the upgrade authority/);
  const names = tools().map((x) => x.name);
  for (const c of ["governance", "governance-handover"]) { assert.ok(OPTIONS[c], c); assert.ok(names.includes(`vault_${c}`), c); }
  for (const c of ["governance-offer", "governance-cancel", "governance-accept", "governance-claim"]) assert.ok(!names.includes(`vault_${c}`), c);
  assert.ok(OPERATOR_ONLY.includes("governance-init") && !names.includes("vault_governance-init"));
});

test("reviewer C-L2 (V7 r4): reviewProposal / approveReviewed read a pool handover step with the pool program, as approve does", () => {
  const ix = governanceHandoverIx(POOL, VA, B), payload = sdk.encodeExecPayload5(VA, [ix]).payload;
  const p = { kind: sdk.KIND_EXEC, payloadHash: new Uint8Array(createHash("sha256").update(payload).digest()), declaration: [] } as unknown as sdk.Proposal5View;
  const blind = sdk.reviewProposal(p, payload, VA);
  assert.ok(!blind.steps.some((s) => /Hand the pool's governance/.test(s)), blind.steps.join("\n"));
  const r = sdk.reviewProposal(p, payload, VA, { poolProgram: POOL });
  assert.ok(r.steps.some((s) => s.includes(`Hand the pool's governance to vault ${VB}`)), r.steps.join("\n"));
  assert.equal(r.unread, 0);
});

// Round 5 (reviewer S3-F2, F3): the no-step run puts the assets first in its closing line, says who approves, and lists an
// open proposal with more than one handover step (finalized before rule 86) to cancel first.
test("governance-handover without step: assets first in the closing line; a two-step proposal is listed to cancel", async () => {
  const { handoverStep } = await import("../src/cli.ts");
  const loader = sdk.moveUpgradeKeyIx({ program: POOL, vault: VA, newConfig: B }), ptr = sdk.setGovernanceIx({ vault: VA, newConfig: B });
  assert.equal(handoverStep(loader, VA), true); assert.equal(handoverStep(ptr, VA), true);
  assert.equal(handoverStep(SystemProgram.transfer({ fromPubkey: VA, toPubkey: B, lamports: 1 }), VA), false);
  const t = cli(A, pointer({ config: A }), [[poolConfigPda(POOL), poolConfig(VA)]]);
  assert.equal(await runCli(["governance-handover", "--config", B.toBase58(), "--pool", POOL.toBase58()], t.d), 0, t.text());
  assert.match(t.text(), /Assets first, with send --to the new vault; then propose one item at a time with --step pool-governance \| pool-key \| vault-key \| pointer/);
  assert.match(t.text(), /The key store asks a person at the desktop for each handover step, unless the vault owner gave this agent a full seat/);
  assert.match(t.text(), /No open proposal carries more than one handover step/);
  // a pre-86 proposal #1 with two handover steps (a key move and the pointer): listed, with the cancel to run
  const { payload } = sdk.encodeExecPayload5(VA, [loader, ptr]);
  const two = cli(A, pointer({ config: A }), [[poolConfigPda(POOL), poolConfig(VA)]]);
  const cfgA = two.accounts.get(A.toBase58())!; new DataView(cfgA.data.buffer, cfgA.data.byteOffset).setBigUint64(sdk.C5.LAST_NONCE, 1n, true);
  const pr = new Uint8Array(sdk.PROPOSAL_SPACE), pv = new DataView(pr.buffer), buf = sdk.bufferPda(A, 1n);
  pr[sdk.P5.TYPE] = sdk.TYPE_PROPOSAL; pr[sdk.P5.VERSION] = 5; pr[sdk.P5.KIND] = sdk.KIND_EXEC; pr[sdk.P5.STATUS] = sdk.STATUS_ACTIVE;
  pv.setBigUint64(sdk.P5.NONCE, 1n, true); pr.set(A.toBytes(), sdk.P5.CONFIG); pr.set(agent.toBytes(), sdk.P5.PROPOSER); pr.set(buf.toBytes(), sdk.P5.BUFFER);
  const b = new Uint8Array(sdk.BUFFER_HEADER + payload.length); new DataView(b.buffer).setUint32(4, payload.length, true); b.set(payload, sdk.BUFFER_HEADER);
  two.accounts.set(sdk.proposalPda(A, 1n).toBase58(), { data: Buffer.from(pr), owner: sdk.PROGRAM_ID, lamports: 1 });
  two.accounts.set(buf.toBase58(), { data: Buffer.from(b), owner: sdk.PROGRAM_ID, lamports: 1 });
  assert.equal(await runCli(["governance-handover", "--config", B.toBase58(), "--pool", POOL.toBase58()], two.d), 0, two.text());
  assert.match(two.text(), /proposal #1 carries 2 handover steps in one proposal .*Cancel it before the handover \(cancel --idx 1\)/);
  assert.equal(two.sent.length, 0);
});

test("reviewer S3-L1 / S3-L4: receiver's open handover step is warned on governance-handover and receiverLine; non-governor handover is flagged; staleGovernanceText names 1 hour", async () => {
  const { staleGovernanceText } = await import("../src/cli.ts");
  assert.match(staleGovernanceText(8n), /one hour after it reached the head/);
  assert.match(staleGovernanceText(8n), /after a hand-back it could run again/);

  // Receiver B has an open proposal #1 that moves the pointer on to vault C.
  const C = PublicKey.findProgramAddressSync([new Uint8Array(32).fill(0x55)], sdk.PROGRAM_ID)[0];
  const VC = sdk.vaultPda(C);
  const ptrToC = sdk.setGovernanceIx({ vault: VB, newConfig: C });
  const { payload } = sdk.encodeExecPayload5(VB, [ptrToC]);
  const t = cli(A, pointer({ config: A }), [[poolConfigPda(POOL), poolConfig(VA)]]);
  const cfgB = t.accounts.get(B.toBase58())!;
  new DataView(cfgB.data.buffer, cfgB.data.byteOffset).setBigUint64(sdk.C5.LAST_NONCE, 1n, true);
  const pr = new Uint8Array(sdk.PROPOSAL_SPACE), pv = new DataView(pr.buffer), buf = sdk.bufferPda(B, 1n);
  pr[sdk.P5.TYPE] = sdk.TYPE_PROPOSAL; pr[sdk.P5.VERSION] = 5; pr[sdk.P5.KIND] = sdk.KIND_EXEC; pr[sdk.P5.STATUS] = sdk.STATUS_ACTIVE;
  pv.setBigUint64(sdk.P5.NONCE, 1n, true); pr.set(B.toBytes(), sdk.P5.CONFIG); pr.set(agent.toBytes(), sdk.P5.PROPOSER); pr.set(buf.toBytes(), sdk.P5.BUFFER);
  const b = new Uint8Array(sdk.BUFFER_HEADER + payload.length); new DataView(b.buffer).setUint32(4, payload.length, true); b.set(payload, sdk.BUFFER_HEADER);
  t.accounts.set(sdk.proposalPda(B, 1n).toBase58(), { data: Buffer.from(pr), owner: sdk.PROGRAM_ID, lamports: 1 });
  t.accounts.set(buf.toBase58(), { data: Buffer.from(b), owner: sdk.PROGRAM_ID, lamports: 1 });

  // governance-handover (no --step) prints the receiver queue warning
  assert.equal(await runCli(["governance-handover", "--config", B.toBase58(), "--pool", POOL.toBase58()], t.d), 0, t.text());
  assert.match(t.text(), new RegExp(`the receiving vault has open proposal #1 that moves the governance pointer on to vault ${VC.toBase58()}; it can run as soon as this step lands\\. Cancel it first\\.`));

  // readReceivers + receiverLine (used by approve, execute, reviewProposal, keyd) also carries the warning
  const stepToB = sdk.setGovernanceIx({ vault: VA, newConfig: B });
  const reads = await sdk.readReceivers([stepToB], VA, POOL, { getAccountInfo: (k) => t.d.conn.getAccountInfo(k) });
  const rl = sdk.receiverLine(stepToB, VA, POOL, reads)!;
  assert.equal(rl.ok, true);
  assert.match(rl.words, new RegExp(`the receiving vault has open proposal #1 that moves the governance pointer on to vault ${VC.toBase58()}`));

  // S3-L1 fix 2: non-governor 37 is flagged unread on describeExecSteps with the stays-queued warning
  const ev = sdk.decodeExecPayload5(sdk.encodeExecPayload5(VA, [stepToB]).payload);
  const nonGov = sdk.describeExecSteps(ev, VA, { isGovernance: false });
  assert.ok(nonGov.unread >= 1);
  assert.match(nonGov.steps.join("\n"), /it would fail after the approvals are spent \(it stays queued and runs if this vault receives governance while the proposal is valid\)/);
});

test("reviewer S3-I1 / S3-I2 / S3-I3: kill governanceOnly, handoverStep and looksLikePoolGov mutants", async () => {
  const { governanceOnly, handoverStep } = await import("../src/cli.ts");
  const ownKey = sdk.moveUpgradeKeyIx({ program: sdk.PROGRAM_ID, vault: VA, newConfig: B });
  const extKey = sdk.moveUpgradeKeyIx({ program: POOL, vault: VA, newConfig: B });
  const upg = new TransactionInstruction({ programId: sdk.LOADER_UPGRADEABLE, data: Buffer.from([3, 0, 0, 0]), keys: [] });
  const ptr = sdk.setGovernanceIx({ vault: VA, newConfig: B });
  const p67 = governanceHandoverIx(POOL, VA, B);
  // S3-I1: governanceOnly covers 37, Upgrade (tag 3), and own-ProgramData tag 4, but not external-ProgramData tag 4
  assert.equal(governanceOnly(ptr), true);
  assert.equal(governanceOnly(ownKey), true);
  assert.equal(governanceOnly(upg), true);
  assert.equal(governanceOnly(extKey), false);
  // S3-I2: handoverStep matches on-chain shapes (op 67 requires 3 accounts; 37 requires 1 byte + 3 accounts + writable pointer)
  assert.equal(handoverStep(p67, VA), true);
  assert.equal(handoverStep(new TransactionInstruction({ programId: POOL, data: p67.data, keys: p67.keys.slice(0, 2) }), VA), false);
  assert.equal(handoverStep(new TransactionInstruction({ programId: sdk.PROGRAM_ID, data: Buffer.from([37, 0]), keys: ptr.keys }), VA), false);
  // S3-I3: op 67 without a pool program in settings gets "no pool program is set here — do not approve"
  const blind67 = sdk.readPoolGovStep(p67, VA, { program: null });
  assert.ok(blind67 && blind67.blocked.some((b) => /no pool program is set here.*do not approve/.test(b)));
});

test("S3-R7-3: receiverHandoverWarnings warns on staged Upgrade (tag 3) and own-key hatch (tag 7)", async () => {
  const t = cli(A, pointer({ config: A }), [[poolConfigPda(POOL), poolConfig(VA)]]);
  const cfgB = t.accounts.get(B.toBase58())!;
  new DataView(cfgB.data.buffer, cfgB.data.byteOffset).setBigUint64(sdk.C5.LAST_NONCE, 2n, true);
  // Proposal #1 on B: Upgrade (tag 3) of POOL
  const buf1 = sdk.bufferPda(B, 1n);
  const upgIx = new TransactionInstruction({
    programId: sdk.LOADER_UPGRADEABLE,
    data: Buffer.from([3, 0, 0, 0]),
    keys: [
      { pubkey: sdk.programDataPda(POOL), isSigner: false, isWritable: true },
      { pubkey: POOL, isSigner: false, isWritable: true },
      { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true },
      { pubkey: VB, isSigner: false, isWritable: true },
      { pubkey: sdk.SYSVAR_RENT, isSigner: false, isWritable: false },
      { pubkey: sdk.SYSVAR_CLOCK, isSigner: false, isWritable: false },
      { pubkey: VB, isSigner: true, isWritable: false },
    ],
  });
  const p1 = sdk.encodeExecPayload5(VB, [upgIx]).payload;
  const pr1 = new Uint8Array(sdk.PROPOSAL_SPACE), pv1 = new DataView(pr1.buffer);
  pr1[sdk.P5.TYPE] = sdk.TYPE_PROPOSAL; pr1[sdk.P5.VERSION] = 5; pr1[sdk.P5.KIND] = sdk.KIND_EXEC; pr1[sdk.P5.STATUS] = sdk.STATUS_ACTIVE;
  pv1.setBigUint64(sdk.P5.NONCE, 1n, true); pr1.set(B.toBytes(), sdk.P5.CONFIG); pr1.set(agent.toBytes(), sdk.P5.PROPOSER); pr1.set(buf1.toBytes(), sdk.P5.BUFFER);
  const b1 = new Uint8Array(sdk.BUFFER_HEADER + p1.length); new DataView(b1.buffer).setUint32(4, p1.length, true); b1.set(p1, sdk.BUFFER_HEADER);
  t.accounts.set(sdk.proposalPda(B, 1n).toBase58(), { data: Buffer.from(pr1), owner: sdk.PROGRAM_ID, lamports: 1 });
  t.accounts.set(buf1.toBase58(), { data: Buffer.from(b1), owner: sdk.PROGRAM_ID, lamports: 1 });

  // Proposal #2 on B: own-key tag 7 (SetAuthorityChecked on vault program's own ProgramData)
  const buf2 = sdk.bufferPda(B, 2n), outside = Keypair.generate().publicKey;
  const p2 = sdk.hatchOutPayload5({ programData: sdk.programDataPda(sdk.PROGRAM_ID), vault: VB, target: outside }).payload;
  const pr2 = new Uint8Array(sdk.PROPOSAL_SPACE), pv2 = new DataView(pr2.buffer);
  pr2[sdk.P5.TYPE] = sdk.TYPE_PROPOSAL; pr2[sdk.P5.VERSION] = 5; pr2[sdk.P5.KIND] = sdk.KIND_EXEC; pr2[sdk.P5.STATUS] = sdk.STATUS_ACTIVE;
  pv2.setBigUint64(sdk.P5.NONCE, 2n, true); pr2.set(B.toBytes(), sdk.P5.CONFIG); pr2.set(agent.toBytes(), sdk.P5.PROPOSER); pr2.set(buf2.toBytes(), sdk.P5.BUFFER);
  const b2 = new Uint8Array(sdk.BUFFER_HEADER + p2.length); new DataView(b2.buffer).setUint32(4, p2.length, true); b2.set(p2, sdk.BUFFER_HEADER);
  t.accounts.set(sdk.proposalPda(B, 2n).toBase58(), { data: Buffer.from(pr2), owner: sdk.PROGRAM_ID, lamports: 1 });
  t.accounts.set(buf2.toBase58(), { data: Buffer.from(b2), owner: sdk.PROGRAM_ID, lamports: 1 });

  const warnings = await sdk.receiverHandoverWarnings(t.d.conn, B, sdk.decodeConfig5(new Uint8Array(cfgB.data)), POOL);
  assert.equal(warnings.length, 2, `expected 2 warnings, got ${JSON.stringify(warnings)}`);
  assert.match(warnings[0]!, /proposal #1.*upgrades a program/i);
  assert.match(warnings[0]!, /named in the governance pointer and holds that program's upgrade key/);
  assert.doesNotMatch(warnings[0]!, /as soon as this step lands/);
  assert.match(warnings[1]!, new RegExp(`proposal #2.*vault program.*${outside.toBase58()}`));
  assert.match(warnings[1]!, new RegExp(`named in the governance pointer, holds the vault program's upgrade key, and ${outside.toBase58()} co-signs execute`));
  assert.doesNotMatch(warnings[1]!, /as soon as this step lands/);
});

test("S3-R7-2: CLI governance-handover (no --step) prints receiverWords including closed-mode pool warning", async () => {
  const t = cli(A, pointer({ config: A }), [[poolConfigPda(POOL), poolConfig(VA)]]);
  // Make receiver B closed-mode (flags: 0) with loader allowlisted but POOL missing
  const cfgB = t.accounts.get(B.toBase58())!;
  const d = new Uint8Array(cfgB.data);
  sdk.writePolicy(d, { threshold: 2, occupied: 0b111, flags: 0, timeLockSecs: 0, schemes: [2, 2, 2, 0, 0, 0, 0, 0],
    proposers: [{ key: agent.toBytes(), memberDevice: true, limit: 0 }], allowlist: [sdk.LOADER_UPGRADEABLE.toBytes()], vetoThreshold: 0, humanFloor: 1,
    agentMask: 0, agentVetoMask: 0, sharedSeatMask: 0, extras: [], scopes: [] });
  t.accounts.set(B.toBase58(), { ...cfgB, data: Buffer.from(d) });
  assert.equal(await runCli(["governance-handover", "--config", B.toBase58(), "--pool", POOL.toBase58()], t.d), 0, t.text());
  assert.match(t.text(), /closed mode: it cannot yet run the pool/);
});

test("S3-R8-03: CLI and MCP step-specific governance-handover (--step pool-governance / pool-key) warn when closed receiver lacks pool", async () => {
  const pdPool = sdk.programDataPda(POOL);
  const pdData = new Uint8Array(45);
  new DataView(pdData.buffer).setUint32(0, 3, true);
  pdData[12] = 1;
  pdData.set(VA.toBytes(), 13);
  const mkClosed = () => {
    const t = cli(A, pointer({ config: A }), [
      [poolConfigPda(POOL), poolConfig(VA)],
      [pdPool, { data: Buffer.from(pdData), owner: sdk.LOADER_UPGRADEABLE, lamports: 1 }],
    ]);
    const cfgB = t.accounts.get(B.toBase58())!;
    const d = new Uint8Array(cfgB.data);
    sdk.writePolicy(d, { threshold: 2, occupied: 0b111, flags: 0, timeLockSecs: 0, schemes: [2, 2, 2, 0, 0, 0, 0, 0],
      proposers: [{ key: agent.toBytes(), memberDevice: true, limit: 0 }], allowlist: [sdk.LOADER_UPGRADEABLE.toBytes()], vetoThreshold: 0, humanFloor: 1,
      agentMask: 0, agentVetoMask: 0, sharedSeatMask: 0, extras: [], scopes: [] });
    t.accounts.set(B.toBase58(), { ...cfgB, data: Buffer.from(d) });
    return t;
  };
  for (const step of ["pool-governance", "pool-key"]) {
    const t = mkClosed();
    assert.equal(await runCli(["governance-handover", "--config", B.toBase58(), "--pool", POOL.toBase58(), "--step", step], t.d), 0, t.text());
    assert.match(t.text(), /closed mode: it cannot yet run the pool/, `CLI --step ${step}`);
    const h = handler((out) => ({ ...t.d, out }));
    const res = await h({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "vault_governance-handover", arguments: { config: B.toBase58(), pool: POOL.toBase58(), step } } }) as { result: { isError: boolean; content: [{ text: string }] } };
    assert.equal(res.result.isError, false, `MCP --step ${step}`);
    assert.match(res.result.content[0].text, /closed mode: it cannot yet run the pool/, `MCP --step ${step}`);
  }
});

test("S3-R8-04: CLI and MCP governance-handover give a recovery retry message when reading receiver settings fails on RPC", async () => {
  const t = cli(A, pointer({ config: A }), [[poolConfigPda(POOL), poolConfig(VA)]]);
  const origGet = t.d.conn.getAccountInfo;
  const failReceiverConn = {
    ...t.d.conn,
    getAccountInfo: async (k: PublicKey) => {
      if (k.equals(B)) throw new Error("ETIMEDOUT rpc read");
      return origGet(k);
    },
  };
  const dFail = { ...t.d, conn: failReceiverConn };
  assert.equal(await runCli(["governance-handover", "--config", B.toBase58(), "--pool", POOL.toBase58()], dFail), 1);
  assert.match(t.text(), /could not read the receiving vault's settings.*Check the RPC connection and try again/);
  assert.doesNotMatch(t.text(), /ETIMEDOUT/);

  const h = handler((out) => ({ ...dFail, out }));
  const res = await h({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "vault_governance-handover", arguments: { config: B.toBase58(), pool: POOL.toBase58() } } }) as { result: { isError: boolean; content: [{ text: string }] } };
  assert.equal(res.result.isError, true);
  assert.match(res.result.content[0].text, /could not read the receiving vault's settings.*Check the RPC connection and try again/);
});

test("S3-R9-02: CLI and MCP governance-handover --step wrap the govPropose receiver re-read RPC failure", async () => {
  const mkFlaky = () => {
    const t = cli(A, pointer({ config: A }), [[poolConfigPda(POOL), poolConfig(VA)]]);
    const origGet = t.d.conn.getAccountInfo;
    let reads = 0;
    const conn = {
      ...t.d.conn,
      getAccountInfo: async (k: PublicKey) => {
        if (k.equals(B) && ++reads >= 2) throw new Error("ETIMEDOUT second read");
        return origGet(k);
      },
    };
    return { t, d: { ...t.d, conn } };
  };
  const { t, d } = mkFlaky();
  assert.equal(await runCli(["governance-handover", "--config", B.toBase58(), "--pool", POOL.toBase58(), "--step", "pool-governance"], d), 1);
  assert.match(t.text(), /could not read the receiving vault's settings.*nothing sent.*try again/);
  assert.doesNotMatch(t.text(), /ETIMEDOUT/);

  const m = mkFlaky();
  const h = handler((out) => ({ ...m.d, out }));
  const res = await h({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "vault_governance-handover", arguments: { config: B.toBase58(), pool: POOL.toBase58(), step: "pool-governance" } } }) as { result: { isError: boolean; content: [{ text: string }] } };
  assert.equal(res.result.isError, true);
  assert.match(res.result.content[0].text, /could not read the receiving vault's settings.*nothing sent.*try again/);
  assert.doesNotMatch(res.result.content[0].text, /ETIMEDOUT/);
});
