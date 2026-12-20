// Round 1 fixes, Section B (pool money flow): regression tests per ledger ID.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PoolError } from "../src/errors.ts";
import { reviewSession } from "../src/review.ts";
import { sendV1Session } from "../src/send-v1.ts";
import { rig, type Outcome } from "./r1-chain.ts";
import { Keypair, PublicKey, SystemProgram, type Transaction } from "@solana/web3.js";
import { reclaimLostRace } from "../src/race.ts";
import { buildRelayPlan } from "../src/relay-plan.ts";
import { cappedFiles } from "./capped-fixture.ts";
import { runCli, type CliDeps } from "../src/cli.ts";
import { handler } from "../src/mcp.ts";
import { decodeSession } from "../src/session.ts";
import { floatPda } from "../src/layout.ts";
import type { PoolSigner } from "../src/send.ts";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { PROGRAM } from "./r1-chain.ts";
import { buildDeposit, buildPlan } from "../src/plan.ts";
import { noteFromSeed } from "../src/note.ts";
import type { SessionFile } from "../src/session.ts";
import { DEADLINE_TAIL_OFF, LATE_ATTACH_OFF, META_OFF, PENDING_BYTES, QUERIES_T192 } from "../src/layout.ts";

const is = (code: string) => (e: unknown) => e instanceof PoolError && e.code === code;
const birthErr = (n: number): Outcome => ({ err: { InstructionError: [0, { Custom: n }] } });
const isBirth = (ops: number[]) => ops.length === 3 && ops[0] === 43;

async function v1Send(c: ReturnType<typeof rig>, extra: Record<string, unknown> = {}) {
  const shown = await reviewSession({ connection: c.connection, session: c.session, level: "low" });
  return sendV1Session({ connection: c.connection, session: c.session, shown, review: { level: "low" }, signer: c.v1Signer, save: () => undefined, pollMs: 1, ...extra });
}

// B-03: the v1 sender re-reads the race before every wave, as the legacy sender does.
test("B-03 v1 sender: another session pays after birth, nothing beyond attach is signed, result is NOTE_PAID_ELSEWHERE", { timeout: 30_000 }, async () => {
  let c!: ReturnType<typeof rig>;
  c = rig({ outcome: (op, n) => {
    if (op === 43 && n === 0) { c.overrides.set(c.sessionKey.toBase58(), c.acct(c.sessionAccount())); c.paidElsewhere(); }
    return "ok";
  } });
  const attach = c.session.txs.findIndex((t) => t.ixs.some((ix) => ix.op === 39));
  await assert.rejects(v1Send(c), is("NOTE_PAID_ELSEWHERE"));
  assert.equal(c.signed(), attach + 1, "signed through attach (op 39), nothing after");
  assert.ok(!c.sends.some((s) => s.ops.includes(24) || s.ops.includes(25) || s.ops.includes(40)), "no seal, query or finalize was sent");
});

test("B-03 v1 sender: 146 at birth returns the queue wait; 164 at birth throws ROOT_MOVED", { timeout: 30_000 }, async () => {
  const a = rig({ outcome: (op, n) => (op === 43 && n === 0 ? birthErr(146) : "ok") });
  const r = await v1Send(a);
  assert.equal(r.status, "waiting");
  assert.equal(r.status === "waiting" && r.code, "FLOAT_SHORT");
  assert.equal(r.session.txs[0]!.sent, null, "the refused birth's signature is not kept");
  const b = rig({ outcome: (op, n) => (op === 43 && n === 0 ? birthErr(164) : "ok") });
  await assert.rejects(v1Send(b), is("ROOT_MOVED"));
  assert.ok(isBirth(b.sends[0]!.ops) && b.sends.length === 1);
});

test("B-03 v1 sender: third expiry of one step returns TREE_BUSY", { timeout: 30_000 }, async () => {
  const c = rig({ outcome: (op) => (op === 46 ? "drop" : "ok") });
  c.setHeight(2000);
  const r = await v1Send(c);
  assert.equal(r.status, "waiting");
  assert.equal(r.status === "waiting" && r.code, "TREE_BUSY");
  assert.equal(c.sends.filter((s) => s.ops[0] === 46).length >= 3, true);
});


// ---- B-04 / B-05 / B-06: review reads this action's own accounts (session, nullifier, pending deposit) ----
const SIG = "1".repeat(64);
const signedThrough = (s: SessionFile, keep: (t: SessionFile["txs"][number], i: number) => boolean): SessionFile =>
  ({ ...s, txs: s.txs.map((t, i) => (keep(t, i) ? { ...t, signature: SIG } : t)) });
const review = (c: ReturnType<typeof rig>, session: SessionFile, level: "low" | "medium" = "low") =>
  reviewSession({ connection: c.connection, spendEnv: c.spendEnv, session, level });
const codes = (r: Awaited<ReturnType<typeof reviewSession>>) => r.blockers.map((b) => b.code);

test("B-04 review: born full-size session whose root left the ring has no STALE_ROOT and the sender signs the next step", { timeout: 30_000 }, async () => {
  const c = rig();
  c.overrides.set(c.sessionKey.toBase58(), c.acct(c.sessionAccount()));
  c.rollRing();
  const born = signedThrough(c.session, (_t, i) => i === 0);
  const r = await review(c, born);
  assert.deepEqual(codes(r), [], "a pinned, live session is payable whatever the ring holds now");
  const sent = await sendV1Session({ connection: c.connection, session: born, shown: r, review: { level: "low" }, signer: c.v1Signer, save: () => undefined, pollMs: 1, stopAfterConfirmed: 1 });
  assert.equal(sent.status, "paused");
  assert.equal(c.signed(), 1);
});

test("B-04 review: unborn session with the same ring still blocks STALE_ROOT", async () => {
  const c = rig();
  c.rollRing();
  assert.ok(codes(await review(c, c.session)).includes("STALE_ROOT"));
});

test("B-04 review: born session pinned to another root, ring gone: STALE_ROOT still blocks", async () => {
  const c = rig();
  const s = c.sessionAccount(); s[META_OFF + 4]! ^= 1; // the pin names a different root than this proof's
  c.overrides.set(c.sessionKey.toBase58(), c.acct(s));
  c.rollRing();
  assert.ok(codes(await review(c, signedThrough(c.session, (_t, i) => i === 0))).includes("STALE_ROOT"));
});

test("B-04 review: born session past its deadline is not signed (SESSION_EXPIRED), only reclaimed", async () => {
  const c = rig();
  const s = c.sessionAccount(); s.writeBigUInt64LE(0n, META_OFF - 8); s.writeUInt16LE(50, DEADLINE_TAIL_OFF); // created 0, deadline 50, slot 100
  c.overrides.set(c.sessionKey.toBase58(), c.acct(s));
  assert.ok(codes(await review(c, signedThrough(c.session, (_t, i) => i === 0))).includes("SESSION_EXPIRED"));
});


// A T192 top-up input (pub_sign 1) from the pinned pool build, made out to this payer; the queries are not read by the review.
function topupPlan(payer: PublicKey): SessionFile {
  const setupInput = new Uint8Array(readFileSync(resolve(import.meta.dirname, "../../../../pool/out/notetree-e2e/t192-topup/cached/setup-input.bin")));
  const publicBin = new Uint8Array(392), view = new DataView(publicBin.buffer), input = Buffer.from(setupInput);
  // Recipient limbs (public words 18..33) rewritten to this payer: the review parses the input, it does not verify the proof.
  const raw = payer.toBytes();
  for (let i = 0; i < 16; i++) input.writeUInt32LE(raw[i * 2]! | (raw[i * 2 + 1]! << 8), input.length - 196 + (18 + i) * 4);
  for (let i = 0; i < 49; i++) view.setBigUint64(i * 8, BigInt(input.readUInt32LE(input.length - 196 + i * 4)), true);
  return buildPlan({ programId: PROGRAM, payer, recipient: payer, kind: "topup", publicBin, setupInput: new Uint8Array(input),
    queries: Array.from({ length: QUERIES_T192 }, () => new Uint8Array([9, 8, 7])) });
}

test("B-04/B-06 review: paid session, root gone, close is allowed; a top-up after its payout needs only the close fee", async () => {
  const w = rig();
  w.overrides.set(w.sessionKey.toBase58(), w.acct(w.sessionAccount({ attached: true })));
  w.paidHere(); w.rollRing();
  const wr = await review(w, signedThrough(w.session, (t) => !t.ixs.some((ix) => ix.op === 42)));
  assert.deepEqual(codes(wr), []);

  const t = rig({ plan: topupPlan });
  t.overrides.set(t.sessionKey.toBase58(), t.acct(t.sessionAccount({ attached: true })));
  t.paidHere(); t.rollRing();
  const closeOnly = signedThrough(t.session, (x) => !x.ixs.some((ix) => ix.op === 42));
  const probe = await review(t, closeOnly);
  // B3-D5: the wallet also keeps its own rent floor (rent(0) = 890,880 here) after it pays.
  t.overrides.set(t.kp.publicKey.toBase58(), t.acct(Buffer.alloc(0), Number(probe.networkFeeLamports) + 890_880));
  const tr = await review(t, closeOnly);
  assert.deepEqual(codes(tr), [], "the close is not blocked by PAYER_SHORT");
  assert.equal(BigInt(tr.payerNeedsLamports), BigInt(tr.networkFeeLamports) + 890_880n, "after the payout only the close fee (and the wallet's floor) is owed");
});

function pendingAcct(c: ReturnType<typeof rig>, charged: bigint) {
  const p = Buffer.alloc(PENDING_BYTES); p[0] = 1; p.writeBigUInt64LE(10_000_000n, 1); c.kp.publicKey.toBuffer().copy(p, 45); p.writeBigUInt64LE(charged, 114);
  return c.acct(p, 2_000_000);
}
const depositRig = () => {
  const note = noteFromSeed(new Uint8Array(32).fill(0x22), 10_000_000n);
  return rig({ plan: (payer) => buildDeposit({ programId: PROGRAM, payer, amount: 10_000_000n, pre: note.preBytes, commitment: note.commitmentBytes }) });
};
const pendingKey = (s: SessionFile) => s.txs.flatMap((t) => t.ixs).find((ix) => ix.op === 53)!.accounts[5]!.pubkey;

test("B-06 review: op 53 confirmed, pending PDA present, payer holds exactly the append fee: no PAYER_SHORT", async () => {
  const c = depositRig();
  const after53 = signedThrough(c.session, (_t, i) => i === 0);
  c.overrides.set(pendingKey(c.session), pendingAcct(c, 100_000n));
  const probe = await review(c, after53);
  c.overrides.set(c.kp.publicKey.toBase58(), c.acct(Buffer.alloc(0), Number(probe.networkFeeLamports) + 890_880));
  const r = await review(c, after53);
  assert.deepEqual(codes(r), []);
  assert.equal(BigInt(r.payerNeedsLamports), BigInt(r.networkFeeLamports) + 890_880n, "op 55 needs no principal, rent or fee again (B3-D5: plus the wallet's floor)");
});

test("B-06 review: local flag says op 53 confirmed but the pending PDA is absent: the review does not waive", async () => {
  const c = depositRig();
  const after53 = signedThrough(c.session, (_t, i) => i === 0);
  c.overrides.set(c.kp.publicKey.toBase58(), c.acct(Buffer.alloc(0), 5_000));
  const r = await review(c, after53);
  assert.ok(codes(r).includes("PAYER_SHORT"));
  assert.ok(BigInt(r.payerNeedsLamports) > 10_000_000n, "the principal is still asked for");
});


test("B-06 review: a pending PDA that names another depositor does not waive this payer's deposit", async () => {
  const c = depositRig();
  const after53 = signedThrough(c.session, (_t, i) => i === 0);
  const other = pendingAcct(c, 100_000n); other.data.fill(7, 45, 77);
  c.overrides.set(pendingKey(c.session), other);
  c.overrides.set(c.kp.publicKey.toBase58(), c.acct(Buffer.alloc(0), 5_000));
  assert.ok(codes(await review(c, after53)).includes("PAYER_SHORT"));
});

test("B-05 review: Config fee changes after birth; the born session shows its snapshot, an unborn one the new fee; a deposit after op 53 too", async () => {
  const c = rig();
  c.cfg.writeBigUInt64LE(200_000n, 104);
  assert.equal((await review(c, c.session)).floatContribution.lamports, "200000", "unborn: the Config fee");
  c.overrides.set(c.sessionKey.toBase58(), c.acct(c.sessionAccount()));
  assert.equal((await review(c, signedThrough(c.session, (_t, i) => i === 0))).floatContribution.lamports, "100000", "born: the snapshot");
  const growing = Buffer.alloc(200); growing.writeBigUInt64LE(100_000n, 86);
  c.overrides.set(c.sessionKey.toBase58(), c.acct(growing));
  assert.equal((await review(c, signedThrough(c.session, (_t, i) => i === 0))).floatContribution.lamports, "100000", "still growing: the header snapshot");

  const d = depositRig();
  d.cfg.writeBigUInt64LE(200_000n, 104);
  d.overrides.set(pendingKey(d.session), pendingAcct(d, 100_000n));
  assert.equal((await review(d, signedThrough(d.session, (_t, i) => i === 0))).floatContribution.lamports, "100000", "after op 53: the pending snapshot");
});

// ---- B-01: the reclaim accepts only the transaction it built ----
const legacySigner = (kp: Keypair, alter?: (tx: Transaction) => void): PoolSigner => ({
  publicKey: kp.publicKey,
  signAllTransactions: async <T extends Transaction>(txs: T[]) => txs.map((tx) => { alter?.(tx); tx.sign(kp); return tx; }),
});

test("B-01 reclaimLostRace: a wallet-appended transfer is refused with WALLET_ALTERED_TX and nothing is broadcast", async () => {
  const c = rig();
  c.overrides.set(c.sessionKey.toBase58(), c.acct(c.sessionAccount({ attached: true })));
  c.paidElsewhere();
  const wallet = legacySigner(c.kp, (tx) => tx.add(SystemProgram.transfer({ fromPubkey: c.kp.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 123_456 })));
  await assert.rejects(reclaimLostRace({ connection: c.connection, session: c.session, signer: wallet }), is("WALLET_ALTERED_TX"));
  assert.equal(c.sends.length, 0);
});

test("B-01 reclaimLostRace: an unattached session's reclaim needs its payer; the honest attached reclaim is sent", async () => {
  const c = rig();
  const late = c.sessionAccount({ attached: false }); late[LATE_ATTACH_OFF] = 1; // born late: no stake back, payer must sign
  c.overrides.set(c.sessionKey.toBase58(), c.acct(late));
  c.paidElsewhere();
  await assert.rejects(reclaimLostRace({ connection: c.connection, session: c.session, signer: legacySigner(Keypair.generate()) }), is("RECLAIM_NEEDS_PAYER"));
  assert.equal(c.sends.length, 0);
  c.overrides.set(c.sessionKey.toBase58(), c.acct(c.sessionAccount({ attached: true })));
  await reclaimLostRace({ connection: c.connection, session: c.session, signer: legacySigner(c.kp) });
  assert.deepEqual(c.sends.map((s) => s.ops), [[45]]);
});

// ---- B-07: the capped planner refuses a withdraw to its own payer, like the full planner ----
test("B-07 buildRelayPlan: payer == recipient throws RECIPIENT_IS_PAYER unless acknowledged, and carries the warning when acknowledged", () => {
  const { files, recipient } = cappedFiles(0);
  const queries = [...Array.from({ length: 5 }, (_, t) => files[`/q/cap/tree-${t}.bin`]!), ...Array.from({ length: 42 }, (_, q) => files[`/q/capped/query-${String(q).padStart(2, "0")}.bin`]!)];
  const base = { programId: PROGRAM, recipient, kind: "withdraw" as const, publicBin: files["/pub"]!, setupInput: files["/setup"]!, queries };
  assert.throws(() => buildRelayPlan({ ...base, payer: recipient }), (e: { code?: string }) => e.code === "RECIPIENT_IS_PAYER");
  const acked = buildRelayPlan({ ...base, payer: recipient, allowPayerRecipient: true });
  assert.deepEqual(acked.warnings.map((w) => w.code), ["RECIPIENT_IS_PAYER"]);
  const relayed = buildRelayPlan({ ...base, payer: Keypair.generate().publicKey });
  assert.deepEqual(relayed.warnings, [], "relay mode with the relayer as payer is unaffected");
});

// ---- B-09: CLI and MCP reach op 48 and the Low capped v1 plan ----
function mem(files: Record<string, Uint8Array> = {}): { deps: CliDeps; out: string[]; files: Record<string, Uint8Array> } {
  const out: string[] = [];
  return { out, files, deps: { stdout: (l) => out.push(l), stderr: () => {}, env: {}, readFile: (p) => { const f = files[p]; if (!f) throw new Error(`missing ${p}`); return f; },
    writeFile: (p, d) => { files[p] = d; }, randomBytes: (n) => new Uint8Array(n).fill(5) } };
}
const mcpCall = async (m: ReturnType<typeof mem>, name: string, args: Record<string, unknown>) =>
  (await handler(() => m.deps)({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } })) as { result: { content: { text: string }[]; isError: boolean } };

test("B-09 CLI and MCP float-topup plan op 48 from the payer to the float, free, nothing sent", async () => {
  const payer = Keypair.generate().publicKey;
  const cli = mem();
  assert.equal(await runCli(["float-topup", "--program", PROGRAM.toBase58(), "--payer", payer.toBase58(), "--lamports", "5000000", "--session-out", "/s"], cli.deps), 0, cli.out.join("\n"));
  const body = JSON.parse(cli.out[0]!);
  assert.equal(body.sent, false); assert.equal(body.kind, "float-topup");
  const session = decodeSession(new TextDecoder().decode(cli.files["/s"]!));
  assert.equal(session.kind, "float-topup"); assert.equal(session.recipient, floatPda(PROGRAM).toBase58());
  assert.deepEqual(session.txs.flatMap((t) => t.ixs.map((ix) => ix.op)), [48]);
  const viaMcp = mem();
  const r = await mcpCall(viaMcp, "pool_float_topup", { program: PROGRAM.toBase58(), payer: payer.toBase58(), lamports: "5000000", "session-out": "/s" });
  assert.equal(r.result.isError, false, r.result.content[0]!.text);
  assert.deepEqual(viaMcp.files["/s"], cli.files["/s"], "the same plan from both surfaces");
});

test("B-09 CLI and MCP Low --capped plan a direct v1 capped withdraw from the wallet to a fresh address", async () => {
  const { files, recipient } = cappedFiles(0);
  const wallet = Keypair.generate().publicKey;
  const args = ["--program", PROGRAM.toBase58(), "--payer", wallet.toBase58(), "--recipient", recipient.toBase58(), "--public-bin", "/pub", "--setup-input", "/setup", "--queries-dir", "/q", "--session-out", "/s", "--level", "low"];
  const cli = mem({ ...files });
  assert.equal(await runCli(["withdraw", ...args, "--capped"], cli.deps), 0, cli.out.join("\n"));
  const body = JSON.parse(cli.out[0]!);
  assert.equal(body.route, "direct"); assert.equal(body.capped, true);
  const session = decodeSession(new TextDecoder().decode(cli.files["/s"]!));
  assert.equal(session.payer, wallet.toBase58());
  assert.ok(session.txs.every((t) => t.txVersion === "v1"), "the capped v1 plan, not the full path");
  const shown = await reviewSession({ connection: rig().connection, session, level: "low" });
  assert.ok(!shown.blockers.some((b) => b.code === "FULL_PATH_NEEDS_SELF"), "a fresh recipient is not refused as a full-path plan");
  const viaMcp = mem({ ...files });
  const named: Record<string, unknown> = { capped: true };
  for (let i = 0; i < args.length; i += 2) named[args[i]!.slice(2)] = args[i + 1];
  const r = await mcpCall(viaMcp, "pool_withdraw", named);
  assert.equal(r.result.isError, false, r.result.content[0]!.text);
  assert.deepEqual(viaMcp.files["/s"], cli.files["/s"]);
  const self = mem({ ...files });
  assert.equal(await runCli(["withdraw", ...args.slice(0, 4), "--recipient", wallet.toBase58(), ...args.slice(6), "--capped"], self.deps), 1);
  assert.equal(JSON.parse(self.out[0]!).error.code, "RECIPIENT_IS_PAYER");
});
