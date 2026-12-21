// K1 (ONE-PUSH-DESIGN-v4.md 3, 2.7): the shared key store never releases two signatures for one (seat, index) with
// different messages, across clients, crashes and retries. Test keys and a fake chain only; no Keychain, no network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, linkSync, symlinkSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { spawn, type ChildProcess } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as sdk from "../../vault-sdk/src/index.ts";
import { governanceHandoverIx } from "../../pool-sdk/src/pause.ts";
import * as wots from "../../../apps/web/lib/pq-wots16.ts";
import * as v4 from "../../../apps/web/lib/pq-vault-v4.ts";
import { readFeedsFile, readVenuesFile, startDaemon, type DaemonOptions } from "../src/daemon.ts";
const writeTmp = (text: string) => { const f = join(mkdtempSync(join(tmpdir(), "keyd-feeds-")), "f.json"); writeFileSync(f, text); return f; };
import { keydClient, request } from "../src/client.ts";
import { restore } from "../src/restore.ts";
import { chainLinks, masterKey, openChain, readState } from "../src/store.ts";

const SEAT = 1, KEYS = 24; // owner 12-12 key reserve: above 10 keys left, so an ordinary signature is not held back
const config = new sdk.PublicKey(new Uint8Array(32).fill(0x11)), vault = sdk.vaultPda(config);
const CFG = config.toBase58();
const fill = (v: number) => new Uint8Array(32).fill(v);
const sha = (m: Uint8Array) => createHash("sha256").update(m).digest("hex");
const same = (a: Uint8Array, b: Uint8Array) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
// Real exec payloads behind the test's hashes (audit r2: an approval needs a payload read from chain that matches its
// hash): tag t = a payment of `amount` lamports to [t]*32, declaring that amount of SOL; its buffer is [t ^ 0xff]*32.
type Made = { payload: Uint8Array; hash: Uint8Array; buffer: sdk.PublicKey };
const byHash = new Map<string, Made>(), byTag = new Map<number, Made>();
const made5 = (tag: number, amount: bigint, also?: [string, bigint], odd = false): Made => {
  const to = new sdk.PublicKey(fill(tag));
  // odd: a second step this store cannot read (a Memo-like call to an unknown program)
  const extra = odd ? [new sdk.TransactionInstruction({ programId: new sdk.PublicKey(fill(0x5e)), keys: [], data: Buffer.from([1]) })] : [];
  const { payload } = sdk.encodeExecPayload5(vault, [new sdk.TransactionInstruction({ programId: sdk.SYSTEM_PROGRAM, keys: [{ pubkey: vault, isSigner: true, isWritable: true }, { pubkey: to, isSigner: false, isWritable: true }],
    data: Buffer.concat([Buffer.from([2, 0, 0, 0]), Buffer.from(sdk.u64(amount))]) }), ...extra], { declare: new Map([[sdk.NATIVE_MINT.toBase58(), amount], ...(also ? [also] : [])]) });
  const x = { payload, hash: new Uint8Array(createHash("sha256").update(payload).digest()), buffer: new sdk.PublicKey(fill(tag ^ 0xff)) };
  byHash.set(sha(payload), x); byTag.set(tag, x);
  return x;
};
const tagged = (tag: number) => byTag.get(tag) ?? made5(tag, 1n);
const msg = (o: { next: Uint8Array; action?: number; kind?: number; idx?: bigint; tag?: number; seat?: number }) => sdk.voteMessage({
  action: o.action ?? sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: o.idx ?? 5n, kind: o.kind ?? sdk.KIND_EXEC,
  payloadHash: tagged(o.tag ?? 0x99).hash, validUntil: 2_000_000_000n, seat: o.seat ?? SEAT, seatEpoch: 0, next: o.next });

// The high-water mark (owner 11-22 item 1 B) in memory, as the Keychain item holds it.
const memHw = (v: number | null = null) => { const h = { v, writes: 0, async read() { return h.v; }, write(i: number) { h.v = i; h.writes++; } }; return h; };
async function setup(extra: Partial<DaemonOptions> = {}) {
  const dir = mkdtempSync(join(tmpdir(), "keyd-")), key = randomBytes(32);
  const r = await restore({ dir, config: CFG, seat: SEAT, keys: KEYS, shared: true, keySource: async () => key });
  const { seed } = openChain(dir, key, CFG, SEAT), links = chainLinks(seed, KEYS);
  const chain = { link: links[0]! as Uint8Array | null }, asks: string[] = [], props = new Map<bigint, sdk.Proposal5View>();
  let answer = true, auto = true, hold: Promise<void> | null = null;
  const hw = memHw(), view = { fail: false };
  const payloads = new Map<string, Uint8Array>(), made = new Set<bigint>();
  const d = await startDaemon({ dir, config: CFG, seat: SEAT, keySource: async () => key, highWater: hw, chainView: async () => { if (view.fail) throw new Error("rpc down"); return chain.link; },
    confirm: async (s) => { asks.push(s); return answer; }, proposalView: async (i) => { const v = props.get(i); if ((v as unknown) === "fail") throw new Error("rpc down"); return v ?? null; },
    payloadView: async (b) => { await hold; return payloads.get(b.toBase58()) ?? [...byHash.values()].find((x) => x.buffer.equals(b))?.payload ?? null; }, ...extra });
  // auto: a message to sign has its proposal on the fake chain (an active one of class NONE, so never unattended), unless
  // the test put one there itself or turned auto off.
  const onChain = (m: Uint8Array) => {
    const i = sdk.dv(m).getBigUint64(159, true);
    if (auto && m[25] !== sdk.ACTION_OPEN_CONFIG && (!props.has(i) || made.has(i))) { made.add(i); const x = byHash.get(Buffer.from(m.slice(168, 200)).toString("hex")); props.set(i, payment(i, 0, 0n, { payloadHash: m.slice(168, 200), buffer: x?.buffer ?? config, klass: sdk.CLASS_NONE, declaration: x ? declOf(x.payload) : [] })); }
  };
  const wrap = (c: ReturnType<typeof keydClient>) => ({ ...c, sign: (m: Uint8Array, x?: { change?: Uint8Array }) => { onChain(m); return c.sign(m, x); } });
  return { dir, key, seed, links, chain, asks, d, r, props, payloads, hw, view, setAnswer: (a: boolean) => { answer = a; }, setAuto: (a: boolean) => { auto = a; }, setHold: (p: Promise<void> | null) => { hold = p; },
    ui: wrap(keydClient(join(dir, "ui.sock"), SEAT)), agent: wrap(keydClient(join(dir, "agent.sock"), SEAT)) };
}
// The signature verifies as key i of this chain: seatLink(recovered leaf, next) = link i.
const verifies = (links: Uint8Array[], i: number, m: Uint8Array, sig: Uint8Array) => same(v4.seatLink(wots.recoverLeaf(sig, m), links[i + 1]!), links[i]!);

test("two_clients_never_sign_one_index: 50 racing requests, ui + agent, different messages, one signature", async () => {
  const t = await setup();
  try {
    const msgs = Array.from({ length: 50 }, (_, k) => msg({ next: t.links[1]!, tag: k, idx: 100n + BigInt(k) })); // 50 proposals on chain
    const res = await Promise.allSettled(msgs.map((m, k) => (k % 2 ? t.agent : t.ui).sign(m)));
    const won = res.flatMap((r, k) => (r.status === "fulfilled" ? [k] : []));
    assert.equal(won.length, 1);
    for (const r of res) if (r.status === "rejected") assert.match(String(r.reason.message), /reserved for another message/);
    const k = won[0]!, sig = (res[k] as PromiseFulfilledResult<Uint8Array>).value;
    assert.ok(verifies(t.links, 0, msgs[k]!, sig));
    assert.equal(readState(t.dir).pending?.hash, sha(msgs[k]!));
    // a retry of every loser is still refused
    for (const [j, m] of msgs.entries()) if (j !== k) await assert.rejects(t.ui.sign(m), /reserved/);
  } finally { await t.d.close(); }
});

test("same_message_same_index_returns_same_signature, from either socket", async () => {
  const t = await setup();
  try {
    const m = msg({ next: t.links[1]! });
    const a = await t.ui.sign(m), b = await t.ui.sign(m), c = await t.agent.sign(m);
    assert.ok(same(a, b) && same(a, c));
    assert.ok(same(a, wots.sign(masterKey(t.seed, 0), m)));
    assert.equal(a.length, sdk.WOTS_SIG_LEN);
  } finally { await t.d.close(); }
});

test("pending_blocks_next_signature_until_landed_or_retired: resolution moves to i+1 when the link moves", async () => {
  const t = await setup();
  try {
    assert.ok(same(await t.ui.next(), t.links[1]!));
    const a = msg({ next: t.links[1]!, tag: 1 });
    await t.ui.sign(a);
    await assert.rejects(t.ui.sign(msg({ next: t.links[1]!, tag: 2 })), /reserved/);
    assert.ok(same(await t.ui.next(), t.links[1]!)); // still index 0
    t.chain.link = t.links[1]!; // a landed (or Retire5)
    assert.ok(same(await t.ui.next(), t.links[2]!));
    assert.equal(readState(t.dir).pending, null);
    const b = msg({ next: t.links[2]!, tag: 2 });
    const sb = await t.ui.sign(b);
    assert.ok(verifies(t.links, 1, b, sb));
    assert.equal(readState(t.dir).index, 1);
    // the old index's message is never signed again with the new key, and the old one cannot come back
    await assert.rejects(t.ui.sign(a), /reserved/);
  } finally { await t.d.close(); }
});

test("a wrong seat or a wrong next link is refused with nothing journaled", async () => {
  const t = await setup();
  try {
    await assert.rejects(t.ui.sign(msg({ next: t.links[1]!, seat: 2 })), /seat 2/);
    await assert.rejects(t.ui.sign(msg({ next: t.links[2]! })), /next link/);
    await assert.rejects(t.ui.sign(msg({ next: fill(3) })), /next link/);
    assert.deepEqual([readState(t.dir).index, readState(t.dir).pending], [0, null]);
    await t.ui.sign(msg({ next: t.links[1]! })); // and the index is still free
  } finally { await t.d.close(); }
});

test("r29 reviewer I-1/I-2: an action the program does not know, a BURN with a field set, or another vault is refused with nothing journaled", async () => {
  const t = await setup();
  try {
    const m = (f: (x: Uint8Array) => void) => { const x = msg({ next: t.links[1]!, action: sdk.ACTION_VETO }); f(x); return x; };
    await assert.rejects(t.ui.sign(m((x) => { x[25] = 0; })), /action 0 is none the vault program knows/);
    await assert.rejects(t.ui.sign(m((x) => { x[25] = 5; })), /action 5 is none the vault program knows/);
    const burn = sdk.burnMessage({ config, vault, cluster: 0, seat: SEAT, seatEpoch: 0, next: t.links[1]! });
    for (const at of [123, 140, 159, 167, 180, 200]) { const b = Uint8Array.from(burn); b[at] = 1; await assert.rejects(t.ui.sign(b), /BURN message has its epoch/, `byte ${at}`); }
    await assert.rejects(t.ui.sign(m((x) => { x.set(fill(0x22), 90); })), /another vault than this config's/);
    assert.deepEqual([readState(t.dir).index, readState(t.dir).pending], [0, null]);
    await t.ui.sign(burn); // a BURN as the program takes it is still asked and signed
  } finally { await t.d.close(); }
});

test("veto, settings opening and approval ask at the desktop, from either socket; declined = refused; pause-agent", async () => {
  const t = await setup();
  try {
    t.setAnswer(false);
    await assert.rejects(t.agent.sign(msg({ next: t.links[1]!, action: sdk.ACTION_VETO })), /declined/);
    const change = sdk.encodeConfigChange({ members: { remove: 1 << SEAT, add: [] } });
    const open = (c: Uint8Array) => sdk.voteMessage({ action: sdk.ACTION_OPEN_CONFIG, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: 0n, kind: sdk.KIND_CONFIG,
      payloadHash: new Uint8Array(createHash("sha256").update(c).digest()), validUntil: BigInt(Math.floor(Date.now() / 1000) + 86_400), seat: SEAT, seatEpoch: 0, next: t.links[1]! });
    await assert.rejects(t.agent.sign(open(change), { change }), /declined/);
    await assert.rejects(t.agent.sign(msg({ next: t.links[1]! })), /declined/);
    await assert.rejects(t.ui.sign(msg({ next: t.links[1]! })), /declined/, "the UI socket asks too (audit r1)");
    assert.equal(t.asks.length, 4);
    assert.match(t.asks[0]!, /^Your agent asks: .*VETO proposal #5/);
    assert.match(t.asks[1]!, /OPEN A SETTINGS CHANGE .*"remove":2/);
    assert.match(t.asks[2]!, /APPROVE proposal #5 by /);
    assert.match(t.asks[3]!, /^A program on this computer asks \(the desktop UI socket;[^)]*\): .*APPROVE proposal #5/);
    assert.deepEqual([readState(t.dir).index, readState(t.dir).pending], [0, null]);
    t.setAnswer(true);
    const v = msg({ next: t.links[1]!, action: sdk.ACTION_VETO });
    assert.ok(verifies(t.links, 0, v, await t.agent.sign(v)));
    assert.equal(t.asks.length, 5);
    await t.ui.sign(v); // the same message again: the same signature, no second ask
    assert.equal(t.asks.length, 5);
    const signed = readFileSync(join(t.dir, "requests.log"), "utf8").trim().split("\n").map((l) => JSON.parse(l)).filter((e) => e.op === "sign" && e.ok);
    assert.deepEqual(signed.map((e) => [e.origin, e.via]), [["agent", "tap"], ["ui", "ui"]]);

    await t.ui.pauseAgent();
    writeFileSync(join(t.dir, "agent-budget.json"), "{}"); rmSync(join(t.dir, "agent-paused")); // an edit of the files while it runs changes nothing (audit r1)
    await assert.rejects(t.agent.next(), /paused/);
    await assert.rejects(t.agent.sign(v), /paused/);
    await assert.rejects(t.agent.resumeAgent(), /paused/);
    assert.equal((await t.ui.status()).agentPaused, true);
    await t.ui.resumeAgent();
    assert.ok(same(await t.agent.next(), t.links[1]!));
    await assert.rejects(t.agent.pauseAgent(), /only the desktop UI/);

    const log = readFileSync(join(t.dir, "requests.log"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.ok(log.some((e) => e.origin === "agent" && e.op === "sign" && e.error === "declined at the desktop" && e.action === sdk.ACTION_VETO));
    assert.ok(log.some((e) => e.origin === "ui" && e.op === "pause-agent" && e.ok));
    assert.ok(!readFileSync(join(t.dir, "requests.log"), "utf8").includes(Buffer.from(wots.sign(masterKey(t.seed, 0), v)).toString("hex").slice(0, 64)));
  } finally { await t.d.close(); }
});

test("the chain file: the wrong key fails, and no file in the state dir holds the seed in clear", async () => {
  const t = await setup();
  try {
    await t.ui.sign(msg({ next: t.links[1]! }));
    assert.throws(() => openChain(t.dir, randomBytes(32), CFG, SEAT));
    assert.throws(() => openChain(t.dir, t.key, CFG, SEAT + 1)); // bound to its seat
    const seed = Buffer.from(t.seed), forms = [seed, Buffer.from(seed.toString("hex")), Buffer.from(seed.toString("base64").slice(0, 40)), Buffer.from(masterKey(t.seed, 0))];
    const files = readdirSync(t.dir).filter((f) => !f.endsWith(".sock"));
    assert.ok(files.includes("chain.enc") && files.includes("state.json") && files.includes("requests.log"));
    assert.equal(statSync(t.dir).mode & 0o777, 0o700);
    for (const f of ["ui.sock", "agent.sock", "chain.enc", "state.json", "requests.log"]) assert.equal(statSync(join(t.dir, f)).mode & 0o777, 0o600, f);
    for (const f of files) { const b = readFileSync(join(t.dir, f)); for (const x of forms) assert.equal(b.indexOf(x), -1, `${f} holds the seed`); }
  } finally { await t.d.close(); }
});

test("restore: a fresh chain, its link 0 in the ConfigChange that replaces the seat; never over an old chain", async () => {
  const t = await setup();
  try {
    assert.ok(same(t.r.link0, t.links[0]!));
    assert.deepEqual([...t.r.change], [3, sdk.SEC.MEMBERS, 1 << SEAT, 1 << SEAT, ...t.links[0]!, sdk.SCHEME_WOTS_K256_W16, 0, 1]);
    await assert.rejects(restore({ dir: t.dir, config: CFG, seat: SEAT, keys: KEYS, shared: true, keySource: async () => t.key }), /locked|already holds a chain|not empty/);
    // a chain not yet installed on chain signs nothing
    t.chain.link = fill(0x42);
    await assert.rejects(t.ui.sign(msg({ next: t.links[1]! })), /not on this chain/);
    assert.equal((await t.ui.status()).onChain, "not on this chain");
  } finally { await t.d.close(); }
  await assert.rejects(restore({ dir: t.dir, config: CFG, seat: SEAT, keys: KEYS, shared: true, keySource: async () => t.key }), /already holds a chain|not empty/);
});

// ---- child processes: the life lock, and a SIGKILL between the journal and the reply ----
const CHILD = new URL("./daemon-child.ts", import.meta.url).pathname;
function child(dir: string, key: Buffer, linkFile: string, extra: Record<string, string> = {}) {
  const p = spawn(process.execPath, [CHILD], { env: { ...process.env, KEYD_DIR: dir, KEYD_KEY: key.toString("hex"), KEYD_CONFIG: CFG, KEYD_SEAT: String(SEAT), KEYD_LINK_FILE: linkFile, ...extra } });
  let out = "", err = "";
  p.stdout.on("data", (d) => { out += d; });
  p.stderr.on("data", (d) => { err += d; });
  const exited = new Promise<{ code: number | null; signal: string | null; err: string }>((r) => p.on("exit", (code, signal) => r({ code, signal, err })));
  const ready = new Promise<void>((res, rej) => {
    p.stdout.on("data", () => { if (out.includes("ready")) res(); });
    exited.then((x) => rej(new Error(`daemon exited (${x.code}): ${x.err}`)));
  });
  return { p, ready, exited };
}
const kill = async (c: { p: ChildProcess; exited: Promise<unknown> }) => { c.p.kill("SIGKILL"); await c.exited; };

test("a second daemon on the same directory refuses to start; the lock goes with the process", async () => {
  const dir = mkdtempSync(join(tmpdir(), "keyd-")), key = randomBytes(32), linkFile = join(mkdtempSync(join(tmpdir(), "keyd-chain-")), "link");
  const r = await restore({ dir, config: CFG, seat: SEAT, keys: KEYS, shared: true, keySource: async () => key });
  writeFileSync(linkFile, Buffer.from(r.link0).toString("hex"));
  const a = child(dir, key, linkFile);
  await a.ready;
  const b = child(dir, key, linkFile);
  await assert.rejects(b.ready, /daemon\.lock is locked by another process/);
  await assert.rejects(startDaemon({ dir, config: CFG, seat: SEAT, keySource: async () => key, highWater: memHw(), chainView: async () => r.link0, confirm: async () => false }), /locked/);
  await kill(a);
  const c = child(dir, key, linkFile);
  await c.ready;
  await kill(c);
});

test("crash_after_journal_before_send_never_resigns_other_message", async () => {
  const dir = mkdtempSync(join(tmpdir(), "keyd-")), key = randomBytes(32), linkFile = join(mkdtempSync(join(tmpdir(), "keyd-chain-")), "link");
  const r = await restore({ dir, config: CFG, seat: SEAT, keys: KEYS, shared: true, keySource: async () => key });
  writeFileSync(linkFile, Buffer.from(r.link0).toString("hex"));
  const { seed } = openChain(dir, key, CFG, SEAT), links = chainLinks(seed, KEYS);
  const A = msg({ next: links[1]!, tag: 0xa }), B = msg({ next: links[1]!, tag: 0xb });

  const env = { KEYD_ALLOW_UI: "1", KEYD_PROPOSAL: `5:${Buffer.from(A.slice(168, 200)).toString("hex")}`, KEYD_PAYLOAD: Buffer.from(tagged(0xa).payload).toString("hex") };
  const crashing = child(dir, key, linkFile, { KEYD_TEST_CRASH_AFTER_JOURNAL: "1", ...env });
  await crashing.ready;
  const ui = keydClient(join(dir, "ui.sock"), SEAT);
  await assert.rejects(ui.sign(A)); // no reply: the process died after the fsync
  assert.equal((await crashing.exited).signal, "SIGKILL");
  assert.equal(readState(dir).pending?.hash, sha(A));

  const again = child(dir, key, linkFile, env);
  await again.ready;
  try {
    const st = await ui.status() as { pending: { hash: string; rule: string } };
    assert.equal(st.pending.hash, sha(A));
    assert.match(st.pending.rule, /landed if still live, else retire it \(Retire5\)/);
    await assert.rejects(ui.sign(B), /reserved for another message/);
    await assert.rejects(keydClient(join(dir, "agent.sock"), SEAT).sign(B)); // the child's confirm declines; either way no signature
    assert.ok(same(await ui.sign(A), wots.sign(masterKey(seed, 0), A)));
    assert.equal(readState(dir).pending?.hash, sha(A));
  } finally { await kill(again); }
});

test("approveWith(client, ctx) works unchanged over the socket, and the instruction carries key 0's signature", async () => {
  const t = await setup();
  try {
    const cfg = { vault, settingsEpoch: 1, digest: fill(7), laneBits: 0, lastLane: 0n, lastNonce: 5n,
      policy: { occupied: 1 << SEAT, schemes: [0, sdk.SCHEME_WOTS_K256_W16], agentMask: 0, agentVetoMask: 0, vetoThreshold: 0, scopes: [] },
      seats: [{ seat: SEAT, role: "human", shared: true, canVeto: true, link: t.links[0]!, seatEpoch: 0, laneOpen: false }] } as unknown as sdk.Config5View;
    const proposal = { config, epoch: 1, status: sdk.STATUS_ACTIVE, createdAt: 1_999_000_000n, lane: false, validUntil: 2_000_000_000n, bitmap: 0, idx: 5n, kind: sdk.KIND_EXEC, payloadHash: tagged(0x99).hash } as unknown as sdk.Proposal5View;
    const ix = await sdk.approveWith(t.ui, { config, cfg, proposal, cluster: 0 });
    const m = msg({ next: t.links[1]! });
    assert.equal(readState(t.dir).pending?.hash, sha(m)); // the SDK rebuilt exactly our message
    assert.ok(Buffer.from(ix.data).includes(Buffer.from(wots.sign(masterKey(t.seed, 0), m))));
  } finally { await t.d.close(); }
});

// What an honest RPC reports as a proposal's declaration: the payload's own (audit r3: keyd refuses a mismatch).
const declOf = (payload: Uint8Array) => [...sdk.decodeExecPayload5(payload).declaration].map(([a, amount]) => ({ asset: new sdk.PublicKey(a), amount }));
// A finalized queue proposal as the fake chain shows it: class PAYMENT, declaring `amount` of SOL; its payload is made5(tag, amount).
const payment = (idx: bigint, tag: number, amount: bigint, o: Partial<sdk.Proposal5View> = {}) => { const x = tag ? made5(tag, amount) : null; return ({
  idx, lane: false, kind: sdk.KIND_EXEC, status: sdk.STATUS_ACTIVE, count: 1, bitmap: 1, vetoes: 0, timeLockSecs: 0, bufLen: 1, bufWritten: 1,
  createdAt: 0n, validUntil: 2_000_000_000n, thresholdAt: 0n, lastApproval: 0n, config, proposer: config, buffer: x?.buffer ?? config, payloadHash: x?.hash ?? fill(tag),
  version: 5, admission: "queue", admissionSlot: 0, agentTargets: 0, klass: sdk.CLASS_PAYMENT, extrasUsed: 0, epoch: 1, vetoedAt: 0n,
  declaration: [{ asset: sdk.NATIVE_MINT, amount }], ...o }) as sdk.Proposal5View; };

test("agent simple payment within budget signs unattended (read from chain); anything else asks; 24 h budget holds", async () => {
  const t = await setup(), SOL = sdk.NATIVE_MINT.toBase58(), uiSock = join(t.dir, "ui.sock");
  const land = (i: number) => { t.chain.link = t.links[i]!; };
  try {
    t.setAuto(false);
    t.setAnswer(false); // every desktop ask is declined: a signature below means it went through unattended
    // no budget yet: a perfect payment still asks
    t.props.set(1n, payment(1n, 0x41, 100n));
    await assert.rejects(t.agent.sign(msg({ next: t.links[1]!, idx: 1n, tag: 0x41 })), /declined/);
    await assert.rejects(request(join(t.dir, "agent.sock"), { op: "set-budget", budget: { [SOL]: { perProposal: "1", perDay: "1" } } }), /only the desktop UI/);
    await assert.rejects(request(uiSock, { op: "set-budget", budget: { [SOL]: { perProposal: "150", perDay: "250" } } }), /declined/, "a budget change asks at the desktop");
    t.setAnswer(true);
    await request(uiSock, { op: "set-budget", budget: { [SOL]: { perProposal: "150", perDay: "250" } } });
    t.setAnswer(false);
    const asked = t.asks.length;
    const m1 = msg({ next: t.links[1]!, idx: 1n, tag: 0x41 });
    assert.ok(verifies(t.links, 0, m1, await t.agent.sign(m1)), "unattended");
    assert.ok(verifies(t.links, 0, m1, await t.agent.sign(m1)), "re-sign: same proposal, counted once");
    assert.equal(t.asks.length, asked, "no desktop ask for a simple payment");
    land(1);
    // each of these asks (and is declined): hash mismatch, wrong class, over perProposal, a veto, lane, settings, no proposal
    t.props.set(2n, payment(2n, 0x42, 100n));
    await assert.rejects(t.agent.sign(msg({ next: t.links[2]!, idx: 2n, tag: 0x43 })), /not on chain/, "payload hash differs from chain: refused, nothing to show");
    t.props.set(3n, payment(3n, 0x44, 100n, { klass: sdk.CLASS_NONE }));
    await assert.rejects(t.agent.sign(msg({ next: t.links[2]!, idx: 3n, tag: 0x44 })), /declined/, "not class PAYMENT");
    t.props.set(4n, payment(4n, 0x45, 151n));
    await assert.rejects(t.agent.sign(msg({ next: t.links[2]!, idx: 4n, tag: 0x45 })), /declined/, "over perProposal");
    // audit r3 (reviewer SDK H1): the payload declares SOL 100 and 10^15 of an asset with no budget. An RPC listing SOL twice
    // (same size as the signed map) is refused; an honest RPC's read asks, since that asset has no budget.
    const two = made5(0x46, 100n, [config.toBase58(), 10n ** 15n]);
    t.props.set(5n, payment(5n, 0, 100n, { payloadHash: two.hash, buffer: two.buffer, declaration: [{ asset: sdk.NATIVE_MINT, amount: 100n }, { asset: sdk.NATIVE_MINT, amount: 100n }] }));
    await assert.rejects(t.agent.sign(msg({ next: t.links[2]!, idx: 5n, tag: 0x46 })), /outflow cap differs from the one in the payload/, "an RPC listing SOL twice");
    t.props.set(5n, payment(5n, 0, 100n, { payloadHash: two.hash, buffer: two.buffer, declaration: declOf(two.payload) }));
    await assert.rejects(t.agent.sign(msg({ next: t.links[2]!, idx: 5n, tag: 0x46 })), /declined/, "an asset with no budget");
    t.props.set(6n, payment(6n, 0x47, 100n, { status: sdk.STATUS_VETOED }));
    await assert.rejects(t.agent.sign(msg({ next: t.links[2]!, idx: 6n, tag: 0x47 })), /not on chain/, "not active: refused");
    await assert.rejects(t.agent.sign(msg({ next: t.links[2]!, idx: 2n, tag: 0x42, action: sdk.ACTION_VETO })), /declined/, "a veto");
    await assert.rejects(t.agent.sign(msg({ next: t.links[2]!, idx: 9n, tag: 0x49 })), /not on chain/, "no proposal on chain: refused, nothing to show (audit r1)");
    assert.equal(readState(t.dir).pending, null, "no refused request reserved anything (#1 landed, so its record cleared)");
    // the 24 h budget: 100 used; 100 more fits (200 ≤ 250), then 100 more does not (300 > 250)
    const m2 = msg({ next: t.links[2]!, idx: 2n, tag: 0x42 });
    assert.ok(verifies(t.links, 1, m2, await t.agent.sign(m2)));
    land(2);
    t.props.set(7n, payment(7n, 0x48, 100n));
    await assert.rejects(t.agent.sign(msg({ next: t.links[3]!, idx: 7n, tag: 0x48 })), /budget for .* in its period/);
    assert.equal(readState(t.dir).pending, null, "over budget reserves nothing");
    // the member signs it from the desktop
    t.setAnswer(true);
    const m7 = msg({ next: t.links[3]!, idx: 7n, tag: 0x48 });
    assert.ok(verifies(t.links, 2, m7, await t.ui.sign(m7)));
    // a simple payment refused because its index is reserved for another message is not counted (index 2 holds m7)
    await request(uiSock, { op: "set-budget", budget: { [SOL]: { perProposal: "150", perDay: "1000" } } });
    t.setAnswer(false);
    const spendBefore = readFileSync(join(t.dir, "agent-spend.json"), "utf8");
    t.props.set(8n, payment(8n, 0x4a, 100n));
    await assert.rejects(t.agent.sign(msg({ next: t.links[3]!, idx: 8n, tag: 0x4a })), /reserved for another message/);
    assert.equal(readFileSync(join(t.dir, "agent-spend.json"), "utf8"), spendBefore, "a refused request debits nothing");
    // requests.log says how each released signature was allowed
    const vias = readFileSync(join(t.dir, "requests.log"), "utf8").trim().split("\n").map((l) => JSON.parse(l)).filter((e) => e.op === "sign" && e.ok).map((e) => e.via);
    assert.deepEqual([...new Set(vias)].sort(), ["budget", "ui"]);
  } finally { await t.d.close(); }
});

test("audit r21 C2, C3: an empty declaration reads as nothing may leave; u64::MAX is never printed, and unbounded SOL off a lone Upgrade says it fails", async () => {
  const t = await setup();
  try {
    t.setAuto(false);
    const to = new sdk.PublicKey(fill(0x57)), ask = async (payload: Uint8Array, i: number, decl: { asset: sdk.PublicKey; amount: bigint }[]) => {
      const buffer = new sdk.PublicKey(fill(0x70 + i)), h = new Uint8Array(createHash("sha256").update(payload).digest());
      t.props.set(BigInt(40 + i), payment(BigInt(40 + i), 0, 0n, { payloadHash: h, buffer, declaration: decl }));
      t.payloads.set(buffer.toBase58(), payload);
      t.chain.link = t.links[i]!;
      await t.ui.sign(sdk.voteMessage({ action: sdk.ACTION_VETO, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: BigInt(40 + i), kind: sdk.KIND_EXEC, payloadHash: h,
        validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[i + 1]! }));
      return t.asks.at(-1)!;
    };
    const tr = new sdk.TransactionInstruction({ programId: sdk.SYSTEM_PROGRAM, keys: [{ pubkey: vault, isSigner: true, isWritable: true }, { pubkey: to, isSigner: false, isWritable: true }],
      data: Buffer.concat([Buffer.from([2, 0, 0, 0]), Buffer.from(sdk.u64(5n))]) });
    const empty = await ask(sdk.encodeExecPayload5(vault, [tr]).payload, 0, []);
    assert.match(empty, /It declares no outflow: nothing may leave the vault\./);
    assert.doesNotMatch(empty, /no outflow cap declared/);
    const hand = sdk.encodeExecPayload5(vault, [tr], { declare: new Map([[sdk.NATIVE_MINT.toBase58(), 1n]]) }).payload; hand.fill(0xff, hand.length - 8); // SOL at u64::MAX, past the SDK
    const max = await ask(hand, 1, [{ asset: sdk.NATIVE_MINT, amount: sdk.UPGRADE_DECLARED_SOL }]);
    assert.match(max, /unbounded SOL, which the vault program accepts only on a lone program upgrade: this proposal fails at execute/);
    assert.doesNotMatch(max, /18446744073709551615|18,446,744,073/);
  } finally { await t.d.close(); }
});

test("audit r21-check C7 (program P1): SOL from 10^18 is unbounded: described in words, and an approval off a lone Upgrade is refused", async () => {
  const t = await setup();
  try {
    t.setAuto(false);
    const to = new sdk.PublicKey(fill(0x57));
    const put = (payload: Uint8Array, i: number, decl: { asset: sdk.PublicKey; amount: bigint }[]) => {
      const buffer = new sdk.PublicKey(fill(0x80 + i)), h = new Uint8Array(createHash("sha256").update(payload).digest());
      t.props.set(BigInt(60 + i), payment(BigInt(60 + i), 0, 0n, { payloadHash: h, buffer, declaration: decl }));
      t.payloads.set(buffer.toBase58(), payload);
      t.chain.link = t.links[i]!;
      return (action: number) => sdk.voteMessage({ action, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: BigInt(60 + i), kind: sdk.KIND_EXEC, payloadHash: h,
        validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[i + 1]! });
    };
    const tr = new sdk.TransactionInstruction({ programId: sdk.SYSTEM_PROGRAM, keys: [{ pubkey: vault, isSigner: true, isWritable: true }, { pubkey: to, isSigner: false, isWritable: true }],
      data: Buffer.concat([Buffer.from([2, 0, 0, 0]), Buffer.from(sdk.u64(5n))]) });
    // 10^18 past the SDK (which refuses it), on a plain transfer: the veto's words say it fails; an approval is refused
    const at = (amount: bigint) => { const p = sdk.encodeExecPayload5(vault, [tr], { declare: new Map([[sdk.NATIVE_MINT.toBase58(), 1n]]) }).payload; p.set(sdk.u64(amount), p.length - 8); return p; };
    assert.throws(() => sdk.encodeExecPayload5(vault, [tr], { declare: new Map([[sdk.NATIVE_MINT.toBase58(), sdk.UNBOUNDED_SOL]]) }), /unbounded SOL/);
    let m = put(at(sdk.UNBOUNDED_SOL), 0, [{ asset: sdk.NATIVE_MINT, amount: sdk.UNBOUNDED_SOL }]);
    await t.ui.sign(m(sdk.ACTION_VETO));
    assert.match(t.asks.at(-1)!, /May leave the vault: unbounded SOL, which the vault program accepts only on a lone program upgrade: this proposal fails at execute\. Steps/);
    assert.doesNotMatch(t.asks.at(-1)!, /1000000000000000000|at most unbounded|at most any/);
    const asks = t.asks.length;
    m = put(at(sdk.UNBOUNDED_SOL), 1, [{ asset: sdk.NATIVE_MINT, amount: sdk.UNBOUNDED_SOL }]);
    await assert.rejects(t.ui.sign(m(sdk.ACTION_APPROVE)), /declares unbounded SOL, .* it is not one: it fails at execute, so this store does not approve it/);
    assert.equal(t.asks.length, asks, "refused before the desktop is asked");
    // one lamport below is a number, "at most" in front of it, and may be approved (asked)
    m = put(at(sdk.UNBOUNDED_SOL - 1n), 2, [{ asset: sdk.NATIVE_MINT, amount: sdk.UNBOUNDED_SOL - 1n }]);
    t.setAnswer(false);
    await assert.rejects(t.ui.sign(m(sdk.ACTION_APPROVE)));
    assert.match(t.asks.at(-1)!, /at most 999999999999999999 of SOL/);
    // a lone Upgrade with unbounded SOL: words say an upgrade's spill
    const prog = new sdk.PublicKey(fill(0x92)), pd = sdk.programDataPda(prog), buf = new sdk.PublicKey(fill(0x93));
    const up = sdk.vaultUpgradePayload5({ programData: pd, program: prog, buffer: buf, spill: to, vault, bufferHash: fill(0x94) }).payload;
    m = put(up, 3, [{ asset: sdk.NATIVE_MINT, amount: sdk.UPGRADE_DECLARED_SOL }]);
    t.setAnswer(false);
    await assert.rejects(t.ui.sign(m(sdk.ACTION_APPROVE)), /declined at the desktop/); // asked, not refused by the store
    assert.match(t.asks.at(-1)!, /APPROVE proposal #63 .*any amount of SOL \(a lone program upgrade/);
  } finally { await t.d.close(); }
});

test("audit r1: the dialog shows what the proposal pays and to whom, read from chain; a settings opening needs its change", async () => {
  const t = await setup();
  try {
    t.setAuto(false);
    const to = new sdk.PublicKey(fill(0x55)), buffer = new sdk.PublicKey(fill(0x66));
    const { payload } = sdk.encodeExecPayload5(vault, [new sdk.TransactionInstruction({ programId: sdk.SYSTEM_PROGRAM, keys: [{ pubkey: vault, isSigner: true, isWritable: true }, { pubkey: to, isSigner: false, isWritable: true }],
      data: Buffer.concat([Buffer.from([2, 0, 0, 0]), Buffer.from(sdk.u64(1_234_567n))]) })], { declare: new Map([[sdk.NATIVE_MINT.toBase58(), 1_234_567n]]) });
    const h = new Uint8Array(createHash("sha256").update(payload).digest());
    t.props.set(5n, payment(5n, 0, 1_234_567n, { payloadHash: h, buffer }));
    t.payloads.set(buffer.toBase58(), payload);
    const m = sdk.voteMessage({ action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: 5n, kind: sdk.KIND_EXEC, payloadHash: h,
      validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[1]! });
    await t.ui.sign(m);
    assert.match(t.asks.at(-1)!, new RegExp(`May leave the vault: at most 1234567 of SOL \\(lamports\\)\\. Steps: pays 1234567 lamports to ${to.toBase58()}`));
    // a payload that is not the one on chain is not shown as if it were
    t.payloads.set(buffer.toBase58(), new Uint8Array([1, 2, 3]));
    t.chain.link = t.links[1]!;
    const m2 = sdk.voteMessage({ action: sdk.ACTION_VETO, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: 5n, kind: sdk.KIND_EXEC, payloadHash: h,
      validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[2]! });
    await t.ui.sign(m2);
    assert.match(t.asks.at(-1)!, /its payload could not be read/);
    // a settings opening without its change bytes, or with other ones, is refused before anything asks
    t.chain.link = t.links[2]!;
    const change = sdk.encodeConfigChange({ members: { remove: 1 << SEAT, add: [] } });
    const open = sdk.voteMessage({ action: sdk.ACTION_OPEN_CONFIG, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: 0n, kind: sdk.KIND_CONFIG,
      payloadHash: new Uint8Array(createHash("sha256").update(change).digest()), validUntil: BigInt(Math.floor(Date.now() / 1000) + 86_400), seat: SEAT, seatEpoch: 0, next: t.links[3]! });
    // audit r19 (reviewer program L): an opening valid past the longest lock plus a day is refused before any dialog
    const far = sdk.voteMessage({ action: sdk.ACTION_OPEN_CONFIG, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: 0n, kind: sdk.KIND_CONFIG,
      payloadHash: new Uint8Array(createHash("sha256").update(change).digest()), validUntil: BigInt(Math.floor(Date.now() / 1000) + 16 * 86_400), seat: SEAT, seatEpoch: 0, next: t.links[3]! });
    const before = t.asks.length;
    await assert.rejects(t.ui.sign(far, { change }), /valid for more than 15 days/);
    assert.equal(t.asks.length, before);
    const asked = t.asks.length;
    await assert.rejects(t.ui.sign(open), /needs its change/);
    await assert.rejects(t.ui.sign(open, { change: new Uint8Array([9]) }), /needs its change/);
    assert.equal(t.asks.length, asked);
    await t.ui.sign(open, { change });
  } finally { await t.d.close(); }
});

test("audit r1: the member reads the reserved message and its signature (to land or retire it); the agent cannot", async () => {
  const t = await setup();
  try {
    const m = msg({ next: t.links[1]!, tag: 3 });
    const sig = await t.agent.sign(m);
    const p = (await t.ui.pending()).pending as { message: string; signature: string; origin: string };
    assert.equal(p.message, Buffer.from(m).toString("hex"));
    assert.equal(p.signature, Buffer.from(sig).toString("hex"));
    assert.equal(p.origin, "agent");
    await assert.rejects(t.agent.pending(), /only the desktop UI/);
  } finally { await t.d.close(); }
});

test("audit r1: a copied or restored store directory never starts; restore refuses a directory that holds anything", async () => {
  const t = await setup();
  await t.ui.sign(msg({ next: t.links[1]! }));
  await t.d.close();
  const copy = mkdtempSync(join(tmpdir(), "keyd-copy-"));
  for (const f of ["chain.enc", "state.json"]) cpSync(join(t.dir, f), join(copy, f));
  await assert.rejects(startDaemon({ dir: copy, config: CFG, seat: SEAT, keySource: async () => t.key, highWater: memHw(), chainView: async () => t.links[0]!, confirm: async () => true }), /a copy or a restore/);
  const d = await startDaemon({ dir: t.dir, config: CFG, seat: SEAT, keySource: async () => t.key, highWater: t.hw, chainView: async () => t.links[0]!, confirm: async () => true }); // the original still runs
  await d.close();
  const used = mkdtempSync(join(tmpdir(), "keyd-used-"));
  writeFileSync(join(used, "agent-budget.json"), "{}");
  await assert.rejects(restore({ dir: used, config: CFG, seat: SEAT, keys: KEYS, shared: true, keySource: async () => t.key }), /not empty/);
});

test("audit r1: the agent budget's window is the scope's period, not always 24 h", async () => {
  const t = await setup(), SOL = sdk.NATIVE_MINT.toBase58(), uiSock = join(t.dir, "ui.sock");
  try {
    t.setAuto(false);
    await request(uiSock, { op: "set-budget", budget: { [SOL]: { perProposal: "100", perDay: "100", periodSecs: "1" } } });
    t.setAnswer(false);
    t.props.set(1n, payment(1n, 0x41, 100n));
    await t.agent.sign(msg({ next: t.links[1]!, idx: 1n, tag: 0x41 }));
    t.chain.link = t.links[1]!;
    t.props.set(2n, payment(2n, 0x42, 100n));
    await assert.rejects(t.agent.sign(msg({ next: t.links[2]!, idx: 2n, tag: 0x42 })), /in its period/);
    await new Promise((r) => setTimeout(r, 1_100));
    await t.agent.sign(msg({ next: t.links[2]!, idx: 2n, tag: 0x42 })); // a period later the budget is back
  } finally { await t.d.close(); }
});

test("audit r2: a hard-linked chain file, or a copy with its file record deleted, never starts", { timeout: 60_000 }, async () => {
  const t = await setup();
  await t.ui.sign(msg({ next: t.links[1]! }));
  await t.d.close();
  const start = (dir: string) => startDaemon({ dir, config: CFG, seat: SEAT, keySource: async () => t.key, highWater: t.hw, chainView: async () => t.links[0]!, confirm: async () => true });
  const other = join(mkdtempSync(join(tmpdir(), "keyd-link-")), "chain.enc");
  linkSync(join(t.dir, "chain.enc"), other);
  await assert.rejects(start(t.dir), /hard link/);
  rmSync(other);
  await (await start(t.dir)).close(); // one name again: the original runs
  const copy = mkdtempSync(join(tmpdir(), "keyd-copy-"));
  for (const f of ["chain.enc", "state.json"]) cpSync(join(t.dir, f), join(copy, f));
  const st = JSON.parse(readFileSync(join(copy, "state.json"), "utf8")); delete st.file;
  writeFileSync(join(copy, "state.json"), JSON.stringify(st));
  await assert.rejects(start(copy), /no record of its chain file and indexes already used/);
  // audit r3 (reviewer client H): a second directory whose chain.enc is a symbolic link to this one (its journal copied, so
  // the file record matches the target's dev/ino) never starts; nor one whose journal is a link
  const sym = mkdtempSync(join(tmpdir(), "keyd-sym-"));
  symlinkSync(join(t.dir, "chain.enc"), join(sym, "chain.enc"));
  cpSync(join(t.dir, "state.json"), join(sym, "state.json"));
  await assert.rejects(start(sym), /chain\.enc is not a plain file/);
  const sym2 = mkdtempSync(join(tmpdir(), "keyd-sym-"));
  cpSync(join(t.dir, "chain.enc"), join(sym2, "chain.enc"));
  symlinkSync(join(t.dir, "state.json"), join(sym2, "state.json"));
  await assert.rejects(start(sym2), /state\.json is not a plain file/);
  await (await start(t.dir)).close(); // the original still runs
});

test("audit r2: the daemon refuses to run without --disable-sigusr1, or with a debugger or loader flag", async () => {
  const { unsafeRuntime } = await import("../src/daemon.ts");
  assert.match(unsafeRuntime([], undefined, undefined)!, /--disable-sigusr1/);
  assert.equal(unsafeRuntime(["--disable-sigusr1"], undefined, undefined), null);
  for (const f of ["--inspect", "--inspect-brk=0", "--require", "-r", "--import", "--experimental-loader", "--cpu-prof"]) assert.match(unsafeRuntime(["--disable-sigusr1", f], undefined, undefined)!, /refusing/, f);
  assert.match(unsafeRuntime(["--disable-sigusr1"], "--max-old-space-size=99 --require ./evil.js", undefined)!, /refusing/);
  assert.match(unsafeRuntime(["--disable-sigusr1"], undefined, "ws://127.0.0.1:9229/x")!, /inspector/);
  // audit r3 (reviewer SDK L1): a config file, or any other flag, is refused too
  for (const f of ["--experimental-config-file=x.json", "--experimental-default-config-file", "--max-old-space-size=99"]) assert.match(unsafeRuntime(["--disable-sigusr1", f], undefined, undefined)!, /refusing/, f);
  assert.match(unsafeRuntime(["--disable-sigusr1"], "--max-old-space-size=99", undefined)!, /refusing/);
  // The real entry point: without the flag it exits 2 before reading any key or argument.
  const r = await new Promise<{ code: number | null; err: string }>((res) => {
    const c = spawn(process.execPath, [join(import.meta.dirname, "../src/daemon.ts")], { stdio: ["ignore", "ignore", "pipe"] });
    let err = ""; c.stderr!.on("data", (b) => (err += b)); c.on("exit", (code) => res({ code, err }));
  });
  assert.equal(r.code, 2); assert.match(r.err, /disable-sigusr1/);
});

test("audit r2: the unattended budget caps the declaration in the signed payload, not the RPC's account copy (reviewer H1)", async () => {
  const t = await setup(), SOL = sdk.NATIVE_MINT.toBase58(), uiSock = join(t.dir, "ui.sock");
  try {
    t.setAuto(false);
    t.setAnswer(true);
    await request(uiSock, { op: "set-budget", budget: { [SOL]: { perProposal: "150", perDay: "250" } } });
    t.setAnswer(false);
    // the payload (whose hash the message signs) declares 1,000; a lying RPC says the account declares 100
    const real = made5(0x61, 1_000n);
    t.props.set(1n, payment(1n, 0, 100n, { payloadHash: real.hash, buffer: real.buffer }));
    await assert.rejects(t.agent.sign(msg({ next: t.links[1]!, idx: 1n, tag: 0x61 })), /outflow cap differs from the one in the payload/, "refused: the RPC's copy is not the payload's (audit r3)");
    // audit r5 (reviewer client L): within budget on the payload's own 100, but the RPC's copy says 120: not unattended
    const within = made5(0x66, 100n);
    t.props.set(6n, payment(6n, 0, 120n, { payloadHash: within.hash, buffer: within.buffer }));
    await assert.rejects(t.agent.sign(msg({ next: t.links[1]!, idx: 6n, tag: 0x66 })), /outflow cap differs from the one in the payload/);
    // an RPC that hands back other payload bytes: no unattended signature either
    t.props.set(2n, payment(2n, 0x62, 100n));
    t.payloads.set(byTag.get(0x62)!.buffer.toBase58(), made5(0x63, 100n).payload);
    await assert.rejects(t.agent.sign(msg({ next: t.links[1]!, idx: 2n, tag: 0x62 })), /could not be read from chain or does not decode/);
    // audit r3 (reviewer SDK H1): a payload with a step this store cannot read is no simple payment, whatever class the RPC
    // reports; and a chain read of another kind than the message signs is refused
    const odd = made5(0x65, 100n, undefined, true);
    t.props.set(4n, payment(4n, 0, 100n, { payloadHash: odd.hash, buffer: odd.buffer }));
    await assert.rejects(t.agent.sign(msg({ next: t.links[1]!, idx: 4n, tag: 0x65 })), /cannot read: the agent may not approve it/, "an unread step: not unattended");
    t.props.set(5n, payment(5n, 0x66, 100n, { kind: sdk.KIND_CONFIG }));
    await assert.rejects(t.agent.sign(msg({ next: t.links[1]!, idx: 5n, tag: 0x66 })), /the message signs kind/, "kind differs");
    // the honest case still signs unattended
    t.props.set(3n, payment(3n, 0x64, 100n));
    const m = msg({ next: t.links[1]!, idx: 3n, tag: 0x64 }), asked = t.asks.length;
    assert.ok(verifies(t.links, 0, m, await t.agent.sign(m)));
    assert.equal(t.asks.length, asked);
  } finally { await t.d.close(); }
});

test("audit r2: an approval is never asked over a payload it cannot read; the agent never gets unreadable steps; swaps are decoded", async () => {
  const t = await setup();
  try {
    t.setAuto(false);
    // no payload on chain to read: refused, not asked, from either socket; a veto still asks
    t.props.set(1n, payment(1n, 0, 5n, { payloadHash: fill(0x70), buffer: new sdk.PublicKey(fill(0x71)), klass: sdk.CLASS_NONE }));
    const asked = t.asks.length;
    await assert.rejects(t.ui.sign(sdk.voteMessage({ action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: 1n, kind: sdk.KIND_EXEC, payloadHash: fill(0x70), validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[1]! })), /could not be read/);
    assert.equal(t.asks.length, asked, "nothing asked");
    await t.ui.sign(sdk.voteMessage({ action: sdk.ACTION_VETO, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: 1n, kind: sdk.KIND_EXEC, payloadHash: fill(0x70), validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[1]! }));
    assert.match(t.asks.at(-1)!, /VETO proposal #1 .*could not be read here/);
    t.chain.link = t.links[1]!;
    // a step this store cannot read: the agent is refused; the desktop is asked, told so
    const odd = sdk.encodeExecPayload5(vault, [new sdk.TransactionInstruction({ programId: new sdk.PublicKey(fill(0x72)), keys: [{ pubkey: vault, isSigner: true, isWritable: true }], data: Buffer.from([9]) })], { declare: new Map([[sdk.NATIVE_MINT.toBase58(), 1n]]) }).payload;
    const oh = new Uint8Array(createHash("sha256").update(odd).digest()), ob = new sdk.PublicKey(fill(0x73));
    t.props.set(2n, payment(2n, 0, 1n, { payloadHash: oh, buffer: ob, klass: sdk.CLASS_NONE }));
    t.payloads.set(ob.toBase58(), odd);
    const om = sdk.voteMessage({ action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: 2n, kind: sdk.KIND_EXEC, payloadHash: oh, validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[2]! });
    await assert.rejects(t.agent.sign(om), /the agent may not approve it/);
    await t.ui.sign(om);
    assert.match(t.asks.at(-1)!, /1 step\(s\) this store cannot read .*read those steps on the vault page/);
    t.chain.link = t.links[2]!;
    // a swap intent: what it sells, the least it buys, where it routes
    const sw = sdk.encodeIntentV2({ inMint: sdk.NATIVE_MINT, outMint: new sdk.PublicKey(fill(0x74)), inTokenProgram: sdk.TOKEN_PROGRAM, outTokenProgram: sdk.TOKEN_PROGRAM,
      amountIn: 5_000n, minOut: 4_321n, routers: [sdk.JUPITER], flags: sdk.IN_NATIVE });
    const sh = new Uint8Array(createHash("sha256").update(sw).digest()), sb = new sdk.PublicKey(fill(0x75));
    t.props.set(3n, payment(3n, 0, 5_000n, { kind: sdk.KIND_INTENT, payloadHash: sh, buffer: sb, klass: sdk.CLASS_NONE }));
    t.payloads.set(sb.toBase58(), sw);
    await t.ui.sign(sdk.voteMessage({ action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: 3n, kind: sdk.KIND_INTENT, payloadHash: sh, validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[3]! }));
    assert.match(t.asks.at(-1)!, new RegExp(`SWAP 5000 base units of SOL \\(lamports\\) \\(native SOL\\) for at least 4321 base units of ${new sdk.PublicKey(fill(0x74)).toBase58()}, routed only through ${sdk.JUPITER.toBase58()}`));
    assert.doesNotMatch(t.asks.at(-1)!, /may leave the vault|outflow cap/, "audit r4 (reviewer SDK L3): an intent shows no cap from the RPC's copy");
    // audit round 2, C2-03: where the output lands, the vault's token account of the output mint, in full
    const outAta = sdk.PublicKey.findProgramAddressSync([vault.toBuffer(), sdk.TOKEN_PROGRAM.toBuffer(), new sdk.PublicKey(fill(0x74)).toBuffer()], new sdk.PublicKey("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"))[0];
    assert.ok(t.asks.at(-1)!.includes(`output to token account ${outAta.toBase58()} of the vault ${vault.toBase58()}`), t.asks.at(-1));
    // audit r3 (reviewer SDK M2): a private output (where it goes is not shown) counts as unread: the agent never approves it
    t.chain.link = t.links[3]!;
    // (the SDK no longer builds a private side, audit round 1 C1-03: the public bytes, the flag set, the template added by hand)
    const pub = sdk.encodeIntentV2({ inMint: sdk.NATIVE_MINT, outMint: new sdk.PublicKey(fill(0x74)), inTokenProgram: sdk.TOKEN_PROGRAM, outTokenProgram: sdk.TOKEN_PROGRAM,
      amountIn: 5_000n, minOut: 4_321n, routers: [sdk.JUPITER], flags: sdk.IN_NATIVE });
    const pw = Uint8Array.from([...pub, 4, 0, 0, 1, 0, 9]); pw[1]! |= sdk.OUT_PRIVATE; // template: 4 bytes = no keys, 1 data byte (9)
    assert.equal(sdk.decodeIntent(pw).flags, sdk.IN_NATIVE | sdk.OUT_PRIVATE); assert.ok(sdk.decodeIntent(pw).template);
    const ph = new Uint8Array(createHash("sha256").update(pw).digest()), pb = new sdk.PublicKey(fill(0x76));
    t.props.set(4n, payment(4n, 0, 5_000n, { kind: sdk.KIND_INTENT, payloadHash: ph, buffer: pb, klass: sdk.CLASS_NONE }));
    t.payloads.set(pb.toBase58(), pw);
    const pm = sdk.voteMessage({ action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: 4n, kind: sdk.KIND_INTENT, payloadHash: ph, validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[4]! });
    await assert.rejects(t.agent.sign(pm), /the agent may not approve it/);
    await t.ui.sign(pm);
    assert.match(t.asks.at(-1)!, /the output goes to a private note \(read those steps on the vault page before you allow this\)/);
  } finally { await t.d.close(); }
});

test("audit r2 (reviewer L): a pause that lands while an unattended sign reads the chain still stops it", async () => {
  const t = await setup(), SOL = sdk.NATIVE_MINT.toBase58(), uiSock = join(t.dir, "ui.sock");
  try {
    t.setAuto(false);
    await request(uiSock, { op: "set-budget", budget: { [SOL]: { perProposal: "150", perDay: "250" } } });
    t.props.set(1n, payment(1n, 0x66, 100n));
    let release = () => {};
    t.setHold(new Promise<void>((r) => { release = r; }));
    const asked = t.asks.length, m = msg({ next: t.links[1]!, idx: 1n, tag: 0x66 });
    const pending = t.agent.sign(m);
    await new Promise((r) => setTimeout(r, 100)); // the request has passed the first pause read and waits on the payload
    await request(uiSock, { op: "pause-agent" });
    t.setHold(null); release();
    await assert.rejects(pending, /paused/);
    assert.ok(!readState(t.dir).pending, "no index reserved, no signature");
    assert.equal(t.asks.length, asked, "unattended: nothing was asked");
  } finally { await t.d.close(); }
});

test("audit r3 (reviewer SDK L2): a restore never reuses a Keychain item already there; a new one is made with -T \"\" on stdin", async () => {
  const { newChainKey } = await import("../src/daemon.ts");
  const calls: { args: string[]; input?: string }[] = [];
  const fake = (exists: boolean) => ((_c: string, args: string[], o?: { input?: string }) => {
    calls.push({ args, input: o?.input });
    if (args[0] === "find-generic-password" && !exists) throw new Error("not found");
    return "";
  }) as never;
  assert.throws(() => newChainKey(CFG, SEAT, fake(true)), /already exists, and a restore never reuses one/);
  assert.ok(!calls.some((c) => c.args[0] === "-i"), "nothing added over the existing item");
  assert.ok(!calls.some((c) => c.args.includes("-w")), "the existing key was never read");
  calls.length = 0;
  const acc = newChainKey(CFG, SEAT, fake(false));
  const add = calls.find((c) => c.args[0] === "-i")!;
  assert.match(acc, new RegExp(`^${CFG}-${SEAT}-[0-9a-f]{8}$`));
  assert.equal(add.input!, add.input!.replace(/-a "[^"]+"/, `-a "${acc}"`));
  assert.match(add.input!, new RegExp(`^add-generic-password -s redacted-pq-keyd -a "${CFG}-${SEAT}-[0-9a-f]{8}" -T "" -w "[0-9a-f]{64}"\\n$`));
  assert.notEqual(newChainKey(CFG, SEAT, fake(false)), acc, "each chain its own item (audit r4, reviewer SDK M1)");
});

test("audit r4 (reviewer SDK M1, L1): a restore makes its Keychain item only after the directory checks, and records it", async () => {
  const t = await setup();
  try {
    let made = 0;
    const newKey = () => { made++; return `${CFG}-${SEAT}-0badc0de`; };
    await assert.rejects(restore({ dir: t.dir, config: CFG, seat: SEAT, keys: KEYS, shared: true, newKey, keySource: async () => t.key }), /not empty|locked|already holds/);
    assert.equal(made, 0, "a refused directory makes no Keychain item");
    const dir = mkdtempSync(join(tmpdir(), "keyd-m1-")), fresh = join(dir, "s");
    let asked: string | undefined;
    await restore({ dir: fresh, config: CFG, seat: SEAT, keys: KEYS, shared: true, newKey, keySource: async (a) => { asked = a; return t.key; } });
    assert.equal(made, 1); assert.equal(asked, `${CFG}-${SEAT}-0badc0de`);
    assert.equal(JSON.parse(readFileSync(join(fresh, "state.json"), "utf8")).keychain, `${CFG}-${SEAT}-0badc0de`);
    rmSync(dir, { recursive: true, force: true });
  } finally { await t.d.close(); }
});

test("audit r3 (reviewer client M): a payment is read only in its exact shape, paid by the vault, with no bytes filled at execution", async () => {
  const t = await setup(), SOL = sdk.NATIVE_MINT.toBase58(), uiSock = join(t.dir, "ui.sock");
  try {
    t.setAuto(false);
    t.setAnswer(true);
    await request(uiSock, { op: "set-budget", budget: { [SOL]: { perProposal: "3000000", perDay: "9000000" } } });
    t.setAnswer(false);
    const mint = new sdk.PublicKey(fill(0x31)), src = new sdk.PublicKey(fill(0x32)), dst = new sdk.PublicKey(fill(0x33)), hook = new sdk.PublicKey(fill(0x34));
    const tc = (auth: sdk.PublicKey, extra: sdk.PublicKey[] = []) => new sdk.TransactionInstruction({ programId: sdk.TOKEN_2022_PROGRAM,
      keys: [src, mint, dst, auth, ...extra].map((pubkey, i) => ({ pubkey, isSigner: pubkey.equals(vault), isWritable: i === 0 || i === 2 })), data: Buffer.from([12, ...sdk.u64(100n), 6]) });
    const sol = (from: sdk.PublicKey) => new sdk.TransactionInstruction({ programId: sdk.SYSTEM_PROGRAM, keys: [{ pubkey: from, isSigner: from.equals(vault), isWritable: true }, { pubkey: dst, isSigner: false, isWritable: true }],
      data: Buffer.concat([Buffer.from([2, 0, 0, 0]), Buffer.from(sdk.u64(100n))]) });
    const fake = new sdk.PublicKey(fill(0x38)), good = sdk.ataAddress(dst, mint, sdk.TOKEN_2022_PROGRAM);
    const ata = (payer: sdk.PublicKey, at: sdk.PublicKey, sys = sdk.SYSTEM_PROGRAM, tok = sdk.TOKEN_2022_PROGRAM) => new sdk.TransactionInstruction({ programId: sdk.ASSOCIATED_TOKEN_PROGRAM, data: Buffer.from([1]),
      keys: [payer, at, dst, mint, sys, tok].map((pubkey, i) => ({ pubkey, isSigner: pubkey.equals(vault), isWritable: i < 2 })) });
    const cases: [string, sdk.TransactionInstruction, sdk.PayloadFill[]][] = [
      ["a transfer-hook account after the four", tc(vault, [hook]), []],
      ["a multisig authority with the vault among its signers", tc(new sdk.PublicKey(fill(0x35)), [vault]), []],
      ["SOL from another account", sol(new sdk.PublicKey(fill(0x36))), []],
      ["bytes filled at execution", sol(vault), [{ ix: 0, offset: 4, length: 8 }]],
      ["a token account paid for by another account", ata(new sdk.PublicKey(fill(0x37)), good), []],
      // audit r4 (reviewer SDK L2, reviewer L): the derived address and the real programs, or it is not read
      ["a token account at an address not derived", ata(vault, dst), []],
      ["a token account under a made-up token program", ata(vault, sdk.ataAddress(dst, mint, fake), sdk.SYSTEM_PROGRAM, fake), []],
      ["a token account with a made-up System program", ata(vault, good, fake), []],
      // audit r4 (reviewer client L): a token transfer from an account that is not the vault's own for that mint
      ["a transfer from another token account the vault signs for", tc(vault), []],
    ];
    let i = 10n;
    for (const [name, ix, fills] of cases) {
      const { payload } = sdk.encodeExecPayload5(vault, [ix], { declare: new Map([[SOL, 100n]]), fills });
      const h = new Uint8Array(createHash("sha256").update(payload).digest()), buf = new sdk.PublicKey(fill(0x40 + Number(i)));
      t.props.set(i, payment(i, 0, 100n, { payloadHash: h, buffer: buf }));
      t.payloads.set(buf.toBase58(), payload);
      const m = sdk.voteMessage({ action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: i, kind: sdk.KIND_EXEC, payloadHash: h, validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[1]! });
      await assert.rejects(t.agent.sign(m), /cannot read: the agent may not approve it/, name);
      i++;
    }
    // the honest shape is still read and signed unattended
    // audit r4 (reviewer client L): readable steps that pay more than the declaration, or an asset it leaves out, are never
    // approved unattended: the member is asked (and here says no)
    const vAta = sdk.ataAddress(vault, mint, sdk.TOKEN_2022_PROGRAM), tcv = new sdk.TransactionInstruction({ programId: sdk.TOKEN_2022_PROGRAM,
      keys: [vAta, mint, dst, vault].map((pubkey, j) => ({ pubkey, isSigner: pubkey.equals(vault), isWritable: j === 0 || j === 2 })), data: Buffer.from([12, ...sdk.u64(100n), 6]) });
    const over: [string, sdk.TransactionInstruction[], bigint][] = [
      ["SOL paid above the declaration", [sol(vault)], 99n],
      ["a token account's rent above the declaration", [ata(vault, good)], 100n],
      ["a token the declaration leaves out", [tcv], 100n],
    ];
    for (const [name, ixs, d] of over) {
      const { payload } = sdk.encodeExecPayload5(vault, ixs, { declare: new Map([[SOL, d]]) });
      const h = new Uint8Array(createHash("sha256").update(payload).digest()), buf = new sdk.PublicKey(fill(0x40 + Number(i)));
      t.props.set(i, payment(i, 0, d, { payloadHash: h, buffer: buf }));
      t.payloads.set(buf.toBase58(), payload);
      const m = sdk.voteMessage({ action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: i, kind: sdk.KIND_EXEC, payloadHash: h, validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[1]! });
      const asked = t.asks.length;
      await assert.rejects(t.agent.sign(m), /declined at the desktop/, name);
      assert.equal(t.asks.length, asked + 1, name);
      i++;
    }
    const rent = sdk.tokenAccountRent(sdk.TOKEN_2022_PROGRAM);
    const { payload } = sdk.encodeExecPayload5(vault, [ata(vault, good)], { declare: new Map([[SOL, rent]]) });
    const h = new Uint8Array(createHash("sha256").update(payload).digest()), buf = new sdk.PublicKey(fill(0x70));
    t.props.set(i, payment(i, 0, rent, { payloadHash: h, buffer: buf }));
    t.payloads.set(buf.toBase58(), payload);
    const ok = sdk.voteMessage({ action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: i, kind: sdk.KIND_EXEC, payloadHash: h, validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[1]! });
    assert.ok(verifies(t.links, 0, ok, await t.agent.sign(ok)), "a derived token account, paid by the vault, with the real programs");
  } finally { await t.d.close(); }
});

test("audit r3 (reviewer L): a message the member allowed from the desktop UI is asked again when the agent asks for it", async () => {
  const t = await setup();
  try {
    t.setAnswer(true);
    const m = msg({ next: t.links[1]!, idx: 7n, tag: 0x51 });
    const s1 = await t.ui.sign(m); // allowed at the desktop; not yet on chain, so still pending
    const asked = t.asks.length;
    t.setAnswer(false);
    await assert.rejects(t.agent.sign(m), /declined at the desktop/, "the agent gets no released signature unasked");
    assert.equal(t.asks.length, asked + 1);
    assert.ok(verifies(t.links, 0, m, await t.ui.sign(m)), "the UI's retry of its own message: same signature, no prompt");
    assert.equal(t.asks.length, asked + 1);
    t.setAnswer(true);
    assert.deepEqual(await t.agent.sign(m), s1, "allowed for the agent too: the same signature");
  } finally { await t.d.close(); }
});

test("audit r4 (reviewer client M): the budget counts a proposal by its index AND payload; another payload at a signed index is counted", async () => {
  const t = await setup(), SOL = sdk.NATIVE_MINT.toBase58(), uiSock = join(t.dir, "ui.sock");
  try {
    t.setAuto(false);
    t.setAnswer(true);
    await request(uiSock, { op: "set-budget", budget: { [SOL]: { perProposal: "150", perDay: "150" } } });
    t.setAnswer(false);
    t.props.set(1n, payment(1n, 0x41, 100n));
    const m1 = msg({ next: t.links[1]!, idx: 1n, tag: 0x41 });
    assert.ok(verifies(t.links, 0, m1, await t.agent.sign(m1)), "unattended, 100 of 150");
    t.chain.link = t.links[1]!; // landed (or retired)
    t.props.set(1n, payment(1n, 0x42, 100n)); // what an RPC now shows at index 1: another payload
    await assert.rejects(t.agent.sign(msg({ next: t.links[2]!, idx: 1n, tag: 0x42 })), /budget for .* in its period/);
  } finally { await t.d.close(); }
});

test("audit r9 (reviewer client H, sheet 24): a second proposal with a payload the budget already signed asks at the desktop", async () => {
  const t = await setup(), SOL = sdk.NATIVE_MINT.toBase58(), uiSock = join(t.dir, "ui.sock");
  try {
    t.setAuto(false);
    t.setAnswer(true);
    await request(uiSock, { op: "set-budget", budget: { [SOL]: { perProposal: "150", perDay: "1000" } } });
    t.setAnswer(false);
    t.props.set(1n, payment(1n, 0x7a, 100n));
    const m1 = msg({ next: t.links[1]!, idx: 1n, tag: 0x7a });
    assert.ok(verifies(t.links, 0, m1, await t.agent.sign(m1)), "unattended, the first copy");
    t.chain.link = t.links[1]!;
    t.props.set(2n, payment(2n, 0x7a, 100n)); // the same payload again, at the next index
    await assert.rejects(t.agent.sign(msg({ next: t.links[2]!, idx: 2n, tag: 0x7a })), /declined at the desktop/);
    assert.match(t.asks.at(-1)!, /^Your agent asks: ⚠ Proposal #1 with this same payload .*second copy\. Seat /, "audit r20 (reviewer L): the warning comes first");
    t.setAnswer(true);
    const m2 = msg({ next: t.links[2]!, idx: 2n, tag: 0x7a });
    assert.ok(verifies(t.links, 1, m2, await t.agent.sign(m2)), "the member allowed the second copy");
    t.props.set(3n, payment(3n, 0x7b, 100n)); // another payload: the budget as before
    t.chain.link = t.links[2]!;
    t.setAnswer(false);
    const m3 = msg({ next: t.links[3]!, idx: 3n, tag: 0x7b });
    assert.ok(verifies(t.links, 2, m3, await t.agent.sign(m3)), "unattended");
  } finally { await t.d.close(); }
});

test("audit r10 (reviewer SDK M, reviewer client L): a copy asks only while the first is open; a desktop-allowed first counts too", async () => {
  const t = await setup(), SOL = sdk.NATIVE_MINT.toBase58(), uiSock = join(t.dir, "ui.sock");
  try {
    t.setAuto(false);
    t.setAnswer(true);
    await request(uiSock, { op: "set-budget", budget: { [SOL]: { perProposal: "150", perDay: "1000" } } });
    t.setAnswer(false);
    t.props.set(1n, payment(1n, 0x7a, 100n));
    const m1 = msg({ next: t.links[1]!, idx: 1n, tag: 0x7a });
    assert.ok(verifies(t.links, 0, m1, await t.agent.sign(m1)), "unattended, the first copy");
    t.chain.link = t.links[1]!;
    t.props.delete(1n); // executed: the proposal account is closed
    t.props.set(2n, payment(2n, 0x7a, 100n)); // the same payment again (a recurring one)
    const m2 = msg({ next: t.links[2]!, idx: 2n, tag: 0x7a });
    assert.ok(verifies(t.links, 1, m2, await t.agent.sign(m2)), "the first copy is closed: the budget, unasked");
    t.chain.link = t.links[2]!;
    // over the per-proposal budget: the member allows it at the desktop; a later copy of it then asks
    t.props.set(3n, payment(3n, 0x7c, 200n));
    t.setAnswer(true);
    const m3 = msg({ next: t.links[3]!, idx: 3n, tag: 0x7c });
    assert.ok(verifies(t.links, 2, m3, await t.agent.sign(m3)), "allowed at the desktop");
    t.chain.link = t.links[3]!;
    await request(uiSock, { op: "set-budget", budget: { [SOL]: { perProposal: "500", perDay: "1000" } } });
    t.setAnswer(false);
    t.props.set(4n, payment(4n, 0x7c, 200n));
    await assert.rejects(t.agent.sign(msg({ next: t.links[4]!, idx: 4n, tag: 0x7c })), /declined at the desktop/);
    assert.match(t.asks.at(-1)!, /[Pp]roposal #3 with this same payload .* still open/);
  } finally { await t.d.close(); }
});

test("audit r11 (reviewer SDK L, reviewer client M): a failed read counts as open; a vetoed first copy as closed; a desktop-UI approval is remembered", async () => {
  const t = await setup(), SOL = sdk.NATIVE_MINT.toBase58(), uiSock = join(t.dir, "ui.sock");
  try {
    t.setAuto(false);
    t.setAnswer(true);
    await request(uiSock, { op: "set-budget", budget: { [SOL]: { perProposal: "150", perDay: "1000" } } });
    t.setAnswer(false);
    t.props.set(1n, payment(1n, 0x7b, 100n));
    const m1 = msg({ next: t.links[1]!, idx: 1n, tag: 0x7b });
    assert.ok(verifies(t.links, 0, m1, await t.agent.sign(m1)), "unattended, the first copy");
    t.chain.link = t.links[1]!;
    t.props.set(1n, "fail" as never); // the read of the first copy fails
    t.props.set(2n, payment(2n, 0x7b, 100n));
    await assert.rejects(t.agent.sign(msg({ next: t.links[2]!, idx: 2n, tag: 0x7b })), /declined at the desktop/, "a failed read is open");
    t.props.set(1n, payment(1n, 0x7b, 100n, { status: sdk.STATUS_VETOED })); // still there, no longer active
    const m2 = msg({ next: t.links[2]!, idx: 2n, tag: 0x7b });
    assert.ok(verifies(t.links, 1, m2, await t.agent.sign(m2)), "a vetoed first copy is closed: the budget, unasked");
    t.chain.link = t.links[2]!;
    // approved from the desktop UI; a later copy asked by the agent then asks
    t.props.set(3n, payment(3n, 0x7e, 100n));
    t.setAnswer(true);
    const m3 = msg({ next: t.links[3]!, idx: 3n, tag: 0x7e });
    assert.ok(verifies(t.links, 2, m3, await t.ui.sign(m3)), "allowed from the desktop UI");
    t.chain.link = t.links[3]!;
    t.setAnswer(false);
    t.props.set(4n, payment(4n, 0x7e, 100n));
    await assert.rejects(t.agent.sign(msg({ next: t.links[4]!, idx: 4n, tag: 0x7e })), /declined at the desktop/);
    assert.match(t.asks.at(-1)!, /[Pp]roposal #3 with this same payload .* still open/);
  } finally { await t.d.close(); }
});

test("audit r12 (reviewer SDK L): a proposal allowed at the desktop, then asked by the agent, still counts against the budget", async () => {
  const t = await setup(), SOL = sdk.NATIVE_MINT.toBase58(), uiSock = join(t.dir, "ui.sock");
  try {
    t.setAuto(false);
    t.setAnswer(true);
    await request(uiSock, { op: "set-budget", budget: { [SOL]: { perProposal: "150", perDay: "150" } } });
    t.setAnswer(false);
    t.props.set(1n, payment(1n, 0x81, 100n));
    const m1 = msg({ next: t.links[1]!, idx: 1n, tag: 0x81 });
    assert.ok(verifies(t.links, 0, m1, await t.agent.sign(m1)), "100 of 150 from the budget");
    t.chain.link = t.links[1]!;
    t.props.set(2n, payment(2n, 0x82, 100n));
    t.setAnswer(true);
    const m2 = msg({ next: t.links[2]!, idx: 2n, tag: 0x82 });
    assert.ok(verifies(t.links, 1, m2, await t.ui.sign(m2)), "allowed from the desktop UI: a zero-cost row");
    t.chain.link = t.links[2]!;
    t.setAnswer(false);
    await assert.rejects(t.agent.sign(msg({ next: t.links[3]!, idx: 2n, tag: 0x82 })), /declined at the desktop|over the agent's budget/, "the same proposal from the agent is a budget payment: 200 > 150");
  } finally { await t.d.close(); }
});

test("audit r12 (reviewer client M, reviewer SDK, reviewer): the RPC reader: only null is no account; a malformed reply is an error", async () => {
  const { createServer } = await import("node:http");
  const { rpcProposalView } = await import("../src/daemon.ts");
  let reply: unknown = null, status = 200;
  const srv = createServer((_q, r) => { r.writeHead(status, { "content-type": "application/json" }); r.end(JSON.stringify(reply)); });
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", ok));
  try {
    const view = rpcProposalView(`http://127.0.0.1:${(srv.address() as { port: number }).port}`, CFG);
    reply = { jsonrpc: "2.0", id: 1, result: { context: { slot: 1 }, value: null } };
    assert.equal(await view(1n), null, "null: no such account");
    for (const v of [false, 0, "x", {}, { data: "abc", owner: CFG }, { data: [1], owner: CFG }, { data: ["", "base64"] }]) {
      reply = { jsonrpc: "2.0", id: 1, result: { value: v } };
      await assert.rejects(view(1n), /malformed account/, JSON.stringify(v));
    }
    for (const r of [{ jsonrpc: "2.0", id: 1, result: {} }, { jsonrpc: "2.0", id: 1 }, null]) {
      reply = r;
      await assert.rejects(view(1n), /without a value/, JSON.stringify(r));
    }
    reply = { jsonrpc: "2.0", id: 1, error: { message: "boom" } };
    await assert.rejects(view(1n), /boom/);
    status = 503;
    await assert.rejects(view(1n), /HTTP 503/);
  } finally { srv.close(); }
});

// audit r5 (reviewer SDK L): a Deny at the Keychain prompt leaves no item behind, and the directory it leaves can be reused
test("restore: a key read that fails drops the item just made; a directory holding only daemon.lock is reused", async () => {
  const dir = mkdtempSync(join(tmpdir(), "keyd-")), dropped: string[] = [];
  await assert.rejects(restore({ dir, config: CFG, seat: SEAT, keys: KEYS, shared: true, newKey: () => "acct-1", dropKey: (a) => dropped.push(a), keySource: async () => { throw new Error("User canceled"); } }), /User canceled/);
  assert.deepEqual(dropped, ["acct-1"]);
  assert.deepEqual(readdirSync(dir), ["daemon.lock"]);
  const key = randomBytes(32);
  await restore({ dir, config: CFG, seat: SEAT, keys: KEYS, shared: true, newKey: () => "acct-2", dropKey: (a) => dropped.push(a), keySource: async () => key });
  assert.deepEqual(dropped, ["acct-1"], "a read that works drops nothing");
  // audit r6 (reviewer client L): a key read that works, then a chain that cannot be sealed: the item goes too
  const third = mkdtempSync(join(tmpdir(), "keyd-"));
  await assert.rejects(restore({ dir: third, config: CFG, seat: SEAT, keys: KEYS, shared: true, newKey: () => "acct-3", dropKey: (a) => dropped.push(a), keySource: async () => randomBytes(5) }));
  assert.deepEqual(dropped, ["acct-1", "acct-3"]);
  // audit r7 (reviewer L, reviewer client L): a seal that works, then a state that cannot be written: nothing left behind, and
  // the directory can be used again; a bad seat is refused before anything is made
  const fourth = mkdtempSync(join(tmpdir(), "keyd-"));
  const { mkdirSync } = await import("node:fs");
  let made = 0;
  await assert.rejects(restore({ dir: fourth, config: CFG, seat: SEAT, keys: KEYS, shared: true, newKey: () => "acct-4", dropKey: (a) => dropped.push(a),
    keySource: async () => { mkdirSync(join(fourth, "state.json")); made++; return key; } })); // the rename onto it fails
  assert.equal(made, 1);
  assert.deepEqual(dropped, ["acct-1", "acct-3", "acct-4"]);
  assert.deepEqual(readdirSync(fourth), ["daemon.lock"]);
  await assert.rejects(restore({ dir: mkdtempSync(join(tmpdir(), "keyd-")), config: "not-an-address", seat: SEAT, keys: KEYS, shared: true, newKey: () => { throw new Error("made"); }, keySource: async () => key }), /config: a vault config address/);
  for (const seat of [8, -1, 1.5]) await assert.rejects(restore({ dir: mkdtempSync(join(tmpdir(), "keyd-")), config: CFG, seat, keys: KEYS, shared: true, newKey: () => { throw new Error("made"); }, keySource: async () => key }), /seat: a whole number/);
  // a drop that fails is said, with the original error
  await assert.rejects(restore({ dir: mkdtempSync(join(tmpdir(), "keyd-")), config: CFG, seat: SEAT, keys: KEYS, shared: true, newKey: () => "acct-5", dropKey: () => { throw new Error("denied"); }, keySource: async () => { throw new Error("User canceled"); } }),
    /User canceled; the new Keychain item could not be removed \(denied\)/);
  const other = mkdtempSync(join(tmpdir(), "keyd-")); writeFileSync(join(other, "daemon.lock"), ""); writeFileSync(join(other, "x"), "");
  await assert.rejects(restore({ dir: other, config: CFG, seat: SEAT, keys: KEYS, shared: true, keySource: async () => key }), /not empty/);
});
test("dropChainKey deletes exactly that item, and refuses an odd account name", async () => {
  const { dropChainKey } = await import("../src/daemon.ts");
  const calls: string[][] = [];
  dropChainKey("cfg-1-abcd", ((_: string, args: string[]) => { calls.push(args); return Buffer.alloc(0); }) as never);
  assert.deepEqual(calls, [["delete-generic-password", "-s", "redacted-pq-keyd", "-a", "cfg-1-abcd"]]);
  assert.throws(() => dropChainKey('x"; rm', (() => Buffer.alloc(0)) as never), /unexpected characters/);
  // audit r7 (reviewer client L): "not there" (exit 44) is quiet; a denied delete is said
  const exit = (status: number) => (() => { throw Object.assign(new Error("security failed"), { status }); }) as never;
  dropChainKey("cfg-1-abcd", exit(44));
  assert.throws(() => dropChainKey("cfg-1-abcd", exit(51)), /could not remove cfg-1-abcd/);
});
// audit r7 (reviewer client L): an add that fails part-way removes what it may have written
test("newChainKey: an add that throws removes that item and names it", async () => {
  const { newChainKey } = await import("../src/daemon.ts");
  const calls: string[][] = [];
  const sec = ((_c: string, args: string[]) => {
    calls.push(args);
    if (args[0] === "find-generic-password") throw new Error("not found");
    if (args[0] === "-i") throw new Error("killed");
    return "";
  }) as never;
  assert.throws(() => newChainKey(CFG, SEAT, sec), new RegExp(`making ${CFG}-${SEAT}-[0-9a-f]{8} failed \\(killed\\)`));
  const del = calls.find((c) => c[0] === "delete-generic-password")!;
  assert.match(del.at(-1)!, new RegExp(`^${CFG}-${SEAT}-[0-9a-f]{8}$`));
});

test("audit r14 (reviewer SDK L): a crash between the budget row and the journal leaves the row and no journal; nothing was signed uncharged", async () => {
  const dir = mkdtempSync(join(tmpdir(), "keyd-")), key = randomBytes(32), linkFile = join(mkdtempSync(join(tmpdir(), "keyd-chain-")), "link");
  const r = await restore({ dir, config: CFG, seat: SEAT, keys: KEYS, shared: true, keySource: async () => key });
  writeFileSync(linkFile, Buffer.from(r.link0).toString("hex"));
  const SOL = sdk.NATIVE_MINT.toBase58();
  writeFileSync(join(dir, "agent-budget.json"), JSON.stringify({ [SOL]: { perProposal: "100", perDay: "100" } }));
  const { seed } = openChain(dir, key, CFG, SEAT), links = chainLinks(seed, KEYS);
  const P = made5(0x41, 100n);
  const A = msg({ next: links[1]!, tag: 0x41 });
  const env = { KEYD_KLASS: "pay", KEYD_PROPOSAL: `5:${Buffer.from(P.hash).toString("hex")}`, KEYD_PAYLOAD: Buffer.from(P.payload).toString("hex") };
  const crashing = child(dir, key, linkFile, { KEYD_TEST_CRASH_AFTER_DEBIT: "1", ...env });
  await crashing.ready;
  await assert.rejects(keydClient(join(dir, "agent.sock"), SEAT).sign(A));
  assert.equal((await crashing.exited).signal, "SIGKILL");
  assert.equal(JSON.parse(readFileSync(join(dir, "agent-spend.json"), "utf8")).length, 1, "the row is written first");
  assert.ok(!readState(dir).pending, "no journal yet: no signature can be released from it");
  // restarted (audit r15, reviewer SDK L): the agent's retry signs this message with key 0 and is not charged a second
  // time (audit r16, reviewer SDK L, reviewer L: checked always, not only when a signature came back)
  const again = child(dir, key, linkFile, env);
  await again.ready;
  try {
    const got = await keydClient(join(dir, "agent.sock"), SEAT).sign(A);
    assert.ok(same(got, wots.sign(masterKey(seed, 0), A)), "the same key, the same message");
    assert.equal(readState(dir).pending?.message, Buffer.from(A).toString("hex"), "the journal names this message");
    assert.equal(JSON.parse(readFileSync(join(dir, "agent-spend.json"), "utf8")).length, 1, "not charged again");
  } finally { await kill(again); }
});

test("audit r19 (reviewer L): the dialog puts the warnings and the cap before the steps, and cuts a long list saying so", async () => {
  const { dialogText, DIALOG_STEPS } = await import("../src/daemon.ts");
  const long = "pays " + "x".repeat(DIALOG_STEPS * 2);
  const t = dialogText("Agent asks: APPROVE proposal #4 by P (valid until U)", "at most 5 of SOL may leave the vault", long, 2);
  const warnAt = t.indexOf("2 step(s) this store cannot read"), capAt = t.indexOf("At most 5 of SOL"), stepsAt = t.indexOf("Steps: pays");
  assert.ok(warnAt > 0 && capAt > warnAt && stepsAt > capAt, t.slice(0, 300));
  assert.match(t, /list of steps is cut here/);
  assert.ok(t.length < DIALOG_STEPS + 400);
  assert.doesNotMatch(dialogText("h", "", "pays a", 0), /⚠/);
});

test("audit r20 (reviewer L, reviewer L): a settings opening's dialog names the rules first and cuts a long change saying so", async () => {
  const t = await setup();
  try {
    const keys = Array.from({ length: 16 }, () => new sdk.PublicKey(randomBytes(32)).toBytes()).sort(Buffer.compare);
    const change = sdk.encodeConfigChange({ rules: { threshold: 1, humanFloor: 1, openMode: false, timeLockSecs: 3600 }, allowlist: keys, roles: [{ seat: 2, role: "human", shared: true }] });
    const open = sdk.voteMessage({ action: sdk.ACTION_OPEN_CONFIG, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: 0n, kind: sdk.KIND_CONFIG,
      payloadHash: new Uint8Array(createHash("sha256").update(change).digest()), validUntil: BigInt(Math.floor(Date.now() / 1000) + 86_400), seat: SEAT, seatEpoch: 0, next: t.links[1]! });
    t.setAnswer(false);
    await assert.rejects(t.ui.sign(open, { change }), /declined/);
    const d = t.asks.at(-1)!;
    assert.match(d, /OPEN A SETTINGS CHANGE \(valid until [^)]+\)\. ⚠ The change is cut here: read it in full on the vault page/);
    assert.ok(d.indexOf('"rules"') > 0 && d.indexOf('"rules"') < d.indexOf('"allowlist"'), "rules before the allowlist");
    assert.ok(d.indexOf('"roles"') > 0 && d.indexOf('"roles"') < d.indexOf('"allowlist"'), "a role change before the allowlist, not after a cut");
    assert.ok(d.length < 1300, String(d.length));
  } finally { await t.d.close(); }
});

test("owner 11-22 item 1 (B): the high-water mark is written before the signature; a journal behind it never signs", async () => {
  const t = await setup(), A2 = msg({ next: t.links[1]!, tag: 0xa1 });
  try {
    const A = msg({ next: t.links[1]!, tag: 0xa1 }), B = msg({ next: t.links[1]!, tag: 0xb1 });
    assert.equal(t.hw.v, -1, "a store with no mark adopts its journal's (nothing used yet)");
    await t.ui.sign(A);
    assert.equal(t.hw.v, 0, "the mark names index 0 once its signature is out");
    // state.json put back from before the signature (a backup): index 0 looks free again
    writeFileSync(join(t.dir, "state.json"), JSON.stringify({ ...readState(t.dir), pending: null }));
    await assert.rejects(t.ui.sign(B), /below the key store's high-water mark 0/);
  } finally { await t.d.close(); }
  // a journal that names an older reserved index than the mark (read at start, as the Keychain item is)
  t.hw.v = 1;
  writeFileSync(join(t.dir, "state.json"), JSON.stringify({ ...readState(t.dir), pending: { index: 0, hash: sha(A2), origin: "ui", at: "x", message: Buffer.from(A2).toString("hex") } }));
  const d = await startDaemon({ dir: t.dir, config: CFG, seat: SEAT, keySource: async () => t.key, highWater: t.hw, chainView: async () => t.links[0]!, confirm: async () => true });
  try {
    await assert.rejects(keydClient(join(t.dir, "ui.sock"), SEAT).sign(A2), /state\.json's index 0 is below the key store's high-water mark 1/);
    await assert.rejects(request(join(t.dir, "ui.sock"), { op: "pending" }), /high-water mark 1/, "the reserved message's signature is not read out either");
  } finally { await d.close(); }
});

test("owner 11-22 item 1 (B): a crash after the journal, before the mark, re-signs the same message and writes the mark", async () => {
  const t = await setup(), A = msg({ next: t.links[1]!, tag: 0xa2 });
  try {
    await t.ui.sign(A);
  } finally { await t.d.close(); }
  t.hw.v = -1; // the mark write did not happen
  const d = await startDaemon({ dir: t.dir, config: CFG, seat: SEAT, keySource: async () => t.key, highWater: t.hw, chainView: async () => t.links[0]!, confirm: async () => true });
  try {
    assert.ok(same(await keydClient(join(t.dir, "ui.sock"), SEAT).sign(A), wots.sign(masterKey(t.seed, 0), A)));
    assert.equal(t.hw.v, 0);
  } finally { await d.close(); }
});

test("owner 11-22 item 1 (B): keychainHighWater reads <account>-hw, not there = null, any other failure refuses; writes in argv with -U", async () => {
  const { keychainHighWater } = await import("../src/daemon.ts");
  const calls: string[][] = [];
  let reply: () => string = () => "3";
  const sec = ((_: string, args: string[]) => { calls.push(args); if (args[0] === "find-generic-password") return reply(); return ""; }) as never;
  const h = keychainHighWater(`${CFG}-${SEAT}-0011aabb`, sec);
  assert.equal(await h.read(), 3);
  assert.deepEqual(calls[0], ["find-generic-password", "-s", "redacted-pq-keyd", "-a", `${CFG}-${SEAT}-0011aabb-hw`, "-w"]);
  reply = () => { throw Object.assign(new Error("nope"), { status: 44 }); };
  assert.equal(await h.read(), null);
  reply = () => { throw Object.assign(new Error("denied"), { status: 51 }); };
  await assert.rejects(h.read(), /could not read/);
  reply = () => "x";
  await assert.rejects(h.read(), /not an index/);
  h.write(4);
  assert.deepEqual(calls.at(-1), ["add-generic-password", "-U", "-s", "redacted-pq-keyd", "-a", `${CFG}-${SEAT}-0011aabb-hw`, "-w", "4"]);
  assert.throws(() => keychainHighWater("bad name", sec), /unexpected characters/);
});

test("owner 11-22 item 1 (C): a chain read that fails before a signature refuses it; nothing is journaled", async () => {
  const t = await setup();
  try {
    t.view.fail = true;
    await assert.rejects(t.ui.sign(msg({ next: t.links[1]! })), /could not be read from chain .*nothing is signed/);
    assert.deepEqual([readState(t.dir).index, readState(t.dir).pending, t.hw.v], [0, null, -1]);
    t.view.fail = false;
    await t.ui.sign(msg({ next: t.links[1]! }));
  } finally { await t.d.close(); }
});

test("owner 11-22 item 29: a first copy's row outlives its window while that copy is open on chain; dropped once it closes", async () => {
  const dir = mkdtempSync(join(tmpdir(), "keyd-")), key = randomBytes(32), SOL = sdk.NATIVE_MINT.toBase58();
  const r = await restore({ dir, config: CFG, seat: SEAT, keys: KEYS, shared: true, keySource: async () => key });
  const { seed } = openChain(dir, key, CFG, SEAT), links = chainLinks(seed, KEYS);
  const first = payment(1n, 0x7d, 100n), ph = Buffer.from(first.payloadHash).toString("hex");
  writeFileSync(join(dir, "agent-budget.json"), JSON.stringify({ [SOL]: { perProposal: "150", perDay: "1000" } }));
  writeFileSync(join(dir, "agent-spend.json"), JSON.stringify([{ idx: "1", ph, asset: SOL, amount: "100", at: Date.now() - 3 * 86_400_000 }])); // three days old
  const props = new Map<bigint, sdk.Proposal5View>([[1n, first], [2n, payment(2n, 0x7d, 100n)]]), asks: string[] = [];
  const d = await startDaemon({ dir, config: CFG, seat: SEAT, keySource: async () => key, highWater: memHw(), chainView: async () => r.link0,
    confirm: async (s) => { asks.push(s); return false; }, proposalView: async (i) => props.get(i) ?? null,
    payloadView: async (b) => [...byHash.values()].find((x) => x.buffer.equals(b))?.payload ?? null });
  try {
    const agent = keydClient(join(dir, "agent.sock"), SEAT), m2 = msg({ next: links[1]!, idx: 2n, tag: 0x7d });
    await assert.rejects(agent.sign(m2), /declined at the desktop/, "the first copy is still open: the second asks");
    assert.match(asks.at(-1)!, /Proposal #1 with this same payload .* still open/);
    props.delete(1n); // the first copy executed
    assert.ok(verifies(links, 0, m2, await agent.sign(m2)), "the budget, unasked");
    const rows = JSON.parse(readFileSync(join(dir, "agent-spend.json"), "utf8")) as { idx: string }[];
    assert.deepEqual(rows.map((x) => x.idx), ["2"], "the closed first copy's old row is dropped");
  } finally { await d.close(); }
});

test("owner 11-22 item 29: a kept old row survives a later write while its copy stays open", async () => {
  const dir = mkdtempSync(join(tmpdir(), "keyd-")), key = randomBytes(32), SOL = sdk.NATIVE_MINT.toBase58();
  const r = await restore({ dir, config: CFG, seat: SEAT, keys: KEYS, shared: true, keySource: async () => key });
  const { seed } = openChain(dir, key, CFG, SEAT), links = chainLinks(seed, KEYS);
  const first = payment(1n, 0x7f, 100n), ph = Buffer.from(first.payloadHash).toString("hex");
  writeFileSync(join(dir, "agent-budget.json"), JSON.stringify({ [SOL]: { perProposal: "150", perDay: "1000" } }));
  writeFileSync(join(dir, "agent-spend.json"), JSON.stringify([{ idx: "1", ph, asset: SOL, amount: "100", at: Date.now() - 3 * 86_400_000 }]));
  const props = new Map<bigint, sdk.Proposal5View>([[1n, first], [3n, payment(3n, 0x80, 100n)]]);
  const d = await startDaemon({ dir, config: CFG, seat: SEAT, keySource: async () => key, highWater: memHw(), chainView: async () => r.link0,
    confirm: async () => false, proposalView: async (i) => props.get(i) ?? null,
    payloadView: async (b) => [...byHash.values()].find((x) => x.buffer.equals(b))?.payload ?? null });
  try {
    const m3 = msg({ next: links[1]!, idx: 3n, tag: 0x80 });
    assert.ok(verifies(links, 0, m3, await keydClient(join(dir, "agent.sock"), SEAT).sign(m3)), "another payment, unattended");
    const rows = JSON.parse(readFileSync(join(dir, "agent-spend.json"), "utf8")) as { idx: string }[];
    assert.deepEqual(rows.map((x) => x.idx), ["1", "3"], "the open first copy's row is still there");
  } finally { await d.close(); }
});

// V7 trading pockets (never blind): with the pocket program set, the desktop dialog reads its owner steps in words, with
// ⚠ on what widens the hot trading key (counted up front, before any cut); without it they stay "cannot read", and the
// agent is refused. An unattended approval never covers them (payments only).
test("trading pocket steps: read in words with ⚠ on widening steps when the program is set; unread without it", async () => {
  const tpProgram = new sdk.PublicKey(fill(0x80)), id = sdk.pocketId("desk"), { state, auth } = sdk.tradePocketPdas({ program: tpProgram, owner: vault, id });
  const RISK: sdk.Risk = { maxAgeSecs: 60, maxDevBps: 100, dayNotional: 1_000_000_000n, dayLoss: 50_000_000n, flags: 0 };
  // the pocket on the fake chain: price check on, one venue
  const st = Buffer.alloc(sdk.TP_POCKET_LEN); st.write("TPOCKET1", 0); vault.toBuffer().copy(st, 8); fill(0x81).forEach((b, i) => { st[40 + i] = b; }); auth.toBuffer().copy(st, 72);
  st[106] = 1; st[107] = 1; Buffer.from(id).copy(st, 108); new sdk.PublicKey(fill(0x82)).toBuffer().copy(st, 140); sdk.pocketAta(auth, new sdk.PublicKey(fill(0x83))).toBuffer().copy(st, 396);
  st.writeUInt32LE(60, 652); st.writeUInt16LE(100, 656); st.writeBigUInt64LE(1_000_000_000n, 658); st.writeBigUInt64LE(50_000_000n, 666);
  // the pocket's one token account (mint 0x83), so a CLOSE's out account can be checked against the vault's own
  const pocketAcct = sdk.pocketAta(auth, new sdk.PublicKey(fill(0x83))), tok = new Uint8Array(165); tok.set(fill(0x83), 0); tok.set(auth.toBytes(), 32);
  const accounts: sdk.AccountReader = { getAccountInfo: async (k) => (k.equals(state) ? { data: new Uint8Array(st), owner: tpProgram, lamports: 1 } as never
    : k.equals(pocketAcct) ? { data: tok, owner: sdk.TOKEN_PROGRAM, lamports: 1 } as never : null) };
  const run = async (t: Awaited<ReturnType<typeof setup>>, idx: bigint, payload: Uint8Array, b: number, link: number) => {
    const h = new Uint8Array(createHash("sha256").update(payload).digest()), buf = new sdk.PublicKey(fill(b));
    t.props.set(idx, payment(idx, 0, 0n, { payloadHash: h, buffer: buf, klass: sdk.CLASS_NONE, declaration: declOf(payload) }));
    t.payloads.set(buf.toBase58(), payload);
    return sdk.voteMessage({ action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx, kind: sdk.KIND_EXEC, payloadHash: h, validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[link]! });
  };
  // 8cb5d74: price check off stops trading unless flag 1 (trading without a price check), which is ⚠
  const off = sdk.proposeRisk(vault, tpProgram, id, { ...sdk.RISK_OFF, flags: sdk.RISK_UNPRICED_OK }).payload, tighter = sdk.proposeRisk(vault, tpProgram, id, { ...RISK, dayLoss: 10_000_000n }).payload;
  const t = await setup({ tradePocket: { program: tpProgram, accounts } });
  try {
    t.setAuto(false);
    await t.ui.sign(await run(t, 1n, off, 0x90, 1));
    const a = t.asks.at(-1)!;
    assert.match(a, /⚠ \d+ warning\(s\) on trading pocket steps/);
    assert.match(a, /trading pocket "desk" .*price check OFF: ⚠ trading without a price check.* ⚠ trading without a price check: a bad trade is not stopped.* ⚠ turns the price check OFF and lets trading go on/);
    assert.doesNotMatch(a, /cannot read/);
    t.chain.link = t.links[1]!;
    await t.ui.sign(await run(t, 2n, tighter, 0x91, 2));
    assert.doesNotMatch(t.asks.at(-1)!, /⚠/, "tightening: no warning");
    assert.match(t.asks.at(-1)!, /daily loss: 10 quote/);
  } finally { await t.d.close(); }
  // r28 I-1: a step with ⚠ is a vault-page decision: the agent may not approve it (the desktop is told to read it there)
  const g = await setup({ tradePocket: { program: tpProgram, accounts } });
  try {
    g.setAuto(false);
    await assert.rejects(g.agent.sign(await run(g, 1n, off, 0x93, 1)), /warning\(s\) on trading pocket steps .*the agent may not approve it/);
    await g.ui.sign(await run(g, 1n, off, 0x93, 1));
    assert.match(g.asks.at(-1)!, /read the ⚠ steps in full on the vault page/);
  } finally { await g.d.close(); }
  // V7 r1 C1-M1 (reviewer): 14 small payments push a new trading key past the dialog's cut. The desktop may not allow it
  // either (the ⚠ step would be cut off): vault page only. The same payments alone, or the key change alone, still ask.
  const pay1 = (k: number) => { const d = Buffer.alloc(12); d.writeUInt32LE(2, 0); d.writeBigUInt64LE(1n, 4); // System Transfer, 1 lamport
    return new sdk.TransactionInstruction({ programId: new sdk.PublicKey(new Uint8Array(32)), keys: [{ pubkey: vault, isSigner: true, isWritable: true }, { pubkey: new sdk.PublicKey(fill(0xa0 + k)), isSigner: false, isWritable: true }], data: d }); };
  const setTrader = sdk.tpSetTraderIx({ program: tpProgram, owner: vault, id }, new sdk.PublicKey(fill(0x9f)));
  const longWiden = sdk.encodeExecPayload5(vault, [...Array.from({ length: 14 }, (_, k) => pay1(k)), setTrader]).payload;
  const longPay = sdk.encodeExecPayload5(vault, Array.from({ length: 16 }, (_, k) => pay1(k))).payload; // 16 = the most a payload holds
  const shortWiden = sdk.encodeExecPayload5(vault, [setTrader]).payload;
  const { DIALOG_STEPS } = await import("../src/daemon.ts");
  const cut = await setup({ tradePocket: { program: tpProgram, accounts } });
  try {
    cut.setAuto(false);
    const asked = cut.asks.length;
    await assert.rejects(cut.ui.sign(await run(cut, 1n, longWiden, 0x95, 1)), /longer than this dialog can show .*approve it from the vault page/);
    assert.equal(cut.asks.length, asked, "no dialog was shown, nothing signed");
    await cut.ui.sign(await run(cut, 1n, longPay, 0x96, 1));
    assert.ok(cut.asks.at(-1)!.includes("is cut here") && !/⚠ \d+ warning/.test(cut.asks.at(-1)!), "a long list of plain payments still asks, cut");
    assert.ok(cut.asks.at(-1)!.length > DIALOG_STEPS);
    cut.chain.link = cut.links[1]!;
    await cut.ui.sign(await run(cut, 2n, shortWiden, 0x97, 2));
    assert.match(cut.asks.at(-1)!, /set the trading key to .* ⚠ a new trading key/);
  } finally { await cut.d.close(); }
  // V7 r1 C1-M2 (reviewer): a DEPOSIT moves vault tokens to where the hot key trades them: ⚠, so the agent is refused
  const dep = sdk.proposeDeposit(vault, tpProgram, id, { accounts: [pocketAcct] }, [{ mint: new sdk.PublicKey(fill(0x83)), account: pocketAcct, amount: 9n }]).payload;
  const dv = await setup({ tradePocket: { program: tpProgram, accounts } });
  try {
    dv.setAuto(false);
    await assert.rejects(dv.agent.sign(await run(dv, 1n, dep, 0x98, 1)), /warning\(s\) on trading pocket steps .*the agent may not approve it/);
    await dv.ui.sign(await run(dv, 1n, dep, 0x98, 1));
    assert.match(dv.asks.at(-1)!, /into pocket account .* ⚠ moves tokens from the vault into the trading pocket/);
  } finally { await dv.d.close(); }
  // r28 M-3, L-3: with the feed table, SET_FEED reads as its symbol; a feed the table has for another mint, or one not in
  // the table, is flagged; the dialog names the RPC host (never its path) and slot the comparisons were read at
  const mint = new sdk.PublicKey(fill(0x83)), other = new sdk.PublicKey(fill(0x84)), fid = new Uint8Array(32).fill(9), pyth = sdk.pythPushAccount(fid);
  const table = sdk.parseFeedTable([{ mint: other.toBase58(), symbol: "BONK/USD", account: pyth.toBase58(), feedId: Buffer.from(fid).toString("hex") }]);
  const feedPayload = sdk.encodeExecPayload5(vault, [sdk.tpSetFeedIx({ program: tpProgram, owner: vault, id }, { index: 0, tokenAccount: sdk.pocketAta(auth, mint), mint, kind: sdk.FEED_PYTH_V2, account: pyth, feedId: fid })]).payload;
  for (const [feeds, re] of [[table, /by BONK\/USD Pyth account .*⚠ your feed table has this feed \(BONK\/USD\) for mint .*not for/], [[], /⚠ Pyth account .* is not in your feed table/], [undefined, /⚠ no feed table to check this feed against/]] as const) {
    const f = await setup({ tradePocket: { program: tpProgram, accounts, ...(feeds ? { feeds: [...feeds] } : {}), rpc: "https://rpc.example:8899/secret-key?api=x", slot: async () => 4242 } });
    try {
      f.setAuto(false);
      await f.ui.sign(await run(f, 1n, feedPayload, 0x94, 1));
      const a = f.asks.at(-1)!;
      assert.match(a, re as RegExp);
      assert.match(a, /as read from rpc\.example:8899 at finalized slot 4242/); assert.doesNotMatch(a, /secret-key|api=x/);
    } finally { await f.d.close(); }
  }
  assert.deepEqual(readFeedsFile(writeTmp(JSON.stringify({ role: "x", tradePocket: { feeds: [{ mint: other.toBase58(), symbol: "BONK/USD", account: pyth.toBase58(), feedId: Buffer.from(fid).toString("hex") }] } }))).map((r) => r.symbol), ["BONK/USD"]);
  assert.throws(() => readFeedsFile(writeTmp("{}")), /holds no feed table/);
  // r29 reviewer cards #2/#3 (8cb5d74): CLOSE names each out account with its mint; one that is not the vault's own token
  // account is ✗, and this store approves it for no one (the desktop included), as the vault page's card does not either
  const ref = { program: tpProgram, owner: vault, id }, vaultAta = sdk.ataAddress(vault, mint, sdk.TOKEN_PROGRAM);
  const goodClose = sdk.encodeExecPayload5(vault, [sdk.tpCloseIx(ref, vault, [pocketAcct], [vaultAta])]).payload;
  const badClose = sdk.encodeExecPayload5(vault, [sdk.tpCloseIx(ref, vault, [pocketAcct], [new sdk.PublicKey(fill(0x86))])]).payload;
  const badRescue = sdk.encodeExecPayload5(vault, [sdk.tpRescueIx(ref, { source: new sdk.PublicKey(fill(0x87)), mint, dest: new sdk.PublicKey(fill(0x86)), tokenProgram: sdk.TOKEN_PROGRAM, amount: 5n })]).payload;
  const c = await setup({ tradePocket: { program: tpProgram, accounts } });
  try {
    c.setAuto(false);
    await c.ui.sign(await run(c, 1n, goodClose, 0x95, 1));
    assert.match(c.asks.at(-1)!, new RegExp(`close it: move all of ${pocketAcct.toBase58()} \\(mint ${mint.toBase58()}\\) to ${vaultAta.toBase58()} \\(the vault's own token account\\)`));
    assert.doesNotMatch(c.asks.at(-1)!, /✗|cannot read/);
    c.chain.link = c.links[1]!;
    await assert.rejects(c.ui.sign(await run(c, 2n, badClose, 0x96, 2)), /move tokens, SOL or rent out of the pocket to an account that is not the vault's own \(✗\): this store does not approve it/);
    await assert.rejects(c.ui.sign(await run(c, 3n, badRescue, 0x97, 2)), /this store does not approve it/);
    // r29 reviewer cards #5: WITHDRAW or SWEEP to anywhere but the vault is ✗ too
    const badWithdraw = sdk.encodeExecPayload5(vault, [sdk.tpWithdrawIx(ref, { source: pocketAcct, dest: new sdk.PublicKey(fill(0x86)), amount: 5n })]).payload;
    const badSweep = sdk.encodeExecPayload5(vault, [sdk.tpSweepIx(ref, new sdk.PublicKey(fill(0x86)))]).payload;
    await assert.rejects(c.ui.sign(await run(c, 4n, badWithdraw, 0x98, 2)), /move tokens, SOL or rent out of the pocket to an account that is not the vault's own \(✗\): this store does not approve it/);
    await assert.rejects(c.ui.sign(await run(c, 5n, badSweep, 0x99, 2)), /this store does not approve it/);
  } finally { await c.d.close(); }
  // --known-venues: a known venue is named, not flagged; the file may be the CLI's settings file
  const ven = new sdk.PublicKey(fill(0x82)).toBase58();
  assert.equal(readVenuesFile(writeTmp(JSON.stringify({ tradePocket: { venues: { [ven]: "Jupiter" } } }))).get(ven), "Jupiter");
  assert.equal(readVenuesFile(writeTmp(JSON.stringify({ [ven]: "Jupiter" }))).get(ven), "Jupiter");
  assert.throws(() => readVenuesFile(writeTmp(JSON.stringify({ [ven]: "Jup\u202eiter" }))), /printable ASCII/);
  assert.throws(() => readVenuesFile(writeTmp(JSON.stringify({ tradePocket: {} }))), /holds no venue list/);
  const venuesPayload = sdk.encodeExecPayload5(vault, [sdk.tpSetVenuesIx({ program: tpProgram, owner: vault, id }, [new sdk.PublicKey(fill(0x82))])]).payload;
  for (const [venues, re] of [[new Map([[ven, "Jupiter"]]), /only on Jupiter \(/], [undefined, /⚠ venue .* is not on your known-venue list/]] as const) {
    const v = await setup({ tradePocket: { program: tpProgram, accounts, ...(venues ? { venues: new Map(venues) } : {}) } });
    try { v.setAuto(false); await v.ui.sign(await run(v, 1n, venuesPayload, 0x95, 1)); assert.match(v.asks.at(-1)!, re as RegExp); if (venues) assert.doesNotMatch(v.asks.at(-1)!, /⚠/); }
    finally { await v.d.close(); }
  }
  // without the program: the same step is unread, and the agent may not approve it
  const u = await setup();
  try {
    u.setAuto(false);
    const m = await run(u, 1n, off, 0x92, 1);
    await assert.rejects(u.agent.sign(m), /cannot read: the agent may not approve it/);
    await u.ui.sign(m);
    assert.match(u.asks.at(-1)!, /1 step\(s\) this store cannot read/);
  } finally { await u.d.close(); }
});

// V7 r2 (reviewer C, Medium): pool ops 57 / 58 / 66 were named on the site card and "cannot read" here, while the desktop
// could still approve them. With --pool-program they read in the card's words, checked against the pool's Config; a
// step that cannot be checked (no pool program set, a Config naming another vault) is ✗ and approved by no one; the
// agent never approves a pool governance step.
test("V7 r2 reviewer C: pool pause / fee wallet steps read in words with the pool program; ✗ without it or for another vault", async () => {
  const POOL = new sdk.PublicKey(fill(0x70)), cfgKey = sdk.poolConfigPda(POOL);
  const wallet = new sdk.PublicKey(fill([...Array(255).keys()].map((v) => v + 1).find((v) => sdk.PublicKey.isOnCurve(fill(v)))!)); // an ordinary wallet address (on the curve)
  const configData = (gov: sdk.PublicKey) => { const c = new Uint8Array(256); c[0] = 2; c.set(gov.toBytes(), 8); return c; };
  const reader = (gov: sdk.PublicKey): sdk.AccountReader => ({ getAccountInfo: async (k) => (k.equals(cfgKey) ? { data: configData(gov), owner: POOL, lamports: 1 } as never
    : k.equals(wallet) ? { data: new Uint8Array(0), owner: sdk.SYSTEM_PROGRAM, lamports: 1 } as never : null) });
  const step = (data: number[], extra: sdk.PublicKey[] = []) => new sdk.TransactionInstruction({ programId: POOL, data: Buffer.from(data),
    keys: [{ pubkey: cfgKey, isSigner: false, isWritable: true }, { pubkey: vault, isSigner: true, isWritable: false }, ...extra.map((pubkey) => ({ pubkey, isSigner: false, isWritable: false }))] });
  const pause = sdk.encodeExecPayload5(vault, [step([57])]).payload;
  const fee = sdk.encodeExecPayload5(vault, [step([66, ...wallet.toBytes()], [wallet])]).payload;
  const run = async (t: Awaited<ReturnType<typeof setup>>, idx: bigint, payload: Uint8Array, b: number, link: number) => {
    const h = new Uint8Array(createHash("sha256").update(payload).digest()), buf = new sdk.PublicKey(fill(b));
    t.props.set(idx, payment(idx, 0, 0n, { payloadHash: h, buffer: buf, klass: sdk.CLASS_NONE, declaration: declOf(payload) }));
    t.payloads.set(buf.toBase58(), payload);
    return sdk.voteMessage({ action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx, kind: sdk.KIND_EXEC, payloadHash: h, validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[link]! });
  };
  const t = await setup({ pool: { program: POOL, accounts: reader(vault) } });
  try {
    t.setAuto(false);
    await assert.rejects(t.agent.sign(await run(t, 1n, pause, 0xb0, 1)), /pool governance step\(s\) .*the agent may not approve it/);
    await t.ui.sign(await run(t, 1n, pause, 0xb0, 1));
    assert.match(t.asks.at(-1)!, new RegExp(`Pause pool deposits: pool program ${POOL.toBase58()}, Config ${cfgKey.toBase58()}`));
    assert.doesNotMatch(t.asks.at(-1)!, /cannot read/);
    t.chain.link = t.links[1]!;
    await t.ui.sign(await run(t, 2n, fee, 0xb1, 2));
    assert.match(t.asks.at(-1)!, new RegExp(`Set the pool fee wallet: each note action's fee \\(0.0001 SOL at launch\\) goes to ${wallet.toBase58()} .*now they go to the pool Float.* ⚠ changes where`));
    assert.doesNotMatch(t.asks.at(-1)!, /cannot read/);
  } finally { await t.d.close(); }
  // The Config names another vault: the pool would refuse it after the approvals are spent. Nobody approves it here.
  const o = await setup({ pool: { program: POOL, accounts: reader(new sdk.PublicKey(fill(0x71))) } });
  try {
    o.setAuto(false);
    await assert.rejects(o.ui.sign(await run(o, 1n, pause, 0xb2, 1)), /pool governance step\(s\) marked ✗ .*takes a pause only from/);
  } finally { await o.d.close(); }
  // No pool program set: the step is named and ✗ (it used to be "cannot read" and still approvable at the desktop).
  const n = await setup();
  try {
    n.setAuto(false);
    await assert.rejects(n.ui.sign(await run(n, 1n, fee, 0xb3, 1)), /pool governance step\(s\) marked ✗ .*no pool program is set/);
  } finally { await n.d.close(); }
  // V7 r4 simple (DESIGN-HANDOVER-SIMPLE.md): each handover step is its own proposal (SetGovernance 37, a key move by
  // loader tag 4, pool op 67); each reads in the card's words at the desktop, is never approved by the agent, and a
  // step not in its shape is ✗.
  // V7 r4b (reviewer H-F3): the receiving vault is read from chain and shown (approvals, lock), or ✗ when missing
  const next = sdk.configPda(fill(0x72)), nextVault = sdk.vaultPda(next);
  const recv = (() => {
    const c = new Uint8Array(sdk.CONFIG5_SPACE); c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 2; c[sdk.C5.MEMBER_MASK] = 0b111; c[sdk.C5.MEMBER_COUNT] = 3; c[sdk.C5.HUMAN_FLOOR] = 1;
    c.set(fill(0x72), sdk.C5.MULTISIG_ID); c.set(nextVault.toBytes(), sdk.C5.VAULT);
    new DataView(c.buffer).setUint32(sdk.C5.TIME_LOCK, 2 * 86_400, true);
    for (let s = 0; s < 3; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(fill(0x50 + s), sdk.C5.LEAVES + 32 * s); }
    new DataView(c.buffer).setBigUint64(sdk.C5.NEXT_EXEC, 1n, true); c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
    return { data: c, owner: sdk.PROGRAM_ID, lamports: 1 } as never;
  })();
  const chain = (has: boolean): sdk.AccountReader => ({ getAccountInfo: async (k) => (has && k.equals(next) ? recv : null) });
  const steps: [Uint8Array, RegExp][] = [
    [sdk.encodeExecPayload5(vault, [sdk.setGovernanceIx({ vault, newConfig: next })]).payload, new RegExp(`Make vault ${nextVault} \\(settings ${next}\\) the governance vault`)],
    [sdk.encodeExecPayload5(vault, [sdk.moveUpgradeKeyIx({ program: POOL, vault, newConfig: next })]).payload, new RegExp(`MOVE KEY: hand the upgrade authority of .* to vault ${nextVault} \\(settings ${next}\\)`)],
    [sdk.encodeExecPayload5(vault, [governanceHandoverIx(POOL, vault, next)]).payload, new RegExp(`Hand the pool's governance to vault ${nextVault} \\(settings ${next}`)],
  ];
  for (const [k, [hand, words]] of steps.entries()) {
    const h = await setup({ pool: { program: POOL, accounts: reader(vault) }, accounts: chain(true) });
    try {
      h.setAuto(false);
      await assert.rejects(h.agent.sign(await run(h, 1n, hand, 0xb4 + k, 1)), /governance handover step\(s\): the agent may not approve it/);
      await h.ui.sign(await run(h, 1n, hand, 0xb4 + k, 1));
      assert.match(h.asks.at(-1)!, words);
      assert.doesNotMatch(h.asks.at(-1)!, /cannot read/);
      // reviewer C-L1 (V7 r4): an up-front ⚠ and the card's irreversibility line
      assert.match(h.asks.at(-1)!, /: [A-Z]+ proposal #\d+ [^.]*\.[^]*?⚠ 1 governance handover step\(s\): this vault cannot undo them/);
      assert.ok(h.asks.at(-1)!.includes(sdk.HANDOVER_FINAL), "the card's ⚠ line");
      assert.ok(h.asks.at(-1)!.includes("The receiving vault, read from chain just now: 2 of its 3 people must approve; time lock 2 days"), "H-F3: the receiver's policy");
    } finally { await h.d.close(); }
    // the receiving vault missing (or no reader): ✗, approved by no one
    for (const accounts of [chain(false), undefined]) {
      const m = await setup({ pool: { program: POOL, accounts: reader(vault) }, ...(accounts ? { accounts } : {}) });
      try {
        m.setAuto(false);
        await assert.rejects(m.ui.sign(await run(m, 1n, hand, 0xb4 + k, 1)), /governance step\(s\) marked ✗/);
      } finally { await m.d.close(); }
    }
  }
  const h = await setup({ pool: { program: POOL, accounts: reader(vault) } });
  try {
    h.setAuto(false);
    const sg = sdk.setGovernanceIx({ vault, newConfig: next }), ro = new sdk.TransactionInstruction({ programId: sg.programId, data: sg.data, keys: sg.keys.map((k: { pubkey: sdk.PublicKey; isSigner: boolean; isWritable: boolean }, i: number) => (i === 0 ? { ...k, isWritable: false } : k)) });
    const other = sdk.encodeExecPayload5(vault, [ro]).payload; // the pointer read-only: not its one shape
    await assert.rejects(h.ui.sign(await run(h, 1n, other, 0xb8, 1)), /governance step\(s\) marked ✗/);
  } finally { await h.d.close(); }
});

// owner 2026-12-20 ("if an agent has a full seat, they have a full seat. That should be whoever sets up the vault's
// preference"): a full seat, set from the desktop UI only (on asks there), lets the agent approve a key move with no
// tap; an unreadable step is still refused, and the agent socket cannot set it.
test("full seat: set from the desktop UI only; the agent then approves a key move with no tap; unread steps still refused", async () => {
  const POOL = new sdk.PublicKey(fill(0x70)), next = sdk.configPda(fill(0x72)), nextVault = sdk.vaultPda(next);
  const recv = (() => {
    const c = new Uint8Array(sdk.CONFIG5_SPACE); c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 2; c[sdk.C5.MEMBER_MASK] = 0b111; c[sdk.C5.MEMBER_COUNT] = 3; c[sdk.C5.HUMAN_FLOOR] = 1;
    c.set(fill(0x72), sdk.C5.MULTISIG_ID); c.set(nextVault.toBytes(), sdk.C5.VAULT);
    for (let s = 0; s < 3; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(fill(0x50 + s), sdk.C5.LEAVES + 32 * s); }
    new DataView(c.buffer).setBigUint64(sdk.C5.NEXT_EXEC, 1n, true); c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
    return { data: c, owner: sdk.PROGRAM_ID, lamports: 1 } as never;
  })();
  const accounts: sdk.AccountReader = { getAccountInfo: async (k) => (k.equals(next) ? recv : null) };
  const run = async (t: Awaited<ReturnType<typeof setup>>, idx: bigint, payload: Uint8Array, b: number) => {
    const h = new Uint8Array(createHash("sha256").update(payload).digest()), buf = new sdk.PublicKey(fill(b));
    t.props.set(idx, payment(idx, 0, 0n, { payloadHash: h, buffer: buf, klass: sdk.CLASS_NONE, declaration: declOf(payload) }));
    t.payloads.set(buf.toBase58(), payload);
    return sdk.voteMessage({ action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx, kind: sdk.KIND_EXEC, payloadHash: h, validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[1]! });
  };
  const move = sdk.encodeExecPayload5(vault, [sdk.moveUpgradeKeyIx({ program: POOL, vault, newConfig: next })]).payload;
  const odd = sdk.encodeExecPayload5(vault, [new sdk.TransactionInstruction({ programId: new sdk.PublicKey(fill(0x66)), data: Buffer.from([9]), keys: [] })]).payload;
  const t = await setup({ accounts });
  try {
    t.setAuto(false);
    assert.equal((await t.ui.status()).agentFullSeat, false, "never by default");
    await assert.rejects(t.agent.sign(await run(t, 1n, move, 0xd0)), /governance handover step\(s\): the agent may not approve it/);
    await assert.rejects(t.agent.setFullSeat(true), /only the desktop UI sets whether the agent has a full seat/);
    t.setAnswer(false);
    await assert.rejects(t.ui.setFullSeat(true), /declined at the desktop/);
    assert.equal((await t.ui.status()).agentFullSeat, false);
    t.setAnswer(true);
    await t.ui.setFullSeat(true);
    assert.match(t.asks.at(-1)!, /FULL seat/);
    assert.equal((await t.ui.status()).agentFullSeat, true);
    await assert.rejects(t.agent.sign(await run(t, 2n, odd, 0xd1)), /cannot read: the agent may not approve it/, "a full seat still never approves what it cannot read");
    t.setAnswer(false); // any desktop ask now fails: the full seat must not ask
    const asked = t.asks.length;
    await t.agent.sign(await run(t, 1n, move, 0xd0));
    assert.equal(t.asks.length, asked, "no desktop tap");
    const log = readFileSync(join(t.dir, "requests.log"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.ok(log.some((e) => e.origin === "agent" && e.op === "sign" && e.ok && e.via === "full-seat"));
    await t.ui.setFullSeat(false);
    assert.equal((await t.ui.status()).agentFullSeat, false, "taking it back needs no tap");
  } finally { await t.d.close(); }
});

// reviewer2-21 + owner 12-21 ("That should be a choice. if you want your full seat agent to be able to change settings you can
// click it on"): a full seat still asks on settings changes until the owner turns that on too; a full-seat file found at
// start is asked about again, and a decline removes it.
test("full seat: settings changes are a second choice; a full seat found at start asks to be kept", async () => {
  const t = await setup();
  try {
    await t.ui.setFullSeat(true);
    assert.equal((await t.ui.status()).agentFullSettings, false);
    assert.match(t.asks.at(-1)!, /Settings changes \(members, threshold, time lock\) still ask here/);
    await assert.rejects(t.ui.setFullSeat(false, true), /on top of a full seat/);
    const change = sdk.encodeConfigChange({ members: { remove: 1 << SEAT, add: [] } });
    const open = sdk.voteMessage({ action: sdk.ACTION_OPEN_CONFIG, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx: 0n, kind: sdk.KIND_CONFIG,
      payloadHash: new Uint8Array(createHash("sha256").update(change).digest()), validUntil: BigInt(Math.floor(Date.now() / 1000) + 86_400), seat: SEAT, seatEpoch: 0, next: t.links[1]! });
    t.setAnswer(false);
    await assert.rejects(t.agent.sign(open, { change }), /declined at the desktop/, "a settings change still asks on a plain full seat");
    assert.match(t.asks.at(-1)!, /OPEN A SETTINGS CHANGE/);
    t.setAnswer(true);
    await t.ui.setFullSeat(true, true);
    assert.match(t.asks.at(-1)!, /ALSO SETTINGS CHANGES/);
    assert.equal((await t.ui.status()).agentFullSettings, true);
    t.setAnswer(false);
    const asked = t.asks.length;
    await t.agent.sign(open, { change });
    assert.equal(t.asks.length, asked, "with settings on: no tap");
  } finally { await t.d.close(); }
  const start = (yes: boolean) => startDaemon({ dir: t.dir, config: CFG, seat: SEAT, keySource: async () => t.key, highWater: t.hw, chainView: async () => t.links[1]!, confirm: async (q) => { t.asks.push(q); return yes; } });
  let d = await start(true);
  assert.match(t.asks.at(-2)!, /starts with seat .* FULL seat .*keep it\?/);
  assert.match(t.asks.at(-1)!, /ALSO allowed to change settings.*keep that\?/, "settings asked as their own question");
  assert.equal((await keydClient(join(t.dir, "ui.sock"), SEAT).status()).agentFullSeat, true);
  await d.close();
  d = await start(false);
  try {
    const st = await keydClient(join(t.dir, "ui.sock"), SEAT).status();
    assert.equal(st.agentFullSeat, false); assert.equal(st.agentFullSettings, false);
    assert.ok(!readdirSync(t.dir).some((f) => f.startsWith("agent-full-seat")), "a declined full seat leaves no file");
    assert.match(readFileSync(join(t.dir, "requests.log"), "utf8"), /"origin":"start","op":"full-seat","ok":false/, "a dropped full seat is logged");
  } finally { await d.close(); }
});

// V7 r5 (reviewer S1 M-1): pool ops 49-52 and 60-63 were "cannot read" here. With --pool-program they read in the card's
// words (the change, from what, at once or after 48 h), count as pool governance steps (desktop only, never the agent),
// and are ✗ when the Config names another vault.
test("V7 r5 M-1: a value cap raise reads in words, is a governance step (desktop only), ✗ for another vault", async () => {
  const POOL = new sdk.PublicKey(fill(0x70)), cfgKey = sdk.poolConfigPda(POOL);
  const configData = (gov: sdk.PublicKey) => { const c = new Uint8Array(256), v = new DataView(c.buffer); c[0] = 2; c.set(gov.toBytes(), 8); v.setBigUint64(48, 100_000_000_000n, true); return c; };
  const reader = (gov: sdk.PublicKey): sdk.AccountReader => ({ getAccountInfo: async (k) => (k.equals(cfgKey) ? { data: configData(gov), owner: POOL, lamports: 1 } as never : null) });
  const data = Buffer.alloc(10); data[0] = 50; data.writeBigUInt64LE(150_000_000_000n, 2);
  const raise = sdk.encodeExecPayload5(vault, [new sdk.TransactionInstruction({ programId: POOL, data,
    keys: [{ pubkey: cfgKey, isSigner: false, isWritable: true }, { pubkey: vault, isSigner: true, isWritable: false }] })]).payload;
  const run = async (t: Awaited<ReturnType<typeof setup>>, idx: bigint, payload: Uint8Array, b: number, link: number) => {
    const h = new Uint8Array(createHash("sha256").update(payload).digest()), buf = new sdk.PublicKey(fill(b));
    t.props.set(idx, payment(idx, 0, 0n, { payloadHash: h, buffer: buf, klass: sdk.CLASS_NONE, declaration: declOf(payload) }));
    t.payloads.set(buf.toBase58(), payload);
    return sdk.voteMessage({ action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx, kind: sdk.KIND_EXEC, payloadHash: h, validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[link]! });
  };
  const t = await setup({ pool: { program: POOL, accounts: reader(vault) } });
  try {
    t.setAuto(false);
    await assert.rejects(t.agent.sign(await run(t, 1n, raise, 0xc0, 1)), /1 pool governance step\(s\) .*value cap.*the agent may not approve it/);
    await t.ui.sign(await run(t, 1n, raise, 0xc0, 1));
    assert.match(t.asks.at(-1)!, /Pool value cap: 100 SOL to 150 SOL, after 48 h/);
    assert.doesNotMatch(t.asks.at(-1)!, /cannot read/);
  } finally { await t.d.close(); }
  const o = await setup({ pool: { program: POOL, accounts: reader(new sdk.PublicKey(fill(0x71))) } });
  try {
    o.setAuto(false);
    await assert.rejects(o.ui.sign(await run(o, 1n, raise, 0xc1, 1)), /pool governance step\(s\) marked ✗ .*takes a change only from/);
  } finally { await o.d.close(); }
});

test("R9-S1-03: keyd strips raw Custom error numbers from pool governance dialog and blocked refusal words", async () => {
  const POOL = new sdk.PublicKey(fill(0x72)), cfgKey = sdk.poolConfigPda(POOL), floatKey = sdk.poolFloatPda(POOL), poolKey = sdk.poolAccountPda(POOL);
  const dest = new sdk.PublicKey(fill(0x73));
  const futureEta = Math.floor(Date.now() / 1000) + 3600;
  const cfgData = new Uint8Array(256), dv = new DataView(cfgData.buffer);
  cfgData[0] = 2; cfgData.set(vault.toBytes(), 8);
  dv.setBigUint64(48, 100_000_000_000n, true);
  dv.setBigUint64(56, 150_000_000_000n, true);
  dv.setBigInt64(64, BigInt(futureEta), true);
  cfgData[1] = 62; cfgData.set(dest.toBytes(), 128); dv.setBigInt64(160, BigInt(Math.floor(Date.now() / 1000) - 60), true);
  const flData = new Uint8Array(64);
  new DataView(flData.buffer).setBigUint64(1, 500_000n, true); // reserved > 0 -> op 62 blocked (Custom 173)
  const reader: sdk.AccountReader = {
    getAccountInfo: async (k) => k.equals(cfgKey) ? { data: cfgData, owner: POOL, lamports: 1 } as never
      : k.equals(floatKey) ? { data: flData, owner: POOL, lamports: 2_000_000 } as never
      : k.equals(poolKey) ? { data: new Uint8Array(104), owner: POOL, lamports: 2_000_000 } as never : null,
  };
  const run = async (t: Awaited<ReturnType<typeof setup>>, idx: bigint, payload: Uint8Array, b: number, link: number) => {
    const h = new Uint8Array(createHash("sha256").update(payload).digest()), buf = new sdk.PublicKey(fill(b));
    t.props.set(idx, payment(idx, 0, 0n, { payloadHash: h, buffer: buf, klass: sdk.CLASS_NONE, declaration: declOf(payload) }));
    t.payloads.set(buf.toBase58(), payload);
    return sdk.voteMessage({ action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 1, digest: fill(7), idx, kind: sdk.KIND_EXEC, payloadHash: h, validUntil: 2_000_000_000n, seat: SEAT, seatEpoch: 0, next: t.links[link]! });
  };
  // Op 62 activate with active sessions -> blocked refusal without raw Custom 173
  const ix62 = new sdk.TransactionInstruction({
    programId: POOL, data: Buffer.from([62, 1]),
    keys: [
      { pubkey: cfgKey, isSigner: false, isWritable: true },
      { pubkey: floatKey, isSigner: false, isWritable: true },
      { pubkey: vault, isSigner: true, isWritable: false },
      { pubkey: dest, isSigner: false, isWritable: true },
      { pubkey: poolKey, isSigner: false, isWritable: true },
    ],
  });
  // Op 50 activate before ETA -> warning note without raw Custom 154
  const d50 = Buffer.alloc(10); d50[0] = 50; d50[1] = 1; d50.writeBigUInt64LE(150_000_000_000n, 2);
  const ix50 = new sdk.TransactionInstruction({
    programId: POOL, data: d50,
    keys: [{ pubkey: cfgKey, isSigner: false, isWritable: true }, { pubkey: vault, isSigner: true, isWritable: false }],
  });
  const t = await setup({ pool: { program: POOL, accounts: reader } });
  try {
    t.setAuto(false);
    await assert.rejects(
      t.ui.sign(await run(t, 1n, sdk.encodeExecPayload5(vault, [ix62]).payload, 0xc2, 1)),
      (err: Error) => {
        assert.match(err.message, /open spend sessions are still active/);
        assert.doesNotMatch(err.message, /Custom \d+/);
        return true;
      },
    );
    await t.ui.sign(await run(t, 2n, sdk.encodeExecPayload5(vault, [ix50]).payload, 0xc3, 1));
    assert.match(t.asks.at(-1)!, /48 h end/);
    assert.doesNotMatch(t.asks.at(-1)!, /Custom \d+/);
  } finally { await t.d.close(); }
});
