// approve / veto from the CLI through a real test key store daemon (vault-keyd): a dry run reserves nothing, --yes
// sends one instruction whose signature verifies, a store refusal is a non-zero exit with the store's text. Test keys,
// a fake chain; no Keychain, no network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import * as sdk from "../src/index.ts";
import { runCli, type AgentSettings, type CliDeps } from "../src/cli.ts";
import * as wots from "../../../apps/web/lib/pq-wots16.ts";
import { startDaemon } from "../../vault-keyd/src/daemon.ts";
import { restore } from "../../vault-keyd/src/restore.ts";
import { keydClient } from "../../vault-keyd/src/client.ts";
import { chainLinks, openChain, readState } from "../../vault-keyd/src/store.ts";

const SEAT = 1, IDX = 1n, NOW = 1_000_000;
const agent = new PublicKey(new Uint8Array(32).fill(0x74)), config = sdk.configPda(new Uint8Array(32).fill(6)), vault = sdk.vaultPda(config);
const seatLink = (key: Uint8Array, next: Uint8Array) => new Uint8Array(createHash("sha256").update(key).update(next).digest()); // pq-vault-v4 seatLink
const same = (a: Uint8Array, b: Uint8Array) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

// The proposal's real payload (audit r2: the store asks over an approval only when it can read the payload behind the hash):
// 0.5 SOL from the vault, declared. BUF: the account it was uploaded to.
const RECIP = new PublicKey(new Uint8Array(32).fill(0x75));
const PAYLOAD = sdk.encodeExecPayload5(vault, [SystemProgram.transfer({ fromPubkey: vault, toPubkey: RECIP, lamports: 500_000_000 })],
  { declare: new Map([[sdk.NATIVE_MINT.toBase58(), 500_000_000n]]) }).payload;
const PHASH = new Uint8Array(createHash("sha256").update(PAYLOAD).digest()), BUF = new PublicKey(new Uint8Array(32).fill(0x76));
const bufAcct = (b: Uint8Array) => { const d = Buffer.alloc(40 + b.length); d.writeUInt32LE(b.length, 4); d.set(b, 40); return { data: d, owner: sdk.PROGRAM_ID }; };
const hashOf = (b: Uint8Array) => new Uint8Array(createHash("sha256").update(b).digest());
/** A payment payload declaring `amount` of SOL, whatever the SDK's own builder thinks of that amount (it refuses to
 *  build unbounded SOL on a payment; a proposal on chain may still carry it). null: declares nothing. */
const declaring = (amount: bigint | null) => {
  const pay = SystemProgram.transfer({ fromPubkey: vault, toPubkey: RECIP, lamports: 500_000_000 });
  if (amount === null) return sdk.encodeExecPayload5(vault, [pay]).payload;
  const MARK = 0x0102030405060708n, b = Buffer.from(sdk.encodeExecPayload5(vault, [pay], { declare: new Map([[sdk.NATIVE_MINT.toBase58(), MARK]]) }).payload);
  const at = b.indexOf(Buffer.from(sdk.u64(MARK)));
  assert.ok(at > 0 && b.indexOf(Buffer.from(sdk.u64(MARK)), at + 1) < 0);
  b.writeBigUInt64LE(amount, at);
  return new Uint8Array(b);
};
/** `payload`: what the proposal commits to and its buffer holds (default PAYLOAD); `payloadBuf`: other bytes in the
 *  buffer; `hash`: another committed hash; `decl`: the proposal account's SOL declaration (null: none). */
type Opt = { keys?: number; quorumAt?: bigint; decl?: bigint | null; hash?: Uint8Array; payload?: Uint8Array; payloadBuf?: Uint8Array | null; kind?: number; klass?: number;
  /** more accounts on the fake chain (an upgrade's loader buffer) */ extra?: [PublicKey, { data: Buffer; owner: PublicKey }][] };
function chain(link0: Uint8Array, o: Opt = {}) {
  const c = new Uint8Array(sdk.CONFIG5_SPACE), cv = new DataView(c.buffer);
  c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 2; c[sdk.C5.MEMBER_MASK] = 0b11; c[sdk.C5.MEMBER_COUNT] = 2; c[sdk.C5.HUMAN_FLOOR] = 1; c[sdk.C5.VETO_THRESHOLD] = 1;
  c.set(vault.toBytes(), sdk.C5.VAULT);
  for (let s = 0; s < 2; s++) { c[sdk.C5.SCHEME + s] = sdk.SCHEME_WOTS_K256_W16; c.set(s === SEAT ? link0 : new Uint8Array(32).fill(0x50), sdk.C5.LEAVES + 32 * s); }
  cv.setBigUint64(sdk.C5.LAST_NONCE, IDX, true); cv.setBigUint64(sdk.C5.NEXT_EXEC, IDX, true);
  c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
  const p = new Uint8Array(sdk.PROPOSAL_SPACE), pv = new DataView(p.buffer);
  p[sdk.P5.TYPE] = sdk.TYPE_PROPOSAL; p[sdk.P5.VERSION] = 5; p[sdk.P5.KIND] = o.kind ?? sdk.KIND_EXEC; p[sdk.P5.STATUS] = sdk.STATUS_ACTIVE; p[sdk.P5.COUNT] = 1; p[sdk.P5.BITMAP] = 1;
  pv.setBigUint64(sdk.P5.NONCE, IDX, true); pv.setBigInt64(sdk.P5.VALID_UNTIL, BigInt(NOW + 86_400), true); pv.setBigInt64(sdk.P5.CREATED_AT, BigInt(NOW - 60), true); pv.setUint32(sdk.P5.TIME_LOCK, 3600, true);
  pv.setBigInt64(sdk.P5.THRESHOLD_AT, o.quorumAt ?? 0n, true);
  p.set(config.toBytes(), sdk.P5.CONFIG); p.set(agent.toBytes(), sdk.P5.PROPOSER); p.set(o.hash ?? hashOf(o.payload ?? PAYLOAD), sdk.P5.PAYLOAD_HASH); p.set(BUF.toBytes(), sdk.P5.BUFFER);
  p[sdk.P5.CLASS] = o.klass ?? sdk.CLASS_PAYMENT; p[sdk.P5.N_DECL] = o.decl === null ? 0 : 1; if (o.decl !== null) { p.set(sdk.NATIVE_MINT.toBytes(), sdk.P5.DECL); pv.setBigUint64(sdk.P5.DECL + 32, o.decl ?? 500_000_000n, true); }
  const map = new Map<string, { data: Buffer; owner: PublicKey }>([
    [config.toBase58(), { data: Buffer.from(c), owner: sdk.PROGRAM_ID }],
    [sdk.proposalPda(config, IDX).toBase58(), { data: Buffer.from(p), owner: sdk.PROGRAM_ID }],
  ]);
  const pb = o.payloadBuf === undefined ? o.payload ?? PAYLOAD : o.payloadBuf;
  if (pb !== null) map.set(BUF.toBase58(), bufAcct(pb));
  for (const [k, a] of o.extra ?? []) map.set(k.toBase58(), a);
  return map;
}

async function setup(o: Opt = {}) {
  const dir = mkdtempSync(join(tmpdir(), "cli-vote-")), key = randomBytes(32), CFG = config.toBase58();
  const keys = o.keys ?? 24; // above the key reserve (owner 12-12: under 10 left only a renewal or a move of everything signs)
  await restore({ dir, config: CFG, seat: SEAT, keys, shared: true, keySource: async () => key });
  const links = chainLinks(openChain(dir, key, CFG, SEAT).seed, keys);
  const accounts = chain(links[0]!, o);
  let answer = true;
  const asks: string[] = [];
  let hw: number | null = null; // owner 11-22 item 1: the key store's high-water mark, in memory here
  const daemon = await startDaemon({ dir, config: CFG, seat: SEAT, keySource: async () => key, highWater: { read: async () => hw, write: (i) => { hw = i; } }, chainView: async () => links[0]!,
    confirm: async (s) => { asks.push(s); return answer; },
    proposalView: async (i) => sdk.fetchProposal5({ getAccountInfo: async (k) => accounts.get(k.toBase58()) ?? null }, sdk.proposalPda(config, i)),
    payloadView: async (b) => (b.equals(BUF) ? o.payload ?? PAYLOAD : null) });
  const out: string[] = [], sent: TransactionInstruction[][] = [];
  const settings: AgentSettings = { role: "propose", config: CFG, proposer: agent.toBase58(), cluster: "devnet", keyd: { socket: join(dir, "agent.sock"), seat: SEAT } };
  const d: CliDeps = {
    conn: { getAccountInfo: async (k) => accounts.get(k.toBase58()) ?? null, getMinimumBalanceForRentExemption: async () => 0, getBalance: async () => 0 },
    settings, out: (l) => out.push(l), now: () => NOW,
    key: async () => ({ publicKey: agent, send: async () => { throw new Error("legacy send"); }, sendV1: async (ixs) => { sent.push(ixs); return "v1sig"; } }),
  };
  return { dir, links, d, out, sent, asks, daemon, setAnswer: (a: boolean) => { answer = a; }, ui: keydClient(join(dir, "ui.sock"), SEAT) };
}
/** A loader buffer account holding `code`, its authority the vault (or `auth`). */
const loaderBuffer = (code: Uint8Array, auth: PublicKey = vault) => {
  const d = Buffer.alloc(sdk.LOADER_BUFFER_META + code.length); d.writeUInt32LE(1, 0); d[4] = 1; d.set(auth.toBytes(), 5); d.set(code, sdk.LOADER_BUFFER_META);
  return { data: d, owner: sdk.LOADER_UPGRADEABLE };
};
const message = (links: Uint8Array[], action: number, cfg: sdk.Config5View) => sdk.voteMessage({ action, config, vault, cluster: 0, epoch: cfg.settingsEpoch,
  digest: cfg.digest, idx: IDX, kind: sdk.KIND_EXEC, payloadHash: PHASH, validUntil: BigInt(NOW + 86_400), seat: SEAT, seatEpoch: 0, next: links[1]! });
const sha = (m: Uint8Array) => createHash("sha256").update(m).digest("hex");

test("approve dry run: shows what and the message hash; the store reserves nothing and asks nothing", async () => {
  const t = await setup();
  try {
    assert.equal(await runCli(["approve", "--idx", "1"], t.d), 0);
    const text = t.out.join("\n"), m = message(t.links, sdk.ACTION_APPROVE, await sdk.fetchConfig5(t.d.conn, config));
    assert.match(text, /Approve proposal #1 as seat 1: kind exec, class PAYMENT/);
    assert.match(text, /declared outflow 500000000 of SOL/);
    assert.match(text, new RegExp(`payload hash ${Buffer.from(PHASH).toString("hex").slice(0, 16)}…`));
    assert.match(text, /Dry run: the key store signed nothing/);
    assert.ok(text.includes(sha(m).slice(0, 16)));
    assert.equal(readState(t.dir).pending, null);
    assert.equal(t.asks.length, 0);
    assert.equal(t.sent.length, 0);
  } finally { await t.daemon.close(); }
});

test("audit r21 C2, C3: the CLI says an empty declaration lets nothing leave, and never prints u64::MAX", async () => {
  for (const [decl, want] of [[null, /declares no outflow: nothing may leave the vault/], [sdk.UPGRADE_DECLARED_SOL, /declared outflow unbounded SOL, which the vault program accepts only on a lone program upgrade/]] as const) {
    const t = await setup({ decl, payload: declaring(decl) }); // the account's declaration is the payload's own, as on chain
    try {
      assert.equal(await runCli(["approve", "--idx", "1"], t.d), 0, t.out.join("\n"));
      const text = t.out.join("\n");
      assert.match(text, want);
      assert.doesNotMatch(text, /18446744073709551615|18,446,744,073/);
    } finally { await t.daemon.close(); }
  }
});

test("C-04: cli-vote prints exact recipient and amount before approve/veto, and approve fails closed on hash mismatch", async () => {
  // 1. Valid payload: prints exact recipient and amount
  const t = await setup();
  try {
    assert.equal(await runCli(["approve", "--idx", "1"], t.d), 0);
    const text = t.out.join("\n");
    assert.ok(text.includes(RECIP.toBase58()), `expected recipient ${RECIP.toBase58()} in:\n${text}`);
    assert.ok(text.includes("500000000"), `expected amount 500000000 in:\n${text}`);
  } finally { await t.daemon.close(); }

  // 2. Mismatched bytes: approve fails closed
  const badBytes = Uint8Array.from(PAYLOAD);
  badBytes[badBytes.length - 1]! ^= 0xff;
  const tBad = await setup({ payloadBuf: badBytes });
  try {
    assert.equal(await runCli(["approve", "--idx", "1"], tBad.d), 1);
    assert.match(tBad.out.join("\n"), /hash mismatch.*fail closed/i);
  } finally { await tBad.daemon.close(); }

  // 3. Missing buffer: approve fails closed; veto still warns and continues
  const tMiss = await setup({ payloadBuf: null, quorumAt: BigInt(NOW - 10) });
  try {
    assert.equal(await runCli(["approve", "--idx", "1"], tMiss.d), 1);
    assert.match(tMiss.out.join("\n"), /could not be read.*fail closed/i);
    tMiss.out.length = 0;
    assert.equal(await runCli(["veto", "--idx", "1"], tMiss.d), 0);
    assert.match(tMiss.out.join("\n"), /veto continues/i);
  } finally { await tMiss.daemon.close(); }
});

test("audit r21-check C7 (program P1): the CLI reads SOL from 10^18 as unbounded, and says whether it is a lone upgrade from the payload", async () => {
  const prog = new PublicKey(new Uint8Array(32).fill(0x92)), lbuf = new PublicKey(new Uint8Array(32).fill(0x93)), code = loaderBuffer(Uint8Array.of(0x94));
  const UPGRADE = sdk.vaultUpgradePayload5({ programData: sdk.programDataPda(prog), program: prog, buffer: lbuf, spill: agent, vault, bufferHash: sdk.bufferHashes(code.data).full }).payload;
  const buf = (b: Uint8Array) => { const d = Buffer.alloc(40 + b.length); d.writeUInt32LE(b.length, 4); d.set(b, 40); return { data: d, owner: sdk.PROGRAM_ID }; };
  // audit round 1 (C1-01a): the cap shown is the payload's own, and the account's copy must agree with it, so each case's
  // payload declares what the account says (`match`: the buffer holds the payload the proposal commits to).
  for (const [decl, payload, want, match, expectCode] of [
    [sdk.UNBOUNDED_SOL, null, /could not be read.*fail closed/i, false, 1], // C-04: payload not readable -> fail closed
    [sdk.UNBOUNDED_SOL, declaring(sdk.UNBOUNDED_SOL), /declared outflow unbounded SOL, which the vault program accepts only on a lone program upgrade: this proposal fails at execute/, true, 0], // read: a transfer
    [sdk.UNBOUNDED_SOL, UPGRADE, /hash mismatch.*fail closed/i, false, 1], // C-04: hash mismatch -> fail closed
    [sdk.UNBOUNDED_SOL - 1n, declaring(sdk.UNBOUNDED_SOL - 1n), /declared outflow 999999999999999999 of SOL/, true, 0],
    [sdk.UPGRADE_DECLARED_SOL, UPGRADE, /declared outflow upgrade \(any amount of SOL is allowed only for a lone upgrade\)/, true, 0], // a real lone upgrade
  ] as const) {
    const t = await setup({ decl, ...(match && payload ? { payload } : { payloadBuf: payload }), extra: [[lbuf, code]] });
    try {
      // a real upgrade's approval carries the member's own build hash (owner 12-21: the CLI asks what the web card asks)
      assert.equal(await runCli(["approve", "--idx", "1", "--build-hash", Buffer.from(sdk.bufferHashes(code.data).verify).toString("hex")], t.d), expectCode, t.out.join("\n"));
      const text = t.out.join("\n");
      assert.match(text, want, text);
      assert.doesNotMatch(text, /1000000000000000000/);
    } finally { await t.daemon.close(); }
  }
});

test("approve --yes: the store signs (after the desktop tap), one v1 send, and the signature verifies as key 0", async () => {
  const t = await setup();
  try {
    assert.equal(await runCli(["approve", "--idx", "1", "--yes"], t.d), 0, t.out.join("\n"));
    assert.equal(t.asks.length, 1); // no budget set: the agent's approval asks
    assert.equal(t.sent.length, 1);
    const ix = t.sent[0]![0]!, m = message(t.links, sdk.ACTION_APPROVE, await sdk.fetchConfig5(t.d.conn, config));
    assert.equal(ix.data[0], sdk.IX5.APPROVE5);
    assert.ok(same(ix.data.subarray(2, 34), t.links[1]!));
    const sig = new Uint8Array(ix.data.subarray(34));
    assert.ok(same(seatLink(wots.recoverLeaf(sig, m), t.links[1]!), t.links[0]!));
    assert.equal(readState(t.dir).pending?.hash, sha(m));
    assert.match(t.out.join("\n"), /✓ sent v1sig/);
  } finally { await t.daemon.close(); }
});

// audit r6 (reviewer SDK L, reviewer L, reviewers client M): "not sent" only when it was not; the program's number shown
test("approve --yes, the send fails: not sent only when it was not, and the vault program's error number", async () => {
  const t = await setup();
  try {
    const refusal = Object.assign(new Error("Solana error #-32002"), { context: { __code: -32002, logs: [`Program ${sdk.PROGRAM_ID.toBase58()} failed: custom program error: 0x26`] } });
    for (const [thrown, want] of [
      [Object.assign(new Error("tx v1 too large"), { notBroadcast: true }), /signed but not sent \(tx v1 too large\)/],
      [refusal, /signed but not sent \(Solana error #-32002\. nonce mismatch \(vault program error 38\)\)/],
      [new Error("check S in an explorer before retrying: block height exceeded"), /signed and sent, not confirmed \(check S in an explorer/],
      // audit r8 (reviewer SDK L, reviewer L): afterSendError's wrapper for a refusal the chain has at "processed": its cause
      // is the refusal, its sig says it was broadcast
      [Object.assign(new Error("check S in an explorer before retrying: Solana error #-32002", { cause: refusal }), { sig: "S" }), /signed and sent, not confirmed \(check S/],
      // audit r9 (reviewer client L): it landed and failed: the vote did not count (not "not confirmed")
      [Object.assign(new Error("transaction S failed: {}"), { sig: "S", failedOnChain: true }), /signed and sent; it failed on chain \(transaction S failed: \{\}\), so the vote did not count/],
    ] as const) {
      t.d.key = async () => ({ publicKey: agent, send: async () => { throw new Error("legacy send"); }, sendV1: async () => { throw thrown; } });
      assert.equal(await runCli(["approve", "--idx", "1", "--yes"], t.d), 1);
      assert.match(t.out.at(-1)!, want);
    }
  } finally { await t.daemon.close(); }
});

test("store refusals come back as a non-zero exit with the store's text: declined tap, paused agent", async () => {
  const t = await setup();
  try {
    t.setAnswer(false);
    assert.equal(await runCli(["approve", "--idx", "1", "--yes"], t.d), 1);
    assert.match(t.out.at(-1)!, /^✗ declined at the desktop$/);
    await t.ui.pauseAgent();
    assert.equal(await runCli(["approve", "--idx", "1"], t.d), 1);
    assert.match(t.out.at(-1)!, /^✗ the agent is paused in the key store$/);
    assert.equal(t.sent.length, 0);
    assert.equal(readState(t.dir).pending, null);
  } finally { await t.daemon.close(); }
});

test("veto --yes inside the window sends a Veto5; without keyd in the settings approve/veto are refused", async () => {
  const t = await setup({ quorumAt: BigInt(NOW - 60) });
  try {
    assert.equal(await runCli(["veto", "--idx", "1", "--yes"], t.d), 0, t.out.join("\n"));
    const ix = t.sent[0]![0]!, m = message(t.links, sdk.ACTION_VETO, await sdk.fetchConfig5(t.d.conn, config));
    assert.equal(ix.data[0], sdk.IX5.VETO5);
    assert.ok(same(seatLink(wots.recoverLeaf(new Uint8Array(ix.data.subarray(34)), m), t.links[1]!), t.links[0]!));
    const bare = { ...t.d, settings: { ...t.d.settings, keyd: undefined } };
    assert.equal(await runCli(["approve", "--idx", "1"], bare), 1);
    assert.match(t.out.at(-1)!, /needs "keyd"/);
  } finally { await t.daemon.close(); }
});

// ---- audit round 1, section C: C1-01a, X-3 ----
const OUT = new PublicKey(new Uint8Array(32).fill(0x77)), ROUTER2 = new PublicKey(new Uint8Array(32).fill(0x78));
const INTENT = sdk.encodeIntentV2({ flags: sdk.IN_NATIVE, inMint: sdk.NATIVE_MINT, outMint: OUT, inTokenProgram: sdk.TOKEN_PROGRAM, outTokenProgram: sdk.TOKEN_PROGRAM,
  amountIn: 5_000n, minOut: 4_321n, routers: [sdk.JUPITER, ROUTER2] });

test("c1_01a_swap_shows_min_out_and_routers: approve and veto of a swap print what it sells, the least it buys and every router", async () => {
  const t = await setup({ kind: sdk.KIND_INTENT, klass: sdk.CLASS_SWAP, payload: INTENT, decl: null, quorumAt: BigInt(NOW - 60) });
  try {
    for (const cmd of ["approve", "veto"]) {
      t.out.length = 0;
      assert.equal(await runCli([cmd, "--idx", "1"], t.d), 0, t.out.join("\n"));
      const text = t.out.join("\n");
      assert.match(text, new RegExp(`swap 5000 base units of SOL \\(lamports\\) \\(native SOL\\) for at least 4321 base units of ${OUT.toBase58()}`), text);
      assert.match(text, new RegExp(`routed only through ${sdk.JUPITER.toBase58()}, ${ROUTER2.toBase58()}`), text);
    }
  } finally { await t.daemon.close(); }
});

test("c1_01a_swap_that_does_not_decode: approve is refused, veto goes on and says so", async () => {
  const bad = Uint8Array.from([9, ...INTENT.subarray(1)]); // an unknown version
  const t = await setup({ kind: sdk.KIND_INTENT, klass: sdk.CLASS_SWAP, payload: bad, decl: null, quorumAt: BigInt(NOW - 60) });
  try {
    assert.equal(await runCli(["approve", "--idx", "1"], t.d), 1);
    assert.match(t.out.at(-1)!, /cannot approve: swap failed to decode .*fail closed/);
    assert.equal(await runCli(["veto", "--idx", "1"], t.d), 0);
    assert.match(t.out.join("\n"), /⚠ swap failed to decode .*veto continues/);
  } finally { await t.daemon.close(); }
});

test("c1_01a_exec_payload_that_does_not_decode: approve is refused, veto goes on and says so", async () => {
  const t = await setup({ payload: Uint8Array.from([99, 1, 2, 3]), decl: null, quorumAt: BigInt(NOW - 60) }); // its hash matches: the bytes are what was committed
  try {
    assert.equal(await runCli(["approve", "--idx", "1"], t.d), 1);
    assert.match(t.out.at(-1)!, /cannot approve: exec payload failed to decode .*fail closed/);
    assert.equal(await runCli(["veto", "--idx", "1"], t.d), 0, t.out.join("\n"));
    assert.match(t.out.join("\n"), /⚠ exec payload failed to decode .*veto continues/);
  } finally { await t.daemon.close(); }
});

test("c1_01a_cap_is_the_payloads_own: a chain read whose declaration differs from the payload's refuses the approval", async () => {
  for (const decl of [null, 400_000_000n, 600_000_000n]) { // the payload declares 500000000
    const t = await setup({ decl, quorumAt: BigInt(NOW - 60) });
    try {
      assert.equal(await runCli(["approve", "--idx", "1"], t.d), 1);
      assert.match(t.out.at(-1)!, /cannot approve: the chain read's outflow cap differs from the one in the payload it commits to/);
      t.out.length = 0;
      assert.equal(await runCli(["veto", "--idx", "1"], t.d), 0);
      assert.match(t.out.join("\n"), /declared outflow 500000000 of SOL \(lamports\)\n/, "the payload's own cap is the one shown");
    } finally { await t.daemon.close(); }
  }
});

test("x3_unread_step_is_said: a step the CLI cannot read prints 'cannot read' and the count, never a bare program line", async () => {
  const odd = new PublicKey(new Uint8Array(32).fill(0x5e));
  const payload = sdk.encodeExecPayload5(vault, [SystemProgram.transfer({ fromPubkey: vault, toPubkey: RECIP, lamports: 5 }),
    { programId: odd, keys: [], data: Buffer.from([1]) }], { declare: new Map([[sdk.NATIVE_MINT.toBase58(), 5n]]) }).payload;
  const t = await setup({ payload, decl: 5n });
  try {
    assert.equal(await runCli(["approve", "--idx", "1"], t.d), 0, t.out.join("\n"));
    const text = t.out.join("\n");
    assert.match(text, new RegExp(`step 2: ⚠ cannot read: program ${odd.toBase58()} \\(0 accounts, 1 bytes\\)`));
    assert.match(text, /⚠ 1 step\(s\) this tool cannot read: read them on the vault page \(the key store refuses an agent's approval of them\)/);
  } finally { await t.daemon.close(); }
});

// ---- audit round 1, section C: C1-04 ----
test("c1_04_low_keys_warning: approve and veto say when the seat is low on one-time keys, and stay quiet otherwise", async () => {
  const low = await setup({ keys: 1, quorumAt: BigInt(NOW - 60) }); // 1 key left of 1: low, and the last
  try {
    for (const cmd of ["approve", "veto"]) {
      low.out.length = 0;
      assert.equal(await runCli([cmd, "--idx", "1"], low.d), 0, low.out.join("\n"));
      assert.match(low.out.join("\n"), /⚠ 1 one-time key\(s\) left on this seat: renew it soon \(a settings change that seats it anew\)\. The last key is kept for that renewal\. The key store asks at the desktop for every signature now\./);
    }
  } finally { await low.daemon.close(); }
  const plenty = await setup();
  try {
    assert.equal(await runCli(["approve", "--idx", "1"], plenty.d), 0);
    assert.doesNotMatch(plenty.out.join("\n"), /one-time key/);
  } finally { await plenty.daemon.close(); }
});

test("c2_01_upgrade_approval_reads_the_buffer: the full spill and hash are shown; a buffer that changed or is missing refuses the approval, a veto goes on", async () => {
  const prog = new PublicKey(new Uint8Array(32).fill(0x92)), lbuf = new PublicKey(new Uint8Array(32).fill(0x93)), spill = new PublicKey(new Uint8Array(32).fill(0x95));
  const code = loaderBuffer(Uint8Array.of(7, 7, 7, 0)), full = sdk.bufferHashes(code.data).full;
  const payload = sdk.vaultUpgradePayload5({ programData: sdk.programDataPda(prog), program: prog, buffer: lbuf, spill, vault, bufferHash: full }).payload;
  const mine = Buffer.from(sdk.bufferHashes(code.data).verify).toString("hex");
  const run = async (extra: [PublicKey, { data: Buffer; owner: PublicKey }][], action = "approve", build: string | null = mine) => {
    const t = await setup({ decl: sdk.UPGRADE_DECLARED_SOL, payload, extra, quorumAt: BigInt(NOW - 10) });
    try { return { code: await runCli([action, "--idx", "1", ...(build === null || action !== "approve" ? [] : ["--build-hash", build])], t.d), text: t.out.join("\n"), asks: t.asks.length }; } finally { await t.daemon.close(); }
  };
  const ok = await run([[lbuf, code]]);
  assert.equal(ok.code, 0, ok.text);
  assert.ok(ok.text.includes(`spill account ${spill.toBase58()}`), ok.text);
  assert.ok(ok.text.includes(Buffer.from(full).toString("hex")), ok.text);
  assert.ok(ok.text.includes(`✓ matches your own build (${mine})`), ok.text);
  // owner 12-21: as the web card, no own-build hash or a wrong one means no approval, and the buffer's hash is not printed first
  for (const [why, build, want] of [["no hash", null, /--build-hash is required/], ["wrong hash", "ab".repeat(32), /does not hold the code your build hashes to/], ["not a hash", "xyz", /not a 64-character hex hash/]] as const) {
    const r = await run([[lbuf, code]], "approve", build);
    assert.equal(r.code, 1, why); assert.match(r.text, want, why); assert.equal(r.asks, 0, why);
    assert.ok(!r.text.includes(mine), `${why}: the buffer's solana-verify hash is not printed before a matching paste`);
  }
  for (const [why, extra, want] of [
    ["changed", [[lbuf, loaderBuffer(Uint8Array.of(7, 7, 8, 0))]], /cannot approve: the upgrade's buffer now hashes to .* \(fail closed\)/],
    ["another authority", [[lbuf, loaderBuffer(Uint8Array.of(7, 7, 7, 0), spill)]], /cannot approve: the upgrade's buffer is not a loader buffer whose authority is the vault/],
    ["missing", [], /cannot approve: the upgrade's buffer could not be read/],
  ] as const) {
    const r = await run([...extra] as [PublicKey, { data: Buffer; owner: PublicKey }][]);
    assert.equal(r.code, 1, why);
    assert.match(r.text, want, why);
    assert.doesNotMatch(r.text, /checks pass/, why);
    assert.equal(r.asks, 0, why);
  }
  const veto = await run([[lbuf, loaderBuffer(Uint8Array.of(7, 7, 8, 0))]], "veto");
  assert.equal(veto.code, 0, veto.text);
  assert.match(veto.text, /now hashes to .*veto continues/);
});

test("c2_03_swap_vote_names_the_output_account: approve and veto say the vault's full output account", async () => {
  const ata = PublicKey.findProgramAddressSync([vault.toBuffer(), sdk.TOKEN_PROGRAM.toBuffer(), OUT.toBuffer()], new PublicKey("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"))[0];
  const t = await setup({ kind: sdk.KIND_INTENT, klass: sdk.CLASS_SWAP, payload: INTENT, decl: null, quorumAt: BigInt(NOW - 60) });
  try {
    for (const cmd of ["approve", "veto"]) {
      t.out.length = 0;
      assert.equal(await runCli([cmd, "--idx", "1"], t.d), 0, t.out.join("\n"));
      assert.ok(t.out.join("\n").includes(`output to token account ${ata.toBase58()} of the vault ${vault.toBase58()}`), t.out.join("\n"));
    }
  } finally { await t.daemon.close(); }
});

test("c2_02_approve_signs_only_what_it_printed: a payload that changes between the printed read and the signing step asks the store nothing", async () => {
  const t = await setup();
  try {
    const read = t.d.conn.getAccountInfo, bad = Uint8Array.from(PAYLOAD);
    bad[bad.length - 1]! ^= 1;
    let n = 0;
    t.d.conn.getAccountInfo = async (k) => (k.equals(BUF) && n++ > 0 ? bufAcct(bad) : read(k));
    assert.equal(await runCli(["approve", "--idx", "1", "--yes"], t.d), 1, t.out.join("\n"));
    assert.ok(n >= 2, "the signing step read the payload again");
    assert.match(t.out.join("\n"), /hash mismatch\)\. Nothing was signed/);
    assert.deepEqual([t.asks.length, t.sent.length, readState(t.dir).pending], [0, 0, null]);
  } finally { await t.daemon.close(); }
});

// V7 r2 (reviewer C, Medium + Low 2): `vault approve` reads a pool pause step in the card's words with "pool" in the
// settings (✗ without it), and reads the pool and trading pocket state at "finalized", as the key store does.
test("V7 r2 reviewer C: approve reads pool governance steps with the pool program; state read at finalized, as the store does", async () => {
  const POOL = new PublicKey(new Uint8Array(32).fill(0x70)), cfgKey = sdk.poolConfigPda(POOL), TP = new PublicKey(new Uint8Array(32).fill(0x71));
  const poolCfg = Buffer.alloc(256); poolCfg[0] = 2; vault.toBuffer().copy(poolCfg, 8);
  const pause = new TransactionInstruction({ programId: POOL, data: Buffer.from([57]), keys: [{ pubkey: cfgKey, isSigner: false, isWritable: true }, { pubkey: vault, isSigner: true, isWritable: false }] });
  const trader = sdk.tpSetTraderIx({ program: TP, owner: vault, id: sdk.pocketId("desk") }, new PublicKey(new Uint8Array(32).fill(0x72)));
  const payload = sdk.encodeExecPayload5(vault, [pause, trader]).payload;
  for (const withPool of [true, false]) {
    const t = await setup({ payload, decl: null, klass: sdk.CLASS_NONE, extra: [[cfgKey, { data: poolCfg, owner: POOL }]] });
    try {
      const reads: [string, string | undefined][] = [], get = t.d.conn.getAccountInfo;
      t.d.conn = { ...t.d.conn, getAccountInfo: async (k, c) => { reads.push([k.toBase58(), c]); return get(k); }, getSlot: async (c) => { reads.push(["slot", c]); return 4242; } };
      t.d.settings = { ...t.d.settings, tradePocket: { program: TP.toBase58() }, ...(withPool ? { pool: { program: POOL.toBase58() } } : {}) };
      await runCli(["approve", "--idx", "1"], t.d);
      const text = t.out.join("\n");
      if (withPool) {
        assert.match(text, new RegExp(`Pause pool deposits: pool program ${POOL.toBase58()}, Config ${cfgKey.toBase58()}`), text);
        assert.ok(reads.some(([k, c]) => k === cfgKey.toBase58() && c === "finalized"), "the pool Config is read at finalized");
      } else assert.match(text, /✗ a pool governance step \(op 57\).*no pool program is set/);
      assert.match(text, /trading pocket steps compared with the pockets as read from .* at finalized slot 4242/);
      assert.ok(reads.filter(([k]) => k !== "slot" && k !== cfgKey.toBase58() && k !== BUF.toBase58() && k !== config.toBase58() && k !== sdk.proposalPda(config, IDX).toBase58()).every(([, c]) => c === "finalized"), JSON.stringify(reads));
    } finally { await t.daemon.close(); }
  }
});

// V7 r4b (reviewer H-F3): approve and execute show a handover step's receiving vault as read from chain now (approvals,
// lock); a receiving vault that is missing is ✗: no approval, nothing sent.
const receiver = (id: number, threshold: number, lock: number) => {
  const cfg = sdk.configPda(new Uint8Array(32).fill(id)), c = new Uint8Array(sdk.CONFIG5_SPACE), cv = new DataView(c.buffer);
  c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = threshold; c[sdk.C5.MEMBER_MASK] = 0b111; c[sdk.C5.MEMBER_COUNT] = 3; c[sdk.C5.HUMAN_FLOOR] = 1;
  c.set(new Uint8Array(32).fill(id), sdk.C5.MULTISIG_ID); c.set(sdk.vaultPda(cfg).toBytes(), sdk.C5.VAULT); cv.setUint32(sdk.C5.TIME_LOCK, lock, true);
  for (let s = 0; s < 3; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(new Uint8Array(32).fill(0x50 + s), sdk.C5.LEAVES + 32 * s); }
  cv.setBigUint64(sdk.C5.NEXT_EXEC, 1n, true); c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
  return [cfg, { data: Buffer.from(c), owner: sdk.PROGRAM_ID }] as [PublicKey, { data: Buffer; owner: PublicKey }];
};
test("H-F3 (V7 r4b): approve reads the receiving vault's policy from chain; missing: refused", async () => {
  const [rc, acct] = receiver(0x7a, 2, 86_400);
  const hand = sdk.encodeExecPayload5(vault, [sdk.setGovernanceIx({ vault, newConfig: rc })]).payload;
  for (const [extra, rcWant, want] of [
    [[[rc, acct]], 0, /The receiving vault, read from chain just now: 2 of its 3 people must approve; time lock 1 day/],
    [[[rc, receiver(0x7a, 3, 0)[1]]], 0, /The receiving vault, read from chain just now: 3 of its 3 people must approve; time lock none/],
    [[], 1, /do not exist on chain.*no approval on what this tool can show/],
  ] as const) {
    const t = await setup({ payload: hand, decl: null, klass: sdk.CLASS_NONE, extra: extra as never });
    try {
      assert.equal(await runCli(["approve", "--idx", "1"], t.d), rcWant, t.out.join("\n"));
      assert.match(t.out.join("\n"), want);
      assert.equal(t.sent.length, 0);
    } finally { await t.daemon.close(); }
  }
});

// owner 12-20/21: the vault owner's switch for the agent's full seat. agent-seat talks to ui.sock (next to the settings'
// agent.sock); turning it on asks at the desktop, and a "no" there leaves it off.
test("agent-seat: --set full asks at the desktop and turns the full seat on; no there keeps it off; off takes it back", async () => {
  const t = await setup();
  try {
    const full = () => existsSync(join(t.dir, "agent-full-seat"));
    assert.equal(await runCli(["agent-seat", "--set", "full"], t.d), 1, "no terminal: refused before the key store is asked");
    assert.equal(t.asks.length, 0);
    t.d.tty = true;
    t.setAnswer(false);
    assert.equal(await runCli(["agent-seat", "--set", "full"], t.d), 1, t.out.join("\n"));
    assert.equal(full(), false);
    assert.ok(t.asks.some((a) => /^A program on this computer asks \(it may be your agent.*FULL seat/.test(a)));
    t.setAnswer(true);
    assert.equal(await runCli(["agent-seat", "--set", "full"], t.d), 0, t.out.join("\n"));
    assert.equal(full(), true);
    assert.equal(await runCli(["agent-seat", "--set", "off"], t.d), 0);
    assert.equal(full(), false);
    assert.equal(await runCli(["agent-seat", "--set", "off", "--settings"], t.d), 1, "--settings only with full");
    assert.equal(await runCli(["agent-seat", "--set", "status"], t.d), 0);
  } finally { await t.daemon.close(); }
});
