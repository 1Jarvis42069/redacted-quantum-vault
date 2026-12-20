// The CLI gaps closed after D-T3 (OPEN.md): legacy or v1 by size, keygen / whoami, positions / collect, swap quotes
// and swap execution with a fresh route, private spends (fills). A fake chain, a fake Keychain, a fake Jupiter, fake
// site LP code and a fake Rings: no network, no real key.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { ComputeBudgetProgram, Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction } from "@solana/web3.js";
import * as sdk from "../src/index.ts";
import { legacySize, runCli, type AgentSettings, type CliDeps, type LpPosition, type SiteLp } from "../src/cli.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const agentKp = Keypair.fromSeed(new Uint8Array(32).fill(7)), agent = agentKp.publicKey;
const config = sdk.configPda(new Uint8Array(32).fill(8)), vault = sdk.vaultPda(config);
const MINT = pk(0x61), HELIUS = "https://mainnet.helius-rpc.com/?api-key=test", NOW = 1_000_000;
type Acc = { data: Buffer; owner: PublicKey; lamports: number };

function chain(o: { listed?: boolean; head?: bigint; last?: bigint } = {}) {
  const c = new Uint8Array(sdk.CONFIG5_SPACE), dv = new DataView(c.buffer);
  c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 1; c[sdk.C5.MEMBER_MASK] = 0b11; c[sdk.C5.MEMBER_COUNT] = 2; c[sdk.C5.HUMAN_FLOOR] = 1; c[sdk.C5.FLAGS] = sdk.FLAG_OPEN_MODE;
  c.set(vault.toBytes(), sdk.C5.VAULT);
  for (let s = 0; s < 2; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(new Uint8Array(32).fill(0x50 + s), sdk.C5.LEAVES + 32 * s); }
  if (o.listed !== false) { c[sdk.C5.PROPOSER_COUNT] = 1; c.set(agent.toBytes(), sdk.C5.PROPOSERS); c[sdk.C5.PROPOSER_LIMIT] = 2; }
  dv.setBigUint64(sdk.C5.LAST_NONCE, o.last ?? 0n, true); dv.setBigUint64(sdk.C5.NEXT_EXEC, o.head ?? 1n, true);
  c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
  const mint = Buffer.alloc(82); mint[44] = 6; mint[45] = 1; // initialized
  return new Map<string, Acc>([[config.toBase58(), { data: Buffer.from(c), owner: sdk.PROGRAM_ID, lamports: 1 }],
    [MINT.toBase58(), { data: mint, owner: sdk.TOKEN_PROGRAM, lamports: 1 }]]);
}
const govPtr = (cfg: PublicKey) => { const g = new Uint8Array(sdk.GOV_SPACE); g[0] = sdk.TYPE_GOV; g[1] = 250; g.set(cfg.toBytes(), 4); g.set(sdk.vaultPda(cfg).toBytes(), 36); return Buffer.from(g); };
/** Proposal #1 at the head, approved and past its lock, with this payload in its buffer. */
function withProposal(accounts: Map<string, Acc>, kind: number, payload: Uint8Array, committed?: Uint8Array) {
  const p = new Uint8Array(sdk.PROPOSAL_SPACE), pv = new DataView(p.buffer), buffer = sdk.bufferPda(config, 1n);
  p[sdk.P5.TYPE] = sdk.TYPE_PROPOSAL; p[sdk.P5.VERSION] = 5; p[sdk.P5.KIND] = kind; p[sdk.P5.STATUS] = sdk.STATUS_ACTIVE; p[sdk.P5.COUNT] = 1; p[sdk.P5.BITMAP] = 1;
  pv.setBigUint64(sdk.P5.NONCE, 1n, true); pv.setBigInt64(sdk.P5.VALID_UNTIL, 2_000_000_000n, true); pv.setBigInt64(sdk.P5.THRESHOLD_AT, 1n, true);
  p.set(config.toBytes(), sdk.P5.CONFIG); p.set(agent.toBytes(), sdk.P5.PROPOSER); p.set(buffer.toBytes(), sdk.P5.BUFFER);
  p.set(createHash("sha256").update(committed ?? payload).digest(), sdk.P5.PAYLOAD_HASH); // as on chain: the hash of what was approved
  const b = new Uint8Array(sdk.BUFFER_HEADER + payload.length); new DataView(b.buffer).setUint32(4, payload.length, true); b.set(payload, sdk.BUFFER_HEADER);
  accounts.set(sdk.proposalPda(config, 1n).toBase58(), { data: Buffer.from(p), owner: sdk.PROGRAM_ID, lamports: 1 });
  accounts.set(buffer.toBase58(), { data: Buffer.from(b), owner: sdk.PROGRAM_ID, lamports: 1 });
  // Round 5 (reviewer S3-F1): this vault is the governance vault, so its governance-only steps (an Upgrade) may execute
  if (!accounts.has(sdk.GOV_POINTER.toBase58())) accounts.set(sdk.GOV_POINTER.toBase58(), { data: govPtr(config), owner: sdk.PROGRAM_ID, lamports: 1 });
  return accounts;
}

function deps(accounts: Map<string, Acc>, settings: AgentSettings, extra: Partial<CliDeps> = {}) {
  const out: string[] = [], legacy: TransactionInstruction[][] = [], v1: TransactionInstruction[][] = [];
  let keyAsked = 0;
  const d: CliDeps = {
    conn: { getAccountInfo: async (k: PublicKey) => accounts.get(k.toBase58()) ?? null, getMinimumBalanceForRentExemption: async (n: number) => (128 + n) * 6960, getBalance: async () => 10_000_000_000 },
    settings, out: (l: string) => out.push(l), now: () => NOW,
    key: async () => { keyAsked++; return { publicKey: agent, send: async (txs) => { legacy.push(...txs); return txs.map(() => "legacy-sig"); }, sendV1: async (ixs) => { v1.push(ixs); return "v1-sig"; } }; },
    ...extra,
  };
  return { d, out, legacy, v1, text: () => out.join("\n"), keyAsked: () => keyAsked };
}
const base: AgentSettings = { role: "propose-execute", config: config.toBase58(), proposer: agent.toBase58(), cluster: "mainnet", rpc: HELIUS, keychainAccount: "AGENT" };

// ---- 1. legacy or v1 ----
test("legacySize is the web3.js legacy serialization, with the compute limit and price sendLegacy sets", () => {
  const ixs = [SystemProgram.transfer({ fromPubkey: agent, toPubkey: pk(9), lamports: 5 })];
  const tx = new Transaction({ feePayer: agent, recentBlockhash: PublicKey.default.toBase58() }).add(ComputeBudgetProgram.setComputeUnitLimit({ units: 1_200_000 }), ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 8_334 }), ...ixs);
  assert.equal(legacySize(agent, ixs), tx.serialize({ requireAllSignatures: false, verifySignatures: false }).length);
});

test("a small payment goes out legacy", async () => {
  const t = deps(chain(), base);
  assert.equal(await runCli(["send", "--to", `${pk(9).toBase58()}:0.5`, "--yes"], t.d), 0);
  assert.equal(t.legacy.length, 1); assert.equal(t.v1.length, 0);
});

test("a 56-key execute goes out v1", async () => {
  const keys = Array.from({ length: 55 }, (_, i) => ({ pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: i % 2 === 0 }));
  const { payload } = sdk.encodeExecPayload5(vault, [new TransactionInstruction({ programId: pk(0x33), keys, data: Buffer.from([1, 2, 3]) })]);
  assert.equal(sdk.decodeExecPayload5(payload).keys.length, 56);
  const dry = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, payload), base);
  assert.equal(await runCli(["execute"], dry.d), 0, dry.text());
  assert.match(dry.text(), /v1 \d+ B/);
  const t = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, payload), base);
  assert.equal(await runCli(["execute", "--yes"], t.d), 0, t.text());
  assert.equal(t.legacy.length, 0); assert.equal(t.v1.length, 1);
  assert.equal(t.v1[0]![0]!.data[0], sdk.IX5.EXECUTE_EXEC5);
});

// ---- 2. keygen and whoami ----
function fakeKeychain(items = new Map<string, string>()) { return { items, get: (a: string) => items.get(a) ?? null, add: (a: string, s: string) => { items.set(a, s); } }; }

test("keygen stores a key once and prints only the public key and the settings line", async () => {
  const kc = fakeKeychain(), t = deps(chain(), base, { keychain: kc });
  assert.equal(await runCli(["keygen"], t.d), 0, t.text());
  const secret = kc.items.get("AGENT")!, pub = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(secret))).publicKey.toBase58();
  assert.match(t.text(), new RegExp(`"proposer": "${pub}"`));
  assert.ok(!t.text().includes(secret.slice(1, 20)));
  const again = deps(chain(), base, { keychain: kc });
  assert.equal(await runCli(["keygen"], again.d), 1);
  assert.match(again.text(), /already holds a key under AGENT; not replacing it/);
  assert.equal(kc.items.get("AGENT"), secret);
});

test("whoami: settings, Keychain key = proposer, listed; a mismatch or an unlisted agent fails", async () => {
  const good = fakeKeychain(new Map([["AGENT", JSON.stringify(Array.from(agentKp.secretKey))]]));
  const t = deps(chain(), { ...base, keyd: { socket: "/tmp/agent.sock", seat: 1 } }, { keychain: good });
  assert.equal(await runCli(["whoami"], t.d), 0, t.text());
  assert.match(t.text(), /role propose-execute/); assert.match(t.text(), /cluster mainnet/); assert.match(t.text(), /keyd \/tmp\/agent.sock, seat 1/);
  assert.match(t.text(), /✓ the Keychain key .* is the settings' proposer/); assert.match(t.text(), /✓ on the vault's proposer list/);
  assert.equal(t.keyAsked(), 0);
  const other = fakeKeychain(new Map([["AGENT", JSON.stringify(Array.from(Keypair.generate().secretKey))]]));
  const bad = deps(chain({ listed: false }), base, { keychain: other });
  assert.equal(await runCli(["whoami"], bad.d), 1);
  assert.match(bad.text(), /✗ the Keychain key is .*, but the settings name/); assert.match(bad.text(), /✗ .* is not on this vault's proposer list/);
});

// ---- 3. positions and collect ----
function fakeSite(o: { lines?: Record<number, string>; plain?: boolean; rough?: boolean } = {}) {
  const pos: LpPosition[] = [{ id: "POS1", dex: "orca", pool: pk(0x41).toBase58(), mintA: MINT.toBase58(), mintB: sdk.NATIVE_MINT.toBase58(), feeA: 12n, feeB: 0n, inRange: true },
    { id: "POS2", dex: "orca", pool: pk(0x42).toBase58(), mintA: MINT.toBase58(), mintB: sdk.NATIVE_MINT.toBase58(), feeA: 0n, feeB: 0n, inRange: false }];
  const asked: string[] = [];
  const s: SiteLp = {
    readPositions: async () => ({ positions: pos, errors: [] }),
    collectIxs: async (v, p) => { asked.push(p.id); return [new TransactionInstruction({ programId: pk(0x44), data: Buffer.from([9]), keys: [{ pubkey: v, isSigner: true, isWritable: true }, { pubkey: new PublicKey(p.pool), isSigner: false, isWritable: true }] })]; },
    lpLines: async () => o.lines ?? { 0: "✓ collects the fees" },
    simulateGain: async () => ({ ok: true, delta: new Map([[MINT.toBase58(), 12n]]) }),
    spendLimits: async (v) => o.plain ? new Map([[v.toBase58(), 5_000n]]) : Object.assign(new Map([[v.toBase58(), 5_000n]]), {
      declare: new Map([[sdk.NATIVE_MINT.toBase58(), 5_000n], ...(o.rough ? [[MINT.toBase58(), (1n << 64n) - 1n] as const] : [])]),
      ...(o.rough ? { rough: true as const } : {}),
    }),
  };
  return { site: async () => s, asked };
}

test("positions lists the vault's LP positions", async () => {
  const t = deps(chain(), { ...base, role: "execute" }, { site: fakeSite().site });
  assert.equal(await runCli(["positions"], t.d), 0);
  assert.match(t.text(), /POS1 {2}orca .* fees 12 \/ 0 .* in range/); assert.match(t.text(), /POS2 .* out of range/);
});

test("collect: one proposal for the positions with fees waiting, spend limits in the payload; the approver check gates it", async () => {
  const f = fakeSite(), t = deps(chain(), base, { site: f.site });
  assert.equal(await runCli(["collect", "--yes"], t.d), 0, t.text());
  assert.deepEqual(f.asked, ["POS1"]);
  assert.match(t.text(), /collect fees of orca position POS1/); assert.match(t.text(), /vault receives 12 of/);
  const sent = t.legacy.length ? t.legacy[0]! : t.v1[0]!;
  assert.equal(sent[0]!.data[0], sdk.IX5.PROPOSE5);
  const bad = deps(chain(), base, { site: fakeSite({ lines: { 0: "✗ pays someone else" } }).site });
  assert.equal(await runCli(["collect", "--yes"], bad.d), 1);
  assert.match(bad.text(), /approver check does not pass every step/); assert.equal(bad.keyAsked(), 0);
  const ex = deps(chain(), { ...base, role: "execute" }, { site: fakeSite().site });
  assert.equal(await runCli(["collect"], ex.d), 1); assert.match(ex.text(), /may not propose/);
});

test("owner 11-22 item C8: collect declares the outflow its spend limits add up to; limits without it are refused (P5)", async () => {
  const t = deps(chain(), base, { site: fakeSite().site });
  assert.equal(await runCli(["collect", "--yes"], t.d), 0, t.text());
  // the payload put back together from the Propose5 / Append5 bytes (as apps/web/lib/v5-propose payloadOf5)
  const [first, ...rest] = [...t.legacy, ...t.v1].map((tx) => new Uint8Array(tx.find((ix) => ix.programId.equals(sdk.PROGRAM_ID))!.data));
  const payload = new Uint8Array(new DataView(first!.buffer, first!.byteOffset).getUint32(18, true)); payload.set(first!.subarray(23), 0);
  for (const x of rest) payload.set(x.subarray(6), new DataView(x.buffer, x.byteOffset).getUint32(2, true));
  assert.equal(sdk.decodeExecPayload5(payload).declaration.get(sdk.NATIVE_MINT.toBase58()), 5_000n);
  const rough = deps(chain(), base, { site: fakeSite({ rough: true }).site });
  assert.equal(await runCli(["collect"], rough.d), 0, rough.text());
  assert.match(rough.text(), /5,000 of SOL \(lamports\) any amount \(rough bound, far above what it moves\)/);
  assert.match(rough.text(), /any amount \(rough bound, far above what it moves\) of /);
  assert.doesNotMatch(rough.text(), /18446744073709551615|18,446,744,073/);
  const plain = deps(chain(), base, { site: fakeSite({ plain: true }).site });
  assert.equal(await runCli(["collect", "--yes"], plain.d), 1); assert.match(plain.text(), /declaration cannot be written/); assert.equal(plain.keyAsked(), 0);
});

// ---- 4. swap quote and swap execution ----
function fakeJup(o: { out?: bigint; routeData?: number; inAmount?: string } = {}) {
  const calls: string[] = [];
  const jup = async (path: string, init?: { body: string }) => {
    calls.push(path);
    if (path.startsWith("/swap/v1/quote")) { const q = new URLSearchParams(path.split("?")[1]); return { inAmount: o.inAmount ?? q.get("amount"), outAmount: String(o.out ?? 1_000_000n), routePlan: [] }; }
    const auth = JSON.parse(init!.body).userPublicKey as string;
    return { swapInstruction: { programId: sdk.JUPITER.toBase58(), data: Buffer.alloc(o.routeData ?? 40, 7).toString("base64"),
      accounts: [{ pubkey: auth, isSigner: true, isWritable: false }, { pubkey: pk(0x71).toBase58(), isSigner: false, isWritable: true }] } };
  };
  return { jup, calls };
}

test("swap without --min-out shows the quote and suggests one; --yes without it is refused before any quote or key", async () => {
  const j = fakeJup(), t = deps(chain(), base, { jup: j.jup });
  assert.equal(await runCli(["swap", "--sell", sdk.NATIVE_MINT.toBase58(), "--buy", MINT.toBase58(), "--amount", "0.1"], t.d), 0, t.text());
  assert.match(t.text(), /Jupiter quotes 1000000 raw units now; suggested --min-out 990000/);
  assert.match(t.text(), /at least 990000 raw units/);
  const y = fakeJup(), ty = deps(chain(), base, { jup: y.jup });
  assert.equal(await runCli(["swap", "--sell", sdk.NATIVE_MINT.toBase58(), "--buy", MINT.toBase58(), "--amount", "0.1", "--yes"], ty.d), 1);
  assert.match(ty.text(), /--yes needs --min-out given/); assert.equal(y.calls.length, 0); assert.equal(ty.keyAsked(), 0);
  const g = deps(chain(), base, { jup: fakeJup().jup });
  assert.equal(await runCli(["swap", "--sell", sdk.NATIVE_MINT.toBase58(), "--buy", MINT.toBase58(), "--amount", "0.1", "--min-out", "980000", "--yes"], g.d), 0, g.text());
  assert.equal(g.keyAsked(), 1);
});

const intent = (minOut: bigint) => sdk.encodeIntentV2({ flags: sdk.IN_NATIVE, inMint: sdk.NATIVE_MINT, outMint: MINT, inTokenProgram: sdk.TOKEN_PROGRAM, outTokenProgram: sdk.TOKEN_PROGRAM,
  amountIn: 100_000_000n, minOut, routers: [sdk.JUPITER] });

test("execute of a swap intent: a fresh route, the escrows opened, ExecuteIntent5 with the route inside", async () => {
  const j = fakeJup(), t = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_INTENT, intent(900_000n)), base, { jup: j.jup });
  assert.equal(await runCli(["execute", "--yes"], t.d), 0, t.text());
  assert.deepEqual(j.calls.map((c) => c.split("?")[0]), ["/swap/v1/quote", "/swap/v1/swap-instructions"]);
  const tx = [...t.legacy, ...t.v1][0]!, ix = tx.at(-1)!, auth = sdk.swapAuthorityPda(config, 1n);
  assert.equal(tx.length, 3 + 1); // escrow in, escrow out, the vault's output account; then the execute
  assert.ok(tx.slice(0, 3).every((x) => x.programId.equals(sdk.ASSOCIATED_TOKEN_PROGRAM) && x.keys[0]!.pubkey.equals(agent)));
  assert.equal(ix.data[0], sdk.IX5.EXECUTE_INTENT5);
  assert.equal(new DataView(ix.data.buffer, ix.data.byteOffset).getBigUint64(9, true), 900_000n); // exec min out = the approved minimum
  assert.ok(ix.keys.some((k) => k.pubkey.equals(sdk.JUPITER)) && ix.keys[5]!.pubkey.equals(auth));
  assert.ok(Buffer.from(ix.data).includes(Buffer.alloc(40, 7)));
});

test("execute of a swap intent: a route paying less than approved, devnet, and an oversized transaction are refused", async () => {
  const low = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_INTENT, intent(2_000_000n)), base, { jup: fakeJup().jup });
  assert.equal(await runCli(["execute", "--yes"], low.d), 1);
  assert.match(low.text(), /pays 1000000 raw units, less than the approved 2000000/); assert.equal(low.keyAsked(), 0);
  const dev = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_INTENT, intent(1n)), { ...base, cluster: "devnet" }, { jup: fakeJup().jup });
  assert.equal(await runCli(["execute"], dev.d), 1); assert.match(dev.text(), /mainnet only/);
  const big = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_INTENT, intent(1n)), base, { jup: fakeJup({ routeData: 4_000 }).jup });
  assert.equal(await runCli(["execute", "--yes"], big.d), 1);
  assert.match(big.text(), /bytes; at most 4096 fit \(v1\)/); assert.equal(big.keyAsked(), 0);
});

// ---- 5. private spends ----
function privatePayload() {
  const data = Buffer.alloc(260, 3), ix = new TransactionInstruction({ programId: pk(0x5a), data, keys: [{ pubkey: vault, isSigner: true, isWritable: true }] });
  return sdk.encodeExecPayload5(vault, [ix], { fills: [{ ix: 0, offset: 20, length: 192 }, { ix: 0, offset: 220, length: 8 }], annex: Uint8Array.from([1, 9, 9, 9]) }).payload;
}
const ringsSettings: AgentSettings = { ...base, rings: { keychainAccount: "PRIV" } };

test("execute of a private spend: a dry run sizes with zeros and sends nothing; --yes is refused and never asks for a proof", async () => {
  let opened = 0;
  const rings = async (_v: PublicKey) => { opened++; return { fill: async () => new Uint8Array(200) }; };
  const dry = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, privatePayload()), ringsSettings, { rings });
  assert.equal(await runCli(["execute"], dry.d), 0, dry.text());
  assert.equal(opened, 0); assert.match(dry.text(), /private spend/); assert.equal(dry.keyAsked(), 0);
  const t = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, privatePayload()), ringsSettings, { rings });
  assert.equal(await runCli(["execute", "--yes"], t.d), 1);
  assert.match(t.text(), /Private SOL uses the pool at \/pool/);
  assert.equal(opened, 0); assert.equal(t.keyAsked(), 0); assert.equal(t.legacy.length + t.v1.length, 0);
});

test("execute of a private spend is refused before any key is read, with or without old rings settings", async () => {
  const none = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, privatePayload()), base);
  assert.equal(await runCli(["execute", "--yes"], none.d), 1);
  assert.match(none.text(), /Private SOL uses the pool at \/pool/); assert.equal(none.keyAsked(), 0);
  const notHelius = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, privatePayload()), { ...ringsSettings, rpc: "https://api.mainnet-beta.solana.com" });
  assert.equal(await runCli(["execute", "--yes"], notHelius.d), 1);
  assert.match(notHelius.text(), /Private SOL uses the pool at \/pool/); assert.equal(notHelius.keyAsked(), 0);
});

// ---- owner 11-22 items C5, C6: the CLI's propose runs the checks before propose (src/precheck.ts) ----
test("owner 11-22 item C6: a payment to a token program's multisig account is refused before it is sent", async () => {
  const ms = pk(0x77), a = chain(); a.set(ms.toBase58(), { data: Buffer.alloc(sdk.TOKEN_MULTISIG_LEN), owner: sdk.TOKEN_PROGRAM, lamports: 1 });
  const t = deps(a, base);
  assert.equal(await runCli(["send", "--to", `${ms.toBase58()}:0.5`, "--yes"], t.d), 1);
  assert.match(t.text(), /multisig account/); assert.equal(t.legacy.length + t.v1.length, 0);
  const ok = deps(chain(), base);
  assert.equal(await runCli(["send", "--to", `${ms.toBase58()}:0.5`, "--yes"], ok.d), 0, ok.text());
});

// ---- audit round 1, section C: C1-01b, X-2 ----
test("c1_01b_execute_says_what_runs: the outflow cap and every step before sending; a step it cannot read is said", async () => {
  const dest = pk(0x41), odd = pk(0x5e);
  const { payload } = sdk.encodeExecPayload5(vault, [SystemProgram.transfer({ fromPubkey: vault, toPubkey: dest, lamports: 5 }),
    new TransactionInstruction({ programId: odd, keys: [], data: Buffer.from([1]) })], { declare: new Map([[sdk.NATIVE_MINT.toBase58(), 5n]]) });
  for (const yes of [false, true]) {
    const t = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, payload), base);
    assert.equal(await runCli(yes ? ["execute", "--yes"] : ["execute"], t.d), 0, t.text());
    const said = t.out.findIndex((l) => l.includes(`step 1: System Transfer 5 lamports of SOL to ${dest.toBase58()}`)), sent = t.out.findIndex((l) => l.startsWith("✓"));
    assert.ok(said >= 0, t.text()); assert.ok(!yes || sent > said, "said before it is sent");
    assert.match(t.text(), /declared outflow 5 of SOL \(lamports\)/);
    assert.match(t.text(), new RegExp(`step 2: ⚠ cannot read: program ${odd.toBase58()}`));
    assert.match(t.text(), /⚠ 1 step\(s\) this tool cannot read/);
  }
  const none = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, sdk.encodeExecPayload5(vault, [new TransactionInstruction({ programId: odd, keys: [], data: Buffer.from([1]) })]).payload), base);
  assert.equal(await runCli(["execute"], none.d), 0); assert.match(none.text(), /declares no outflow: nothing may leave the vault/);
});

test("c1_01b_execute_refuses_bytes_that_were_not_approved: a payload whose hash is not the proposal's is not described and not sent", async () => {
  const a = sdk.encodeExecPayload5(vault, [SystemProgram.transfer({ fromPubkey: vault, toPubkey: pk(0x41), lamports: 5 })], { declare: new Map([[sdk.NATIVE_MINT.toBase58(), 5n]]) }).payload;
  const b = sdk.encodeExecPayload5(vault, [SystemProgram.transfer({ fromPubkey: vault, toPubkey: pk(0x42), lamports: 5 })], { declare: new Map([[sdk.NATIVE_MINT.toBase58(), 5n]]) }).payload;
  for (const kind of [sdk.KIND_EXEC, sdk.KIND_INTENT]) {
    const t = deps(withProposal(chain({ head: 1n, last: 1n }), kind, b, a), base);
    assert.equal(await runCli(["execute", "--yes"], t.d), 1);
    assert.match(t.text(), /the payload read is not the one approved \(hash mismatch\): nothing sent/);
    assert.equal(t.keyAsked(), 0); assert.equal(t.legacy.length + t.v1.length, 0);
  }
});

test("x2_hatch_out_execute: the new authority's signature is on the execute; another key is told who must run it", async () => {
  const pd = sdk.programDataPda(pk(0x21));
  const mine = sdk.hatchOutPayload5({ programData: pd, vault, target: agent }).payload;
  const t = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, mine), base);
  assert.equal(await runCli(["execute", "--yes"], t.d), 0, t.text());
  const ix = [...t.legacy, ...t.v1].flat().find((i) => i.programId.equals(sdk.PROGRAM_ID))!;
  assert.deepEqual(ix.keys.filter((k) => k.isSigner).map((k) => k.pubkey.toBase58()), [agent.toBase58()], "exactly the new authority signs, besides the fee payer it also is");
  assert.match(t.text(), /SetAuthorityChecked \(tag 7 hatch\)/);
  assert.match(t.text(), /this agent's key becomes that program's upgrade authority and signs this execute/);
  const other = pk(0x22), theirs = sdk.hatchOutPayload5({ programData: pd, vault, target: other }).payload;
  for (const yes of [false, true]) {
    const u = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, theirs), base);
    assert.equal(await runCli(yes ? ["execute", "--yes"] : ["execute"], u.d), 1);
    assert.match(u.text(), new RegExp(`the new authority ${other.toBase58()} signs this execute: run it with that key`));
    assert.equal(u.legacy.length + u.v1.length, 0);
  }
  // a payment is unchanged: no signer but the fee payer
  const pay = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, sdk.encodeExecPayload5(vault, [SystemProgram.transfer({ fromPubkey: vault, toPubkey: pk(0x41), lamports: 5 })], { declare: new Map([[sdk.NATIVE_MINT.toBase58(), 5n]]) }).payload), base);
  assert.equal(await runCli(["execute", "--yes"], pay.d), 0, pay.text());
  assert.equal([...pay.legacy, ...pay.v1].flat().find((i) => i.programId.equals(sdk.PROGRAM_ID))!.keys.filter((k) => k.isSigner).length, 0);
});

test("c2_01_execute_upgrade_reads_the_buffer: the full spill and hash are said; a buffer that changed is refused before any key or send", async () => {
  const prog = pk(0x23), lbuf = pk(0x24), spill = pk(0x25), code = Uint8Array.of(9, 9, 0);
  const acct = (bytes: Uint8Array) => { const d = Buffer.alloc(sdk.LOADER_BUFFER_META + bytes.length); d.writeUInt32LE(1, 0); d[4] = 1; d.set(vault.toBytes(), 5); d.set(bytes, sdk.LOADER_BUFFER_META); return { data: d, owner: sdk.LOADER_UPGRADEABLE, lamports: 1 }; };
  const full = sdk.bufferHashes(acct(code).data).full;
  const payload = sdk.vaultUpgradePayload5({ programData: sdk.programDataPda(prog), program: prog, buffer: lbuf, spill, vault, bufferHash: full }).payload;
  const ok = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, payload).set(lbuf.toBase58(), acct(code)), base);
  assert.equal(await runCli(["execute"], ok.d), 0, ok.text());
  assert.ok(ok.text().includes(`spill account ${spill.toBase58()}`) && ok.text().includes(Buffer.from(full).toString("hex")), ok.text());
  assert.match(ok.text(), /holds exactly the committed bytes now/);
  const bad = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, payload).set(lbuf.toBase58(), acct(Uint8Array.of(9, 8, 0))), base);
  assert.equal(await runCli(["execute", "--yes"], bad.d), 1);
  assert.match(bad.text(), /the upgrade's buffer now hashes to .*: nothing sent/);
  assert.equal(bad.keyAsked(), 0); assert.equal(bad.legacy.length + bad.v1.length, 0);
});

const MAINNET_RENT: sdk.Rent = { lamportsPerByteYear: 2_575n, exemptionThreshold: 1.0 };
test("S-0433-1 execute of an upgrade that grows past 10,240 bytes: says so, sends only the ExtendProgram first, then executes on the next run", async () => {
  const prog = pk(0x23), lbuf = pk(0x24), spill = pk(0x25), code = new Uint8Array(30_000).fill(7);
  const acct = (bytes: Uint8Array) => { const d = Buffer.alloc(sdk.LOADER_BUFFER_META + bytes.length); d.writeUInt32LE(1, 0); d[4] = 1; d.set(vault.toBytes(), 5); d.set(bytes, sdk.LOADER_BUFFER_META); return { data: d, owner: sdk.LOADER_UPGRADEABLE, lamports: Number(sdk.rentExempt(d.length, MAINNET_RENT)) }; };
  const pdAcct = (codeSpace: number) => { const d = Buffer.alloc(sdk.LOADER_PROGRAMDATA_META + codeSpace); d.writeUInt32LE(3, 0); d[12] = 1; d.set(vault.toBytes(), 13); return { data: d, owner: sdk.LOADER_UPGRADEABLE, lamports: Number(sdk.rentExempt(d.length, MAINNET_RENT)) }; };
  const feature = { data: Buffer.from([1, 0, 0x14, 0xa2, 0x1c, 0, 0, 0, 0]), owner: sdk.FEATURE_PROGRAM, lamports: 1 };
  const rentSysvar = Buffer.alloc(17); rentSysvar.writeBigUInt64LE(2_575n, 0); rentSysvar.writeDoubleLE(1.0, 8); rentSysvar[16] = 50; // mainnet's Rent
  const payload = sdk.vaultUpgradePayload5({ programData: sdk.programDataPda(prog), program: prog, buffer: lbuf, spill, vault, bufferHash: sdk.bufferHashes(acct(code).data).full }).payload;
  const noRent = (space: number) => withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, payload).set(lbuf.toBase58(), acct(code)).set(sdk.programDataPda(prog).toBase58(), pdAcct(space)).set(sdk.SIMD_0433_FEATURE.toBase58(), feature);
  const at = (space: number) => noRent(space).set(sdk.SYSVAR_RENT.toBase58(), { data: rentSysvar, owner: pk(0x26), lamports: 1 });
  const dry = deps(at(10_000), base);
  assert.equal(await runCli(["execute"], dry.d), 0, dry.text());
  assert.match(dry.text(), /grows the program's code space by 20,000 bytes \(10,000 → 30,000\); first a top-level ExtendProgram of 20,000 bytes must land in an earlier block/);
  assert.match(dry.text(), /first: ExtendProgram of 20,000 bytes on .*sent by this agent/);
  assert.equal(dry.legacy.length + dry.v1.length, 0);
  const go = deps(at(10_000), base);
  assert.equal(await runCli(["execute", "--yes"], go.d), 0, go.text());
  const sent = [...go.legacy, ...go.v1].flat();
  assert.ok(sent.some((ix) => ix.programId.equals(sdk.LOADER_UPGRADEABLE) && ix.data[0] === 6), "the ExtendProgram went out");
  assert.ok(!sent.some((ix) => ix.programId.equals(sdk.PROGRAM_ID)), "the execute did not: it waits for a later block");
  assert.match(go.text(), /Run execute again \(a later block\)/);
  const after = deps(at(30_000), base); // the extend landed
  assert.equal(await runCli(["execute", "--yes"], after.d), 0, after.text());
  const s2 = [...after.legacy, ...after.v1].flat();
  assert.ok(s2.some((ix) => ix.programId.equals(sdk.PROGRAM_ID)) && !s2.some((ix) => ix.programId.equals(sdk.LOADER_UPGRADEABLE)), "now the execute alone");
  assert.match(after.text(), /keeps the program's code space at 30,000 bytes; the spill account gets about/);
  // F-2: the shrink refund is worked out from the cluster's rent (here mainnet's 2,575 x 1.0), not 6,960/byte
  const shrink = deps(at(50_000), base), pdL = sdk.rentExempt(sdk.LOADER_PROGRAMDATA_META + 50_000, MAINNET_RENT);
  assert.equal(await runCli(["execute"], shrink.d), 0, shrink.text());
  const want = sdk.rentExempt(sdk.LOADER_BUFFER_META + 30_000, MAINNET_RENT) + pdL - sdk.rentExempt(sdk.LOADER_PROGRAMDATA_META + 30_000, MAINNET_RENT);
  assert.ok(shrink.text().includes(`shrinks the program's code space by 20,000 bytes`) && shrink.text().includes(`${(Number(want) / 1e9).toFixed(6)} SOL`), `spill amount ${want} in: ${shrink.text()}`);
  const blind = deps(noRent(30_000), base);
  await runCli(["execute"], blind.d);
  assert.match(blind.text(), /the Rent sysvar could not be read: its size and the spill's SOL are not shown/);
  // within the CPI limit: no extend, the growth's rent from the buffer
  const small = deps(at(25_000), base);
  assert.equal(await runCli(["execute"], small.d), 0, small.text());
  assert.match(small.text(), /grows the program's code space by 5,000 bytes .*the growth's rent, .* SOL, comes out of the buffer's SOL/);
  assert.doesNotMatch(small.text(), /ExtendProgram/);
});

// audit round 2, C2-03: the ATA program's own derivation, written out here (not the SDK's helper)
const ATA_OF = (owner: PublicKey, mint: PublicKey, program: PublicKey) => PublicKey.findProgramAddressSync([owner.toBuffer(), program.toBuffer(), mint.toBuffer()], new PublicKey("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"))[0];

test("c2_03_swap_execute_names_the_full_output_destination: full mints, base units, and the vault's output account, which is the execute's", async () => {
  const j = fakeJup(), t = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_INTENT, intent(900_000n)), base, { jup: j.jup });
  assert.equal(await runCli(["execute", "--yes"], t.d), 0, t.text());
  const ata = ATA_OF(vault, MINT, sdk.TOKEN_PROGRAM);
  const said = t.out.findIndex((l) => l.includes(`output to token account ${ata.toBase58()} of the vault ${vault.toBase58()}`)), sent = t.out.findIndex((l) => l.startsWith("✓"));
  assert.ok(said >= 0 && sent > said, t.text());
  assert.ok(t.out[said]!.includes(`sell 100000000 base units of ${sdk.NATIVE_MINT.toBase58()}, at least 900000 base units of ${MINT.toBase58()}`), t.out[said]);
  const ix = [...t.legacy, ...t.v1][0]!.at(-1)!;
  assert.ok(ix.keys[7]!.pubkey.equals(ata), "the account named is the one the execute writes the output to");
  const native = sdk.encodeIntentV2({ flags: sdk.OUT_NATIVE, inMint: MINT, outMint: sdk.NATIVE_MINT, inTokenProgram: sdk.TOKEN_PROGRAM, outTokenProgram: sdk.TOKEN_PROGRAM, amountIn: 5n, minOut: 1n, routers: [sdk.JUPITER] });
  const n = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_INTENT, native), base, { jup: fakeJup().jup });
  assert.equal(await runCli(["execute", "--yes"], n.d), 0, n.text());
  assert.match(n.text(), new RegExp(`output to the vault ${vault.toBase58()} itself \\(native SOL\\)`));
  assert.ok([...n.legacy, ...n.v1][0]!.at(-1)!.keys[7]!.pubkey.equals(vault), "native SOL lands in the vault itself");
});

test("c2_03_cancel_names_the_refund: the exact rent read now and the full proposer address, before anything is sent", async () => {
  const accounts = withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, sdk.encodeExecPayload5(vault, [SystemProgram.transfer({ fromPubkey: vault, toPubkey: pk(0x41), lamports: 5 })]).payload);
  accounts.get(sdk.proposalPda(config, 1n).toBase58())!.data[sdk.P5.COUNT] = 0;
  const bal = new Map([[sdk.proposalPda(config, 1n).toBase58(), 3_000_000], [sdk.bufferPda(config, 1n).toBase58(), 1_234_567]]);
  const t = deps(accounts, base);
  t.d.conn.getBalance = async (k: PublicKey) => bal.get(k.toBase58()) ?? 0;
  assert.equal(await runCli(["cancel", "--idx", "1"], t.d), 0, t.text());
  assert.match(t.text(), new RegExp(`4234567 lamports of rent back to the proposer ${agent.toBase58()}`));
  assert.equal(t.legacy.length + t.v1.length, 0);
});

// V7 r4b (reviewer H-F3): execute shows a handover step's receiving vault as read now; missing: nothing sent.
test("H-F3 (V7 r4b): execute reads the receiving vault from chain; a missing one is refused before anything is sent", async () => {
  const id = new Uint8Array(32).fill(0x7b), rc = sdk.configPda(id), c = new Uint8Array(sdk.CONFIG5_SPACE), cv = new DataView(c.buffer);
  c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 2; c[sdk.C5.MEMBER_MASK] = 0b11; c[sdk.C5.MEMBER_COUNT] = 2; c[sdk.C5.HUMAN_FLOOR] = 1;
  c.set(id, sdk.C5.MULTISIG_ID); c.set(sdk.vaultPda(rc).toBytes(), sdk.C5.VAULT); cv.setUint32(sdk.C5.TIME_LOCK, 2 * 86_400, true);
  for (let s = 0; s < 2; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(new Uint8Array(32).fill(0x50 + s), sdk.C5.LEAVES + 32 * s); }
  cv.setBigUint64(sdk.C5.NEXT_EXEC, 1n, true); c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
  const { payload } = sdk.encodeExecPayload5(vault, [sdk.moveUpgradeKeyIx({ program: pk(0x44), vault, newConfig: rc })]);
  const ok = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, payload).set(rc.toBase58(), { data: Buffer.from(c), owner: sdk.PROGRAM_ID, lamports: 1 }), base);
  assert.equal(await runCli(["execute"], ok.d), 0, ok.text());
  assert.match(ok.text(), /The receiving vault, read from chain just now: 2 of its 2 people must approve; time lock 2 days/);
  const gone = deps(withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, payload), base);
  assert.equal(await runCli(["execute", "--yes"], gone.d), 1, gone.text());
  assert.match(gone.text(), /do not exist on chain.*nothing sent/);
  assert.equal(gone.legacy.length + gone.v1.length, 0);
});

// Round 5 (reviewer S3-F1): a governance-only step at the head of a vault the pointer no longer names is refused before
// send, with what to do (cancel; the head stays blocked); with the pointer naming this vault it goes ahead.
test("execute: a governance-only step is refused, with the cancel sentence, once the pointer names another vault", async () => {
  const other = sdk.configPda(new Uint8Array(32).fill(0x42));
  const { payload } = sdk.encodeExecPayload5(vault, [sdk.setGovernanceIx({ vault, newConfig: other })]);
  const world = (gov: PublicKey | null) => { const a = withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, payload); if (gov) a.set(sdk.GOV_POINTER.toBase58(), { data: govPtr(gov), owner: sdk.PROGRAM_ID, lamports: 1 }); else a.delete(sdk.GOV_POINTER.toBase58()); return a; };
  for (const gov of [other, null]) {
    const t = deps(world(gov), base);
    assert.equal(await runCli(["execute", "--yes"], t.d), 1, t.text());
    assert.match(t.text(), /not the governance vault any more.*cancel proposal #1.*head stays blocked until it is cancelled or it expires/);
    assert.equal(t.legacy.length + t.v1.length, 0);
  }
  const ok = deps(world(config), base); // past this check: the receiving vault is read next (missing here, so refused for that)
  await runCli(["execute"], ok.d);
  assert.match(ok.text(), /Make vault .* the governance vault/);
  assert.doesNotMatch(ok.text(), /not the governance vault any more/);
});

test("reviewer S3-L2: execute refuses a stale pool op 67 with the cancel/hand-back sentence and sends nothing", async () => {
  const { governanceHandoverIx } = await import("../../pool-sdk/src/index.ts");
  const poolProg = new PublicKey(new Uint8Array(32).fill(0x2b));
  const otherCfg = sdk.configPda(new Uint8Array(32).fill(0x42));
  const otherVault = sdk.vaultPda(otherCfg);
  const { payload } = sdk.encodeExecPayload5(vault, [governanceHandoverIx(poolProg, vault, otherCfg)]);
  const poolCfgKey = sdk.poolConfigPda(poolProg);
  const mkPoolCfg = (govVault: PublicKey) => {
    const d = Buffer.alloc(256); d[0] = 2; Buffer.from(govVault.toBytes()).copy(d, 8);
    return { data: d, owner: poolProg, lamports: 1 };
  };
  const a = withProposal(chain({ head: 1n, last: 1n }), sdk.KIND_EXEC, payload);
  a.set(poolCfgKey.toBase58(), mkPoolCfg(otherVault));
  const t = deps(a, base);
  assert.equal(await runCli(["execute", "--yes"], t.d), 1, t.text());
  assert.match(t.text(), /cancel proposal #1.*one hour after it reached the head.*after a hand-back it could run again/);
  assert.equal(t.legacy.length + t.v1.length, 0);
});
