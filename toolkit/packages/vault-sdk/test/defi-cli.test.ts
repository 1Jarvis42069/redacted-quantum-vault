// V7 r3: propose-ixs and the DeFi convenience commands (stake, stake pool, Kamino). Fake chain and fake site code: no
// network, no real key. The builders are checked byte for byte against what the defi-capability fork harness ran.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { Keypair, PublicKey, StakeProgram, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import * as sdk from "../src/index.ts";
import { governanceHandoverIx } from "../../pool-sdk/src/pause.ts";
import { DEFI_COMMANDS, OPTIONS, runCli, type AgentSettings, type CliDeps, type SiteLp } from "../src/cli.ts";

const { defi } = sdk;
const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const agent = Keypair.fromSeed(new Uint8Array(32).fill(7)).publicKey;
const config = sdk.configPda(new Uint8Array(32).fill(8)), vault = sdk.vaultPda(config);
type Acc = { data: Buffer; owner: PublicKey; lamports: number };

function chain() {
  const c = new Uint8Array(sdk.CONFIG5_SPACE), dv = new DataView(c.buffer);
  c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 1; c[sdk.C5.MEMBER_MASK] = 0b11; c[sdk.C5.MEMBER_COUNT] = 2; c[sdk.C5.HUMAN_FLOOR] = 1; c[sdk.C5.FLAGS] = sdk.FLAG_OPEN_MODE;
  c.set(vault.toBytes(), sdk.C5.VAULT);
  for (let s = 0; s < 2; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(new Uint8Array(32).fill(0x50 + s), sdk.C5.LEAVES + 32 * s); }
  c[sdk.C5.PROPOSER_COUNT] = 1; c.set(agent.toBytes(), sdk.C5.PROPOSERS); c[sdk.C5.PROPOSER_LIMIT] = 2;
  dv.setBigUint64(sdk.C5.NEXT_EXEC, 1n, true);
  c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
  const mint = Buffer.alloc(82); mint[44] = 9; mint[45] = 1;
  return new Map<string, Acc>([[config.toBase58(), { data: Buffer.from(c), owner: sdk.PROGRAM_ID, lamports: 1 }], [sdk.NATIVE_MINT.toBase58(), { data: mint, owner: sdk.TOKEN_PROGRAM, lamports: 1 }]]);
}
/** The site's execBody5 and stepLine, faked: records the steps it was handed. */
function fakeSite(words: (string | null)[] | null = null) {
  const seen: TransactionInstruction[][] = [];
  const s = {
    spendLimits: async () => new Map(),
    execBody: async (v: PublicKey, ixs: TransactionInstruction[], payer: PublicKey) => {
      seen.push(ixs); assert.ok(payer.equals(agent));
      return { payload: sdk.encodeExecPayload5(v, ixs, { limits: new Map([[v.toBase58(), 1n]]), declare: new Map([[sdk.NATIVE_MINT.toBase58(), 1n]]) }).payload, what: "declaring 1 of SOL (lamports)", klass: "OTHER" };
    },
    stepWords: async (_v: PublicKey, ixs: TransactionInstruction[]) => words ?? ixs.map((_, i) => `✓ step ${i} read`),
  } as unknown as SiteLp;
  return { site: async () => s, seen };
}
function deps(accounts: Map<string, Acc>, settings: AgentSettings, extra: Partial<CliDeps> = {}) {
  const out: string[] = [], sent: TransactionInstruction[][] = [];
  const d: CliDeps = {
    conn: { getAccountInfo: async (k: PublicKey) => accounts.get(k.toBase58()) ?? null, getMinimumBalanceForRentExemption: async (n: number) => (128 + n) * 6960, getBalance: async (k: PublicKey) => k.equals(agent) ? 10_000_000_000 : accounts.get(k.toBase58())?.lamports ?? 0 },
    settings, out: (l: string) => out.push(l), now: () => 1_000_000,
    key: async () => ({ publicKey: agent, send: async (txs) => { sent.push(...txs); return txs.map(() => "sig"); }, sendV1: async (ixs) => { sent.push(ixs); return "sig"; } }),
    ...extra,
  };
  return { d, out, sent, text: () => out.join("\n") };
}
const base: AgentSettings = { role: "propose-execute", config: config.toBase58(), proposer: agent.toBase58(), cluster: "mainnet", rpc: "https://example.invalid", keychainAccount: "AGENT" };
const signers = (ixs: TransactionInstruction[]) => ixs.flatMap((ix) => ix.keys.filter((k) => k.isSigner).map((k) => k.pubkey.toBase58()));

test("every DeFi command is a proposer's command with --yes and --again (MCP tools follow OPTIONS)", () => {
  for (const c of DEFI_COMMANDS) { assert.ok(OPTIONS[c], c); assert.ok(OPTIONS[c]!.includes("yes") && OPTIONS[c]!.includes("again"), c); }
});

test("parseIxsJson: round trip; only the vault may sign; malformed input refused", () => {
  const ix = new TransactionInstruction({ programId: pk(3), keys: [{ pubkey: vault, isSigner: true, isWritable: true }, { pubkey: pk(4), isSigner: false, isWritable: false }], data: Buffer.from([1, 2, 3]) });
  const back = defi.parseIxsJson(defi.ixsJson([ix]), vault);
  assert.ok(back[0]!.programId.equals(pk(3))); assert.deepEqual([...back[0]!.data], [1, 2, 3]); assert.equal(back[0]!.keys[0]!.isSigner, true);
  assert.throws(() => defi.parseIxsJson(defi.ixsJson([new TransactionInstruction({ programId: pk(3), keys: [{ pubkey: pk(5), isSigner: true, isWritable: false }], data: Buffer.alloc(0) })]), vault), /only the vault/);
  assert.throws(() => defi.parseIxsJson("[]", vault), /non-empty/);
  assert.throws(() => defi.parseIxsJson("{", vault), /not JSON/);
  assert.throws(() => defi.parseIxsJson(JSON.stringify([{ programId: pk(3).toBase58(), keys: [], data: "!!" }]), vault), /not base64/);
});

test("propose-ixs: one proposal through the site's execBody5, each step printed as the card reads it; dry run sends nothing", async () => {
  const ix = new TransactionInstruction({ programId: pk(3), keys: [{ pubkey: vault, isSigner: true, isWritable: true }], data: Buffer.from([7]) });
  const f = fakeSite(), dry = deps(chain(), base, { site: f.site });
  assert.equal(await runCli(["propose-ixs", "--ixs", defi.ixsJson([ix])], dry.d), 0, dry.text());
  assert.match(dry.text(), /1 hand-built step/); assert.match(dry.text(), /step 0: ✓ step 0 read/); assert.match(dry.text(), /declaring 1 of SOL/);
  assert.equal(dry.sent.length, 0); assert.equal(f.seen.length, 1);
  const t = deps(chain(), base, { site: fakeSite().site });
  assert.equal(await runCli(["propose-ixs", "--ixs", defi.ixsJson([ix]), "--yes"], t.d), 0, t.text());
  assert.equal(t.sent[0]![0]!.data[0], sdk.IX5.PROPOSE5);
  const unread = deps(chain(), base, { site: fakeSite([null]).site });
  assert.equal(await runCli(["propose-ixs", "--ixs", defi.ixsJson([ix])], unread.d), 0);
  assert.match(unread.text(), /step 0: ⚠ the approval card cannot read this step/);
  const foreign = deps(chain(), base, { site: fakeSite().site });
  assert.equal(await runCli(["propose-ixs", "--ixs", defi.ixsJson([new TransactionInstruction({ programId: pk(3), keys: [{ pubkey: pk(9), isSigner: true, isWritable: true }], data: Buffer.alloc(0) })])], foreign.d), 1);
  assert.match(foreign.text(), /only the vault .*can sign/);
  const ex = deps(chain(), { ...base, role: "execute" }, { site: fakeSite().site });
  assert.equal(await runCli(["propose-ixs", "--ixs", defi.ixsJson([ix])], ex.d), 1); assert.match(ex.text(), /may not propose/);
  // reviewer C-I1 (V7 r4): a step the card marks ✗ is refused before anything is built; a handover step goes by
  // governance-handover only (each item its own proposal, the receiving vault read from chain)
  const x = fakeSite(["✗ no"]), xd = deps(chain(), base, { site: x.site });
  assert.equal(await runCli(["propose-ixs", "--ixs", defi.ixsJson([ix]), "--yes"], xd.d), 1); assert.match(xd.text(), /step 0: ✗ no: the approval card refuses it/);
  assert.equal(xd.sent.length, 0); assert.equal(x.seen.length, 0);
  const next = sdk.configPda(new Uint8Array(32).fill(0x71)), POOL = pk(0x2b);
  for (const [hix, settings] of [[sdk.setGovernanceIx({ vault, newConfig: next }), base], [sdk.moveUpgradeKeyIx({ program: POOL, vault, newConfig: next }), base],
    [governanceHandoverIx(POOL, vault, next), { ...base, pool: { program: POOL.toBase58() } }]] as const) {
    const h = fakeSite(), hd = deps(chain(), settings as AgentSettings, { site: h.site });
    assert.equal(await runCli(["propose-ixs", "--ixs", defi.ixsJson([hix]), "--yes"], hd.d), 1, hd.text());
    assert.match(hd.text(), /step 0 is a governance handover step .*propose it with governance-handover --step/); assert.equal(hd.sent.length, 0); assert.equal(h.seen.length, 0);
  }
});

test("stake / unstake / withdraw-stake: createWithSeed (base = vault) + delegate, deactivate, withdraw to the vault; vault the only signer", async () => {
  const vote = pk(0x66), f = fakeSite(), t = deps(chain(), base, { site: f.site });
  assert.equal(await runCli(["stake", "--amount", "2", "--validator", vote.toBase58(), "--seed", "s1"], t.d), 0, t.text());
  const ixs = f.seen[0]!, stake = await defi.stakeAccountOf(vault, "s1");
  assert.ok(ixs[0]!.programId.equals(SystemProgram.programId) && new DataView(ixs[0]!.data.buffer, ixs[0]!.data.byteOffset).getUint32(0, true) === 3); // CreateAccountWithSeed
  assert.equal(new DataView(ixs[0]!.data.buffer, ixs[0]!.data.byteOffset).getBigUint64(ixs[0]!.data.length - 48, true), 2_000_000_000n + BigInt((128 + 200) * 6960));
  assert.ok(ixs.slice(1).every((ix) => ix.programId.equals(StakeProgram.programId)));
  assert.deepEqual(new Set(signers(ixs)), new Set([vault.toBase58()]));
  assert.match(t.text(), new RegExp(`new stake account ${stake.toBase58()}`));
  const acc = chain(); acc.set(stake.toBase58(), { data: Buffer.alloc(200), owner: StakeProgram.programId, lamports: 2_002_282_880 });
  const again = deps(acc, base, { site: fakeSite().site });
  assert.equal(await runCli(["stake", "--amount", "2", "--validator", vote.toBase58(), "--seed", "s1"], again.d), 1); assert.match(again.text(), /already exists/);
  // Round 5 (reviewer S4-13): a seed that is not plain text never reaches the words (a right-to-left override here)
  const odd = "s\u202e1", oddStake = await defi.stakeAccountOf(vault, odd), acc2 = chain();
  acc2.set(oddStake.toBase58(), { data: Buffer.alloc(200), owner: StakeProgram.programId, lamports: 1 });
  const oddRun = deps(acc2, base, { site: fakeSite().site });
  assert.equal(await runCli(["stake", "--amount", "2", "--validator", vote.toBase58(), "--seed", odd], oddRun.d), 1);
  assert.match(oddRun.text(), /a stake account with seed that is not plain text already exists/); assert.ok(!oddRun.text().includes("\u202e"));
  const u = fakeSite(), ut = deps(acc, base, { site: u.site });
  assert.equal(await runCli(["unstake", "--stake", stake.toBase58()], ut.d), 0, ut.text());
  assert.equal(u.seen[0]![0]!.data[0], 5); // Deactivate
  const w = fakeSite(), wt = deps(acc, base, { site: w.site });
  assert.equal(await runCli(["withdraw-stake", "--stake", stake.toBase58(), "--amount", "all"], wt.d), 0, wt.text());
  const wd = w.seen[0]![0]!;
  assert.equal(wd.data[0], 4); assert.equal(new DataView(wd.data.buffer, wd.data.byteOffset).getBigUint64(4, true), 2_002_282_880n);
  assert.ok(wd.keys[1]!.pubkey.equals(vault)); // to = the vault
});

/** An spl-stake-pool StakePool (Borsh) with the fields the builders read; the rest zero. */
function poolBytes(o: { reserve: PublicKey; mint: PublicKey; fee: PublicKey; depositAuth?: PublicKey }) {
  const b: number[] = [], pk32 = (k: PublicKey) => b.push(...k.toBytes()), z = (n: number) => b.push(...new Array(n).fill(0));
  b.push(1); pk32(pk(1)); pk32(pk(2)); pk32(pk(3)); b.push(255); pk32(pk(4)); pk32(o.reserve); pk32(o.mint); pk32(o.fee); pk32(sdk.TOKEN_PROGRAM);
  z(24); z(48); z(16); b.push(0); b.push(0); b.push(0); z(16); z(16); b.push(0); b.push(0);
  if (o.depositAuth) { b.push(1); pk32(o.depositAuth); } else b.push(0);
  z(16); b.push(0); b.push(0); z(16); z(16); b.push(0);
  return Buffer.from(b);
}
test("jito-deposit / jito-withdraw: DepositSol (14) into the vault's own token account; WithdrawSol (16) to the vault; all leaves the empty account open (the card reads no close of a non-wSOL account)", async () => {
  const reserve = pk(0x21), mint = pk(0x22), fee = pk(0x23), acc = chain();
  acc.set(defi.JITO_POOL.toBase58(), { data: poolBytes({ reserve, mint, fee }), owner: defi.STAKE_POOL_PROGRAM, lamports: 1 });
  const f = fakeSite(), t = deps(acc, base, { site: f.site });
  assert.equal(await runCli(["jito-deposit", "--amount", "1.5"], t.d), 0, t.text());
  const [ata, dep] = f.seen[0]!, dest = sdk.ataAddress(vault, mint, sdk.TOKEN_PROGRAM);
  assert.ok(ata!.programId.equals(sdk.ASSOCIATED_TOKEN_PROGRAM)); assert.equal(dep!.data[0], 14);
  assert.equal(new DataView(dep!.data.buffer, dep!.data.byteOffset).getBigUint64(1, true), 1_500_000_000n);
  assert.ok(dep!.keys[2]!.pubkey.equals(reserve) && dep!.keys[3]!.pubkey.equals(vault) && dep!.keys[4]!.pubkey.equals(dest) && dep!.keys[5]!.pubkey.equals(fee) && dep!.keys[6]!.pubkey.equals(dest));
  const tok = Buffer.alloc(165); tok.writeBigUInt64LE(777n, 64); acc.set(dest.toBase58(), { data: tok, owner: sdk.TOKEN_PROGRAM, lamports: 2_039_280 });
  const w = fakeSite(), wt = deps(acc, base, { site: w.site });
  assert.equal(await runCli(["jito-withdraw", "--amount", "all"], wt.d), 0, wt.text());
  const [wd, ...more] = w.seen[0]!;
  assert.equal(wd!.data[0], 16); assert.equal(new DataView(wd!.data.buffer, wd!.data.byteOffset).getBigUint64(1, true), 777n);
  assert.ok(wd!.keys[5]!.pubkey.equals(vault)); assert.equal(more.length, 0);
  const gated = chain(); gated.set(defi.JITO_POOL.toBase58(), { data: poolBytes({ reserve, mint, fee, depositAuth: pk(0x29) }), owner: defi.STAKE_POOL_PROGRAM, lamports: 1 });
  const g = deps(gated, base, { site: fakeSite().site });
  assert.equal(await runCli(["jito-deposit", "--amount", "1"], g.d), 1); assert.match(g.text(), /deposit authority/);
});

/** A klend Reserve with the fields readReserve takes (offsets from klend's IDL). */
function reserveBytes(r: { market: PublicKey; mint: PublicKey; farm?: PublicKey }) {
  const d = Buffer.alloc(8624), put = (o: number, k: PublicKey) => d.set(k.toBytes(), o), R = defi.RESERVE;
  put(R.lendingMarket, r.market); put(R.liquidityMint, r.mint); put(R.liquiditySupply, pk(0x31)); put(R.feeVault, pk(0x32)); put(R.liquidityTokenProgram, sdk.TOKEN_PROGRAM);
  put(R.collateralMint, pk(0x33)); put(R.collateralSupply, pk(0x34)); put(R.scopePrices, pk(0x35)); if (r.farm) put(R.farmCollateral, r.farm);
  return d;
}
const disc = (n: string) => createHash("sha256").update(`global:${n}`).digest().subarray(0, 8).toString("hex");
test("kamino-deposit (SOL, first time): wrap, init user metadata, obligation and farm, refresh, deposit_v2; vault the only signer", async () => {
  const res = pk(0x40), farm = pk(0x41), acc = chain();
  acc.set(res.toBase58(), { data: reserveBytes({ market: defi.KAMINO_MAIN_MARKET, mint: sdk.NATIVE_MINT, farm }), owner: defi.KLEND, lamports: 1 });
  const f = fakeSite(), t = deps(acc, base, { site: f.site });
  assert.equal(await runCli(["kamino-deposit", "--reserve", res.toBase58(), "--amount", "5"], t.d), 0, t.text());
  const ixs = f.seen[0]!, k = ixs.filter((ix) => ix.programId.equals(defi.KLEND)).map((ix) => Buffer.from(ix.data.subarray(0, 8)).toString("hex"));
  assert.deepEqual(k, ["init_user_metadata", "init_obligation", "init_obligation_farms_for_reserve", "refresh_reserve", "refresh_obligation", "deposit_reserve_liquidity_and_obligation_collateral_v2"].map(disc));
  assert.equal(ixs[2]!.data[0], 17); // SyncNative after the wrap transfer
  const dep = ixs.at(-1)!; assert.equal(new DataView(dep.data.buffer, dep.data.byteOffset).getBigUint64(8, true), 5_000_000_000n);
  assert.deepEqual(new Set(signers(ixs)), new Set([vault.toBase58()]));
  const b = deps(acc, base, { site: fakeSite().site });
  assert.equal(await runCli(["kamino-borrow", "--reserve", res.toBase58(), "--amount", "1"], b.d), 1); assert.match(b.text(), /deposit collateral first/);
  const notk = chain(); notk.set(res.toBase58(), { data: reserveBytes({ market: defi.KAMINO_MAIN_MARKET, mint: sdk.NATIVE_MINT }), owner: pk(0x99), lamports: 1 });
  const n = deps(notk, base, { site: fakeSite().site });
  assert.equal(await runCli(["kamino-deposit", "--reserve", res.toBase58(), "--amount", "1"], n.d), 1); assert.match(n.text(), /not a Kamino reserve/);
});

test("kamino borrow / repay all / withdraw all with an open position: refreshes every held reserve, then the v2 step", async () => {
  const res = pk(0x40), acc = chain(), pdas = defi.kaminoPdas(vault, defi.KAMINO_MAIN_MARKET);
  acc.set(res.toBase58(), { data: reserveBytes({ market: defi.KAMINO_MAIN_MARKET, mint: sdk.NATIVE_MINT }), owner: defi.KLEND, lamports: 1 });
  const ob = Buffer.alloc(3344); ob.set(res.toBytes(), defi.OBLIGATION.deposits);
  acc.set(pdas.obligation.toBase58(), { data: ob, owner: defi.KLEND, lamports: 1 }); acc.set(pdas.userMeta.toBase58(), { data: Buffer.alloc(1024), owner: defi.KLEND, lamports: 1 });
  assert.deepEqual(defi.obligationReserves(ob).map((x) => x.toBase58()), [res.toBase58()]);
  for (const [cmd, name, amt, want] of [["kamino-borrow", "borrow_obligation_liquidity_v2", "0.5", 500_000_000n], ["kamino-repay", "repay_obligation_liquidity_v2", "all", defi.U64_MAX], ["kamino-withdraw", "withdraw_obligation_collateral_and_redeem_reserve_collateral_v2", "all", defi.U64_MAX]] as const) {
    const f = fakeSite(), t = deps(acc, base, { site: f.site });
    assert.equal(await runCli([cmd, "--reserve", res.toBase58(), "--amount", amt], t.d), 0, t.text());
    const ixs = f.seen[0]!, k = ixs.filter((ix) => ix.programId.equals(defi.KLEND));
    assert.deepEqual(k.map((ix) => Buffer.from(ix.data.subarray(0, 8)).toString("hex")), ["refresh_reserve", "refresh_obligation", name].map(disc), cmd);
    assert.equal(k[1]!.keys.length, 3, "refresh_obligation lists the held reserve");
    assert.equal(new DataView(k[2]!.data.buffer, k[2]!.data.byteOffset).getBigUint64(8, true), want, cmd);
    if (cmd === "kamino-withdraw") assert.equal(ixs.at(-1)!.data[0], 9, "unwraps (closes the wrapped-SOL account)");
  }
});

// V7 r5 (reviewer M-2, reviewer S4-05 and S4-12): the pool CLI's governance file goes straight into propose-ixs (the real pool
// CLI writes it, the real vault CLI reads it with @file), and the preview gets the pool's Config as read now, so the
// card's reader can read the step.
test("r5: pool CLI pause-ix / value-cap-ix file -> pq-vault propose-ixs @file, previewed with the pool's Config", async () => {
  const { runCli: poolCli } = await import("../../pool-sdk/src/cli.ts");
  const { mkdtempSync, writeFileSync } = await import("node:fs"), { tmpdir } = await import("node:os"), { join } = await import("node:path");
  const POOL = pk(0x2b), dir = mkdtempSync(join(tmpdir(), "r5-gov-"));
  const cfgKey = sdk.poolConfigPda(POOL), cfgData = Buffer.alloc(256); cfgData[0] = 2; vault.toBuffer().copy(cfgData, 8);
  for (const argv of [["pause-ix", "--action", "pause"], ["value-cap-ix", "--action", "set", "--lamports", "5"]]) {
    const out = join(dir, `${argv[0]}.json`), lines: string[] = [];
    const code = await poolCli([...argv, "--program", POOL.toBase58(), "--signer", vault.toBase58(), "--out", out], {
      stdout: (l) => lines.push(l), stderr: (l) => lines.push(l), env: {}, readFile: () => new Uint8Array(), writeFile: (p, b) => writeFileSync(p, b), randomBytes: (n) => new Uint8Array(n) });
    assert.equal(code, 0, lines.join("\n"));
    assert.equal(JSON.parse(lines.at(-1)!).next, `pq-vault propose-ixs --ixs @${out}`);
    let got: { program: PublicKey; accounts: Map<string, unknown> } | undefined;
    const f = fakeSite(), site = await f.site();
    const s = { ...site, stepWords: async (_v: PublicKey, ixs: TransactionInstruction[], pool?: typeof got) => { got = pool; return ixs.map(() => "read"); } } as unknown as SiteLp;
    const acc = chain(); acc.set(cfgKey.toBase58(), { data: cfgData, owner: POOL, lamports: 1 });
    const t = deps(acc, { ...base, pool: { program: POOL.toBase58() } }, { site: async () => s });
    assert.equal(await runCli(["propose-ixs", "--ixs", `@${out}`], t.d), 0, t.text());
    assert.equal(f.seen[0]![0]!.data[0], argv[0] === "pause-ix" ? 57 : 50);
    assert.ok(got && got.program.equals(POOL), "the preview is given the pool program");
    assert.deepEqual((got!.accounts.get(cfgKey.toBase58()) as { owner: string }).owner, POOL.toBase58(), "and the Config as read");
  }
});

// V7 r5 (reviewer M-1): governance --pool lists the pool's pending changes with the time left (vault CLI and MCP).
test("r5: governance --pool names the pending value cap raise and Float withdrawal with the time left", async () => {
  const POOL = pk(0x2b), acc = chain(), c = Buffer.alloc(256); c[0] = 2; vault.toBuffer().copy(c, 8);
  c.writeBigUInt64LE(100_000_000_000n, 48); c.writeBigUInt64LE(150_000_000_000n, 56); c.writeBigInt64LE(1_000_000n + 3600n, 64);
  c[1] = 51; pk(0x46).toBuffer().copy(c, 128); c.writeBigInt64LE(1_000_000n + 86_400n + 7200n, 160);
  const f = Buffer.alloc(64); f.writeBigUInt64LE(500_000_000n, 25);
  acc.set(sdk.poolConfigPda(POOL).toBase58(), { data: c, owner: POOL, lamports: 1 });
  const { floatPda } = await import("../../pool-sdk/src/layout.ts");
  acc.set(floatPda(POOL).toBase58(), { data: f, owner: POOL, lamports: 1 });
  const t = deps(acc, base);
  assert.equal(await runCli(["governance", "--pool", POOL.toBase58()], t.d), 0, t.text());
  assert.match(t.text(), /governance vault .* \(this vault\)/);
  assert.match(t.text(), /pending changes: Value cap raise to 150 SOL \(now 100 SOL\): can be activated in about 1 h \(at 1970-01-12T14:46:40Z, unix 1003600\); Take 0.5 SOL out of the Float to \w+: can be activated in about 1 day 2 h \(at 1970-01-13T15:46:40Z, unix 1093600\)/);
  // R7-S1-08: another vault's Config says so plainly
  const otherCfg = Buffer.from(c);
  pk(0x9a).toBuffer().copy(otherCfg, 8);
  const acc2 = chain();
  acc2.set(sdk.poolConfigPda(POOL).toBase58(), { data: otherCfg, owner: POOL, lamports: 1 });
  const t2 = deps(acc2, base);
  assert.equal(await runCli(["governance", "--pool", POOL.toBase58()], t2.d), 0, t2.text());
  assert.match(t2.text(), /not this vault: its changes are proposed from that vault/);
  // S4-R9-05: governance --pool passes live Float rent from getMinimumBalanceForRentExemption(64) (6,960/byte in mock conn = 1,336,320)
  const c61 = Buffer.alloc(256); c61[0] = 2; vault.toBuffer().copy(c61, 8);
  c61[1] = 61; pk(0x46).toBuffer().copy(c61, 128); c61.writeBigInt64LE(1_000_000n - 10n, 160);
  const f61 = Buffer.alloc(64); f61.writeBigUInt64LE(500_000n, 17);
  const acc3 = chain();
  acc3.set(sdk.poolConfigPda(POOL).toBase58(), { data: c61, owner: POOL, lamports: 1 });
  // Balance covers 2,575 rent (494,400) + 500,000 fees, but NOT local 6,960 rent (1,336,320)
  acc3.set(floatPda(POOL).toBase58(), { data: f61, owner: POOL, lamports: 494_400 + 500_000 });
  const t3 = deps(acc3, base);
  assert.equal(await runCli(["governance", "--pool", POOL.toBase58()], t3.d), 0, t3.text());
  assert.match(t3.text(), /0 SOL currently available of 0\.0005 SOL recorded/);
});

// V7 r5 (reviewer L-3): a program upgrade by proposal from the CLI and MCP (vault_upgrade-propose), with the vault page's checks.
test("r5: upgrade-propose: only the governance vault, a loader buffer the vault holds, a program the vault upgrades", async () => {
  const PROG = pk(0x2c), BUF = pk(0x2d), code = Buffer.from([1, 2, 3, 0]);
  const buf = (auth: PublicKey | null) => { const b = Buffer.alloc(37 + code.length); b.writeUInt32LE(1, 0); if (auth) { b[4] = 1; auth.toBuffer().copy(b, 5); } code.copy(b, 37); return b; };
  const pdata = (auth: PublicKey | null) => { const b = Buffer.alloc(45 + 8); b.writeUInt32LE(3, 0); if (auth) { b[12] = 1; auth.toBuffer().copy(b, 13); } return b; };
  const progAcct = (pdKey: PublicKey) => { const b = Buffer.alloc(36); b.writeUInt32LE(2, 0); pdKey.toBuffer().copy(b, 4); return b; };
  const ptr = (v: PublicKey) => { const d = Buffer.alloc(sdk.GOV_SPACE); d[sdk.G.TYPE] = sdk.TYPE_GOV; config.toBuffer().copy(d, sdk.G.CONFIG); v.toBuffer().copy(d, sdk.G.VAULT); return { data: d, owner: sdk.PROGRAM_ID, lamports: 1 }; };
  const L = sdk.LOADER_UPGRADEABLE;
  const world = (o: { gov?: PublicKey | null; bufAuth?: PublicKey | null; progAuth?: PublicKey | null; progLink?: PublicKey | null } = {}) => {
    const a = chain();
    if (o.gov !== null) a.set(sdk.GOV_POINTER.toBase58(), ptr(o.gov ?? vault));
    a.set(BUF.toBase58(), { data: buf(o.bufAuth === undefined ? vault : o.bufAuth), owner: L, lamports: 1 });
    if (o.progLink !== null) a.set(PROG.toBase58(), { data: progAcct(o.progLink ?? sdk.programDataPda(PROG)), owner: L, lamports: 1 });
    a.set(sdk.programDataPda(PROG).toBase58(), { data: pdata(o.progAuth === undefined ? vault : o.progAuth), owner: L, lamports: 1 });
    return a;
  };
  const run = async (a: Map<string, Acc>, extra: string[] = []) => { const t = deps(a, base); const code = await runCli(["upgrade-propose", "--program", PROG.toBase58(), "--buffer", BUF.toBase58(), ...extra], t.d); return { code, text: t.text(), sent: t.sent }; };
  const ok = await run(world());
  assert.equal(ok.code, 0, ok.text); assert.equal(ok.sent.length, 0, "a preview sends nothing");
  assert.match(ok.text, new RegExp(`upgrade program ${PROG.toBase58()} from buffer ${BUF.toBase58()} \\(its bytes hash to ${Buffer.from(sdk.bufferHashes(buf(vault)).full).toString("hex")}`));
  for (const [w, why] of [[world({ gov: pk(0x5e) }), /only this network's governance vault/], [world({ gov: null }), /only this network's governance vault/],
    [world({ bufAuth: pk(0x5f) }), /the buffer's authority is .*hand it to the vault first/], [world({ progAuth: null }), /upgrade authority is nobody/],
    [world({ progLink: null }), /missing or mismatched Program account/], [world({ progLink: pk(0x99) }), /missing or mismatched Program account/]] as const) {
    const r = await run(w);
    assert.equal(r.code, 1, r.text); assert.match(r.text, why);
  }
  const ex = deps(world(), { ...base, role: "execute" });
  assert.equal(await runCli(["upgrade-propose", "--program", PROG.toBase58(), "--buffer", BUF.toBase58()], ex.d), 1); assert.match(ex.text(), /may not propose/);
  assert.ok(OPTIONS["upgrade-propose"], "an MCP tool (vault_upgrade-propose) follows OPTIONS");
});

// owner 2026-12-21 (agent parity for the treasury steps): move-key (tag 4 to a live layout-5 vault), hatch-out-propose
// (tag 7 to a signing wallet, 24 h floor said), hatch-out-execute, and upgrade-propose refusing spill = vault.
test("parity: move-key, hatch-out-propose, hatch-out-execute; upgrade-propose refuses spill = vault", async () => {
  const PROG = pk(0x2c), BUF = pk(0x2d), L = sdk.LOADER_UPGRADEABLE;
  const pdata = (auth: PublicKey | null) => { const b = Buffer.alloc(45 + 8); b.writeUInt32LE(3, 0); if (auth) { b[12] = 1; auth.toBuffer().copy(b, 13); } return b; };
  const next = sdk.configPda(new Uint8Array(32).fill(0x72)), nextVault = sdk.vaultPda(next);
  const recv = () => {
    const c = new Uint8Array(sdk.CONFIG5_SPACE); c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 2; c[sdk.C5.MEMBER_MASK] = 0b111; c[sdk.C5.MEMBER_COUNT] = 3; c[sdk.C5.HUMAN_FLOOR] = 1;
    c.set(new Uint8Array(32).fill(0x72), sdk.C5.MULTISIG_ID); c.set(nextVault.toBytes(), sdk.C5.VAULT);
    for (let s = 0; s < 3; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(new Uint8Array(32).fill(0x60 + s), sdk.C5.LEAVES + 32 * s); }
    new DataView(c.buffer).setBigUint64(sdk.C5.NEXT_EXEC, 1n, true); c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
    return { data: Buffer.from(c), owner: sdk.PROGRAM_ID, lamports: 1 };
  };
  const world = (o: { recv?: boolean; progAuth?: PublicKey | null } = {}) => {
    const a = chain();
    if (o.recv !== false) a.set(next.toBase58(), recv());
    a.set(sdk.programDataPda(PROG).toBase58(), { data: pdata(o.progAuth === undefined ? vault : o.progAuth), owner: L, lamports: 1 });
    return a;
  };
  const run = async (a: Map<string, Acc>, args: string[], s = base) => { const t = deps(a, s); const code = await runCli(args, t.d); return { code, text: t.text(), sent: t.sent }; };
  // move-key
  const mk = ["move-key", "--program", PROG.toBase58(), "--config", next.toBase58()];
  const ok = await run(world(), mk);
  assert.equal(ok.code, 0, ok.text); assert.equal(ok.sent.length, 0, "a preview sends nothing");
  assert.match(ok.text, new RegExp(`MOVE KEY: hand the upgrade authority of .* to vault ${nextVault.toBase58()}`));
  assert.match(ok.text, /The receiving vault, read from chain just now: 2 of its 3 people must approve/);
  assert.match(ok.text, /waits only this vault's own time lock/);
  for (const [w, args, why] of [
    [world({ recv: false }), mk, /not .*live|✗|could not/],
    [world({ progAuth: pk(0x5f) }), mk, /upgrade key is with .*not this vault/],
    [world(), ["move-key", "--program", sdk.PROGRAM_ID.toBase58(), "--config", next.toBase58()], /governance-handover --step vault-key/],
    [world(), ["move-key", "--program", PROG.toBase58(), "--config", config.toBase58()], /HandoverToSelf/],
  ] as const) { const r = await run(w, [...args]); assert.equal(r.code, 1, r.text); assert.match(r.text, why); assert.equal(r.sent.length, 0); }
  const ex = await run(world(), mk, { ...base, role: "execute" });
  assert.equal(ex.code, 1); assert.match(ex.text, /may not propose/);
  // hatch-out-propose: default wallet = this agent's key; the 24 h floor is said
  const ho = await run(world(), ["hatch-out-propose", "--program", PROG.toBase58()]);
  assert.equal(ho.code, 0, ho.text); assert.equal(ho.sent.length, 0);
  assert.match(ho.text, new RegExp(`to the wallet ${agent.toBase58()} \\(this agent's key\\).*at least 24 h after the last approval`));
  assert.match(ho.text, /V1 tag-7 hatch: waits at least 24 h/);
  for (const [args, why] of [
    [["hatch-out-propose", "--program", PROG.toBase58(), "--wallet", vault.toBase58()], /the hatch wallet is the vault itself/],
    [["hatch-out-propose", "--program", sdk.PROGRAM_ID.toBase58()], /only this network's governance vault/],
  ] as const) { const r = await run(world(), [...args]); assert.equal(r.code, 1, r.text); assert.match(r.text, why); }
  // hatch-out-execute: another wallet signs from the vault page; no proposal: refused
  const other = await run(world(), ["hatch-out-execute", "--program", PROG.toBase58(), "--wallet", pk(0x5e).toBase58()]);
  assert.equal(other.code, 1); assert.match(other.text, /connect that wallet on the vault page/);
  const none = await run(world(), ["hatch-out-execute", "--program", PROG.toBase58()]);
  assert.equal(none.code, 1); assert.match(none.text, /no proposal #1/);
  // upgrade-propose: spill = the vault is refused before anything is read
  const sp = await run(world(), ["upgrade-propose", "--program", PROG.toBase58(), "--buffer", BUF.toBase58(), "--spill", vault.toBase58()]);
  assert.equal(sp.code, 1); assert.match(sp.text, /spill account cannot be the vault itself/);
  for (const c of ["move-key", "hatch-out-propose", "hatch-out-execute"]) assert.ok(OPTIONS[c], `${c}: an MCP tool follows OPTIONS`);
});

test("R7-S1-01: propose-ixs preview passes Float for op 51 activate (succeeds when Float matches, refuses when Float missing)", async () => {
  const { floatWithdrawIx } = await import("../../pool-sdk/src/admin.ts");
  const POOL = pk(0x70), TO = Keypair.fromSeed(new Uint8Array(32).fill(0x45)).publicKey;
  const amount = 500_000_000n;
  const ix = floatWithdrawIx(POOL, vault, 1, amount, TO);
  const cfgData = Buffer.alloc(256);
  cfgData[0] = 2;
  vault.toBuffer().copy(cfgData, 8);
  cfgData[1] = 51;
  TO.toBuffer().copy(cfgData, 128);
  cfgData.writeBigInt64LE(BigInt(900_000), 160);
  const floatData = Buffer.alloc(64);
  floatData.writeBigUInt64LE(amount, 25);
  const stepWordsFromPool: SiteLp["stepWords"] = async (v, ixs, pool) => ixs.map((step) => {
    if (!pool) return null;
    const c = pool.accounts.get(sdk.poolConfigPda(pool.program).toBase58());
    const f = pool.accounts.get(sdk.poolFloatPda(pool.program).toBase58());
    const conv = (a: { owner: string; data: Uint8Array } | null | "unread" | undefined): sdk.PoolGovAccount =>
      a === undefined || a === "unread" ? "unread" : a === null ? null : { owner: new PublicKey(a.owner), data: a.data };
    const r = sdk.readPoolGovStep(step, v, { program: pool.program, config: conv(c), float: conv(f), now: 1_000_000 });
    if (!r) return null;
    return r.blocked.length ? `✗ ${r.words} — ${r.blocked.join("; ")}` : r.words;
  });
  const siteWithPool = async () => ({ ...(await fakeSite().site()), stepWords: stepWordsFromPool }) as unknown as SiteLp;
  const settings: AgentSettings = { ...base, pool: { program: POOL.toBase58() } };

  const acc = chain();
  acc.set(sdk.poolConfigPda(POOL).toBase58(), { data: cfgData, owner: POOL, lamports: 1 });
  acc.set(sdk.poolFloatPda(POOL).toBase58(), { data: floatData, owner: POOL, lamports: 1 });
  const ok = deps(acc, settings, { site: siteWithPool });
  assert.equal(await runCli(["propose-ixs", "--ixs", defi.ixsJson([ix])], ok.d), 0, ok.text());
  assert.match(ok.text(), /Pool Float withdrawal: activate: Take 0\.5 SOL out of the Float/);

  const noFloatAcc = chain();
  noFloatAcc.set(sdk.poolConfigPda(POOL).toBase58(), { data: cfgData, owner: POOL, lamports: 1 });
  const bad = deps(noFloatAcc, settings, { site: siteWithPool });
  assert.equal(await runCli(["propose-ixs", "--ixs", defi.ixsJson([ix])], bad.d), 1, bad.text());
  assert.match(bad.text(), /Float.*could not be read/);
});
