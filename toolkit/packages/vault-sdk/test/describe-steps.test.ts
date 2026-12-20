// C1-01c, X-3 (audit round 1, section C): describeExecSteps is strict. A step is described only in its exact shape;
// anything else is named "cannot read" and counted, never dressed up as a payment or a hatch.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import * as sdk from "../src/index.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const vault = pk(0x11), mint = pk(0x12), dst = pk(0x13), hook = pk(0x14);
const view = (ixs: TransactionInstruction[], fills: sdk.PayloadFill[] = []) => ({ ixs, fills }) as unknown as sdk.ExecView;
const tc = (program: PublicKey, from: PublicKey, extra: PublicKey[] = [], data?: Buffer) => new TransactionInstruction({ programId: program,
  data: data ?? Buffer.from([12, ...sdk.u64(5n), 6]),
  keys: [from, mint, dst, vault, ...extra].map((pubkey, i) => ({ pubkey, isSigner: pubkey.equals(vault), isWritable: i === 0 || i === 2 })) });
const own = (program: PublicKey) => sdk.ataAddress(vault, mint, program);

test("c1_01c_token_transfer_exact_shape_only: a hook account, another source, or trailing bytes is not a plain transfer", () => {
  for (const program of [sdk.TOKEN_PROGRAM, sdk.TOKEN_2022_PROGRAM]) {
    const ok = sdk.describeExecSteps(view([tc(program, own(program))]), vault);
    assert.equal(ok.unread, 0);
    assert.equal(ok.steps[0], `step 1: Token TransferChecked 5 base units of ${mint.toBase58()} to token account ${dst.toBase58()}`);
    assert.deepEqual(ok.transfers, [{ recipient: dst.toBase58(), amount: "5", asset: mint.toBase58() }]);
    for (const [why, ix] of [
      ["a transfer-hook account after the four", tc(program, own(program), [hook])],
      ["a source that is not the vault's own token account", tc(program, pk(0x15))],
      ["bytes after the ten", tc(program, own(program), [], Buffer.from([12, ...sdk.u64(5n), 6, 0]))],
      ["an authority that is not the vault", new TransactionInstruction({ programId: program, data: Buffer.from([12, ...sdk.u64(5n), 6]),
        keys: [own(program), mint, dst, pk(0x18)].map((pubkey, i) => ({ pubkey, isSigner: i === 3, isWritable: i === 0 || i === 2 })) })],
    ] as const) {
      const r = sdk.describeExecSteps(view([ix]), vault);
      assert.equal(r.unread, 1, why);
      assert.match(r.steps[0]!, /^step 1: ⚠ cannot read: program /, why);
      assert.doesNotMatch(r.steps[0]!, /TransferChecked/, why);
      assert.deepEqual(r.transfers, [], why);
    }
  }
});

test("c1_01c_sol_and_token_account_steps: read in their exact shape, the vault paying", () => {
  const pay = SystemProgram.transfer({ fromPubkey: vault, toPubkey: dst, lamports: 7n });
  const r = sdk.describeExecSteps(view([pay]), vault);
  assert.deepEqual([r.steps[0], r.unread], [`step 1: System Transfer 7 lamports of SOL to ${dst.toBase58()}`, 0]);
  assert.equal(sdk.describeExecSteps(view([SystemProgram.transfer({ fromPubkey: pk(0x16), toPubkey: dst, lamports: 7n })]), vault).unread, 1, "SOL from another account");
  const filled = sdk.describeExecSteps(view([pay], [{ ix: 0, offset: 4, length: 8 }]), vault);
  assert.equal(filled.unread, 1);
  assert.match(filled.steps[0]!, /cannot read: .*bytes filled in at execution/);
  const plan = sdk.paymentPlan(vault, [{ to: dst, amount: 9n }], { mint, decimals: 6, program: sdk.TOKEN_2022_PROGRAM });
  const p = sdk.describeExecSteps(view(plan.ixs), vault, { tokenRentLamports: 123n });
  assert.equal(p.unread, 0, "the SDK's own token payment reads in full");
  assert.match(p.steps[0]!, new RegExp(`^step 1: Create ATA for ${dst.toBase58()} \\(mint ${mint.toBase58()}\\), rent \\d+ lamports from the vault$`));
  const bad = new TransactionInstruction({ ...plan.ixs[0]!, keys: plan.ixs[0]!.keys.map((k, i) => (i === 1 ? { ...k, pubkey: pk(0x17) } : k)) });
  assert.equal(sdk.describeExecSteps(view([bad]), vault).unread, 1, "a token account at an address not derived");
});

test("c1_01c_loader_steps: the tag is a u32 of exactly 4 bytes, the vault the authority; the hatch says at least 24 h", () => {
  const pd = sdk.programDataPda(pk(0x21)), target = pk(0x22);
  const hatch = sdk.decodeExecPayload5(sdk.hatchOutPayload5({ programData: pd, vault, target }).payload);
  const h = sdk.describeExecSteps(hatch, vault);
  assert.equal(h.unread, 0);
  assert.equal(h.steps[0], `step 1: Upgradeable Loader SetAuthorityChecked (tag 7 hatch) on ProgramData ${pd.toBase58()} -> new authority ${target.toBase58()} (waits at least 24 h after approval; the new authority signs the execute)`);
  const keys = hatch.ixs[0]!.keys;
  for (const [why, ix] of [
    ["7 as a byte, not as a u32", new TransactionInstruction({ programId: sdk.LOADER_UPGRADEABLE, data: Buffer.from([7, 0, 0, 1]), keys })],
    ["bytes after the tag", new TransactionInstruction({ programId: sdk.LOADER_UPGRADEABLE, data: Buffer.from([7, 0, 0, 0, 0]), keys })],
    ["an extra account", new TransactionInstruction({ programId: sdk.LOADER_UPGRADEABLE, data: Buffer.from([7, 0, 0, 0]), keys: [...keys, keys[0]!] })],
    ["an authority that is not the vault", new TransactionInstruction({ programId: sdk.LOADER_UPGRADEABLE, data: Buffer.from([7, 0, 0, 0]), keys: [keys[0]!, keys[2]!, keys[1]!] })],
    // V7 r4 simple: tag 4 is allowed only as the key move to a vault (4 accounts); this 3-account one is refused
    ["tag 4 (SetAuthority) not in the key-move shape", new TransactionInstruction({ programId: sdk.LOADER_UPGRADEABLE, data: Buffer.from([4, 0, 0, 0]), keys })],
  ] as const) {
    const r = sdk.describeExecSteps(view([ix]), vault);
    assert.equal(r.unread, 1, why);
    assert.match(r.steps[0]!, why.startsWith("tag 4") ? /^step 1: ✗ A loader SetAuthority \(tag 4\) not in the one shape/ : /^step 1: ⚠ cannot read: program BPFLoaderUpgradeab1e/, why);
  }
  const prog = pk(0x23), up = sdk.decodeExecPayload5(sdk.vaultUpgradePayload5({ programData: sdk.programDataPda(prog), program: prog, buffer: pk(0x24), spill: pk(0x25), vault, bufferHash: new Uint8Array(32) }).payload);
  const u = sdk.describeExecSteps(up, vault);
  assert.match(u.steps[0]!, new RegExp(`^step 1: Upgradeable Loader Upgrade \\(tag 3\\) on program ${prog.toBase58()} from buffer ${pk(0x24).toBase58()}`));
});

test("x3_unknown_step_says_cannot_read", () => {
  const r = sdk.describeExecSteps(view([new TransactionInstruction({ programId: pk(0x5e), keys: [], data: Buffer.from([1]) })]), vault);
  assert.deepEqual([r.steps[0], r.unread], [`step 1: ⚠ cannot read: program ${pk(0x5e).toBase58()} (0 accounts, 1 bytes)`, 1]);
});

test("c2_01_upgrade_names_hash_and_spill: two Upgrades that differ only in the committed hash or the spill read differently, in full", () => {
  const prog = pk(0x23), buffer = pk(0x24), spill = pk(0x25), hash = new Uint8Array(32).fill(0xa1);
  const up = (o: { spill?: PublicKey; hash?: Uint8Array }) => sdk.describeExecSteps(sdk.decodeExecPayload5(sdk.vaultUpgradePayload5({ programData: sdk.programDataPda(prog), program: prog, buffer,
    spill: o.spill ?? spill, vault, bufferHash: o.hash ?? hash }).payload), vault);
  const a = up({}), b = up({ spill: pk(0x26) }), c = up({ hash: new Uint8Array(32).fill(0xa2) });
  assert.equal(a.unread, 0);
  assert.ok(a.steps[0]!.includes(`spill account ${spill.toBase58()}`), a.steps[0]);
  assert.ok(a.steps[0]!.includes(Buffer.from(hash).toString("hex")), a.steps[0]);
  assert.ok(a.steps[0]!.includes(`ProgramData ${sdk.programDataPda(prog).toBase58()}`), a.steps[0]);
  assert.notEqual(a.steps[0], b.steps[0], "another spill reads differently");
  assert.notEqual(a.steps[0], c.steps[0], "another hash reads differently");
  assert.deepEqual(a.upgrades.map((u) => [u.program.toBase58(), u.buffer.toBase58(), u.spill.toBase58(), Buffer.from(u.hash).toString("hex")]),
    [[prog.toBase58(), buffer.toBase58(), spill.toBase58(), Buffer.from(hash).toString("hex")]]);
  // the same step with no upgrade-table entry for its buffer commits no code: not read (the program refuses it at execute)
  const keys = sdk.decodeExecPayload5(sdk.vaultUpgradePayload5({ programData: sdk.programDataPda(prog), program: prog, buffer, spill, vault, bufferHash: hash }).payload).keys;
  const bare = sdk.describeExecSteps(sdk.decodeExecPayload5(sdk.encodeGovPayload5(keys, 7, [0, 1, 2, 3, 4, 5, 6], Uint8Array.of(3, 0, 0, 0), undefined, sdk.UPGRADE_DECLARED_SOL)), vault);
  assert.deepEqual([bare.unread, bare.upgrades.length], [1, 0]);
  assert.match(bare.steps[0]!, /cannot read/);
});

test("c2_01_check_upgrade_buffer: the buffer as the program checks it, owner, authority and the hash of all its bytes", () => {
  const code = Uint8Array.from([1, 2, 3, 0, 0]);
  const acct = (auth: PublicKey | null, bytes = code, owner = sdk.LOADER_UPGRADEABLE) => {
    const d = new Uint8Array(sdk.LOADER_BUFFER_META + bytes.length); d[0] = 1; if (auth) { d[4] = 1; d.set(auth.toBytes(), 5); } d.set(bytes, sdk.LOADER_BUFFER_META);
    return { data: d, owner };
  };
  const full = sdk.bufferHashes(acct(vault).data).full;
  const ok = sdk.checkUpgradeBuffer(acct(vault), vault, full);
  assert.ok(ok.ok);
  assert.equal(Buffer.from((ok as { verify: Uint8Array }).verify).toString("hex"), Buffer.from(sdk.bufferHashes(acct(vault).data).verify).toString("hex"));
  for (const [why, a, want] of [
    ["missing", null, /could not be read/],
    ["another owner", acct(vault, code, sdk.SYSTEM_PROGRAM), /not a loader buffer/],
    ["another authority", acct(pk(0x31)), /not a loader buffer/],
    ["no authority", acct(null), /not a loader buffer/],
    ["one byte changed", acct(vault, Uint8Array.from([1, 2, 4, 0, 0])), /now hashes to/],
    ["padding dropped", acct(vault, Uint8Array.from([1, 2, 3])), /now hashes to/],
  ] as const) {
    const r = sdk.checkUpgradeBuffer(a, vault, full);
    assert.equal(r.ok, false, why);
    assert.match((r as { why: string }).why, want, why);
  }
});

test("r16 L3: describeExecSteps shows explicit live rent and never infers it from the signed declaration at both rents", () => {
  for (const r of [
    { name: "6960x2", rate: 6960 * 2 },
    { name: "2575x1", rate: 2575 },
  ] as const) {
    for (const prog of [sdk.TOKEN_PROGRAM, sdk.TOKEN_2022_PROGRAM]) {
      const sz = sdk.tokenAccountSize(prog);
      const liveRent = BigInt((128 + sz) * r.rate);
      const plan = sdk.paymentPlan(vault, [{ to: dst, amount: 42n }], { mint, decimals: 6, program: prog }, liveRent);
      const { payload } = sdk.encodeExecPayload5(vault, plan.ixs, { limits: plan.limits, declare: plan.declare });
      const decoded = sdk.decodeExecPayload5(payload);
      const desc = sdk.describeExecSteps(decoded, vault, { tokenRentLamports: liveRent });
      assert.equal(desc.unread, 0, `${r.name} ${sz}`);
      assert.equal(
        desc.steps[0],
        `step 1: Create ATA for ${dst.toBase58()} (mint ${mint.toBase58()}), rent ${liveRent} lamports from the vault`,
        `${r.name} ${sz}: approval step text must match signed declaration rent`,
      );
      // Multi-recipient batch paymentPlan: each ATA step prints the same per-ATA live rent
      const dst2 = pk(0x19);
      const batch = sdk.paymentPlan(vault, [{ to: dst, amount: 10n }, { to: dst2, amount: 20n }], { mint, decimals: 6, program: prog }, liveRent);
      const batchDec = sdk.decodeExecPayload5(sdk.encodeExecPayload5(vault, batch.ixs, { limits: batch.limits, declare: batch.declare }).payload);
      const batchDesc = sdk.describeExecSteps(batchDec, vault, { tokenRentLamports: () => liveRent });
      assert.equal(batchDesc.unread, 0);
      assert.equal(batchDesc.steps[0], `step 1: Create ATA for ${dst.toBase58()} (mint ${mint.toBase58()}), rent ${liveRent} lamports from the vault`);
      assert.equal(batchDesc.steps[2], `step 3: Create ATA for ${dst2.toBase58()} (mint ${mint.toBase58()}), rent ${liveRent} lamports from the vault`);
    }
  }
});

for (const rate of [6960 * 2, 2575]) {
  test(`r16 lows2 [${rate}]: unread filled SOL and declaration surplus never become ATA rent`, () => {
    const rent = BigInt((128 + 165) * rate);
    const plan = sdk.paymentPlan(vault, [{ to: dst, amount: 42n }], { mint, decimals: 6, program: sdk.TOKEN_PROGRAM }, rent);
    const extra = 10_000_000n;
    const sol = SystemProgram.transfer({ fromPubkey: vault, toPubkey: hook, lamports: extra });
    const decoded = sdk.decodeExecPayload5(sdk.encodeExecPayload5(vault, [...plan.ixs, sol], {
      limits: new Map([[vault.toBase58(), rent + extra]]),
      declare: new Map([[sdk.NATIVE_MINT.toBase58(), rent + extra], [mint.toBase58(), 42n]]),
    }).payload);
    decoded.fills = [{ ix: 2, offset: 4, length: 8 }];
    const desc = sdk.describeExecSteps(decoded, vault);
    assert.equal(desc.unread, 1);
    assert.match(desc.steps[0]!, /rent read from chain/);
    assert.doesNotMatch(desc.steps[0]!, /rent \d+ lamports/);
    const explicit = sdk.describeExecSteps(decoded, vault, { tokenRentLamports: rent });
    assert.match(explicit.steps[0]!, new RegExp(`rent ${rent} lamports`));
    // Even fully readable steps cannot prove a declaration cap is the amount charged.
    decoded.fills = [];
    assert.match(sdk.describeExecSteps(decoded, vault).steps[0]!, /rent read from chain/);
    // No declaration also means no invented formula amount.
    assert.match(sdk.describeExecSteps(view(plan.ixs), vault).steps[0]!, /rent read from chain/);
  });
}

// V7 r2 (reviewer C, Medium): pool pause / resume / fee wallet steps read in the site card's words when the pool program is
// set, checked against the Config as read; without it, or for a Config naming another vault, they are ✗ and unread.
test("v7r2_grok_c_pool_gov_steps: read in words with the pool program; unread (✗) without it or for another vault", () => {
  const POOL = pk(0x70), cfg = sdk.poolConfigPda(POOL);
  const wallet = pk([...Array(255).keys()].map((v) => v + 1).find((v) => PublicKey.isOnCurve(new Uint8Array(32).fill(v)))!);
  const config = (gov: PublicKey) => { const c = new Uint8Array(256); c[0] = 2; c.set(gov.toBytes(), 8); return { owner: POOL, data: c }; };
  const step = (data: number[], extra: PublicKey[] = []) => new TransactionInstruction({ programId: POOL, data: Buffer.from(data),
    keys: [{ pubkey: cfg, isSigner: false, isWritable: true }, { pubkey: vault, isSigner: true, isWritable: false }, ...extra.map((pubkey) => ({ pubkey, isSigner: false, isWritable: false }))] });
  const wallets = new Map([[wallet.toBase58(), { owner: SystemProgram.programId, data: new Uint8Array(0) }]]);
  const ok = sdk.describeExecSteps(view([step([57]), step([66, ...wallet.toBytes()], [wallet])]), vault, { pool: { program: POOL, config: config(vault), wallets } });
  assert.equal(ok.unread, 0);
  assert.equal(ok.steps[0], `step 1: Pause pool deposits: pool program ${POOL.toBase58()}, Config ${cfg.toBase58()}`);
  assert.match(ok.steps[1]!, new RegExp(`^step 2: Set the pool fee wallet: each note action's fee \\(0.0001 SOL at launch\\) goes to ${wallet.toBase58()} from when this lands; now they go to the pool Float`));
  const other = sdk.describeExecSteps(view([step([58])]), vault, { pool: { program: POOL, config: config(pk(0x71)) } });
  assert.equal(other.unread, 1);
  assert.match(other.steps[0]!, /✗ Resume pool deposits.*takes a resume only from/);
  const none = sdk.describeExecSteps(view([step([57])]), vault);
  assert.equal(none.unread, 1);
  assert.match(none.steps[0]!, /✗ a pool governance step \(op 57\).*no pool program is set/);
  const pda = sdk.describeExecSteps(view([step([66, ...cfg.toBytes()], [cfg])]), vault, { pool: { program: POOL, config: config(vault) } });
  assert.equal(pda.unread, 1, "a program-derived fee wallet is refused by the pool");
});

// Round 5 (reviewer S2-L2): a decoded step's data may be a plain Uint8Array (the browser, kit decoders). Kills a revert of
// D4-M1 (payload.ts readPayStep back to Buffer methods) and the loader read in describeExecSteps.
test("plain Uint8Array step data: readPayStep and describeExecSteps read it like a Buffer", () => {
  const plain = (ix: TransactionInstruction) => Object.assign(ix, { data: new Uint8Array(ix.data) as unknown as Buffer });
  const pay = plain(SystemProgram.transfer({ fromPubkey: vault, toPubkey: dst, lamports: 7n }));
  assert.equal(Buffer.isBuffer(pay.data), false);
  const s = sdk.readPayStep(pay, vault);
  assert.equal(s?.kind, "sol");
  assert.equal((s as { amount: bigint }).amount, 7n);
  const loaderIx = plain(new TransactionInstruction({ programId: sdk.LOADER_UPGRADEABLE, data: Buffer.from([5, 0, 0, 0]), keys: [] }));
  assert.doesNotThrow(() => sdk.describeExecSteps(view([pay, loaderIx]), vault));
  assert.equal(sdk.describeExecSteps(view([pay]), vault).unread, 0);
});
