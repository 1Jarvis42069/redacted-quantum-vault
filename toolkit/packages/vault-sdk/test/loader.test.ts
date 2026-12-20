// The governance vault's loader payloads and buffer hashes (src/loader.ts; ONE-PUSH-DESIGN-v4.md 1.17).
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey, SystemProgram } from "@solana/web3.js";
import { sha256 } from "@noble/hashes/sha256";
import { LOADER_UPGRADEABLE, NATIVE_MINT, UPGRADE_DECLARED_SOL, SYSVAR_CLOCK, SYSVAR_RENT, bufferHashes, decodeExecPayload5, decodeLoaderAccount, hatchOutPayload5, programDataPda, vaultUpgradePayload5, encodeGovPayload5, encodeExecPayload5, loneUpgrade, loneUpgradeWords, matchedLoneUpgrade, roughBoundWords, unboundedWords, UNBOUNDED_SOL } from "../src/index.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const bufferAccount = (authority: PublicKey | null, bytes: number[]) => Uint8Array.from([1, 0, 0, 0, authority ? 1 : 0, ...(authority ? authority.toBytes() : new Uint8Array(32)), ...bytes]);

test("bufferHashes: solana-verify drops trailing zero bytes only; the vault program hashes them all", () => {
  // Golden vector: sha256("abc") (FIPS 180-2 appendix B.1), the program bytes "abc" followed by 5 zero bytes.
  const h = bufferHashes(bufferAccount(pk(1), [0x61, 0x62, 0x63, 0, 0, 0, 0, 0]));
  assert.equal(hex(h.verify), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(hex(h.full), hex(sha256(Uint8Array.from([0x61, 0x62, 0x63, 0, 0, 0, 0, 0]))));
  assert.equal(h.length, 8); assert.equal(h.trailingZeros, 5);
  // Zeros inside stay; the 37-byte header is never hashed.
  const inner = bufferHashes(bufferAccount(pk(2), [0x61, 0, 0x62, 0]));
  assert.equal(hex(inner.verify), hex(sha256(Uint8Array.from([0x61, 0, 0x62])))); assert.equal(inner.trailingZeros, 1);
  const none = bufferHashes(bufferAccount(pk(3), [0x61, 0x62, 0x63]));
  assert.equal(hex(none.verify), hex(none.full));
});

test("hatch out: one SetAuthorityChecked (tag 7), the target signs; Upgrade: tag 3 with its upgrade-table entry", () => {
  const program = pk(9), pd = programDataPda(program), vault = pk(7), target = pk(8);
  const out = hatchOutPayload5({ programData: pd, vault, target });
  const want = [5, 4, ...pd.toBytes(), ...vault.toBytes(), ...target.toBytes(), ...LOADER_UPGRADEABLE.toBytes(), 0b01, 0b10, 0b10, 0b00,
    1, 3, 3, 0, 1, 2, 4, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  assert.deepEqual([...out.payload], want);
  const d = decodeExecPayload5(out.payload);
  assert.equal(d.ixs.length, 1); assert.ok(d.ixs[0]!.programId.equals(LOADER_UPGRADEABLE)); assert.deepEqual(d.upgradeTable, []);
  assert.throws(() => hatchOutPayload5({ programData: pd, vault, target: vault }), /the vault itself/);
  const hash = new Uint8Array(32).fill(0xab), buffer = pk(5), spill = pk(6);
  const up = vaultUpgradePayload5({ programData: pd, program, buffer, spill, vault, bufferHash: hash });
  const u = decodeExecPayload5(up.payload);
  assert.deepEqual(u.ixs[0]!.keys.map((k) => k.pubkey.toBase58()), [pd, program, buffer, spill, SYSVAR_RENT, SYSVAR_CLOCK, vault].map((k) => k.toBase58()));
  assert.equal(u.upgrades, 1); assert.equal(u.upgradeTable[0]!.key, 2); assert.equal(hex(u.upgradeTable[0]!.hash), hex(hash));
  assert.throws(() => vaultUpgradePayload5({ programData: pk(4), program, buffer, spill, vault, bufferHash: hash }), /not the program's/);
});

test("owner 11-22 (P5): an Upgrade declares SOL (the buffer's lamports go to the spill), unbounded as the program's test; the hatch out declares nothing", () => {
  const program = pk(9), pd = programDataPda(program), vault = pk(7);
  const up = decodeExecPayload5(vaultUpgradePayload5({ programData: pd, program, buffer: pk(5), spill: pk(6), vault, bufferHash: new Uint8Array(32) }).payload);
  assert.deepEqual([...up.declaration], [[NATIVE_MINT.toBase58(), (1n << 64n) - 1n]]);
  assert.equal(UPGRADE_DECLARED_SOL, (1n << 64n) - 1n);
  assert.equal(decodeExecPayload5(hatchOutPayload5({ programData: pd, vault, target: pk(8) }).payload).declaration.size, 0);
});

test("decodeLoaderAccount: buffer, program, ProgramData with and without an authority", () => {
  const b = decodeLoaderAccount(bufferAccount(pk(1), [1, 2]));
  assert.ok(b.kind === "buffer" && b.authority!.equals(pk(1)) && b.bytes.length === 2);
  const p = decodeLoaderAccount(Uint8Array.from([2, 0, 0, 0, ...pk(3).toBytes()]));
  assert.ok(p.kind === "program" && p.programData.equals(pk(3)));
  const slot = new Uint8Array(8); new DataView(slot.buffer).setBigUint64(0, 524_507_720n, true);
  const pd = decodeLoaderAccount(Uint8Array.from([3, 0, 0, 0, ...slot, 1, ...pk(4).toBytes(), 0xee]));
  assert.ok(pd.kind === "programdata" && pd.slot === 524_507_720n && pd.authority!.equals(pk(4)) && pd.bytes.length === 1);
  const imm = decodeLoaderAccount(Uint8Array.from([3, 0, 0, 0, ...slot, 0, ...new Uint8Array(32)]));
  assert.ok(imm.kind === "programdata" && imm.authority === null);
  assert.throws(() => decodeLoaderAccount(Uint8Array.of(9, 0, 0, 0)), /not a loader account/);
});

test("hatchOutExecuteIx: the hatch target signs the execute, nothing else but the vault may", async () => {
  const { hatchOutExecuteIx, configPda, vaultPda } = await import("../src/index.ts");
  const config = configPda(new Uint8Array(32).fill(3)), vault = vaultPda(config), target = pk(8), pd = programDataPda(pk(9));
  const keys = hatchOutPayload5({ programData: pd, vault, target }).keys;
  const { ix, target: t } = hatchOutExecuteIx({ config, vault, idx: 1n, recipient: pk(6), keys });
  assert.ok(t.equals(target));
  assert.deepEqual(ix.keys.filter((k) => k.isSigner).map((k) => k.pubkey.toBase58()), [target.toBase58()]); // the vault signs by seeds inside, never here
  assert.ok(ix.keys[5 + 2]!.pubkey.equals(target));
  assert.throws(() => hatchOutExecuteIx({ config, vault, idx: 1n, recipient: pk(6), keys: keys.map((k) => ({ ...k, isSigner: k.pubkey.equals(vault) })) }), /exactly one signer/);
});

test("audit r21 C3 (program F6): the SDK builds unbounded SOL only on a lone Upgrade, and words it without the number", () => {
  const program = pk(9), pd = programDataPda(program), vault = pk(7);
  const up = decodeExecPayload5(vaultUpgradePayload5({ programData: pd, program, buffer: pk(5), spill: pk(6), vault, bufferHash: new Uint8Array(32) }).payload);
  assert.equal(loneUpgrade(up.ixs), true);
  const hk = hatchOutPayload5({ programData: pd, vault, target: pk(8) });
  assert.equal(loneUpgrade(decodeExecPayload5(hk.payload).ixs), false);
  assert.throws(() => encodeGovPayload5(hk.keys, 3, [0, 1, 2], Uint8Array.of(7, 0, 0, 0), undefined, UPGRADE_DECLARED_SOL), /only on a lone program upgrade/);
  assert.doesNotThrow(() => encodeGovPayload5(hk.keys, 3, [0, 1, 2], Uint8Array.of(7, 0, 0, 0), undefined, 5n));
  const pay = SystemProgram.transfer({ fromPubkey: vault, toPubkey: pk(6), lamports: 1n });
  assert.throws(() => encodeExecPayload5(vault, [pay], { declare: new Map([[NATIVE_MINT.toBase58(), UPGRADE_DECLARED_SOL]]) }), /only on a lone program upgrade/);
  // audit r21-check C7 (program P1): unbounded SOL starts at 10^18, so u64::MAX - 1 is refused too and 10^18 - 1 is a number
  assert.throws(() => encodeExecPayload5(vault, [pay], { declare: new Map([[NATIVE_MINT.toBase58(), UPGRADE_DECLARED_SOL - 1n]]) }), /only on a lone program upgrade/);
  assert.doesNotThrow(() => encodeExecPayload5(vault, [pay], { declare: new Map([[NATIVE_MINT.toBase58(), UNBOUNDED_SOL - 1n]]) }));
  assert.equal(loneUpgrade([...up.ixs, pay]), false);
  for (const l of [true, false, null]) assert.doesNotMatch(unboundedWords(NATIVE_MINT, "SOL", l), /18446744073709551615|18,446,744,073/);
  assert.match(unboundedWords(NATIVE_MINT, "SOL", false), /fails at execute/);
  assert.equal(loneUpgradeWords(true), "upgrade (any amount of SOL is allowed only for a lone upgrade)");
  assert.equal(loneUpgradeWords(null), "cannot check the payload; this fails unless it is a lone upgrade");
  assert.match(loneUpgradeWords(false), /fails at execute/);
  const raw = vaultUpgradePayload5({ programData: pd, program, buffer: pk(5), spill: pk(6), vault, bufferHash: new Uint8Array(32) }).payload;
  assert.equal(matchedLoneUpgrade(raw, sha256(raw)), true);
  assert.equal(matchedLoneUpgrade(raw, sha256(Uint8Array.of(1))), null);
  const transfer = encodeExecPayload5(vault, [pay], { declare: new Map([[NATIVE_MINT.toBase58(), 1n]]) }).payload;
  assert.equal(matchedLoneUpgrade(transfer, sha256(transfer)), false);
  const MAX = (1n << 64n) - 1n;
  assert.equal(roughBoundWords(pk(3), MAX, "TOK"), "any amount (rough bound, far above what it moves) of TOK");
  assert.equal(roughBoundWords(NATIVE_MINT, 5000n, "SOL (lamports)"), "5,000 of SOL (lamports) any amount (rough bound, far above what it moves)");
  assert.doesNotMatch(roughBoundWords(pk(3), MAX, "TOK"), /18446744073709551615|18,446,744,073/);
});

// ---- SIMD-0433 (audit-loop/v7/SIMD-0433-IMPACT.md S-0433-1) ----
import { CPI_GROWTH_LIMIT, FEATURE_PROGRAM, LOADER_BUFFER_META, LOADER_PROGRAMDATA_META, MIN_EXTEND_BYTES, SIMD_0433_FEATURE, decodeRent, extendProgramIx, fetchRent, preExtendIxs, rentExempt as rentAt, simd0433Active, upgradePlan as planAt, upgradePlanWords, type Rent } from "../src/index.ts";
const GENESIS: Rent = { lamportsPerByteYear: 3_480n, exemptionThreshold: 2.0 }, MAINNET: Rent = { lamportsPerByteYear: 2_575n, exemptionThreshold: 1.0 };
const rentExempt = (n: number) => rentAt(n, GENESIS), upgradePlan = (o: Omit<Parameters<typeof planAt>[0], "rent">) => planAt({ ...o, rent: GENESIS });
const PD = (code: number) => LOADER_PROGRAMDATA_META + code, BUF = (code: number) => LOADER_BUFFER_META + code;
test("S-0433-1 upgradePlan: a vault (CPI) upgrade needs a top-level extend only past 10,240 bytes of growth; the spill gets the buffer's SOL and a shrink's refund", () => {
  assert.equal(CPI_GROWTH_LIMIT, 10_240); assert.equal(rentExempt(0), 128n * 6960n);
  const at = (now: number, next: number, simd0433 = true, cpi = true) => upgradePlan({ programDataLen: PD(now), bufferLen: BUF(next), cpi, simd0433 });
  let p = at(100_000, 110_240);
  assert.equal(p.growth, 10_240); assert.equal(p.extend, 0, "exactly the CPI limit: paid from the buffer");
  assert.equal(p.growthRent, rentExempt(PD(110_240)) - rentExempt(PD(100_000)));
  assert.equal(p.spillGets, rentExempt(BUF(110_240)) - p.growthRent);
  p = at(100_000, 110_241);
  assert.equal(p.extend, 10_241, "one byte past: the extend covers the whole growth"); assert.equal(p.growthRent, 0n);
  assert.equal(p.spillGets, rentExempt(BUF(110_241)), "the extend paid the growth: the buffer's SOL all goes to spill");
  assert.equal(at(100_000, 400_000).extend, 300_000);
  assert.equal(at(100_000, 400_000, true, false).extend, 0, "a top-level upgrade under 0433 needs none");
  p = at(200_000, 150_000);
  assert.equal(p.growth, -50_000); assert.equal(p.extend, 0);
  assert.equal(p.spillGets, rentExempt(BUF(150_000)) + rentExempt(PD(200_000)) - rentExempt(PD(150_000)), "shrink: the rent above the new size is refunded");
  // the old loader (a 4.2.2 localnet): any growth needs the extend, at least 10,240; no shrink refund
  assert.equal(at(100_000, 100_064, false).extend, MIN_EXTEND_BYTES);
  assert.equal(at(100_000, 100_064, false, false).extend, MIN_EXTEND_BYTES);
  assert.equal(at(200_000, 150_000, false).spillGets, rentExempt(BUF(150_000)));
  assert.equal(upgradePlan({ programDataLen: PD(10), bufferLen: BUF(10), programDataLamports: 5n + rentExempt(PD(10)), bufferLamports: 7n, cpi: true, simd0433: true }).spillGets, 12n, "known balances are used");
  assert.match(upgradePlanWords(at(100_000, 110_241), (l) => `${l}L`), /first a top-level ExtendProgram of 10,241 bytes must land in an earlier block .*or the execute fails/);
  assert.match(upgradePlanWords(at(200_000, 150_000), (l) => `${l}L`), /^The upgrade shrinks the program's code space by 50,000 bytes/);
});
test("S-0433-1 extendProgramIx: loader tag 6 with a u32 size; ProgramData, program, System, payer signing; never under 10,240", () => {
  const program = pk(9), payer = pk(4), ix = extendProgramIx(program, payer, 20_000);
  assert.ok(ix.programId.equals(LOADER_UPGRADEABLE));
  assert.deepEqual([...ix.data], [6, 0, 0, 0, 0x20, 0x4e, 0, 0]);
  assert.deepEqual(ix.keys.map((k) => [k.pubkey.toBase58(), k.isSigner, k.isWritable]), [[programDataPda(program).toBase58(), false, true], [program.toBase58(), false, true], [SystemProgram.programId.toBase58(), false, false], [payer.toBase58(), true, true]]);
  assert.throws(() => extendProgramIx(program, payer, 10_239), /at least 10240/);
  assert.equal(preExtendIxs(program, payer, upgradePlan({ programDataLen: PD(1), bufferLen: BUF(2), cpi: true, simd0433: true })).length, 0);
  assert.equal(preExtendIxs(program, payer, upgradePlan({ programDataLen: PD(1), bufferLen: BUF(20_000), cpi: true, simd0433: true })).length, 1);
});
test("S-0433-1 simd0433Active: the feature account, owned by the feature program, holding Some(slot)", async () => {
  const r = (a: { data: Uint8Array; owner: PublicKey } | null) => ({ getAccountInfo: async (k: PublicKey) => (k.equals(SIMD_0433_FEATURE) ? a : null) });
  const some = Uint8Array.of(1, 0, 0x14, 0xa2, 0x1c, 0, 0, 0, 0);
  assert.equal(await simd0433Active(r({ data: some, owner: FEATURE_PROGRAM })), true);
  assert.equal(await simd0433Active(r(null)), false, "4.2.2 localnet: no account");
  assert.equal(await simd0433Active(r({ data: Uint8Array.of(0), owner: FEATURE_PROGRAM })), false, "pending: None");
  assert.equal(await simd0433Active(r({ data: some, owner: pk(3) })), false, "not the feature program's");
  await assert.rejects(simd0433Active({ getAccountInfo: async () => { throw new Error("rpc down"); } }), /rpc down/);
});
test("S-0433-1 fix 2 / SIMD-0433 report F-4: the spill is never the vault itself (the program refuses it at Propose); there is no override", () => {
  const program = pk(9), vault = pk(7), o = { programData: programDataPda(program), program, buffer: pk(5), spill: vault, vault, bufferHash: new Uint8Array(32) };
  assert.throws(() => vaultUpgradePayload5(o), /spill account cannot be the vault itself: the vault program refuses an Upgrade whose spill is the vault/);
  assert.throws(() => vaultUpgradePayload5({ ...o, spillVaultChosen: true } as typeof o), /cannot be the vault itself/, "the old override is gone");
  assert.ok(vaultUpgradePayload5({ ...o, spill: pk(4) }).payload.length > 0);
});
test("SIMD-0433 report F-2: rent is the cluster's (Rent sysvar), not 6,960/byte; mainnet 2,575 x 1.0 reproduces T2-3's spill", async () => {
  // getMinimumBalanceForRentExemption(0) on mainnet = 128 x 2,575 = 329,600; a fresh genesis: 128 x 6,960 = 890,880
  assert.equal(rentAt(0, MAINNET), 329_600n); assert.equal(rentAt(0, GENESIS), 890_880n);
  assert.equal(rentAt(26_912 + 45, MAINNET), 69_743_875n, "T2-3: the ProgramData's rent after the shrink to 26,912 code bytes");
  const sysvar = new Uint8Array(17); const v = new DataView(sysvar.buffer); v.setBigUint64(0, 2_575n, true); v.setFloat64(8, 1.0, true); sysvar[16] = 50;
  assert.deepEqual(decodeRent(sysvar), MAINNET);
  assert.deepEqual(await fetchRent({ getAccountInfo: async (k) => (k.equals(SYSVAR_RENT) ? { data: sysvar } : null) }), MAINNET);
  await assert.rejects(fetchRent({ getAccountInfo: async () => null }), /Rent sysvar could not be read/);
  assert.throws(() => decodeRent(new Uint8Array(8)), /not a Rent sysvar/);
  // T2-3 (simd0433-feature-on results.jsonl): a vault Upgrade shrank a 47,438-byte ProgramData (PD lamports 122,482,450)
  // to 26,912 code bytes from a 26,912 + 37-byte buffer; the spill account got 122,461,850 lamports on chain.
  const t23 = { programDataLen: 47_438, bufferLen: 26_912 + LOADER_BUFFER_META, cpi: true, simd0433: true };
  const known = planAt({ ...t23, programDataLamports: 122_482_450n, bufferLamports: rentAt(26_912 + LOADER_BUFFER_META, MAINNET), rent: MAINNET });
  assert.equal(known.spillGets, 122_461_850n, "with the balances read: the on-chain amount, to the lamport");
  assert.equal(planAt({ ...t23, rent: MAINNET }).spillGets, 122_461_850n, "from rent alone (the site card): the same, as the PD held exactly its rent");
  assert.notEqual(planAt({ ...t23, rent: GENESIS }).spillGets, 122_461_850n, "the old 6,960/byte assumption is wrong on mainnet");
});
