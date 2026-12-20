// owner 11-22 items C5, C6: steps the vault program refuses at execute are refused before propose (src/precheck.ts),
// and the CLI's propose runs the check. Instruction bytes as Token-2022 lays them out (checked against spl-token's
// builders when this was written: InitializeTransferFeeConfig 26/0 with optional keys of 1 or 33 bytes, SetTransferFee
// 26/5, TransferHook Update 36/1, ConfidentialTransfer InitializeMint 27/0, InitializePermanentDelegate 35,
// InitializeMint2 20, SetAuthority 6).
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { stepProblems5, ASSOCIATED_TOKEN_PROGRAM, TOKEN_2022_PROGRAM, TOKEN_PROGRAM, MAX_FEE_BPS, TOKEN_MULTISIG_LEN } from "../src/index.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const vault = pk(7), mint = pk(9), other = pk(11);
const u16 = (v: number) => [v & 255, v >> 8];
const ix = (data: number[], keys: PublicKey[] = [mint, vault], programId = TOKEN_2022_PROGRAM) =>
  new TransactionInstruction({ programId, keys: keys.map((pubkey) => ({ pubkey, isSigner: pubkey.equals(vault), isWritable: true })), data: Buffer.from(data) });
const chain = (accts: Record<string, { data: Uint8Array; owner: PublicKey }> = {}) => ({ getAccountInfo: async (k: PublicKey) => accts[k.toBase58()] ?? null });
const some = (k: PublicKey) => [1, ...k.toBytes()];
const feeInit = (bps: number, auth: number[] = some(vault), withdraw: number[] = [0]) => ix([26, 0, ...auth, ...withdraw, ...u16(bps), 0, 0, 0, 0, 0, 0, 0, 0]);
const check = (ixs: TransactionInstruction[], c = chain()) => stepProblems5(vault, ixs, c);

test("owner 11-22 item C5 (P2): a transfer fee over 10% is refused, created or set; 10% passes", async () => {
  assert.equal(MAX_FEE_BPS, 1000);
  assert.deepEqual(await check([feeInit(1000)]), []);
  assert.deepEqual(await check([feeInit(1000, [0], some(other))]), []);
  assert.match((await check([feeInit(1001)]))[0]!, /transfer fee of 10.01%/);
  assert.match((await check([feeInit(1001, [0], some(other))]))[0]!, /10.01%/); // the rate's offset after two optional keys of either size
  assert.match((await check([feeInit(1001, some(vault), some(other))]))[0]!, /10.01%/);
  assert.deepEqual(await check([ix([26, 5, ...u16(1000), 1, 0, 0, 0, 0, 0, 0, 0])]), []);
  assert.match((await check([ix([26, 5, ...u16(2500), 1, 0, 0, 0, 0, 0, 0, 0])]))[0]!, /fee to 25%/);
});

test("owner 11-22 item C5 (P2): the fee authority may not move from the vault to another key; giving it up passes", async () => {
  assert.match((await check([ix([6, 4, ...some(other)])]))[0]!, /transfer-fee authority from the vault/);
  assert.deepEqual(await check([ix([6, 4, 0])]), []);
  assert.deepEqual(await check([ix([6, 4, ...some(vault)])]), []);
  assert.deepEqual(await check([ix([6, 4, ...some(other)], [mint, other])]), []); // not the vault's to move
});

test("owner 11-22 item C5 (P1), audit r21 C6 (program F4): a mint's hook program never changes, nor goes from none to one; creating with a hook passes", async () => {
  assert.match((await check([ix([36, 1, ...other.toBytes()])]))[0]!, /transfer-hook program/);
  assert.match((await check([ix([36, 1, ...other.toBytes()])]))[0]!, /nor gives one to a mint that has none/);
  assert.deepEqual(await check([ix([36, 0, ...vault.toBytes(), ...other.toBytes()])]), []);
});

test("audit r21 C6 (program F1, new item 27): a regulated issuer's mint (ext 4, the vault as mint authority and permanent delegate) is touched only by the token program", async () => {
  const ct = ix([27, 0, 0, ...new Array(64).fill(0)]), mint2 = (a: PublicKey) => ix([20, 6, ...a.toBytes(), 0], [mint]);
  const dapp = pk(21), other2 = pk(23);
  const call = (keys: PublicKey[]) => ix([1, 2, 3], keys, dapp);
  // the issuer sets it up and uses it with direct token steps: passes
  const setup = [ct, ix([35, ...vault.toBytes()], [mint]), mint2(vault)];
  assert.deepEqual(await check(setup), []);
  assert.deepEqual(await check([...setup, ix([14, 1, 0, 0, 0, 0, 0, 0, 0, 6], [mint, other, vault]), ix([15, 1, 0, 0, 0, 0, 0, 0, 0, 6], [other, mint, vault])]), []);
  // any other program naming it after that: refused
  assert.match((await check([...setup, call([other2, mint])]))[0]!, /step 4 calls .* only the token program itself/);
  assert.deepEqual(await check([...setup, call([other2])]), []); // not named
  assert.deepEqual(await check([ct, ix([35, ...other.toBytes()], [mint]), mint2(vault), call([mint])]), []); // delegate is not the vault
  assert.deepEqual(await check([ct, ix([35, ...vault.toBytes()], [mint]), mint2(other), call([mint])]), []); // authority is not the vault
  assert.deepEqual(await check([ix([35, ...vault.toBytes()], [mint]), mint2(vault), call([mint])]), []); // no ext 4
  // a mint on chain with ext 4 and both powers with the vault
  const onChain = (auth: PublicKey) => {
    const d = new Uint8Array(166 + 4 + 64 + 4 + 32); d[0] = 1; d.set(auth.toBytes(), 4); d[45] = 1; d[165] = 1;
    d.set([4, 0, 64, 0], 166); d.set([12, 0, 32, 0], 234); d.set(vault.toBytes(), 238);
    return chain({ [mint.toBase58()]: { data: d, owner: TOKEN_2022_PROGRAM } });
  };
  assert.match((await check([call([mint])], onChain(vault)))[0]!, /step 1 calls/);
  assert.deepEqual(await check([call([mint])], onChain(other)), []);
  // renouncing either power: passes; another program later in the same execute is still refused (latched)
  assert.deepEqual(await check([ix([6, 0, 0], [mint, vault])], onChain(vault)), []);
  assert.deepEqual(await check([ix([6, 8, 0], [mint, vault])], onChain(vault)), []);
  assert.match((await check([ix([6, 0, 0], [mint, vault]), call([mint])], onChain(vault)))[0]!, /step 2 calls/);
  // latched (the reviewer two-boundary attack): both powers at an earlier boundary, one given up, then another program
  assert.match((await check([ix([6, 0, ...some(vault)], [mint, other]), ix([6, 0, ...some(other)], [mint, vault]), call([mint])], onChain(other)))[0]!, /step 3 calls/);
  // owner 11-22: the Associated Token program's Create ([] or [0]) and CreateIdempotent ([1]) may name it; RecoverNested
  // ([2]), other data, and the same data to another program may not
  const ata = (data: number[], programId = ASSOCIATED_TOKEN_PROGRAM) => ix(data, [vault, other2, vault, mint], programId);
  for (const d of [[], [0], [1]]) assert.deepEqual(await check([...setup, ata(d)]), [], `ATA [${d}]`);
  for (const d of [[2], [3], [1, 0]]) assert.match((await check([...setup, ata(d)]))[0]!, /step 4 calls ATokenGP/, `ATA [${d}]`);
  for (const d of [[], [0], [1]]) assert.match((await check([...setup, ata(d, dapp)]))[0]!, /step 4 calls/, `another program [${d}]`);
  assert.deepEqual(await check([ata([1])], onChain(vault)), []);
  assert.match((await check([ata([2])], onChain(vault)))[0]!, /step 1 calls/);
});

test("owner 11-22 item C6: a token program's multisig account (355 bytes) in any step is refused; a read that fails refuses", async () => {
  const ms = { data: new Uint8Array(TOKEN_MULTISIG_LEN), owner: TOKEN_PROGRAM };
  const t = ix([3, 1, 0, 0, 0, 0, 0, 0, 0], [mint, other, vault], TOKEN_PROGRAM);
  assert.deepEqual(await check([t]), []);
  assert.match((await check([t], chain({ [other.toBase58()]: ms })))[0]!, /step 1 passes .* multisig account/);
  assert.match((await check([t], chain({ [other.toBase58()]: { ...ms, owner: TOKEN_2022_PROGRAM } })))[0]!, /multisig account/);
  assert.deepEqual(await check([t], chain({ [other.toBase58()]: { data: new Uint8Array(354), owner: TOKEN_PROGRAM } })), []);
  assert.deepEqual(await check([t], chain({ [other.toBase58()]: { ...ms, owner: other } })), []);
  assert.match((await check([t], { getAccountInfo: async () => { throw new Error("down"); } }))[0]!, /could not be read/);
});

test("audit r21 C6 (item 16, program F3): an inherited fee above 10% may be lowered, never raised, and its maximum fee never rises", async () => {
  // a mint on chain with a TransferFeeConfig: older 30% max 500, newer 25% max 400
  const d = new Uint8Array(166 + 4 + 108); d[45] = 1; d[165] = 1; d.set([1, 0, 108, 0], 166);
  const e = 170, dvw = new DataView(d.buffer);
  dvw.setBigUint64(e + 80, 500n, true); dvw.setUint16(e + 88, 3000, true); dvw.setBigUint64(e + 98, 400n, true); dvw.setUint16(e + 106, 2500, true);
  const c = chain({ [mint.toBase58()]: { data: d, owner: TOKEN_2022_PROGRAM } });
  const set = (bps: number, max: bigint) => { const b = new Uint8Array(12); b.set([26, 5]); new DataView(b.buffer).setUint16(2, bps, true); new DataView(b.buffer).setBigUint64(4, max, true); return ix([...b]); };
  assert.deepEqual(await check([set(2000, 400n)], c), []); // lowered
  assert.deepEqual(await check([set(2500, 400n)], c), []); // kept
  assert.deepEqual(await check([set(2500, 100n)], c), []); // maximum lowered
  assert.deepEqual(await check([set(1000, 10_000n)], c), []); // back to 10%: any maximum
  assert.match((await check([set(2600, 400n)], c))[0]!, /raises mint .* transfer fee to 26% \(it was 25%\)/);
  assert.match((await check([set(2500, 401n)], c))[0]!, /maximum transfer fee to 401 \(it was 400\)/);
  // program 4f14e0c fee_within: the pair as a whole, against the start's newer (a lower rate does not buy a higher maximum)
  assert.match((await check([set(1500, 401n)], c))[0]!, /maximum transfer fee to 401 \(it was 400\)/);
  assert.deepEqual(await check([set(1500, 400n), set(2500, 400n)], c), []); // each step against the start, not the step before
  assert.match((await check([set(1001, 400n)]))[0]!, /fee to 10.01%/); // no fee above 10% on chain: none above 10%
  // older above 10%, newer at 5% (a lowering not yet in effect): no newer above 10% (the program's newer.max(10%))
  dvw.setUint16(e + 106, 500, true);
  assert.match((await check([set(1001, 400n)], c))[0]!, /fee to 10.01%: the vault sets no fee above 10%/);
});

test("audit r21 C6: the steps checked are an execute's and a swap's pre block", async () => {
  const { checkedSteps5, encodeExecPayload5, KIND_EXEC, KIND_INTENT, KIND_CONFIG } = await import("../src/index.ts");
  const steps = [ix([36, 1, ...other.toBytes()])];
  const exec = encodeExecPayload5(vault, steps).payload;
  assert.equal(checkedSteps5(KIND_EXEC, exec).length, 1);
  assert.equal(checkedSteps5(KIND_CONFIG, exec).length, 0);
  // a swap intent version 2 with IN_PRIVATE (4) and a pre block
  const routers = [pk(30)], head = [2, 4, ...pk(1).toBytes(), ...pk(2).toBytes(), ...TOKEN_PROGRAM.toBytes(), ...TOKEN_PROGRAM.toBytes(), ...new Array(16).fill(0), 1, ...routers[0]!.toBytes()];
  const intent = Uint8Array.from([...head, ...u16(exec.length), ...exec]);
  const pre = checkedSteps5(KIND_INTENT, intent);
  assert.equal(pre.length, 1);
  assert.match((await check(pre))[0]!, /transfer-hook program/);
  assert.equal(checkedSteps5(KIND_INTENT, Uint8Array.from([2, 0, ...head.slice(2)])).length, 0); // no pre block
});

test("audit r21 (program 4f14e0c heap): more accounts named over all steps than the program's heap holds, or (v5) more writable token accounts, are refused", async () => {
  const { HEAP_MAX_NAMED, HEAP_MAX_WRITABLE_TOKEN5 } = await import("../src/index.ts");
  assert.equal(HEAP_MAX_NAMED, 256); assert.equal(HEAP_MAX_WRITABLE_TOKEN5, 43);
  const memo = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
  const step = (n: number, from = 100) => new TransactionInstruction({ programId: memo, keys: Array.from({ length: n }, (_, j) => ({ pubkey: pk(from + j), isSigner: false, isWritable: false })), data: Buffer.from([]) });
  assert.deepEqual(await check(Array.from({ length: 16 }, () => step(16))), []); // 256 named
  assert.match((await check([...Array.from({ length: 15 }, () => step(16)), step(17)]))[0]!, /name 257 accounts in all.*at most 256/);
  assert.deepEqual(await stepProblems5(vault, [...Array.from({ length: 15 }, () => step(16)), step(17)], chain(), 4).then((p) => p.length), 1); // v4 too
  // writable token accounts (on chain) in a v5 execute
  const tokAcc = (owner = TOKEN_PROGRAM, len = 165) => ({ data: new Uint8Array(len), owner });
  const keysN = (n: number) => Array.from({ length: n }, (_, j) => pk(120 + j));
  const accts = (n: number, a = tokAcc()) => Object.fromEntries(keysN(n).map((k) => [k.toBase58(), a]));
  const w = (n: number, writable = true) => new TransactionInstruction({ programId: TOKEN_PROGRAM, keys: keysN(n).map((pubkey) => ({ pubkey, isSigner: false, isWritable: writable })), data: Buffer.from([]) });
  assert.deepEqual(await check([w(43)], chain(accts(43))), []);
  assert.match((await check([w(44)], chain(accts(44))))[0]!, /changes 44 token accounts.*at most 43/);
  assert.deepEqual(await stepProblems5(vault, [w(44)], chain(accts(44)), 4), []); // the v4 path keeps no per-key record
  assert.deepEqual(await check([w(44, false)], chain(accts(44))), []); // read only
  assert.deepEqual(await check([w(44)], chain(accts(44, { data: new Uint8Array(82), owner: TOKEN_PROGRAM }))), []); // mints, not token accounts
  const ext = tokAcc(TOKEN_2022_PROGRAM, 170); ext.data[165] = 2;
  assert.match((await check([w(44)], chain(accts(44, ext))))[0]!, /changes 44 token accounts/); // a Token-2022 account with extensions
  assert.deepEqual(await check([w(44)], chain(accts(44, tokAcc(other)))), []); // not a token program's
});

test("audit r21-check C3 (reviewer L): the mint authority and the permanent delegate are latched each on its own, as the program's PRE_MINT_AUTH and delegate bit", async () => {
  const dapp = pk(21), call = (keys: PublicKey[]) => ix([1, 2, 3], keys, dapp);
  // a mint on chain with ext 4, the vault its mint authority, `del` its permanent delegate
  const onChain = (del: PublicKey, auth = vault) => {
    const d = new Uint8Array(166 + 4 + 64 + 4 + 32); d[0] = 1; d.set(auth.toBytes(), 4); d[45] = 1; d[165] = 1;
    d.set([4, 0, 64, 0], 166); d.set([12, 0, 32, 0], 234); d.set(del.toBytes(), 238);
    return chain({ [mint.toBase58()]: { data: d, owner: TOKEN_2022_PROGRAM } });
  };
  // never both at one boundary: the authority at the start, given up in step 1, the delegate gained in step 2 (68 at execute)
  assert.match((await check([ix([6, 0, 0], [mint, vault]), ix([6, 8, ...some(vault)], [mint, other]), call([mint])], onChain(other)))[0]!, /step 3 calls .*\(each now or at an earlier step/);
  // the other order: the delegate gained, then the authority given up
  assert.match((await check([ix([6, 8, ...some(vault)], [mint, other]), ix([6, 0, 0], [mint, vault]), call([mint])], onChain(other)))[0]!, /step 3 calls/);
  // the delegate latched from the start, given up in step 1, the authority gained in step 2
  assert.match((await check([ix([6, 8, ...some(other)], [mint, vault]), ix([6, 0, ...some(vault)], [mint, other]), call([mint])], onChain(vault, other)))[0]!, /step 3 calls/);
  // only one of the two ever with the vault: passes
  assert.deepEqual(await check([ix([6, 0, 0], [mint, vault]), call([mint])], onChain(other)), []);
  assert.deepEqual(await check([ix([6, 8, ...some(vault)], [mint, other]), call([mint])], chain()), []); // no ext 4 on chain (not read)
});
