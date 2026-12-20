// trader-cli `jupiter` (jupiter-route.ts): a Jupiter route from a fixture file (no network in these tests) wrapped in
// TRADE as a v0 transaction with lookup tables; the API is reached (and learns the pocket's address) only with
// --allow-jupiter-api; Token-2022 mints, malformed routes and routes deeper than TRADE can carry are refused; nothing
// is sent unsimulated. Fake chain only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey, type AddressLookupTableAccount, type TransactionInstruction } from "@solana/web3.js";
import * as sdk from "../src/index.ts";
import { runTraderCli, type Simulation, type TraderDeps } from "../src/trader-cli.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const program = pk(0x50), vault = pk(0x51), trader = pk(0x52), usdc = pk(0x60), bonk = pk(0x61), amm = pk(0x62), alt = pk(0x63);
const id = sdk.pocketId("desk"), { state, auth } = sdk.tradePocketPdas({ program, owner: vault, id });
const usdcAcc = sdk.pocketAta(auth, usdc), bonkAcc = sdk.pocketAta(auth, bonk);
const altAddrs = Array.from({ length: 32 }, (_, i) => pk(0x90 + i));
type Acc = { data: Buffer; owner: PublicKey; lamports: number };

function stateAcc(): Acc {
  const d = Buffer.alloc(sdk.TP_POCKET_LEN);
  d.write("TPOCKET1", 0); vault.toBuffer().copy(d, 8); trader.toBuffer().copy(d, 40); auth.toBuffer().copy(d, 72);
  d[106] = 1; d[107] = 2; Buffer.from(id).copy(d, 108); sdk.JUPITER.toBuffer().copy(d, 140);
  [usdcAcc, bonkAcc].forEach((a, i) => a.toBuffer().copy(d, 396 + 32 * i));
  d[674] = sdk.RISK_UNPRICED_OK; // 8cb5d74: a pocket without a price check trades only with this flag
  return { data: d, owner: program, lamports: 1 };
}
const tokAcc = (mint: PublicKey): Acc => { const d = Buffer.alloc(165); mint.toBuffer().copy(d, 0); auth.toBuffer().copy(d, 32); d.writeBigUInt64LE(5000n, 64); return { data: d, owner: sdk.TOKEN_PROGRAM, lamports: 1 }; };
const mintAcc = (owner = sdk.TOKEN_PROGRAM): Acc => ({ data: Buffer.alloc(82), owner, lamports: 1 });
function altAcc(): Acc {
  const d = Buffer.alloc(56 + 32 * altAddrs.length);
  d.writeUInt32LE(1, 0); d.writeBigUInt64LE(0xffffffffffffffffn, 4); // active
  altAddrs.forEach((a, i) => a.toBuffer().copy(d, 56 + 32 * i));
  return { data: d, owner: sdk.ALT_PROGRAM, lamports: 1 };
}
const jix = (programId: PublicKey, accounts: [PublicKey, boolean, boolean][], data: number[]) => ({ programId: programId.toBase58(), accounts: accounts.map(([k, s, w]) => ({ pubkey: k.toBase58(), isSigner: s, isWritable: w })), data: Buffer.from(data).toString("base64") });
const QUOTE: sdk.JupiterQuote = { inputMint: usdc.toBase58(), outputMint: bonk.toBase58(), inAmount: "1000", outAmount: "990", otherAmountThreshold: "985", swapMode: "ExactIn", slippageBps: 50,
  routePlan: [{ swapInfo: { ammKey: amm.toBase58(), label: "Whirlpool", inputMint: usdc.toBase58(), outputMint: bonk.toBase58() }, percent: 100 }] };
const cu = (n: number) => { const b = Buffer.alloc(5); b[0] = 2; b.writeUInt32LE(n, 1); return [...b]; };
const SWAP: sdk.JupiterSwapIxs = {
  computeBudgetInstructions: [jix(sdk.COMPUTE_BUDGET, [], cu(300_000)), jix(sdk.COMPUTE_BUDGET, [], [3, 1, 0, 0, 0, 0, 0, 0, 0])],
  setupInstructions: [], otherInstructions: [], cleanupInstruction: null, tokenLedgerInstruction: null,
  swapInstruction: jix(sdk.JUPITER, [[sdk.TOKEN_PROGRAM, false, false], [auth, true, false], [usdcAcc, false, true], [bonkAcc, false, true], [amm, false, true], ...altAddrs.map((a): [PublicKey, boolean, boolean] => [a, false, true])], [0xe5, 0x17, 1, 2, 3]),
  addressLookupTableAddresses: [alt.toBase58()],
};
const route = (q: Partial<sdk.JupiterQuote> = {}, s: Partial<sdk.JupiterSwapIxs> = {}) => JSON.stringify({ quote: { ...QUOTE, ...q }, swap: { ...SWAP, ...s } });

function deps(o: { file?: string; t22?: boolean; sim?: Simulation | null; altOwner?: PublicKey } = {}) {
  const chain = new Map<string, Acc>([[state.toBase58(), stateAcc()], [usdcAcc.toBase58(), tokAcc(usdc)], [bonkAcc.toBase58(), tokAcc(bonk)],
    [usdc.toBase58(), mintAcc()], [bonk.toBase58(), mintAcc(o.t22 ? sdk.TOKEN_2022_PROGRAM : sdk.TOKEN_PROGRAM)], [alt.toBase58(), { ...altAcc(), ...(o.altOwner ? { owner: o.altOwner } : {}) }]]);
  const out: string[] = [], sent: { ixs: TransactionInstruction[]; alts: AddressLookupTableAccount[] }[] = [], fetched: { url: string; body?: unknown }[] = [], sims: TransactionInstruction[][] = [];
  const d: TraderDeps = {
    conn: { getAccountInfo: async (k: PublicKey) => chain.get(k.toBase58()) ?? null },
    settings: { program: program.toBase58(), owner: vault.toBase58(), name: "desk", trader: trader.toBase58(), keychainAccount: "t", rpc: "http://127.0.0.1:1" },
    out: (l) => out.push(l), now: () => 2_000_000, readFile: () => o.file ?? route(),
    key: async () => ({ publicKey: trader, send: async () => { throw new Error("legacy send not expected"); }, sendV0: async (ixs, alts) => { sent.push({ ixs, alts }); return "v0sig"; } }),
    fetchJson: async (url, body) => { fetched.push({ url, ...(body === undefined ? {} : { body }) }); return body === undefined ? QUOTE : SWAP; },
    ...(o.sim === null ? {} : { simulate: async (_p, ixs) => { sims.push(ixs); return o.sim ?? { err: null, logs: ["Program X invoke [1]", "Program Y invoke [4]"], unitsConsumed: 180_000 }; } }),
  };
  return { d, out, sent, fetched, sims };
}
const jup = (extra: string[] = []) => ["jupiter", "--in", usdc.toBase58(), "--out", bonk.toBase58(), ...extra];

test("jupiter from a route file: checked, simulated, dry run sends nothing; --yes sends one v0 transaction with the lookup table; Jupiter is never called", async () => {
  const t = deps();
  assert.equal(await runTraderCli(jup(["--route-file", "r.json"]), t.d), 0, t.out.join("\n"));
  const o = t.out.join("\n");
  assert.match(o, /sell 1000 of .* for at least 985 of .* via Whirlpool; .*v0, 1 lookup table\(s\)/);
  assert.match(o, /simulated: 180000 compute units, deepest call 4 of 5/);
  assert.match(o, /Dry run/); assert.equal(t.sent.length, 0); assert.equal(t.sims.length, 1);
  assert.equal(await runTraderCli(jup(["--route-file", "r.json", "--yes"]), t.d), 0, t.out.join("\n"));
  assert.equal(t.sent.length, 1); assert.equal(t.fetched.length, 0);
  const { ixs, alts } = t.sent[0]!;
  assert.equal(alts.length, 1); assert.ok(alts[0]!.key.equals(alt));
  assert.ok(ixs[0]!.programId.equals(sdk.COMPUTE_BUDGET)); assert.equal(Buffer.from(ixs[0]!.data).readUInt32LE(1), 400_000); // Jupiter's 300k + TRADE's share; its fee price dropped
  const tr = ixs[ixs.length - 1]!;
  assert.ok(tr.programId.equals(program)); assert.equal(tr.data[0], sdk.TP_IX.TRADE);
  assert.equal(Buffer.from(tr.data).readBigUInt64LE(3), 1000n); assert.equal(Buffer.from(tr.data).readBigUInt64LE(11), 985n);
  assert.ok(tr.keys.filter((k) => k.isSigner).every((k) => k.pubkey.equals(trader)), "only the trading key signs; the pocket's address signs inside TRADE");
  // the same route without its lookup table would not fit
  assert.throws(() => sdk.v0Size(trader, ixs, [])); assert.ok(sdk.v0Size(trader, ixs, alts) <= sdk.LEGACY_MAX);
});
test("jupiter: no route file and no --allow-jupiter-api: refused and nothing reaches Jupiter; with it, the quote carries no address and only swap-instructions names the pocket's address", async () => {
  const t = deps();
  assert.equal(await runTraderCli(jup(["--amount", "1000", "--slippage-bps", "50"]), t.d), 1);
  assert.match(t.out.join("\n"), /no route: give --route-file/); assert.equal(t.fetched.length, 0);
  assert.equal(await runTraderCli(jup(["--route-file", "r", "--allow-jupiter-api"]), t.d), 1); assert.equal(t.fetched.length, 0);
  const a = deps();
  assert.equal(await runTraderCli(jup(["--allow-jupiter-api", "--amount", "1000", "--slippage-bps", "50"]), a.d), 0, a.out.join("\n"));
  assert.equal(a.fetched.length, 2);
  const [q, s] = a.fetched;
  assert.ok(q!.url.startsWith(`${sdk.JUPITER_API}/quote?`) && q!.body === undefined);
  for (const k of [auth, trader, vault, usdcAcc, bonkAcc, state]) assert.ok(!q!.url.includes(k.toBase58()), "no address in the quote request");
  assert.equal(s!.url, `${sdk.JUPITER_API}/swap-instructions`);
  assert.deepEqual(Object.keys(s!.body as object).sort(), ["destinationTokenAccount", "dynamicComputeUnitLimit", "quoteResponse", "userPublicKey", "wrapAndUnwrapSol"]);
  assert.equal((s!.body as { userPublicKey: string }).userPublicKey, auth.toBase58());
  assert.ok(!JSON.stringify(s!.body).includes(trader.toBase58()), "the trading key's address is never sent");
});
test("jupiter: refused on a Token-2022 mint, a route deeper than TRADE can carry, a failed or missing simulation; nothing sent", async () => {
  const no = async (t: ReturnType<typeof deps>, re: RegExp) => { assert.equal(await runTraderCli(jup(["--route-file", "r", "--yes"]), t.d), 1); assert.match(t.out.join("\n"), re); assert.equal(t.sent.length, 0); };
  const x = deps({ t22: true }); await no(x, /mint .* is Token-2022: refused/); assert.equal(x.sims.length, 0);
  await no(deps({ sim: { err: { InstructionError: [1, "CallDepth"] }, logs: ["Program X invoke [5]", "Program Z failed: Cross-program invocation call depth too deep"] } }), /deeper than TRADE can carry .*deepest call 5 of 5/);
  await no(deps({ sim: { err: { InstructionError: [1, { Custom: 6012 }] }, logs: ["Program log: slippage"] } }), /the simulation failed: .*6012/);
  await no(deps({ sim: null }), /cannot simulate: a route is never sent unsimulated/);
});
test("jupiter: the route must be the pocket's own and swap-only", async () => {
  const no = async (file: string, re: RegExp, o: Parameters<typeof deps>[0] = {}) => { const t = deps({ ...o, file }); assert.equal(await runTraderCli(jup(["--route-file", "r", "--yes"]), t.d), 1); assert.match(t.out.join("\n"), re); assert.equal(t.sent.length, 0); assert.equal(t.sims.length, 0); };
  await no(route({}, { setupInstructions: [jix(sdk.ASSOCIATED_TOKEN_PROGRAM, [[auth, true, true]], [1])] }), /needs setupInstructions/);
  await no(route({}, { cleanupInstruction: jix(sdk.TOKEN_PROGRAM, [[auth, true, false]], [9]) }), /cleanup instruction/);
  await no(route({ swapMode: "ExactOut" }), /only an ExactIn route/);
  await no(route({ outputMint: usdc.toBase58() }), /not the pocket accounts asked for/);
  await no(route({}, { swapInstruction: jix(sdk.JUPITER, [[pk(0x70), true, false], [usdcAcc, false, true], [bonkAcc, false, true]], [1]) }), /another signer than the pocket's address/);
  await no(route({}, { swapInstruction: jix(sdk.JUPITER, [[auth, true, false], [pk(0x71), false, true], [bonkAcc, false, true]], [1]) }), /does not use the pocket's own token accounts/);
  await no(route({}, { swapInstruction: jix(pk(0x72), [[auth, true, false], [usdcAcc, false, true], [bonkAcc, false, true]], [1]) }), /not Jupiter/);
  await no(route(), /lookup table .* could not be read/, { altOwner: pk(0x73) });
  await no("{not json", /--route-file/);
});
test("jupiterQuoteUrl / invokeDepth / isDepthError: the pure helpers", () => {
  assert.throws(() => sdk.jupiterQuoteUrl({ inMint: usdc, outMint: bonk, amount: 1n, slippageBps: 0 }), /1 to 5000/);
  assert.match(sdk.jupiterQuoteUrl({ inMint: usdc, outMint: bonk, amount: 7n, slippageBps: 30 }), /amount=7&slippageBps=30&swapMode=ExactIn$/);
  assert.equal(sdk.invokeDepth(["Program a invoke [1]", "Program b invoke [3]", "Program b success"]), 3);
  assert.ok(sdk.isDepthError({ InstructionError: [0, "CallDepth"] }));
  assert.ok(!sdk.isDepthError({ InstructionError: [0, { Custom: 1 }] }, ["Program log: ok"]));
});
