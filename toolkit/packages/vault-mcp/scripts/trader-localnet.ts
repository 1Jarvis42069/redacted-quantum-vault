// LOCALNET ONLY (localnet/v7-trader-mcp/run.sh). An agent trades through a V7 trading pocket over the pq-trader MCP
// server's real stdio, against the real trade-pocket ELF and its test-only mock venue on a local validator. Nothing
// reads or sends to devnet or mainnet: the two Pyth price accounts are written here (owner = the Pyth receiver id,
// PriceUpdateV2 bytes) and loaded with --account-dir. Every key is a throwaway made here.
//
//   node trader-localnet.ts prep <out dir>                          price accounts → <out>/accounts, feed ids → <out>/feeds.json
//   node trader-localnet.ts run <out dir> <rpc> <pocket id> <venue id>
//
// run: the owner (a throwaway key standing in for the vault) makes a pocket of wrapped SOL + a test USDC, sets the price
// feeds and the limits (price check on, 1% per trade, 20 USD a day traded, 1 USD a day lost); then over MCP:
// trader_status, trader_quote, trader_trade (0.1 SOL → 15 USDC, within the limits: lands), trader_trade again (would
// pass 20 USD: refused before sending, nothing signed), trader_revoke-self, trader_trade (revoked: refused).
import { spawn } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Connection, Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction, sendAndConfirmTransaction } from "@solana/web3.js";
import * as sdk from "../../vault-sdk/src/index.ts";

const [mode, OUT, rpc, pocketId, venueId] = process.argv.slice(2);
const SOL_USD = 150_00000000n, USDC_USD = 1_00000000n, EXPO = -8; // 150 USD, 1 USD
const must = (c: unknown, m: string) => { if (!c) { console.error(`FAIL: ${m}`); process.exit(1); } };

if (mode === "prep") {
  const feeds = { sol: Keypair.generate().publicKey.toBytes(), usdc: Keypair.generate().publicKey.toBytes() }, now = BigInt(Math.floor(Date.now() / 1000));
  mkdirSync(join(OUT!, "accounts"), { recursive: true });
  for (const [feedId, price] of [[feeds.sol, SOL_USD], [feeds.usdc, USDC_USD]] as const) {
    // PriceUpdateV2 (trade-pocket oracle.rs): disc, write authority, verification level Full (1), then the message
    const d = Buffer.alloc(134);
    Buffer.from(sdk.PYTH_V2_DISC).copy(d, 0); d[40] = 1; Buffer.from(feedId).copy(d, 41);
    d.writeBigInt64LE(price, 73); d.writeBigUInt64LE(0n, 81); d.writeInt32LE(EXPO, 89); d.writeBigInt64LE(now, 93); d.writeBigInt64LE(now, 101);
    const at = sdk.pythPushAccount(feedId).toBase58();
    writeFileSync(join(OUT!, "accounts", `${at}.json`), JSON.stringify({ pubkey: at, account: { lamports: 10_000_000, data: [d.toString("base64"), "base64"], owner: sdk.PYTH_RECEIVER.toBase58(), executable: false, rentEpoch: 0, space: d.length } }));
  }
  writeFileSync(join(OUT!, "feeds.json"), JSON.stringify({ sol: [...feeds.sol], usdc: [...feeds.usdc] }));
  process.exit(0);
}
must(mode === "run" && OUT && rpc && pocketId && venueId, "usage: run <out> <rpc> <pocket id> <venue id>");

const conn = new Connection(rpc!, "confirmed");
const program = new PublicKey(pocketId!), venue = new PublicKey(venueId!);
const owner = Keypair.generate(), trader = Keypair.generate();
const feedIds = JSON.parse(readFileSync(join(OUT!, "feeds.json"), "utf8")) as { sol: number[]; usdc: number[] };
const send = (ixs: TransactionInstruction[], signers: Keypair[]) => sendAndConfirmTransaction(conn, new Transaction().add(...ixs), signers, { commitment: "confirmed" });
const amountOf = async (a: PublicKey) => Buffer.from((await conn.getAccountInfo(a))!.data).readBigUInt64LE(64);
const log = (o: object) => console.log(JSON.stringify(o));

for (const k of [owner.publicKey, trader.publicKey]) await conn.confirmTransaction(await conn.requestAirdrop(k, 10_000_000_000), "confirmed");

// a test USDC (6 decimals), minted by the owner
const usdc = Keypair.generate();
const initMint = new TransactionInstruction({ programId: sdk.TOKEN_PROGRAM, keys: [{ pubkey: usdc.publicKey, isSigner: false, isWritable: true }],
  data: Buffer.concat([Buffer.from([20, 6]), owner.publicKey.toBuffer(), Buffer.from([0])]) }); // InitializeMint2, no freeze authority
const mintTo = (dest: PublicKey, amount: bigint) => { const d = Buffer.alloc(9); d[0] = 7; d.writeBigUInt64LE(amount, 1);
  return new TransactionInstruction({ programId: sdk.TOKEN_PROGRAM, data: d, keys: [{ pubkey: usdc.publicKey, isSigner: false, isWritable: true }, { pubkey: dest, isSigner: false, isWritable: true }, { pubkey: owner.publicKey, isSigner: true, isWritable: false }] }); };
await send([SystemProgram.createAccount({ fromPubkey: owner.publicKey, newAccountPubkey: usdc.publicKey, lamports: await conn.getMinimumBalanceForRentExemption(82), space: 82, programId: sdk.TOKEN_PROGRAM }), initMint], [owner, usdc]);

// the pocket: wrapped SOL (account 0) and USDC (account 1), owned by its signing address; the mock venue on its list
const ref = { program, owner: owner.publicKey, id: sdk.pocketId("agent-desk") }, { state, auth } = sdk.tradePocketPdas(ref);
const pWsol = sdk.pocketAta(auth, sdk.NATIVE_MINT), pUsdc = sdk.pocketAta(auth, usdc.publicKey);
await send([sdk.ataCreateIx(owner.publicKey, auth, sdk.NATIVE_MINT), sdk.ataCreateIx(owner.publicKey, auth, usdc.publicKey),
  sdk.tpInitIx(ref, { payer: owner.publicKey, trader: trader.publicKey, venues: [venue], accounts: [pWsol, pUsdc] }),
  SystemProgram.transfer({ fromPubkey: owner.publicKey, toPubkey: pWsol, lamports: 1_000_000_000 }), sdk.syncNativeIx(pWsol)], [owner]);
const feed = (index: number, tokenAccount: PublicKey, mint: PublicKey, id: number[]) => sdk.tpSetFeedIx(ref, { index, tokenAccount, mint, kind: sdk.FEED_PYTH_V2, account: sdk.pythPushAccount(Uint8Array.from(id)), feedId: Uint8Array.from(id) });
await send([feed(0, pWsol, sdk.NATIVE_MINT, feedIds.sol), feed(1, pUsdc, usdc.publicKey, feedIds.usdc),
  sdk.tpSetRiskIx(ref, { maxAgeSecs: 3600, maxDevBps: 100, dayNotional: 20_000_000n, dayLoss: 1_000_000n, flags: 0 })], [owner]);
log({ step: "owner set up the pocket", state: state.toBase58(), limits: "price check on, 1% per trade, 20 USD/day traded, 1 USD/day lost" });

// the mock venue (mode 0, honest swap): its PDA holds the venue's own wSOL and USDC accounts
const vPda = PublicKey.findProgramAddressSync([Buffer.from("venue")], venue)[0];
const vWsol = sdk.pocketAta(vPda, sdk.NATIVE_MINT), vUsdc = sdk.pocketAta(vPda, usdc.publicKey), stranger = sdk.pocketAta(owner.publicKey, usdc.publicKey);
await send([sdk.ataCreateIx(owner.publicKey, vPda, sdk.NATIVE_MINT), sdk.ataCreateIx(owner.publicKey, vPda, usdc.publicKey), sdk.ataCreateIx(owner.publicKey, owner.publicKey, usdc.publicKey), mintTo(vUsdc, 1_000_000_000n)], [owner]);
const venueIx = (amountIn: bigint, amountOut: bigint) => { const d = Buffer.alloc(17); d.writeBigUInt64LE(amountIn, 1); d.writeBigUInt64LE(amountOut, 9);
  const a = (k: PublicKey, w: boolean) => ({ pubkey: k.toBase58(), isSigner: false, isWritable: w });
  return { programId: venue.toBase58(), data: d.toString("base64"), accounts: [a(sdk.TOKEN_PROGRAM, false), a(pWsol, true), a(pUsdc, true), a(auth, false), a(vWsol, true), a(vUsdc, true), a(vPda, false), a(stranger, true), a(SystemProgram.programId, false)] }; };
const ixFile = join(OUT!, "venue-ix.json");
writeFileSync(ixFile, JSON.stringify(venueIx(100_000_000n, 15_000_000n))); // 0.1 SOL → 15 USDC at the oracle price

// the trading key's settings: a key file (mode 0600), never a tool argument
const keyFile = join(OUT!, "trader-key.json"), settings = join(OUT!, "trader.json");
writeFileSync(keyFile, JSON.stringify([...trader.secretKey]), { mode: 0o600 });
writeFileSync(settings, JSON.stringify({ program: program.toBase58(), owner: owner.publicKey.toBase58(), name: "agent-desk", trader: trader.publicKey.toBase58(), keyFile, rpc }));

// the MCP server over real stdio
const srv = spawn(process.execPath, [new URL("../src/trader-server.ts", import.meta.url).pathname], { env: { ...process.env, PQ_TRADER_SETTINGS: settings } });
let buf = "", stderr = "", stdout = "";
const waiting = new Map<number, (r: { content: { text: string }[]; isError: boolean }) => void>();
srv.stderr.on("data", (d) => { stderr += d; });
srv.stdout.on("data", (d) => { stdout += d; buf += d; let i; while ((i = buf.indexOf("\n")) >= 0) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); waiting.get(m.id)?.(m.result); } });
let nextId = 1;
const tool = (name: string, args: object) => new Promise<{ text: string; isError: boolean }>((res) => {
  const id = nextId++;
  waiting.set(id, (r) => res({ text: r.content[0]!.text, isError: r.isError }));
  srv.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }) + "\n");
});
const trade = { in: sdk.NATIVE_MINT.toBase58(), out: usdc.publicKey.toBase58(), "max-in": "100000000", "min-out": "15000000", "venue-ix": ixFile };
const sigCount = async () => (await conn.getSignaturesForAddress(trader.publicKey, {}, "confirmed")).length;

const st1 = await tool("trader_status", {});
log({ tool: "trader_status", isError: st1.isError, text: st1.text });
must(!st1.isError && /trading key: this key/.test(st1.text) && /left in the rolling 24 h: value traded 20 quote of 20 quote, loss 1 quote of 1 quote/.test(st1.text), "status shows the key and the full budget");

const qt = await tool("trader_quote", trade);
log({ tool: "trader_quote", isError: qt.isError, text: qt.text });
must(!qt.isError && /quote: sells 100000000 of account 0 .* buys 15000000 of account 1/.test(qt.text) && /counts 15 quote value traded and 0 quote loss/.test(qt.text), "quote: 0.1 SOL → 15 USDC, 15 USD toward the limit");
must(await amountOf(pUsdc) === 0n, "a quote moves nothing");

const t1 = await tool("trader_trade", { ...trade, send: true });
log({ tool: "trader_trade (within limits)", isError: t1.isError, text: t1.text });
must(!t1.isError && /✓ sent \w+/.test(t1.text), "a trade within the limits lands");
const wsolAfter = await amountOf(pWsol), usdcAfter = await amountOf(pUsdc), sigsAfter = await sigCount();
must(usdcAfter === 15_000_000n && wsolAfter === 900_000_000n, `the pocket holds 0.9 SOL + 15 USDC (got ${wsolAfter}, ${usdcAfter})`);
log({ landed: { pocket_wsol: wsolAfter.toString(), pocket_usdc: usdcAfter.toString() } });

const st2 = await tool("trader_status", {});
log({ tool: "trader_status (after)", text: st2.text });
must(/last 24 h: traded 15 quote, lost 0 quote; left in the rolling 24 h: value traded 5 quote of 20 quote/.test(st2.text), "status shows 5 USD left");

const t2 = await tool("trader_trade", { ...trade, send: true });
log({ tool: "trader_trade (over the daily limit)", isError: t2.isError, text: t2.text });
must(t2.isError && /DailyNotional: the daily value-traded limit would be passed\. Nothing signed or sent/.test(t2.text), "the second trade is refused with the reason");
must(await sigCount() === sigsAfter && await amountOf(pUsdc) === usdcAfter && await amountOf(pWsol) === wsolAfter, "nothing was sent: no new signature by the trading key, balances unchanged");

const rv = await tool("trader_revoke-self", { send: true });
log({ tool: "trader_revoke-self", isError: rv.isError, text: rv.text });
must(!rv.isError && /✓ revoked/.test(rv.text), "revoke-self lands");
must(sdk.decodeTradePocket(new Uint8Array((await conn.getAccountInfo(state))!.data)).revoked, "the pocket's trading key is cleared on chain");
const t3 = await tool("trader_trade", { ...trade, "max-in": "1000", "min-out": "1", send: true });
log({ tool: "trader_trade (revoked)", isError: t3.isError, text: t3.text });
must(t3.isError && /revoked/.test(t3.text), "a revoked key cannot trade");

srv.stdin.end();
await new Promise((r) => srv.on("exit", r));
const all = stdout + stderr, sk = Buffer.from(trader.secretKey);
for (const f of [sk.toString("hex"), sk.toString("base64"), JSON.stringify([...sk]).slice(1, 40)]) must(!all.includes(f), "no key material in the server's output or log");
log({ result: "PASS", trades: 1, refused_before_send: 1, revoked: true });
process.exit(0);
