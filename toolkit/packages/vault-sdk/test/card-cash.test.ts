import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { Keypair, PublicKey, SystemProgram, type TransactionInstruction } from "@solana/web3.js";
import { base58, runCli, sendCardSwapTransaction, type CliDeps } from "../src/cli.ts";
import * as sdk from "../src/index.ts";

const fixture = (name: string) => JSON.parse(readFileSync(new URL(`./fixtures/jupiter-cash/${name}.json`, import.meta.url), "utf8"));
const quote = fixture("quote-0.5sol");
const feeQuote = { ...quote, platformFee: { amount: "5", feeBps: 1 } };
const recorded: sdk.JupiterSwapIxs = fixture("swap-instructions-0.5sol");
const recordedUser = new PublicKey(fixture("META").userPublicKey);
const pocketKeypair = Keypair.generate(), pocket = pocketKeypair.publicKey, secondPocket = Keypair.generate().publicKey;
const invoice = Keypair.generate().publicKey, otherInvoice = Keypair.generate().publicKey;
const now = 1_800_000_000, amount = 500_000_000n, cash = 1_000_000n;
const key = (p: PublicKey) => p.toBase58();
const nativeAta = (owner: PublicKey) => sdk.ataAddress(owner, sdk.NATIVE_MINT, sdk.TOKEN_PROGRAM);
const usdcAta = (owner: PublicKey) => sdk.ataAddress(owner, sdk.CARD_SWAP_USDC, sdk.TOKEN_PROGRAM);

// Replay the recorded route with two public keys. Swap in the payer, one-use signer and selected CASH destination.
function swapFor(payer: PublicKey, signer: PublicKey, destination = sdk.cashAta(payer)) {
  const s = structuredClone(recorded);
  const replace = new Map([[key(recordedUser), key(signer)], [key(nativeAta(recordedUser)), key(nativeAta(signer))],
    [key(usdcAta(recordedUser)), key(usdcAta(signer))], [key(sdk.cashAta(recordedUser)), key(destination)]]);
  const fix = (ix: typeof s.swapInstruction, newOwner: boolean) => {
    for (const [n, account] of ix.accounts.entries()) {
      const owner = account.pubkey === key(recordedUser);
      account.pubkey = owner && (newOwner || account.isWritable) ? key(payer) : replace.get(account.pubkey) ?? account.pubkey;
      if (ix === s.cleanupInstruction && n === 2) account.pubkey = key(signer);
    }
  };
  fix(s.swapInstruction, false);
  if (!destination.equals(sdk.cashAta(payer))) s.setupInstructions = s.setupInstructions?.filter((ix) => ix.accounts[3]?.pubkey !== key(sdk.CASH_MINT));
  for (const ix of s.setupInstructions ?? []) fix(ix, ix.accounts[3]?.pubkey === key(sdk.CASH_MINT));
  if (s.cleanupInstruction) fix(s.cleanupInstruction, false);
  return s;
}
function withPlan(overrides: Partial<sdk.CardSwapInput> = {}) {
  return sdk.planCardSwap({ pocket, swapSigner: recordedUser, amount, balance: 2_000_000_000n, rentExemptMin: 890_880n,
    legacyAtaRent: 5_000_000n, cashAtaRent: 4_000_000n, destinationRent: 4_000_000n, maxPerPayment: amount, per24h: 1_000_000_000n,
    spent: 100_000_000n, maxSlippageBps: 50, quoteStartedAt: now - 30, now, quote, swap: swapFor(pocket, recordedUser), ...overrides });
}
const swapWith = (edit: (swap: sdk.JupiterSwapIxs) => void) => {
  const swap = swapFor(pocket, recordedUser);
  edit(swap);
  return swap;
};
const routeEdit = (f: (d: Buffer) => void) => swapWith(({ swapInstruction: ix }) => {
  const d = Buffer.from(ix.data, "base64"); f(d); ix.data = d.toString("base64");
});

test("recorded Jupiter route builds one isolated SOL-to-CASH transaction and opens the pocket CASH ATA", () => {
  const plan = withPlan();
  assert.deepEqual(plan.problems, []);
  assert.equal(plan.minOut, 28_073_129n);
  assert.equal(plan.tables.length, 2);
  assert.deepEqual(withPlan({ balance: 515_505_880n, per24h: 604_110_000n }).problems, []);
  const route = plan.instructions.find((ix) => ix.programId.equals(sdk.JUPITER))!;
  assert.ok(route.keys[3]!.pubkey.equals(sdk.cashAta(pocket)));
  assert.ok(route.keys[1]!.pubkey.equals(recordedUser));
  assert.ok(route.keys.every((k) => !k.pubkey.equals(pocket)));
  const setup = plan.instructions.find((ix) => ix.keys[1]?.pubkey.equals(sdk.cashAta(pocket)) && ix.programId.equals(sdk.ASSOCIATED_TOKEN_PROGRAM))!;
  assert.ok(setup.keys[0]!.pubkey.equals(pocket) && setup.keys[2]!.pubkey.equals(pocket) && setup.keys[5]!.pubkey.equals(sdk.TOKEN_2022_PROGRAM));
  const transfer = plan.instructions.filter((ix) => ix.programId.equals(SystemProgram.programId));
  assert.equal(transfer.length, 1);
  assert.ok(transfer[0]!.keys[1]!.pubkey.equals(nativeAta(recordedUser)));
  assert.equal(Buffer.from(transfer[0]!.data).readBigUInt64LE(4), amount);
});

for (const [name, address] of [["USDC", usdcAta(recordedUser)], ["wrapped SOL", nativeAta(recordedUser)]] as const) {
  test(`card-swap closes the temporary ${name} account and returns rent to the pocket`, () => {
    const plan = withPlan();
    assert.deepEqual(plan.problems, []);
    const close = plan.instructions.find((ix) => ix.programId.equals(sdk.TOKEN_PROGRAM)
      && ix.data[0] === 9 && ix.keys[0]?.pubkey.equals(address));
    assert.ok(close, `missing ${name} CloseAccount`);
    assert.deepEqual(close.data, Buffer.from([9]));
    assert.deepEqual(close.keys, [
      { pubkey: address, isSigner: false, isWritable: true },
      { pubkey: pocket, isSigner: false, isWritable: true },
      { pubkey: recordedUser, isSigner: true, isWritable: false },
    ]);
    assert.ok(plan.instructions.indexOf(close) > plan.instructions.findIndex((ix) => ix.programId.equals(sdk.JUPITER)));
  });
}

test("explicit CASH destination stays the pocket's ATA and the temporary CASH account is closed", () => {
  const temporary = sdk.cashAta(recordedUser), destination = sdk.cashAta(pocket);
  const s = swapWith(({ swapInstruction: ix }) => {
    ix.accounts[3]!.pubkey = key(temporary);
    ix.accounts[4] = { pubkey: key(destination), isWritable: true, isSigner: false };
  });
  const plan = withPlan({ swap: s });
  assert.deepEqual(plan.problems, []);
  const close = plan.instructions.find((ix) => ix.programId.equals(sdk.TOKEN_2022_PROGRAM) && ix.data[0] === 9)!;
  assert.ok(close.keys[0]!.pubkey.equals(temporary) && close.keys[1]!.pubkey.equals(pocket));
});

test("card-swap displays the conservative minimum when Jupiter rounds its threshold up", () => {
  const q = { ...quote, outAmount: "28214201", otherAmountThreshold: "28073130" };
  const plan = withPlan({ quote: q, swap: routeEdit((d) => d.writeBigUInt64LE(28_214_201n, d.length - 11)) });
  assert.deepEqual(plan.problems, []);
  assert.equal(plan.minOut, 28_073_129n);
});

test("card-swap accepts zero basis points of slippage and an explicitly zero fee quote", () => {
  const q = { ...quote, slippageBps: 0, otherAmountThreshold: quote.outAmount, platformFee: { amount: "0", feeBps: 0 } };
  const plan = withPlan({ quote: q, maxSlippageBps: 0, swap: routeEdit((d) => d.writeUInt16LE(0, d.length - 3)) });
  assert.deepEqual(plan.problems, []);
  assert.equal(plan.minOut, BigInt(quote.outAmount));
});

const guards: [string, () => Partial<sdk.CardSwapInput>, RegExp][] = [
  ["quote output mint", () => ({ quote: { ...quote, outputMint: key(invoice) } }), /quote must buy CASH/],
  ["encoded output mint", () => ({ swap: swapWith((s) => { s.swapInstruction.accounts[5]!.pubkey = key(invoice); }) }), /pocket's CASH token account/],
  ["encoded destination position", () => ({ swap: swapWith((s) => { s.swapInstruction.accounts[3]!.pubkey = key(invoice); }) }), /pocket's CASH token account/],
  ["explicit destination override", () => ({ swap: swapWith((s) => { s.swapInstruction.accounts[4] = { pubkey: key(invoice), isWritable: true, isSigner: false }; }) }), /pocket's CASH token account/],
  ["program allowlist", () => ({ swap: swapWith((s) => { s.setupInstructions![0]!.programId = key(invoice); }) }), /outside the allowlist/],
  ["external SOL transfer", () => ({ swap: swapWith((s) => { s.setupInstructions![1]!.accounts[1]!.pubkey = key(invoice); }) }), /transfer or setup outside/],
  ["external token transfer", () => ({ swap: swapWith((s) => { s.setupInstructions!.push({ programId: key(sdk.TOKEN_2022_PROGRAM), accounts: [], data: "DAEAAAAAAAAG" }); }) }), /transfer or setup outside/],
  ["cleanup recipient", () => ({ swap: swapWith((s) => { s.cleanupInstruction!.accounts[1]!.pubkey = key(invoice); }) }), /transfer or setup outside/],
  ["unexpected extra instruction", () => ({ swap: swapWith((s) => { s.otherInstructions = [s.setupInstructions![0]!]; }) }), /unexpected extra/],
  ["pocket signer's CPI isolation", () => ({ swap: swapWith((s) => { s.swapInstruction.accounts.push({ pubkey: key(pocket), isWritable: false, isSigner: false }); }) }), /outside the isolated swap/],
  ["wrapped SOL source", () => ({ swap: swapWith((s) => { s.swapInstruction.accounts[2]!.pubkey = key(invoice); }) }), /isolated SOL source/],
  ["encoded input amount", () => ({ swap: routeEdit((d) => d.writeBigUInt64LE(amount + 1n, d.length - 19)) }), /encoded amounts/],
  ["encoded slippage", () => ({ swap: routeEdit((d) => d.writeUInt16LE(51, d.length - 3)) }), /encoded slippage/],
  ["configured slippage", () => ({ maxSlippageBps: 49 }), /allowed slippage/],
  ["minimum CASH quote", () => ({ quote: { ...quote, otherAmountThreshold: "28073128" } }), /invalid minimum/],
  ["exact SOL quote", () => ({ quote: { ...quote, inAmount: "42" } }), /exactly the requested SOL/],
  ["SOL per-payment bound", () => ({ maxPerPayment: amount - 1n }), /per-payment limit/],
  ["rolling SOL bound including fee and rent", () => ({ per24h: 604_109_999n }), /24 h SOL limit/],
  ["wallet rent plus fee reserve and transient account rent", () => ({ balance: 515_505_879n }), /keeping its wallet rent/],
  ["quote age", () => ({ now: now + 1 }), /older than 30 seconds/],
  ["quote from future", () => ({ quoteStartedAt: now + 1 }), /clock is invalid/],
  ["quote fee", () => ({ quote: feeQuote }), /quote includes a platform fee/],
  ["encoded fee", () => ({ swap: routeEdit((d) => { d[d.length - 1] = 1; }) }), /encodes a platform fee/],
  ["fee or referral account", () => ({ swap: swapWith((s) => { s.swapInstruction.accounts[6]!.pubkey = key(invoice); }) }), /fee or referral account/],
];
for (const [name, program, isSigner] of [
  ["an extra signer", invoice, true],
  ["the System Program as a route account", sdk.SYSTEM_PROGRAM, false],
  ["the Associated Token Program as a route account", sdk.ASSOCIATED_TOKEN_PROGRAM, false],
] as const) {
  test(`card-swap refuses ${name}`, () => {
    const plan = withPlan({ swap: swapWith((s) => {
      s.swapInstruction.accounts.push({ pubkey: key(program), isSigner, isWritable: false });
    }) });
    assert.match(plan.problems.join("\n"), /outside the isolated swap/);
    assert.deepEqual(plan.instructions, []);
  });
}

for (const [name, change, message] of guards) {
  test(`card-swap refuses ${name}`, () => {
    const plan = withPlan(change());
    assert.match(plan.problems.join("\n"), message);
    assert.deepEqual(plan.instructions, []);
  });
}

function mintAccount() {
  const recordedMint = fixture("cash-mint-account").result.value;
  const data = Buffer.alloc(234);
  data[44] = recordedMint.data.parsed.info.decimals;
  data[45] = 1; data[165] = 1;
  data.writeUInt16LE(14, 166); data.writeUInt16LE(64, 168); // inactive hook from the recorded mint
  return { owner: new PublicKey(recordedMint.owner), data };
}
function tokenAccount(owner: PublicKey, balance: bigint, mint = sdk.CASH_MINT) {
  const data = Buffer.alloc(165);
  mint.toBuffer().copy(data, 0); owner.toBuffer().copy(data, 32);
  data.writeBigUInt64LE(balance, 64); data[108] = 1;
  return { owner: sdk.TOKEN_2022_PROGRAM, data };
}

test("CASH invoice checks validate mint, balances, recipient, expiry and both CASH limits", () => {
  const mint = mintAccount();
  assert.equal(sdk.CASH_DECIMALS, 6);
  assert.ok(sdk.cashMintSupported(mint));
  mint.data[202] = 1;
  assert.equal(sdk.cashMintSupported(mint), false);
  const input = { pocket, invoice, amount: cash, expiresAt: now + 120, now, balance: 1_395_880n, rentExemptMin: 890_880n,
    source: tokenAccount(pocket, cash), destination: tokenAccount(secondPocket, 0n), maxPerPayment: cash, per24h: 2n * cash, spent: cash };
  assert.deepEqual(sdk.cardCashPayProblems(input), []);
  for (const [edit, reason] of [
    [{ expiresAt: now }, /expired/], [{ expiresAt: now + 119 }, /under 2 minutes/],
    [{ maxPerPayment: cash - 1n }, /per-payment/], [{ spent: cash + 1n }, /24 h CASH limit/],
    [{ balance: input.balance - 1n }, /wallet rent/], [{ source: tokenAccount(pocket, cash - 1n) }, /insufficient/],
    [{ destination: tokenAccount(secondPocket, 0n, sdk.NATIVE_MINT) }, /initialized Token-2022 CASH account/],
    [{ destination: { ...input.destination, owner: sdk.TOKEN_PROGRAM } }, /initialized Token-2022 CASH account/],
    [{ destination: tokenAccount(pocket, 0n) }, /back to this pocket/],
  ] as const) assert.match(sdk.cardCashPayProblems({ ...input, ...edit }).join("\n"), reason);
});

const entry = (p: PublicKey, label: string, keychainAccount: string, max: bigint, provider: PublicKey) => ({
  address: key(p), kind: "card", label, keychainAccount, maxPerRefill: null, per24h: null, minRefill: "0",
  maxPerPayment: max.toString(), cardPer24h: "2000000000", providers: [key(provider)],
  maxCashPerPayment: max === amount ? "1000000" : "3000000", cashPer24h: "5000000",
});
function cliFixture() {
  const root = mkdtempSync(join(tmpdir(), "card-cash-test-")), settingsPath = join(root, "settings.json"), cardJobsDir = join(root, "jobs");
  const settings = { role: "execute", config: key(pocket), proposer: key(pocket), cluster: "devnet", cardJobsDir } as const;
  const pockets = [entry(pocket, "KYC-labelled", "card-one", amount, invoice), entry(secondPocket, "other card", "card-two", amount * 2n, otherInvoice)];
  writeFileSync(settingsPath, JSON.stringify({ ...settings, pockets }));
  const destinations: string[] = [], logs: string[] = [], asked: string[] = [], sent: TransactionInstruction[][] = [], swapped: TransactionInstruction[][] = [];
  const accounts = new Map<string, sdk.CardTokenAccount>([
    [key(sdk.CASH_MINT), mintAccount()], [key(invoice), tokenAccount(recordedUser, 0n)], [key(otherInvoice), tokenAccount(recordedUser, 0n)],
  ]);
  const deps: CliDeps = {
    settings, settingsPath, out: (line) => logs.push(line), now: () => now,
    conn: { async getAccountInfo(a) { return accounts.get(key(a)) ?? null; }, async getBalance() { return 3e9; },
      async getMinimumBalanceForRentExemption(n) { return (128 + n) * 6960; } },
    key: async () => { throw new Error("the vault key must not be requested"); },
    history: { async chainTime() { return now; },
      async signatures(a) { return a.equals(pocket) || a.equals(secondPocket) ? [{ signature: key(a), slot: 1, blockTime: now - 90_000, err: null }] : []; },
      async transaction(s) { return { meta: { err: null, preBalances: [0], postBalances: [3e9], innerInstructions: [] },
        transaction: { message: { accountKeys: [s], instructions: [] } } }; }, async balance() { return 3_000_000_000n; } },
    async jup(path, init) {
      if (!init) {
        const { searchParams } = new URL(path, "https://jupiter.invalid");
        assert.deepEqual([...searchParams.keys()].sort(), [
          "amount", "dexes", "inputMint", "instructionVersion", "outputMint", "restrictIntermediateTokens", "slippageBps", "swapMode",
        ]);
        const slippageBps = Number(searchParams.get("slippageBps")), inAmount = searchParams.get("amount")!;
        const out = BigInt(quote.outAmount) * BigInt(inAmount) / amount;
        const numerator = out * BigInt(10_000 - slippageBps);
        return { ...quote, inAmount, outAmount: out.toString(), slippageBps, otherAmountThreshold: (numerator / 10_000n).toString() };
      }
      const request = JSON.parse(init.body), payer = new PublicKey(request.payer), signer = new PublicKey(request.userPublicKey);
      destinations.push(request.destinationTokenAccount);
      assert.equal(request.wrapAndUnwrapSol, true);
      assert.deepEqual(Object.keys(request).sort(), [
        "destinationTokenAccount", "dynamicComputeUnitLimit", "dynamicSlippage", "payer", "quoteResponse",
        "skipUserAccountsRpcCalls", "useSharedAccounts", "userPublicKey", "wrapAndUnwrapSol",
      ]);
      const s = swapFor(payer, signer, new PublicKey(request.destinationTokenAccount));
      const dataIx = Buffer.from(s.swapInstruction.data, "base64");
      dataIx.writeBigUInt64LE(BigInt(request.quoteResponse.inAmount), dataIx.length - 19);
      dataIx.writeBigUInt64LE(BigInt(request.quoteResponse.outAmount), dataIx.length - 11);
      dataIx.writeUInt16LE(request.quoteResponse.slippageBps, dataIx.length - 3);
      const transfer = s.setupInstructions?.find((ix) => ix.programId === key(SystemProgram.programId));
      if (transfer) {
        const data = Buffer.from(transfer.data, "base64");
        data.writeBigUInt64LE(BigInt(request.quoteResponse.inAmount), 4);
        transfer.data = data.toString("base64");
      }
      s.swapInstruction.data = dataIx.toString("base64");
      // Synthetic ALT with the recorded route's nonsigner addresses. No RPC lookup in tests.
      const addresses = [...new Set(s.swapInstruction.accounts.filter((a) => !a.isSigner).map((a) => a.pubkey))];
      const data = Buffer.alloc(56 + addresses.length * 32);
      data.writeUInt32LE(1, 0); data.writeBigUInt64LE((1n << 64n) - 1n, 4);
      addresses.forEach((a, i) => new PublicKey(a).toBuffer().copy(data, 56 + i * 32));
      accounts.set(s.addressLookupTableAddresses![0]!, { owner: sdk.ALT_PROGRAM, data });
      s.addressLookupTableAddresses = s.addressLookupTableAddresses!.slice(0, 1);
      return s;
    },
    async pocketKey(account) {
      asked.push(account);
      return { publicKey: account === "card-one" ? pocket : secondPocket,
        async send(txs) { sent.push(...txs); return ["paid-test"]; },
        async sendCardSwap(swap) { swapped.push(swap.instructions); return "swapped-test"; } };
    },
  };
  return { deps, logs, asked, sent, swapped, destinations, accounts, cardJobsDir, settingsPath, pockets };
}
const swap = (p: PublicKey, sol = "0.5", ...flags: string[]) => ["card-swap", "--pocket", key(p), "--sol", sol, ...flags];
const pay = (p: PublicKey, inv: PublicKey, amount = "1", ...flags: string[]) =>
  ["card-pay", "--pocket", key(p), "--invoice", key(inv), "--amount", amount, "--token", "cash", "--expires", String(now + 600), ...flags];

test("card-swap refuses oversized routes in plain words before requesting a key", async () => {
  const t = cliFixture();
  const jup = t.deps.jup!;
  t.deps.jup = async (path, init) => {
    const response = await jup(path, init);
    return init ? { ...response as sdk.JupiterSwapIxs, addressLookupTableAddresses: [] } : response;
  };
  assert.equal(await runCli(swap(pocket, "0.5", "--yes"), t.deps), 1);
  assert.match(t.logs.join("\n"), /the Jupiter route is too large for a single transaction/);
  assert.deepEqual(t.asked, []);
});

for (const [name, reason] of [
  ["per-payment limit", /per-payment limit/], ["daily SOL budget", /24 h SOL limit/],
  ["minimum balance", /keeping its wallet rent/], ["own CASH ATA", /destination points back/],
  ["other CASH account owned by the pocket", /destination points back/],
] as const) {
  test(`card-swap refuses ${name} before contacting Jupiter`, async () => {
    const t = cliFixture();
    const settings = { ...t.pockets[0]!, providers: null };
    let args = swap(pocket);
    if (name === "per-payment limit") args = swap(pocket, "0.6");
    if (name === "daily SOL budget") settings.cardPer24h = amount.toString();
    if (name === "minimum balance") {
      const history = t.deps.history!;
      const transaction = history.transaction;
      history.balance = async () => amount;
      history.transaction = async (signature) => {
        const tx = await transaction(signature);
        tx!.meta!.postBalances[0] = Number(amount);
        return tx;
      };
    }
    if (name === "own CASH ATA" || name === "other CASH account owned by the pocket") {
      const address = name === "own CASH ATA" ? sdk.cashAta(pocket) : invoice;
      t.accounts.set(key(address), tokenAccount(pocket, 0n));
      args.push("--destination", key(address));
    }
    writeFileSync(t.settingsPath, JSON.stringify({ pockets: [settings] }));
    const jup = t.deps.jup!;
    let calls = 0;
    t.deps.jup = (...params) => { calls++; return jup(...params); };
    assert.equal(await runCli(args, { ...t.deps, viaMcp: true }), 1);
    assert.match(t.logs.join("\n"), reason);
    assert.equal(calls, 0);
    assert.deepEqual(t.asked, []);
  });
}

test("card-swap CLI dries without signing, uses the named pocket key, and requires execute, and permits unbounded MCP swaps with a warning", async () => {
  const t = cliFixture(), { deps } = t;
  assert.equal(await runCli(swap(pocket), deps), 0, t.logs.join("\n"));
  assert.deepEqual(t.asked, []);
  assert.equal(existsSync(t.cardJobsDir), false);
  assert.equal(await runCli(swap(pocket, "0.5", "--yes"), deps), 0, t.logs.join("\n"));
  assert.deepEqual(t.asked, ["card-one"]);
  assert.equal(t.swapped.length, 1);
  assert.equal(await runCli(swap(pocket, "0.5", "--yes"), { ...deps, settings: { ...deps.settings, role: "propose" } }), 1);
  writeFileSync(t.settingsPath, JSON.stringify({ pockets: [{ ...t.pockets[0], cardPer24h: null, providers: null }] }));
  assert.equal(await runCli(swap(pocket, "0.5", "--yes"), { ...deps, viaMcp: true }), 0, t.logs.join("\n"));
  assert.match(t.logs.join("\n"), /may not execute[\s\S]*may pay any address, no daily limit/);
  assert.match(t.logs[0]!, /Slippage 50 bps/);
  assert.equal(t.swapped.length, 2);
  assert.deepEqual(t.destinations, Array(3).fill(key(sdk.cashAta(pocket))));
});

test("card-swap CLI counts an unconfirmed swap against the rolling SOL limit and shares the payment lock", async () => {
  const t = cliFixture();
  const p = { ...t.pockets[0]!, cardPer24h: "900000000" };
  writeFileSync(t.settingsPath, JSON.stringify({ pockets: [p] }));
  let unlocked!: () => void, entered!: () => void;
  const ready = new Promise<void>((resolve) => { entered = resolve; });
  const gate = new Promise<void>((resolve) => { unlocked = resolve; });
  const key = t.deps.pocketKey!;
  t.deps.pocketKey = async (account) => ({ ...await key(account), async sendCardSwap() {
    entered();
    await gate;
    throw new Error("connection lost after submit");
  } });
  const sending = runCli(swap(pocket, "0.5", "--yes"), t.deps);
  await Promise.race([ready, sending.then(() => assert.fail(t.logs.join("\n")))]);
  assert.equal(await runCli(pay(pocket, invoice, "1", "--yes"), t.deps), 1);
  assert.match(t.logs.join("\n"), /holds the lock/);
  unlocked();
  assert.equal(await sending, 1);
  const jobs = readdirSync(t.cardJobsDir);
  assert.equal(jobs.length, 1);
  assert.equal(JSON.parse(readFileSync(join(t.cardJobsDir, jobs[0]!), "utf8")).status, "unknown");
  assert.equal(await runCli(swap(pocket, "0.5", "--yes"), t.deps), 1);
  assert.match(t.logs.join("\n"), /1 earlier payment\(s\).*not on chain yet.*counted as spent[\s\S]*24 h SOL limit/);
  assert.equal(t.asked.length, 1);
});

test("card-swap records a pre-sign failure as not-sent and lets the next swap use its SOL budget", async () => {
  const t = cliFixture(), keyFor = t.deps.pocketKey!;
  writeFileSync(t.settingsPath, JSON.stringify({ pockets: [{ ...t.pockets[0], cardPer24h: "900000000" }] }));
  t.deps.pocketKey = async (account) => ({ ...await keyFor(account), sendCardSwap: (plan) => sendCardSwapTransaction({
    async getLatestBlockhash() { return { blockhash: key(invoice), lastValidBlockHeight: 1 }; },
    async sendRawTransaction() { assert.fail("an expired quote reached the broadcaster"); },
    async confirmTransaction() { assert.fail("an expired quote reached confirmation"); },
  }, pocketKeypair, plan, () => now + sdk.CARD_QUOTE_MAX_SECS + 1) });
  assert.equal(await runCli(swap(pocket, "0.5", "--yes"), t.deps), 1);
  const [job] = readdirSync(t.cardJobsDir);
  assert.equal(JSON.parse(readFileSync(join(t.cardJobsDir, job!), "utf8")).status, "not-sent");
  assert.match(t.logs.join("\n"), /expired before signing: nothing swapped/);
  t.logs.length = 0;
  t.deps.pocketKey = keyFor;
  assert.equal(await runCli(swap(pocket, "0.5", "--yes"), t.deps), 0, t.logs.join("\n"));
  assert.doesNotMatch(t.logs.join("\n"), /earlier payment/);
});

test("card-swap enforces min-cash against the guaranteed output before signing and previews the quoted price", async () => {
  const t = cliFixture();
  const args = (min: string) => swap(pocket, "0.5", "--min-cash", min, "--yes");
  assert.equal(await runCli(args("28.073130"), { ...t.deps, viaMcp: true }), 1);
  assert.match(t.logs.join("\n"), /minimum CASH output is below --min-cash/);
  assert.deepEqual(t.asked, []);
  assert.equal(await runCli(args("28.073129"), t.deps), 0, t.logs.join("\n"));
  assert.match(t.logs.join("\n"), /Quoted price 56\.428400 CASH per SOL/);
});

test("card-swap lets a person count from the ledger when history is unreadable and refuses MCP overrides", async () => {
  const t = cliFixture();
  t.deps.history!.signatures = async () => { throw new Error("too many transactions"); };
  assert.equal(await runCli(swap(pocket), t.deps), 1);
  assert.match(t.logs.join("\n"), /too many transactions.*--ledger-only/);
  const args = swap(pocket, "0.5", "--ledger-only", "--yes");
  assert.equal(await runCli(args, { ...t.deps, viaMcp: true }), 1);
  assert.match(t.logs.join("\n"), /--ledger-only is for a person/);
  assert.equal(await runCli(args, t.deps), 0, t.logs.join("\n"));
  assert.equal(t.swapped.length, 1);
  assert.match(t.logs.join("\n"), /--ledger-only: the pocket's spending/);
});

test("card-swap CLI lets an MCP caller tighten the owner's slippage but refuses to raise it", async () => {
  const t = cliFixture(), mcp = { ...t.deps, viaMcp: true };
  assert.equal(await runCli(swap(pocket, "0.5", "--max-slippage-bps", "51"), mcp), 1);
  assert.match(t.logs.join("\n"), /above the owner's card-swap limit/);
  const settings = JSON.parse(readFileSync(t.settingsPath, "utf8"));
  settings.pockets[0].maxSwapSlippageBps = 900;
  writeFileSync(t.settingsPath, JSON.stringify(settings));
  assert.equal(await runCli(swap(pocket), mcp), 0, t.logs.join("\n"));
  assert.match(t.logs.join("\n"), /Slippage 900 bps/);
  assert.equal(await runCli(swap(pocket, "0.5", "--max-slippage-bps", "500"), mcp), 0, t.logs.join("\n"));
  assert.match(t.logs.join("\n"), /Slippage 500 bps/);
  assert.equal(await runCli(swap(pocket, "0.5", "--max-slippage-bps", "901"), mcp), 1);
  assert.equal(await runCli(["pocket-set-limits", "--address", key(pocket), "--max-swap-slippage-bps", "12000", "--yes"], t.deps), 0);
  assert.equal(await runCli(swap(pocket), mcp), 0, t.logs.join("\n"));
  assert.match(t.logs.join("\n"), /Slippage 9999 bps \(requested maximum 12000 bps\)/);
  assert.deepEqual(t.asked, []);
});

test("card-swap sends only the exact Jupiter quote and swap request keys", async () => {
  const t = cliFixture();
  assert.equal(await runCli(swap(pocket), t.deps), 0, t.logs.join("\n"));
  assert.deepEqual(t.destinations, [key(sdk.cashAta(pocket))]);
});

test("card-swap refuses a fee-bearing quote before requesting Jupiter instructions", async () => {
  const t = cliFixture(), methods: string[] = [];
  t.deps.jup = async (_path, init) => {
    methods.push(init?.method ?? "GET");
    return feeQuote;
  };
  assert.equal(await runCli(swap(pocket, "0.5", "--yes"), t.deps), 1);
  assert.deepEqual(methods, ["GET"]);
  assert.match(t.logs.join("\n"), /quote includes a platform fee/);
  assert.deepEqual(t.asked, []);
});

test("standing card-pay accepts repeated CASH transfers to a saved Phantom Cash destination without expiration", async () => {
  const t = cliFixture(), provider = `phantom-cash:${key(invoice)}`;
  const settings = ["pocket-set-limits", "--address", key(pocket), "--providers", provider, "--yes"];
  assert.equal(await runCli(settings, t.deps), 0, t.logs.join("\n"));
  const saved = JSON.parse(readFileSync(t.settingsPath, "utf8")).pockets[0].providers;
  assert.deepEqual(saved, [{ kind: "phantom-cash", address: key(invoice) }]);
  const source = key(sdk.cashAta(pocket));
  t.accounts.set(source, tokenAccount(pocket, 4n * cash));
  const args = ["card-pay", "--pocket", key(pocket), "--destination", key(invoice), "--amount", "1", "--token", "cash", "--ledger-only", "--yes"];
  for (let i = 0; i < 2; i++) assert.equal(await runCli(args, t.deps), 0, t.logs.join("\n"));
  assert.equal(t.sent.length, 2);
  assert.ok(t.sent.every(([ix]) => ix!.programId.equals(sdk.TOKEN_2022_PROGRAM) && ix!.keys[2]!.pubkey.equals(invoice)));
  assert.match(t.logs.join("\n"), /saved Phantom Cash destination/);
  for (const [flags, reason] of [
    [args.map((v) => v === key(invoice) ? key(otherInvoice) : v), /saved phantom-cash provider/],
    [[...args, "--expires", String(now + 600)], /Use --invoice/],
    [args.map((v) => v === "cash" ? "sol" : v), /only accepts CASH/],
    [args.map((v) => v === "cash" ? "usdc" : v), /only accepts CASH/],
    [["card-pay", "--pocket", key(pocket), "--invoice", key(invoice), "--amount", "1", "--expires", String(now + 600), "--yes"], /only accepts CASH/],
  ] as const) {
    t.logs.length = 0;
    assert.equal(await runCli([...flags], t.deps), 1);
    assert.match(t.logs.join("\n"), reason);
    assert.deepEqual(t.asked, ["card-one", "card-one"]);
  }
});

test("card-swap enforces the external CASH per-payment limit and delivers the guaranteed amount from the pocket ATA", async () => {
  const t = cliFixture();
  const target = sdk.cashAta(otherInvoice);
  t.accounts.delete(key(otherInvoice));
  t.accounts.set(key(target), tokenAccount(otherInvoice, 0n));
  const to = (recipient: PublicKey) => swap(pocket, "0.5", "--destination", key(recipient), "--yes");
  const settings = (providers: sdk.CardSettings["providers"], limited: boolean) => writeFileSync(t.settingsPath,
    JSON.stringify({ pockets: [{ ...t.pockets[0], providers, ...(limited ? {} : { maxCashPerPayment: null, cashPer24h: null }) }] }));
  assert.equal(await runCli(to(otherInvoice), t.deps), 1);
  assert.match(t.logs.join("\n"), /not on .* provider list/);
  assert.deepEqual(t.asked, []);
  const provider = [{ kind: "phantom-cash", address: key(otherInvoice) }] as const;
  settings([...provider], true);
  assert.equal(await runCli(to(otherInvoice), { ...t.deps, viaMcp: true }), 1);
  assert.match(t.logs.join("\n"), /CASH per-payment limit/);
  assert.deepEqual(t.asked, []);
  settings([...provider], false);
  assert.equal(await runCli(to(otherInvoice), t.deps), 0, t.logs.join("\n"));
  const ixs = t.swapped[0]!;
  const route = ixs.findIndex((ix) => ix.programId.equals(sdk.JUPITER)), source = sdk.cashAta(pocket);
  assert.ok(ixs[route]!.keys[3]!.pubkey.equals(source));
  assert.deepEqual(ixs.filter((ix) => ix.programId.equals(sdk.TOKEN_2022_PROGRAM) && ix.data[0] === 12),
    [sdk.cardCashPayIx(pocket, target, 28_073_129n)]);
  assert.deepEqual(ixs[route + 1], sdk.cardCashPayIx(pocket, target, 28_073_129n));
  assert.deepEqual(ixs.filter((ix) => ix.programId.equals(sdk.ASSOCIATED_TOKEN_PROGRAM)).map((ix) => key(ix.keys[1]!.pubkey)).filter((address) =>
    address === key(target) || address === key(source)), [key(source)]);
  settings(null, false);
  assert.equal(await runCli(to(invoice), t.deps), 0, t.logs.join("\n"));
  assert.deepEqual(t.destinations, Array(3).fill(key(source)));
  t.accounts.set(key(invoice), tokenAccount(recordedUser, 0n, sdk.NATIVE_MINT));
  assert.equal(await runCli(to(invoice), t.deps), 1);
  assert.match(t.logs.join("\n"), /initialized Token-2022 CASH account/);
  assert.deepEqual(t.asked, ["card-one", "card-one"]);
});

test("card-swap enforces the CASH budget against the quote and earlier deliveries in the ledger and on chain", async () => {
  const t = cliFixture();
  const settings = (cap: string) => writeFileSync(t.settingsPath,
    JSON.stringify({ pockets: [{ ...t.pockets[0], maxCashPerPayment: cap, cashPer24h: "5000000" }] }));
  const args = swap(pocket, "0.05", "--destination", key(invoice), "--yes");
  const mcp = { ...t.deps, viaMcp: true };
  // The quoted amount is 2.821420 CASH and the exact delivery is 2.807312 CASH.
  settings("2810000");
  assert.equal(await runCli(args, mcp), 1);
  assert.match(t.logs.join("\n"), /CASH per-payment limit/);
  settings("5000000");
  assert.equal(await runCli(args, mcp), 0, t.logs.join("\n"));
  assert.equal(await runCli(args, mcp), 1);
  assert.match(t.logs.join("\n"), /earlier payment\(s\).*2\.807312 CASH.*counted as spent[\s\S]*24 h CASH limit/);

  const source = sdk.cashAta(pocket), delivery = t.swapped[0]!.find((ix) => ix.data[0] === 12 && ix.programId.equals(sdk.TOKEN_2022_PROGRAM))!;
  const hist = t.deps.history!, signatures = hist.signatures, transaction = hist.transaction;
  hist.signatures = async (a, before) => a.equals(source) ? [{ signature: "swapped-test", slot: 2, blockTime: now - 60, err: null }] : signatures(a, before);
  hist.transaction = async (sig) => sig === "swapped-test" ? {
    meta: { err: null, preBalances: [0], postBalances: [2_000_000], preTokenBalances: [],
      postTokenBalances: [{ accountIndex: 0, mint: key(sdk.CASH_MINT), uiTokenAmount: { amount: "14108" } }], innerInstructions: [] },
    transaction: { message: { accountKeys: [...delivery.keys.map(({ pubkey }) => key(pubkey)), key(delivery.programId)],
      instructions: [{ programIdIndex: 4, accounts: [0, 1, 2, 3], data: base58(delivery.data) }] } },
  } : transaction(sig);
  t.accounts.set(key(source), tokenAccount(pocket, 14_108n));
  t.logs.length = 0;
  assert.equal(await runCli(args, mcp), 1);
  assert.match(t.logs.join("\n"), /24 h CASH limit/);
  assert.doesNotMatch(t.logs.join("\n"), /earlier payment\(s\).*CASH/);
  assert.deepEqual(t.asked, ["card-one"]);
});

test("card-swap planner needs the destination token account owner before external delivery", () => {
  const plan = withPlan({ destination: invoice });
  assert.match(plan.problems.join("\n"), /destination CASH account owner could not be verified/);
  assert.deepEqual(plan.instructions, []);
});

test("card-swap planner refuses a destination account owned by the pocket", () => {
  const plan = withPlan({ destination: invoice, destinationOwner: pocket });
  assert.match(plan.problems.join("\n"), /destination points back/);
  assert.deepEqual(plan.instructions, []);
});

test("card-swap planner requires Jupiter output to stay in the pocket ATA before external delivery", () => {
  const plan = withPlan({ destination: invoice, destinationOwner: recordedUser, destinationRent: 0n, swap: swapFor(pocket, recordedUser, invoice) });
  assert.match(plan.problems.join("\n"), /pocket's CASH token account/);
  assert.deepEqual(plan.instructions, []);
});

test("two card pockets in one settings file keep their own keys, SOL and CASH limits, and provider addresses", async () => {
  const t = cliFixture();
  const [first, second] = sdk.parsePockets(t.pockets);
  assert.equal(first!.card!.maxPerPayment, amount);
  assert.equal(second!.card!.maxPerPayment, 2n * amount);
  assert.equal(await runCli(swap(pocket, "0.6"), t.deps), 1);
  assert.match(t.logs.join("\n"), /above this pocket's per-payment limit/);
  for (const p of [pocket, secondPocket]) {
    const dest = sdk.cashAta(p);
    t.accounts.set(key(dest), tokenAccount(p, 7n * cash));
  }
  t.deps.history!.signatures = async (a) => [pocket, secondPocket].some((p) => sdk.cashAta(p).equals(a))
    ? [{ signature: key(a), slot: 1, blockTime: now - 90_000, err: null }] : [];
  t.deps.history!.transaction = async (sig) => ({ meta: { err: null, preBalances: [0], postBalances: [2_000_000], innerInstructions: [],
    preTokenBalances: [], postTokenBalances: [{ accountIndex: 0, mint: key(sdk.CASH_MINT), uiTokenAmount: { amount: String(7n * cash) } }] },
    transaction: { message: { accountKeys: [sig], instructions: [] } } });
  // CASH only: the SOL budget still needs a complete SOL history, so use the same reader for both asset views.
  const cashHistory = t.deps.history!, cashSigs = cashHistory.signatures, cashTx = cashHistory.transaction;
  cashHistory.signatures = async (a) => a.equals(pocket) || a.equals(secondPocket) ? [{ signature: key(a), slot: 1, blockTime: now - 90_000, err: null }] : cashSigs(a);
  cashHistory.transaction = async (s) => s === key(pocket) || s === key(secondPocket)
    ? { meta: { err: null, preBalances: [0], postBalances: [3e9], innerInstructions: [] }, transaction: { message: { accountKeys: [s], instructions: [] } } } : cashTx(s);
  assert.equal(await runCli(pay(pocket, invoice, "2", "--yes"), t.deps), 1);
  assert.equal(await runCli(pay(pocket, otherInvoice, "1", "--yes"), t.deps), 1);
  assert.equal(await runCli(pay(secondPocket, invoice, "1", "--yes"), t.deps), 1);
  assert.equal(await runCli(pay(pocket, invoice, "1"), t.deps), 0, t.logs.join("\n"));
  assert.deepEqual(t.asked, []);
  assert.equal(await runCli(pay(pocket, invoice, "1", "--yes"), t.deps), 0, t.logs.join("\n"));
  assert.equal(await runCli(pay(secondPocket, otherInvoice, "2", "--yes"), t.deps), 0, t.logs.join("\n"));
  assert.equal(await runCli(pay(pocket, invoice, "1", "--yes"), t.deps), 1);
  writeFileSync(t.settingsPath, JSON.stringify({ pockets: [{ ...t.pockets[0], cashPer24h: "1000000" }, t.pockets[1]] }));
  assert.equal(await runCli(pay(pocket, invoice, "1", "--invoice-id", "second-invoice", "--yes"), t.deps), 1);
  assert.match(t.logs.join("\n"), /would pass this pocket's 24 h CASH limit/);
  assert.deepEqual(t.asked, ["card-one", "card-two"]);
  assert.equal(readdirSync(t.cardJobsDir).length, 2);
  for (const [n, [ix]] of t.sent.entries()) {
    assert.ok(ix!.programId.equals(sdk.TOKEN_2022_PROGRAM));
    assert.ok(ix!.keys[0]!.pubkey.equals(sdk.cashAta(n ? secondPocket : pocket)));
    assert.ok(ix!.keys[2]!.pubkey.equals(n ? otherInvoice : invoice));
    assert.equal(Buffer.from(ix!.data).readBigUInt64LE(1), BigInt(n + 1) * cash);
    assert.equal(ix!.data[9], 6);
  }
  assert.match(t.logs.join("\n"), /CASH per-payment limit[\s\S]*provider list[\s\S]*a job file already names this invoice/);
});

test("CASH on-chain history counts checked transfers and finds an invoice already paid", async () => {
  const src = sdk.cashAta(pocket), ix = sdk.cardCashPayIx(pocket, invoice, cash);
  const tokens = (amount: bigint) => [{ accountIndex: 0, mint: key(sdk.CASH_MINT), uiTokenAmount: { amount: amount.toString() } }];
  const h: sdk.HistoryReader = {
    async chainTime() { return now; },
    async signatures(a) { assert.ok(a.equals(src)); return [
      { signature: "cash-pay", slot: 2, blockTime: now - 60, err: null }, { signature: "fund", slot: 1, blockTime: now - 90_000, err: null },
    ]; },
    async balance() { throw new Error("expected token balance reconciliation"); },
    async transaction(s) { return s === "fund"
      ? { meta: { err: null, preBalances: [0], postBalances: [2_000_000], preTokenBalances: [], postTokenBalances: tokens(5n * cash), innerInstructions: [] },
        transaction: { message: { accountKeys: [key(src)], instructions: [] } } }
      : { meta: { err: null, preBalances: [2_000_000], postBalances: [2_000_000],
        preTokenBalances: tokens(5n * cash), postTokenBalances: tokens(4n * cash), innerInstructions: [] },
        transaction: { message: { accountKeys: [...ix.keys.map((a) => key(a.pubkey)), key(ix.programId)],
          instructions: [{ programIdIndex: 4, accounts: [0, 1, 2, 3], data: base58(ix.data) }] } } }; },
  };
  const read = (n: bigint) => sdk.cardHistory(h, pocket, now, undefined, undefined, undefined, { cashBalance: async () => n });
  const hist = await read(4n * cash);
  assert.equal(hist.spent, cash);
  assert.deepEqual(sdk.chainPaid(hist.transfers, { invoice: key(invoice), lamports: cash, expiresAt: now + 600 }), ["cash-pay"]);
  await assert.rejects(read(5n * cash), /spending cannot be counted/);
});

test("reviewer CC7-01: card-swap --destination refuses when CASH limits are unset, with zero Jupiter calls", async () => {
  const t = cliFixture();
  const settings = JSON.parse(readFileSync(t.settingsPath, "utf8"));
  delete settings.pockets[0].maxCashPerPayment;
  delete settings.pockets[0].cashPer24h;
  writeFileSync(t.settingsPath, JSON.stringify(settings));
  let jupCalls = 0;
  t.deps.jup = async () => { jupCalls++; throw new Error("unexpected Jupiter call"); };
  assert.equal(await runCli(swap(pocket, "0.5", "--destination", key(invoice)), t.deps), 1);
  assert.equal(jupCalls, 0);
  assert.match(t.logs.join("\n"), /this pocket's owner must set both CASH limits before using CASH/);
  assert.deepEqual(t.asked, []);
});
