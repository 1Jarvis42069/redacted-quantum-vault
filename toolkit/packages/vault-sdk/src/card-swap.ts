import { ComputeBudgetProgram, PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import { ASSOCIATED_TOKEN_PROGRAM, CASH_MINT, JUPITER, NATIVE_MINT, SYSTEM_PROGRAM, TOKEN_2022_PROGRAM, TOKEN_PROGRAM } from "./constants.ts";
import { cardCashLimitProblems, cardCashPayIx, cashAta } from "./card-cash.ts";
import { CARD_FEE_RESERVE } from "./card-pay.ts";
import { COMPUTE_BUDGET, toIx, type JupiterQuote, type JupiterSwapIxs } from "./jupiter-route.ts";
import { cardSlippageOK } from "./pockets.ts";
import { ataAddress } from "./payload.ts";
import { ataIdempotentIx, syncNativeIx } from "./defi.ts";

export const CARD_SWAP_DEFAULT_BPS = 50;
// A quote must still promise positive CASH output. A 100% price drop cannot do that.
export const CARD_SWAP_MAX_QUOTE_BPS = 9_999;
export const CARD_QUOTE_MAX_SECS = 30;
const SWAP_CU = 1_400_000, SWAP_PRICE = 71_428;
// Two 5,000-lamport signatures and a priority fee rounded up to the next lamport.
const SWAP_FEE = 10_000n + BigInt(Math.ceil(SWAP_CU * SWAP_PRICE / 1_000_000));
export const CARD_SWAP_USDC = new PublicKey("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
const EVENT_AUTHORITY = new PublicKey("D8cy77BBepLMngZx6ZukaTff5hCt1HrWyKk3Hnd9oitf");
const ROUTE = Buffer.from([229, 23, 203, 151, 122, 227, 173, 42]);
const PROGRAMS = [JUPITER, TOKEN_PROGRAM, TOKEN_2022_PROGRAM, ASSOCIATED_TOKEN_PROGRAM, COMPUTE_BUDGET, SYSTEM_PROGRAM];
type Quote = JupiterQuote & { platformFee?: unknown };
export type CardSwapInput = {
  pocket: PublicKey;
  /** An existing external CASH account, verified by the caller. Transfer the guaranteed output from the pocket's ATA. */
  destination?: PublicKey;
  /** Token-account owner decoded from the destination account, required for external delivery. */
  destinationOwner?: PublicKey;
  cashLimits?: { maxPerPayment: bigint | null; per24h: bigint | null; spent: bigint };
  /** Caller-supplied minimum in raw CASH units, if any. */
  minCash?: bigint;
  swapSigner: PublicKey; amount: bigint; balance: bigint; rentExemptMin: bigint;
  /** Upper bounds on rent needed up front. The pocket’s CASH ATA can persist, so it also counts against the spending limit. */
  legacyAtaRent: bigint; cashAtaRent: bigint; destinationRent: bigint;
  maxPerPayment: bigint | null; per24h: bigint | null; spent: bigint;
  maxSlippageBps: number; quoteStartedAt: number; now: number; quote: Quote; swap: JupiterSwapIxs;
};

export const cardQuoteFresh = (started: number, now: number) =>
  Number.isFinite(now - started) && now - started >= 0 && now - started <= CARD_QUOTE_MAX_SECS;
export function cardSwapQuoteFeeOK(q: Quote | null | undefined): boolean {
  const quotedFee = q?.platformFee as { amount?: unknown; feeBps?: unknown } | null | undefined;
  return quotedFee == null || (quotedFee.amount === "0" && quotedFee.feeBps === 0);
}
export const cardSwapCost = (amount: bigint, destinationRent: bigint) => amount + destinationRent + SWAP_FEE;
const positiveU64 = (s: unknown) => typeof s === "string" && /^\d{1,20}$/.test(s) && BigInt(s) > 0n && BigInt(s) < 1n << 64n;

// Jupiter v6 route (ExactIn), using the checked-in Jupiter IDL. Decode the whole route so trailing bytes
// cannot make the amount, slippage or fee appear different from what Jupiter actually reads.
function routeFields(d: Buffer, hops: number) {
  if (!d.subarray(0, 8).equals(ROUTE) || d.readUInt32LE(8) !== hops || hops < 1 || hops > 2) throw new Error("unsupported Jupiter route format");
  let o = 12;
  const bool = () => { const n = d.readUInt8(o++); if (n > 1) throw new Error("unsupported Jupiter route options"); return n === 1; };
  const slices = () => {
    const count = d.readUInt32LE(o);
    o += 4;
    if (count > 8) throw new Error("unsupported Jupiter remaining accounts");
    o += count * 2;
  };
  for (let hop = 0; hop < hops; hop++) {
    switch (d.readUInt8(o++)) {
      case 38: break; // MeteoraDlmm
      case 75: slices(); break; // MeteoraDlmmSwapV2
      case 17: case 117: case 141: case 177: case 203: case 205: bool(); break; // Whirlpool and BisonFi variants
      case 47: { bool(); if (bool()) slices(); break; } // WhirlpoolSwapV2
      default: throw new Error("unsupported Jupiter route venue");
    }
    if (d.readUInt8(o++) !== 100 || d.readUInt8(o++) !== hop || d.readUInt8(o++) !== hop + 1) throw new Error("unsupported split Jupiter route");
  }
  if (d.length !== o + 19) throw new Error("unsupported Jupiter route arguments");
  return { amount: d.readBigUInt64LE(o), out: d.readBigUInt64LE(o + 8), slippage: d.readUInt16LE(o + 16), fee: d[o + 18] };
}

function close(account: PublicKey, pocket: PublicKey, signer: PublicKey, program: PublicKey) {
  return new TransactionInstruction({ programId: program, data: Buffer.from([9]), keys: [
    { pubkey: account, isSigner: false, isWritable: true }, { pubkey: pocket, isSigner: false, isWritable: true },
    { pubkey: signer, isSigner: true, isWritable: false },
  ] });
}
const equalIx = (a: TransactionInstruction, b: TransactionInstruction) => a.programId.equals(b.programId) && a.data.equals(b.data)
  && a.keys.length === b.keys.length && a.keys.every((k, j) => k.pubkey.equals(b.keys[j]!.pubkey) && k.isSigner === b.keys[j]!.isSigner && k.isWritable === b.keys[j]!.isWritable);

type CardSwapLocalInput = Pick<CardSwapInput, "pocket" | "destination" | "destinationOwner" | "amount" | "balance"
  | "rentExemptMin" | "destinationRent" | "legacyAtaRent" | "maxPerPayment" | "per24h" | "spent">;

/** Before quoting, allow for at least the wrapped SOL account. The final plan supplies the actual route's rent. */
export function cardSwapLocalProblems(i: CardSwapLocalInput, temporaryRent = i.legacyAtaRent): string[] {
  const p: string[] = [];
  if (i.destination?.equals(cashAta(i.pocket)) || (i.destination && i.destinationOwner?.equals(i.pocket)))
    p.push("the destination points back to the pocket's CASH account");
  if (i.destination && !i.destinationOwner) p.push("the destination CASH account owner could not be verified");
  if (i.amount <= 0n || i.amount >= 1n << 64n) p.push("enter a positive SOL amount that fits in a transfer");
  if (i.maxPerPayment !== null && i.amount > i.maxPerPayment) p.push("the amount is above this pocket's per-payment limit");
  const cost = cardSwapCost(i.amount, i.destinationRent);
  if (i.per24h !== null && i.spent + cost > i.per24h) p.push("the swap would pass this pocket's 24 h SOL limit");
  if (i.balance - cost - temporaryRent < i.rentExemptMin + CARD_FEE_RESERVE) p.push("the pocket needs enough SOL for the swap, token-account rent and fees while keeping its wallet rent and card-payment fee reserve");
  return p;
}

/** Pure preflight. Return each refusal in order, or the locally built transaction to sign.
 * Only the one-use signer is exposed to Jupiter and its venues. The pocket authorizes only local ATA
 * setup and exact wrapping. Closing the temporary accounts in the same transaction returns rent or
 * fails atomically if an intermediate token balance remains. */
export function planCardSwap(i: CardSwapInput): { problems: string[]; instructions: TransactionInstruction[]; tables: PublicKey[]; minOut: bigint } {
  const p: string[] = [], q = i.quote, s = i.swap, signer = i.swapSigner;
  const source = ataAddress(signer, NATIVE_MINT, TOKEN_PROGRAM), destination = cashAta(i.pocket), tempCash = cashAta(signer);
  const intermediate = ataAddress(signer, CARD_SWAP_USDC, TOKEN_PROGRAM);
  const hops = q?.routePlan;
  const viaUsdc = Array.isArray(hops) && hops.length === 2;
  const needsTempCash = s?.swapInstruction?.accounts?.[3]?.pubkey === tempCash.toBase58();
  const temporaryRent = i.legacyAtaRent * (viaUsdc ? 2n : 1n) + (needsTempCash ? i.cashAtaRent : 0n);
  p.push(...cardSwapLocalProblems(i, temporaryRent));
  if (!cardQuoteFresh(i.quoteStartedAt, i.now)) p.push("the Jupiter quote is older than 30 seconds or its clock is invalid");
  if (q?.outputMint !== CASH_MINT.toBase58()) p.push("the quote must buy CASH");
  if (q?.inputMint !== NATIVE_MINT.toBase58() || q?.inAmount !== i.amount.toString() || q?.swapMode !== "ExactIn") p.push("the quote must sell exactly the requested SOL");
  if (!cardSlippageOK(i.maxSlippageBps) || !cardSlippageOK(q?.slippageBps) || q.slippageBps > i.maxSlippageBps) p.push("the quote exceeds the allowed slippage");
  if (!cardSwapQuoteFeeOK(q)) p.push("the quote includes a platform fee");
  const out = positiveU64(q?.outAmount) ? BigInt(q.outAmount) : 0n;
  const quotedMin = positiveU64(q?.otherAmountThreshold) ? BigInt(q.otherAmountThreshold) : 0n;
  const numerator = cardSlippageOK(q?.slippageBps) ? out * BigInt(10_000 - q.slippageBps) : 0n;
  const minOut = numerator / 10_000n;
  if (!minOut || quotedMin < minOut || quotedMin > (numerator + 9_999n) / 10_000n) p.push("the quote has an invalid minimum CASH output");
  if (i.minCash !== undefined && (i.minCash <= 0n || minOut < i.minCash)) p.push("the quote's minimum CASH output is below --min-cash or the requested minimum is invalid");
  if (i.destination && i.cashLimits) {
    const { maxPerPayment, per24h, spent } = i.cashLimits;
    p.push(...cardCashLimitProblems(out, maxPerPayment, per24h, spent));
  }
  const mints = viaUsdc ? [NATIVE_MINT, CARD_SWAP_USDC, CASH_MINT] : [NATIVE_MINT, CASH_MINT];
  if (!Array.isArray(hops) || hops.length !== mints.length - 1 || !hops.every((h, j) => h?.percent === 100
      && h.swapInfo?.inputMint === mints[j]!.toBase58() && h.swapInfo?.outputMint === mints[j + 1]!.toBase58())) p.push("the CASH route must be direct or pass through USDC without splits");

  const fund = i.amount > 0n && i.amount < 1n << 64n ? SystemProgram.transfer({ fromPubkey: i.pocket, toPubkey: source, lamports: i.amount }) : null;
  const setup = [ataIdempotentIx(i.pocket, NATIVE_MINT, signer),
    ataIdempotentIx(i.pocket, CASH_MINT, i.pocket, TOKEN_2022_PROGRAM),
    ...(viaUsdc ? [ataIdempotentIx(i.pocket, CARD_SWAP_USDC, signer)] : [])];
  const closeSol = close(source, i.pocket, signer, TOKEN_PROGRAM);
  let route: TransactionInstruction | undefined, tables: PublicKey[] = [];
  try {
    route = toIx(s.swapInstruction, "swapInstruction");
    const setupIxs = (s.setupInstructions ?? []).map((ix) => toIx(ix, "setupInstruction"));
    const budgetIxs = (s.computeBudgetInstructions ?? []).map((ix) => toIx(ix, "computeBudgetInstruction"));
    const cleanup = s.cleanupInstruction ? toIx(s.cleanupInstruction, "cleanupInstruction") : null;
    const other = (s.otherInstructions ?? []).map((ix) => toIx(ix, "otherInstruction"));
    const ledger = s.tokenLedgerInstruction ? toIx(s.tokenLedgerInstruction, "tokenLedgerInstruction") : null;
    if ([route, ...setupIxs, ...budgetIxs, ...other, ...[cleanup, ledger].filter((ix) => ix !== null)].some((ix) => !PROGRAMS.some((prog) => ix.programId.equals(prog)))) p.push("Jupiter returned an instruction for a program outside the allowlist");
    if (other.length || ledger || budgetIxs.some((ix) => !ix.programId.equals(COMPUTE_BUDGET) || ix.keys.length
        || !((ix.data[0] === 2 && ix.data.length === 5) || (ix.data[0] === 3 && ix.data.length === 9)))) p.push("Jupiter returned an unexpected extra instruction");
    const matches = (j: number, key: PublicKey, sign = false, write = false) => {
      const k = route!.keys[j];
      return k?.pubkey.equals(key) && k.isSigner === sign && k.isWritable === write;
    };
    // Jupiter can build the wrap and close for its user or its custom payer. We only send the local versions.
    const allowedSetup = [...setup, ataIdempotentIx(i.pocket, CASH_MINT, signer, TOKEN_2022_PROGRAM), syncNativeIx(source),
      ...(fund ? [fund, SystemProgram.transfer({ fromPubkey: signer, toPubkey: source, lamports: i.amount })] : [])];
    if (setupIxs.some((ix) => !allowedSetup.some((allowed) => equalIx(ix, allowed)))
        || (cleanup && !equalIx(cleanup, closeSol) && !equalIx(cleanup, close(source, signer, signer, TOKEN_PROGRAM)))) p.push("Jupiter requested a transfer or setup outside the swap's own accounts");
    if (!route.programId.equals(JUPITER) || !(matches(0, TOKEN_2022_PROGRAM) || matches(0, TOKEN_PROGRAM))
        || !matches(1, signer, true) || !matches(2, source, false, true) || !matches(7, EVENT_AUTHORITY) || !matches(8, JUPITER)) p.push("the route does not use the isolated SOL source and signer");
    if (!matches(5, CASH_MINT) || !((matches(3, destination, false, true) && (matches(4, JUPITER) || matches(4, destination, false, true)))
        || (needsTempCash && matches(3, tempCash, false, true) && matches(4, destination, false, true)))) p.push("the route must deliver to the pocket's CASH token account");
    if (!matches(6, JUPITER)) p.push("the route includes a fee or referral account");
    if (signer.equals(i.pocket) || route.keys.some((k) => k.pubkey.equals(i.pocket) || (k.isSigner && !k.pubkey.equals(signer))
        || k.pubkey.equals(SYSTEM_PROGRAM) || k.pubkey.equals(ASSOCIATED_TOKEN_PROGRAM))) p.push("the route asks for access outside the isolated swap");
    const f = routeFields(route.data, hops?.length ?? 0);
    if (f.amount !== i.amount || f.out !== out) p.push("the route's encoded amounts differ from the quote");
    if (f.slippage !== q.slippageBps || !cardSlippageOK(f.slippage) || f.slippage > i.maxSlippageBps) p.push("the route's encoded slippage differs from the allowed quote");
    if (f.fee !== 0) p.push("the route encodes a platform fee");
    tables = (s.addressLookupTableAddresses ?? []).map((key) => new PublicKey(key));
  } catch (e) {
    p.push(`Jupiter's instructions could not be checked: ${(e as Error).message}`);
  }
  if (p.length || !route || !fund) return { problems: p, instructions: [], tables: [], minOut };
  const instructions = [ComputeBudgetProgram.setComputeUnitLimit({ units: SWAP_CU }),
    ComputeBudgetProgram.setComputeUnitPrice({ microLamports: SWAP_PRICE }), ...setup,
    ...(needsTempCash ? [ataIdempotentIx(i.pocket, CASH_MINT, signer, TOKEN_2022_PROGRAM)] : []),
    fund, syncNativeIx(source), route,
    ...(i.destination ? [cardCashPayIx(i.pocket, i.destination, minOut)] : []),
    ...(needsTempCash ? [close(tempCash, i.pocket, signer, TOKEN_2022_PROGRAM)] : []),
    ...(viaUsdc ? [close(intermediate, i.pocket, signer, TOKEN_PROGRAM)] : []), closeSol];
  return { problems: p, instructions, tables, minOut };
}
