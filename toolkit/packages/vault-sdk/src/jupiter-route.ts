// A Jupiter route for a trading pocket (V7; trader side). Jupiter's quote + swap-instructions response, built with the
// pocket's signing address (auth) as the user, is checked against the pocket and wrapped in TRADE: only the swap
// instruction runs (inside TRADE, the pocket signing for auth); setup, cleanup, token-ledger and other instructions
// are refused, as auth can sign nothing outside TRADE. Sent as a v0 transaction with Jupiter's lookup tables.
//
// Privacy: Jupiter's API sees the pocket's address only when the trader passes --allow-jupiter-api (swap-instructions
// needs it); otherwise the route comes from a file. No key is ever sent anywhere.
import { AddressLookupTableAccount, MessageV0, PublicKey, TransactionInstruction, VersionedTransaction } from "@solana/web3.js";
import { JUPITER, TOKEN_2022_PROGRAM, TOKEN_PROGRAM } from "./constants.ts";

export const COMPUTE_BUDGET = new PublicKey("ComputeBudget111111111111111111111111111111");
export const ALT_PROGRAM = new PublicKey("AddressLookupTab1e1111111111111111111111111");
export const JUPITER_API = "https://lite-api.jup.ag/swap/v1";
/** The runtime's instruction stack limit (Agave MAX_INSTRUCTION_STACK_DEPTH = 5: a top-level instruction is height 1).
 *  TRADE is height 1, Jupiter 2, an AMM 3, its token transfers 4: one level to spare. An AMM that calls another
 *  program before the token program uses it up; deeper fails as CallDepth, which the simulation below catches. */
export const STACK_LIMIT = 5;

type JIx = { programId: string; accounts: { pubkey: string; isSigner: boolean; isWritable: boolean }[]; data: string };
export type JupiterQuote = { inputMint: string; outputMint: string; inAmount: string; outAmount: string; otherAmountThreshold: string; swapMode: string; slippageBps: number;
  routePlan: { swapInfo: { ammKey: string; label?: string; inputMint: string; outputMint: string }; percent: number }[] };
export type JupiterSwapIxs = { computeBudgetInstructions?: JIx[]; setupInstructions?: JIx[]; swapInstruction: JIx; cleanupInstruction?: JIx | null;
  otherInstructions?: JIx[]; tokenLedgerInstruction?: JIx | null; addressLookupTableAddresses?: string[] };
export type JupiterRoute = { quote: JupiterQuote; swap: JupiterSwapIxs };

export const toIx = (j: JIx, what: string): TransactionInstruction => {
  if (!j || typeof j.programId !== "string" || !Array.isArray(j.accounts) || typeof j.data !== "string") throw new Error(`${what}: not an instruction`);
  return new TransactionInstruction({ programId: new PublicKey(j.programId), data: Buffer.from(j.data, "base64"),
    keys: j.accounts.map((a) => {
      if (typeof a.isSigner !== "boolean" || typeof a.isWritable !== "boolean") throw new Error(`${what}: invalid account flags`);
      return { pubkey: new PublicKey(a.pubkey), isSigner: a.isSigner, isWritable: a.isWritable };
    }) });
};
/** The route checked against the pocket. Returns the swap instruction, the compute unit limit (Jupiter's, if it gave
 *  one), TRADE's max-in and min-out (the quote's in amount and its slippage floor), the lookup tables, and every mint the
 *  route passes through (to check on chain for Token-2022). Throws with the reason. */
export function checkJupiterRoute(r: JupiterRoute, o: { auth: PublicKey; inMint: PublicKey; outMint: PublicKey; inAccount: PublicKey; outAccount: PublicKey }) {
  const q = r?.quote, s = r?.swap;
  if (!q || !s) throw new Error("a route is { quote, swap }: Jupiter's quote and its swap-instructions response");
  if (q.swapMode !== "ExactIn") throw new Error("only an ExactIn route (sell an exact amount)");
  if (q.inputMint !== o.inMint.toBase58() || q.outputMint !== o.outMint.toBase58()) throw new Error(`the route sells ${q.inputMint} for ${q.outputMint}, not the pocket accounts asked for`);
  for (const [k, v] of [["setupInstructions", s.setupInstructions], ["otherInstructions", s.otherInstructions]] as const)
    if (v && v.length) throw new Error(`the route needs ${k}: the pocket's address can sign only the swap inside TRADE (its accounts must exist already; ask Jupiter with wrapAndUnwrapSol false)`);
  if (s.cleanupInstruction) throw new Error("the route needs a cleanup instruction (wrapped SOL unwrap?): not possible from a pocket; ask with wrapAndUnwrapSol false");
  if (s.tokenLedgerInstruction) throw new Error("token-ledger routes are not supported");
  const swap = toIx(s.swapInstruction, "swapInstruction");
  if (!swap.programId.equals(JUPITER)) throw new Error(`the swap instruction is for ${swap.programId.toBase58()}, not Jupiter`);
  const signers = swap.keys.filter((k) => k.isSigner).map((k) => k.pubkey);
  if (signers.some((k) => !k.equals(o.auth))) throw new Error("the swap instruction asks another signer than the pocket's address: it was not built for this pocket (userPublicKey = the pocket's signing address)");
  if (!swap.keys.some((k) => k.pubkey.equals(o.inAccount)) || !swap.keys.some((k) => k.pubkey.equals(o.outAccount))) throw new Error("the swap instruction does not use the pocket's own token accounts as source and destination");
  if (swap.keys.some((k) => k.pubkey.equals(TOKEN_2022_PROGRAM) && k.isWritable)) throw new Error("the route writes the Token-2022 program: refused");
  let cuLimit: number | null = null;
  for (const j of s.computeBudgetInstructions ?? []) {
    const ix = toIx(j, "computeBudgetInstructions");
    if (!ix.programId.equals(COMPUTE_BUDGET)) throw new Error("a compute budget instruction for another program");
    if (ix.data[0] === 2 && ix.data.length === 5) cuLimit = ix.data.readUInt32LE(1); // SetComputeUnitLimit; a price is the trader's choice, dropped
  }
  const num = (v: string, k: string) => { if (typeof v !== "string" || !/^\d+$/.test(v) || BigInt(v) <= 0n) throw new Error(`quote ${k} is not a positive amount`); return BigInt(v); };
  const mints = new Set<string>([q.inputMint, q.outputMint]);
  if (!Array.isArray(q.routePlan) || !q.routePlan.length) throw new Error("the quote has no route plan");
  for (const h of q.routePlan) { mints.add(h.swapInfo.inputMint); mints.add(h.swapInfo.outputMint); }
  return { swap, cuLimit, maxIn: num(q.inAmount, "inAmount"), minOut: num(q.otherAmountThreshold, "otherAmountThreshold"),
    alts: (s.addressLookupTableAddresses ?? []).map((a) => new PublicKey(a)), mints: [...mints].map((m) => new PublicKey(m)),
    hops: q.routePlan.map((h) => h.swapInfo.label ?? h.swapInfo.ammKey) };
}
/** Every mint must be a classic SPL Token mint (the pocket holds classic accounts; a Token-2022 hop is refused). */
export function token2022Problems(mints: PublicKey[], owners: (PublicKey | null)[]): string[] {
  return mints.flatMap((m, i) => (owners[i]?.equals(TOKEN_PROGRAM) ? [] : [owners[i]?.equals(TOKEN_2022_PROGRAM) ? `mint ${m.toBase58()} is Token-2022: refused` : `mint ${m.toBase58()} could not be read as an SPL Token mint`]));
}
/** A lookup table account read from chain. */
export function lookupTable(key: PublicKey, acc: { data: Uint8Array; owner: PublicKey } | null): AddressLookupTableAccount {
  if (!acc || !acc.owner.equals(ALT_PROGRAM)) throw new Error(`lookup table ${key.toBase58()} could not be read`);
  return new AddressLookupTableAccount({ key, state: AddressLookupTableAccount.deserialize(acc.data) });
}
/** The v0 transaction's size, signed by the trading key alone. */
export function v0Size(payer: PublicKey, ixs: TransactionInstruction[], alts: AddressLookupTableAccount[]): number {
  const msg = MessageV0.compile({ payerKey: payer, instructions: ixs, recentBlockhash: PublicKey.default.toBase58(), addressLookupTableAccounts: alts });
  return new VersionedTransaction(msg).serialize().length;
}
/** A simulation error that means the route is deeper than TRADE can carry. */
export const isDepthError = (err: unknown, logs: string[] = []) =>
  /CallDepth|MaxInstructionTraceLengthExceeded/.test(JSON.stringify(err ?? "")) || logs.some((l) => /call depth|Max instruction stack depth|exceeded max/i.test(l));
export const computeLimitIx = (units: number) => { const d = Buffer.alloc(5); d[0] = 2; d.writeUInt32LE(units, 1); return new TransactionInstruction({ programId: COMPUTE_BUDGET, keys: [], data: d }); };
/** The deepest "invoke [n]" a simulation's logs show: TRADE is 1. */
export const invokeDepth = (logs: string[]) => logs.reduce((m, l) => { const x = l.match(/ invoke \[(\d+)\]/); return x ? Math.max(m, Number(x[1])) : m; }, 0);
/** The quote request (no address in it) and the swap-instructions request (the pocket's signing address as the user,
 *  sent only with --allow-jupiter-api). Pure: the caller does the fetch. */
export function jupiterQuoteUrl(o: { inMint: PublicKey; outMint: PublicKey; amount: bigint; slippageBps: number }) {
  if (!Number.isInteger(o.slippageBps) || o.slippageBps < 1 || o.slippageBps > 5_000) throw new Error("slippage is 1 to 5000 basis points");
  if (o.amount < 1n) throw new Error("amount is at least 1 raw unit");
  const q = new URLSearchParams({ inputMint: o.inMint.toBase58(), outputMint: o.outMint.toBase58(), amount: o.amount.toString(), slippageBps: String(o.slippageBps), swapMode: "ExactIn" });
  return `${JUPITER_API}/quote?${q}`;
}
export function jupiterSwapIxsRequest(quote: JupiterQuote, auth: PublicKey, outAccount: PublicKey) {
  return { url: `${JUPITER_API}/swap-instructions`, body: { quoteResponse: quote, userPublicKey: auth.toBase58(), destinationTokenAccount: outAccount.toBase58(), wrapAndUnwrapSol: false, dynamicComputeUnitLimit: true } };
}
