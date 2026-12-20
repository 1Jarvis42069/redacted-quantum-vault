import { PublicKey, SystemProgram, type TransactionInstruction } from "@solana/web3.js";
import { CASH_DECIMALS, CASH_MINT, SYSTEM_PROGRAM, TOKEN_2022_PROGRAM } from "./constants.ts";
import { ataAddress } from "./payload.ts";
import { POCKET_WINDOW_SECS, b58bytes, type HistoryReader } from "./pockets.ts";

/** An invoice with less time left than this is not paid (the payment may land after it expires). */
export const CARD_MIN_LEFT_SECS = 120;
/** Kept back for the fee: the 5,000-lamport signature fee plus the CLI's largest priority fee (500,000 lamports). */
export const CARD_FEE_RESERVE = 505_000n;

/** An invoice's expiry: unix seconds, or an ISO 8601 time that names its zone (Z or ±hh:mm). */
export function parseExpiry(s: string): number {
  if (/^\d{1,11}$/.test(s)) return Number(s);
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/.test(s)) throw new Error(`expires: unix seconds, or an ISO time with its zone (e.g. 2026-12-11T20:30:00Z), not ${s}`);
  const t = Date.parse(s);
  if (!Number.isFinite(t)) throw new Error(`expires: ${s} is not a time`);
  return Math.floor(t / 1000);
}

export type CardPayInput = {
  pocket: PublicKey; invoice: PublicKey; amount: bigint; expiresAt: number; now: number;
  /** The pocket's lamports now. */ balance: bigint;
  /** Its owner's per-payment limit (lamports); null = none. */ maxPerPayment: bigint | null;
  /** Rent-exempt minimum of a plain wallet: the pocket keeps at least this after the payment and the largest fee. */ rentExemptMin: bigint;
  /** The invoice address's owner program now, or null when the address holds nothing yet. */ invoiceOwner: PublicKey | null;
};
/** Every reason not to pay, in order; [] = pay. Pure. */
export function cardPayProblems(i: CardPayInput): string[] {
  const p: string[] = [];
  if (i.amount <= 0n || i.amount >= 1n << 64n) p.push("the amount is above 0 and below 2^64 lamports");
  const left = i.expiresAt - i.now;
  if (left <= 0) p.push(`the invoice expired ${-left} s ago`);
  else if (left < CARD_MIN_LEFT_SECS) p.push(`the invoice has ${left} s left, under ${CARD_MIN_LEFT_SECS} s: get a fresh one`);
  if (i.maxPerPayment !== null && i.amount > i.maxPerPayment) p.push(`${i.amount} lamports is above this pocket's ${i.maxPerPayment} per payment (its owner's setting)`);
  // The fee is not known exactly (priority fee), so the pocket cannot be emptied to 0: it keeps its rent-exempt minimum
  // after the largest fee, or the network would refuse the transfer.
  if (i.balance - i.amount - CARD_FEE_RESERVE < i.rentExemptMin) p.push(`the pocket holds ${i.balance} lamports: paying ${i.amount} plus up to ${CARD_FEE_RESERVE} for the fee would leave it under the ${i.rentExemptMin} a wallet must keep: refill it first`);
  if (!i.invoiceOwner && i.amount < i.rentExemptMin) p.push(`the invoice address holds nothing yet, and ${i.amount} lamports is below the ${i.rentExemptMin} a new wallet needs: the network would refuse it`);
  if (i.invoice.equals(i.pocket)) p.push("the invoice address is the pocket itself");
  if (i.invoiceOwner && !i.invoiceOwner.equals(SYSTEM_PROGRAM)) p.push(`the invoice address is an account of program ${i.invoiceOwner.toBase58()}, not a plain SOL address: check the invoice (SOL invoices only)`);
  return p;
}
export const cardPayIx = (pocket: PublicKey, invoice: PublicKey, amount: bigint): TransactionInstruction =>
  SystemProgram.transfer({ fromPubkey: pocket, toPubkey: invoice, lamports: amount });

// ---- r28 M-1 / M-2, r29 N-2..N-4: what the card pocket already spent, and its transfers, from chain ----
const SYSTEM_ID = SYSTEM_PROGRAM.toBase58();
/** r29 N-2: a transfer from the pocket of the same amount to the same address this long before the invoice expires
 *  (or later) is taken as a payment of this invoice. SolCard's deposit invoices run 30 minutes; this is 4 times that. */
export const CARD_INVOICE_LIFETIME_SECS = 7_200;
export type CardTransfer = { signature: string; time: number; to: string; lamports: bigint };
/** The card pocket's own history over the last `windowSecs` of chain time (`now` = chainNow): `spent` = the sum of
 *  every fall in its lamports per transaction (payments and fees; refills are rises and do not offset it), and
 *  `transfers` = every System transfer from the pocket (top level or inner) in a successful transaction. Reads until a
 *  transaction older than the window by `slackSecs`. r29 N-4: a transaction the pocket did not sign is skipped (its
 *  lamports cannot fall in it; a header the RPC does not give counts as signed). For CASH, walk the associated token
 *  account instead, reconciling token balances and counting Token-2022 transfers including those made by a delegate.
 *  Anything unreadable throws. */
export async function cardHistory(h: HistoryReader, pocket: PublicKey, now: number, windowSecs = POCKET_WINDOW_SECS, maxPages = 5, slackSecs = 3_600,
  options: { cashBalance?: (minSlot: number) => Promise<bigint>; seen?: Set<string> } = {}): Promise<{ spent: bigint; transfers: CardTransfer[]; balance: bigint }> {
  const address = options.cashBalance ? ataAddress(pocket, CASH_MINT, TOKEN_2022_PROGRAM) : pocket, p = address.toBase58(), cutoff = now - windowSecs;
  let spent = 0n, before: string | undefined;
  const transfers: CardTransfer[] = [];
  // V7 r1 C2-L1 (reviewer): the sibling checks of pocketPaymentsInWindow. Block times may not run backwards by more than
  // the slack (checked to the end of the page the walk stops in); each transaction's closing balance is the next newer
  // one's opening balance; the newest one's closing balance is what the pocket holds now. A short or reordered history
  // then throws instead of reading as "nothing spent, nothing paid".
  // V7 r2 C2-L1 (reviewer): as the refill scanner, an empty or exhausted listing is checked against the balance too (an
  // exhausted one must open at 0), the transaction that ends the walk is read so its balance closes the chain, and the
  // block-time check runs on for 1,000 signatures past it, across a page boundary.
  let minTime = Infinity, past = false, afterStop = 0, newerPre: bigint | null = null, newestPost: bigint | null = null, newestSlot: number | null = null;
  const short = (why: string) => new Error(`the card pocket's history looks incomplete (${why}): its spending cannot be counted`);
  const done = async () => {
    const bal = options.cashBalance ? await options.cashBalance(newestSlot ?? 0) : await h.balance(address, newestSlot ?? 0);
    if ((newestPost ?? 0n) !== bal) throw short(`it holds ${bal} ${options.cashBalance ? "raw CASH units" : "lamports"}, but ${newestPost ?? 0n} after the newest transaction listed`);
    return { spent, transfers, balance: bal };
  };
  for (let page = 0; ; page++) {
    if (!past && page >= maxPages) throw new Error(`the card pocket has more than ${maxPages * 1000} transactions in the window: its spending cannot be counted`);
    const sigs = await h.signatures(address, before);
    for (const s of sigs) {
      if (typeof s.blockTime !== "number") throw new Error(`transaction ${s.signature} has no block time: the card pocket's spending cannot be counted`);
      if (s.blockTime - minTime > slackSecs) throw short(`block times run backwards: ${s.signature} is listed as older than a transaction at ${minTime} but has block time ${s.blockTime}`);
      if (s.blockTime < minTime) minTime = s.blockTime;
      if (past) { afterStop++; continue; }
      if (newestSlot === null) newestSlot = s.slot;
      const tx = await h.transaction(s.signature);
      if (!tx || !tx.meta) throw new Error(`transaction ${s.signature} could not be read: the card pocket's spending cannot be counted`);
      const keys = [...tx.transaction.message.accountKeys, ...(tx.meta.loadedAddresses?.writable ?? []), ...(tx.meta.loadedAddresses?.readonly ?? [])];
      const i = keys.indexOf(p), preLamports = tx.meta.preBalances[i], postLamports = tx.meta.postBalances[i];
      if (i < 0 || !Number.isSafeInteger(preLamports) || !Number.isSafeInteger(postLamports)) throw new Error(`${s.signature} does not list the card pocket's balance`);
      const tokenAmount = (list: typeof tx.meta.preTokenBalances, lamports: number) => {
        const token = list?.find((t) => t.accountIndex === i);
        if (token?.mint === CASH_MINT.toBase58() && /^\d{1,20}$/.test(token.uiTokenAmount.amount)) return BigInt(token.uiTokenAmount.amount);
        if (!lamports && !token) return 0n;
        throw short(`${s.signature} does not list the pocket's CASH balance`);
      };
      const pre = options.cashBalance ? tokenAmount(tx.meta.preTokenBalances, preLamports!) : BigInt(preLamports!);
      const post = options.cashBalance ? tokenAmount(tx.meta.postTokenBalances, postLamports!) : BigInt(postLamports!);
      if (newerPre === null) newestPost = post; else if (post !== newerPre) throw short(`it held ${post} after ${s.signature}, but ${newerPre} before the next transaction listed`);
      newerPre = pre;
      if (s.blockTime < cutoff - slackSecs) { past = true; continue; } // far before the window: its balance closes the chain
      options.seen?.add(s.signature);
      const signers = tx.transaction.message.header?.numRequiredSignatures;
      if (!options.cashBalance && typeof signers === "number" && i >= signers) { if (post < pre) throw new Error(`${s.signature}: the card pocket's lamports fell in a transaction it did not sign`); continue; }
      const inner = tx.meta.innerInstructions;
      if (!Array.isArray(inner) || !inner.every((x) => x && Array.isArray(x.instructions))) throw new Error(`${s.signature} has no inner instruction list: a payment could hide there`);
      let outgoing = 0n;
      if (!s.err && !tx.meta.err) for (const ix of [...tx.transaction.message.instructions, ...inner.flatMap((x) => x.instructions)]) {
        if (keys[ix.programIdIndex] === undefined || !Array.isArray(ix.accounts) || ix.accounts.some((a) => keys[a] === undefined)) throw short(`${s.signature} has an instruction whose account index has no key`);
        if (keys[ix.accounts[0]!] !== p) continue;
        if (options.cashBalance ? keys[ix.programIdIndex] !== TOKEN_2022_PROGRAM.toBase58() : keys[ix.programIdIndex] !== SYSTEM_ID) continue;
        const d = b58bytes(ix.data), view = new DataView(d.buffer, d.byteOffset);
        let amount: bigint, to: string | undefined;
        if (options.cashBalance && d.length === 10 && d[0] === 12 && d[9] === CASH_DECIMALS && keys[ix.accounts[1]!] === CASH_MINT.toBase58()) {
          amount = view.getBigUint64(1, true); to = keys[ix.accounts[2]!];
        } else if (options.cashBalance && d.length === 9 && d[0] === 3) {
          amount = view.getBigUint64(1, true); to = keys[ix.accounts[1]!];
        } else if (!options.cashBalance && d.length === 12 && view.getUint32(0, true) === 2) {
          amount = view.getBigUint64(4, true); to = keys[ix.accounts[1]!];
        } else continue;
        if (!to) throw short(`${s.signature} has a transfer without a recipient`);
        if (to === p) continue;
        outgoing += amount;
        transfers.push({ signature: s.signature, time: s.blockTime, to, lamports: amount });
      }
      const decrease = pre > post ? pre - post : 0n;
      if (s.blockTime >= cutoff) spent += options.cashBalance && outgoing > decrease ? outgoing : decrease;
    }
    if (sigs.length < 1000) { if (!past && newerPre !== null && newerPre !== 0n) throw short(`the oldest transaction listed starts with ${newerPre} ${options.cashBalance ? "raw CASH units" : "lamports"} in the pocket, not 0`); return done(); }
    if (past && afterStop >= 1000) return done();
    before = sigs[sigs.length - 1]!.signature;
  }
}

/** One card-pay attempt as its local job file holds it (the send ledger). */
export type CardJob = { pocket: string; invoice: string; lamports: string; expiresAt: number | null; startedAt: number; status: string; invoiceId?: string | null; signature?: string; token?: "sol" | "cash" | "swap"; solCost?: string; cashDelivered?: string };
/** r29 N-2: the duplicate key of an invoice: its address, amount and expiry, and the provider's invoice id when given.
 *  A job file that does not name all of them (an older one, or one that cannot be read) counts as this invoice. */
export const sameInvoice = (j: Partial<CardJob> | null, k: { invoice: string; lamports: bigint; expiresAt: number; invoiceId: string | null; token?: "sol" | "cash" }) =>
  !j ? true : j.status === "not-sent" || j.token === "swap" || j.expiresAt === null || (j.token ?? "sol") !== (k.token ?? "sol") ? false
    : j.invoice === undefined || j.lamports === undefined || j.expiresAt === undefined ? true
    : j.invoice === k.invoice && j.lamports === k.lamports.toString() && j.expiresAt === k.expiresAt && (j.invoiceId ?? null) === k.invoiceId;
/** r29 N-2: chain transfers that may be this invoice's payment: same address, same amount, within its lifetime. */
export const chainPaid = (t: CardTransfer[], k: { invoice: string; lamports: bigint; expiresAt: number }) =>
  t.filter((x) => x.to === k.invoice && x.lamports === k.lamports && x.time >= k.expiresAt - CARD_INVOICE_LIFETIME_SECS).map((x) => x.signature);
/** r29 N-3: this pocket's jobs started in the window that the chain history does not show (sending, unknown, or paid
 *  but not yet listed): each may still land, so its amount counts against the 24 h card limit. A job matches a chain
 *  transfer by its signature, or, without one, by address and amount at or after its start (less `slackSecs`). */
export function unseenJobs(jobs: CardJob[], pocket: string, transfers: CardTransfer[], now: number, windowSecs = POCKET_WINDOW_SECS, slackSecs = 300, seen: ReadonlySet<string> = new Set()): CardJob[] {
  const used = new Set<string>();
  return jobs.filter((j) => {
    if (j.status === "not-sent" || j.pocket !== pocket || j.startedAt < now - windowSecs) return false;
    if (j.signature && seen.has(j.signature)) return false;
    const m = transfers.find((t) => !used.has(t.signature) && (j.signature ? t.signature === j.signature : t.to === j.invoice && t.lamports.toString() === j.lamports && t.time >= j.startedAt - slackSecs));
    if (m) { used.add(m.signature); return false; }
    return true;
  });
}
