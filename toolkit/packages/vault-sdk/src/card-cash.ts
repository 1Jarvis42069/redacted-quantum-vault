import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { CARD_FEE_RESERVE, CARD_MIN_LEFT_SECS } from "./card-pay.ts";
import { CASH_DECIMALS, CASH_MINT, TOKEN_2022_PROGRAM } from "./constants.ts";
import { ataAddress } from "./payload.ts";

export const cashAta = (owner: PublicKey) => ataAddress(owner, CASH_MINT, TOKEN_2022_PROGRAM);
export type CardTokenAccount = { data: Uint8Array; owner: PublicKey };

/** CASH payment and swap support the recorded mint extensions with its transfer hook inactive.
 *  512 bytes bounds an ATA with these extensions, including a confidential transfer account. */
export const CASH_ATA_RENT_BYTES = 512;
export function cashMintSupported(a: CardTokenAccount | null): boolean {
  if (!a?.owner.equals(TOKEN_2022_PROGRAM) || a.data.length < 166 || a.data[44] !== CASH_DECIMALS || a.data[45] !== 1 || a.data[165] !== 1) return false;
  const data = Buffer.from(a.data);
  const seen = new Set<number>();
  for (let i = 166; i < data.length;) {
    if (i + 4 > data.length) return false;
    const type = data.readUInt16LE(i), len = data.readUInt16LE(i + 2);
    if (![3, 4, 6, 12, 14, 18, 19].includes(type) || seen.has(type) || i + 4 + len > data.length) return false;
    seen.add(type);
    if (type === 14 && (len !== 64 || data.subarray(i + 36, i + 68).some(Boolean))) return false;
    i += 4 + len;
  }
  return true;
}

export function cashAccount(a: CardTokenAccount | null): { owner: PublicKey; amount: bigint } | null {
  if (!a?.owner.equals(TOKEN_2022_PROGRAM) || a.data.length < 165 || a.data[108] !== 1 || !new PublicKey(a.data.subarray(0, 32)).equals(CASH_MINT)) return null;
  return { owner: new PublicKey(a.data.subarray(32, 64)), amount: Buffer.from(a.data).readBigUInt64LE(64) };
}

export function cardCashPayIx(pocket: PublicKey, invoice: PublicKey, amount: bigint): TransactionInstruction {
  const data = Buffer.alloc(10);
  data[0] = 12; // TransferChecked
  data.writeBigUInt64LE(amount, 1);
  data[9] = CASH_DECIMALS;
  return new TransactionInstruction({ programId: TOKEN_2022_PROGRAM, data, keys: [
    { pubkey: cashAta(pocket), isSigner: false, isWritable: true },
    { pubkey: CASH_MINT, isSigner: false, isWritable: false },
    { pubkey: invoice, isSigner: false, isWritable: true },
    { pubkey: pocket, isSigner: true, isWritable: false },
  ] });
}

export function cardCashLimitProblems(amount: bigint, maxPerPayment: bigint | null, per24h: bigint | null, spent: bigint): string[] {
  const p: string[] = [];
  if (maxPerPayment !== null && amount > maxPerPayment) p.push("the amount is above this pocket's CASH per-payment limit");
  if (per24h !== null && spent + amount > per24h) p.push("the amount would pass this pocket's 24 h CASH limit");
  return p;
}

export function cardCashPayProblems(i: { pocket: PublicKey; invoice: PublicKey; amount: bigint; expiresAt: number | null; now: number;
  balance: bigint; rentExemptMin: bigint; source: CardTokenAccount | null; destination: CardTokenAccount | null;
  maxPerPayment: bigint | null; per24h: bigint | null; spent: bigint }): string[] {
  const p: string[] = [], source = cashAccount(i.source), dest = cashAccount(i.destination);
  if (i.amount <= 0n || i.amount >= 1n << 64n) p.push("enter a positive CASH amount that fits in a token transfer");
  if (i.expiresAt !== null) {
    const left = i.expiresAt - i.now;
    if (left <= 0) p.push("the invoice has expired");
    else if (left < CARD_MIN_LEFT_SECS) p.push("the invoice has under 2 minutes left");
  }
  p.push(...cardCashLimitProblems(i.amount, i.maxPerPayment, i.per24h, i.spent));
  if (i.balance - CARD_FEE_RESERVE < i.rentExemptMin) p.push("the pocket needs enough SOL for wallet rent and the transaction fee");
  if (!source?.owner.equals(i.pocket) || source.amount < i.amount) p.push("the pocket's own CASH account has insufficient spendable CASH");
  if (!dest) p.push("the destination must be an initialized Token-2022 CASH account");
  if (i.invoice.equals(cashAta(i.pocket)) || dest?.owner.equals(i.pocket)) p.push("the invoice points back to this pocket");
  return p;
}
