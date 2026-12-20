// What the approval screen (components/v4/OpenProposal) may believe about a proposal without asking anyone, and the
// tests that decide whether Approve can be pressed. Kept apart from the screen, with no React and nothing of the
// browser in it, so scripts/pq-v4-approve-gate-test.ts can run every rule here offline.
import { PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import { ASSOCIATED_TOKEN_PROGRAM_ID, NATIVE_MINT, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID } from "@solana/spl-token";
import { ata, slotsOf, u64At } from "@/lib/v4-devnet";
import { pocketWords } from "@/lib/known-pockets";
import { MINT_RENT, describeTokenIx } from "@/lib/v4-token";
import { poolProgram } from "@/lib/pool/chain";
import type { PoolGov } from "@/lib/pool/pause";
import { pauseStepLine } from "@/lib/pool/pause-gov";
import { feeStepLine } from "@/lib/pool/fee-gov";
import { adminStepLine, type PoolRentFloors } from "@/lib/pool/admin-gov";
import { configPda, decodePauseState } from "@redacted-usd/pool-sdk";
import type { ChainAccount } from "@/lib/v5-loader";
import { defiLine } from "@/lib/defi-readers";

// The two token programs this page reads: classic Token and Token-2022. An account under any other program proves nothing here.
const isTokenProgram = (p: PublicKey) => p.equals(TOKEN_PROGRAM_ID) || p.equals(TOKEN_2022_PROGRAM_ID);
/** Whether `account` is THE token account of `owner` for `mint`: the address made from the two, under classic Token or
 *  under Token-2022. Only the associated-token program can open an account at such an address, and it opens it for
 *  that owner, so whose it was when it was opened is known from the address alone: no RPC has a say in it. Only that
 *  owner could hand it on afterwards (classic Token lets an owner do that; Token-2022 does not for these accounts).
 *  For the vault's own account that takes a proposal the members approve. The vault's program refuses one for an
 *  account that was there before, but NOT for an account the same proposal opens and hands on in one go; so that
 *  step is a ✗ on this screen (handOverLine, below), and no tick box gets past it. */
export const isAtaOf = (mint: PublicKey, owner: PublicKey, account: PublicKey) => [TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID].some((p) => ata(mint, owner, p).equals(account));

const isOpen = (ix: TransactionInstruction) => ix.programId.equals(ASSOCIATED_TOKEN_PROGRAM_ID) && ix.data.length === 1 && ix.data[0] === 1; // the associated-token program's "create if missing" ("create idempotent")
/** The token accounts a proposal itself opens, each with the owner it gets: an associated-token "create idempotent"
 *  (payer, account, owner, mint, system program, token program) whose account is the address made from that owner,
 *  that mint and the token program the instruction itself names. Then the proposal alone proves the owner: when it
 *  executes, the associated-token program refuses an address not made that way, and refuses an account already there
 *  that belongs to someone else. An instruction that names no token program, or one that is neither classic Token nor
 *  Token-2022, proves nothing and is left out (its account's owner is then asked of the RPC, and shown as such). */
export const opensOf = (ixs: TransactionInstruction[]): Map<string, string> => new Map(ixs.filter((ix) => isOpen(ix) && ix.keys.length >= 6
  && isTokenProgram(ix.keys[5]!.pubkey) && ata(ix.keys[3]!.pubkey, ix.keys[2]!.pubkey, ix.keys[5]!.pubkey).equals(ix.keys[1]!.pubkey)).map((ix) => [ix.keys[1]!.pubkey.toBase58(), ix.keys[2]!.pubkey.toBase58()]));
/** An associated-token "create if missing" as a line, or null when `ix` is not one. It reads as an ordinary opening
 *  only when it is one opensOf accepts: then the account it opens is the one made from the owner and the token it
 *  names. If not (another address, or a program in the token program's place that is not one), this page cannot say
 *  which account the vault would be paying for, or which program would get it: a ⚠. */
export function openLine(ix: TransactionInstruction, c: { vault: PublicKey; name: (mint: PublicKey) => string }): string | null {
  if (!isOpen(ix)) return null;
  const k = ix.keys.map((x) => x.pubkey);
  if (!opensOf([ix]).size) return `⚠ Open a token account, with the vault paying its rent: this page cannot check which account it opens (the address it names${k[1] ? `, ${k[1].toBase58()},` : ""} is not the one made from the owner, the token and the token program it names, or that program is not a token program) — do not approve unless you know what it is`;
  const mine = k[2]!.equals(c.vault);
  return `Open ${mine ? "the vault's" : `${k[2]!.toBase58()}'s`} token account for ${c.name(k[3]!)} if ${mine ? "it has none" : "they have none"} (the vault pays its rent)`;
}

/** A token account as chain holds it, or null when the bytes are not one. `program`: the program the account belongs
 *  to. Classic Token: exactly 165 bytes. Token-2022: 165 bytes, or longer with the byte after them saying "account"
 *  (2; a 1 there is a token's own account), and never 355 bytes, the size Token-2022 keeps for its multi-signer
 *  accounts and itself refuses as a token account. The mint is the first 32 bytes, the owner the next 32, in both. */
export const tokenAccountOf = (program: string, d: Uint8Array): { mint: string; owner: string } | null =>
  (program === TOKEN_PROGRAM_ID.toBase58() && d.length === 165) || (program === TOKEN_2022_PROGRAM_ID.toBase58() && (d.length === 165 || (d.length > 165 && d.length !== 355 && d[165] === 2)))
    ? { mint: new PublicKey(d.subarray(0, 32)).toBase58(), owner: new PublicKey(d.subarray(32, 64)).toBase58() } : null;

/** The decimals of the tokens this page knows for itself, by the token's address: wrapped SOL, mainnet USDC and USDT
 *  (the same addresses as lib/jupiter-swap), and rUSD (read from chain 2026-11-14: classic Token, 6 decimals). They are classic Token tokens, whose decimals are set when the token
 *  is made and can never change, so no RPC and nothing this device remembers has a say in them. */
export const SURE_DECIMALS: Record<string, number> = { [NATIVE_MINT.toBase58()]: 9, EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v: 6, Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB: 6, "78PYM7GSPpBX59aoo9D6xWsBKicU2MjiTBV3fT4krUSD": 6 };
/** An amount of a token in words. A proposal carries amounts in the token's smallest unit, and how many decimals the
 *  token has decides how they read: the same number is 50,000 of a token or 0.05 of it. For any token not listed
 *  above, the decimals are what the member's RPC answered (now, or when this device last asked: the screen keeps
 *  them), and an RPC can lie: with a proposer's stolen key, a swap that asks for next to nothing in return could then
 *  read as a fair one. So such an amount is never shown alone: the number the proposal itself carries stands beside
 *  it, with who vouches for the decimals. `sure`: decimals this page knows for itself. `read`: what the RPC said
 *  (undefined: nothing yet, and then only the smallest unit is shown, never a guess). `units`: (amount, decimals) in words. */
export function amountWords(a: bigint, name: string, sure: number | undefined, read: number | undefined, units: (amount: bigint, decimals: number) => string): string {
  const raw = a.toLocaleString("en-US");
  return sure !== undefined ? `${units(a, sure)} ${name}` : read === undefined ? `${raw} (in the smallest unit) of ${name}`
    : `${units(a, read)} ${name} (${raw} in its smallest unit; that this token has ${read} decimal${read === 1 ? "" : "s"} is what the RPC this device uses reports, not something this page can check)`;
}

const LOOKING = "(looking up its owner…)";
/** Whose the token account `account` (of `mint`) is, in words for a line. In this order:
 *   1. the vault's own account for the mint: known from its address;
 *   2. an account this proposal opens (`opens`, from opensOf): known from the proposal;
 *   3. otherwise `read` gives what the member's RPC answered (undefined: no answer yet). An RPC can lie, and with a
 *      proposer's stolen key a payment to a thief could then read as a move inside the vault. So its answer is stated
 *      as a fact only when the address itself confirms it (the account is THE token account of the owner the RPC
 *      names); if not, the line is a ⚠ that says who is speaking, and it takes a tick box to approve. */
export function ownerWords(vault: PublicKey, mint: PublicKey, account: PublicKey, opens: Map<string, string>, name: (mint: PublicKey) => string,
  read: (account: string) => { owner: string; mint: string } | "none" | "unread" | undefined): string {
  if (isAtaOf(mint, vault, account)) return "the vault's own token account";
  const a = account.toBase58(), who = (o: string) => o === vault.toBase58() ? "the vault" : o, opened = opens.get(a);
  if (opened) return `token account ${a}, which belongs to ${who(opened)} (this proposal opens it)`;
  const o = read(a);
  if (o === undefined) return `token account ${a} ${LOOKING}`;
  if (o === "unread") return `⚠ token account ${a}, whose owner this page could not read`;
  if (o === "none" || o.mint !== mint.toBase58()) return `⚠ token account ${a}, which is not on chain as a ${name(mint)} account, so this page cannot tell whose it is`;
  return isAtaOf(mint, new PublicKey(o.owner), account) ? `token account ${a}, which belongs to ${who(o.owner)}`
    : `⚠ token account ${a}: the RPC this device uses says it belongs to ${who(o.owner)}, and this page cannot check that itself`;
}

/** A token transfer as a line, or null when `ix` is not one. TransferChecked: source, mint, destination, authority |
 *  12, amount, decimals; the same in classic Token and Token-2022. The vault's own source account is the one made
 *  under the token program the instruction is for: then it is a send from the vault, and reads as it always did.
 *  Any other source is a "take". The vault signs a take either as that account's owner (another token account of the
 *  vault: then this is the vault's own money leaving) or because the owner allowed it to. This page cannot see such an
 *  allowance, so it never says there is one: whose the source is gets the same words as the receiving account
 *  (`own`), with the same ⚠ wherever only the RPC says so.
 *  A Token-2022 line also says what that kind of token can mean for the amount, and two more things are looked at.
 *  Token-2022 hands every account past the four to code of the token's maker (its transfer hook), and takes a
 *  signature away only from the four. When the vault itself authorises the transfer (as owner, or as the one allowed)
 *  it is one of the four, and each account past them is a ⚠. When another account authorises it (a multi-signer
 *  account that lists the vault, which anyone can make), the vault comes after the four, and the maker's code would
 *  run with the vault's signature: it could move whatever the vault holds. That is a ✗.
 *  Token-2022 runs that hook from two instructions: TransferChecked, and the same transfer with its fee stated
 *  (TransferCheckedWithFee: 26, 1, amount, decimals, fee; the same accounts). Either of them in a form this page does
 *  not read in full (the second always; the first with bytes after its ten) is the same hazard when another account
 *  authorises it, so it is the same ✗: never just "unrecognised", which a tick box lets through. */
export function transferLine(ix: TransactionInstruction, c: { vault: PublicKey; name: (mint: PublicKey) => string; units: (amount: bigint, decimals: number) => string; own: (mint: PublicKey, account: PublicKey) => string }): string | null {
  const d = new Uint8Array(ix.data), k = ix.keys.map((x) => x.pubkey);
  if (!isTokenProgram(ix.programId) || d[0] !== 12 || d.length !== 10) return ix.programId.equals(TOKEN_2022_PROGRAM_ID) && (d[0] === 12 || (d[0] === 26 && d[1] === 1)) && !k[3]?.equals(c.vault)
    ? `✗ A Token-2022 transfer in a form this page does not read in full (${d.length} bytes), and the account that authorises it is not the vault: with the vault among the further accounts, code of the token's maker (its transfer-hook program) could run with the vault's signature. Do not approve` : null;
  const what = `${c.units(u64At(d, 1), d[9]!)} ${c.name(k[1]!)}`, to = c.own(k[1]!, k[2]!);
  let line = `Send ${what} from the vault to ${to}`;
  if (!k[0]!.equals(ata(k[1]!, c.vault, ix.programId))) {
    const from = c.own(k[1]!, k[0]!), unsure = from.includes("⚠") || from.includes(LOOKING);
    // The vault's account under the other token program needs no more words. Someone else's, known from its address,
    // reads plainly. Where the owner is not known for sure, both readings are spelled out.
    const how = isAtaOf(k[1]!, c.vault, k[0]!) ? "" : unsure ? " (if that account is the vault's, these are the vault's own tokens; if it is someone else's, this works only if its owner has allowed the vault to take them)"
      : " (this works only if its owner has allowed the vault to take it)";
    line = `Take ${what} from ${from}${how} into ${to}`;
  }
  if (ix.programId.equals(TOKEN_PROGRAM_ID)) return line;
  if (!k[3]?.equals(c.vault)) return `✗ ${line}. This is a Token-2022 token, and the account that authorises this transfer is not the vault: with the vault among the further accounts, code of the token's maker (its transfer-hook program) could run with the vault's signature. Do not approve`;
  const extra = k.slice(4).map((x) => x.toBase58());
  return `${line}. This is a Token-2022 token (${k[1]!.toBase58()}), so the token's own rules apply: for example, if it charges a transfer fee, less arrives than is sent (a token can also earn interest or scale its balances, and a wallet then shows another figure for the same tokens)${d[9] === 0 ? ". It has no decimals, so one unit can be a whole item, such as an LP position" : ""}${
    extra.length ? `. ⚠ It also carries ${extra.length} extra account${extra.length === 1 ? "" : "s"}, which the token program hands to the token's transfer-hook program (code the token's maker wrote, run on every transfer): ${extra.join(", ")} — do not approve unless you know what ${extra.length === 1 ? "it is" : "they are"}` : ""}`;
}

/** Handing a token account to another owner (SetAuthority for the account's owner: 6, 2, then the new owner), as a ✗
 *  line; null when `ix` is not that. The vault can sign this only for a token account of its own, and never needs to
 *  (to pay someone, it sends). The vault's program refuses it for an account that was there before the proposal ran,
 *  but lets through an account the same proposal opens: and that can be the vault's own account for a token, which
 *  this page, and everyone paying the vault, would go on taking for the vault's. */
export function handOverLine(ix: TransactionInstruction): string | null {
  const d = new Uint8Array(ix.data);
  if (!isTokenProgram(ix.programId) || d[0] !== 6 || d[1] !== 2) return null;
  return `✗ Hand token account ${ix.keys[0]?.pubkey.toBase58() ?? "(none named)"} over to ${d.length === 35 && d[2] === 1 ? new PublicKey(d.subarray(3, 35)).toBase58() : "another owner"}: whatever is in it, or is sent to it later, would then be theirs. A vault never needs this. Do not approve`;
}

/** Closing the vault's own wrapped-SOL account (classic Token CloseAccount: account, destination, authority | 9), as
 *  a line; null for anything else, which stays "unrecognised". LP steps on a pool with SOL in it end with this. It is
 *  read without a warning only in the one shape that cannot lose anything: the account is the vault's wrapped-SOL
 *  account by its address, the vault signs, and the vault receives all the SOL in it. */
export function closeLine(ix: TransactionInstruction, vault: PublicKey): string | null {
  if (!ix.programId.equals(TOKEN_PROGRAM_ID) || ix.data.length !== 1 || ix.data[0] !== 9 || ix.keys.length !== 3) return null;
  const [account, to, by] = ix.keys.map((x) => x.pubkey);
  return account!.equals(ata(NATIVE_MINT, vault)) && to!.equals(vault) && by!.equals(vault) ? "Close the vault's wrapped-SOL account: the SOL in it returns to the vault" : null;
}

/** One instruction of an exec payload as a line, for the steps this page reads without the vault's privacy keys or a
 *  look at chain: a SOL payment, opening a token account, a token transfer, handing an account over, closing the
 *  vault's wrapped SOL, creating or minting a token. null: none of those (Rings, LP and anything else are read by the
 *  screen that calls this). Used by the v4 approval screen (components/v4/OpenProposal) and the v5 approval card
 *  (lib/v5-card), so both read a step the same way. `fresh`: decimals of tokens the proposal itself creates
 *  (lib/v4-token newMintDecimals); `minted`: an amount of such a token, or of any other, in words. */
/** Every lamport (audit r20, reviewer L: the site's 6-decimal cut showed a send under 0.000001 SOL as 0). */
export const exactSol = (l: bigint) => { const f = (l % 1_000_000_000n).toString().padStart(9, "0").replace(/0+$/, ""); return `${(l / 1_000_000_000n).toLocaleString("en-US")}${f ? `.${f}` : ""}`; };
export function stepLine(ix: TransactionInstruction, c: { vault: PublicKey; name: (mint: PublicKey) => string; units: (amount: bigint, decimals: number) => string;
  own: (mint: PublicKey, account: PublicKey) => string; fresh: Map<string, number>; minted: (mint: PublicKey, units: bigint) => string; poolGov?: () => PoolGov; feeWallet?: (address: string) => ChainAccount | "unread" | undefined; poolRents?: PoolRentFloors;
  /** Live rent exemption for an 82-byte mint account; falls back to MINT_RENT (2,575/byte). */
  mintRent?: bigint;
  /** V7 r5 (reviewer S4-12): the pool program for a caller outside the site (the vault CLI's propose-ixs preview); default the site's. */
  poolProgram?: PublicKey | null;
  /** Every step of the proposal (the DeFi readers check a step against the others: lib/defi-readers DefiCtx). */
  ixs?: readonly TransactionInstruction[] }): string | null {
  const d = new Uint8Array(ix.data), k = ix.keys.map((x) => x.pubkey);
  const mintRent = c.mintRent ?? MINT_RENT;
  if (ix.programId.equals(SystemProgram.programId) && d.length === 12 && d[0] === 2 && d[1] === 0 && d[2] === 0 && d[3] === 0 && k.length === 2 && k[0]!.equals(c.vault)) {
    if (ata(NATIVE_MINT, c.vault).equals(k[1]!)) return `Move ${exactSol(u64At(d, 4))} SOL from the vault into its own wrapped-SOL account`; // V7 r3: the wrap before a DeFi deposit
    return `${c.fresh.has(k[1]!.toBase58()) && u64At(d, 4) > mintRent ? "⚠ " : ""}Send ${exactSol(u64At(d, 4))} SOL from the vault to ${k[1]!.toBase58()}${!c.fresh.has(k[1]!.toBase58()) ? "" : u64At(d, 4) > mintRent ? ` (the account of the token this proposal creates: more than the ${exactSol(mintRent)} SOL its rent needs)` : " (the account of the token this proposal creates, for its rent)"}${pocketWords(k[1]!.toBase58())}`; // item 5: a refill names its pocket
  }
  // V7 D1: the governance vault's pool pause or resume (pool ops 57/58); V7 7.7: its fee wallet (op 66); each read only in its one shape
  // V7 r5 (reviewer M-1): its other governance ops (49-52, 60-63), read against its Config through the same account reader
  const pp = c.poolProgram !== undefined ? c.poolProgram : poolProgram();
  return pauseStepLine(ix, c.vault, pp, c.poolGov) ?? feeStepLine(ix, c.vault, pp, c.poolGov, c.feeWallet) ?? adminStepLine(ix, c.vault, pp, c.feeWallet, undefined, c.poolRents) ?? openLine(ix, c) ?? transferLine(ix, c) ?? handOverLine(ix) ?? closeLine(ix, c.vault) ?? defiLine(ix, c) ?? describeTokenIx(ix, { vault: c.vault, name: c.name, amount: c.minted, own: c.own, mintRent });
}

/** The settings a settings proposal leaves behind, read from the proposal alone: it holds them whole, and those bytes
 *  are what a member signs. The screen's other settings lines are differences from the vault's settings as the
 *  member's RPC reports them, so an RPC that misreported those could hide a change (a lower number of approvals, a
 *  new device that may propose); in this line no RPC has a say. `duration`: a number of seconds in words. */
export function settingsAfter(c: { threshold: number; removeMask: number; add: { slot: number }[]; timeLockSecs: number; flags: number; proposers: PublicKey[]; allowlist: PublicKey[] }, duration: (secs: number) => string): string {
  const gone = slotsOf(c.removeMask).filter((i) => !c.add.some((a) => a.slot === i)), list = (k: PublicKey[]) => k.map((x) => x.toBase58()).join(", ");
  return `The settings after this change, as the proposal itself has them: ${c.threshold} approval${c.threshold === 1 ? "" : "s"} needed; time lock ${duration(c.timeLockSecs)}; ${
    c.proposers.length ? `devices listed to start and cancel proposals: ${list(c.proposers)}` : "no device listed to start and cancel proposals"}; ${
    c.flags & 1 ? "the vault may call ANY program" : c.allowlist.length ? `programs the vault may call: ${list(c.allowlist)}` : "the vault may call no program"}${gone.length ? `; member${gone.length === 1 ? "" : "s"} removed: ${gone.map((i) => i + 1).join(", ")}` : ""}`;
}

/** r29 reviewer signing 2: a swap with a private side, a step before it or a deposit template: the vault program refuses
 *  each at parse now, so the v5 card and the v4 screen show it as a ✗ and read nothing of it as clean. null: none. */
export function retiredSwapLine(it: { flags: number; pre?: unknown; template?: unknown }, privateFlags: number): string | null {
  const what = [it.flags & privateFlags && "a private balance side", it.pre && "a step before the swap", it.template && "a private deposit template"].filter(Boolean) as string[];
  return what.length ? `✗ This swap carries ${what.join(", ")}, which the vault program no longer takes: it refuses it, and this card reads none of it — do not approve` : null;
}
/** r29 reviewer signing 6: a step the v4 screen cannot read (no reader, or only a published description) bars Approve, as on
 *  the v5 card: a simulation says what it does now, not what it does when the vault calls it later. */
export function unreadStepV4(program: PublicKey, n: number, described: string | null): string {
  return `✗ ${described ? `${described.replace(/^⚠ /, "")} (only its published description)` : `Unrecognised instruction for program ${program.toBase58()} (${n} bytes)`}: this screen does not approve a step it cannot read — do not approve`;
}
/** Read v4 exec steps and track unreadability separately from their displayed marks. LP readers may
 *  return words without a ✗; unknown instructions always use unreadStepV4. */
export function readExecStepsV4(ixs: TransactionInstruction[], c: {
  known: (ix: TransactionInstruction, i: number) => string | null;
  lp: (ix: TransactionInstruction, i: number) => { line: string | undefined } | null;
  describe: (ix: TransactionInstruction) => string | null;
}): { lines: string[]; unread: boolean } {
  let unread = false;
  const lines = ixs.map((ix, i) => {
    const known = c.known(ix, i);
    if (known) return known;
    const lp = c.lp(ix, i);
    if (lp) {
      if (lp.line && /does not know|could not be read|cannot read/.test(lp.line)) unread = true;
      return lp.line ?? "✗ Waiting: this LP step is still being read from chain (Approve stays off until it is)";
    }
    unread = true;
    return unreadStepV4(ix.programId, ix.data.length, c.describe(ix));
  });
  return { lines, unread };
}
/** A line of the step a swap takes first (the part the vault signs before the swap itself), as "First, …". A ✗ or ⚠
 *  the line starts with stays in front, where the reader looks for it. */
export const firstStep = (l: string) => { const mark = /^[✗⚠] /.test(l) ? l.slice(0, 2) : "", rest = l.slice(mark.length); return `${mark}First, ${rest.charAt(0).toLowerCase()}${rest.slice(1)}`; };
/** What the decoded lines mean for Approve. Every mark is looked for anywhere in a line, never only at its start, so
 *  nothing put in front of a line can hide one. `barred`: a ✗, a line that cannot be right; no tick box gets past it.
 *  `warned`: a ⚠, approved past only on purpose. The other three: a check that is still running, so Approve waits. */
export const marks = (lines: string[]) => { const has = (s: string) => lines.some((l) => l.includes(s));
  return { barred: has("✗"), warned: has("⚠"), opening: has("… opening the hidden part"), checking: has("… checking"), looking: has(LOOKING) }; };

/** V7 r3 (propose-ixs): each step as the approval card's stepLine reads it, with no chain reads (mints by address,
 *  amounts in raw units, token accounts by the proposal alone). The CLI prints it before proposing so an agent sees
 *  what members will read; the card itself (lib/v5-card) stays the authority. null = the card cannot read the step. */
/** V7 r5 (reviewer S4-12): `pool`, the pool program and its accounts as read now (the Config, each proposed fee wallet), so
 *  the pool's governance steps (pause, resume, fee wallet, 49-52, 60-63) read as on the card; without it they are null. */
export function stepWordsPlain(vault: PublicKey, ixs: TransactionInstruction[], pool?: { program: PublicKey; accounts: Map<string, ChainAccount | "unread"> }): (string | null)[] {
  const opens = opensOf(ixs), name = (m: PublicKey) => m.toBase58();
  const own = (mint: PublicKey, account: PublicKey) => ownerWords(vault, mint, account, opens, name, () => "unread");
  const p = pool ? { poolProgram: pool.program, feeWallet: (a: string) => pool.accounts.has(a) ? pool.accounts.get(a)! : "unread" as const,
    poolGov: (): PoolGov => { const c = pool.accounts.get(configPda(pool.program).toBase58()); if (c === undefined || c === "unread") return "unread"; if (!c || c.owner !== pool.program.toBase58()) return null;
      try { return decodePauseState(c.data).governance; } catch { return null; } } } : {};
  return ixs.map((ix) => stepLine(ix, { vault, name, units: (a) => `${a} (raw units)`, own, fresh: new Map(), minted: (m, u) => `${u} (raw units) of ${m.toBase58()}`, ixs, ...p }));
}
