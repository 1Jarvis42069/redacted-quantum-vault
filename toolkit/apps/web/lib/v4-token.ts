// A new token made by a v4 vault, as ONE proposal the vault signs alone.
// The program lets nothing but the vault sign inside a proposal, so the token's address cannot be a fresh keypair (the
// way the wallet-signed creator in lib/token-create does it). It is derived from the vault and a seed instead:
// pay the account's rent → make the account (System, with seed) → set it up as a token the vault can mint →
// optional name (Metaplex) → the vault's own token account → mint the supply into it → optionally give up the right to mint more.
// The address is public from the moment the proposal is, and anyone can send a little SOL to it. "Create account"
// refuses an address that holds any, which would leave an approved proposal unable to execute; paying the rent in and
// then making the account (only the vault can do that at this address) works whatever the address already holds.
// Classic SPL Token only. Token-2022 and its extensions are not offered from a vault yet.
import { PublicKey, SystemInstruction, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import { AuthorityType, MINT_SIZE, TOKEN_PROGRAM_ID, createAssociatedTokenAccountIdempotentInstruction, createTransferCheckedInstruction, createInitializeMint2Instruction, createMintToInstruction,
  createSetAuthorityInstruction, getAssociatedTokenAddressSync } from "@solana/spl-token";
import { TOKEN_METADATA_PROGRAM_ID, createMetadataV3Ix } from "@/lib/metaplex-metadata";

export type NewToken = {
  seed: string;       // picks the token's address; a new one for every token
  decimals: number;   // 0..9
  supply: bigint;     // in the token's smallest unit; minted into the vault's public balance
  keepMint: boolean;  // false: the right to mint more is given up in the same proposal (permanent)
  name: string; symbol: string; uri: string; // name "" = no name; otherwise the vault must be allowed to call Metaplex
};
export const NEW_TOKEN_LIMITS = { name: 32, symbol: 10, uri: 200 } as const;
export const newTokenSeed = () => `token-${Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("")}`;
export const newTokenMint = (vault: PublicKey, seed: string) => PublicKey.createWithSeed(vault, seed, TOKEN_PROGRAM_ID);

/** `mintRent`: lamports that keep a token's 82-byte account alive (read from the network by the caller). */
export async function createTokenIxs(vault: PublicKey, t: NewToken, mintRent: number): Promise<{ mint: PublicKey; ixs: TransactionInstruction[] }> {
  const mint = await newTokenMint(vault, t.seed), account = getAssociatedTokenAddressSync(mint, vault, true);
  return { mint, ixs: [
    SystemProgram.transfer({ fromPubkey: vault, toPubkey: mint, lamports: mintRent }),
    SystemProgram.allocate({ accountPubkey: mint, basePubkey: vault, seed: t.seed, space: MINT_SIZE, programId: TOKEN_PROGRAM_ID }), // with a seed, this also hands the account to the token program
    createInitializeMint2Instruction(mint, t.decimals, vault, null), // nobody can freeze holders' accounts
    ...(t.name ? [createMetadataV3Ix({ mint, mintAuthority: vault, payer: vault, updateAuthority: vault, name: t.name, symbol: t.symbol, uri: t.uri, isMutable: false })] : []),
    ...(t.supply > 0n ? [createAssociatedTokenAccountIdempotentInstruction(vault, account, vault, mint), createMintToInstruction(mint, account, vault, t.supply)] : []),
    ...(t.keepMint ? [] : [createSetAuthorityInstruction(mint, vault, AuthorityType.MintTokens, null)]),
  ] };
}

/** A public payment of a classic token from the vault's own token account (owner 2026-12-04: any asset can be sent in public).
 *  Opens the recipient's account for the token first if it has none; the vault pays that rent (about 0.002 SOL). */
export function publicPayIxs(vault: PublicKey, mint: PublicKey, to: PublicKey, units: bigint, decimals: number): TransactionInstruction[] {
  const dest = getAssociatedTokenAddressSync(mint, to, true); // true: the recipient may be another vault (an address off the curve)
  return [createAssociatedTokenAccountIdempotentInstruction(vault, dest, to, mint),
    createTransferCheckedInstruction(getAssociatedTokenAddressSync(mint, vault, true), mint, dest, vault, units, decimals)];
}

// ---- reading these instructions back for the members who approve (from the bytes, never from a description) ----
const text = (s: string) => s.replace(/\0+$/, "").replace(/[^\x20-\x7e]/g, "?");
const init2 = (ix: TransactionInstruction) => { // InitializeMint2: 20 | decimals | mint authority | freeze authority (0, or 1 + key)
  const d = Buffer.from(ix.data);
  if (!ix.programId.equals(TOKEN_PROGRAM_ID) || d[0] !== 20 || !((d.length === 35 && d[34] === 0) || (d.length === 67 && d[34]! <= 1))) return null;
  return { mint: ix.keys[0]!.pubkey, decimals: d[1]!, authority: new PublicKey(d.subarray(2, 34)), freeze: d[34] === 1 ? new PublicKey(d.subarray(35, 67)) : null };
};
/** Fallback rent of an 82-byte mint account at the mainnet/devnet rate: (82 + 128) bytes × 2,575 lamports/byte (540,750 lamports).
 *  Callers with RPC access should pass live `getMinimumBalanceForRentExemption(82)` via `c.mintRent`. */
/** Metaplex token metadata limits in bytes: name, symbol, uri (MAX_NAME_LENGTH 32, MAX_SYMBOL_LENGTH 10, MAX_URI_LENGTH 200). */
export const METAPLEX_MAX = [32, 10, 200] as const;
export const MINT_RENT = BigInt((MINT_SIZE + 128) * 2575);
/** Decimals of the tokens a proposal itself creates: they are not on chain yet when it is read. */
export const newMintDecimals = (ixs: TransactionInstruction[]) => new Map(ixs.flatMap((ix) => { const m = init2(ix); return m ? [[m.mint.toBase58(), m.decimals] as const] : []; }));

/** One line for an instruction that creates or mints a token; null when it is none of them. */
export function describeTokenIx(ix: TransactionInstruction, c: { vault: PublicKey; name: (mint: PublicKey) => string; amount: (mint: PublicKey, units: bigint) => string; own: (mint: PublicKey, account: PublicKey) => string; mintRent?: bigint }): string | null {
  const d = Buffer.from(ix.data), k = ix.keys.map((x) => x.pubkey), sol = (lamports: number | bigint) => `${Number(lamports) / 1e9} SOL`;
  const mintRent = c.mintRent ?? MINT_RENT;
  const who = (key: PublicKey) => (key.equals(c.vault) ? "the vault" : `⚠ ${key.toBase58()} (not the vault)`);
  if (ix.programId.equals(SystemProgram.programId) && d.length >= 4 && d.readUInt32LE(0) === 3) {
    const a = SystemInstruction.decodeCreateWithSeed(ix);
    // r29 reviewer signing 4: more than an 82-byte account's rent is not rent: the rest stays in the token's account.
    return a.programId.equals(TOKEN_PROGRAM_ID) && a.space === MINT_SIZE && a.fromPubkey.equals(c.vault) && a.basePubkey.equals(c.vault)
      ? BigInt(a.lamports) > mintRent ? `⚠ Create the account of a new token at ${a.newAccountPubkey.toBase58()}: the vault puts ${sol(a.lamports)} into it, more than the ${sol(mintRent)} its rent needs`
        : `Create the account of a new token at ${a.newAccountPubkey.toBase58()} (the vault pays its rent, ${sol(a.lamports)})`
      : `⚠ Create a ${a.space}-byte account at ${a.newAccountPubkey.toBase58()} that program ${a.programId.toBase58()} controls (the vault pays ${sol(a.lamports)}) — do not approve unless you know what it is`;
  }
  if (ix.programId.equals(SystemProgram.programId) && d.length >= 4 && d.readUInt32LE(0) === 9) {
    const a = SystemInstruction.decodeAllocateWithSeed(ix);
    return a.programId.equals(TOKEN_PROGRAM_ID) && a.space === MINT_SIZE && a.basePubkey.equals(c.vault)
      ? `Create the account of a new token at ${a.accountPubkey.toBase58()}`
      : `⚠ Create a ${a.space}-byte account at ${a.accountPubkey.toBase58()} that program ${a.programId.toBase58()} controls — do not approve unless you know what it is`;
  }
  const m = init2(ix);
  if (m) return `Set up ${c.name(m.mint)} (${m.mint.toBase58()}) with ${m.decimals} decimals, minted by ${who(m.authority)}; ${m.freeze ? `⚠ ${m.freeze.equals(c.vault) ? "the vault" : m.freeze.toBase58()} can freeze holders' accounts` : "nobody can freeze holders' accounts"}`;
  if (ix.programId.equals(TOKEN_PROGRAM_ID) && d[0] === 7 && d.length === 9) return `Mint ${c.amount(k[0]!, d.readBigUInt64LE(1))} (token ${k[0]!.toBase58()}) into ${c.own(k[0]!, k[1]!)}`;
  if (ix.programId.equals(TOKEN_PROGRAM_ID) && d[0] === 6 && ((d.length === 3 && d[2] === 0) || (d.length === 35 && d[2] === 1))) {
    const right = ["right to mint more", "right to freeze holders' accounts", "ownership", "right to close"][d[1]!] ?? "an unknown right";
    if (d[2] === 0 && d[1] === 0) return `⚠ Give up the right to mint more of ${c.name(k[0]!)} (${k[0]!.toBase58()}): its supply can never grow again (permanent)`;
    // r29 reviewer signing 5: the right to close an account handed to anyone but the vault lets them close it (a wrapped-SOL
    // account's SOL goes wherever they name): a ✗.
    if (d[1] === 3 && d[2] === 1 && !new PublicKey(d.subarray(3, 35)).equals(c.vault)) return `✗ Hand the right to close ${k[0]!.toBase58()} to ${new PublicKey(d.subarray(3, 35)).toBase58()}, not the vault: they could close it and take what it holds — do not approve`;
    if (d[2] === 0 && d[1] === 1) return `Give up the right to freeze holders' accounts of ${c.name(k[0]!)} (permanent)`;
    return `⚠ Change the ${right} of ${k[0]!.toBase58()} to ${d[2] === 1 ? new PublicKey(d.subarray(3, 35)).toBase58() : "nobody"} — do not approve unless you know what it is`;
  }
  if (ix.programId.equals(TOKEN_METADATA_PROGRAM_ID) && d[0] === 33) { // CreateMetadataAccountV3: name, symbol, uri | fee u16 | creators, collection, uses: none | can change | collection details: none
    let o = 1;
    const lens: number[] = [];
    const str = () => { const n = d.readUInt32LE(o); o += 4; if (n > 400 || o + n > d.length) throw new Error("bad string"); lens.push(n); const s = d.subarray(o, o + n).toString("utf8"); o += n; return text(s); };
    const name = str(), symbol = str(), uri = str(), rest = d.subarray(o);
    if (rest.length !== 7 || rest[5]! > 1 || [0, 1, 2, 3, 4, 6].some((i) => rest[i] !== 0)) return null; // royalties, creators or a collection: not something this page writes
    // item 7: Metaplex's own limits (bytes): a longer name, symbol or link is refused, after the approvals are spent
    const over = (["name", "symbol", "picture link"] as const).map((w, i) => [w, lens[i]!, METAPLEX_MAX[i]!] as const).filter(([, n, max]) => n > max);
    if (over.length) return `✗ Name the token ${k[1]!.toBase58()}: its ${over.map(([w, n, max]) => `${w} is ${n} bytes, more than Metaplex's ${max}`).join("; ")}. Metaplex refuses it, so the proposal would fail after the approvals are spent — do not approve`;
    return `Name the token ${k[1]!.toBase58()}: "${name}"${symbol ? ` (${symbol})` : ""}${uri ? `, with its picture and details at ${uri}` : ""}. ${rest[5] ? `It can be changed later by ${who(k[4]!)}` : "It can never be changed"}. Paid for by ${who(k[3]!)} (about 0.014 SOL, of which 0.01 SOL is Metaplex's own charge)`;
  }
  return null;
}
