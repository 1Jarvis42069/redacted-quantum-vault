// Payloads: exec version 5 (ONE-PUSH-NOTES.md increment 5; program payload.rs parse_up_to) and swap intents
// versions 1 and 2 (program intent.rs). Extracted from apps/web/lib/pq-vault-v4.ts (encodeExecPayload, encodeIntent*).
import { PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import { ASSOCIATED_TOKEN_PROGRAM, IN_PRIVATE, MAX_IX, MAX_KEYS, NATIVE_MINT, OUT_NATIVE, OUT_PRIVATE, SYSTEM_PROGRAM, TOKEN_2022_PROGRAM, TOKEN_PROGRAM } from "./constants.ts";
import { cat, cmpBytes, dv, u16, u32, u64, u8 } from "./bytes.ts";

export type PayloadKey = { pubkey: PublicKey; isWritable: boolean; isSigner: boolean };
/** An open stretch of one instruction's data (fills, Rings proofs only; program P15). */
export type PayloadFill = { ix: number; offset: number; length: number };
export type ExecOptions = {
  /** Spend limits: account address → the most it may lose, in its own unit (lamports, or token base units). */
  limits?: Map<string, bigint>;
  /** Outflow declaration (1.11): asset (a mint, NATIVE_MINT for SOL) → most that may leave. Up to 4. */
  declare?: Map<string, bigint>;
  fills?: PayloadFill[];
  annex?: Uint8Array;
};

const U64_MAX = (1n << 64n) - 1n;
/** Audit r21-check C7, mirroring program P1 (state.rs UNBOUNDED_SOL, payload.rs check_unbounded_sol): a SOL declaration
 *  at 10^18 lamports or more (more than all the SOL there is) caps nothing, and the program accepts it only on a payload
 *  that is exactly one loader Upgrade (else 71 at Finalize5). */
export const UNBOUNDED_SOL = 10n ** 18n;
/** Whether a declared amount bounds nothing: SOL at UNBOUNDED_SOL or more, a token at u64::MAX. Shown in words, never
 *  as a number (loader.ts unboundedWords). */
export const unbounded = (asset: PublicKey, amount: bigint) => (asset.equals(NATIVE_MINT) ? amount >= UNBOUNDED_SOL : amount === U64_MAX);
/** Encode instructions the vault will run, payload version 5. Only the vault may sign; key order = first use. The
 *  upgrade table is always empty here (upgrades are the governance vault's business, not an agent's). */
export function encodeExecPayload5(vault: PublicKey, ixs: TransactionInstruction[], o: ExecOptions = {}): { payload: Uint8Array; keys: PayloadKey[] } {
  if (ixs.length < 1 || ixs.length > MAX_IX) throw new Error(`1 to ${MAX_IX} instructions`);
  const keys: PayloadKey[] = [];
  const idx = (k: PublicKey) => { let i = keys.findIndex((x) => x.pubkey.equals(k)); if (i < 0) { keys.push({ pubkey: k, isWritable: false, isSigner: false }); i = keys.length - 1; } return i; };
  const encoded: Uint8Array[] = [];
  for (const ix of ixs) {
    const accs = ix.keys.map((m) => {
      const i = idx(m.pubkey);
      keys[i]!.isWritable ||= m.isWritable;
      if (m.isSigner) {
        if (!m.pubkey.equals(vault)) throw new Error(`only the vault can sign; ${m.pubkey.toBase58()} asked to`);
        keys[i]!.isSigner = true;
      }
      return i;
    });
    const p = idx(ix.programId);
    const data = new Uint8Array(ix.data);
    for (const f of o.fills ?? []) if (f.ix === encoded.length) {
      if (f.length < 1 || f.offset + f.length > data.length) throw new Error("an open stretch lies outside its instruction");
      data.fill(0, f.offset, f.offset + f.length);
    }
    encoded.push(cat(u8(p), u8(accs.length), Uint8Array.from(accs), u32(data.length), data));
  }
  if (keys.length > MAX_KEYS) throw new Error(`too many accounts (${keys.length} > ${MAX_KEYS})`);
  const fills = [...(o.fills ?? [])].sort((a, b) => a.ix - b.ix || a.offset - b.offset);
  if (fills.some((f) => f.ix >= ixs.length)) throw new Error("an open stretch names an instruction that is not there");
  const annex = o.annex ?? new Uint8Array();
  const limits = o.limits ?? new Map<string, bigint>();
  for (const a of limits.keys()) if (!keys.some((k) => k.pubkey.toBase58() === a)) throw new Error(`a spend limit names ${a}, which the proposal does not use`);
  const lim = keys.map((k, i) => [i, limits.get(k.pubkey.toBase58())] as const).filter(([, m]) => m !== undefined && m > 0n) as [number, bigint][];
  const decl = [...(o.declare ?? new Map<string, bigint>())].map(([a, m]) => [new PublicKey(a).toBytes(), m] as const).sort((x, y) => cmpBytes(x[0], y[0]));
  if (decl.length > 4) throw new Error("a declaration names at most 4 assets");
  // Audit r21 C3 (program F6), r21-check C7 (program P1): SOL declared at UNBOUNDED_SOL or more is accepted only on a
  // lone loader Upgrade, which this encoder never builds (that is encodeGovPayload5's).
  if (decl.some(([a, m]) => m >= UNBOUNDED_SOL && cmpBytes(a, NATIVE_MINT.toBytes()) === 0)) throw new Error("a declaration of unbounded SOL is accepted only on a lone program upgrade");
  for (let i = 1; i < decl.length; i++) if (cmpBytes(decl[i - 1]![0], decl[i]![0]) === 0) throw new Error("a declaration names an asset twice");
  const payload = cat(u8(5), u8(keys.length), ...keys.map((k) => k.pubkey.toBytes()),
    Uint8Array.from(keys.map((k) => (k.isWritable ? 1 : 0) | (k.isSigner ? 2 : 0))), u8(ixs.length), ...encoded,
    u8(fills.length), ...fills.map((f) => cat(u8(f.ix), u16(f.offset), u16(f.length))), u16(annex.length), annex,
    u8(lim.length), ...lim.map(([i, m]) => cat(u8(i), u64(m))),
    u8(0), // upgrade table
    u8(decl.length), ...decl.map(([a, m]) => cat(a, u64(m))));
  return { payload, keys };
}

export type ExecView = { version: number; keys: PayloadKey[]; ixs: TransactionInstruction[]; fills: PayloadFill[]; annex: Uint8Array;
  limits: Map<string, bigint>; upgrades: number; declaration: Map<string, bigint>;
  /** The upgrade table (version 4 and 5): each entry names a buffer by its key index and commits the sha256 of the
   *  buffer's program bytes (loader.ts bufferHashes full). `upgrades` is its length. */
  upgradeTable: { key: number; hash: Uint8Array }[] };

/** Read an exec payload of version 1 to 5 back (what a member or an executor must check before acting). */
export function decodeExecPayload5(p: Uint8Array): ExecView {
  const v = dv(p), version = p[0]!;
  if (version < 1 || version > 5) throw new Error(`exec payload version ${version} is not 1..5`);
  const n = p[1]!;
  const keys: PayloadKey[] = Array.from({ length: n }, (_, i) => {
    const f = p[2 + 32 * n + i]!;
    return { pubkey: new PublicKey(p.slice(2 + 32 * i, 34 + 32 * i)), isWritable: (f & 1) !== 0, isSigner: (f & 2) !== 0 };
  });
  let o = 2 + 33 * n;
  const nIx = p[o++]!;
  const ixs: TransactionInstruction[] = [];
  for (let k = 0; k < nIx; k++) {
    const prog = p[o]!, na = p[o + 1]!, accs = p.subarray(o + 2, o + 2 + na); o += 2 + na;
    const len = v.getUint32(o, true); o += 4;
    ixs.push(new TransactionInstruction({ programId: keys[prog]!.pubkey, data: Buffer.from(p.slice(o, o + len)),
      keys: [...accs].map((a) => ({ pubkey: keys[a]!.pubkey, isWritable: keys[a]!.isWritable, isSigner: keys[a]!.isSigner })) }));
    o += len;
  }
  const fills: PayloadFill[] = [], limits = new Map<string, bigint>(), declaration = new Map<string, bigint>();
  let annex = new Uint8Array(), upgrades = 0;
  const upgradeTable: { key: number; hash: Uint8Array }[] = [];
  if (version >= 2) {
    const nf = p[o++]!;
    for (let k = 0; k < nf; k++, o += 5) fills.push({ ix: p[o]!, offset: v.getUint16(o + 1, true), length: v.getUint16(o + 3, true) });
    const al = v.getUint16(o, true); annex = p.slice(o + 2, o + 2 + al); o += 2 + al;
  }
  if (version >= 3) { const nl = p[o++]!; for (let k = 0; k < nl; k++, o += 9) limits.set(keys[p[o]!]!.pubkey.toBase58(), v.getBigUint64(o + 1, true)); }
  if (version >= 4) { upgrades = p[o++]!; for (let k = 0; k < upgrades; k++, o += 33) { if (o + 33 > p.length) throw new Error("an exec payload cut short in its upgrade table"); upgradeTable.push({ key: p[o]!, hash: p.slice(o + 1, o + 33) }); } }
  if (version === 5) {
    // As the program reads it (payload.rs): at most 4 entries, assets strictly ascending (audit r4, reviewer client L: a
    // Map would keep only the last of two entries for one asset).
    const nd = p[o++]!;
    if (nd > 4) throw new Error("an exec payload declaring more than 4 assets");
    for (let k = 0; k < nd; k++, o += 40) {
      if (o + 40 > p.length) throw new Error("an exec payload cut short in its declaration");
      if (k > 0 && Buffer.compare(Buffer.from(p.subarray(o - 40, o - 8)), Buffer.from(p.subarray(o, o + 32))) >= 0) throw new Error("an exec payload whose declared assets are not strictly ascending");
      declaration.set(new PublicKey(p.slice(o, o + 32)).toBase58(), v.getBigUint64(o + 32, true));
    }
  }
  if (o !== p.length) throw new Error("an exec payload with bytes left over");
  return { version, keys, ixs, fills, annex, limits, upgrades, declaration, upgradeTable };
}

// ---- payments the recognizer (1.10) counts as PAYMENT ----
export const ataAddress = (owner: PublicKey, mint: PublicKey, tokenProgram: PublicKey) =>
  PublicKey.findProgramAddressSync([owner.toBuffer(), tokenProgram.toBuffer(), mint.toBuffer()], ASSOCIATED_TOKEN_PROGRAM)[0];
/** Account data size of a recipient token account: 165 bytes (Token), 170 (Token-2022 with ImmutableOwner). */
export const tokenAccountSize = (tokenProgram: PublicKey) => (tokenProgram.equals(TOKEN_2022_PROGRAM) ? 170 : 165);
/** Rent of a token account the vault may have to create for a recipient: 165 bytes (Token), 170 (Token-2022 with
 *  ImmutableOwner, what the ATA program creates for a mint without further account extensions).
 *  Pass live getMinimumBalanceForRentExemption(tokenAccountSize(tokenProgram)) when an RPC is at hand;
 *  otherwise falls back to the 2,575 lamports/byte x 1.0 formula ((128 + size) * 2,575). */
export const tokenAccountRent = (tokenProgram: PublicKey, rentLamports?: bigint) =>
  rentLamports ?? BigInt((128 + tokenAccountSize(tokenProgram)) * 2575);

export type Payment = { to: PublicKey; amount: bigint };
export type MintInfo = { mint: PublicKey; decimals: number; program: PublicKey };
/** SOL (mint null) or token payments as instructions on the PAYMENT list (System Transfer; ATA CreateIdempotent +
 *  TransferChecked), with exact spend limits and the outflow declaration the recognizer and ExecuteExec5 check. */
export function paymentPlan(vault: PublicKey, pays: Payment[], mint: MintInfo | null, tokenRentLamports?: bigint): { ixs: TransactionInstruction[]; limits: Map<string, bigint>; declare: Map<string, bigint> } {
  if (!pays.length) throw new Error("no payment");
  const ixs: TransactionInstruction[] = [];
  let sol = 0n, tok = 0n;
  for (const p of pays) {
    if (p.amount <= 0n) throw new Error("amounts must be above zero");
    if (!mint) { ixs.push(SystemProgram.transfer({ fromPubkey: vault, toPubkey: p.to, lamports: p.amount })); sol += p.amount; continue; }
    const toAta = ataAddress(p.to, mint.mint, mint.program), fromAta = ataAddress(vault, mint.mint, mint.program);
    ixs.push(new TransactionInstruction({ programId: ASSOCIATED_TOKEN_PROGRAM, data: Buffer.from([1]), keys: [
      { pubkey: vault, isSigner: true, isWritable: true }, { pubkey: toAta, isSigner: false, isWritable: true }, { pubkey: p.to, isSigner: false, isWritable: false },
      { pubkey: mint.mint, isSigner: false, isWritable: false }, { pubkey: SYSTEM_PROGRAM, isSigner: false, isWritable: false }, { pubkey: mint.program, isSigner: false, isWritable: false } ] }));
    ixs.push(new TransactionInstruction({ programId: mint.program, data: Buffer.from(cat(u8(12), u64(p.amount), u8(mint.decimals))), keys: [
      { pubkey: fromAta, isSigner: false, isWritable: true }, { pubkey: mint.mint, isSigner: false, isWritable: false },
      { pubkey: toAta, isSigner: false, isWritable: true }, { pubkey: vault, isSigner: true, isWritable: false } ] }));
    sol += tokenAccountRent(mint.program, tokenRentLamports);
    tok += p.amount;
  }
  const limits = new Map<string, bigint>([[vault.toBase58(), sol]]);
  const declare = new Map<string, bigint>([[NATIVE_MINT.toBase58(), sol]]);
  if (mint) { limits.set(ataAddress(vault, mint.mint, mint.program).toBase58(), tok); declare.set(mint.mint.toBase58(), tok); }
  return { ixs, limits, declare };
}

/** One payment step of an execute payload, read in words, or null: not read. The ONE strict reader (audit round 1,
 *  C1-01c): the key store decides unattended signing on it (vault-keyd execWords, where these checks came from
 *  unchanged) and the CLI and MCP describe steps with it (describeExecSteps), so the two cannot drift.
 *  A step is read only in its exact shape with the vault as the one who pays (audit r3, reviewer client M): no extra
 *  accounts, since a Token-2022 transfer hook would run inside it. */
export type PayStep =
  | { kind: "sol"; amount: bigint; to: PublicKey }
  /** `to` is the recipient's token account. */
  | { kind: "token"; amount: bigint; mint: PublicKey; to: PublicKey }
  /** A token account made for `owner` if missing: moves no tokens, the vault pays `rent`. */
  | { kind: "ata"; owner: PublicKey; mint: PublicKey; rent: bigint };
export function readPayStep(ix: TransactionInstruction, vault: PublicKey, tokenRentLamports?: bigint): PayStep | null {
  const d = ix.data, k = ix.keys, is = (j: number) => !!k[j]?.pubkey.equals(vault);
  // DataView, not Buffer methods: the browser's Buffer polyfill has no readBigUInt64LE, and `data` may be a plain
  // Uint8Array (audit v7-r4 reviewer-D D4-M1).
  const dv = new DataView(d.buffer, d.byteOffset, d.byteLength), u64 = (o: number) => dv.getBigUint64(o, true);
  if (ix.programId.equals(SYSTEM_PROGRAM) && k.length === 2 && is(0) && d.length === 12 && dv.getUint32(0, true) === 2) return { kind: "sol", amount: u64(4), to: k[1]!.pubkey };
  // From the vault's own token account for that mint only (audit r4, reviewer client L).
  if ((ix.programId.equals(TOKEN_PROGRAM) || ix.programId.equals(TOKEN_2022_PROGRAM)) && k.length === 4 && is(3) && d.length === 10 && d[0] === 12
    && k[0]!.pubkey.equals(ataAddress(vault, k[1]!.pubkey, ix.programId))) return { kind: "token", amount: u64(1), mint: k[1]!.pubkey, to: k[2]!.pubkey };
  // The recipient's token account, made if missing (CreateIdempotent): moves no tokens, the vault pays its rent. Read
  // only with the real System and token programs and the address derived from them (audit r4, reviewer SDK L2, reviewer L):
  // a made-up token program could size and keep a funded account of its own.
  if (ix.programId.equals(ASSOCIATED_TOKEN_PROGRAM) && k.length === 6 && is(0) && d.length === 1 && d[0] === 1 && k[4]!.pubkey.equals(SYSTEM_PROGRAM)
    // Both token programs (audit r5, reviewer SDK M: leaving Token-2022 unread stopped every agent Token-2022 payment). The
    // rent is the plain account's; a mint whose extensions need more is refused by the program itself, since the
    // execute may not move more SOL than the declaration this payment was checked against (DeclarationExceeded).
    && (k[5]!.pubkey.equals(TOKEN_PROGRAM) || k[5]!.pubkey.equals(TOKEN_2022_PROGRAM)) && k[1]!.pubkey.equals(ataAddress(k[2]!.pubkey, k[3]!.pubkey, k[5]!.pubkey)))
    return { kind: "ata", owner: k[2]!.pubkey, mint: k[3]!.pubkey, rent: tokenAccountRent(k[5]!.pubkey, tokenRentLamports) };
  return null;
}

// ---- swap intents (program intent.rs) ----
export type IntentTerms = { inMint: PublicKey; outMint: PublicKey; inTokenProgram: PublicKey; outTokenProgram: PublicKey; amountIn: bigint; minOut: bigint; routers: PublicKey[] };
export type TemplateKey = { pubkey: PublicKey; isSigner: boolean; isWritable: boolean };
const routersOk = (r: PublicKey[]) => { if (r.length < 1 || r.length > 4) throw new Error("1-4 routers"); };

export function encodeIntentV1(o: IntentTerms): Uint8Array {
  routersOk(o.routers);
  return cat(u8(1), o.inMint.toBytes(), o.outMint.toBytes(), o.inTokenProgram.toBytes(), o.outTokenProgram.toBytes(),
    u64(o.amountIn), u64(o.minOut), u8(o.routers.length), ...o.routers.map((r) => r.toBytes()));
}
/** Version 2: flags IN_NATIVE / OUT_NATIVE (SWAP class), IN_PRIVATE / OUT_PRIVATE (class 0, humans only). */
export function encodeIntentV2(o: IntentTerms & { flags: number; pre?: Uint8Array; template?: { keys: TemplateKey[]; data: Uint8Array } }): Uint8Array {
  routersOk(o.routers);
  // Audit round 1, C1-03: the vault program refuses both private sides (intent.rs: PrivateInRetired 81,
  // PrivateOutRetired 82), so the SDK no longer builds them. decodeIntent still reads one, to show an old proposal.
  if (o.flags & (IN_PRIVATE | OUT_PRIVATE)) throw new Error("a private swap side is retired: the vault program refuses it (PrivateInRetired 81, PrivateOutRetired 82)");
  if (!!(o.flags & IN_PRIVATE) !== !!o.pre || !!(o.flags & OUT_PRIVATE) !== !!o.template) throw new Error("the private sides and their blocks do not match");
  const tpl = o.template ? cat(u8(o.template.keys.length), ...o.template.keys.map((k) => cat(k.pubkey.toBytes(), u8((k.isSigner ? 1 : 0) | (k.isWritable ? 2 : 0)))),
    u16(o.template.data.length), o.template.data) : null;
  return cat(u8(2), u8(o.flags), o.inMint.toBytes(), o.outMint.toBytes(), o.inTokenProgram.toBytes(), o.outTokenProgram.toBytes(),
    u64(o.amountIn), u64(o.minOut), u8(o.routers.length), ...o.routers.map((r) => r.toBytes()),
    ...(o.pre ? [u16(o.pre.length), o.pre] : []), ...(tpl ? [u16(tpl.length), tpl] : []));
}

export type IntentView = IntentTerms & { version: 1 | 2; flags: number; pre: Uint8Array | null; template: { keys: TemplateKey[]; data: Uint8Array } | null };
/** Read a swap intent of version 1 or 2 back (apps/web/lib/pq-vault-v4.ts decodeIntentPayload). */
export function decodeIntent(p: Uint8Array): IntentView {
  const k = (o: number) => new PublicKey(p.slice(o, o + 32)), v = dv(p);
  if (p[0] === 1) return { inMint: k(1), outMint: k(33), inTokenProgram: k(65), outTokenProgram: k(97), amountIn: v.getBigUint64(129, true), minOut: v.getBigUint64(137, true),
    routers: Array.from({ length: p[145]! }, (_, i) => k(146 + 32 * i)), version: 1, flags: 0, pre: null, template: null };
  if (p[0] !== 2) throw new Error("a swap of an unknown version");
  const flags = p[1]!, n = p[146]!;
  let o = 147 + 32 * n;
  const take = () => { const len = v.getUint16(o, true), b = p.slice(o + 2, o + 2 + len); o += 2 + len; return b; };
  const pre = flags & IN_PRIVATE ? take() : null;
  let template: IntentView["template"] = null;
  if (flags & OUT_PRIVATE) {
    const t = take(), na = t[0]!;
    const keys = Array.from({ length: na }, (_, i) => ({ pubkey: new PublicKey(t.slice(1 + 33 * i, 33 + 33 * i)), isSigner: (t[33 + 33 * i]! & 1) !== 0, isWritable: (t[33 + 33 * i]! & 2) !== 0 }));
    const dl = dv(t).getUint16(1 + 33 * na, true);
    template = { keys, data: t.slice(3 + 33 * na, 3 + 33 * na + dl) };
  }
  if (o !== p.length) throw new Error("a swap payload with bytes left over");
  return { inMint: k(2), outMint: k(34), inTokenProgram: k(66), outTokenProgram: k(98), amountIn: v.getBigUint64(130, true), minOut: v.getBigUint64(138, true),
    routers: Array.from({ length: n }, (_, i) => k(147 + 32 * i)), version: 2, flags, pre, template };
}
/** Audit round 2, C2-03: the account a swap's output lands in, as the program derives and checks it (swap.rs): the
 *  vault itself for native SOL, else the vault's associated token account of the signed output mint and token program. */
export const swapOutputAccount = (vault: PublicKey, it: Pick<IntentView, "flags" | "outMint" | "outTokenProgram">) =>
  it.flags & OUT_NATIVE ? vault : ataAddress(vault, it.outMint, it.outTokenProgram);
/** The same in words, full keys: "the vault <v> itself (native SOL)" or "token account <ata> of the vault <v>". */
export const swapOutputWords = (vault: PublicKey, it: Pick<IntentView, "flags" | "outMint" | "outTokenProgram">) =>
  it.flags & OUT_NATIVE ? `the vault ${vault.toBase58()} itself (native SOL)` : `token account ${swapOutputAccount(vault, it).toBase58()} of the vault ${vault.toBase58()}`;
