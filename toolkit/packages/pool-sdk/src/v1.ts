import { PublicKey, type TransactionInstruction } from "@solana/web3.js";
import { base58, fromBase58 } from "./bytes.ts";
import { DEFAULT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT } from "./budget.ts";
import { PoolError } from "./errors.ts";
import { QUERY_MODE_CAPPED, QUERY_MODE_FULL, QUERY_MODE_UNSET } from "./layout.ts";

/** SIMD-0385 v1 transaction size limit (4,096 bytes). */
export const V1_MAX_BYTES = 4096;

/** User-facing fallback notice (DESIGN §10). */
export const LEGACY_FALLBACK_NOTICE = "your wallet can't sign the faster format; this takes about a minute";
/** A withdrawal to another address must go the capped way (9728fe8 born_relayed); a wallet without v1 hands it to the relay. */
export const V1_OR_RELAY_NOTICE = "your wallet can't sign the faster format, so the relay sends this one";

export interface V1TxConfig {
  cuLimit: number;
  loadedAccountsDataSizeLimit?: number;
  heapBytes?: number | null;
  priorityFee?: bigint | null;
}

export interface V1CompiledMessage {
  messageBytes: Uint8Array;
  numSigners: number;
  signerKeys: PublicKey[];
  mask: number;
}

export interface V1DecodedTransaction {
  prefix: number;
  numSigners: number;
  roSigners: number;
  roUnsigned: number;
  mask: number;
  blockhash: string;
  addresses: PublicKey[];
  config: {
    priorityFee?: bigint;
    cuLimit?: number;
    loadedAccountsDataSizeLimit?: number;
    heapBytes?: number;
  };
  instructions: { programIndex: number; accounts: number[]; data: Uint8Array }[];
  signatures: Uint8Array[];
  messageBytes: Uint8Array;
  wireLength: number;
}

/**
 * Assert a serialized v1 transaction (or unsigned message + 64 * numSigners) fits in 4,096 bytes (DESIGN §10).
 * Mirrors `@solana/kit`'s `assertIsTransactionWithinSizeLimit`.
 */
export function assertIsTransactionWithinSizeLimit(txBytes: Uint8Array, limit: number = V1_MAX_BYTES): void {
  if (txBytes.length > limit) {
    throw new PoolError("TX_TOO_BIG", `v1 transaction is ${txBytes.length} bytes; limit is ${limit}.`, null, {
      bytes: txBytes.length,
      limit,
    });
  }
}

/**
 * Encode a SIMD-0385 v1 transaction message (DESIGN §10, matching pool/scripts/v1tx.mjs and @solana/kit 8.6.0).
 * Every v1 transaction MUST set cuLimit and loadedAccountsDataSizeLimit (kit sets none by default).
 */
export function encodeV1Message(o: {
  payer: PublicKey;
  blockhash: string;
  ixs: TransactionInstruction[];
  config: V1TxConfig;
}): V1CompiledMessage {
  const { payer, blockhash, ixs, config } = o;
  const loaded = config.loadedAccountsDataSizeLimit ?? DEFAULT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT;
  if (!Number.isInteger(config.cuLimit) || config.cuLimit <= 0) {
    throw new PoolError("BAD_V1_CONFIG", "Every v1 transaction must set a positive compute unit limit.");
  }
  if (!Number.isInteger(loaded) || loaded <= 0) {
    throw new PoolError("BAD_V1_CONFIG", "Every v1 transaction must set a positive loadedAccountsDataSizeLimit.");
  }
  const bhBytes = fromBase58(blockhash);
  if (bhBytes.length !== 32) {
    throw new PoolError("BAD_BLOCKHASH", "Blockhash must decode to 32 bytes.");
  }

  const metas = new Map<string, { pk: PublicKey; s: boolean; w: boolean }>();
  const add = (pk: PublicKey, s: boolean, w: boolean) => {
    const k = pk.toBase58();
    const cur = metas.get(k) ?? { pk, s: false, w: false };
    cur.s ||= s;
    cur.w ||= w;
    metas.set(k, cur);
  };
  add(payer, true, true);
  for (const ix of ixs) {
    for (const k of ix.keys) add(k.pubkey, k.isSigner, k.isWritable);
    add(ix.programId, false, false);
  }
  const all = [...metas.values()];
  const payerKey = payer.toBase58();
  const rank = (m: { pk: PublicKey; s: boolean; w: boolean }) =>
    (m.pk.toBase58() === payerKey ? -1 : 0) + (m.s ? (m.w ? 0 : 1) : (m.w ? 2 : 3));
  all.sort((a, b) => rank(a) - rank(b));

  const nSig = all.filter((m) => m.s).length;
  const roS = all.filter((m) => m.s && !m.w).length;
  const roU = all.filter((m) => !m.s && !m.w).length;
  const idx = new Map(all.map((m, i) => [m.pk.toBase58(), i]));

  let mask = 0;
  const cfgParts: Uint8Array[] = [];
  if (config.priorityFee != null) {
    mask |= 3;
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, config.priorityFee, true);
    cfgParts.push(b);
  }
  {
    mask |= 4;
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, config.cuLimit, true);
    cfgParts.push(b);
  }
  {
    mask |= 8;
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, loaded, true);
    cfgParts.push(b);
  }
  if (config.heapBytes != null && config.heapBytes > 0) {
    mask |= 16;
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, config.heapBytes, true);
    cfgParts.push(b);
  }

  const maskBuf = new Uint8Array(4);
  new DataView(maskBuf.buffer).setUint32(0, mask, true);

  const hdrs: Uint8Array[] = [];
  const payloads: Uint8Array[] = [];
  for (const ix of ixs) {
    const h = new Uint8Array(4);
    h[0] = idx.get(ix.programId.toBase58())!;
    h[1] = ix.keys.length;
    new DataView(h.buffer).setUint16(2, ix.data.length, true);
    hdrs.push(h);
    payloads.push(Uint8Array.from(ix.keys.map((k) => idx.get(k.pubkey.toBase58())!)));
    payloads.push(new Uint8Array(ix.data));
  }

  const parts: Uint8Array[] = [
    Uint8Array.of(0x81, nSig, roS, roU),
    maskBuf,
    bhBytes,
    Uint8Array.of(ixs.length, all.length),
    ...all.map((x) => x.pk.toBytes()),
    ...cfgParts,
    ...hdrs,
    ...payloads,
  ];
  const total = parts.reduce((n, p) => n + p.length, 0);
  const messageBytes = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    messageBytes.set(p, off);
    off += p.length;
  }
  return {
    messageBytes,
    numSigners: nSig,
    signerKeys: all.slice(0, nSig).map((x) => x.pk),
    mask,
  };
}

/** Assemble wire bytes `message || signatures` and assert <= 4,096 B. */
export function assembleV1Transaction(messageBytes: Uint8Array, signatures: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(messageBytes.length + signatures.length * 64);
  out.set(messageBytes, 0);
  let off = messageBytes.length;
  for (const sig of signatures) {
    if (sig.length !== 64) throw new PoolError("BAD_SIGNATURE", "Each ed25519 signature must be 64 bytes.");
    out.set(sig, off);
    off += 64;
  }
  assertIsTransactionWithinSizeLimit(out);
  return out;
}

/** A one-signer v1 transaction, signed by `signer` (the relayer, or any payer that can sign raw message bytes).
 *  The same bytes as pool/scripts/v1tx.mjs buildV1 (relayer test "v1 reference"). */
export async function buildSignedV1(o: {
  signer: { publicKey: PublicKey; signMessage(message: Uint8Array): Uint8Array | Promise<Uint8Array> };
  blockhash: string;
  ixs: TransactionInstruction[];
  cuLimit: number;
  heapBytes: number | null;
}): Promise<{ raw: Uint8Array; signature: string }> {
  const m = encodeV1Message({ payer: o.signer.publicKey, blockhash: o.blockhash, ixs: o.ixs, config: { cuLimit: o.cuLimit, heapBytes: o.heapBytes } });
  if (m.numSigners !== 1) throw new PoolError("RELAY_SIGNERS", "Relayed transactions require exactly one signer.");
  const sig = await o.signer.signMessage(m.messageBytes);
  return { raw: assembleV1Transaction(m.messageBytes, [sig]), signature: base58(sig) };
}

/** Decode a SIMD-0385 v1 wire transaction (`0x81 ... || signatures`). */
export function decodeV1Transaction(wire: Uint8Array): V1DecodedTransaction {
  if (wire.length < 42 || wire[0] !== 0x81) {
    throw new PoolError("BAD_V1_TX", "Not a v1 transaction (missing 0x81 prefix).");
  }
  const dv = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
  let o = 0;
  const prefix = wire[o++]!;
  const numSigners = wire[o++]!;
  const roSigners = wire[o++]!;
  const roUnsigned = wire[o++]!;
  const mask = dv.getUint32(o, true);
  o += 4;
  const blockhash = base58(wire.subarray(o, o + 32));
  o += 32;
  const nIx = wire[o++]!;
  const nAddr = wire[o++]!;
  const addresses: PublicKey[] = [];
  for (let i = 0; i < nAddr; i++) {
    addresses.push(new PublicKey(wire.subarray(o, o + 32)));
    o += 32;
  }
  const config: V1DecodedTransaction["config"] = {};
  if (mask & 3) { config.priorityFee = dv.getBigUint64(o, true); o += 8; }
  if (mask & 4) { config.cuLimit = dv.getUint32(o, true); o += 4; }
  if (mask & 8) { config.loadedAccountsDataSizeLimit = dv.getUint32(o, true); o += 4; }
  if (mask & 16) { config.heapBytes = dv.getUint32(o, true); o += 4; }
  const hdrs: { programIndex: number; nAcc: number; len: number }[] = [];
  for (let i = 0; i < nIx; i++) {
    hdrs.push({ programIndex: wire[o]!, nAcc: wire[o + 1]!, len: dv.getUint16(o + 2, true) });
    o += 4;
  }
  const instructions = hdrs.map((h) => {
    const accounts = Array.from(wire.subarray(o, o + h.nAcc));
    o += h.nAcc;
    const data = wire.slice(o, o + h.len);
    o += h.len;
    return { programIndex: h.programIndex, accounts, data };
  });
  const messageBytes = wire.slice(0, o);
  const signatures: Uint8Array[] = [];
  for (let i = 0; i < numSigners; i++) {
    if (o + 64 > wire.length) throw new PoolError("BAD_V1_TX", "Truncated v1 signature block.");
    signatures.push(wire.slice(o, o + 64));
    o += 64;
  }
  if (o !== wire.length) {
    throw new PoolError("BAD_V1_TX", `Trailing bytes in v1 transaction (${o} vs ${wire.length}).`);
  }
  return {
    prefix,
    numSigners,
    roSigners,
    roUnsigned,
    mask,
    blockhash,
    addresses,
    config,
    instructions,
    signatures,
    messageBytes,
    wireLength: wire.length,
  };
}

/**
 * Send a v1 wire transaction via JSON-RPC with `skipPreflight: true` (DESIGN §10).
 * Always checks `assertIsTransactionWithinSizeLimit` before sending.
 */
export async function sendV1Raw(
  rpcUrl: string,
  wire: Uint8Array,
  fetchFn: typeof fetch = fetch,
): Promise<string> {
  assertIsTransactionWithinSizeLimit(wire);
  const res = await fetchFn(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "sendTransaction",
      params: [Buffer.from(wire).toString("base64"), { encoding: "base64", skipPreflight: true, maxRetries: 0 }],
    }),
  });
  const json = (await res.json()) as { result?: string; error?: { code?: number; message?: string } };
  if (json.error) {
    throw new PoolError("V1_SEND_FAILED", json.error.message ?? "v1 sendTransaction failed", null, { rpcError: json.error });
  }
  if (!json.result) throw new PoolError("V1_SEND_FAILED", "v1 sendTransaction returned no signature.");
  return json.result;
}

/**
 * Fetch/confirm a v1 transaction via JSON-RPC with `maxSupportedTransactionVersion: 1` (DESIGN §10).
 */
export async function getV1Transaction(
  rpcUrl: string,
  signature: string,
  fetchFn: typeof fetch = fetch,
): Promise<unknown> {
  const res = await fetchFn(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "getTransaction",
      params: [signature, { commitment: "confirmed", encoding: "base64", maxSupportedTransactionVersion: 1 }],
    }),
  });
  const json = (await res.json()) as { result?: unknown; error?: { code?: number; message?: string } };
  if (json.error) {
    throw new PoolError("V1_RPC_ERROR", json.error.message ?? "v1 getTransaction failed", null, { rpcError: json.error });
  }
  return json.result ?? null;
}

export interface RouteDecision {
  transport: "relayed" | "direct";
  txVersion: "v1" | "legacy";
  queryMode: "capped" | "full";
  /** True when direct v1 was chosen and commits to capped only after the first v1 transaction lands. */
  commitOnFirstLanded: boolean;
  /** True when an empty/low-balance wallet was automatically routed to the relayer. */
  emptyWalletRelayed: boolean;
  notice: string | null;
}

/**
 * Pure route truth table (DESIGN §10):
 * - relayed -> capped v1
 * - !walletCanFront (cannot front stake + fees) -> relayer (empty-wallet-relayed)
 * - walletV1 -> direct capped v1, committed only after its first v1 transaction lands
 * - otherwise -> direct full path on legacy transactions, with the ~1 minute notice, but only when `fullPathOk`
 *   (the wallet pays itself); else the relay (review G1-14)
 */
export function route(walletV1: boolean, walletCanFront: boolean, relayed: boolean, fullPathOk = true): RouteDecision {
  if (relayed) {
    return {
      transport: "relayed",
      txVersion: "v1",
      queryMode: "capped",
      commitOnFirstLanded: false,
      emptyWalletRelayed: false,
      notice: null,
    };
  }
  if (!walletCanFront) {
    return {
      transport: "relayed",
      txVersion: "v1",
      queryMode: "capped",
      commitOnFirstLanded: false,
      emptyWalletRelayed: true,
      notice: null,
    };
  }
  if (walletV1) {
    return {
      transport: "direct",
      txVersion: "v1",
      queryMode: "capped",
      commitOnFirstLanded: true,
      emptyWalletRelayed: false,
      notice: null,
    };
  }
  // Review G1-14: the program births a withdrawal to another address capped, so the full path is not a fallback for it.
  if (!fullPathOk) {
    return { transport: "relayed", txVersion: "v1", queryMode: "capped", commitOnFirstLanded: false, emptyWalletRelayed: false, notice: V1_OR_RELAY_NOTICE };
  }
  return {
    transport: "direct",
    txVersion: "legacy",
    queryMode: "full",
    commitOnFirstLanded: false,
    emptyWalletRelayed: false,
    notice: LEGACY_FALLBACK_NOTICE,
  };
}

/** Whether `fullPathOk` holds for a plan: only a session the program births in mode 0 (lifecycle.rs born_relayed is
 *  false) may take the full path. A withdrawal pays out to `recipient`; anything else here pays the payer. */
export function fullPathAllowed(kind: string, payer: PublicKey, recipient: PublicKey): boolean {
  return kind !== "withdraw" || payer.equals(recipient);
}

export interface DirectFallbackResult {
  queryMode: "capped" | "full";
  txVersion: "v1" | "legacy";
  sessionMode: number;
  fellBack: boolean;
  notice: string | null;
}

/**
 * Handle a direct v1 signing/send failure (DESIGN §10):
 * - Before birth (or after birth while sessionMode === 0 unset): fall back cleanly to legacy full path (op 23).
 * - If sessionMode is already 2 (capped committed on chain): cannot switch to full path (op 23 would fail Custom 23).
 */
export async function tryDirectV1OrFallback(o: {
  sessionMode: number;
  /** Reads the session's query mode from chain. A v1 step that landed before the failure may have committed mode 2,
   *  so the pre-call value alone cannot decide the fallback (review G1-2). */
  readSessionMode: () => Promise<number>;
  tryV1: () => Promise<void>;
  runFullFallback: () => Promise<void>;
  /** False for a withdrawal to another address: the program refuses its full path, so a v1 failure goes to the relay. */
  fullPathOk?: boolean;
}): Promise<DirectFallbackResult> {
  if (o.sessionMode === QUERY_MODE_FULL) {
    await o.runFullFallback();
    return { queryMode: "full", txVersion: "legacy", sessionMode: QUERY_MODE_FULL, fellBack: false, notice: LEGACY_FALLBACK_NOTICE };
  }
  try {
    await o.tryV1();
    return { queryMode: "capped", txVersion: "v1", sessionMode: QUERY_MODE_CAPPED, fellBack: false, notice: null };
  } catch (err) {
    if (o.sessionMode !== QUERY_MODE_UNSET || (await o.readSessionMode()) !== QUERY_MODE_UNSET) {
      throw err;
    }
    if (o.fullPathOk === false) throw new PoolError("RELAY_NEEDED", V1_OR_RELAY_NOTICE, null, { cause: err instanceof Error ? err.message : String(err) });
    await o.runFullFallback();
    return { queryMode: "full", txVersion: "legacy", sessionMode: QUERY_MODE_FULL, fellBack: true, notice: LEGACY_FALLBACK_NOTICE };
  }
}

/** The wallet-standard feature this SDK signs v1 with (Wallet Standard `solana:signTransaction`). */
export const WS_SIGN_TRANSACTION = "solana:signTransaction";
type WsAccount = { address: string; publicKey: Uint8Array };
type WsSignFeature = {
  supportedTransactionVersions?: readonly (string | number)[];
  signTransaction(...inputs: { account: WsAccount; transaction: Uint8Array; chain?: string }[]): Promise<readonly { signedTransaction: Uint8Array }[]>;
};
export type WalletStandardLike = { features?: Record<string, unknown> };

function wsSign(wallet: WalletStandardLike | null | undefined): WsSignFeature | null {
  const f = wallet?.features?.[WS_SIGN_TRANSACTION] as WsSignFeature | undefined;
  return f && typeof f.signTransaction === "function" ? f : null;
}

/** DESIGN §10: the wallet advertises v1 when its `solana:signTransaction` lists transaction version 1. */
export function walletAdvertisesV1(wallet: WalletStandardLike | null | undefined): boolean {
  return !!wsSign(wallet)?.supportedTransactionVersions?.some((v) => v === 1 || v === "1");
}

/** An unsigned one-signer v1 transaction (signature slot zeroed), as handed to a wallet. */
export function unsignedV1(o: { payer: PublicKey; blockhash: string; ixs: TransactionInstruction[]; cuLimit: number; heapBytes: number | null }): Uint8Array {
  const m = encodeV1Message({ payer: o.payer, blockhash: o.blockhash, ixs: o.ixs, config: { cuLimit: o.cuLimit, heapBytes: o.heapBytes } });
  if (m.numSigners !== 1) throw new PoolError("V1_SIGNERS", "A pool step has exactly one signer, the payer.");
  const raw = assembleV1Transaction(m.messageBytes, [new Uint8Array(64)]);
  assertIsTransactionWithinSizeLimit(raw);
  return raw;
}

/** A wallet's answer must be the same message, signed by `payer` alone (Ed25519 via WebCrypto). Returns the base58 signature. */
export async function checkSignedV1(unsigned: Uint8Array, signed: Uint8Array, payer: PublicKey): Promise<string> {
  const altered = () => new PoolError("WALLET_ALTERED_TX", "The wallet changed a transaction or did not sign it. Nothing was sent.");
  let a: V1DecodedTransaction, b: V1DecodedTransaction;
  try { a = decodeV1Transaction(unsigned); b = decodeV1Transaction(signed); } catch { throw altered(); }
  if (b.numSigners !== 1 || !Buffer.from(a.messageBytes).equals(Buffer.from(b.messageBytes))) throw altered();
  const key = await crypto.subtle.importKey("raw", new Uint8Array(payer.toBytes()), { name: "Ed25519" }, false, ["verify"]);
  if (!(await crypto.subtle.verify({ name: "Ed25519" }, key, new Uint8Array(b.signatures[0]!), new Uint8Array(b.messageBytes)))) throw altered();
  return base58(b.signatures[0]!);
}

/**
 * The v1 half of a PoolSigner from a Wallet Standard wallet: `signTransaction` with the unsigned v1 bytes, one input
 * per step, only when the wallet advertises version 1 (else null, and the caller routes by `route()`).
 */
export function walletStandardV1(wallet: WalletStandardLike | null | undefined, account: WsAccount, chain = "solana:mainnet"): ((unsigned: Uint8Array[]) => Promise<Uint8Array[]>) | null {
  const f = wsSign(wallet);
  if (!f || !walletAdvertisesV1(wallet)) return null;
  return async (unsigned) => {
    const out = await f.signTransaction(...unsigned.map((transaction) => ({ account, transaction, chain })));
    if (out.length !== unsigned.length) throw new PoolError("WALLET_ALTERED_TX", "The wallet returned a different number of transactions. Nothing was sent.");
    return out.map((r) => r.signedTransaction);
  };
}
