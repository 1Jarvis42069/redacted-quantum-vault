// Transaction v1 sender for the PQ vault (v2, 2026-09-15).
//
// The 256-bit WOTS approve carries a 1,088-byte signature, which no longer fits Solana's legacy
// 1,232-byte envelope. SIMD-0296/0385 (mainnet 2026-09-15) added the 4,096-byte v1 format; @solana/kit ≥8
// builds it, @solana/web3.js 1.x cannot. This module takes the vault's existing web3.js instructions and
// sends them as a v1 transaction. Compute-unit limit lives in the v1 header (config mask), not in a
// ComputeBudget instruction. Node/tests sign with a keypair signer; the browser path signs raw bytes through
// the wallet-standard `solana:signTransaction` feature (see signAndSendV1WithWallet).
import { cool, coolFor, retryAfterMs } from "./rpc-cool.ts"; // relative: packages/vault-sdk cli.ts imports this file without the site alias
import { CU_FLOOR, MAX_CU, cuFromSimulation } from "../../../packages/vault-sdk/src/cu.ts";
import { IX5, PROGRAM_ID } from "../../../packages/vault-sdk/src/constants.ts";
import { SendTransactionError, type TransactionInstruction } from "@solana/web3.js";
import {
  AccountRole, address, appendTransactionMessageInstructions, createKeyPairSignerFromBytes, createDefaultRpcTransport, createSolanaRpcFromTransport,
  createSolanaRpcSubscriptions, createTransactionMessage, getBase64EncodedWireTransaction, getSignatureFromTransaction,
  pipe, sendAndConfirmTransactionFactory, setTransactionMessageComputeUnitLimit, setTransactionMessageFeePayer,
  setTransactionMessageFeePayerSigner, setTransactionMessageLifetimeUsingBlockhash, setTransactionMessageLoadedAccountsDataSizeLimit, signTransactionMessageWithSigners,
  setTransactionMessagePriorityFeeLamports,
  compileTransaction, compileTransactionMessage, getTransactionDecoder, getTransactionEncoder, type Blockhash, type Instruction, type KeyPairSigner,
} from "@solana/kit";

export const TX_V1_MAX_BYTES = 4096;
// The v3 vaults' approvals (w=256 signatures): the cost depends on the message, since the program walks
// 8,160 − 255·k hash steps, k being the high byte of the signature's checksum (0..31, usually 14–17). Measured:
// 1,072,198 − 32,385·k CU, so up to 1.07M. The earlier 700k came from one measurement (≈ 598k) and was too low for
// k ≤ 11: about 1 approval in 130 would have run out of compute after publishing its one-time signature. 1.2M
// covers every message. V7 r4 (12-13): no longer a ceiling. A transaction asks for what its simulation used plus a
// margin, at least this, at most MAX_CU (packages/vault-sdk cu.ts, cuFor below); this is the limit only where no
// simulation runs: a transaction that carries a one-time signature (oneTime), which is never simulated.
export const VAULT_CU = CU_FLOOR;
export { MAX_CU };
/** A vault instruction that carries a one-time (WOTS) signature: approve, retire, a member's settings proposal (v4);
 *  approve, veto, open a settings change, retire (v5). Never simulated: that signature goes only into the
 *  transaction meant to land. */
const ONE_TIME = [5, 19, 20, IX5.APPROVE5, IX5.VETO5, IX5.OPEN_CONFIG5, IX5.RETIRE5];
export const oneTime = (ix: TransactionInstruction) => ix.programId.equals(PROGRAM_ID) && ONE_TIME.includes(ix.data[0]!);

// Priority fee (deep-audit 2026-10-18: unprioritized txs can fail to land on a busy mainnet). The v1
// header carries the TOTAL fee in lamports. Price = 75th percentile of recent fees on the accounts this
// tx writes, never below the floor (network-wide samples often read 0) and never above the cap.
export const PRIORITY_FLOOR_LAMPORTS = 10_000n; // 0.00001 SOL
export const PRIORITY_CAP_LAMPORTS = 500_000n; // 0.0005 SOL
// owner 11-22 item C10: an anonymous vault's device pays every network fee itself (it never asks a wallet), so the vault
// page warns once it has fewer than LOW_FEE_TXS transactions left at the most the site pays for one (the signature fee
// plus the priority cap), above the device account's own minimum: rent(0) + 20 × 505,000.
// Fallback when no RPC is at hand: 2,575 lamports/byte × 1.0 × 128 = 329,600 lamports.
export const LOW_FEE_TXS = 20, DEVICE_MIN_LAMPORTS = 128 * 2_575, TX_FEE_MAX_LAMPORTS = 5_000 + Number(PRIORITY_CAP_LAMPORTS);
export const LOW_FEE_LAMPORTS = DEVICE_MIN_LAMPORTS + LOW_FEE_TXS * TX_FEE_MAX_LAMPORTS;
/** Transactions a device with `lamports` can still pay for at the highest fee the site pays. */
export const feeTxsLeft = (lamports: number, deviceMinLamports = DEVICE_MIN_LAMPORTS) => Math.max(0, Math.floor((lamports - deviceMinLamports) / TX_FEE_MAX_LAMPORTS));
export async function priorityFeeLamports(rpcUrl: string, ixs: TransactionInstruction[], computeUnits = VAULT_CU): Promise<bigint> {
  if (/127\.0\.0\.1|localhost/.test(rpcUrl)) return 0n; // local validator: no fee market
  try {
    const writable = [...new Set(ixs.flatMap((ix) => ix.keys.filter((k) => k.isWritable).map((k) => k.pubkey.toBase58())))].slice(0, 128);
    const { rpc } = makeRpc(rpcUrl);
    const fees = (await rpc.getRecentPrioritizationFees(writable.map((a) => address(a))).send()).map((f) => BigInt(f.prioritizationFee)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const p75 = fees.length ? fees[Math.floor(0.75 * (fees.length - 1))]! : 0n; // micro-lamports per CU
    const lamports = (p75 * BigInt(computeUnits) + 999_999n) / 1_000_000n;
    return lamports < PRIORITY_FLOOR_LAMPORTS ? PRIORITY_FLOOR_LAMPORTS : lamports > PRIORITY_CAP_LAMPORTS ? PRIORITY_CAP_LAMPORTS : lamports;
  } catch {
    return PRIORITY_FLOOR_LAMPORTS;
  }
}
// v1 headers carry the loaded-accounts-data-size cap; unset it reads as 0 and every tx fails preflight
// ("exceeded max loaded accounts data size cap"). 64 MiB is the runtime maximum.
const LOADED_ACCOUNTS_DATA_SIZE = 64 * 1024 * 1024;

/** web3.js instruction → kit instruction (v1 needs every account inline; no lookup tables). */
export function toKitInstruction(ix: TransactionInstruction): Instruction {
  return {
    programAddress: address(ix.programId.toBase58()),
    accounts: ix.keys.map((k) => ({
      address: address(k.pubkey.toBase58()),
      role: k.isSigner ? (k.isWritable ? AccountRole.WRITABLE_SIGNER : AccountRole.READONLY_SIGNER)
        : (k.isWritable ? AccountRole.WRITABLE : AccountRole.READONLY),
    })),
    data: new Uint8Array(ix.data),
  };
}

/** Solana convention: the PubSub socket sits one port above an explicit RPC port (8899 → 8900); hosted RPCs use the same host over wss. */
export function wsUrlFor(rpcUrl: string): string {
  const u = new URL(rpcUrl);
  u.protocol = u.protocol === "https:" ? "wss:" : "ws:";
  if (u.port) u.port = String(Number(u.port) + 1);
  return u.toString();
}
export function makeRpc(url: string) {
  // Every kit call waits out the page's cool-down after a 429 and starts one on a 429 (lib/rpc-cool, audit r2).
  const base = createDefaultRpcTransport({ url });
  const transport = (async (req: Parameters<typeof base>[0]) => {
    await cool();
    try { return await base(req); } catch (e) {
      const c = (e as { context?: { statusCode?: number; headers?: Headers } }).context;
      if (c?.statusCode === 429) coolFor(retryAfterMs(c.headers?.get?.("retry-after") ?? null, 0));
      throw e;
    }
  }) as typeof base;
  const rpc = createSolanaRpcFromTransport(transport);
  const rpcSubscriptions = createSolanaRpcSubscriptions(wsUrlFor(url));
  return { rpc, rpcSubscriptions };
}

/** Node/test path: sign with a raw 64-byte secret key and send as v1. Returns the signature. */
/** `computeUnits`: the limit; left out, it comes from a simulation (cuFor), or is VAULT_CU for a one-time signature. */
export async function sendV1WithKeypair(rpcUrl: string, secretKey: Uint8Array, ixs: TransactionInstruction[], computeUnits?: number): Promise<string> {
  // Every step before the network send is pre-broadcast: mark failures so a one-time-key claim can be released.
  const pre = async () => {
    const { rpc, rpcSubscriptions } = makeRpc(rpcUrl);
    const signer: KeyPairSigner = await createKeyPairSignerFromBytes(secretKey);
    computeUnits ??= await cuFor(rpcUrl, String(signer.address), ixs);
    const fee = await priorityFeeLamports(rpcUrl, ixs, computeUnits);
    const { value: latest } = await rpc.getLatestBlockhash({ commitment: "confirmed" }).send();
    const message = pipe(
      createTransactionMessage({ version: 1 }),
      (m) => setTransactionMessageFeePayerSigner(signer, m),
      (m) => setTransactionMessageLifetimeUsingBlockhash(latest, m),
      (m) => setTransactionMessageComputeUnitLimit(computeUnits!, m),
      (m) => (fee > 0n ? setTransactionMessagePriorityFeeLamports(fee, m) : m),
      (m) => setTransactionMessageLoadedAccountsDataSizeLimit(LOADED_ACCOUNTS_DATA_SIZE, m),
      (m) => appendTransactionMessageInstructions(ixs.map(toKitInstruction), m),
    );
    const signed = await signTransactionMessageWithSigners(message);
    const bytes = getTransactionEncoder().encode(signed);
    if (bytes.length > TX_V1_MAX_BYTES) throw new Error(`tx v1 too large: ${bytes.length} > ${TX_V1_MAX_BYTES}`);
    return { rpc, rpcSubscriptions, signed };
  };
  let rpc: ReturnType<typeof makeRpc>["rpc"], rpcSubscriptions: ReturnType<typeof makeRpc>["rpcSubscriptions"], signed: Awaited<ReturnType<typeof signTransactionMessageWithSigners>>;
  try { ({ rpc, rpcSubscriptions, signed } = await pre()); }
  catch (e) { throw Object.assign(e instanceof Error ? e : new Error(String(e)), { notBroadcast: true }); }
  // kit's factory wants the blockhash-lifetime brand; the message was built with one, so this cast is sound.
  const sig = getSignatureFromTransaction(signed);
  try { await sendAndConfirmTransactionFactory({ rpc, rpcSubscriptions })(signed as Parameters<ReturnType<typeof sendAndConfirmTransactionFactory>>[0], { commitment: "confirmed" }); }
  catch (e) { await afterSendError(rpc, String(sig), e); }
  return sig;
}

/** JSON that reads kit's bigint fields (audit r6, reviewer site L: a landed-and-failed status threw a TypeError). */
/** Round 5 (reviewer S4-06): a transaction that landed and failed, in plain words (which step, the program's number), not
 * the raw status JSON. The signature stays in the message and as `sig` for the log's link. */
type TxLogReader = { getTransaction?: (sig: never, opts: { encoding: "json"; commitment: "confirmed"; maxSupportedTransactionVersion: number }) => { send: () => Promise<{ meta?: { logMessages?: readonly string[] | null } | null } | null> } };
async function readLandedLogs(rpc: unknown, sig: string): Promise<string[] | undefined> {
  try {
    const tx = await (rpc as TxLogReader | null)?.getTransaction?.(sig as never, { encoding: "json", commitment: "confirmed", maxSupportedTransactionVersion: 0 }).send();
    const logs = tx?.meta?.logMessages;
    return logs?.length ? [...logs] : undefined;
  } catch { return undefined; }
}
export function landedFailure(sig: string, err: unknown, logs?: readonly string[]): Error & { sig: string; failedOnChain: true; programCode?: number; logs?: string[] } {
  const ie = (err as { InstructionError?: [number | bigint, unknown] } | null)?.InstructionError;
  const words = (x: string) => x.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase();
  let why = "the network refused it", programCode: number | undefined;
  if (ie) {
    const step = Number(ie[0]) + 1, inner = ie[1] as { Custom?: number | bigint } | string;
    if (typeof inner === "object" && inner && inner.Custom !== undefined) { programCode = Number(inner.Custom); why = `step ${step} was refused with program error ${programCode}`; }
    else why = `step ${step} was refused: ${typeof inner === "string" ? words(inner) : words(Object.keys(inner ?? {})[0] ?? "unknown reason")}`;
  } else if (typeof err === "string") why = `the network refused it: ${words(err)}`;
  else if (err && typeof err === "object") why = `the network refused it: ${words(Object.keys(err)[0] ?? "unknown reason")}`;
  return Object.assign(new Error(`Transaction ${sig} failed on-chain: ${why}. Nothing it asked for happened; open it in an explorer for the details.`), {
    sig, failedOnChain: true as const,
    ...(programCode !== undefined ? { programCode } : {}),
    ...(logs?.length ? { logs: [...logs] } : {}),
  });
}
export const toJson = (v: unknown) => JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? Number(x) : x));

/** The member declined in the wallet (wallet-adapter wraps the wallet's error; EIP-1193-style code 4001). */
export const declined = (e: unknown): boolean => {
  for (let x = e as { message?: string; code?: number; error?: unknown; cause?: unknown } | null, i = 0; x && i < 4; i++) {
    // not the bare word "declined" (audit r8, reviewer L: a node's or a program's message can say it)
    if (x.code === 4001 || /user rejected|rejected the request|cancell?ed by (the )?user/i.test(x.message ?? "")) return true;
    x = (x.error ?? x.cause) as typeof x;
  }
  return false;
};

/** kit's SOLANA_ERROR__TRANSACTION_ERROR__ALREADY_PROCESSED (@solana/errors). */
export const KIT_ALREADY_PROCESSED = 7050007;
/** Every kit error code on an error and its causes. */
export const kitCodes = (e: unknown, depth = 0): number[] => {
  const x = e as { context?: { __code?: unknown }; cause?: unknown } | null;
  if (!x || typeof x !== "object" || depth > 4) return [];
  return [...(typeof x.context?.__code === "number" ? [x.context.__code] : []), ...kitCodes(x.cause, depth + 1)];
};

/** The node refused the transaction itself (its simulation failed: kit's -32002, web3's SendTransactionError from a
 * simulation): it was not broadcast, and the error carries the program's logs. web3 sets no `name` on its class and
 * throws the same class for any JSON-RPC error, so the class and the simulation's message (audit r6, reviewers).
 * AlreadyProcessed is the node saying it has the transaction: it landed, not refused (audit r6, reviewer site L5). */
export const refusedByNode = (e: unknown) => {
  const x = e as { context?: { __code?: number }; cause?: { context?: { __code?: number } } } | null;
  // kit's AlreadyProcessed by its code: a production build's messages carry no text (audit r7, reviewers)
  if (kitCodes(e).includes(KIT_ALREADY_PROCESSED)) return false;
  if (/AlreadyProcessed|already been processed/i.test(`${(e as Error)?.message} ${(e as { cause?: Error })?.cause?.message}`)) return false;
  return (e instanceof SendTransactionError && /simulation failed/i.test(e.transactionError?.message ?? e.message))
    || x?.context?.__code === -32002 || x?.cause?.context?.__code === -32002;
};

/** After a send that threw once broadcast (an expired blockhash, a dropped subscription), the transaction may still have
 * landed: read it, history included, once more a poll later if the first read finds nothing, before the member is told
 * anything (audit r4, reviewer site L: a retried Propose5 would open a second proposal, a retried top-up would pay twice).
 * Returns when it landed; otherwise throws the original error (its logs and cause kept: audit r5, reviewer site M) with the
 * signature to check first in its message and as `sig`. A refusal by the node is thrown as it is. */
export async function afterSendError(rpc: Pick<ReturnType<typeof makeRpc>["rpc"], "getSignatureStatuses">, sig: string, e: unknown, pollMs = 800): Promise<void> {
  // undefined: the read itself failed (an unknown, never "not there": audit r8, reviewers)
  const read = async () => { try { return (await rpc.getSignatureStatuses([sig as never], { searchTransactionHistory: true }).send()).value[0] ?? null; } catch { return undefined; } };
  // A refusal is believed only when the chain does not have the signature either, read twice a poll apart and both
  // answered (audit r7, reviewer client M; r8, reviewer site and SDK, reviewer: one read at once missed a forward that landed a
  // slot later).
  const refused = refusedByNode(e);
  let st = await read();
  if (!st) { await new Promise((r) => setTimeout(r, pollMs)); const again = await read(); st = again ? again : again === null && st === null ? null : undefined; }
  if (refused && st === null) throw e;
  if (st?.err) throw landedFailure(sig, st.err, await readLandedLogs(rpc, sig));
  if (st && (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized")) return;
  // a new error, the original as its cause: some errors' message cannot be written (a DOMException: audit r6, reviewer L)
  throw Object.assign(new Error(`check ${sig} in an explorer before retrying: ${e instanceof Error ? e.message : String(e)}`, { cause: e }), { sig });
}

/** The compute units `ixs` use as the chain stands now, read from a simulation of the unsigned transaction at MAX_CU
 *  (nothing is signed for it). Null when the simulation fails or says nothing: the caller then asks for the floor, and
 *  the send itself reports what is wrong. Throws CU_TOO_MUCH (plain words, not broadcast) when it runs out of compute
 *  even at MAX_CU. Never for a transaction that carries a one-time signature: that signature must go nowhere but into
 *  the transaction that is meant to land. */
export async function unitsUsed(rpcUrl: string, feePayer: string, ixs: TransactionInstruction[]): Promise<number | null> {
  const r = await simulateUnits(rpcUrl, feePayer, ixs);
  if (r === null) return null;
  cuFromSimulation(r); // throws CU_TOO_MUCH when over MAX_CU
  return r.err || r.unitsConsumed == null ? null : Number(r.unitsConsumed);
}
/** V7 r4: the compute limit for `ixs` (packages/vault-sdk cu.ts): what a simulation used plus 10%, at least VAULT_CU,
 *  at most MAX_CU; refused in plain words above MAX_CU. `signed` (default VAULT_CU), unsimulated, for a one-time
 *  signature (V7 r4b, reviewer H-F4: the device's own sends pass SIGNED_CU here instead of a formula of their own). */
export async function cuFor(rpcUrl: string, feePayer: string, ixs: TransactionInstruction[], signed = VAULT_CU): Promise<number> {
  if (ixs.some(oneTime)) return signed;
  const r = await simulateUnits(rpcUrl, feePayer, ixs);
  return r === null ? VAULT_CU : cuFromSimulation(r);
}
async function simulateUnits(rpcUrl: string, feePayer: string, ixs: TransactionInstruction[]): Promise<{ err: unknown; unitsConsumed: bigint | null } | null> {
  try {
    const message = pipe(
      createTransactionMessage({ version: 1 }),
      (m) => setTransactionMessageFeePayer(address(feePayer), m),
      (m) => setTransactionMessageLifetimeUsingBlockhash({ blockhash: "11111111111111111111111111111111" as Blockhash, lastValidBlockHeight: 0n }, m), // the simulation puts a current one in
      (m) => setTransactionMessageComputeUnitLimit(MAX_CU, m),
      (m) => setTransactionMessageLoadedAccountsDataSizeLimit(LOADED_ACCOUNTS_DATA_SIZE, m),
      (m) => appendTransactionMessageInstructions(ixs.map(toKitInstruction), m),
    );
    const { value } = await makeRpc(rpcUrl).rpc.simulateTransaction(getBase64EncodedWireTransaction(compileTransaction(message)),
      { encoding: "base64", sigVerify: false, replaceRecentBlockhash: true, commitment: "confirmed" }).send();
    return { err: value.err, unitsConsumed: value.unitsConsumed == null ? null : BigInt(value.unitsConsumed) };
  } catch { return null; }
}

/** Size of the v1 wire transaction for a set of instructions (unsigned bytes + one 64-byte signature). */
export async function v1WireSize(rpcUrl: string, feePayer: string, ixs: TransactionInstruction[], computeUnits = VAULT_CU): Promise<number> {
  const { rpc } = makeRpc(rpcUrl);
  const { value: latest } = await rpc.getLatestBlockhash({ commitment: "confirmed" }).send();
  const message = pipe(
    createTransactionMessage({ version: 1 }),
    (m) => setTransactionMessageFeePayer(address(feePayer), m),
    (m) => setTransactionMessageLifetimeUsingBlockhash(latest, m),
    (m) => setTransactionMessageComputeUnitLimit(computeUnits, m),
    (m) => setTransactionMessageLoadedAccountsDataSizeLimit(LOADED_ACCOUNTS_DATA_SIZE, m),
    (m) => appendTransactionMessageInstructions(ixs.map(toKitInstruction), m),
  );
  const tx = compileTransaction(message);
  return getTransactionEncoder().encode(tx).length;
}

/** Bytes of the v1 transaction sendV1WithKeypair sends for `ixs` (one signature, a priority fee), worked out offline:
 *  the blockhash and the fee are fixed-size fields, so no network is needed (packages/vault-sdk cli picks legacy or v1 by it). */
export function v1Size(feePayer: string, ixs: TransactionInstruction[], computeUnits = VAULT_CU): number {
  const message = pipe(
    createTransactionMessage({ version: 1 }),
    (m) => setTransactionMessageFeePayer(address(feePayer), m),
    (m) => setTransactionMessageLifetimeUsingBlockhash({ blockhash: "11111111111111111111111111111111" as Blockhash, lastValidBlockHeight: 0n }, m),
    (m) => setTransactionMessageComputeUnitLimit(computeUnits, m),
    (m) => setTransactionMessagePriorityFeeLamports(PRIORITY_FLOOR_LAMPORTS, m),
    (m) => setTransactionMessageLoadedAccountsDataSizeLimit(LOADED_ACCOUNTS_DATA_SIZE, m),
    (m) => appendTransactionMessageInstructions(ixs.map(toKitInstruction), m),
  );
  return getTransactionEncoder().encode(compileTransaction(message)).length;
}

/**
 * Browser path: build the v1 message, hand the raw bytes to the connected wallet through wallet-standard
 * `solana:signTransaction`, then submit. `wallet` is the standard wallet object (wallet-adapter exposes it
 * as `adapter.wallet` on StandardWalletAdapter). Wallets that cannot parse v1 will reject here — surface that
 * to the user rather than falling back to legacy (legacy cannot carry the 1,088-byte signature).
 */
export async function signAndSendV1WithWallet(
  rpcUrl: string,
  wallet: { features: Record<string, unknown>; accounts: readonly { address: string; chains: readonly string[] }[] },
  feePayer: string,
  ixs: TransactionInstruction[],
  computeUnits?: number, // left out: from a simulation (cuFor), as sendV1WithKeypair
): Promise<string> {
  // Everything before rpc.sendTransaction is pre-broadcast: a failure here provably did not publish the
  // signature, so it is marked and the caller may release its one-time-key claim (pq-signlog).
  const pre = async () => {
    const { rpc } = makeRpc(rpcUrl);
    computeUnits ??= await cuFor(rpcUrl, feePayer, ixs);
    const fee = await priorityFeeLamports(rpcUrl, ixs, computeUnits);
    const feat = wallet.features["solana:signTransaction"] as { signTransaction: (...i: { transaction: Uint8Array; account: unknown; chain?: string }[]) => Promise<{ signedTransaction: Uint8Array }[]> } | undefined;
    if (!feat) throw new Error("wallet does not support solana:signTransaction");
    const account = wallet.accounts.find((a) => a.address === feePayer);
    if (!account) throw new Error("fee payer is not a connected wallet account");
    const { value: latest } = await rpc.getLatestBlockhash({ commitment: "confirmed" }).send();
    const message = pipe(
      createTransactionMessage({ version: 1 }),
      (m) => setTransactionMessageFeePayer(address(feePayer), m),
      (m) => setTransactionMessageLifetimeUsingBlockhash(latest, m),
      (m) => setTransactionMessageComputeUnitLimit(computeUnits!, m),
      (m) => (fee > 0n ? setTransactionMessagePriorityFeeLamports(fee, m) : m),
      (m) => setTransactionMessageLoadedAccountsDataSizeLimit(LOADED_ACCOUNTS_DATA_SIZE, m),
      (m) => appendTransactionMessageInstructions(ixs.map(toKitInstruction), m),
    );
    const unsigned = new Uint8Array(getTransactionEncoder().encode(compileTransaction(message)));
    if (unsigned.length > TX_V1_MAX_BYTES) throw new Error(`tx v1 too large: ${unsigned.length}`);
    let outputs: { signedTransaction: Uint8Array }[];
    try {
      outputs = await feat.signTransaction({ transaction: unsigned, account, chain: account.chains[0] });
    } catch (e) {
      throw new Error(`wallet did not sign: ${e instanceof Error ? e.message : String(e)}`);
    }
    const signedTransaction = outputs[0]?.signedTransaction;
    if (!signedTransaction) throw new Error("wallet returned no signed transaction");
    const b64 = Buffer.from(signedTransaction).toString("base64");
    // the signature before the send (audit r5, reviewers L): a send that throws after broadcast is still read;
    // read here, so a wallet's malformed return counts as not sent (audit r6, reviewer client L)
    const sig = String(getSignatureFromTransaction(getTransactionDecoder().decode(signedTransaction)));
    return { rpc, b64, latest, sig };
  };
  let rpc: ReturnType<typeof makeRpc>["rpc"], b64: string, latest: { lastValidBlockHeight: bigint }, sig: string;
  try { ({ rpc, b64, latest, sig } = await pre()); }
  catch (e) { throw Object.assign(e instanceof Error ? e : new Error(String(e)), { notBroadcast: true }); }
  try { await rpc.sendTransaction(b64 as never, { encoding: "base64", preflightCommitment: "confirmed" }).send(); }
  catch (e) { await afterSendError(rpc, sig, e); return sig; }
  await waitConfirmed(rpcUrl, sig, latest.lastValidBlockHeight);
  return sig;
}

/** Poll until the signature is confirmed; throw if it failed or its blockhash expired (deep-audit 2026-10-18:
 *  the wallet path returned before confirmation, so the page re-read stale chain state). */
export async function waitConfirmed(rpcUrl: string, sig: string, lastValidBlockHeight: bigint, rpc: Pick<ReturnType<typeof makeRpc>["rpc"], "getSignatureStatuses" | "getBlockHeight"> = makeRpc(rpcUrl).rpc): Promise<void> {
  const deadline = Date.now() + 120_000; // a blockhash lives ~60-90 s; never spin forever
  // a read that throws is a read that found nothing (audit r5, reviewer client M): never a raw error with no signature
  const status = async (history: boolean) => { try { return (await rpc.getSignatureStatuses([sig as never], { searchTransactionHistory: history }).send()).value[0]; } catch { return null; } };
  for (;;) {
    const st = await status(false);
    if (st?.err) throw landedFailure(sig, st.err, await readLandedLogs(rpc, sig));
    if (st && (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized")) return;
    if ((await rpc.getBlockHeight({ commitment: "confirmed" }).send().catch(() => 0n)) > lastValidBlockHeight) {
      // Audit r3 (reviewer site L2): a cool-down can sit between the status read above and this height read, so the
      // transaction may have landed in between. Ask once more, history included, before calling it expired: a
      // retried Propose5 would open a second proposal, a retried top-up would pay twice.
      // Audit r3 (reviewer L): one URL may stand for several nodes, and one that lags answers null: a null is read once
      // more, a poll later, before it is believed.
      const again = (await status(true)) ?? (await new Promise((r) => setTimeout(r, 800)), await status(true));
      if (again?.err) throw landedFailure(sig, again.err, await readLandedLogs(rpc, sig));
      if (again && (again.confirmationStatus === "confirmed" || again.confirmationStatus === "finalized")) return;
      if (again) throw Object.assign(new Error(`landed but not yet confirmed after its blockhash expired — check ${sig} in an explorer before retrying`), { sig });
      // Audit r4-r5 (reviewer client L, M): two null reads from one URL still are not proof, so no "safe to retry".
      throw Object.assign(new Error(`transaction expired before confirming — check ${sig} in an explorer before retrying`), { sig });
    }
    if (Date.now() > deadline) throw Object.assign(new Error(`not confirmed after 120s — check ${sig} in an explorer before retrying`), { sig });
    await new Promise((r) => setTimeout(r, 800));
  }
}

/** Every vault page sends through here: tx v1 only (approve's 1,088-byte signature cannot fit a legacy
 *  transaction — the multi page used legacy and could never approve; deep-audit 2026-10-18). ComputeBudget
 *  instructions are stripped because v1 carries the compute limit and priority fee in its header. */
export type VaultSigner =
  | { kind: "wallet"; wallet: Parameters<typeof signAndSendV1WithWallet>[1]; feePayer: string }
  | { kind: "keypair"; secretKey: Uint8Array };
export async function sendVaultTx(rpcUrl: string, signer: VaultSigner, ixs: TransactionInstruction[]): Promise<string> {
  const real = ixs.filter((ix) => ix.programId.toBase58() !== "ComputeBudget111111111111111111111111111111");
  return signer.kind === "wallet"
    ? signAndSendV1WithWallet(rpcUrl, signer.wallet, signer.feePayer, real)
    : sendV1WithKeypair(rpcUrl, signer.secretKey, real);
}

/** Simulate instructions as one v1 transaction (the vault's own format: up to 4,096 bytes, every account inline) and
 *  return the listed accounts' state afterwards. For the approval screen's "never blind" view (review 11-16: a v0
 *  simulation without lookup tables could not fit proposals the vault can execute). */
/** `keys`: the transaction's accounts in the order an error's account index counts them; `signers`: how many signatures
 *  it pays for (audit r21-check C1, C4). */
export async function simulateV1Accounts(rpcUrl: string, feePayer: string, ixs: TransactionInstruction[], addresses: string[]):
  Promise<{ err: unknown; accounts: ({ lamports: bigint; owner: string; data: Uint8Array } | null)[] | null; keys: string[]; signers: number }> {
  const message = pipe(
    createTransactionMessage({ version: 1 }),
    (m) => setTransactionMessageFeePayer(address(feePayer), m),
    (m) => setTransactionMessageLifetimeUsingBlockhash({ blockhash: "11111111111111111111111111111111" as Blockhash, lastValidBlockHeight: 0n }, m),
    (m) => setTransactionMessageComputeUnitLimit(MAX_CU, m),
    (m) => setTransactionMessageLoadedAccountsDataSizeLimit(LOADED_ACCOUNTS_DATA_SIZE, m),
    (m) => appendTransactionMessageInstructions(ixs.map(toKitInstruction), m),
  );
  const { value } = await makeRpc(rpcUrl).rpc.simulateTransaction(getBase64EncodedWireTransaction(compileTransaction(message)),
    { encoding: "base64", sigVerify: false, replaceRecentBlockhash: true, commitment: "confirmed", accounts: { encoding: "base64", addresses: addresses.map((a) => address(a)) } }).send();
  const accs = (value as unknown as { accounts?: ({ lamports: bigint | number; owner: string; data: [string, string] } | null)[] | null }).accounts ?? null;
  const compiled = compileTransactionMessage(message);
  return { err: value.err, accounts: accs ? accs.map((a) => (a ? { lamports: BigInt(a.lamports), owner: String(a.owner), data: new Uint8Array(Buffer.from(a.data[0], "base64")) } : null)) : null,
    keys: compiled.staticAccounts.map(String), signers: compiled.header.numSignerAccounts };
}
