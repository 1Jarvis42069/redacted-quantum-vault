import { execFileSync } from "node:child_process";
import { isAbsolute, resolve } from "node:path";
import { Connection, Keypair, PublicKey } from "@solana/web3.js";
import { CLUSTER_GENESIS, PoolError, type PoolCluster } from "@redacted-usd/pool-sdk";

/**
 * Configuration comes from the environment and the macOS Keychain only. No file in the repository is read.
 *
 *   RELAYER_RPC_URL          RPC the relayer pays through (Helius on devnet/mainnet; http://127.0.0.1:<port> on localnet)
 *   RELAYER_PROGRAM_ID       pool program id (base58)
 *   RELAYER_PORT             127.0.0.1 port the onion service forwards to
 *   RELAYER_JOURNAL_DIR      absolute path outside the repo (default ~/Library/Application Support/pool-relayer)
 *   RELAYER_VERIFY_BIN       native proof checker (packages/pool-relayer/native, release build)
 *   RELAYER_VERIFY_SHA256    pinned SHA-256 of that binary
 *   RELAYER_KEYCHAIN_SERVICE / RELAYER_KEYCHAIN_ACCOUNT   where the relayer keys live (default "jarvis" / "pool-relayer-key");
 *                            the account may be a comma-separated list: one fee-payer key per item, the traffic is
 *                            spread over them; each secret is a JSON array of 64 bytes, as solana-keygen writes it
 *   RELAYER_LOCALNET_SECRET  throwaway key as a JSON array (or an array of them); accepted ONLY when the RPC is 127.0.0.1 and the
 *                            cluster's genesis is neither devnet nor mainnet-beta (checked at start)
 *   RELAYER_RPC_KEYCHAIN_ACCOUNT  optional: the RPC URL itself is read from the Keychain (it carries the Helius key)
 *   RELAYER_READ_RPC_KEYCHAIN_ACCOUNT  the read door's own RPC URL (a second Helius key), from the Keychain; required on
 *                            mainnet-beta (RELAYER_READ_RPC_URL on localnet/devnet tests); without it reads use RELAYER_RPC_URL
 *   RELAYER_RENT_KEYCHAIN_ACCOUNT  V7 7.8: the tree opener's RENT WALLET (default "pool-rent-wallet", same service): it
 *                            signs op 65 and pays each new note tree's rent (about 0.027 SOL). A separate key from the
 *                            relayer hot keys (refused if it is one of them); refilled as a "rent" hot pocket
 *   RELAYER_LOCALNET_RENT_SECRET  throwaway rent wallet as a JSON array, localnet only (as RELAYER_LOCALNET_SECRET); on
 *                            localnet without it the opener is off (rentKeypair null)
 */
export const GENESIS_DEVNET = CLUSTER_GENESIS.devnet;
export const GENESIS_MAINNET = CLUSTER_GENESIS["mainnet-beta"];

export interface RelayerConfig {
  rpcUrl: string;
  programId: PublicKey;
  port: number;
  journalDir: string;
  verifyBin: string;
  verifySha256: string;
  /** The first is the one /v1/info names as `relayer`; all are listed as `relayers`. */
  keypairs: Keypair[];
  localnet: boolean;
  cluster: PoolCluster;
  /** On mainnet-beta, true only when RELAYER_ACCEPT_SPENDS === "1". */
  acceptSpends: boolean;
  /** The tree opener's rent wallet (never one of `keypairs`). Null only on localnet without RELAYER_LOCALNET_RENT_SECRET. */
  rentKeypair: Keypair | null;
  /** relayer2 L3: the read door's own RPC URL (another provider key, same cluster); required on mainnet-beta. Null: reads use rpcUrl. */
  readRpcUrl: string | null;
}

/** Pure rule: on mainnet-beta refuse new jobs unless RELAYER_ACCEPT_SPENDS is exactly "1". */
export function relayerAcceptsSpends(cluster: PoolCluster, env: NodeJS.ProcessEnv = process.env): boolean {
  return cluster !== "mainnet-beta" || env.RELAYER_ACCEPT_SPENDS === "1";
}

function keychain(service: string, account: string): string {
  try {
    return execFileSync("/usr/bin/security", ["find-generic-password", "-s", service, "-a", account, "-w"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    throw new PoolError("RELAY_CONFIG", `No Keychain item ${service}/${account} for this macOS user.`);
  }
}

/** A relayer key kept as a JSON array of 64 bytes. reviewer r29b L1 (the vault-sdk secret.ts pattern): every failure is a
 *  fixed RELAY_CONFIG message that never repeats the text (Node's JSON.parse message quotes its input), with no cause. */
function secretToKeypair(text: string): Keypair {
  const bad = () => new PoolError("RELAY_CONFIG", "The relayer key must be a 64-byte JSON array (its text is not shown).");
  let arr: unknown;
  try { arr = JSON.parse(text); } catch { throw bad(); }
  if (!Array.isArray(arr) || arr.length !== 64 || !arr.every((b) => Number.isInteger(b) && b >= 0 && b <= 255)) throw bad();
  try { return Keypair.fromSecretKey(Uint8Array.from(arr as number[])); } catch { throw bad(); }
}

/** The tree opener's rent wallet: RELAYER_LOCALNET_RENT_SECRET on localnet only, else the Keychain account
 *  RELAYER_RENT_KEYCHAIN_ACCOUNT (default "pool-rent-wallet"). Null only on localnet with no secret given. */
export function loadRentKeypair(env: NodeJS.ProcessEnv, localnet: boolean, service: string, read: (service: string, account: string) => string = keychain): Keypair | null {
  if (env.RELAYER_LOCALNET_RENT_SECRET) {
    if (!localnet) throw new PoolError("RELAY_CONFIG", "RELAYER_LOCALNET_RENT_SECRET is for a local validator only. Use the Keychain.");
    return secretToKeypair(env.RELAYER_LOCALNET_RENT_SECRET);
  }
  if (localnet && !env.RELAYER_RENT_KEYCHAIN_ACCOUNT) return null;
  return secretToKeypair(read(service, env.RELAYER_RENT_KEYCHAIN_ACCOUNT ?? "pool-rent-wallet"));
}

export async function loadConfig(env: NodeJS.ProcessEnv = process.env, repoRoot = resolve(import.meta.dirname, "../../..")): Promise<RelayerConfig> {
  const need = (k: string) => { const v = env[k]; if (!v) throw new PoolError("RELAY_CONFIG", `Set ${k}.`); return v; };
  const service = env.RELAYER_KEYCHAIN_SERVICE ?? "jarvis";
  const rpcUrl = env.RELAYER_RPC_KEYCHAIN_ACCOUNT ? keychain(service, env.RELAYER_RPC_KEYCHAIN_ACCOUNT) : need("RELAYER_RPC_URL");
  const programId = new PublicKey(need("RELAYER_PROGRAM_ID"));
  const port = Number(need("RELAYER_PORT"));
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new PoolError("RELAY_CONFIG", "RELAYER_PORT must be 1024..65535.");
  const journalDir = env.RELAYER_JOURNAL_DIR ?? resolve(env.HOME ?? "/nonexistent", "Library/Application Support/pool-relayer");
  if (!isAbsolute(journalDir)) throw new PoolError("RELAY_CONFIG", "RELAYER_JOURNAL_DIR must be absolute.");
  if (resolve(journalDir).startsWith(resolve(repoRoot) + "/")) throw new PoolError("RELAY_CONFIG", "The journal names recipients until pruned; keep it outside the repository.");
  const verifyBin = resolve(need("RELAYER_VERIFY_BIN"));
  const verifySha256 = need("RELAYER_VERIFY_SHA256");

  const u = new URL(rpcUrl);
  const loopback = u.protocol === "http:" && u.hostname === "127.0.0.1";
  const genesis = await new Connection(rpcUrl).getGenesisHash();
  const cluster: "localnet" | "devnet" | "mainnet-beta" =
    genesis === GENESIS_MAINNET ? "mainnet-beta"
    : genesis === GENESIS_DEVNET ? "devnet"
    : loopback ? "localnet"
    : (() => { throw new PoolError("RELAY_CONFIG", `Unknown RPC genesis ${genesis} on non-loopback RPC.`); })();
  const localnet = cluster === "localnet";
  let keypairs: Keypair[];
  if (env.RELAYER_LOCALNET_SECRET) {
    if (!localnet) throw new PoolError("RELAY_CONFIG", "RELAYER_LOCALNET_SECRET is for a local validator only. Use the Keychain.");
    // reviewer r29 F5: a parse failure is the fixed RELAY_CONFIG message (Node's JSON.parse text quotes its input).
    let parsed: unknown;
    try { parsed = JSON.parse(env.RELAYER_LOCALNET_SECRET); } catch { parsed = null; }
    if (!Array.isArray(parsed) || parsed.length === 0) throw new PoolError("RELAY_CONFIG", "RELAYER_LOCALNET_SECRET must be a 64-byte JSON array or a list of them (its text is not shown).");
    keypairs = (Array.isArray(parsed[0]) ? parsed : [parsed]).map((k) => secretToKeypair(JSON.stringify(k)));
  } else {
    keypairs = (env.RELAYER_KEYCHAIN_ACCOUNT ?? "pool-relayer-key").split(",").map((a) => secretToKeypair(keychain(service, a.trim())));
  }
  if (new Set(keypairs.map((k) => k.publicKey.toBase58())).size !== keypairs.length) throw new PoolError("RELAY_CONFIG", "The relayer keys must be distinct.");
  const rentKeypair = loadRentKeypair(env, localnet, service, keychain);
  if (rentKeypair && keypairs.some((k) => k.publicKey.equals(rentKeypair.publicKey))) throw new PoolError("RELAY_CONFIG", "The rent wallet must be its own key, not one of the relayer hot keys.");
  const acceptSpends = relayerAcceptsSpends(cluster, env);
  // relayer2 L3: the onion read door gets its own RPC key, so read traffic and sends never sit on one provider key.
  const readRpcUrl = env.RELAYER_READ_RPC_KEYCHAIN_ACCOUNT ? keychain(service, env.RELAYER_READ_RPC_KEYCHAIN_ACCOUNT) : (env.RELAYER_READ_RPC_URL || null);
  if (!readRpcUrl && cluster === "mainnet-beta") throw new PoolError("RELAY_CONFIG", "On mainnet-beta set RELAYER_READ_RPC_KEYCHAIN_ACCOUNT: the read door needs its own RPC key.");
  if (readRpcUrl) {
    if (readRpcUrl === rpcUrl) throw new PoolError("RELAY_CONFIG", "The read door's RPC URL must be another key than RELAYER_RPC_URL.");
    let readGenesis: string | null = null;
    try { readGenesis = await new Connection(readRpcUrl).getGenesisHash(); } catch { /* refused below */ }
    if (readGenesis !== genesis) throw new PoolError("RELAY_CONFIG", "The read door's RPC is not on the relayer's cluster (its URL is not shown).");
  }
  return { rpcUrl, programId, port, journalDir, verifyBin, verifySha256, keypairs, localnet, cluster, acceptSpends, rentKeypair, readRpcUrl };
}
