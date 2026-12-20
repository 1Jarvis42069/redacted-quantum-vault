import { Connection, PublicKey } from "@solana/web3.js";
import { clusterFromGenesis, poolPda, poolProgramProblem, spendEnabled, type PoolCluster } from "@redacted-usd/pool-sdk";

/** Set only when the pool program is deployed. Unset means the pool account is not read. r18: on devnet and
 *  mainnet-beta it must be that cluster's pinned pool program (pool-sdk POOL_PROGRAM_ID), else it counts as unset.
 *  Audit r18 reviewer M2 L2: a program with no NEXT_PUBLIC_POOL_CLUSTER counts as unset too; only localnet takes any id. */
export function poolProgram(): PublicKey | null {
  const v = process.env.NEXT_PUBLIC_POOL_PROGRAM?.trim() ?? "";
  if (!v) return null;
  const cluster = configuredPoolCluster();
  if (!cluster || poolProgramProblem(v, cluster)) return null;
  try { return new PublicKey(v); } catch { return null; }
}

// The literal process.env.NEXT_PUBLIC_POOL_CLUSTER read is required: Next inlines only literal reads into client bundles,
// so a whole-object default (env = process.env) is {} in the browser and every site spend was refused.
export function configuredPoolCluster(env: Record<string, string | undefined> = { NEXT_PUBLIC_POOL_CLUSTER: process.env.NEXT_PUBLIC_POOL_CLUSTER }): PoolCluster | null {
  const raw = env.NEXT_PUBLIC_POOL_CLUSTER?.trim() ?? "";
  return raw === "localnet" || raw === "devnet" || raw === "mainnet-beta" ? raw : null;
}

export interface SiteSpendClusterCheck {
  enabled: boolean;
  configured: PoolCluster | null;
  detected: PoolCluster | null;
  genesis: string | null;
  reason: string | null;
}

const genesisCache = new WeakMap<object, Promise<string | null>>();

function readGenesisOnce(connection: Pick<Connection, "getGenesisHash">): Promise<string | null> {
  const cached = genesisCache.get(connection);
  if (cached) return cached;
  const p = Promise.resolve().then(() => connection.getGenesisHash()).catch(() => null);
  genesisCache.set(connection, p);
  return p;
}

/**
 * Reads getGenesisHash() once per connection, maps it to a PoolCluster, and requires it to equal
 * NEXT_PUBLIC_POOL_CLUSTER and have spendEnabled(cluster) === true. Any mismatch or read failure = spends off.
 */
export async function checkSiteSpendCluster(
  connection: Pick<Connection, "getGenesisHash"> & { rpcEndpoint?: string },
  configured: PoolCluster | string | null = configuredPoolCluster(),
): Promise<SiteSpendClusterCheck> {
  const want = configured === "localnet" || configured === "devnet" || configured === "mainnet-beta" ? configured : null;
  const genesis = await readGenesisOnce(connection);
  if (!genesis) {
    return { enabled: false, configured: want, detected: null, genesis: null, reason: "Could not read cluster genesis." };
  }
  const detected = clusterFromGenesis(genesis, connection.rpcEndpoint);
  if (!want || !detected || detected !== want) {
    return { enabled: false, configured: want, detected, genesis, reason: "Cluster mismatch." };
  }
  if (!spendEnabled(detected)) {
    return { enabled: false, configured: want, detected, genesis, reason: "Spends are off on this cluster." };
  }
  return { enabled: true, configured: want, detected, genesis, reason: null };
}

export async function readWalletLamports(connection: Connection, owner: PublicKey): Promise<bigint | null> {
  try { return BigInt(await connection.getBalance(owner)); } catch { return null; }
}

export async function readPoolBytes(connection: Connection, program: PublicKey): Promise<{ bytes: Uint8Array | null; error: string | null }> {
  try {
    const info = await connection.getAccountInfo(poolPda(program));
    if (!info) return { bytes: null, error: "The pool account is not on this chain." };
    return { bytes: new Uint8Array(info.data), error: null };
  } catch {
    return { bytes: null, error: "The pool account could not be read." };
  }
}
