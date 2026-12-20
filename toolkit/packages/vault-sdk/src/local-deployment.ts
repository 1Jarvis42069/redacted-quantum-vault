/** Explicit development-only target. Cluster byte remains 0, as the local validator's vault build uses devnet signing domain. */
export function localVaultDeployment(env: { mode?: string; cluster?: string; rpc?: string; genesis?: string; program?: string }) {
  if (env.cluster !== 'localnet') return null;
  if (env.mode === 'production') throw Error('Localnet vault builds are forbidden in production');
  const rpc = env.rpc || 'http://127.0.0.1:8899';
  const u = new URL(rpc);
  if (u.protocol !== 'http:' || u.hostname !== '127.0.0.1' || u.username || u.password) throw Error('Localnet RPC must use http://127.0.0.1');
  if (!env.genesis) throw Error('Set NEXT_PUBLIC_VAULT_LOCALNET_GENESIS to the throwaway validator genesis');
  return { rpc, genesis: env.genesis, program: env.program || '71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK' };
}
export const VAULT_LOCALNET = localVaultDeployment({ mode: process.env.NODE_ENV, cluster: process.env.NEXT_PUBLIC_VAULT_CLUSTER,
  rpc: process.env.NEXT_PUBLIC_VAULT_LOCALNET_RPC, genesis: process.env.NEXT_PUBLIC_VAULT_LOCALNET_GENESIS, program: process.env.NEXT_PUBLIC_VAULT_LOCALNET_PROGRAM });
