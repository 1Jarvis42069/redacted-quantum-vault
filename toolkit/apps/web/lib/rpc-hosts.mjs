// The Solana RPC providers this site accepts, in one list (owner 11-22 item 4: "widen what we accept to all major RPC
// providers"). Read by the vault pages' CSP (next.config.mjs, https and wss) and by the custom RPC allowlist
// (lib/env isAllowedRpcOverride, https only), so the two cannot drift. "*.x": any host under x; "x": exactly x.
// Plain JS: next.config.mjs imports it too.
// Audit r21 C7 (reviewer L, the owner's no-IP rule): no routed networks whose nodes third parties run (dRPC, Extrnode): there
// an independent node operator would see the member's IP and vault addresses. Only providers that run their own nodes.
export const RPC_PROVIDERS = [
  ["Helius", "*.helius-rpc.com"], // a common RPC host. Private SOL uses the pool, not a second balance on this host.
  ["Triton One", "*.rpcpool.com"],
  ["QuickNode", "*.quiknode.pro"],
  ["Alchemy", "*.g.alchemy.com"],
  ["Ankr", "rpc.ankr.com"],
  ["Syndica", "*.syndica.io"],
  ["Chainstack", "*.chainstack.com"],
  ["GetBlock", "*.getblock.io"],
  ["Solana's own endpoints", "*.solana.com"], // api.mainnet-beta, api.devnet, api.testnet
];
export const RPC_HOSTS = RPC_PROVIDERS.map(([, h]) => h);
/** Whether `hostname` is one of the providers' hosts. */
export const rpcHostAllowed = (hostname) => RPC_HOSTS.some((h) => (h.startsWith("*.") ? hostname.endsWith(h.slice(1)) : hostname === h));
/** For a refusal message: the providers by name. */
export const RPC_PROVIDER_NAMES = RPC_PROVIDERS.map(([n]) => n).join(", ");
