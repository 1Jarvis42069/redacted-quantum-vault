// Environment configuration. Each value is resolved in this order:
//   1. localStorage override (set via Settings → Environment) — highest priority
//   2. NEXT_PUBLIC_* env var (compile-time / .env.local)
//   3. Hard-coded default
//
// localStorage overrides only apply after a page refresh — module-scope
// resolution happens once at first import. The UI surfaces this constraint
// in the Environment tab.

import { rpcHostAllowed } from "@/lib/rpc-hosts.mjs";

// Storage key constants exported so the UI can read/write directly.
export const ENV_OVERRIDE_KEYS = {
  rpcUrl:                  "redacted-env-rpc-url",
  squadsProgramId:         "redacted-env-squads-program",
} as const;

export type EnvOverrideKey = keyof typeof ENV_OVERRIDE_KEYS;

function fromLocalStorage(key: string): string | null {
  if (typeof window === "undefined") return null;
  try { return window.localStorage.getItem(key); } catch { return null; }
}

// Allowlist for RPC overrides. Without this, a one-time XSS that writes
// localStorage.redacted-env-rpc-url='https://attacker.tld' becomes a permanent
// MITM that survives every reload and exfiltrates the embedded Helius key.
// Caught by reviewer audit 2026-06-10. The hosts: lib/rpc-hosts.mjs (the major providers, as the vault CSP).

// Solana program IDs are base58 strings, never URLs — restrict to a permissive
// base58 charset + length cap.
const SOLANA_PUBKEY_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

// Exact allowlist for the Squads program-id override. A valid-base58 check is
// NOT enough: repointing this to ANY other (attacker) program is a drain
// primitive — every proposal/execute would CPI into the attacker's program.
// Squads v4 uses the same program id on mainnet + devnet, so there is exactly
// one legitimate value. (Devnet forks, if ever needed, get added here under
// review — never via a free-form localStorage write.)
const ALLOWED_SQUADS_PROGRAM_IDS = new Set<string>([
  "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf", // Squads v4 (mainnet + devnet)
]);

export function isAllowedRpcOverride(url: string | null): boolean {
  if (!url) return false;
  try {
    const u = new URL(url);
    if (u.protocol !== "https:") return false;
    return rpcHostAllowed(u.hostname); // owner 11-22 item 4: the major providers, the same list as the vault CSP

  } catch {
    return false;
  }
}

function isAllowedProgramIdOverride(value: string | null): boolean {
  if (!value) return false;
  // Must be a well-formed pubkey AND one of the known-good Squads programs.
  return SOLANA_PUBKEY_RE.test(value) && ALLOWED_SQUADS_PROGRAM_IDS.has(value);
}

// Override accepted only if it passes the validator for its key class.
function resolveValidated(
  localKey: string,
  envVal: string | undefined,
  fallback: string,
  validate: (v: string | null) => boolean,
): string {
  const override = fromLocalStorage(localKey);
  if (override && override.length > 0 && validate(override)) return override;
  if (envVal && envVal.length > 0) return envVal;
  return fallback;
}

function resolve(localKey: string, envVal: string | undefined, fallback: string): string {
  // Generic resolver kept for ephemeral non-security overrides (theme etc.)
  const override = fromLocalStorage(localKey);
  if (override && override.length > 0) return override;
  if (envVal && envVal.length > 0) return envVal;
  return fallback;
}

// The user's OWN RPC (Settings → Environment, or the RPC field on the vault pages). owner 2026-10-18: once
// a user brings their own RPC the site uses it for everything, so it doesn't burn our credits. When set,
// READ_RPC_URL and FALLBACK_RPC_URL below never fall through to the site's keyed RPCs; if the
// user's RPC fails, assets.ts falls back to the free public endpoint only.
export const USER_RPC_URL: string | null = (() => {
  const v = fromLocalStorage(ENV_OVERRIDE_KEYS.rpcUrl);
  return v && isAllowedRpcOverride(v) ? v : null;
})();

/** Save a user RPC site-wide (applies after refresh, like every override). Returns false if not allowlisted. */
export function saveUserRpc(url: string): boolean {
  if (typeof window === "undefined" || !isAllowedRpcOverride(url)) return false;
  if (/devnet/i.test(new URL(url).hostname)) return false; // never flip the whole site off mainnet (audit 2026-10-18)
  try { window.localStorage.setItem(ENV_OVERRIDE_KEYS.rpcUrl, url); return true; } catch { return false; }
}

export const RPC_URL = resolveValidated(
  ENV_OVERRIDE_KEYS.rpcUrl,
  process.env.NEXT_PUBLIC_RPC_URL,
  "https://api.mainnet-beta.solana.com",
  isAllowedRpcOverride,
);

// Dedicated READ RPC for the data-display pages (Overview, Assets). Point a
// higher-limit RPC (Helius) here so its budget is spent ONLY on the pages users
// actually look at — never on every wallet-adapter background poll, swap quote,
// or vault read, which all stay on the public RPC_URL above. Falls back to
// RPC_URL when unset; the loadAssetsResilient() reader also falls back at runtime
// on any error (e.g. Helius "max usage reached" -32429) so a capped/dead key
// degrades to the public RPC instead of showing a false $0.
export const READ_RPC_URL: string = (() => {
  if (USER_RPC_URL) return USER_RPC_URL;
  const envVal = process.env.NEXT_PUBLIC_READ_RPC_URL;
  if (envVal && envVal.length > 0 && isAllowedRpcOverride(envVal)) return envVal;
  return RPC_URL;
})();

// Optional explicit FALLBACK read RPC (owner 2026-09-12). Tried by
// loadAssetsResilient() after READ_RPC_URL and RPC_URL, before the public last-resort list.
export const FALLBACK_RPC_URL: string | null = (() => {
  if (USER_RPC_URL) return null; // never fall back onto our key
  const v = process.env.NEXT_PUBLIC_FALLBACK_RPC_URL;
  return v && v.length > 0 && isAllowedRpcOverride(v) ? v : null;
})();

// The keyed DAS provider lives in the READ RPC (reads are where DAS metadata is used).
// If READ_RPC_URL is just the public RPC, this is null and DAS enrichment is
// simply skipped — balances still load fine.
// 2026-09-12: the DAS provider may be the READ or the FALLBACK RPC, so check every
// configured DAS URL — otherwise DAS lookups (watchlist CA adds) silently return nothing.
// With a user RPC set, all three are the user's (or null), so this is only ever THEIR Helius key.
export const HELIUS_API_KEY: string | null = (() => {
  for (const u of [READ_RPC_URL, RPC_URL, FALLBACK_RPC_URL]) {
    if (!u || !/helius/i.test(u)) continue;
    const match = u.match(/[?&]api-key=([^&]+)/i);
    if (match?.[1]) return match[1];
  }
  return null;
})();

export const DEFAULT_MULTISIG = process.env.NEXT_PUBLIC_DEFAULT_MULTISIG ?? "";

// === Squads Multisig Program ===
// Almost always the mainnet v4 program. Override should be base58 pubkey only —
// an attacker repointing this is a drain primitive. (reviewer audit 2026-06-10.)
export const SQUADS_PROGRAM_ID = resolveValidated(
  ENV_OVERRIDE_KEYS.squadsProgramId,
  process.env.NEXT_PUBLIC_SQUADS_PROGRAM_ID,
  "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf",
  isAllowedProgramIdOverride,
);

// Defaults exported so the UI can show "current default" inline.
export const ENV_DEFAULTS = {
  rpcUrl:                  process.env.NEXT_PUBLIC_RPC_URL || "https://api.mainnet-beta.solana.com",
  squadsProgramId:         process.env.NEXT_PUBLIC_SQUADS_PROGRAM_ID || "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf",
} as const;
