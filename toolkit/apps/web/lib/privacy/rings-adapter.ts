// Private SOL on this site is the pool at /pool. This file opens no other private balance to spend: openRings and every
// plan below refuse. The one exception is readRings, a read-only view of what a V1 vault still holds in Helius Rings
// (owner 12-19). SOL is named by the System program id, which is how these screens label native SOL.
import { PublicKey, type Connection, type TransactionInstruction } from "@solana/web3.js";
import type { ConfigView, PayloadFill, PayloadOpen } from "../pq-vault-v4";
import type { SpendCheck } from "./rings-check";

export const SOL = "11111111111111111111111111111111";
/** No extra programs are added to a vault's allowlist for a private balance. */
export const RINGS_PROGRAMS: PublicKey[] = [];

const REFUSED = "Private SOL uses the pool at /pool. This site does not open another private balance.";

export type RingsNet = "devnet" | "mainnet";
export type RingsAction = { kind: "register" } | { kind: "shield" | "send" | "unshield"; mint: string; amount: bigint; to?: string };
export type AdapterPlan = { ixs: TransactionInstruction[]; programs: PublicKey[]; open: PayloadOpen | null; cuEstimate: number; action: RingsAction };
export type RingsIxView =
  | { kind: "register"; mine: boolean }
  | { kind: "openAsset"; mint: string }
  | { kind: "shield"; mine: boolean; parts: { mint: string; amount: bigint }[] }
  | { kind: "unshield"; mint: string; amount: bigint; to: string }
  | { kind: "send" }
  | { kind: "unknown" };

/** Methods old call sites still name. Nothing here returns one: openRings throws. */
export interface Rings {
  ownerHash(): Promise<Uint8Array>;
  fill(open: PayloadOpen): Promise<Uint8Array>;
  describe(ix: TransactionInstruction): RingsIxView;
  registered(owner: PublicKey): Promise<boolean>;
  registration(): Promise<"none" | "match" | "mismatch">;
  register(): Promise<AdapterPlan | null>;
  balances(): Promise<{ mint: string; amount: bigint }[]>;
  unshield(mint: string, amount: bigint, to: PublicKey, program?: PublicKey): Promise<AdapterPlan>;
  swapTemplate(mint: string, program?: PublicKey): Promise<{ keys: { pubkey: PublicKey; isSigner: boolean; isWritable: boolean }[]; data: Uint8Array }>;
  shield(mint: string, amount: bigint, program?: PublicKey): Promise<AdapterPlan>;
  send(mint: string, amount: bigint, to: PublicKey): Promise<AdapterPlan>;
  check(ix: TransactionInstruction, known?: PublicKey[], open?: PayloadFill[]): Promise<SpendCheck>;
  bridgeInStep(): Promise<Record<string, unknown>>;
}

// Owner 12-19: "bring back the private SOL so V2 at least looks like V1 if anyone is using it"; "the overview shows
// everything that is still in rings, so it doesn't look lost". READ ONLY: a V1 vault (its allowlist names both Rings
// programs) shows what it still holds in Rings. Nothing here registers, builds a spend or proposes; V2's program refuses
// Rings swap sides, and moving it comes back with the next program upgrade (V3). RINGS_PROGRAMS above stays empty, so a
// new vault's allowlist is unchanged. SDK 0.10.0-alpha, pinned: a sync + registry read against the upgraded pool (12-17)
// was checked on mainnet 12-19 with throwaway keys (research/push-to-mainnet/v21-ui/RINGS-READ-AND-DRIFT.md).
export const RINGS_POOL = new PublicKey("ring1GaLCuJnkUMVkX2JeZLTTX17wKsV4fZmPVzXANW");
export const RINGS_REGISTRY = new PublicKey("regy3WAeRXMYuMYxr5iK3Bf9Arr3PcxGxyzAddbiqDQ");
/** V1's rule (ringsOk): a vault whose allowed list names both Rings programs may hold a Rings balance. */
export const RINGS_V1 = [RINGS_POOL, RINGS_REGISTRY];
// Rings' indexer is served by Helius at <your Helius RPC>/v1/spr, with the RPC's own API key (the SDK derives it from a Helius RPC root).
export const heliusRoot = (rpc: string) => { try { const u = new URL(rpc); return /(^|\.)helius-rpc\.com$/.test(u.hostname) && u.pathname.replace(/\/+$/, "") === ""; } catch { return false; } };

/** A V1 vault's Rings balance, read with the vault's privacy secrets on this device (V1 lib/privacy/rings-adapter openRings,
 *  read part only). `nk` (31 bytes) and `vk` (32 bytes) never leave the device: the SDK uses them to find and open the
 *  vault's notes; the indexer is asked by view tag. Loaded on demand, in the browser only. */
export async function readRings(o: { net: RingsNet; rpcUrl: string; vault: PublicKey; nk: Uint8Array; vk: Uint8Array }) {
  const [spr, { SprClient, SignedTeePolicy }, { ShieldedPda }, { resolveRegisteredAddress }] = await Promise.all([import("@heliuslabs/spr"),
    import("@heliuslabs/spr/client"), import("@heliuslabs/spr/program"), import("@heliuslabs/spr/wallet")]);
  if (spr.SHIELDED_POOL_PROGRAM_ID !== RINGS_POOL.toBase58() || spr.USER_REGISTRY_PROGRAM_ID !== RINGS_REGISTRY.toBase58()) throw new Error("the Rings SDK names other programs than this site allows");
  if (!heliusRoot(o.rpcUrl)) throw new Error("the Rings balance is read through Helius: set a Helius RPC address (…helius-rpc.com/?api-key=…) under Settings");
  await spr.initializePoseidon();
  const client = new SprClient({ solanaRpcUrl: o.rpcUrl, proverTee: SignedTeePolicy.forNetwork(o.net) });
  const V = o.vault.toBase58() as never; // the SDK's Address type
  const id = ShieldedPda.withViewingKey(V, spr.NullifierKey.fromSecret(o.nk as never), spr.ViewingKey.fromBytes(o.vk as never));
  const keys = spr.LocalKeys.fromKeys({ address: id.shieldedAddress(), viewingKeys: [id.viewingKey()], nullifierKey: id.nullifierKey() }, client.proofService);
  const wallet = new spr.Wallet({ identity: id.shieldedAddress() });
  return {
    /** Whether the vault's entry in the Rings registry was published from the privacy secrets this device holds.
     *  "mismatch": this device was handed other secrets than the vault's, and its reading would be wrong. */
    async registration(): Promise<"none" | "match" | "mismatch"> {
      const r = await resolveRegisteredAddress({ rpc: client, owner: V });
      if (!r) return "none";
      const mine = id.shieldedAddress(), eq = (x: Uint8Array, y: Uint8Array) => Buffer.from(x).equals(Buffer.from(y));
      return eq(r.address.nullifierPublicKey, mine.nullifierPublicKey) && eq(r.address.viewingPublicKey.toBytes(), mine.viewingPublicKey.toBytes()) ? "match" : "mismatch";
    },
    /** Every Rings balance the vault holds, by mint (SOL = `SOL`). */
    async balances(): Promise<{ mint: string; amount: bigint }[]> {
      await spr.syncWallet({ client, wallet, keys });
      return wallet.balances(true).map((b) => ({ mint: String(b.mint), amount: b.amount }));
    },
  };
}
export type RingsReader = Awaited<ReturnType<typeof readRings>>;

export async function openRings(_o: { net: RingsNet; rpcUrl: string; vault: PublicKey; nk: Uint8Array; vk: Uint8Array }): Promise<Rings> {
  throw new Error(REFUSED);
}

export function assertPlan(_p: AdapterPlan, _cfg: ConfigView, _vault: PublicKey): void {
  throw new Error(REFUSED);
}

export async function runsNow(_conn: Connection, _vault: PublicKey, _ixs: TransactionInstruction[]): Promise<{ ok: boolean; why?: string }> {
  throw new Error(REFUSED);
}
