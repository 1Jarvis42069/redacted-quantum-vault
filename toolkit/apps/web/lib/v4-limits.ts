// Spend limits for an exec proposal (payload version 3, program branch spend-limits; owner 2026-11-16).
// The members approve, inside the payload, the most each vault holding may lose; the program refuses an execution that
// loses more. This file works those limits out the same way the program measures: before and after the instructions,
// for every account the proposal writes that is the vault itself (its SOL), a token account the vault owns (the token
// amount) or a stake account the vault controls (its SOL). Closed afterwards = worth nothing.
//
// - A proposal without open stretches is simulated as the vault; each holding's drop, plus 1% (rounded up), is its
//   limit. Plain System and Token transfers are exact, so the margin only matters for programs whose amounts move
//   between now and execution (a pool deposit, say).
// The program also refuses, whatever the limits, a vault token account whose SOL falls by more than its rent (plus,
// for wrapped SOL, the amount it lost), and any proposal that writes a vault token account with a confidential balance.
// - An old private spend leaves its proof open, so it cannot be simulated before execution. The vault pays only
//   rent for the pool's new accounts from its own SOL there: the vault's SOL gets RINGS_SPEND_SOL, its tokens nothing.
//   These screens do not start that spend. Private SOL uses the pool at /pool.
import { PublicKey, StakeProgram, type TransactionInstruction } from "@solana/web3.js";
import { TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID } from "@solana/spl-token";
import type { PayloadOpen } from "@/lib/pq-vault-v4";
import type { RingsAction } from "@/lib/privacy/rings-adapter";
// Program P1 (audit r21-check C7): a SOL declaration from 10^18 is unbounded, accepted only on a lone Upgrade; a bound stays below it.
import { UNBOUNDED_SOL } from "@redacted-usd/vault-sdk";

export const RINGS_SPEND_SOL = 20_000_000n; // 0.02 SOL
const FEE = 5_000n; // one signature: what the vault pays in a simulation where it is also the fee payer
const TOKENS = [TOKEN_PROGRAM_ID.toBase58(), TOKEN_2022_PROGRAM_ID.toBase58()], STAKE = StakeProgram.programId.toBase58();

type Acc = { lamports: bigint | number; owner: string | PublicKey; data: Uint8Array } | null;
type Held = { kind: "vault" | "token" | "stake" | "mint"; prog: string; mint?: string; value: bigint; auth?: boolean; feeAuth?: boolean; fees?: bigint };
const MAX = (1n << 64n) - 1n;
const key = (d: Uint8Array, o: number) => new PublicKey(d.subarray(o, o + 32)).toBase58();
const u64 = (d: Uint8Array, o: number) => new DataView(d.buffer, d.byteOffset).getBigUint64(o, true);
/** Token-2022 extension `ty` (TLV from byte 166), as in the program's `ext`. */
function ext(d: Uint8Array, ty: number): Uint8Array | null {
  const v = new DataView(d.buffer, d.byteOffset);
  for (let i = 166; d.length - i >= 4;) { const t = v.getUint16(i, true), len = v.getUint16(i + 2, true); if (t === 0 || len > d.length - i - 4) return null; if (t === ty) return d.subarray(i + 4, i + 4 + len); i += 4 + len; }
  return null;
}
const withheld = (d: Uint8Array, ty: number, at: number) => { const e = ext(d, ty); return e && e.length >= at + 8 ? u64(e, at) : 0n; };
const isMint = (d: Uint8Array) => d.length === 82 || (d.length > 165 && d[165] === 1);
/** What a holding is (the program's `holding`, execute.rs), or null when the account is not one of the vault's holdings. */
/** `feeMints`: mints among the proposal's keys whose transfer-fee withdraw authority is the vault (the program's `vault_fees`). */
export function holding(address: string, a: Acc, vault: string, feeMints: Set<string> = new Set()): Held | null {
  if (address === vault) return { kind: "vault", prog: "", value: a ? BigInt(a.lamports) : 0n };
  if (!a) return null;
  const owner = String(a.owner), d = a.data;
  if (TOKENS.includes(owner)) {
    if ((d.length === 165 || (d.length > 165 && d[165] === 2)) && key(d, 32) === vault) {
      if (ext(d, 5)) throw new Error(`the vault's token account ${address} holds a confidential balance, which spend limits cannot measure; the vault program refuses a proposal that writes it`);
      const mint = key(d, 0); // withheld fees count only when the vault controls them (review round 3)
      return { kind: "token", prog: owner, mint, value: u64(d, 64) + (owner === TOKEN_2022_PROGRAM_ID.toBase58() && feeMints.has(mint) ? withheld(d, 2, 0) : 0n) };
    }
    if (isMint(d)) {
      const auth = new DataView(d.buffer, d.byteOffset).getUint32(0, true) === 1 && key(d, 4) === vault;
      const fe = ext(d, 1), feeAuth = !!fe && fe.length >= 72 && key(fe, 32) === vault, fees = feeAuth ? withheld(d, 1, 64) : 0n;
      if (auth || feeAuth) return { kind: "mint", prog: owner, value: (auth ? MAX - u64(d, 36) : 0n) + fees, auth, feeAuth, fees };
    }
  } else if (owner === STAKE && d.length >= 76 && [12, 44].some((o) => key(d, o) === vault)) return { kind: "stake", prog: owner, value: BigInt(a.lamports) };
  return null;
}
const closed = (a: Acc) => !a || BigInt(a.lamports) === 0n || String(a.owner) === "11111111111111111111111111111111";
/** What a holding lost (the program's `loss`): anything no longer the same kind of holding of the same asset is worth nothing. */
export function loss(address: string, pre: Held, now: Acc, vault: string, feeMints: Set<string>): bigint {
  if (pre.kind === "mint") {
    if (closed(now)) return pre.fees!;
    if (String(now!.owner) !== pre.prog || !isMint(now!.data)) return pre.value;
    // minting and fees withdrawn apart, as the program since audit r6 (a burn does not cancel fees taken: reviewer r7 L).
    // A burn and a mint inside the proposal are seen only at its end here; the program counts each rise (audit r7) and
    // refuses what this under-declares.
    const room0 = pre.auth ? pre.value - pre.fees! : 0n, room = pre.auth ? MAX - u64(now!.data, 36) : 0n;
    const fees = pre.feeAuth ? withheld(now!.data, 1, 64) : 0n;
    return (room0 > room ? room0 - room : 0n) + (pre.fees! > fees ? pre.fees! - fees : 0n);
  }
  const n = pre.kind !== "vault" && closed(now) ? null : holding(address, now, vault, feeMints);
  const after = n && n.kind === pre.kind && n.prog === pre.prog && n.mint === pre.mint ? n.value : 0n;
  return pre.value > after ? pre.value - after : 0n;
}

// owner 11-22 item C8: the v5 program reads an empty outflow declaration as "nothing may leave" (P5), so a v5 execute
// that moves anything declares it (since audit r21 C1, measured step by step as the program does: outflow5 below).
// `declared` sums per-holding limits per asset (SOL for the vault's lamports and its stake, the mint for a token
// account, withheld fees and minting rights). A v4 payload ignores `declare`.
export const SOL_ASSET = "So11111111111111111111111111111111111111112";
export type Limits = Map<string, bigint> & { declare: Map<string, bigint>; rough?: true };
export const declared = (limits: Map<string, bigint>, asset: Map<string, string>): Limits => {
  const declare = new Map<string, bigint>();
  for (const [a, m] of limits) { const k = asset.get(a)!, t = (declare.get(k) ?? 0n) + m; declare.set(k, t > MAX ? MAX : t); }
  return Object.assign(limits, { declare });
};
/** The asset a holding's loss is of: a token account's mint, a mint's own (minting rights, withheld fees), else SOL. */
export const assetOf = (address: string, pre: Pick<Held, "kind" | "mint">) => (pre.kind === "token" ? pre.mint! : pre.kind === "mint" ? address : SOL_ASSET);
// ---- Audit r21 C1 (all five): the v5 declaration as the program measures it (execute5.rs step_check and
// check_declaration). Per asset, what leaves is the larger of L, the drops at every step boundary of what the vault
// controlled at the start of that step (accounts made during the execute included), and G, the rises at every
// boundary where the vault does not control the account: SOL at an account whose SOL is not the vault's own (all of
// it when it was the vault's own at the step's start), tokens at a token account that is not the vault's (wrapped
// SOL only in lamports). A key left byte-for-byte unchanged at a boundary counts nothing. Each asset's declaration is
// that, plus 1% (rounded up).
const SYSTEM = "11111111111111111111111111111111", CLASSIC = TOKEN_PROGRAM_ID.toBase58();
type Held5 = { kind: Held["kind"] | "fees"; prog: string; mint?: string; value: bigint; auth?: boolean; feeAuth?: boolean; fees?: bigint; own: boolean; lamports: bigint; asset: string };
const isTokenAccount = (d: Uint8Array) => d.length === 165 || (d.length > 165 && d[165] === 2);
/** The program's `controlled`: `holding` (with whether its SOL is the vault's own: the vault; a token account whose
 *  close authority is none or the vault; a stake account the vault withdraws), else `fees_held`. */
export function controlled5(address: string, a: Acc, vault: string, feeMints: Set<string>): Held5 | null {
  const lamports = a ? BigInt(a.lamports) : 0n;
  if (a && TOKENS.includes(String(a.owner)) && isMint(a.data) && !isTokenAccount(a.data) && a.data[45] === 0) return null; // an uninitialized mint (the program's d[45] check)
  const h = holding(address, a, vault, feeMints);
  if (h) {
    const d = a?.data ?? new Uint8Array(0);
    const own = h.kind === "vault" ? true : h.kind === "token" ? new DataView(d.buffer, d.byteOffset).getUint32(129, true) === 0 || key(d, 133) === vault
      : h.kind === "stake" ? key(d, 44) === vault : false;
    return { ...h, own, lamports, asset: assetOf(address, h) };
  }
  if (!a || String(a.owner) !== TOKEN_2022_PROGRAM_ID.toBase58() || !isTokenAccount(a.data)) return null;
  const fees = withheld(a.data, 2, 0), mint = key(a.data, 0);
  return fees > 0n && feeMints.has(mint) ? { kind: "fees", prog: String(a.owner), mint, value: fees, own: false, lamports, asset: mint } : null;
}
/** The program's `loss` for a v5 step (the token-account and mint SOL checks are the program's to refuse). */
function loss5(address: string, pre: Held5, now: Acc, vault: string, feeMints: Set<string>): bigint {
  if (pre.kind === "fees") {
    const after = !closed(now) && String(now!.owner) === pre.prog && isTokenAccount(now!.data) && key(now!.data, 0) === pre.mint ? withheld(now!.data, 2, 0) : 0n;
    return pre.value > after ? pre.value - after : 0n;
  }
  if (pre.kind === "mint" && !closed(now) && (String(now!.owner) !== pre.prog || !isMint(now!.data) || now!.data[45] === 0)) return pre.value;
  return loss(address, pre as Held, now, vault, feeMints);
}
const tokOf = (a: Acc) => a && !closed(a) && TOKENS.includes(String(a.owner)) && isTokenAccount(a.data) ? { prog: String(a.owner), mint: key(a.data, 0), amount: u64(a.data, 64) } : null;
const same = (x: Acc, y: Acc) => (x === null && y === null) || (!!x && !!y && BigInt(x.lamports) === BigInt(y.lamports) && String(x.owner) === String(y.owner)
  && x.data.length === y.data.length && x.data.every((b, i) => b === y.data[i]));
/** Asset → the most that may leave, from the writable keys' states before the execute (`states[0]`) and after each
 *  step (`states[k]`), each in the order of `accs`. `feeMints`: the mints whose fee-withdraw authority is the vault, one
 *  set for every state (audit r21-check C2: the program's vault_fees reads the mint as it is at each boundary,
 *  execute.rs:499-505), or one set for all. */
export function outflow5(vault: string, accs: string[], states: Acc[][], feeMints: Set<string> | Set<string>[] = new Set()): Map<string, bigint> {
  const L = new Map<string, bigint>(), G = new Map<string, bigint>(), add = (m: Map<string, bigint>, a: string, x: bigint) => { if (x > 0n) m.set(a, (m.get(a) ?? 0n) + x); };
  const fm = (k: number) => (Array.isArray(feeMints) ? feeMints[k] ?? new Set<string>() : feeMints);
  let prev = states[0]!, held = accs.map((a, i) => controlled5(a, prev[i] ?? null, vault, fm(0)));
  for (const [k, now] of states.entries()) {
    if (k === 0) continue;
    const feeMints = fm(k);
    accs.forEach((a, i) => {
      const p = prev[i] ?? null, n = now[i] ?? null, h = held[i];
      if (same(p, n)) return;
      const nh = controlled5(a, n, vault, feeMints);
      if (h) {
        // SOL leaving a vault token account or mint is not counted here (the program only bounds it: its rent, the
        // classic wrapped-SOL amount, dust to the vault); it counts where it arrives, or at the vault when passed on.
        add(L, h.asset, loss5(a, h, n, vault, feeMints));
      }
      if (!nh?.own) { const l = n ? BigInt(n.lamports) : 0n, l0 = p ? BigInt(p.lamports) : 0n; add(G, SOL_ASSET, h?.own ? l : l - l0); }
      if (nh?.kind !== "token") {
        const t = tokOf(n), t0 = tokOf(p);
        if (t && t.mint !== SOL_ASSET) add(G, t.mint, t.amount - (t0 && t0.prog === t.prog && t0.mint === t.mint ? t0.amount : 0n));
      }
      held[i] = nh;
    });
    prev = now;
  }
  const out = new Map<string, bigint>();
  for (const a of new Set([...L.keys(), ...G.keys()])) {
    const m = (L.get(a) ?? 0n) > (G.get(a) ?? 0n) ? L.get(a)! : G.get(a)!, d = m + (m + 99n) / 100n;
    if (m > 0n) out.set(a, d > MAX ? MAX : d);
  }
  return out;
}
/** An old private spend (its proof is made at execution, so it cannot be simulated): the vault's SOL pays only
 *  rent for the pool's new accounts (RINGS_SPEND_SOL), and what a withdrawal pays to an address that is not the
 *  vault's leaves it too (audit r21 C1: unshield, a payment to a recipient with no private address, make public to
 *  another address, the fee-wallet top-up). */
export function ringsLimits(vault: PublicKey, action: RingsAction | null): Limits {
  const V = vault.toBase58(), declare = new Map([[SOL_ASSET, RINGS_SPEND_SOL]]);
  if (action && action.kind === "unshield" && action.to && action.to !== V) {
    const asset = action.mint === SYSTEM ? SOL_ASSET : action.mint;
    declare.set(asset, (declare.get(asset) ?? 0n) + action.amount);
  }
  return Object.assign(new Map([[V, RINGS_SPEND_SOL]]), { declare });
}
// Program F2 (audit r21, reviewer M; execute.rs dust_to_vault, dust_released): SOL above rent that a vault token account
// or mint gives to the vault (every step naming it is a token-program one and, where it is the first account, a
// transfer or burn, never on a Token-2022 wrapped-SOL account, or a close / withdraw-excess to the vault) counts
// against the vault's own limit, so a later step cannot pass it on.
const T22_NATIVE = "9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP";
export function dustToVault(ixs: TransactionInstruction[], address: string, vault: string, pre: Pick<Held, "kind" | "prog" | "mint">, data: Uint8Array): boolean {
  const native2022 = pre.kind === "token" && pre.prog === TOKEN_2022_PROGRAM_ID.toBase58() && key(data, 0) === T22_NATIVE;
  return ixs.every((ix) => {
    const ks = ix.keys.map((k) => k.pubkey.toBase58());
    if (!ks.includes(address)) return true;
    if (!TOKENS.includes(ix.programId.toBase58())) return false;
    if (ks[0] !== address) return true;
    const op = ix.data[0];
    return op === 3 || op === 8 || op === 12 || op === 15 ? !native2022 : op === 9 || op === 38 ? ks[1] === vault : false;
  });
}
/** What the account released from above its rent floor (execute.rs dust_released: before - max(after, rent)), less,
 *  for classic wrapped SOL, the amount it lost. `rentLamports` must be read live from getMinimumBalanceForRentExemption(b.data.length). */
export function dustReleased(b: { lamports: number | bigint; data: Uint8Array }, now: Acc, pre: Pick<Held, "kind" | "prog" | "mint">, lost: bigint, rentLamports: bigint): bigint {
  const after = closed(now) ? 0n : BigInt(now!.lamports), floor = after > rentLamports ? after : rentLamports;
  // less the amount for wrapped SOL of either token program, counted at the account already (program P2 at the fix
  // check, execute.rs dust_released: classic as SOL, Token-2022 as its tokens)
  const native = pre.kind === "token" && (pre.mint === SOL_ASSET && pre.prog === CLASSIC || pre.mint === T22_NATIVE && pre.prog === TOKEN_2022_PROGRAM_ID.toBase58());
  const x = BigInt(b.lamports) - floor - (native ? lost : 0n);
  return x > 0n ? x : 0n;
}
/** Address → the most it may lose, and (`declare`) asset → the most that may leave. Throws when the proposal fails if
 *  tried now: it could not be measured. `rings`: the private spend a proposal with open stretches makes. `o.declare`
 *  false: a v4 payload, which has no declaration, so only the whole simulation runs (audit r21-check C1). */
export async function spendLimits(rpc: string, vault: PublicKey, ixs: TransactionInstruction[], open: PayloadOpen | null, feePayer?: PublicKey, rings?: RingsAction | null, o: { declare?: boolean; rentOf?: (len: number) => Promise<number> } = {}): Promise<Limits> {
  const V = vault.toBase58();
  if (open && open.fills.length) return ringsLimits(vault, rings ?? null);
  const accs = [...new Set(ixs.flatMap((ix) => ix.keys.filter((k) => k.isWritable).map((k) => k.pubkey.toBase58())))];
  if (!accs.length) return declared(new Map(), new Map());
  if (accs.length > 64) throw new Error(`it writes ${accs.length} accounts, more than can be measured for its spend limits`);
  const { Connection } = await import("@solana/web3.js"), { simulateV1Accounts } = await import("@/lib/pq-tx");
  const c = new Connection(rpc, "confirmed");
  const rentCache = new Map<number, number>();
  const rentOf = async (len: number): Promise<number> => {
    let r = rentCache.get(len);
    if (r === undefined) {
      r = o.rentOf ? await o.rentOf(len) : await c.getMinimumBalanceForRentExemption(len);
      rentCache.set(len, r);
    }
    return r;
  };
  if (feePayer && (await c.getBalance(feePayer, "confirmed").catch(() => 0)) < 100_000) feePayer = undefined; // an unfunded device: the vault pays (fee added back)
  const before = await c.getMultipleAccountsInfo(accs.map((a) => new PublicKey(a)));
  const sim = await simulateV1Accounts(rpc, (feePayer ?? vault).toBase58(), ixs, accs);
  if (sim.err) throw new Error(`it fails if tried now, so its spend limits cannot be measured: ${JSON.stringify(sim.err, (_, v) => (typeof v === "bigint" ? String(v) : v))}`);
  if (!sim.accounts || sim.accounts.length !== accs.length) throw new Error("the RPC did not return every account's state, so the spend limits cannot be measured");
  const out = new Map<string, bigint>();
  let dustIn = 0n;
  // Someone else's Token-2022 account with withheld fees, under a mint whose fee-withdraw authority is the vault: its
  // fees count (the program's `fees_held`, review round 2). The mints are read from chain.
  const T22 = TOKEN_2022_PROGRAM_ID.toBase58(), feeMint = new Map<number, string>();
  const allKeys = [...new Set(ixs.flatMap((ix) => ix.keys.map((k) => k.pubkey.toBase58())))], allInfo = await c.getMultipleAccountsInfo(allKeys.map((k) => new PublicKey(k)));
  const feeMints = new Set(allKeys.filter((k, j) => { const m = allInfo[j]; if (!m || m.owner.toBase58() !== T22 || !isMint(m.data)) return false; const fe = ext(m.data, 1); return !!fe && fe.length >= 72 && key(fe, 32) === V; }));
  before.forEach((b, i) => { if (b && b.owner.toBase58() === T22 && (b.data.length === 165 || (b.data.length > 165 && b.data[165] === 2)) && key(b.data, 32) !== V && withheld(b.data, 2, 0) > 0n) feeMint.set(i, key(b.data, 0)); });
  const mints = feeMint.size ? await c.getMultipleAccountsInfo([...new Set(feeMint.values())].map((m) => new PublicKey(m))) : [];
  const mintInfo = new Map([...new Set(feeMint.values())].map((m, j) => [m, mints[j]] as const));
  for (let i = 0; i < accs.length; i++) {
    const a = accs[i]!, b = before[i], fm = feeMint.get(i), mi = fm ? mintInfo.get(fm) : null;
    if (fm && mi && mi.owner.toBase58() === T22) { const fe = ext(mi.data, 1);
      if (fe && fe.length >= 72 && key(fe, 32) === V) { const n = sim.accounts![i]; const after = n && !closed(n) && String(n.owner) === T22 && key(n.data, 0) === fm ? withheld(n.data, 2, 0) : 0n;
        const drop = withheld(b!.data, 2, 0) - after; if (drop > 0n) out.set(a, drop + (drop + 99n) / 100n); continue; } }
    const pre = holding(a, b ? { lamports: b.lamports, owner: b.owner, data: b.data } : null, V, feeMints);
    if (pre === null || pre.kind === "vault") continue; // the vault's own limit: below, with the dust it was given
    const now = sim.accounts![i] ?? null, drop = loss(a, pre, now, V, feeMints);
    if (drop > 0n) { const lim = drop + (drop + 99n) / 100n; out.set(a, lim > MAX ? MAX : lim); }
    if ((pre.kind === "token" || pre.kind === "mint") && dustToVault(ixs, a, V, pre, b!.data)) dustIn += dustReleased(b!, now, pre, drop, BigInt(await rentOf(b!.data.length)));
  }
  const vi0 = accs.indexOf(V);
  if (vi0 >= 0) { // program F2 (audit r21, reviewer M): the vault's limit is its start balance plus that dust, less its end balance
    const end = BigInt(sim.accounts![vi0]?.lamports ?? 0) + (feePayer ? 0n : FEE * BigInt(sim.signers)), start = BigInt(before[vi0]?.lamports ?? 0) + dustIn; // the simulated fee, which the vault does not pay at execution
    const drop = start > end ? start - end : 0n;
    if (drop > 0n) { const lim = drop + (drop + 99n) / 100n; out.set(V, lim > MAX ? MAX : lim); }
  }
  if (o.declare === false) return Object.assign(out, { declare: new Map<string, bigint>() });
  // Audit r21 C1, r21-check C1: the declaration from the state after every step, as the program measures at each step
  // boundary inside its one transaction (execute5.rs step_check). The state after the first k steps is a simulation of
  // those k steps alone (in parallel). Run alone, they can fail where the whole proposal does not only at the end of
  // the transaction: an account they leave below its rent-exempt minimum, which a later step tops up (the runtime's
  // rent check runs once, after the last instruction). Such an account gets SOL from the vault after the k steps and
  // the same amount is taken off again in the state read back, so the state is the one the program sees. Any other
  // failure there (a step reading the transaction's other instructions; a top-up the vault cannot pay): the declaration
  // is a bound the program's measure cannot exceed (roughBound). Over-declaring is shown on the card; it is never less.
  // Audit r21-check C4: the simulated fee is added back to whichever writable key paid it (the vault, or a funded
  // device the steps also write), so a fee is never read as SOL that left or did not arrive.
  const payer = (feePayer ?? vault).toBase58(), pi = accs.indexOf(payer);
  const feeBack = (st: Acc[], signers: number) => pi < 0 || !st[pi] ? st : st.map((x, i) => (i === pi && x ? { ...x, lamports: BigInt(x.lamports) + FEE * BigInt(signers) } : x));
  const start: Acc[] = before.map((b) => (b ? { lamports: b.lamports, owner: b.owner, data: b.data } : null));
  const steps = await Promise.all(ixs.slice(1).map((_, j) => stateAfter(rpc, V, payer, ixs.slice(0, j + 1), accs, before.map((b) => b?.data.length ?? 0), sim.accounts!.map((x) => x?.data.length ?? 0), start, rentOf)));
  if (steps.some((s) => s === null)) return Object.assign(out, { declare: roughBound(V, accs, start, sim.accounts, ixs.length, allKeys, allInfo), rough: true as const });
  const after = [...(steps as { accounts: Acc[]; signers: number }[]).map((s) => feeBack(s.accounts, s.signers)), feeBack(sim.accounts, sim.signers)];
  // Audit r21-check C2: the vault's fee mints at every boundary, from the mint as that state has it (a mint whose
  // withdraw authority can change is writable, so it is in `accs`; a read-only one is as it was).
  const states = [start, ...after];
  return Object.assign(out, { declare: outflow5(V, accs, states, states.map((st) => feeMintsAt(V, accs, st, allKeys, allInfo))) });
}
/** Audit r21-check C2: the mints among a proposal's keys whose fee-withdraw authority is the vault in state `st`: a
 *  written mint as `st` has it, any other as read from chain (it cannot change). */
export const feeMintsAt = (V: string, accs: string[], st: Acc[], allKeys: string[], allInfo: Acc[]) =>
  new Set(allKeys.filter((k, j) => { const i = accs.indexOf(k), m = i >= 0 ? st[i] : allInfo[j]; return !!m && vaultFeeMint(m, V); }));
const vaultFeeMint = (m: { owner: string | PublicKey; data: Uint8Array }, V: string) => { if (String(m.owner) !== TOKEN_2022_PROGRAM_ID.toBase58() || !isMint(m.data)) return false; const fe = ext(m.data, 1); return !!fe && fe.length >= 72 && key(fe, 32) === V; };

/** The rent top-up of one account (audit r21-check C1): the runtime's InsufficientFundsForRent, by account index. */
const rentIndex = (err: unknown): number | null => {
  const r = (err as { InsufficientFundsForRent?: { account_index?: number | bigint } } | null)?.InsufficientFundsForRent;
  return r && r.account_index !== undefined ? Number(r.account_index) : null;
};
/** The writable keys' states after `ixs` (the first steps of a proposal) as the program sees them inside its one
 *  transaction, or null when that cannot be simulated. An account the steps leave below its rent-exempt minimum gets
 *  SOL from the vault after them (enough for the larger of its sizes before and after the whole proposal, doubled
 *  while that is not enough), taken off again here; the vault gets it back. */
export async function stateAfter(rpc: string, V: string, payer: string, ixs: TransactionInstruction[], accs: string[], len0: number[], len1: number[], start: Acc[], rentOf?: (len: number) => Promise<number>): Promise<{ accounts: Acc[]; signers: number } | null> {
  const { Connection, SystemProgram } = await import("@solana/web3.js"), { simulateV1Accounts } = await import("@/lib/pq-tx");
  let conn: InstanceType<typeof Connection> | null = null;
  const rentCache = new Map<number, number>();
  const getRent = async (len: number): Promise<number> => {
    if (rentOf) return rentOf(len);
    let r = rentCache.get(len);
    if (r === undefined) {
      conn ??= new Connection(rpc, "confirmed");
      r = await conn.getMinimumBalanceForRentExemption(len);
      rentCache.set(len, r);
    }
    return r;
  };
  const top = new Map<string, bigint>();
  for (let tries = 0; tries < 2 * accs.length + 8; tries++) {
    const extra = [...top].map(([a, x]) => SystemProgram.transfer({ fromPubkey: new PublicKey(V), toPubkey: new PublicKey(a), lamports: x }));
    // The first steps may name fewer accounts than the whole proposal, and an RPC returns only accounts its simulated
    // message names ("Too many accounts provided; max N", r3 LP test: a collect whose first step makes the vault's WSOL
    // account). An account these steps do not name is as it was at the start.
    const all = [...ixs, ...extra], named = new Set([payer, ...all.flatMap((ix) => [ix.programId.toBase58(), ...ix.keys.map((k) => k.pubkey.toBase58())])]);
    const ask = accs.filter((a) => named.has(a));
    const s = await simulateV1Accounts(rpc, payer, all, ask);
    if (!s.err && s.accounts && s.accounts.length === ask.length) {
      const given = [...top.values()].reduce((t, x) => t + x, 0n), got = new Map(ask.map((a, k) => [a, s.accounts![k] ?? null] as const));
      return { signers: s.signers, accounts: accs.map((a, i) => {
        if (!got.has(a)) return start[i] ?? null;
        const x = got.get(a)!;
        if (!x) return x;
        const back = a === V ? given : -(top.get(a) ?? 0n);
        return back ? { ...x, lamports: x.lamports + back } : x;
      }) };
    }
    const j = rentIndex(s.err), a = j === null ? undefined : s.keys[j], i = a ? accs.indexOf(a) : -1;
    if (!a || a === V || i < 0) return null;
    const want = BigInt(await getRent(Math.max(len0[i] ?? 0, len1[i] ?? 0)));
    top.set(a, top.has(a) ? top.get(a)! * 2n : want);
  }
  return null;
}
/** A declaration the program's measure cannot exceed, for steps whose boundaries cannot be simulated one by one. No
 *  step makes SOL, so after any step the writable keys hold at most T, their SOL at the start: per step, the SOL the
 *  program counts leaving vault holdings (the vault, its stake, its classic wrapped SOL: the account's SOL, and its
 *  token amount, at most that SOL) is at most 2T, and what it counts arriving elsewhere at most T. So 2T for each step,
 *  plus 1%, below UNBOUNDED_SOL. Every token these accounts name (a mint, or the mint of a token account) at the start
 *  or the end, and every writable key that is absent or a System account with empty data at both ends (it may become a
 *  mint inside the execute): u64::MAX, which the program accepts for tokens. More than 4 assets cannot be declared. */
export function roughBound(V: string, accs: string[], start: Acc[], end: Acc[], steps: number, allKeys: string[], allInfo: ({ owner: PublicKey; data: Uint8Array } | null)[]): Map<string, bigint> {
  const T = start.reduce((t, x) => t + (x ? BigInt(x.lamports) : 0n), 0n), sol = 2n * BigInt(steps) * T, d = sol + (sol + 99n) / 100n;
  const out = new Map<string, bigint>([[SOL_ASSET, d < UNBOUNDED_SOL ? d : UNBOUNDED_SOL - 1n]]);
  const mintAt = (k: string, x: { owner: string | PublicKey; data: Uint8Array } | null) => {
    if (!x || !TOKENS.includes(String(x.owner))) return;
    const m = isTokenAccount(x.data) ? key(x.data, 0) : isMint(x.data) ? k : null;
    if (m && m !== SOL_ASSET) out.set(m, MAX); // classic wrapped SOL counts as SOL, bounded above
  };
  const absent = (x: Acc | undefined) => !x || BigInt(x.lamports) === 0n; // not `closed`, which also says so of any System account
  const SYSTEM = "11111111111111111111111111111111";
  // Prefunded System accounts are not `absent` (lamports > 0) but can still be initialized as a mint inside the execute.
  const mayBecomeMint = (x: Acc | undefined) => absent(x) || (!!x && String(x.owner) === SYSTEM && x.data.length === 0);
  accs.forEach((a, i) => { mintAt(a, start[i] ?? null); mintAt(a, end[i] ?? null); if (a !== V && mayBecomeMint(start[i]) && mayBecomeMint(end[i])) out.set(a, MAX); });
  allKeys.forEach((k, j) => mintAt(k, allInfo[j] ?? null));
  if (out.size > 4) throw new Error(`its steps cannot be measured one by one, and ${out.size} different assets could leave the vault in them, more than a proposal can declare (4): split it into smaller proposals`);
  return out;
}
