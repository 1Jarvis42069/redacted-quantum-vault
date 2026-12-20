// The compute limit of a vault transaction (V7 r4, 12-13: the pool upgrade by governance needed 1,292,458 CU, over the
// fixed 1,200,000 the site and the CLI asked for). Each transaction asks for what a simulation of it used plus a margin,
// never less than the old fixed value, never more than Solana's most for one transaction. A transaction that needs
// more than that most cannot be sent at all, and is refused in plain words before anything is signed.

/** Solana's most compute units for one transaction. */
export const MAX_CU = 1_400_000;
/** The fixed limit vault transactions asked for before; still the least they ask for, and the limit when no
 *  simulation could run (or may not: a transaction that carries a one-time signature is never simulated). */
export const CU_FLOOR = 1_200_000;
/** The margin above what the simulation used: the chain can move between the simulation and the send. */
export const CU_MARGIN = 1.1;

export const CU_TOO_MUCH = `this transaction needs more than ${MAX_CU.toLocaleString("en-US")} compute units, the most Solana allows in one transaction, so it cannot be sent; nothing was signed or sent`;

/** Did a simulation fail because it ran out of compute? */
export const outOfCompute = (err: unknown): boolean =>
  // V7 r4b: @solana/kit decodes a simulation's error with bigint fields (the instruction index), which JSON.stringify
  // refuses; without the replacer an over-budget transaction met a TypeError instead of CU_TOO_MUCH
  JSON.stringify(err ?? null, (_, v) => (typeof v === "bigint" ? v.toString() : v)).includes("ComputationalBudgetExceeded");

/** The limit for a transaction whose simulation (at MAX_CU) used `used` units; null: no simulation, the floor.
 *  Throws CU_TOO_MUCH above MAX_CU. */
export function cuLimit(used: number | null, floor = CU_FLOOR): number {
  if (used === null) return floor;
  if (!Number.isFinite(used) || used < 0) throw new Error(`a simulation reported ${used} compute units`);
  if (used > MAX_CU) throw Object.assign(new Error(CU_TOO_MUCH), { notBroadcast: true });
  return Math.min(MAX_CU, Math.max(floor, Math.ceil(used * CU_MARGIN)));
}

/** A simulation's result → the limit: refused in plain words when it ran out of compute at MAX_CU; the floor when it
 *  failed otherwise (the send itself then reports what is wrong). */
export function cuFromSimulation(r: { err: unknown; unitsConsumed?: number | bigint | null }, floor = CU_FLOOR): number {
  if (r.err && outOfCompute(r.err)) throw Object.assign(new Error(CU_TOO_MUCH), { notBroadcast: true });
  return cuLimit(r.err || r.unitsConsumed == null ? null : Number(r.unitsConsumed), floor);
}
