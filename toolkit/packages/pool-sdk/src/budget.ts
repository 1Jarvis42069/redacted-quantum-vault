import { ComputeBudgetProgram, type TransactionInstruction } from "@solana/web3.js";

/**
 * Tight per-op compute and heap limits from Freeze-2 P4 prod ELF measurements (BUILD-LOG.md, DESIGN §7).
 * Formula: measured max * 1.1 + 36,000 slack (for PDA bump searches), capped at 1,400,000.
 * Ops at the 1.4M ceiling state their real headroom honestly:
 * - Op 41 (payout): measured max 1,351,699-1,367,008 -> 2.4%-3.4% headroom at 1.4M.
 * - Op 55 (append): measured max 1,307,442-1,320,757 -> 5.7%-6.6% headroom at 1.4M.
 * On a compute-exceeded failure, send.ts resends once at MAX_CU_LIMIT (1,400,000).
 */
export const MAX_CU_LIMIT = 1_400_000;
export const DEFAULT_HEAP_BYTES = 256 * 1024;
export const DEFAULT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT = 64 * 1024 * 1024;

/** Measured prod ELF maxima (BUILD-LOG.md P4 + F3b). Every planned tx limit must be >= measured max. */
export const MEASURED_MAX_CU: Record<number, number> = {
  23: 979_338,
  24: 972_073,
  25: 104_939,
  30: 1_078_385,
  31: 1_078_385,
  32: 1_078_385,
  33: 1_078_385,
  34: 1_078_385,
  35: 1_078_385,
  36: 1_078_385,
  37: 1_078_385,
  39: 521_143,
  40: 62_981,
  41: 1_367_008,
  42: 52_575,
  43: 73_164,
  46: 99_851,
  48: 50_000,
  53: 121_761,
  55: 1_320_757,
};

const HEAVY: Record<number, { cuLimit: number; heapBytes: number }> = {
  23: { cuLimit: 1_120_000, heapBytes: DEFAULT_HEAP_BYTES },
  24: { cuLimit: 1_112_000, heapBytes: DEFAULT_HEAP_BYTES },
  25: { cuLimit: 152_000, heapBytes: DEFAULT_HEAP_BYTES },
  30: { cuLimit: 1_231_000, heapBytes: DEFAULT_HEAP_BYTES },
  31: { cuLimit: 1_231_000, heapBytes: DEFAULT_HEAP_BYTES },
  32: { cuLimit: 1_231_000, heapBytes: DEFAULT_HEAP_BYTES },
  33: { cuLimit: 1_231_000, heapBytes: DEFAULT_HEAP_BYTES },
  34: { cuLimit: 1_231_000, heapBytes: DEFAULT_HEAP_BYTES },
  35: { cuLimit: 1_231_000, heapBytes: DEFAULT_HEAP_BYTES },
  36: { cuLimit: 1_231_000, heapBytes: DEFAULT_HEAP_BYTES },
  37: { cuLimit: 1_231_000, heapBytes: DEFAULT_HEAP_BYTES },
  39: { cuLimit: 750_000, heapBytes: DEFAULT_HEAP_BYTES },
  40: { cuLimit: 120_000, heapBytes: DEFAULT_HEAP_BYTES },
  41: { cuLimit: MAX_CU_LIMIT, heapBytes: DEFAULT_HEAP_BYTES },
  42: { cuLimit: 100_000, heapBytes: 0 },
  53: { cuLimit: 148_000, heapBytes: DEFAULT_HEAP_BYTES },
  55: { cuLimit: MAX_CU_LIMIT, heapBytes: DEFAULT_HEAP_BYTES },
};

/** Tight CU limits for light ops (packed in multi-ix lanes). */
const LIGHT_CU: Record<number, number> = {
  43: 121_000,
  46: 148_000,
  48: 100_000,
};

export function isHeavy(op: number): boolean {
  return op in HEAVY;
}

export function budgetFor(op: number): { cuLimit: number | null; heapBytes: number | null } {
  const b = HEAVY[op];
  if (b) return { cuLimit: b.cuLimit, heapBytes: b.heapBytes || null };
  const light = LIGHT_CU[op];
  if (light !== undefined) return { cuLimit: light, heapBytes: null };
  return { cuLimit: 200_000, heapBytes: null };
}

/** Compute an explicit CU limit for a transaction containing one or more pool ops (DESIGN §7). */
export function budgetForOps(ops: number[]): { cuLimit: number; heapBytes: number | null } {
  const heavy = ops.find(isHeavy);
  if (heavy !== undefined) {
    const b = HEAVY[heavy]!;
    return { cuLimit: b.cuLimit, heapBytes: b.heapBytes || null };
  }
  let sum = 0;
  for (const op of ops) sum += LIGHT_CU[op] ?? 100_000;
  return { cuLimit: Math.min(MAX_CU_LIMIT, Math.max(100_000, sum)), heapBytes: null };
}

/** True when a Solana RPC or instruction error indicates computational budget exceeded (resend once at 1.4M). */
export function isComputeExceededError(err: unknown): boolean {
  const text = typeof err === "string" ? err : err instanceof Error ? err.message : JSON.stringify(err ?? "");
  return /ComputationalBudgetExceeded|exceeded CUs meter|ProgramFailedToComplete/i.test(text);
}

/** The compute budget instructions that go in front of a planned transaction. Part of what is reviewed. */
export function budgetIxs(cuLimit: number | null, heapBytes: number | null): TransactionInstruction[] {
  const out: TransactionInstruction[] = [];
  if (cuLimit !== null) out.push(ComputeBudgetProgram.setComputeUnitLimit({ units: cuLimit }));
  if (heapBytes !== null) out.push(ComputeBudgetProgram.requestHeapFrame({ bytes: heapBytes }));
  return out;
}
