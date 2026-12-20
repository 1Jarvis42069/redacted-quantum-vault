// Custom 18 (StaleNonce): two proposals opened at once on one vault both read lastNonce and named the same next index;
// the program takes the first and refuses the rest (load test, 5 at once: 1 opened, 4 got 18). Nothing landed for a
// refused one (the index is checked by Propose5, the first transaction), so the client reads the vault again, with its
// duplicate check, and proposes at the next free index.

export const STALE_NONCE = 18;

/** The vault program's Custom 18 on an error from a send, in the shapes the CLI and the site throw. An error that says
 *  some of its transactions landed (`landed`) is never a stale nonce to retry. */
export function isStaleNonce(e: unknown): boolean {
  const x = e as { programCode?: number; landed?: unknown[]; message?: string; logs?: string[] } | null;
  if (!x || (Array.isArray(x.landed) && x.landed.length > 0)) return false;
  if (x.programCode === STALE_NONCE) return true;
  const text = `${x.message ?? ""}\n${(x.logs ?? []).join("\n")}`;
  return /custom program error: 0x12\b/i.test(text) || /"Custom":\s*18\b/.test(text) || /Custom\(18\)/.test(text);
}

/** Run `propose` (which reads the vault and names lastNonce + 1) again on a stale nonce, up to `tries` times in all. */
export async function retryStaleNonce<T>(propose: (attempt: number) => Promise<T>, o: { tries?: number; onRetry?(attempt: number): void } = {}): Promise<T> {
  const tries = o.tries ?? 3;
  for (let attempt = 1; ; attempt++) {
    try { return await propose(attempt); }
    catch (e) {
      if (attempt >= tries || !isStaleNonce(e)) throw e;
      o.onRetry?.(attempt);
    }
  }
}
