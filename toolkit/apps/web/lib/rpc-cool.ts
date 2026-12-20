// One RPC cool-down for the whole page (audit r1, reviewer F5; r2: the kit calls in lib/pq-tx too, not only lib/v4-devnet
// rpc()). After a 429 no call goes out before the provider's Retry-After ends, so the page's polls, sends, fee and
// blockhash reads wait together instead of piling more requests onto a provider that is already refusing. A wait
// longer than COOL_MAX_MS is not sat out (or cut short): calls fail at once, saying when to try again.

/** How long a 429 asks to wait: its Retry-After (seconds, or an HTTP date), else 1.5 s × attempt. Not capped (r2: a
 *  cap retried a 60 s ask after 30). */
export function retryAfterMs(h: string | null, attempt: number, now = Date.now()): number {
  const s = h?.trim() ?? "", n = /^\d+(\.\d+)?$/.test(s) ? Number(s) * 1000 : s ? Date.parse(s) - now : NaN;
  return Math.max(0, Number.isFinite(n) ? n : 1500 * (attempt + 1));
}
export const COOL_MAX_MS = 30_000;
let coolUntil = 0;
/** A 429 asked for `ms`. */
export const coolFor = (ms: number) => { coolUntil = Math.max(coolUntil, Date.now() + ms); };
/** Wait out the cool-down, or fail when it is longer than COOL_MAX_MS. */
export async function cool(): Promise<void> {
  for (let w = coolUntil - Date.now(); w > 0; w = coolUntil - Date.now()) {
    if (w > COOL_MAX_MS) throw new Error(`the RPC is refusing requests for now (429, too many requests) and asks to wait ${Math.ceil(w / 1000)} s: try again then, or use your own RPC`);
    await new Promise((res) => setTimeout(res, w));
  }
}
/** Forget the cool-down (tests). */
export const resetCool = () => { coolUntil = 0; };
