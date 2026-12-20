/**
 * Relayer alerts (r29 reviewer privacy P-4). An alert leaves this process (stderr, read by the operator's failure watcher
 * and sent on to the operator's alert channel), so it carries only the alert code and the job id: never a signature, an address, a URL
 * with a key in it, or a raw RPC error. `redact` is the second line of defence for any text that still goes out
 * (the start failure, a custom onAlert consumer): it replaces URLs, query strings and base58 runs of 32+ characters.
 */

const CODE = /^[A-Z][A-Z0-9_]{0,47}$/;
const JOB = /^[0-9a-f]{32}$/;

/** Text with every URL, query string and base58 run of 32 or more characters replaced by a marker. */
export function redact(text: string): string {
  return text
    .replace(/[a-z][a-z0-9+.-]*:\/\/\S+/gi, "[url]")
    .replace(/\?[^\s]*/g, "[query]")
    .replace(/[1-9A-HJ-NP-Za-km-z]{32,}/g, "[key]");
}

/** The one alert line: the code (a fixed identifier, else RELAY_ALERT) and the job id's first 8 hex when it is one.
 *  Nothing else. reviewer r29 relayer2 I1: the full id reads the job's status (a read capability), so it never leaves. */
export function alertLine(a: { code: string; jobId?: string }): string {
  const code = CODE.test(a.code) ? a.code : "RELAY_ALERT";
  return `❌ pool-relayer ${code}${a.jobId && JOB.test(a.jobId) ? ` job=${a.jobId.slice(0, 8)}` : ""}`;
}

/** The exact shape of an alert line; the forwarder (scripts/alert-forward.mjs) passes nothing else. */
export const ALERT_LINE = /^❌ pool-relayer [A-Z][A-Z0-9_]{0,47}( job=[0-9a-f]{8})?$/u;
