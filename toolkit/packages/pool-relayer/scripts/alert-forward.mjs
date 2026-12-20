#!/usr/bin/env node
// reviewer r29 relayer2 M2: forward the relayer's alert lines, and nothing else, to the operator.
// Usage: node scripts/alert-forward.mjs <relayer stderr log> -- <notify command> [args...]
// Follows the log from its current end (a truncated or rotated log starts again from 0). Each new line that is
// exactly an alert line (src/alert.ts ALERT_LINE: the code and at most 8 hex of a job id) is written to a temp file
// whose path is appended to the notify command (e.g. a chat notifier). Any other line is dropped unread: a
// library's console output, a stack, request text. It is not started by anything in this repo.
import { closeSync, mkdtempSync, openSync, readSync, rmSync, statSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** Same pattern as src/alert.ts ALERT_LINE (test/relayer2.test.ts checks they are equal). */
export const ALERT_LINE = /^❌ pool-relayer [A-Z][A-Z0-9_]{0,47}( job=[0-9a-f]{8})?$/u;
export const forwardable = (line) => ALERT_LINE.test(line);

/** Split new bytes into whole lines; `rest` carries a partial last line to the next read. */
export function takeLines(rest, chunk) {
  const parts = (rest + chunk).split("\n");
  return { lines: parts.slice(0, -1), rest: parts.at(-1).length > 4096 ? "" : parts.at(-1) };
}

async function main() {
  const [log, sep, ...cmd] = process.argv.slice(2);
  if (!log || sep !== "--" || cmd.length === 0) { process.stderr.write("usage: alert-forward.mjs <log> -- <notify command...>\n"); process.exit(2); }
  const dir = mkdtempSync(join(tmpdir(), "relay-alert-"));
  let at = (() => { try { return statSync(log).size; } catch { return 0; } })(), rest = "";
  for (;;) {
    let size = 0;
    try { size = statSync(log).size; } catch { size = 0; }
    if (size < at) { at = 0; rest = ""; }
    if (size > at) {
      const fd = openSync(log, "r"), buf = Buffer.alloc(Math.min(size - at, 1 << 20));
      const n = readSync(fd, buf, 0, buf.length, at); closeSync(fd); at += n;
      const r = takeLines(rest, buf.subarray(0, n).toString("utf8")); rest = r.rest;
      for (const line of r.lines.filter(forwardable)) {
        const f = join(dir, "alert.txt"); writeFileSync(f, line + "\n", { mode: 0o600 });
        try { execFileSync(cmd[0], [...cmd.slice(1), f], { stdio: "ignore", timeout: 30_000 }); } catch { /* the next alert tries again */ }
        rmSync(f, { force: true });
      }
    }
    await new Promise((res) => setTimeout(res, 2000));
  }
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
