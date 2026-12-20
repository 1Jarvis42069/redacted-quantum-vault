// The CLI run as a program (not imported): every helper exists before a command runs. The main block used to sit above
// the pocket helpers (consts), so `pocket-list` as a program failed with "Cannot access 'pocketLine' before
// initialization" while the imported runCli in the other tests worked.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("cli.ts as a program: pocket-list runs (main block last in the file)", () => {
  const dir = mkdtempSync(join(tmpdir(), "cli-main-")), path = join(dir, "s.json");
  writeFileSync(path, JSON.stringify({ role: "propose", config: "11111111111111111111111111111111", proposer: "11111111111111111111111111111111", cluster: "devnet", rpc: "http://127.0.0.1:1",
    pockets: [{ address: "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi", kind: "relayer", label: "r", maxPerRefill: "1", per24h: "2", minRefill: "0" }] }));
  const out = execFileSync(process.execPath, [new URL("../src/cli.ts", import.meta.url).pathname, "pocket-list"], { env: { ...process.env, PQ_VAULT_AGENT_SETTINGS: path }, encoding: "utf8" });
  assert.match(out, /r \(relayer\) 4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi/);
});
