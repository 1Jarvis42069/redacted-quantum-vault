// build-checker.sh refuses a tree with uncommitted or untracked files under native/ or scripts/ (freeze-r3 review):
// the refusal comes before check-pin and before any build, so this test builds nothing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL("..", import.meta.url));
const run = () => spawnSync("bash", ["scripts/build-checker.sh", "localnet"], { cwd: here, encoding: "utf8", env: { ...process.env, RUSTFLAGS: "" } });

test("an untracked file in native/src makes build-checker.sh refuse", () => {
  const f = fileURLToPath(new URL("../native/src/zz-untracked-build-checker-test.rs", import.meta.url));
  writeFileSync(f, "// untracked\n");
  try {
    const r = run();
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /uncommitted changes under pool-relayer\/native or scripts/);
  } finally {
    rmSync(f, { force: true });
  }
});

test("M1: build-checker.sh refuses while a process runs the checker at its install path", async () => {
  const { spawn } = await import("node:child_process");
  const out = fileURLToPath(new URL("../native/target/release/pool-relay-verify", import.meta.url));
  const child = spawn(out, [], { stdio: ["pipe", "ignore", "ignore"] });  // waits on stdin
  try {
    await new Promise((r) => setTimeout(r, 300));
    const r = run();
    assert.equal(r.status, 3, r.stderr);
    assert.match(r.stderr, /is running \(lsof\); stop that process first, nothing was built/);
  } finally {
    child.kill("SIGKILL");
  }
});
