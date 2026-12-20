// Audit r21 C9 (reviewer F4): keyd's first high-water write on a fresh chain is `-w -1`. Run against the real `security`
// with a THROWAWAY keychain file (never the login keychain): opt in with KEYD_THROWAWAY_KEYCHAIN=<an empty directory>.
// Without it this test is skipped, so `npm test` never touches a keychain.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { keychainHighWater } from "../src/daemon.ts";

const dir = process.env.KEYD_THROWAWAY_KEYCHAIN;
test("audit r21 C9: the high-water mark's first value -1 is written and read back by the real security tool (throwaway keychain)", { skip: !dir || process.platform !== "darwin" ? "set KEYD_THROWAWAY_KEYCHAIN to an empty directory (macOS)" : false }, async () => {
  assert.ok(existsSync(dir!) && readdirSync(dir!).length === 0, "KEYD_THROWAWAY_KEYCHAIN must be an empty directory");
  const kc = join(dir!, "keyd-hw-throwaway.keychain-db");
  const list = () => execFileSync("security", ["list-keychains", "-d", "user"], { encoding: "utf8" });
  const before = list();
  execFileSync("security", ["create-keychain", "-p", "throwaway", kc]);
  try {
    assert.equal(list(), before, "the throwaway keychain is not on the search list");
    // the daemon's own argv, with the throwaway keychain as the explicit keychain argument (security's last operand)
    const sec = ((cmd: string, args: string[], opts: object) => {
      assert.equal(cmd, "security");
      assert.ok(args[0] === "find-generic-password" || args[0] === "add-generic-password");
      return execFileSync(cmd, [...args, kc], opts);
    }) as unknown as typeof execFileSync;
    const hw = keychainHighWater(`r21c9-${process.pid}`, sec);
    assert.equal(await hw.read(), null, "not there: 44");
    hw.write(-1);
    assert.equal(await hw.read(), -1);
    hw.write(0); assert.equal(await hw.read(), 0);
    hw.write(127); assert.equal(await hw.read(), 127);
  } finally {
    execFileSync("security", ["delete-keychain", kc]);
    assert.equal(list(), before);
  }
});
