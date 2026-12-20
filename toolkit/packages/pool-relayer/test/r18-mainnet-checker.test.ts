// r18: on mainnet-beta the relayer runs only the pinned mainnet checker (PIN.json clusters["mainnet-beta"]), whatever
// RELAYER_VERIFY_SHA256 says, and refuses before the binary is run at all.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PoolError } from "@redacted-usd/pool-sdk";
import { MAINNET_CHECKER_SHA256, nativeVerifier } from "../src/verify.ts";
import { GENESIS_MAINNET } from "../src/config.ts";

import { BIN } from "./fixtures.ts"; // honours POOL_TEST_CHECKER_BIN
const pin = JSON.parse(readFileSync(new URL("../native/PIN.json", import.meta.url), "utf8"));
const sha = (p: string) => createHash("sha256").update(readFileSync(p)).digest("hex");
const is = (code: string, re?: RegExp) => (e: unknown) => e instanceof PoolError && e.code === code && (!re || re.test(e.message));

test("r18: PIN.json keeps the localnet entry and pins the mainnet-beta checker that verify.ts enforces", () => {
  assert.match(pin.checkerSha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(pin.features, ["t128", "t128s10", "cluster-localnet"]);
  const m = pin.clusters["mainnet-beta"];
  assert.equal(m.checkerSha256, MAINNET_CHECKER_SHA256);
  assert.deepEqual(m.features, ["t128", "t128s10", "cluster-mainnet-beta"]);
  assert.equal(m.programId, "2v5Bpm3wuVuFfUSvxPykxEY2mWLbVmMwryaVy6JkRLYg");
  assert.notEqual(m.checkerSha256, pin.checkerSha256);
});

test("r18: a checker that claims mainnet but is not the pinned build is refused before it runs", () => {
  const d = mkdtempSync(join(tmpdir(), "r18-chk-"));
  const ran = join(d, "ran");
  const p = join(d, "chk");
  writeFileSync(p, `#!/bin/sh\ntouch '${ran}'\necho '{"cluster":"mainnet-beta","genesis":"${GENESIS_MAINNET}"}'\n`);
  chmodSync(p, 0o755);
  // The operator's own sha matches the file, the domain answer would be right: still refused on mainnet-beta.
  assert.throws(() => nativeVerifier({ bin: p, sha256: sha(p), cluster: "mainnet-beta" }), is("RELAY_VERIFIER_PIN", /pinned mainnet build/));
  assert.equal(existsSync(ran), false, "the unpinned binary was executed");
  // The real localnet checker on mainnet-beta: refused by the pin too.
  assert.throws(() => nativeVerifier({ bin: BIN, sha256: sha(BIN), cluster: "mainnet-beta" }), is("RELAY_VERIFIER_PIN", /pinned mainnet build/));
  // Off mainnet the same stub reaches the domain check (localnet/devnet are pinned by RELAYER_VERIFY_SHA256 only).
  assert.throws(() => nativeVerifier({ bin: p, sha256: sha(p), cluster: "devnet" }), is("RELAY_VERIFIER_DOMAIN"));
});

// Needs the mainnet checker (scripts/build-checker.sh mainnet-beta, copied elsewhere): POOL_MAINNET_CHECKER=<path>.
const MAIN = process.env.POOL_MAINNET_CHECKER;
test("r18: the pinned mainnet checker is accepted on mainnet-beta only", { skip: !MAIN && "POOL_MAINNET_CHECKER not set" }, () => {
  const s = sha(MAIN!);
  assert.equal(s, MAINNET_CHECKER_SHA256);
  assert.doesNotThrow(() => nativeVerifier({ bin: MAIN!, sha256: s, cluster: "mainnet-beta" }));
  assert.throws(() => nativeVerifier({ bin: MAIN!, sha256: s, cluster: "localnet" }), is("RELAY_VERIFIER_DOMAIN"));
  assert.throws(() => nativeVerifier({ bin: MAIN!, sha256: s, cluster: "devnet" }), is("RELAY_VERIFIER_DOMAIN"));
  // RELAYER_VERIFY_SHA256 must still name the file.
  assert.throws(() => nativeVerifier({ bin: MAIN!, sha256: "0".repeat(64), cluster: "mainnet-beta" }), is("RELAY_VERIFIER_PIN"));
});
