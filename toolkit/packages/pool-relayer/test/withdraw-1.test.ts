import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair } from "@solana/web3.js";
import { relayerAcceptsSpends } from "../src/config.ts";
import { Journal } from "../src/journal.ts";
import { createRelayer } from "../src/service.ts";
import { fixture, PROGRAM } from "./fixtures.ts";
import { mockChain, upload, publicOf } from "./chain-mock.ts";

const tempDirs: string[] = [];
const temp = () => {
  const dir = mkdtempSync(join(tmpdir(), "withdraw-1-"));
  tempDirs.push(dir);
  return new Journal(dir);
};
after(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
});

const is = (code: string) => (e: unknown) => (e as { code?: string })?.code === code;

test("withdraw-1: relayerAcceptsSpends gates mainnet-beta on RELAYER_ACCEPT_SPENDS === '1'", () => {
  assert.equal(relayerAcceptsSpends("localnet", {}), true);
  assert.equal(relayerAcceptsSpends("devnet", {}), true);
  assert.equal(relayerAcceptsSpends("mainnet-beta", {}), false);
  assert.equal(relayerAcceptsSpends("mainnet-beta", { RELAYER_ACCEPT_SPENDS: "0" }), false);
  assert.equal(relayerAcceptsSpends("mainnet-beta", { RELAYER_ACCEPT_SPENDS: "true" }), false);
  assert.equal(relayerAcceptsSpends("mainnet-beta", { RELAYER_ACCEPT_SPENDS: "yes" }), false);
  assert.equal(relayerAcceptsSpends("mainnet-beta", { RELAYER_ACCEPT_SPENDS: "1" }), true);
});

test("withdraw-1: relayer refuses a mainnet-beta job without RELAYER_ACCEPT_SPENDS=1 and accepts with it", async () => {
  const kp = Keypair.generate();
  const c = mockChain(kp);
  (c.connection as unknown as { simulateTransaction: () => Promise<unknown> }).simulateTransaction = async () => ({
    context: { slot: 1 }, value: { err: null, logs: [] },
  });
  const b = fixture();
  const u = upload(kp, b);

  // Without flag on mainnet-beta -> refused with SPEND_OFF, 0 sends
  const offRelayer = await createRelayer({
    connection: c.connection,
    keypair: kp,
    programId: PROGRAM,
    journal: temp(),
    verify: async () => ({ public: publicOf(b) }),
    cluster: "mainnet-beta",
    acceptSpends: relayerAcceptsSpends("mainnet-beta", {}),
    pollMs: 1,
  });
  try {
    await assert.rejects(offRelayer.submit(u.body), is("SPEND_OFF"));
    assert.equal(c.sends.length, 0);
  } finally {
    offRelayer.close();
  }

  // With RELAYER_ACCEPT_SPENDS=1 on mainnet-beta -> accepted
  const onRelayer = await createRelayer({
    connection: c.connection,
    keypair: kp,
    programId: PROGRAM,
    journal: temp(),
    verify: async () => ({ public: publicOf(b) }),
    cluster: "mainnet-beta",
    acceptSpends: relayerAcceptsSpends("mainnet-beta", { RELAYER_ACCEPT_SPENDS: "1" }),
    pollMs: 1,
  });
  try {
    const res = await onRelayer.submit(u.body);
    assert.equal(typeof res.jobId, "string");
    assert.equal(res.jobId.length, 32);
    await onRelayer.idle(res.jobId);
  } finally {
    onRelayer.close();
  }
});
