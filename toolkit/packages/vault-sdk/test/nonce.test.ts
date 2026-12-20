// Custom 18 (StaleNonce): two proposals at once on one vault named the same next index. The client reads the vault again
// and proposes at the next free one (BRIEF10 load test: 5 at once gave four 18s).
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey, SendTransactionError } from "@solana/web3.js";
import * as sdk from "../src/index.ts";
import { runCli, type CliDeps, type AgentSettings } from "../src/cli.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const agent = pk(0x74), config = sdk.configPda(new Uint8Array(32).fill(5)), vault = sdk.vaultPda(config);
const stale = () => new SendTransactionError({ action: "simulate", signature: "", transactionMessage: "Transaction simulation failed", logs: [`Program ${sdk.PROGRAM_ID.toBase58()} failed: custom program error: 0x12`] });

test("isStaleNonce: Custom 18 in the shapes the CLI and the site throw; not another code, not after something landed", () => {
  assert.equal(sdk.isStaleNonce(stale()), true);
  assert.equal(sdk.isStaleNonce(Object.assign(new Error("A newer proposal took this number"), { programCode: 18 })), true);
  assert.equal(sdk.isStaleNonce(new Error(`transaction x failed on-chain: {"InstructionError":[1,{"Custom":18}]}`)), true);
  assert.equal(sdk.isStaleNonce(new Error("Error: custom program error: Custom(18)")), true);
  assert.equal(sdk.isStaleNonce(new Error(`{"InstructionError":[1,{"Custom":180}]}`)), false);
  assert.equal(sdk.isStaleNonce(new Error("custom program error: 0x4b")), false);
  assert.equal(sdk.isStaleNonce(Object.assign(new Error(`{"Custom":18}`), { landed: ["S1"] })), false);
  assert.equal(sdk.isStaleNonce(null), false);
});

test("retryStaleNonce: tries again on 18 only, up to the limit", async () => {
  let n = 0;
  assert.equal(await sdk.retryStaleNonce(async (a) => { n++; if (a < 3) throw stale(); return a; }), 3);
  assert.equal(n, 3);
  n = 0;
  await assert.rejects(sdk.retryStaleNonce(async () => { n++; throw stale(); }, { tries: 2 }), SendTransactionError);
  assert.equal(n, 2);
  n = 0;
  await assert.rejects(sdk.retryStaleNonce(async () => { n++; throw new Error("other"); }), /other/);
  assert.equal(n, 1);
});

test("CLI send --yes: a stale nonce reads the vault again and proposes at the next number", async () => {
  const c = new Uint8Array(sdk.CONFIG5_SPACE), dv = new DataView(c.buffer);
  c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 1; c[sdk.C5.MEMBER_MASK] = 0b11; c[sdk.C5.MEMBER_COUNT] = 2; c[sdk.C5.HUMAN_FLOOR] = 1;
  c.set(vault.toBytes(), sdk.C5.VAULT);
  for (let s = 0; s < 2; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(new Uint8Array(32).fill(0x50 + s), sdk.C5.LEAVES + 32 * s); }
  c[sdk.C5.PROPOSER_COUNT] = 1; c.set(agent.toBytes(), sdk.C5.PROPOSERS); c[sdk.C5.PROPOSER_LIMIT] = 4;
  c[sdk.C5.ALLOWLIST_COUNT] = 1;
  dv.setBigUint64(sdk.C5.NEXT_EXEC, 1n, true);
  const write = () => { c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST); return { data: Buffer.from(c), owner: sdk.PROGRAM_ID, lamports: 1 }; };
  let acct = write();
  const out: string[] = [];
  let sends = 0;
  const settings: AgentSettings = { role: "propose", config: config.toBase58(), proposer: agent.toBase58(), cluster: "devnet" };
  const d: CliDeps = {
    conn: { getAccountInfo: async (k: PublicKey) => (k.equals(config) ? acct : null), getMinimumBalanceForRentExemption: async (n: number) => (128 + n) * 6960, getBalance: async () => 10_000_000_000 },
    settings, out: (l: string) => out.push(l), now: () => 1_000_000,
    key: async () => ({ publicKey: agent, sendV1: async () => { throw new Error("no v1 here"); }, send: async (txs: unknown[]) => {
      if (sends++ === 0) { dv.setBigUint64(sdk.C5.LAST_NONCE, 1n, true); acct = write(); throw stale(); } // someone else took #1
      return txs.map((_, i) => `sig${i}`);
    } }),
  };
  assert.equal(await runCli(["send", "--to", `${pk(9).toBase58()}:0.5`, "--yes"], d), 0, out.join("\n"));
  assert.equal(sends, 2);
  const text = out.join("\n");
  assert.match(text, /Proposal #1/);
  assert.match(text, /reading the vault again/);
  assert.match(text, /Proposal #2/);
});
