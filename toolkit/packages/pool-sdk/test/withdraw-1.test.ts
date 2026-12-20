import { mockSpendEnv } from "./spend-env.ts";
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, type Connection } from "@solana/web3.js";
import { SPEND_ENABLED, spendEnabled } from "../src/anon.ts";
import { runCli, type CliDeps } from "../src/cli.ts";
import { PoolError } from "../src/errors.ts";
import { handler } from "../src/mcp.ts";
import { CLUSTER_GENESIS, POOL_PROGRAM_ID } from "../src/prover.ts";
import { relaySend } from "../src/relay.ts";
import { sendSession, type PoolSigner } from "../src/send.ts";
import { sendV1Session, type V1Signer } from "../src/send-v1.ts";
import { rig } from "./r1-chain.ts";

const ONION = `http://${"a".repeat(56)}.onion/`;
const isCode = (code: string) => (e: unknown) => e instanceof PoolError && e.code === code;

function withGenesis(conn: Connection, getGenesisHash: () => Promise<string>): Connection {
  return Object.assign(Object.create(null), conn, { getGenesisHash }) as Connection;
}

test("withdraw-1: SPEND_ENABLED and spendEnabled are true on localnet/devnet and mainnet-beta (launched 2026-12-20)", () => {
  assert.equal(SPEND_ENABLED["mainnet-beta"], true);
  assert.equal(SPEND_ENABLED.localnet, true);
  assert.equal(SPEND_ENABLED.devnet, true);
  assert.equal(spendEnabled("mainnet-beta"), true);
  assert.equal(spendEnabled("localnet"), true);
  assert.equal(spendEnabled("devnet"), true);
  assert.equal(spendEnabled(""), false);
  assert.equal(spendEnabled("other"), false);
});

test("withdraw-1: sendSession, sendV1Session, and relaySend refuse on mainnet-beta with SPEND_OFF while its switch is off", async (t) => {
  // Spends are ON for mainnet-beta since launch (2026-12-20). This test keeps checking the fail-closed path: switch off here, restored after.
  const wasOn = SPEND_ENABLED["mainnet-beta"]; SPEND_ENABLED["mainnet-beta"] = false; t.after(() => { SPEND_ENABLED["mainnet-beta"] = wasOn; });
  const c = rig();
  const mainnetConn = withGenesis(c.connection, async () => CLUSTER_GENESIS["mainnet-beta"]);
  const brokenConn = withGenesis(c.connection, async () => { throw new Error("rpc down"); });

  let signedLegacy = 0;
  const legacySigner: PoolSigner = {
    publicKey: c.kp.publicKey,
    async signAllTransactions(txs) { signedLegacy += txs.length; return txs; },
  };
  let signedV1 = 0;
  const v1Signer: V1Signer = {
    publicKey: c.kp.publicKey,
    async signV1(us) { signedV1 += us.length; return us; },
  };
  let submitted = 0;
  const transport = {
    async submit() { submitted++; return { jobId: "should-not-run" }; },
    async poll() { throw new Error("must not poll"); },
  };

  // sendSession refuses on mainnet genesis and on genesis read failure
  await assert.rejects(
    sendSession({ connection: mainnetConn, session: c.session, shown: {} as never, review: { level: "low" }, signer: legacySigner, save: () => undefined }),
    isCode("SPEND_OFF"),
  );
  await assert.rejects(
    sendSession({ connection: brokenConn, session: c.session, shown: {} as never, review: { level: "low" }, signer: legacySigner, save: () => undefined }),
    isCode("SPEND_OFF"),
  );
  await assert.rejects(
    sendSession({ connection: c.connection, cluster: "mainnet-beta", session: c.session, shown: {} as never, review: { level: "low" }, signer: legacySigner, save: () => undefined }),
    isCode("SPEND_OFF"),
  );

  // sendV1Session refuses on mainnet genesis and on genesis read failure
  await assert.rejects(
    sendV1Session({ connection: mainnetConn, session: c.session, shown: {} as never, review: { level: "low" }, signer: v1Signer, save: () => undefined }),
    isCode("SPEND_OFF"),
  );
  await assert.rejects(
    sendV1Session({ connection: brokenConn, session: c.session, shown: {} as never, review: { level: "low" }, signer: v1Signer, save: () => undefined }),
    isCode("SPEND_OFF"),
  );
  await assert.rejects(
    sendV1Session({ connection: c.connection, cluster: "mainnet-beta", session: c.session, shown: {} as never, review: { level: "low" }, signer: v1Signer, save: () => undefined }),
    isCode("SPEND_OFF"),
  );

  // relaySend refuses on mainnet genesis and on genesis read failure
  const relayBase = {
    session: c.session,
    shown: {} as never,
    review: { level: "medium" as const },
    config: { onionUrl: ONION, relayer: c.kp.publicKey },
    transport,
    bundle: { publicBin: c.f.publicBin, setupInput: c.f.setupInput, queries: c.f.queries },
    save: () => undefined,
  };
  await assert.rejects(relaySend({ ...relayBase, review: { ...relayBase.review, spendEnv: mockSpendEnv(mainnetConn) }, connection: mainnetConn }), isCode("SPEND_OFF"));
  await assert.rejects(relaySend({ ...relayBase, review: { ...relayBase.review, spendEnv: mockSpendEnv(brokenConn) }, connection: brokenConn }), isCode("SPEND_OFF"));
  await assert.rejects(relaySend({ ...relayBase, review: { ...relayBase.review, spendEnv: c.spendEnv }, connection: c.connection, cluster: "mainnet-beta" }), isCode("SPEND_OFF"));

  assert.equal(signedLegacy, 0);
  assert.equal(signedV1, 0);
  assert.equal(submitted, 0);
  assert.equal(c.sends.length, 0);
});

test("withdraw-1: CLI and MCP anon commands report sendEnabled from --cluster or POOL_CLUSTER (mainnet switch off here)", async (t) => {
  // Spends are ON for mainnet-beta since launch (2026-12-20). This test keeps checking the fail-closed path: switch off here, restored after.
  const wasOn = SPEND_ENABLED["mainnet-beta"]; SPEND_ENABLED["mainnet-beta"] = false; t.after(() => { SPEND_ENABLED["mainnet-beta"] = wasOn; });
  const files = new Map<string, Uint8Array>();
  let outLine = "";
  const makeDeps = (env: Record<string, string | undefined>): CliDeps => ({
    stdout: (l) => { outLine = l; },
    stderr: () => undefined,
    env: { POOL_PASSPHRASE: "pw", ...env },
    readFile: (p) => { const f = files.get(p); if (!f) throw new Error(`ENOENT ${p}`); return f; },
    writeFile: (p, d) => { files.set(p, new Uint8Array(d)); },
    randomBytes: (n) => new Uint8Array(n).fill(7),
  });
  const prog = Keypair.generate().publicKey.toBase58();
  const payer = Keypair.generate().publicKey.toBase58();
  const baseArgs = [
    "anon-deposit", "--init", "--store", "/s", "--words-out", "/w", "--session-out", "/sess",
    "--program", prog, "--payer", payer, "--lamports", "100000000", "--argon-m", "32", "--argon-t", "1", "--argon-p", "1",
  ];

  // Unset cluster -> fail closed (false)
  assert.equal(await runCli(baseArgs, makeDeps({})), 0);
  assert.equal(JSON.parse(outLine).sendEnabled, false);

  // r18: a live cluster's pool program is pinned (POOL_PROGRAM_ID): another id is refused, the pinned one runs
  const withProg = (id: string) => baseArgs.map((x) => (x === prog ? id : x));
  assert.notEqual(await runCli([...baseArgs, "--cluster", "devnet"], makeDeps({})), 0);

  // --cluster devnet -> true
  assert.equal(await runCli([...withProg(POOL_PROGRAM_ID.devnet!), "--cluster", "devnet"], makeDeps({})), 0);
  assert.equal(JSON.parse(outLine).sendEnabled, true);

  // --cluster mainnet-beta -> false (even if env has devnet)
  assert.equal(await runCli([...withProg(POOL_PROGRAM_ID["mainnet-beta"]!), "--cluster", "mainnet-beta"], makeDeps({ POOL_CLUSTER: "devnet" })), 0);
  assert.equal(JSON.parse(outLine).sendEnabled, false);

  // env POOL_CLUSTER=localnet -> true
  assert.equal(await runCli(baseArgs, makeDeps({ POOL_CLUSTER: "localnet" })), 0);
  assert.equal(JSON.parse(outLine).sendEnabled, true);

  // MCP mirror accepts `cluster` on anon-deposit
  const h = handler((stdout) => ({ ...makeDeps({}), stdout }));
  const resLocal = await h({
    jsonrpc: "2.0", id: 1, method: "tools/call",
    params: {
      name: "pool_anon_deposit",
      arguments: {
        init: true, store: "/s2", "words-out": "/w2", "session-out": "/sess2",
        program: prog, payer, lamports: "100000000", cluster: "localnet",
        "argon-m": "32", "argon-t": "1", "argon-p": "1",
      },
    },
  });
  const textLocal = (resLocal as { result: { content: [{ text: string }] } }).result.content[0].text;
  assert.equal(JSON.parse(textLocal).sendEnabled, true);

  const resMainnet = await h({
    jsonrpc: "2.0", id: 2, method: "tools/call",
    params: {
      name: "pool_anon_deposit",
      arguments: {
        init: true, store: "/s3", "words-out": "/w3", "session-out": "/sess3",
        program: POOL_PROGRAM_ID["mainnet-beta"]!, payer, lamports: "100000000", cluster: "mainnet-beta",
        "argon-m": "32", "argon-t": "1", "argon-p": "1",
      },
    },
  });
  const textMainnet = (resMainnet as { result: { content: [{ text: string }] } }).result.content[0].text;
  assert.equal(JSON.parse(textMainnet).sendEnabled, false);
});
