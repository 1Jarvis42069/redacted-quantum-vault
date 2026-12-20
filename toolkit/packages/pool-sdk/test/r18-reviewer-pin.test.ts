// Audit r18 reviewer M2 L2: shield (deposit), topup/withdraw/transfer (plan) and float-topup take --program and write a
// session, so they pin the cluster's pool program as prove, anon-deposit, prover-check and leaves do. A wrong id on
// devnet or mainnet-beta (from --cluster or POOL_CLUSTER) is refused before anything is built; localnet takes any id.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import { POOL_PROGRAM_ID } from "../src/index.ts";
import { HELP, runCli } from "../src/cli.ts";
import { handler, tools } from "../src/mcp.ts";

const WRONG = new PublicKey(new Uint8Array(32).fill(0x11)).toBase58();
const COMMANDS = ["shield", "topup", "withdraw", "transfer", "float-topup"] as const;
const deps = (out: string[], env: Record<string, string> = {}) => ({
  stdout: (l: string) => out.push(l), stderr: (l: string) => out.push(l), env,
  readFile: (): Uint8Array => { throw new Error("no read"); }, writeFile: () => { throw new Error("no write"); }, randomBytes: (n: number) => new Uint8Array(n),
});
const run = async (argv: string[], env?: Record<string, string>) => {
  const out: string[] = [];
  const code = await runCli(argv, deps(out, env));
  return { code, text: out.join("\n") };
};

for (const cluster of ["devnet", "mainnet-beta"] as const) {
  for (const cmd of COMMANDS) {
    test(`${cmd} on ${cluster}: another program is refused (BAD_PROGRAM), the pinned one gets past the pin`, async () => {
      const bad = await run([cmd, "--cluster", cluster, "--program", WRONG]);
      assert.equal(bad.code, 1); assert.match(bad.text, /BAD_PROGRAM/);
      const env = await run([cmd, "--program", WRONG], { POOL_CLUSTER: cluster });
      assert.equal(env.code, 1); assert.match(env.text, /BAD_PROGRAM/);
      const ok = await run([cmd, "--cluster", cluster, "--program", POOL_PROGRAM_ID[cluster]!]);
      assert.equal(ok.code, 1); assert.doesNotMatch(ok.text, /BAD_PROGRAM/); // stops later, at a missing flag
    });
  }
}

test("localnet and an unset cluster pin nothing (localnet's pin is null on purpose)", async () => {
  for (const cmd of COMMANDS) {
    assert.doesNotMatch((await run([cmd, "--cluster", "localnet", "--program", WRONG])).text, /BAD_PROGRAM/);
    assert.doesNotMatch((await run([cmd, "--program", WRONG])).text, /BAD_PROGRAM/);
  }
});

test("MCP: shield, topup and float-topup take cluster, and a wrong program is refused through the tool", async () => {
  for (const cmd of ["shield", "topup", "float-topup"] as const) {
    const t = tools().find((x) => x.name === `pool_${cmd.replace(/-/g, "_")}`)!;
    assert.ok((t.inputSchema as { properties: Record<string, unknown> }).properties.cluster, cmd);
    assert.match(HELP[cmd]!, /--program must be that cluster's pinned pool program/);
    const out: string[] = [];
    const h = handler((stdout) => ({ ...deps(out), stdout }));
    const r = await h({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: t.name, arguments: { program: WRONG, cluster: "mainnet-beta" } } }) as { result: { isError: boolean; content: { text: string }[] } };
    assert.equal(r.result.isError, true); assert.match(r.result.content[0]!.text, /BAD_PROGRAM/);
  }
});
