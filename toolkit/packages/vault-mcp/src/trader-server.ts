#!/usr/bin/env node
// pq-trader MCP server (v7-trader-mcp, owner 12-12: "we want agents to be able to trade as well"): the trading key's CLI
// (packages/vault-sdk/src/trader-cli.ts) as MCP tools, the way server.ts serves the pq-vault CLI. Local stdio only:
// newline-delimited JSON-RPC 2.0, no network listener. One tool per trader command (trader_<command>), generated from
// TRADER_OPTIONS. It holds only the pocket's hot trading key, named by the operator's settings file (Keychain account or
// a key file, mode 0600); no tool takes a key and no output shows one. The trader CLI has no owner step at all, so
// nothing here can set limits, venues, feeds or the key, fund the pocket, or move value out of it.
//
//   PQ_TRADER_SETTINGS=/path/trader.json node packages/vault-mcp/src/trader-server.ts
import { createInterface } from "node:readline";
import { TRADER_HELP, TRADER_OPTIONS, loadTraderSettings, realTraderDeps, runTraderCli, type TraderDeps, type TraderSettings } from "../../vault-sdk/src/trader-cli.ts";

const VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];
export const TRADER_GUARDRAILS = "Guardrails: this server signs only with the trading pocket's hot trading key, the one the pocket's owner set, named by the operator's settings file; " +
  "it never holds a vault member key, no tool takes a key, and no output shows one. " +
  "The pocket program enforces the owner's limits on chain: only the venues and tokens on the pocket's list, the price check against the oracle (loss per trade), the daily value-traded and daily loss limits, and no trade may move value out of the pocket. " +
  "Every trade is simulated first, a dry run too: one the program would refuse is refused here with the reason and never sent. " +
  "Plan with trader_status (limits and what is left of the rolling 24 h budget) and trader_quote (simulated, never signed). send = false (the default) is a dry run. " +
  "Owner-only, never tools here: limits, venues, price feeds, the trading key and deposits (the operator's pq-vault CLI, trade-pocket-*), and moving value out: withdraw, sweep to the owner vault and close are vault proposals " +
  "(pq-vault MCP vault_trade-pocket-withdraw, vault_trade-pocket-sweep, vault_trade-pocket-close) that the trading key cannot sign (the program refuses it: NotOwner). " +
  "trader_revoke-self is the kill switch: the key switches itself off at once and only the owner's vote sets a key again. " +
  "allow-jupiter-api = true lets Jupiter's public API see the pocket's signing address and this machine's IP; leave it false and pass a route-file to keep both from Jupiter.";

type Json = Record<string, unknown>;
type Tool = { name: string; description: string; inputSchema: Json };
/** Options that are flags (no value) in the CLI: boolean arguments here. */
const FLAGS = new Set(["allow-jupiter-api"]);

export function tools(): Tool[] {
  return Object.entries(TRADER_OPTIONS).map(([cmd, opts]) => {
    const properties: Json = {};
    for (const o of opts) properties[o === "yes" ? "send" : o] = o === "yes"
      ? { type: "boolean", description: "false (default) = dry run, simulated, nothing signed or sent; true = sign with the trading key and send" }
      : FLAGS.has(o) ? { type: "boolean", description: `--${o}` } : { type: "string", description: `--${o}` };
    return { name: `trader_${cmd}`, description: `${TRADER_HELP[cmd] ?? cmd} ${TRADER_GUARDRAILS}`, inputSchema: { type: "object", properties, additionalProperties: false } };
  });
}

/** Tool arguments → CLI argv. Only the command's own options; a string value never starts with "--". */
function argv(cmd: string, args: Json): string[] {
  const opts = TRADER_OPTIONS[cmd]!, out = [cmd];
  for (const [k, v] of Object.entries(args)) {
    if (k === "send" && opts.includes("yes")) { if (typeof v !== "boolean") throw new Error("send must be true or false"); if (v) out.push("--yes"); continue; }
    if (k === "yes" || !opts.includes(k)) throw new Error(`unknown argument: ${k}`);
    if (FLAGS.has(k)) { if (typeof v !== "boolean") throw new Error(`${k} must be true or false`); if (v) out.push(`--${k}`); continue; }
    if (typeof v !== "string" && typeof v !== "number") throw new Error(`${k} must be a string`);
    if (String(v).startsWith("--")) throw new Error(`${k}: a value may not start with --`);
    out.push(`--${k}`, String(v));
  }
  return out;
}

const reply = (id: unknown, result: unknown) => ({ jsonrpc: "2.0", id, result });
const fail = (id: unknown, code: number, message: string) => ({ jsonrpc: "2.0", id, error: { code, message } });

/** One JSON-RPC message in, its reply out (null for a notification). `deps(out)` builds the trader CLI's deps for one call. */
export function handler(deps: (out: (line: string) => void) => TraderDeps) {
  return async (m: Json): Promise<Json | null> => {
    const id = m.id, method = m.method, params = (m.params ?? {}) as Json;
    if (id === undefined) return null;
    if (m.jsonrpc !== "2.0" || typeof method !== "string") return fail(id, -32600, "invalid request");
    switch (method) {
      case "initialize": {
        const v = typeof params.protocolVersion === "string" && VERSIONS.includes(params.protocolVersion) ? params.protocolVersion : VERSIONS[0];
        return reply(id, { protocolVersion: v, capabilities: { tools: {} }, serverInfo: { name: "pq-trader", version: "0.0.0" } });
      }
      case "ping": return reply(id, {});
      case "tools/list": return reply(id, { tools: tools() });
      case "tools/call": {
        const name = String(params.name ?? ""), cmd = name.replace(/^trader_/, "");
        if (!name.startsWith("trader_") || !(cmd in TRADER_OPTIONS)) return fail(id, -32602, `unknown tool: ${name}`);
        const lines: string[] = [];
        let code: number;
        try { code = await runTraderCli(argv(cmd, (params.arguments ?? {}) as Json), deps((l) => lines.push(l))); }
        catch (e) { lines.push(`✗ ${e instanceof Error ? e.message : String(e)}`); code = 1; }
        return reply(id, { content: [{ type: "text", text: lines.join("\n") }], isError: code !== 0 });
      }
      default: return fail(id, -32601, `method not found: ${method}`);
    }
  };
}

if (import.meta.main) {
  console.log = console.error; // stdout is the protocol channel
  let settings: TraderSettings;
  try { settings = loadTraderSettings(); } catch (e) { console.error(`✗ ${(e as Error).message}`); process.exit(1); }
  const handle = handler((out) => realTraderDeps(settings, out));
  const send = (r: Json) => process.stdout.write(JSON.stringify(r) + "\n");
  const pending = new Set<Promise<void>>();
  const rl = createInterface({ input: process.stdin });
  rl.on("line", (line) => {
    if (!line.trim()) return;
    let m: Json;
    try { m = JSON.parse(line); } catch { send(fail(null, -32700, "parse error")); return; }
    // a failure is logged by its message only, never an object that could carry more
    const p: Promise<void> = handle(m).then((r) => { if (r) send(r); }, (e) => console.error(`✗ ${e instanceof Error ? e.message : String(e)}`)).finally(() => pending.delete(p));
    pending.add(p);
  });
  rl.on("close", async () => { await Promise.all(pending); process.exit(0); });
  console.error("pq-trader MCP server on stdio");
}
