#!/usr/bin/env node
// pq-vault MCP server (Track D-T3): the CLI (packages/vault-sdk/src/cli.ts) as MCP tools for desktop agents (reviewer
// Desktop, Cursor, Codex, ChatGPT). Local stdio only: newline-delimited JSON-RPC 2.0 on stdin/stdout, no network
// listener. One tool per CLI command (vault_<command>), generated from the CLI's OPTIONS, so a new command is a new
// tool with no change here; except the CLI's OPERATOR_ONLY commands (governance-init, signed once by the vault program's upgrade key). stdout carries protocol messages only; diagnostics go to stderr.
//
//   PQ_VAULT_AGENT_SETTINGS=/path/settings.json node packages/vault-mcp/src/server.ts
import { createInterface } from "node:readline";
import { HELP, OPERATOR_ONLY, OPTIONS, loadSettings, realDeps, runCli, type AgentSettings, type CliDeps } from "../../vault-sdk/src/cli.ts";

const VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const GUARDRAILS = "Guardrails: the agent's role (propose / propose-execute / execute) comes from its settings file, not from this call. " +
  "The vault program enforces approvals, scopes and budgets. approve and veto sign through the member's desktop key store, " +
  "which asks the member at the desktop for anything but a simple payment within budget, and may refuse. " +
  "An ordinary vault may hatch an external program authority with tag 7; the post-quorum wait is max(lock, guard, 24 h). The vault program authority and Upgrade remain governance-only: the governance vault is the one the on-chain governance pointer names (vault_governance shows it; vault_governance-handover hands it over one item per ordinary proposal, each waiting the vault's own lock: assets first, with send --to the new vault; then step pool-governance, pool-key, vault-key, then pointer last; without step it shows where each item is, the order, the receiving vault's policy and closed-mode readiness, any open proposal carrying more than one handover step, and any open handover or upgrade proposal queued in the receiving vault, to cancel first; only the new vault can undo a step; the key store refuses every handover step for an agent, so a person approves each at the desktop). Localnet tests use the explicit development-only SDK deployment environment; production rejects it. " +
  "Each approve or veto spends one of the seat's one-time keys: when few are left the store asks at the desktop for every signature, " +
  "it keeps the last key for the seat's own renewal, and it signs at most 20 times a day unattended. " +
  "A step the tool prints as 'cannot read' is not described: do not treat it as a payment. " +
  "Pool pause, resume and fee wallet steps read in words only with the pool program in the settings (\"pool\": { \"program\": ... }); a step marked ✗ is approved by no one, and the agent approves a governance or handover step only with a full seat, which the vault owner turns on in the desktop key store (otherwise the key store refuses each for an agent). " +
  "Wait timing: proposals with a 24 h lock, a 24 h guard, or a V1 tag-7 hatch wait after quorum (24 h wait + 24 h to approve = 48 h); members can veto during the wait. " +
  "An agent that can also run shell commands as the member's user can reach the member's own socket; the store then still asks the member at the desktop, " +
  "but a seat the agent must never reach needs the agent to run as another macOS user. " +
  "Pockets: when the person asks for a pocket, add it with vault_pocket-add (for a debit card pocket, new-key makes its own key in the Keychain), with the limits the person names; vault_pocket-refill then funds it by an ordinary proposal the members approve, tagged on chain with the pocket's kind (never its name). " +
  "send = false (the default) is a dry run: nothing is signed or sent. " +
  "If another proposal takes the next number first (Custom 18, StaleNonce), propose reads the vault again and uses the next free number.";

type Json = Record<string, unknown>;
type Tool = { name: string; description: string; inputSchema: Json };
/** CLI options an AI caller never gets (audit r8): --again overrides the duplicate-proposal check that stops MCP retries. */
const HUMAN_ONLY = new Set(["again", "ledger-only"]); // r29 N-4: counting card spending from local files alone is a person's call
/** CLI commands an AI caller never gets: governance-init only. owner 2026-12-20 ("Agents should be able to do what
 *  people want not limited by us"): pocket-add, pocket-set-limits, pocket-remove and the trading pocket proposals are
 *  tools (from 2026-12-11 to 12-20 they were command-line only). The person's own vault approvals are the limit. */
const MCP_COMMANDS = Object.keys(OPTIONS).filter((c) => !OPERATOR_ONLY.includes(c));

export function tools(): Tool[] {
  return MCP_COMMANDS.map((cmd) => [cmd, OPTIONS[cmd]!] as const).map(([cmd, opts]) => {
    const properties: Json = {};
    for (const o of opts.filter((x) => !HUMAN_ONLY.has(x))) properties[o === "yes" ? "send" : o] = o === "yes"
      ? { type: "boolean", description: "false (default) = dry run, nothing signed or sent; true = sign and send" }
      : { type: "string", description: `--${o}` };
    const help = cmd === "card-swap"
      ? HELP[cmd]!.replace("Add --yes to sign and send.", "Set send = true to sign and send.")
      : cmd === "card-pay"
        ? HELP[cmd]!.replace("A dry run is the default; --yes pays.", "A dry run is the default; send = true pays.")
        : HELP[cmd] ?? cmd;
    return { name: `vault_${cmd}`, description: `${help} ${GUARDRAILS}`, inputSchema: { type: "object", properties, additionalProperties: false } };
  });
}

/** Tool arguments → CLI argv. A string value never starts with "--", so a value cannot smuggle in another option. */
function argv(cmd: string, args: Json): string[] {
  const opts = OPTIONS[cmd]!, out = [cmd];
  for (const [k, v] of Object.entries(args)) {
    if (k === "send" && opts.includes("yes")) { if (typeof v !== "boolean") throw new Error("send must be true or false"); if (v) out.push("--yes"); continue; }
    if (k === "yes" || HUMAN_ONLY.has(k) || !opts.includes(k)) throw new Error(`unknown argument: ${k}`);
    if (typeof v !== "string" && typeof v !== "number") throw new Error(`${k} must be a string`);
    if (String(v).startsWith("--")) throw new Error(`${k}: a value may not start with --`);
    out.push(`--${k}`, String(v));
  }
  return out;
}

const reply = (id: unknown, result: unknown) => ({ jsonrpc: "2.0", id, result });
const fail = (id: unknown, code: number, message: string) => ({ jsonrpc: "2.0", id, error: { code, message } });

/** One JSON-RPC message in, its reply out (null for a notification). `deps(out)` builds the CLI's deps for one call. */
export function handler(deps: (out: (line: string) => void) => CliDeps) {
  return async (m: Json): Promise<Json | null> => {
    const id = m.id, method = m.method, params = (m.params ?? {}) as Json;
    if (id === undefined) return null; // notifications (notifications/initialized and the rest) need no reply
    if (m.jsonrpc !== "2.0" || typeof method !== "string") return fail(id, -32600, "invalid request");
    switch (method) {
      case "initialize": {
        const v = typeof params.protocolVersion === "string" && VERSIONS.includes(params.protocolVersion) ? params.protocolVersion : VERSIONS[0];
        return reply(id, { protocolVersion: v, capabilities: { tools: {} }, serverInfo: { name: "pq-vault", version: "0.0.0" } });
      }
      case "ping": return reply(id, {});
      case "tools/list": return reply(id, { tools: tools() });
      case "tools/call": {
        const name = String(params.name ?? ""), cmd = name.replace(/^vault_/, "");
        if (!name.startsWith("vault_") || !MCP_COMMANDS.includes(cmd)) return fail(id, -32602, `unknown tool: ${name}`);
        const lines: string[] = [];
        let code: number;
        try { code = await runCli(argv(cmd, (params.arguments ?? {}) as Json), { ...deps((l) => lines.push(l)), viaMcp: true }); }
        catch (e) { lines.push(`✗ ${e instanceof Error ? e.message : String(e)}`); code = 1; }
        return reply(id, { content: [{ type: "text", text: lines.join("\n") }], isError: code !== 0 });
      }
      default: return fail(id, -32601, `method not found: ${method}`);
    }
  };
}

if (import.meta.main) {
  console.log = console.error; // stdout is the protocol channel: nothing else may write there
  let settings: AgentSettings;
  try { settings = loadSettings(); } catch (e) { console.error(`✗ ${(e as Error).message}`); process.exit(1); }
  const handle = handler((out) => realDeps(settings, out));
  const send = (r: Json) => process.stdout.write(JSON.stringify(r) + "\n");
  const pending = new Set<Promise<void>>();
  const rl = createInterface({ input: process.stdin });
  rl.on("line", (line) => {
    if (!line.trim()) return;
    let m: Json;
    try { m = JSON.parse(line); } catch { send(fail(null, -32700, "parse error")); return; }
    const p: Promise<void> = handle(m).then((r) => { if (r) send(r); }, (e) => console.error(e)).finally(() => pending.delete(p));
    pending.add(p);
  });
  // exit only once stdout has drained: a pipe write is async, and exiting first cut tools/list off at 64 KB (V7 r3)
  rl.on("close", async () => { await Promise.all(pending); process.stdout.write("", () => process.exit(0)); });
  console.error("pq-vault MCP server on stdio");
}
