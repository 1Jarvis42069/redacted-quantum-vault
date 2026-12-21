#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { HELP, runCli, atomicWriteFile, type CliDeps } from "./cli.ts";
import { QUEUE_TEXT, REPROVE_TEXT, DESTINATION_BELOW_RENT_TEXT } from "./errors.ts";
import { WARNING_TEXT } from "./plan.ts";
import { NOTE_ACTION_FEE_TEXT, RELAYED_TRANSFER_LEFTOVER_TEXT } from "./fees.ts";
import { DEFAULT_LEVEL } from "./privacy.ts";
import { SECURITY_LABEL } from "./layout.ts";

const VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const GUARDRAILS = DESTINATION_BELOW_RENT_TEXT + " " + NOTE_ACTION_FEE_TEXT + " No transaction signing or broadcasting. Recovery with upload-file may resubmit an already saved proof bucket. With snapshot-file and rpc, spend plans check the live tree (Medium+ via Tor). " +
  `Withdraw: ${WARNING_TEXT.RECIPIENT_IS_PAYER} ` +
  `Shield and top-up: ${WARNING_TEXT.TOPUP_RECIPIENT_IS_PAYER} ` +
  `Private transfer: ${WARNING_TEXT.PRIVATE_TRANSFER_RECIPIENT_PUBLIC} ${RELAYED_TRANSFER_LEFTOVER_TEXT} ` +
  `Every note action (deposit, top-up, withdraw, private transfer) pays the note action fee once (at launch 0.0001 SOL; the pool's Config sets it and the program charges that value; shield, anon-deposit, anon-exit, topup, withdraw and transfer read it from --config-file, defaulting to 0.0001 SOL when omitted), to the pool's fee wallet when the governance vault set one (fee_destination), else to the pool Float; only op 48 float top-ups are free. ` +
  "V7 note trees: spends and deposits name the trees they use; pass pool-file and config-file (and note-tree, or a verified snapshot) so the plan names the active tree and the fee wallet (tree_status, fee_destination). An append at a tree's last slot waits for the next tree (Custom 194): open_next_tree, then retry. " +
  `Level defaults to ${DEFAULT_LEVEL}; low sends directly from the wallet (legacy full path ~1 min, or v1 capped with capped: true), or through the relay immediately with relay: true (0 later notes required, no crowd wait enforced); a withdraw or transfer at medium, high or ultra is planned for the relay (capped v1, relayer pays, one padded upload, no steps from this IP). ` +
  `Security: 192-bit proof math, 128-bit hash limit (SHA-256). ` +
  `Proofs: ${SECURITY_LABEL}. ` +
  "Anonymous start credits (credit_new, credit_check, credit_prove) are hash notes: the code file is the credit, never paste it into chat. " +
  "Anonymous setup: anon-deposit, anon-confirm, anon-status, anon-exit. The 24 words go to a file, never to this reply. " +
  "Withdraw order: pool_anon_exit (save change note first), pool_verify_backup, pool_leaves (verified snapshot), pool_prover_check, pool_prove (from the saved file only), pool_withdraw (with snapshot-file or history-file + notetree-file at Medium+ to anchor the proof root for recovery), then pool_anon_confirm after landing. " +
  "Safe recovery order: always run pool_spend_status first, then pool_spend_recover (action: undo, reprove, or spent-elsewhere; upload-file + session-out to resubmit a saved upload with no job id). pool_spend_status also saves the recovery root anchor into session-file while the root is still in the finalized ring. At Medium+, recovery chain reads also go through the relayer over Tor (no direct fallback); if the relayer is unreachable, wait for it to return or pass level low intentionally (reveals IP). " +
  "Local anon-abandon retains both encrypted seeds and keeps the input locked unless a matching pre-SENDING record (written by pool_anon_exit with record-out) proves nothing was sent; otherwise use spend-recover. A refusal on the first upload POST with no job id does not unlock Undo immediately: retry with upload-file or wait for 256 newer deposits to move the tree past the proof root. " +
  "anon-exit has no relay fee to set: the note holds the program's largest K (repaid to whoever pays the session; any unused part goes to the recipient) plus the pool's note action fee (0.0001 SOL at launch). " +
  "If another session pays the note while a spend is in setup, finish setup and attach (op 39), then use reclaim (op 45 with the session's own nullifier hash): if someone else pays your note first, your stake comes back. " +
  `A relay config may list several relayer keys (comma-separated): one is picked. At birth, Custom 146 is "${QUEUE_TEXT}" (send again in a few seconds) and Custom 164 is "${REPROVE_TEXT}" (prove against the newest root, then plan again). ` +
  "Sponsored deposits (a relayer paying op 53's rent) are an SDK/operator-only path (buildDeposit({ sponsor })); CLI/MCP shield and anon-deposit plan self-paid deposits only. If following an SDK-sponsored deposit, let the relayer submit the append (op 55): do not submit it yourself, since the program cannot see who paid a transaction's fee, repays the relayer for every signature (up to 5,000 lamports each) whoever paid, and you would pay twice. For a deposit you fund yourself (shield, anon-deposit), review and submit both steps (op 53, then op 55) from your wallet. Existing-note top-up (pool_topup), F1 fee-only private transfer (pool_transfer) and permissionless float top-up (pool_float_topup, op 48) are CLI/MCP-only with no site wizard. " +
  "Env (server side): POOL_RPC (rpc: true reads it), POOL_RELAY_ONION (relayer onion URL), POOL_TOR_SOCKS (Tor SOCKS host:port, default 127.0.0.1:9050). " +
  "Proving stays on the device. A spend proves against a Merkle path for a root in the note tree ring. A first shield is a deposit and does not use that proof. SOL only. No extra protocol fee beyond that note action fee (0.0001 SOL per note action at launch).";

/**
 * An agent may not skip the payer-recipient refusal with a plain boolean. It must send this separately named
 * field carrying the exact sentence, and the result repeats the warning.
 */
export const ACK_KEY = "acknowledge-payout-links-to-paying-wallet";
export const ACK_TEXT = "I understand this withdraw pays the wallet that funded the note and links the two.";

const OPTIONS: Record<string, string[]> = {
  "spend-status": ["record-file", "session-file", "rpc", "level", "wait"],
  "spend-recover": ["record-file", "session-file", "rpc", "level", "action", "out", "store", "store-out", "passphrase-file", "upload-file", "session-out", "argon-m", "argon-t", "argon-p", "wait"],
  "verify-backup": ["backup", "store", "passphrase-file"],
  shield: ["program", "payer", "lamports", "pre", "commitment", "session-out", "cluster", "pool-file", "config-file"],
  topup: ["program", "payer", "lamports", "public-bin", "setup-input", "queries-dir", "session-out", "note-nullifier", "cluster", "pool-file", "config-file", "note-tree"],
  withdraw: ["program", "payer", "recipient", "lamports", "public-bin", "setup-input", "queries-dir", "session-out", ACK_KEY, "note-nullifier", "level", "relayer", "relay", "upload-out", "capped", "snapshot-file", "history-file", "notetree-file", "cluster", "rpc", "record-rent", "pool-file", "config-file", "note-tree"],
  transfer: ["program", "payer", "recipient", "public-bin", "setup-input", "queries-dir", "session-out", "note-nullifier", "level", "relayer", "relay", "upload-out", "capped", "snapshot-file", "history-file", "notetree-file", "cluster", "rpc", "record-rent", "pool-file", "config-file", "note-tree"],
  "float-topup": ["program", "payer", "lamports", "session-out", "cluster"],
  balance: ["file", "passphrase-file", "program", "rpc", "cluster"],
  status: ["pool-file", "birth", "level", "samples"],
  backup: ["store", "out", "init", "passphrase-file", "argon-m", "argon-t", "argon-p"],
  restore: ["words-file", "backup", "out", "passphrase-file", "argon-m", "argon-t", "argon-p"],
  "credit-new": ["out"],
  "credit-check": ["code-file", "leaves-file"],
  "credit-prove": ["code-file", "leaves-file", "recipient", "wasm", "out"],
  "anon-deposit": ["store", "init", "words-out", "passphrase-file", "program", "payer", "lamports", "level", "session-out", "cluster", "argon-m", "argon-t", "argon-p", "pool-file", "config-file"],
  "anon-confirm": ["store", "passphrase-file", "note", "change", "next-index", "note-tree", "cluster", "argon-m", "argon-t", "argon-p"],
  "anon-status": ["store", "passphrase-file", "note", "level", "notetree-file", "pool-file", "samples", "cluster"],
  "anon-exit": ["store", "passphrase-file", "note", "recipient", "recipient-account-file", "relayer", "lamports", "program", "intent-out", "record-out", "level", "relay", "cluster", "config-file", "argon-m", "argon-t", "argon-p", "rpc", "record-rent", "empty-rent"],
  "anon-abandon": ["record-file", "record-out", "store", "passphrase-file", "note", "change", "cluster", "argon-m", "argon-t", "argon-p"],
  "anon-credit": ["store", "passphrase-file", "note", "issuer", "relayer", "lamports", "memo", "program", "intent-out", "cluster", "rpc", "record-rent", "empty-rent"],
  reclaim: ["session-file", "out"],
  "pause-status": ["config-file"],
  "pause-ix": ["action", "program", "signer", "out", "cluster"],
  "tree-status": ["pool-file", "notetree-file", "config-file"],
  "open-next-tree": ["program", "payer", "pool-file", "notetree-file", "out", "cluster"],
  "refund-ix": ["program", "payer", "commitment", "relayer", "pool-file", "notetree-file", "out", "cluster"],
  "fee-destination": ["config-file"],
  "fee-destination-ix": ["program", "signer", "destination", "out", "cluster"],
  "float-target-ix": ["program", "signer", "action", "out", "cluster", "lamports"],
  "value-cap-ix": ["program", "signer", "action", "out", "cluster", "lamports"],
  "suite-ix": ["program", "signer", "action", "out", "cluster", "suite"],
  "contribution-ix": ["program", "signer", "action", "out", "cluster", "lamports"],
  "deadline-ix": ["program", "signer", "action", "out", "cluster", "slots"],
  "float-withdraw-ix": ["program", "signer", "action", "out", "cluster", "lamports", "recipient"],
  "fees-withdraw-ix": ["program", "signer", "action", "out", "cluster", "destination"],
  "float-migrate-ix": ["program", "signer", "action", "out", "cluster", "destination"],
  "gov-pending": ["config-file", "float-file", "at"],
  leaves: ["program", "history-file", "notetree-file", "out", "snapshot-file", "rpc", "cluster", "note-tree"],
  "prover-check": ["wasm", "program", "cluster", "sha256"],
  pieces: ["lamports", "pieces", "record-rent", "contrib"],
  prove: ["store", "passphrase-file", "note", "change", "recipient", "lamports", "snapshot-file", "notetree-file", "wasm", "program", "cluster", "out"],
};

type Json = Record<string, unknown>;
type Tool = { name: string; description: string; inputSchema: Json };

export function tools(): Tool[] {
  return Object.entries(OPTIONS).map(([cmd, opts]) => {
    const properties: Json = {};
    for (const o of opts) properties[o] = o === "init" || o === "capped" || o === "relay"
      ? { type: "boolean", description: o === "relay" ? "--relay: send through the relayer even at Low privacy (0 later notes required, no crowd wait enforced)" : `--${o}` }
      : o === "wait"
        ? { type: "boolean", description: "Default true: wait through the relayer's privacy start delay and read again at its hint. false returns at once (--no-wait)." }
      : o === "rpc"
        ? { type: ["string", "boolean"], description: "--rpc: the RPC URL, or true to use POOL_RPC from this server's environment (keeps an API key out of the chat)" }
      : o === ACK_KEY
        ? { type: "string", description: `Only to pay the wallet that funded the note. Must equal exactly: "${ACK_TEXT}" ${WARNING_TEXT.RECIPIENT_IS_PAYER}` }
        : { type: "string", description: `--${o}` };
    return { name: `pool_${cmd.replace(/-/g, "_")}`, description: `${HELP[cmd]} ${GUARDRAILS}`, inputSchema: { type: "object", properties, additionalProperties: false } };
  });
}

export function argvOf(cmd: string, args: Json): string[] {
  if ("send" in args || "yes" in args || ("rpc" in args && cmd !== "leaves" && !["balance", "spend-status", "spend-recover", "anon-exit", "anon-credit"].includes(cmd) && !(["withdraw", "transfer"].includes(cmd) && "snapshot-file" in args))) throw new Error("this server does not send or open a connection");
  if ("allow-payer-recipient" in args) throw new Error(`allow-payer-recipient is not accepted here; send ${ACK_KEY} with the exact sentence`);
  const opts = OPTIONS[cmd];
  if (!opts) throw new Error(`unknown command: ${cmd}`);
  const out = [cmd];
  for (const [key, value] of Object.entries(args)) {
    if (!opts.includes(key)) throw new Error(`unknown argument: ${key}`);
    if (key === ACK_KEY) {
      if (value !== ACK_TEXT) throw new Error(`${ACK_KEY} must equal exactly: "${ACK_TEXT}"`);
      out.push("--allow-payer-recipient");
      continue;
    }
    if (key === "rpc" && value === true) { out.push("--rpc"); continue; }
    if (key === "wait") { // default true: wait through the relayer's privacy start delay
      if (value !== true && value !== false) throw new Error("wait must be a boolean");
      if (value === false) out.push("--no-wait");
      continue;
    }
    if (key === "init" || key === "capped" || key === "relay") {
      if (value !== true && value !== false) throw new Error(`${key} must be a boolean`);
      if (value === true) out.push(`--${key}`);
      continue;
    }
    if (typeof value !== "string" && typeof value !== "number") throw new Error(`${key} must be a string`);
    if (String(value).startsWith("--")) throw new Error(`${key}: a value may not start with --`);
    out.push(`--${key}`, String(value));
  }
  return out;
}

const reply = (id: unknown, result: unknown) => ({ jsonrpc: "2.0", id, result });
const fail = (id: unknown, code: number, message: string) => ({ jsonrpc: "2.0", id, error: { code, message } });

export function handler(deps: (out: (line: string) => void) => CliDeps) {
  return async (message: Json): Promise<Json | null> => {
    const id = message.id;
    const method = message.method;
    const params = (message.params ?? {}) as Json;
    if (id === undefined) return null;
    if (message.jsonrpc !== "2.0" || typeof method !== "string") return fail(id, -32600, "invalid request");
    switch (method) {
      case "initialize": {
        const requested = typeof params.protocolVersion === "string" && VERSIONS.includes(params.protocolVersion) ? params.protocolVersion : VERSIONS[0];
        return reply(id, { protocolVersion: requested, capabilities: { tools: {} }, serverInfo: { name: "pool", version: "0.0.0" } });
      }
      case "ping": return reply(id, {});
      case "tools/list": return reply(id, { tools: tools() });
      case "tools/call": {
        const name = String(params.name ?? "");
        const cmd = Object.keys(OPTIONS).find((c) => `pool_${c.replace(/-/g, "_")}` === name);
        if (!cmd) return fail(id, -32602, `unknown tool: ${name}`);
        const lines: string[] = [];
        let code: number;
        try { code = await runCli(argvOf(cmd, (params.arguments ?? {}) as Json), { ...deps((line) => lines.push(line)), surface: "mcp" }); }
        catch (e) { lines.push(JSON.stringify({ ok: false, sent: false, error: { code: "MCP", message: e instanceof Error ? e.message : "tool failed" } })); code = 1; }
        const acked = ACK_KEY in ((params.arguments ?? {}) as Json);
        if (acked && code === 0) lines.push(JSON.stringify({ warning: { code: "RECIPIENT_IS_PAYER_ACKNOWLEDGED", message: WARNING_TEXT.RECIPIENT_IS_PAYER } }));
        return reply(id, { content: [{ type: "text", text: lines.join("\n") }], isError: code !== 0 });
      }
      default: return fail(id, -32601, `method not found: ${method}`);
    }
  };
}

if (import.meta.main) {
  console.log = console.error;
  const handle = handler((stdout) => ({
    stdout,
    stderr: (line) => console.error(line),
    env: process.env,
    readFile: (path) => new Uint8Array(readFileSync(path)),
    writeFile: atomicWriteFile,
    randomBytes: (n) => { const b = new Uint8Array(n); crypto.getRandomValues(b); return b; },
  }));
  const send = (row: Json) => process.stdout.write(JSON.stringify(row) + "\n");
  const pending = new Set<Promise<void>>();
  const rl = createInterface({ input: process.stdin });
  rl.on("line", (line) => {
    if (!line.trim()) return;
    let message: Json;
    try { message = JSON.parse(line) as Json; } catch { send(fail(null, -32700, "parse error")); return; }
    const job: Promise<void> = handle(message).then((row) => { if (row) send(row); }, (e) => console.error(e)).finally(() => pending.delete(job));
    pending.add(job);
  });
  rl.on("close", async () => { await Promise.all(pending); process.exit(0); });
  console.error("pool MCP server on stdio");
}
