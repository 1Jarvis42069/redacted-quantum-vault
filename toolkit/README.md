# Toolkit: SDK, CLI, MCP server, key store, pool SDK and relayer

Everything here runs on your own machine. There is no hosted service: you pick the Solana RPC, your keys stay
in your own key store, and nothing is sent to us.

| Package | What it does |
|---|---|
| `packages/vault-sdk` | The vault SDK and the `pq-vault` command line: status, send, swap, approve, execute, hot pockets, trading pocket, governance. |
| `packages/vault-mcp` | The same commands as a local MCP server (stdio only, no network listener) for Claude Desktop, ChatGPT, Cursor or any MCP client. Also `pq-trader`, the trading key's server. |
| `packages/vault-keyd` | The desktop key store for a seat shared by your own app and your agent: it signs, and never hands out key material. |
| `packages/pool-sdk` | The privacy pool SDK and CLI: make SOL private in fixed pieces, make it public to any address, note files. |
| `packages/pool-relayer` | The pool relayer, for anyone who wants to run their own. |
| `packages/aggregator` | Read-only price and route helpers used by the SDK. |
| `docs/AGENT-GUIDE.md` | How an agent drives the vault, step by step. |

## Requirements

Node 26 (runs the TypeScript directly through type stripping) and pnpm 11.4.0.

```sh
cd toolkit
npx pnpm@11.4.0 install --frozen-lockfile
cd packages/vault-sdk && node --test test/*.test.ts   # each package tests the same way, offline
```

`vault-sdk`, `vault-mcp` and `vault-keyd` test on their own. The `pool-sdk` and `pool-relayer` integration tests also
read the pool program's source and proof fixtures, and the relayer's native checker:

1. Put the pool code where the tests look for it: at this repository's root, `ln -s /path/to/redacted-quantum-pool/pool pool`.
2. Generate the proof fixtures in that checkout (`pool/pool/prover`, binary `gen-conc-bundles`; they land in `pool/out/conc-e2e/`).
3. Build the native checker: `cargo build --release --manifest-path packages/pool-relayer/native/Cargo.toml`.

Without them those tests stop with "no such file" and the unit tests still run. One relayer test (L7) checks the operator's own runbook, which is not part of this repository, and always
fails here.

## Connect an agent (MCP)

Add the server to your MCP client's config (Claude Desktop `claude_desktop_config.json`, Cursor `.cursor/mcp.json`,
or the equivalent in your client):

```json
{
  "mcpServers": {
    "pq-vault": {
      "command": "node",
      "args": ["/path/to/redacted-quantum-vault/toolkit/packages/vault-mcp/src/server.ts"],
      "env": { "PQ_VAULT_AGENT_SETTINGS": "/path/to/agent-settings.json" }
    }
  }
}
```

The settings file fixes the agent's role (propose only, or propose and execute). No tool argument can change it,
and the vault program itself enforces the approvals, scopes and budgets. Pair the agent with your vault from the
website (Settings, Add an agent) or from the CLI. Details: `packages/vault-mcp/README.md`.

## Notes

- `packages/pool-relayer/scripts/build-checker.sh` is the operator's reproducible build of the relayer's native
  checker and expects the operator's own two-repo layout; read it before running it.
- Report a security issue as `SECURITY.md` says.
