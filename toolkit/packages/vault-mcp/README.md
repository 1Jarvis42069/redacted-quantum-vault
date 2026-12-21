# vault-mcp: the pq-vault CLI as a local MCP server

Track D-T3. A desktop agent (Claude Desktop, Cursor, Codex, ChatGPT) drives the vault through the same engine as the
CLI (`packages/vault-sdk/src/cli.ts`). Local stdio only: newline-delimited JSON-RPC 2.0 on stdin/stdout, no network
listener, no hosted API. No dependencies beyond the SDK's.

## Tools

One tool per CLI command, `vault_<command>` (`vault_status`, `vault_send`, `vault_swap`, `vault_cancel`,
`vault_execute`, `vault_advance`, `vault_approve`, `vault_veto`, `vault_migrate-check`, `vault_gov-status`,
`vault_governance`, `vault_governance-handover` (one item per proposal: `step` pool-governance, pool-key, vault-key, pointer last; no step: where each item is and the order),
`vault_pocket-refill`, `vault_pocket-list`, `vault_card-pay`, `vault_card-swap`, `vault_trade-pocket-status`, `vault_trade-pocket-revoke`,
`vault_trade-pocket-withdraw`, `vault_trade-pocket-sweep`, `vault_trade-pocket-close`, `vault_trade-pocket-rescue`,
the V7 r3 DeFi tools `vault_propose-ixs` (any DeFi as one proposal: `ixs` is the instruction JSON itself; the CLI's
`@file` form is refused over MCP), `vault_stake`, `vault_unstake`, `vault_withdraw-stake`, `vault_jito-deposit`,
`vault_jito-withdraw`, `vault_kamino-deposit`, `vault_kamino-borrow`, `vault_kamino-repay`, `vault_kamino-withdraw`
(see docs/AGENT-GUIDE.md section 7a), and the rest), generated from the CLI's `OPTIONS`: a new CLI command is a new tool with no change here. The exception
is the CLI's `OPERATOR_ONLY` list: `governance-init` (signed once by the vault program's upgrade key, the operator's).
Since 2026-12-20 the pocket commands are tools too (`vault_pocket-add`, `vault_pocket-set-limits`,
`vault_pocket-remove`, and the trading pocket proposals `vault_trade-pocket-create`, `vault_trade-pocket-venues`,
`vault_trade-pocket-trader`, `vault_trade-pocket-feed`, `vault_trade-pocket-risk`, `vault_trade-pocket-deposit`): a person tells their agent what pocket they want and it adds
it. `vault_pocket-add` with `new-key` makes a debit card pocket's own key in the Keychain. Each refill is an ordinary
proposal the members approve, sent with a public tag `pocket:<kind> <address>` (the kind, never the name) so the
vault's site shows the pocket on every device. The trading key's
own CLI, `pq-trader` (`node packages/vault-sdk/src/trader-cli.ts`), is the second server here (see "pq-trader" below). Each option is a string argument;
`--yes` is the boolean `send` (false, the default, is a dry run: nothing signed or sent). A call returns the CLI's
output as text, `isError` when the CLI exits non-zero.

Guardrails, as the tool descriptions state them:
- The role (propose / propose-execute / execute) comes from the settings file. No tool argument changes it, and a
  string argument may not start with `--`.
- The vault program enforces approvals, scopes and budgets.
- approve and veto sign through the member's desktop key store (`packages/vault-keyd`, `"keyd"` in the settings).
  The store asks the member at the desktop for anything but a simple payment within budget, and its refusal comes
  back unchanged.
- Pool pause, resume and fee wallet steps (ops 57, 58, 66) read in words only with `"pool": { "program": "<id>" }` in
  the settings (vault-keyd: `--pool-program`), checked against the pool's Config. A step marked ✗ is approved by no
  one, and the agent approves a pool governance step only with a full seat (vault-keyd `set-full-seat`, turned on by the
  vault owner at the desktop); otherwise the member approves it at the desktop or on the vault page.

## Config

The settings file is the CLI's (see the top of `cli.ts`). Claude Desktop (`claude_desktop_config.json`) or Cursor
(`.cursor/mcp.json`):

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

Node 26 (type stripping). stdout carries protocol messages only; diagnostics go to stderr.

Tests: `node --test test/*.test.ts` (a fake chain in process, and one spawn over real stdio; no network, no key).

## pq-trader: the trading key's server

`src/trader-server.ts` serves the trading pocket's hot trading key to an agent, one tool per `pq-trader` command:

- `trader_status`: the pocket as the program sees it: whether this key is its trading key, the venues, each token
  account and balance, the price check and daily limits, the rolling 24 h used and what is left of each limit, and this
  key's SOL for fees. Reads only.
- `trader_quote`: a trade simulated and never signed (venue-ix, or a Jupiter route-file / allow-jupiter-api): what it
  sells and buys, what it adds to the daily limits, or the program's refusal in words.
- `trader_trade`: one TRADE around a venue instruction from a JSON file (`{ programId, accounts, data }`, built with the
  pocket's signing address as the user: Raydium CPMM `swap_base_input`, Orca Whirlpool `swap`, or any venue on the
  pocket's list). Wrapped-SOL pocket accounts are synced first.
- `trader_jupiter`: one TRADE around a Jupiter route, as a v0 transaction with Jupiter's lookup tables.
- `trader_revoke-self`: the kill switch; only the owner's vote sets a key again.

Rules, as the tool descriptions state them:
- It signs only with the trading key the owner set, named in the operator's settings file (`PQ_TRADER_SETTINGS`:
  `program`, `owner`, `name`, `trader`, `rpc`, and `keychainAccount` or `keyFile`, a solana-keygen file of mode 0600).
  It refuses a key that is not the settings' `trader` or not the pocket's trading key on chain. No tool takes a key,
  no output or log shows one, and a venue-ix or route-file may not name the key file.
- The owner's limits are on chain: venues and tokens on the list, the price check against the oracle, the daily
  value-traded and daily loss limits, and nothing may leave the pocket. Every trade is simulated first, a dry run
  too; one the program would refuse (`DailyNotional`, `DailyLoss`, `PriceDeviation`, `VenueNotAllowed`, ...) is
  refused with the reason and never sent. `send = false` (the default) is a dry run.
- Owner-only and not tools here: limits, venues, feeds, the trading key and deposits (the operator's `pq-vault`
  CLI), and withdraw, sweep to the owner vault and close, which are vault proposals (`vault_trade-pocket-withdraw`,
  `vault_trade-pocket-sweep`, `vault_trade-pocket-close` above) that the trading key cannot sign.
- `allow-jupiter-api: true` lets Jupiter see the pocket's address and this machine's IP; a `route-file` keeps both
  from Jupiter.

```json
{ "mcpServers": { "pq-trader": { "command": "node", "args": ["/path/to/redacted-quantum-vault/toolkit/packages/vault-mcp/src/trader-server.ts"],
  "env": { "PQ_TRADER_SETTINGS": "/path/to/trader.json" } } } }
```

Localnet: `localnet/v7-trader-mcp/run.sh` trades through the real trading pocket ELF over this
server's stdio: one trade within the limits lands, one over the daily limit is refused before sending, revoke-self.

Use `vault_card-swap` to convert a card pocket’s SOL to CASH. If the local checks pass, the swap asks Jupiter's API with the pocket's address, including on dry runs. The pocket receives the CASH. Set `destination` to transfer the guaranteed minimum to a listed provider’s initialized Token-2022 CASH account in the same transaction. Before using `destination`, the operator must set both `--max-cash-per-payment` and `--cash-per-24h` with `pocket-add` or `pocket-set-limits` (amounts in CASH, or `none` for either). The pocket keeps any excess, and the owner's CASH limits check the full quoted output. With providers set to `none`, any valid CASH destination is allowed. The default slippage is 50 bps. An MCP caller can lower the owner’s tolerance or set `min-cash` to require a minimum CASH output. The preview shows the quoted CASH per SOL, slippage and minimum output.

A swap with status "unknown" counts against the 24 h limits until the chain confirms or rejects it. Check the pocket's last transaction before retrying. If the CASH issuer activates a transfer hook, CASH commands refuse before signing until the tooling is updated.

Use `vault_card-pay` with `token: "cash"` and `destination` to pay a standing Phantom Cash address saved as a `phantom-cash` provider. For an invoice, pass `invoice` and `expires`. Both tools default to a dry run and require the execute role. Owners can set any spending limit or the provider list to `none`.
