// C-03 MCP GUARDRAILS + CLI HELP wording test.
import { test } from "node:test";
import assert from "node:assert/strict";
import { tools } from "../src/server.ts";
import { HELP } from "../../vault-sdk/src/cli.ts";

test("C-03: MCP GUARDRAILS and CLI HELP contain '24 h wait + 24 h to approve = 48 h'", () => {
  const allTools = tools();
  assert.ok(allTools.length > 0);
  for (const t of allTools) {
    assert.ok(
      t.description.includes("24 h wait + 24 h to approve = 48 h"),
      `tool ${t.name} description missing 48 h wait summary`,
    );
    assert.ok(
      t.description.includes("V1 tag-7 hatch"),
      `tool ${t.name} description missing V1 tag-7 hatch note`,
    );
  }
  const helpText = Object.values(HELP).join("\n");
  assert.ok(helpText.includes("24 h wait + 24 h to approve = 48 h"), "CLI HELP missing 48 h wait summary");
});

// audit round 1, X-3: every tool says the key-count rules and what 'cannot read' means; approve no longer promises "every".
test("x3_tool_descriptions_are_true", () => {
  for (const t of tools()) {
    assert.match(t.description, /keeps the last key for the seat's own renewal/);
    assert.match(t.description, /at most 20 times a day unattended/);
    assert.match(t.description, /'cannot read' is not described/);
  }
  const d = (n: string) => tools().find((t) => t.name === n)!.description;
  assert.doesNotMatch(d("vault_approve") + d("vault_veto"), /prints every recipient/);
  assert.match(d("vault_approve"), /the least bought and the routers/);
  assert.match(d("vault_execute"), /only with the new authority's key/);
});

// audit round 2, C2-01: approve and execute say an upgrade is shown with its spill account and code hash, its buffer checked.
test("c2_01_upgrade_words", () => {
  const d = (n: string) => tools().find((t) => t.name === n)!.description;
  assert.match(d("vault_approve"), /for a program upgrade the program, the full spill account and the committed code hash, with the buffer read now and checked against that hash/);
  assert.match(d("vault_approve"), /an upgrade buffer that no longer holds the committed code/);
  assert.match(d("vault_execute"), /an upgrade with its full spill account and code hash; a buffer that changed is refused/);
});

// audit round 2, C2-03: swaps say where the output lands; cancel says the refund and to whom.
test("c2_03_destination_words", () => {
  const d = (n: string) => tools().find((t) => t.name === n)!.description;
  assert.match(d("vault_approve"), /the least bought and the routers, and the vault's full output account/);
  assert.match(d("vault_execute"), /its full mints, base units and the vault's full output account printed first/);
  assert.match(d("vault_cancel"), /Prints the rent refunded, read now, and the full address of the proposer it goes to/);
});

// audit round 2, C2-02: approve says it signs through the reviewed approval.
test("c2_02_reviewed_approval_words", () => {
  assert.match(tools().find((t) => t.name === "vault_approve")!.description, /Signs through the SDK's reviewed approval, which reads the payload again at the signing step and signs only what was printed/);
});

// Round 5 (reviewer S3-F3): the guardrail puts the assets first and says the key store refuses every handover step for an agent.
test("r5_f3_handover_guardrail_assets_first", () => {
  for (const t of tools()) {
    assert.match(t.description, /assets first, with send --to the new vault; then step pool-governance, pool-key, vault-key, then pointer last/);
    assert.match(t.description, /the key store refuses every handover step for an agent/);
    assert.doesNotMatch(t.description, /never approves a pool governance step/);
  }
});
