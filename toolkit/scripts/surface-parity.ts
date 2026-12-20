#!/usr/bin/env node
// Surface parity (V7 r1; the owner's standing rule: every change updates the SDK, the CLI, the MCP and the agent docs too).
// Round 1 found the pool IDL still at V6 and nothing checked the whole surface. This lists the surface FROM SOURCE and
// checks every layer for every entry:
//   - pool program ops: the production dispatch (lib.rs lifecycle_op + the querylab-gated ops; monolith ops are lab),
//     each with a handler in lifecycle.rs process;
//   - vault (V6) instructions: lib.rs `pub mod ix` constants dispatched in process_instruction;
//   - trading pocket instructions: lib.rs `pub mod ix` constants dispatched in process_instruction;
//   - user-facing site actions: every page route under apps/web/app;
//   - every CLI command (pool, pq-vault, pq-trader) must belong to some entry.
// Layers: sdk (an exported builder or reader), cli (a command), mcp (a tool), idl (the program's Codama IDL has the
// op's discriminator; program ops only), docs (served /docs and llms*.txt text, lib/docs-text.ts llmsFullText) and
// agent (agent-facing instructions: docs/AGENT-GUIDE.md, packages/vault-mcp/README.md, docs-text AGENT_RULES, the pool,
// vault and trader MCP servers' guardrail text). What each entry needs is in surface-parity.manifest.json; where no entry is
// right, surface-parity.allow.json says so with a one-line reason ("by-design"), or records a known gap ("debt", with
// where it is tracked). Anything else missing fails. A stale manifest or allowlist entry fails too.
// Cheap layout checks: IDL discriminator sets equal the dispatch sets exactly (both ways); the site's pool IDL copy is
// byte-identical to the v6 repo's; the SDK's TP_IX table equals the trading pocket program's ix constants.
//
//   node --import ./apps/web/scripts/alias-hook.mjs scripts/surface-parity.ts [--pool DIR] [--v6 DIR] [--tp DIR] [--json FILE] [--allow FILE]
// Defaults: ../pool, ../v6, ../trade-pocket next to this repo. Exit 0 = no gap, 1 = gaps, 2 = could not read the surface.
import { readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";

const SITE = resolve(import.meta.dirname, "..");
const arg = (k: string, d: string) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1]! : d; };
const POOL = resolve(arg("pool", join(SITE, "../pool"))), V6 = resolve(arg("v6", join(SITE, "../v6"))), TP = resolve(arg("tp", join(SITE, "../trade-pocket")));
const rd = (p: string) => readFileSync(p, "utf8");
const fatal = (m: string): never => { console.error(`surface-parity: ${m}`); process.exit(2); };

// ---------------------------------------------------------------- surface from source
const range = (spec: string) => spec.split("|").flatMap((p) => { const m = /^\s*(\d+)(?:\.\.=(\d+))?\s*$/.exec(p); if (!m) fatal(`cannot read op range "${p}"`); const a = +m![1]!, b = +(m![2] ?? m![1])!; return Array.from({ length: b - a + 1 }, (_, i) => a + i); });

function poolOps() {
  const lib = rd(join(POOL, "pool/program/src/lib.rs")), life = rd(join(POOL, "pool/program/src/lifecycle.rs"));
  const lc = /fn lifecycle_op\(op:u8\)->bool \{matches!\(op,([^)]+)\)\}/.exec(lib) ?? fatal("lib.rs lifecycle_op not found");
  const prod = new Set(range(lc[1]!));
  // querylab-gated dispatch (production builds enable querylab, build-prod.sh FEATURES)
  for (const m of lib.matchAll(/#\[cfg\(feature *= *"querylab"\)\]\s*if matches!\(data\.first\(\), *Some\(([^)]+)\)\)/g)) for (const op of range(m[1]!)) prod.add(op);
  const lab = new Set<number>();
  for (const m of lib.matchAll(/#\[cfg\(feature *= *"monolith"\)\]\s*if data\.first\(\)==Some\(&(\d+)\)/g)) lab.add(+m[1]!);
  const mono = lib.slice(lib.indexOf('#[cfg(feature = "monolith")]\n    {'));
  for (const m of mono.matchAll(/\bop *[!=]= *(\d+)/g)) lab.add(+m[1]!);
  for (const op of prod) lab.delete(op);
  // every lifecycle op has a handler in lifecycle.rs process (match arm or a data[0] test)
  const proc = life.slice(life.indexOf("pub fn process(pid:&Address"));
  for (const op of range(lc[1]!)) if (!new RegExp(`Some\\(&${op}\\) *=>|data\\[0\\] *== *${op}\\b|data\\.first\\(\\) *== *Some\\(&${op}\\)`).test(proc)) fatal(`pool op ${op} is in lifecycle_op but has no handler in lifecycle.rs process`);
  return { prod: [...prod].sort((a, b) => a - b), lab: [...lab].sort((a, b) => a - b) };
}

function rustIx(file: string, matchFn: string) {
  const src = rd(file);
  const mod = /pub mod ix \{([\s\S]*?)\n\}/.exec(src) ?? fatal(`${file}: pub mod ix not found`);
  const consts = new Map<string, number>([...mod[1]!.matchAll(/pub const ([A-Z0-9_]+): u8 = (\d+);/g)].map((m) => [m[1]!, +m[2]!]));
  const body = src.slice(src.indexOf(matchFn));
  const arms = new Set([...body.slice(0, body.indexOf("\n}\n")).matchAll(/ix::([A-Z0-9_]+) *=>/g)].map((m) => m[1]!));
  const dispatched = [...arms].map((n) => { const v = consts.get(n); if (v === undefined) fatal(`${file}: ix::${n} has no constant`); return v!; }).sort((a, b) => a - b);
  const retired = [...consts].filter(([n]) => !arms.has(n)).map(([, v]) => v).sort((a, b) => a - b);
  return { consts, dispatched, retired };
}

function idlOps(file: string) {
  const idl = JSON.parse(rd(file)) as { program: { instructions: { name: string; arguments?: { name: string; defaultValue?: { number?: number } }[] }[] } };
  const by = new Map<number, string[]>();
  for (const ix of idl.program.instructions) {
    const d = ix.arguments?.find((a) => a.name === "discriminator")?.defaultValue?.number;
    if (d === undefined) fatal(`${file}: ${ix.name} has no discriminator`);
    by.set(d!, [...(by.get(d!) ?? []), ix.name]);
  }
  return by;
}

function routes(): string[] {
  const out: string[] = [], app = join(SITE, "apps/web/app");
  const walk = (d: string) => { for (const e of readdirSync(d)) { const p = join(d, e); if (statSync(p).isDirectory()) walk(p); else if (e === "page.tsx") out.push(p); } };
  walk(app);
  return out.map((p) => "/" + relative(app, p).replace(/\/?page\.tsx$/, "").split("/").filter((s) => !/^\(.*\)$/.test(s)).join("/")).map((r) => r === "/" ? "/" : r.replace(/\/$/, "")).sort();
}

// ---------------------------------------------------------------- layers
const { HELP: POOL_HELP } = await import(join(SITE, "packages/pool-sdk/src/cli.ts"));
const { tools: poolTools } = await import(join(SITE, "packages/pool-sdk/src/mcp.ts"));
const { OPTIONS: VAULT_OPTIONS } = await import(join(SITE, "packages/vault-sdk/src/cli.ts"));
const { TRADER_OPTIONS } = await import(join(SITE, "packages/vault-sdk/src/trader-cli.ts"));
const { tools: vaultTools } = await import(join(SITE, "packages/vault-mcp/src/server.ts"));
const { tools: traderTools, TRADER_GUARDRAILS } = await import(join(SITE, "packages/vault-mcp/src/trader-server.ts"));
const { TP_IX } = await import(join(SITE, "packages/vault-sdk/src/trade-pocket.ts"));
const docs = await import(join(SITE, "apps/web/lib/docs-text.ts"));

const CLI: Record<string, Set<string>> = { pool: new Set(Object.keys(POOL_HELP)), vault: new Set(Object.keys(VAULT_OPTIONS)), trader: new Set(Object.keys(TRADER_OPTIONS)) };
const pt = poolTools() as { name: string; description: string }[], vt = vaultTools() as { name: string; description: string }[], tt = traderTools() as { name: string; description: string }[];
const MCP = new Set([...pt, ...vt, ...tt].map((t) => t.name));
const guard = (ts: { name: string; description: string }[], help: (n: string) => string) => ts.map((t) => t.description.slice(help(t.name).length)).sort((a, b) => b.length - a.length)[0] ?? "";
const AGENT: Record<string, string> = {
  guide: rd(join(SITE, "docs/AGENT-GUIDE.md")),
  "mcp-readme": rd(join(SITE, "packages/vault-mcp/README.md")),
  "agent-rules": (docs.AGENT_RULES as string[]).join("\n"),
  "pool-guardrails": guard(pt, (n) => POOL_HELP[Object.keys(POOL_HELP).find((c) => `pool_${c.replace(/-/g, "_")}` === n)!] ?? ""),
  "vault-guardrails": vt[0]?.description.replace(/^[\s\S]*?Guardrails:/, "Guardrails:") ?? "",
  "trader-guardrails": TRADER_GUARDRAILS as string,
};
const DOCS: string = docs.llmsFullText();
const exported = (spec: string) => {
  const [file, name] = spec.split("#");
  let src: string; try { src = rd(join(SITE, file!)); } catch { return false; }
  return new RegExp(`export\\s+(?:async\\s+)?(?:function|const|class|let)\\s+${name}\\b|export\\s*\\{[^}]*\\b${name}\\b`).test(src);
};

// ---------------------------------------------------------------- manifest and allowlist
type Item = { id: string; program?: "pool" | "vault" | "trade-pocket"; ops?: number[]; routes?: string[]; sdk?: string[]; cli?: string[]; mcp?: string[]; docs?: string[]; agent?: string[] };
type Allow = { item: string; layer: string; kind: "by-design" | "debt"; reason: string; ref?: string };
const manifest = JSON.parse(rd(join(SITE, "scripts/surface-parity.manifest.json"))) as { items: Item[] };
const allow = JSON.parse(rd(resolve(arg("allow", join(SITE, "scripts/surface-parity.allow.json"))))) as { entries: Allow[] }; // --allow: tests only
const used = new Set<Allow>();
const problems: string[] = [];
// V7 r2 reviewer L3: an entry counts as used only where it excuses something (a layer with nothing present, a CLI command
// in no item), never on lookup, so a stale "*" entry on an item whose every layer is present fails the gate.
const allowed = (item: string, layer: string) => allow.entries.find((e) => e.item === item && (e.layer === layer || e.layer === "*"));
for (const a of allow.entries) {
  if (!a.reason?.trim() || a.reason.includes("\n")) problems.push(`allowlist ${a.item}/${a.layer}: needs a one-line reason`);
  if (a.kind !== "by-design" && a.kind !== "debt") problems.push(`allowlist ${a.item}/${a.layer}: kind is by-design or debt`);
  if (a.kind === "debt" && !a.ref) problems.push(`allowlist ${a.item}/${a.layer}: a debt entry names where it is tracked (ref)`);
}

// ---------------------------------------------------------------- structural checks
const pool = poolOps();
const vault = rustIx(join(V6, "src/lib.rs"), "fn process_instruction(");
const tp = rustIx(join(TP, "src/lib.rs"), "fn process_instruction(");
const IDL = { pool: idlOps(join(V6, "idl/pool/redacted-pq-pool.codama.json")), vault: idlOps(join(V6, "idl/redacted-pq-vault.codama.json")) } as Record<string, Map<number, string[]>>;
const sameSet = (a: number[], b: number[]) => a.length === b.length && a.every((x, i) => x === b[i]);
const idlKeys = (m: Map<number, string[]>) => [...m.keys()].sort((a, b) => a - b);
if (!sameSet(idlKeys(IDL.pool!), pool.prod)) problems.push(`pool IDL discriminators ${idlKeys(IDL.pool!).join(",")} != production dispatch ${pool.prod.join(",")}`);
if (!sameSet(idlKeys(IDL.vault!), vault.dispatched)) problems.push(`vault IDL discriminators ${idlKeys(IDL.vault!).join(",")} != dispatch ${vault.dispatched.join(",")}`);
if (rd(join(V6, "idl/pool/redacted-pq-pool.codama.json")) !== rd(join(SITE, "packages/pool-sdk/idl/redacted-pq-pool.codama.json"))) problems.push("packages/pool-sdk/idl/redacted-pq-pool.codama.json differs from the v6 repo's idl/pool copy");
const tpSdk = Object.entries(TP_IX as Record<string, number>).sort(), tpRs = [...tp.consts].sort();
if (JSON.stringify(tpSdk) !== JSON.stringify(tpRs)) problems.push(`vault-sdk TP_IX ${JSON.stringify(tpSdk)} != trade-pocket lib.rs ix ${JSON.stringify(tpRs)}`);
if (tp.retired.length) problems.push(`trade-pocket ix constants not dispatched: ${tp.retired.join(",")}`);

const surface: { kind: string; key: string }[] = [
  ...pool.prod.map((op) => ({ kind: "pool", key: `pool:op${op}` })), ...pool.lab.map((op) => ({ kind: "pool-lab", key: `pool:op${op}` })),
  ...vault.dispatched.map((op) => ({ kind: "vault", key: `vault:ix${op}` })),
  ...tp.dispatched.map((op) => ({ kind: "trade-pocket", key: `trade-pocket:ix${op}` })),
  ...routes().map((r) => ({ kind: "site", key: `site:${r}` })),
];
const keyOf = (it: Item) => [
  ...(it.ops ?? []).map((op) => it.program === "pool" ? `pool:op${op}` : it.program === "vault" ? `vault:ix${op}` : `trade-pocket:ix${op}`),
  ...(it.routes ?? []).map((r) => `site:${r}`),
];
const owner = new Map<string, Item>();
for (const it of manifest.items) for (const k of keyOf(it)) {
  if (owner.has(k)) problems.push(`${k} is in two manifest items (${owner.get(k)!.id}, ${it.id})`);
  owner.set(k, it);
}
const inSurface = new Set(surface.map((s) => s.key));
for (const s of surface) if (!owner.has(s.key)) problems.push(`${s.key} (${s.kind}) is on the surface but in no manifest item: add it to scripts/surface-parity.manifest.json`);
for (const k of owner.keys()) if (!inSurface.has(k)) problems.push(`manifest names ${k}, which is not on the surface (removed or renamed?)`);
// every CLI command belongs to some item (or is allowlisted as cli:<tool>:<command>)
const cliUsed = new Set(manifest.items.flatMap((it) => it.cli ?? []));
for (const [tool, cmds] of Object.entries(CLI)) for (const c of cmds) if (!cliUsed.has(`${tool}:${c}`)) { const a = allowed(`cli:${tool}:${c}`, "*"); if (a) used.add(a); else problems.push(`CLI command ${tool}:${c} belongs to no manifest item`); }

// ---------------------------------------------------------------- per-item layers
type Cell = "ok" | "by-design" | "debt" | "GAP" | "n/a";
const LAYERS = ["sdk", "cli", "mcp", "idl", "docs", "agent"] as const;
const rows: { id: string; keys: string; cells: Record<string, Cell>; notes: string[] }[] = [];
for (const it of manifest.items) {
  const cells: Record<string, Cell> = {}, notes: string[] = [];
  for (const layer of LAYERS) {
    if (layer === "idl" && !it.program) { cells[layer] = "n/a"; continue; }
    const fails: string[] = [];
    let present = false;
    if (layer === "idl") {
      // present only when every op has an instruction; a partial IDL entry is always a gap
      const idl = IDL[it.program!], ops = it.ops ?? [], have = ops.filter((op) => idl?.has(op));
      present = ops.length > 0 && have.length === ops.length;
      if (have.length && !present) fails.push(`no IDL instruction for ${it.program} ${ops.filter((op) => !idl!.has(op)).join(",")}`);
    } else {
      const targets = (it as Record<string, string[] | undefined>)[layer] ?? [];
      present = targets.length > 0;
      for (const t of targets) {
        if (layer === "sdk" && !exported(t)) fails.push(`no export ${t}`);
        if (layer === "cli") { const [tool, c] = t.split(/:(.*)/s); if (!CLI[tool!]?.has(c!)) fails.push(`no CLI command ${t}`); }
        if (layer === "mcp" && !MCP.has(t)) fails.push(`no MCP tool ${t}`);
        if (layer === "docs" && !new RegExp(t, "i").test(DOCS)) fails.push(`docs text does not match /${t}/i`);
        if (layer === "agent") { const [src, re] = t.split(/:(.*)/s); if (AGENT[src!] === undefined) fails.push(`unknown agent source ${src}`); else if (!new RegExp(re!, "i").test(AGENT[src!]!)) fails.push(`${src} does not match /${re}/i`); }
      }
    }
    const a = allowed(it.id, layer), exact = a && a.layer === layer;
    if (fails.length) { cells[layer] = "GAP"; notes.push(...fails.map((f) => `${layer}: ${f}`)); }
    else if (present) { cells[layer] = "ok"; if (exact) notes.push(`${layer}: allowlisted but present (remove the allowlist entry)`), cells[layer] = "GAP"; }
    else if (a) { used.add(a); cells[layer] = a.kind; notes.push(`${layer}: ${a.kind}: ${a.reason}${a.ref ? ` [${a.ref}]` : ""}`); }
    else { cells[layer] = "GAP"; notes.push(`${layer}: nothing listed and not allowlisted`); }
  }
  rows.push({ id: it.id, keys: keyOf(it).map((k) => k.replace(/^[a-z-]+:/, "")).join(" "), cells, notes });
}
for (const a of allow.entries) if (!used.has(a) && !(a.item.startsWith("cli:"))) problems.push(`allowlist entry ${a.item}/${a.layer} matches nothing (stale)`);
for (const a of allow.entries) if (a.item.startsWith("cli:") && !used.has(a)) problems.push(`allowlist entry ${a.item} matches no CLI command (stale)`);

// ---------------------------------------------------------------- output
const count = (c: Cell) => rows.reduce((n, r) => n + LAYERS.filter((l) => r.cells[l] === c).length, 0);
const lines = [
  `# Surface parity (site ${SITE}, pool ${POOL}, v6 ${V6}, trade-pocket ${TP})`,
  `pool production ops ${pool.prod.length} (${pool.prod.join(",")}); pool lab ops ${pool.lab.join(",")}; vault instructions ${vault.dispatched.length} (retired ${vault.retired.join(",") || "none"}); trading pocket instructions ${tp.dispatched.length}; site routes ${routes().length}; CLI commands pool ${CLI.pool!.size}, vault ${CLI.vault!.size}, trader ${CLI.trader!.size}; MCP tools ${MCP.size}`,
  "",
  `| item | ops / routes | ${LAYERS.join(" | ")} |`,
  `|---|---|${LAYERS.map(() => "---").join("|")}|`,
  ...rows.map((r) => `| ${r.id} | ${r.keys} | ${LAYERS.map((l) => r.cells[l]).join(" | ")} |`),
  "",
  ...rows.filter((r) => r.notes.length).flatMap((r) => [`- ${r.id}`, ...r.notes.map((n) => `  - ${n}`)]),
  "",
  ...problems.map((p) => `PROBLEM ${p}`),
  `SUMMARY items=${rows.length} cells ok=${count("ok")} by-design=${count("by-design")} debt=${count("debt")} gap=${count("GAP")} problems=${problems.length}`,
];
console.log(lines.join("\n"));
const json = arg("json", "");
if (json) writeFileSync(json, JSON.stringify({ rows, problems, counts: { ok: count("ok"), byDesign: count("by-design"), debt: count("debt"), gap: count("GAP") } }, null, 2));
const bad = count("GAP") + problems.length;
console.log(bad ? `SURFACE-PARITY FAIL (${bad})` : "SURFACE-PARITY PASS");
process.exit(bad ? 1 : 0);
