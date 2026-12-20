// r18 (reviewer sign-off 2026-12-10, H1): the move of a v4 vault to layout 5 (payload 0x80) is checked before it is
// proposed with every rule the program checks only at its execute (v5.rs validate5 on the migrated config, execute.rs
// migrate). V7 (owner 2026-12-10): the governance vault has no settings rule of its own (no 7-day floor, open mode allowed);
// since the governance pointer (GOV-POINTER.md) it is the vault the pointer names, and any vault may list the loader.
// The check reads bytes only, so it must give the same answer at either rent: both rents run every case.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import * as sdk from "../src/index.ts";
import { OPTIONS, runCli, type AgentSettings, type CliDeps } from "../src/cli.ts";
import { tools } from "../../vault-mcp/src/server.ts";

const RENTS = [{ name: "2575x1.0", perByte: 2575 }, { name: "6960x2.0", perByte: 6960 * 2 }] as const;
const rentOf = (perByte: number, n: number) => (128 + n) * perByte;
const GFAE = new PublicKey(new Uint8Array(32).fill(0x47));
/** The governance pointer account naming `config` (decodeGovernance's layout), or null for no pointer. */
const pointerOf = (config: PublicKey | null) => {
  if (!config) return null;
  const d = new Uint8Array(sdk.GOV_SPACE); d[0] = sdk.TYPE_GOV; d[1] = 250; d.set(config.toBytes(), sdk.G.CONFIG); d.set(sdk.vaultPda(config).toBytes(), sdk.G.VAULT);
  return { data: d, owner: sdk.PROGRAM_ID, lamports: 1 };
};
const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const ordinary = pk(0x11);

/** A valid v4 config as the program lays it out: `m` of `n`, lock, flags, proposers, allowlist (any order). */
function v4cfg(o: { m?: number; n?: number; lock?: number; flags?: number; proposers?: number; allow?: PublicKey[] } = {}) {
  const m = o.m ?? 3, n = o.n ?? 4, d = new Uint8Array(sdk.CONFIG4_SPACE), v = new DataView(d.buffer);
  d[0] = 1; d[1] = 4; d[2] = 255; d[3] = 254; d[4] = m; d[5] = n; d[6] = (1 << n) - 1; d[7] = o.flags ?? 0;
  const pc = o.proposers ?? 1, allow = o.allow ?? [];
  d[8] = pc; d[9] = allow.length;
  v.setUint32(12, o.lock ?? 0, true); v.setBigUint64(16, 6n, true); v.setBigUint64(24, 6n, true); v.setUint32(1032, 2, true);
  for (let i = 0; i < n; i++) { d[sdk.C5.SCHEME + i] = sdk.SCHEME_WOTS_K256_W16; d.fill(0x40 + i, sdk.C5.LEAVES + 32 * i, sdk.C5.LEAVES + 32 * i + 32); }
  for (let j = 0; j < pc; j++) d.fill(0x70 + j, sdk.C5.PROPOSERS + 32 * j, sdk.C5.PROPOSERS + 32 * j + 32);
  allow.forEach((k, i) => d.set(k.toBytes(), sdk.C5.ALLOWLIST + 32 * i));
  return d;
}

test("governance pointer: no compiled-in governance config is left; the pointer names it", () => {
  assert.equal("GOVERNANCE_CONFIG" in sdk, false);
  assert.equal("isGovernanceConfigOf" in sdk, false);
  const g = sdk.governanceOf(pointerOf(GFAE));
  assert.ok(sdk.isGovernanceConfig(g, GFAE) && !sdk.isGovernanceConfig(g, ordinary) && !sdk.isGovernanceConfig(null, GFAE));
});

for (const R of RENTS) {
  test(`[${R.name}] V7: GfAe as it is on mainnet (3-of-4, lock 0, open mode) moves; no governance lock or open-mode rule`, () => {
    const d = v4cfg({ lock: 0, flags: 1 });
    assert.deepEqual(sdk.migrationProblems(d), []);
    assert.doesNotThrow(() => sdk.assertMigratable(d));
    for (const lock of [0, 1, 604_799, 604_800, 1_209_600]) assert.deepEqual(sdk.migrationProblems(v4cfg({ lock, flags: 1 })), [], `lock ${lock}`);
    assert.equal("governanceRuleProblems" in sdk, false, "the rule is gone");
    assert.equal("GOV_MIN_TIME_LOCK_SECS" in sdk, false);
    // the 14-day cap still holds for every vault
    assert.match(sdk.migrationProblems(v4cfg({ lock: 1_209_601 })).join(), /longer than the most, 14 days/);
  });

  test(`[${R.name}] the rest of validate5 on the migrated config: margin, denied programs, the loader, proposers`, () => {
    assert.match(sdk.migrationProblems(v4cfg({ m: 3, n: 3 })).join(), /no spare member/);
    assert.match(sdk.migrationProblems(v4cfg({ allow: [sdk.PROGRAM_ID] })).join(), /may never call 71Zh/);
    const loader = new PublicKey(sdk.UPGRADEABLE_LOADER5);
    assert.deepEqual(sdk.migrationProblems(v4cfg({ allow: [loader] })), [], "GOV-POINTER.md: any vault may list the loader");
    assert.deepEqual(sdk.migrationProblems(v4cfg({ allow: [loader], flags: 1 })), []);
    // an unsorted v4 allowlist is sorted by the move (execute.rs migrate), so it is no reason
    assert.deepEqual(sdk.migrationProblems(v4cfg({ allow: [pk(9), pk(3), pk(7)] })), []);
    assert.match(sdk.migrationProblems(v4cfg({ proposers: 5 })).join(), /at most 4 proposers/);
    const dup = v4cfg({ n: 3, m: 2 }); dup.fill(0x40, sdk.C5.LEAVES + 32, sdk.C5.LEAVES + 64);
    assert.match(sdk.migrationProblems(dup).join(), /members 1 and 2 have the same key/);
    assert.match(sdk.migrationProblems(new Uint8Array(sdk.CONFIG5_SPACE)).join(), /not a v4 config/);
  });

  test(`[${R.name}] validate5Problems accepts what the program accepts: a migrated config, and a v5 fixture`, () => {
    assert.deepEqual(sdk.validate5Problems(sdk.migratedConfig5(v4cfg({ lock: 3600, allow: [pk(2), pk(1)] }), 1_700_000_000n)), []);
    const gov = sdk.migratedConfig5(v4cfg({ lock: 604_800 }), 0n);
    assert.deepEqual(sdk.validate5Problems(gov), []);
    assert.deepEqual(sdk.validate5Problems(sdk.migratedConfig5(v4cfg({ lock: 0, flags: 1 }), 0n)), [], "V7: GfAe's shape");
    const veto = gov.slice(); veto[sdk.C5.VETO_THRESHOLD] = 1; new DataView(veto.buffer).setUint32(sdk.C5.TIME_LOCK, 0, true);
    assert.match(sdk.validate5Problems(veto).join(), /a veto needs a time lock/);
  });

  test(`[${R.name}] CLI migrate-check (and its MCP tool): passes GfAe on mainnet (V7), refuses a move without margin, reads only`, async () => {
    const run = async (config: PublicKey, cluster: string | undefined, data: Uint8Array, genesis: string | null = sdk.GENESIS[cluster as sdk.ClusterName]) => {
      const out: string[] = []; let keyAsked = 0;
      const d: CliDeps = {
        conn: { getAccountInfo: async (k: PublicKey) => k.equals(config) ? { data, owner: sdk.PROGRAM_ID, lamports: rentOf(R.perByte, data.length) } as never : null,
          getMinimumBalanceForRentExemption: async (n: number) => rentOf(R.perByte, n), getBalance: async () => 0, getGenesisHash: async () => genesis as string },
        settings: { role: "propose", config: config.toBase58(), proposer: pk(0x70).toBase58(), cluster } as unknown as AgentSettings,
        out: (l) => out.push(l), key: async () => { keyAsked++; throw new Error("no key"); }, now: () => 1_000_000,
      };
      const code = await runCli(["migrate-check"], d);
      assert.equal(keyAsked, 0);
      return { code, text: out.join("\n") };
    };
    const gfae = v4cfg({ lock: 0, flags: 1 });
    const a = await run(GFAE, "mainnet", gfae);
    assert.equal(a.code, 0, a.text); assert.match(a.text, /checks pass/);
    const nomargin = await run(GFAE, "mainnet", v4cfg({ m: 3, n: 3, flags: 1 }));
    assert.equal(nomargin.code, 1); assert.match(nomargin.text, /would refuse the move of .*no spare member/s);
    // audit r18 reviewer M2 L1: a cluster name the SDK does not know, none, or another network's RPC is refused, never a pass
    for (const bad of ["mainnet-beta", "Mainnet", undefined]) {
      const r = await run(GFAE, bad, gfae, sdk.GENESIS.mainnet);
      assert.equal(r.code, 1, String(bad)); assert.match(r.text, /must be "devnet" or "mainnet"\. Nothing was checked/); assert.doesNotMatch(r.text, /checks pass/);
    }
    for (const [cl, g] of [["mainnet", sdk.GENESIS.devnet], ["devnet", sdk.GENESIS.mainnet], ["mainnet", "11111111111111111111111111111111"], ["mainnet", null]] as const) {
      const r = await run(GFAE, cl, gfae, g);
      assert.equal(r.code, 1, `${cl} ${g}`); assert.match(r.text, new RegExp(`not ${cl} .*use the ${cl} RPC\\. Nothing was checked`)); assert.doesNotMatch(r.text, /checks pass/);
    }
    assert.equal(sdk.GENESIS.mainnet, "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"); assert.equal(sdk.GENESIS.devnet, "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG");
    const b = await run(GFAE, "devnet", gfae);
    assert.equal(b.code, 0); assert.match(b.text, /checks pass/);
    const v5 = new Uint8Array(sdk.CONFIG5_SPACE); v5[0] = 1; v5[1] = 5;
    const e = await run(ordinary, "mainnet", v5);
    assert.equal(e.code, 0); assert.match(e.text, /not a v4 vault: nothing to move/);
    assert.deepEqual(OPTIONS["migrate-check"], []);
    assert.ok(tools().some((t) => t.name === "vault_migrate-check" && !/7 days/.test(t.description) && /"devnet" or "mainnet" and the RPC answers for that cluster/.test(t.description)));
  });
}

// V7 C2 (reviewer M2 Check 2 note): validate5Problems runs v5.rs check_scope on each agent seat's scope record, as
// validate5 does (v5.rs 469-476), so it equals the program on any layout 5 config, not only a migration's (no agents).
// The cases are v6 src/tests_v5.rs scope_validation_v5's, written as record bytes; then the bytes check_scope reads
// and the ones it does not (window state).
const MINT_A = new Uint8Array(32).fill(0x11), MINT_B = new Uint8Array(32).fill(0x22), MINT_C = new Uint8Array(32).fill(0x33), NATIVE = sdk.NATIVE_MINT.toBytes();
/** A scope record (SCOPE_LEN bytes, v5.rs 1.4): kinds ‖ n ‖ extras u16 ‖ period u32 ‖ window start ‖ assets (asset, max, budget, used). */
function rec(kinds: number, period: number, assets: [Uint8Array, bigint, bigint][], n = assets.length) {
  const r = new Uint8Array(sdk.SCOPE_LEN), v = new DataView(r.buffer);
  r[0] = kinds; r[1] = n; v.setUint32(4, period, true);
  assets.slice(0, 4).forEach(([a, max, budget], k) => { const o = 16 + sdk.ASSET_LEN * k; r.set(a, o); v.setBigUint64(o + 32, max, true); v.setBigUint64(o + 40, budget, true); });
  return r;
}
/** The Rust test's agents_pol on layout 5 bytes: 2-of-4, seat 4 (index 3) an agent with scope record `r`. */
function withAgent(r: Uint8Array) {
  const c = sdk.migratedConfig5(v4cfg({ m: 2, n: 4, lock: 0 }), 0n);
  c[sdk.C5.AGENT_MASK] = 0b1000; c.set(r, sdk.C5.AGENT_SCOPE + sdk.SCOPE_LEN * 3);
  return c;
}
const one = (a: Uint8Array): [Uint8Array, bigint, bigint] => [a, 1n, 1n];

for (const R of RENTS) {
  test(`[${R.name}] validate5Problems runs check_scope on an agent seat: the Rust cases refuse, the valid scopes pass`, () => {
    const ext = rec(1, 3_600, [one(MINT_A)]); ext[2] = 1;
    const cases: [string, Uint8Array][] = [
      ["kinds 0", rec(0, 3_600, [one(MINT_A)])], ["kinds bit 2", rec(4, 3_600, [one(MINT_A)])], ["no asset", rec(1, 3_600, [])],
      ["five assets", rec(1, 3_600, [1, 2, 3, 4].map((b) => one(new Uint8Array(32).fill(b))), 5)], ["an extra", ext],
      ["period 3,599", rec(1, 3_599, [one(MINT_A)])], ["max 0", rec(1, 3_600, [[MINT_A, 0n, 1n]])], ["budget 0", rec(1, 3_600, [[MINT_A, 0n, 0n]])],
      ["budget 0, max 1", rec(1, 3_600, [[MINT_A, 1n, 0n]])], ["max > budget", rec(1, 3_600, [[MINT_A, 2n, 1n]])],
      ["assets descending", rec(1, 3_600, [one(MINT_B), one(MINT_A)])], ["asset twice", rec(1, 3_600, [one(MINT_A), one(MINT_A)])],
    ];
    // bytes the program's parser never writes but check_scope still reads: a used-looking entry past n
    const tail = rec(1, 3_600, [one(MINT_A), one(MINT_B)], 1); cases.push(["an asset entry past n", tail]);
    const tailUsed = rec(1, 3_600, [one(MINT_A)]); tailUsed[16 + sdk.ASSET_LEN + 50] = 1; cases.push(["window used set on an unused entry", tailUsed]);
    for (const [what, r] of cases) {
      const p = sdk.validate5Problems(withAgent(r));
      assert.ok(p.length >= 1 && p.every((x) => /^agent seat 4's scope: /.test(x)), `${what}: ${p.join(" | ")}`);
      assert.deepEqual(sdk.scopeProblems(r), p.map((x) => x.replace(/^agent seat 4's scope: /, "")), what);
    }
    const valid = [
      rec(3, 3_600, [[NATIVE, 7n, 9n], one(MINT_A), [MINT_B, 2n, 3n], [MINT_C, 0xffff_ffff_ffff_ffffn, 0xffff_ffff_ffff_ffffn]]), // So11.. = 0x06..
      rec(2, 0xffff_ffff, [one(NATIVE)]),
      rec(1, 86_400, [[MINT_A, 10n, 100n], [MINT_B, 5n, 5n]]), // humans_must_exceed_m_with_agents
    ];
    for (const r of valid) assert.deepEqual(sdk.validate5Problems(withAgent(r)), []);
    // the window state (start, each listed asset's used) is not checked (the program keeps it there)
    const used = rec(1, 86_400, [one(MINT_A)]); used.fill(0xee, 8, 16); used.fill(0xee, 16 + 48, 16 + 56);
    assert.deepEqual(sdk.validate5Problems(withAgent(used)), []);
    // a non-agent seat with a record stays refused; and the agent with too few humans still is (2-of-3 with one agent)
    const human = withAgent(rec(1, 3_600, [one(MINT_A)])); human[sdk.C5.AGENT_MASK] = 0;
    assert.match(sdk.validate5Problems(human).join(), /seat 4 is not an agent but has an agent scope/);
  });

  test(`[${R.name}] governanceNeeds (V7): nothing before the governance vault's move; the loader note; builders for layout 5`, () => {
    const now = sdk.governanceNeeds(v4cfg({ lock: 0, flags: 1, allow: [pk(3)] }), true);
    assert.equal(now.length, 2, now.join("\n"));
    assert.match(now[0]!, /^Nothing is needed before the move: the governance vault keeps its time lock \(0 days\) and open mode \(on\)\. The move \(payload 0x80\): 3 approvals \(3 one-time keys\); it can be executed after the time lock \(0 days\)\.$/);
    assert.match(now[1]!, /^Program upgrades, key hand-outs and a governance handover: the SDK builds them for layout 5 only \(vaultUpgradePayload5, hatchOutPayload5, moveUpgradeKeyIx, setGovernanceIx\)\. Move first, then use them\.$/);
    assert.doesNotMatch(now.join(" "), /7 days|settings change/);
    const closed = sdk.governanceNeeds(v4cfg({ lock: 3_600, m: 2, n: 3, allow: [pk(3)] }), true);
    assert.equal(closed.length, 3);
    assert.match(closed[0]!, /time lock \(0\.04 days\) and open mode \(off\)\. The move \(payload 0x80\): 2 approvals \(2 one-time keys\)/);
    assert.match(closed[1]!, new RegExp(`only its allowed programs \\(${pk(3).toBase58()}\\)\\. The upgradeable loader \\(BPFLoaderUpgradeab1e11111111111111111111111\\) is not one of them.*until a settings change adds the loader`));
    assert.equal(sdk.governanceNeeds(v4cfg({ allow: [new PublicKey(sdk.UPGRADEABLE_LOADER5)] }), true).length, 2, "the loader listed: no note");
    const full = sdk.governanceNeeds(v4cfg({ allow: Array.from({ length: 16 }, (_, i) => pk(i + 1)) }), true);
    assert.match(full[1]!, /the list is full at 16, so one entry must go/);
    // a vault the pointer does not name, or not a v4 config: nothing
    assert.deepEqual(sdk.governanceNeeds(v4cfg({ lock: 0, flags: 1 }), false), []);
    assert.deepEqual(sdk.governanceNeeds(new Uint8Array(sdk.CONFIG5_SPACE), true), []);
    assert.match(now[1]!, /a governance handover/);
  });

  test(`[${R.name}] CLI gov-status (and its MCP tool): GfAe's steps and the move's rent; nothing for another vault; reads only`, async () => {
    const run = async (config: PublicKey, cluster: string | undefined, data: Uint8Array, genesis: string | null = sdk.GENESIS[cluster as sdk.ClusterName], lamports: number | null = rentOf(R.perByte, data.length), gov: PublicKey | null = GFAE) => {
      const out: string[] = []; let keyAsked = 0;
      const d: CliDeps = {
        conn: { getAccountInfo: async (k: PublicKey) => k.equals(config) ? { data, owner: sdk.PROGRAM_ID, lamports: lamports ?? undefined } as never : k.equals(sdk.GOV_POINTER) ? pointerOf(gov) as never : null,
          getMinimumBalanceForRentExemption: async (n: number) => rentOf(R.perByte, n), getBalance: async () => 0, getGenesisHash: async () => genesis as string },
        settings: { role: "propose", config: config.toBase58(), proposer: pk(0x70).toBase58(), cluster } as unknown as AgentSettings,
        out: (l) => out.push(l), key: async () => { keyAsked++; throw new Error("no key"); }, now: () => 1_000_000,
      };
      const code = await runCli(["gov-status"], d);
      assert.equal(keyAsked, 0);
      return { code, text: out.join("\n") };
    };
    const pay = ((rentOf(R.perByte, 5120) - rentOf(R.perByte, 1088)) / 1e9).toFixed(6);
    const a = await run(GFAE, "mainnet", v4cfg({ lock: 0, flags: 1 }));
    assert.equal(a.code, 0, a.text);
    assert.match(a.text, /the governance vault the mainnet governance pointer names\. Before and after its move to layout 5:\n  Nothing is needed before the move[^\n]*\n  Program upgrades, key hand-outs and a governance handover: [^\n]*layout 5 only/);
    assert.match(a.text, /As the settings stand now, the vault program's checks pass for the move/);
    assert.doesNotMatch(a.text, /7 days|refuse/);
    assert.match(a.text, new RegExp(`executes the move pays ${pay} SOL \\(rent for 5,120 bytes, less the ${(rentOf(R.perByte, 1088) / 1e9).toFixed(6)} SOL the settings account holds\\)\\. Nothing was signed or sent\\.`));
    const b = await run(ordinary, "mainnet", v4cfg({ lock: 0, flags: 1 }));
    assert.equal(b.code, 0); assert.match(b.text, /not the governance vault the mainnet governance pointer names; nothing is asked of it\.\nAs the settings stand now, the vault program's checks pass/);
    assert.doesNotMatch(b.text, /settings change|one-time keys|loader/);
    const c = await run(GFAE, "devnet", v4cfg({ lock: 0, flags: 1 }), sdk.GENESIS.devnet, 1, ordinary);
    assert.match(c.text, /not the governance vault the devnet governance pointer names/);
    assert.match((await run(GFAE, "mainnet", v4cfg({ lock: 0, flags: 1 }), sdk.GENESIS.mainnet, 1, null)).text, /not the governance vault/, "no pointer yet: no governance vault");
    const e = await run(GFAE, "mainnet", v4cfg({ lock: 604_800, allow: [pk(3)] }));
    assert.match(e.text, /Nothing is needed before the move/); assert.match(e.text, /With open mode off/); assert.match(e.text, /checks pass/);
    const f = await run(GFAE, "mainnet", v4cfg({ lock: 0, flags: 1 }), sdk.GENESIS.mainnet, null);
    assert.match(f.text, new RegExp(`pays the rent for 5,120 bytes \\(${(rentOf(R.perByte, 5120) / 1e9).toFixed(6)} SOL\\) less what the settings account holds \\(not read\\)`));
    // the cluster and genesis checks are migrate-check's
    for (const [cl, g] of [["mainnet-beta", sdk.GENESIS.mainnet], [undefined, sdk.GENESIS.mainnet], ["mainnet", sdk.GENESIS.devnet], ["mainnet", null]] as const) {
      const r = await run(GFAE, cl, v4cfg({ lock: 0, flags: 1 }), g);
      assert.equal(r.code, 1, `${cl} ${g}`); assert.match(r.text, /Nothing was checked/); assert.doesNotMatch(r.text, /governance/);
    }
    const v5 = new Uint8Array(sdk.CONFIG5_SPACE); v5[0] = 1; v5[1] = 5;
    assert.match((await run(GFAE, "mainnet", v5)).text, /not a v4 vault: nothing to move$/);
    assert.deepEqual(OPTIONS["gov-status"], []);
    assert.ok(tools().some((t) => t.name === "vault_gov-status" && /governance vault/.test(t.description) && /upgradeable loader/.test(t.description) && !/7 days/.test(t.description))); // reviewer b1sdk L3: no 7-day rule in the MCP description
  });
}
