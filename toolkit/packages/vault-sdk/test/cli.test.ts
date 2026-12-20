// The CLI (D-T2): commands mirror apps/web/scripts/jarvis-proposer.ts; the agent role is a tool setting; a dry run is
// the default and sending needs --yes. Everything runs against a fake chain: no network, no key.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import * as sdk from "../src/index.ts";
import { DUP_SCAN_MAX, runCli, sendAll, type CliDeps, type AgentSettings } from "../src/cli.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const agent = pk(0x74), config = sdk.configPda(new Uint8Array(32).fill(5)), vault = sdk.vaultPda(config);

function chain(opts: { listed?: boolean; head?: bigint; last?: bigint } = {}) {
  const c = new Uint8Array(sdk.CONFIG5_SPACE), dv = new DataView(c.buffer);
  c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 1; c[sdk.C5.MEMBER_MASK] = 0b11; c[sdk.C5.MEMBER_COUNT] = 2; c[sdk.C5.HUMAN_FLOOR] = 1;
  c.set(vault.toBytes(), sdk.C5.VAULT);
  for (let s = 0; s < 2; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(new Uint8Array(32).fill(0x50 + s), sdk.C5.LEAVES + 32 * s); }
  if (opts.listed !== false) { c[sdk.C5.PROPOSER_COUNT] = 1; c.set(agent.toBytes(), sdk.C5.PROPOSERS); c[sdk.C5.PROPOSER_LIMIT] = 2; }
  c[sdk.C5.ALLOWLIST_COUNT] = 1; // System program (all zero) allowed
  dv.setBigUint64(sdk.C5.LAST_NONCE, opts.last ?? 0n, true); dv.setBigUint64(sdk.C5.NEXT_EXEC, opts.head ?? 1n, true);
  c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
  const accounts = new Map<string, { data: Buffer; owner: PublicKey; lamports: number }>([[config.toBase58(), { data: Buffer.from(c), owner: sdk.PROGRAM_ID, lamports: 1 }]]);
  return accounts;
}

function deps(accounts: ReturnType<typeof chain>, settings: AgentSettings) {
  const out: string[] = [], sent: unknown[] = [];
  let keyAsked = 0;
  const d: CliDeps = {
    conn: {
      getAccountInfo: async (k: PublicKey) => accounts.get(k.toBase58()) ?? null,
      getMinimumBalanceForRentExemption: async (n: number) => (128 + n) * 6960,
      getBalance: async () => 10_000_000_000,
    },
    settings,
    out: (l: string) => out.push(l),
    key: async () => { keyAsked++; return { publicKey: agent, send: async (txs: unknown[]) => { sent.push(...txs); return txs.map((_, i) => `sig${i}`); }, sendV1: async () => { throw new Error("no v1 here"); } }; },
    now: () => 1_000_000,
  };
  return { d, out, sent, keyAsked: () => keyAsked };
}

const base: AgentSettings = { role: "propose", config: config.toBase58(), proposer: agent.toBase58(), cluster: "devnet" };

test("send is a dry run by default: builds and checks, asks for no key, sends nothing", async () => {
  const t = deps(chain(), base);
  const code = await runCli(["send", "--to", `${pk(9).toBase58()}:0.5`], t.d);
  assert.equal(code, 0);
  assert.equal(t.keyAsked(), 0);
  assert.equal(t.sent.length, 0);
  const text = t.out.join("\n");
  assert.match(text, /Proposal #1/);
  assert.match(text, /Dry run/);
  assert.match(text, /PAYMENT/);
});

test("send --yes sends the Propose5 transaction(s) with the agent's key", async () => {
  const t = deps(chain(), base);
  assert.equal(await runCli(["send", "--to", `${pk(9).toBase58()}:0.5`, "--yes"], t.d), 0);
  assert.equal(t.keyAsked(), 1);
  assert.equal(t.sent.length, 1);
});

// audit r8 (reviewer SDK L): the same proposal already open from this agent is refused unless --again
test("send: the same proposal open, or half uploaded with the same bytes, from this agent: refused unless --again", async () => {
  const { createHash } = await import("node:crypto");
  const args = ["send", "--to", `${pk(9).toBase58()}:0.5`];
  const t0 = deps(chain(), base);
  assert.equal(await runCli([...args, "--yes"], t0.d), 0, t0.out.join("\n"));
  const d0 = Buffer.from((t0.sent[0] as { data: Buffer }[])[0]!.data), len = d0.readUInt32LE(18), payload = new Uint8Array(d0.subarray(23, 23 + len));
  assert.equal(payload.length, len);
  const buffer = pk(0x66);
  const opened = (o: { status: number; hash?: Uint8Array; bufLen?: number; written?: number; proposer?: PublicKey; validUntil?: bigint; bytes?: Uint8Array; unreadable?: boolean; idx?: bigint }) => {
    const n = o.idx ?? 1n, a = chain({ head: 1n, last: n }), p = new Uint8Array(sdk.PROPOSAL_SPACE), dv = new DataView(p.buffer);
    p[sdk.P5.TYPE] = sdk.TYPE_PROPOSAL; p[sdk.P5.VERSION] = 5; p[sdk.P5.KIND] = sdk.KIND_EXEC; p[sdk.P5.STATUS] = o.status; dv.setBigUint64(sdk.P5.NONCE, n, true);
    p.set((o.proposer ?? agent).toBytes(), sdk.P5.PROPOSER); if (o.hash) p.set(o.hash, sdk.P5.PAYLOAD_HASH);
    dv.setUint32(sdk.P5.BUF_LEN, o.bufLen ?? len, true); dv.setUint32(sdk.P5.BUF_WRITTEN, o.written ?? 0, true);
    dv.setBigInt64(sdk.P5.VALID_UNTIL, o.validUntil ?? 2_000_000n, true); p.set(buffer.toBytes(), sdk.P5.BUFFER);
    a.set(sdk.proposalPda(config, n).toBase58(), { data: Buffer.from(p), owner: o.unreadable ? pk(1) : sdk.PROGRAM_ID, lamports: 1 });
    if (o.bytes) { const b = Buffer.alloc(40 + len); b.writeUInt32LE(len, 4); Buffer.from(o.bytes).copy(b, 40); a.set(buffer.toBase58(), { data: b, owner: sdk.PROGRAM_ID, lamports: 1 }); }
    return a;
  };
  const hash = new Uint8Array(createHash("sha256").update(payload).digest()), other = payload.slice(); other[30] = other[30]! ^ 1;
  const cases: [Parameters<typeof opened>[0], RegExp | null][] = [
    [{ status: sdk.STATUS_ACTIVE, hash, written: len }, /proposal #1 from this agent is this same proposal, already open\. .*cancel --idx 1/],
    [{ status: sdk.STATUS_ACTIVE, hash, written: len, idx: 66n }, /proposal #66 from this agent is this same proposal, already open/],
    [{ status: sdk.STATUS_UPLOADING, written: 40, bytes: payload }, /its upload unfinished/],
    [{ status: sdk.STATUS_UPLOADING, written: 40 }, /upload could not be read/],
    [{ status: sdk.STATUS_ACTIVE, hash, unreadable: true }, /could not be read .* duplicate check is incomplete/],
    [{ status: sdk.STATUS_UPLOADING, written: 40, bytes: other }, null],
    [{ status: sdk.STATUS_ACTIVE, hash, proposer: pk(0x75) }, null],
    [{ status: sdk.STATUS_ACTIVE, hash, validUntil: 1_000_000n }, null],
    [{ status: sdk.STATUS_VETOED, hash }, null],
  ];
  for (const [o, want] of cases) {
    const t = deps(opened(o), base);
    const code = await runCli(args, t.d), text = t.out.join("\n");
    if (want) { assert.equal(code, 1, text); assert.match(text, want); assert.doesNotMatch(text, /show --idx/); assert.equal(await runCli([...args, "--again"], t.d), 0); }
    else assert.equal(code, 0, `case ${cases.findIndex((c) => c[0] === o)}\n${text}`);
  }
});
// audit r10 (reviewer SDK L): the duplicate scan is bounded; past the bound it refuses (a person may add --again)
test("send: a queue longer than the duplicate check reads is refused unless --again", async () => {
  const args = ["send", "--to", `${pk(9).toBase58()}:0.5`];
  const t = deps(chain({ head: 1n, last: 1n + DUP_SCAN_MAX }), base);
  assert.equal(await runCli(args, t.d), 1);
  assert.match(t.out.join("\n"), /more than the duplicate check reads \(4096\)/);
  const ok = deps(chain({ head: 1n, last: DUP_SCAN_MAX }), base);
  assert.equal(await runCli(args, ok.d), 0, ok.out.join("\n"));
});
// audit r6 (reviewers client M): a refusal's vault program error number is printed
test("send --yes refused by the node: the vault program's error number in the output", async () => {
  const t = deps(chain(), base);
  const { SendTransactionError } = await import("@solana/web3.js");
  t.d.key = async () => ({ publicKey: agent, sendV1: async () => { throw new Error("no v1 here"); },
    send: async () => { throw new SendTransactionError({ action: "simulate", signature: "", transactionMessage: "Transaction simulation failed", logs: ["Program 71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK failed: custom program error: 0x4b"] }); } });
  assert.equal(await runCli(["send", "--to", `${pk(9).toBase58()}:0.5`, "--yes"], t.d), 1);
  assert.match(t.out.at(-1)!, /\(vault program error 75\)$/);
});
// audit r6 (reviewer SDK L, reviewer client L): a multi-transaction send that fails part-way names what landed and what to do
test("sendAll: a later transaction fails: the ones that landed and the hint", async () => {
  const t = deps(chain(), base);
  let n = 0;
  t.d.key = async () => ({ publicKey: agent, sendV1: async () => { throw new Error("no v1 here"); }, send: async () => { if (n++) throw new Error("expired"); return ["S1"]; } });
  const f = { v1: false, bytes: 1 } as never;
  await assert.rejects(sendAll(t.d, agent, [[], []] as never, [f, f], "cancel it with cancel --idx 7"), /^Error: expired \(after 1 transaction\(s\) that landed: S1; cancel it with cancel --idx 7\)$/);
  // audit r9 (reviewer client L): the last one's fate unknown: check it before cancelling; failed on chain: the hint as before
  for (const [thrown, want] of [
    [Object.assign(new Error("check S2 in an explorer"), { sig: "S2" }), /S1; transaction S2 may still land: check it in an explorer before acting \(if it did not: cancel it/],
    [Object.assign(new Error("transaction S2 failed on chain"), { sig: "S2", failedOnChain: true }), /S1; cancel it with cancel --idx 7\)$/],
  ] as const) {
    n = 0;
    t.d.key = async () => ({ publicKey: agent, sendV1: async () => { throw new Error("no v1 here"); }, send: async () => { if (n++) throw thrown; return ["S1"]; } });
    await assert.rejects(sendAll(t.d, agent, [[], []] as never, [f, f], "cancel it with cancel --idx 7"), want);
  }
});

test("role settings: execute-only may not propose; propose-only may not execute", async () => {
  const ex = deps(chain(), { ...base, role: "execute" });
  assert.equal(await runCli(["send", "--to", `${pk(9).toBase58()}:1`, "--yes"], ex.d), 1);
  assert.match(ex.out.join("\n"), /role "execute" may not propose/);
  assert.equal(ex.keyAsked(), 0);
  const pr = deps(chain({ head: 1n, last: 1n }), base);
  assert.equal(await runCli(["execute", "--yes"], pr.d), 1);
  assert.match(pr.out.join("\n"), /role "propose" may not execute/);
  assert.equal(pr.keyAsked(), 0);
});

test("a role cannot be widened from the command line", async () => {
  const t = deps(chain(), base);
  assert.equal(await runCli(["execute", "--role", "propose-execute"], t.d), 1);
  assert.match(t.out.join("\n"), /unknown option --role/);
});

test("unlisted proposer: refused before any rent is spent", async () => {
  const t = deps(chain({ listed: false }), base);
  assert.equal(await runCli(["send", "--to", `${pk(9).toBase58()}:1`, "--yes"], t.d), 1);
  assert.match(t.out.join("\n"), /not on this vault's proposer list/);
  assert.equal(t.sent.length, 0);
});

test("status prints the v5 vault", async () => {
  const t = deps(chain({ head: 3n, last: 4n }), base);
  assert.equal(await runCli(["status"], t.d), 0);
  const s = t.out.join("\n");
  assert.match(s, /1 of 2/);
  assert.match(s, /head #3, last #4/);
  assert.match(s, /role: propose/);
});

test("unknown command prints the list and fails", async () => {
  const t = deps(chain(), base);
  assert.equal(await runCli(["nope"], t.d), 1);
  assert.match(t.out.join("\n"), /commands:/);
});

// audit r5 (reviewer client M): the CLI reads a mint's layout; the Token-2022 extension refusal is for payments only
test("mintInfo: a token account is not a mint; an extension mint is refused for a payment, not for a swap", async () => {
  const mintData = (len: number, type?: number) => { const d = Buffer.alloc(len); d[44] = 6; d[45] = 1; if (type !== undefined) d[165] = type; return d; };
  const acct = pk(0x61), ext = pk(0x62), uninit = pk(0x63);
  const run = async (args: string[], k: PublicKey, data: Buffer, owner: PublicKey) => {
    const a = chain(); a.set(k.toBase58(), { data, owner, lamports: 1 });
    const t = deps(a, base); const code = await runCli(args, t.d); return { code, text: t.out.join("\n") };
  };
  const send = (k: PublicKey) => ["send", "--mint", k.toBase58(), "--to", `${pk(9).toBase58()}:1`];
  for (const [k, data, owner] of [[acct, Buffer.alloc(165, 1), sdk.TOKEN_PROGRAM], [acct, mintData(170, 2), sdk.TOKEN_2022_PROGRAM], [uninit, Buffer.alloc(82), sdk.TOKEN_PROGRAM]] as const) {
    const r = await run(send(k), k, data, owner);
    assert.equal(r.code, 1); assert.match(r.text, /is not a token mint/);
  }
  const r = await run(send(ext), ext, mintData(200, 1), sdk.TOKEN_2022_PROGRAM);
  assert.equal(r.code, 1); assert.match(r.text, /Token-2022 mint with extensions/);
  const s = await run(["swap", "--sell", ext.toBase58(), "--buy", sdk.NATIVE_MINT.toBase58(), "--amount", "1", "--min-out", "5"], ext, mintData(200, 1), sdk.TOKEN_2022_PROGRAM);
  assert.doesNotMatch(s.text, /not a token mint|mint with extensions/);
  assert.match(s.text, /swap 1 /);
});
