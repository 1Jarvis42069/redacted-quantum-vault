// V7 7.8 note-tree rollover in the relayer: the tree opener (op 65 from the rent wallet), the admission check of the
// plan's routing and the last slots, the one retry after Custom 194, and the rent wallet's own Keychain entry.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, Transaction, type Connection } from "@solana/web3.js";
import {
  CONFIG_FEE_DEST_OFF, NOTETREE_BYTES, NT_CAP_OFF, NT_ID_OFF, NT_STANDBY_OFF, POOL_ACTIVE_OFF, PoolError, decodeV1Transaction, notetreePda, planDigest, poolPda, publicFromSetupInput,
} from "@redacted-usd/pool-sdk";
import { RENT_WALLET_MARGIN_LAMPORTS, TREE_OPENER_FAILS_ALERT, createTreeOpener } from "../src/tree-opener.ts";
import { TREE_WAIT_MARGIN, precheck } from "../src/admission.ts";
import { stream } from "../src/send.ts";
import { loadRentKeypair } from "../src/config.ts";
import { mockChain, upload } from "./chain-mock.ts";
import { fixture, PROGRAM } from "./fixtures.ts";

const is = (code: string, re?: RegExp) => (e: unknown) => e instanceof PoolError && e.code === code && (!re || re.test(e.message));
const rentOf = (n: number) => (n + 128) * 6960;

function treeAcct(id: number, next: number, cap: number, standby = false): Buffer {
  const t = Buffer.alloc(NOTETREE_BYTES);
  t[0] = 1; t[1] = 20; t.writeUInt16LE(256, 2); t.writeUInt32LE(next, 4);
  t.writeUInt32LE(id, NT_ID_OFF); t.writeUInt32LE(cap, NT_CAP_OFF); t[NT_STANDBY_OFF] = standby ? 1 : 0;
  return t;
}
function poolAcct(active: number): Buffer {
  const p = Buffer.alloc(104); p[0] = 1; p.writeUInt32LE(active, POOL_ACTIVE_OFF); return p;
}

/** A chain of one pool and its trees; `balance` is the rent wallet's. */
function world(o: { active?: number; next: number; cap?: number; standby?: boolean; balance?: bigint }) {
  const active = o.active ?? 0, cap = o.cap ?? 1000;
  const accts = new Map<string, Buffer>([[poolPda(PROGRAM).toBase58(), poolAcct(active)], [notetreePda(PROGRAM, active).toBase58(), treeAcct(active, o.next, cap, o.standby)]]);
  const state = { balance: o.balance ?? 1_000_000_000n };
  const connection = {
    getAccountInfo: async (k: PublicKey) => { const d = accts.get(k.toBase58()); return d ? { data: d, owner: PROGRAM, lamports: 1, executable: false } : null; },
    getBalance: async () => Number(state.balance),
    getMinimumBalanceForRentExemption: async (n: number) => rentOf(n),
  } as unknown as Connection;
  return { connection, accts, state, setStandby: () => { accts.get(notetreePda(PROGRAM, active).toBase58())![NT_STANDBY_OFF] = 1; } };
}

test("tree opener: nothing below 60%; at 60% one op 65 in its own transaction, signed by the rent wallet; open is a no-op", async () => {
  const rent = Keypair.generate(), sent: { tx: Transaction; signer: Keypair }[] = [], alerts: string[] = [];
  const send = async (tx: Transaction, signer: Keypair) => { sent.push({ tx, signer }); return "sig"; };
  const below = world({ next: 599 });
  assert.equal(await createTreeOpener({ connection: below.connection, programId: PROGRAM, rentKeypair: rent, onAlert: (a) => alerts.push(a.code), send }).ensure(), "not-needed");
  assert.equal(sent.length, 0);
  const at = world({ active: 2, next: 600 });
  assert.equal(await createTreeOpener({ connection: at.connection, programId: PROGRAM, rentKeypair: rent, onAlert: (a) => alerts.push(a.code), send }).ensure(), "opened");
  assert.equal(sent.length, 1);
  const ix = sent[0]!.tx.instructions;
  assert.equal(ix.length, 1, "op 65 alone"); assert.equal(ix[0]!.data[0], 65);
  assert.ok(ix[0]!.keys[0]!.pubkey.equals(rent.publicKey)); assert.ok(sent[0]!.signer === rent);
  assert.ok(ix[0]!.keys[3]!.pubkey.equals(notetreePda(PROGRAM, 3)));
  const open = world({ next: 999, standby: true });
  assert.equal(await createTreeOpener({ connection: open.connection, programId: PROGRAM, rentKeypair: rent, onAlert: (a) => alerts.push(a.code), send }).ensure(), "open");
  assert.equal(sent.length, 1);
  assert.deepEqual(alerts, []);
});

test("tree opener: Custom 200/201 after a race re-reads and is done; other failures alert at the 3rd in a row only", async () => {
  const rent = Keypair.generate(), alerts: string[] = [];
  for (const code of [200, 201]) {
    const w = world({ next: 700 });
    const o = createTreeOpener({ connection: w.connection, programId: PROGRAM, rentKeypair: rent, onAlert: (a) => alerts.push(a.code),
      send: async () => { w.setStandby(); throw new PoolError("OPEN_TREE", "lost the race", code); } });
    assert.equal(await o.ensure(), "open", String(code));
    assert.equal(o.consecutiveFailures, 0);
  }
  const w = world({ next: 700 });
  const o = createTreeOpener({ connection: w.connection, programId: PROGRAM, rentKeypair: rent, onAlert: (a) => alerts.push(a.code),
    send: async () => { throw new PoolError("OPEN_TREE", "not allowed", 200); } });
  for (let i = 1; i <= TREE_OPENER_FAILS_ALERT + 1; i++) {
    await o.crank();
    assert.equal(o.consecutiveFailures, i);
    assert.deepEqual(alerts, i >= TREE_OPENER_FAILS_ALERT ? ["TREE_OPEN_FAILED"] : [], `after ${i}`);
  }
  await assert.rejects(createTreeOpener({ connection: w.connection, programId: PROGRAM, rentKeypair: null, onAlert: () => undefined }).ensure(), is("RENT_WALLET_MISSING"));
});

test("tree opener: never spends the rent wallet below its own rent-exempt minimum plus the margin; low balance alerts once", async () => {
  const rent = Keypair.generate(), alerts: string[] = [];
  let sends = 0;
  const need = BigInt(rentOf(NOTETREE_BYTES) + rentOf(0)) + RENT_WALLET_MARGIN_LAMPORTS;
  const w = world({ next: 700, balance: need - 1n });
  const o = createTreeOpener({ connection: w.connection, programId: PROGRAM, rentKeypair: rent, onAlert: (a) => alerts.push(a.code), send: async () => { sends++; return "s"; } });
  await assert.rejects(o.ensure(), is("RENT_WALLET_LOW", /Nothing was sent/));
  assert.equal(sends, 0);
  await o.crank();
  assert.deepEqual(alerts, ["RENT_WALLET_LOW"], "the low balance alerts once, not per run");
  w.state.balance = need;
  assert.equal(await o.ensure(), "opened");
  assert.equal(sends, 1);
  // Below the operator's 0.0267 SOL floor, or below twice what one open needs (relayer2 I2), the wallet alerts.
  const quiet = world({ next: 10, balance: 2n * need });
  const q: string[] = [];
  await createTreeOpener({ connection: quiet.connection, programId: PROGRAM, rentKeypair: rent, onAlert: (a) => q.push(a.code) }).ensure();
  assert.equal(q.length, 0, "a wallet with two opens' worth says nothing");
  const one = world({ next: 10, balance: 2n * need - 1n });
  await createTreeOpener({ connection: one.connection, programId: PROGRAM, rentKeypair: rent, onAlert: (a) => q.push(a.code) }).ensure();
  assert.deepEqual(q, ["RENT_WALLET_LOW"], "one open's worth (or a little more) already alerts");
});

test("admission: a plan for another active tree or fee wallet is refused; near the last slot the opener runs, and without it the job waits", async () => {
  const kp = Keypair.generate(), c = mockChain(kp);
  const b = fixture(), { session } = upload(kp, b), st = publicFromSetupInput(b.setupInput);
  await precheck(c.connection, session, st, 1120560n);
  c.pool.writeUInt32LE(1, POOL_ACTIVE_OFF);
  await assert.rejects(precheck(c.connection, session, st, 1120560n), is("TREE_ROUTING_STALE"));
  c.pool.writeUInt32LE(0, POOL_ACTIVE_OFF);
  c.cfg.fill(7, 181, 213);
  await assert.rejects(precheck(c.connection, session, st, 1120560n), is("TREE_ROUTING_STALE"), "an op 66 landed after planning");
  c.cfg.fill(0, 181, 213);
  // 60% of a 1000-slot tree: the opener is asked; a failing opener does not stop the job this far from the end.
  c.tree.writeUInt32LE(1000, NT_CAP_OFF); c.tree.writeUInt32LE(600, 4);
  let asked = 0;
  await precheck(c.connection, session, st, 1120560n, { openNextTree: async () => { asked++; throw new Error("no rent wallet"); } });
  assert.equal(asked, 1);
  c.tree.writeUInt32LE(1000 - TREE_WAIT_MARGIN, 4);
  await assert.rejects(precheck(c.connection, session, st, 1120560n, { openNextTree: async () => { throw new Error("down"); } }), is("TREE_ROLLOVER_WAIT"));
  await assert.rejects(precheck(c.connection, session, st, 1120560n), is("TREE_ROLLOVER_WAIT"), "no opener at all");
  await precheck(c.connection, session, st, 1120560n, { openNextTree: async () => "opened" });
  c.tree[NT_STANDBY_OFF] = 1;
  asked = 0;
  await precheck(c.connection, session, st, 1120560n, { openNextTree: async () => { asked++; } });
  assert.equal(asked, 0, "next tree open: nothing to do");
});

test("stream: Custom 194 on the payout opens the next tree and sends the same step once more; a second 194 waits (reviewer r29 F1)", async () => {
  for (const [fails, want] of [[1, "done"], [2, "wait"]] as const) {
    const kp = Keypair.generate();
    const c = mockChain(kp, (op, n) => (op === 41 && n < fails ? { err: { InstructionError: [0, { Custom: 194 }] } } : "ok"));
    const { session } = upload(kp);
    let opened = 0;
    const run = stream({ connection: c.connection, session, keypair: kp, save: () => undefined, closed: () => false, pollMs: 0, noRaceCheck: true, openNextTree: async () => { opened++; } });
    if (want === "done") {
      assert.equal((await run).end, "done");
    } else {
      const r = await run;
      assert.equal(r.end, "wait");
      assert.equal(r.end === "wait" && r.code, "NEXT_TREE_MISSING");
    }
    assert.equal(opened, 1, `${fails}: one open`);
    assert.equal(c.sends.filter((s) => s.op === 41).length, 2, "op 41 sent twice at most");
  }
});

test("config (r29b L1): a malformed key never echoes its text, from the Keychain or the localnet secret", () => {
  const SENTINEL = "NOT-A-SECRET-sentinel-7f3a";
  for (const raw of [`[1,2,${SENTINEL}`, `{"k":"${SENTINEL}"}`, `"${SENTINEL}"`, JSON.stringify(new Array(64).fill(SENTINEL)), JSON.stringify(new Array(64).fill(300)), JSON.stringify(new Array(63).fill(1))]) {
    for (const load of [() => loadRentKeypair({}, false, "test-service", () => raw), () => loadRentKeypair({ RELAYER_LOCALNET_RENT_SECRET: raw }, true, "test-service")]) {
      try { load(); assert.fail("must throw"); } catch (e) {
        assert.equal((e as { code?: string }).code, "RELAY_CONFIG", raw.slice(0, 20));
        assert.ok(!String((e as Error).message).includes(SENTINEL) && !String((e as Error).stack).includes(SENTINEL), "no key text in the message or stack");
        assert.equal((e as { cause?: unknown }).cause, undefined);
      }
    }
  }
});

test("config: the rent wallet is its own Keychain account; the localnet secret only on localnet", () => {
  const secret = JSON.stringify([...Keypair.generate().secretKey]);
  assert.ok(loadRentKeypair({ RELAYER_LOCALNET_RENT_SECRET: secret }, true, "test-service"));
  assert.throws(() => loadRentKeypair({ RELAYER_LOCALNET_RENT_SECRET: secret }, false, "test-service"), is("RELAY_CONFIG", /local validator only/));
  assert.equal(loadRentKeypair({}, true, "test-service", () => { throw new Error("must not read"); }), null);
  const asked: string[] = [];
  const k = loadRentKeypair({}, false, "test-service", (s, a) => { asked.push(`${s}/${a}`); return secret; });
  assert.ok(k); assert.deepEqual(asked, ["test-service/pool-rent-wallet"]);
  loadRentKeypair({ RELAYER_RENT_KEYCHAIN_ACCOUNT: "other" }, false, "svc", (s, a) => { asked.push(`${s}/${a}`); return secret; });
  assert.equal(asked[1], "svc/other");
});

test("stream: the pool rolls to tree 1 and sets a fee wallet between op 40 and op 41; the payout is re-planned and lands", async () => {
  const FEE = new PublicKey(new Uint8Array(32).fill(0x44));
  for (const reroute of [true, false]) {
    const kp = Keypair.generate();
    let c!: ReturnType<typeof mockChain>;
    // lifecycle.rs op 41 guard: a[12] must be Pool.active (199), a[14] Config's fee wallet while one is set (198).
    c = mockChain(kp, (op, n, raw) => {
      if (op === 40 && n === 0) { c.pool.writeUInt32LE(1, POOL_ACTIVE_OFF); FEE.toBuffer().copy(c.cfg, CONFIG_FEE_DEST_OFF); }
      if (op !== 41) return "ok";
      const d = decodeV1Transaction(raw), ix = d.instructions.find((x) => x.data[0] === 41)!, key = (k: number) => d.addresses[ix.accounts[k]!]!;
      if (!key(12).equals(notetreePda(PROGRAM, c.pool.readUInt32LE(POOL_ACTIVE_OFF)))) return { err: { InstructionError: [0, { Custom: 199 }] } };
      if (ix.accounts.length !== 16 || !key(14).equals(FEE)) return { err: { InstructionError: [0, { Custom: 198 }] } };
      return "ok";
    });
    const { session } = upload(kp);
    let saved = session;
    const run = stream({ connection: c.connection, session, keypair: kp, save: (s) => { saved = s; }, closed: () => false, pollMs: 0, noRaceCheck: true, reroute });
    if (reroute) {
      const r = await run;
      assert.equal(r.end, "done");
      assert.deepEqual(saved.reroute, { active: 1, feeWallet: FEE.toBase58() });
      assert.equal(planDigest(saved), planDigest(session), "the admitted plan digest is kept");
      assert.equal(c.sends.filter((s) => s.op === 41).length, 2, "the refused payout and the re-planned one");
    } else {
      // reviewer r29 F1: without a re-plan the 199 is a wait (op 40 landed: ending would forfeit the stake), not an error.
      const r = await run;
      assert.deepEqual([r.end, r.end === "wait" && r.code], ["wait", "NOT_ACTIVE_TREE"]);
      assert.equal(c.sends.filter((s) => s.op === 41).length, 1);
    }
  }
});

test("reviewer r29 F1: op 41 refused 199 while the routing read lags: the job waits, no op 45", async () => {
  const { createRelayer } = await import("../src/service.ts");
  const { Journal } = await import("../src/journal.ts");
  const { mkdtempSync } = await import("node:fs"); const { tmpdir } = await import("node:os"); const { join } = await import("node:path");
  const { publicOf } = await import("./chain-mock.ts");
  for (const [code, rent] of [[199, true], [198, true], [194, false]] as const) {
    const kp = Keypair.generate();
    const c = mockChain(kp, (op) => (op === 41 ? { err: { InstructionError: [0, { Custom: code }] } } : "ok"));
    const seenMin: unknown[] = [];
    const read = c.connection.getMultipleAccountsInfo.bind(c.connection);
    const connection = { ...c.connection, getMultipleAccountsInfo: async (k: PublicKey[], cfg?: unknown) => { seenMin.push(cfg); return read(k); } } as unknown as Connection;
    const r = await createRelayer({ connection, keypair: kp, programId: PROGRAM, journal: new Journal(mkdtempSync(join(tmpdir(), "f1-"))), verify: async () => ({ public: publicOf() }),
      pollMs: 1, retryMs: 5, rentKeypair: rent ? Keypair.generate() : null, treeOpenerMs: 0 });
    try {
      const { jobId } = await r.submit(upload(kp).body);
      for (let i = 0; i < 400 && c.sends.filter((s) => s.op === 41).length < 3; i++) await new Promise((res) => setTimeout(res, 2));
      const st = r.status(jobId);
      assert.ok(st.state === "waiting" || st.state === "streaming", `${code}: ${st.state} ${st.code}`);
      assert.ok(c.sends.filter((s) => s.op === 41).length >= 2, `${code}: the payout is tried again`);
      assert.equal(c.sends.filter((s) => s.op === 45).length, 0, `${code}: no op 45 (the stake is not forfeited)`);
      if (code !== 194) assert.ok(seenMin.some((x) => typeof x === "object" && x !== null && "commitment" in x), `${code}: the routing read names a context slot`);
    } finally { r.close(); }
  }
});

test("reviewer r29 F2: a refusal seen only at processed is not acted on; the stream waits for it to be confirmed", async () => {
  const kp = Keypair.generate();
  const c = mockChain(kp, (op) => (op === 41 ? { err: { InstructionError: [0, { Custom: 199 }] } } : "ok"));
  const real = c.connection.getSignatureStatuses.bind(c.connection);
  let downgraded = 0;
  const connection = { ...c.connection, getSignatureStatuses: async (sigs: string[], o?: unknown) => {
    const r = await real(sigs, o as never);
    return { ...r, value: r.value.map((st) => (st?.err && downgraded < 3 ? (downgraded++, { ...st, confirmationStatus: "processed" as const }) : st)) };
  } } as unknown as Connection;
  const { session } = upload(kp);
  const r = await stream({ connection, session, keypair: kp, save: () => undefined, closed: () => false, pollMs: 0, noRaceCheck: true });
  assert.equal(r.end, "wait");
  assert.equal(downgraded, 3, "three processed reads passed before the confirmed refusal decided");
  assert.equal(new Set(c.sends.filter((s) => s.op === 41).map((s) => s.sig)).size, 1, "the same bytes (rebroadcast), never re-signed while only processed");
});

test("reviewer r29 F4: concurrent ensure() calls share one op 65; a caller waits at most waitMs, and the open goes on", { timeout: 5_000 }, async () => {
  const rent = Keypair.generate(), w = world({ next: 600 });
  let sends = 0, release!: () => void;
  const gate = new Promise<void>((res) => { release = res; });
  const send = async () => { sends++; await gate; w.setStandby(); return "sig"; };
  const op = createTreeOpener({ connection: w.connection, programId: PROGRAM, rentKeypair: rent, onAlert: () => undefined, send, waitMs: 30 });
  const both = await Promise.allSettled([op.ensure(), op.ensure(), op.crank()]);
  assert.equal(sends, 1, "one op 65 for all callers");
  assert.ok(both.slice(0, 2).every((r) => r.status === "rejected" && is("TREE_OPEN_TIMEOUT")(r.reason)), "each caller is bounded");
  assert.equal(op.consecutiveFailures, 0, "a caller's timeout is not an open failure");
  release();
  await new Promise((res) => setTimeout(res, 5));
  assert.equal(await op.ensure(), "open", "the open went on; the next call sees the standby tree");
  assert.equal(sends, 1);
});

test("relayer2 L2: the default op 65 send confirms by polling statuses, never confirmTransaction (no websocket)", async () => {
  const rent = Keypair.generate(), w = world({ next: 600 });
  let polls = 0;
  const statuses = [null, null, { err: null, confirmationStatus: "confirmed" }];
  const connection = { ...w.connection,
    getLatestBlockhash: async () => ({ blockhash: new PublicKey(new Uint8Array(32).fill(9)).toBase58(), lastValidBlockHeight: 100 }),
    sendRawTransaction: async () => "sig65",
    getSignatureStatuses: async () => ({ value: [statuses[Math.min(polls++, 2)]] }),
    getBlockHeight: async () => 1,
    confirmTransaction: async () => { throw new Error("websocket path used"); },
  } as unknown as Connection;
  assert.equal(await createTreeOpener({ connection, programId: PROGRAM, rentKeypair: rent, onAlert: () => undefined, confirmPollMs: 1 }).ensure(), "opened");
  assert.equal(polls, 3);
  const expired = { ...connection, getSignatureStatuses: async () => ({ value: [null] }), getBlockHeight: async () => 101 } as unknown as Connection;
  await assert.rejects(createTreeOpener({ connection: expired, programId: PROGRAM, rentKeypair: rent, onAlert: () => undefined, confirmPollMs: 1 }).ensure(), is("TREE_OPEN_EXPIRED"));
});
