// X-1 (audit round 1, section C): the agent's budget capped value, never the number of one-time keys. The key store
// now (a) asks at the desktop once the seat is low on keys, (b) keeps the last key for the seat's own renewal, and
// (c) caps the unattended signatures per 24 h. Test keys and a fake chain only.
import { test, mock } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as sdk from "../../vault-sdk/src/index.ts";
import * as wots from "../../../apps/web/lib/pq-wots16.ts";
import * as v4 from "../../../apps/web/lib/pq-vault-v4.ts";
import { startDaemon, UNATTENDED_MAX_PER_DAY } from "../src/daemon.ts";
import { restore } from "../src/restore.ts";
import { request } from "../src/client.ts";
import { chainLinks, openChain, readState } from "../src/store.ts";

const SEAT = 1, SOL = sdk.NATIVE_MINT.toBase58();
const config = sdk.configPda(new Uint8Array(32).fill(0x61)), vault = sdk.vaultPda(config), CFG = config.toBase58();
const fill = (v: number) => new Uint8Array(32).fill(v);
const sha = (b: Uint8Array) => new Uint8Array(createHash("sha256").update(b).digest());
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

/** A store of `n` keys with a budget that fits every test payment; the fake chain holds what the test puts on it. */
async function store(n: number, opts?: { rentView?: (bytes: number) => Promise<number | bigint | null> }) {
  const dir = mkdtempSync(join(tmpdir(), "keyd-x1-")), key = randomBytes(32);
  await restore({ dir, config: CFG, seat: SEAT, keys: n, shared: true, keySource: async () => key });
  const links = chainLinks(openChain(dir, key, CFG, SEAT).seed, n);
  const props = new Map<bigint, sdk.Proposal5View>(), payloads = new Map<string, Uint8Array>(), asks: string[] = [], balances = new Map<string, bigint>();
  let at = 0, answer = true, hw: number | null = null, hold: Promise<void> | null = null;
  const put = (idx: bigint, kind: number, klass: number, payload: Uint8Array, declaration: { asset: sdk.PublicKey; amount: bigint }[]) => {
    const buffer = new sdk.PublicKey(sha(sdk.cat(payload, sdk.u64(idx))));
    payloads.set(buffer.toBase58(), payload);
    props.set(idx, { idx, lane: (idx & sdk.LANE_BIT) !== 0n, kind, status: sdk.STATUS_ACTIVE, count: 1, bitmap: 1, vetoes: 0, timeLockSecs: 0, bufLen: 1, bufWritten: 1,
      createdAt: 0n, validUntil: 2_000_000_000n, thresholdAt: 0n, lastApproval: 0n, config, proposer: config, buffer, payloadHash: sha(payload),
      version: 5, admission: "queue", admissionSlot: 0, agentTargets: 0, klass, extrasUsed: 0, epoch: 1, vetoedAt: 0n, declaration } as sdk.Proposal5View);
    return sha(payload);
  };
  const start = () => startDaemon({ dir, config: CFG, seat: SEAT, keySource: async () => key, highWater: { read: async () => hw, write: (i) => { hw = i; } },
    chainView: async () => links[at]!, confirm: async (s) => { asks.push(s); return answer; },
    proposalView: async (i) => props.get(i) ?? null, payloadView: async (b) => { await hold; return payloads.get(b.toBase58()) ?? null; },
    balanceView: async (k) => balances.get(k.toBase58()) ?? 0n,
    ...(opts?.rentView ? { rentView: opts.rentView } : {}) });
  const t = { d: await start() };
  await request(join(dir, "ui.sock"), { op: "set-budget", budget: { [SOL]: { perProposal: "1000", perDay: "1000000" } } });
  asks.length = 0;
  /** `key`: the one-time key the message is made for (default: the seat's current one). */
  const vote = (o: { action: number; kind: number; idx: bigint; hash: Uint8Array; key?: number; until?: bigint }) => sdk.voteMessage({ action: o.action, kind: o.kind, idx: o.idx, payloadHash: o.hash, config, vault, cluster: 0, epoch: 1, digest: fill(7),
    validUntil: o.until ?? 2_000_000_000n, seat: SEAT, seatEpoch: o.key ?? at, next: links[(o.key ?? at) + 1]! });
  /** An approval of queue proposal `idx`: a 1-lamport payment to a recipient of its own, inside the budget. */
  const pay = (idx: bigint, action: number = sdk.ACTION_APPROVE, key?: number) => {
    const to = new sdk.PublicKey(sha(sdk.u64(idx)));
    const { payload } = sdk.encodeExecPayload5(vault, [new sdk.TransactionInstruction({ programId: sdk.SYSTEM_PROGRAM, keys: [{ pubkey: vault, isSigner: true, isWritable: true }, { pubkey: to, isSigner: false, isWritable: true }],
      data: Buffer.concat([Buffer.from([2, 0, 0, 0]), Buffer.from(sdk.u64(1n))]) })], { declare: new Map([[SOL, 1n]]) });
    return vote({ action, kind: sdk.KIND_EXEC, idx, key, hash: put(idx, sdk.KIND_EXEC, sdk.CLASS_PAYMENT, payload, [{ asset: sdk.NATIVE_MINT, amount: 1n }]) });
  };
  /** The change restore gives: this seat removed and seated anew with a fresh chain's first link. */
  const renewal = (seat = SEAT) => sdk.encodeConfigChange({ members: { remove: 1 << seat, add: [{ seat, link: fill(0xab), role: "human", shared: true }] } });
  const open = (change: Uint8Array) => vote({ action: sdk.ACTION_OPEN_CONFIG, kind: sdk.KIND_CONFIG, idx: 0n, hash: sha(change), until: BigInt(Math.floor(Date.now() / 1000) + 86_400) });
  const approveConfig = (idx: bigint, change: Uint8Array) => vote({ action: sdk.ACTION_APPROVE, kind: sdk.KIND_CONFIG, idx, hash: put(idx, sdk.KIND_CONFIG, sdk.CLASS_NONE, change, []) });
  const sign = async (origin: "ui" | "agent", m: Uint8Array, extra: object = {}) => {
    const r = await request(join(dir, `${origin}.sock`), { op: "sign", message: hex(m), ...extra });
    const sig = new Uint8Array(Buffer.from(String(r.signature), "hex"));
    assert.ok(Buffer.compare(Buffer.from(v4.seatLink(wots.recoverLeaf(sig, m), links[at + 1]!)), Buffer.from(links[at]!)) === 0, `a signature of key ${at}`);
    return r;
  };
  /** owner 12-12 key reserve: an approval of `ixs` as an exec proposal (not a payment class). */
  const approveExec = (idx: bigint, ixs: sdk.TransactionInstruction[]) => vote({ action: sdk.ACTION_APPROVE, kind: sdk.KIND_EXEC, idx,
    hash: put(idx, sdk.KIND_EXEC, sdk.CLASS_NONE, sdk.encodeExecPayload5(vault, ixs, { declare: new Map([[SOL, 1n << 40n]]) }).payload, [{ asset: sdk.NATIVE_MINT, amount: 1n << 40n }]) });
  return Object.assign(t, { dir, asks, links, vote, pay, renewal, open, approveConfig, approveExec, sign, n, balances,
    /** The seat's on-chain link moves to key `i`: n - i keys are left. */
    land: (i: number) => { at = i; }, landNext: () => { at++; }, left: () => n - at,
    setAnswer: (a: boolean) => { answer = a; }, setHold: (p: Promise<void> | null) => { hold = p; },
    restart: async () => { await t.d.close(); t.d = await start(); },
    status: () => request(join(dir, "agent.sock"), { op: "status" }) });
}

test("x1_low_keys_ask_at_the_desktop: from max(1, min(16, n/8)) keys left an in-budget agent payment is no longer unattended", async () => {
  const t = await store(256); // low = 16 (owner 12-12: above the key reserve of 10)
  try {
    t.setAnswer(false); // every desktop ask is declined: a signature below went through unattended
    t.land(239); // 17 left
    assert.equal((await t.sign("agent", t.pay(1n))).via, "budget", "17 keys left: unattended as before");
    assert.equal(t.asks.length, 0);
    assert.equal((await t.status()).keysLow, false);
    t.land(240); // 16 left
    await assert.rejects(t.sign("agent", t.pay(2n)), /declined at the desktop/, "16 keys left: the desktop is asked");
    assert.equal(t.asks.length, 1);
    assert.match(t.asks[0]!, /^Your agent asks: ⚠ 16 one-time keys left on this seat/, "the warning comes first");
    assert.match(t.asks[0]!, /pays 1 lamports to /, "and the payment is still shown");
    const st = await t.status();
    assert.deepEqual([st.keysLeft, st.keysLow], [16, true], "status says the seat is low");
    t.setAnswer(true);
    assert.equal((await t.sign("agent", t.pay(2n))).via, "tap", "allowed at the desktop: signed");
    // the desktop UI's own requests carry the warning too (C1-04)
    t.landNext();
    await t.sign("ui", t.pay(3n));
    assert.match(t.asks.at(-1)!, /^A program on this computer asks \(the desktop UI socket;[^)]*\): ⚠ 15 one-time keys left on this seat/);
  } finally { await t.d.close(); }
});

test("x1_low_keys_checked_again_under_the_lock: the seat moving into the low range while a request waits refuses it", async () => {
  const t = await store(256);
  try {
    t.setAnswer(false);
    t.land(239); // 17 left when the request is read
    let release!: () => void;
    t.setHold(new Promise<void>((r) => { release = r; }));
    // made for key 240 (16 left), asked while the store is at key 239: unattended is decided at 17 left
    const m = t.pay(1n, sdk.ACTION_APPROVE, 240), req = request(join(t.dir, "agent.sock"), { op: "sign", message: hex(m) });
    await new Promise((r) => setTimeout(r, 150)); // the request now waits on the payload read
    t.land(240); // the seat moves to key 240 before the request reaches the lock
    release();
    await assert.rejects(req, /one-time keys moved while this request waited/);
    assert.equal(t.asks.length, 0);
    assert.equal(readState(t.dir).pending, null, "nothing was reserved");
  } finally { await t.d.close(); }
});

test("x1_last_key_is_kept_for_the_seats_own_renewal: every other message is refused from both sockets", async () => {
  const t = await store(6); // low = max(1, 0) = 1: a chain under 8 keys is still guarded
  try {
    t.land(5); // 1 left
    const last = /last one-time key/;
    await assert.rejects(t.sign("agent", t.pay(1n)), last, "an in-budget agent payment");
    await assert.rejects(t.sign("agent", t.pay(1n), { lastKey: true }), last, "the agent cannot ask for the override");
    await assert.rejects(t.sign("ui", t.pay(1n)), last, "the desktop UI's approval");
    await assert.rejects(t.sign("ui", t.pay(1n, sdk.ACTION_VETO)), last, "a veto");
    await assert.rejects(t.sign("ui", sdk.burnMessage({ config, vault, cluster: 0, seat: SEAT, seatEpoch: 5, next: t.links[6]! })), last, "a burn");
    const other = t.renewal(2);
    await assert.rejects(t.sign("ui", t.open(other), { change: hex(other) }), last, "a settings change that seats another seat anew");
    const drop = sdk.encodeConfigChange({ members: { remove: 1 << SEAT, add: [] } });
    await assert.rejects(t.sign("ui", t.open(drop), { change: hex(drop) }), last, "a settings change that only removes this seat");
    const addOnly = sdk.encodeConfigChange({ members: { remove: 0, add: [{ seat: SEAT, link: fill(0xab), role: "human", shared: true }] } });
    await assert.rejects(t.sign("ui", t.open(addOnly), { change: hex(addOnly) }), last, "a settings change that adds this seat without removing it");
    const own = t.renewal();
    await assert.rejects(t.sign("ui", t.open(drop), { change: hex(own) }), last, "a renewal handed over beside a message that signs another change");
    assert.equal(t.asks.length, 0, "refused before anything is asked");
    assert.equal(readState(t.dir).pending, null, "the key is still there");
    // the seat's own renewal: asked, with LAST KEY first, and signed
    const ch = t.renewal();
    const r = await t.sign("ui", t.open(ch), { change: hex(ch) });
    assert.equal(r.index, 5);
    assert.match(t.asks[0]!, /^A program on this computer asks \(the desktop UI socket;[^)]*\): ⚠ LAST KEY of this seat, used here for the seat's own renewal/);
    assert.match(t.asks[0]!, /OPEN A SETTINGS CHANGE/);
  } finally { await t.d.close(); }
});

test("x1_last_key_approves_a_renewal_another_member_opened, from the agent socket too (asked at the desktop)", async () => {
  const t = await store(6);
  try {
    t.land(5);
    const idx = sdk.LANE_BIT | 3n;
    await assert.rejects(t.sign("agent", t.approveConfig(idx, t.renewal(2))), /last one-time key/, "another seat's renewal");
    const r = await t.sign("agent", t.approveConfig(idx, t.renewal()));
    assert.equal(r.via, "tap");
    assert.match(t.asks[0]!, /^Your agent asks: ⚠ LAST KEY of this seat, used here for the seat's own renewal/);
  } finally { await t.d.close(); }
});

test("x1_last_key_desktop_override: only the desktop UI, only when it says so, and the dialog says LAST KEY", async () => {
  const t = await store(6);
  try {
    t.land(5);
    t.setAnswer(false);
    await assert.rejects(t.sign("ui", t.pay(1n, sdk.ACTION_VETO), { lastKey: true }), /declined at the desktop/);
    assert.match(t.asks[0]!, /^A program on this computer asks \(the desktop UI socket;[^)]*\): ⚠ LAST KEY of this seat, and this is NOT its renewal/);
    t.setAnswer(true);
    assert.equal((await t.sign("ui", t.pay(1n, sdk.ACTION_VETO), { lastKey: true })).index, 5);
    await assert.rejects(t.sign("ui", t.pay(1n), { lastKey: "yes" }), /lastKey: true or absent/);
  } finally { await t.d.close(); }
});

test("x1_unattended_signatures_are_capped_per_24h: keys count, not proposals; the next one asks; the window frees it", async () => {
  mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const t = await store(256); // low = 16: the cap is what stops this, long before the low range
  try {
    assert.equal(UNATTENDED_MAX_PER_DAY, 20);
    t.setAnswer(false);
    // 10 proposals, each signed twice with two keys (the second costs no budget: the same proposal): 20 keys
    for (let k = 0; k < UNATTENDED_MAX_PER_DAY; k++) {
      assert.equal((await t.sign("agent", t.pay(BigInt(1 + (k >> 1))))).via, "budget", `key ${k}`);
      t.landNext();
    }
    assert.equal(t.asks.length, 0, "20 unattended signatures");
    await assert.rejects(t.sign("agent", t.pay(50n)), /declined at the desktop/, "the 21st asks");
    assert.match(t.asks[0]!, /^Your agent asks: ⚠ The agent already signed 20 times unattended in the last 24 h/);
    assert.equal(readState(t.dir).pending, null);
    mock.timers.tick(86_400_000 - 60_000);
    await assert.rejects(t.sign("agent", t.pay(50n)), /declined at the desktop/, "still inside the 24 h");
    mock.timers.tick(120_000);
    assert.equal((await t.sign("agent", t.pay(50n))).via, "budget", "24 h on: unattended again");
    assert.equal(t.asks.length, 2);
  } finally { await t.d.close(); mock.timers.reset(); }
});

// reviewer2-21 (most missing test): a full seat signs with no tap, but its keys count in the same 24 h cap (the only cap on
// its key spending), the 21st asks and says why, a second copy of an open proposal asks, and a settings approval asks
// until settings are turned on too.
test("x1_full_seat_is_capped_per_24h_and_asks_on_a_second_copy_and_on_settings", async () => {
  const t = await store(256);
  try {
    await request(join(t.dir, "ui.sock"), { op: "set-full-seat", on: true });
    t.asks.length = 0; t.setAnswer(false);
    assert.equal((await t.sign("agent", t.pay(1n))).via, "full-seat"); t.landNext();
    const ixs = () => [new sdk.TransactionInstruction({ programId: sdk.SYSTEM_PROGRAM, keys: [{ pubkey: vault, isSigner: true, isWritable: true }, { pubkey: new sdk.PublicKey(fill(0x5c)), isSigner: false, isWritable: true }],
      data: Buffer.concat([Buffer.from([2, 0, 0, 0]), Buffer.from(sdk.u64(7n))]) })];
    assert.equal((await t.sign("agent", t.approveExec(30n, ixs()))).via, "full-seat", "any size, no budget"); t.landNext();
    await assert.rejects(t.sign("agent", t.approveExec(31n, ixs())), /declined at the desktop/, "a second copy of an open proposal asks");
    assert.match(t.asks.at(-1)!, /this looks like a second copy/);
    await assert.rejects(t.sign("agent", t.approveConfig(3n, t.renewal())), /declined at the desktop/, "settings still ask on a plain full seat");
    await assert.rejects(t.sign("agent", t.vote({ action: sdk.ACTION_BURN, kind: sdk.KIND_EXEC, idx: 0n, hash: fill(0) })), /declined at the desktop|burn/i, "a burn always asks"); // reviewer2-21 N4
    for (let k = 2; k < UNATTENDED_MAX_PER_DAY; k++) { assert.equal((await t.sign("agent", t.pay(BigInt(100 + k)))).via, "full-seat", `key ${k}`); t.landNext(); }
    const asked = t.asks.length;
    await assert.rejects(t.sign("agent", t.pay(500n)), /declined at the desktop/, "the 21st asks");
    assert.equal(t.asks.length, asked + 1);
    assert.match(t.asks.at(-1)!, /already signed 20 times unattended/);
    const rows = JSON.parse(readFileSync(join(t.dir, "agent-signs.json"), "utf8"));
    assert.equal(rows.length, UNATTENDED_MAX_PER_DAY, "every full-seat key counted");
  } finally { await t.d.close(); }
});

test("x1_cap_survives_a_restart: the count of unattended signatures is on disk", async () => {
  const t = await store(256);
  try {
    t.setAnswer(false);
    for (let k = 0; k < UNATTENDED_MAX_PER_DAY; k++) { await t.sign("agent", t.pay(BigInt(k + 1))); t.landNext(); }
    await t.restart();
    await assert.rejects(t.sign("agent", t.pay(100n)), /declined at the desktop/);
    assert.match(t.asks[0]!, /already signed 20 times unattended/);
  } finally { await t.d.close(); }
});

test("key_reserve (owner 12-12): under 10 keys left only a renewal or a move of everything signs; vetoes still sign; the refusal names both ways out", async () => {
  const t = await store(32); // low = 4: the reserve, not X-1, is what holds these back
  try {
    const to = new sdk.PublicKey(fill(0x77)), sol = (lamports: bigint, dest = to) => new sdk.TransactionInstruction({ programId: sdk.SYSTEM_PROGRAM,
      keys: [{ pubkey: vault, isSigner: true, isWritable: true }, { pubkey: dest, isSigner: false, isWritable: true }], data: Buffer.concat([Buffer.from([2, 0, 0, 0]), Buffer.from(sdk.u64(lamports))]) });
    t.balances.set(vault.toBase58(), 5_000_000n);
    t.land(21); // 11 left: a signature leaves 10
    assert.equal((await t.sign("agent", t.pay(1n))).via, "budget", "11 left: as before");
    t.landNext(); // 10 left: a signature would leave 9
    const reserve = /only 10 one-time keys left on this member's seat: below 10 it signs nothing but a move of everything to a new vault or the renewal of this member's keys\. Move to a new vault, or renew this member's keys/;
    await assert.rejects(t.sign("agent", t.pay(2n)), reserve, "an in-budget payment");
    await assert.rejects(t.sign("ui", t.pay(2n)), reserve, "the desktop's own approval");
    await assert.rejects(t.sign("ui", t.approveExec(3n, [sol(4_999_999n)])), reserve, "a move that leaves SOL behind");
    await assert.rejects(t.sign("ui", t.approveExec(4n, [sol(2_000_000n), sol(3_000_000n, new sdk.PublicKey(fill(0x78)))])), reserve, "two destinations");
    const other = t.renewal(2);
    await assert.rejects(t.sign("ui", t.open(other), { change: hex(other) }), reserve, "another seat's renewal");
    assert.equal(t.asks.length, 0, "refused before anything is asked");
    assert.equal((await t.sign("ui", t.pay(5n, sdk.ACTION_VETO))).index, 22, "a veto still signs");
    t.landNext(); // 9 left
    const r = await t.sign("agent", t.approveExec(6n, [sol(5_000_000n)]));
    assert.equal(r.via, "tap", "the move of everything: asked at the desktop, never unattended");
    t.landNext();
    const ch = t.renewal();
    assert.equal((await t.sign("ui", t.open(ch), { change: hex(ch) })).index, 24, "the seat's own renewal");
  } finally { await t.d.close(); }
});

test("key_reserve: ATA-creating full move uses live rentView(165), not hardcoded 2,039,280", async () => {
  const seenBytes: number[] = [];
  const LIVE_ATA_RENT = 754_475n; // 293 x 2,575 (mainnet/devnet rate)
  const OLD_ATA_RENT = 2_039_280n; // 293 x 6,960 (local validator rate)
  const t = await store(32, { rentView: async (bytes) => { seenBytes.push(bytes); return LIVE_ATA_RENT; } });
  try {
    const to = new sdk.PublicKey(fill(0x77)), mint = new sdk.PublicKey(fill(0x55));
    const destAta = sdk.ataAddress(to, mint, sdk.TOKEN_PROGRAM);
    const ataMake = new sdk.TransactionInstruction({
      programId: sdk.ASSOCIATED_TOKEN_PROGRAM,
      keys: [
        { pubkey: vault, isSigner: true, isWritable: true },
        { pubkey: destAta, isSigner: false, isWritable: true },
        { pubkey: to, isSigner: false, isWritable: false },
        { pubkey: mint, isSigner: false, isWritable: false },
        { pubkey: sdk.SYSTEM_PROGRAM, isSigner: false, isWritable: false },
        { pubkey: sdk.TOKEN_PROGRAM, isSigner: false, isWritable: false },
      ],
      data: Buffer.from([1]),
    });
    const sol = (lamports: bigint) => new sdk.TransactionInstruction({
      programId: sdk.SYSTEM_PROGRAM,
      keys: [{ pubkey: vault, isSigner: true, isWritable: true }, { pubkey: to, isSigner: false, isWritable: true }],
      data: Buffer.concat([Buffer.from([2, 0, 0, 0]), Buffer.from(sdk.u64(lamports))]),
    });
    const vaultBal = 5_000_000n;
    t.balances.set(vault.toBase58(), vaultBal);
    t.land(22); // 10 left -> under reserve
    // Old hardcoded 2,039,280 would have let this pass while leaving 1,284,805 lamports behind on mainnet!
    await assert.rejects(
      t.sign("ui", t.approveExec(10n, [ataMake, sol(vaultBal - OLD_ATA_RENT)])),
      /only 10 one-time keys left/,
      "move subtracting stale 2,039,280 leaves SOL behind at live 754,475 rent and must be refused",
    );
    assert.deepEqual(seenBytes, [165]);
    // Exact full move at live 754,475 rent passes!
    const ok = await t.sign("ui", t.approveExec(11n, [ataMake, sol(vaultBal - LIVE_ATA_RENT)]));
    assert.equal(ok.index, 22);
  } finally { await t.d.close(); }
});
