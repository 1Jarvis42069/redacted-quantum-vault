// C-01 (guard in configWords + exhaustiveness check) and C-04 (unattended agent-budget decoded recipient/amount log).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PublicKey, SystemProgram } from "@solana/web3.js";
import * as sdk from "../../vault-sdk/src/index.ts";
import { formatConfigWords, startDaemon } from "../src/daemon.ts";
import { restore } from "../src/restore.ts";
import { keydClient, request } from "../src/client.ts";
import { chainLinks, openChain } from "../src/store.ts";

const SEAT = 1, NOW = 1_000_000;
const config = sdk.configPda(new Uint8Array(32).fill(0x51));
const vault = sdk.vaultPda(config);
const agent = new PublicKey(new Uint8Array(32).fill(0x52));
const recip = new PublicKey(new Uint8Array(32).fill(0x53));

test("C-01: formatConfigWords includes guard first (OFF (0s), Token-2022 exempt) and refuses unknown fields", () => {
  const off = formatConfigWords({ guard: { secs: 0, flags: 0 }, rules: { threshold: 2, humanFloor: 1, openMode: false, timeLockSecs: 3600 } });
  assert.ok(off.includes('"guard"'), off);
  assert.ok(off.includes("OFF (0s)"), off);
  assert.ok(off.indexOf('"guard"') < off.indexOf('"rules"'), "guard must appear before rules");

  const t22 = formatConfigWords({ guard: { secs: 86_400, flags: sdk.AUTH_T22_EXEMPT } });
  assert.ok(t22.includes('"guard"'), t22);
  assert.ok(t22.includes("86400s"), t22);
  assert.ok(t22.includes("Token-2022 extensions exempt"), t22);

  // Exhaustiveness check refuses unknown field
  assert.throws(
    () => formatConfigWords({ guard: { secs: 0, flags: 0 }, mysteryField: 123 } as unknown as sdk.ConfigChange),
    /unknown settings change field: mysteryField/,
  );
});

test("C-01: guard-only ACTION_OPEN_CONFIG and ACTION_APPROVE summaries contain 'guard' and '0'", async () => {
  const dir = mkdtempSync(join(tmpdir(), "keyd-c01-")), key = randomBytes(32), CFG = config.toBase58();
  await restore({ dir, config: CFG, seat: SEAT, keys: 24, shared: true, keySource: async () => key });
  const links = chainLinks(openChain(dir, key, CFG, SEAT).seed, 24);
  const guardOffBytes = sdk.encodeConfigChange({ guard: { secs: 0, flags: 0 } });
  const ph = new Uint8Array(createHash("sha256").update(guardOffBytes).digest());
  const buf = new PublicKey(new Uint8Array(32).fill(0x54));
  const asks: string[] = [];
  let hw: number | null = null;
  const daemon = await startDaemon({
    dir, config: CFG, seat: SEAT, keySource: async () => key,
    highWater: { read: async () => hw, write: (i) => { hw = i; } },
    chainView: async () => links[0]!,
    confirm: async (s) => { asks.push(s); return false; },
    proposalView: async (idx) => ({
      config, idx, proposer: agent, kind: sdk.KIND_CONFIG, klass: 0, status: sdk.STATUS_ACTIVE,
      count: 0, bitmap: 0, validUntil: BigInt(NOW + 86_400), createdAt: BigInt(NOW), timeLockSecs: 3600,
      thresholdAt: 0n, payloadHash: ph, buffer: buf, bufLen: guardOffBytes.length, bufWritten: guardOffBytes.length,
      declaration: [],
    } as unknown as sdk.Proposal5View),
    payloadView: async (b) => (b.equals(buf) ? guardOffBytes : null),
  });
  try {
    const ui = keydClient(join(dir, "ui.sock"), SEAT);
    const openMsg = sdk.voteMessage({
      action: sdk.ACTION_OPEN_CONFIG, config, vault, cluster: 0, epoch: 0,
      digest: new Uint8Array(32), idx: sdk.LANE_BIT | 1n, kind: sdk.KIND_CONFIG,
      payloadHash: ph, validUntil: BigInt(NOW + 86_400), seat: SEAT, seatEpoch: 0, next: links[1]!,
    });
    await assert.rejects(ui.sign(openMsg, { change: guardOffBytes }), /declined at the desktop/);
    assert.ok(asks[0]!.includes("guard") && asks[0]!.includes("0"), `ACTION_OPEN_CONFIG summary missing guard/0: ${asks[0]}`);

    const approveMsg = sdk.voteMessage({
      action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 0,
      digest: new Uint8Array(32), idx: sdk.LANE_BIT | 1n, kind: sdk.KIND_CONFIG,
      payloadHash: ph, validUntil: BigInt(NOW + 86_400), seat: SEAT, seatEpoch: 0, next: links[1]!,
    });
    await assert.rejects(ui.sign(approveMsg), /declined at the desktop/);
    assert.ok(asks[1]!.includes("guard") && asks[1]!.includes("0"), `ACTION_APPROVE summary missing guard/0: ${asks[1]}`);
  } finally {
    await daemon.close();
  }
});

test("C-04: keyd unattended agent-budget path logs decoded recipient and amount in requests.log", async () => {
  const dir = mkdtempSync(join(tmpdir(), "keyd-c04-")), key = randomBytes(32), CFG = config.toBase58();
  await restore({ dir, config: CFG, seat: SEAT, keys: 24, shared: true, keySource: async () => key });
  const links = chainLinks(openChain(dir, key, CFG, SEAT).seed, 24);
  const payload = sdk.encodeExecPayload5(vault, [SystemProgram.transfer({ fromPubkey: vault, toPubkey: recip, lamports: 123_456_789 })],
    { declare: new Map([[sdk.NATIVE_MINT.toBase58(), 123_456_789n]]) }).payload;
  const ph = new Uint8Array(createHash("sha256").update(payload).digest());
  const buf = new PublicKey(new Uint8Array(32).fill(0x55));
  let hw: number | null = null, allowAsk = true;
  const daemon = await startDaemon({
    dir, config: CFG, seat: SEAT, keySource: async () => key,
    highWater: { read: async () => hw, write: (i) => { hw = i; } },
    chainView: async () => links[0]!,
    confirm: async () => { if (!allowAsk) throw new Error("should not ask desktop for in-budget payment"); return true; },
    proposalView: async (idx) => ({
      config, idx, proposer: agent, kind: sdk.KIND_EXEC, klass: sdk.CLASS_PAYMENT, status: sdk.STATUS_ACTIVE,
      count: 0, bitmap: 0, validUntil: BigInt(NOW + 86_400), createdAt: BigInt(NOW), timeLockSecs: 3600,
      thresholdAt: 0n, payloadHash: ph, buffer: buf, bufLen: payload.length, bufWritten: payload.length,
      declaration: [{ asset: sdk.NATIVE_MINT, amount: 123_456_789n }],
    } as unknown as sdk.Proposal5View),
    payloadView: async (b) => (b.equals(buf) ? payload : null),
  });
  try {
    await request(join(dir, "ui.sock"), { op: "set-budget", budget: { [sdk.NATIVE_MINT.toBase58()]: { perProposal: "500000000", perDay: "1000000000" } } });
    allowAsk = false;
    const ag = keydClient(join(dir, "agent.sock"), SEAT);
    const m = sdk.voteMessage({
      action: sdk.ACTION_APPROVE, config, vault, cluster: 0, epoch: 0,
      digest: new Uint8Array(32), idx: 1n, kind: sdk.KIND_EXEC,
      payloadHash: ph, validUntil: BigInt(NOW + 86_400), seat: SEAT, seatEpoch: 0, next: links[1]!,
    });
    const sig = await ag.sign(m);
    assert.ok(sig.length > 0);
    const logLines = readFileSync(join(dir, "requests.log"), "utf8").trim().split("\n").map((l) => JSON.parse(l) as { via?: string; decoded?: string });
    const budgetEntry = logLines.find((e) => e.via === "budget");
    assert.ok(budgetEntry, "budget log entry must exist");
    assert.ok(budgetEntry.decoded?.includes("123456789"), `decoded amount missing: ${budgetEntry.decoded}`);
    assert.ok(budgetEntry.decoded?.includes(recip.toBase58()), `decoded recipient missing: ${budgetEntry.decoded}`);
  } finally {
    await daemon.close();
  }
});
