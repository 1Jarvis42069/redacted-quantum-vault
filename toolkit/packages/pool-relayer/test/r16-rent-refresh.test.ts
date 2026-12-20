import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair, type Connection } from "@solana/web3.js";
import { CONFIG_BYTES, CONFIG_CONTRIB_OFF, configPda } from "@redacted-usd/pool-sdk";
import { Journal } from "../src/journal.ts";
import { RENT_REFRESH_MS, createRelayer } from "../src/service.ts";
import { PROGRAM, fixture } from "./fixtures.ts";
import { mockChain, publicOf, upload } from "./chain-mock.ts";

const RENT_OLD_33 = 2_241_120; // (128 + 33) * 6,960 * 2.0
const RENT_NEW_33 = 414_575;   // (128 + 33) * 2,575 * 1.0

for (const [label, startRent, nextRent] of [
  ["6960x2 -> 2575x1", RENT_OLD_33, RENT_NEW_33],
  ["2575x1 -> 6960x2", RENT_NEW_33, RENT_OLD_33],
] as const) {
  test(`r16 relayer rent refresh [${label}]: re-reads rent(33) at most every 10 minutes without restart, and /v1/info refreshes`, async () => {
    const dir = mkdtempSync(join(tmpdir(), "r16-rent-refresh-"));
    try {
      const kp = Keypair.generate();
      const c = mockChain(kp);
      let currentTime = 1_000_000;
      let currentRent33: number = startRent;
      let rent33Calls = 0;
      const baseRent = c.connection.getMinimumBalanceForRentExemption.bind(c.connection);
      const connection = {
        ...c.connection,
        getMinimumBalanceForRentExemption: async (len: number, commitment?: unknown) => {
          if (len === 33) {
            rent33Calls++;
            return currentRent33;
          }
          return baseRent(len, commitment as never);
        },
      } as unknown as Connection;

      const relayer = await createRelayer({
        connection,
        keypair: kp,
        programId: PROGRAM,
        journal: new Journal(dir),
        verify: async () => ({ public: publicOf() }),
        now: () => currentTime,
      });
      try {
        assert.equal(RENT_REFRESH_MS, 10 * 60_000);
        assert.equal(rent33Calls, 1, "reads rent(33) once at startup");
        assert.equal((await relayer.info()).recordRentLamports, String(startRent));

        // Change cluster rent before 10 minutes have elapsed: must NOT re-read yet
        currentRent33 = nextRent;
        currentTime += RENT_REFRESH_MS - 1;
        const u1 = upload(kp, fixture(0));
        c.overrides.set(kp.publicKey.toBase58(), c.account(Buffer.alloc(0), 10_000_000_000));
        c.overrides.set(u1.session.recipient, { data: Buffer.alloc(0), lamports: 1, owner: PROGRAM, executable: true, rentEpoch: 0 });
        await assert.rejects(() => relayer.submit(u1.body), /executable/);
        assert.equal(rent33Calls, 1, "does not re-read rent(33) before 10 minutes");
        assert.equal((await relayer.info()).recordRentLamports, String(startRent));

        // Advance past 10 minutes: info() itself refreshes without waiting for a submit (L2)
        currentTime += 1;
        assert.equal((await relayer.info()).recordRentLamports, String(nextRent));
        assert.equal(rent33Calls, 2, "info() re-reads rent(33) once after 10 minutes");

        // Immediate follow-up submit within the new 10-minute window must NOT re-read again
        currentTime += 1_000;
        await assert.rejects(() => relayer.submit(u1.body), /executable/);
        assert.equal(rent33Calls, 2, "cached for another 10 minutes after refresh");
      } finally {
        relayer.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test(`r16 L2 [${label}]: never caches 0/negative or rejected rent read; coalesces concurrent refreshes`, async () => {
    const dir = mkdtempSync(join(tmpdir(), "r16-rent-l2-"));
    try {
      const kp = Keypair.generate();
      const c = mockChain(kp);
      let currentTime = 2_000_000;
      let rent33Calls = 0;
      let mode: "start" | "zero" | "neg" | "throw" | "next" = "start";
      let releaseSlow: (() => void) | null = null;
      const baseRent = c.connection.getMinimumBalanceForRentExemption.bind(c.connection);
      const connection = {
        ...c.connection,
        getMinimumBalanceForRentExemption: async (len: number, commitment?: unknown) => {
          if (len === 33) {
            rent33Calls++;
            if (releaseSlow) {
              await new Promise<void>((r) => { const prev = releaseSlow; releaseSlow = () => { r(); prev?.(); }; });
            }
            if (mode === "start") return startRent;
            if (mode === "zero") return 0;
            if (mode === "neg") return -5;
            if (mode === "throw") throw new Error("rpc timeout");
            return nextRent;
          }
          return baseRent(len, commitment as never);
        },
      } as unknown as Connection;

      const relayer = await createRelayer({
        connection,
        keypair: kp,
        programId: PROGRAM,
        journal: new Journal(dir),
        verify: async () => ({ public: publicOf() }),
        now: () => currentTime,
      });
      try {
        assert.equal(rent33Calls, 1);
        assert.equal((await relayer.info()).recordRentLamports, String(startRent));

        // 1. Second read returns 0 -> must NOT cache "0" and must NOT advance recordRentAt
        currentTime += RENT_REFRESH_MS;
        mode = "zero";
        assert.equal((await relayer.info()).recordRentLamports, String(startRent));
        assert.equal(rent33Calls, 2);

        // 2. Immediately following call retries RPC because 0 was not cached; negative is also ignored
        mode = "neg";
        assert.equal((await relayer.info()).recordRentLamports, String(startRent));
        assert.equal(rent33Calls, 3);

        // 3. Rejected read keeps startup value and retries on next call
        mode = "throw";
        assert.equal((await relayer.info()).recordRentLamports, String(startRent));
        assert.equal(rent33Calls, 4);

        // 4. Two overlapping info() calls after the window increment the mock only once
        mode = "next";
        let finish!: () => void;
        const gate = new Promise<void>((r) => { finish = r; });
        const origGet = connection.getMinimumBalanceForRentExemption;
        (connection as any).getMinimumBalanceForRentExemption = async (len: number, commitment?: unknown) => {
          if (len === 33) {
            rent33Calls++;
            await gate;
            return nextRent;
          }
          return origGet(len, commitment as never);
        };
        const p1 = relayer.info();
        const p2 = relayer.info();
        finish();
        const [i1, i2] = await Promise.all([p1, p2]);
        assert.equal(rent33Calls, 5, "overlapping refreshes share one RPC call");
        assert.equal(i1.recordRentLamports, String(nextRent));
        assert.equal(i2.recordRentLamports, String(nextRent));
      } finally {
        relayer.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

test("r16 L2: createRelayer refuses non-positive initial rent(33)", async () => {
  for (const bad of [0, -1]) {
    const dir = mkdtempSync(join(tmpdir(), "r16-rent-init-"));
    try {
      const kp = Keypair.generate();
      const c = mockChain(kp);
      const connection = {
        ...c.connection,
        getMinimumBalanceForRentExemption: async () => bad,
      } as unknown as Connection;
      await assert.rejects(
        () => createRelayer({
          connection,
          keypair: kp,
          programId: PROGRAM,
          journal: new Journal(dir),
          verify: async () => ({ public: publicOf() }),
        }),
        /Invalid initial record rent exemption/,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

for (const [label, startRent, nextRent] of [
  ['6960x2', RENT_OLD_33, RENT_NEW_33], ['2575x1', RENT_NEW_33, RENT_OLD_33],
] as const) {
  test(`r16 lows2 [${label}]: hung rent read releases info and admission; retries and ignores late result`, { timeout: 3000 }, async () => {
    const dir = mkdtempSync(join(tmpdir(), 'r16-rent-timeout-'));
    const kp = Keypair.generate(), c = mockChain(kp);
    let time = 1_000_000, calls = 0;
    let release!: (n: number) => void;
    const stale = new Promise<number>(r => { release = r; });
    const connection = { ...c.connection, async getMinimumBalanceForRentExemption(len: number) {
      if (len !== 33) return c.connection.getMinimumBalanceForRentExemption(len);
      calls++;
      if (calls === 1) return startRent;
      if (calls === 2) return stale;
      return nextRent;
    } } as unknown as Connection;
    for (const invalid of [0, -1, 0.5, NaN]) {
      await assert.rejects(() => createRelayer({ connection, keypair: kp, programId: PROGRAM, journal: new Journal(dir),
        verify: async () => ({ public: publicOf() }), rentReadTimeoutMs: invalid }).then(r => { r.close(); }), /Rent read timeout/);
    }
    const relayer = await createRelayer({ connection, keypair: kp, programId: PROGRAM, journal: new Journal(dir),
      verify: async () => ({ public: publicOf() }), now: () => time, rentReadTimeoutMs: 20 });
    try {
      time += RENT_REFRESH_MS;
      const u = upload(kp, fixture(0));
      c.overrides.set(kp.publicKey.toBase58(), c.account(Buffer.alloc(0), 10_000_000_000));
      c.overrides.set(u.session.recipient, { data: Buffer.alloc(0), lamports: 1, owner: PROGRAM, executable: true, rentEpoch: 0 });
      const info = relayer.info();
      const admission = assert.rejects(() => relayer.submit(u.body), /executable/);
      let deadline: ReturnType<typeof setTimeout> | undefined;
      try {
        const result = await Promise.race([
          info,
          new Promise<never>((_resolve, reject) => { deadline = setTimeout(() => reject(new Error("rent refresh held info/admission")), 500); }),
        ]);
        assert.equal(result.recordRentLamports, String(startRent));
      } finally { clearTimeout(deadline); }
      await admission;
      assert.equal(calls, 2, 'info and admission coalesce a stalled read');
      assert.equal((await relayer.info()).recordRentLamports, String(nextRent));
      assert.equal(calls, 3, 'timeout does not advance cache age');
      release(startRent + 1);
      await new Promise(r => setImmediate(r));
      assert.equal((await relayer.info()).recordRentLamports, String(nextRent), 'late RPC must not overwrite successful retry');
      assert.equal(calls, 3);
    } finally {
      release(startRent);
      relayer.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

for (const rate of [6960 * 2, 2575]) {
  test(`r16 lows2 [${rate}]: relay RPC forwards live rent reads and refuses invalid sizes`, async () => {
    const dir = mkdtempSync(join(tmpdir(), 'r16-rent-door-'));
    const kp = Keypair.generate(), c = mockChain(kp);
    const originalFetch = globalThis.fetch;
    const relayer = await createRelayer({ connection: c.connection, keypair: kp, programId: PROGRAM,
      journal: new Journal(dir), verify: async () => ({ public: publicOf() }) });
    const reads: number[] = [];
    globalThis.fetch = (async (url, init) => {
      assert.equal(String(url), c.connection.rpcEndpoint);
      const call = JSON.parse(String(init?.body));
      assert.equal(call.method, 'getMinimumBalanceForRentExemption');
      reads.push(call.params[0]);
      return Response.json({ jsonrpc: '2.0', id: call.id, result: (128 + call.params[0]) * rate });
    }) as typeof fetch;
    try {
      for (const size of [0, 33]) {
        const r = await relayer.rpc(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getMinimumBalanceForRentExemption', params: [size] }));
        assert.equal(r.status, 200);
        assert.equal(JSON.parse(r.body).result, (128 + size) * rate);
      }
      const r = await relayer.rpc(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getMinimumBalanceForRentExemption', params: [-1] }));
      assert.equal(r.status, 403);
      assert.deepEqual(reads, [0, 33]);
    } finally {
      globalThis.fetch = originalFetch;
      relayer.close(); rmSync(dir, { recursive: true, force: true });
    }
  });
}

test("S2-F1: relayer /v1/info reads live Config contribution instead of hardcoded 100,000", async () => {
  const dir = mkdtempSync(join(tmpdir(), "s2-f1-contrib-"));
  try {
    const kp = Keypair.generate();
    const cfgData = Buffer.alloc(CONFIG_BYTES);
    cfgData[0] = 2;
    cfgData.writeBigUInt64LE(250_000n, CONFIG_CONTRIB_OFF);
    const cfgKey = configPda(PROGRAM).toBase58();
    const connection = {
      getMinimumBalanceForRentExemption: async () => 414_575,
      getAccountInfo: async (k: { toBase58(): string }) => k.toBase58() === cfgKey
        ? { data: cfgData, lamports: 1_000_000, owner: PROGRAM, executable: false, rentEpoch: 0 }
        : null,
    } as unknown as Connection;
    const relayer = await createRelayer({
      connection,
      keypair: kp,
      programId: PROGRAM,
      journal: new Journal(dir),
      verify: async () => ({ public: publicOf() }),
    });
    try {
      const info = await relayer.info();
      assert.equal(info.floatPerExitLamports, "250000");
      assert.equal((info as Record<string, unknown>).floatPerExitFresh, true);
    } finally {
      relayer.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("S2-02: /v1/info publishes floatPerExitFresh=false on initial timeout/failure and on stale-cache refresh failure", { timeout: 3000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "s2-02-fresh-"));
  try {
    const kp = Keypair.generate();
    const cfgData = Buffer.alloc(CONFIG_BYTES);
    cfgData[0] = 2;
    cfgData.writeBigUInt64LE(250_000n, CONFIG_CONTRIB_OFF);
    const cfgKey = configPda(PROGRAM).toBase58();
    let currentTime = 1_000_000;
    let mode: "timeout" | "ok" | "throw" = "timeout";
    const connection = {
      getMinimumBalanceForRentExemption: async () => 414_575,
      getAccountInfo: async (k: { toBase58(): string }) => {
        if (k.toBase58() !== cfgKey) return null;
        if (mode === "timeout") return new Promise(() => {});
        if (mode === "throw") throw new Error("rpc down");
        return { data: cfgData, lamports: 1_000_000, owner: PROGRAM, executable: false, rentEpoch: 0 };
      },
    } as unknown as Connection;
    const relayer = await createRelayer({
      connection, keypair: kp, programId: PROGRAM, journal: new Journal(dir),
      verify: async () => ({ public: publicOf() }), now: () => currentTime, rentReadTimeoutMs: 20,
    });
    try {
      const i1 = await relayer.info() as Record<string, unknown>;
      assert.equal(i1.floatPerExitLamports, "100000");
      assert.equal(i1.floatPerExitFresh, false, "initial timeout must mark estimate as not fresh");
      mode = "ok";
      const i2 = await relayer.info() as Record<string, unknown>;
      assert.equal(i2.floatPerExitLamports, "250000");
      assert.equal(i2.floatPerExitFresh, true, "successful read marks fee fresh");
      currentTime += RENT_REFRESH_MS + 1;
      mode = "throw";
      const i3 = await relayer.info() as Record<string, unknown>;
      assert.equal(i3.floatPerExitLamports, "250000");
      assert.equal(i3.floatPerExitFresh, false, "stale cache after failed refresh must mark fee not fresh");
    } finally {
      relayer.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
