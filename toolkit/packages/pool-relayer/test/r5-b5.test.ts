import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair, PublicKey } from "@solana/web3.js";
import { createRelayer, serveRelayer } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { precheck } from "../src/admission.ts";
import { publicFromSetupInput, recipientToLimbs } from "@redacted-usd/pool-sdk";
import { fixture, PROGRAM } from "./fixtures.ts";
import { mockChain, upload, publicOf } from "./chain-mock.ts";

const tempDirs: string[] = [];
const temp = () => {
  const dir = mkdtempSync(join(tmpdir(), "r5-b5-"));
  tempDirs.push(dir);
  return new Journal(dir);
};
after(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
});

const is = (code: string) => (e: any) => e?.code === code;

function withRecipient(recipient: PublicKey) {
  const b = fixture();
  const publicBin = Buffer.from(b.publicBin);
  const setupInput = Buffer.from(b.setupInput);
  const limbs = recipientToLimbs(recipient.toBytes());
  for (let i = 0; i < 16; i++) {
    publicBin.writeBigUInt64LE(BigInt(limbs[i]!), (18 + i) * 8);
    setupInput.writeUInt32LE(limbs[i]!, setupInput.length - 196 + (18 + i) * 4);
  }
  return { ...b, recipient, publicBin, setupInput };
}

async function withLifecycleBumps<T>(
  bumps: { session: number; stake: number; nullifier: number },
  fn: () => Promise<T>,
): Promise<T> {
  const orig = PublicKey.findProgramAddressSync;
  (PublicKey as any).findProgramAddressSync = (seeds: Array<Buffer | Uint8Array>, programId: PublicKey) => {
    const [key, realBump] = orig.call(PublicKey, seeds, programId);
    const s0 = Buffer.from(seeds[0] ?? []).toString("utf8");
    const s3 = seeds.length >= 4 ? Buffer.from(seeds[3]!).toString("utf8") : "";
    if (s0 === "r4" && s3 === "session") return [key, bumps.session];
    if (s0 === "r4" && s3 === "query") return [key, bumps.stake];
    if (s0 === "nullifier") return [key, bumps.nullifier];
    return [key, realBump];
  };
  try {
    return await fn();
  } finally {
    (PublicKey as any).findProgramAddressSync = orig;
  }
}

test("B5-M1: relayer refuses sessions whose session+stake+nullifier PDA bump extra tries exceed 40 and admits 40 and normal inputs", async () => {
  const kp = Keypair.generate();
  const c = mockChain(kp);
  (c.connection as any).simulateTransaction = async () => ({ context: { slot: 1 }, value: { err: null, logs: [] } });
  const b = withRecipient(Keypair.generate().publicKey);
  const { session } = upload(kp, b);
  const st = publicFromSetupInput(b.setupInput);

  // Normal inputs pass.
  await assert.doesNotReject(precheck(c.connection, session, st, 1120560n));

  // Boundary: 29 + 1 + 10 = 40 extra tries -> admitted.
  await withLifecycleBumps({ session: 255 - 29, stake: 255 - 1, nullifier: 255 - 10 }, async () => {
    await assert.doesNotReject(precheck(c.connection, session, st, 1120560n));
  });

  // Over budget: 29 + 1 + 11 = 41 extra tries -> refused before any stake is posted.
  await withLifecycleBumps({ session: 255 - 29, stake: 255 - 1, nullifier: 255 - 11 }, async () => {
    const over = upload(kp, b);
    await assert.rejects(precheck(c.connection, over.session, st, 1120560n), is("RELAY_CU_BUDGET"));
    const r = await createRelayer({
      connection: c.connection,
      keypair: kp,
      programId: PROGRAM,
      journal: temp(),
      verify: async () => ({ public: publicOf(b) }),
      pollMs: 1,
    });
    try {
      await assert.rejects(r.submit(over.body), is("RELAY_CU_BUDGET"));
      assert.equal(c.sends.length, 0, "over-budget PDA tries must not post any stake");
    } finally {
      r.close();
    }
  });
});

test("B5-L2: hanging or throwing simulate probe fails closed with RELAY_RPC (HTTP 503, not 500 RELAY_BAD_REQUEST)", async () => {
  const kp = Keypair.generate();
  const c = mockChain(kp);
  const b = withRecipient(Keypair.generate().publicKey);
  const { body, session } = upload(kp, b);
  const st = publicFromSetupInput(b.setupInput);

  // 1. Hanging simulateTransaction must time out and reject with RELAY_RPC within the probe timeout.
  (c.connection as any).simulateTransaction = () => new Promise(() => {});
  const watchdog = <T>(p: Promise<T>, ms: number) =>
    Promise.race([p, new Promise<never>((_r, rej) => setTimeout(() => rej(new Error("TEST_WATCHDOG_TIMEOUT")), ms))]);
  await assert.rejects(
    watchdog(precheck(c.connection, session, st, 1120560n, { probeTimeoutMs: 50 }), 500),
    is("RELAY_RPC"),
    "hanging simulateTransaction must fail closed with RELAY_RPC",
  );

  // Through HTTP server: returns 503 RELAY_RPC (not 500 RELAY_BAD_REQUEST) and sends nothing.
  const r1 = await createRelayer({
    connection: c.connection,
    keypair: kp,
    programId: PROGRAM,
    journal: temp(),
    verify: async () => ({ public: publicOf(b) }),
    pollMs: 1,
    probeTimeoutMs: 50,
  });
  const s1 = await serveRelayer(r1, { port: 0 });
  try {
    const res = await watchdog(
      fetch(`http://127.0.0.1:${s1.port}/v1/jobs`, { method: "POST", body: Buffer.from(body) }),
      1_000,
    );
    const json = await res.json() as { code: string; message: string };
    assert.equal(res.status, 503, "probe timeout must not return HTTP 500");
    assert.equal(json.code, "RELAY_RPC", "probe timeout must return RELAY_RPC, not RELAY_BAD_REQUEST");
    assert.equal(c.sends.length, 0);
  } finally {
    s1.server.close();
    r1.close();
  }

  // 2. Throwing simulateTransaction also fails closed with HTTP 503 RELAY_RPC (not 500 RELAY_BAD_REQUEST).
  (c.connection as any).simulateTransaction = async () => { throw new Error("injected: simulate RPC down"); };
  await assert.rejects(precheck(c.connection, session, st, 1120560n), is("RELAY_RPC"));
  const r2 = await createRelayer({
    connection: c.connection,
    keypair: kp,
    programId: PROGRAM,
    journal: temp(),
    verify: async () => ({ public: publicOf(b) }),
    pollMs: 1,
  });
  const s2 = await serveRelayer(r2, { port: 0 });
  try {
    const res = await fetch(`http://127.0.0.1:${s2.port}/v1/jobs`, { method: "POST", body: Buffer.from(body) });
    const json = await res.json() as { code: string; message: string };
    assert.equal(res.status, 503, "probe RPC throw must not return HTTP 500");
    assert.equal(json.code, "RELAY_RPC", "probe RPC throw must return RELAY_RPC, not RELAY_BAD_REQUEST");
    assert.equal(c.sends.length, 0);
  } finally {
    s2.server.close();
    r2.close();
  }
});
