// Round 1 P-01: the relay plan's shared waves, and the relayer honouring them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, type Connection } from "@solana/web3.js";
import { PoolError, buildRelayPlan, type SessionFile } from "@redacted-usd/pool-sdk";
import { stream } from "../src/send.ts";
import { fixture, PROGRAM } from "./fixtures.ts";

const plan = (kp: Keypair) => buildRelayPlan({ programId: PROGRAM, payer: kp.publicKey, kind: "withdraw", ...fixture() });
const waveOf = (s: SessionFile, prefix: string) => [...new Set(s.txs.filter((t) => t.ixs[0]!.name.startsWith(prefix)).map((t) => t.wave))];

test("P-01 relay plan: uploads, seals and queries each share one wave; every barrier keeps its own wave in order", () => {
  const s = plan(Keypair.generate());
  for (const p of ["upload-input", "seal-", "query-"]) assert.equal(waveOf(s, p).length, 1, `${p} rows share one wave`);
  const order = ["create-", "upload-input", "setup-0", "setup-1", "setup-7", "attach", "seal-", "query-", "lifecycle-40", "lifecycle-41", "lifecycle-42"];
  const first = order.map((p) => Math.min(...s.txs.filter((t) => t.ixs.some((ix) => ix.name.startsWith(p))).map((t) => t.wave)));
  const last = order.map((p) => Math.max(...s.txs.filter((t) => t.ixs.some((ix) => ix.name.startsWith(p))).map((t) => t.wave)));
  for (let k = 1; k < order.length; k++) assert.ok(first[k]! > last[k - 1]!, `${order[k]} after ${order[k - 1]}`);
  const waves = new Set(s.txs.map((t) => t.wave));
  assert.equal(waves.size, s.txs.length - (s.txs.filter((t) => /^(upload-input|seal-|query-)/.test(t.ixs[0]!.name)).length - 3), "only the three groups share");
});

/**
 * A chain that confirms a signature on the first status read after it was broadcast, unless `hold` says otherwise.
 * It records, per broadcast, which rows were unconfirmed at that moment.
 */
function chain(s0: SessionFile, o: { hold?: (row: number, sig: string, nth: number) => "ok" | "none" | { err: unknown }; height?: () => number } = {}) {
  const rowOf = new Map<string, number>(), seen = new Set<string>(), confirmed = new Set<string>(), signedPerRow = new Map<number, number>();
  const log: { row: number; wave: number; open: number[] }[] = [];
  let sess = s0;
  const save = (s: SessionFile) => {
    sess = s;
    s.txs.forEach((t, i) => {
      if (t.sent && !rowOf.has(t.sent.rawB64)) { rowOf.set(t.sent.rawB64, i); rowOf.set(t.sent.signature, i); signedPerRow.set(i, (signedPerRow.get(i) ?? 0) + 1); }
    });
  };
  const connection = {
    getSignatureStatuses: async (sigs: string[]) => ({
      value: sigs.map((sig) => {
        if (!seen.has(sig)) return null;
        const row = rowOf.get(sig)!, v = o.hold?.(row, sig, signedPerRow.get(row) ?? 0) ?? "ok";
        if (v === "none") return null;
        if (v !== "ok") return { err: v.err, confirmationStatus: "confirmed" };
        confirmed.add(sig);
        return { err: null, confirmationStatus: "confirmed" };
      }),
    }),
    getLatestBlockhash: async () => ({ blockhash: Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: (o.height?.() ?? 0) + 100 }),
    getBlockHeight: async () => o.height?.() ?? 0,
    sendRawTransaction: async (raw: Buffer) => {
      const row = rowOf.get(Buffer.from(raw).toString("base64"))!;
      const sig = sess.txs[row]!.sent!.signature;
      if (!seen.has(sig)) {
        seen.add(sig);
        log.push({ row, wave: sess.txs[row]!.wave, open: sess.txs.map((t, i) => (t.sent && !t.signature ? i : -1)).filter((i) => i >= 0) });
      }
      return sig;
    },
  } as unknown as Connection;
  return { connection, save, log, signedPerRow, session: () => sess };
}

test("P-01 relayer: a wave's rows are in flight together (at most 16), and no later wave is signed before it confirms", { timeout: 60_000 }, async () => {
  const kp = Keypair.generate(), s = plan(kp), c = chain(s);
  const r = await stream({ connection: c.connection, session: s, keypair: kp, save: c.save, closed: () => false, pollMs: 0, noRaceCheck: true });
  assert.equal(r.end, "done");
  assert.ok(r.session.txs.every((t) => t.signature), "every row confirmed");
  const uploads = waveOf(s, "upload-input")[0]!, queries = waveOf(s, "query-")[0]!;
  const maxOpen = Math.max(...c.log.map((e) => e.open.length));
  assert.equal(maxOpen, 16, "the 42 queries go out 16 at a time");
  const firstQuery = c.log.findIndex((e) => e.wave === queries);
  assert.ok(c.log[firstQuery + 15]!.wave === queries, "16 queries broadcast before any confirms");
  for (const e of c.log) {
    for (const i of e.open) assert.ok(s.txs[i]!.wave === e.wave, "nothing of another wave is open while a row is broadcast");
  }
  assert.ok(c.log.filter((e) => e.wave === uploads).length > 1, "uploads share a pass");
  assert.equal([...c.signedPerRow.values()].every((n) => n === 1), true, "each row signed once");
});

test("P-01 relayer: one dropped row of a wave is re-signed alone, only after its blockhash is past", { timeout: 60_000 }, async () => {
  const kp = Keypair.generate(), s = plan(kp);
  const dropped = s.txs.findIndex((t) => t.ixs[0]!.name === "seal-2");
  let height = 0, reSignedAt = -1;
  const c = chain(s, { hold: (row, _sig, nth) => (row === dropped && nth === 1 ? (height++, "none") : "ok"), height: () => height });
  const save = (x: SessionFile) => { c.save(x); if ((c.signedPerRow.get(dropped) ?? 0) === 2 && reSignedAt < 0) reSignedAt = height; };
  const r = await stream({ connection: c.connection, session: s, keypair: kp, save, closed: () => false, pollMs: 0, noRaceCheck: true });
  assert.equal(r.end, "done");
  assert.equal(c.signedPerRow.get(dropped), 2, "the dropped seal is signed again");
  assert.ok(reSignedAt > 100, "never while its first signature could still land");
  for (const [row, n] of c.signedPerRow) if (row !== dropped) assert.equal(n, 1, `row ${row} signed once`);
  const queries = waveOf(s, "query-")[0]!;
  const firstQuery = c.log.findIndex((e) => e.wave === queries), lastSeal = c.log.map((e) => e.row).lastIndexOf(dropped);
  assert.ok(firstQuery > lastSeal, "no query before the fifth seal confirms");
});

test("P-01 relayer: a refused row stops every later wave", { timeout: 60_000 }, async () => {
  const kp = Keypair.generate(), s = plan(kp);
  const bad = s.txs.findIndex((t) => t.ixs[0]!.name === "seal-1");
  const c = chain(s, { hold: (row) => (row === bad ? { err: { InstructionError: [2, { Custom: 25 }] } } : "ok") });
  await assert.rejects(stream({ connection: c.connection, session: s, keypair: kp, save: c.save, closed: () => false, pollMs: 0, noRaceCheck: true }), (e) => e instanceof PoolError);
  const sealWave = s.txs[bad]!.wave;
  assert.ok(c.log.every((e) => e.wave <= sealWave), "no query or lifecycle row was broadcast");
});

// ---- P-02: v1-sized input uploads in the capped/relay plan ----
test("P-02 relay plan: input uploads fill a v1 packet (each <= 4,096 bytes signed), 4 rows for this input, and replay the input byte for byte", async () => {
  const { signV1 } = await import("../src/signer.ts");
  const { instructionFromRecord, uploadAll } = await import("@redacted-usd/pool-sdk");
  const kp = Keypair.generate(), f = fixture(), s = plan(kp);
  const ups = s.txs.filter((t) => t.ixs[0]!.op === 46);
  assert.equal(f.setupInput.length, 12_419);
  assert.equal(ups.length, 4, "17 legacy-size uploads become 4");
  const rebuilt = new Uint8Array(f.setupInput.length);
  for (const row of ups) {
    const signed = await signV1(kp, "11111111111111111111111111111111", row.ixs.map((ix) => instructionFromRecord(PROGRAM, ix)), row.cuLimit!, row.heapBytes);
    assert.ok(signed.raw.length <= 4096, `${signed.raw.length} bytes`);
    const d = Buffer.from(row.ixs[0]!.dataB64, "base64");
    rebuilt.set(d.subarray(38), d.readUInt32LE(34));
    assert.equal(row.cuLimit, 159_000, "op 46 at 3,743 bytes measures 111,380 CU (lab lifecycle): x1.1 + 36,000");
  }
  assert.deepEqual(rebuilt, f.setupInput, "the uploads write exactly the input that hashes to the digest");
  assert.equal(Buffer.from(ups[0]!.ixs[0]!.dataB64, "base64").length - 38, 3_743, "the largest chunk that fits");
  assert.equal(uploadAll(PROGRAM, kp.publicKey, new Uint8Array(32), "input", f.setupInput).length, 17, "the legacy chunking is unchanged");
});
