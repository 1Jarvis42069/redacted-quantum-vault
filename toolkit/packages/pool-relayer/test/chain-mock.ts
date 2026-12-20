import { Keypair, PublicKey, type Connection } from "@solana/web3.js";
import { LATE_ATTACH_OFF, META_OFF, SESSION_BYTES, base58, configPda, decodeV1Transaction, digestBytes, floatPda, notetreePda, padUpload, planDigest, poolPda, publicFromSetupInput, buildRelayPlan } from "@redacted-usd/pool-sdk";
import { fixture, PROGRAM } from "./fixtures.ts";

/** What the mock chain does with one broadcast: land it, land it failed, or drop the call (transport error). */
export type Outcome = "ok" | "throw" | "drop" | { err: unknown };

export const upload = (kp: Keypair, b = fixture()) => {
  const session = buildRelayPlan({ programId: PROGRAM, payer: kp.publicKey, kind: "withdraw", ...b });
  return { session, body: padUpload({ v: 1, kind: "withdraw", programId: PROGRAM.toBase58(), recipient: b.recipient.toBase58(), relayer: kp.publicKey.toBase58(), planDigest: planDigest(session), publicBin: b.publicBin, setupInput: b.setupInput, queries: b.queries }) };
};

/** Distinct proof bytes for the same public input, ONLY for tests with the mock verifier. */
export function freshMockUpload(kp: Keypair, nonce = 1) {
  const b = fixture();
  b.queries = b.queries.map(q => q.slice());
  const last = b.queries[46]!;
  last[last.length - 1] = last[last.length - 1]! ^ nonce;
  return upload(kp, b);
}

/** The verifier stand-in: the public values of the upload itself (the native checker is tested in freeze2.test.ts). */
export const publicOf = (b = fixture()) => {
  const v = new DataView(b.publicBin.buffer, b.publicBin.byteOffset, b.publicBin.byteLength);
  return Array.from({ length: 49 }, (_, i) => Number(v.getBigUint64(i * 8, true)));
};

/**
 * A chain whose signature statuses follow what was actually broadcast. `outcome(op, n)` decides the n-th broadcast
 * (from 0) of a step whose first instruction has opcode `op`; default "ok". Every broadcast is recorded.
 */
/** `payout`: what a landed op 41 does, as pool 990df24: "pay" writes the nullifier (status 2, this session); "record"
 *  (the recipient was pool-owned) pays nothing and sets UNPAYABLE_BIT on a finalized session; V7 B2 "paused" (a top-up
 *  while the pool is paused) pays nothing and sets PAUSE_REFUSED_BIT (4). */
export function mockChain(kp: Keypair, outcome: (op: number, n: number, raw: Uint8Array) => Outcome = () => "ok", o: { payout?: "pay" | "record" | "paused" } = {}) {
  const cfg = Buffer.alloc(256); cfg[0] = 2; cfg[72] = 4; cfg[73] = 42; cfg.writeBigUInt64LE(100000n, 104);
  const tree = Buffer.alloc(10240); tree[0] = 1; tree[1] = 20; tree.writeUInt16LE(256, 2); tree.writeUInt32LE(6, 12);
  for (let i = 0; i < 6; i++) Buffer.from(digestBytes(publicFromSetupInput(fixture(i).setupInput).root)).copy(tree, 784 + i * 36);
  const pool = Buffer.alloc(104); pool[0] = 1; pool.writeBigUInt64LE(5_000_000_000n, 40);
  const account = (data: Buffer, lamports = 4e9, owner = PROGRAM) => ({ data, lamports, owner, executable: false, rentEpoch: 0 });
  const overrides = new Map<string, ReturnType<typeof account> | null>();
  const statuses = new Map<string, { err: unknown; confirmationStatus: "confirmed"; slot?: number }>();
  const sends: { op: number; sig: string; raw: Uint8Array; ops: number[] }[] = [];
  const perOp = new Map<number, number>();
  let rpcDown = false, hashes = 0;
  const down = () => { if (rpcDown) throw new Error("fetch failed (mock RPC down)"); };
  const read = (k: PublicKey) => overrides.has(k.toBase58()) ? overrides.get(k.toBase58())! : (k.equals(configPda(PROGRAM)) ? account(cfg) : k.equals(notetreePda(PROGRAM)) ? account(tree) : k.equals(poolPda(PROGRAM)) ? account(pool) : k.equals(floatPda(PROGRAM)) ? account(Buffer.alloc(64)) : k.equals(kp.publicKey) ? account(Buffer.alloc(0)) : null);
  const connection = {
    rpcEndpoint: "http://127.0.0.1:1",
    getMinimumBalanceForRentExemption: async (n: number) => (n + 128) * 6960,
    getMultipleAccountsInfo: async (keys: PublicKey[]) => { down(); return keys.map(read); },
    getMultipleAccountsInfoAndContext: async (keys: PublicKey[]) => { down(); return { context: { slot: 1 }, value: keys.map(read) }; },
    // A new blockhash per call, as a live cluster gives one per slot: re-signing a step gives a new signature.
    getLatestBlockhash: async () => { down(); const b = new Uint8Array(32); new DataView(b.buffer).setUint32(0, ++hashes); return { blockhash: new PublicKey(b).toBase58(), lastValidBlockHeight: 1000 }; },
    getSignatureStatuses: async (sigs: string[]) => { down(); return { value: sigs.map((s) => statuses.get(s) ?? null) }; },
    getBlockHeight: async () => { down(); return 0; },
    simulateTransaction: async () => { down(); return { context: { slot: 1 }, value: { err: null, logs: [] } }; },
    sendRawTransaction: async (raw: Uint8Array) => {
      down();
      const bytes = new Uint8Array(raw), d = decodeV1Transaction(bytes), sig = base58(bytes.subarray(bytes.length - 64));
      const ops = d.instructions.map((ix) => ix.data[0]!), op = ops[0]!;
      const n = perOp.get(op) ?? 0; perOp.set(op, n + 1);
      sends.push({ op, sig, raw: bytes, ops });
      const out = outcome(op, n, bytes);
      if (out === "throw") throw new Error("fetch failed (mock transport)");
      if (out === "drop") return sig;
      if (!statuses.has(sig)) statuses.set(sig, { err: out === "ok" ? null : out.err, confirmationStatus: "confirmed", slot: 1 });
      const ix41 = d.instructions.find((ix) => ix.data[0] === 41);
      if (out === "ok" && ix41) {
        const key = (k: number) => d.addresses[ix41.accounts[k]!]!.toBase58();
        if ((o.payout ?? "pay") === "pay") {
          if (!overrides.has(key(8))) overrides.set(key(8), account(Buffer.concat([Buffer.from([2]), d.addresses[ix41.accounts[5]!]!.toBuffer()]), 1_120_560));
        } else {
          const sess = Buffer.alloc(SESSION_BYTES); sess[META_OFF + 159] = 1; sess[LATE_ATTACH_OFF] = o.payout === "paused" ? 4 : 2;
          overrides.set(key(5), account(sess));
        }
      }
      return sig;
    },
  } as unknown as Connection;
  return { connection, sends, overrides, account, cfg, tree, pool, setDown: (v: boolean) => { rpcDown = v; } };
}
