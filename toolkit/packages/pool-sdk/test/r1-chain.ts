// Round 1 (Section B) test chain: a mock RPC whose signature statuses follow what was actually broadcast, with the
// pool accounts the review reads. Based on the audit's probe setup (reviewer-B.md B1-B8).
import { createPrivateKey, sign } from "node:crypto";
import { Keypair, PublicKey, SYSVAR_RENT_PUBKEY, Transaction, type Connection } from "@solana/web3.js";
import { mockSpendEnv } from "./spend-env.ts";
import { base58, digestBytes } from "../src/bytes.ts";
import { configPda, floatPda, notetreePda, nullifierPda, poolPda, rolePda, SESSION_BYTES, META_OFF, LAYOUT_OFF, DEADLINE_TAIL_OFF } from "../src/layout.ts";
import { publicFromSetupInput } from "../src/public.ts";
import { CLUSTER_GENESIS } from "../src/prover.ts";
import { buildRelayPlan } from "../src/relay-plan.ts";
import { assembleV1Transaction, decodeV1Transaction } from "../src/v1.ts";
import type { V1Signer } from "../src/send-v1.ts";
import type { SessionFile } from "../src/session.ts";
import { cappedFiles } from "./capped-fixture.ts";

export const PROGRAM = new PublicKey(new Uint8Array(32).fill(0x9e));
export type Outcome = "ok" | "drop" | { err: unknown };

export function bundle(user = 0) {
  const { files, recipient } = cappedFiles(user);
  const queries = [...Array.from({ length: 5 }, (_, t) => files[`/q/cap/tree-${t}.bin`]!), ...Array.from({ length: 42 }, (_, q) => files[`/q/capped/query-${String(q).padStart(2, "0")}.bin`]!)];
  return { publicBin: files["/pub"]!, setupInput: files["/setup"]!, queries, recipient };
}

export function rig(o: { outcome?: (op: number, n: number) => Outcome; payerLamports?: number; plan?: (payer: PublicKey) => SessionFile } = {}) {
  const kp = Keypair.generate(), f = bundle(), st = publicFromSetupInput(f.setupInput);
  const session = o.plan ? o.plan(kp.publicKey) : buildRelayPlan({ programId: PROGRAM, payer: kp.publicKey, kind: "withdraw", ...f });
  const cfg = Buffer.alloc(256); cfg[0] = 2; cfg[72] = 4; cfg[73] = 42; cfg.writeBigUInt64LE(100000n, 104); cfg.writeBigUInt64LE(100_000_000_000n, 48);
  const tree = Buffer.alloc(10240); tree[0] = 1; tree[1] = 20; tree.writeUInt16LE(256, 2); tree.writeUInt32LE(1, 12); Buffer.from(digestBytes(st.root)).copy(tree, 784);
  const pool = Buffer.alloc(104); pool[0] = 1; pool.writeBigUInt64LE(5_000_000_000n, 40);
  const rent = Buffer.alloc(17); rent.writeBigUInt64LE(3480n); rent.writeDoubleLE(2, 8);
  const acct = (data: Buffer, lamports = 4e9, owner = PROGRAM) => ({ data, lamports, owner, executable: false, rentEpoch: 0 });
  const overrides = new Map<string, ReturnType<typeof acct> | null>();
  const statuses = new Map<string, { err: unknown; confirmationStatus: "confirmed" }>();
  const sends: { sig: string; ops: number[]; raw: Uint8Array }[] = [];
  const perOp = new Map<number, number>();
  let height = 0, hashes = 0;
  const account = (k: PublicKey) => overrides.has(k.toBase58()) ? overrides.get(k.toBase58())! : (k.equals(configPda(PROGRAM)) ? acct(cfg) : k.equals(notetreePda(PROGRAM)) ? acct(tree) : k.equals(poolPda(PROGRAM)) ? acct(pool) : k.equals(floatPda(PROGRAM)) ? acct(Buffer.alloc(64)) : k.equals(kp.publicKey) ? acct(Buffer.alloc(0), o.payerLamports ?? 4e9) : k.equals(SYSVAR_RENT_PUBKEY) ? acct(rent) : null);
  const decode = (raw: Uint8Array) => {
    if (raw[0] === 0x81) { const d = decodeV1Transaction(raw); return { sig: base58(raw.subarray(raw.length - 64)), ops: d.instructions.map((ix) => ix.data[0]!) }; }
    const t = Transaction.from(raw);
    return { sig: base58(t.signature!), ops: t.instructions.filter((ix) => ix.programId.equals(PROGRAM)).map((ix) => ix.data[0]!) };
  };
  const connection = {
    getGenesisHash: async () => CLUSTER_GENESIS.localnet,
    getMultipleAccountsInfo: async (keys: PublicKey[]) => keys.map(account),
    getMultipleAccountsInfoAndContext: async (keys: PublicKey[]) => ({ context: { slot: 100 }, value: keys.map(account) }),
    getLatestBlockhash: async () => { const b = new Uint8Array(32); new DataView(b.buffer).setUint32(0, ++hashes); return { blockhash: new PublicKey(b).toBase58(), lastValidBlockHeight: 1000 }; },
    getSignatureStatuses: async (sigs: string[]) => ({ value: sigs.map((s) => statuses.get(s) ?? null) }),
    getBlockHeight: async () => height,
    confirmTransaction: async (c: { signature: string }) => ({ value: { err: statuses.get(c.signature)?.err ?? null } }),
    sendRawTransaction: async (raw: Uint8Array) => {
      const bytes = new Uint8Array(raw), { sig, ops } = decode(bytes), op = ops[0] ?? -1;
      const n = perOp.get(op) ?? 0; perOp.set(op, n + 1);
      sends.push({ sig, ops, raw: bytes });
      const out = o.outcome?.(op, n) ?? "ok";
      if (out !== "drop" && !statuses.has(sig)) statuses.set(sig, { err: out === "ok" ? null : out.err, confirmationStatus: "confirmed" });
      return sig;
    },
  } as unknown as Connection;
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), kp.secretKey.subarray(0, 32)]), format: "der", type: "pkcs8" });
  let signedCount = 0;
  const v1Signer: V1Signer = { publicKey: kp.publicKey, signV1: async (us) => { signedCount += us.length; return us.map((u) => { const m = decodeV1Transaction(u).messageBytes; return assembleV1Transaction(m, [new Uint8Array(sign(null, m, key))]); }); } };
  const sessionKey = rolePda(PROGRAM, kp.publicKey, Buffer.from(session.digestHex, "hex"), "session").key;
  const nullifierKey = nullifierPda(PROGRAM, poolPda(PROGRAM), Buffer.from(session.nullifierHashHex, "hex")).key;
  /** A full-size session account: born, pinned to the proof root, optionally attached / late. */
  const sessionAccount = (x: { attached?: boolean; late?: boolean } = {}) => {
    const s = Buffer.alloc(SESSION_BYTES); s[META_OFF] = x.attached ? 1 : 0; s[META_OFF + 1] = 4; s[META_OFF + 2] = 42; s[META_OFF + 150] = 1; s[LAYOUT_OFF] = 2;
    s.writeUInt16LE(9000, DEADLINE_TAIL_OFF); Buffer.from(digestBytes(st.root)).copy(s, META_OFF + 4); s.writeBigUInt64LE(100000n, META_OFF + 160);
    return s;
  };
  return {
    kp, f, st, session, cfg, tree, pool, connection, spendEnv: mockSpendEnv(connection), overrides, acct, statuses, sends, v1Signer, sessionKey, nullifierKey, sessionAccount,
    signed: () => signedCount, setHeight: (h: number) => { height = h; },
    /** This session paid the note (op 41 landed): tombstone status 2 naming this session. */
    paidHere: () => overrides.set(nullifierKey.toBase58(), acct(Buffer.concat([Buffer.from([2]), sessionKey.toBuffer()]), 1_120_560)),
    /** The proof root leaves the ring (256 appends since). */
    rollRing: () => { tree.fill(0xab, 784, 784 + 36); },
    /** Another session paid this note: tombstone status 2 naming someone else. */
    paidElsewhere: () => overrides.set(nullifierKey.toBase58(), acct(Buffer.concat([Buffer.from([2]), Keypair.generate().publicKey.toBuffer()]), 1_120_560)),
  };
}
