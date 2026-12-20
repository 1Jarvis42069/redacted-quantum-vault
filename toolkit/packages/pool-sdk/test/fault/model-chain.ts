// Round 3 fault injection (AUDIT-PLAN "owner 2026-11-30" item 3): a stateful model of the pool program and its RPC.
//
// The older mocks (test/r1-chain.ts, pool-relayer/test/chain-mock.ts) land every broadcast "ok" and never change an
// account, so a resume after a fault reads the same chain as before it. This model applies each landed transaction to
// account state (session born, attached, finalized, paid, closed; deposit pending, appended), debits and credits
// lamports, and refuses what the program refuses for state reasons (an account that already exists, a payout twice,
// a step on a closed session). A resumed client therefore reads what a real cluster would show after the fault.
//
// WHAT THE MODEL ASSUMES (each one is a place the mock can be wrong; the localnet cases check the top ones):
//  M1  Proofs, uploads (46), setup (30-37), seals (25) and queries (23/24) always succeed and change nothing the
//      clients read. The verifier is not run. A re-signed upload/query landing twice is harmless.
//  M2  Rent is (128 + bytes) * 6,960 lamports (3,480 per byte-year, threshold 2), the r1 mocks' rate.
//  M3  Every landed transaction, failed or not, costs its fee payer 5,000 lamports per signature.
//  M4  Birth (the transaction with op 43 role 3) creates the stake (role 5, STAKE_BYTES rent paid by the payer) and a
//      full-size session pinned to the declared root; the float fronts the other role accounts and is not debited
//      (only its reservation counter is). The late flag is set when the declared nullifier is already status 2.
//  M5  Creating an account that exists (a second birth, a second deposit of the same leaf) fails with
//      InstructionError [i, Custom 0] (the System program's AccountAlreadyInUse), and nothing of that tx applies.
//  M6  Op 39 needs the session (else Custom 105) and sets attached. Op 40 needs attached, refuses a nullifier held
//      by another session (Custom 124), opens the nullifier record (33 B rent from the payer) at status 1.
//      Op 41 needs status 1 naming this session, pays the declared recipient pubAmount from the pool (pub_sign 0) or
//      takes it from the payer (pub_sign 1, top-up), and sets status 2. A second op 41 fails Custom 124.
//      K reimbursement and the 0.0001 SOL float contribution are not modelled in balances.
//  M7  Op 42 (close) and op 45 (reclaim) follow lifecycle.rs stake_fate (pool 5a3b3f4 :2085-2090): close returns the
//      stake when !late && (finalized here || tombstone not mine); reclaim returns it when paid here (status 2 mine,
//      attached, finalized) or lost race (tombstone not mine, attached) and !late; otherwise the stake goes to the
//      float. Both close the session and the stake. Op 45 with no session sweeps a left-over stake to the payer.
//      A step on a closed session fails Custom 105.
//  M8  Op 53 creates the pending PDA (PENDING_BYTES, depositor at [45..77], contribution at [114..122]) and the
//      33-byte seen marker, and moves the principal + both rents + contribution from the depositor. Op 55 needs the
//      pending PDA (else Custom 160), closes it (rent back to the depositor) and appends one leaf to the note tree.
//  M9  A broadcast of a signature that already landed is accepted and changes nothing (the RPC's de-duplication).
//      Statuses are kept forever (searchTransactionHistory always finds a landed signature).
//  M10 Blockhashes never expire unless a test moves the block height (getBlockHeight is 10, lastValidBlockHeight 160).
//  M11 Preflight (skipPreflight false) simulates the transaction on a copy of the state and returns the program
//      error as "custom program error: 0x..", as web3.js does.
//  M12 A "process" is a Connection handle. Killing it makes every later call through it hang forever (the process
//      is gone; nothing more it does reaches the chain or its storage). Another handle sees the same chain.
import { Keypair, PublicKey, SYSVAR_RENT_PUBKEY, SystemProgram, Transaction, type Connection } from "@solana/web3.js";
import { base58, digestBytes } from "../../src/bytes.ts";
import { configPda, floatPda, notetreePda, nullifierPda, poolPda, rolePda, DEADLINE_TAIL_OFF, LATE_ATTACH_OFF, LAYOUT_OFF, META_ATTACHED_OFF, META_OFF, PENDING_BYTES, SESSION_BYTES, SESSION_LAYOUT, STAKE_BYTES } from "../../src/layout.ts";
import { CLUSTER_GENESIS } from "../../src/prover.ts";
import { decodeV1Transaction } from "../../src/v1.ts";
import type { SessionFile } from "../../src/session.ts";

export const RENT = (bytes: number) => BigInt(128 + bytes) * 6960n;
export const FEE = 5000n;
export const STAKE_RENT = RENT(STAKE_BYTES);
export const NULL_RENT = RENT(33);

type Acct = { lamports: bigint; data: Buffer; owner: PublicKey; executable: boolean };
type State = Map<string, Acct>;
const clone = (s: State): State => new Map([...s].map(([k, a]) => [k, { ...a, data: Buffer.from(a.data) }]));

/** What the fault hook may do with one broadcast. */
export type SendFault =
  | "land"          // lands; the call returns the signature
  | "throw"         // the RPC never saw it (transport error); nothing lands
  | "land-throw"    // lands; the call throws a timeout (the client does not learn it landed)
  | "drop"          // accepted, never lands (a dropped packet)
  | "land-kill"     // lands; the calling process dies (the call never returns)
  | "kill";         // the calling process dies before the RPC sees it; nothing lands

export interface SendInfo { proc: Proc; sig: string; step: number; session: string | null; ops: number[]; n: number }
export interface Proc { name: string; dead: boolean }

interface SessionMeta { key: string; payer: string; digest: string; root: Buffer; pubSign: number; recipient: string; pubAmount: bigint; nfhash: string; stake: string; attached: boolean; finalized: boolean; late: boolean; open: boolean; stakeFate: "held" | "returned" | "forfeited" }

class Refuse extends Error { ix: number; code: number; constructor(ix: number, code: number) { super(`model refusal Custom ${code} at ${ix}`); this.ix = ix; this.code = code; } }

const hexOf = (b: Uint8Array) => Buffer.from(b).toString("hex");

export class ModelChain {
  readonly programId: PublicKey;
  state: State = new Map();
  readonly statuses = new Map<string, { err: unknown; slot: number }>();
  /** Every broadcast the RPC accepted, with what happened to it. */
  readonly sends: { proc: string; sig: string; step: number; session: string | null; ops: number[]; landed: boolean; err: unknown; feePayer: string }[] = [];
  readonly sessions = new Map<string, SessionMeta>();
  readonly deposits: { leaf: string; depositor: string; amount: bigint; appended: boolean }[] = [];
  slot = 100;
  height = 10;
  private hashes = 0;
  private perStep = new Map<string, number>();
  private stepKeys = new Map<string, { session: string; index: number }>();
  /** The next `downCalls` RPC calls (any process) throw a transport error. */
  downCalls = 0;
  /** RPC calls throw until this time (ms since epoch). */
  downUntil = 0;
  onSend: ((i: SendInfo) => SendFault | undefined) | null = null;
  /** Called for every RPC call before it runs; may throw (a transport error) or kill the process. */
  onCall: ((method: string, proc: Proc) => void) | null = null;
  private killWaiters: ((p: Proc) => void)[] = [];

  constructor(o: { programId: PublicKey; roots?: Uint8Array[]; poolLamports?: bigint; maxPub?: bigint }) {
    this.programId = o.programId;
    const P = o.programId;
    const cfg = Buffer.alloc(256); cfg[0] = 2; cfg[72] = 4; cfg[73] = 42; cfg.writeBigUInt64LE(100_000_000_000n, 48); cfg.writeBigUInt64LE(100000n, 104);
    const tree = Buffer.alloc(10240); tree[0] = 1; tree[1] = 20; tree.writeUInt16LE(256, 2);
    const roots = o.roots ?? [];
    roots.forEach((r, i) => Buffer.from(r).copy(tree, 784 + i * 36));
    tree.writeUInt32LE(Math.max(roots.length - 1, 0), 4);   // nextIndex
    tree.writeUInt32LE(Math.max(roots.length - 1, 0), 8);   // ringHead
    tree.writeUInt32LE(roots.length, 12);                    // rootCount = nextIndex + 1
    const pool = Buffer.alloc(104); pool[0] = 1; pool.writeBigUInt64LE(o.maxPub ?? 5_000_000_000n, 40);
    const rent = Buffer.alloc(17); rent.writeBigUInt64LE(3480n); rent.writeDoubleLE(2, 8);
    this.put(configPda(P), cfg, 10_000_000n);
    this.put(notetreePda(P), tree, 100_000_000n);
    this.put(poolPda(P), pool, o.poolLamports ?? 50_000_000_000n);
    this.put(floatPda(P), Buffer.alloc(64), 10_000_000_000n);
    this.put(SYSVAR_RENT_PUBKEY, rent, 1n, SystemProgram.programId);
  }

  put(k: PublicKey | string, data: Buffer, lamports: bigint, owner: PublicKey = this.programId) {
    this.state.set(typeof k === "string" ? k : k.toBase58(), { lamports, data, owner, executable: false });
  }
  fund(k: PublicKey, lamports: bigint) { this.put(k, Buffer.alloc(0), lamports, SystemProgram.programId); }
  lamports(k: PublicKey | string) { return this.state.get(typeof k === "string" ? k : k.toBase58())?.lamports ?? 0n; }
  account(k: PublicKey | string) { return this.state.get(typeof k === "string" ? k : k.toBase58()) ?? null; }

  /** Register a plan so broadcasts are reported by step index. Its later re-plans (same digest) map the same way. */
  track(session: SessionFile) {
    session.txs.forEach((t, i) => this.stepKeys.set(t.ixs.map((ix) => ix.dataB64).join("|"), { session: session.digestHex, index: i }));
  }

  /** Resolves when some process is killed by a fault. */
  nextKill(): Promise<Proc> { return new Promise((r) => this.killWaiters.push(r)); }

  // ---- chain views used by invariants ----
  sessionOf(payer: PublicKey | string, digestHex: string) {
    return this.sessions.get(rolePda(this.programId, new PublicKey(payer), Buffer.from(digestHex, "hex"), "session").key.toBase58()) ?? null;
  }
  nullifier(nfhashHex: string) {
    const a = this.account(nullifierPda(this.programId, poolPda(this.programId), Buffer.from(nfhashHex, "hex")).key);
    return a && a.data.length === 33 ? { status: a.data[0]!, session: new PublicKey(a.data.subarray(1, 33)).toBase58() } : null;
  }
  /** Landed program effects for one plan digest (any payer). */
  landedOps(digestHex: string, op: number) { return this.sends.filter((s) => s.landed && !s.err && s.session === digestHex && s.ops.includes(op)); }
  landedSteps(digestHex: string, step: number) { return this.sends.filter((s) => s.landed && !s.err && s.session === digestHex && s.step === step); }
  births(nfhashHex: string) { return [...this.sessions.values()].filter((m) => m.nfhash === nfhashHex); }

  // ---- the RPC ----
  connection(name = "proc"): { connection: Connection; proc: Proc } {
    const proc: Proc = { name, dead: false };
    const never = <T>() => new Promise<T>(() => undefined);
    const gate = (method: string) => {
      if (proc.dead) return false;
      this.onCall?.(method, proc);
      if (proc.dead) return false;
      if (this.downCalls > 0) { this.downCalls--; throw new Error(`fetch failed (model RPC down: ${method})`); }
      if (Date.now() < this.downUntil) throw new Error(`fetch failed (model RPC outage: ${method})`);
      return true;
    };
    const read = (k: PublicKey) => {
      const a = this.state.get(k.toBase58());
      return a ? { data: Buffer.from(a.data), lamports: Number(a.lamports), owner: a.owner, executable: a.executable, rentEpoch: 0 } : null;
    };
    const c = {
      rpcEndpoint: "http://127.0.0.1:1",
      getGenesisHash: async () => (proc.dead ? never<string>() : CLUSTER_GENESIS.localnet),
      getMinimumBalanceForRentExemption: async (n: number) => { if (!gate("getMinimumBalanceForRentExemption")) return never(); return Number(RENT(n)); },
      getMultipleAccountsInfo: async (keys: PublicKey[]) => { if (!gate("getMultipleAccountsInfo")) return never(); return keys.map(read); },
      getMultipleAccountsInfoAndContext: async (keys: PublicKey[]) => { if (!gate("getMultipleAccountsInfo")) return never(); return { context: { slot: this.slot }, value: keys.map(read) }; },
      getAccountInfo: async (k: PublicKey) => { if (!gate("getAccountInfo")) return never(); return read(k); },
      getBalance: async (k: PublicKey) => { if (!gate("getBalance")) return never(); return Number(this.lamports(k)); },
      getLatestBlockhash: async () => {
        if (!gate("getLatestBlockhash")) return never();
        const b = new Uint8Array(32); new DataView(b.buffer).setUint32(0, ++this.hashes); b[31] = 7;
        return { blockhash: new PublicKey(b).toBase58(), lastValidBlockHeight: this.height + 150 };
      },
      getBlockHeight: async () => { if (!gate("getBlockHeight")) return never(); return this.height; },
      simulateTransaction: async () => { if (!gate("simulateTransaction")) return never(); return { context: { slot: this.slot }, value: { err: null, logs: [] } }; },
      getSignatureStatuses: async (sigs: string[]) => {
        if (!gate("getSignatureStatuses")) return never();
        return { context: { slot: this.slot }, value: sigs.map((s) => { const x = this.statuses.get(s); return x ? { slot: x.slot, confirmations: null, err: x.err, confirmationStatus: "confirmed" as const } : null; }) };
      },
      confirmTransaction: async (o: { signature: string }) => {
        if (!gate("confirmTransaction")) return never();
        const x = this.statuses.get(o.signature);
        if (!x) throw new Error("model: block height exceeded before the transaction landed");
        return { context: { slot: this.slot }, value: { err: x.err } };
      },
      sendRawTransaction: async (raw: Uint8Array, opts: { skipPreflight?: boolean } = {}) => {
        if (!gate("sendRawTransaction")) return never();
        const tx = this.decode(new Uint8Array(raw));
        const where = this.stepKeys.get(tx.key);
        const sk = `${where?.session ?? "?"}:${where?.index ?? tx.key}`;
        const n = this.perStep.get(sk) ?? 0; this.perStep.set(sk, n + 1);
        const info: SendInfo = { proc, sig: tx.sig, step: where?.index ?? -1, session: where?.session ?? null, ops: tx.ops, n };
        const fault = this.onSend?.(info) ?? "land";
        if (fault === "kill") { this.kill(proc); return never(); }
        if (fault === "throw") throw new Error("fetch failed (model transport: not delivered)");
        if (!opts.skipPreflight && !this.statuses.has(tx.sig)) {
          const sim = this.run(clone(this.state), tx);
          if (sim.err) {
            const e = sim.err as { InstructionError: [number, { Custom: number }] };
            throw Object.assign(new Error(`failed to send transaction: Transaction simulation failed: Error processing Instruction ${e.InstructionError[0]}: custom program error: 0x${e.InstructionError[1].Custom.toString(16)}`), { logs: [] });
          }
        }
        const record = { proc: proc.name, sig: tx.sig, step: info.step, session: info.session, ops: tx.ops, landed: false, err: null as unknown, feePayer: tx.feePayer };
        this.sends.push(record);
        if (fault === "drop") return tx.sig;
        this.land(tx, record);
        if (fault === "land-throw") throw new Error("model: request timed out (the transaction landed)");
        if (fault === "land-kill") { this.kill(proc); return never(); }
        return tx.sig;
      },
    };
    return { connection: c as unknown as Connection, proc };
  }

  kill(proc: Proc) {
    if (proc.dead) return;
    proc.dead = true;
    const w = this.killWaiters; this.killWaiters = [];
    for (const f of w) f(proc);
  }

  // ---- transactions ----
  private decode(raw: Uint8Array) {
    let sig: string, feePayer: string, signers: number;
    let ixs: { program: PublicKey; keys: PublicKey[]; signer: boolean[]; data: Buffer }[];
    if (raw[0] === 0x81) {
      const d = decodeV1Transaction(raw);
      sig = base58(d.signatures[0]!); feePayer = d.addresses[0]!.toBase58(); signers = d.numSigners;
      ixs = d.instructions.map((ix) => ({ program: d.addresses[ix.programIndex]!, keys: ix.accounts.map((a) => d.addresses[a]!), signer: ix.accounts.map((a) => a < d.numSigners), data: Buffer.from(ix.data) }));
    } else {
      const t = Transaction.from(raw);
      sig = base58(t.signature!); feePayer = t.feePayer!.toBase58(); signers = t.signatures.length;
      ixs = t.instructions.map((ix) => ({ program: ix.programId, keys: ix.keys.map((k) => k.pubkey), signer: ix.keys.map((k) => k.isSigner), data: Buffer.from(ix.data) }));
    }
    const prog = ixs.filter((ix) => ix.program.equals(this.programId));
    return { sig, feePayer, signers, ixs, ops: prog.map((ix) => ix.data[0]!), key: prog.map((ix) => ix.data.toString("base64")).join("|") };
  }

  private land(tx: ReturnType<ModelChain["decode"]>, record: { landed: boolean; err: unknown }) {
    if (this.statuses.has(tx.sig)) { record.landed = true; record.err = this.statuses.get(tx.sig)!.err; return; } // M9
    const before = this.state;
    const staged = clone(before);
    const r = this.run(staged, tx);
    // M3: the fee is charged whether or not the program refused.
    const base = r.err ? clone(before) : staged;
    const fp = base.get(tx.feePayer);
    if (fp) fp.lamports -= FEE * BigInt(tx.signers);
    this.state = base;
    if (!r.err) r.commit();
    this.slot++; this.height++;
    this.statuses.set(tx.sig, { err: r.err, slot: this.slot });
    record.landed = true; record.err = r.err;
  }

  /** Execute on `s`; returns err (InstructionError) or a commit for the model-side tables. */
  private run(s: State, tx: ReturnType<ModelChain["decode"]>): { err: unknown; commit(): void } {
    const P = this.programId;
    const pend: (() => void)[] = [];
    const metas = new Map<string, SessionMeta>([...this.sessions].map(([k, m]) => [k, { ...m }]));
    const get = (k: PublicKey | string) => s.get(typeof k === "string" ? k : k.toBase58());
    const debit = (k: PublicKey | string, n: bigint) => { const a = get(k); if (!a || a.lamports < n) throw new Refuse(-1, 1); a.lamports -= n; };
    const credit = (k: PublicKey | string, n: bigint) => { const key = typeof k === "string" ? k : k.toBase58(); const a = s.get(key); if (a) a.lamports += n; else s.set(key, { lamports: n, data: Buffer.alloc(0), owner: SystemProgram.programId, executable: false }); };
    const create = (k: PublicKey | string, bytes: number, payer: PublicKey | string, ix: number, owner = P) => {
      const key = typeof k === "string" ? k : k.toBase58();
      if (s.get(key)?.owner.equals(P)) throw new Refuse(ix, 0);
      debit(payer, RENT(bytes));
      s.set(key, { lamports: RENT(bytes), data: Buffer.alloc(bytes), owner, executable: false });
    };
    const close = (k: PublicKey | string, to: PublicKey | string) => { const key = typeof k === "string" ? k : k.toBase58(); const a = s.get(key); if (!a) return 0n; s.delete(key); credit(to, a.lamports); return a.lamports; };
    const floatAcct = () => get(floatPda(P))!;
    const reserve = (d: bigint) => { const f = floatAcct(); const v = f.data.readBigUInt64LE(1) + d; f.data.writeBigUInt64LE(v < 0n ? 0n : v, 1); };
    const syncSession = (m: SessionMeta) => {
      const a = get(m.key); if (!a) return;
      a.data[META_ATTACHED_OFF] = m.attached ? 1 : 0; a.data[LATE_ATTACH_OFF] = m.late ? 1 : 0;
    };
    const ixOffset = tx.ixs.length - tx.ixs.filter((ix) => ix.program.equals(P)).length; // legacy compute-budget ixs come first
    try {
      tx.ixs.forEach((ix, idx) => {
        if (!ix.program.equals(P)) return;
        const at = idx;
        const op = ix.data[0]!;
        const sessionFromLifecycle = () => { const m = metas.get(ix.keys[5]!.toBase58()); return m && m.open ? m : null; };
        switch (op) {
          case 43: {
            const role = ix.data[33]!, payer = ix.keys[1]!, target = ix.keys[2]!.toBase58(), digest = ix.data.subarray(1, 33);
            if (role === 5) { create(target, STAKE_BYTES, payer, at); reserve(0n); break; }
            if (role === 3) {
              const existing = metas.get(target);
              if (existing?.open || get(target)) {
                // M4: the birth tx creates then grows the session in one transaction (two role-3 rows); the grow is a no-op.
                if (existing && existing.open && pend.some((f) => (f as { born?: string }).born === target)) break;
                throw new Refuse(at, 0);
              }
              const root = ix.data.subarray(36, 72), recipient = new PublicKey(ix.data.subarray(73, 105)).toBase58();
              const nfhash = hexOf(ix.data.subarray(113, 145));
              const tomb = get(nullifierPda(P, poolPda(P), ix.data.subarray(113, 145)).key);
              const late = !!tomb && tomb.data.length === 33 && tomb.data[0] === 2;
              const data = Buffer.alloc(SESSION_BYTES);
              data[META_OFF + 1] = 4; data[META_OFF + 2] = 42; data[META_OFF + 150] = 1; data[LAYOUT_OFF] = SESSION_LAYOUT;
              Buffer.from(root).copy(data, META_OFF + 4); data.writeBigUInt64LE(100000n, META_OFF + 160);
              data.writeBigUInt64LE(BigInt(this.slot), META_OFF - 8); data.writeUInt16LE(9000, DEADLINE_TAIL_OFF);
              s.set(target, { lamports: RENT(SESSION_BYTES), data, owner: P, executable: false });
              reserve(RENT(SESSION_BYTES));
              const stake = rolePda(P, payer, digest, "query").key.toBase58();
              const m: SessionMeta = { key: target, payer: payer.toBase58(), digest: hexOf(digest), root: Buffer.from(root), pubSign: ix.data[72]!, recipient, pubAmount: ix.data.readBigUInt64LE(105), nfhash, stake, attached: false, finalized: false, late, open: true, stakeFate: "held" };
              metas.set(target, m); syncSession(m);
              const mark = Object.assign(() => undefined, { born: target }); pend.push(mark);
              break;
            }
            break; // roles 0, 1, 2: float-fronted (M4), no balance effect
          }
          case 39: { const m = sessionFromLifecycle(); if (!m) throw new Refuse(at, 105); m.attached = true; syncSession(m); break; }
          case 40: {
            const m = sessionFromLifecycle(); if (!m || !m.attached) throw new Refuse(at, 105);
            const nk = ix.keys[8]!.toBase58(), t = get(nk);
            if (t && t.data.length === 33) throw new Refuse(at, 124);
            create(nk, 33, ix.keys[1]!, at);
            const d = get(nk)!.data; d[0] = 1; new PublicKey(m.key).toBuffer().copy(d, 1);
            m.finalized = true; break;
          }
          case 41: {
            const m = sessionFromLifecycle(); if (!m) throw new Refuse(at, 105);
            const t = get(ix.keys[8]!); if (!t || t.data[0] !== 1 || !t.data.subarray(1, 33).equals(new PublicKey(m.key).toBuffer())) throw new Refuse(at, 124);
            if (m.pubSign === 0) { debit(poolPda(P), m.pubAmount); credit(m.recipient, m.pubAmount); }
            else { debit(m.payer, m.pubAmount); credit(poolPda(P), m.pubAmount); }
            t.data[0] = 2; break;
          }
          case 42: case 45: {
            const m = sessionFromLifecycle();
            if (!m) {
              if (op === 42) throw new Refuse(at, 105);
              // Op 45 with no session: only the payer's own stake can exist; it goes back to the payer (M7).
              const stake = ix.keys[7]!.toBase58();
              if (get(stake)) { close(stake, ix.keys[1]!); const sm = [...metas.values()].find((x) => x.stake === stake); if (sm) sm.stakeFate = "returned"; }
              break;
            }
            const t = get(ix.keys[8]!);
            const tomb = t && t.data.length === 33 ? { status: t.data[0]!, mine: t.data.subarray(1, 33).equals(new PublicKey(m.key).toBuffer()) } : null;
            let back: boolean;
            if (op === 42) {
              if (!(tomb && tomb.mine && tomb.status === 2)) throw new Refuse(at, 105);
              back = !m.late && (m.finalized || !(tomb?.mine ?? false));
            } else {
              const paidHere = !!tomb && tomb.mine && tomb.status === 2 && m.attached && m.finalized;
              const lost = !!tomb && !tomb.mine && m.attached;
              back = paidHere || (lost && !m.late);
              // A finalized-but-unpaid session's status-1 record is released with it.
              if (tomb && tomb.mine && tomb.status === 1) close(ix.keys[8]!, floatPda(P));
            }
            close(m.stake, back ? m.payer : floatPda(P));
            close(m.key, floatPda(P));
            reserve(-RENT(SESSION_BYTES));
            m.open = false; m.stakeFate = back ? "returned" : "forfeited";
            break;
          }
          case 53: {
            const depositor = ix.keys[0]!, amount = ix.data.readBigUInt64LE(1), leaf = ix.data.subarray(45, 81);
            const pending = ix.keys[5]!, seen = ix.keys[6]!;
            if (get(seen)?.owner.equals(P)) throw new Refuse(at, 0);
            create(pending, PENDING_BYTES, depositor, at); create(seen, 33, depositor, at);
            const d = get(pending)!.data; d[0] = 1; d.writeBigUInt64LE(amount, 1); depositor.toBuffer().copy(d, 45); d.writeBigUInt64LE(100000n, 114);
            debit(depositor, amount + 100000n); credit(poolPda(P), amount);
            const leafHex = hexOf(leaf);
            pend.push(() => this.deposits.push({ leaf: leafHex, depositor: depositor.toBase58(), amount, appended: false }));
            break;
          }
          case 55: {
            const pending = ix.keys[0]!; const a = get(pending);
            if (!a || !a.owner.equals(P)) throw new Refuse(at, 160);
            const depositor = new PublicKey(a.data.subarray(45, 77));
            close(pending, depositor); credit(floatPda(P), 100000n);
            const tree = get(notetreePda(P))!.data;
            const next = tree.readUInt32LE(4) + 1, head = (tree.readUInt32LE(8) + 1) % 256;
            tree.writeUInt32LE(next, 4); tree.writeUInt32LE(head, 8); tree.writeUInt32LE(tree.readUInt32LE(12) + 1, 12);
            tree.fill(0, 784 + head * 36, 784 + head * 36 + 36); tree.writeUInt32LE(next, 784 + head * 36); tree[784 + head * 36 + 35] = 0x5a;
            const owner = depositor.toBase58(), amount = a.data.readBigUInt64LE(1);
            pend.push(() => { const d = this.deposits.find((x) => x.depositor === owner && x.amount === amount && !x.appended); if (d) d.appended = true; });
            break;
          }
          default: break; // M1
        }
      });
    } catch (e) {
      if (!(e instanceof Refuse)) throw e;
      return { err: { InstructionError: [e.ix < 0 ? 0 : e.ix - (tx.ixs[0]?.program.equals(P) ? 0 : 0), { Custom: e.code }] }, commit: () => undefined };
    }
    void ixOffset;
    return { err: null, commit: () => { for (const [k, m] of metas) this.sessions.set(k, m); for (const f of pend) f(); } };
  }
}

/** The proof roots of the pinned capped fixtures (pool out/conc-e2e/part-b/u0..u5), for the note tree's ring. */
export function rootsOf(setupInputs: Uint8Array[], publicFromSetupInput: (b: Uint8Array) => { root: Uint8Array | number[] | bigint[] }) {
  return setupInputs.map((s) => digestBytes(publicFromSetupInput(s).root as never));
}

export { Keypair };
