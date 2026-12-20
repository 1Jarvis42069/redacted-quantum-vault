import { PublicKey, type TransactionInstruction } from "@solana/web3.js";
import { digestBytes, hex, sha256Bytes } from "./bytes.ts";
import { PoolError } from "./errors.ts";
import { CAP_TREE_COUNT, CAP_TX_CAPPED_T192, MAX_INPUT_BYTES, QUERIES_T192, floatPda, type RoleName } from "./layout.ts";
import { createIx, lifecycleIx, queryCappedIx, sealCapIx, setupIx, uploadIx } from "./instructions.ts";
import { assembleV1Transaction, encodeV1Message, V1_MAX_BYTES } from "./v1.ts";
import { WARNING_TEXT, type PlanInput } from "./plan.ts";
import { parsePublicBin, publicFromSetupInput } from "./public.ts";
import { recordIx, type SessionFile } from "./session.ts";
import { routingRecord } from "./tree.ts";

/**
 * The capped relay plan (Freeze 2 C2, DESIGN §7): the one plan both the client (to compute the digest it reviews) and
 * the relayer (to rebuild and compare) build. Every row is one v1 transaction with one signer, the relayer.
 * Order: atomic birth (stake + both session grows), the other role creates, input upload, setup 30..37, attach 39,
 * five op-25 seals, 42 op-24 bottom queries, then 40, 41, 42. No cache account. At most 96 rows (the capped cap).
 */

/** Per-op compute limits measured on the 9728fe8 prod ELF (setup stages measured one by one). */
export const RELAY_CU: Record<number, number> = {
  23: 1_400_000, 24: 1_112_000, 25: 152_000, 30: 884_000, 31: 840_000, 32: 848_000, 33: 872_000, 34: 941_000,
  35: 1_231_000, 36: 431_000, 37: 556_000, 39: 609_000, 40: 109_000, 41: 1_400_000, 42: 92_000, 43: 121_000,
  // P-02 (r1): v1-sized uploads. Lab lifecycle measures 111,380 CU at 3,743 bytes: x1.1 + 36,000 = 158,518.
  46: 159_000,
  // Op 45 is not a plan row: the relayer's reclaim (B-03). Lab harness reclaim rows measure 31,264-35,317 CU.
  45: 92_000,
};
/** Stake + two session grows in one transaction. */
export const RELAY_BIRTH_CU = 363_000;
/** Upload parts in a capped relay upload: 5 cap proofs then 42 bottom queries. */
export const RELAY_UPLOAD_PARTS = CAP_TREE_COUNT + QUERIES_T192;

/** Walk the bounded binwire grammar, rejecting noncanonical fields and optional tags cheaply. */
export function checkInputShape(input: Uint8Array) {
  let at = 0;
  const bad = (): never => { throw new PoolError("BAD_SETUP_INPUT", "Malformed or unsupported setup input shape."); };
  const take = (n: number) => { const old = at; at += n; if (at > input.length) bad(); return old; };
  const u8 = () => input[take(1)]!;
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const u16 = () => view.getUint16(take(2), true);
  const field = () => { if (view.getUint32(take(4), true) >= 2130706433) bad(); };
  const fields = (n: number) => { for (let i = 0; i < n; i++) field(); };
  const cap = () => take(u8() * 32);
  const ext = () => fields(u16() * 8);
  const opt = (f: () => unknown) => { const tag = u8(); if (tag === 1) f(); else if (tag !== 0) bad(); return tag; };
  if (u8() !== 0xb1) bad();
  cap(); cap(); if (opt(cap) !== 1) bad();
  ext(); opt(ext); for (let n = u8(); n > 0; n--) ext(); opt(ext);
  for (let a = u8(); a > 0; a--) for (let b = u8(); b > 0; b--) for (let c = u8(); c > 0; c--) ext();
  for (let n = u8(); n > 0; n--) cap();
  fields(u8()); fields(2); ext();
  if (u8() !== 12) bad(); field();
  if (u16() !== 49) bad(); fields(49);
  if (at !== input.length) bad();
}

/** Validate all public values against the actual input before any queue entry or checker process. */
export function uploadStatement(publicBin: Uint8Array, input: Uint8Array) {
  if (input.length < 1 || input.length > MAX_INPUT_BYTES) throw new PoolError("BAD_SETUP_INPUT", `Setup input size must be 1..${MAX_INPUT_BYTES}.`);
  checkInputShape(input);
  const statement = publicFromSetupInput(input);
  const claimed = parsePublicBin(publicBin);
  const canon = (x: unknown) => JSON.stringify(x, (_k, v) => typeof v === "bigint" ? String(v) : v);
  if (canon(statement) !== canon(claimed)) throw new PoolError("RELAY_PUBLIC_MISMATCH", "public.bin differs from the actual setup input.");
  return statement;
}

/**
 * P-02 (r1): the input in v1-sized op 46 chunks: the largest chunk whose signed v1 packet (one signature, the op 46
 * CU limit, no heap request) fits 4,096 bytes. The legacy planner keeps `uploadAll` and its 1,232-byte packets.
 */
export function uploadAllV1(programId: PublicKey, payer: PublicKey, digest: Uint8Array, role: RoleName, payload: Uint8Array): TransactionInstruction[] {
  const fits = (n: number) => {
    try {
      const m = encodeV1Message({ payer, blockhash: PublicKey.default.toBase58(), ixs: [uploadIx(programId, payer, digest, role, 0, payload.subarray(0, n))], config: { cuLimit: RELAY_CU[46]!, heapBytes: null } });
      return assembleV1Transaction(m.messageBytes, [new Uint8Array(64)]).length <= V1_MAX_BYTES;
    } catch { return false; }
  };
  let lo = 1, hi = payload.length, step = 0;
  while (lo <= hi) { const mid = (lo + hi) >> 1; if (fits(mid)) { step = mid; lo = mid + 1; } else hi = mid - 1; }
  if (step < 1) throw new PoolError("TX_TOO_BIG", "Even a one-byte upload exceeds the v1 packet limit.");
  const out: TransactionInstruction[] = [];
  for (let off = 0; off < payload.length; off += step) out.push(uploadIx(programId, payer, digest, role, off, payload.subarray(off, Math.min(payload.length, off + step))));
  return out;
}

/** `queries` = the 47 capped upload parts: 5 cap proofs (op 25) then 42 bottom queries (op 24). */
export function buildRelayPlan(o: Pick<PlanInput, "programId" | "payer" | "recipient" | "kind" | "publicBin" | "setupInput" | "queries" | "allowPayerRecipient" | "routing" | "noteNullifierHash" | "contributionLamports">): SessionFile {
  const routing = o.routing ?? {};
  // B-07: the same refusal as the full planner (plan.ts checkIntent), first, so it is the error a caller sees.
  const same = o.kind === "withdraw" && o.recipient.equals(o.payer);
  if (same && !o.allowPayerRecipient) throw new PoolError("RECIPIENT_IS_PAYER", WARNING_TEXT.RECIPIENT_IS_PAYER);
  const st = uploadStatement(o.publicBin, o.setupInput);
  if (o.queries.length !== RELAY_UPLOAD_PARTS || o.queries.some((q) => q.length < 1 || q.length > 3774) || o.queries.slice(0, CAP_TREE_COUNT).some((q) => q.length % 32)) {
    throw new PoolError("RELAY_QUERY_MODE", "Expected five seals and 42 bottom queries (capped T192).");
  }
  if (st.pubSign !== 0 || !new PublicKey(st.recipient).equals(o.recipient)) throw new PoolError("PROOF_INTENT_MISMATCH", "The proof must bind the requested spend recipient.");
  // Round 5 (reviewer S2-L3): the same checks as the direct planner (plan.ts checkIntent), before anything is uploaded.
  // The relayer passes no contribution and checks the amount against the live Config (admission RELAY_BIRTH), so the
  // floor applies only to a contribution the caller read; a lowered op 60 value is never refused with the default.
  const contrib = o.contributionLamports;
  if (o.kind === "transfer" && !o.recipient.equals(floatPda(o.programId))) {
    throw new PoolError("FEE_ONLY_ACCOUNT", "A private transfer must name the pool float PDA as recipient (F1).", 190, { guard: 90 });
  }
  if (contrib !== undefined && (o.kind === "withdraw" || o.kind === "transfer") && st.pubAmount < contrib) {
    throw new PoolError(o.kind === "withdraw" ? "BELOW_MIN_EXIT" : "FEE_ONLY_RANGE", `The amount must be at least the ${contrib} lamport contribution.`, o.kind === "withdraw" ? 174 : 191, { guard: o.kind === "withdraw" ? 74 : 91 });
  }
  const digest = sha256Bytes(o.setupInput), nf = sha256Bytes(digestBytes(st.nullifier));
  if (o.noteNullifierHash && hex(o.noteNullifierHash) !== hex(nf)) {
    throw new PoolError("PROOF_NULLIFIER_MISMATCH", "The note's nullifier hash is not the nullifier in this proof.");
  }
  const session: SessionFile = {
    v: 1, kind: o.kind, programId: o.programId.toBase58(), payer: o.payer.toBase58(), recipient: o.recipient.toBase58(),
    digestHex: hex(digest), nullifierHashHex: hex(nf), warnings: same ? [{ code: "RECIPIENT_IS_PAYER", message: WARNING_TEXT.RECIPIENT_IS_PAYER }] : [], protocolFeeLamports: 0, denom: "SOL", txs: [],
    ...(o.routing ? { tree: routingRecord(o.routing) } : {}),
  };
  // P-01: rows of one `shared` group (input uploads, seals, bottom queries) form one wave, a lane each; every other row
  // is its own wave, so the barriers stay: birth, grows, all uploads, setup 0..7, attach, all seals, all queries, 40, 41, 42.
  let group: string | null = null;
  const add = (name: string, ix: TransactionInstruction, shared?: string) => {
    const op = ix.data[0]!, prev = session.txs[session.txs.length - 1];
    const same = !!shared && group === shared && !!prev;
    group = shared ?? null;
    session.txs.push({ wave: same ? prev!.wave : prev ? prev.wave + 1 : 0, lane: same ? prev!.lane + 1 : 0, ixs: [recordIx(name, ix)], signature: null, cuLimit: RELAY_CU[op]!, heapBytes: op >= 24 && op <= 41 ? 256 * 1024 : null, txVersion: "v1", sent: null });
  };
  const declaration = { root: digestBytes(st.root), pubSign: st.pubSign, recipient: o.recipient, pubAmount: st.pubAmount, nfhash: nf };
  for (const [role, size] of [["query", 6728], ["session", 14496], ["input", o.setupInput.length], ["progress", 16384], ["output", 12928]] as [RoleName, number][]) {
    for (let i = 0; i < Math.ceil(size / 10240); i++) add(`create-${role}`, createIx(o.programId, o.payer, digest, role, o.setupInput.length, role === "session" ? declaration : undefined, routing));
  }
  // Stake + both session grows are atomic. A stale-root/float refusal rolls back the payer's stake.
  const birth = session.txs.splice(0, 3);
  session.txs.unshift({ ...birth[0]!, ixs: birth.flatMap((t) => t.ixs), cuLimit: RELAY_BIRTH_CU });
  session.txs.forEach((t, i) => { t.wave = i; });
  for (const ix of uploadAllV1(o.programId, o.payer, digest, "input", o.setupInput)) add("upload-input", ix, "upload");
  for (let stage = 0; stage < 8; stage++) add(`setup-${stage}`, setupIx(o.programId, o.payer, digest, stage));
  add("attach", lifecycleIx(o.programId, o.payer, digest, nf, o.recipient, 39));
  for (let t = 0; t < CAP_TREE_COUNT; t++) add(`seal-${t}`, sealCapIx(o.programId, o.payer, digest, t, o.queries[t]!), "seal");
  for (let q = 0; q < QUERIES_T192; q++) add(`query-${q}`, queryCappedIx(o.programId, o.payer, digest, q, o.queries[CAP_TREE_COUNT + q]!), "query");
  for (const op of [40, 41, 42] as const) add(`lifecycle-${op}`, lifecycleIx(o.programId, o.payer, digest, nf, o.recipient, op, routing));
  if (session.txs.length > CAP_TX_CAPPED_T192) throw new PoolError("RELAY_PLAN_CAP", "Plan exceeds the signature reimbursement cap.");
  return session;
}
