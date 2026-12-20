// The v6 signed message (ONE-PUSH-DESIGN-v4.md 1.7, program src/message.rs vote_message): 245 bytes, fixed.
import { ACTION_BURN, MSG6_LEN, PROGRAM_ID, VOTE_DOMAIN } from "./constants.ts";
import { i64, kb, u32, u64, type Key } from "./bytes.ts";

export type VoteFields = {
  action: number; program?: Key; config: Key; vault: Key; cluster: number; epoch: number; digest: Uint8Array;
  idx: bigint; kind: number; payloadHash: Uint8Array; validUntil: bigint; seat: number; seatEpoch: number; next: Uint8Array;
};

/** The 1.7 table, field by field, exactly as the program rebuilds it. */
export function voteMessage(f: VoteFields): Uint8Array {
  if (f.digest.length !== 32 || f.payloadHash.length !== 32 || f.next.length !== 32) throw new Error("digest, payload hash and next link are 32 bytes each");
  const m = new Uint8Array(MSG6_LEN);
  m.set(VOTE_DOMAIN, 0);
  m[25] = f.action;
  m.set(kb(f.program ?? PROGRAM_ID), 26);
  m.set(kb(f.config), 58);
  m.set(kb(f.vault), 90);
  m[122] = f.cluster;
  m.set(u32(f.epoch), 123);
  m.set(f.digest, 127);
  m.set(u64(f.idx), 159);
  m[167] = f.kind;
  m.set(f.payloadHash, 168);
  m.set(i64(f.validUntil), 200);
  m[208] = f.seat;
  m.set(u32(f.seatEpoch), 209);
  m.set(f.next, 213);
  return m;
}

/** BURN (1.7): spends a key on purpose; epoch, digest, idx, kind, hash and valid_until all zero. It never counts. */
export function burnMessage(o: { program?: Key; config: Key; vault: Key; cluster: number; seat: number; seatEpoch: number; next: Uint8Array }): Uint8Array {
  const z = new Uint8Array(32);
  return voteMessage({ ...o, action: ACTION_BURN, epoch: 0, digest: z, idx: 0n, kind: 0, payloadHash: z, validUntil: 0n });
}
