import { readU64 } from "./bytes.ts";
import { PoolError } from "./errors.ts";
import { P } from "./field.ts";

export const NUM_PUBLIC = 49;

export interface PublicStatement {
  root: number[];
  nullifier: number[];
  /** 32-byte recipient, rebuilt from 16 little-endian u16 limbs. */
  recipient: Uint8Array;
  mode: number;
  cOut: number[];
  pubAmount: bigint;
  pubSign: number;
}

function elem(v: bigint, i: number): number {
  if (v > 0xffffffffn || v >= BigInt(P)) {
    throw new PoolError("BAD_PUBLIC_BIN", `Public value ${i} is not a canonical field element.`, null, { index: i });
  }
  return Number(v);
}

/** Encode a 32-byte recipient address into 16 little-endian u16 field limbs (DESIGN §12). */
export function recipientToLimbs(bytes: Uint8Array): number[] {
  if (bytes.length !== 32) throw new PoolError("BAD_RECIPIENT_LIMBS", "Recipient must be 32 bytes.", 120);
  const view = new DataView(bytes.buffer, bytes.byteOffset, 32);
  const limbs: number[] = [];
  for (let i = 0; i < 16; i++) limbs.push(view.getUint16(i * 2, true));
  return limbs;
}

/** Decode 16 little-endian u16 limbs back into a 32-byte recipient address (DESIGN §12). */
export function limbsToRecipient(limbs: readonly number[]): Uint8Array {
  if (limbs.length !== 16) throw new PoolError("BAD_RECIPIENT_LIMBS", "Recipient requires 16 u16 limbs.", 120);
  const out = new Uint8Array(32);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) {
    const limb = limbs[i]!;
    if (!Number.isInteger(limb) || limb < 0 || limb > 65535) {
      throw new PoolError("BAD_PUB_AMOUNT", "A recipient limb is above 65535.", 158, { index: i });
    }
    view.setUint16(i * 2, limb, true);
  }
  return out;
}

/** `public.bin`: 49 canonical field elements, each a little-endian u64. */
export function parsePublicBin(bin: Uint8Array): PublicStatement {
  if (bin.length !== NUM_PUBLIC * 8) {
    throw new PoolError("BAD_PUBLIC_BIN", `public.bin must be ${NUM_PUBLIC * 8} bytes.`, null, { length: bin.length });
  }
  const v: number[] = [];
  for (let i = 0; i < NUM_PUBLIC; i++) v.push(elem(readU64(bin, i * 8), i));
  const recipient = limbsToRecipient(v.slice(18, 34));
  let pubAmount = 0n;
  for (let j = 0; j < 4; j++) {
    const limb = v[44 + j]!;
    if (limb > 65535) throw new PoolError("BAD_PUB_AMOUNT", "A public-amount limb is above 65535.", 158, { index: 44 + j });
    pubAmount |= BigInt(limb) << BigInt(16 * j);
  }
  const pubSign = v[48]!;
  if (pubSign !== 0 && pubSign !== 1) throw new PoolError("BAD_PUB_AMOUNT", "pub_sign must be 0 or 1.", 158);
  const mode = v[34]!;
  if (mode !== 1) throw new PoolError("BAD_PUBLIC_BIN", "The statement mode must be 1.", null, { mode });
  return {
    root: v.slice(0, 9),
    nullifier: v.slice(9, 18),
    recipient,
    mode,
    cOut: v.slice(35, 44),
    pubAmount,
    pubSign,
  };
}

const MAGIC_INPUT = 0xb1;
const EXT_BYTES = 8 * 4;

/**
 * The 49 public values inside `setup-input.bin` (binwire `encode_input`). These are the bytes the
 * program reads at attach (op 39), so amount, recipient and change are taken from here, not from
 * a separate public.bin that the chain never sees.
 */
export function publicFromSetupInput(input: Uint8Array): PublicStatement {
  let o = 0;
  const need = (n: number) => {
    if (o + n > input.length) throw new PoolError("BAD_SETUP_INPUT", "The setup input ended early.", null, { at: o });
  };
  const u8 = () => { need(1); return input[o++]!; };
  const u16 = () => { need(2); const v = input[o]! | (input[o + 1]! << 8); o += 2; return v; };
  const skip = (n: number) => { need(n); o += n; };
  const cap = () => skip(u8() * 32);
  const extVec = () => skip(u16() * EXT_BYTES);
  if (u8() !== MAGIC_INPUT) throw new PoolError("BAD_SETUP_INPUT", "The setup input does not start with the input magic.");
  cap(); cap();
  if (u8() === 1) cap();
  extVec();
  if (u8() === 1) extVec();
  for (let n = u8(); n > 0; n--) extVec();
  if (u8() === 1) extVec();
  for (let a = u8(); a > 0; a--) for (let b = u8(); b > 0; b--) for (let c = u8(); c > 0; c--) extVec();
  for (let n = u8(); n > 0; n--) cap();
  skip(u8() * 4);
  skip(8);
  extVec();
  skip(1 + 4);
  const npub = u16();
  if (npub !== NUM_PUBLIC) throw new PoolError("BAD_PUBLIC_LEN", `The setup input has ${npub} public values. The program needs ${NUM_PUBLIC}.`, 117);
  need(npub * 4);
  const bin = new Uint8Array(NUM_PUBLIC * 8);
  const view = new DataView(bin.buffer);
  for (let i = 0; i < NUM_PUBLIC; i++) view.setBigUint64(i * 8, BigInt(new DataView(input.buffer, input.byteOffset + o + i * 4, 4).getUint32(0, true)), true);
  o += npub * 4;
  if (o !== input.length) throw new PoolError("BAD_SETUP_INPUT", "The setup input has trailing bytes.");
  return parsePublicBin(bin);
}
