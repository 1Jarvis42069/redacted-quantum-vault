import { argon2id, type Argon2idParams } from "./argon2.ts";
import { hex, unhex } from "./bytes.ts";
import { PoolError } from "./errors.ts";

export const STORE_MAGIC = "POOLNOTE1";
/** Documented default. Unit tests pass a few-kibibyte parameter set and do not use this. */
export const DEFAULT_ARGON: Argon2idParams = { m: 65536, t: 3, p: 1 };

export interface NoteRecord {
  id: string;
  seedHex: string;
  value: string;
  birthCount: string | null;
}

export interface NotePlaintext {
  v: 1;
  masterSeedHex: string;
  notes: NoteRecord[];
}

export interface StoreHeader {
  t: number;
  m: number;
  p: number;
  salt: Uint8Array;
  nonce: Uint8Array;
}

const HEADER = 9 + 1 + 4 + 4 + 4 + 16 + 12;

function le32(n: number): void {
  if (n < 0 || n > 0xffffffff) throw new PoolError("BAD_STORE", "A store parameter does not fit in u32.");
}

/** Argon2id password, then AES-256-GCM. The master seed and note seeds exist only inside the ciphertext. */
export async function encryptStore(plain: NotePlaintext, passphrase: string, params: Argon2idParams, salt = random(16), nonce = random(12)): Promise<Uint8Array> {
  le32(params.t); le32(params.m); le32(params.p);
  const key = await aesKey(passphrase, salt, params);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: copyBytes(nonce) }, key, copyBytes(new TextEncoder().encode(JSON.stringify(plain)))));
  const out = new Uint8Array(HEADER + ct.length);
  out.set(new TextEncoder().encode(STORE_MAGIC), 0);
  out[9] = 1;
  const view = new DataView(out.buffer);
  view.setUint32(10, params.t, true);
  view.setUint32(14, params.m, true);
  view.setUint32(18, params.p, true);
  out.set(salt, 22);
  out.set(nonce, 38);
  out.set(ct, HEADER);
  return out;
}

export async function decryptStore(file: Uint8Array, passphrase: string): Promise<NotePlaintext> {
  if (file.length < HEADER + 16) throw new PoolError("BAD_STORE", "The note file is too short.");
  const magic = new TextDecoder().decode(file.subarray(0, 9));
  if (magic !== STORE_MAGIC || file[9] !== 1) throw new PoolError("BAD_STORE", "The note file is not a POOLNOTE1 version 1 blob.");
  const view = new DataView(file.buffer, file.byteOffset, file.byteLength);
  const params = { t: view.getUint32(10, true), m: view.getUint32(14, true), p: view.getUint32(18, true) };
  const salt = file.subarray(22, 38);
  const nonce = file.subarray(38, 50);
  const key = await aesKey(passphrase, salt, params);
  let opened: ArrayBuffer;
  try {
    opened = await crypto.subtle.decrypt({ name: "AES-GCM", iv: copyBytes(nonce) }, key, copyBytes(file.subarray(HEADER)));
  } catch {
    throw new PoolError("BAD_PASSPHRASE", "The passphrase did not open this note file.");
  }
  const parsed = JSON.parse(new TextDecoder().decode(opened)) as NotePlaintext;
  if (parsed.v !== 1 || typeof parsed.masterSeedHex !== "string" || !Array.isArray(parsed.notes)) {
    throw new PoolError("BAD_STORE", "The opened note file is not version 1.");
  }
  return parsed;
}

export function emptyPlaintext(masterSeed: Uint8Array): NotePlaintext {
  if (masterSeed.length !== 32) throw new PoolError("BAD_SEED", "The master seed is 32 bytes.");
  return { v: 1, masterSeedHex: hex(masterSeed), notes: [] };
}

export function addNote(plain: NotePlaintext, note: NoteRecord): NotePlaintext {
  if (unhex(note.seedHex).length !== 32) throw new PoolError("BAD_SEED", "A note seed is 32 bytes.");
  return { ...plain, notes: plain.notes.concat(note) };
}

async function aesKey(passphrase: string, salt: Uint8Array, params: Argon2idParams): Promise<CryptoKey> {
  const tag = argon2id(new TextEncoder().encode(passphrase), salt, { ...params, tagLength: 32 });
  return crypto.subtle.importKey("raw", copyBytes(tag), "AES-GCM", false, ["encrypt", "decrypt"]);
}

function copyBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(bytes);
}

function random(n: number): Uint8Array {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

/** Authenticate a reopened user-held backup and bind it to the exact updated ciphertext. No secrets returned. */
/** Returns what the reopened file holds, for the clear-sign "Opened: …" line (owner 12-20). */
export async function verifyStoreBackup(candidate: Uint8Array, expected: Uint8Array, passphrase: string): Promise<NotePlaintext> {
  const plain = await decryptStore(candidate, passphrase);
  if (candidate.length !== expected.length || candidate.some((b, i) => b !== expected[i])) {
    throw new PoolError("BAD_STORE", "Choose the updated note file you just saved.");
  }
  return plain;
}
