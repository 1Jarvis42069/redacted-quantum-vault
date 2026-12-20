import { sha256 } from "@noble/hashes/sha256";
import { ENGLISH } from "./wordlist.ts";

const WORD_INDEX = new Map(ENGLISH.map((w, i) => [w, i]));

/**
 * BIP-39 24-word encoding of the raw 32-byte seed. The checksum is SHA-256's first byte.
 * This is not BIP-32 and not BIP-39's PBKDF2 seed. The 32 bytes ARE the note master seed.
 */
export function seedToMnemonic(seed: Uint8Array): string {
  if (seed.length !== 32) throw new Error("a 24-word backup encodes 32 bytes");
  const checksum = sha256(seed)[0]!;
  const bits = bitsOf(seed) + checksum.toString(2).padStart(8, "0");
  const words: string[] = [];
  for (let i = 0; i < 24; i++) words.push(ENGLISH[Number.parseInt(bits.slice(i * 11, i * 11 + 11), 2)]!);
  return words.join(" ");
}

export function mnemonicToSeed(phrase: string): Uint8Array {
  const words = phrase.trim().toLowerCase().split(/\s+/);
  if (words.length !== 24) throw new Error("the backup is 24 words");
  let bits = "";
  for (const w of words) {
    const idx = WORD_INDEX.get(w);
    if (idx === undefined) throw new Error("a word is not in the English list");
    bits += idx.toString(2).padStart(11, "0");
  }
  const entropyBits = bits.slice(0, 256);
  const checksumBits = bits.slice(256);
  const seed = new Uint8Array(32);
  for (let i = 0; i < 32; i++) seed[i] = Number.parseInt(entropyBits.slice(i * 8, i * 8 + 8), 2);
  const expect = sha256(seed)[0]!.toString(2).padStart(8, "0");
  if (checksumBits !== expect) throw new Error("the backup checksum does not match");
  return seed;
}

function bitsOf(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += b.toString(2).padStart(8, "0");
  return s;
}
