// r28 L-1: secrets are parsed by this one helper, whose error never repeats the text it was given. Node's JSON.parse
// message quotes the input ("... is not valid JSON"), so a Keychain secret or a decrypted store could leak into a log.
import { Keypair } from "@solana/web3.js";

/** JSON text that holds a secret, parsed; on failure a fixed message naming only `what`. */
export function parseSecretJson(raw: string, what: string): unknown {
  try { return JSON.parse(raw); } catch { throw new Error(`${what} is not valid JSON (its text is not shown)`); }
}
/** A Solana keypair kept as a JSON array of 64 bytes; on failure a fixed message naming only `what`. */
export function keypairFromSecretJson(raw: string, what: string): Keypair {
  const v = parseSecretJson(raw, what);
  try { return Keypair.fromSecretKey(Uint8Array.from(v as number[])); } catch { throw new Error(`${what} is not a 64-byte secret key (its text is not shown)`); }
}
