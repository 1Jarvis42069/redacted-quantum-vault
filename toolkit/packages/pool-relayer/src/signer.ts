import { createPrivateKey, sign } from "node:crypto";
import type { Keypair, TransactionInstruction } from "@solana/web3.js";
import { buildSignedV1 } from "@redacted-usd/pool-sdk";

/** The relayer key as a raw-message signer (node ed25519). The v1 wire itself is the SDK's (pool-sdk v1.ts). */
export function keypairSigner(kp: Keypair) {
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), kp.secretKey.subarray(0, 32)]), format: "der", type: "pkcs8" });
  return { publicKey: kp.publicKey, signMessage: (m: Uint8Array) => new Uint8Array(sign(null, m, key)) };
}

/** One signed v1 step: `raw` wire bytes and the base58 signature. */
export async function signV1(kp: Keypair, blockhash: string, ixs: TransactionInstruction[], cuLimit: number, heapBytes: number | null) {
  const r = await buildSignedV1({ signer: keypairSigner(kp), blockhash, ixs, cuLimit, heapBytes });
  return { raw: Buffer.from(r.raw), signature: r.signature };
}
