// A relayer status signed as pool-relayer report.ts signs it (reviewer r29 F5: clients use only signed statuses).
import { createPrivateKey, sign } from "node:crypto";
import type { Keypair } from "@solana/web3.js";
import type { RelayStatus } from "../src/index.ts";

export function signedStatus(kp: Keypair, jobId: string, st: RelayStatus): RelayStatus & { jobId: string; relayer: string; reportSig: string } {
  const relayer = kp.publicKey.toBase58();
  const body = { jobId, relayer, state: st.state, steps: st.steps, code: st.code ?? null, message: st.message ?? null, retryAfterMs: st.retryAfterMs ?? null };
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(kp.secretKey.subarray(0, 32))]), format: "der", type: "pkcs8" });
  return { ...st, jobId, relayer, reportSig: sign(null, Buffer.from(`pool-relayer-report-v1\n${JSON.stringify(body)}`), key).toString("base64") };
}
