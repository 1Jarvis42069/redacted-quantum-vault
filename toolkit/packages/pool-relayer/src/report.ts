import { createPrivateKey, createPublicKey, sign as edSign, verify as edVerify, type KeyObject } from "node:crypto";
import type { Keypair, PublicKey } from "@solana/web3.js";
import type { RelayStatus } from "@redacted-usd/pool-sdk";

/**
 * Every status the relayer reports is signed by the relayer key (ed25519, the same key that pays and signs every
 * step), so a report cannot be forged by the onion path or the clearnet door in front of it. The signed bytes are
 * a domain tag, the job id, and the canonical JSON of the status without its signature.
 */
export type SignedStatus = RelayStatus & { jobId: string; relayer: string; reportSig: string };

const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");

export function reportKey(kp: Keypair): KeyObject {
  return createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, Buffer.from(kp.secretKey.subarray(0, 32))]), format: "der", type: "pkcs8" });
}

function message(s: Omit<SignedStatus, "reportSig">): Buffer {
  const body = { jobId: s.jobId, relayer: s.relayer, state: s.state, steps: s.steps, code: s.code ?? null, message: s.message ?? null, retryAfterMs: s.retryAfterMs ?? null };
  return Buffer.from(`pool-relayer-report-v1\n${JSON.stringify(body)}`);
}

export function signStatus(key: KeyObject, relayer: PublicKey, jobId: string, st: RelayStatus): SignedStatus {
  const unsigned = { ...st, jobId, relayer: relayer.toBase58() };
  return { ...unsigned, reportSig: edSign(null, message(unsigned), key).toString("base64") };
}

export function checkStatus(relayer: PublicKey, s: SignedStatus): boolean {
  if (s.relayer !== relayer.toBase58() || typeof s.reportSig !== "string") return false;
  const pub = createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(relayer.toBytes())]), format: "der", type: "spki" });
  const { reportSig, ...rest } = s;
  return edVerify(null, message(rest), pub, Buffer.from(reportSig, "base64"));
}
