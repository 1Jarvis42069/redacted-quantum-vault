#!/usr/bin/env node
/**
 * pool-relayer: run as its own OS user. Output is red-X lines only: a failed job, a refusal the
 * operator must fix, or a start failure. Nothing about any request is printed.
 */
import { Connection } from "@solana/web3.js";
import { loadConfig } from "./config.ts";
import { alertLine } from "./alert.ts";
import { Journal } from "./journal.ts";
import { createRelayer, serveRelayer } from "./service.ts";
import { nativeVerifier } from "./verify.ts";

// r29 reviewer P-4: an alert line is the code and the job id only (alert.ts). reviewer r29 relayer2 L1: the start failure
// too (its message may name a host, a path or a key; the code says what to fix, RUNBOOK.md lists them).
const redx = (code: string, jobId?: string) => process.stderr.write(`${alertLine({ code, jobId })}\n`);
// relayer2 H1: a crash prints RELAY_CRASH and nothing else, then exits (the supervisor restarts it); never a stack or its text.
process.on("uncaughtException", () => { redx("RELAY_CRASH"); process.exit(1); });
process.on("unhandledRejection", () => { redx("RELAY_CRASH"); process.exit(1); });
// relayer2 L2: libraries (web3.js websocket retries) print through console; nothing they say reaches the log.
for (const k of ["log", "info", "warn", "error", "debug", "trace"] as const) console[k] = () => undefined;

try {
  const c = await loadConfig();
  const relayer = await createRelayer({
    connection: new Connection(c.rpcUrl, { commitment: "confirmed" }),
    keypairs: c.keypairs, programId: c.programId, journal: new Journal(c.journalDir),
    verify: nativeVerifier({ bin: c.verifyBin, sha256: c.verifySha256, cluster: c.cluster }),
    cluster: c.cluster,
    acceptSpends: c.acceptSpends,
    rentKeypair: c.rentKeypair,
    ...(c.readRpcUrl ? { readConnection: new Connection(c.readRpcUrl, { commitment: "confirmed" }) } : {}),
    pollMs: Number(process.env.RELAYER_POLL_MS ?? 400),
    onAlert: (a) => redx(a.code, a.jobId),
  });
  const { server } = await serveRelayer(relayer, { port: c.port });
  const stop = () => { relayer.close(); server.close(); setTimeout(() => process.exit(0), 2000).unref(); };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
  // One line so the operator (and the e2e) knows the door is up. No request data, ever.
  process.stdout.write(`pool-relayer up relayer=${c.keypairs[0]!.publicKey.toBase58()} keys=${c.keypairs.length} port=${c.port}${c.localnet ? " localnet" : ""}\n`);
} catch (e) {
  redx(e instanceof Error && "code" in e ? String((e as { code: unknown }).code) : "RELAY_START");
  process.exit(1);
}
