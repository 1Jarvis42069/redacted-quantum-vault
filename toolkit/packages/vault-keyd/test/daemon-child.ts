// A daemon in its own process, for the lock and crash tests: test key, fake chain (a file holding the link's hex).
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { startDaemon } from "../src/daemon.ts";
import * as sdk from "../../vault-sdk/src/index.ts";

const e = process.env;
await startDaemon({ dir: e.KEYD_DIR!, config: e.KEYD_CONFIG!, seat: Number(e.KEYD_SEAT), keySource: async () => Buffer.from(e.KEYD_KEY!, "hex"),
  chainView: async () => Buffer.from(readFileSync(e.KEYD_LINK_FILE!, "utf8"), "hex"),
  // the high-water mark (owner 11-22 item 1 B) in a file beside the fake chain's, so it outlives the process as the Keychain item does
  highWater: { read: async () => (existsSync(`${e.KEYD_LINK_FILE}.hw`) ? Number(readFileSync(`${e.KEYD_LINK_FILE}.hw`, "utf8")) : null), write: (i) => writeFileSync(`${e.KEYD_LINK_FILE}.hw`, String(i)) },
  // KEYD_ALLOW_UI=1: the desktop allows what the UI asks (never the agent); KEYD_PROPOSAL=<idx>:<payload hash hex>: one active proposal on the fake chain (KEYD_KLASS=pay: a payment, audit r14)
  confirm: async (s) => e.KEYD_ALLOW_UI === "1" && (s.startsWith("The desktop asks") || s.startsWith("A program on this computer asks")),
  proposalView: async (i) => {
    const [idx, h] = (e.KEYD_PROPOSAL ?? ":").split(":");
    return idx && BigInt(idx) === i ? { idx: i, config: new sdk.PublicKey(e.KEYD_CONFIG!), status: sdk.STATUS_ACTIVE, payloadHash: new Uint8Array(Buffer.from(h!, "hex")),
      kind: sdk.KIND_EXEC, klass: e.KEYD_KLASS === "pay" ? sdk.CLASS_PAYMENT : sdk.CLASS_NONE, proposer: new sdk.PublicKey(e.KEYD_CONFIG!), buffer: new sdk.PublicKey(e.KEYD_CONFIG!),
      // an honest RPC: the payload's own declaration (audit r3: keyd refuses a chain read that differs from it)
      declaration: e.KEYD_PAYLOAD ? [...sdk.decodeExecPayload5(new Uint8Array(Buffer.from(e.KEYD_PAYLOAD, "hex"))).declaration].map(([a, amount]) => ({ asset: new sdk.PublicKey(a), amount })) : [] } as unknown as sdk.Proposal5View : null;
  },
  // KEYD_PAYLOAD=<hex>: the proposal's payload bytes (an approval asks only over a payload it can read, audit r2)
  payloadView: async () => (e.KEYD_PAYLOAD ? new Uint8Array(Buffer.from(e.KEYD_PAYLOAD, "hex")) : null),
  testCrashAt: e.KEYD_TEST_CRASH_AFTER_DEBIT === "1" ? "after-debit" : e.KEYD_TEST_CRASH_AFTER_JOURNAL === "1" ? "after-journal" : undefined });
console.log("ready");
