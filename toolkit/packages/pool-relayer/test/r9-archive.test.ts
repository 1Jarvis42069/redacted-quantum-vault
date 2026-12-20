import { test, mock } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair } from "@solana/web3.js";
import { PoolError, submitRelayUpload, planDigest } from "@redacted-usd/pool-sdk";
import { createRelayer } from "../src/service.ts";
import { Journal } from "../src/journal.ts";
import { PROGRAM } from "./fixtures.ts";
import { mockChain, publicOf, upload } from "./chain-mock.ts";

test("R9-F1-B2: adopted archive survives next pruner tick with bounded retention", async () => {
  const kp = Keypair.generate(), journal = new Journal(mkdtempSync(join(tmpdir(), "r9fix-reviewer-archive-"))), c = mockChain(kp), u = upload(kp);
  const opts = { connection: c.connection, keypair: kp, programId: PROGRAM, journal, verify: async () => ({ public: publicOf() }), pollMs: 1 };
  const first = await createRelayer(opts); const { jobId } = await first.submit(u.body); await first.idle(jobId); first.close();
  let time = Date.now() + 2 * 60 * 60 * 1000;
  const later = () => time;
  const second = await createRelayer({ ...opts, now: later }); second.close();          // load prunes
  mock.timers.enable({ apis: ["setInterval"] });
  const third = await createRelayer({ ...opts, now: later });
  try {
    assert.throws(() => third.status(jobId), (e: unknown) => e instanceof PoolError && e.code === "RELAY_NO_JOB");
    // The client's SENDING retry (reply to the first POST was lost): adopts the old job id.
    const adopted = await submitRelayUpload({ submit: async (_b, bytes) => third.submit(bytes), poll: async (_b, id) => third.status(id) }, "x", u.body, planDigest(u.session));
    assert.equal(adopted.jobId, jobId);
    const st = third.status(jobId); assert.equal(st.state, "waiting"); assert.equal(st.code, "RELAY_ARCHIVED");
    time += 5 * 60_000;
    mock.timers.tick(5 * 60_000);                                                        // pruner
    assert.doesNotThrow(() => assert.equal(third.status(jobId).code, "RELAY_ARCHIVED"));
    time += 60 * 60_000;
    mock.timers.tick(5 * 60_000);
    assert.throws(() => third.status(jobId), (e: unknown) => e instanceof PoolError && e.code === "RELAY_NO_JOB");
    assert.equal(journal.load()[0]!.session, null);
  } finally { third.close(); mock.timers.reset(); rmSync(journal.dir, { recursive: true, force: true }); }
});
