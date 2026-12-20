// The relayer answers 429 RELAY_SLOW_DOWN when a job's status is read too often (2/s, burst 10). Two tabs, or the site
// plus the CLI, following one job can reach that. Following must wait the hinted time and read again, not stop.
import { test } from "node:test";
import assert from "node:assert/strict";
import { httpTransport, relayFollow } from "../src/relay.ts";
import { planDigest } from "../src/review.ts";
import { PoolError } from "../src/errors.ts";
import { rig } from "./r1-chain.ts";

test("relayFollow waits out RELAY_SLOW_DOWN and keeps following", async () => {
  const c = rig();
  const session = { ...c.session, relay: { jobId: "job", planDigest: planDigest(c.session) } };
  let polls = 0;
  const r = await relayFollow({
    config: { siteUrl: "https://site.test/api/pool/relay/", relayer: c.kp.publicKey },
    transport: {
      submit: async () => ({ jobId: "job" }),
      poll: async () => {
        polls++;
        if (polls <= 2) throw new PoolError("RELAY_SLOW_DOWN", "Too many status reads for this job.", null, { httpStatus: 429, retryAfterMs: 5 });
        return { state: "waiting", code: "FLOAT_SHORT", steps: session.txs.map(() => null) } as never;
      },
    },
    session, save: () => {}, pollMs: 1,
  });
  assert.equal(polls, 3);
  assert.equal(r.status, "waiting");
});

test("httpTransport keeps the relayer's retryAfterMs on a refusal", async () => {
  const t = httpTransport((async () => new Response(JSON.stringify({ code: "RELAY_SLOW_DOWN", message: "slow", retryAfterMs: 500 }), { status: 429 })) as typeof fetch);
  await assert.rejects(t.poll("https://r.test/", "job"), (e: unknown) => e instanceof PoolError && e.code === "RELAY_SLOW_DOWN" && e.details.retryAfterMs === 500);
});
