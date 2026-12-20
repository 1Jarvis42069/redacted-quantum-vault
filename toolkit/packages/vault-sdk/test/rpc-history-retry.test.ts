import { test } from "node:test";
import assert from "node:assert/strict";
import { rpcHistory } from "../src/pockets.ts";

const ok = (result: unknown) => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 });
test("V2.1: rpcHistory asks again after 429 / 5xx / a dropped connection, then answers", async () => {
  const seq: Array<() => Response> = [() => new Response("busy", { status: 429 }), () => { throw new Error("socket hang up"); }, () => new Response("x", { status: 503 }), () => ok(123)];
  let n = 0;
  const h = rpcHistory("http://rpc", (async () => seq[n++]!()) as typeof fetch, 1);
  assert.equal(await h.transaction("sig" as never) as unknown, 123);
  assert.equal(n, 4);
});
test("V2.1: rpcHistory gives up after 6 tries and names the status; a 400 is not retried", async () => {
  let n = 0;
  const h = rpcHistory("http://rpc", (async () => { n++; return new Response("busy", { status: 429 }); }) as typeof fetch, 1);
  await assert.rejects(h.transaction("sig" as never), /getTransaction: HTTP 429/);
  assert.equal(n, 6);
  let m = 0;
  const h2 = rpcHistory("http://rpc", (async () => { m++; return new Response("bad", { status: 400 }); }) as typeof fetch, 1);
  await assert.rejects(h2.transaction("sig" as never), /HTTP 400/);
  assert.equal(m, 1);
});
