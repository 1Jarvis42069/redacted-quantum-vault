// reviewer r29 relayer2 L6: onion URLs never go through the plain global fetch outside Tor Browser; socksFetch has an
// answer cap, a whole-request deadline, and keeps each value of a header sent twice.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, connect, type AddressInfo, type Socket } from "node:net";
import { PoolError } from "../src/errors.ts";
import { httpTransport, relayReadConnection } from "../src/relay.ts";
import { socksFetch } from "../src/tor.ts";
import { Keypair } from "@solana/web3.js";

const ONION = `http://${"a".repeat(56)}.onion/`;
const isCode = (c: string) => (e: unknown) => e instanceof PoolError && e.code === c;

test("L6: the plain global fetch is refused for an onion relayer (transport and read door); Tor Browser's page is not", async () => {
  const real = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (async () => { calls++; return new Response("{}", { status: 200 }); }) as typeof fetch;
  try {
    await assert.rejects(httpTransport().poll(ONION, "0".repeat(32)), isCode("RELAY_TOR_REQUIRED"));
    assert.throws(() => relayReadConnection({ onionUrl: ONION, relayer: Keypair.generate().publicKey }), isCode("RELAY_TOR_REQUIRED"));
    assert.equal(calls, 0, "nothing left the device");
    (globalThis as { location?: unknown }).location = { hostname: `${"a".repeat(56)}.onion` };
    await httpTransport().poll(ONION, "0".repeat(32)).catch(() => undefined);
    assert.equal(calls, 1, "on the onion page the browser fetch is Tor");
  } finally {
    globalThis.fetch = real;
    delete (globalThis as { location?: unknown }).location;
  }
});

/** A SOCKS5 stand-in that connects every CONNECT to a local raw HTTP server answering with `answer`. */
async function torWith(answer: (s: Socket) => void) {
  const http = createServer((s) => { s.once("data", () => answer(s)); s.on("error", () => undefined); });
  await new Promise<void>((r) => http.listen(0, "127.0.0.1", () => r()));
  const socks = createServer((c) => {
    c.on("error", () => undefined);
    c.once("data", () => {
      c.write(Buffer.from([5, 0]));
      c.once("data", () => {
        const up = connect((http.address() as AddressInfo).port, "127.0.0.1", () => { c.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0])); c.pipe(up); up.pipe(c); });
        up.on("error", () => c.destroy());
      });
    });
  });
  await new Promise<void>((r) => socks.listen(0, "127.0.0.1", () => r()));
  return { proxy: `127.0.0.1:${(socks.address() as AddressInfo).port}`, close: () => { http.close(); socks.close(); } };
}

test("L6: socksFetch keeps both values of a doubled header, caps the answer and has a deadline", { timeout: 15_000 }, async () => {
  const two = await torWith((s) => s.end("HTTP/1.1 200 OK\r\nset-cookie: a=1\r\nset-cookie: b=2\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"));
  const big = await torWith((s) => { s.write("HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n"); s.end("x".repeat(2048)); });
  const slow = await torWith((s) => { s.write("HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n"); const t = setInterval(() => s.write("x"), 50); s.on("close", () => clearInterval(t)); });
  try {
    const r = await socksFetch(two.proxy)(ONION);
    assert.deepEqual(r.headers.getSetCookie(), ["a=1", "b=2"]);
    assert.equal(await r.text(), "ok");
    await assert.rejects(socksFetch(big.proxy, { maxBytes: 1024 })(ONION), isCode("RELAY_TOR_RESPONSE"));
    await assert.rejects(socksFetch(slow.proxy, { deadlineMs: 400 })(ONION), isCode("RELAY_TOR_UNAVAILABLE"));
  } finally { two.close(); big.close(); slow.close(); }
});
