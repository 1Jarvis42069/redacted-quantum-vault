// Node-only onion fetch for CLI/MCP. The hostname is resolved by Tor, never by local DNS.
import { connect, type Socket } from "node:net";
import { request } from "node:http";
import { checkOnionUrl } from "./relay.ts";
import { PoolError } from "./errors.ts";

function socks(proxyHost: string, proxyPort: number, host: string, port: number): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const s = connect(proxyPort, proxyHost);
    let stage = 0, buf = Buffer.alloc(0);
    // B-R8-6: Tor down / unreachable onion is its own code, not the generic CLI error. No direct request is made.
    const fail = (error: Error) => { s.destroy(); reject(new PoolError("RELAY_TOR_UNAVAILABLE", `Could not reach the relayer through Tor (SOCKS ${proxyHost}:${proxyPort}; set POOL_TOR_SOCKS): ${error.message}`)); };
    s.setTimeout(30_000, () => fail(new Error("Tor SOCKS connection timed out.")));
    s.once("error", fail);
    s.once("end", () => fail(new Error("Tor SOCKS connection closed.")));
    s.on("connect", () => s.write(Buffer.from([5, 1, 0])));
    s.on("data", function onData(d: Buffer) {
      buf = Buffer.concat([buf, d]);
      if (stage === 0 && buf.length >= 2) {
        if (buf[0] !== 5 || buf[1] !== 0) return fail(new Error("SOCKS5: no-auth refused"));
        buf = buf.subarray(2); stage = 1;
        const h = Buffer.from(host);
        s.write(Buffer.concat([Buffer.from([5, 1, 0, 3, h.length]), h, Buffer.from([port >> 8, port & 255])]));
      }
      if (stage === 1 && buf.length >= 5) {
        if (buf[1] !== 0) return fail(new Error(`SOCKS5: connect failed (${buf[1]})`));
        const len = buf[3] === 1 ? 10 : buf[3] === 4 ? 22 : 7 + buf[4]!;
        if (buf.length < len) return;
        s.off("data", onData); s.off("error", fail);
        s.removeAllListeners("end");
        if (buf.length > len) s.unshift(buf.subarray(len));
        resolve(s);
      }
    });
  });
}

/** relayer2 L6: the most a relayer answer over Tor may carry (a status, info or a read is far smaller). */
export const TOR_RESPONSE_MAX_BYTES = 4 * 1024 * 1024;
/** relayer2 L6: a whole request over Tor (connect, send, full answer) ends within this, whatever trickles in. */
export const TOR_REQUEST_DEADLINE_MS = 90_000;

export function socksFetch(proxy = "127.0.0.1:9050", o: { maxBytes?: number; deadlineMs?: number } = {}): typeof fetch {
  const [ph, pp] = proxy.split(":");
  if (!ph || !pp || !/^\d+$/.test(pp) || Number(pp) < 1 || Number(pp) > 65535) throw new PoolError("RELAY_TOR_CONFIG", "POOL_TOR_SOCKS must be host:port.");
  return (async (input: string | URL, init: RequestInit = {}) => {
    checkOnionUrl(String(input));
    const u = new URL(String(input));
    const sock = await socks(ph!, Number(pp), u.hostname, Number(u.port || 80));
    sock.setTimeout(30_000, () => sock.destroy(new Error("Tor HTTP request timed out.")));
    const body = init.body == null ? undefined : typeof init.body === "string" ? init.body : Buffer.from(init.body as ArrayBuffer);
    const headers: Record<string, string> = {};
    new Headers(init.headers).forEach((v, k) => { headers[k] = v; });
    return new Promise<Response>((resolve, reject) => {
      const max = o.maxBytes ?? TOR_RESPONSE_MAX_BYTES;
      let settled = false;
      const done = (f: () => void) => { if (settled) return; settled = true; clearTimeout(deadline); init.signal?.removeEventListener("abort", onAbort); sock.destroy(); f(); };
      const deadline = setTimeout(() => done(() => reject(new PoolError("RELAY_TOR_UNAVAILABLE", "The relayer did not answer through Tor in time."))), o.deadlineMs ?? TOR_REQUEST_DEADLINE_MS);
      const onAbort = () => done(() => reject(init.signal?.reason ?? new Error("aborted")));
      if (init.signal?.aborted) return onAbort();
      init.signal?.addEventListener("abort", onAbort, { once: true });
      const req = request({ host: u.hostname, path: u.pathname + u.search, method: init.method ?? "GET", headers, createConnection: () => sock }, (res) => {
        const chunks: Buffer[] = [];
        let n = 0;
        res.on("data", (c: Buffer) => {
          n += c.length;
          if (n > max) return done(() => reject(new PoolError("RELAY_TOR_RESPONSE", "The relayer's answer through Tor is larger than any relayer answer.")));
          chunks.push(c);
        });
        // relayer2 L6: a header sent twice arrives as an array; each value is kept, none is joined into another.
        const h = new Headers();
        for (const [k, v] of Object.entries(res.headers)) for (const one of Array.isArray(v) ? v : v === undefined ? [] : [v]) h.append(k, one);
        res.on("end", () => done(() => resolve(new Response(Buffer.concat(chunks), { status: res.statusCode ?? 500, headers: h })))); // one socket per request: closed, so the script can exit
        res.on("error", (e) => done(() => reject(e)));
      });
      req.on("error", (e) => done(() => reject(e)));
      if (body) req.write(body);
      req.end();
    });
  }) as typeof fetch;
}
