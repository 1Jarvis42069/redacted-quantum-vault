// A fetch over a local Tor SOCKS5 port, for the review-over-Tor measurement (localnet-e2e.ts). Scripts only: the site
// runs in Tor Browser, which routes .onion itself. The onion name goes to Tor as a hostname (SOCKS5 ATYP 3), so
// nothing resolves it locally.
import { connect, type Socket } from "node:net";
import { request } from "node:http";

function socks(proxyHost: string, proxyPort: number, host: string, port: number): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const s = connect(proxyPort, proxyHost);
    let stage = 0, buf = Buffer.alloc(0);
    s.once("error", reject);
    s.on("connect", () => s.write(Buffer.from([5, 1, 0])));
    s.on("data", function onData(d: Buffer) {
      buf = Buffer.concat([buf, d]);
      if (stage === 0 && buf.length >= 2) {
        if (buf[0] !== 5 || buf[1] !== 0) return reject(new Error("SOCKS5: no-auth refused"));
        buf = buf.subarray(2); stage = 1;
        const h = Buffer.from(host);
        s.write(Buffer.concat([Buffer.from([5, 1, 0, 3, h.length]), h, Buffer.from([port >> 8, port & 255])]));
      }
      if (stage === 1 && buf.length >= 5) {
        if (buf[1] !== 0) return reject(new Error(`SOCKS5: connect failed (${buf[1]})`));
        const len = buf[3] === 1 ? 10 : buf[3] === 4 ? 22 : 7 + buf[4]!;
        if (buf.length < len) return;
        s.off("data", onData); s.off("error", reject);
        resolve(s);
      }
    });
  });
}

export function socksFetch(proxy: string): typeof fetch {
  const [ph, pp] = proxy.split(":");
  return (async (input: string | URL, init: RequestInit = {}) => {
    const u = new URL(String(input));
    const sock = await socks(ph!, Number(pp), u.hostname, Number(u.port || 80));
    const body = init.body == null ? undefined : typeof init.body === "string" ? init.body : Buffer.from(init.body as ArrayBuffer);
    const headers: Record<string, string> = {};
    new Headers(init.headers).forEach((v, k) => { headers[k] = v; });
    return new Promise<Response>((resolve, reject) => {
      const req = request({ host: u.hostname, path: u.pathname + u.search, method: init.method ?? "GET", headers, createConnection: () => sock }, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => { sock.destroy(); resolve(new Response(Buffer.concat(chunks), { status: res.statusCode ?? 500, headers: res.headers as Record<string, string> })); }); // one socket per request: closed, so the script can exit
        res.on("error", reject);
      });
      req.on("error", (e) => { sock.destroy(); reject(e); });
      if (body) req.write(body);
      req.end();
    });
  }) as typeof fetch;
}
