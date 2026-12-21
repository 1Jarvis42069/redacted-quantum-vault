// A VoteSigner over the key store's socket: approveWith(client, ctx) and the other SDK flows work unchanged. The
// client never sees key material; which socket it uses (ui.sock or agent.sock) is its origin.
import { createConnection } from "node:net";
import type { VoteSigner } from "../../vault-sdk/src/index.ts";

/** One request, one newline-delimited JSON reply; a refusal rejects with the store's reason. */
export function request(sock: string, req: object): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const c = createConnection(sock);
    let buf = "", done = false;
    const finish = (f: () => void) => { if (!done) { done = true; c.end(); f(); } };
    c.setEncoding("utf8");
    c.on("connect", () => c.write(JSON.stringify(req) + "\n"));
    c.on("data", (d: string) => {
      buf += d;
      const k = buf.indexOf("\n");
      if (k < 0) return;
      const r = JSON.parse(buf.slice(0, k));
      finish(() => (r.ok ? resolve(r) : reject(new Error(r.error))));
    });
    c.on("error", (e) => finish(() => reject(e)));
    c.on("close", () => finish(() => reject(new Error("the key store closed the connection without a reply"))));
  });
}

const bytes = (h: unknown) => new Uint8Array(Buffer.from(String(h), "hex"));

/** `lastKey` (X-1): the desktop UI's word that the seat's LAST one-time key may go on something other than the seat's
 *  own renewal. The store still asks at the desktop, saying LAST KEY; from the agent socket it is refused. */
export function keydClient(sock: string, seat: number): Omit<VoteSigner, "sign"> & {
  sign(message: Uint8Array, ctx?: { change?: Uint8Array; lastKey?: true }): Promise<Uint8Array>;
  status(): Promise<Record<string, unknown>>; pauseAgent(): Promise<unknown>; resumeAgent(): Promise<unknown>; setFullSeat(on: boolean, settings?: boolean): Promise<unknown>; pending(): Promise<Record<string, unknown>>;
} {
  return {
    seat,
    async next() { return bytes((await request(sock, { op: "next" })).next); },
    async sign(message: Uint8Array, ctx?: { change?: Uint8Array; lastKey?: true }) {
      return bytes((await request(sock, { op: "sign", message: Buffer.from(message).toString("hex"), ...(ctx?.change ? { change: Buffer.from(ctx.change).toString("hex") } : {}), ...(ctx?.lastKey ? { lastKey: true } : {}) })).signature);
    },
    pending: () => request(sock, { op: "pending" }),
    status: () => request(sock, { op: "status" }),
    pauseAgent: () => request(sock, { op: "pause-agent" }),
    resumeAgent: () => request(sock, { op: "resume-agent" }),
    /** owner 2026-12-20: the vault owner gives the agent a full seat (on asks at the desktop) or takes it back. UI socket only. */
    setFullSeat: (on: boolean, settings = false) => request(sock, { op: "set-full-seat", on, settings }),
  };
}
