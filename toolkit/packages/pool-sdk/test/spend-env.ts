import { PublicKey, type Connection } from "@solana/web3.js";
import type { RelayTransportEnv } from "../src/relay.ts";

/** JSON-RPC wire adapter for the existing in-memory chain; never makes network calls. */
export function mockSpendEnv(connection: Connection): RelayTransportEnv {
  return { onionUrl: `http://${"a".repeat(56)}.onion/`, fetchImpl: (async (_url, init) => {
    const { id, method, params } = JSON.parse(String(init?.body));
    let result: unknown;
    if (method === "getGenesisHash") result = await connection.getGenesisHash();
    else if (method === "getMultipleAccounts") {
      const ctx = await connection.getMultipleAccountsInfoAndContext(params[0].map((k: string) => new PublicKey(k)));
      result = { ...ctx, value: ctx.value.map((a) => a ? { ...a, owner: a.owner.toBase58(), data: [a.data.toString("base64"), "base64"] } : null) };
    } else if (method === "getSignatureStatuses") result = { ...await connection.getSignatureStatuses(params[0]), context: { slot: 1 } };
    else throw new Error(`Unexpected mock RPC: ${method}`);
    return new Response(JSON.stringify({ jsonrpc: "2.0", id, result }));
  }) as typeof fetch };
}
