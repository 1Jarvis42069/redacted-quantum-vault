import { PoolError } from "./errors.ts";
import { loadWasmFromBytes, proveWithExports, type ProveOptions, type ProveRequest, type SplitBundle } from "./prover.ts";

type WorkerRequest = ProveOptions & { wasm: ArrayBuffer; request: ProveRequest };

export async function handleWorkerMessage(data: WorkerRequest): Promise<
  { ok: true; bundle: SplitBundle } | { ok: false; error: ReturnType<PoolError["toJSON"]> }
> {
  try {
    const exp = await loadWasmFromBytes(new Uint8Array(data.wasm), data);
    const bundle = proveWithExports(exp, data.request, data);
    return { ok: true, bundle };
  } catch (e) {
    if (e instanceof PoolError) return { ok: false, error: e.toJSON() };
    return { ok: false, error: { code: "PROVE_FAILED", message: "The prover failed.", programCode: null, details: {} } };
  }
}

/**
 * Network lockdown for the prover worker: it holds the witness, so it gets no way to send it anywhere. The wasm has
 * no imports (checked in loadWasmFromBytes); this removes the worker's own network and script-loading globals before
 * the first message. Defense in depth, not a CSP: the worker chunk's URL is hashed, so no per-file header is set.
 */
export function lockdownWorker(g: Record<string, unknown>): string[] {
  const gone: string[] = [];
  for (const name of ["fetch", "XMLHttpRequest", "WebSocket", "WebTransport", "EventSource", "importScripts", "BroadcastChannel", "indexedDB", "caches", "Request"]) {
    if (!(name in g)) continue;
    try { Object.defineProperty(g, name, { value: undefined, writable: false, configurable: false }); gone.push(name); } catch { /* not configurable: left as is, listed by absence */ }
  }
  return gone;
}

const scope = globalThis as { onmessage?: ((ev: MessageEvent) => void) | null; postMessage?: (data: unknown) => void; window?: unknown };
if (typeof scope.postMessage === "function" && typeof scope.window === "undefined") {
  lockdownWorker(globalThis as unknown as Record<string, unknown>);
  scope.onmessage = (ev: MessageEvent) => {
    void handleWorkerMessage(ev.data as WorkerRequest).then((reply) => scope.postMessage!(reply));
  };
}
