// Jupiter's API host and key, for server code only (the key must never reach a browser). lite-api.jup.ag is being
// phased out (Jupiter's migration page, checked 2026-11-16): api.jup.ag serves the same paths; keyless it allows 0.5
// requests a second, with our key (Keychain JUPITER_API_KEY) more.
import { execFile } from "node:child_process";
export const JUP_HOST = "https://api.jup.ag";
let key: Promise<string | null> | null = null;
const jupKey = () => key ??= process.env.JUPITER_API_KEY ? Promise.resolve(process.env.JUPITER_API_KEY)
  : new Promise((ok) => execFile("security", ["find-generic-password", "-s", "jarvis", "-a", "JUPITER_API_KEY", "-w"], (e, out) => ok(e ? null : out.trim() || null)));
/** fetch() to Jupiter with our key added when we have one. */
export async function jupFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const k = await jupKey();
  return fetch(`${JUP_HOST}${path}`, { ...init, headers: { ...(init.headers as Record<string, string> | undefined), ...(k ? { "x-api-key": k } : {}) } });
}
