// Fresh-chain restore (2.7, assumption C3): a lost or doubted store is never resumed. This makes a NEW chain from a
// random seed in a new directory and gives its link 0 and the ConfigChange that replaces the seat with it, for the
// member to open as a settings change (OpenConfig5). The new store signs nothing until that change has executed.
//   node src/restore.ts --dir <new state dir> --config <config address> --seat <n> [--keys 256] [--shared]
import { closeSync, existsSync, mkdirSync, chmodSync, readdirSync, rmSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { parseArgs } from "node:util";
import * as sdk from "../../vault-sdk/src/index.ts";
import { chainFileId, chainLinks, exlock, sealChain, writeState } from "./store.ts";
import { dropChainKey, keychainKey, newChainKey } from "./daemon.ts";

/** `newKey` (production: newChainKey) makes the chain's Keychain item and names its account; it runs only after the
 *  directory checks pass (audit r4, reviewer SDK L1), and `keySource` then reads that account. */
export async function restore(o: { dir: string; config: string; seat: number; keys: number; shared: boolean; newKey?(): string; dropKey?(account: string): void; keySource(account?: string): Promise<Uint8Array> }) {
  if (!Number.isInteger(o.keys) || o.keys < 1) throw new Error("keys: a positive whole number");
  // before anything is made (audit r7, reviewer client L: a bad seat failed after the Keychain item and the store)
  if (!Number.isInteger(o.seat) || o.seat < 0 || o.seat > 7) throw new Error("seat: a whole number from 0 to 7");
  try { new sdk.PublicKey(o.config); } catch { throw new Error("config: a vault config address (base58)"); } // audit r8 (reviewer client L)
  // A new or empty directory only: a restore never chmods or writes into a directory that holds anything (audit r1).
  // A directory left holding only daemon.lock (a restore stopped at the Keychain prompt) counts as empty (audit r5, reviewer SDK L).
  if (existsSync(o.dir) && readdirSync(o.dir).some((f) => f !== "daemon.lock")) throw new Error(`${o.dir} is not empty: a restore makes its chain in a new or empty directory`);
  mkdirSync(o.dir, { recursive: true, mode: 0o700 });
  chmodSync(o.dir, 0o700);
  const lock = exlock(join(o.dir, "daemon.lock")); // not while a daemon runs on this directory
  try {
    if (existsSync(join(o.dir, "chain.enc"))) throw new Error(`${o.dir} already holds a chain: a restore never resumes or overwrites one; use a new directory`);
    const seed = randomBytes(32), link0 = chainLinks(seed, o.keys)[0]!;
    const change = sdk.encodeConfigChange({ members: { remove: 1 << o.seat, add: [{ seat: o.seat, link: link0, role: "human", shared: o.shared }] } });
    const keychain = o.newKey?.(); // newChainKey removes its own item if making it fails part-way (audit r7, reviewer client L)
    // the item just made goes again if its key cannot be read (a Deny at the prompt), or the chain or the state cannot
    // be written (audit r6, reviewer client L), and so does what was written here (audit r7, reviewer L: a chain.enc left made
    // the directory "not empty" for the next restore). Nothing is enrolled yet: link0 is not on chain.
    try {
      const key = await o.keySource(keychain);
      sealChain(o.dir, key, o.config, o.seat, seed, o.keys);
      writeState(o.dir, { index: 0, pending: null, file: chainFileId(o.dir), ...(keychain ? { keychain } : {}) });
    } catch (e) {
      for (const f of readdirSync(o.dir)) if (f !== "daemon.lock") rmSync(join(o.dir, f), { force: true, recursive: true }); // it was empty
      if (keychain) {
        try { o.dropKey?.(keychain); }
        catch (d) { throw new Error(`${e instanceof Error ? e.message : String(e)}; the new Keychain item could not be removed (${d instanceof Error ? d.message : String(d)}): remove it with \`security delete-generic-password -s redacted-pq-keyd -a ${keychain}\``, { cause: e }); }
      }
      throw e;
    }
    return { link0, change };
  } finally { closeSync(lock); }
}

if (import.meta.main) {
  const { values: a } = parseArgs({ options: { dir: { type: "string" }, config: { type: "string" }, seat: { type: "string" }, keys: { type: "string", default: "256" }, shared: { type: "boolean", default: false } } });
  if (!a.dir || !a.config || !a.seat) throw new Error("usage: node src/restore.ts --dir <new state dir> --config <config address> --seat <n> [--keys 256] [--shared]");
  const seat = Number(a.seat), config = a.config;
  // A new Keychain item of its own, made once the directory checks pass. Answer Allow, never Always Allow.
  const r = await restore({ dir: a.dir, config, seat, keys: Number(a.keys), shared: a.shared, newKey: () => newChainKey(config, seat), dropKey: dropChainKey, keySource: (acc) => keychainKey(acc!) });
  console.log(JSON.stringify({ seat, link0: Buffer.from(r.link0).toString("hex"), configChange: Buffer.from(r.change).toString("hex"),
    next: "open this settings change (OpenConfig5) from a human seat, get it approved, execute it; then start the daemon on this directory" }, null, 2));
}
