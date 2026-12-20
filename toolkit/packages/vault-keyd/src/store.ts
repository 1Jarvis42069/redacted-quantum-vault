// The files of one seat's key store: the encrypted chain (chain.enc), the journal (state.json), the locks.
// The seed never leaves chain.enc in clear; state.json holds only the next index and the pending message hash.
import { closeSync, constants, fsyncSync, openSync, readFileSync, renameSync, statSync, writeSync } from "node:fs";
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import { execFileSync } from "node:child_process";
import * as sdk from "../../vault-sdk/src/index.ts";
import * as wots from "../../../apps/web/lib/pq-wots16.ts";
import * as v4 from "../../../apps/web/lib/pq-vault-v4.ts";

export type Origin = "ui" | "agent";
/** The journal. `pending`: index `index` is reserved for the message with sha256 `hash`; only that message is ever
 *  signed at this index. It clears only when the on-chain link moves past it. */
export type SeatState = { index: number; pending: { index: number; hash: string; origin: Origin; at: string; message?: string } | null;
  /** chain.enc's file identity when this journal was made (restore). A copied or restored directory has another one, and
   *  its journal may be behind a signature already published: the daemon refuses it (audit r1). */
  file?: { dev: number; ino: number };
  /** The Keychain account holding chain.enc's key (restore; audit r4, reviewer SDK M1): one per chain, so a new chain for a
   *  seat never needs the old chain's item removed. A journal without it (made before) uses <config>-<seat>. */
  keychain?: string };

/** open(2)'s O_EXLOCK on macOS (sys/fcntl.h): an flock-style exclusive lock taken at open, released at close or exit. */
const O_EXLOCK = 0x20;
/** An exclusive lock on `path`, or an error at once if another holder has it. Refuses on a platform without O_EXLOCK
 *  rather than run unlocked. */
export function exlock(path: string): number {
  if (process.platform !== "darwin") throw new Error("the key store needs open(2) O_EXLOCK (macOS); refusing to run unlocked");
  try { return openSync(path, constants.O_RDWR | constants.O_CREAT | O_EXLOCK | constants.O_NONBLOCK, 0o600); }
  catch (e) {
    if ((e as NodeJS.ErrnoException).code === "EAGAIN" || (e as NodeJS.ErrnoException).code === "EWOULDBLOCK") throw new Error(`${path} is locked by another process`);
    throw e;
  }
}

/** macOS fsync leaves data in the drive's own cache, so a power cut can still lose it. F_FULLFSYNC makes the drive
 *  write its cache out; Node cannot call it, so Python's fcntl does (about 6 ms). Without it the store refuses: a lost
 *  journal entry after a released signature could let one key sign two messages (K1). */
const FULLFSYNC = "import fcntl,os,sys\nfd=os.open(sys.argv[1],os.O_RDONLY)\nfcntl.fcntl(fd,fcntl.F_FULLFSYNC)";
export function fullSync(path: string) {
  try { execFileSync("/usr/bin/python3", ["-I", "-c", FULLFSYNC, path], { stdio: ["ignore", "ignore", "pipe"], timeout: 10_000 }); }
  catch (e) { throw new Error(`F_FULLFSYNC failed (${String((e as Error).message ?? e).split("\n")[0]}): the key store will not sign without it`); }
}
/** Temp file, fsync, rename, fsync the directory, then F_FULLFSYNC: after it returns the new content survives a crash
 *  and a power cut. */
export function writeAtomic(path: string, data: string) {
  const tmp = `${path}.tmp`, fd = openSync(tmp, "w", 0o600);
  try { writeSync(fd, data); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(tmp, path);
  const d = openSync(dirname(path), "r");
  try { fsyncSync(d); } finally { closeSync(d); }
  fullSync(path);
}

export const readState = (dir: string): SeatState => JSON.parse(readFileSync(join(dir, "state.json"), "utf8"));
export const writeState = (dir: string, s: SeatState) => writeAtomic(join(dir, "state.json"), JSON.stringify(s));
export const chainFileId = (dir: string) => { const st = statSync(join(dir, "chain.enc")); return { dev: st.dev, ino: st.ino }; };

const aad = (config: string, seat: number) => Buffer.from(`redacted-pq-keyd:chain:${config}:${seat}`);
const keyOk = (k: Uint8Array) => { if (k.length !== 32) throw new Error("the chain key is 32 bytes"); return k; };

/** AES-256-GCM over {seed, n}, bound to the config and seat. */
export function sealChain(dir: string, key: Uint8Array, config: string, seat: number, seed: Uint8Array, n: number) {
  const iv = randomBytes(12), c = createCipheriv("aes-256-gcm", keyOk(key), iv);
  c.setAAD(aad(config, seat));
  const ct = Buffer.concat([c.update(JSON.stringify({ seed: Buffer.from(seed).toString("hex"), n })), c.final()]);
  writeAtomic(join(dir, "chain.enc"), JSON.stringify({ v: 1, iv: iv.toString("base64"), tag: c.getAuthTag().toString("base64"), ct: ct.toString("base64") }));
}
export function openChain(dir: string, key: Uint8Array, config: string, seat: number): { seed: Uint8Array; n: number } {
  const f = JSON.parse(readFileSync(join(dir, "chain.enc"), "utf8"));
  const d = createDecipheriv("aes-256-gcm", keyOk(key), Buffer.from(f.iv, "base64"));
  d.setAAD(aad(config, seat));
  d.setAuthTag(Buffer.from(f.tag, "base64"));
  const p = sdk.parseSecretJson(Buffer.concat([d.update(Buffer.from(f.ct, "base64")), d.final()]).toString("utf8"), "the decrypted key chain") as { seed: string; n: number };
  return { seed: Buffer.from(p.seed, "hex"), n: p.n };
}

const sha = (...parts: Uint8Array[]) => new Uint8Array(createHash("sha256").update(sdk.cat(...parts)).digest());
const KEY_TAG = new TextEncoder().encode("redacted-pq-keyd:key:v1"), END_TAG = new TextEncoder().encode("redacted-pq-keyd:end:v1");
/** Key e's 32-byte WOTS master. */
export const masterKey = (seed: Uint8Array, e: number) => sha(KEY_TAG, seed, sdk.u32(e));
/** Links 0..n: link e = seatLink(pubkeyLeaf(key e), link e+1); link n closes the chain and names no key. */
export function chainLinks(seed: Uint8Array, n: number): Uint8Array[] {
  const l: Uint8Array[] = [sha(END_TAG, seed)];
  for (let e = n - 1; e >= 0; e--) l.unshift(v4.seatLink(wots.pubkeyLeaf(masterKey(seed, e)), l[0]!));
  return l;
}
