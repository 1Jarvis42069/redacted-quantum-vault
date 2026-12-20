import { closeSync, fsyncSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeSync, existsSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { decodeSession, encodeSession, type SessionFile, type SessionTx } from "@redacted-usd/pool-sdk";

/**
 * Durable job journal. One directory per job:
 *   meta.json     id, plan digest, nullifier hash, state; kept after the job ends (de-duplication tombstone). Past
 *                 retention it is cut down to tombstoneOf (r29 reviewer P-5): no outlay, no times, no codes or messages
 *   session.json  the plan rebuilt from the upload, with every signed step, written (fsync + rename) before that
 *                 step is broadcast, so a restart resends the same signature instead of signing again
 *   steps.jsonl   append-only: the exact signed bytes of each step as first signed (the report the client checks)
 * session.json and steps.jsonl are deleted RETENTION_MS after the job ends (they name the recipient). The upload
 * itself is never stored: the plan holds every byte the chain needs.
 * No addresses of any requester are written anywhere: the service never reads one.
 */
export type JobState = "queued" | "streaming" | "waiting" | "done" | "failed";

export interface JobMeta {
  v: 1;
  id: string;
  digest: string;
  nullifierHash: string;
  state: JobState;
  outlay: string;
  attempts: number;
  createdMs: number;
  endedMs: number | null;
  code?: string;
  message?: string;
  /** r29 improvement 2: no step before this time (the random start delay by level); kept so a restart honours it. */
  startAtMs?: number;
  /** Medium up: random pauses between waves of steps (RELAY_STEP_JITTER_MAX_MS, per-job budget). */
  jitter?: boolean;
  /** Set when the job ended: true if nothing of it was signed or in flight, so the note may be uploaded again. */
  readmit?: boolean;
  /** B-03: the job ends with op 45 for its own session (lost race, or a born session that cannot finish). The code
   *  and message it ends with, and the reclaim step itself, saved before broadcast like every other step. */
  /** `relayerCaused`: the relayer's own failure (waits ran out, deadline passed). Only then may the same note come back,
   *  once the reclaim confirmed and the nullifier is unspent (r3 D7). Recipient-caused endings keep the lock. */
  cleanup?: { code: string; message: string; quiet: boolean; reclaim: SessionTx; relayerCaused?: boolean };
}

export const RETENTION_MS = 60 * 60 * 1000;

/** r29 reviewer P-5: what a job leaves past retention, only what de-duplication needs: its id (a pruned job can be
 *  followed again), plan digest, nullifier hash, end state, and whether the same note may come back (readmit, with the
 *  cleanup's relayer-caused rule folded in), and its end code (a fixed identifier a follow reports). No outlay,
 *  attempts, timestamps (0), message or reclaim. */
export function tombstoneOf(m: JobMeta): JobMeta {
  const readmit = m.state === "failed" && m.readmit === true && (!m.cleanup || m.cleanup.relayerCaused === true);
  return { v: 1, id: m.id, digest: m.digest, nullifierHash: m.nullifierHash, state: m.state, outlay: "0", attempts: 0, createdMs: 0, endedMs: 0, readmit, ...(m.code ? { code: m.code } : {}) };
}

function writeDurable(path: string, data: string | Uint8Array): void {
  const tmp = `${path}.tmp`;
  const fd = openSync(tmp, "w", 0o600);
  try { writeSync(fd, typeof data === "string" ? Buffer.from(data) : data); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(tmp, path);
}

function fsyncDir(dir: string): void {
  const fd = openSync(dir, "r");
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

export class Journal {
  readonly dir: string;
  constructor(dir: string) {
    this.dir = dir;
    mkdirSync(join(dir, "jobs"), { recursive: true, mode: 0o700 });
    chmodSync(dir, 0o700);
  }

  private jobDir(id: string): string {
    if (!/^[0-9a-f]{32}$/.test(id)) throw new Error("bad job id");
    return join(this.dir, "jobs", id);
  }

  create(meta: JobMeta, session: SessionFile): void {
    const d = this.jobDir(meta.id);
    mkdirSync(d, { mode: 0o700 });
    writeDurable(join(d, "session.json"), encodeSession(session));
    writeDurable(join(d, "meta.json"), JSON.stringify(meta));
    fsyncDir(d);
    fsyncDir(join(this.dir, "jobs"));
  }

  saveSession(id: string, session: SessionFile): void { writeDurable(join(this.jobDir(id), "session.json"), encodeSession(session)); }
  saveMeta(meta: JobMeta): void { writeDurable(join(this.jobDir(meta.id), "meta.json"), JSON.stringify(meta)); }

  appendStep(id: string, index: number, rawB64: string): void {
    const fd = openSync(join(this.jobDir(id), "steps.jsonl"), "a", 0o600);
    try { writeSync(fd, `${JSON.stringify({ i: index, raw: rawB64 })}\n`); fsyncSync(fd); } finally { closeSync(fd); }
  }

  /** Every job with a meta file. A directory without one was never acknowledged to a client and is removed. */
  load(): { meta: JobMeta; session: SessionFile | null; steps: Map<number, string> }[] {
    const out: { meta: JobMeta; session: SessionFile | null; steps: Map<number, string> }[] = [];
    for (const id of readdirSync(join(this.dir, "jobs"))) {
      const d = join(this.dir, "jobs", id);
      if (!/^[0-9a-f]{32}$/.test(id) || !statSync(d).isDirectory()) continue;
      if (!existsSync(join(d, "meta.json"))) { rmSync(d, { recursive: true, force: true }); continue; }
      const meta = JSON.parse(readFileSync(join(d, "meta.json"), "utf8")) as JobMeta;
      const session = existsSync(join(d, "session.json")) ? decodeSession(readFileSync(join(d, "session.json"), "utf8")) : null;
      const steps = new Map<number, string>();
      if (existsSync(join(d, "steps.jsonl"))) {
        for (const line of readFileSync(join(d, "steps.jsonl"), "utf8").split("\n")) {
          if (!line) continue;
          try { const r = JSON.parse(line) as { i: number; raw: string }; steps.set(r.i, r.raw); } catch { /* a torn last line */ }
        }
      }
      out.push({ meta, session, steps });
    }
    return out;
  }

  /** RETENTION_MS after a job ends: drop everything but the de-duplication tombstone, itself cut to tombstoneOf. */
  prune(id: string): void {
    rmSync(join(this.jobDir(id), "session.json"), { force: true });
    rmSync(join(this.jobDir(id), "steps.jsonl"), { force: true });
    const path = join(this.jobDir(id), "meta.json");
    if (existsSync(path)) writeDurable(path, JSON.stringify(tombstoneOf(JSON.parse(readFileSync(path, "utf8")) as JobMeta)));
  }
}
