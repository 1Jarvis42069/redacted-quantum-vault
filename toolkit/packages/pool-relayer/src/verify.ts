import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PublicKey } from "@solana/web3.js";
import { PoolError } from "@redacted-usd/pool-sdk";

const CLUSTER_GENESIS: Record<"localnet" | "devnet" | "mainnet-beta", string> = {
  localnet: "11111111111111111111111111111111",
  devnet: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
  "mainnet-beta": "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
};

/**
 * Full off-chain verification with the program's own verifier crate built natively (native/, pool-stmt at the
 * deployed program's source). It runs before the relayer pays for anything. The binary is pinned by SHA-256: a
 * relayer whose checker is not the one built for the deployed program refuses to start.
 */
export interface ProofVerifier {
  (o: { programId: PublicKey; setupInput: Uint8Array; queries: Uint8Array[] }): Promise<{ public: number[] }>;
}

/**
 * The mainnet-beta checker: scripts/build-checker.sh mainnet-beta at site/pool HEAD, pinned in native/PIN.json
 * clusters["mainnet-beta"].checkerSha256 (a test keeps the two equal). On mainnet-beta the relayer runs no other
 * checker, whatever RELAYER_VERIFY_SHA256 says.
 */
export const MAINNET_CHECKER_SHA256 = "8cbb5052b617225fa1b5b02978d7a30c45ae11043622ff38ac57a1a4f518f104";

/** `cluster` is the relayer's own cluster (config.ts reads it from the RPC genesis). The checker must be built for it. */
export function nativeVerifier(o: { bin: string; sha256: string; cluster: "localnet" | "devnet" | "mainnet-beta"; timeoutMs?: number; copyDir?: string }): ProofVerifier {
  const bytes = readFileSync(o.bin);
  const got = createHash("sha256").update(bytes).digest("hex");
  if (got !== o.sha256.toLowerCase()) throw new PoolError("RELAY_VERIFIER_PIN", `The proof checker at ${o.bin} is not the pinned build (sha256 ${got}).`);
  // Untyped callers: a missing or unknown cluster would compare undefined with undefined below.
  if (!Object.hasOwn(CLUSTER_GENESIS, o.cluster)) throw new PoolError("RELAY_VERIFIER_DOMAIN", `The relayer names no known cluster (${String(o.cluster)}) to check the proof checker against.`);
  // Checked before the binary is run at all (--domain below).
  if (o.cluster === "mainnet-beta" && got !== MAINNET_CHECKER_SHA256) {
    throw new PoolError("RELAY_VERIFIER_PIN", `On mainnet-beta the proof checker must be the pinned mainnet build (sha256 ${MAINNET_CHECKER_SHA256}); ${o.bin} is ${got}.`);
  }
  // reviewer r29 relayer2 M1: run a private copy of the bytes just hashed (a 0700 directory, a 0500 file), never the build
  // path, which a later build-checker.sh may overwrite; the copy is hashed again before every run.
  const dir = mkdtempSync(join(o.copyDir ?? tmpdir(), "pool-relay-verify-"));
  chmodSync(dir, 0o700);
  const bin = join(dir, "pool-relay-verify");
  writeFileSync(bin, bytes, { mode: 0o500 });
  chmodSync(bin, 0o500);
  const intact = () => createHash("sha256").update(readFileSync(bin)).digest("hex") === got;
  const r = spawnSync(bin, ["--domain"], { encoding: "utf8", env: {}, timeout: 5_000 });
  if (r.status !== 0) {
    throw new PoolError("RELAY_VERIFIER_DOMAIN", `The proof checker at ${o.bin} does not report its cluster domain (--domain).`);
  }
  let parsed: { cluster?: string; genesis?: string } | null = null;
  try { parsed = JSON.parse((r.stdout ?? "").trim()) as { cluster?: string; genesis?: string }; } catch { /* handled below */ }
  const expectedGenesis = CLUSTER_GENESIS[o.cluster];
  if (!parsed || parsed.cluster !== o.cluster || parsed.genesis !== expectedGenesis) {
    throw new PoolError(
      "RELAY_VERIFIER_DOMAIN",
      `The proof checker at ${o.bin} is built for ${parsed?.cluster ?? "unknown"} (${parsed?.genesis ?? "?"}), not ${o.cluster} (${expectedGenesis}).`,
      null,
      { expectedCluster: o.cluster, expectedGenesis, gotCluster: parsed?.cluster ?? null, gotGenesis: parsed?.genesis ?? null },
    );
  }
  return ({ programId, setupInput, queries }) => new Promise((resolve, reject) => {
    let ok = false;
    try { ok = intact(); } catch { /* unreadable: refused below */ }
    if (!ok) return reject(new PoolError("RELAY_VERIFIER_PIN", "The relayer's copy of the proof checker changed after it was verified; nothing was checked or sent."));
    const u32 = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
    const input = Buffer.concat([Buffer.from(programId.toBytes()), u32(setupInput.length), setupInput, u32(queries.length), ...queries.flatMap((q) => [u32(q.length), q])]);
    const child = spawn(bin, [], { stdio: ["pipe", "pipe", "ignore"], env: {} });
    let out = "";
    const timer = setTimeout(() => child.kill("SIGKILL"), o.timeoutMs ?? 60_000);
    child.stdout.on("data", (c: Buffer) => { out += c.toString("utf8"); if (out.length > 4096) child.kill("SIGKILL"); });
    child.on("error", (e) => { clearTimeout(timer); reject(new PoolError("RELAY_VERIFIER_DOWN", `The proof checker did not run: ${e.message}`)); });
    child.on("close", (code) => {
      clearTimeout(timer);
      let r: { ok?: boolean; public?: number[]; stage?: string; error?: string } | null = null;
      try { r = JSON.parse(out.trim()); } catch { /* fall through */ }
      if (code === 0 && r?.ok === true && Array.isArray(r.public) && r.public.length === 49) return resolve({ public: r.public });
      if (code === 1 && r?.ok === false) return reject(new PoolError("RELAY_PROOF_INVALID", `The proof does not verify (${r.stage}: ${r.error}). Nothing was sent.`, null, { stage: r.stage }));
      reject(new PoolError("RELAY_VERIFIER_DOWN", "The proof checker stopped without an answer. Nothing was sent."));
    });
    child.stdin.on("error", () => undefined);
    child.stdin.end(input);
  });
}
