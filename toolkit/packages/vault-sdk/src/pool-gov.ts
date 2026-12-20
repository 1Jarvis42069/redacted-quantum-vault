// V7 r2 (reviewer C, Medium): the pool's governance steps a vault proposal can carry, read for the CLI, MCP and the key
// store (vault-keyd) in the same words as the site's approval card (apps/web/lib/pool/pause-gov pauseStepLine,
// fee-gov feeStepLine): op 57 pause, op 58 resume (Config writable, the vault signing, one data byte) and op 66 the fee
// wallet (the same two accounts, the wallet read-only after them, the address in data[1..33]; all zero = back to the
// Float). The pool takes them only from the governance vault its Config names (Config[8..40]) and a fee wallet only when
// it is on the ed25519 curve, System-owned and holding no data (Custom 198). Each of those is checked against what was
// read from chain; anything not read, or not right, is ✗ (approved by nobody through these tools).
// Without a pool program in the settings, a step in this shape is ✗ too: it is named, never approved blind.
import { PublicKey, type TransactionInstruction } from "@solana/web3.js";
// V7 r5 (reviewer S1 M-1): ops 49-52 and 60-63 (Float target, value cap, Float withdrawal, proof suite, fee per note action,
// collected fees, migration, session deadline), read by pool-sdk admin.ts in the same words everywhere: the change, from
// what, and whether at once or after 48 h, checked against the Config as read now. A Float move (51, 61, 62) carries a ⚠
// naming where the funds go.
import { POOL_ADMIN_OPS, adminStepWords, readAdminStep, readGovSchedules, type GovSchedules } from "../../pool-sdk/src/admin.ts";

export const POOL_OP_PAUSE = 57;
export const POOL_OP_UNPAUSE = 58;
export const POOL_OP_SET_FEE_DESTINATION = 66;
/** The pool's Config account (pool-sdk layout.ts): 256 bytes, version 2; governance at 8, the fee wallet at 181. */
const CONFIG_BYTES = 256, CONFIG_VERSION = 2, GOV_OFF = 8, FEE_OFF = 181;
const SYSTEM = new PublicKey(new Uint8Array(32));

export const poolConfigPda = (program: PublicKey) => PublicKey.findProgramAddressSync([Buffer.from("config-r4")], program)[0];
export const poolFloatPda = (program: PublicKey) => PublicKey.findProgramAddressSync([Buffer.from("float-r4")], program)[0];
export const poolAccountPda = (program: PublicKey) => PublicKey.findProgramAddressSync([Buffer.from("pool-r4")], program)[0];

/** An account as read from chain: null when it does not exist, "unread" when the read failed. */
export type PoolGovAccount = { owner: PublicKey; data: Uint8Array; lamports?: number | bigint } | null | "unread";
/** What the reader checks a step against: the pool program (a setting, never built in), its Config, its Float (for op 51
 *  pending withdrawal amount verification, reviewer S1-03; and op 61/62 estimates), its Pool account (for op 62 surplus)
 *  and every proposed fee wallet as read now (poolGovReadContext). */
export type PoolGovRead = { program: PublicKey | null; config?: PoolGovAccount; float?: PoolGovAccount; pool?: PoolGovAccount; floatRent?: number | bigint | null; poolRent?: number | bigint | null; wallets?: Map<string, PoolGovAccount>; /** unix seconds; default this machine's clock */ now?: number };
export type PoolGovStepWords = { words: string; warnings: string[]; blocked: string[]; problemCode?: number };

const isAdminOp = (op: number | undefined) => op !== undefined && (POOL_ADMIN_OPS as readonly number[]).includes(op);
const looksLikePoolGov = (ix: TransactionInstruction, vault: PublicKey) => {
  const d = ix.data, op = d[0];
  if (isAdminOp(op)) return ix.keys.length >= 3 && ix.keys[0]!.pubkey.equals(poolConfigPda(ix.programId)) && (ix.keys[1]!.pubkey.equals(vault) || ix.keys[2]!.pubkey.equals(vault))
    || ix.keys.length === 2 && ix.keys[0]!.pubkey.equals(poolConfigPda(ix.programId)) && ix.keys[1]!.pubkey.equals(vault);
  if (op === 67) return d.length === 33 && ix.keys.length === 3 && ix.keys[0]!.pubkey.equals(poolConfigPda(ix.programId)) && ix.keys[1]!.pubkey.equals(vault);
  return (op === POOL_OP_PAUSE || op === POOL_OP_UNPAUSE || op === POOL_OP_SET_FEE_DESTINATION) && ix.keys.length >= 2
    && ix.keys[1]!.pubkey.equals(vault) && ix.keys[0]!.pubkey.equals(poolConfigPda(ix.programId));
};

/** A pool governance step in words, or null when `ix` is not one. */
export function readPoolGovStep(ix: TransactionInstruction, vault: PublicKey, o: PoolGovRead): PoolGovStepWords | null {
  const isPool = !!o.program && ix.programId.equals(o.program);
  if (!isPool && !looksLikePoolGov(ix, vault)) return null;
  const d = new Uint8Array(ix.data), op = d[0], k = ix.keys;
  if (!isPool) {
    const why = o.program ? `its program ${ix.programId.toBase58()} is not the pool program set here (${o.program.toBase58()})` : `no pool program is set here (settings "pool": { "program": … }, or vault-keyd --pool-program), so it cannot be checked`;
    return { words: `a pool governance step (op ${op})`, warnings: [], blocked: [`${why} — do not approve`] };
  }
  const program = o.program!;
  if (op !== POOL_OP_PAUSE && op !== POOL_OP_UNPAUSE && op !== POOL_OP_SET_FEE_DESTINATION && !isAdminOp(op)) return null;
  const config = poolConfigPda(program), vaultCfg = vault.toBase58();
  const tail = `(pool program ${program.toBase58()}, Config ${config.toBase58()})`;
  const head2 = k.length >= 2 && k[0]!.pubkey.equals(config) && k[0]!.isWritable && !k[0]!.isSigner && k[1]!.pubkey.equals(vault) && k[1]!.isSigner;
  // The governance the Config names, or why it cannot be told.
  const c = o.config === undefined ? "unread" : o.config;
  let gov: string | null | "unread" = "unread", now: PublicKey | null | "unread" = "unread";
  if (c === null) gov = null;
  else if (c !== "unread") {
    if (!c.owner.equals(program)) gov = null;
    else if (c.data.length === CONFIG_BYTES && c.data[0] === CONFIG_VERSION) {
      gov = new PublicKey(c.data.subarray(GOV_OFF, GOV_OFF + 32)).toBase58();
      const raw = c.data.subarray(FEE_OFF, FEE_OFF + 32);
      now = raw.every((b) => b === 0) ? null : new PublicKey(raw);
    }
  }
  const govProblem = (what: string): string | null => gov === "unread" ? `the pool's Config ${config.toBase58()} could not be read from chain, so this tool cannot tell whether the pool takes a ${what} from this vault — do not approve until it can`
    : gov === null ? `there is no Config of this pool at ${config.toBase58()}, so the pool refuses this ${what} — do not approve`
    : gov !== vaultCfg ? `the pool takes a ${what} only from ${gov} (the governance its Config names), not from this vault: it would fail after the approvals are spent (it stays queued and runs if this vault receives governance while the proposal is valid) — do not approve` : null;
  if (isAdminOp(op)) {
    const st = readAdminStep(ix, vault);
    if (!st || st === "shape") return { words: `a pool governance step (op ${op})`, warnings: [], blocked: ["not in its one shape (the Config writable, the vault signing, and for a Float move the Float, the destination writable and, for op 62, the pool account) — do not approve"] };
    let sched: GovSchedules | null = null;
    const f = o.float, pa = o.pool;
    const floatOk = f && f !== "unread" && f.owner.equals(program) ? f : null;
    const poolOk = pa && pa !== "unread" && pa.owner.equals(program) ? pa : null;
    const floatData = floatOk ? floatOk.data : null;
    if (gov === vaultCfg && c !== "unread" && c) {
      try {
        sched = readGovSchedules(c.data, floatData, {
          floatLamports: floatOk?.lamports,
          floatRent: o.floatRent,
          pool: poolOk?.data,
          poolLamports: poolOk?.lamports,
          poolRent: o.poolRent,
        });
      } catch { sched = null; }
    }
    const w = adminStepWords(st, sched, o.now ?? Math.floor(Date.now() / 1000));
    const needFloat = st.op === 51 && st.action === 1 && !floatData && gov === vaultCfg
      ? `the pool's Float ${poolFloatPda(program).toBase58()} could not be read from chain, so the pending withdrawal amount cannot be checked — do not approve until it can`
      : null;
    const blocked = [govProblem("change"), needFloat, w.problem ? `${w.problem} — do not approve` : null].filter((x): x is string => !!x);
    const moveWarn = "dest" in st
      ? (st.action === 1 ? [`pool funds leave the pool for ${st.dest.toBase58()}`]
        : st.action === 0 ? [`schedules a transfer of pool funds to ${st.dest.toBase58()} (no funds move until activated after 48 h)`]
        : [])
      : [];
    const warnings = [...moveWarn, ...(w.note ? [w.note] : [])];
    return { words: `${w.words} ${tail}`, warnings, blocked, ...(w.problemCode !== undefined ? { problemCode: w.problemCode } : {}) };
  }
  if (op === POOL_OP_PAUSE || op === POOL_OP_UNPAUSE) {
    const what = op === POOL_OP_PAUSE ? "pause" : "resume", title = op === POOL_OP_PAUSE ? "Pause pool deposits" : "Resume pool deposits";
    if (!(head2 && d.length === 1 && k.length === 2)) return { words: `a pool ${what} step`, warnings: [], blocked: [`not in its one shape (Config writable, the vault signing, one data byte) — do not approve`] };
    const p = govProblem(what);
    return { words: `${title}: pool program ${program.toBase58()}, Config ${config.toBase58()}`, warnings: [], blocked: p ? [p] : [] };
  }
  const raw = d.length === 33 ? d.subarray(1, 33) : null, dest = raw && raw.some((b) => b !== 0) ? new PublicKey(raw) : null;
  const title = dest ? "Set the pool fee wallet" : "Send pool fees to the Float";
  if (!(head2 && raw && k.length === (dest ? 3 : 2) && (!dest || (k[2]!.pubkey.equals(dest) && !k[2]!.isSigner && !k[2]!.isWritable))))
    return { words: "a pool fee wallet step", warnings: [], blocked: ["not in its one shape (Config writable, the vault signing, the address in the data and, for a wallet, that wallet read-only) — do not approve"] };
  const blocked: string[] = [], warnings: string[] = [];
  const p = govProblem("fee wallet change");
  if (p) blocked.push(p);
  if (dest) {
    // V7 r5 (reviewer L-1): a wallet with no account yet reads null, which is fine; only a missing read is "unread"
    const wk = dest.toBase58(), w = o.wallets?.has(wk) ? o.wallets.get(wk)! : "unread";
    if (!PublicKey.isOnCurve(dest.toBytes())) blocked.push(`the pool refuses this fee wallet: ${dest.toBase58()} is a program-derived address, not a wallet. Fees can go only to an ordinary wallet — do not approve`);
    else if (w === "unread") blocked.push(`the proposed fee wallet ${dest.toBase58()} could not be read from chain, so this tool cannot tell whether the pool takes it — do not approve until it can`);
    else if (w && !w.owner.equals(SYSTEM)) blocked.push(`the pool refuses this fee wallet: ${dest.toBase58()} is owned by ${w.owner.toBase58()}, not the System program. Fees can go only to an ordinary wallet — do not approve`);
    else if (w && w.data.length) blocked.push(`the pool refuses this fee wallet: ${dest.toBase58()} holds data. Fees can go only to an ordinary wallet — do not approve`);
  }
  const was = now === "unread" ? "the current fee wallet could not be read from the Config" : now ? `now they go to ${now.toBase58()}` : "now they go to the pool Float";
  const same = now !== "unread" && (dest ? !!now && now.equals(dest) : now === null);
  if (same) return { words: `${title}: ${dest ? `${dest.toBase58()} is already the fee wallet` : "the fees already go to the pool Float"}, so this changes nothing ${tail}`, warnings: ["this changes nothing"], blocked };
  warnings.push(`changes where each note action's fee (0.0001 SOL at launch) goes`);
  const words = dest ? `${title}: each note action's fee (0.0001 SOL at launch) goes to ${dest.toBase58()} from when this lands; ${was} ${tail}`
    : `${title}: each note action's fee (0.0001 SOL at launch) goes to the pool Float again from when this lands; ${was} ${tail}`;
  return { words, warnings, blocked };
}

/** Read, through `read`, the pool Config and every fee wallet the pool steps of `ixs` propose. A failed read is "unread". */
export async function poolGovReadContext(
  ixs: TransactionInstruction[],
  program: PublicKey | null,
  read: (k: PublicKey) => Promise<{ owner: PublicKey; data: Uint8Array; lamports?: number | bigint } | null>,
  rent?: (bytes: number) => Promise<number | bigint>,
): Promise<PoolGovRead> {
  if (!program || !ixs.some((ix) => ix.programId.equals(program))) return { program };
  const get = async (k: PublicKey): Promise<PoolGovAccount> => { try { const a = await read(k); return a ? { owner: a.owner, data: new Uint8Array(a.data), ...(a.lamports !== undefined ? { lamports: a.lamports } : {}) } : null; } catch { return "unread"; } };
  const getRent = async (bytes: number): Promise<number | bigint | undefined> => { if (!rent) return undefined; try { return await rent(bytes); } catch { return undefined; } };
  const config = await get(poolConfigPda(program)), wallets = new Map<string, PoolGovAccount>();
  let float: PoolGovAccount | undefined, pool: PoolGovAccount | undefined;
  let floatRent: number | bigint | undefined, poolRent: number | bigint | undefined;
  for (const ix of ixs) {
    const d = ix.data;
    if (!ix.programId.equals(program)) continue;
    if ((d[0] === 51 || d[0] === 61 || d[0] === 62) && float === undefined) {
      float = await get(poolFloatPda(program));
    }
    if ((d[0] === 61 || d[0] === 62) && floatRent === undefined) {
      floatRent = await getRent(64);
    }
    if (d[0] === 62 && pool === undefined) {
      pool = await get(poolAccountPda(program));
      poolRent = await getRent(104);
    }
    if (d[0] !== POOL_OP_SET_FEE_DESTINATION || d.length !== 33) continue;
    const raw = d.subarray(1, 33);
    if (raw.some((b) => b !== 0)) { const w = new PublicKey(raw); if (!wallets.has(w.toBase58())) wallets.set(w.toBase58(), await get(w)); }
  }
  return {
    program, config,
    ...(float !== undefined ? { float } : {}),
    ...(pool !== undefined ? { pool } : {}),
    ...(floatRent !== undefined ? { floatRent } : {}),
    ...(poolRent !== undefined ? { poolRent } : {}),
    wallets,
  };
}
