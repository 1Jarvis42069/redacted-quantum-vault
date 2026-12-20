#!/usr/bin/env node
/**
 * v7-pool-pause (V7 B2, DESIGN-V7 3.2 T2.7, owner 12-10 scope): a real V6 vault as the pool's governance (3 of 4,
 * lock 0, the pool allowed; the freeze2/v6 localtest ELF) pauses the real pool ELF in one execute (op 57 by CPI), then
 * unpauses it (op 58 by CPI), on a LOCAL validator. Driven by site/localnet/v7-pool-pause/run.sh in three modes:
 *   prep      write the dumper's input (V7P_IN)
 *   accounts  turn the dumper's output (V7P_OUT) into solana-test-validator --account files (ACCOUNTS_DIR)
 *   run       on the validator: init the pool (governance = the vault), pause, check entry/exit, unpause (RPC_URL, UPGRADE_KEY, OUT_DIR)
 * Throwaway keys only; refuses any RPC that is not 127.0.0.1 and any devnet or mainnet genesis.
 */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { ComputeBudgetProgram, Connection, Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram, Transaction, TransactionInstruction, sendAndConfirmTransaction } from "@solana/web3.js";
import { appendIx, depositIx, floatTopupIx } from "../src/instructions.ts";
import { configPda, floatPda, notetreePda, poolPda } from "../src/layout.ts";
import { noteFromSeed } from "../src/note.ts";
import { CONFIG_PAUSED_OFF, decodePauseState, pauseIx, unpauseIx } from "../src/pause.ts";

const PROGRAM = new PublicKey(new Uint8Array(32).fill(0x9e)); // the prover's fixed pool id (BgBh...)
const mode = process.argv[2];
const env = (k: string) => { const v = process.env[k]; if (!v) { console.error(`set ${k}`); process.exit(2); } return v; };

if (mode === "prep") {
  writeFileSync(env("V7P_IN"), `${Math.floor(Date.now() / 1000)}\n${PROGRAM.toBase58()}\n${configPda(PROGRAM).toBase58()}\n`);
  process.exit(0);
}

type Exec = { idx: number; op: number; data: Buffer; metas: { pubkey: PublicKey; isSigner: boolean; isWritable: boolean }[] };
type Dump = { v6: PublicKey; vault: PublicKey; execs: Exec[]; accts: { key: string; owner: string; lamports: string; data: string }[] };
function readDump(): Dump {
  const d: Dump = { v6: PublicKey.default, vault: PublicKey.default, execs: [], accts: [] };
  for (const line of readFileSync(env("V7P_OUT"), "utf8").trim().split("\n")) {
    const w = line.split(" ");
    if (w[0] === "v6") d.v6 = new PublicKey(w[1]!);
    else if (w[0] === "vault") d.vault = new PublicKey(w[1]!);
    else if (w[0] === "exec") d.execs.push({ idx: Number(w[1]), op: Number(w[2]), data: Buffer.from(w[3]!, "hex"), metas: w[4]!.split(",").map((m) => { const [k, f] = m.split(":"); return { pubkey: new PublicKey(k!), isSigner: f![0] === "1", isWritable: f![1] === "1" }; }) });
    else if (w[0] === "acct") d.accts.push({ key: w[1]!, owner: w[2]!, lamports: w[3]!, data: w[4] === "-" ? "" : w[4]! });
  }
  return d;
}

if (mode === "accounts") {
  const dir = env("ACCOUNTS_DIR"); mkdirSync(dir, { recursive: true });
  const d = readDump();
  for (const a of d.accts) {
    const data = Buffer.from(a.data, "hex");
    writeFileSync(`${dir}/${a.key}.json`, JSON.stringify({ pubkey: a.key, account: { lamports: Number(a.lamports), data: [data.toString("base64"), "base64"], owner: a.owner, executable: false, rentEpoch: 0, space: data.length } }));
  }
  console.log(d.v6.toBase58());
  process.exit(0);
}

assert.equal(mode, "run", "mode: prep | accounts | run");
const RPC_URL = env("RPC_URL"), OUT = env("OUT_DIR");
const url = new URL(RPC_URL);
if (url.hostname !== "127.0.0.1" || url.protocol !== "http:") { console.error("refusing: RPC_URL must be http://127.0.0.1"); process.exit(2); }
const conn = new Connection(RPC_URL, { commitment: "confirmed" });
const genesis = await conn.getGenesisHash();
if (genesis === "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG" || genesis === "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d") { console.error("refusing: not a local cluster"); process.exit(2); }
const d = readDump();
assert.deepEqual(d.execs.map((e) => e.op), [57, 58]);
const bal = async (k: PublicKey) => BigInt(await conn.getBalance(k, "confirmed"));
const airdrop = async (k: PublicKey, sol: number) => { const s = await conn.requestAirdrop(k, sol * LAMPORTS_PER_SOL); await conn.confirmTransaction({ signature: s, ...(await conn.getLatestBlockhash()) }, "confirmed"); };
const u64 = (n: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(n); return b; };
const cu = (ix: TransactionInstruction) => new Transaction().add(ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }), ix);
const send = (ix: TransactionInstruction, signers: Keypair[]) => sendAndConfirmTransaction(conn, cu(ix), signers, { commitment: "confirmed" });
/** The program's custom code of a failed send, or null when it landed. */
const code = (p: Promise<string>) => p.then(() => null, (x: unknown) => {
  const s = String((x as Error).message) + JSON.stringify((x as { logs?: unknown }).logs ?? "");
  const m = /custom program error: 0x([0-9a-f]+)/.exec(s);
  return m ? parseInt(m[1]!, 16) : s;
});

// ---- pool bootstrap: ops 47/54, signed by the throwaway upgrade authority; governance is the vault ----
const admin = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(env("UPGRADE_KEY"), "utf8")) as number[]));
const stranger = Keypair.generate(), depositor = Keypair.generate(), cranker = Keypair.generate();
for (const k of [admin, stranger, depositor, cranker]) await airdrop(k.publicKey, k === admin ? 50 : 5);
const sys = SystemProgram.programId;
const programData = PublicKey.findProgramAddressSync([PROGRAM.toBuffer()], new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111"))[0];
const adminIx = (data: Buffer, keys: PublicKey[]) => new TransactionInstruction({ programId: PROGRAM, data,
  keys: [{ pubkey: admin.publicKey, isSigner: true, isWritable: true }, ...keys.map((pubkey) => ({ pubkey, isSigner: false, isWritable: !pubkey.equals(sys) && !pubkey.equals(programData) }))] });
const pool = poolPda(PROGRAM), tree = notetreePda(PROGRAM), float = floatPda(PROGRAM), config = configPda(PROGRAM);
await sendAndConfirmTransaction(conn, new Transaction().add(
  adminIx(Buffer.concat([Buffer.from([47]), d.vault.toBuffer(), u64(0n), u64(20n * BigInt(LAMPORTS_PER_SOL))]), [config, float, sys, programData]),
  adminIx(Buffer.concat([Buffer.from([54]), u64(5n * BigInt(LAMPORTS_PER_SOL))]), [pool, tree, sys, programData]),
), [admin], { commitment: "confirmed" });
const cfg = async () => new Uint8Array((await conn.getAccountInfo(config, "confirmed"))!.data);
const state = async () => decodePauseState(await cfg());
const report: Record<string, unknown> = { genesis, v6: d.v6.toBase58(), pool: PROGRAM.toBase58(), governanceVault: d.vault.toBase58() };
const note = (amount: bigint) => noteFromSeed(crypto.getRandomValues(new Uint8Array(32)), amount);

const vaultExec = (e: Exec) => sendAndConfirmTransaction(conn, new Transaction().add(ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }), new TransactionInstruction({ programId: d.v6, data: e.data, keys: e.metas })), [cranker], { commitment: "confirmed" });
/** Run a vault execute that must land: by CPI, the vault pays nothing, only Config byte 180 changes. */
async function execPauseOp(e: Exec, want: boolean) {
  const [vault0, cfg0] = [await bal(d.vault), await cfg()];
  const sig = await vaultExec(e);
  const got = await conn.getTransaction(sig, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
  assert.ok((got?.meta?.logMessages ?? []).some((l) => l.startsWith(`Program ${PROGRAM.toBase58()} invoke [2]`)), `op ${e.op} ran by CPI (stack height 2)`);
  assert.equal((await state()).paused, want, `op ${e.op}: paused = ${want}`);
  assert.equal(await bal(d.vault), vault0, "the vault paid nothing");
  const c = await cfg();
  for (let i = 0; i < 256; i++) if (i !== CONFIG_PAUSED_OFF) assert.equal(c[i], cfg0[i], `op ${e.op} changed config byte ${i}`);
  return { signature: sig, cu: got?.meta?.computeUnitsConsumed };
}

// ---- 0. only the governance vault pauses: a stranger's op 57 is refused (151) ----
assert.equal(await code(send(pauseIx(PROGRAM, stranger.publicKey), [stranger])), 151, "op 57 by a stranger: 151");
assert.equal((await state()).paused, false);

// A deposit made before the pause, left pending: its append must land while paused.
const pre = note(100_000_000n);
await send(depositIx(PROGRAM, depositor.publicKey, 100_000_000n, pre.preBytes), [depositor]);

// ---- 1. the vault's approved proposal pauses in one execute (op 57 by CPI) ----
report.pause = await execPauseOp(d.execs[0]!, true);

// ---- 2. paused: a new deposit is refused (196); the pending append and a float top-up land; a stranger cannot unpause ----
{
  const n = note(50_000_000n);
  const [pool0, dep0] = [await bal(pool), await bal(depositor.publicKey)];
  assert.equal(await code(send(depositIx(PROGRAM, depositor.publicKey, 50_000_000n, n.preBytes), [depositor])), 196, "deposit while paused: 196");
  assert.equal(await bal(pool), pool0, "the refused deposit moved nothing into the pool");
  const count0 = (await conn.getAccountInfo(tree, "confirmed"))!.data.readUInt32LE(4);
  await send(appendIx(PROGRAM, depositor.publicKey, pre.commitmentBytes), [cranker]);
  assert.equal((await conn.getAccountInfo(tree, "confirmed"))!.data.readUInt32LE(4), count0 + 1, "append lands while paused");
  const f0 = await bal(float);
  await send(floatTopupIx(PROGRAM, stranger.publicKey, 1_000_000n), [stranger]);
  assert.equal(await bal(float), f0 + 1_000_000n, "float top-up lands while paused");
  assert.equal(await code(send(unpauseIx(PROGRAM, stranger.publicKey), [stranger])), 151, "a stranger's unpause: 151");
  assert.equal((await state()).paused, true);
  report.paused = { depositRefused: 196, appendLanded: true, floatTopupLanded: true, strangerUnpause: 151, depositorSpentOnFee: (dep0 - (await bal(depositor.publicKey))).toString() };
}

// ---- 3. the vault unpauses (op 58 by CPI): a deposit lands again ----
{
  report.unpause = await execPauseOp(d.execs[1]!, false);
  const n = note(50_000_000n);
  await send(depositIx(PROGRAM, depositor.publicKey, 50_000_000n, n.preBytes), [depositor]);
  report.depositAfterUnpause = "landed";
}

writeFileSync(`${OUT}/v7-pool-pause-report.json`, JSON.stringify(report, null, 2));
console.log(JSON.stringify({ ok: true, ...report }, null, 2));
