#!/usr/bin/env node
/**
 * v6-real-deposit (Freeze 2 DESIGN F15, review G1): a real V6 vault proposal (the freeze2/v6 localtest ELF) runs the
 * pool's self-paid op 53 by CPI into the real pool ELF (9728fe8) on a LOCAL validator, then a top-level op 55.
 * Driven by site/localnet/v6-real-deposit/run.sh in three modes:
 *   prep      write the op 53 steps the V6 dumper turns into approved proposals (V6RD_IN)
 *   accounts  turn the dumper's output (V6RD_OUT) into solana-test-validator --account files (ACCOUNTS_DIR)
 *   run       on the validator: init the pool, execute, append, assert (RPC_URL, UPGRADE_KEY, OUT_DIR)
 * Throwaway keys only; refuses any RPC that is not 127.0.0.1 and any devnet or mainnet genesis.
 */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { ComputeBudgetProgram, Connection, Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram, Transaction, TransactionInstruction, sendAndConfirmTransaction } from "@solana/web3.js";
import { readU64 } from "../src/bytes.ts";
import { FLOAT_PER_ACTION_LAMPORTS } from "../src/fees.ts";
import { appendIx, depositIx } from "../src/instructions.ts";
import { configPda, floatPda, notetreePda, poolPda } from "../src/layout.ts";
import { noteFromSeed } from "../src/note.ts";
import { pendingPda, seenPda } from "../src/layout.ts";

const PROGRAM = new PublicKey(new Uint8Array(32).fill(0x9e)); // the prover's fixed pool id (BgBh...)
const AMOUNT = [500_000_000n, 200_000_000n];
const mode = process.argv[2];
const env = (k: string) => { const v = process.env[k]; if (!v) { console.error(`set ${k}`); process.exit(2); } return v; };
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const RENT_PENDING = 136, RENT_SEEN = 33;
const FEE = BigInt(FLOAT_PER_ACTION_LAMPORTS); // the 0.0001 SOL float contribution (owner 11-27)

if (mode === "prep") {
  // Two deposits: the first declares its whole outflow (amount + the 0.0001 SOL fee + both rents), the second leaves
  // the fee out. Rents are read live from RPC_URL when set, else from RENT_PER_BYTE, else fall back to the mainnet/devnet 2,575 lamports/byte rate.
  const FALLBACK_RENT_PER_BYTE = 2_575n;
  const conn = process.env.RPC_URL ? new Connection(process.env.RPC_URL, { commitment: "confirmed" }) : null;
  const perByte = process.env.RENT_PER_BYTE ? BigInt(process.env.RENT_PER_BYTE) : FALLBACK_RENT_PER_BYTE;
  const rent = async (n: number) => (conn ? BigInt(await conn.getMinimumBalanceForRentExemption(n)) : BigInt(n + 128) * perByte);
  const rentPending = await rent(RENT_PENDING), rentSeen = await rent(RENT_SEEN);
  const notes = AMOUNT.map((a) => ({ seed: crypto.getRandomValues(new Uint8Array(32)), a }));
  let lines = `${Math.floor(Date.now() / 1000)}\n${PROGRAM.toBase58()}\n`;
  const kept: unknown[] = [];
  notes.forEach(({ seed, a }, k) => {
    const n = noteFromSeed(seed, a);
    const ix = depositIx(PROGRAM, PublicKey.default, a, n.preBytes);
    const full = a + FEE + rentPending + rentSeen;
    const declared = k === 0 ? full : full - FEE;
    lines += `${declared} ${hex(ix.data)} ${ix.keys.slice(1).map((m) => m.pubkey.toBase58()).join(",")}\n`;
    kept.push({ seedHex: hex(seed), amount: a.toString(), declared: declared.toString(), leafHex: hex(n.commitmentBytes) });
  });
  writeFileSync(env("V6RD_IN"), lines);
  writeFileSync(`${env("OUT_DIR")}/notes.json`, JSON.stringify(kept, null, 2));
  process.exit(0);
}

type Dump = { v6: PublicKey; vault: PublicKey; execs: { idx: number; declared: bigint; data: Buffer; metas: { pubkey: PublicKey; isSigner: boolean; isWritable: boolean }[] }[]; accts: { key: string; owner: string; lamports: string; data: string }[] };
function readDump(): Dump {
  const d: Dump = { v6: PublicKey.default, vault: PublicKey.default, execs: [], accts: [] };
  for (const line of readFileSync(env("V6RD_OUT"), "utf8").trim().split("\n")) {
    const w = line.split(" ");
    if (w[0] === "v6") d.v6 = new PublicKey(w[1]!);
    else if (w[0] === "vault") d.vault = new PublicKey(w[1]!);
    else if (w[0] === "exec") d.execs.push({ idx: Number(w[1]), declared: BigInt(w[2]!), data: Buffer.from(w[3]!, "hex"), metas: w[4]!.split(",").map((m) => { const [k, f] = m.split(":"); return { pubkey: new PublicKey(k!), isSigner: f![0] === "1", isWritable: f![1] === "1" }; }) });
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
const notes = JSON.parse(readFileSync(`${OUT}/notes.json`, "utf8")) as { amount: string; declared: string; leafHex: string }[];
const bal = async (k: PublicKey) => BigInt(await conn.getBalance(k, "confirmed"));
const airdrop = async (k: PublicKey, sol: number) => { const s = await conn.requestAirdrop(k, sol * LAMPORTS_PER_SOL); await conn.confirmTransaction({ signature: s, ...(await conn.getLatestBlockhash()) }, "confirmed"); };
const u64 = (n: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(n); return b; };
const rentOf = async (n: number) => BigInt(await conn.getMinimumBalanceForRentExemption(n));
assert.equal(await rentOf(RENT_PENDING) + await rentOf(RENT_SEEN), BigInt(notes[0]!.declared) - BigInt(notes[0]!.amount) - FEE, "prep's rents are this validator's");

// ---- pool bootstrap: ops 47/54, signed by the throwaway upgrade authority run.sh made ----
const admin = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(env("UPGRADE_KEY"), "utf8")) as number[]));
await airdrop(admin.publicKey, 50);
const sys = SystemProgram.programId;
const programData = PublicKey.findProgramAddressSync([PROGRAM.toBuffer()], new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111"))[0];
const adminIx = (data: Buffer, keys: PublicKey[]) => new TransactionInstruction({ programId: PROGRAM, data,
  keys: [{ pubkey: admin.publicKey, isSigner: true, isWritable: true }, ...keys.map((pubkey) => ({ pubkey, isSigner: false, isWritable: !pubkey.equals(sys) && !pubkey.equals(programData) }))] });
const pool = poolPda(PROGRAM), tree = notetreePda(PROGRAM), float = floatPda(PROGRAM), config = configPda(PROGRAM);
await sendAndConfirmTransaction(conn, new Transaction().add(
  adminIx(Buffer.concat([Buffer.from([47]), Keypair.generate().publicKey.toBuffer(), u64(0n), u64(20n * BigInt(LAMPORTS_PER_SOL))]), [config, float, sys, programData]),
  adminIx(Buffer.concat([Buffer.from([54]), u64(5n * BigInt(LAMPORTS_PER_SOL))]), [pool, tree, sys, programData]),
), [admin], { commitment: "confirmed" });

const cranker = Keypair.generate();
await airdrop(cranker.publicKey, 2);
const execTx = (e: Dump["execs"][number]) => new Transaction().add(ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }), new TransactionInstruction({ programId: d.v6, data: e.data, keys: e.metas }));
const noteCount = async () => { const t = (await conn.getAccountInfo(tree, "confirmed"))!.data; return t.readUInt32LE(12); };
const tracked = async () => readU64(new Uint8Array((await conn.getAccountInfo(pool, "confirmed"))!.data), 92);
const report: Record<string, unknown> = { genesis, v6: d.v6.toBase58(), pool: PROGRAM.toBase58(), vault: d.vault.toBase58() };

// ---- 1. the approved proposal executes: op 53 by CPI, the vault signing as depositor ----
{
  const e = d.execs[0]!, n = notes[0]!, amount = BigInt(n.amount), leaf = Buffer.from(n.leafHex, "hex");
  const pend = pendingPda(PROGRAM, leaf), seen = seenPda(PROGRAM, leaf);
  const [vault0, pool0, float0, count0, tracked0] = [await bal(d.vault), await bal(pool), await bal(float), await noteCount(), await tracked()];
  const sig = await sendAndConfirmTransaction(conn, execTx(e), [cranker], { commitment: "confirmed" });
  const got = await conn.getTransaction(sig, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
  const logs = got?.meta?.logMessages ?? [];
  assert.ok(logs.some((l) => l.startsWith(`Program ${PROGRAM.toBase58()} invoke [2]`)), "op 53 ran by CPI (stack height 2)");
  const vaultOut = vault0 - (await bal(d.vault));
  const [rp, rs] = [await rentOf(RENT_PENDING), await rentOf(RENT_SEEN)];
  assert.equal(vaultOut, amount + FEE + rp + rs, "the vault's outflow: amount + fee + both rents");
  assert.equal(vaultOut, e.declared, "and it is exactly the declared outflow, which includes the fee");
  const pendInfo = (await conn.getAccountInfo(pend, "confirmed"))!;
  assert.equal(BigInt(pendInfo.lamports), rp + FEE, "pending holds its rent and the escrowed fee");
  assert.equal(readU64(new Uint8Array(pendInfo.data), 114), FEE, "fee escrowed on the pending account");
  assert.equal(BigInt((await conn.getAccountInfo(seen, "confirmed"))!.lamports), rs, "seen marker rent");
  report.exec = { signature: sig, vaultOutflow: vaultOut.toString(), declared: e.declared.toString(), pendingLamports: pendInfo.lamports, cu: got?.meta?.computeUnitsConsumed };

  // ---- 2. a top-level op 55 by anyone: the note lands ----
  await sendAndConfirmTransaction(conn, new Transaction().add(ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }), appendIx(PROGRAM, d.vault, leaf)), [cranker], { commitment: "confirmed" });
  assert.equal(await noteCount(), count0 + 1, "the note is in the tree");
  assert.equal((await bal(pool)) - pool0, amount, "pool + amount");
  assert.equal((await tracked()) - tracked0, amount, "tracked note value + amount");
  assert.equal((await bal(float)) - float0, FEE, "float + the 0.0001 SOL fee");
  assert.equal(await conn.getAccountInfo(pend, "confirmed"), null, "pending closed");
  const vaultNet = vault0 - (await bal(d.vault));
  assert.equal(vaultNet, amount + FEE + rs, "pending rent back to the vault: net amount + fee + seen rent");
  report.append = { notes: count0 + 1, poolGain: amount.toString(), floatGain: FEE.toString(), vaultNet: vaultNet.toString() };
}

// ---- 3. a declaration without the fee is refused (V6 Custom 71), and nothing moves ----
{
  const e = d.execs[1]!;
  const [vault0, pool0, float0] = [await bal(d.vault), await bal(pool), await bal(float)];
  const r = await sendAndConfirmTransaction(conn, execTx(e), [cranker], { commitment: "confirmed" }).then(() => null, (x: unknown) => String((x as Error).message) + JSON.stringify((x as { logs?: unknown }).logs ?? ""));
  assert.ok(r && /custom program error: 0x47\b|"Custom":71/.test(r), `short declaration refused with 71: ${r}`);
  assert.deepEqual([await bal(d.vault), await bal(pool), await bal(float)], [vault0, pool0, float0], "nothing moved");
  report.shortDeclaration = { declared: e.declared.toString(), refused: "Custom 71 DeclarationExceeded" };
}

writeFileSync(`${OUT}/v6-real-deposit-report.json`, JSON.stringify(report, null, 2));
console.log(JSON.stringify({ ok: true, ...report }, null, 2));
