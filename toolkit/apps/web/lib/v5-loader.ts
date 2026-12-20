// The governance vault's program-loader steps on the site (SITE-V5-PLAN.md S12; ONE-PUSH-DESIGN-v4.md 1.17, D-T4):
//   - loaderLines: how the v5 approval card (lib/v5-card) reads a loader step. Only the network's governance vault may
//     carry one, and only Upgrade (tag 3) and SetAuthorityChecked (tag 7) in their exact shape (program payload.rs
//     loader_shape); anything else is a ✗. An Upgrade shows the FULL hash of the buffer's code as read from chain at
//     card time, the solana-verify way (SDK bufferHashes verify), which is shown only after the member pastes the hash
//     of their own build from source (`solana-verify get-executable-hash target/deploy/<program>.so`; get-buffer-hash of
//     this buffer only repeats the chain read): with no paste it is not approvable, and a mismatch is a ✗. The upgrade-table
//     entry the proposal commits is compared with the chain read the vault program's way (bufferHashes full).
//   - the hatch (1.17 "The hatch"): the authority state of a program read from chain, the derived governance vault PDA
//     for the wallet-screen comparison, and the exact solana CLI commands of the wallet's steps (checked against
//     solana-cli 4.2.2 `solana program <sub> --help`). The site never holds or asks for an upgrade key: the wallet's
//     steps are commands the wallet owner runs.
// No React and nothing of the browser here: scripts/pq-v5-loader-test.ts runs it offline.
import { PublicKey, type TransactionInstruction } from "@solana/web3.js";
import {
  FEATURE_PROGRAM, HANDOVER_FINAL, effectiveLockSecs, governanceOf, isKeyMoveShape, keyMoveWords, receiverWords, KIND_EXEC, LOADER_IX, LOADER_UPGRADEABLE, MIN_EXTEND_BYTES, PROGRAM_ID, SIMD_0433_FEATURE, SYSVAR_CLOCK, SYSVAR_RENT, bufferHashes, decodeLoaderAccount, decodeRent, hatchOutPayload5, programDataPda, upgradePlan, upgradePlanWords, vaultPda, vaultUpgradePayload5,
  type ExecView, type Governance,
} from "@redacted-usd/vault-sdk";
import { VAULT_LOCALNET } from "../../../packages/vault-sdk/src/local-deployment.ts";
import { CLUSTER, NET } from "@/lib/pq-vault-v4";
import { POOL_PROGRAM_ID } from "@redacted-usd/pool-sdk";
import type { Body5 } from "@/lib/v5-propose";

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const DONT = "do not approve";

// The governance vault is the one the on-chain governance pointer names (SDK GOV_POINTER; GOV-POINTER.md), not a
// compiled-in address. The site reads the pointer with the vault (use-v4-vault) and notes it here; until then, or with
// no pointer yet, no vault is governance (the stricter reading: loader steps are refused).
let gov5: Governance | null = null;
/** Note the pointer as read (null: none yet). An account of the vault program that is not a pointer counts as none. */
export const noteGovernance5 = (a: ChainAccount | undefined): Governance | null => { try { gov5 = governanceOf(a ?? null); } catch { gov5 = null; } return gov5; };
/** The governance vault's config the pointer names, as last read, or null. */
export const governanceConfig5 = (): PublicKey | null => gov5?.config ?? null;
/** Whether `vault` is this network's governance vault: the only vault whose proposals may carry loader steps. */
export const isGovernanceVault5 = (vault: PublicKey) => !!gov5 && gov5.vault.equals(vault);

/** An account as read from chain (null: there is none). */
export type ChainAccount = { owner: string; data: Uint8Array; lamports?: number } | null;
export type LoaderCtx = {
  vault: PublicKey;
  /** The account read from chain for this card: undefined while not read, "unread" when the read failed. */
  read: (account: string) => ChainAccount | "unread" | undefined;
  /** What the member pasted for a buffer (their own build's `solana-verify get-executable-hash` output), or undefined. */
  pasted: (buffer: string) => string | undefined;
  /** The cluster's pool program (for closed-mode receiver checks on tag-4 key moves). */
  poolProgram?: PublicKey | null;
  /** Open handover/upgrade warnings in a receiving vault's queue, by receiver config address.
   *  undefined while scanning (card waits), "unread" on scan failure, string[] when settled. */
  receiverQueues?: (config: string) => string[] | "unread" | undefined;
  /** SIMD-0433 fix 2: who the Upgrade's spill account is, when the card knows it ("the proposer's wallet", a listed
   *  device, a pocket on this device's list, the vault); null: nobody it knows. Absent: not named. */
  spillName?: (spill: PublicKey) => string | null;
};
/** SOL in words, at most 9 decimals. */
const solWords = (l: bigint) => `${(Number(l) / 1e9).toLocaleString("en-US", { maximumFractionDigits: 9 })} SOL`;
/** SIMD-0433's feature account as read: true active, false not (no account, or not yet activated). */
export const featureOn = (r: ChainAccount): boolean => !!r && r.owner === FEATURE_PROGRAM.toBase58() && r.data.length >= 9 && r.data[0] === 1;
export type LoaderStep = {
  lines: string[];
  /** Accounts these lines want read from chain. */
  asked: string[];
  /** A read has not come back yet. */
  pending: boolean;
  /** Something the card cannot read (a failed read): never approvable. */
  unread: boolean;
  /** An Upgrade's buffer: its solana-verify hash as read (null: not read), and whether the member's paste matches. */
  upgrade?: { buffer: string; verify: string | null; paste: "none" | "match" | "mismatch" | "malformed" };
};

/** The hash the member pasted, as solana-verify prints it (lowercase hex; spaces and a "0x" ignored), or null. */
export const normalHash = (s: string) => { const t = s.trim().toLowerCase().replace(/^0x/, "").replace(/\s+/g, ""); return /^[0-9a-f]{64}$/.test(t) ? t : null; };
const tagOf = (ix: TransactionInstruction) => { const d = new Uint8Array(ix.data); return d.length >= 4 ? new DataView(d.buffer, d.byteOffset).getUint32(0, true) : -1; };
const exactData = (ix: TransactionInstruction, tag: number) => { const d = new Uint8Array(ix.data); return d.length === 4 && tagOf(ix) === tag; };
const TAG_NAME: Record<number, string> = { 0: "InitializeBuffer", 1: "Write", 2: "DeployWithMaxDataLen", 4: "SetAuthority", 5: "Close", 6: "ExtendProgram", 8: "Migrate", 9: "ExtendProgramChecked" };
/** The program whose program data account `pd` is, when this site knows it (the vault program itself). */
/** r29 reviewer: this network's pinned pool program (pool-sdk POOL_PROGRAM_ID), named on an Upgrade or hatch card. */
const poolProgram5 = () => { const id = POOL_PROGRAM_ID[NET === "mainnet" ? "mainnet-beta" : "devnet"]; return id ? new PublicKey(id) : null; };
const programName = (program: PublicKey) => (PROGRAM_ID.equals(program) ? "the vault program itself" : poolProgram5()?.equals(program) ? "the private pool program" : null);
const knownProgram = (pd: PublicKey) => [PROGRAM_ID, poolProgram5()].flatMap((p) => (p && programDataPda(p).equals(pd) ? [`${programName(p)} (${p.toBase58()})`] : []))[0] ?? null;

/** The upgrade authority of a ProgramData account as read, in words, and whether it is `vault`. */
function authorityNow(r: ChainAccount | "unread" | undefined, vault: PublicKey): { holder: PublicKey | null | undefined; text: string } | "pending" | "unread" {
  if (r === undefined) return "pending";
  if (r === "unread") return "unread";
  if (!r || r.owner !== LOADER_UPGRADEABLE.toBase58()) return { holder: undefined, text: "there is no such program data account on chain" };
  try {
    const s = decodeLoaderAccount(r.data);
    if (s.kind !== "programdata") return { holder: undefined, text: "that account is not a program data account" };
    return { holder: s.authority, text: !s.authority ? "nobody (the program can no longer be changed)" : s.authority.equals(vault) ? "the vault" : s.authority.toBase58() };
  } catch { return { holder: undefined, text: "that account is not a program data account" }; }
}

/** One loader step of an exec payload, line by line, for the approval card. `governance`: the card's vault is this
 *  network's governance vault (isGovernanceVault5). */
export function loaderLines(ix: TransactionInstruction, ev: ExecView, governance: boolean, c: LoaderCtx): LoaderStep {
  const out: LoaderStep = { lines: [], asked: [], pending: false, unread: false };
  const k = ix.keys, tag = tagOf(ix), vault = c.vault;
  // hatch.rs tag7_allowed: a key move (4) or hand-out (7) of another program's key by any layout-5 vault; the vault
  // program's own key, and Upgrade (3), only by the governance vault (P11).
  const handOut = tag === LOADER_IX.SET_AUTHORITY || tag === LOADER_IX.SET_AUTHORITY_CHECKED;
  if (!governance && (!handOut || k[0]?.pubkey.equals(programDataPda(PROGRAM_ID)))) { out.lines.push(`✗ A step for the program loader (it changes or hands away a program's code): the vault program accepts these only from this network's governance vault, and this vault is not it (it stays queued and runs if this vault receives governance while the proposal is valid) — ${DONT}`); return out; }
  if (tag !== LOADER_IX.UPGRADE && !handOut) {
    out.lines.push(`✗ A loader instruction the vault program refuses (${tag < 0 ? "no tag" : `tag ${tag}${TAG_NAME[tag] ? `, ${TAG_NAME[tag]}` : ""}`}): only Upgrade (3), SetAuthority to a vault (4) and SetAuthorityChecked (7) are allowed — ${DONT}`);
    return out;
  }
  const ask = (a: PublicKey) => { const s = a.toBase58(); out.asked.push(s); return c.read(s); };
  const authorityLine = (pd: PublicKey, what: string) => {
    const a = authorityNow(ask(pd), vault);
    if (a === "pending") { out.pending = true; return `… reading program data account ${pd.toBase58()} from chain (who holds the upgrade authority)`; }
    if (a === "unread") { out.unread = true; return `⚠ Program data account ${pd.toBase58()} could not be read from chain, so this card cannot say who holds the upgrade authority now — ${DONT} until it can`; }
    if (a.holder === undefined) return `✗ ${a.text[0]!.toUpperCase()}${a.text.slice(1)} (${pd.toBase58()}): ${what} cannot run — ${DONT}`;
    return a.holder?.equals(vault) ? "Checked on chain just now: the vault holds this program's upgrade authority"
      : `⚠ Checked on chain just now: the upgrade authority is held by ${a.text}, not the vault, so ${what} fails if executed before it is back with the vault`;
  };

  // DESIGN-HANDOVER-SIMPLE.md: a key move to another vault (tag 4), one handover step. D4-M2: the receiving vault's
  // people, threshold and lock are read from chain, and the card says the step cannot be undone from this vault.
  if (tag === LOADER_IX.SET_AUTHORITY) {
    const words = keyMoveWords(ix, vault, knownProgram)!;
    if (!isKeyMoveShape(ix, vault)) { out.lines.push(`${words} — ${DONT}`); return out; }
    out.lines.push(words);
    const cfg = k[3]!.pubkey, r = ask(cfg);
    if (r === undefined) { out.pending = true; out.lines.push(`… reading the receiving vault's settings ${cfg.toBase58()} from chain`); }
    else if (r === "unread") { out.unread = true; out.lines.push(`⚠ The receiving vault's settings ${cfg.toBase58()} could not be read from chain, so this card cannot say who would hold the key — ${DONT} until it can`); }
    else {
      const w = receiverWords(cfg, k[2]!.pubkey, r, c.poolProgram);
      out.lines.push(w.ok ? w.words : `${w.words} — ${DONT}`);
      if (w.ok) {
        out.lines.push(HANDOVER_FINAL);
        if (c.receiverQueues) {
          const q = c.receiverQueues(cfg.toBase58());
          if (q === undefined) { out.pending = true; out.lines.push(`… checking the receiving vault's open proposals (${cfg.toBase58()})`); }
          else if (q === "unread") { out.unread = true; out.lines.push(`⚠ The receiving vault's open proposals (${cfg.toBase58()}) could not be read from chain — check its queue before approving — ${DONT}`); }
          else out.lines.push(...q);
        }
      }
    }
    out.lines.push(authorityLine(k[0]!.pubkey, "this key move"));
    return out;
  }
  if (tag === LOADER_IX.SET_AUTHORITY_CHECKED) {
    const shape = exactData(ix, 7) && k.length === 3 && k[0]!.isWritable && k[1]!.pubkey.equals(vault) && k[1]!.isSigner && k[2]!.isSigner && !k[2]!.pubkey.equals(vault);
    if (!shape) { out.lines.push(`✗ A SetAuthorityChecked step not in the one shape the vault program allows (program data account, the vault as current authority, a new authority that signs) — ${DONT}`); return out; }
    const pd = k[0]!.pubkey, target = k[2]!.pubkey, prog = knownProgram(pd);
    out.lines.push(
      `HATCH OUT: hand the upgrade authority of ${prog ?? `the program whose program data account is ${pd.toBase58()}`} from the vault to the wallet ${target.toBase58()}. That wallet must sign the transaction that executes this`,
      ...(prog ? [] : [`This card cannot name a program from its program data account alone: compare ${pd.toBase58()} with "ProgramData Address" in \`solana program show <program id>\``]),
      `⚠ While that wallet holds it, its one key alone can change the program at once: no post-quantum signature, no time lock, no veto. Bring it back to the vault within hours (Governance, the hatch's way back)`,
      authorityLine(pd, "this hand-over"));
    return out;
  }

  // Upgrade (tag 3): ProgramData, program, buffer, spill, Rent, Clock, the vault as authority (payload.rs loader_shape).
  const shape = exactData(ix, 3) && k.length === 7 && k.slice(0, 4).every((x) => x.isWritable) && k[4]!.pubkey.equals(SYSVAR_RENT) && k[5]!.pubkey.equals(SYSVAR_CLOCK)
    && k[6]!.pubkey.equals(vault) && k[6]!.isSigner && !k.slice(0, 6).some((x) => x.isSigner);
  if (!shape) { out.lines.push(`✗ An Upgrade step not in the one shape the vault program allows (program data, program, buffer, spill, Rent, Clock, the vault) — ${DONT}`); return out; }
  const [pd, program, buffer, spill] = k.slice(0, 4).map((x) => x.pubkey) as [PublicKey, PublicKey, PublicKey, PublicKey];
  if (!programDataPda(program).equals(pd)) { out.lines.push(`✗ The program data account it names (${pd.toBase58()}) is not program ${program.toBase58()}'s — ${DONT}`); return out; }
  out.lines.push(`UPGRADE: replace the code of program ${program.toBase58()}${programName(program) ? ` (${programName(program)})` : ""} with the code in buffer ${buffer.toBase58()}, the vault signing as its upgrade authority. The buffer then closes and its rent goes to ${spill.toBase58()}`);
  const b = buffer.toBase58(), entry = ev.upgradeTable.find((e) => ev.keys[e.key]?.pubkey.equals(buffer));
  out.upgrade = { buffer: b, verify: null, paste: "none" };
  if (!entry) out.lines.push(`✗ The proposal commits no hash for this buffer (its upgrade table has no entry for it): the vault program refuses it — ${DONT}`);
  const r = ask(buffer);
  if (r === undefined) { out.pending = true; out.lines.push(`… reading buffer ${b} from chain, to hash its code`); }
  else if (r === "unread") { out.unread = true; out.lines.push(`⚠ Buffer ${b} could not be read from chain, so this card cannot hash its code — ${DONT} until it can`); }
  else if (!r || r.owner !== LOADER_UPGRADEABLE.toBase58()) out.lines.push(`✗ There is no buffer of the program loader at ${b} on chain (closed, or never written): this upgrade cannot run — ${DONT}`);
  else {
    let st: ReturnType<typeof decodeLoaderAccount> | null = null;
    try { st = decodeLoaderAccount(r.data); } catch { /* not a loader account */ }
    if (!st || st.kind !== "buffer") out.lines.push(`✗ Account ${b} is not a buffer of the program loader — ${DONT}`);
    else {
      if (!st.authority?.equals(vault)) out.lines.push(`✗ The buffer's authority is ${st.authority ? st.authority.toBase58() : "nobody"}, not the vault: whoever holds it can still rewrite the code after you approve, and the vault program refuses the upgrade — ${DONT}`);
      else out.lines.push("The buffer's authority is the vault, so nobody can rewrite its code any more (only a proposal of this vault could, and the vault program allows no buffer writes)");
      const h = bufferHashes(r.data), verify = hex(h.verify), full = hex(h.full);
      out.upgrade.verify = verify;
      out.lines.push(`Code in the buffer, read from chain just now: ${h.length.toLocaleString("en-US")} bytes${h.trailingZeros ? `, the last ${h.trailingZeros.toLocaleString("en-US")} of them zero bytes` : ""}`);
      // SIMD-0433 S-0433-1: the ProgramData becomes 45 + the code's length; inside the vault's execute (a CPI) it may
      // grow by at most 10,240 bytes, so more needs an ExtendProgram landed first (the site's Execute sends it). The
      // SOL is estimated from rent (this card reads no balances).
      const pdr = c.read(pd.toBase58()), fr = ask(SIMD_0433_FEATURE), rr = ask(SYSVAR_RENT);
      if (pdr === undefined || fr === undefined || rr === undefined) { out.pending = true; out.lines.push("… reading the program data account, the SIMD-0433 feature and the Rent sysvar, for the upgrade's size and SOL"); }
      else if (pdr === "unread" || fr === "unread" || rr === "unread" || !pdr || !rr) { out.unread = true; out.lines.push(`⚠ The program data account, the SIMD-0433 feature or the Rent sysvar could not be read, so this card cannot say what the upgrade costs or refunds — ${DONT} until it can`); }
      else {
        const plan = upgradePlan({ programDataLen: pdr.data.length, bufferLen: r.data.length, cpi: true, simd0433: featureOn(fr), rent: decodeRent(rr.data) });
        out.lines.push(`${plan.extend ? "⚠ " : ""}${upgradePlanWords(plan, solWords)} (about: from the accounts' rent)${plan.extend ? ". Executing from this site sends that ExtendProgram first, paid by the executing device" : ""}`);
      }
      const raw = c.pasted(b), mine = raw === undefined || raw.trim() === "" ? null : normalHash(raw);
      // Audit r2 (reviewer site M1): no hash of this buffer is printed before the member pastes theirs, or the paste box
      // could be filled by copying the card's own line and the gate would answer itself.
      // Audit r3 (reviewer site M1): only after a MATCH. Shown after any well-formed paste, a wrong paste of 64 zeros would
      // print the hash the box asks for, ready to copy back in.
      const shown = (h: string) => (mine === verify ? h : "(shown once the hash you paste from your own build matches)");
      out.lines.push(`Its hash as \`solana-verify get-buffer-hash\` prints it (sha256 of the code after the buffer's 37-byte header, trailing zero bytes left out): ${shown(verify)}`);
      // Audit r1 (reviewer F6): the paste is the hash of the member's own build of the published source, not of this
      // buffer: get-buffer-hash on the same buffer only repeats this card's chain read and checks nothing about the code.
      if (raw === undefined || raw.trim() === "") out.lines.push(`Compare it before approving: on your own computer build the program from its published source (\`solana-verify build\`), run \`solana-verify get-executable-hash target/deploy/<program>.so\` on what you built, and paste that hash below. A match means this buffer holds exactly the code that source builds to. (\`solana-verify get-buffer-hash -u ${NET === "mainnet" ? "mainnet-beta" : "devnet"} ${b}\` only repeats this card's own read of the chain: it is no check of the code.) Until you paste it, this card offers no approval`);
      else if (!mine) { out.upgrade.paste = "malformed"; out.lines.push(`✗ What you pasted is not a sha256 hash (64 hex characters, as solana-verify prints it) — ${DONT}`); }
      else if (mine !== verify) { out.upgrade.paste = "mismatch"; out.lines.push(`✗ It does NOT match the hash you pasted (${mine}): the code in this buffer is not the code you built — ${DONT}`); }
      else { out.upgrade.paste = "match"; out.lines.push("✓ It matches the hash you pasted from your own build of the source"); }
      if (entry) {
        const committed = hex(entry.hash);
        out.lines.push(`The proposal commits the buffer's hash the vault program's way (sha256 of every byte after the 37-byte header, trailing zero bytes included): ${shown(committed)}`);
        out.lines.push(committed === full ? "✓ The buffer on chain has exactly that hash now (the vault program checks it again when it executes)"
          : `✗ The buffer on chain hashes to ${shown(full)} the vault program's way, not to the committed hash: the vault program would refuse this upgrade, or the buffer is not the one members meant — ${DONT}`);
        if (h.trailingZeros && committed === full) out.lines.push(`The two hashes differ only because the buffer ends in ${h.trailingZeros.toLocaleString("en-US")} zero bytes, which solana-verify leaves out and the vault program counts`);
      }
    }
  }
  // SIMD-0433 fix 2: the spill account, named when the card knows it; any other address is a ⚠ (it gets the buffer's SOL).
  if (c.spillName) {
    const who = c.spillName(spill);
    out.lines.push(who ? `The spill account ${spill.toBase58()} is ${who}: the buffer's SOL and any refund go there`
      : `⚠ The spill account ${spill.toBase58()} is not the proposer, a listed device, a pocket on this device's list or the vault: the buffer's SOL and any refund go to it. Check whose it is`);
  }
  out.lines.push(authorityLine(pd, "this upgrade"));
  return out;
}

// ---- the hatch (1.17): where the authority is, the derived vault PDA, the wallet's commands ----

export type HatchState =
  | { kind: "unread" }
  | { kind: "missing" } // no such program
  | { kind: "not-upgradeable"; owner: string }
  | { kind: "read"; programData: PublicKey; authority: PublicKey | null; slot: bigint; codeBytes: number };
/** A program's upgrade state from chain: its Program account, then its ProgramData. `read`: accounts in order (null: none). */
export async function readHatch(read: (keys: PublicKey[]) => Promise<ChainAccount[]>, program: PublicKey): Promise<HatchState> {
  const pd = programDataPda(program);
  let got: ChainAccount[];
  try { got = await read([program, pd]); } catch { return { kind: "unread" }; }
  const [p, d] = got;
  if (!p) return { kind: "missing" };
  if (p.owner !== LOADER_UPGRADEABLE.toBase58()) return { kind: "not-upgradeable", owner: p.owner };
  if (!d || d.owner !== LOADER_UPGRADEABLE.toBase58()) return { kind: "not-upgradeable", owner: d?.owner ?? p.owner };
  try {
    const ps = decodeLoaderAccount(p.data), ds = decodeLoaderAccount(d.data);
    if (ps.kind !== "program" || !ps.programData.equals(pd) || ds.kind !== "programdata") return { kind: "not-upgradeable", owner: p.owner };
    return { kind: "read", programData: pd, authority: ds.authority, slot: ds.slot, codeBytes: ds.bytes.length };
  } catch { return { kind: "not-upgradeable", owner: p.owner }; }
}

/** The ProgramData authority check after each hatch step: ✓ when the authority is `want`, else a ✗ in plain words. */
export function authorityCheck(s: HatchState, want: PublicKey, wantName: string): { ok: boolean; line: string } {
  if (s.kind === "unread") return { ok: false, line: "⚠ The program could not be read from chain: check again" };
  if (s.kind === "missing") return { ok: false, line: "✗ There is no program at that address on this network" };
  if (s.kind === "not-upgradeable") return { ok: false, line: `✗ That is not an upgradeable program (owner ${s.owner})` };
  if (s.authority?.equals(want)) return { ok: true, line: `✓ Checked on chain: the upgrade authority is ${wantName} (${want.toBase58()}), program data last written in slot ${s.slot.toLocaleString("en-US")}` };
  return { ok: false, line: `✗ Checked on chain: the upgrade authority is ${s.authority ? s.authority.toBase58() : "nobody (the program can no longer be changed)"}, not ${wantName}` };
}

/** Where the authority is now, for the hatch banner: "vault" (normal), "wallet" (out: the red banner), "elsewhere". */
export const hatchWhere = (s: HatchState, vault: PublicKey, target: PublicKey | null) =>
  s.kind !== "read" ? "unknown" : s.authority?.equals(vault) ? "vault" : s.authority && target?.equals(s.authority) ? "wallet" : s.authority ? "elsewhere" : "none";

/** An address in groups of four characters, for reading it aloud or comparing it on a wallet's small screen. */
export const groups4 = (a: PublicKey | string) => a.toString().match(/.{1,4}/g)!.join(" ");

export type HatchCommand = { what: string; command: string; note?: string };
/** The wallet owner's commands, exactly as solana-cli 4.2.2 takes them (`solana program extend|deploy|set-upgrade-authority
 *  |show --help`, `solana find-program-derived-address --help`, checked 2026-11-20). The RPC is the network's moniker,
 *  never the member's own RPC address (it can hold an API key). `wallet`: the hatch wallet's signer as the CLI names it
 *  (a hardware wallet URL such as usb://ledger, or a keypair file path). */
export function hatchCommands(o: { program: PublicKey; config: PublicKey; vault: PublicKey; wallet: string; newCode?: string; extendBy?: number; simd0433?: boolean }): Record<"derive" | "show" | "extend" | "upgrade" | "back", HatchCommand> {
  // SIMD-0433 (active on devnet and mainnet; not on the 4.2.2 localnet): a top-level upgrade sizes the program to its code
  // itself, so the wallet's upgrade needs no extend there.
  const on = o.simd0433 ?? !VAULT_LOCALNET;
  const u = VAULT_LOCALNET ? VAULT_LOCALNET.rpc : NET === "mainnet" ? "mainnet-beta" : "devnet", p = o.program.toBase58(), w = o.wallet || "<hatch wallet, e.g. usb://ledger>";
  const by = Math.max(o.extendBy ?? MIN_EXTEND_BYTES, MIN_EXTEND_BYTES);
  return {
    derive: { what: "Derive the governance vault's address yourself (seeds: the governance config, then \"vault\"; program: the vault program)",
      command: `solana find-program-derived-address ${PROGRAM_ID.toBase58()} pubkey:${o.config.toBase58()} string:vault`, note: `It must print "address": "${o.vault.toBase58()}"` },
    show: { what: "Who holds the upgrade authority now (\"Authority\"), and the last deploy slot", command: `solana program show ${p} -u ${u}` },
    extend: on ? { what: "No extend needed: on this network (SIMD-0433 active) the wallet's top-level upgrade sizes the program to the new code itself, larger or smaller (a smaller one refunds the rent above it to the wallet)",
      command: "(nothing to run)" } : { what: `Only if the new code is larger than the space the program has: extend it by ${by.toLocaleString("en-US")} bytes (the loader refuses fewer than ${MIN_EXTEND_BYTES.toLocaleString("en-US")} per call; the wallet pays the extra rent; no authority is asked)`,
      command: `solana program extend ${p} ${by} -u ${u} --keypair ${w}`,
      note: "Then wait: the upgrade must land in a LATER block than the extension (the loader refuses an upgrade in the block of the last extension or deploy). Run the show command until the chain is past its Last Deploy Slot, or simply run the upgrade again if it fails with \"Program was deployed in this block already\"" },
    upgrade: { what: "Upgrade from the wallet, at top level (no vault involved), in its own transaction",
      command: `solana program deploy ${o.newCode || "<new program .so>"} --program-id ${p} --upgrade-authority ${w} --keypair ${w} -u ${u}` },
    back: { what: "Back to the vault: a plain SetAuthority (tag 4) from the wallet naming the governance vault. The vault cannot co-sign, so the CLI must skip its signer check. A wrong address here loses the program for good: compare the new authority on the wallet's own screen with the address shown here, group by group, before you approve it there",
      command: `solana program set-upgrade-authority ${p} --upgrade-authority ${w} --new-upgrade-authority ${o.vault.toBase58()} --skip-new-upgrade-authority-signer-check --keypair ${w} -u ${u}` },
  };
}

// ---- the two governance proposals, from the SDK's builders (the ones scripts/pq-v5-devnet-hatch.ts uses) ----

/** Hatch out (V1, DESIGN §9): hand `program`'s upgrade authority from ANY v5 vault to `target` (who signs execute).
 *  V6's own ProgramData remains governance-only. Waits max(lock, guard, 24 h) after approvals, vetoable. */
export function hatchOutBody5(vault: PublicKey, program: PublicKey, target: PublicKey, timeLockSecs = 0, guardSecs = 0): Body5 {
  if (program.equals(PROGRAM_ID) && !isGovernanceVault5(vault)) {
    throw new Error("only this network's governance vault may hand out the vault program's own authority");
  }
  const { payload } = hatchOutPayload5({ programData: programDataPda(program), vault, target, timeLockSecs, guardSecs });
  return { kind: KIND_EXEC, payload, programs: [LOADER_UPGRADEABLE], klass: "none", what: `the hatch out: program ${program.toBase58()}'s upgrade authority to the wallet ${target.toBase58()} (${effectiveLockSecs(timeLockSecs, true, guardSecs, true) / 3600} h after quorum; expiry shown separately)` };
}
/** Upgrade by the vault from `buffer` (read from chain now: a loader buffer whose authority is the vault); the upgrade
 *  table commits the sha256 of its bytes the vault program's way (bufferHashes full). `spill`: gets the buffer's rent. */
export function upgradeBody5(vault: PublicKey, program: PublicKey, buffer: PublicKey, spill: PublicKey, bufferAccount: ChainAccount): Body5 {
  if (!isGovernanceVault5(vault)) throw new Error("only this network's governance vault may upgrade a program");
  if (!bufferAccount || bufferAccount.owner !== LOADER_UPGRADEABLE.toBase58()) throw new Error(`there is no loader buffer at ${buffer.toBase58()}`);
  const st = decodeLoaderAccount(bufferAccount.data);
  if (st.kind !== "buffer") throw new Error(`${buffer.toBase58()} is not a loader buffer`);
  if (!st.authority?.equals(vault)) throw new Error(`the buffer's authority is ${st.authority?.toBase58() ?? "nobody"}: hand it to the vault first (solana program set-buffer-authority … --new-buffer-authority ${vault.toBase58()})`);
  const { payload } = vaultUpgradePayload5({ programData: programDataPda(program), program, buffer, spill, vault, bufferHash: bufferHashes(bufferAccount.data).full });
  return { kind: KIND_EXEC, payload, programs: [LOADER_UPGRADEABLE], klass: "none", what: `an upgrade of program ${program.toBase58()} by the vault, from buffer ${buffer.toBase58()} (it declares SOL: the loader sends the buffer's SOL to ${spill.toBase58()})` };
}
