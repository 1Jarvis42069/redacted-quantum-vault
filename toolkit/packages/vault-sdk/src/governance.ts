// The governance pointer (program src/instructions/gov.rs, src/state.rs GOV_*; audit-loop/v7/GOV-POINTER.md, owner 12-12:
// "governance is not in the program code"). One account of the vault program, PDA ["governance"], names the governance
// vault: the one vault whose proposals may Upgrade a program, or move the vault program's own upgrade authority.
// Before InitGovernance (36) the account does not exist and there is no governance vault.
// The handover (V7 r4, audit-loop/v7-r4/DESIGN-HANDOVER-SIMPLE.md; owner 12-13: "Handover should be simple ... we could
// do it one at a time ... let's just keep it simple and clean"): make the new vault like any vault; then move each item
// by its own ordinary proposal of the governance vault, each waiting that vault's own time lock: assets (send), the
// pool's governance (pool op 67), the pool's upgrade key and the vault program's (loader SetAuthority, tag 4, to the new
// vault), and last the pointer (SetGovernance, 37). There is no offer, accept, cancel or claim (38, 39, 40 retired).
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { FLAG_OPEN_MODE, KIND_EXEC, PROGRAM_ID, STATUS_ACTIVE, SYSTEM_PROGRAM } from "./constants.ts";
import { LOADER_UPGRADEABLE, programDataPda } from "./loader.ts";
import { decodeConfig5, fetchPayload, fetchProposal5, type AccountReader, type Config5View } from "./accounts.ts";
import { decodeExecPayload5 } from "./payload.ts";

export const GOV_IX = { INIT: 36, SET_GOVERNANCE: 37 } as const;
/** Vault program errors of the pointer (src/error.rs). */
export const GOV_ERRORS: Record<number, string> = { 83: "GovPointer", 84: "NotGovernance", 85: "HandoverToSelf", 86: "OneHandoverStep" };
/** The guide's order (DESIGN-HANDOVER-SIMPLE.md "Order"), one proposal each, with the reason for its place. */
export const HANDOVER_ORDER: readonly { step: string; why: string }[] = [
  { step: "assets: send them to the new vault (ordinary send)", why: "nothing about governance depends on them" },
  { step: "the pool's governance (pool op 67)", why: "reversible, and the new vault proves it can act (pause, fee wallet) before any key moves" },
  { step: "the pool's upgrade key (loader SetAuthority to the new vault)", why: "reversible: the new vault can hand it back the same way" },
  { step: "the vault program's upgrade key (loader SetAuthority to the new vault)", why: "only the governance vault may move it, so it moves before the pointer; it is the most powerful key, so it moves only after the new vault has proved itself" },
  { step: "the pointer (SetGovernance, 37)", why: "last: from then on the new vault governs; moved earlier, the vault program's key would be stuck with a vault that may no longer move it" },
];
export const GOV_SPACE = 452;
export const TYPE_GOV = 5;
/** Pointer layout (state.rs G_*): the governance pair; [2..4) and [68..452) are reserved (zero after SetGovernance). */
export const G = { TYPE: 0, BUMP: 1, CONFIG: 4, VAULT: 36 } as const;
/** The pointer's address: PDA ["governance"] of the vault program (GFeU6gtsym7gXLSmAVqLCt44sNQN6pm9nacKuZ5kScQx, bump 250). */
export const GOV_POINTER = PublicKey.findProgramAddressSync([Buffer.from("governance")], PROGRAM_ID)[0];

/** instructions.ts vaultPda, here so the two modules do not import each other. */
const vaultPda = (config: PublicKey) => PublicKey.findProgramAddressSync([config.toBuffer(), Buffer.from("vault")], PROGRAM_ID)[0];

export type GovPair = { config: PublicKey; vault: PublicKey };
/** The pointer as read: the governance vault now. */
export type Governance = GovPair;

const key = (d: Uint8Array, o: number) => new PublicKey(d.subarray(o, o + 32));

export function decodeGovernance(d: Uint8Array): Governance {
  if (d.length !== GOV_SPACE || d[G.TYPE] !== TYPE_GOV) throw new Error(`not the governance pointer (${GOV_SPACE} bytes, type ${TYPE_GOV})`);
  return { config: key(d, G.CONFIG), vault: key(d, G.VAULT) };
}
/** The pointer from an account as read (null: no account, or not the vault program's: no governance yet, as the
 *  program's is_governance reads it). Throws on an account of the vault program that is not a pointer. */
export const governanceOf = (a: { owner: PublicKey | string; data: Uint8Array } | null): Governance | null =>
  a && String(a.owner) === PROGRAM_ID.toBase58() ? decodeGovernance(new Uint8Array(a.data)) : null;
/** The governance pointer on chain, or null before InitGovernance. */
export async function readGovernance(conn: AccountReader): Promise<Governance | null> {
  return governanceOf(await conn.getAccountInfo(GOV_POINTER));
}
/** Is `config` the governance vault's config now? The finalizing instructions then carry the pointer (propose5Txs gov). */
export const isGovernanceConfig = (g: Governance | null, config: PublicKey) => !!g && g.config.equals(config);

const W = (pubkey: PublicKey) => ({ pubkey, isSigner: false, isWritable: true });
const R = (pubkey: PublicKey) => ({ pubkey, isSigner: false, isWritable: false });
const ix = (data: number[] | Uint8Array, keys: { pubkey: PublicKey; isSigner: boolean; isWritable: boolean }[]) =>
  new TransactionInstruction({ programId: PROGRAM_ID, data: Buffer.from(data), keys });

/** InitGovernance (36), top level, once: signed by the upgrade authority the vault program's ProgramData records (it pays
 *  the pointer's rent). `config`: the governance vault's config (layout 4 or 5). */
export const initGovernanceIx = (o: { authority: PublicKey; config: PublicKey }) =>
  ix([GOV_IX.INIT], [{ pubkey: o.authority, isSigner: true, isWritable: true }, W(GOV_POINTER), R(programDataPda(PROGRAM_ID)), R(o.config), R(SYSTEM_PROGRAM)]);

/** SetGovernance (37), a step of the governance vault's proposal: the pointer names the vault of `newConfig` (a live
 *  layout-5 vault) from then on. The program checks it again. Waits the proposing vault's own lock (and guard). */
export function setGovernanceIx(o: { vault: PublicKey; newConfig: PublicKey }): TransactionInstruction {
  if (vaultPda(o.newConfig).equals(o.vault)) throw new Error("the new vault is this vault");
  return ix([GOV_IX.SET_GOVERNANCE], [W(GOV_POINTER), { pubkey: o.vault, isSigner: true, isWritable: false }, R(o.newConfig)]);
}
/** Loader SetAuthority (tag 4) as a step of `vault`'s proposal: `program`'s upgrade key to the vault of `newConfig` (a
 *  live layout-5 vault; the vault program checks it at execute). Accounts [ProgramData w, the vault signing, the new
 *  vault, its config]; the loader ignores the fourth. The vault program's own key: governance vault only. */
export function moveUpgradeKeyIx(o: { program: PublicKey; vault: PublicKey; newConfig: PublicKey }): TransactionInstruction {
  const to = vaultPda(o.newConfig);
  if (to.equals(o.vault)) throw new Error("the new vault is this vault");
  return new TransactionInstruction({ programId: LOADER_UPGRADEABLE, data: Buffer.from([4, 0, 0, 0]),
    keys: [W(programDataPda(o.program)), { pubkey: o.vault, isSigner: true, isWritable: false }, R(to), R(o.newConfig)] });
}
/** The tag-4 shape the vault program takes (payload.rs loader_shape Some(4)), for `vault`. */
export const isKeyMoveShape = (ix: TransactionInstruction, vault: PublicKey) => {
  const k = ix.keys, d = new Uint8Array(ix.data);
  return ix.programId.equals(LOADER_UPGRADEABLE) && d.length === 4 && d[0] === 4 && d[1] === 0 && d[2] === 0 && d[3] === 0 && k.length === 4
    && k[0]!.isWritable && !k[0]!.isSigner && k[1]!.pubkey.equals(vault) && k[1]!.isSigner && !k[2]!.isSigner && !k[3]!.isSigner
    && !k[2]!.pubkey.equals(vault) && !k[3]!.pubkey.equals(vault) && new Set(k.map((x) => x.pubkey.toBase58())).size === 4;
};

const secsWords = (s: number) => s === 0 ? "none" : s % 86_400 === 0 ? `${s / 86_400} day${s === 86_400 ? "" : "s"}` : s % 3_600 === 0 ? `${s / 3_600} hour${s === 3_600 ? "" : "s"}` : `${s.toLocaleString("en-US")} seconds`;
/** The receiving vault of a handover step (D4-M2: the card shows who receives), read from its config account as
 *  fetched: `ok` only for a live layout-5 vault of the vault program whose vault is `vault`, with its people, threshold
 *  and waits in words. Anything else is a ✗ the program would refuse too. */
export function receiverWords(config: PublicKey, vault: PublicKey, a: { owner: PublicKey | string; data: Uint8Array } | null, poolProgram?: PublicKey | null): { ok: boolean; words: string } {
  const bad = (why: string) => ({ ok: false, words: `✗ The receiving vault's settings ${config.toBase58()} ${why}: the vault program refuses this step` });
  if (!a) return bad("do not exist on chain");
  if (String(a.owner) !== PROGRAM_ID.toBase58()) return bad("are not the vault program's");
  let c: ReturnType<typeof decodeConfig5>;
  try { c = decodeConfig5(new Uint8Array(a.data)); } catch { return bad("are not a vault of the current layout (5)"); }
  const id = PublicKey.findProgramAddressSync([c.multisigId], PROGRAM_ID)[0];
  if (!id.equals(config) || !c.vault.equals(vault) || !vaultPda(config).equals(vault)) return bad(`do not belong to vault ${vault.toBase58()}`);
  const people = c.seats.filter((s) => s.role === "human").length, agents = c.seats.length - people;
  const guard = c.authMinWaitSecs > c.policy.timeLockSecs ? `; moving a key or the governance waits ${secsWords(c.authMinWaitSecs)}` : "";
  let closedWarn = "";
  if ((c.policy.flags & FLAG_OPEN_MODE) === 0) {
    const hasLoader = c.policy.allowlist.some((k) => new PublicKey(k).equals(LOADER_UPGRADEABLE));
    const hasPool = !poolProgram || c.policy.allowlist.some((k) => new PublicKey(k).equals(poolProgram));
    if (!hasPool || !hasLoader) {
      const cant = [!hasPool ? "run the pool" : "", !hasLoader ? "upgrade a program / return the vault program's key" : ""].filter(Boolean).join(" / ");
      closedWarn = `; ⚠ closed mode: it cannot yet ${cant}: add them to its allowed list first`;
    }
  }
  return { ok: true, words: `The receiving vault, read from chain just now: ${c.policy.threshold} of its ${people} ${people === 1 ? "person" : "people"}${agents ? ` and ${agents} agent${agents > 1 ? "s" : ""}` : ""} must approve; time lock ${secsWords(c.policy.timeLockSecs)}${guard}${closedWarn}` };
}
/** The irreversibility line every handover step's card carries (D4-M2). */
export const HANDOVER_FINAL = "⚠ This vault cannot undo this step: only the receiving vault can hand it back, by a proposal of its own. This vault keeps its members and its assets";

const POOL_CONFIG_SEED = "config-r4"; // pool lifecycle.rs Config PDA [b"config-r4"]
const isPool67 = (ix: TransactionInstruction, poolProgram: PublicKey) => ix.programId.equals(poolProgram) && ix.data[0] === 67;
/** The new vault an op-67 instruction names (data[1..33]), or null. */
const to67 = (ix: TransactionInstruction) => (ix.data.length === 33 ? new PublicKey(ix.data.subarray(1, 33)) : null);

/** SetGovernance (37) as a step of `vault`'s proposal, in the card's words, or null when `ix` is not a vault-program
 *  step 37 / 38 / 39 / 40. ✗ (the card refuses, keyd refuses) unless the one shape the program takes. */
export function govStepWords(ix: TransactionInstruction, vault: PublicKey): string | null {
  const d = new Uint8Array(ix.data), k = ix.keys;
  if (!ix.programId.equals(PROGRAM_ID) || d[0] === undefined || d[0] < GOV_IX.SET_GOVERNANCE || d[0] > 40) return null;
  if (d[0] !== GOV_IX.SET_GOVERNANCE) return `✗ A retired kind of handover step: the vault program refuses it. Build the handover again with governance-handover --step. (Details: vault instruction ${d[0]}; the pointer now moves by SetGovernance, 37.)`;
  const shape = d.length === 1 && k.length === 3 && k[0]!.pubkey.equals(GOV_POINTER) && k[0]!.isWritable && !k[0]!.isSigner
    && k[1]!.pubkey.equals(vault) && k[1]!.isSigner && !k[2]!.isSigner && !vaultPda(k[2]!.pubkey).equals(vault);
  if (!shape) return "✗ This step changes who governs, but it is not in the one form the vault program accepts, so the program refuses it. (Details: SetGovernance, 37, not in its one shape: the pointer writable, this vault signing, the new vault's settings.)";
  const cfg = k[2]!.pubkey;
  return `Make vault ${vaultPda(cfg).toBase58()} (settings ${cfg.toBase58()}) the governance vault: from then on only its proposals may upgrade the programs or move the vault program's key, and this vault may do neither. Move the program keys before this step`;
}
/** Loader SetAuthority (tag 4) as a step of `vault`'s proposal, in words, or null when `ix` is not a loader tag 4.
 *  `name`: a program's name from its ProgramData, if known. */
export function keyMoveWords(ix: TransactionInstruction, vault: PublicKey, name?: (programData: PublicKey) => string | null): string | null {
  const d = new Uint8Array(ix.data);
  if (!ix.programId.equals(LOADER_UPGRADEABLE) || d[0] !== 4) return null;
  if (!isKeyMoveShape(ix, vault)) return "✗ A loader SetAuthority (tag 4) not in the one shape the vault program allows (program data account, this vault signing, the receiving vault, its settings): it could make a program unchangeable for good, or hand it to an address that is not a vault — the vault program refuses it";
  const pd = ix.keys[0]!.pubkey, to = ix.keys[2]!.pubkey, cfg = ix.keys[3]!.pubkey, prog = name?.(pd);
  return `MOVE KEY: hand the upgrade authority of ${prog ?? `the program whose program data account is ${pd.toBase58()}`} from this vault to vault ${to.toBase58()} (settings ${cfg.toBase58()}). The vault program checks at execute that it is a live vault`;
}
/** Pool op 67 (pool lifecycle.rs hand_over_governance) as a step of `vault`'s proposal, in words, or null when `ix` is
 *  not one (`poolProgram`: the cluster's pool program). Data [67, vault 32]; accounts [the pool's Config w, `vault`
 *  signing, the new vault's settings]. ✗ unless that shape (the pool refuses it otherwise: 51, 52, 203). */
export function poolHandoverWords(ix: TransactionInstruction, vault: PublicKey, poolProgram: PublicKey | null | undefined): string | null {
  if (!poolProgram || !isPool67(ix, poolProgram)) return null;
  const k = ix.keys, who = to67(ix), poolConfig = PublicKey.findProgramAddressSync([Buffer.from(POOL_CONFIG_SEED)], poolProgram)[0];
  const shape = !!who && k.length === 3 && k[0]!.pubkey.equals(poolConfig) && k[0]!.isWritable && !k[0]!.isSigner && k[1]!.pubkey.equals(vault) && k[1]!.isSigner
    && !k[2]!.isSigner && !k[2]!.isWritable && vaultPda(k[2]!.pubkey).equals(who) && !who.equals(vault);
  if (!shape) return "✗ A pool governance handover step (op 67) not in its one shape (the pool's Config writable, this vault signing, the new vault's settings, the new vault in the data): the pool refuses it";
  return `Hand the pool's governance to vault ${who!.toBase58()} (settings ${k[2]!.pubkey.toBase58()}, pool program ${poolProgram.toBase58()}): from then on only it may pause, resume or change the pool's settings; the pool's pending schedules are cancelled`;
}
/** The receiving vault's settings a handover step names (37: keys[2]; tag 4: keys[3]; op 67: keys[2]) and its vault, or
 *  null when `ix` is not a handover step in its shape. The card reads that account (receiverWords). */
export function handoverReceiver(ix: TransactionInstruction, vault: PublicKey, poolProgram?: PublicKey | null): { config: PublicKey; vault: PublicKey } | null {
  const w = govStepWords(ix, vault) ?? keyMoveWords(ix, vault) ?? poolHandoverWords(ix, vault, poolProgram);
  if (!w || w.startsWith("✗")) return null;
  const cfg = ix.programId.equals(LOADER_UPGRADEABLE) ? ix.keys[3]!.pubkey : ix.keys[2]!.pubkey;
  return { config: cfg, vault: vaultPda(cfg) };
}

/** V7 r4b (reviewer H-F3): the receiving vaults' settings, read once for every surface that shows a handover step before a
 *  signature (CLI approve and execute, approveReviewed, keyd), as the site's card reads them: config → the account as
 *  read (null: missing), or "unread" when the read failed. V7 r6 (reviewer S3-L1): also carries any open handover steps
 *  queued in the receiving vault, which can execute for anyone as soon as the item arrives. */
export type ReceiverReadEntry = { owner: PublicKey | string; data: Uint8Array; queueWarnings?: string[] };
export type ReceiverReads = Map<string, ReceiverReadEntry | null | "unread">;
const propPda = (config: PublicKey, idx: bigint) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, idx, true);
  return PublicKey.findProgramAddressSync([config.toBytes(), b], PROGRAM_ID)[0];
};
/** V7 r6 (reviewer S3-L1): open handover proposals in a receiving vault's queue (head..lastNonce, up to 64). Any such
 *  proposal can execute permissionlessly as soon as the item arrives, with no new approval or wait. */
export async function receiverHandoverWarnings(
  conn: Pick<AccountReader, "getAccountInfo">,
  receiverConfig: PublicKey,
  receiverCfg: Config5View,
  poolProgram?: PublicKey | null,
): Promise<string[]> {
  const out: string[] = [];
  for (let i = receiverCfg.head; i <= receiverCfg.lastNonce && i < receiverCfg.head + 64n; i++) {
    const p = await fetchProposal5(conn, propPda(receiverConfig, i)).catch(() => null);
    if (!p || p.status !== STATUS_ACTIVE || p.kind !== KIND_EXEC) continue;
    let ixs: TransactionInstruction[];
    try { ixs = decodeExecPayload5(await fetchPayload(conn, p.buffer)).ixs; }
    catch { out.push(`⚠ the receiving vault has open proposal #${i} whose payload could not be read; check its queue before handing over.`); continue; }
    for (const ix of ixs) {
      const d = new Uint8Array(ix.data);
      const is37 = ix.programId.equals(PROGRAM_ID) && d.length === 1 && d[0] === GOV_IX.SET_GOVERNANCE && ix.keys.length === 3 && !!ix.keys[0]?.pubkey.equals(GOV_POINTER) && ix.keys[0]!.isWritable;
      const isKey = isKeyMoveShape(ix, receiverCfg.vault);
      const is67 = d.length === 33 && d[0] === 67 && ix.keys.length === 3 && !!ix.keys[1]?.pubkey.equals(receiverCfg.vault) && ix.keys[1]!.isSigner;
      const loaderTag = ix.programId.equals(LOADER_UPGRADEABLE) && d.length === 4 && d[1] === 0 && d[2] === 0 && d[3] === 0 ? d[0]! : -1;
      const isUpgrade = loaderTag === 3;
      const isOwnKeyHatch = loaderTag === 7 && !!ix.keys[0]?.pubkey.equals(programDataPda(PROGRAM_ID));
      if (!is37 && !isKey && !is67 && !isUpgrade && !isOwnKeyHatch) continue;
      if (isUpgrade) {
        const prog = ix.keys[1]?.pubkey.toBase58() ?? "unknown";
        out.push(`⚠ the receiving vault has open proposal #${i} that upgrades a program (${prog}); it can run once this vault is named in the governance pointer and holds that program's upgrade key. Cancel it first.`);
        continue;
      }
      if (isOwnKeyHatch) {
        const target = ix.keys[2]?.pubkey.toBase58() ?? "unknown";
        out.push(`⚠ the receiving vault has open proposal #${i} that moves the vault program's upgrade key on to ${target}; it can run once this vault is named in the governance pointer, holds the vault program's upgrade key, and ${target} co-signs execute. Cancel it first.`);
        continue;
      }
      const item = is37 ? "the governance pointer" : isKey ? "a program's upgrade key" : "the pool's governance";
      const target = is37 ? vaultPda(ix.keys[2]!.pubkey)
        : isKey ? ix.keys[2]!.pubkey
        : (handoverReceiver(ix, receiverCfg.vault, poolProgram)?.vault ?? new PublicKey(d.subarray(1, 33)));
      out.push(`⚠ the receiving vault has open proposal #${i} that moves ${item} on to vault ${target.toBase58()}; it can run as soon as this step lands. Cancel it first.`);
    }
  }
  return out;
}
export async function readReceivers(ixs: TransactionInstruction[], vault: PublicKey, poolProgram: PublicKey | null | undefined,
  conn: Pick<AccountReader, "getAccountInfo">): Promise<ReceiverReads> {
  const out: ReceiverReads = new Map();
  for (const ix of ixs) {
    const r = handoverReceiver(ix, vault, poolProgram);
    if (!r || out.has(r.config.toBase58())) continue;
    try {
      const a = await conn.getAccountInfo(r.config, "finalized");
      if (!a) { out.set(r.config.toBase58(), null); continue; }
      const data = new Uint8Array(a.data);
      let queueWarnings: string[] | undefined;
      if (String(a.owner) === PROGRAM_ID.toBase58()) {
        try {
          const cfg = decodeConfig5(data);
          if (cfg.head <= cfg.lastNonce) {
            const w = await receiverHandoverWarnings(conn, r.config, cfg, poolProgram);
            if (w.length) queueWarnings = w;
          }
        } catch { /* receiverWords reports invalid config */ }
      }
      out.set(r.config.toBase58(), { owner: a.owner, data, ...(queueWarnings ? { queueWarnings } : {}) });
    } catch { out.set(r.config.toBase58(), "unread"); }
  }
  return out;
}
/** The receiving vault's line for handover step `ix` (receiverWords over `reads`), or null when `ix` is not a clean
 *  handover step. `ok` false (missing, not a live layout-5 vault of that vault, or not read): no approval and no execute
 *  on what is shown, as the site's card. */
export function receiverLine(ix: TransactionInstruction, vault: PublicKey, poolProgram: PublicKey | null | undefined, reads: ReceiverReads): { ok: boolean; words: string } | null {
  const r = handoverReceiver(ix, vault, poolProgram);
  if (!r) return null;
  const a = reads.get(r.config.toBase58());
  if (a === undefined || a === "unread") return { ok: false, words: `✗ The receiving vault's settings ${r.config.toBase58()} could not be read from chain, so who would govern cannot be shown` };
  const w = receiverWords(r.config, r.vault, a, poolProgram);
  if (!w.ok) return w;
  const q = a && a.queueWarnings?.length ? ` ${a.queueWarnings.join(" ")}` : "";
  return { ok: true, words: `${w.words}. ${HANDOVER_FINAL}${q}` };
}
