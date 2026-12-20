// Signing is pluggable: the SDK builds the exact v6 message the program will rebuild (from the config and proposal
// as read from chain), hands it to a VoteSigner, and puts the signature in the instruction. The SDK never holds a
// member's one-time keys; the key store (the site's, a device's, an agent's) implements VoteSigner.
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { sha256 } from "@noble/hashes/sha256";
import { ACTION_APPROVE, ACTION_OPEN_CONFIG, ACTION_VETO, CLASS_SWAP, KIND_CONFIG, KIND_EXEC, KIND_INTENT, LANE_BIT, MAX_VALIDITY_SECS, PROGRAM_ID, SCHEME_WOTS_K256_W16, STATUS_ACTIVE, WOTS_SIG_LEN } from "./constants.ts";
import { eqBytes, kb } from "./bytes.ts";
import { voteMessage } from "./message.ts";
import { approve5Ix, openConfig5Ix, veto5Ix } from "./instructions.ts";
import { fetchPayload, type AccountReader, type Config5View, type Proposal5View } from "./accounts.ts";
import { voteSignatureOk } from "./wots16.ts";
import { decodeExecPayload5, decodeIntent, swapOutputAccount, type IntentView } from "./payload.ts";
import { decodeConfigChange, type ConfigChange } from "./policy.ts";
import { checkUpgradeBuffer, describeExecSteps } from "./loader.ts";
import { readReceivers } from "./governance.ts";

/** One seat's signer. `next()`: the link the seat moves to after this signature (fixed by the seat's chain);
 *  `sign(message)`: the 2,144-byte one-time signature over exactly `message`. A signer that keeps a log of what it
 *  signed (the site's sign log) should refuse to sign two different messages with the same key, record the message
 *  before the signature exists, and give the same bytes again for the same message. Whatever it returns is checked
 *  against the seat's link on chain before it goes into an instruction (checkedSignature). */
export type VoteSigner = { seat: number; next(): Promise<Uint8Array>; sign(message: Uint8Array, ctx?: { change?: Uint8Array; review?: ProposalReview }): Promise<Uint8Array> };

/** A seat is low on one-time keys at this many left, of a chain of `n` (X-1): the site's min(16, n/8), never below 1,
 *  so a chain under 8 keys still warns at its last. The key store asks at the desktop from here on; the CLI warns. */
export const lowKeys = (n: number) => Math.max(1, Math.min(16, Math.floor(n / 8)));

type VoteCtx = { config: PublicKey; cfg: Config5View; proposal: Proposal5View; cluster: number; now?: bigint };

function seatChecks(cfg: Config5View, seat: number) {
  if (!((cfg.policy.occupied >> seat) & 1)) throw new Error(`seat ${seat} is not occupied`);
  if (cfg.policy.schemes[seat] !== SCHEME_WOTS_K256_W16) throw new Error(`seat ${seat} does not use the WOTS (w16) scheme`);
}
/** A proposal a vote may name (audit r20, reviewer program L: a lying RPC's made-up proposal at an index the vault has
 *  not given out, valid far ahead, holds the seat's key until then): its number given out, its validity within the
 *  program's bound from its creation and from now. */
export function voteTargetProblem(cfg: Config5View, p: Proposal5View, now?: bigint): string | null {
  const i = p.idx & ~LANE_BIT;
  if (p.lane ? i > cfg.lastLane : i > cfg.lastNonce) return "it names a proposal number the vault has not given out";
  if (p.validUntil - p.createdAt > BigInt(MAX_VALIDITY_SECS) || (now !== undefined && p.validUntil - now > BigInt(MAX_VALIDITY_SECS)))
    return `it is valid for longer than the program allows (${MAX_VALIDITY_SECS / 86_400} days)`;
  return null;
}
function proposalChecks(c: VoteCtx) {
  const p = c.proposal;
  const why = voteTargetProblem(c.cfg, p, c.now);
  if (why) throw new Error(why);
  if (!p.config.equals(c.config)) throw new Error("the proposal belongs to another vault");
  if (p.epoch !== c.cfg.settingsEpoch) throw new Error(`the proposal was admitted under settings epoch ${p.epoch}; the vault is at ${c.cfg.settingsEpoch} (it is dead)`);
  if (p.status !== STATUS_ACTIVE) throw new Error("the proposal is not active (still uploading, or vetoed)");
  if (c.now !== undefined && c.now > p.validUntil) throw new Error("the proposal has expired");
}

/** The program's agent_in_scope (v5.rs, invariant 26): class in kinds, extras within the mask, every declared asset
 *  in the scope within max_per_proposal. */
export function agentInScope(cfg: Config5View, p: Proposal5View, seat: number): string | null {
  const s = cfg.policy.scopes[seat]!;
  if (p.klass === 0 || p.klass > CLASS_SWAP || !((s.kinds >> (p.klass - 1)) & 1)) return `class ${p.klass} is not in the agent's kinds`;
  if (p.extrasUsed & ~s.extrasMask) return "the proposal uses extra actions the agent may not";
  for (const d of p.declaration) {
    const a = s.assets.find((x) => eqBytes(kb(x.asset), d.asset.toBytes()));
    if (!a) return `${d.asset.toBase58()} is not one of the agent's assets`;
    if (d.amount > a.maxPerProposal) return `${d.amount} of ${d.asset.toBase58()} is above the agent's max per proposal (${a.maxPerProposal})`;
  }
  return null;
}

async function signVote(signer: VoteSigner, c: VoteCtx, action: number) {
  const next = await signer.next();
  const seat = c.cfg.seats.find((s) => s.seat === signer.seat)!;
  const message = voteMessage({ action, program: PROGRAM_ID, config: c.config, vault: c.cfg.vault, cluster: c.cluster, epoch: c.cfg.settingsEpoch,
    digest: c.cfg.digest, idx: c.proposal.idx, kind: c.proposal.kind, payloadHash: c.proposal.payloadHash, validUntil: c.proposal.validUntil,
    seat: signer.seat, seatEpoch: seat.seatEpoch, next });
  const signature = checkedSignature(await signer.sign(message), message, next, seat.link, signer.seat);
  return { next, signature, message };
}

/** A signature goes into an instruction only if it verifies against the seat's key on chain: a signer that returns
 *  the wrong bytes (a bug, another key, a changed message) is stopped here, before anything is sent. */
export function checkedSignature(signature: Uint8Array, message: Uint8Array, next: Uint8Array, link: Uint8Array, seat: number): Uint8Array {
  if (signature.length !== WOTS_SIG_LEN) throw new Error(`the signer returned ${signature.length} bytes, not ${WOTS_SIG_LEN}`);
  if (!voteSignatureOk(signature, message, next, link)) throw new Error(`the signer's signature does not verify against seat ${seat}'s key on chain: nothing was sent`);
  return signature;
}

/** Approve5 for `signer.seat`, refusing first whatever the program would refuse (so no key is spent for nothing).
 *  Low-level (audit round 2, C2-02): it reads no payload and shows nothing; the caller owns the review of what the
 *  proposal does, as the key store (vault-keyd) and the site's card (signVote5) do. An integration uses approveReviewed. */
export async function approveWith(signer: VoteSigner, c: VoteCtx): Promise<TransactionInstruction> {
  proposalChecks(c);
  seatChecks(c.cfg, signer.seat);
  if ((c.proposal.bitmap >> signer.seat) & 1) throw new Error(`seat ${signer.seat} already approved this proposal`);
  if ((c.cfg.policy.agentMask >> signer.seat) & 1) {
    const why = agentInScope(c.cfg, c.proposal, signer.seat);
    if (why) throw new Error(`the proposal is out of its scope for agent seat ${signer.seat}: ${why}`);
  }
  const { next, signature } = await signVote(signer, c, ACTION_APPROVE);
  return approve5Ix({ config: c.config, idx: c.proposal.idx, seat: signer.seat, next, signature });
}

/** What an approval authorizes (audit round 2, C2-02), read from the payload bytes the proposal commits to: the outflow
 *  cap the payload itself declares, its steps in words with the payments and upgrades read, a settings change or a
 *  swap's terms with the account its output lands in, and how many steps could not be read. */
export type ProposalReview = {
  kind: number;
  payloadHash: Uint8Array;
  declaration: { asset: PublicKey; amount: bigint }[];
  steps: string[];
  transfers: { recipient: string; amount: string; asset: string }[];
  upgrades: { program: PublicKey; buffer: PublicKey; spill: PublicKey; hash: Uint8Array }[];
  settings: ConfigChange | null;
  swap: (IntentView & { output: PublicKey | null }) | null;
  unread: number;
};
/** The review of proposal `p` from `payload`; throws when the bytes are not the ones it commits to, do not decode, or
 *  declare another cap than the proposal account's copy (the program enforces the payload's own). */
/** `describe`: the reader options (the pool program and its Config, a trading pocket) as every other reader gets them
 *  (V7 r4, reviewer C-L2): without them a pool or pocket step reads as ✗ / cannot read. */
export function reviewProposal(p: Proposal5View, payload: Uint8Array, vault: PublicKey, describe?: Parameters<typeof describeExecSteps>[2]): ProposalReview {
  if (!eqBytes(sha256(payload), p.payloadHash)) throw new Error("the payload read is not the one the proposal commits to (hash mismatch). Nothing was signed");
  const r: ProposalReview = { kind: p.kind, payloadHash: p.payloadHash, declaration: [], steps: [], transfers: [], upgrades: [], settings: null, swap: null, unread: 0 };
  if (p.kind === KIND_EXEC) {
    const view = decodeExecPayload5(payload);
    r.declaration = [...view.declaration].map(([a, amount]) => ({ asset: new PublicKey(a), amount }));
    if (!(r.declaration.length === p.declaration.length && r.declaration.every((x) => p.declaration.some((y) => y.asset.equals(x.asset) && y.amount === x.amount))))
      throw new Error("the proposal account's outflow cap differs from the one in the payload it commits to. Nothing was signed");
    Object.assign(r, describeExecSteps(view, vault, describe));
  } else if (p.kind === KIND_CONFIG) {
    r.settings = decodeConfigChange(payload);
  } else if (p.kind === KIND_INTENT) {
    const it = decodeIntent(payload);
    r.swap = { ...it, output: it.template ? null : swapOutputAccount(vault, it) };
    if (it.pre) { const d = describeExecSteps(decodeExecPayload5(it.pre), vault, describe); r.steps = d.steps; r.transfers = d.transfers; r.unread += d.unread; }
    if (it.template) r.unread++; // where a private output goes is not read here
  } else throw new Error(`a proposal of unknown kind ${p.kind}. Nothing was signed`);
  return r;
}

/** Approve5 after a review (audit round 2, C2-02): reads the proposal's payload from chain, refuses bytes that are not
 *  the committed ones, do not decode, or name an upgrade buffer that no longer holds the committed code; hands the
 *  review to `confirm`, and asks the signer for nothing (not even `next`) unless `confirm` returns exactly true. The
 *  signer gets the review beside the message. An unattended budget is a `confirm` that applies the budget's rules. */
export async function approveReviewed(signer: VoteSigner, c: VoteCtx & { conn: AccountReader; confirm(review: ProposalReview): boolean | Promise<boolean>; describe?: Parameters<typeof describeExecSteps>[2] }): Promise<TransactionInstruction> {
  const payload = await fetchPayload(c.conn, c.proposal.buffer);
  // V7 r4b (reviewer H-F3): a handover step's receiving vault, read now, as the site's card; one that is missing, not a
  // live vault or not read is refused before anything is signed.
  let describe = c.describe;
  if (c.proposal.kind === KIND_EXEC && eqBytes(sha256(payload), c.proposal.payloadHash)) {
    const ixs = decodeExecPayload5(payload).ixs, poolProgram = describe?.poolProgram ?? describe?.pool?.program ?? null;
    describe = { ...describe, receivers: await readReceivers(ixs, c.cfg.vault, poolProgram, c.conn) };
  }
  const review = reviewProposal(c.proposal, payload, c.cfg.vault, describe);
  const bad = review.steps.find((s) => s.includes("| ✗"));
  if (bad) throw new Error(`${bad.slice(bad.indexOf("| ✗") + 2)}. Nothing was signed`);
  for (const u of review.upgrades) {
    const b = checkUpgradeBuffer(await c.conn.getAccountInfo(u.buffer), c.cfg.vault, u.hash);
    if (!b.ok) throw new Error(`${b.why}. Nothing was signed`);
  }
  if ((await c.confirm(review)) !== true) throw new Error("the review was not confirmed. Nothing was signed");
  return approveWith({ seat: signer.seat, next: () => signer.next(), sign: (m, x) => signer.sign(m, { ...x, review }) }, c);
}

/** Veto5: only inside q ≤ now < q + lock, from a counting vetoer (veto5.rs). It needs no review: stopping a proposal
 *  nobody could read is safe, so a veto may go on unread (the CLI says so). */
export async function vetoWith(signer: VoteSigner, c: VoteCtx): Promise<TransactionInstruction> {
  proposalChecks(c);
  seatChecks(c.cfg, signer.seat);
  const pol = c.cfg.policy, bit = 1 << signer.seat;
  if (pol.vetoThreshold === 0) throw new Error("this vault has the veto off (V = 0)");
  const human = !(pol.agentMask & bit);
  if (!human && !(pol.agentVetoMask & ~c.proposal.agentTargets & bit)) throw new Error(`seat ${signer.seat} is not a counting vetoer for this proposal`);
  if (c.proposal.vetoes & bit) throw new Error(`seat ${signer.seat} already vetoed this proposal`);
  const q = c.proposal.thresholdAt;
  if (q === 0n) throw new Error("no veto before quorum");
  if (c.now !== undefined && (c.now < q || c.now >= q + BigInt(c.proposal.timeLockSecs))) throw new Error("outside the veto window (quorum time to unlock)");
  const { next, signature } = await signVote(signer, c, ACTION_VETO);
  return veto5Ix({ config: c.config, idx: c.proposal.idx, seat: signer.seat, next, signature });
}

/** OpenConfig5: a human member opens a settings change written to its draft, signing OPEN_CONFIG over sha256(draft). */
export async function openConfigWith(signer: VoteSigner, o: { payer: PublicKey; config: PublicKey; cfg: Config5View; draftId: number; change: Uint8Array; validUntil: bigint; cluster: number }): Promise<TransactionInstruction> {
  seatChecks(o.cfg, signer.seat);
  if ((o.cfg.policy.agentMask >> signer.seat) & 1) throw new Error("only a human seat opens a settings change");
  if ((o.cfg.laneBits >> signer.seat) & 1) throw new Error(`seat ${signer.seat} already has a settings change open`);
  const seat = o.cfg.seats.find((s) => s.seat === signer.seat)!;
  const next = await signer.next();
  const message = voteMessage({ action: ACTION_OPEN_CONFIG, program: PROGRAM_ID, config: o.config, vault: o.cfg.vault, cluster: o.cluster, epoch: o.cfg.settingsEpoch,
    digest: o.cfg.digest, idx: 0n, kind: KIND_CONFIG, payloadHash: sha256(o.change), validUntil: o.validUntil, seat: signer.seat, seatEpoch: seat.seatEpoch, next });
  const signature = checkedSignature(await signer.sign(message, { change: o.change }), message, next, seat.link, signer.seat); // a key store shows the change itself before it signs
  return openConfig5Ix({ payer: o.payer, config: o.config, lastLane: o.cfg.lastLane, draftId: o.draftId, seat: signer.seat, next, signature, validUntil: o.validUntil });
}
