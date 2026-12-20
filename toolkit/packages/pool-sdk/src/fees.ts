import type { SessionFile } from "./session.ts";
import { PoolError } from "./errors.ts";
import { CAP_TX_CAPPED_T192, MAX_DEPOSIT_TX } from "./layout.ts";

/** Refuse omitted or non-positive rent on any check that decides money (round 16 L1). */
export function assertLiveRent(lamports: bigint | undefined, label: string): bigint {
  if (lamports === undefined || lamports <= 0n) {
    throw new PoolError("NEED_RENT", `Live ${label} from getMinimumBalanceForRentExemption is required.`);
  }
  return lamports;
}

/**
 * Every charge the client shows, in one place (Freeze 2 P3a/P3b, DESIGN §3).
 * - Every note action pays 0.0001 SOL (Config `contrib`, default 100,000) once, to Config's fee wallet when the
 *   governance vault set one (V7 7.7, op 66), else to the pool's float:
 *   deposit (self-paid and relayed), note top-up, withdrawal (direct and relayed), and private transfer
 *   (direct and relayed fee-only).
 * - Only a float top-up (op 48) is free.
 * - Direct private transfer: contrib (100,000) + rent(33) nullifier rent + ~335,000 network fees.
 * - Relayed private transfer (T192 capped cap 96): kmax = rent(33) + 5,000 * cap, amount <= contrib + kmax;
 *   relayer gets real K (rent(33) + 5,000 * min(sig_units + 1, cap)), float gets contrib + leftover.
 * - Note top-up of p: wallet pays p + 100,000 + network fees (fee is a separate transfer, never deducted from p).
 */
export const NOTE_ACTION_FEE_TEXT = "At launch, 0.0001 SOL per note action goes to the pool: its fee wallet, or the float while none is set or when the fee would leave that wallet under its rent minimum. The pool's Config sets the amount (the governance vault may lower it at once, or raise it after 48 h up to 0.001 SOL); a spend session keeps the amount it opened with. Rent and network fees are extra. Float top-ups are free.";
/** Owner decision 2026-12-15 (round 7 S2-04): the pool program keeps a relayed fee-only transfer's unused K; say so everywhere. */
export const RELAYED_TRANSFER_LEFTOVER_TEXT = "A relayed private transfer sets aside a cost reserve up to kmax = live rent(33) + 5,000 * cap (T192 capped, cap 96 — 894,575 lamports / about 0.0009 SOL at the mainnet and devnet rent(33) of 414,575 lamports, 1,600,560 lamports / about 0.0016 SOL on a local test validator) for the relayer's costs. The relayer is repaid what it actually spent (rent(33) + 5,000 * min(txc + 1, cap)); the unspent rest of that reserve goes to the pool (its fee wallet, or the float), not back to you — typically about 0.00012 SOL in addition to the Config-set note action fee (0.0001 SOL at launch). A direct private transfer sets nothing aside. A relayed withdrawal is different: its unspent reserve goes to the recipient.";
export const FLOAT_PER_ACTION_LAMPORTS = 100_000n;
export const FLOAT_PER_EXIT_LAMPORTS = FLOAT_PER_ACTION_LAMPORTS;
/** Solana's fee per signature; each pool step has one. */
export const SIGNATURE_FEE_LAMPORTS = 5_000n;
/** Display fallback for 33-byte nullifier / seen-marker rent at 2,575 lamports/byte x 1.0 ((33 + 128) * 2,575).
 *  Callers must pass live getMinimumBalanceForRentExemption(33) from the cluster for live checks. */
export const DISPLAY_NULLIFIER_RENT_LAMPORTS = 414_575n;
/** @deprecated Display fallback only — pass live rent(33) read from the cluster. */
export const NULLIFIER_RENT_LAMPORTS = DISPLAY_NULLIFIER_RENT_LAMPORTS;

/** The payer's own close (op 42) after the payout; the program's K pays it in advance (CLOSE_SIGS). */
export const CLOSE_SIGNATURES = 1;

/** The program's exit/fee-only K: the record rent the payer funded + 5,000 per signature unit plus the close, capped per suite. */
export const relayRepayLamports = (recordRentLamports: bigint, signatureUnits: number, capTx: number = CAP_TX_CAPPED_T192) =>
  recordRentLamports + SIGNATURE_FEE_LAMPORTS * BigInt(Math.min(signatureUnits + CLOSE_SIGNATURES, capTx));

/** Maximum K ceiling for a relayed spend: recordRentLamports + 5,000 * capTx (T192 capped = 96). */
export const maxRelayKLamports = (recordRentLamports: bigint = DISPLAY_NULLIFIER_RENT_LAMPORTS, capTx: number = CAP_TX_CAPPED_T192) =>
  recordRentLamports + SIGNATURE_FEE_LAMPORTS * BigInt(capTx);

/** Display fallback for an empty (0-byte) account rent at 2,575 lamports/byte x 1.0 (128 * 2,575).
 *  Pool reads it from the Rent sysvar at birth; callers must pass live getMinimumBalanceForRentExemption(0). */
export const DISPLAY_EMPTY_ACCOUNT_RENT_LAMPORTS = 329_600n;
/** @deprecated Display fallback only — pass live rent(0) read from the cluster. */
export const EMPTY_ACCOUNT_RENT_LAMPORTS = DISPLAY_EMPTY_ACCOUNT_RENT_LAMPORTS;

/** Pool guard 95 (990df24) and relayer admission (B3-D2): a withdraw to an address other than the payer (the program's
 *  RelayedExit, relayed or not) needs amount >= kmax + fee + rent(0), where kmax = rent(33) + 5,000 * cap. */
export const minRelayedExitLamports = (
  feeLamports: bigint = FLOAT_PER_ACTION_LAMPORTS,
  rent?: { recordRentLamports?: bigint; emptyAccountRentLamports?: bigint },
) =>
  maxRelayKLamports(rent?.recordRentLamports) + feeLamports + (rent?.emptyAccountRentLamports ?? DISPLAY_EMPTY_ACCOUNT_RENT_LAMPORTS);
/** Display fallback for minRelayedExitLamports() at 2,575 x 1.0; pass live cluster rent via minRelayedExitLamports. */
export const DISPLAY_MIN_RELAYED_EXIT_LAMPORTS = minRelayedExitLamports();
/** @deprecated Display fallback only — call minRelayedExitLamports with live cluster rent. */
export const MIN_RELAYED_EXIT_LAMPORTS = DISPLAY_MIN_RELAYED_EXIT_LAMPORTS;

/** Pool ops whose first instruction in a transaction counts that transaction's signers (note_tx in lifecycle.rs):
 *  no-cache queries 23/24/25, setup steps 30..37, attach 39, finalize 40, payout 41, and op 43 for non-stake roles. */
const COUNTED_OPS = new Set([23, 24, 25, 30, 31, 32, 33, 34, 35, 36, 37, 39, 40, 41]);
const STAKE_ROLE = 5, SESSION_ROLE = 3;

/** The signature units the program will have counted when the payout (op 41) runs: the first value of the payout's
 *  return data, and with it K exactly (relayRepayLamports). The same rule as lifecycle.rs at 8a96b14, step by step
 *  over the plan in its wave order:
 *  - a transaction counts once, by its FIRST pool instruction (a later one sees an earlier pool instruction and adds
 *    nothing), with the number of distinct signers in the transaction;
 *  - op 43, stake role (the query buffer): nothing, in any transaction;
 *  - op 43, the session's birth: its signers plus 1 for the stake transaction, unless the stake create is an earlier
 *    instruction of the same transaction (birth_tx_count);
 *  - op 43, any other create or grow: its signers (note_tx);
 *  - op 46: nothing when the bytes equal what the account already holds at that offset (an identical write is free),
 *    else its signers. The plan writes the query buffer once per query, over the previous query's bytes, so a chunk
 *    that is the same as the previous query's chunk at that place is free. Waves go in order and the chunks of one
 *    wave are disjoint, so what the account holds at each write is known from the plan;
 *  - the ops in COUNTED_OPS: their signers; anything else: nothing.
 *  Exact for a session sent as planned. A step that fails is not counted (the program reverts it), and a resend of the
 *  same bytes is free, so resends do not change it. */
export function programSignatureUnits(session: Pick<SessionFile, "txs">): number {
  const images = new Map<number, Uint8Array>();
  let units = 0, born = false;
  for (const tx of session.txs) {
    const signers = new Set(tx.ixs.flatMap((ix) => ix.accounts.filter((k) => k.isSigner).map((k) => k.pubkey))).size;
    let add: number | null = null;
    tx.ixs.forEach((ix, at) => {
      const d = Buffer.from(ix.dataB64, "base64");
      let counts = 0;
      if (ix.op === 43) {
        const role = d[33]!;
        if (role === SESSION_ROLE && !born) {
          // Birth writes its own count from the whole transaction, wherever it sits in it (not note_tx).
          born = true;
          const stakeBefore = tx.ixs.slice(0, at).some((e) => e.op === 43 && Buffer.from(e.dataB64, "base64")[33] === STAKE_ROLE);
          const birth = signers + (stakeBefore ? 0 : 1);
          add = (add ?? 0) + birth;
          return;
        }
        counts = role === STAKE_ROLE ? 0 : signers;
      } else if (ix.op === 46) {
        const role = d[33]!, offset = d.readUInt32LE(34), bytes = d.subarray(38);
        const cur = images.get(role) ?? new Uint8Array(0);
        const region = new Uint8Array(bytes.length);
        region.set(cur.subarray(offset, offset + bytes.length));
        const same = Buffer.from(region).equals(bytes);
        if (!same) {
          const next = cur.length >= offset + bytes.length ? cur : new Uint8Array(offset + bytes.length);
          if (next !== cur) next.set(cur);
          next.set(bytes, offset);
          images.set(role, next);
        }
        counts = same ? 0 : signers;
      } else if (COUNTED_OPS.has(ix.op)) counts = signers;
      if (add === null) add = counts; // only the first pool instruction of a transaction counts
    });
    units += add ?? 0;
    if (tx.ixs.some((ix) => ix.op === 41)) return units;
  }
  return units;
}

/** The program's sponsored-deposit K: the seen marker's rent + 5,000 per signature unit, at most 4. */
export const depositRepayLamports = (seenRentLamports: bigint, signatureUnits: number) =>
  seenRentLamports + SIGNATURE_FEE_LAMPORTS * BigInt(Math.min(signatureUnits, MAX_DEPOSIT_TX));

export interface FeeBreakdown {
  floatContributionLamports: string;
  nullifierRentLamports: string;
  networkFeeLamports: string;
  relayedTransferLeftoverLamports?: string;
  totalLamports: string;
}

export interface FeeLines {
  floatContribution: { lamports: string; status: "live"; note: string };
  /** The real cost at cost: the network fees and the record rent, or the K the note (or the deposit) repays. */
  cost: { lamports: string; paidBy: "wallet" | "note" | "deposit"; status: "live" };
  /** Three-part breakdown shown in UI (DESIGN §3.4): float fee, record rent, network fees. */
  breakdown: FeeBreakdown;
  /** The one review line: "Network cost X (rent Y + fees Z) + 0.0001 SOL to grow the pool". */
  feeLine: string;
}

const sol = (l: bigint) => `${(Number(l) / 1e9).toFixed(9).replace(/0+$/, "").replace(/\.$/, "")} SOL`;

export function feeLines(o: {
  kind: SessionFile["kind"] | "float-topup"; route: "direct" | "relay"; networkFeeLamports: bigint; recordRentLamports: bigint; txCount: number;
  /** Op 53 with the relayer as an 8th account. */
  sponsored?: boolean;
  /** An exit to the session payer itself: the program pays no K. */
  payerIsRecipient?: boolean;
  /** Relayed fee-only transfer (F1, P3b): pub_amount = contrib + kmax; relayer gets K, float gets contrib + leftover. */
  feeOnlyRelayed?: boolean;
  /** Config `contrib`, when the caller read it. Defaults to the program's 100,000. */
  contributionLamports?: bigint;
  capTx?: number;
  /** Relayed fee-only transfer: the session's pub_amount (contrib + reserve). The program keeps amount - contrib - K. */
  pubAmountLamports?: bigint;
}): FeeLines {
  const sponsored = o.kind === "shield" && !!o.sponsored;
  const perAction = o.contributionLamports ?? FLOAT_PER_ACTION_LAMPORTS;
  // Freeze 2 P3a/P3b: every note action pays once; only float top-up (op 48) is free.
  const contrib = o.kind === "float-topup" ? 0n : perAction;
  const feeOnlyRelayed = o.kind === "transfer" && !!o.feeOnlyRelayed;
  const repaid = (o.kind === "withdraw" && !o.payerIsRecipient) || feeOnlyRelayed;
  const rawCost = sponsored ? depositRepayLamports(o.recordRentLamports, o.txCount)
    : repaid ? relayRepayLamports(o.recordRentLamports, o.txCount, o.capTx)
    : o.networkFeeLamports + o.recordRentLamports;
  const kmax = feeOnlyRelayed ? maxRelayKLamports(o.recordRentLamports, o.capTx) : 0n;
  // lifecycle.rs split() FeeOnly: relayer gets min(K, amount - contrib), float gets amount - min(K, amount - contrib),
  // so leftover is max(0, (amount - contrib) - K) and total debit is contrib + capped cost + leftover.
  const reserve = feeOnlyRelayed ? (o.pubAmountLamports != null ? (o.pubAmountLamports > contrib ? o.pubAmountLamports - contrib : 0n) : kmax) : 0n;
  const cost = feeOnlyRelayed && o.pubAmountLamports != null && rawCost > reserve ? reserve : rawCost;
  const netPart = cost >= o.recordRentLamports ? cost - o.recordRentLamports : 0n;
  const leftover = feeOnlyRelayed && reserve > cost ? reserve - cost : 0n;
  const total = cost + contrib + leftover;
  const leftoverSuffix = feeOnlyRelayed
    ? (leftover > 0n ? ` + ${sol(leftover)} unused cost reserve to the pool` : " (any unused cost reserve goes to the pool)")
    : "";
  return {
    floatContribution: { lamports: contrib.toString(), status: "live", note: contrib > 0n ? "Paid by the program to the pool's fee wallet, or its float while none is set or when the fee would leave that wallet under its rent minimum." : "Float top-ups (op 48) are free." },
    cost: { lamports: cost.toString(), paidBy: sponsored ? "deposit" : repaid ? "note" : "wallet", status: "live" },
    breakdown: {
      floatContributionLamports: contrib.toString(),
      nullifierRentLamports: o.recordRentLamports.toString(),
      networkFeeLamports: netPart.toString(),
      ...(feeOnlyRelayed ? { relayedTransferLeftoverLamports: leftover.toString() } : {}),
      totalLamports: total.toString(),
    },
    feeLine: `Record rent ${sol(o.recordRentLamports)} + network fees ${sol(netPart)}${contrib ? ` + ${sol(contrib)} to grow the pool` : ""}${leftoverSuffix}`,
  };
}
