import { Connection, Keypair, PublicKey, Transaction } from "@solana/web3.js";
import {
  NOTETREE_BYTES, PoolError, RENT_WALLET_ALERT_LAMPORTS, errorFromProgram, mayOpenNextTree, notetreePda, openNextTreeIx, poolPda, readNoteTree, readPool,
  type NoteTreeView,
} from "@redacted-usd/pool-sdk";

/**
 * V7 7.8 tree opener. The append that takes a note tree's last slot fails (Custom 194) until the next tree is open, so
 * the relayer opens it early: op 65 from 60% fill (5 * next >= 3 * capacity, no standby yet), in its own transaction,
 * signed and paid (the new tree's rent, about 0.027 SOL on devnet and mainnet; no fee) by the RENT WALLET, a Keychain key apart from the
 * relayer's hot fee-payer keys. Runs on a timer (service.ts) and before each admission (admission.ts precheck).
 * - Custom 200 / 201 after a race (someone else opened it first): re-read; a standby now there is success.
 * - Never spends the rent wallet below its own rent-exempt minimum plus RENT_WALLET_MARGIN_LAMPORTS: when the balance
 *   cannot cover the tree's rent on top of that, nothing is sent (a counted failure, and the low-balance alert).
 * - Failure-only alerts (the service's onAlert): the rent wallet below its floor, or op 65 failing 3 times in a row.
 */
export const TREE_OPENER_MS = 5 * 60_000;
export const TREE_OPENER_FAILS_ALERT = 3;
/** reviewer r29 F4: the longest a caller (admission, a stream's 194 retry) waits on an open; the open itself goes on. */
export const TREE_OPEN_WAIT_MS = 60_000;
/** Kept in the rent wallet above its own rent-exempt minimum after paying a tree's rent: the transaction fee and a margin. */
export const RENT_WALLET_MARGIN_LAMPORTS = 5_000_000n;

export type EnsureResult =
  /** The next tree is open (or the active tree is sealed: the pool already moved on). */
  | "open"
  /** This call opened it. */
  | "opened"
  /** Below 60%: op 65 is not allowed yet, nothing to do. */
  | "not-needed";

export interface TreeOpener {
  /** Open the next tree if the active tree allows it. Throws only when it cannot (no rent wallet, op 65 failed). */
  ensure(): Promise<EnsureResult>;
  /** The timer's run: ensure(), errors become a counted failure and, at the 3rd in a row, an alert. Never throws. */
  crank(): Promise<void>;
  readonly consecutiveFailures: number;
}

export interface TreeOpenerOptions {
  connection: Connection;
  programId: PublicKey;
  /** The rent wallet. Null: the opener cannot send (localnet without RELAYER_LOCALNET_RENT_SECRET); ensure() then throws
   *  when a tree must be opened, and crank() alerts like any failure. */
  rentKeypair: Keypair | null;
  onAlert(a: { code: string; message: string }): void;
  /** Send and confirm one op 65 transaction (tests replace it). */
  send?(tx: Transaction, signer: Keypair): Promise<string>;
  /** Status poll interval for the default send (default 500 ms). */
  confirmPollMs?: number;
  /** How long one ensure() caller waits (default TREE_OPEN_WAIT_MS). */
  waitMs?: number;
}

/** Pool.active and that tree's header, at confirmed commitment. */
export async function readActiveTree(connection: Connection, programId: PublicKey): Promise<{ active: number; tree: NoteTreeView }> {
  const poolInfo = await connection.getAccountInfo(poolPda(programId), "confirmed");
  if (!poolInfo || !poolInfo.owner.equals(programId)) throw new PoolError("POOL_NOT_FOUND", "The pool account is missing or has the wrong owner.");
  const { activeTree } = readPool(new Uint8Array(poolInfo.data));
  const treeInfo = await connection.getAccountInfo(notetreePda(programId, activeTree), "confirmed");
  if (!treeInfo || !treeInfo.owner.equals(programId)) throw new PoolError("POOL_NOT_FOUND", `Note tree ${activeTree} is missing or has the wrong owner.`);
  return { active: activeTree, tree: readNoteTree(new Uint8Array(treeInfo.data)) };
}

const programCodeOf = (e: unknown): number | null => {
  if (e instanceof PoolError) return e.programCode;
  const m = /"Custom":\s*(\d+)|custom program error: 0x([0-9a-f]+)/i.exec(e instanceof Error ? e.message : String(e));
  return m ? (m[1] ? Number(m[1]) : parseInt(m[2]!, 16)) : null;
};

export function createTreeOpener(o: TreeOpenerOptions): TreeOpener {
  let fails = 0;
  let lowAlerted = false;
  const send = o.send ?? (async (tx: Transaction, signer: Keypair) => {
    const bh = await o.connection.getLatestBlockhash("confirmed");
    tx.recentBlockhash = bh.blockhash;
    tx.feePayer = signer.publicKey;
    tx.sign(signer);
    const sig = await o.connection.sendRawTransaction(tx.serialize(), { skipPreflight: false, preflightCommitment: "confirmed" });
    // reviewer r29 relayer2 L2: poll the status over HTTP; confirmTransaction opens a websocket whose retries print.
    for (;;) {
      const st = (await o.connection.getSignatureStatuses([sig])).value[0];
      if (st?.err) throw errorFromProgram(st.err);
      if (st?.confirmationStatus === "confirmed" || st?.confirmationStatus === "finalized") return sig;
      if (await o.connection.getBlockHeight("confirmed") > bh.lastValidBlockHeight) throw new PoolError("TREE_OPEN_EXPIRED", "The op 65 transaction expired unconfirmed; the next crank tries again.");
      await new Promise((res) => setTimeout(res, o.confirmPollMs ?? 500));
    }
  });

  /** What op 65 needs in the rent wallet: the new tree's rent, plus the wallet's own rent-exempt minimum and a margin
   *  that it never spends. */
  const needed = async () => {
    const treeRent = BigInt(await o.connection.getMinimumBalanceForRentExemption(NOTETREE_BYTES, "confirmed"));
    const ownFloor = BigInt(await o.connection.getMinimumBalanceForRentExemption(0, "confirmed"));
    return treeRent + ownFloor + RENT_WALLET_MARGIN_LAMPORTS;
  };
  const checkBalance = async () => {
    if (!o.rentKeypair) return;
    const balance = BigInt(await o.connection.getBalance(o.rentKeypair.publicKey, "confirmed"));
    // The floor is the larger of the operator's 0.0267 SOL and what one op 65 needs: below that the next open fails.
    const need = await needed();
    // reviewer r29 relayer2 I2: alert at twice one open's need, so the refill lands before the open after next fails.
    const floor = RENT_WALLET_ALERT_LAMPORTS > 2n * need ? RENT_WALLET_ALERT_LAMPORTS : 2n * need;
    if (balance < floor) {
      if (!lowAlerted) o.onAlert({ code: "RENT_WALLET_LOW", message: `The tree opener's rent wallet ${o.rentKeypair.publicKey.toBase58()} holds ${balance} lamports, below ${floor}; it cannot pay the next note tree's rent. Refill it (pocket-refill, kind rent).` });
      lowAlerted = true;
    } else lowAlerted = false;
  };

  const ensure = async (): Promise<EnsureResult> => {
    const { active, tree } = await readActiveTree(o.connection, o.programId);
    if (tree.sealed || tree.standbyReady) return "open";
    if (!mayOpenNextTree(tree)) return "not-needed";
    if (!o.rentKeypair) throw new PoolError("RENT_WALLET_MISSING", `Note tree ${active} is ${tree.nextIndex} of ${tree.capacity} and the relayer has no rent wallet to open tree ${active + 1}.`);
    const balance = BigInt(await o.connection.getBalance(o.rentKeypair.publicKey, "confirmed")), need = await needed();
    if (balance < need) throw new PoolError("RENT_WALLET_LOW", `The rent wallet holds ${balance} lamports; opening tree ${active + 1} needs ${need} (the tree's rent, plus the wallet's own rent-exempt minimum and a margin it never spends). Nothing was sent.`);
    try {
      await send(new Transaction().add(openNextTreeIx(o.programId, o.rentKeypair.publicKey, active)), o.rentKeypair);
      return "opened";
    } catch (e) {
      const code = programCodeOf(e);
      if (code === 200 || code === 201) {
        // Lost a race to another opener (or the account was pre-created): the next tree may already be there.
        const again = await readActiveTree(o.connection, o.programId);
        if (again.active !== active || again.tree.standbyReady || again.tree.sealed) return "open";
      }
      throw e;
    }
  };

  // reviewer r29 F4: concurrent callers share one in-flight open (one op 65, one failure count), and each waits at most
  // waitMs: admission runs inside the verifier queue and must not hang on a slow confirmation.
  let inflight: Promise<EnsureResult> | null = null;
  const once = async (): Promise<EnsureResult> => {
    try {
      const r = await ensure();
      fails = 0;
      return r;
    } catch (e) {
      fails++;
      if (fails === TREE_OPENER_FAILS_ALERT) o.onAlert({ code: "TREE_OPEN_FAILED", message: `Opening the next note tree (op 65) failed ${fails} times in a row: ${e instanceof Error ? e.message : String(e)}` });
      throw e;
    } finally {
      await checkBalance().catch(() => undefined);
    }
  };
  return {
    get consecutiveFailures() { return fails; },
    async ensure() {
      const p = inflight ??= once().finally(() => { inflight = null; });
      let timer: ReturnType<typeof setTimeout> | undefined;
      const late = new Promise<never>((_, no) => { timer = setTimeout(() => no(new PoolError("TREE_OPEN_TIMEOUT", "Opening the next note tree is taking too long; it goes on in the background. Nothing else was sent.")), o.waitMs ?? TREE_OPEN_WAIT_MS); });
      try { return await Promise.race([p, late]); } finally { clearTimeout(timer); }
    },
    async crank() {
      try { await this.ensure(); } catch { /* counted and alerted in ensure() */ }
    },
  };
}
