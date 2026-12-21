// Owner 2026-12-20: "downloads need to be like clear signing exact what is happening". Every note-file save says in plain
// words what the file holds and what changed since the file it replaces; a reopen says what it opened. Pure: no chain
// reads, no logging (the summary holds amounts only, never seeds or ids). The site, CLI and MCP print the same text.
import { PublicKey } from "@solana/web3.js";
import type { NotePlaintext } from "./store.ts";
import { unhex } from "./bytes.ts";
import { solWords } from "./admin.ts";

// A planned exit marks BOTH its input and its change "change-planned"; the change names the input as its parent.
type N = { id: string; value: string; state?: string; parent?: string; exitRecipientHex?: string };
// "held": a note with no state (the /pool flow writes notes that way); its file does not say whether it is ready, so the
// summary does not either.
type St = "held" | "deposit-planned" | "unspent" | "paying" | "change-planned" | "spent";
const stateIn = (plain: NotePlaintext) => {
  const inputs = new Set((plain.notes as N[]).filter((n) => n.state === "change-planned" && n.parent).map((n) => n.parent!));
  return (n: N): St => n.state === "change-planned" && inputs.has(n.id) ? "paying" : ((n.state as St) ?? "held");
};
const short = (h?: string) => { try { const a = new PublicKey(unhex(h!)).toBase58(); return `${a.slice(0, 4)}…${a.slice(-4)}`; } catch { return null; } };

const notesWord = (n: number) => `${n} note${n === 1 ? "" : "s"}`;

/** What the file holds: "1 note: 0.5 SOL ready to spend" (+ planned and spent parts when there are any). */
export function noteFileHolds(plain: NotePlaintext): string {
  const stateOf = stateIn(plain), z = () => ({ n: 0, v: 0n });
  const sum: Record<St, { n: number; v: bigint }> = { held: z(), "deposit-planned": z(), unspent: z(), paying: z(), "change-planned": z(), spent: z() };
  for (const n of plain.notes as N[]) { const s = sum[stateOf(n)]; s.n++; s.v += BigInt(n.value); }
  const to = (plain.notes as N[]).find((n) => n.state === "change-planned" && n.exitRecipientHex);
  const live = plain.notes.length - sum.spent.n;
  if (!live) return sum.spent.n ? `no money: ${notesWord(sum.spent.n)} already spent` : "no notes yet";
  const parts: string[] = [];
  if (sum.held.n) parts.push(solWords(sum.held.v));
  if (sum.unspent.n) parts.push(`${solWords(sum.unspent.v)} ready to spend`);
  if (sum["deposit-planned"].n) parts.push(`${solWords(sum["deposit-planned"].v)} in a deposit not yet confirmed`);
  if (sum.paying.n) parts.push(`${solWords(sum.paying.v)} locked for a payment in progress${to && short(to.exitRecipientHex) ? ` to ${short(to.exitRecipientHex)}` : ""}`);
  if (sum["change-planned"].n) parts.push(`${solWords(sum["change-planned"].v)} change waiting for its payment to land`);
  if (sum.spent.n) parts.push(`${notesWord(sum.spent.n)} already spent (kept as a record)`);
  return `${notesWord(live)}: ${parts.join(", ")}`;
}

/** The clear-sign line for a save: what the new file holds, then what changed against the file it replaces. */
export function noteFileSummary(next: NotePlaintext, prev?: NotePlaintext | null): string {
  const head = `This file holds ${noteFileHolds(next)}.`;
  if (!prev) return head;
  const before = new Map((prev.notes as N[]).map((n) => [n.id, n]));
  const nowOf = stateIn(next), thenOf = stateIn(prev), changes: string[] = [];
  for (const n of next.notes as N[]) {
    const o = before.get(n.id), s = nowOf(n), v = solWords(BigInt(n.value));
    if (!o) changes.push(s === "deposit-planned" ? `adds a planned deposit of ${v}` : s === "change-planned" ? `adds ${v} change (planned)` : `adds a note of ${v}`);
    else if (thenOf(o) !== s) changes.push(
      s === "spent" ? `marks the ${v} note spent` : s === "unspent" ? `makes the ${v} note ready to spend` : s === "paying" ? `locks the ${v} note for a payment` : `marks the ${v} note ${s.replace("-", " ")}`);
    before.delete(n.id);
  }
  for (const o of before.values()) changes.push(`drops a ${solWords(BigInt(o.value))} plan that did not happen`);
  return `${head} ${changes.length ? `Compared with the file it replaces, it ${changes.join("; ")}.` : "Nothing changed from the file it replaces."} Keep this file: an older one does not have these changes.`;
}

/** The line after a reopen check: "Opened: 1 note, 0.5 SOL ready to spend. Matches what was saved." */
export function noteFileOpened(plain: NotePlaintext): string {
  return `Opened: ${noteFileHolds(plain)}. It matches the file just saved.`;
}
