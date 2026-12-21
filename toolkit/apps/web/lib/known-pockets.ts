// The hot pockets this device knows by name (r29 reviewer cards 8 / item 5): the pocket list itself lives in the operator's
// settings file, which the site cannot read, so a member who checked an entry in Settings ("Hot pocket limits") can
// keep its address, kind and name here, in this browser only. The approval cards then name a payment to it ("the
// relayer pocket …") and say of any other payment that it goes to no pocket on this list. A convenience for reading the
// card, never a check: the vault program knows no pockets, and an empty or cleared list only drops the words.
// Owner 2026-12-21: "a choice to make it a treasury hot pocket or a personal hot pocket ... I could have a company card
// and my personal card together in the same UI screen". `scope` is that choice; it only labels the card. A treasury
// pocket shows on every member's device once a vault top-up to it carries its kind tag (lib/chain-pockets); a personal
// one is the person's own and stays on this device. Saved before 12-21 (no scope): treasury.
export type KnownPocket = { address: string; kind: string; label: string; scope?: "treasury" | "personal" };
const KEY = "redacted-known-pockets";
const fine = (x: unknown): x is KnownPocket => !!x && typeof x === "object"
  && typeof (x as KnownPocket).address === "string" && /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test((x as KnownPocket).address)
  && typeof (x as KnownPocket).kind === "string" && /^[a-z]{1,16}$/.test((x as KnownPocket).kind)
  && typeof (x as KnownPocket).label === "string" && /^[\x20-\x7e]{1,64}$/.test((x as KnownPocket).label)
  && ((x as KnownPocket).scope === undefined || (x as KnownPocket).scope === "treasury" || (x as KnownPocket).scope === "personal");

/** This device's list (empty when there is none, it cannot be read, or the browser keeps no storage). */
export function knownPockets(): KnownPocket[] {
  try { const v: unknown = JSON.parse(localStorage.getItem(KEY) ?? "[]"); return Array.isArray(v) ? v.filter(fine) : []; } catch { return []; }
}
/** Keep (or rename) a pocket on this device's list; false when the browser does not keep it. */
export function rememberPocket(p: KnownPocket): boolean {
  if (!fine(p)) throw new Error("a pocket is its address, a kind and a name of printable characters (at most 64)");
  try { localStorage.setItem(KEY, JSON.stringify([...knownPockets().filter((x) => x.address !== p.address), { address: p.address, kind: p.kind, label: p.label, ...(p.scope ? { scope: p.scope } : {}) }])); return true; } catch { return false; }
}
export function forgetPocket(address: string): void {
  try { localStorage.setItem(KEY, JSON.stringify(knownPockets().filter((x) => x.address !== address))); } catch { /* nothing kept */ }
}
/** The words a card adds after a payment's destination: the pocket's kind and name when it is on this device's list,
 *  "not a known pocket" when the list holds others, nothing when this device keeps no list. */
export function pocketWords(address: string): string {
  const l = knownPockets();
  if (!l.length) return "";
  const p = l.find((x) => x.address === address);
  return p ? ` (the ${p.kind} pocket "${p.label}" on this device's list of pockets)` : " (not a known pocket: it is on no list of pockets on this device)";
}
