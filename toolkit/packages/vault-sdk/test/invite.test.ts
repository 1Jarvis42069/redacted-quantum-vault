// "Add an agent" (SITE-V5-PLAN.md S9): the invite / reply text (src/invite.ts) and the CLI's accept-invite, which makes
// the agent's keys on its own machine and answers with public values only. A fake Keychain, a real key store restore
// into a temp directory with a test chain key; no network, no real Keychain.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair, PublicKey } from "@solana/web3.js";
import * as sdk from "../src/index.ts";
import { runCli, type AgentSettings, type CliDeps } from "../src/cli.ts";
import { restore } from "../../vault-keyd/src/restore.ts";
import { chainLinks, openChain } from "../../vault-keyd/src/store.ts";

const config = sdk.configPda(new Uint8Array(32).fill(8)).toBase58(), USDC = new PublicKey("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
const scope: sdk.ScopeRecord = { kinds: sdk.SCOPE_PAYMENT, extrasMask: 0, periodSecs: 86_400, assets: [
  { asset: USDC, maxPerProposal: 1_000_000_000n, budgetPerPeriod: 1_000_000_000n }, { asset: sdk.NATIVE_MINT, maxPerProposal: 50_000_000n, budgetPerPeriod: 150_000_000n }] };
const invite = (o: Partial<sdk.AgentInvite> = {}): sdk.AgentInvite => ({ v: 1, id: "0123456789abcdef", cluster: "devnet", config, seat: 3,
  powers: { propose: true, execute: true, approve: true, veto: false }, scope, ...o });
const raw = (prefix: string, o: object) => prefix + Buffer.from(JSON.stringify(o)).toString("base64url");

test("invite and reply round-trip; strict decoding refuses anything else", () => {
  const i = invite(), text = sdk.encodeInvite(i), back = sdk.decodeInvite(text);
  assert.ok(text.startsWith(sdk.INVITE_PREFIX));
  assert.deepEqual({ ...back, scope: null }, { ...i, scope: null });
  assert.deepEqual(back.scope!.assets.map((a) => [new PublicKey(a.asset).toBase58(), a.maxPerProposal, a.budgetPerPeriod]),
    scope.assets.map((a) => [new PublicKey(a.asset).toBase58(), a.maxPerProposal, a.budgetPerPeriod]));
  const propOnly = invite({ seat: null, scope: null, powers: { propose: true, execute: false, approve: false, veto: false } });
  assert.deepEqual(sdk.decodeInvite(sdk.encodeInvite(propOnly)), propOnly);
  // inconsistent powers
  assert.throws(() => sdk.encodeInvite(invite({ powers: { propose: false, execute: false, approve: false, veto: false }, seat: null, scope: null })), /no power/);
  assert.throws(() => sdk.encodeInvite(invite({ powers: { propose: true, execute: true, approve: false, veto: true }, seat: null, scope: null })), /veto needs a seat/);
  assert.throws(() => sdk.encodeInvite(invite({ scope: null })), /exactly with approve and a scope/);
  // the program's scope rules
  assert.throws(() => sdk.encodeInvite(invite({ scope: { ...scope, periodSecs: 60 } })), /at least 3,600/);
  assert.throws(() => sdk.encodeInvite(invite({ scope: { ...scope, assets: [{ asset: USDC, maxPerProposal: 2n, budgetPerPeriod: 1n }] } })), /max per proposal ≤ budget/);
  // a field it does not know (say, a secret someone tried to add) is refused, not ignored
  const o = JSON.parse(Buffer.from(text.slice(sdk.INVITE_PREFIX.length), "base64url").toString());
  assert.throws(() => sdk.decodeInvite(raw(sdk.INVITE_PREFIX, { ...o, secret: "x" })), /not a valid agent invite/);
  assert.throws(() => sdk.decodeInvite(raw(sdk.INVITE_PREFIX, { ...o, cluster: "testnet" })), /not a valid agent invite/);
  assert.throws(() => sdk.decodeInvite(raw(sdk.INVITE_PREFIX, { ...o, seat: 8 })), /not a valid agent invite/);
  assert.throws(() => sdk.decodeInvite("pqv-agent-reply:" + text.slice(sdk.INVITE_PREFIX.length)), /starts with pqv-agent-invite:/);
  const r: sdk.AgentReply = { v: 1, id: i.id, config, key: Keypair.generate().publicKey.toBase58(), seat: 3, link0: "ab".repeat(32) };
  assert.deepEqual(sdk.decodeReply(sdk.encodeReply(r)), r);
  assert.match(sdk.replyPrint(r), /^[0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4}$/);
  const ro = JSON.parse(Buffer.from(sdk.encodeReply(r).slice(sdk.REPLY_PREFIX.length), "base64url").toString());
  assert.throws(() => sdk.decodeReply(raw(sdk.REPLY_PREFIX, { ...ro, seed: "00" })), /not a valid agent reply/);
  assert.throws(() => sdk.decodeReply(sdk.encodeReply({ ...r, link0: null })), /exactly with its first link/);
  assert.throws(() => sdk.encodeReply({ ...r, link0: "00".repeat(32) }), /not all zero/);
  assert.equal(sdk.replyFits(i, r), null);
  assert.match(sdk.replyFits(i, { ...r, id: "fedcba9876543210" })!, /answers another invite/);
  assert.match(sdk.replyFits(i, { ...r, seat: 2 })!, /for seat 3, the invite asked for seat 4/);
});

function fakeKeychain() { const items = new Map<string, string>(); return { items, get: (a: string) => items.get(a) ?? null, add: (a: string, s: string) => { items.set(a, s); } }; }
function deps(settings: AgentSettings, chainKey: Uint8Array, kc = fakeKeychain()) {
  const lines: string[] = [];
  const d: CliDeps = { conn: {} as CliDeps["conn"], settings, out: (l) => lines.push(l), now: () => 1, keychain: kc,
    key: async () => { throw new Error("accept-invite must not ask for a sending key"); },
    seatChain: async (o) => (await restore({ ...o, keys: 6, shared: false, keySource: async () => chainKey })).link0 };
  return { d, kc, text: () => lines.join("\n") };
}
const settings: AgentSettings = { role: "propose" as AgentSettings["role"], config: "", proposer: "", cluster: "devnet", keychainAccount: "AGENT" };

test("accept-invite: keys made here, the reply carries only the address and the first link, the key store gets the scope as budget", async () => {
  const dir = join(mkdtempSync(join(tmpdir(), "invite-")), "seat"), chainKey = randomBytes(32), t = deps(settings, chainKey);
  assert.equal(await runCli(["accept-invite", "--invite", sdk.encodeInvite(invite()), "--dir", dir], t.d), 0, t.text());
  const secret = t.kc.items.get("AGENT")!, kp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(secret)));
  const line = t.text().split("\n").find((l) => l.startsWith(sdk.REPLY_PREFIX))!, r = sdk.decodeReply(line);
  assert.equal(r.key, kp.publicKey.toBase58());
  const { seed, n } = openChain(dir, chainKey, config, 3);
  assert.equal(r.link0, Buffer.from(chainLinks(seed, n)[0]!).toString("hex"), "the reply's link is the new chain's first link");
  assert.equal(sdk.replyFits(invite(), r), null);
  assert.match(t.text(), new RegExp(`fingerprint ${sdk.replyPrint(r)}`));
  assert.match(t.text(), /"role": "propose-execute"/); assert.match(t.text(), /"keyd": \{ "socket": ".*agent\.sock", "seat": 3 \}/);
  // Nothing secret in anything printed: not the Ed25519 secret (as JSON, hex, base64), not the chain seed, not the chain key.
  const out = t.text(), sk = Buffer.from(kp.secretKey);
  for (const s of [secret.slice(1, 40), sk.toString("hex").slice(0, 24), sk.subarray(0, 32).toString("base64").slice(0, 16), Buffer.from(seed).toString("hex").slice(0, 16), chainKey.toString("hex").slice(0, 16)])
    assert.ok(!out.includes(s), `printed output holds a secret (${s.slice(0, 6)}…)`);
  assert.deepEqual(JSON.parse(readFileSync(join(dir, "agent-budget.json"), "utf8")), {
    [USDC.toBase58()]: { perProposal: "1000000000", perDay: "1000000000", periodSecs: "86400" }, [sdk.NATIVE_MINT.toBase58()]: { perProposal: "50000000", perDay: "150000000", periodSecs: "86400" } });
  // A second redeem into the same directory never overwrites the chain; the Keychain key is reused, never replaced.
  const again = deps(settings, chainKey, t.kc);
  assert.equal(await runCli(["accept-invite", "--invite", sdk.encodeInvite(invite()), "--dir", dir], again.d), 1);
  assert.match(again.text(), /already holds a chain|not empty/);
  assert.equal(t.kc.items.get("AGENT"), secret);
});

test("accept-invite refuses another cluster or vault, a seat without a directory, a broken invite; propose-only needs no key store", async () => {
  const k = randomBytes(32);
  const net = deps({ ...settings, cluster: "mainnet" }, k);
  assert.equal(await runCli(["accept-invite", "--invite", sdk.encodeInvite(invite())], net.d), 1); assert.match(net.text(), /the invite is for devnet, these settings for mainnet/);
  const other = deps({ ...settings, config: sdk.configPda(new Uint8Array(32).fill(9)).toBase58() }, k);
  assert.equal(await runCli(["accept-invite", "--invite", sdk.encodeInvite(invite())], other.d), 1); assert.match(other.text(), /use a settings file of its own/);
  const nodir = deps(settings, k);
  assert.equal(await runCli(["accept-invite", "--invite", sdk.encodeInvite(invite())], nodir.d), 1); assert.match(nodir.text(), /--dir <value> is needed/);
  assert.equal(nodir.kc.items.size, 0, "nothing made before the checks pass");
  const bad = deps(settings, k);
  assert.equal(await runCli(["accept-invite", "--invite", "pqv-agent-invite:xyz"], bad.d), 1); assert.match(bad.text(), /not a valid agent invite/);
  const p = deps(settings, k), pi = invite({ seat: null, scope: null, powers: { propose: true, execute: false, approve: false, veto: false } });
  assert.equal(await runCli(["accept-invite", "--invite", sdk.encodeInvite(pi)], p.d), 0, p.text());
  const r = sdk.decodeReply(p.text().split("\n").find((l) => l.startsWith(sdk.REPLY_PREFIX))!);
  assert.equal(r.seat, null); assert.equal(r.link0, null); assert.match(p.text(), /"role": "propose"/); assert.ok(!p.text().includes("keyd"));
});
