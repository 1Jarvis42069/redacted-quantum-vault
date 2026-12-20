// Reads of config layout 5 and proposal version 5, and the pluggable signer: the message handed to a signer is
// rebuilt from chain state exactly as the program rebuilds it (approve5.rs, veto5.rs, lane5.rs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import { sha256 } from "@noble/hashes/sha256";
import * as sdk from "../src/index.ts";
import * as w16 from "../../../apps/web/lib/pq-wots16.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const config = pk(0x11), vault = pk(0x22);

/** Seat s's current one-time key (a test key), and its link with `next`. */
const masterOf = (s: number) => new Uint8Array(32).fill(0x60 + s);
const linkOf = (s: number, next: Uint8Array) => sha256(sdk.cat(w16.pubkeyLeaf(masterOf(s)), next));
const keySigner = (seat: number, next: Uint8Array, seen?: Uint8Array[]): sdk.VoteSigner =>
  ({ seat, next: async () => next, sign: async (m) => { seen?.push(m); return w16.sign(masterOf(seat), m); } });

/** `next`: seats get real links (their test key, then `next`); without it, placeholder links. */
function cfgBytes(next?: Uint8Array): Uint8Array {
  const c = new Uint8Array(sdk.CONFIG5_SPACE), dv = new DataView(c.buffer);
  c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 2; c[sdk.C5.MEMBER_MASK] = 0b1111; c[sdk.C5.MEMBER_COUNT] = 4; c[sdk.C5.AGENT_MASK] = 0b1000;
  c[sdk.C5.HUMAN_FLOOR] = 1; dv.setUint32(sdk.C5.TIME_LOCK, 600, true);
  c.set(vault.toBytes(), sdk.C5.VAULT);
  for (let s = 0; s < 4; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(next ? linkOf(s, next) : new Uint8Array(32).fill(0x50 + s), sdk.C5.LEAVES + 32 * s); dv.setUint32(sdk.C5.SLOT_EPOCH + 4 * s, 10 + s, true); }
  c[sdk.C5.PROPOSER_COUNT] = 5; for (let j = 0; j < 5; j++) c.set(pk(0x70 + j).toBytes(), j < 4 ? sdk.C5.PROPOSERS + 32 * j : sdk.C5.PROPOSERS_HI);
  c[sdk.C5.PROPOSER_LIMIT + 4] = 2; dv.setUint32(sdk.C5.PROPOSER_OPEN + 16, 1, true); c[sdk.C5.MEMBER_DEVICE_MASK] = 0b00001;
  dv.setUint32(sdk.C5.SETTINGS_EPOCH, 3, true);
  dv.setBigUint64(sdk.C5.LAST_NONCE, 8n, true); dv.setBigUint64(sdk.C5.NEXT_EXEC, 7n, true); dv.setBigUint64(sdk.C5.LAST_LANE, 2n, true);
  const r = sdk.C5.AGENT_SCOPE + 240 * 3;
  c[r] = 1; c[r + 1] = 1; dv.setUint32(r + 4, 86_400, true); c.set(sdk.NATIVE_MINT.toBytes(), r + 16); dv.setBigUint64(r + 48, 5n, true); dv.setBigUint64(r + 56, 9n, true); dv.setBigUint64(r + 64, 4n, true);
  c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
  return c;
}
function propBytes(idx: bigint): Uint8Array {
  const p = new Uint8Array(512), dv = new DataView(p.buffer);
  p[0] = 2; p[2] = sdk.KIND_EXEC; p[3] = 1; p[4] = 1; p[5] = 0b0001; dv.setUint32(8, 600, true);
  dv.setBigUint64(24, idx, true); dv.setBigInt64(40, 5_000n, true); dv.setBigInt64(48, 0n, true);
  p.set(config.toBytes(), 64); p.set(pk(0x74).toBytes(), 96); p.set(sdk.bufferPda(config, idx).toBytes(), 128);
  p[160] = 5; p[161] = 1; p[162] = 4; p[165] = 1; dv.setUint32(168, 3, true); p[172] = 1;
  p.set(new Uint8Array(32).fill(0x99), 192);
  p.set(sdk.NATIVE_MINT.toBytes(), 224); dv.setBigUint64(256, 5n, true);
  return p;
}

test("decodeConfig5 reads layout 5", () => {
  const v = sdk.decodeConfig5(cfgBytes());
  assert.equal(v.version, 5);
  assert.equal(v.vault.toBase58(), vault.toBase58());
  assert.equal(v.policy.threshold, 2);
  assert.equal(v.policy.agentMask, 0b1000);
  assert.deepEqual(v.seats.map((s) => [s.seat, s.role, s.seatEpoch]), [[0, "human", 10], [1, "human", 11], [2, "human", 12], [3, "agent", 13]]);
  assert.equal(v.policy.proposers.length, 5);
  assert.equal(v.policy.proposers[4]!.key.toString(), pk(0x74).toBytes().toString());
  assert.equal(v.proposerOpen[4], 1);
  assert.equal(v.policy.proposers[0]!.memberDevice, true);
  assert.equal(v.settingsEpoch, 3);
  assert.deepEqual([v.lastNonce, v.head, v.lastLane], [8n, 7n, 2n]);
  assert.equal(v.policy.scopes[3]!.assets[0]!.budgetPerPeriod, 9n);
  assert.equal(v.windows[3]!.used[0], 4n);
  assert.deepEqual([...v.digest], [...sdk.policyDigestOfConfig(cfgBytes())]);
  assert.throws(() => sdk.decodeConfig5(new Uint8Array(1088)), /layout 5/);
});

test("decodeProposal5 reads version 5", () => {
  const p = sdk.decodeProposal5(propBytes(7n));
  assert.deepEqual([p.idx, p.kind, p.status, p.version, p.admission, p.admissionSlot, p.klass, p.epoch], [7n, 0, 1, 5, "queue", 4, 1, 3]);
  assert.equal(p.lane, false);
  assert.deepEqual(p.declaration.map((d) => [d.asset.toBase58(), d.amount]), [[sdk.NATIVE_MINT.toBase58(), 5n]]);
  assert.throws(() => { const b = propBytes(7n); b[160] = 0; sdk.decodeProposal5(b); }, /version 5/);
});

test("approveWith: the signer gets the program's v6 APPROVE message, rebuilt from state", async () => {
  const cfg = sdk.decodeConfig5(cfgBytes(new Uint8Array(32).fill(0xcd))), prop = sdk.decodeProposal5(propBytes(7n));
  const seen: Uint8Array[] = [];
  const signer = keySigner(1, new Uint8Array(32).fill(0xcd), seen);
  const ix = await sdk.approveWith(signer, { config, cfg, proposal: prop, cluster: 1 });
  const want = sdk.voteMessage({ action: sdk.ACTION_APPROVE, program: sdk.PROGRAM_ID, config, vault, cluster: 1, epoch: 3, digest: cfg.digest, idx: 7n, kind: 0,
    payloadHash: new Uint8Array(32).fill(0x99), validUntil: 5_000n, seat: 1, seatEpoch: 11, next: new Uint8Array(32).fill(0xcd) });
  assert.deepEqual([...seen[0]!], [...want]);
  assert.equal(ix.data[0], 24); assert.equal(ix.data[1], 1);
  assert.equal(ix.data.length, 1 + 33 + 2144);
});

test("approveWith refuses what the program would refuse, before anything is signed", async () => {
  const cfg = sdk.decodeConfig5(cfgBytes(new Uint8Array(32).fill(1)));
  let signed = 0;
  const mk = (seat: number): sdk.VoteSigner => ({ seat, next: async () => new Uint8Array(32).fill(1), sign: async (m) => { signed++; return w16.sign(masterOf(seat), m); } });
  const stale = sdk.decodeProposal5((() => { const b = propBytes(7n); new DataView(b.buffer).setUint32(168, 2, true); return b; })());
  await assert.rejects(sdk.approveWith(mk(0), { config, cfg, proposal: stale, cluster: 0 }), /settings epoch/);
  await assert.rejects(sdk.approveWith(mk(0), { config, cfg, proposal: sdk.decodeProposal5(propBytes(7n)), cluster: 0 }), /already approved/);
  await assert.rejects(sdk.approveWith(mk(5), { config, cfg, proposal: sdk.decodeProposal5(propBytes(7n)), cluster: 0 }), /not occupied/);
  // Agent seat 3: declared 5 lamports within its max 5 → fine; above it → AgentOutOfScope, refused here.
  const big = sdk.decodeProposal5((() => { const b = propBytes(7n); new DataView(b.buffer).setBigUint64(256, 6n, true); return b; })());
  await assert.rejects(sdk.approveWith(mk(3), { config, cfg, proposal: big, cluster: 0 }), /out of its scope/);
  assert.equal(signed, 0);
  await sdk.approveWith(mk(3), { config, cfg, proposal: sdk.decodeProposal5(propBytes(7n)), cluster: 0 });
  assert.equal(signed, 1);
});

test("openConfigWith signs OPEN_CONFIG over sha256(draft), idx 0, kind CONFIG", async () => {
  const cfg = sdk.decodeConfig5(cfgBytes(new Uint8Array(32).fill(2))), change = Uint8Array.of(3, 2, 2, 1, 0, 0, 0, 0, 0);
  let msg: Uint8Array | null = null;
  const signer: sdk.VoteSigner = { seat: 0, next: async () => new Uint8Array(32).fill(2), sign: async (m) => { msg = m; return w16.sign(masterOf(0), m); } };
  const ix = await sdk.openConfigWith(signer, { payer: pk(0x74), config, cfg, draftId: 1, change, validUntil: 9_999n, cluster: 0 });
  const want = sdk.voteMessage({ action: sdk.ACTION_OPEN_CONFIG, program: sdk.PROGRAM_ID, config, vault, cluster: 0, epoch: 3, digest: cfg.digest, idx: 0n, kind: sdk.KIND_CONFIG,
    payloadHash: sha256(change), validUntil: 9_999n, seat: 0, seatEpoch: 10, next: new Uint8Array(32).fill(2) });
  assert.deepEqual([...msg!], [...want]);
  assert.equal(ix.keys[2]!.pubkey.toBase58(), sdk.proposalPda(config, sdk.LANE_BIT | 3n).toBase58());
  const agent: sdk.VoteSigner = { ...signer, seat: 3 };
  await assert.rejects(sdk.openConfigWith(agent, { payer: pk(0x74), config, cfg, draftId: 1, change, validUntil: 9_999n, cluster: 0 }), /human seat/);
});

test("a signer's signature goes into an instruction only if it verifies against the seat's key on chain", async () => {
  const next = new Uint8Array(32).fill(0xcd), cfg = sdk.decodeConfig5(cfgBytes(next)), proposal = sdk.decodeProposal5(propBytes(7n));
  const ctx = { config, cfg, proposal, cluster: 1 };
  // The SDK's verifier is the site signer's inverse, byte for byte (the on-chain crate's vector key and message).
  const vm = new Uint8Array(32).fill(1), vmsg = new TextEncoder().encode("redacted-pq-vault wots16 vector");
  assert.equal(Buffer.from(sdk.recoverLeaf16(w16.sign(vm, vmsg), vmsg)).toString("hex"), "78ab616581a484e11e98204fa625890bdb9d6b99d4b5377dd775c9c80a256316");
  const wrong = (f: (m: Uint8Array) => Uint8Array): sdk.VoteSigner => ({ seat: 1, next: async () => next, sign: async (m) => f(m) });
  await assert.rejects(sdk.approveWith(wrong(() => new Uint8Array(sdk.WOTS_SIG_LEN)), ctx), /does not verify/);
  await assert.rejects(sdk.approveWith(wrong((m) => w16.sign(masterOf(2), m)), ctx), /does not verify/, "another seat's key");
  await assert.rejects(sdk.approveWith(wrong((m) => w16.sign(masterOf(1), Uint8Array.from(m, (b, i) => (i === 0 ? b ^ 1 : b)))), ctx), /does not verify/, "a changed message");
  await assert.rejects(sdk.approveWith(wrong((m) => { const s = w16.sign(masterOf(1), m); s[5]! ^= 1; return s; }), ctx), /does not verify/, "a flipped bit");
  await assert.rejects(sdk.approveWith(wrong(() => new Uint8Array(10)), ctx), /10 bytes/);
  // The same message again gives the same bytes: a retry resends what was signed before.
  const a = await sdk.approveWith(keySigner(1, next), ctx), b = await sdk.approveWith(keySigner(1, next), ctx);
  assert.deepEqual([...a.data], [...b.data]);
});

test("burnMessage: action 4 with epoch, digest, idx, kind, hash and valid_until zero", () => {
  const m = sdk.burnMessage({ config, vault, cluster: 0, seat: 2, seatEpoch: 5, next: new Uint8Array(32).fill(3) });
  assert.equal(m[25], 4);
  assert.ok(m.subarray(123, 208).every((b) => b === 0));
  assert.equal(m[208], 2);
});

// ---- audit round 2, C2-02: the reviewed approval ----
test("c2_02_reviewed_approval: reads the committed payload, hands its review to confirm and the signer; anything else asks the signer nothing", async () => {
  const { SystemProgram } = await import("@solana/web3.js");
  const next = new Uint8Array(32).fill(0xcd), cfg = sdk.decodeConfig5(cfgBytes(next)), dst = pk(0x41);
  const pay = (lamports: number) => sdk.encodeExecPayload5(vault, [SystemProgram.transfer({ fromPubkey: vault, toPubkey: dst, lamports })], { declare: new Map([[sdk.NATIVE_MINT.toBase58(), 5n]]) }).payload;
  const committed = pay(5);
  const prop = (hash: Uint8Array) => { const b = propBytes(7n); b.set(hash, 192); return sdk.decodeProposal5(b); };
  const buf = (payload: Uint8Array) => { const d = new Uint8Array(40 + payload.length); new DataView(d.buffer).setUint32(4, payload.length, true); d.set(payload, 40); return { data: d, owner: sdk.PROGRAM_ID }; };
  const conn = (payload: Uint8Array | null, more: [PublicKey, { data: Uint8Array; owner: PublicKey }][] = []): sdk.AccountReader => ({
    getAccountInfo: async (k) => (k.equals(sdk.bufferPda(config, 7n)) ? (payload ? buf(payload) : null) : more.find(([x]) => x.equals(k))?.[1] ?? null) });
  /** A key signer that counts every call it gets. */
  const counted = () => { const c = { next: 0, sign: 0, review: null as sdk.ProposalReview | null };
    return { c, s: { seat: 1, next: async () => { c.next++; return next; }, sign: async (m: Uint8Array, x?: { review?: sdk.ProposalReview }) => { c.sign++; c.review = x?.review ?? null; return w16.sign(masterOf(1), m); } } satisfies sdk.VoteSigner }; };

  const ok = counted();
  let seen: sdk.ProposalReview | null = null;
  const ix = await sdk.approveReviewed(ok.s, { config, cfg, proposal: prop(sha256(committed)), cluster: 1, conn: conn(committed), confirm: (r) => { seen = r; return true; } });
  assert.equal(ix.data[0], sdk.IX5.APPROVE5);
  assert.deepEqual(seen!.transfers, [{ recipient: dst.toBase58(), amount: "5", asset: "SOL" }]);
  assert.deepEqual(seen!.declaration.map((d) => [d.asset.toBase58(), d.amount]), [[sdk.NATIVE_MINT.toBase58(), 5n]]);
  assert.equal(seen!.unread, 0);
  assert.equal(ok.c.review, seen, "the signer gets the review beside the message");
  // V7 r4b (reviewer H-F3): a handover step's receiving vault is read from chain: shown in the review; missing, nothing signed
  {
    const rid = new Uint8Array(32).fill(0x7d), rc = sdk.configPda(rid), rcv = sdk.vaultPda(rc), c = new Uint8Array(sdk.CONFIG5_SPACE), cv = new DataView(c.buffer);
    c[0] = 1; c[1] = 5; c[sdk.C5.THRESHOLD] = 1; c[sdk.C5.MEMBER_MASK] = 0b11; c[sdk.C5.MEMBER_COUNT] = 2; c[sdk.C5.HUMAN_FLOOR] = 1;
    c.set(rid, sdk.C5.MULTISIG_ID); c.set(rcv.toBytes(), sdk.C5.VAULT);
    for (let s = 0; s < 2; s++) { c[sdk.C5.SCHEME + s] = 2; c.set(new Uint8Array(32).fill(0x50 + s), sdk.C5.LEAVES + 32 * s); }
    cv.setBigUint64(sdk.C5.NEXT_EXEC, 1n, true); c.set(sdk.policyDigestOfConfig(c), sdk.C5.POLICY_DIGEST);
    const hand = sdk.encodeExecPayload5(vault, [sdk.setGovernanceIx({ vault, newConfig: rc })]).payload;
    const hp = () => { const b = propBytes(7n); b.set(sha256(hand), 192); b[sdk.P5.N_DECL] = 0; return sdk.decodeProposal5(b); };
    const h = counted(); let rev: sdk.ProposalReview | null = null;
    await sdk.approveReviewed(h.s, { config, cfg, proposal: hp(), cluster: 1, conn: conn(hand, [[rc, { data: c, owner: sdk.PROGRAM_ID }]]), confirm: (r) => { rev = r; return true; } });
    assert.ok(rev!.steps.some((x) => x.includes("The receiving vault, read from chain just now: 1 of its 2 people must approve; time lock none")), rev!.steps.join("\n"));
    const m = counted();
    await assert.rejects(sdk.approveReviewed(m.s, { config, cfg, proposal: hp(), cluster: 1, conn: conn(hand), confirm: () => true }), /do not exist on chain.*Nothing was signed/);
    assert.equal(m.c.sign + m.c.next, 0);
    // Round 5 (reviewer L-4): approveReviewed reads with the caller's describe (the pool program): a pool handover (op 67)
    // is then read in words with its receiving vault, not "cannot read". Kills approveReviewed ignoring c.describe.
    const POOLP = pk(0x2b), { governanceHandoverIx } = await import("../../pool-sdk/src/pause.ts");
    const p67 = sdk.encodeExecPayload5(vault, [governanceHandoverIx(POOLP, vault, rc)]).payload;
    const hp67 = () => { const b = propBytes(7n); b.set(sha256(p67), 192); b[sdk.P5.N_DECL] = 0; return sdk.decodeProposal5(b); };
    let r67: sdk.ProposalReview | null = null;
    await sdk.approveReviewed(counted().s, { config, cfg, proposal: hp67(), cluster: 1, conn: conn(p67, [[rc, { data: c, owner: sdk.PROGRAM_ID }]]), describe: { poolProgram: POOLP }, confirm: (r) => { r67 = r; return true; } });
    assert.equal(r67!.unread, 0, r67!.steps.join("\n"));
    assert.ok(r67!.steps.some((x) => x.includes("Hand the pool's governance to vault") && x.includes("The receiving vault, read from chain just now")), r67!.steps.join("\n"));
  }

  for (const [why, proposal, reader, confirm, want] of [
    ["bytes that are not the committed ones", prop(sha256(committed)), conn(pay(6)), () => true, /hash mismatch/],
    ["no payload to read", prop(sha256(committed)), conn(null), () => true, /is not a buffer of program/],
    ["confirm says no", prop(sha256(committed)), conn(committed), () => false, /not confirmed/],
    ["confirm answers something other than true", prop(sha256(committed)), conn(committed), () => "yes" as unknown as boolean, /not confirmed/],
    ["a cap other than the account's copy", (() => { const b = propBytes(7n); b.set(sha256(committed), 192); new DataView(b.buffer).setBigUint64(256, 4n, true); return sdk.decodeProposal5(b); })(), conn(committed), () => true, /outflow cap differs/],
  ] as const) {
    const t = counted();
    await assert.rejects(sdk.approveReviewed(t.s, { config, cfg, proposal, cluster: 1, conn: reader, confirm }), want, why);
    assert.deepEqual([t.c.next, t.c.sign], [0, 0], `${why}: the signer was asked nothing`);
  }

  // an upgrade whose buffer no longer holds the committed code is refused before confirm is asked
  const prog = pk(0x23), lbuf = pk(0x24), code = (b: number) => { const d = new Uint8Array(sdk.LOADER_BUFFER_META + 3); d[0] = 1; d[4] = 1; d.set(vault.toBytes(), 5); d.set([b, 1, 0], sdk.LOADER_BUFFER_META); return { data: d, owner: sdk.LOADER_UPGRADEABLE }; };
  const up = sdk.vaultUpgradePayload5({ programData: sdk.programDataPda(prog), program: prog, buffer: lbuf, spill: pk(0x25), vault, bufferHash: sdk.bufferHashes(code(1).data).full }).payload;
  const upProp = (() => { const b = propBytes(7n); b.set(sha256(up), 192); new DataView(b.buffer).setBigUint64(256, sdk.UPGRADE_DECLARED_SOL, true); return sdk.decodeProposal5(b); })();
  let asked = 0;
  const t = counted();
  await assert.rejects(sdk.approveReviewed(t.s, { config, cfg, proposal: upProp, cluster: 1, conn: conn(up, [[lbuf, code(2)]]), confirm: () => { asked++; return true; } }), /now hashes to .*Nothing was signed/);
  assert.deepEqual([asked, t.c.next, t.c.sign], [0, 0, 0]);
  const u = counted();
  await sdk.approveReviewed(u.s, { config, cfg, proposal: upProp, cluster: 1, conn: conn(up, [[lbuf, code(1)]]), confirm: (r) => r.upgrades.length === 1 && r.unread === 0 });
  assert.equal(u.c.sign, 1);
});
