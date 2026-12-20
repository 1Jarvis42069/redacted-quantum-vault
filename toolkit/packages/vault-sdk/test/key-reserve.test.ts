// owner 12-12 key reserve: the shared rule the site and vault-keyd apply (fewer than 10 keys left after a signature:
// only a renewal of the member's own keys or a move of everything to a new vault).
import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import * as sdk from "../src/index.ts";

const pk = (v: number) => new PublicKey(new Uint8Array(32).fill(v));
const vault = pk(1), dest = pk(2), mint = pk(3), RENT = 2_039_280n;
const sol = (l: bigint, to = dest) => SystemProgram.transfer({ fromPubkey: vault, toPubkey: to, lamports: l });
const ataMake = (owner = dest) => new TransactionInstruction({ programId: sdk.ASSOCIATED_TOKEN_PROGRAM, data: Buffer.from([1]), keys: [vault, sdk.ataAddress(owner, mint, sdk.TOKEN_PROGRAM), owner, mint, SystemProgram.programId, sdk.TOKEN_PROGRAM].map((pubkey, i) => ({ pubkey, isSigner: i === 0, isWritable: i < 2 })) });
const src = sdk.ataAddress(vault, mint, sdk.TOKEN_PROGRAM);
const move = (to = sdk.ataAddress(dest, mint, sdk.TOKEN_PROGRAM)) => new TransactionInstruction({ programId: sdk.TOKEN_PROGRAM, data: Buffer.from([12, 5, 0, 0, 0, 0, 0, 0, 0, 6]), keys: [src, mint, to, vault].map((pubkey, i) => ({ pubkey, isSigner: i === 3, isWritable: i !== 1 && i !== 3 })) });
const close = (acct = src) => new TransactionInstruction({ programId: sdk.TOKEN_PROGRAM, data: Buffer.from([9]), keys: [acct, vault, vault].map((pubkey, i) => ({ pubkey, isSigner: i === 2, isWritable: i < 2 })) });
const bal = new Map([[vault.toBase58(), 10_000_000n], [src.toBase58(), RENT]]), lam = (k: PublicKey) => bal.get(k.toBase58()) ?? null;

test("underReserve: a signature that would leave fewer than 10 keys", () => {
  assert.equal(sdk.KEY_RESERVE, 10);
  assert.deepEqual([11, 10, 9, 1, 0].map(sdk.underReserve), [false, true, true, true, false]);
  assert.match(sdk.reserveRefusal(7), /^only 7 one-time keys left .* Move to a new vault, or renew this member's keys/);
});

test("renewsSeat: removes this seat and seats it anew; nothing else", () => {
  const ch = (remove: number, seats: number[]) => sdk.encodeConfigChange({ members: { remove, add: seats.map((seat) => ({ seat, link: new Uint8Array(32).fill(9), role: "human" as const, shared: true })) } });
  assert.equal(sdk.renewsSeat(ch(1 << 2, [2]), 2), true);
  assert.equal(sdk.renewsSeat(ch(1 << 2, [2]), 1), false);
  assert.equal(sdk.renewsSeat(ch(1 << 2, []), 2), false);
  assert.equal(sdk.renewsSeat(ch(0, [2]), 2), false);
  assert.equal(sdk.renewsSeat(new Uint8Array([0xff]), 2), false);
});

test("fullMoveTo: the treasury-upgrade move shape (make, transfer, close, all SOL) passes; anything short of everything does not", () => {
  const all = 10_000_000n + RENT - RENT; // vault balance + the close's rent back - the new account's rent
  assert.ok(sdk.fullMoveTo(vault, [ataMake(), move(), close(), sol(all)], lam, RENT)?.equals(dest));
  assert.ok(sdk.fullMoveTo(vault, [sol(10_000_000n)], lam, RENT)?.equals(dest), "SOL only");
  assert.equal(sdk.fullMoveTo(vault, [sol(9_999_999n)], lam, RENT), null, "a lamport left");
  assert.equal(sdk.fullMoveTo(vault, [ataMake(), move(), close(), sol(all - 1n)], lam, RENT), null, "the close's rent kept");
  assert.equal(sdk.fullMoveTo(vault, [sol(5_000_000n), sol(5_000_000n, pk(4))], lam, RENT), null, "two destinations");
  assert.equal(sdk.fullMoveTo(vault, [sol(10_000_000n, vault)], lam, RENT), null, "to the vault itself");
  assert.equal(sdk.fullMoveTo(vault, [ataMake(), move(sdk.ataAddress(pk(4), mint, sdk.TOKEN_PROGRAM)), sol(all)], lam, RENT), null, "tokens elsewhere");
  assert.equal(sdk.fullMoveTo(vault, [move(), sol(10_000_000n)], lam, RENT), null, "a transfer before the destination is named");
  assert.equal(sdk.fullMoveTo(vault, [ataMake(pk(4)), sol(all)], lam, RENT), null, "an account made for someone else");
  assert.equal(sdk.fullMoveTo(vault, [new TransactionInstruction({ programId: pk(9), keys: [], data: Buffer.alloc(0) }), sol(10_000_000n)], lam, RENT), null, "any other step");
  assert.equal(sdk.fullMoveTo(vault, [sol(10_000_000n)], () => null, RENT), null, "balance unread");
  assert.equal(sdk.fullMoveTo(vault, [], lam, RENT), null, "nothing");
});

test("fullMoveTo: a vault read as empty (a missing account) is never moved 'everything'", () => {
  assert.equal(sdk.fullMoveTo(vault, [sol(1000n)], (k) => (k.equals(vault) ? 0n : null), RENT), null);
});
