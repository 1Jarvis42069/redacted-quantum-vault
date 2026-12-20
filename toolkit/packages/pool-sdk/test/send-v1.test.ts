// Review G1-10: the v1 wallet sender. Wallet Standard signTransaction for v1 where the wallet advertises it (DESIGN §10).
// The full route is proven on localnet in scripts/localnet-e2e.ts (leg 6); this file is the offline part.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, sign } from "node:crypto";
import { Keypair, PublicKey } from "@solana/web3.js";
import { PoolError } from "../src/errors.ts";
import { queryCappedIx } from "../src/instructions.ts";
import { sendV1Session, v1SignerFromWallet } from "../src/send-v1.ts";
import { assembleV1Transaction, checkSignedV1, decodeV1Transaction, unsignedV1 } from "../src/v1.ts";

const programId = new PublicKey(new Uint8Array(32).fill(0x9e));
const ed = (kp: Keypair) => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), kp.secretKey.subarray(0, 32)]), format: "der", type: "pkcs8" });

/** A Wallet Standard wallet stand-in that signs v1 bytes with a throwaway key. `tamper` changes one message byte. */
function v1Wallet(kp: Keypair, o: { versions?: (string | number)[]; tamper?: boolean } = {}) {
  const key = ed(kp);
  return { features: { "solana:signTransaction": {
    supportedTransactionVersions: o.versions ?? ["legacy", 0, 1],
    async signTransaction(...inputs: { transaction: Uint8Array }[]) {
      return inputs.map(({ transaction }) => {
        const m = new Uint8Array(decodeV1Transaction(transaction).messageBytes);
        if (o.tamper) m[m.length - 1]! ^= 1;
        return { signedTransaction: assembleV1Transaction(m, [new Uint8Array(sign(null, m, key))]) };
      });
    },
  } } };
}

const step = (payer: PublicKey) => unsignedV1({
  payer, blockhash: Keypair.generate().publicKey.toBase58(), cuLimit: 200_000, heapBytes: null,
  ixs: [queryCappedIx(programId, payer, new Uint8Array(32).fill(1), 7, new Uint8Array(64).fill(0x5a))],
});

test("a v1 wallet signs through solana:signTransaction; its answer is checked against the message and the payer", async () => {
  const kp = Keypair.generate();
  const s = v1SignerFromWallet(v1Wallet(kp), kp.publicKey)!;
  assert.ok(s, "advertises v1");
  const u = step(kp.publicKey);
  const [signed] = await s.signV1([u]);
  const sig = await checkSignedV1(u, signed!, kp.publicKey);
  assert.equal(sig.length > 80, true);
  // Another key's signature, or a changed message, is refused before anything is sent.
  await assert.rejects(checkSignedV1(u, signed!, Keypair.generate().publicKey), (e: unknown) => e instanceof PoolError && e.code === "WALLET_ALTERED_TX");
  const [bad] = await v1SignerFromWallet(v1Wallet(kp, { tamper: true }), kp.publicKey)!.signV1([u]);
  await assert.rejects(checkSignedV1(u, bad!, kp.publicKey), (e: unknown) => e instanceof PoolError && e.code === "WALLET_ALTERED_TX");
});

test("a wallet without v1 gets no v1 signer, and the v1 sender refuses a full-path plan", async () => {
  const kp = Keypair.generate();
  assert.equal(v1SignerFromWallet(v1Wallet(kp, { versions: ["legacy", 0] }), kp.publicKey), null);
  assert.equal(v1SignerFromWallet({ features: {} }, kp.publicKey), null);
  const session = { v: 1, kind: "withdraw", programId: programId.toBase58(), payer: kp.publicKey.toBase58(), recipient: kp.publicKey.toBase58(), digestHex: "00", nullifierHashHex: "11", warnings: [], protocolFeeLamports: 0, denom: "SOL",
    txs: [{ wave: 0, lane: 0, ixs: [{ op: 23, dataB64: "", keys: [] }], signature: null, sent: null, cuLimit: 200_000, heapBytes: null }] } as never;
  await assert.rejects(sendV1Session({ connection: {} as never, session, shown: {} as never, review: { level: "low" }, signer: { publicKey: kp.publicKey, signV1: async () => [] }, save: () => undefined }),
    (e: unknown) => e instanceof PoolError && e.code === "V1_FULL_PATH");
});
