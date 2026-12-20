// Worst-case TRADE transaction size (CPMM-shaped, SyncNative + TRADE, price check on): legacy and v0 with one lookup
// table. Offline: builds and serializes only. NM=<node_modules path with @solana/web3.js> node scripts/tx-size.cjs
const w3 = require(process.env.NM + "@solana/web3.js");
const K = () => w3.Keypair.generate().publicKey;
const m = (pubkey, s, w) => ({ pubkey, isSigner: s, isWritable: w });
const P = K(), CPMM = K(), TOKEN = w3.TOKEN_PROGRAM_ID || K();
const state = K(), auth = K(), cpAuth = K(), CONFIG = K(), o1 = K(), o2 = K();
const mA = K(), mB = K(), pool = K(), vA = K(), vB = K(), obs = K();
const trader = w3.Keypair.generate();
function build(nReg, pad) {
  const reg = Array.from({ length: nReg }, K);
  const [pA, pB] = reg;
  const keys = [m(state, false, true), m(trader.publicKey, true, false), m(auth, false, false), m(CPMM, false, false),
    ...reg.map((r) => m(r, false, true)), m(o1, false, false), m(o2, false, false),
    m(auth, false, false), m(cpAuth, false, false), m(CONFIG, false, false), m(pool, false, true), m(pA, false, true), m(pB, false, true),
    m(vA, false, true), m(vB, false, true), m(TOKEN, false, false), m(TOKEN, false, false), m(mA, false, false), m(mB, false, false), m(obs, false, true),
    ...Array.from({ length: pad }, () => m(reg[nReg - 1], false, true))];
  const data = Buffer.alloc(3 + 16 + 8 + 16);
  const sync = new w3.TransactionInstruction({ programId: TOKEN, keys: [m(pA, false, true)], data: Buffer.from([17]) });
  const ixs = [sync, new w3.TransactionInstruction({ programId: P, keys, data })];
  const bh = "11111111111111111111111111111111";
  const legacy = new w3.VersionedTransaction(new w3.TransactionMessage({ payerKey: trader.publicKey, recentBlockhash: bh, instructions: ixs }).compileToLegacyMessage());
  const lutKeys = [...new Set(keys.map((k) => k.pubkey.toBase58()).concat([P.toBase58(), TOKEN.toBase58()]))].filter((k) => k !== trader.publicKey.toBase58()).map((k) => new w3.PublicKey(k));
  const lut = new w3.AddressLookupTableAccount({ key: K(), state: { deactivationSlot: BigInt("18446744073709551615"), lastExtendedSlot: 0, lastExtendedSlotStartIndex: 0, authority: undefined, addresses: lutKeys } });
  const v0 = new w3.VersionedTransaction(new w3.TransactionMessage({ payerKey: trader.publicKey, recentBlockhash: bh, instructions: ixs }).compileToV0Message([lut]));
  const n = (t) => t.serialize().length;
  return { nReg, pad, legacy: n(legacy), v0_lut: n(v0) };
}
for (const [r, p] of [[2, 0], [8, 0], [8, 64], [8, 119]]) console.log(JSON.stringify(build(r, p)));
let p = 0; while (build(8, p + 1).legacy <= 1232) p++; console.log("max pad legacy (8 reg):", p);
p = 0; while (build(8, p + 1).v0_lut <= 1232 && p < 2000) p++; console.log("max pad v0+LUT (8 reg):", p);
