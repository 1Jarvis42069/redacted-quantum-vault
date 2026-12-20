// Minimal Metaplex Token Metadata `CreateMetadataAccountV3` builder for classic SPL mints.
// Hand-rolled (borsh) so the app does not pull the Metaplex SDK tree in; Token-2022 mints use the
// native metadata extension instead (see token-create.ts).
import { PublicKey, SystemProgram, SYSVAR_RENT_PUBKEY, TransactionInstruction } from "@solana/web3.js";

export const TOKEN_METADATA_PROGRAM_ID = new PublicKey("metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s");

export function metadataPda(mint: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from("metadata"), TOKEN_METADATA_PROGRAM_ID.toBuffer(), mint.toBuffer()], TOKEN_METADATA_PROGRAM_ID)[0];
}

class BorshWriter {
  private parts: Buffer[] = [];
  u8(v: number) { this.parts.push(Buffer.from([v & 0xff])); return this; }
  u16(v: number) { const b = Buffer.alloc(2); b.writeUInt16LE(v); this.parts.push(b); return this; }
  u32(v: number) { const b = Buffer.alloc(4); b.writeUInt32LE(v); this.parts.push(b); return this; }
  str(s: string) { const b = Buffer.from(s, "utf8"); this.u32(b.length); this.parts.push(b); return this; }
  bool(v: boolean) { return this.u8(v ? 1 : 0); }
  none() { return this.u8(0); }
  bytes() { return Buffer.concat(this.parts); }
}

/** CreateMetadataAccountV3 (discriminator 33) with no creators/collection/uses. */
export function createMetadataV3Ix(args: {
  mint: PublicKey; mintAuthority: PublicKey; payer: PublicKey; updateAuthority: PublicKey;
  name: string; symbol: string; uri: string; isMutable: boolean;
}): TransactionInstruction {
  const w = new BorshWriter();
  w.u8(33);                       // CreateMetadataAccountV3
  w.str(args.name).str(args.symbol).str(args.uri);
  w.u16(0);                       // seller_fee_basis_points
  w.none();                       // creators: Option<Vec<Creator>> = None
  w.none();                       // collection: None
  w.none();                       // uses: None
  w.bool(args.isMutable);
  w.none();                       // collection_details: None
  return new TransactionInstruction({
    programId: TOKEN_METADATA_PROGRAM_ID,
    keys: [
      { pubkey: metadataPda(args.mint), isSigner: false, isWritable: true },
      { pubkey: args.mint, isSigner: false, isWritable: false },
      { pubkey: args.mintAuthority, isSigner: true, isWritable: false },
      { pubkey: args.payer, isSigner: true, isWritable: true },
      { pubkey: args.updateAuthority, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false },
    ],
    data: w.bytes(),
  });
}

/** UpdateMetadataAccountV2 (discriminator 15): new name/symbol/uri, everything else untouched or cleared.
 *  Creators are written as None, so this is only offered for metadata that has no creators (the reader
 *  below reports that) — Redacted-created SPL tokens never have any. */
export function updateMetadataV2Ix(args: { mint: PublicKey; updateAuthority: PublicKey; name: string; symbol: string; uri: string }): TransactionInstruction {
  const w = new BorshWriter();
  w.u8(15);                       // UpdateMetadataAccountV2
  w.u8(1);                        // data: Some(DataV2)
  w.str(args.name).str(args.symbol).str(args.uri);
  w.u16(0);                       // seller_fee_basis_points
  w.none();                       // creators: None
  w.none();                       // collection: None
  w.none();                       // uses: None
  w.none();                       // update_authority: None (unchanged)
  w.none();                       // primary_sale_happened: None
  w.none();                       // is_mutable: None
  return new TransactionInstruction({
    programId: TOKEN_METADATA_PROGRAM_ID,
    keys: [
      { pubkey: metadataPda(args.mint), isSigner: false, isWritable: true },
      { pubkey: args.updateAuthority, isSigner: true, isWritable: false },
    ],
    data: w.bytes(),
  });
}

export type MetaplexMetadata = { updateAuthority: PublicKey; mint: PublicKey; name: string; symbol: string; uri: string; hasCreators: boolean; isMutable: boolean };

/** Reads the fields this app needs from a Metaplex Metadata account (borsh, strings are null-padded). */
export function readMetaplexMetadata(data: Buffer): MetaplexMetadata {
  let o = 0;
  const u8 = () => data[o++]!;
  const key = () => { const k = new PublicKey(data.subarray(o, o + 32)); o += 32; return k; };
  const str = () => { const n = data.readUInt32LE(o); o += 4; const s = data.subarray(o, o + n).toString("utf8").replace(/\0+$/, ""); o += n; return s; };
  u8();                                   // key (MetadataV1 = 4)
  const updateAuthority = key(); const mint = key();
  const name = str(), symbol = str(), uri = str();
  o += 2;                                 // seller_fee_basis_points
  const hasCreators = u8() === 1;
  if (hasCreators) { const n = data.readUInt32LE(o); o += 4 + n * 34; }
  u8();                                   // primary_sale_happened
  const isMutable = u8() === 1;
  return { updateAuthority, mint, name, symbol, uri, hasCreators, isMutable };
}
