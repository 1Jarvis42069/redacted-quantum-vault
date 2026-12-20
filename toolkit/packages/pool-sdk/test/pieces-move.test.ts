import { test } from "node:test";
import assert from "node:assert/strict";
import { PIECE_LAMPORTS, depositCostCeilingLamports, maxPieces, pieceNoteLamports, pieceReserveLamports } from "../src/pieces.ts";

const RENT33 = 414_575n; // mainnet rent(33), 2,575/B

test("each piece carries kmax + note fee on top of 0.5 SOL", () => {
  assert.equal(pieceReserveLamports(RENT33), 994_575n); // 414,575 + 5,000*96 + 100,000
  assert.equal(pieceNoteLamports(1, RENT33), 500_994_575n);
  assert.equal(pieceNoteLamports(2, RENT33), 1_001_989_150n);
  assert.throws(() => pieceNoteLamports(0, RENT33));
  assert.throws(() => pieceNoteLamports(1.5, RENT33));
});

test("max pieces: by wallet (with pending rent and rent(0) kept back, as review PAYER_SHORT), by cap room, never negative", () => {
  const r = { recordRentLamports: RENT33, pendingRentLamports: 679_800n, emptyRentLamports: 329_600n }; // rent(136), rent(0) at 2,575/B (mainnet)
  const ceil = depositCostCeilingLamports(r);
  assert.equal(ceil, 100_000n + RENT33 + 679_800n + 329_600n + 20_000n);
  const two = pieceNoteLamports(2, RENT33);
  assert.equal(maxPieces({ ...r, walletLamports: two + ceil }), 2);
  assert.equal(maxPieces({ ...r, walletLamports: two + ceil - 1n }), 1);
  assert.equal(maxPieces({ ...r, walletLamports: 10n * PIECE_LAMPORTS, capRoomLamports: two }), 2);
  assert.equal(maxPieces({ ...r, walletLamports: 1000n }), 0);
  assert.equal(maxPieces({ ...r, walletLamports: 10n * PIECE_LAMPORTS, capRoomLamports: -5n }), 0);
});

import { splitExit } from "../src/anon.ts";
test("a 0.5 SOL exit from one piece leaves no change; from two pieces leaves exactly one piece", () => {
  const rent = { recordRentLamports: RENT33, emptyAccountRentLamports: 329_600n /* rent(0) at 2,575/B */, contributionLamports: 100_000n };
  assert.equal(splitExit(pieceNoteLamports(1, RENT33), PIECE_LAMPORTS, rent).change, 0n);
  assert.equal(splitExit(pieceNoteLamports(2, RENT33), PIECE_LAMPORTS, rent).change, pieceNoteLamports(1, RENT33));
});

import { runCli } from "../src/cli.ts";
test("CLI pieces --pieces gives the note amount with exit costs on top, and needs live rent", async () => {
  const out: string[] = [];
  const deps: any = { stdout: (s: string) => out.push(s), stderr: () => {}, env: {} };
  assert.equal(await runCli(["pieces", "--pieces", "2", "--record-rent", "414575", "--contrib", "100000"], deps), 0);
  const j = JSON.parse(out.join(""));
  assert.equal(j.noteLamports, "1001989150"); assert.equal(j.reservePerPiece, "994575");
  const quiet = { stdout: () => {}, stderr: () => {}, env: {} } as any;
  for (const bad of [["--pieces", "2", "--contrib", "100000"], ["--pieces", "2", "--record-rent", "414575"], ["--pieces", "1e2", "--record-rent", "414575", "--contrib", "100000"], ["--pieces", "2", "--record-rent", "414575", "--contrib", "-5"]])
    assert.notEqual(await runCli(["pieces", ...bad], quiet), 0, bad.join(" "));
});
