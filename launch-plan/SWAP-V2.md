# Swap v2: one proposal = one swap (decided 2026-11-12)

Decisions: a private output deposits the EXACT amount received; mainnet upgrade after local + devnet tests,
before the audit.

## Today (intent version 1, `src/intent.rs`, `src/instructions/swap.rs`)
Members approve terms (sell up to `amount_in` of `in_mint` for at least `min_out` of `out_mint`, only via allowlisted
routers). ExecuteIntent (ix 18) takes `amount_in` from the vault's token account into an escrow owned by the
per-intent swap authority PDA, runs the executor's fresh route signed only by that authority, checks the minimum on
the escrow, returns everything to the vault's token accounts, closes the escrows. SPL Token only; public balance only.
So "private SOL -> USDC, kept private" needs 4 proposals (unshield, wrap, swap, shield). Goal: 1.

## Intent version 2 (kind 2, same ix 18; version 1 stays valid and unchanged)
Payload:
```
0   version = 2
1   flags u8: IN_NATIVE=1  OUT_NATIVE=2  IN_PRIVATE=4  OUT_PRIVATE=8   (other bits: refuse)
2   in_mint · 34 out_mint · 66 in_token_program · 98 out_token_program   (32 B each)
130 amount_in u64 · 138 min_out u64 · 146 n_routers u8 (1..=4) · 147 routers[n]
then  pre_len u16 · pre[pre_len]        present iff IN_PRIVATE: an exec block in ExecView format (version 2, with fills
                                        and annex), the instructions that make `amount_in` public (a Rings unshield to
                                        the vault), run as the vault BEFORE the swap, with executor fill bytes (proof)
then  dep_len u16 · dep[dep_len]        present iff OUT_PRIVATE: the Rings deposit template (below)
end of payload exactly (TrailingBytes otherwise)
```
Deposit template: `n_acc u8 · n_acc × (key 32, flags u8: 1=signer 2=writable) · data_len u16 · data`.
Program id is NOT in the template: it is always the Rings shielded pool `ring1GaLCuJnkUMVkX2JeZLTTX17wKsV4fZmPVzXANW`.

### Finalize (propose.rs) validation for v2, all of v1's plus:
- flags: no unknown bits. IN_NATIVE ⇒ in_mint == native mint `So11111111111111111111111111111111111111112` and
  in_token_program == SPL Token; same for OUT_NATIVE / out side.
- IN_PRIVATE ⇔ pre_len > 0; pre parses as an ExecView v2 and passes the SAME checks an exec payload gets at finalize
  (allowlist unless open mode, denied programs, signer flags only on the vault, MAX_KEYS, fills rules ...). Reuse the
  exec validation code; do not write a second, weaker copy.
- OUT_PRIVATE ⇔ dep_len > 0; template: data_len == 78, data[0]=0x0f (deposit), data[1]=1 (assetsLen),
  data[3]=1 (depositsLen), data[4]=0 (assetIndex), data[77]=0 (no memo); data[5..37] (view tag) == the vault address
  (Rings view tag == the recipient's Solana address: the deposit can only go to this vault's own private balance);
  every account flagged signer == the vault; Rings pool on the allowlist unless open mode; the asset kind data[2]
  matches the out side: 0 (SOL) iff OUT_NATIVE, 1 (SPL) otherwise. Amount bytes 69..77 are overwritten at execute.
- whole payload <= MAX_PAYLOAD, keys of pre + template + 14 fixed accounts within limits.

### ExecuteIntent v2, order (keep I9: all checks, lock release, CPIs, post-checks, close)
Data: nonce u64 · exec_min_out u64 · fill_len u16 · fill bytes (for pre; 0 if none) · route as today.
Accounts: 14 fixed as today · then pre keys (exactly the ExecView keys, in order) · then template keys (in order)
· then route accounts. For IN_NATIVE account 6 (vault_in) IS the vault PDA (a system account, no token account);
for OUT_NATIVE account 7 (vault_out) IS the vault PDA. Otherwise they are the vault's token accounts as today.
1. Checks as v1 + v2 structure; fills written into the buffer like ExecuteExec.
2. IN_PRIVATE: run the pre instructions as the vault (same code path as ExecuteExec: refactor into a shared fn), with
   the §6.2 snapshots / post-checks on their writable keys.
3. Fund the escrow: IN_NATIVE: System transfer `amount_in` lamports vault -> escrow_in (a wSOL token account owned
   by the swap authority) signed by the vault, then SyncNative(escrow_in). Else transfer_checked as today.
4. Route, signed by the swap authority only (unchanged).
5. got = escrow_out delta >= max(min_out, exec_min_out) (unchanged).
6. Return: OUT_NATIVE: CloseAccount(escrow_out) -> vault (all lamports: output + rent), then the vault pays the
   escrow's rent back to the rent recipient (who fronted it). Else transfer_checked escrow_out -> vault_out as today.
   Unspent input: IN_NATIVE: CloseAccount(escrow_in) -> vault, rent refunded the same way. Else as today.
7. OUT_PRIVATE: write `out_all` (the whole output the vault just received, u64 LE) into the template's data[69..77]
   and invoke the Rings pool with the template accounts, the vault signing. SOL: lamports from the vault; SPL: from
   vault_out. Exact amount, as decided.
8. Post-checks as today, plus: vault still a data-less system account; for OUT_PRIVATE the vault's public balance of
   the out asset ends where it started (everything went private); for IN_PRIVATE nothing of the in asset is left
   public beyond what was there before + unspent input.
9. Close proposal + buffer to the recipient; log as today with a version marker.

## Tests (mollusk, as the v1 swap tests)
Stand-ins: the existing SPL-Token stand-in router; a small stand-in program deployed at the Rings pool address in
tests only (accepts the 0x0f deposit layout, pulls SOL/SPL from the signer, records the amount) and a stand-in
"unshield" pre instruction (pays `amount` into the vault from a pool account, amount taken from fill bytes). Cases:
every flag combination succeeds and moves exactly what it should; private-out deposits exactly `out_all`; min_out
still reverts everything (including the pre unshield); template with a foreign view tag / extra signer / wrong layout
refused at finalize; pre with a non-allowlisted program refused; IN_NATIVE with a non-native mint refused; rent
refunds go to the proposer; v1 intents still pass all existing tests. Build mainnet feature too
(`cargo build-sbf --features mainnet`).

## Limits to measure before mainnet
Accounts per transaction (14 + pre keys + template keys + Jupiter route; Jupiter `maxAccounts` can cap the route),
transaction size (v1 4,096 B), compute (Rings unshield + route + deposit, < 1.4M).
