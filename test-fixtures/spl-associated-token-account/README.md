# SPL Associated Token Account program binary (test fixture)

`spl_associated_token_account.so` is the public Associated Token Account program exactly as it sits on chain, used only
inside the local test machine (mollusk) by the ATA tests in `src/tests_v5.rs` (`execute5_confidential_mint_ata_create_only`).
It is not our code and is never deployed by us.

Provenance:
- Source program id: `ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`
- Mainnet binary, taken 2026-11-22 (slot not recorded)
- Loader: BPFLoader2 (`BPFLoader2111111111111111111111111111111111`), non-upgradeable; the tests load it with that loader
- sha256 `6804554e69fd3a58caa191dc4a58f4c67223d30ca28ab8987f39fc18d2f7374d` (105,032 bytes)

Before mainnet: dump again from mainnet (`solana program dump -u mainnet-beta ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`)
and re-run the suite if the hash has changed.
