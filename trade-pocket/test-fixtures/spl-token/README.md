# SPL Token program binary (test fixture)

`spl_token.so` is the public SPL Token program exactly as it sits on chain, used only inside the local test machine
(mollusk) by the swap tests in `src/tests.rs`. It is not our code and is never deployed by us.

- Address: `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`
- Dumped 2026-11-11 with `solana program dump -u https://api.devnet.solana.com TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA spl_token.so`
- sha256 `8190d3f7ceb6cb7a7a8d8924bff89f9f611e15ce1f806f2b6237f3311a98f697` (108,600 bytes); the mainnet dump of the same day has the same sha256.

Before mainnet: dump again from mainnet and re-run the suite if the hash has changed.
