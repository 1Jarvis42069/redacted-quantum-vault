# SPL Token-2022 program binary (test fixture)

`spl_token_2022.so` is the public Token-2022 program exactly as it sits on chain, used only inside the local test
machine (mollusk) by the Token-2022 tests in `src/tests.rs`. It is not our code and is never deployed by us.

- Address: `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`
- sha256 `15a2e615a42e20f31714bbaaee43002ae6f1cda2e8d7118243117ab3c1342e2d` (1,382,016 bytes); byte for byte the
  mainnet program when checked on 2026-11-15 (`solana program dump -u mainnet-beta TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`).
