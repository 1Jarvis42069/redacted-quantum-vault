# Redacted Quantum Vault (program)

A quantum-resistant M-of-N multisig vault for Solana. Each member signs with one-time WOTS keys
(Winternitz, w = 16) that are replaced every time a signature counts, so a key that has counted on chain
never counts again. A proposal is approved by M of N members and then carried out by the vault itself.

> **Not externally audited.** It has had internal adversarial review rounds only. The program is live on
> mainnet and can be upgraded by one classical key today (`SECURITY.md`, invariant 9). Keep balances
> small until the code has survived public review and time.

| | |
|---|---|
| Program id | `71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK` (the same on devnet and mainnet) |
| This build on mainnet since | slot 470279028 (2026-11-16 UTC), which added spend limits. Before it: slot 469633500 (2026-11-15 UTC); first deployed at slot 468318554 (2026-11-12 UTC). |
| Mainnet build | this source built with `--features mainnet --arch v3`: 162,176 bytes, sha256 `3a2327672d17613007c573055c5e76787464e2981edc8431de6fd41045002187` |
| Devnet build | the same source without the feature: sha256 `1f787be2c1738d0ae31b5d7a1cfa029608665dd59546537bad287617ca1ef365` |

The two builds differ in one byte of what members sign (the cluster), so an approval given on one
network is no signature on the other.

## Official places

- The only official website is **https://redacted-usd.xyz**. Never restore a backup, open an invite link or
  approve on any other domain: a copy of the site on another domain can be built from public pieces.
- The only official source is the `main` branch of **https://github.com/1Jarvis42069/redacted-quantum-vault**.
  GitHub also shows commits from forks under this repository's address: a link to a commit that is not on
  `main` is not ours.

## Read first

- `SECURITY.md`: the scope, the invariants the program must hold, what is known and accepted, the open
  issues, and how to report a finding. Start there.
- `launch-plan/V4-DESIGN.md` and `launch-plan/SWAP-V2.md`: the design. Where a document and the code
  disagree, the code wins.
- `AUDIT.md` and `DESIGN.md` describe earlier versions and are kept for history only.

## Check that mainnet runs this source

```sh
cargo build-sbf --arch v3 --features mainnet
solana program dump -u mainnet-beta 71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK onchain.so
head -c 162176 onchain.so | shasum -a 256          # the account may be padded with zeros after the program
tail -c +162177 onchain.so | tr -d '\000' | wc -c  # must print 0: nothing but zeros after the program
shasum -a 256 target/deploy/redacted_pq_vault.so   # must print the same hash
solana program show -u mainnet-beta 71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK   # who can upgrade it, and when it last changed
```

The hashes above were made with `cargo-build-sbf 4.1.0` (platform-tools v1.54, rustc 1.89.0). Another
toolchain can give other bytes for the same source.

## Build and test

```sh
cargo build-sbf                          # the test build (default architecture, devnet cluster byte)
(cd test-pool && cargo build-sbf)        # a stand-in program the swap tests load
cargo test                               # 77 tests, run in a local test machine (mollusk)
cargo build-sbf --features mainnet && cargo test --features mainnet   # the same with the mainnet byte
```

The tests load the test build from `target/deploy/`. Build with the default architecture for them: the
test machine cannot load an `--arch v3` file.

## Layout

| Path | What |
|---|---|
| `src/` | the program: `lib.rs` (instructions), `instructions/`, `payload.rs`, `intent.rs`, `state.rs`, `message.rs`, and `tests.rs` |
| `wots/` | the one-time signature scheme |
| `test-pool/` | a stand-in program for tests only; never deployed |
| `test-fixtures/` | the public SPL Token and Token-2022 programs as dumped from chain, for tests only |
| `launch-plan/` | design documents |

The web app that drives the vault lives in a separate repository, which is not public yet.

## Reporting a problem

Please report privately first: see "How to report" in `SECURITY.md`.

## Licence

MIT: see `LICENSE`. Parts of the one-time signature design build on Dean Little's MIT-licensed
`solana-winternitz-vault` (Blueshift); he is not an author of this program and has not reviewed it.
