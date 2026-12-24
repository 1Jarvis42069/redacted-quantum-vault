# Redacted Quantum Vault

A quantum-resistant M-of-N multisig vault for Solana. Each member signs with one-time WOTS keys
(Winternitz, w = 16) that are replaced every time a signature counts, so a key that has counted on chain
never counts again. A proposal is approved by M of N members and then carried out by the vault itself.

This repository holds everything a person or an agent needs to use the vault without our website:

| Folder | What it is |
|---|---|
| `/` (this folder) | The on-chain vault program (Rust, pinocchio). |
| `toolkit/` | The SDK and command line (`pq-vault`), the local MCP server for agents, the desktop key store, and the SDK and relayer for the privacy pool. |
| `trade-pocket/` | The trading pocket program: a hot key that may trade only on listed venues, inside limits the vault sets. |

The privacy pool program, its prover and its Lean proofs are in
**https://github.com/1Jarvis42069/redacted-quantum-pool**.

> **Not externally audited.** It has had many internal adversarial review rounds, not an outside audit.
> The program is live on mainnet. Only its own multisig vault can upgrade it (3 of 5 member approvals, no single key),
> and upgrades have no time lock today: an approved upgrade takes effect at once (`SECURITY.md`, invariant 9).
> Keep balances small until the code has survived public review and time.

| | |
|---|---|
| Program id | `71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK` |
| This build on mainnet since | slot 483544698 (2026-12-19 UTC) |
| Mainnet build | `./build-mainnet.sh` from this source: 361,496 bytes, sha256 `7d1a8ab612cf5b2579795e1127728af8cb120d68a35d40c847f57d63a1091dd9` |

## Official places

- The only official website is **https://redacted-usd.xyz**. Never restore a backup, open an invite link or
  approve on any other domain: a copy of the site on another domain can be built from public pieces.
- The only official source is the `main` branch of **https://github.com/1Jarvis42069/redacted-quantum-vault**.
  GitHub also shows commits from forks under this repository's address: a link to a commit that is not on
  `main` is not ours.

## Nothing hosted

There is no hosted API and no account with us. The CLI and the MCP server run on your own machine and talk to
the Solana RPC you choose. Your keys never leave your machine. See `toolkit/README.md`.

## Read first

- `SECURITY.md`: the scope, the invariants the program must hold, what is known and accepted, the open
  issues, and how to report a finding. Start there. Its instruction table and governance items still describe the
  program before the 2026-12-19 upgrade (the file says so at the top); where it and the code disagree, the code wins.
- `launch-plan/V4-DESIGN.md` and `launch-plan/SWAP-V2.md`: the design. Where a document and the code disagree, the
  code wins.
- `toolkit/docs/AGENT-GUIDE.md`: how an agent drives the vault.
- `AUDIT.md` and `DESIGN.md` describe earlier versions and are kept for history only.

## Check that mainnet runs this source

```sh
./build-mainnet.sh      # needs a clean git checkout; builds twice and writes target/release-mainnet/RELEASE.json
solana program dump -u mainnet-beta 71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK onchain.so
head -c 361496 onchain.so | shasum -a 256          # the account is padded with zeros after the program
tail -c +361497 onchain.so | tr -d '\000' | wc -c  # must print 0: nothing but zeros after the program
shasum -a 256 target/release-mainnet/redacted_pq_vault.so   # must print the same hash
solana program show -u mainnet-beta 71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK   # who can upgrade it, and when it last changed
```

Who can upgrade it, with no wallet or key file: read the upgrade authority, then check it is off the ed25519 curve.
An off-curve address has no private key, so no single person can sign for it: only the program that derives it can,
and here that is this vault program, acting on a proposal its members approved.

```sh
R=https://api.mainnet-beta.solana.com
PD=$(curl -s $R -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["71ZhJnYa2V9BjyRaokmz98Nw6io5kpHQ4pUz9Lsy8bRK",{"encoding":"jsonParsed"}]}' | jq -r .result.value.data.parsed.info.programData)
AUTH=$(curl -s $R -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["'$PD'",{"encoding":"jsonParsed"}]}' | jq -r .result.value.data.parsed.info.authority); echo $AUTH
node -e 'const {PublicKey}=require("@solana/web3.js"); console.log("has a private key:", PublicKey.isOnCurve(new PublicKey(process.argv[1]).toBytes()))' $AUTH   # must print false
```

`build-mainnet.sh` uses `cargo-build-sbf` with platform-tools v1.56 and `--arch v3`, offline and without installing
tools: install platform-tools v1.56 first and run `cargo fetch` once. It refuses a tree that is not a clean git
checkout or that sets build-affecting environment variables. Another toolchain can give other bytes for the same
source. We have reproduced the hash on our build machine from this tree; reproduction on
other machines has not been tested yet. `./build-mainnet-selftest.sh` runs each refusal on a throwaway copy.

## Build and test

```sh
cargo build-sbf --arch v3 --tools-version v1.56 --features localtest -- --locked
cargo test --locked -- --nocapture                       # Mollusk / Agave executes the sBPFv3 build
cargo test --manifest-path wots/Cargo.toml --locked -- --nocapture
```

## License

See `LICENSE`.
