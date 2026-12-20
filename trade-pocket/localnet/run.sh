#!/bin/bash
# LOCALNET ONLY. Starts a throwaway solana-test-validator that clones, read-only, from a public mainnet RPC:
#   - Raydium CPMM (program + its index-0 AmmConfig + its create-pool-fee WSOL account),
#   - two Pyth PriceUpdateV2 accounts (SOL/USD, USDC/USD) to exercise the price check on real Pyth bytes,
#   - Orca Whirlpool (program + its mainnet WhirlpoolsConfig + the splash-pool fee tier), a second real venue,
# turns OFF every feature that is inactive on mainnet today (the test validator turns all on by default, which would
# raise the CPI nesting limit), deploys trade-pocket under a fresh throwaway id, then runs localnet/cpmm-trade.cjs
# and localnet/whirlpool-trade.cjs.
# Every keypair is generated fresh in a temp dir and deleted. Nothing is sent to mainnet.
set -euo pipefail
cd "$(dirname "$0")/.."
URL=${CLONE_URL:-https://api.mainnet-beta.solana.com}
CPMM=CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C
CPMM_CONFIG0=D4FPEruKEHrG5TenZ2mpDGEfu1iUvTiqBxvpU8HLBvC2   # PDA ["amm_config", 0u16 BE]
CPMM_FEE=DNXgeM9EiiaAbaWvwjHj9fQQLAX5ZsfHyvmYUNRAdNC8      # create_pool_fee_reveiver::ID (raydium-cp-swap lib.rs)
PYTH_SOL=7UVimffxr9ow1uXYxsr4LHAcV58mLzhmwaeKvJ1pjLiE      # Pyth push feed account, SOL/USD
PYTH_USDC=Dpw1EAVrSB1ibxiDQyTAW6Zip3J4Btk2x4SgApQCeFbX     # Pyth push feed account, USDC/USD
WHIRL=whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc          # Orca Whirlpool program
WHIRL_CONFIG=2LecshUwdy9xi7meFgHtFJQNSKk4KdTrcpvaB56dP2NQ  # its mainnet WhirlpoolsConfig (SDK default deployment)
WHIRL_SPLASH_TIER=zVmMsL5qGh7txhTHFgGZcFQpSsxSx6DBLJ3u113PBer # PDA ["fee_tier", config, 32896u16 LE] (splash pools)
PORT=38899
WORK=$(mktemp -d)
VPID=
cleanup() { [ -n "$VPID" ] && kill "$VPID" 2>/dev/null; wait 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

DEACT=$(solana feature status -u "$URL" --output json | python3 -c '
import json,sys
fs=json.load(sys.stdin)["features"]
print(" ".join("--deactivate-feature "+f["id"] for f in fs if f["status"]!="active"))')
echo "features off (inactive on mainnet now): $(echo $DEACT | wc -w | awk '{print $1/2}')"
echo "$DEACT" | grep -q 6TkHkRmP7JZy1fdM6fg5uXn76wChQBWGokHBJzrLB3mj && echo "SIMD-0268 (CPI nesting 8) is OFF here, as on mainnet"

solana-keygen new --no-bip39-passphrase -s -o "$WORK/pocket.json" >/dev/null
POCKET=$(solana-keygen pubkey "$WORK/pocket.json")
solana-test-validator --reset --quiet --ledger "$WORK/ledger" --url "$URL" \
  --clone-upgradeable-program "$CPMM" --clone "$CPMM_CONFIG0" --clone "$CPMM_FEE" \
  --clone "$PYTH_SOL" --clone "$PYTH_USDC" \
  --clone-upgradeable-program "$WHIRL" --clone "$WHIRL_CONFIG" --clone "$WHIRL_SPLASH_TIER" \
  --bpf-program "$POCKET" target/deploy/trade_pocket.so \
  $DEACT \
  --rpc-port $PORT --faucet-port 38950 --gossip-port 38800 --dynamic-port-range 38801-38880 --bind-address 127.0.0.1 \
  > "$WORK/validator.log" 2>&1 &
VPID=$!
for i in $(seq 1 90); do
  curl -s -X POST -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' \
    "http://127.0.0.1:$PORT" 2>/dev/null | grep -q '"ok"' && break
  kill -0 $VPID 2>/dev/null || { echo "validator exited"; tail -30 "$WORK/validator.log"; exit 1; }
  sleep 1
done
mkdir -p results
node localnet/cpmm-trade.cjs "http://127.0.0.1:$PORT" "$POCKET" "$CPMM" "$CPMM_CONFIG0" "$CPMM_FEE" "$PYTH_SOL" "$PYTH_USDC" \
  | tee results/localnet-cpmm.txt
node localnet/whirlpool-trade.cjs "http://127.0.0.1:$PORT" "$POCKET" "$PYTH_SOL" "$PYTH_USDC" | tee results/localnet-whirlpool.txt
