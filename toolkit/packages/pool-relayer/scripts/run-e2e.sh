#!/bin/bash
# Runs the entire validator job; one at a time per machine.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
POOL="$(cd "$HERE/../../../../pool" && pwd)"
bash "$HERE/check-pin.sh"
OUT="$(mktemp -d /tmp/f2-c2-localnet.XXXXXX)"
KEY="$OUT/throwaway.json"
solana-keygen new --no-bip39-passphrase --force --silent -o "$KEY" >/dev/null
RUST_LOG=warn solana-test-validator --ledger "$OUT/ledger" --reset --quiet \
  --rpc-port 28899 --faucet-port 28950 --gossip-port 28800 --dynamic-port-range 28801-28880 --bind-address 127.0.0.1 \
  --upgradeable-program BgBhcaacS7vo3JXBvCYAyJwXa6EoR3UZHUJgD45f3dxh "$POOL/out/prod/verifier.so" "$KEY" > "$OUT/validator.log" 2>&1 &
VPID=$!
trap 'kill "$VPID" 2>/dev/null || true; wait "$VPID" 2>/dev/null || true' EXIT
for _ in $(seq 1 120); do
  if ! kill -0 "$VPID" 2>/dev/null; then tail -12 "$OUT/validator.log"; exit 1; fi
  if curl -sf -X POST -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' http://127.0.0.1:28899 | grep -q '"ok"'; then
    RPC_URL=http://127.0.0.1:28899 UPGRADE_KEY="$KEY" node "$HERE/localnet-e2e.ts"
    exit $?
  fi
  sleep 0.5
done
echo "validator not ready; log: $OUT/validator.log" >&2
exit 1
