#!/bin/bash
# V7 r1 B-R1-03: localnet-op41-index.ts on a throwaway solana-test-validator with the pinned pool ELF. User 1's
# recipient (conc-e2e part-b u1) is preloaded as an empty account owned by the pool program, so its op 41 records
# UNPAYABLE instead of paying. Ports 29xxx (the gate's relayer e2e uses 28xxx). Run the whole job through
# bash run-op41-index.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
POOL="$(cd "$HERE/../../../../pool" && pwd)"
bash "$HERE/check-pin.sh"
OUT="$(mktemp -d /tmp/op41-index-localnet.XXXXXX)"
KEY="$OUT/throwaway.json"
solana-keygen new --no-bip39-passphrase --force --silent -o "$KEY" >/dev/null
REC1=$(python3 -c "import json;d=json.load(open('$POOL/out/conc-e2e/part-b/manifest.json'));print(next(w['recipient'] for w in d['withdrawals'] if w['user']==1))")
REC1_B58=$(cd "$HERE/.." && node -e "const{PublicKey}=require('@solana/web3.js');console.log(new PublicKey(Buffer.from('$REC1','hex')).toBase58())")
cat > "$OUT/rec1.json" <<J
{"pubkey":"$REC1_B58","account":{"lamports":890880,"data":["","base64"],"owner":"BgBhcaacS7vo3JXBvCYAyJwXa6EoR3UZHUJgD45f3dxh","executable":false,"rentEpoch":0,"space":0}}
J
RUST_LOG=warn solana-test-validator --ledger "$OUT/ledger" --reset --quiet \
  --rpc-port 29899 --faucet-port 29950 --gossip-port 29800 --dynamic-port-range 29801-29880 --bind-address 127.0.0.1 \
  --account "$REC1_B58" "$OUT/rec1.json" \
  --upgradeable-program BgBhcaacS7vo3JXBvCYAyJwXa6EoR3UZHUJgD45f3dxh "$POOL/out/prod/verifier.so" "$KEY" > "$OUT/validator.log" 2>&1 &
VPID=$!
trap 'kill "$VPID" 2>/dev/null || true; wait "$VPID" 2>/dev/null || true; rm -rf "$OUT"' EXIT
for _ in $(seq 1 120); do
  if ! kill -0 "$VPID" 2>/dev/null; then tail -12 "$OUT/validator.log"; exit 1; fi
  if curl -sf -X POST -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' http://127.0.0.1:29899 | grep -q '"ok"'; then
    RPC_URL=http://127.0.0.1:29899 UPGRADE_KEY="$KEY" node "$HERE/localnet-op41-index.ts"
    exit $?
  fi
  sleep 0.5
done
echo "validator not ready; log: $OUT/validator.log" >&2
exit 1
