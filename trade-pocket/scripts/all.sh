#!/bin/bash
# Baseline build + tests, then the mutation check. One heavy job.
set -uo pipefail
cd "$(dirname "$0")/.."
scripts/build-test.sh
echo "=== mutations ==="
python3 scripts/mutate.py
