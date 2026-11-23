#!/usr/bin/env bash
# Measure: the whole core test suite in the fixed-policy build, with no fixed
# policy files in the account home.
set -uo pipefail
rc=0
run() {
  echo "=== $*"
  "$@" || { echo "=== FAILED rc=$? : $*"; rc=1; }
}
run cargo test --locked -p cua-driver-core --features fixed-policy --no-fail-fast
echo "=== overall rc=$rc"
exit $rc
