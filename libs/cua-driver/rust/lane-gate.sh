#!/usr/bin/env bash
# Lizard gates for cua-driver-core: clippy in three feature sets, then the
# policy and authorization tests of the default build.
set -uo pipefail
rc=0
run() {
  echo "=== $*"
  "$@" || { echo "=== FAILED rc=$? : $*"; rc=1; }
}
run cargo clippy --locked -p cua-driver-core --all-targets -- -D warnings
run cargo clippy --locked -p cua-driver-core --all-targets --features fixed-policy -- -D warnings
run cargo clippy --locked -p cua-driver-core --no-default-features --features fixed-policy -- -D warnings
run cargo test --locked -p cua-driver-core --lib -- policy:: authorization::
echo "=== overall rc=$rc"
exit $rc
