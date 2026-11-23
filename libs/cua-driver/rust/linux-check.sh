#!/usr/bin/env bash
# Linux compile check of the core policy patch, with and without the feature.
set -uo pipefail
rc=0
run() {
  echo "=== $*"
  "$@" || { echo "=== FAILED ($?): $*"; rc=1; }
}
core=cua-driver-core
run cargo clippy --locked -p "$core" --all-targets -- -D warnings
run cargo clippy --locked -p "$core" --all-targets --features fixed-policy -- -D warnings
run cargo clippy --locked -p "$core" --no-default-features --features fixed-policy -- -D warnings
run cargo test --locked -p "$core" --lib -- policy:: authorization::
echo "=== overall rc=$rc"
exit "$rc"
