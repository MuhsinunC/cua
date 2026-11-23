#!/usr/bin/env bash
# Lizard gates for cua-driver-core: clippy in the default, fixed-policy,
# feature-only and root-owned builds; the policy and authorization tests in
# the default and both feature builds (the fixed module's own tests included).
set -uo pipefail
rc=0
run() {
  echo "=== $*"
  "$@" || { echo "=== FAILED rc=$? : $*"; rc=1; }
}
core=cua-driver-core
run cargo fmt --check -p "$core"
run cargo clippy --locked -p "$core" --all-targets -- -D warnings
run cargo clippy --locked -p "$core" --all-targets --features fixed-policy -- -D warnings
run cargo clippy --locked -p "$core" --no-default-features --features fixed-policy -- -D warnings
run cargo clippy --locked -p "$core" --all-targets --features fixed-policy-root-owned -- -D warnings
run cargo test --locked -p "$core" --lib -- policy:: authorization::
run cargo test --locked -p "$core" --features fixed-policy --lib -- policy:: authorization::
run cargo test --locked -p "$core" --features fixed-policy-root-owned --lib -- policy::fixed::
echo "=== overall rc=$rc"
exit $rc
