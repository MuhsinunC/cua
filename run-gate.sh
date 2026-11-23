#!/usr/bin/env bash
# Run one gate script from libs/cua-driver/rust/gates/<name>.sh.
set -uo pipefail
cd "$(dirname "$0")/libs/cua-driver/rust" || exit 1
exec bash "gates/$1.sh"
