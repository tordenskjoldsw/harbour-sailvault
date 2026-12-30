#!/usr/bin/env bash
# Runs core/examples/quick_unlock_residue.rs: fails when a database locked
# with the quick unlock on leaves its key or the PIN's key in memory.
#
# Usage: tools/run-quick-unlock-residue.sh            # on this computer
#        tools/run-quick-unlock-residue.sh --device   # on the sfdk device
set -euo pipefail

cd "$(dirname "$0")/.."
if [ "${1:-}" = --device ]; then
    exec tools/run-core-example.sh quick_unlock_residue
fi
exec cargo run --quiet --release --offline --locked --manifest-path core/Cargo.toml \
    --example quick_unlock_residue
