#!/usr/bin/env bash
# Runs core/examples/quick_unlock_residue.rs: fails when a database locked
# with the quick unlock on leaves its key or the PIN's key in memory.
#
# Usage: tools/run-quick-unlock-residue.sh            # on this computer
#        tools/run-quick-unlock-residue.sh --device   # on the sfdk device
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
if [ "${1:-}" != --device ]; then
    exec cargo run --quiet --release --offline --locked --manifest-path core/Cargo.toml \
        --example quick_unlock_residue
fi

sfdk=${SFDK:-"$HOME/SailfishOS/bin/sfdk"}
target_dir="$root/build-benchmark"
binary="$target_dir/aarch64-unknown-linux-gnu/release/examples/quick_unlock_residue"
remote=/tmp/sailvault-quick-unlock-residue
mkdir -p "$target_dir"
log="$target_dir/quick-unlock-residue-build.log"
# build-shell hangs when stdin is open.
if ! "$sfdk" build-shell sh -c "cargo build --release --offline --locked \
    --manifest-path core/Cargo.toml --target aarch64-unknown-linux-gnu \
    --target-dir '$target_dir' --example quick_unlock_residue > '$log' 2>&1" \
    < /dev/null > /dev/null 2>&1; then
    tail -20 "$log" >&2
    exit 1
fi
"$sfdk" device exec -- sh -c "cat > $remote && chmod 700 $remote" < "$binary"
"$sfdk" device exec -- sh -c "$remote; result=\$?; rm -f $remote; exit \$result"
