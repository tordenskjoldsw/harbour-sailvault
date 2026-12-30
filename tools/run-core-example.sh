#!/usr/bin/env bash
# Builds one of core/examples for the phone, with the toolchain named in
# core/Cargo.toml, and runs it on the configured sfdk device. The program
# stays in the phone's /tmp until the next run or restart.
#
# Usage: tools/run-core-example.sh <example>
set -euo pipefail

example=$1
root=$(cd "$(dirname "$0")/.." && pwd)
sfdk=${SFDK:-"$HOME/SailfishOS/bin/sfdk"}
triple=aarch64-unknown-linux-gnu
build_dir="$root/build-benchmark"
remote="/tmp/sailvault-$example"

cd "$root"
toolchain=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' core/Cargo.toml)
# The SDK sees the source tree but not this computer's /tmp, where rustc puts
# files for the linker by default.
mkdir -p "$build_dir/tmp"
TMPDIR="$build_dir/tmp" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$root/tools/sdk-linker.sh" \
    cargo "+$toolchain" build --quiet --release --offline --locked --target "$triple" \
    --manifest-path core/Cargo.toml --target-dir "$build_dir" --example "$example"

# sfdk device exec has no file transfer, so the program is streamed over stdin.
"$sfdk" device exec -- sh -c "cat > $remote && chmod 700 $remote" \
    < "$build_dir/$triple/release/examples/$example"
"$sfdk" device exec -- "$remote"
