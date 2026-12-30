#!/bin/sh
# Builds the Rust core for the phone on this computer, with the toolchain
# named in core/Cargo.toml, which is newer than the one in the Sailfish SDK. Run
# it before sfdk build, which links the libraries from build-core. Needs
# rustup. A static library needs no linker, so nothing else is cross-compiled.
#
# Usage: tools/build-core.sh
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
toolchain=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' core/Cargo.toml)

for triple in aarch64-unknown-linux-gnu armv7-unknown-linux-gnueabihf; do
    cargo "+$toolchain" build --release --offline --locked --lib --target "$triple" \
        --manifest-path core/Cargo.toml --target-dir build-core
done
