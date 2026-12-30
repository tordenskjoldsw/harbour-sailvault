#!/bin/bash
# Linker for cargo that runs the compiler of the Sailfish SDK's target, so
# that a program built with a newer Rust links against the phone's libraries.
# Used by the tools that run the core's examples on the device.
set -euo pipefail

sfdk=${SFDK:-"$HOME/SailfishOS/bin/sfdk"}
arguments=()
for argument in "$@"; do
    # The target has its own linker, not the one that comes with Rust.
    [ "$argument" = -fuse-ld=lld ] || arguments+=("$argument")
done
# build-shell works only from the top of the source tree and hangs when stdin
# is open.
cd "$(dirname "$0")/.."
exec "$sfdk" build-shell gcc "${arguments[@]}" < /dev/null
