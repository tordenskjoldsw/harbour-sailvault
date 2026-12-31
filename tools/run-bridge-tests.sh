#!/bin/sh
# Builds and runs the tests of the C++ bridge on the host (tests/bridge),
# without a device: bridge-tests, the real Vault with the host build of the
# Rust core and the real strength estimator, quick-unlock-tests, reopening
# with a PIN, sync-tests, the real Sync against a Nextcloud in memory, and
# hardware-key-tests, a hardware key and the NFC service in memory on a D-Bus
# of the test's own. Needs cargo, Qt 5 with qmake, keepassxc-cli and
# dbus-daemon.
#
# Usage: tools/run-bridge-tests.sh                               # all tests
#        tools/run-bridge-tests.sh sync-tests [QtTest arguments] # one of them
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
build=$root/build-bridge-tests
qmake=${QMAKE:-$(command -v qmake-qt5 || command -v qmake)}

tests="bridge-tests quick-unlock-tests sync-tests hardware-key-tests"
if [ $# -gt 0 ]; then
    case "$1" in
        bridge-tests | quick-unlock-tests | sync-tests | hardware-key-tests) tests=$1 ;;
        *) echo "usage: $0 [bridge-tests|quick-unlock-tests|sync-tests|hardware-key-tests [QtTest arguments]]" >&2; exit 2 ;;
    esac
    shift
fi

(cd "$root" && cargo build --release --offline --locked --manifest-path core/Cargo.toml \
    --target-dir "$build/core")
for test in $tests; do
    mkdir -p "$build/$test"
    cd "$build/$test"
    "$qmake" "$root/tests/bridge/$test.pro" "CORE_LIB=$build/core/release/libsailvault_core.a" \
        > qmake.log 2>&1 || { cat qmake.log >&2; exit 1; }
    make -j"$(nproc)" > make.log 2>&1 || { grep -E 'error|Error' -A3 make.log >&2; exit 1; }
done
for test in $tests; do
    "$build/$test/$test" "$@"
done
