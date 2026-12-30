#!/bin/sh
# Runs every check that works on the host, in one go: before a release and
# in CI (.github/workflows/checks.yml). A step prints one line; its output
# is shown only when it fails. The checks on the device and the Harbour
# validator (sfdk) are not part of it.
#
# Needs cargo with rustfmt and clippy, keepassxc-cli, Qt 5 with qmake, mono
# with mcs and KeePass 2. --full also needs clang, g++ and network access.
# The core tests run with the Rust version of the Sailfish SDK when rustup
# has it (rust-version in core/Cargo.toml).
#
# Usage: tools/run-checks.sh          # the checks for every change
#        tools/run-checks.sh --full   # also the checks of the vendored
#                                     # strength estimator (about 3 minutes)
set -eu

full=0
case "${1:-}" in
    "") ;;
    --full) full=1 ;;
    *) echo "usage: $0 [--full]" >&2; exit 2 ;;
esac

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
log=$(mktemp)
trap 'rm -f "$log"' EXIT
failed=""

step() {
    name=$1
    shift
    start=$(date +%s)
    if "$@" > "$log" 2>&1; then
        printf 'ok    %-34s %4ss\n' "$name" "$(($(date +%s) - start))"
    else
        printf 'FAIL  %-34s %4ss\n' "$name" "$(($(date +%s) - start))"
        sed 's/^/      /' "$log"
        failed="$failed
  $name"
    fi
}

manifest=core/Cargo.toml
sdk_rust=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' "$manifest")
if rustup toolchain list 2>/dev/null | grep -q "^$sdk_rust-"; then
    test_name="core tests (Rust $sdk_rust)"
    set -- cargo "+$sdk_rust" test --offline --locked --manifest-path "$manifest" \
        --target-dir "core/target/rust-$sdk_rust"
else
    test_name="core tests (Rust $sdk_rust missing)"
    set -- cargo test --offline --locked --manifest-path "$manifest"
fi

step "core format" cargo fmt --manifest-path "$manifest" --check
step "core clippy" cargo clippy --offline --locked --manifest-path "$manifest" \
    --all-targets -- -D warnings
step "$test_name" "$@"
step "bridge tests" env QT_QPA_PLATFORM=offscreen tools/run-bridge-tests.sh
step "no keys in memory after a lock" tools/run-quick-unlock-residue.sh
step "saved files open in KeePass 2" tools/check-keepass2.sh
step "strength estimate as in KeePassXC" tools/check-password-strength.sh
step "third-party notices" python3 tools/gen-third-party-licenses.py --check
if [ "$full" = 1 ]; then
    step "estimator memory safety" tools/check-estimator.sh
    step "estimator matches upstream" tools/gen-zxcvbn-dict.sh --check
fi

if [ -n "$failed" ]; then
    printf '\nfailed:%s\n' "$failed"
    exit 1
fi
