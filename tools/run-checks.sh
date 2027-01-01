#!/bin/sh
# Runs every check that works on the host, in one go: before a release and
# in CI (.github/workflows/checks.yml). A step prints one line; its output
# is shown only when it fails. The checks on the device and the Harbour
# validator (sfdk) are not part of it.
#
# Needs cargo with rustfmt and clippy, keepassxc-cli, Qt 5 with qmake, mono
# with mcs and KeePass 2. --full also needs clang, g++ and network access.
# The core is checked, tested and built for the phone with the Rust version
# named in core/Cargo.toml, so a new Rust release with new lints changes
# nothing here; rustup must have it with both targets (README.md).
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
core_rust=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' "$manifest")

step "core format" cargo "+$core_rust" fmt --manifest-path "$manifest" --check
step "core clippy" cargo "+$core_rust" clippy --offline --locked \
    --manifest-path "$manifest" --all-targets -- -D warnings
step "core tests (Rust $core_rust)" cargo "+$core_rust" test --offline --locked \
    --manifest-path "$manifest" --target-dir "core/target/rust-$core_rust"
step "core builds for the phone" tools/build-core.sh
step "bridge tests" env QT_QPA_PLATFORM=offscreen tools/run-bridge-tests.sh
step "no keys in memory after a lock" tools/run-quick-unlock-residue.sh
step "saved files open in KeePass 2" tools/check-keepass2.sh
step "strength estimate as in KeePassXC" tools/check-password-strength.sh
step "third-party notices" python3 tools/gen-third-party-licenses.py --check
step "hardware key vectors" python3 tools/gen-hardware-key-vectors.py --check
if [ "$full" = 1 ]; then
    step "estimator memory safety" tools/check-estimator.sh
    step "estimator matches upstream" tools/gen-zxcvbn-dict.sh --check
fi

if [ -n "$failed" ]; then
    printf '\nfailed:%s\n' "$failed"
    exit 1
fi
