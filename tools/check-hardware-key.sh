#!/bin/sh
# Checks with a real YubiKey that KeePassXC and the core open each other's
# databases protected with it (core/examples/hardware_key_interop.rs). Run it
# by hand with the key plugged in. It only asks the key for answers to
# challenges and never writes to it. If the slot wants a touch, touch the key
# each time it blinks: about 20 times.
#
# Needs cargo, keepassxc-cli and ykchalresp (yubikey-personalization), and a
# slot set to HMAC-SHA1 challenge-response with variable-length input.
#
# Usage: tools/check-hardware-key.sh [slot]    # 1 or 2, default 2
set -eu

slot=${1:-2}
case "$slot" in
    1|2) ;;
    *) echo "usage: $0 [1|2]" >&2; exit 2 ;;
esac
for program in cargo keepassxc-cli ykchalresp; do
    if ! command -v "$program" > /dev/null; then
        echo "$program not found" >&2
        exit 2
    fi
done

root=$(cd "$(dirname "$0")/.." && pwd)
password=sailvault-fixture
key_file="$root/core/tests/fixtures/fixture.keyx"
ours="Added by SailVault"
theirs="Added by KeePassXC"
work=$(mktemp -d)
finish() {
    status=$?
    rm -rf "$work"
    if [ "$status" != 0 ]; then
        echo "FAIL  ${step:-setup}"
    fi
}
trap finish EXIT

cd "$root"
core() {
    cargo run --quiet --release --offline --locked --manifest-path core/Cargo.toml \
        --example hardware_key_interop -- "$@"
}

# check NAME DATABASE KEYFILE OPTIONS...: the options give keepassxc-cli the
# credentials next to the hardware key, KEYFILE gives them to the core.
check() {
    name=$1
    database=$2
    core_key=$3
    shift 3

    step="core -> KeePassXC, $name"
    core create "$database" "$core_key" ykchalresp "-$slot" -x
    printf '%s\n' "$password" |
        keepassxc-cli ls -q -y "$slot" "$@" "$database" > "$work/list"
    grep -qxF "$ours" "$work/list"
    echo "ok    $step"

    step="KeePassXC -> core, $name"
    cp "$database" "$work/before"
    printf '%s\n' "$password" |
        keepassxc-cli add -q -y "$slot" "$@" -u alice "$database" "$theirs"
    if cmp -s "$database" "$work/before"; then
        echo "KeePassXC did not save" >&2
        return 1
    fi
    core open "$database" "$core_key" "$theirs" ykchalresp "-$slot" -x
    echo "ok    $step"
}

check "password, key file and hardware key" "$work/all.kdbx" "$key_file" -k "$key_file"
check "hardware key alone" "$work/alone.kdbx" - --no-password
echo "all passed (slot $slot, KeePassXC $(keepassxc-cli --version))"
