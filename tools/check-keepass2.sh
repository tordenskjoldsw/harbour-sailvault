#!/bin/sh
# Checks that KeePass 2 opens what the core writes: every fixture saved
# again, an edited KDBX 4.1 file and a new database
# (core/examples/interop_files.rs), read back with KeePassLib and compared
# with the original (tools/check-keepass2.cs). KeePass 2 is stricter than
# KeePassXC about what it accepts, so this is the second reference next to
# the keepassxc-cli tests. KeePass 2 is only run, nothing of it is built
# into the app.
#
# Needs cargo, mono with mcs and KeePass 2 (Arch: keepass; Debian and
# Ubuntu: keepass2 mono-mcs).
#
# Usage: tools/check-keepass2.sh
#        KEEPASS_EXE=/path/to/KeePass.exe tools/check-keepass2.sh
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

keepass=${KEEPASS_EXE:-}
for candidate in /usr/share/keepass/KeePass.exe /usr/lib/keepass2/KeePass.exe; do
    if [ -z "$keepass" ] && [ -f "$candidate" ]; then
        keepass=$candidate
    fi
done
if [ -z "$keepass" ] || [ ! -f "$keepass" ]; then
    echo "KeePass.exe not found; install KeePass 2 or set KEEPASS_EXE" >&2
    exit 2
fi

mkdir "$work/files" "$work/reader"
# Mono loads KeePass.exe from the directory of the program that uses it.
cp "$keepass" "$work/reader/KeePass.exe"
mcs -nologo -r:"$work/reader/KeePass.exe" -out:"$work/reader/check.exe" \
    "$root/tools/check-keepass2.cs"

(cd "$root" && cargo run --quiet --release --offline --locked \
    --manifest-path core/Cargo.toml --example interop_files -- "$work/files") \
    > "$work/files.tsv"

# Without a display KeePassLib prints a note about Gtk on stderr.
mono "$work/reader/check.exe" < "$work/files.tsv" 2> "$work/stderr.log" || {
    cat "$work/stderr.log" >&2
    exit 1
}
