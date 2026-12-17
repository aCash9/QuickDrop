#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
service=$(uuidgen)
probe="$work/identity"
compile() {
    xcrun swiftc -D QUICKDROP_COMMUNITY QuickDrop/MacTrust.swift Tests/CommunityIdentity.swift -o "$probe"
}
compile
first=$("$probe" "$service")
trap '"$probe" "$service" cleanup' EXIT
compile
second=$("$probe" "$service")
test -n "$first" && test "$first" = "$second" || exit 1
echo "Community identity persisted across rebuilds"
