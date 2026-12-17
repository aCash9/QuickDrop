#!/bin/sh
set -eu
macos=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/quickdrop-trust.XXXXXX")
trap 'rm -rf "$build"' EXIT HUP INT TERM
xcrun swiftc -module-cache-path "$build/module-cache" \
    "$macos/QuickDrop/MacTrust.swift" \
    "$macos/QuickDrop/TrustWire.swift" \
    "$macos/QuickDrop/Approval.swift" \
    "$macos/QuickDrop/MacTrustHandshake.swift" \
    "$macos/Tests/TrustTests.swift" -o "$build/trust-tests"
"$build/trust-tests" "$macos/../../protocol/fixtures/v2-vectors.json" \
    "$macos/../../protocol/fixtures/v2-verification-cases.json"
