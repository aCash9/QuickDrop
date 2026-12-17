#!/bin/sh
set -eu
macos=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/quickdrop-baseline.XXXXXX")
trap 'rm -rf "$build"' EXIT HUP INT TERM
xcrun swiftc -module-cache-path "$build/module-cache" \
    "$macos/QuickDrop/ReceivedFileStore.swift" \
    "$macos/QuickDrop/MacTrust.swift" \
    "$macos/QuickDrop/TrustWire.swift" \
    "$macos/QuickDrop/MacTrustHandshake.swift" \
    "$macos/QuickDrop/ManifestTransfer.swift" \
    "$macos/QuickDrop/PhoneUpload.swift" \
    "$macos/QuickDrop/Approval.swift" \
    "$macos/Tests/BaselineTests.swift" -o "$build/baseline-tests"
"$build/baseline-tests"
