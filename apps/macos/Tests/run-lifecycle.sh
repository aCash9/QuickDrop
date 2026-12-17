#!/bin/sh
set -eu
macos=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/quickdrop-lifecycle.XXXXXX")
trap 'rm -rf "$build"' EXIT HUP INT TERM
xcrun swiftc -module-cache-path "$build/module-cache" \
    "$macos/QuickDrop/MacTrust.swift" \
    "$macos/QuickDrop/TrustWire.swift" \
    "$macos/QuickDrop/Approval.swift" \
    "$macos/QuickDrop/MacTrustHandshake.swift" \
    "$macos/QuickDrop/ManifestTransfer.swift" \
    "$macos/QuickDrop/ReceivedFileStore.swift" \
    "$macos/QuickDrop/PhoneUpload.swift" \
    "$macos/QuickDrop/UploadListener.swift" \
    "$macos/QuickDrop/NearbyPhones.swift" \
    "$macos/QuickDrop/OutgoingRecovery.swift" \
    "$macos/QuickDrop/OutgoingTransfer.swift" \
    "$macos/QuickDrop/ReceivePanel.swift" \
    "$macos/Tests/LifecycleTests.swift" -o "$build/lifecycle-tests"
"$build/lifecycle-tests" "$macos/../../protocol/fixtures/v2-clipboard-cases.json"
