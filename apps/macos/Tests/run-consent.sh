#!/bin/sh
set -eu
macos=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/quickdrop-consent.XXXXXX")
trap 'rm -rf "$build"' EXIT HUP INT TERM
# Disposable identity for a loopback-only listener on an ephemeral port.
if [ "$(sw_vers -productVersion | cut -d. -f1)" -ge 15 ]; then
    /usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 -subj /CN=localhost \
        -keyout "$build/key.pem" -out "$build/cert.pem" 2>/dev/null
    /usr/bin/openssl pkcs12 -export -inkey "$build/key.pem" -in "$build/cert.pem" \
        -passout pass:loopback -out "$build/identity.p12"
fi
xcrun swiftc -D QUICKDROP_LISTENER_TEST -module-cache-path "$build/module-cache" \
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
    "$macos/Tests/ConsentTests.swift" -o "$build/consent-tests"
"$build/consent-tests" "$macos/../../protocol/fixtures/v2-vectors.json" "$build/identity.p12"
