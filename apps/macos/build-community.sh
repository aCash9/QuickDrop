#!/bin/sh
set -eu
cd "$(dirname "$0")"
output="$PWD/build/community"
app="$output/Build/Products/Release/QuickDrop.app"
xcodebuild -quiet -project QuickDrop.xcodeproj -scheme QuickDrop -configuration Release \
    -derivedDataPath "$output" ONLY_ACTIVE_ARCH=NO ARCHS='arm64 x86_64' CODE_SIGNING_ALLOWED=NO DEVELOPMENT_TEAM= \
    CODE_SIGN_ENTITLEMENTS= PRODUCT_BUNDLE_IDENTIFIER=com.akash.quickdrop.community \
    SWIFT_ACTIVE_COMPILATION_CONDITIONS='$(inherited) QUICKDROP_COMMUNITY' build
cp setup-receiver.sh "$app/Contents/Resources/"
codesign --force --sign - "$app"
codesign --verify --strict "$app"
cd "$output"
ditto -c -k --keepParent "$app" QuickDrop-Community.zip
shasum -a 256 QuickDrop-Community.zip > QuickDrop-Community.zip.sha256
cat QuickDrop-Community.zip.sha256
