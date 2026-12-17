#!/bin/sh
set -eu
umask 077

directory="$HOME/Library/Application Support/QuickDrop"
if [ "${1:-}" = "--community" ]; then
    directory="$HOME/Library/Application Support/QuickDrop Community"
fi
identity="$directory/receiver.p12"
mkdir -p "$directory"
if [ -f "$identity" ]; then
    printf 'QuickDrop receiver identity already exists.\n'
    exit 0
fi

stage=$(mktemp -d "$directory/.identity.XXXXXX")
trap 'rm -rf "$stage"' EXIT
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 365     -subj /CN=QuickDrop -keyout "$stage/key.pem" -out "$stage/cert.pem"
/usr/bin/openssl pkcs12 -export -inkey "$stage/key.pem" -in "$stage/cert.pem"     -passout pass:quickdrop-local -out "$stage/receiver.p12"
ln "$stage/receiver.p12" "$identity"
printf 'QuickDrop receiver identity is ready.\n'
