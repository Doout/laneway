#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
swiftc -swift-version 5 -enable-bare-slash-regex -target "$(uname -m)-apple-macosx14.0" \
  -warnings-as-errors macos/Sources/Pairing.swift macos/Tests/PairingTests.swift -o "$work/pairing"
swiftc -swift-version 5 -enable-bare-slash-regex -target "$(uname -m)-apple-macosx14.0" \
  -warnings-as-errors macos/Sources/Pairing.swift macos/Sources/Connection.swift \
  macos/Tests/ConnectionTests.swift -o "$work/connection"
node macos/Tests/roundtrip.mjs "$work/pairing" "$work/connection"
"$work/connection"
swiftc -swift-version 5 -enable-bare-slash-regex -target "$(uname -m)-apple-macosx14.0" \
  -warnings-as-errors macos/Sources/Pairing.swift macos/Sources/ServiceDirectory.swift \
  macos/Tests/ServiceDirectoryTests.swift -o "$work/services"
"$work/services"
