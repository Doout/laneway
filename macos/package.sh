#!/bin/sh
# Assemble the menu app and its dedicated, root-owned copy of the Rust runtime.
set -eu
cd "$(dirname "$0")/.."
arch=$(uname -m)
version=${VERSION:-0.4.0}
build=${BUILD_NUMBER:-1}
case "$version" in *[!0-9.]*|'') exit 1;; esac
case "$build" in *[!0-9]*|'') exit 1;; esac
stage=$(mktemp -d)
trap 'rm -r "$stage"' EXIT
root="$stage/root"
app="$root/Applications/Laneway.app"
runtime="$root/Library/Application Support/Laneway/Mac/lanewayd-rs"
mkdir -p "$app/Contents/MacOS" "$(dirname "$runtime")" dist
resources="$app/Contents/Resources"
mkdir -p "$resources"
cp desktop/src-tauri/icons/icon.icns "$resources/LanewayMark.icns"
cp macos/Info.plist "$app/Contents/"
plutil -replace CFBundleShortVersionString -string "$version" "$app/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$build" "$app/Contents/Info.plist"
swiftc -swift-version 5 -enable-bare-slash-regex -target "$arch-apple-macosx14.0" -O \
  macos/Sources/*.swift -o "$app/Contents/MacOS/Laneway"
if [ -z "${MAC_RUNTIME:-}" ]; then
  LANEWAY_PRODUCT_VERSION="$version" cargo build --manifest-path rust/Cargo.toml --locked --release -p lanewayd-rs --bin lanewayd-rs
fi
install -m 755 "${MAC_RUNTIME:-rust/target/release/lanewayd-rs}" "$runtime"
"$runtime" _client desktop --help >/dev/null
if [ -n "${MAC_SIGN_IDENTITY:-}${MAC_INSTALLER_IDENTITY:-}${MAC_NOTARY_PROFILE:-}" ]; then
  : "${MAC_SIGN_IDENTITY:?}" "${MAC_INSTALLER_IDENTITY:?}" "${MAC_NOTARY_PROFILE:?}"
  for target in "$app" "$runtime"; do
    codesign --force --options runtime --timestamp --sign "$MAC_SIGN_IDENTITY" "$target"
    codesign --verify --strict "$target"
  done
  set -- --sign "$MAC_INSTALLER_IDENTITY" --timestamp
  output="dist/Laneway-$version-$arch.pkg"
else
  set --
  codesign --force --sign - "$app"
  output="dist/Laneway-$version-$arch-local.pkg"
fi
pkgbuild --analyze --root "$root/Applications" "$stage/components.plist"
plutil -replace 0.BundleIsRelocatable -bool NO "$stage/components.plist"
pkgbuild --root "$root/Applications" --component-plist "$stage/components.plist" \
  --install-location /Applications --ownership recommended \
  --identifier com.doout.laneway.mac.installer --version "$version.$build" "$stage/Menu.pkg"
pkgbuild --root "$root/Library/Application Support/Laneway/Mac" \
  --install-location "/Library/Application Support/Laneway/Mac" --ownership recommended \
  --identifier com.doout.laneway.mac.runtime --version "$version.$build" "$stage/Network.pkg"
productbuild --package "$stage/Network.pkg" --package "$stage/Menu.pkg" "$@" "$stage/Laneway.pkg"
if [ -n "${MAC_NOTARY_PROFILE:-}" ]; then
  xcrun notarytool submit "$stage/Laneway.pkg" --keychain-profile "$MAC_NOTARY_PROFILE" --wait
  xcrun stapler staple "$stage/Laneway.pkg"
  spctl --assess --type install "$stage/Laneway.pkg"
fi
mv "$stage/Laneway.pkg" "$output"
echo "$output"
