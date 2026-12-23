#!/usr/bin/env bash
# Build the macOS installer package: Sparrow.app to /Applications, the sparrow CLI to /usr/local/bin, and a postinstall
# that installs the agent skills for the logged-in user (crates/sparrow-app/installer/macos). Called by
# scripts/release.sh --package on macOS.
#
#   scripts/macos-pkg.sh <Sparrow.app> <sparrow-cli> <version> <out.pkg>
#
# Unsigned unless these are set (an Apple Developer account):
#   APPLE_SIGNING_IDENTITY    "Developer ID Application: ..."  signs the CLI and the app (hardened runtime)
#   APPLE_INSTALLER_IDENTITY  "Developer ID Installer: ..."    signs the package
#   APPLE_NOTARY_PROFILE      a `xcrun notarytool store-credentials` keychain profile: notarizes and staples the
#                             package (needs both identities)
set -euo pipefail

[ $# -eq 4 ] || { sed -n '2,12p' "$0"; exit 2; }
app="$1"
cli="$2"
version="$3"
out="$4"
root="$(cd "$(dirname "$0")/.." && pwd)"
mac="$root/crates/sparrow-app/installer/macos"
id="dev.sparrow.review.pkg"
[ -d "$app" ] || { echo "macos-pkg: no app at $app" >&2; exit 1; }
[ -x "$cli" ] || { echo "macos-pkg: no CLI at $cli" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
payload="$work/payload"
mkdir -p "$payload/Applications" "$payload/usr/local/bin" "$work/scripts" "$work/resources"
ditto "$app" "$payload/Applications/Sparrow.app"
cp "$cli" "$payload/usr/local/bin/sparrow"
chmod 755 "$payload/usr/local/bin/sparrow"
# The folders match the ones macOS ships (/Applications is group-writable), so installing never changes them.
chmod 775 "$payload/Applications"
chmod 755 "$payload/usr" "$payload/usr/local" "$payload/usr/local/bin"
cp "$mac/postinstall" "$work/scripts/postinstall"
chmod 755 "$work/scripts/postinstall"

signed=0
if [ -n "${APPLE_SIGNING_IDENTITY:-}" ]; then
  echo "macos-pkg: signing the CLI and the app as $APPLE_SIGNING_IDENTITY"
  codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" "$payload/usr/local/bin/sparrow"
  codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" "$payload/Applications/Sparrow.app"
  signed=1
else
  echo "macos-pkg: APPLE_SIGNING_IDENTITY not set; building unsigned"
  # An ad-hoc signature names no developer, but it covers the whole bundle: the linker's own signature covers only the
  # binary, so codesign --verify rejects the app.
  codesign --force --sign - "$payload/Applications/Sparrow.app"
fi

# Not relocatable: install to /Applications even if another Sparrow.app sits elsewhere on the disk.
pkgbuild --analyze --root "$payload" "$work/component.plist" >/dev/null
i=0
while /usr/libexec/PlistBuddy -c "Print :$i" "$work/component.plist" >/dev/null 2>&1; do
  /usr/libexec/PlistBuddy -c "Set :$i:BundleIsRelocatable false" "$work/component.plist"
  i=$((i + 1))
done
pkgbuild --root "$payload" --component-plist "$work/component.plist" --scripts "$work/scripts" \
  --identifier "$id" --version "$version" --install-location / "$work/sparrow.pkg" >/dev/null

cp "$mac/welcome.html" "$root/LICENSE" "$work/resources/"
sed "s/@VERSION@/$version/g" "$mac/distribution.xml" > "$work/distribution.xml"
sign=()
if [ -n "${APPLE_INSTALLER_IDENTITY:-}" ]; then sign=(--sign "$APPLE_INSTALLER_IDENTITY"); fi
mkdir -p "$(dirname "$out")"
productbuild --distribution "$work/distribution.xml" --resources "$work/resources" --package-path "$work" \
  "${sign[@]+"${sign[@]}"}" "$out" >/dev/null

if [ -n "${APPLE_NOTARY_PROFILE:-}" ]; then
  if [ $signed -eq 1 ] && [ ${#sign[@]} -gt 0 ]; then
    echo "macos-pkg: notarizing (this waits for Apple)"
    xcrun notarytool submit "$out" --keychain-profile "$APPLE_NOTARY_PROFILE" --wait
    xcrun stapler staple "$out"
  else
    echo "macos-pkg: APPLE_NOTARY_PROFILE set but the build is not fully signed; not notarizing" >&2
  fi
fi
echo "macos-pkg: wrote $out"
