#!/usr/bin/env bash
# Smoke-test the files a release uploads, on macOS or Windows (Git Bash), without installing anything.
#
#   scripts/smoke-test.sh <dist-dir> <version>
#
# Checks: the checksums; the CLI archive's sparrow reports <version> and ingests a synthetic case; on Windows, the
# installer holds the app, the CLI (reporting <version>) and the PATH helper (needs 7z on PATH, else skipped with a
# note); on macOS, the package holds the app (with a valid signature, ad-hoc or not), the CLI (reporting <version>,
# the same file as in the CLI archive) and the postinstall, and the app starts and stays up for 6 s. Never touches
# PATH, skills or installed apps. Called by scripts/cut-release.sh package; on Windows, run it by hand after
# scripts/release.sh --package.
set -euo pipefail

[ $# -eq 2 ] || { sed -n '2,11p' "$0"; exit 2; }
dist="$1"
version="$2"
die() { echo "smoke-test: $*" >&2; exit 1; }
[ -d "$dist" ] || die "no folder $dist"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
checks=()

# version_of BINARY: the version a sparrow binary reports.
version_of() { "$1" --version | tr -d '\r' | awk '{print $2}'; }

# 1. Checksums.
sums=("$dist"/SHA256SUMS-*.txt)
[ -e "${sums[0]}" ] || die "no SHA256SUMS-*.txt in $dist"
if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
(cd "$dist" && "${sum[@]}" -c "${sums[@]##*/}" >/dev/null) || die "checksum mismatch in $dist"
checks+=(checksums)

# 2. The CLI archive.
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) exe=".exe" ;; *) exe="" ;; esac
mkdir -p "$work/cli"
cli_zip=("$dist"/sparrow-cli-"$version"-*.zip)
cli_tgz=("$dist"/sparrow-cli-"$version"-*.tar.gz)
if [ -e "${cli_zip[0]}" ]; then
  if command -v unzip >/dev/null; then unzip -q "${cli_zip[0]}" -d "$work/cli"
  else powershell.exe -NoProfile -Command "Expand-Archive -LiteralPath '$(cygpath -w "${cli_zip[0]}")' -DestinationPath '$(cygpath -w "$work/cli")'"
  fi || die "cannot extract $(basename "${cli_zip[0]}")"
elif [ -e "${cli_tgz[0]}" ]; then
  tar -xzf "${cli_tgz[0]}" -C "$work/cli" || die "cannot extract $(basename "${cli_tgz[0]}")"
else
  die "no sparrow-cli-$version-* archive in $dist"
fi
cli="$work/cli/sparrow$exe"
[ -x "$cli" ] || die "the CLI archive has no sparrow$exe"
got="$(version_of "$cli")" || die "the packaged CLI cannot run"
[ "$got" = "$version" ] || die "the packaged CLI says $got, expected $version"
checks+=("CLI $version")
# On macOS the ingest runs with an empty home folder and no network: a DuckDB extension that is not built in would
# otherwise load from this machine's ~/.duckdb, or be downloaded, and hide a failure on a clean or offline machine.
fresh=(env)
if [ "$(uname -s)" = "Darwin" ]; then
  mkdir -p "$work/home"
  fresh=(env HOME="$work/home" sandbox-exec -p '(version 1)(allow default)(deny network*)')
fi
"$cli" synth --scenario bec-aitm --collector hawk4 --out "$work/tree" >/dev/null || die "synth failed"
"${fresh[@]}" "$cli" ingest "$work/tree" --case "$work/case.duckdb" >/dev/null || die "ingest of the synthetic case failed"
checks+=("synthetic ingest")

# 3. The installer.
if [ -n "$exe" ]; then
  setup="$dist/Sparrow_${version}_x64-setup.exe"
  [ -e "$setup" ] || die "no $(basename "$setup") in $dist"
  if command -v 7z >/dev/null; then
    listing="$(7z l "$setup" | tr -d '\r')" || die "7z cannot read $(basename "$setup")"
    for f in sparrow-app.exe sparrow.exe sparrow-path.ps1; do
      printf '%s\n' "$listing" | awk '{print $NF}' | grep -qx "$f" || die "the installer does not hold $f"
    done
    7z e -y -o"$(cygpath -w "$work/setup")" "$setup" sparrow.exe >/dev/null || die "7z cannot extract sparrow.exe from $(basename "$setup")"
    got="$(version_of "$work/setup/sparrow.exe")" || die "the installer's CLI cannot run"
    [ "$got" = "$version" ] || die "the installer's CLI says $got, expected $version"
    checks+=("installer contents")
  else
    echo "smoke-test: 7z not found, installer contents not checked"
  fi
elif [ "$(uname -s)" = "Darwin" ]; then
  pkg="$dist/Sparrow-$version-macos-arm64.pkg"
  [ -e "$pkg" ] || die "no $(basename "$pkg") in $dist"
  pkgutil --expand-full "$pkg" "$work/pkg" >/dev/null || die "pkgutil cannot expand $(basename "$pkg")"
  payload="$work/pkg/sparrow.pkg/Payload"
  [ -d "$payload/Applications/Sparrow.app" ] || die "the package does not hold Applications/Sparrow.app"
  codesign --verify --deep --strict "$payload/Applications/Sparrow.app" || die "the packaged app's signature is not valid"
  [ -x "$work/pkg/sparrow.pkg/Scripts/postinstall" ] || die "the package has no postinstall"
  got="$(version_of "$payload/usr/local/bin/sparrow")" || die "the package's CLI cannot run"
  [ "$got" = "$version" ] || die "the package's CLI says $got, expected $version"
  cmp -s "$payload/usr/local/bin/sparrow" "$cli" || die "the CLI archive and the package hold different sparrow binaries"
  checks+=("installer contents")
  "$payload/Applications/Sparrow.app/Contents/MacOS/sparrow-app" >/dev/null 2>&1 &
  app=$!
  sleep 6
  kill -0 "$app" 2>/dev/null || die "the packaged app exited within 6 s"
  kill "$app"
  checks+=("app start")
fi

summary="$(printf '%s, ' "${checks[@]}")"
echo "smoke-test: passed (${summary%, })"
