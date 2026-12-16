#!/usr/bin/env bash
# Builds one self-contained release archive into dist/, named from the csproj <Version>.
# Used by .github/workflows/ci-cd.yml and by hand: scripts/package-release.sh linux-arm
set -euo pipefail
cd "$(dirname "$0")/.."

rid="${1:?usage: scripts/package-release.sh <linux-x64|linux-arm64|linux-arm|win-x64>}"
version=$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' ProtocolScannerIndustrial.csproj)
[[ -n $version ]] || { echo "no <Version> found in ProtocolScannerIndustrial.csproj" >&2; exit 1; }

single_file=(-p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true)
case "$rid" in
  linux-x64) extra=("${single_file[@]}") ;;
  # Raspberry Pi OS Lite often lacks libicu, so ARM builds skip ICU.
  linux-arm64 | linux-arm) extra=("${single_file[@]}" -p:InvariantGlobalization=true) ;;
  # Windows ships as a folder: the single-file exe did not start under Wine (LEDGER 2026-12-15).
  win-x64) extra=() ;;
  *) echo "unknown RID '$rid', expected linux-x64, linux-arm64, linux-arm or win-x64" >&2; exit 2 ;;
esac

name="ProtocolScannerIndustrial-$rid"
rm -rf "dist/$name"
dotnet publish ProtocolScannerIndustrial.csproj -c Release -r "$rid" --self-contained true \
  -p:DebugType=none "${extra[@]}" -o "dist/$name"

cd dist
archive="ProtocolScannerIndustrial-$version-$rid"
if [[ $rid == win-* ]]; then
  rm -f "$archive.zip" && zip -qr "$archive.zip" "$name" && echo "dist/$archive.zip"
else
  tar -czf "$archive.tar.gz" "$name" && echo "dist/$archive.tar.gz"
fi
