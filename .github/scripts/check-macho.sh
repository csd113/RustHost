#!/usr/bin/env bash
# Inspect a macOS binary's architecture and minimum macOS version without running it.
# Usage: check-macho.sh <binary> <arm64|x86_64>
set -euo pipefail

binary=$1
arch=$2
# The oldest systems RustHost supports. A newer runner or SDK must not raise them.
case $arch in
  arm64) minimum=11.0 ;;
  x86_64) minimum=10.12 ;;
  *) echo "Unknown architecture '$arch'" >&2; exit 1 ;;
esac

file "$binary"
actual_arch=$(lipo -archs "$binary")
actual_minimum=$(otool -l "$binary" | awk '
  $1 == "cmd" { version = ($2 == "LC_BUILD_VERSION" || $2 == "LC_VERSION_MIN_MACOSX") }
  version && ($1 == "minos" || $1 == "version") { print $2; version = 0 }')

echo "Architecture: $actual_arch; minimum macOS: $actual_minimum (expected $arch, $minimum)"
[ "$actual_arch" = "$arch" ] && [ "$actual_minimum" = "$minimum" ]
