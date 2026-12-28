#!/usr/bin/env bash
# Verify one release binary and write its ZIP to dist/.
# Needs RELEASE_TAG and RUSTHOST_GIT_COMMIT. Usage: package.sh <target>
set -euo pipefail

target=$1
exe=""
case $target in
  aarch64-apple-darwin) suffix=apple-silicon ;;
  x86_64-apple-darwin) suffix=macos-intel ;;
  x86_64-unknown-linux-gnu) suffix=linux-x86_64 ;;
  aarch64-unknown-linux-gnu) suffix=linux-arm64 ;;
  x86_64-pc-windows-msvc) suffix=windows-x86_64; exe=.exe ;;
  *) echo "Unknown release target '$target'" >&2; exit 1 ;;
esac
scripts=$(dirname "$0")
binary="target/$target/release/rusthost-engine$exe"
name="rusthost-engine-$RELEASE_TAG-$suffix"
root="dist/package/$name"

# zip updates an existing archive and keeps old entries. Neither the staging
# folder nor the ZIP may carry private files over from a previous build.
for output in "$root" "dist/$name.zip"; do
  if [[ -e "$output" || -L "$output" ]]; then
    echo "Refusing to reuse $output. Package into a clean directory." >&2
    exit 1
  fi
done

# Cross-compiled binaries cannot run here, so look for the embedded build details.
for value in "${RELEASE_TAG#v}" "$RUSTHOST_GIT_COMMIT" "$target"; do
  if ! grep -aFq "$value" "$binary"; then
    echo "$binary does not contain '$value'" >&2
    exit 1
  fi
done
case $target in
  aarch64-apple-darwin) "$scripts/check-macho.sh" "$binary" arm64 ;;
  x86_64-apple-darwin) "$scripts/check-macho.sh" "$binary" x86_64 ;;
esac
if rustc -vV | tr -d '\r' | grep -Fxq "host: $target"; then
  "$scripts/smoke.sh" "$binary"
else
  echo "$target is cross-compiled: inspected, not executed"
fi

mkdir -p "$root/docs"
cp "$binary" README.md LICENSE "$root/"
cp -R docs/images "$root/docs/"
if [ -n "$exe" ]; then
  ROOT="$root" ARCHIVE="dist/$name.zip" pwsh -NoLogo -NoProfile -Command \
    'Compress-Archive -Path (Join-Path $env:ROOT "*") -DestinationPath $env:ARCHIVE -CompressionLevel Optimal'
else
  chmod 0755 "$root/rusthost-engine"
  (cd dist/package && zip -qr -9 "../$name.zip" "$name")
fi
echo "Packaged dist/$name.zip"
