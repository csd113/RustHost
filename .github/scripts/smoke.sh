#!/usr/bin/env bash
# Run a native binary: check its version, then serve the sample site and fetch a page.
# Usage: smoke.sh <binary>
set -euo pipefail

binary=$1
port=18080
site=docs/fixtures/html_stress
version=$(sed -n '/^\[package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' Cargo.toml)

output=$("$binary" --version)
echo "$output"
grep -Fxq "RustHost $version" <<< "$(tr -d '\r' <<< "$output")"

work=$(mktemp -d)
"$binary" --serve "$site" --port "$port" --no-tor --headless > "$work/server.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; rm -rf "$work"' EXIT

for _ in {1..30}; do
  if curl --fail --silent --max-time 5 --output "$work/page.html" "http://127.0.0.1:$port/"; then
    # The process must still be ours, and the page must match the file on disk.
    kill -0 "$server"
    cmp "$work/page.html" "$site/index.html"
    echo "Served the sample site on $(uname -sm)"
    exit 0
  fi
  sleep 1
done
echo "The server did not answer" >&2
cat "$work/server.log" >&2
exit 1
