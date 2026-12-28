#!/usr/bin/env bash
# Check that this commit can be released, and write its changelog entry to a file.
# On a tag, the tag must match Cargo.toml and point to a commit on main.
# Usage: release-metadata.sh <notes-output-file>
set -euo pipefail

notes=$1
version=$(sed -n '/^\[package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' Cargo.toml)
tag="v$version"
commit=$(git rev-parse HEAD)

if ! [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "Cargo.toml version '$version' is not a release version" >&2
  exit 1
fi

if [ "${GITHUB_REF_TYPE:-}" = tag ]; then
  if [ "$GITHUB_REF_NAME" != "$tag" ]; then
    echo "Tag '$GITHUB_REF_NAME' does not match Cargo.toml version '$version'" >&2
    exit 1
  fi
  if ! git merge-base --is-ancestor "$commit" origin/main; then
    echo "Tagged commit $commit is not on main" >&2
    exit 1
  fi
fi

# Take the entry's body, without its heading, surrounding blank lines or rule.
awk -v heading="## [$tag]" '
  /^## / { found = index($0, heading) == 1; next }
  found && /^---$/ { next }
  found && (NF || started) { started = 1; blank = NF ? blank : blank "\n" }
  found && NF { printf "%s%s\n", blank, $0; blank = "" }
' CHANGELOG.md > "$notes"
if [ ! -s "$notes" ]; then
  echo "CHANGELOG.md has no entry for $tag" >&2
  exit 1
fi

echo "Release $tag from $commit"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  { echo "tag=$tag"; echo "commit=${commit:0:12}"; } >> "$GITHUB_OUTPUT"
fi
