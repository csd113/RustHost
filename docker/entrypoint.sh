#!/bin/sh
# An empty bind mount hides the settings in the image. The general defaults
# listen on loopback, which nothing outside the container can reach, so start
# from the container settings instead. Existing files are never changed.
set -eu
if [ "$*" = "--data-dir /data --headless" ] && [ ! -e /data/settings.toml ]; then
  if ! { mkdir -p /data/site &&
    cp /usr/local/share/rusthost/settings.toml /data/settings.toml.new &&
    mv /data/settings.toml.new /data/settings.toml; }; then
    echo "Cannot set up /data. It must be writable by UID $(id -u)." >&2
    exit 1
  fi
fi
exec rusthost-cli "$@"
