#!/usr/bin/env bash
# Buildx reports the native and binfmt-enabled emulated platforms together.
set -euo pipefail
platforms=${1:?No Buildx platforms reported}
for arch in amd64 arm64; do
  if ! tr ',' '\n' <<< "$platforms" | grep -Eq "^[[:space:]]*linux/$arch(/v[0-9]+)?[*]?[[:space:]]*$"; then
    echo "Missing linux/$arch in the Buildx builder ($platforms)" >&2
    exit 1
  fi
done
printf 'Builder platforms: %s\n' "$platforms"
