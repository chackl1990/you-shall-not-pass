#!/bin/sh
# Preserve the original command for existing installations.
set -eu
exec "$(dirname -- "$0")/upgrade.sh" "$@"
