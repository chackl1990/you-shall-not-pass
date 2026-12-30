#!/bin/sh
# Install the Rust gateway from a trusted checkout.
set -eu
base=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd -P)
case ${1:-} in
    --preview) shift; exec "$base/dockerbuild/rust/preview-install.sh" "$@" ;;
    --data) exec "$base/dockerbuild/rust/preview-install.sh" "$@" ;;
    --help|-h)
        echo 'Usage: ./install.sh [--manage-data DIR | --volume] [--migration DIR] [--host]'
        echo 'Default: bridge networking and writable ./data. Take an offline backup before migrating an existing installation.'
        echo 'Use --manage-data /data for an existing writable host directory. Stop the previous container first.'
        echo '       ./install.sh --preview [--data DIR] for an isolated local preview.'
        exit 0 ;;
esac
if [ "${YSNP_PREVIEW:-0}" = 1 ]; then exec "$base/dockerbuild/rust/preview-install.sh" "$@"; fi
exec sh "$base/dockerbuild/rust/deploy.sh" install "$@"
