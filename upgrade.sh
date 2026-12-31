#!/bin/sh
# Rebuild with the same Compose project, or stage a signed application release.
set -eu
base=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd -P)
case ${1:-} in
    --preview) shift; exec "$base/dockerbuild/rust/preview-upgrade.sh" "$@" ;;
    --help|-h)
        echo 'Usage: ./upgrade.sh [--rebuild-image | --restart] [--migration DIR] [--host] [--compose-ports] [--yes]'
        echo '       ./upgrade.sh release | prerelease | custom TAG'
        echo 'Default: rebuild the local image at 50% CPU and preserve /data and port bindings.'
        echo 'Use --compose-ports to replace port bindings with the current Compose configuration.'
        echo 'Explicit release channels only stage signed binaries. Restart to activate.'
        echo 'Use --preview for an existing isolated preview.'
        exit 0 ;;
esac
if [ "${YSNP_PREVIEW:-0}" = 1 ]; then exec "$base/dockerbuild/rust/preview-upgrade.sh" "$@"; fi
case ${1:-} in
    release|prerelease|custom)
        case "$1" in
            custom)
                [ "$#" -eq 2 ] && [ "${#2}" -le 128 ] || exit 2
                case "$2" in ''|[!A-Za-z0-9]*|*[!A-Za-z0-9._+-]*|*..*|*.|*.lock) echo 'Invalid release tag.' >&2; exit 2 ;; esac ;;
            *) [ "$#" -eq 1 ] || exit 2 ;;
        esac
        cd "$base"
        docker compose exec -T --user 0:0 ysnp /usr/local/bin/ysnp-supervisor update stage "$@"
        echo 'Use ./upgrade.sh --restart when ready to activate this release.' ;;
    --restart) shift; exec sh "$base/dockerbuild/rust/deploy.sh" restart "$@" ;;
    --rebuild-image) shift; exec sh "$base/dockerbuild/rust/deploy.sh" rebuild "$@" ;;
    ''|-*) exec sh "$base/dockerbuild/rust/deploy.sh" rebuild "$@" ;;
    *) echo 'Choose release, prerelease or custom TAG.' >&2; exit 2 ;;
esac
