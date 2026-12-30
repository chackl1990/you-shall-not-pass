#!/bin/sh
# Normal updates stage verified binaries. Only --rebuild-image builds locally.
set -eu
usage() {
    echo 'Usage: ./upgrade.sh [release | prerelease | custom TAG]'
    echo '       ./upgrade.sh --restart'
    echo '       ./upgrade.sh --rebuild-image [--data DIR | --manage-data DIR] [--migration DIR]'
    echo 'Only --rebuild-image builds locally, capped at 50% of Docker CPU capacity.'
    echo 'Rebuilds retain private routing unless YSNP_RUST_ROUTING=0, 1 or test is specified. Restart cannot change it.'
    echo 'Without a channel, use the saved channel (default release). Staging does not restart the preview.'
}
case ${1:-} in
    -h|--help) usage; exit 0 ;;
    --rebuild-image|--restart) exec "$(dirname -- "$0")/preview-install.sh" "$@" ;;
    release|prerelease) [ "$#" -eq 1 ] || { usage >&2; exit 2; } ;;
    custom)
        [ "$#" -eq 2 ] && [ "${#2}" -le 128 ] || { usage >&2; exit 2; }
        case "$2" in
            ''|[!A-Za-z0-9]*|*[!A-Za-z0-9._+-]*|*..*|*.|*.lock) echo 'Invalid release tag.' >&2; exit 2 ;;
        esac ;;
    '') [ "$#" -eq 0 ] || { usage >&2; exit 2; } ;;
    *) usage >&2; exit 2 ;;
esac
case ${YSNP_RUST_ROUTING-0} in
    0|1|test) ;;
    *) echo 'YSNP_RUST_ROUTING must be 0, 1 or test.' >&2; exit 2 ;;
esac
cd -P -- "$(dirname -- "$0")/../.."
unset YSNP_RUST_IMAGE COMPOSE_FILE COMPOSE_ENV_FILES COMPOSE_PROJECT_NAME COMPOSE_PROFILES
export COMPOSE_DISABLE_ENV_FILE=1 COMPOSE_REMOVE_ORPHANS=0
compose() { docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml "$@"; }
running=$(compose ps --status running --quiet angie)
[ -n "$running" ] || { echo 'No running Rust preview. Use ./install.sh first.' >&2; exit 1; }
compose exec -T --user 0:0 angie /usr/local/bin/ysnp-supervisor update stage "$@"
echo 'No service restarted. Use ./upgrade.sh --restart to activate the selection after checking it.'
