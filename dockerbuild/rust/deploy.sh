#!/bin/sh
# Shared setup for a live installation. The existing gateway keeps running
# during compilation. Compose replaces it only after the operator confirms.
set -eu
fail() { printf '%s\n' "$*" >&2; exit 1; }
ysnp_bind_directory() {
    [ -n "$1" ] && [ -d "$1" ] && [ ! -L "$1" ] || fail 'Select an existing directory, not a symlink.'
    location=$(CDPATH= cd -P -- "$1" && pwd -P)
    case "$location" in /|*:*|*'
'*) fail 'Invalid bind directory.' ;; esac
    printf '%s\n' "$location"
}
ysnp_add_overlay() {
    case ":${COMPOSE_FILE:-}:" in *:"$1":*) return ;; esac
    COMPOSE_FILE=${COMPOSE_FILE:-compose.yaml}:$1
    export COMPOSE_FILE
}
action=$1
shift
case "$action" in install|restart|rebuild) ;; *) exit 2 ;; esac
yes=0
host=0
volume=0
selected=''
migration=''
while [ "$#" -gt 0 ]; do
    case "$1" in
        --yes) yes=1 ;;
        --host) host=1 ;;
        --volume) [ -z "$selected" ] || fail 'Choose a single data mount.'; volume=1 ;;
        --manage-data)
            [ "$#" -ge 2 ] && [ -z "$selected" ] && [ "$volume" = 0 ] || fail 'Specify one private data directory.'
            selected=$(ysnp_bind_directory "$2"); shift ;;
        --migration)
            [ "$#" -ge 2 ] && [ -z "$migration" ] || fail 'Specify one NPM snapshot.'
            migration=$(ysnp_bind_directory "$2"); shift ;;
        *) fail 'Unknown option. Use --help for available options.' ;;
    esac
    shift
done
cd -P -- "$(dirname -- "$0")/../.."
export COMPOSE_REMOVE_ORPHANS=0 YSNP_IMAGE=ysnp-rust-gate:local YSNP_RUST_IMAGE=ysnp-rust-gate:local
existing=$(docker compose ps --all --quiet gate)
case "$action" in
    install)
        [ -z "$existing" ] || fail 'A gate container already exists in this project. Use ./upgrade.sh.'
        if [ -z "$selected" ] && [ "$volume" = 0 ] && [ -L ./data ]; then fail 'Refusing a symbolic link for ./data.'; fi ;;
    restart)
        [ -n "$existing" ] || fail 'No gate container in this project.'
        [ -z "$selected$migration" ] && [ "$host$volume" = 00 ] || fail 'A restart preserves all mounts and ports. Use --rebuild-image to change them.' ;;
    rebuild)
        [ -n "$existing" ] || fail 'No gate container in this project. Use ./install.sh first.'
        # Recover only mount and network metadata, never environment secrets.
        mount=$(docker inspect --type container --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Type}} {{.RW}} {{if eq .Type "volume"}}{{.Name}}{{else}}{{.Source}}{{end}}{{end}}{{end}}' "$existing")
        case "$mount" in
            'bind true /'*)
                [ "$volume" = 0 ] || fail 'An existing data bind must be preserved.'
                bound=${mount#bind true }
                [ -z "$selected" ] || [ "$selected" = "$bound" ] || fail 'A rebuild cannot change the active data directory.'
                selected=$bound ;;
            'volume true '*)
                [ -z "$selected" ] || fail 'An existing named volume must be preserved.'
                YSNP_DATA_VOLUME=${mount#volume true }
                case "$YSNP_DATA_VOLUME" in ''|*[!A-Za-z0-9._-]*) fail 'Unexpected data volume.' ;; esac
                export YSNP_DATA_VOLUME
                volume=1 ;;
            *) fail 'Expected an existing writable /data mount. Refusing to switch installations.' ;;
        esac
        old=$(docker inspect --type container --format '{{range .Mounts}}{{if eq .Destination "/migration"}}{{.Type}} {{.RW}} {{.Source}}{{end}}{{end}}' "$existing")
        case "$old" in
            '') ;;
            'bind false /'*) [ -n "$migration" ] || migration=${old#bind false } ;;
            *) fail 'Unexpected migration mount.' ;;
        esac
        network=$(docker inspect --type container --format '{{.HostConfig.NetworkMode}}' "$existing")
        if [ "$network" = host ]; then host=1; fi ;;
esac
if [ "$volume" = 1 ]; then ysnp_add_overlay compose.volume.yaml; fi
if [ "$host" = 1 ]; then ysnp_add_overlay compose.host.yaml; fi
if [ -n "$selected" ]; then
    [ "$selected" != / ] && [ -d "$selected" ] && [ ! -L "$selected" ] || fail 'Data directory unavailable.'
    export YSNP_DATA_DIR="$selected"
fi
if [ -n "$migration" ]; then
    data=${selected:-$PWD/data}
    [ -d "$migration" ] && [ ! -L "$migration" ] && [ "$migration" != / ] || fail 'NPM snapshot unavailable.'
    case "$migration/" in "$data/"*) fail 'The NPM source must be outside /data.' ;; esac
    case "$data/" in "$migration/"*) fail 'Keep /data outside the NPM source.' ;; esac
    export YSNP_NPM_DIR="$migration"
    ysnp_add_overlay compose.migration.yaml
fi
if [ "$action" != restart ]; then
    printf '%s\n' 'Building the local Rust gateway at a maximum of 50% Docker CPU capacity.'
    sh dockerbuild/rust/build.sh
fi
if [ "$action" != install ] && [ "$yes" != 1 ]; then
    echo 'Active clients will disconnect. Keep a private backup and wait for certificate operations to finish.'
    printf 'Type yes to restart gate: '
    IFS= read -r answer && [ "$answer" = yes ] || fail 'Container left unchanged.'
fi
current=$(docker compose ps --all --quiet gate)
[ "$current" = "$existing" ] || fail 'The gate container changed during preparation.'
case "$action" in
    install) docker compose up -d --no-deps --no-build --pull never --no-recreate gate ;;
    restart) docker compose restart --no-deps gate ;;
    rebuild) docker compose up -d --no-deps --no-build --pull never --force-recreate gate ;;
esac
docker compose ps gate
echo 'Use docker compose logs --tail 30 gate in a private terminal to verify the management TLS fingerprint.'
echo 'Open https://SERVER-IP:81 from a trusted network. Sign in with an existing management account.'
echo 'Only for a new installation, issue a single-use token in a private terminal. It expires in 10 minutes.'
echo 'docker compose exec gate /usr/local/bin/ysnp-management setup-token'
echo 'Reuse the same Compose overlays and data directory when recreating the service.'
