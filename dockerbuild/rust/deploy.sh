#!/bin/sh
# Shared setup for a live installation. The existing gateway keeps running
# during compilation. Compose replaces it only after the operator confirms.
set -eu
fail() { printf '%s\n' "$*" >&2; exit 1; }
ysnp_bind_directory() {
    [ -n "$1" ] && [ -d "$1" ] && [ ! -L "$1" ] || fail 'Select an existing directory, not a symlink.'
    # A Docker operator may be able to mount a root-owned 0700 directory
    # without being able to enter it. Do not loosen permissions to resolve it.
    location=$(realpath -e -- "$1") || fail 'Cannot resolve the bind directory.'
    case "$location" in /|*:*|*'
'*) fail 'Invalid bind directory.' ;; esac
    printf '%s\n' "$location"
}
ysnp_project_files() {
    # Preserve Compose's selected files when appending one of our overlays.
    [ -z "${COMPOSE_FILE:-}" ] || return 0
    if [ -f .env ] || [ -n "${COMPOSE_ENV_FILES:-}" ]; then
        COMPOSE_FILE=$(docker compose config --environment | sed -n 's/^COMPOSE_FILE=//p')
    fi
    if [ -z "${COMPOSE_FILE:-}" ]; then
        COMPOSE_FILE=compose.yaml
        for override in compose.override.yaml compose.override.yml docker-compose.override.yml docker-compose.override.yaml; do
            if [ -f "$override" ]; then COMPOSE_FILE=$COMPOSE_FILE:$override; break; fi
        done
    fi
    export COMPOSE_FILE
}
ysnp_add_overlay() {
    ysnp_project_files
    case ":$COMPOSE_FILE:" in *:"$1":*) return ;; esac
    COMPOSE_FILE=$COMPOSE_FILE:$1
}
ysnp_preserve_ports() {
    # Pass a generated, in-memory Compose override on stdin. A bind to
    # loopback must never silently become a bind to every host interface.
    ports=$(docker inspect --type container --format '{{range $p,$bindings := .HostConfig.PortBindings}}{{range $bindings}}{{printf "%s %s %s\n" $p .HostPort .HostIp}}{{end}}{{end}}' "$existing") || return 1
    printf '%s\n' "$ports" | awk '
        function port(p) {return p ~ /^[0-9]+$/ && p > 0 && p <= 65535}
        NF == 0 {next}
        {
            if (NF < 2 || NF > 3 || split($1, parts, "/") != 2 || !port(parts[1]) ||
                parts[2] !~ /^(tcp|udp)$/ || !port($2) || $3 ~ /[^0-9a-fA-F.:]/ ||
                ($3 && !index($3, ":") && $3 !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)) exit 1
            addr = $3 == "" ? "" : (index($3, ":") ? "[" $3 "]:" : $3 ":")
            entries = entries "\n      - \"" addr $2 ":" $1 "\""
            if (parts[2] == "tcp" && !(parts[1] in public)) public[parts[1]] = $2
        }
        END {
            print "services:\n  ysnp:\n    ports: !override" (entries ? entries : " []")
            if (public[80] || public[443] || public[82]) {
                print "    environment:"
                if (public[80]) print "      YSNP_HTTP_PUBLIC_PORT: \"${YSNP_HTTP_PUBLIC_PORT:-" public[80] "}\""
                if (public[443]) print "      YSNP_HTTPS_PUBLIC_PORT: \"${YSNP_HTTPS_PUBLIC_PORT:-" public[443] "}\""
                if (public[82]) print "      YSNP_METRICS_PUBLIC_PORT: \"${YSNP_METRICS_PUBLIC_PORT:-" public[82] "}\""
            }
        }'
}
# Compose still reports the former service as an orphan of this project.
# Match only those two names and refuse to guess between multiple installations.
ysnp_existing() {
    rows=$(docker compose ps --all --orphans=true --no-trunc --format '{{.Service}} {{.ID}}') || return 1
    printf '%s\n' "$rows" | awk '
        $1 == "ysnp" || $1 == "gate" {
            if (++found != 1 || NF != 2 || length($2) != 64 || $2 ~ /[^0-9a-f]/) exit 1
            print $1, $2
        }'
}
ysnp_compose() {
    if [ -n "$bindings" ]; then
        printf '%s\n' "$bindings" | COMPOSE_FILE="${COMPOSE_FILE}:-" docker compose "$@"
    else
        docker compose "$@"
    fi
}
ysnp_keep_secret() {
    # Inspect only the mount description. No token contents enter the shell.
    mounted=$(docker inspect --type container --format '{{range .Mounts}}{{if eq .Destination "/run/secrets/'"$1"'"}}{{.Type}} {{.RW}} {{.Source}}{{end}}{{end}}' "$existing") || return 1
    case "$mounted" in
        '') return 0 ;;
        'bind false /'*) source=${mounted#bind false } ;;
        *) fail 'Unexpected mounted secret. Retain the original read-only file.' ;;
    esac
    [ -f "$source" ] && [ ! -L "$source" ] || fail 'A mounted secret is unavailable.'
    case "$1" in
        metrics_token)
            export YSNP_METRICS_TOKEN_PATH="$source"
            ysnp_add_overlay compose.monitoring.yaml ;;
        ysnp_github_token)
            export YSNP_GITHUB_TOKEN_PATH="$source"
            ysnp_add_overlay compose.github.yaml ;;
    esac
}
action=$1
shift
case "$action" in install|restart|rebuild) ;; *) exit 2 ;; esac
yes=0
host=0
volume=0
compose_ports=0
bindings=''
selected=''
migration=''
while [ "$#" -gt 0 ]; do
    case "$1" in
        --yes) yes=1 ;;
        --host) host=1 ;;
        --compose-ports) [ "$action" = rebuild ] || fail 'New port mappings require an image rebuild.'; compose_ports=1 ;;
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
export COMPOSE_REMOVE_ORPHANS=0 YSNP_IMAGE=ysnp:local YSNP_RUST_IMAGE=ysnp:local
services=$(docker compose config --services) || fail 'Check Compose files. Rename gate to ysnp in local service overrides.'
if printf '%s\n' "$services" | grep -Fxq gate || ! printf '%s\n' "$services" | grep -Fxq ysnp; then
    fail 'Rename gate to ysnp in local Compose files before continuing.'
fi
previous=$(ysnp_existing) || fail 'Cannot identify one installation. Check docker compose ps --all for gate and ysnp.'
service=${previous%% *}
existing=${previous#* }
if [ -n "$existing" ]; then
    oneoff=$(docker inspect --type container --format '{{index .Config.Labels "com.docker.compose.oneoff"}}' "$existing")
    case "$oneoff" in False|false) ;; *) fail 'Refusing to replace a one-off container.' ;; esac
fi
case "$action" in
    install)
        [ -z "$existing" ] || fail 'An installation already exists in this project. Use ./upgrade.sh.'
        if [ -z "$selected" ] && [ "$volume" = 0 ] && [ -L ./data ]; then fail 'Refusing a symbolic link for ./data.'; fi ;;
    restart)
        [ -n "$existing" ] || fail 'No ysnp container in this project.'
        [ "$service" = ysnp ] || fail 'Run ./upgrade.sh once to migrate gate to ysnp before using --restart.'
        [ -z "$selected$migration" ] && [ "$host$volume" = 00 ] || fail 'A restart preserves all mounts and ports. Use --rebuild-image to change them.' ;;
    rebuild)
        [ -n "$existing" ] || fail 'No ysnp container in this project. Use ./install.sh first.'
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
        if [ "$network" = host ]; then host=1; fi
        ysnp_keep_secret metrics_token
        ysnp_keep_secret ysnp_github_token
        if [ "$host$compose_ports" = 00 ]; then
            bindings=$(ysnp_preserve_ports) || fail 'Unable to preserve port bindings. Check the current container.'
            ysnp_project_files
        fi ;;
esac
if [ "$volume" = 1 ]; then ysnp_add_overlay compose.volume.yaml; fi
if [ "$host" = 1 ]; then ysnp_add_overlay compose.host.yaml; fi
if [ -n "$selected" ]; then
    [ "$selected" != / ] && [ -d "$selected" ] && [ ! -L "$selected" ] || fail 'Data directory unavailable.'
    export YSNP_DATA_DIR="$selected"
    ysnp_add_overlay compose.data.yaml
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
    if [ "$service" = gate ]; then
        echo 'This replaces gate with ysnp in the same project and preserves the data mount.'
    fi
    printf 'Type yes to restart ysnp: '
    IFS= read -r answer && [ "$answer" = yes ] || fail 'Container left unchanged.'
fi
current=$(ysnp_existing) || fail 'Cannot identify the original container.'
[ "$current" = "$previous" ] || fail 'The container changed during preparation.'
case "$action" in
    install) docker compose up -d --no-deps --no-build --pull never --no-recreate ysnp ;;
    restart) docker compose restart --no-deps ysnp ;;
    rebuild)
        if [ "$service" = gate ]; then
            # Prepare without starting a second writer. Stop and retire only
            # the previous project container, never other orphans or volumes.
            export COMPOSE_IGNORE_ORPHANS=1
            ysnp_compose up --no-start --no-deps --no-build --pull never --no-recreate ysnp
            docker stop "$existing" >/dev/null
            docker compose start ysnp || fail 'Start failed. The previous gate container is stopped and its data retained. Check docker compose ps --all.'
            docker rm "$existing" >/dev/null
        else
            ysnp_compose up -d --no-deps --no-build --pull never --force-recreate ysnp
        fi ;;
esac
docker compose ps ysnp
echo 'Use docker compose logs --tail 30 ysnp in a private terminal to verify the management TLS fingerprint.'
echo 'Use the published management port shown above (default https://SERVER-IP:81) from a trusted network.'
echo 'Sign in with an existing management account.'
echo 'Only for a new installation, issue a single-use token in a private terminal. It expires in 10 minutes.'
echo 'docker compose exec ysnp /usr/local/bin/ysnp-management setup-token'
echo 'Reuse the same Compose overlays and data directory when recreating the service.'
