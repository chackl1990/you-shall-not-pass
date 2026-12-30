#!/bin/sh
# Rust preview only. Never invoke the production project's Compose file.
set -eu
fail() { printf '%s\n' "$*" >&2; exit 1; }
usage() {
    echo 'Usage: ./install.sh [--data DIR | --manage-data DIR] [--migration DIR]'
    echo 'Build the Rust preview at 50% of Docker CPU capacity. Existing ./data is read-only.'
    echo 'Use --manage-data for a private writable installation and --migration for a read-only NPM snapshot.'
    echo 'Set YSNP_RUST_ROUTING=1 to enable private loopback routing with a read-only data copy. Default 0.'
    echo 'YSNP_RUST_ROUTING=test also publishes HTTP/HTTPS on Docker host loopback only, requiring a complete plan.'
    echo 'YSNP_RUST_METRICS=1 requests a protected local scrape on port 8182 (default 0).'
    echo 'Use ./upgrade.sh --rebuild-image to rebuild an installed preview.'
}

action=install
case ${1:-} in
    --help|-h) usage; exit 0 ;;
    --rebuild-image|--restart) action=$1; shift ;;
esac
case ${YSNP_RUST_ROUTING-0} in
    0|1|test) ;;
    *) fail 'YSNP_RUST_ROUTING must be 0, 1 or test.' ;;
esac
case ${YSNP_RUST_METRICS-0} in
    0|1) ;;
    *) fail 'YSNP_RUST_METRICS must be 0 or 1.' ;;
esac
source_dir=''
mount=''
managed=0
migration=''
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] && [ -n "$2" ] && [ "$action" != --restart ] || { usage >&2; exit 2; }
    case "$2" in
        /*) dir=$2 ;;
        *) dir=$PWD/$2 ;;
    esac
    case "$1" in
        --data|--manage-data)
            [ -z "$source_dir" ] || fail 'Choose a single data directory.'
            source_dir=$dir
            if [ "$1" = --manage-data ]; then managed=1; fi ;;
        --migration)
            [ -z "$migration" ] || fail 'Choose a single NPM snapshot.'
            migration=$dir ;;
        *) usage >&2; exit 2 ;;
    esac
    shift 2
done
cd -P -- "$(dirname -- "$0")"
unset YSNP_RUST_IMAGE COMPOSE_FILE COMPOSE_ENV_FILES COMPOSE_PROJECT_NAME COMPOSE_PROFILES YSNP_RUST_DATA YSNP_RUST_MIGRATION YSNP_RUST_READ_ONLY
export COMPOSE_DISABLE_ENV_FILE=1 COMPOSE_REMOVE_ORPHANS=0
compose() {
    if [ "${YSNP_RUST_METRICS-0}" = 1 ]; then
        set -- -f dockerbuild/rust/test-metrics.yaml "$@"
    fi
    if [ "${YSNP_RUST_ROUTING-0}" = test ]; then
        set -- -f dockerbuild/rust/test-host.yaml "$@"
    fi
    if [ -n "${YSNP_RUST_MIGRATION:-}" ]; then
        set -- -f dockerbuild/rust/migration.yaml "$@"
    fi
    if [ -n "${YSNP_RUST_DATA:-}" ]; then
        set -- -f dockerbuild/rust/install-data.yaml "$@"
    fi
    docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml "$@"
}

yellow='' red='' reset=''
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    yellow=$(printf '\033[33m')
    red=$(printf '\033[31m')
    reset=$(printf '\033[0m')
fi

existing=$(compose ps --all --quiet angie)
if [ "$action" = install ]; then
    [ -z "$existing" ] || fail 'The Rust preview already exists. Use ./upgrade.sh.'
    export YSNP_RUST_ROUTING="${YSNP_RUST_ROUTING-0}" YSNP_RUST_METRICS="${YSNP_RUST_METRICS-0}"
    if [ -z "$source_dir" ] && { [ -e ./data ] || [ -L ./data ]; }; then
        source_dir=$PWD/data
    fi
else
    [ -n "$existing" ] || fail 'No Rust preview. Use ./install.sh first.'
    # Inspect only this setting. Never expose the rest of the environment.
    # An absent setting on an older preview means private routing was off.
    installed=$(docker inspect --type container --format '{{range .Config.Env}}{{if eq (index (split . "=") 0) "YSNP_RUST_ROUTING"}}{{if eq . "YSNP_RUST_ROUTING=1"}}1{{else if eq . "YSNP_RUST_ROUTING=0"}}0{{else if eq . "YSNP_RUST_ROUTING=test"}}test{{else}}invalid{{end}}{{end}}{{end}}' "$existing")
    metrics=$(docker inspect --type container --format '{{range .Config.Env}}{{if eq (index (split . "=") 0) "YSNP_RUST_METRICS"}}{{if eq . "YSNP_RUST_METRICS=1"}}1{{else if eq . "YSNP_RUST_METRICS=0"}}0{{else}}invalid{{end}}{{end}}{{end}}' "$existing")
    case "$metrics" in
        '') metrics=0 ;;
        0|1) ;;
        *) fail 'Invalid or duplicate metrics setting in the installed preview.' ;;
    esac
    export YSNP_RUST_METRICS="${YSNP_RUST_METRICS-$metrics}"
    if [ "$action" = --restart ] && [ "$YSNP_RUST_METRICS" != "$metrics" ]; then
        fail 'A restart preserves metrics. Rebuild to change YSNP_RUST_METRICS.'
    fi
    case "$installed" in
        '') installed=0 ;;
        0|1|test) ;;
        *) fail 'Invalid or duplicate routing setting in the installed preview.' ;;
    esac
    export YSNP_RUST_ROUTING="${YSNP_RUST_ROUTING-$installed}"
    if [ "$action" = --restart ] && [ "$YSNP_RUST_ROUTING" != "$installed" ]; then
        fail 'A restart preserves routing. Use ./upgrade.sh --rebuild-image to change YSNP_RUST_ROUTING.'
    fi
    # Recover the exact bind from the running container rather than assuming
    # a new checkout uses the same data. An active APK override needs review.
    mount=$(docker inspect --type container --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Type}} {{.RW}} {{.Source}}{{end}}{{end}}' "$existing")
    case "$mount" in
        '') ;;
        'bind false /'*|'bind true /'*)
            [ -z "$source_dir" ] || fail 'The installed preview already has a data bind. Omit --data to preserve it.'
            case "$mount" in
                'bind true /'*) managed=1; source_dir=${mount#bind true } ;;
                *) source_dir=${mount#bind false } ;;
            esac
            ;;
        *) fail 'Unexpected /data mount. Refusing to change this preview.' ;;
    esac
    npm_mount=$(docker inspect --type container --format '{{range .Mounts}}{{if eq .Destination "/migration"}}{{.Type}} {{.RW}} {{.Source}}{{end}}{{end}}' "$existing")
    case "$npm_mount" in
        '') ;;
        'bind false /'*)
            [ -z "$migration" ] || fail 'This installation already has a migration mount.'
            migration=${npm_mount#bind false } ;;
        *) fail 'Unexpected /migration mount.' ;;
    esac
    if [ "$action" = --rebuild-image ]; then
        patch=$(docker inspect --type container --format '{{range .Mounts}}{{if eq .Destination "/opt/angie/usr/sbin"}}patched{{end}}{{end}}' "$existing")
        [ -z "$patch" ] || fail 'An Angie override is mounted. Rebuild with the reviewed override configuration to preserve the patch.'
    fi
fi

if [ -n "$source_dir" ]; then
    [ -d "$source_dir" ] && [ ! -L "$source_dir" ] || fail 'Expected an existing data directory, not a symlink.'
    source_dir=$(cd -P -- "$source_dir" && pwd -P)
    [ "$source_dir" != / ] || fail 'The root directory is not a data directory.'
    if [ "$managed" = 1 ]; then
        export YSNP_RUST_READ_ONLY=false
        echo 'Writable installation. Stop the old gateway and keep a verified independent backup.'
    fi
    first=$(find "$source_dir" -mindepth 1 -maxdepth 1 -print -quit)
    if [ -n "$first" ]; then
        db=$source_dir/gate.sqlite
        for file in "$db" "$source_dir/master.key"; do
            [ -f "$file" ] && [ -s "$file" ] && [ ! -L "$file" ] || fail 'Non-empty data requires regular gate.sqlite and master.key files.'
        done
        for file in "$db-wal" "$db-shm" "$db-journal"; do
            [ ! -L "$file" ] && { [ ! -e "$file" ] || [ -f "$file" ]; } || fail 'Invalid SQLite sidecar.'
        done
        [ ! -s "$db-journal" ] || fail 'Rollback journal present. Use a consistent SQLite backup.'
        if [ -e "$db-wal" ] || [ -e "$db-shm" ]; then
            [ -f "$db-wal" ] && [ -s "$db-shm" ] || fail 'An active WAL needs both sidecars. Use a consistent SQLite backup.'
        fi
        export YSNP_RUST_DATA="$source_dir"
        if [ "$managed" = 0 ]; then echo 'Existing data will be mounted read-only. No migration or writes.'; fi
    elif [ "$YSNP_RUST_ROUTING" != 0 ]; then
        fail 'Private routing requires a non-empty data copy.'
    elif [ -n "${mount:-}" ]; then
        fail 'The previously mounted data directory is now empty.'
    elif [ "$managed" = 1 ]; then
        export YSNP_RUST_DATA="$source_dir"
    else
        echo 'Empty data directory. Starting the isolated preview without a database.'
    fi
fi

if [ -n "$migration" ]; then
    [ -d "$migration" ] && [ ! -L "$migration" ] || fail 'Choose an existing NPM snapshot directory.'
    migration=$(cd -P -- "$migration" && pwd -P)
    [ "$migration" != / ] && [ -n "${YSNP_RUST_DATA:-}" ] || fail 'NPM import requires a dedicated snapshot and installation.'
    case "$migration/" in "$source_dir/"*) fail 'Keep the NPM source outside the installation.' ;; esac
    case "$source_dir/" in "$migration/"*) fail 'Keep the installation outside the NPM source.' ;; esac
    export YSNP_RUST_MIGRATION="$migration"
fi

if [ "$YSNP_RUST_ROUTING" != 0 ]; then
    [ -n "${YSNP_RUST_DATA:-}" ] || fail 'Private routing requires an existing data copy. Use --data DIR.'
    if [ "$YSNP_RUST_ROUTING" = test ]; then
        echo 'Test routing on Docker host loopback only. Keep other containers off this network. Review destinations and client IP policy.'
    else
        echo 'Private routing is enabled on container loopback. Review the saved destinations before testing.'
    fi
else
    echo 'Private routing is disabled.'
fi
if [ "$YSNP_RUST_METRICS" = 1 ]; then
    [ -n "${YSNP_RUST_DATA:-}" ] || fail 'Metrics require a verified snapshot.'
    echo 'Requesting metrics on 127.0.0.1:8182. A token and an explicit allow list are required.'
fi
# The service verifies the selected binaries, data and Angie configuration
# during its own startup. Integration tests run separately.
if [ "$action" != --restart ]; then
    sh dockerbuild/rust/build.sh
fi

if [ "$action" != install ]; then
    printf '\n%sRestarting the Rust preview disconnects its clients and activates any staged binaries.\nWait for certificate work to finish. The legacy gateway stays running.%s\n' "$yellow" "$reset"
    printf 'Type %syes%s to restart the Rust preview: ' "$red" "$reset"
    IFS= read -r answer && [ "$answer" = yes ] || fail 'Preview left running without a restart.'
fi
after=$(compose ps --all --quiet angie)
[ "$after" = "$existing" ] || fail 'Preview changed during preparation. Run the checks again.'
case "$action" in
    install) compose up -d --no-build --pull never --no-deps --no-recreate angie ;;
    --restart) compose restart --no-deps angie ;;
    --rebuild-image) compose up -d --no-build --pull never --no-deps --force-recreate angie ;;
esac

logs='docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml logs --tail 30 angie'
compose ps angie
printf '\n%sAfter startup, open https://127.0.0.1:8181 on the Docker host. Verify the TLS fingerprint before signing in.%s\n' "$yellow" "$reset"
echo "$logs"
echo 'Sign in with the saved administrator account and its configured factors. Managers and pending password resets are not supported.'
echo 'Use a token for initial setup only if no management user exists.'
if [ "$YSNP_RUST_ROUTING" = test ]; then
    echo 'Test the configured names locally on TCP 19080 and TCP/UDP 19443. Streams stay on container loopback.'
fi
echo 'Generate a single-use token in a private terminal. It expires after 10 minutes.'
echo 'docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 110:110 angie /usr/local/bin/ysnp-management token'
echo 'Generate a fresh token for each sensitive action.'
