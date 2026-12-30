#!/bin/sh
# Rust preview only. Never invoke the production project's Compose file.
set -eu
fail() { printf '%s\n' "$*" >&2; exit 1; }
usage() {
    echo 'Usage: ./install.sh [--data DIR]'
    echo 'Build the Rust preview at 50% of Docker CPU capacity. Existing ./data is read-only.'
    echo 'Set YSNP_RUST_ROUTING=1 to enable private loopback routing with a read-only data copy. Default 0.'
    echo 'YSNP_RUST_ROUTING=test also publishes HTTP/HTTPS on Docker host loopback only, requiring a complete plan.'
    echo 'YSNP_RUST_METRICS=1 requests a protected local scrape on port 8182 (default 0).'
    echo 'Use ./update.sh --rebuild-image to rebuild an installed preview.'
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
if [ "$#" -ne 0 ]; then
    [ "$#" -eq 2 ] && [ "$1" = --data ] && [ -n "$2" ] && [ "$action" != --restart ] || { usage >&2; exit 2; }
    case "$2" in
        /*) source_dir=$2 ;;
        *) source_dir=$PWD/$2 ;;
    esac
fi
cd -P -- "$(dirname -- "$0")"
unset YSNP_RUST_IMAGE COMPOSE_FILE COMPOSE_ENV_FILES COMPOSE_PROJECT_NAME COMPOSE_PROFILES YSNP_RUST_DATA
export COMPOSE_DISABLE_ENV_FILE=1 COMPOSE_REMOVE_ORPHANS=0
probe_timeout=''
compose() {
    if [ "${YSNP_RUST_METRICS-0}" = 1 ]; then
        set -- -f dockerbuild/rust/test-metrics.yaml "$@"
    fi
    if [ "${YSNP_RUST_ROUTING-0}" = test ]; then
        set -- -f dockerbuild/rust/test-host.yaml "$@"
    fi
    if [ -n "${YSNP_RUST_DATA:-}" ]; then
        set -- -f dockerbuild/rust/install-data.yaml "$@"
    fi
    set -- docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml "$@"
    if [ -n "$probe_timeout" ] && command -v timeout >/dev/null 2>&1; then
        timeout "$probe_timeout" "$@"
    else
        "$@"
    fi
}

yellow='' red='' reset=''
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    yellow=$(printf '\033[33m')
    red=$(printf '\033[31m')
    reset=$(printf '\033[0m')
fi

existing=$(compose ps --all --quiet angie)
if [ "$action" = install ]; then
    [ -z "$existing" ] || fail 'The Rust preview already exists. Use ./update.sh.'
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
        fail 'A restart preserves routing. Use ./update.sh --rebuild-image to change YSNP_RUST_ROUTING.'
    fi
    # Recover the exact bind from the running container rather than assuming
    # a new checkout uses the same data. An active APK override needs review.
    mount=$(docker inspect --type container --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Type}} {{.RW}} {{.Source}}{{end}}{{end}}' "$existing")
    case "$mount" in
        '') ;;
        'bind false /'*)
            [ -z "$source_dir" ] || fail 'The installed preview already has a data bind. Omit --data to preserve it.'
            source_dir=${mount#bind false }
            ;;
        *) fail 'Unexpected /data mount. Refusing to change this preview.' ;;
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
        echo 'Existing data will be verified and mounted read-only. No migration or writes.'
    elif [ "$YSNP_RUST_ROUTING" != 0 ]; then
        fail 'Private routing requires a non-empty data copy.'
    elif [ -n "${mount:-}" ]; then
        fail 'The previously mounted data directory is now empty.'
    else
        echo 'Empty data directory. Starting the isolated preview without a database.'
    fi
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
compose config --quiet
if [ "$action" = --restart ]; then
    probe() { compose exec -T --user 0:0 angie "$@"; }
else
    sh dockerbuild/rust/build.sh
    probe() { entry=$1; shift; compose run --rm --no-deps --pull never --entrypoint "$entry" angie "$@"; }
fi
if [ -n "${YSNP_RUST_DATA:-}" ]; then
    probe /usr/local/bin/ysnp-management check-store || fail 'Read-only data verification failed. Check the key and SQLite snapshot. No service changed.'
    if [ "$action" != --restart ]; then
        probe /usr/local/bin/ysnp-management admin-compatibility || fail 'No usable administrator or invalid profile. Existing services unchanged.'
        if [ "$YSNP_RUST_ROUTING" = test ]; then
            probe /usr/local/bin/ysnp-management compatibility
        fi
    fi
fi
probe /usr/local/bin/ysnp-update launch check

if [ "$action" != install ]; then
    printf '\n%sRestarting the Rust preview disconnects its clients and activates any staged binaries.\nWait for certificate work to finish. The legacy gateway stays running.%s\n' "$yellow" "$reset"
    printf 'Type %syes%s to restart the Rust preview: ' "$red" "$reset"
    IFS= read -r answer && [ "$answer" = yes ] || fail 'Preview left running without a restart.'
fi
after=$(compose ps --all --quiet angie)
[ "$after" = "$existing" ] || fail 'Preview changed during preflight. Run the checks again.'
case "$action" in
    install) compose up -d --no-build --pull never --no-deps --no-recreate angie ;;
    --restart) compose restart --no-deps angie ;;
    --rebuild-image) compose up -d --no-build --pull never --no-deps --force-recreate angie ;;
esac

# A detached start can return while the TLS listener is still starting or
# after the supervisor has failed. Never issue a token during this check.
logs='docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml logs --tail 30 angie'
deadline=$(( $(date +%s) + 30 ))
while :; do
    probe_timeout=$(( deadline - $(date +%s) ))
    [ "$probe_timeout" -gt 0 ] || fail "Rust management was not ready within 30 seconds. Check $logs"
    if compose exec -T --user 110:110 angie /usr/local/bin/ysnp-management ready >/dev/null 2>&1; then
        break
    fi
    [ "$(date +%s)" -ge "$deadline" ] || sleep 1
done
probe_timeout=''
compose ps angie
printf '\n%sOpen https://127.0.0.1:8181 on the Docker host. Verify the TLS fingerprint before signing in.%s\n' "$yellow" "$reset"
echo "$logs"
echo 'Sign in with the saved administrator account and its configured factors. Managers and pending password resets are not supported.'
echo 'Only an empty management user store allows a token as the initial login.'
if [ "$YSNP_RUST_ROUTING" = test ]; then
    echo 'Test the configured names locally on TCP 19080 and TCP/UDP 19443. Streams stay on container loopback.'
fi
echo 'Generate a single-use token in a private terminal. It expires after 10 minutes.'
echo 'docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 110:110 angie /usr/local/bin/ysnp-management token'
echo 'Generate a fresh token for each sensitive action.'
