#!/bin/sh
# Mock the Docker CLI and the readiness clock. Exercise the same shell entry points as an operator.
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
work=$(cd -P -- "$work" && pwd -P)
trap 'rm -rf "$work"' EXIT
cp install.sh update.sh "$work/"
export TEST_ROOT="$work" PATH="$work:$PATH"
# Never inherit the production checkout's Compose settings.
export COMPOSE_PROJECT_NAME=production COMPOSE_FILE=compose.yaml COMPOSE_REMOVE_ORPHANS=1
cat >"$work/docker" <<'MOCK'
#!/bin/sh
set -eu
test "$PWD" = "$TEST_ROOT"
test "${COMPOSE_REMOVE_ORPHANS:-}" = 0
test "${COMPOSE_DISABLE_ENV_FILE:-}" = 1
test -z "${COMPOSE_FILE:-}${COMPOSE_PROJECT_NAME:-}"
if [ "$1" = inspect ]; then
    case "$*" in
        *'/data'*) echo "${DATA_SOURCE:-}" ;;
        *'/opt/angie/usr/sbin'*) echo "${OVERRIDE:-}" ;;
        *) exit 88 ;;
    esac
    exit 0
fi
test "$1 $2 $3 $4 $5" = 'compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml'
shift 5
if [ "$1" = -f ]; then
    test "$2" = dockerbuild/rust/install-data.yaml
    printf '%s\n' "$YSNP_RUST_DATA" >>"$TEST_ROOT/binds"
    shift 2
fi
printf '%s\n' "$*" >>"$TEST_ROOT/calls"
case "$*" in
    *' gate'*|*'--remove-orphans'*|*' ruby '*) exit 85 ;;
    'ps --all --quiet angie'|'ps --status running --quiet angie') echo "${CONTAINER:-}" ;;
    'build --pull angie') exit "${BUILD:-0}" ;;
    *'angie check-store'|*'ysnp-management check-store') exit "${STORE:-0}" ;;
    *'launch check') exit "${PROBE:-0}" ;;
    *'ysnp-update stage'*) exit "${STAGE:-0}" ;;
    'exec -T --user 110:110 angie /usr/local/bin/ysnp-management ready')
        test "$(cat clock)" -ge "${READY_AT:-0}" ;;
esac
MOCK
cat >"$work/date" <<'MOCK'
#!/bin/sh
test "$1" = +%s || exit 1
cat clock
MOCK
cat >"$work/sleep" <<'MOCK'
#!/bin/sh
test "$1" = 1 || exit 1
echo "$(( $(cat clock) + 1 ))" >clock
MOCK
chmod +x "$work/docker" "$work/date" "$work/sleep"
cd "$work"
run_test() {
    echo 0 >clock
    : >calls
    : >binds
    "$@" >log 2>&1
}
reject() {
    if run_test "$@" </dev/null; then echo "Unexpected success: $*" >&2; exit 1; fi
    if grep -Eq '^(up|restart|down|stop) ' calls; then cat calls >&2; exit 1; fi
}
no_build() {
    if grep -Eq '^(up|restart|down|stop|build) |--build' calls; then cat calls >&2; exit 1; fi
}
reject ./update.sh
reject ./install.sh --data missing
test ! -e missing
BUILD=1 reject ./install.sh
PROBE=1 reject ./install.sh
ready='exec -T --user 110:110 angie /usr/local/bin/ysnp-management ready'
if READY_AT=31 run_test ./install.sh; then exit 1; fi
test "$(grep -Fxc "$ready" calls)" -eq 30
grep -F 'not ready within 30 seconds' log
grep -F 'logs --tail 30 angie' log >/dev/null
if grep -q 'ysnp-management token' log; then exit 1; fi
READY_AT=2 run_test ./install.sh
test "$(grep -Fxc "$ready" calls)" -eq 3
grep -F 'https://127.0.0.1:8181' log
grep -F '10 minutes' log
grep -F -- '--user 110:110 angie /usr/local/bin/ysnp-management token' log
if grep -q 'token' calls; then exit 1; fi
grep -Fx 'up -d --no-build --pull never --no-deps --no-recreate angie' calls
test ! -s binds

mkdir data
run_test ./install.sh
test ! -s binds
echo test >data/gate.sqlite
reject ./install.sh
no_build
ln -s gate.sqlite data/master.key
reject ./install.sh
rm data/master.key
echo key >data/master.key
echo wal >data/gate.sqlite-wal
reject ./install.sh
echo shm >data/gate.sqlite-shm
STORE=1 reject ./install.sh
run_test ./install.sh
grep -Fx "$work/data" binds >/dev/null
grep -Fx 'run --rm --no-deps --pull never --entrypoint /usr/local/bin/ysnp-management angie check-store' calls
grep -Fx 'run --rm --no-deps --pull never --entrypoint /usr/local/bin/ysnp-update angie launch check' calls
test "$(cat data/gate.sqlite-wal)" = wal
test "$(cat data/master.key)" = key
ln -s master.key data/gate.sqlite-journal
reject ./install.sh
rm data/gate.sqlite-journal
mv data 'existing data'
run_test ./install.sh --data 'existing data'
grep -Fx "$work/existing data" binds >/dev/null

export CONTAINER=running
reject ./install.sh
no_build
for channel in release prerelease; do
    run_test ./update.sh "$channel"
    grep -Fx "exec -T --user 0:0 angie /usr/local/bin/ysnp-update stage $channel" calls
    no_build
done
run_test ./update.sh
grep -Fx 'exec -T --user 0:0 angie /usr/local/bin/ysnp-update stage' calls
no_build
run_test ./update.sh custom v0.1.0-rc.2
grep -Fx 'exec -T --user 0:0 angie /usr/local/bin/ysnp-update stage custom v0.1.0-rc.2' calls
no_build
for tag in '../main' 'a..b' 'a.lock' 'release tag' '-option' 'tag;exit'; do
    reject ./update.sh custom "$tag"
    test ! -s calls
done
reject ./update.sh release extra
reject ./update.sh custom
STAGE=1 reject ./update.sh
no_build
DATA_SOURCE='bind true /data' reject ./update.sh --rebuild-image
OVERRIDE=patched reject ./update.sh --rebuild-image
export DATA_SOURCE="bind false $work/existing data"
BUILD=1 reject ./update.sh --rebuild-image
STORE=1 reject ./update.sh --rebuild-image
PROBE=1 reject ./update.sh --rebuild-image
reject ./update.sh --rebuild-image
reject ./update.sh --restart
no_build
printf 'yes\n' | run_test ./update.sh --restart
grep -F 'Type yes to restart the Rust preview' log
grep -Fx 'restart --no-deps angie' calls
grep -Fx "$ready" calls
if grep -Eq '^build |^up |--build' calls; then exit 1; fi
printf 'yes\n' | run_test ./update.sh --rebuild-image
grep -Fx "$work/existing data" binds >/dev/null
grep -Fx 'build --pull angie' calls
grep -Fx "$ready" calls
grep -Fx 'up -d --no-build --pull never --no-deps --force-recreate angie' calls
if grep -q "$(printf '\033')" log; then exit 1; fi
