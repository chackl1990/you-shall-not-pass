#!/bin/sh
# Mock the Docker CLI. Exercise the same shell entry points as an operator.
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
work=$(cd -P -- "$work" && pwd -P)
trap 'rm -rf "$work"' EXIT
cp install.sh upgrade.sh update.sh "$work/"
mkdir -p "$work/dockerbuild/rust" "$work/rust"
cp dockerbuild/rust/Compiler.Dockerfile dockerbuild/rust/compile.sh "$work/dockerbuild/rust/"
cp dockerbuild/rust/build.sh dockerbuild/rust/deploy.sh dockerbuild/rust/preview-install.sh dockerbuild/rust/preview-upgrade.sh "$work/dockerbuild/rust/"
export YSNP_PREVIEW=1
unset YSNP_RUST_ROUTING INSTALLED_ROUTING YSNP_RUST_METRICS INSTALLED_METRICS
export TEST_ROOT="$work" PATH="$work:$PATH"
# Never inherit the production checkout's Compose settings.
export COMPOSE_PROJECT_NAME=production COMPOSE_FILE=compose.yaml COMPOSE_REMOVE_ORPHANS=1
cat >"$work/docker" <<'MOCK'
#!/bin/sh
set -eu
test "$PWD" = "$TEST_ROOT"
if [ "${YSNP_PREVIEW:-}" = 1 ]; then
    test "${COMPOSE_REMOVE_ORPHANS:-}" = 0
    test "${COMPOSE_DISABLE_ENV_FILE:-}" = 1
    test -z "${COMPOSE_FILE:-}${COMPOSE_PROJECT_NAME:-}"
else
    test "$COMPOSE_PROJECT_NAME" = production
    case "$*" in
        'compose exec -T --user 0:0 ysnp /usr/local/bin/ysnp-supervisor update stage '*)
            echo "$*" >>"$TEST_ROOT/calls"
            exit "${STAGE:-0}" ;;
    esac
    test "${COMPOSE_REMOVE_ORPHANS:-}" = 0
    test "$YSNP_IMAGE" = ysnp:local
    case "$1" in
        compose)
            shift
            echo "$*" >>"$TEST_ROOT/calls"
            case "$*" in
                'config --services') printf '%s\n' "${SERVICES-ysnp}" ;;
                'ps --all --orphans=true --no-trunc --format {{.Service}} {{.ID}}')
                    if [ -n "${CONTAINER:-}" ]; then printf '%s %s\n' "${SERVICE-ysnp}" "$CONTAINER"; fi
                    if [ -n "${EXTRA:-}" ]; then printf '%s %s\n' "$EXTRA" "$CONTAINER"; fi ;;
                'start ysnp') test "$COMPOSE_IGNORE_ORPHANS" = 1; exit "${START:-0}" ;;
                'up --no-start --no-deps --no-build --pull never --no-recreate ysnp'|'up -d --no-deps --no-build --pull never --no-recreate ysnp'|'up -d --no-deps --no-build --pull never --force-recreate ysnp'|'restart --no-deps ysnp')
                    printf '%s\n' "$COMPOSE_FILE" "${YSNP_DATA_DIR:-}" "${YSNP_DATA_VOLUME:-}" "${YSNP_NPM_DIR:-}" "${YSNP_METRICS_TOKEN_PATH:-}" "${YSNP_GITHUB_TOKEN_PATH:-}" >>"$TEST_ROOT/binds"
                    case "$COMPOSE_FILE" in *:-) cat >"$TEST_ROOT/ports" ;; esac
                    exit "${PREPARE:-0}" ;;
                'ps ysnp') ;;
                *) exit 88 ;;
            esac
            exit 0 ;;
        stop|rm)
            test "$SERVICE" = gate
            test "$2" = "$CONTAINER" && test "$#" -eq 2
            echo "$*" >>"$TEST_ROOT/calls"
            exit 0 ;;
        inspect)
            case "$*" in
                *'com.docker.compose.oneoff'*) echo "${ONEOFF-False}" ;;
                *'/migration'*) echo "${MIGRATION_SOURCE:-}" ;;
                *'/data'*) echo "${DATA_SOURCE:-}" ;;
                *'.HostConfig.NetworkMode'*) echo "${NETWORK:-bridge}" ;;
                *'.HostConfig.PortBindings'*) printf '%s\n' "${PUBLISHED-81/tcp 18081 127.0.0.1}" ;;
                *'/run/secrets/metrics_token'*) echo "${METRICS_SOURCE:-}" ;;
                *'/run/secrets/ysnp_github_token'*) echo "${GITHUB_SOURCE:-}" ;;
                *) exit 89 ;;
            esac
            exit 0 ;;
    esac
fi
if [ "$1" != compose ] && [ "$1" != inspect ]; then
    printf '%s\n' "$*" >>"$TEST_ROOT/calls"
    case "$*" in
        'info --format {{.NCPU}}') echo "${CPUS-8}" ;;
        'info --format {{json .SecurityOptions}}') echo "${DRIVER_SECURITY:-seccomp}" ;;
        'run --rm --pull never --network none --read-only '*)
            case "$*" in
                *'src='*'/rust/build,dst=/rust/build,readonly --entrypoint /bin/sh sha256:localtest -c stat -c "%u:%g" /rust/build')
                    echo "${MAPPED_OWNER:-0:0}" ;;
                *) exit 98 ;;
            esac ;;
        'image inspect ysnp-rust-compiler:'*) exit "${NO_COMPILER:-0}" ;;
        'image inspect --format {{.Architecture}} ysnp-rust-compiler:'*) echo "${ARCH:-amd64}" ;;
        'image inspect --format {{.Id}} ysnp-rust-compiler:'*) echo sha256:localtest ;;
        'buildx build --builder ysnp-rust-dev-half --pull --output type=cacheonly --tag ysnp-rust-compiler:'*' -')
            grep -q '^FROM rust:' ;;
        'buildx build --builder ysnp-rust-dev-half --output type=docker,dest=- --tag ysnp-rust-compiler:'*' -')
            grep -q '^FROM rust:'
            printf 'compiler-image'
            exit "${TOOLCHAIN_EXPORT:-0}" ;;
        'image load') test "$(cat)" = compiler-image ;;
        'buildx stop ysnp-rust-dev-half') ;;
        'run --rm --pull never --name ysnp-rust-dev-half-compiler --read-only '*)
            case "$*" in *'/data'*|*'docker.sock'*|*'/.git'*|*'--privileged'*) exit 85 ;; esac
            case "$*" in
                *'--cpu-period 100000 --cpu-quota '"${QUOTA:-400000}"' --cpu-shares 2 '*"src=$PWD/rust/build,dst=/rust/build "*'src='*'/rust/src,dst=/rust/src,readonly '*' sha256:localtest') ;;
                *) exit 98 ;;
            esac
            exit "${COMPILE:-0}" ;;
        'buildx inspect ysnp-rust-dev-half'|'container inspect buildx_buildkit_ysnp-rust-dev-half0') exit "${EXISTS:-1}" ;;
        'buildx create --name ysnp-rust-dev-half --driver docker-container --driver-opt image=moby/buildkit:buildx-stable-1@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c --driver-opt cpu-period=100000 --driver-opt cpu-quota='*' --driver-opt cpu-shares=2 --driver-opt restart-policy=no') exit "${CREATE:-0}" ;;
        'buildx inspect --bootstrap ysnp-rust-dev-half') exit "${BOOT:-0}" ;;
        'container inspect --format {{.HostConfig.CpuQuota}} {{.HostConfig.CpuPeriod}} {{.HostConfig.CpuShares}} buildx_buildkit_ysnp-rust-dev-half0') echo "${QUOTA:-400000} 100000 ${DRIVER_SHARES:-2}" ;;
        'exec buildx_buildkit_ysnp-rust-dev-half0 cat /sys/fs/cgroup/cpu.weight') echo "${WEIGHT:-1}" ;;
        'exec buildx_buildkit_ysnp-rust-dev-half0 cat /sys/fs/cgroup/cpu/cpu.shares') echo "${SHARES:-2}" ;;
        'exec buildx_buildkit_ysnp-rust-dev-half0 cat /sys/fs/cgroup/cpu.max') [ "${V1:-0}" = 0 ] || exit 1; echo "${EFFECTIVE:-${QUOTA:-400000}} 100000" ;;
        'exec buildx_buildkit_ysnp-rust-dev-half0 cat /sys/fs/cgroup/cpu/cpu.cfs_quota_us') echo "${EFFECTIVE:-${QUOTA:-400000}}" ;;
        'exec buildx_buildkit_ysnp-rust-dev-half0 cat /sys/fs/cgroup/cpu/cpu.cfs_period_us') echo 100000 ;;
        'buildx build --builder ysnp-rust-dev-half --pull --output type=cacheonly --tag ysnp'*':local --build-arg GATE_REVISION='*' --file dockerbuild/rust/Dockerfile .') exit "${BUILD:-0}" ;;
        'buildx build --builder ysnp-rust-dev-half --output type=docker,dest=- --tag ysnp'*':local --build-arg GATE_REVISION='*' --file dockerbuild/rust/Dockerfile .')
            printf 'standalone-archive'
            exit "${EXPORT:-0}" ;;
        'image load --input '*'/ysnp-image.'*'/image.tar')
            test "$(cat "$4")" = standalone-archive
            exit "${LOAD:-0}" ;;
        'buildx rm --keep-state ysnp-rust-dev-half') ;;
        *) exit 98 ;;
    esac
    exit 0
fi
if [ "$1" = inspect ]; then
    case "$*" in
        *'.Config.Env'*'YSNP_RUST_ROUTING'*) printf '%s\n' "${INSTALLED_ROUTING-}" ;;
        *'.Config.Env'*'YSNP_RUST_METRICS'*) printf '%s\n' "${INSTALLED_METRICS-}" ;;
        *'/migration'*) echo "${MIGRATION_SOURCE:-}" ;;
        *'/data'*) echo "${DATA_SOURCE:-}" ;;
        *'/opt/angie/usr/sbin'*) echo "${OVERRIDE:-}" ;;
        *) exit 88 ;;
    esac
    exit 0
fi
test "$1 $2 $3 $4 $5" = 'compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml'
shift 5
if [ "$1" = -f ] && [ "$2" = dockerbuild/rust/install-data.yaml ]; then
    test "$2" = dockerbuild/rust/install-data.yaml
    printf '%s\n' "$YSNP_RUST_DATA" >>"$TEST_ROOT/binds"
    shift 2
fi
if [ "${1-}" = -f ] && [ "${2-}" = dockerbuild/rust/migration.yaml ]; then
    printf '%s\n' "$YSNP_RUST_MIGRATION" >>"$TEST_ROOT/binds"
    shift 2
fi
if [ "${YSNP_RUST_ROUTING-0}" = test ]; then
    test "$1 $2" = '-f dockerbuild/rust/test-host.yaml'
    shift 2
fi
if [ "${YSNP_RUST_METRICS-0}" = 1 ]; then
    test "$1 $2" = '-f dockerbuild/rust/test-metrics.yaml'
    shift 2
fi
printf '%s\n' "$*" >>"$TEST_ROOT/calls"
case "$*" in
    *' ysnp'*|*' gate'*|*'--remove-orphans'*|*' ruby '*) exit 85 ;;
    'ps --all --quiet angie'|'ps --status running --quiet angie') echo "${CONTAINER:-}" ;;
    'restart --no-deps angie'|up*)
        printf '%s\n' "${YSNP_RUST_ROUTING-missing}" >>"$TEST_ROOT/routing" ;;
    *'ysnp-supervisor update stage'*) exit "${STAGE:-0}" ;;
    'ps angie') ;;
    *) echo "Unexpected command: $*" >&2; exit 85 ;;
esac
MOCK
chmod +x "$work/docker"
cd "$work"
run_test() {
    : >calls
    : >binds
    : >routing
    : >ports
    "$@" >log 2>&1
}
reject() {
    if run_test "$@" </dev/null; then echo "Unexpected success: $*" >&2; exit 1; fi
    if grep -Eq '^(up|restart|down|stop) ' calls; then cat calls >&2; exit 1; fi
}
no_build() {
    if grep -Eq '^(up|restart|down|stop|build|buildx|info) |--build' calls; then cat calls >&2; exit 1; fi
}
expect_routing() {
    test "$(wc -l <routing)" -eq 1
    if grep -vx "$1" routing; then exit 1; fi
}
reject ./upgrade.sh
for bad in '' 01 false true 2; do
    YSNP_RUST_ROUTING=$bad reject ./install.sh
    test ! -s calls
    YSNP_RUST_ROUTING=$bad reject ./upgrade.sh
    test ! -s calls
done
YSNP_RUST_METRICS=bad reject ./install.sh
YSNP_RUST_METRICS=1 reject ./install.sh
YSNP_RUST_ROUTING=test reject ./install.sh
YSNP_RUST_ROUTING=1 reject ./install.sh
no_build
reject ./install.sh --data missing
test ! -e missing
for invalid in '' 0 -2 01 2.5 lots 100000; do
    CPUS=$invalid reject ./install.sh
    if grep -q '^buildx ' calls; then exit 1; fi
done
EXISTS=0 reject ./install.sh
if grep -q '^buildx rm' calls; then exit 1; fi
CREATE=1 reject ./install.sh
if grep -q '^buildx rm' calls; then exit 1; fi
BOOT=1 reject ./install.sh
grep -qx 'buildx rm --keep-state ysnp-rust-dev-half' calls
QUOTA=500000 reject ./install.sh
if grep -q '^buildx build' calls; then exit 1; fi
for bad in 0 max 500000; do
    EFFECTIVE=$bad reject ./install.sh
    if grep -q '^buildx build' calls; then exit 1; fi
    grep -qx 'buildx rm --keep-state ysnp-rust-dev-half' calls
done
DRIVER_SHARES=1024 reject ./install.sh
WEIGHT=100 reject ./install.sh
V1=1 SHARES=1024 reject ./install.sh
if grep -q '^buildx build' calls; then exit 1; fi
for n in 1 2 3 8 15; do
    q=$((n * 50000))
    CPUS=$n QUOTA=$q run_test ./install.sh
    grep -q "^buildx create .*cpu-quota=$q " calls
    case "$n" in 1|2) jobs=1 ;; *) jobs=2 ;; esac
    grep -q "^run .*CARGO_BUILD_JOBS=$jobs " calls
    grep -qx 'buildx rm --keep-state ysnp-rust-dev-half' calls
done
DRIVER_SECURITY=rootless NO_COMPILER=1 ARCH=arm64 run_test ./install.sh
grep -q '^run .*--user 0:0 .*--env YSNP_TARGET=aarch64' calls
DRIVER_SECURITY=rootless MAPPED_OWNER=65534:65534 reject ./install.sh
if grep -q '^run .*--name ysnp-rust-dev-half-compiler ' calls; then exit 1; fi
DRIVER_SECURITY=rootless MAPPED_OWNER="$(id -u):$(id -g)" ARCH=arm64 run_test ./install.sh
grep -q "^run .*--user $(id -u):$(id -g) " calls
grep -q '^run .*YSNP_TARGET=aarch64-unknown-linux-musl ' calls
test -d rust/build/compile/aarch64-unknown-linux-musl
test "$(grep -c '^buildx inspect --bootstrap' calls)" -eq 2
NO_COMPILER=1 TOOLCHAIN_EXPORT=1 reject ./install.sh
if grep -q '^run ' calls; then exit 1; fi
COMPILE=1 reject ./install.sh
if grep -Eq '^(buildx build|image load)' calls; then exit 1; fi
V1=1 run_test ./install.sh
grep -q 'cpu.cfs_quota_us' calls
V1=1 EFFECTIVE=-1 reject ./install.sh
BUILD=1 reject ./install.sh
if grep -q '^image load' calls; then exit 1; fi
EXPORT=1 reject ./install.sh
if grep -q '^image load' calls; then exit 1; fi
LOAD=1 reject ./install.sh
grep -q '^image load --input ' calls
test ! -e "$(sed -n 's/^image load --input //p' calls)"
grep -qx 'buildx rm --keep-state ysnp-rust-dev-half' calls
run_test ./install.sh
grep -F 'https://127.0.0.1:8181' log
grep -F '10 minutes' log
grep -F -- '--user 110:110 angie /usr/local/bin/ysnp-management token' log
if grep -q 'token' calls; then exit 1; fi
grep -Fx 'up -d --no-build --pull never --no-deps --no-recreate angie' calls
test ! -s binds

expect_routing 0
mkdir data
YSNP_RUST_ROUTING=1 reject ./install.sh
no_build
YSNP_RUST_ROUTING=1 reject ./install.sh --data data
no_build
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
YSNP_RUST_ROUTING=test YSNP_RUST_METRICS=1 run_test ./install.sh
expect_routing test
YSNP_RUST_ROUTING=1 run_test ./install.sh
expect_routing 1
grep -q '^buildx create .*cpu-quota=400000 ' calls
run_test ./install.sh
expect_routing 0
grep -Fx "$work/data" binds >/dev/null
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
    run_test ./upgrade.sh "$channel"
    grep -Fx "exec -T --user 0:0 angie /usr/local/bin/ysnp-supervisor update stage $channel" calls
    no_build
done
run_test ./update.sh
grep -Fx 'exec -T --user 0:0 angie /usr/local/bin/ysnp-supervisor update stage' calls
no_build
run_test ./upgrade.sh custom v0.1.0-rc.2
grep -Fx 'exec -T --user 0:0 angie /usr/local/bin/ysnp-supervisor update stage custom v0.1.0-rc.2' calls
no_build
for tag in '../main' 'a..b' 'a.lock' 'release tag' '-option' 'tag;exit'; do
    reject ./upgrade.sh custom "$tag"
    test ! -s calls
done
reject ./upgrade.sh main
test ! -s calls
YSNP_PREVIEW=0 reject ./upgrade.sh main
test ! -s calls
reject ./upgrade.sh release extra
reject ./upgrade.sh custom
STAGE=1 reject ./upgrade.sh
no_build
DATA_SOURCE='volume true /data' reject ./upgrade.sh --rebuild-image
OVERRIDE=patched reject ./upgrade.sh --rebuild-image
INSTALLED_ROUTING=1 reject ./upgrade.sh --rebuild-image
no_build
YSNP_RUST_ROUTING=1 reject ./upgrade.sh --rebuild-image
no_build
INSTALLED_ROUTING=invalid reject ./upgrade.sh --rebuild-image
no_build
INSTALLED_ROUTING=11 reject ./upgrade.sh --rebuild-image
no_build
export DATA_SOURCE="bind false $work/existing data"
BUILD=1 reject ./upgrade.sh --rebuild-image
reject ./upgrade.sh --rebuild-image
reject ./upgrade.sh --restart
no_build
printf 'yes\n' | run_test ./upgrade.sh --restart
grep -F 'Type yes to restart the Rust preview' log
grep -Fx 'restart --no-deps angie' calls
if grep -Eq '^build |^up |--build' calls; then exit 1; fi
printf 'yes\n' | run_test ./upgrade.sh --rebuild-image
grep -Fx "$work/existing data" binds >/dev/null
grep -q '^buildx create .*cpu-quota=400000 ' calls
grep -q '^run .*CARGO_BUILD_JOBS=2 ' calls
grep -Fx 'up -d --no-build --pull never --no-deps --force-recreate angie' calls
if grep -q "$(printf '\033')" log; then exit 1; fi

expect_routing 0
for old in 0 1; do
    export INSTALLED_ROUTING=$old
    printf 'yes\n' | run_test ./upgrade.sh --rebuild-image
    expect_routing "$old"
    grep -q '^buildx create .*cpu-quota=400000 ' calls
    printf 'yes\n' | run_test ./upgrade.sh --restart
    expect_routing "$old"
    if grep -Eq '^(buildx|info|up) ' calls; then exit 1; fi
    export YSNP_RUST_ROUTING=$((1-old))
    reject ./upgrade.sh --restart
    grep -q 'A restart preserves routing' log
    no_build
    printf 'yes\n' | run_test ./upgrade.sh --rebuild-image
    expect_routing "$YSNP_RUST_ROUTING"
    grep -q '^buildx create .*cpu-quota=400000 ' calls
    unset YSNP_RUST_ROUTING
done
export INSTALLED_ROUTING=test INSTALLED_METRICS=1
printf 'yes\n' | run_test ./upgrade.sh --rebuild-image
expect_routing test
printf 'yes\n' | run_test ./upgrade.sh --restart
expect_routing test
YSNP_RUST_METRICS=0 reject ./upgrade.sh --restart
grep -q 'A restart preserves metrics' log
no_build
INSTALLED_METRICS=11 reject ./upgrade.sh --rebuild-image
no_build

unset INSTALLED_ROUTING INSTALLED_METRICS DATA_SOURCE CONTAINER
mkdir fresh source
run_test ./install.sh --manage-data fresh --migration source
grep -Fx "$work/fresh" binds
grep -Fx "$work/source" binds
reject ./install.sh --manage-data fresh --migration fresh
reject ./install.sh --manage-data fresh --data fresh
reject ./install.sh --migration missing

# Live install, conversion of an existing bind/volume and restart-only.
unset YSNP_PREVIEW YSNP_RUST_ROUTING YSNP_RUST_METRICS YSNP_DATA_DIR YSNP_DATA_VOLUME YSNP_NPM_DIR DATA_SOURCE MIGRATION_SOURCE
reject ./upgrade.sh --yes
reject ./install.sh --manage-data fresh --migration fresh
reject ./install.sh --volume --manage-data fresh
run_test ./install.sh --manage-data fresh --migration source --host
grep -Fxq 'compose.yaml:compose.host.yaml:compose.data.yaml:compose.migration.yaml' binds
grep -Fxq "$work/fresh" binds
grep -Fxq "$work/source" binds
grep -q '^up .*--no-recreate ysnp$' calls
grep -q '^buildx create .*cpu-quota=400000 ' calls
grep -q '^buildx build .*--output type=cacheonly ' calls
grep -q '^buildx build .*--output type=docker,dest=- ' calls
grep -q '^image load --input ' calls
EFFECTIVE=800000 reject ./install.sh
CONTAINER=$(printf '%064d' 1)
export CONTAINER
reject ./install.sh
reject ./upgrade.sh --yes
DATA_SOURCE="bind false $work/fresh" reject ./upgrade.sh --yes
export DATA_SOURCE="bind true $work/fresh"
reject ./upgrade.sh --manage-data source --yes
reject ./upgrade.sh --volume --yes
MIGRATION_SOURCE="bind true $work/source" reject ./upgrade.sh --yes
MIGRATION_SOURCE="bind false $work/source" NETWORK=host run_test ./upgrade.sh --yes
grep -Fxq "$work/fresh" binds
grep -Fxq "$work/source" binds
grep -Fxq 'compose.yaml:compose.host.yaml:compose.data.yaml:compose.migration.yaml' binds
grep -q '^up .*--force-recreate ysnp$' calls
export DATA_SOURCE='volume true production_data'
reject ./upgrade.sh --manage-data fresh --yes
printf 'yes\n' | run_test ./upgrade.sh
grep -Fxq 'production_data' binds
grep -Fxq 'compose.yaml:compose.volume.yaml:-' binds
grep -Fq '"127.0.0.1:18081:81/tcp"' ports
: >scraper
: >github
METRICS_SOURCE="bind true $work/scraper" reject ./upgrade.sh --yes
GITHUB_SOURCE="bind false $work/missing" reject ./upgrade.sh --yes
METRICS_SOURCE="bind false $work/scraper" GITHUB_SOURCE="bind false $work/github" PUBLISHED='443/udp 28443
443/tcp 28443
81/tcp 28081 ::1
82/tcp 28082 127.0.0.1
14001/tcp 14001 192.0.2.1' run_test ./upgrade.sh --yes
grep -Fxq "$work/scraper" binds
grep -Fxq "$work/github" binds
grep -Fxq 'compose.yaml:compose.monitoring.yaml:compose.github.yaml:compose.volume.yaml:-' binds
grep -Fq '"[::1]:28081:81/tcp"' ports
grep -Fq '"28443:443/udp"' ports
grep -Fq '"192.0.2.1:14001:14001/tcp"' ports
grep -Fq '${YSNP_HTTPS_PUBLIC_PORT:-28443}' ports
grep -Fq '${YSNP_METRICS_PUBLIC_PORT:-28082}' ports
PUBLISHED='' run_test ./upgrade.sh --yes
grep -Fq 'ports: !override []' ports
PUBLISHED='81/tcp 12345 bad' reject ./upgrade.sh --yes
no_build
run_test ./upgrade.sh --compose-ports --yes
test ! -s ports
run_test ./upgrade.sh --restart --yes
grep -Fxq 'restart --no-deps ysnp' calls
if grep -Eq '^(buildx|info|up) ' calls; then exit 1; fi

# Only the explicitly selected previous service may be retired. A prepare
# failure must leave it running and a failed start must retain its container.
SERVICE=gate reject ./install.sh
SERVICE=gate reject ./upgrade.sh --restart --yes
SERVICE=gate reject ./upgrade.sh
SERVICE=gate EXTRA=ysnp reject ./upgrade.sh --yes
ONEOFF=True reject ./upgrade.sh --yes
SERVICES='gate
ysnp' reject ./upgrade.sh --yes
no_build
export SERVICE=gate
if PREPARE=1 run_test ./upgrade.sh --yes; then exit 1; fi
if grep -Eq '^(stop|start|rm) ' calls; then exit 1; fi
if START=1 run_test ./upgrade.sh --yes; then exit 1; fi
grep -Fxq "stop $CONTAINER" calls
if grep -Eq '^rm ' calls; then exit 1; fi
EXTRA=unrelated run_test ./upgrade.sh --yes
test "$(grep -E '^(up|stop|start|rm) ' calls)" = "up --no-start --no-deps --no-build --pull never --no-recreate ysnp
stop $CONTAINER
start ysnp
rm $CONTAINER"
grep -Fxq 'production_data' binds
grep -Fq '  ysnp:' ports
grep -Fq '"127.0.0.1:18081:81/tcp"' ports
if grep -Eq '^down |--remove-orphans|^rm -' calls; then exit 1; fi
unset SERVICE
run_test ./upgrade.sh custom 2.8-rc1
grep -q 'ysnp-supervisor update stage custom 2.8-rc1$' calls
reject ./upgrade.sh custom ../bad
no_build
