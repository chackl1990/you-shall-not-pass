#!/bin/sh
# One CFS ceiling for the entire local BuildKit worker, including parallel
# Dockerfile stages. Never use the user's default builder as a fallback.
set -eu
cd -P -- "$(dirname -- "$0")/../.."
fail() { printf '%s\n' "$*" >&2; exit 1; }
image=${YSNP_RUST_IMAGE:-ysnp-rust-dev-angie:local}
builder=ysnp-rust-dev-half
case "$image" in
    ysnp-rust-dev-angie:local|ysnp-rust-gate:local) ;;
    ysnp-rust-test-*:local) builder=${image%:local} ;;
    *) fail 'Unexpected local Rust image name.' ;;
esac
# Ask the daemon, which may run in a VM or on a different machine.
cpus=$(docker info --format '{{.NCPU}}') || fail 'Docker CPU count unavailable.'
case "$cpus" in ''|0*|*[!0-9]*) fail 'Invalid Docker CPU count.' ;; esac
[ "${#cpus}" -le 5 ] || fail 'Docker CPU count out of range.'
period=100000
quota=$((cpus * 50000))
jobs=$(((cpus + 1) / 2))
# Avoid running many memory-intensive LLVM and linker jobs at once.
if [ "$jobs" -gt 2 ]; then jobs=2; fi
node=${builder}0
worker=buildx_buildkit_$node
if docker buildx inspect "$builder" >/dev/null 2>&1 || docker container inspect "$worker" >/dev/null 2>&1; then
    fail "Builder $builder already exists. Check for an active or interrupted build."
fi
printf 'Build CPU limit: 50%% of %s logical CPUs, quota %s/%s us, %s Cargo jobs, CPU shares 2 (minimum), idle compiler and I/O.\n' "$cpus" "$quota" "$period" "$jobs"
# Do not use --use or change the global Buildx selection. A fixed name prevents
# a second installation on the same host from launching a competing worker.
docker buildx create --name "$builder" --driver docker-container \
    --driver-opt "cpu-period=$period" --driver-opt "cpu-quota=$quota" \
    --driver-opt cpu-shares=2 --driver-opt restart-policy=no >/dev/null
archive_dir=''
cleanup() {
    if [ -n "$archive_dir" ]; then
        rm -f -- "$archive_dir/image.tar"
        rmdir -- "$archive_dir"
    fi
    case "$builder" in
        ysnp-rust-dev-half) docker buildx rm --keep-state "$builder" >/dev/null ;;
        *) docker buildx rm "$builder" >/dev/null ;;
    esac
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
docker buildx inspect --bootstrap "$builder" >/dev/null
config=$(docker container inspect --format '{{.HostConfig.CpuQuota}} {{.HostConfig.CpuPeriod}} {{.HostConfig.CpuShares}}' "$worker")
[ "$config" = "$quota $period 2" ] || fail 'BuildKit has an unexpected Docker CPU quota or priority.'
# Read back what the kernel enforces. Rootless or unsupported daemons can
# ignore resource settings. Refuse an unlimited build in that case.
if effective=$(docker exec "$worker" cat /sys/fs/cgroup/cpu.max 2>/dev/null); then
    weight=$(docker exec "$worker" cat /sys/fs/cgroup/cpu.weight) || fail 'Cannot verify the build CPU weight.'
    [ "$weight" = 1 ] || fail 'Minimum cgroup CPU weight is not active.'
else
    base=/sys/fs/cgroup/cpu
    shares=$(docker exec "$worker" cat "$base/cpu.shares") || fail 'Cannot verify the build CPU shares.'
    [ "$shares" = 2 ] || fail 'Minimum cgroup CPU shares are not active.'
    q=$(docker exec "$worker" cat "$base/cpu.cfs_quota_us") || fail 'Cannot verify the build CPU quota.'
    p=$(docker exec "$worker" cat "$base/cpu.cfs_period_us") || fail 'Cannot verify the build CPU period.'
    effective="$q $p"
fi
[ "$effective" = "$quota $period" ] || fail 'Kernel CPU quota unavailable or different. Build cancelled.'
revision=$(git rev-parse --verify HEAD 2>/dev/null || echo unknown)
case "$revision" in
    *[!0-9a-f]*|'') revision=unknown ;;
    *) [ "${#revision}" -eq 40 ] || revision=unknown ;;
esac
ysnp_build_image() {
    docker buildx build --builder "$builder" "$@" --tag "$image" \
        --build-arg "GATE_REVISION=$revision" \
        --build-arg "CARGO_BUILD_JOBS=$jobs" --file dockerbuild/rust/Dockerfile .
}

# Finish any long-running compilation in the builder's retained cache. Start
# the exporter with a fresh Buildx session. Docker 29 can select the OCI
# exporter for --load, tying that session to the daemon's image importer.
ysnp_build_image --pull --output type=cacheonly
printf '%s\n' 'Exporting the cached image as a local Docker archive.'
umask 077
scratch=${TMPDIR:-/tmp}
if [ -d /dev/shm ] && [ -w /dev/shm ] &&
    df -Pk /dev/shm | awk 'NR == 2 && $4 >= 131072 {enough=1} END {exit !enough}'; then
    scratch=/dev/shm
fi
archive_dir=$(mktemp -d "$scratch/ysnp-image.XXXXXXXX")
# Redirect only the Docker exporter stream. A failed transfer must never
# reach image load or replace a working gateway with a partial archive.
ysnp_build_image --output type=docker,dest=- >"$archive_dir/image.tar"
docker image load --input "$archive_dir/image.tar"
