#!/bin/sh
# BuildKit and the local compiler take turns under the same CFS budget.
# Never use the user's default builder as a fallback.
set -eu
cd -P -- "$(dirname -- "$0")/../.."
fail() { printf '%s\n' "$*" >&2; exit 1; }
image=${YSNP_RUST_IMAGE:-ysnp-rust-dev-angie:local}
builder=ysnp-rust-dev-half
case "$image" in
    ysnp-rust-dev-angie:local|ysnp:local) ;;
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
    --driver-opt "image=moby/buildkit:buildx-stable-1@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c" \
    --driver-opt "cpu-period=$period" --driver-opt "cpu-quota=$quota" \
    --driver-opt cpu-shares=2 --driver-opt restart-policy=no >/dev/null
archive_dir=''
cleanup() {
    if [ -n "$archive_dir" ]; then
        rm -f -- "$archive_dir/image.tar" "$archive_dir/exported"
        rmdir -- "$archive_dir"
    fi
    case "$builder" in
        ysnp-rust-dev-half) docker buildx rm --keep-state "$builder" >/dev/null ;;
        *) docker buildx rm "$builder" >/dev/null ;;
    esac
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
ysnp_start_builder() {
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
}
ysnp_start_builder

# Cache the pinned compiler image independently from the application. This
# build receives a Dockerfile on stdin and no checkout or data directory.
umask 077
scratch=${TMPDIR:-/tmp}
if [ -d /dev/shm ] && [ -w /dev/shm ] &&
    df -Pk /dev/shm | awk 'NR == 2 && $4 >= 131072 {enough=1} END {exit !enough}'; then
    scratch=/dev/shm
fi
archive_dir=$(mktemp -d "$scratch/ysnp-image.XXXXXXXX")
recipe=dockerbuild/rust/Compiler.Dockerfile
fingerprint=$(sha256sum "$recipe")
compiler="ysnp-rust-compiler:${fingerprint%% *}"
ysnp_toolchain() {
    docker buildx build --builder "$builder" "$@" --tag "$compiler" - < "$recipe"
}
if ! docker image inspect "$compiler" >/dev/null 2>&1; then
    echo 'Preparing the pinned compiler image for this Docker host.'
    ysnp_toolchain --pull --output type=cacheonly
    # Avoid a second large toolchain archive on disk. Check both ends of
    # the pipe, including on POSIX shells without pipefail.
    (ysnp_toolchain --output type=docker,dest=- && : >"$archive_dir/exported") | docker image load
    [ -f "$archive_dir/exported" ] || fail 'Compiler image export failed.'
fi
arch=$(docker image inspect --format '{{.Architecture}}' "$compiler")
case "$arch" in
    amd64) target=x86_64-unknown-linux-musl ;;
    arm64) target=aarch64-unknown-linux-musl ;;
    *) fail 'Expected an AMD64 or ARM64 compiler image.' ;;
esac
image_id=$(docker image inspect --format '{{.Id}}' "$compiler")

# Keep the cache and the five deployable files visible in this checkout.
# Do not follow an existing build link into another mounted directory.
case "$PWD" in *','*|*'"'*) fail 'Choose a checkout path without commas or double quotes for the Docker bind mounts.' ;; esac
ysnp_build_dir() {
    [ ! -L "$1" ] || fail "Unexpected symlink at $1."
    if [ ! -d "$1" ]; then mkdir "$1"; fi
}
ysnp_build_dir rust/build
ysnp_build_dir rust/build/compile
ysnp_build_dir rust/build/compile/cargo
cache=rust/build/compile/$target
ysnp_build_dir "$cache"
ysnp_build_dir "$cache/$target"
for tree in "$cache" "$cache/$target"; do
    ysnp_build_dir "$tree/release"
    ysnp_build_dir "$tree/release/build"
    ysnp_build_dir "$tree/release/build/ysnp"
done
# BuildKit is stopped while the compiler owns the CPU budget. The compiler
# never receives /data, .git, the Docker socket or a writable source tree.
docker buildx stop "$builder" >/dev/null
# Rootless engines do not always map the checkout's owner to UID 0.
# Ask the local daemon for the mapping without changing mount permissions.
owner="$(id -u):$(id -g)"
security=$(docker info --format '{{json .SecurityOptions}}')
case "$security" in
    *rootless*|*userns*)
        mapped=$(docker run --rm --pull never --network none --read-only \
            --cap-drop ALL --security-opt no-new-privileges:true \
            --cpu-period "$period" --cpu-quota "$quota" --cpu-shares 2 \
            --mount "type=bind,src=$PWD/rust/build,dst=/rust/build,readonly" \
            --entrypoint /bin/sh "$image_id" -c 'stat -c "%u:%g" /rust/build')
        case "$mapped" in
            0:0|"$owner") owner=$mapped ;;
            *) fail 'The local Docker user namespace cannot map the build directory to this user.' ;;
        esac ;;
esac

docker run --rm --pull never --name "$builder-compiler" --read-only \
    --cap-drop ALL --security-opt no-new-privileges:true --user "$owner" \
    --cpu-period "$period" --cpu-quota "$quota" --cpu-shares 2 \
    --env "YSNP_CPU_QUOTA=$quota" --env "CARGO_BUILD_JOBS=$jobs" \
    --env "YSNP_TARGET=$target" --env "YSNP_COMPILER=$image_id" \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m,mode=1777 \
    --tmpfs "/$cache/release/build/ysnp:rw,exec,nosuid,nodev,size=32m,mode=1777" \
    --tmpfs "/$cache/$target/release/build/ysnp:rw,exec,nosuid,nodev,size=480m,mode=1777" \
    --mount "type=bind,src=$PWD/rust/build,dst=/rust/build" \
    --mount "type=bind,src=$PWD/rust/src,dst=/rust/src,readonly" \
    --mount "type=bind,src=$PWD/rust/build.rs,dst=/rust/build.rs,readonly" \
    --mount "type=bind,src=$PWD/rust/Cargo.toml,dst=/rust/Cargo.toml,readonly" \
    --mount "type=bind,src=$PWD/rust/Cargo.lock,dst=/rust/Cargo.lock,readonly" \
    --mount "type=bind,src=$PWD/app/public,dst=/app/public,readonly" \
    --mount "type=bind,src=$PWD/app/catalog/feeds.json,dst=/app/catalog/feeds.json,readonly" \
    --mount "type=bind,src=$PWD/dockerbuild/update-signing.pub,dst=/dockerbuild/update-signing.pub,readonly" \
    --mount "type=bind,src=$PWD/dockerbuild/rust/compile.sh,dst=/compile.sh,readonly" \
    "$image_id"
# Recheck effective limits after restarting the builder, before any stage.
ysnp_start_builder

revision=$(git rev-parse --verify HEAD 2>/dev/null || echo unknown)
case "$revision" in
    *[!0-9a-f]*|'') revision=unknown ;;
    *) [ "${#revision}" -eq 40 ] || revision=unknown ;;
esac
ysnp_build_image() {
    if [ -n "${YSNP_RELEASE_TAG:-}" ]; then
        set -- "$@" --label "org.opencontainers.image.revision=$revision" \
            --label "org.opencontainers.image.version=$YSNP_RELEASE_TAG" \
            --label "org.opencontainers.image.source=https://github.com/chackl1990/you-shall-not-pass"
    fi
    docker buildx build --builder "$builder" "$@" --tag "$image" \
        --build-arg "GATE_REVISION=$revision" \
        --file dockerbuild/rust/Dockerfile .
}

# Finish any long-running compilation in the builder's retained cache. Start
# the exporter with a fresh Buildx session. Docker 29 can select the OCI
# exporter for --load, tying that session to the daemon's image importer.
ysnp_build_image --pull --output type=cacheonly
printf '%s\n' 'Exporting the cached image as a local Docker archive.'
# Redirect only the Docker exporter stream. A failed transfer must never
# reach image load or replace a working gateway with a partial archive.
ysnp_build_image --output type=docker,dest=- >"$archive_dir/image.tar"
docker image load --input "$archive_dir/image.tar"
