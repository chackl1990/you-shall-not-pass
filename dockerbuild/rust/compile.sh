#!/bin/sh
# Runs only inside the disposable toolchain. The checkout is read-only
# except for /rust/build, and the runtime installation is never mounted.
set -eu
fail() { printf '%s\n' "$*" >&2; exit 1; }
if [ -f /sys/fs/cgroup/cpu.max ]; then
    limits=$(cat /sys/fs/cgroup/cpu.max)
    [ "$(cat /sys/fs/cgroup/cpu.weight)" = 1 ] || fail 'Compiler is not at minimum CPU weight.'
else
    base=/sys/fs/cgroup/cpu
    limits="$(cat "$base/cpu.cfs_quota_us") $(cat "$base/cpu.cfs_period_us")"
    [ "$(cat "$base/cpu.shares")" = 2 ] || fail 'Compiler is not at minimum CPU shares.'
fi
[ "$limits" = "$YSNP_CPU_QUOTA 100000" ] || fail 'Compiler CPU quota unavailable or different.'
case "$CARGO_BUILD_JOBS" in 1|2) ;; *) fail 'Unexpected number of Cargo jobs.' ;; esac

target=$(rustc -vV | sed -n 's/^host: //p')
[ "$target" = "$YSNP_TARGET" ] || fail 'Unexpected compiler architecture.'
export HOME=/tmp TMPDIR=/tmp CARGO_HOME=/rust/build/compile/cargo
export CARGO_BUILD_BUILD_DIR="/rust/build/compile/$target" CARGO_TARGET_DIR=/tmp/target
export RUSTFLAGS="-C target-feature=+crt-static" CARGO_INCREMENTAL=0
# Cargo 1.101 stores each package below release/build/<package>. The host
# and target ysnp directories have their own tmpfs mounts. Only dependency
# artifacts, Cargo downloads and the small build manifest persist.
for tree in "$CARGO_BUILD_BUILD_DIR" "$CARGO_BUILD_BUILD_DIR/$target"; do
    [ "$(stat -f -c %T "$tree/release/build/ysnp")" = tmpfs ] || fail 'Missing application tmpfs.'
done
programs='ysnp-supervisor ysnp-management ysnp-certificates ysnp-public ysnp-relay'
manifest="$CARGO_BUILD_BUILD_DIR/complete.sha256"

# Never use a Git revision as a source fingerprint. Include uncommitted
# edits and embedded assets, and check all five outputs before reusing them.
ysnp_sources() {
    printf '%s\n' "$YSNP_COMPILER" "$target" "$RUSTFLAGS"
    sha256sum Cargo.toml Cargo.lock build.rs /compile.sh /dockerbuild/update-signing.pub /app/catalog/feeds.json
    find src /app/public -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
}
ysnp_outputs() {
    for name in $programs; do
        [ -f "build/$name" ] && [ -x "build/$name" ] && [ ! -L "build/$name" ] || return 1
        sha256sum "build/$name" || return 1
    done
}
ysnp_sources > /tmp/inputs
if [ -f "$manifest" ] && [ ! -L "$manifest" ] && ysnp_outputs >/tmp/binaries &&
    cat /tmp/inputs /tmp/binaries | cmp -s - "$manifest"; then
    echo 'Rust sources and binaries unchanged. Reusing ./rust/build.'
    exit 0
fi
nice -n 19 ionice -c 3 chrt --idle 0 cargo build --locked --release --bins --target "$target"
ysnp_sources > /tmp/after
cmp -s /tmp/inputs /tmp/after || fail 'Build inputs changed during compilation. Run the build again.'

release="$CARGO_TARGET_DIR/$target/release"
for name in $programs; do
    binary="$release/$name"
    [ -x "$binary" ] && [ -f "$binary" ] && [ ! -L "$binary" ] || fail 'Missing Rust program.'
    readelf -l "$binary" > /tmp/elf
    if grep -q INTERP /tmp/elf; then fail 'Expected a static Rust program.'; fi
    if [ -L "build/$name" ] || { [ -e "build/$name" ] && [ ! -f "build/$name" ]; }; then
        fail "Unexpected object at ./rust/build/$name."
    fi
done
# Only publish successful builds. A same-filesystem rename never follows
# a stale destination link or truncates a binary another process has open.
stage=$(mktemp -d build/compile/.publish.XXXXXXXX)
cleanup() {
    for name in $programs complete.sha256; do rm -f "$stage/$name"; done
    rmdir "$stage"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
for name in $programs; do
    if [ -x "build/$name" ] && cmp -s "$release/$name" "build/$name"; then continue; fi
    cp "$release/$name" "$stage/$name"
    mv -f "$stage/$name" "build/$name"
done
ysnp_outputs > /tmp/binaries
cat /tmp/inputs /tmp/binaries > "$stage/complete.sha256"
mv -f "$stage/complete.sha256" "$manifest"
echo 'Five static programs ready in ./rust/build.'
