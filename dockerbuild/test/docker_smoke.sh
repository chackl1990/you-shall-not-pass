#!/usr/bin/env bash
# Run only a local image, without mounting an existing data volume.
set -euo pipefail

image=${1:?Usage: bash dockerbuild/test/docker_smoke.sh IMAGE [linux/arm64|linux/amd64] [REVISION]}
platform=${2:-linux/arm64}
case "$platform" in
  linux/amd64|linux/arm64) ;;
  *) echo 'Expected linux/amd64 or linux/arm64' >&2; exit 2 ;;
esac
actual=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")
[[ "$actual" == "$platform" ]] || {
  echo "Expected $platform but inspected $actual" >&2
  exit 1
}
if [[ -n "${3:-}" ]]; then
  revision=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")
  [[ "$revision" == "$3" ]] || { echo "Unexpected image revision for $platform" >&2; exit 1; }
fi

page=$(mktemp)
cid=''
cleanup() {
  rm -f -- "$page"
  if [[ -n "$cid" ]]; then docker rm -fv "$cid" >/dev/null; fi
}
trap cleanup EXIT
# The anonymous /data volume holds the installation key. Never print container logs.
# QEMU user-mode does not implement guest seccomp. Native boots always
# require the filter. Use this flag only for the disposable foreign image.
command=()
policy=()
if [[ "$platform" == linux/arm64 && "$(uname -m)" == x86_64 ]]; then
  # The emulated kernel may also lack Landlock. This disposable test has
  # no host mounts. Never select this fallback for a native image test.
  policy=(-e YSNP_LANDLOCK_MODE=compatibility)
  command=(bundle exec ruby bin/start --emulated-smoke)
fi
# Prove a cold boot with no registry access on each target, then reuse the cache.
docker run --rm "${policy[@]}" --pull=never --platform "$platform" --network none \
  --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
  --entrypoint sh "$image" -ec '
    test ! -e /app/gems/.runtime
    ruby --disable=all bin/prepare-gems --boot > /tmp/first
    grep -Fx "Using prebuilt gems from the image." /tmp/first
    test -s /app/gems/.runtime/load-paths
    # Simulate an interrupted installation in this disposable container.
    test -d /app/gems/gems/puma-*
    rm -rf /app/gems/gems/puma-* /app/gems/specifications/puma-*.gemspec /app/gems/extensions/*/*/puma-*
    ruby --disable=all bin/prepare-gems --boot > /tmp/repaired
    grep -Fx "Using prebuilt gems from the image." /tmp/repaired
    ruby --disable=all bin/prepare-gems --boot > /tmp/second
    if grep -Fq "Using prebuilt gems" /tmp/second; then exit 1; fi
    BUNDLE_GEMFILE=/app/gems/.runtime/Gemfile bundle exec ruby -rnokogiri -rargon2 -rbcrypt -rsqlite3 -rnio -rpuma/puma_http11 -e "puts RUBY_PLATFORM"
  '
# Provision the operator's secret before Landlock locks down the management
# process. A token created after boot requires the rotation IPC, which may
# deliberately fail closed while the supervisor is busy with another job.
if [[ ${#command[@]} == 0 ]]; then command=(bundle exec ruby bin/start); fi
cid=$(docker run "${policy[@]}" --pull=never --platform "$platform" -d --init --cap-drop ALL \
  -e YSNP_DISABLE_GEM_UPDATE=1 -e YSNP_DISABLE_UPDATE_CHECK=1 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777 --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add DAC_OVERRIDE --cap-add CHOWN -e YSNP_METRICS_TOKEN_FILE=/tmp/metrics-test -p 127.0.0.1::81/tcp --entrypoint /bin/sh "$image" -ec '
    umask 077
    openssl rand -hex 32 > "$YSNP_METRICS_TOKEN_FILE"
    exec /bin/sh /app/bin/init-data "$@"
  ' sh "${command[@]}")
address=$(docker port "$cid" 81/tcp)
[[ "$address" =~ ^127\.0\.0\.1:[0-9]+$ ]] || {
  echo "Expected one loopback-only port binding" >&2
  exit 1
}
# The first boot generates a self-signed certificate. Allow for QEMU startup.
for attempt in {1..900}; do
  if [[ "$(docker inspect --format '{{.State.Running}}' "$cid")" != true ]]; then
    docker inspect --format 'exit={{.State.ExitCode}} oom={{.State.OOMKilled}}' "$cid"
    # Allowlist exception types and source positions only, never raw logs.
    docker logs "$cid" 2>&1 | grep -Eo '(/app/|^)(bin/start|lib/[a-z_]+[.]rb):[0-9]+|Errno::[A-Z]+|[A-Za-z]+Error|Mount /tmp as tmpfs|Angie exited|Data directory busy|Segmentation fault|[a-z_]+[.]rb:[0-9]+' | head -30 || true
    echo "$platform stopped before the management page was ready" >&2
    exit 1
  fi
  if status=$(curl --noproxy '*' -ks --connect-timeout 2 --max-time 8 -o "$page" \
      -w '%{http_code}' "https://$address/_gate/setup") &&
      [[ "$status" == 200 ]] && grep -Fq 'action="/_gate/setup"' "$page" && grep -Fq 'id="token"' "$page"; then
    docker exec "$cid" sh -ec 'test "$(id -u):$(id -g)" = 0:0'
    docker exec "$cid" sh -ec '/usr/sbin/angie -v && ! command -v nginx'
    docker exec "$cid" ruby bin/ysnp setup-token | grep -Ex '[A-Za-z0-9_-]{43}' >/dev/null
    if docker logs "$cid" 2>&1 | grep -F 'One-time setup token:' >/dev/null; then
      echo 'Unexpected setup credential in service logs' >&2
      exit 1
    fi
    docker top "$cid" -eo pid,uid,gid | awk 'NR > 1 && ($2 != 0 || $3 != 0) { bad=1 } END { exit (NR < 2 || bad) }'
    docker exec -i "$cid" ruby - < dockerbuild/test/docker_metrics.rb
    [[ "$(docker inspect --format '{{if .State.Health}}active{{else}}off{{end}}' "$cid")" == off ]] || {
      echo 'Unexpected periodic Docker health check' >&2
      exit 1
    }
    docker stop --time 30 "$cid" >/dev/null
    [[ "$(docker inspect --format '{{.State.ExitCode}}' "$cid")" == 0 ]] || {
      echo "$platform did not shut down cleanly" >&2
      exit 1
    }
    echo "$platform passed initial HTTPS setup and graceful shutdown"
    exit 0
  fi
  sleep 2
done
echo "$platform timed out waiting for HTTPS setup" >&2
exit 1
