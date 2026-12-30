#!/usr/bin/env bash
# Exercise the real publication script without a daemon, registry or credentials.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export RUNNER_TEMP="$work" DOCKERHUB_USERNAME=example DOCKERHUB_TOKEN=fixture
export GITHUB_REF_NAME=v0.0.1 GITHUB_SHA=$(printf '%040d' 1)
export AMD=sha256:$(printf '%064d' 1) ARM=sha256:$(printf '%064d' 2)
export AMD_ID=sha256:$(printf '%064d' 3) ARM_ID=sha256:$(printf '%064d' 4)
# CI mounts /tmp with noexec. Keep the mock in Bash and isolate each call.
docker() (
set -eu
echo "$*" >>"$RUNNER_TEMP/log"
case "$*" in
  'load '*|'tag '*|'push '*|'buildx imagetools create '*) ;;
  'login '*) test "$(cat)" = fixture ;;
  'image inspect chackl/you-shall-not-pass:'*)
    arch=${3##*-}
    id=$AMD_ID
    if [[ $arch == arm64 ]]; then id=$ARM_ID; arch=${OVERRIDE:-arm64}; fi
    jq -n --arg id "$id" --arg arch "$arch" '[{Os:"linux",Id:$id,Architecture:$arch,Config:{Labels:{"org.opencontainers.image.revision":env.GITHUB_SHA,"org.opencontainers.image.version":env.GITHUB_REF_NAME}}}]' ;;
  'buildx imagetools inspect --raw '*@"$AMD") echo "{\"config\":{\"digest\":\"$AMD_ID\"}}" ;;
  'buildx imagetools inspect --raw '*@"$ARM") echo "{\"config\":{\"digest\":\"$ARM_ID\"}}" ;;
  'buildx imagetools inspect --raw '*)
    if [[ -n ${BROKEN:-} ]]; then echo '{"manifests":[]}'; exit; fi
    jq -n '{manifests:[{platform:{os:"linux",architecture:"amd64"},digest:env.AMD},{platform:{os:"linux",architecture:"arm64"},digest:env.ARM}]}' ;;
  'buildx imagetools inspect '*-amd64) echo "Digest: $AMD" ;;
  'buildx imagetools inspect '*-arm64) echo "Digest: $ARM" ;;
  *) exit 99 ;;
esac
)
export -f docker
printf '0.0.1\nprerelease\n' > "$work/tags"
if OVERRIDE=amd64 bash dockerbuild/publish-hub.sh; then exit 1; fi
grep -q '^image inspect chackl/you-shall-not-pass:0.0.1-arm64' "$work/log"
if grep -q '^login' "$work/log"; then exit 1; fi
if BROKEN=1 bash dockerbuild/publish-hub.sh; then exit 1; fi
grep -q 'create -t chackl/you-shall-not-pass:0.0.1 ' "$work/log"
if grep -q ':prerelease' "$work/log"; then exit 1; fi
bash dockerbuild/publish-hub.sh
for arch in amd64 arm64; do
  grep -Fxq "load -i $work/images/ysnp-$GITHUB_REF_NAME-linux-$arch-docker.tar.gz" "$work/log"
  grep -Fxq "push --platform linux/$arch chackl/you-shall-not-pass:0.0.1-$arch" "$work/log"
done
grep -q 'create -t chackl/you-shall-not-pass:prerelease ' "$work/log"
if grep -Eq ':latest|fixture' "$work/log"; then exit 1; fi
printf '0.0.1\n0.0\n0\nlatest\n' > "$work/tags"
bash dockerbuild/publish-hub.sh
grep -q 'create -t chackl/you-shall-not-pass:latest ' "$work/log"
echo 'PASS Docker Hub publication, wrong architecture and incomplete index'
