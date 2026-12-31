#!/usr/bin/env bash
# Exercise the real publication script without a daemon, registry or credentials.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export RUNNER_TEMP="$work" DOCKERHUB_USERNAME=example DOCKERHUB_TOKEN=fixture
export GITHUB_REF_NAME=v0.0.1 GITHUB_OUTPUT="$work/output" COSIGN_IDENTITY=release-identity
export GITHUB_SHA AMD ARM AMD_ID ARM_ID INDEX
GITHUB_SHA=$(printf '%040d' 1)
INDEX=sha256:$(printf '%064d' 5)
AMD=sha256:$(printf '%064d' 1) ARM=sha256:$(printf '%064d' 2)
AMD_ID=sha256:$(printf '%064d' 3) ARM_ID=sha256:$(printf '%064d' 4)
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
  'buildx imagetools inspect '*) echo "Digest: $INDEX" ;;
  *) exit 99 ;;
esac
)
cosign() {
  echo "$*" >>"$RUNNER_TEMP/log"
  case "$*" in
    "sign --yes --oidc-provider github-actions docker.io/chackl/you-shall-not-pass@sha256:"*) ;;
    "verify --certificate-identity $COSIGN_IDENTITY "*"--certificate-oidc-issuer https://token.actions.githubusercontent.com "*)
      if [[ -n ${BAD_SIGNATURE:-} ]]; then return 12; fi
      if [[ -n ${MISSING_SIGNATURE:-} ]]; then return 10; fi
      if [[ -n ${DELAYED_SIGNATURE:-} && ! -f $RUNNER_TEMP/visible ]]; then
        touch "$RUNNER_TEMP/visible"
        return 10
      fi ;;
    *) return 1 ;;
  esac
}
sleep() { echo "sleep $1" >>"$RUNNER_TEMP/log"; }
export -f docker cosign sleep
printf '0.0.1\nprerelease\n' > "$work/tags"
if OVERRIDE=amd64 bash dockerbuild/publish-hub.sh; then exit 1; fi
grep -q '^image inspect chackl/you-shall-not-pass:0.0.1-arm64' "$work/log"
if grep -q '^login' "$work/log"; then exit 1; fi
if BROKEN=1 bash dockerbuild/publish-hub.sh; then exit 1; fi
grep -q 'create -t chackl/you-shall-not-pass:0.0.1 ' "$work/log"
if BAD_SIGNATURE=1 bash dockerbuild/publish-hub.sh; then exit 1; fi
if grep -q '^sleep ' "$work/log"; then exit 1; fi
if MISSING_SIGNATURE=1 bash dockerbuild/publish-hub.sh 2>"$work/error"; then exit 1; fi
[[ $(grep -c '^sleep ' "$work/log") == 5 ]]
if grep -q ':prerelease' "$work/log"; then exit 1; fi
: > "$work/log"
DELAYED_SIGNATURE=1 bash dockerbuild/publish-hub.sh
[[ $(grep -c '^sleep ' "$work/log") == 1 ]]
[[ $(grep -c '^sign ' "$work/log") == 3 ]]
[[ $(grep -c '^verify ' "$work/log") == 4 ]]
for digest in "$AMD" "$ARM" "$INDEX"; do
  grep -Fxq "sign --yes --oidc-provider github-actions docker.io/chackl/you-shall-not-pass@$digest" "$work/log"
  grep -q "^verify .*@$digest$" "$work/log"
done
diff -u <(printf 'amd64=%s\narm64=%s\nindex=%s\n' "$AMD" "$ARM" "$INDEX") "$GITHUB_OUTPUT"
for arch in amd64 arm64; do
  grep -Fxq "load -i $work/images/ysnp-$GITHUB_REF_NAME-linux-$arch-docker.tar.gz" "$work/log"
  grep -Fxq "push --platform linux/$arch chackl/you-shall-not-pass:0.0.1-$arch" "$work/log"
done
grep -q 'create -t chackl/you-shall-not-pass:prerelease ' "$work/log"
if grep -Eq ':latest|fixture' "$work/log"; then exit 1; fi
printf '0.0.1\n0.0\n0\nlatest\n' > "$work/tags"
bash dockerbuild/publish-hub.sh
grep -q 'create -t chackl/you-shall-not-pass:latest ' "$work/log"
echo 'PASS Docker Hub publication, architecture, index, delayed, missing and invalid signatures'
