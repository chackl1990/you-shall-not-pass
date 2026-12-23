#!/usr/bin/env bash
# Called after GHCR login. Print only the pinned multi-platform reference.
set -euo pipefail
image="ghcr.io/${GITHUB_REPOSITORY_OWNER,,}/ysnp-base"
grep -Fxq 'FROM ${BASE_IMAGE} AS app' dockerbuild/Dockerfile
key=$({
  sed '/^FROM ${BASE_IMAGE} AS app$/,$d' dockerbuild/Dockerfile | sha256sum
  sha256sum dockerbuild/install-angie.sh
} | sha256sum | cut -d' ' -f1)
tag="$image:trixie-$key"
digest=''
if [[ "${FORCE_BASE:-false}" != true ]]; then
  if info=$(docker buildx imagetools inspect "$tag" 2>"$RUNNER_TEMP/base-error"); then
    digest=$(awk '$1 == "Digest:" {print $2; exit}' <<< "$info")
    [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || exit 1
  elif ! grep -Eiq 'not found|manifest unknown|manifest_unknown' "$RUNNER_TEMP/base-error"; then
    cat "$RUNNER_TEMP/base-error" >&2
    exit 1
  fi
fi
if [[ -z "$digest" ]]; then
  result="$RUNNER_TEMP/base-build.json"
  docker buildx build -f dockerbuild/Dockerfile --platform linux/amd64,linux/arm64 --target base --pull --no-cache \
    --label "org.opencontainers.image.source=$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
    --metadata-file "$result" --push -t "$tag" . >&2
  digest=$(jq -er '."containerimage.digest" | select(test("^sha256:[a-f0-9]{64}$"))' "$result")
fi
docker buildx imagetools inspect --raw "$image@$digest" | jq -e '
  [.manifests[].platform | select(.os == "linux") | .architecture] |
  contains(["amd64","arm64"])' >/dev/null
echo "$image@$digest"
