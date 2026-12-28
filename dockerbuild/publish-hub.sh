#!/usr/bin/env bash
# No rebuild or execution of the application in the credentialed job.
set -euo pipefail
: "${DOCKERHUB_USERNAME:?Missing Docker Hub username}" "${DOCKERHUB_TOKEN:?Missing Docker Hub token}"
[[ $GITHUB_SHA =~ ^[0-9a-f]{40}$ ]]
image="$DOCKERHUB_USERNAME/you-shall-not-pass"
mapfile -t tags < "$RUNNER_TEMP/tags"
[[ ${#tags[@]} -gt 0 && v${tags[0]} == "$GITHUB_REF_NAME" ]]
token=$DOCKERHUB_TOKEN
unset DOCKERHUB_TOKEN
declare -A ids digests
for arch in amd64 arm64; do
  docker load -i "$RUNNER_TEMP/images/$arch.tar.gz"
done
for arch in amd64 arm64; do
  ids[$arch]=$(docker image inspect "gate:$arch" | jq -er --arg arch "$arch" --arg sha "$GITHUB_SHA" --arg tag "$GITHUB_REF_NAME" '
    .[0] | select(.Os == "linux" and .Architecture == $arch and
      .Config.Labels["org.opencontainers.image.revision"] == $sha and
      .Config.Labels["org.opencontainers.image.version"] == $tag) | .Id | select(test("^sha256:[0-9a-f]{64}$"))')
done
export DOCKER_CONFIG
DOCKER_CONFIG=$(mktemp -d)
trap 'rm -rf -- "$DOCKER_CONFIG"' EXIT
printf '%s' "$token" | docker login --username "$DOCKERHUB_USERNAME" --password-stdin
unset token
for arch in amd64 arm64; do
  ref="$image:sha-$GITHUB_SHA-$arch"
  docker tag "gate:$arch" "$ref"
  docker push --platform "linux/$arch" "$ref"
  digest=$(docker buildx imagetools inspect "$ref" | awk '$1=="Digest:" {print $2}')
  [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]
  # Docker image stores can identify a single image by config or manifest.
  docker buildx imagetools inspect --raw "$image@$digest" | jq -e --arg id "${ids[$arch]}" --arg digest "$digest" \
    '.config.digest != null and (.config.digest == $id or $digest == $id)' >/dev/null
  digests[$arch]=$digest
done

version="$image:${tags[0]}"
docker buildx imagetools create -t "$version" "$image@${digests[amd64]}" "$image@${digests[arm64]}"
check_index() {
  docker buildx imagetools inspect --raw "$1" | jq -e --arg amd "${digests[amd64]}" --arg arm "${digests[arm64]}" '
    (.manifests | length) == 2 and
    any(.manifests[]; .platform.os == "linux" and .platform.architecture == "amd64" and .digest == $amd) and
    any(.manifests[]; .platform.os == "linux" and .platform.architecture == "arm64" and .digest == $arm)' >/dev/null
}
check_index "$version"
for tag in "${tags[@]:1}"; do
  docker buildx imagetools create -t "$image:$tag" "$version"
  check_index "$image:$tag"
done
