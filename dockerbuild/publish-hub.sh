#!/usr/bin/env bash
# No rebuild or execution of the application in the credentialed job.
set -euo pipefail
: "${COSIGN_IDENTITY:?Missing release workflow identity}"
: "${DOCKERHUB_USERNAME:?Missing Docker Hub username}" "${DOCKERHUB_TOKEN:?Missing Docker Hub token}"
[[ $GITHUB_SHA =~ ^[0-9a-f]{40}$ ]]
image="chackl/you-shall-not-pass"
mapfile -t tags < "$RUNNER_TEMP/tags"
[[ ${#tags[@]} -gt 0 && v${tags[0]} == "$GITHUB_REF_NAME" ]]
token=$DOCKERHUB_TOKEN
unset DOCKERHUB_TOKEN
declare -A ids digests
for arch in amd64 arm64; do
  docker load -i "$RUNNER_TEMP/images/ysnp-$GITHUB_REF_NAME-linux-$arch-docker.tar.gz"
done
for arch in amd64 arm64; do
  ids[$arch]=$(docker image inspect "$image:${tags[0]}-$arch" | jq -er --arg arch "$arch" --arg sha "$GITHUB_SHA" --arg tag "$GITHUB_REF_NAME" '
    .[0] | select(.Os == "linux" and .Architecture == $arch and
      .Config.Labels["org.opencontainers.image.revision"] == $sha and
      .Config.Labels["org.opencontainers.image.version"] == $tag) | .Id | select(test("^sha256:[0-9a-f]{64}$"))')
done
export DOCKER_CONFIG
DOCKER_CONFIG=$(mktemp -d)
trap 'rm -rf -- "$DOCKER_CONFIG"' EXIT
printf '%s' "$token" | docker login --username "$DOCKERHUB_USERNAME" --password-stdin
unset token
hub_digest() {
  local digest
  digest=$(docker buildx imagetools inspect "$1" | awk '$1=="Digest:" {print $2}')
  [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
  printf '%s\n' "$digest"
}
for arch in amd64 arm64; do
  ref="$image:${tags[0]}-$arch"
  docker push --platform "linux/$arch" "$ref"
  digest=$(hub_digest "$ref")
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
digests[index]=$(hub_digest "$version")
index="$image@${digests[index]}"
check_index "$index"

# Docker Hub can take a few seconds to list a new OCI signature. Cosign
# exits 10 if none are visible. Never retry a failed identity or trust check.
verify_hub_signature() {
  local delay rc
  for delay in 0 2 4 8 16 30; do
    if (( delay )); then
      echo "Waiting ${delay}s for Docker Hub to list the signature for $1." >&2
      sleep "$delay"
    fi
    cosign verify --certificate-identity "$COSIGN_IDENTITY" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com "$1" >/dev/null && return 0
    rc=$?
    [[ $rc == 10 ]] || return "$rc"
  done
  return 10
}

# Sign immutable digests only. Never advance the moving channels until
# both platform signatures and the index signature verify for this release.
for target in amd64 arm64 index; do
  ref="docker.io/$image@${digests[$target]}"
  cosign sign --yes --oidc-provider github-actions "$ref"
  verify_hub_signature "$ref"
  printf '%s=%s\n' "$target" "${digests[$target]}" >> "$GITHUB_OUTPUT"
done
for tag in "${tags[@]:1}"; do
  docker buildx imagetools create -t "$image:$tag" "$index"
  [[ $(hub_digest "$image:$tag") == "${digests[index]}" ]]
done
