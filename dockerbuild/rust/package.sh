#!/usr/bin/env bash
# Package the exact native binaries installed in this job's runtime image.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $ARCH == amd64 || $ARCH == arm64 ]]
[[ $GITHUB_REF_NAME =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
[[ $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
export YSNP_RUST_IMAGE=ysnp:local YSNP_RELEASE_TAG="$GITHUB_REF_NAME"
sh dockerbuild/rust/build.sh
[[ $(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$YSNP_RUST_IMAGE") == "linux/$ARCH" ]]

out="$RUNNER_TEMP/release"
mkdir -p "$out"
base="ysnp-$GITHUB_REF_NAME-linux-$ARCH"
ref="chackl/you-shall-not-pass:${GITHUB_REF_NAME#v}-$ARCH"
docker tag "$YSNP_RUST_IMAGE" "$ref"
docker save "$ref" | gzip -n -1 > "$out/$base-docker.tar.gz"
tar --owner=0 --group=0 --numeric-owner --mtime="@$(git log -1 --format=%ct)" \
  --mode='u+rwX,go+rX,go-w' -cf - LICENSE -C app Tabler-LICENSE -C ../rust/build \
  ysnp-supervisor ysnp-management ysnp-certificates ysnp-public ysnp-relay \
  | gzip -n -1 > "$out/$base-bin.tar.gz"

# Use the native supervisor to validate the image's ELF files and describe
# their exact bytes. Only this unprivileged build job runs the image.
case "$PRERELEASE" in
  true) kind=prerelease ;;
  false) kind=release ;;
  *) exit 1 ;;
esac
files=$(mktemp -d "$RUNNER_TEMP/binaries.XXXXXXXX")
container=$(docker create --network none "$ref")
trap 'docker rm -v "$container" >/dev/null; rm -rf -- "$files"' EXIT
docker cp "$container:/usr/local/bin/." "$files/"
chmod 0755 "$files"
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --entrypoint /usr/local/bin/ysnp-supervisor \
  --mount "type=bind,src=$files,dst=/release,readonly" "$ref" \
  update manifest "$GITHUB_SHA" "$GITHUB_REF_NAME" "$kind" > "$out/$base-manifest.json"
