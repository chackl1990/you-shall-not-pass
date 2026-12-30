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
