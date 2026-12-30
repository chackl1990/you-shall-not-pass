#!/usr/bin/env bash
# Offline packaging and channel selection. No registry, secrets or GitHub events.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export GITHUB_REF_NAME=v0.1.0 GITHUB_SHA RUNNER_TEMP="$work"
GITHUB_SHA=$(git rev-parse HEAD)
event="$work/event.json"
tags() {
  jq -ser --slurpfile event "$event" --arg tag "$GITHUB_REF_NAME" -f dockerbuild/release-tags.jq
}
for pre in true false; do
  jq -n --argjson pre "$pre" '{release:{id:5,tag_name:env.GITHUB_REF_NAME,prerelease:$pre,draft:false}}' > "$event"
  page=$(jq '[.release, (.release | .id=6 | .tag_name="v1.0.0" | .draft=true),
          (.release | .id=7 | .tag_name="v1.0.0" | .prerelease=(.prerelease|not))]' "$event")
  if tags <<< '[]' 2>/dev/null; then exit 1; fi
  if jq '.[0].prerelease |= not' <<< "$page" | tags 2>/dev/null; then exit 1; fi
  if [[ $pre == true ]]; then
    [[ $(tags <<< "$page") == $'0.1.0\nprerelease' ]]
  else
    [[ $(tags <<< "$page") == $'0.1.0\n0.1\n0\nlatest' ]]
    [[ $(jq '., [.[0] | .id=8 | .tag_name="v0.10.0"]' <<< "$page" | tags) == $'0.1.0\n0.1' ]]
  fi
  [[ $(jq '., [.[0] | .id=8 | .tag_name="v0.1.1"]' <<< "$page" | tags) == '0.1.0' ]]
done

mkdir -p "$work"/{dockerbuild/rust,app,rust/build/compile}
cp dockerbuild/rust/package.sh "$work/dockerbuild/rust/"
cp LICENSE "$work/"
cp app/Tabler-LICENSE "$work/app/"
cd "$work"
programs=(ysnp-{supervisor,management,certificates,public,relay})
touch rust/build/compile/ignored
for program in "${programs[@]}"; do
  printf '%s\n' "$program" > "rust/build/$program"
  chmod 700 "rust/build/$program"
done
echo 'test "$YSNP_RELEASE_TAG" = v0.1.0' > dockerbuild/rust/build.sh
git() {
  case "$1" in
    rev-parse) echo "$GITHUB_SHA" ;;
    log) echo 1700000000 ;;
    *) return 1 ;;
  esac
}
docker() {
  case "$*" in
    'image inspect '*) echo "linux/${OVERRIDE:-$ARCH}" ;;
    "tag ysnp:local chackl/you-shall-not-pass:0.1.0-$ARCH") ;;
    "save chackl/you-shall-not-pass:0.1.0-$ARCH") echo "$2" ;;
    *) return 1 ;;
  esac
}
export -f git docker
if OVERRIDE=amd64 ARCH=arm64 bash dockerbuild/rust/package.sh; then exit 1; fi
if GITHUB_REF_NAME=../invalid ARCH=amd64 bash dockerbuild/rust/package.sh; then exit 1; fi
for arch in amd64 arm64; do
  ARCH="$arch" bash dockerbuild/rust/package.sh
  base="release/ysnp-v0.1.0-linux-$arch"
  [[ $(gzip -dc "$base-docker.tar.gz") == "chackl/you-shall-not-pass:0.1.0-$arch" ]]
  mkdir "$arch"
  tar -xzf "$base-bin.tar.gz" -C "$arch"
  [[ $(tar -tzf "$base-bin.tar.gz" | wc -l) == 7 ]]
  for program in "${programs[@]}"; do
    [[ -x "$arch/$program" ]]
    cmp "$arch/$program" "rust/build/$program"
  done
  cmp "$arch/LICENSE" LICENSE
  cmp "$arch/Tabler-LICENSE" app/Tabler-LICENSE
done
echo 'PASS release archives, architecture checks and release channels'
