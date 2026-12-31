#!/usr/bin/env bash
# Offline packaging and channel selection. No registry, secrets or GitHub events.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export GITHUB_REF_NAME=v0.1.0 GITHUB_SHA RUNNER_TEMP="$work" PRERELEASE=true GITHUB_REPOSITORY=chackl1990/you-shall-not-pass
GITHUB_SHA=$(command git rev-parse HEAD)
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
cp dockerbuild/sign-{archives,updates}.sh "$work/dockerbuild/"
cp LICENSE "$work/"
cp app/Tabler-LICENSE "$work/app/"
cd "$work"
programs=(ysnp-{supervisor,management,certificates,public,relay})
touch rust/build/compile/ignored
for program in "${programs[@]}"; do
  printf '%s\n' "$program" > "rust/build/$program"
  chmod 700 "rust/build/$program"
done
cat > dockerbuild/rust/build.sh <<'BUILD'
test "$YSNP_RELEASE_TAG" = v0.1.0
BUILD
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
    'create --network none '*) echo test-image ;;
    'rm -v test-image'|'cp test-image:/usr/local/bin/. '*) ;;
    'run --rm --network none --read-only --cap-drop ALL '*' update manifest '"$GITHUB_SHA $GITHUB_REF_NAME "*)
      local platform=x86_64
      [[ $ARCH == amd64 ]] || platform=aarch64
      (cd rust/build && sha256sum ysnp-*) | jq -Rscj --arg platform "$platform" --arg kind "${!#}" '
        {repository:env.GITHUB_REPOSITORY,commit:env.GITHUB_SHA,architecture:$platform,
         tag:env.GITHUB_REF_NAME,prerelease:($kind=="prerelease"),
         files:(split("\n") | map(select(length>0) | split("  ") | {(.[1]):.[0]}) | add)}' ;;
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

# Use a throwaway Ed25519 key. No dependency on repository secrets or OIDC.
key=$(openssl genpkey -algorithm Ed25519)
printf '%s\n' "$key" | openssl pkey -pubout -out dockerbuild/update-signing.pub
mv release images
sign() {
  local dir
  dir=$(mktemp -d "$work/sign.XXXXXXXX")
  cp -R images "$dir/"
  RUNNER_TEMP=$dir YSNP_SIGNING_PRIVATE_KEY=$1 bash dockerbuild/sign-updates.sh || return 1
  signed=$dir/release
}
if sign '' 2>/dev/null || sign "$(openssl genpkey -algorithm Ed25519)" 2>/dev/null; then exit 1; fi
if PRERELEASE=false sign "$key" >/dev/null; then exit 1; fi
if GITHUB_SHA=$(printf '%040d' 5) sign "$key" >/dev/null; then exit 1; fi
# The archive must agree with the manifest generated inside the image.
archive=images/ysnp-v0.1.0-linux-amd64-bin.tar.gz
cp "$archive" original.tar.gz
printf 'modified\n' > amd64/ysnp-relay
tar -czf "$archive" -C amd64 "${programs[@]}"
if sign "$key" >/dev/null; then exit 1; fi
mv original.tar.gz "$archive"
cosign() {
  case "$*" in
    'sign-blob --yes --oidc-provider github-actions --bundle '*) [[ $6 == "$7.sigstore.json" ]] && cp "$7" "$6" ;;
    'verify-blob --bundle '*'--certificate-identity test-identity '*'--certificate-oidc-issuer https://token.actions.githubusercontent.com '*)
      cmp "$3" "${!#}" ;;
    *) return 1 ;;
  esac
}
export -f cosign
export COSIGN_IDENTITY=test-identity
for pre in true false; do
  export PRERELEASE=$pre
  if [[ $pre == false ]]; then
    for arch in amd64 arm64; do ARCH=$arch bash dockerbuild/rust/package.sh; done
    mv release/* images/
  fi
  sign "$key"
  [[ $(wc -l < "$signed/SHA256SUMS") == 18 ]]
  for platform in x86_64 aarch64; do
    openssl pkeyutl -verify -rawin -pubin -inkey dockerbuild/update-signing.pub \
      -in "$signed/$platform-manifest.json" -sigfile "$signed/$platform-manifest.sig"
    for program in "${programs[@]}"; do cmp "rust/build/$program" "$signed/$platform-$program"; done
  done
  publish=$(mktemp -d "$work/publish.XXXXXXXX")
  mv "$signed" "$publish/images"
  RUNNER_TEMP=$publish bash dockerbuild/sign-archives.sh >/dev/null
  [[ $(find "$publish/images" -name '*.sigstore.json' | wc -l) == 5 ]]
  echo corrupt >> "$publish/images/aarch64-ysnp-relay"
  if RUNNER_TEMP=$publish bash dockerbuild/sign-archives.sh &>/dev/null; then exit 1; fi
done
echo 'PASS release and prerelease update signatures, bundles, keys, channels and corruption checks'
