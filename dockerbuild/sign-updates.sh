#!/usr/bin/env bash
# Sign only canonical manifests reproduced from the two binary archives.
# Never run a downloaded program or pass the PEM on disk, in argv or to Docker.
set -euo pipefail
umask 077
key=${YSNP_SIGNING_PRIVATE_KEY:?Missing production-signing secret YSNP_SIGNING_PRIVATE_KEY}
unset YSNP_SIGNING_PRIVATE_KEY
public=dockerbuild/update-signing.pub
[[ $GITHUB_SHA =~ ^[0-9a-f]{40}$ && $GITHUB_REPOSITORY == chackl1990/you-shall-not-pass ]]
[[ $GITHUB_REF_NAME =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
[[ $PRERELEASE == true || $PRERELEASE == false ]]
out="$RUNNER_TEMP/release"
mkdir "$out"
# Compare the public halves before signing anything. The private key is
# supplied only to OpenSSL on stdin, with no interactive password prompt.
printf '%s\n' "$key" | openssl pkey -passin pass: -pubout -outform DER > "$RUNNER_TEMP/signer.der"
openssl pkey -pubin -in "$public" -outform DER -out "$RUNNER_TEMP/trusted.der"
cmp -s "$RUNNER_TEMP/signer.der" "$RUNNER_TEMP/trusted.der" || {
  echo 'Signing key does not match dockerbuild/update-signing.pub' >&2
  exit 1
}

for arch in amd64 arm64; do
  case $arch in
    amd64) platform=x86_64 ;;
    arm64) platform=aarch64 ;;
  esac
  base="$RUNNER_TEMP/images/ysnp-$GITHUB_REF_NAME-linux-$arch"
  hashes=''
  for name in ysnp-certificates ysnp-management ysnp-public ysnp-relay ysnp-supervisor; do
    file="$out/$platform-$name"
    # Stream only the fixed member into a fresh regular file. Archive paths,
    # links and permissions are never restored on the signing runner.
    tar -xOzf "$base-bin.tar.gz" -- "$name" > "$file"
    [[ -s $file && $(stat -c %s "$file") -le 67108864 ]]
    digest=$(sha256sum < "$file")
    hashes+="${hashes:+,}\"$name\":\"${digest%% *}\""
  done
  manifest="$out/$platform-manifest.json"
  printf '{"repository":"%s","commit":"%s","architecture":"%s","tag":"%s","prerelease":%s,"files":{%s}}' \
    "$GITHUB_REPOSITORY" "$GITHUB_SHA" "$platform" "$GITHUB_REF_NAME" "$PRERELEASE" "$hashes" > "$manifest"
  cmp "$manifest" "$base-manifest.json"
  mv "$base-bin.tar.gz" "$base-docker.tar.gz" "$out/"
done
for platform in x86_64 aarch64; do
  manifest="$out/$platform-manifest.json"
  signature="$out/$platform-manifest.sig"
  printf '%s\n' "$key" | openssl pkeyutl -sign -rawin -inkey /dev/stdin -passin pass: \
    -in "$manifest" -out "$signature"
  [[ $(stat -c %s "$signature") == 64 ]]
  openssl pkeyutl -verify -rawin -pubin -inkey "$public" -in "$manifest" -sigfile "$signature"
done
unset key
cd "$out"
sha256sum ysnp-*.tar.gz x86_64-* aarch64-* > SHA256SUMS
