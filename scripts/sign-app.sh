#!/usr/bin/env bash
# Offline release packaging for a locally built, reviewed image. The private
# key never enters Docker. This command neither creates a tag nor publishes.
set -euo pipefail
export LC_ALL=C
unset YSNP_SIGNING_PRIVATE_KEY
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# == 4 || $# == 5 ]] || fail 'Usage: sign-app.sh release|prerelease TAG /absolute/signing.key /absolute/new-directory [local-image]'
case $1 in
    release) pre=false ;;
    prerelease) pre=true ;;
    *) fail 'Choose release or prerelease.' ;;
esac
kind=$1
tag=$2
[[ $tag =~ ^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,127}$ && $tag != *..* && $tag != *. && $tag != *.lock ]] || fail 'Invalid tag.'
[[ $3 == /* && $4 == /* && ! -L $3 && -f $3 && -O $3 && ! -e $4 && ! -L $4 ]] || fail 'Use an owned private key and a new output directory outside this checkout.'
key=$(realpath -e -- "$3")
[[ $(stat -c %a "$key") =~ ^[46]00$ ]] || fail 'The signing key must be owner-only.'
dest=$(realpath -m -- "$4")
parent=$(dirname -- "$dest")
cd -P -- "$(dirname -- "$0")/.."
[[ $key != "$PWD"/* && $dest != "$PWD"/* && $dest != "$PWD" && -d $parent && $parent != *,* ]] || fail 'Choose existing parent directories outside the checkout.'
sha=$(git rev-parse --verify HEAD)
[[ $sha =~ ^[0-9a-f]{40}$ && -z $(git status --porcelain --untracked-files=normal) ]] || fail 'Use a clean checkout of the exact reviewed commit.'
image=${5:-ysnp-rust-gate:local}
info=$(docker image inspect --format '{{.Id}} {{.Os}} {{.Architecture}}' -- "$image")
read -r id os arch <<< "$info"
[[ $os == linux && $id =~ ^sha256:[0-9a-f]{64}$ ]] || fail 'Expected a local Linux image.'
case "$arch" in
    amd64) arch=x86_64 ;;
    arm64) arch=aarch64 ;;
    *) fail 'Unsupported architecture.' ;;
esac
work=$(mktemp -d -- "$parent/.ysnp-sign.XXXXXXXX")
container=''
cleanup() {
    if [[ -n $container ]]; then docker rm -v "$container" >/dev/null || true; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/release" "$work/assets"
public=dockerbuild/update-signing.pub
openssl pkey -pubin -in "$public" -outform DER -out "$work/trusted.der"
openssl pkey -in "$key" -pubout -outform DER -out "$work/signer.der"
cmp -s "$work/trusted.der" "$work/signer.der" || fail 'The private key does not match the repository public key.'
container=$(docker create --network none "$id")
docker cp "$container:/etc/ysnp/revision" "$work/revision"
[[ -f $work/revision && ! -L $work/revision && $(cat "$work/revision") == "$sha" ]] || fail 'The image revision differs from this checkout.'
files=(ysnp-certificates ysnp-management ysnp-public ysnp-relay ysnp-supervisor)
hashes=''
for name in "${files[@]}"; do
    file="$work/release/$name"
    docker cp "$container:/usr/local/bin/$name" "$file"
    [[ -s $file && -f $file && ! -L $file ]] || fail "Invalid release file $name."
    chmod 0555 "$file"
    digest=$(sha256sum < "$file")
    hashes+="${hashes:+,}\"$name\":\"${digest%% *}\""
done
# Independently compare every field and hash to the supervisor's canonical
# manifest before signing. No directory containing key material is mounted.
printf '{"repository":"chackl1990/you-shall-not-pass","commit":"%s","architecture":"%s","tag":"%s","prerelease":%s,"files":{%s}}' \
    "$sha" "$arch" "$tag" "$pre" "$hashes" >"$work/expected"
invoke() {
    docker run --rm --network none --read-only --cap-drop ALL \
        --security-opt no-new-privileges:true --entrypoint /usr/local/bin/ysnp-supervisor \
        --mount "type=bind,src=$work/release,dst=/release,readonly" "$id" update "$@"
}
manifest="$work/release/manifest.json"
signature="$work/release/manifest.sig"
chmod 0755 "$work/release"
invoke manifest "$sha" "$tag" "$kind" >"$manifest"
cmp -s "$work/expected" "$manifest" || fail 'The manifest does not describe the extracted files.'
openssl pkeyutl -sign -rawin -inkey "$key" -in "$manifest" -out "$signature"
openssl pkeyutl -verify -rawin -pubin -inkey "$public" -in "$manifest" -sigfile "$signature"
chmod 0444 "$manifest" "$signature"
invoke verify "$sha"
for name in "${files[@]}" manifest.json manifest.sig; do
    mv -- "$work/release/$name" "$work/assets/$arch-$name"
done
mv -T -n -- "$work/assets" "$dest"
[[ ! -e $work/assets ]] || fail 'Output already exists.'
printf 'Signed local %s assets for %s at %s. Nothing was published.\n' "$arch" "$sha" "$dest"
