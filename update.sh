#!/bin/sh
# Refresh the local image. Application updates use the signed console workflow.
set -eu
cd -P -- "$(dirname -- "$0")"
docker compose config --quiet
existing=$(docker compose ps --all --quiet gate)
if [ -z "$existing" ]; then
    echo 'No gate container in this project. Check your Compose settings or use ./install.sh.' >&2
    exit 1
fi
echo 'Building from this checkout. Use Operations > Updates for signed application updates.'
docker compose build --pull --no-cache gate
probe() {
    docker compose run --rm --no-deps --pull never --entrypoint "$@"
}
probe ruby gate --disable=all bin/ysnp isolation
probe ruby gate -v
probe dpkg-query gate -W angie angie-module-headers-more
yellow='' red='' reset=''
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    yellow=$(printf '\033[33m')
    red=$(printf '\033[31m')
    reset=$(printf '\033[0m')
fi
printf '\n%sVerify the versions and backup. Wait for certificate operations to finish.\n' "$yellow"
printf 'Recreating the container restarts the gateway, disconnects clients and removes temporary runtime patches.%s\n' "$reset"
printf 'Type %syes%s to recreate gate now: ' "$red" "$reset"
answer=''
read -r answer || exit 1
[ "$answer" = yes ] || { echo 'Container left unchanged. The local image has been rebuilt.'; exit 1; }
docker compose up -d --no-build --pull never --force-recreate gate
docker compose ps gate
echo 'Check docker compose logs -f gate privately and verify the console and proxy routes.'
