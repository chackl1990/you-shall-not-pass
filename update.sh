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
echo 'Verify the versions and backup. Wait for certificate operations to finish.'
echo 'Recreation disconnects clients and removes temporary runtime patches.'
printf 'Type yes to recreate gate now: '
answer=''
read -r answer || exit 1
[ "$answer" = yes ] || { echo 'Container left unchanged. The local image has been rebuilt.'; exit 1; }
docker compose up -d --no-build --pull never --force-recreate gate
docker compose ps gate
echo 'Check docker compose logs -f gate privately and verify the console and proxy routes.'
