#!/bin/sh
# Install from a trusted local checkout with Docker Compose v2.
set -eu
cd -P -- "$(dirname -- "$0")"
docker compose config --quiet
existing=$(docker compose ps --all --quiet gate)
if [ -n "$existing" ]; then
    echo 'A gate container already exists. Use ./update.sh for an image rebuild.' >&2
    exit 1
fi
docker compose build --pull gate
docker compose run --rm --no-deps --pull never --entrypoint ruby gate --disable=all bin/ysnp isolation
docker compose up -d --no-build --pull never gate
docker compose ps gate
echo 'Check docker compose logs -f gate privately, then run docker compose exec gate ruby bin/ysnp setup-token.'
