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

yellow='' reset=''
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    yellow=$(printf '\033[33m')
    reset=$(printf '\033[0m')
fi
printf '\nFirst administrator setup\n'
echo '1. Wait for management to start. Check the certificate fingerprint in a private terminal.'
echo '   docker compose logs -f gate'
echo '   Press Ctrl+C to leave the logs. The container keeps running.'
printf '%s2. Open https://SERVER-IP:81 in your browser from a trusted network.%s\n' "$yellow" "$reset"
echo '   Use your Docker host address and the published HTTPS management port.'
echo '   Verify the SHA-256 fingerprint against the log before trusting the certificate.'
echo '3. Create a one-time setup token on the Docker host with this command.'
echo '   docker compose exec gate ruby bin/ysnp setup-token'
echo '   The token is valid for 10 minutes. Run the command again for a new token.'
echo '   A new token or a restart invalidates the previous token.'
echo '4. Enter the token in the browser and create your first administrator account.'
echo '   Once a management account exists, setup tokens are disabled.'
