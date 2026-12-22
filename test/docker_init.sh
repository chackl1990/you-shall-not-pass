#!/usr/bin/env bash
set -euo pipefail
export YSNP_IMAGE=${1:?expected a local test image}
dir=$(mktemp -d)
export COMPOSE_PROJECT_NAME="gate-init-$$"
compose=(docker compose --project-directory "$dir" -f "$PWD/compose.yaml")
cleanup() {
  "${compose[@]}" down >/dev/null
  sudo rm -rf -- "$dir"
}
trap cleanup EXIT
sudo install -d -m 0755 "$dir/data"
run() {
  "${compose[@]}" run --rm --no-deps gate sh -ec 'test "$(id -u):$(id -g)" = 0:0 && touch /data/test'
}
run
[[ $(stat -c '%u:%g:%a' "$dir/data") == 0:0:700 ]]
sudo install -d -m 0700 -o 10001 -g 10001 "$dir/data/backups"
sudo chown 10001:10001 "$dir/data" "$dir/data/test"
run
[[ $(sudo stat -c '%u' "$dir/data/test") == 10001 ]]
[[ $(sudo stat -c '%u' "$dir/data/backups") == 0 ]]
