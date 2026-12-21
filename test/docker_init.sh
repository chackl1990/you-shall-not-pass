#!/usr/bin/env bash
# Exercise the Compose initializer against a disposable bind mount.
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
init() {
  "${compose[@]}" run --rm --no-deps init-data
}
sudo install -d -m 0755 "$dir/data"
sudo touch "$dir/data/.existing"
if init; then echo 'Accepted populated root-owned data' >&2; exit 1; fi
[[ $(stat -c '%u:%a' "$dir/data") == 0:755 ]]
sudo rm "$dir/data/.existing"
init
[[ $(stat -c '%u:%g:%a' "$dir/data") == 10001:10001:700 ]]
sudo touch "$dir/data/.existing"
init
[[ $(sudo stat -c '%u' "$dir/data/.existing") == 0 ]]
"${compose[@]}" run --rm --no-deps gate sh -ec 'test "$(id -u)" = 10001 && touch /data/test'
