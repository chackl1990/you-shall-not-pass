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
# Compose resolves the full application mount relative to the test project.
git archive HEAD app | tar -x -C "$dir"
touch "$dir/app/.mount-test"
sudo install -d -m 0755 "$dir/data"
run() {
  "${compose[@]}" run -e YSNP_DISABLE_GEM_UPDATE=1 --rm --no-deps gate sh -ec 'test "$(id -u):$(id -g)" = 0:0 && test -f /app/.mount-test && touch /data/test'
}
run
[[ $(stat -c '%u:%g:%a' "$dir/data") == 0:0:700 ]]
sudo install -d -m 0700 -o 10001 -g 10001 "$dir/data/backups"
sudo chown 10001:10001 "$dir/data" "$dir/data/test"
run
[[ $(sudo stat -c '%u' "$dir/data/test") == 10001 ]]
[[ $(sudo stat -c '%u' "$dir/data/backups") == 0 ]]

# A read-only checkout must work without the image's compiled portal templates.
mkdir -p app/gems
docker run --rm -e YSNP_DISABLE_GEM_UPDATE=1 --network none --mount "type=bind,src=$dir/app/gems,dst=/app/gems" --mount "type=bind,src=$PWD/app,dst=/app,readonly" "$YSNP_IMAGE" sh -ec '
  test -s public/tabler.min.css && test -s public/tabler.min.js || exit 1
  test ! -e lib/portal_templates.rb
  ruby -rfiddle -e '\''puts $LOADED_FEATURES.grep(%r{/fiddle[.]so$}).fetch(0)'\'' >/tmp/fiddle-path
  bundle exec ruby -rfiddle -e '\''abort unless $LOADED_FEATURES.grep(%r{/fiddle[.]so$}).fetch(0) == File.read("/tmp/fiddle-path").strip'\''
  bundle exec ruby test/portal_test.rb
'
