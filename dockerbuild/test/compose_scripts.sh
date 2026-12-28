#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp install.sh update.sh "$work/"
export TEST_ROOT="$work" PATH="$work:$PATH"
cat >"$work/docker" <<'MOCK'
#!/bin/sh
set -eu
test "$PWD" = "$TEST_ROOT"
echo "$*" >>"$TEST_ROOT/calls"
case "$*" in
  'compose ps --all --quiet gate') echo "${CONTAINER:-}" ;;
  *'bin/ysnp isolation') exit "${PROBE:-0}" ;;
  'compose build '*) exit "${BUILD:-0}" ;;
esac
MOCK
chmod +x "$work/docker"
reject() {
    : >"$work/calls"
    if "$work/$1.sh" </dev/null; then exit 1; fi
    if grep -q '^compose up ' "$work/calls"; then exit 1; fi
}
reject update
PROBE=1 reject install
"$work/install.sh"
grep -Fx 'compose up -d --no-build --pull never gate' "$work/calls"
export CONTAINER=running
reject install
BUILD=1 reject update
PROBE=1 reject update
reject update
echo yes | "$work/update.sh"
grep -Fx 'compose up -d --no-build --pull never --force-recreate gate' "$work/calls"
