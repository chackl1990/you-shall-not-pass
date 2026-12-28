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
"$work/install.sh" >"$work/install.log"
grep -F 'https://SERVER-IP:81' "$work/install.log"
grep -Fx '   docker compose exec gate ruby bin/ysnp setup-token' "$work/install.log"
grep -F 'valid for 10 minutes' "$work/install.log"
if grep -q 'setup-token' "$work/calls"; then exit 1; fi
grep -Fx 'compose up -d --no-build --pull never gate' "$work/calls"
export CONTAINER=running
reject install
BUILD=1 reject update
PROBE=1 reject update
reject update
echo yes | "$work/update.sh" >"$work/update.log"
grep -F 'Type yes to recreate gate now' "$work/update.log"
if grep -q "$(printf '\033')" "$work/install.log" "$work/update.log"; then exit 1; fi
grep -Fx 'compose up -d --no-build --pull never --force-recreate gate' "$work/calls"
