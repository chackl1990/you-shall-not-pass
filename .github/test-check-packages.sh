#!/usr/bin/env bash
# Offline tests. The curl stub supplies per-package API responses.
set -euo pipefail
export GITHUB_REPOSITORY=example/you-shall-not-pass GITHUB_REPOSITORY_OWNER=example
export GITHUB_API_URL=https://example.invalid GH_TOKEN=offline-test
curl() {
  local result
  case "${!#}" in
    */container/you-shall-not-pass) result=$APP ;;
    */container/ysnp-base) result=$BASE ;;
    *) return 1 ;;
  esac
  while [[ $1 != -o ]]; do shift; done
  case "$result" in
    403|404|500) echo "$result" ;;
    *) printf '{"visibility":"%s"}' "$result" > "$2"; echo 200 ;;
  esac
}
docker() {
  case "$1" in
    login) cat >/dev/null ;;
    build) grep -q '^FROM scratch$' ;;
    push) echo "Mock push $2" ;;
    *) return 1 ;;
  esac
}
export GITHUB_ACTOR=example INITIALIZE_BASE=false
export -f curl docker
check() {
  local output status=0
  output=$(APP=$1 BASE=$2 bash .github/check-packages.sh) || status=$?
  [[ $status == "$3" && "$output" == *you-shall-not-pass* && "$output" == *ysnp-base* ]]
  [[ "$output" == *"$4"* && "$output" != *"$GH_TOKEN"* ]]
}
check private private 0 'ysnp-base is private'
check private public 1 'ysnp-base is public'
check public private 1 'you-shall-not-pass is public'
check private internal 1 'ysnp-base is internal'
check unknown private 1 'missing visibility for you-shall-not-pass'
for status in 403 404 500; do
  check private "$status" 1 "ysnp-base (HTTP $status)"
done
export INITIALIZE_BASE=true
check private 404 0 'Mock push ghcr.io/example/ysnp-base:bootstrap'
check private public 1 'ysnp-base is public'
check 404 private 1 'you-shall-not-pass (HTTP 404)'
check public 404 1 'ysnp-base (HTTP 404)'
echo 'PASS private package checks'
