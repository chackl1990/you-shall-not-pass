#!/usr/bin/env bash
# Check the live release both before using the update key and before publishing.
set -euo pipefail
[[ $GITHUB_REPOSITORY == chackl1990/you-shall-not-pass ]]
[[ $GITHUB_REF_NAME =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
[[ $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
git merge-base --is-ancestor "$GITHUB_SHA" origin/main
api="repos/$GITHUB_REPOSITORY"
[[ $(gh api "$api/commits/refs/tags/$GITHUB_REF_NAME" --jq .sha) == "$GITHUB_SHA" ]]
gh api --paginate "$api/releases?per_page=100" |
  jq -ser --slurpfile event "$GITHUB_EVENT_PATH" --arg tag "$GITHUB_REF_NAME" \
    -f dockerbuild/release-tags.jq > "$RUNNER_TEMP/tags"
cat "$RUNNER_TEMP/tags"
