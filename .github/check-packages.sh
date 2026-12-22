#!/usr/bin/env bash
# Read package metadata only. Never change package visibility.
set -euo pipefail
metadata=$(mktemp)
trap 'rm -f "$metadata"' EXIT
failed=0
for name in "${GITHUB_REPOSITORY#*/}" ysnp-base; do
  package="$GITHUB_API_URL/users/$GITHUB_REPOSITORY_OWNER/packages/container/$name"
  status=$(curl -sS -H "Authorization: Bearer $GH_TOKEN" -H 'Accept: application/vnd.github+json' \
    -o "$metadata" -w '%{http_code}' "$package")
  case "$status" in
    200)
      visibility=$(jq -r '.visibility // "unknown"' "$metadata")
      case "$visibility" in
        private) echo "$name is private." ;;
        public|internal)
          echo "::error::$name is $visibility. This workflow publishes only to private packages. No images were uploaded."
          failed=1 ;;
        *) echo "::error::Unsupported or missing visibility for $name."; failed=1 ;;
      esac ;;
    *) echo "::error::Cannot verify $name (HTTP $status)."; failed=1 ;;
  esac
done
exit "$failed"
