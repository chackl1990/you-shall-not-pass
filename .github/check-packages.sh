#!/usr/bin/env bash
# A manual initialization may reserve a missing base with an empty image.
# Check the application first. Never change package visibility.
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
          echo "::error::$name is $visibility. This workflow publishes only to private packages. Release stopped."
          failed=1 ;;
        *) echo "::error::Unsupported or missing visibility for $name."; failed=1 ;;
      esac ;;
    404)
      if [[ "$name" == ysnp-base && "${INITIALIZE_BASE:-false}" == true && "$failed" == 0 ]]; then
        echo "Initializing ysnp-base without application or dependency files."
        echo "$GH_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin
        marker="ghcr.io/${GITHUB_REPOSITORY_OWNER,,}/ysnp-base:bootstrap"
        printf 'FROM scratch\nLABEL org.opencontainers.image.title="Empty package initializer"\n' |
          docker build --provenance=false -t "$marker" -
        docker push "$marker"
      else
        echo "::error::Cannot verify $name (HTTP $status)."
        failed=1
      fi ;;
    *) echo "::error::Cannot verify $name (HTTP $status)."; failed=1 ;;
  esac
done
exit "$failed"
