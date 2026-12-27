#!/usr/bin/env bash
# Publish only the already verified public proof. Never check out remote files.
set -euo pipefail
sha=$1
proof=$2
[[ $sha =~ ^[0-9a-f]{40}$ && $(git rev-parse HEAD) == "$sha" && -s $proof ]]
ref=refs/heads/update-signatures
export GIT_AUTHOR_NAME='github-actions[bot]' GIT_COMMITTER_NAME='github-actions[bot]'
export GIT_AUTHOR_EMAIL='41898282+github-actions[bot]@users.noreply.github.com'
export GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
if [[ -n ${GH_TOKEN:-} ]]; then
  # Scope the header to GitHub and avoid persisting credentials in the checkout.
  export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.https://github.com/.extraheader
  GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)"
  export GIT_CONFIG_VALUE_0
  unset GH_TOKEN
fi
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
export GIT_INDEX_FILE="$dir/index"
blob=$(git hash-object -w --stdin < "$proof")
# Two successful runs may finish together. Retry on a non-fast-forward race.
for attempt in 1 2 3 4; do
  remote=$(git ls-remote --heads origin "$ref")
  parents=()
  if [[ -n $remote ]]; then
    git fetch --quiet --no-tags origin "$ref"
    parent=$(git rev-parse FETCH_HEAD)
    parents=(-p "$parent")
    if git cat-file -e "$parent:$sha.json" 2>/dev/null; then
      [[ $(git rev-parse "$parent:$sha.json") == "$blob" ]] || {
        echo 'A different proof already exists for this commit' >&2
        exit 1
      }
      echo "Already published $sha.json"
      exit 0
    fi
    git read-tree "$parent"
  else
    git read-tree --empty
  fi
  git update-index --add --cacheinfo "100644,$blob,$sha.json"
  commit=$(git commit-tree "$(git write-tree)" "${parents[@]}" -m "Sign application $sha")
  if git push origin "$commit:$ref"; then
    echo "Published $sha.json"
    exit 0
  fi
  sleep "$attempt"
done
exit 1
