#!/usr/bin/env bash
set -euo pipefail
: "${COSIGN_IDENTITY:?Missing release workflow identity}"
cd "$RUNNER_TEMP/images"
sha256sum --strict --check SHA256SUMS
for file in "ysnp-$GITHUB_REF_NAME-linux-"{amd64,arm64}-{bin,docker}.tar.gz SHA256SUMS; do
  cosign sign-blob --yes --oidc-provider github-actions --bundle "$file.sigstore.json" "$file"
  cosign verify-blob --bundle "$file.sigstore.json" \
    --certificate-identity "$COSIGN_IDENTITY" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$file"
done
