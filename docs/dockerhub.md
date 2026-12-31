---
aliases:
  - "Using a Rust container image"
tags:
  - ysnp/setup
---

# Using a Rust container image

[Handbook](README.md) · [Local installation](rust-migration.md) · [Updates](updates.md)

## Choose a version

The [release workflow](../.github/workflows/dockerhub.yml) runs when a GitHub release or prerelease is published for a `vMAJOR.MINOR.PATCH` tag on `main`. Pushing a branch, pushing a tag and saving a draft do not start a build. Run tests locally before publishing. The workflow builds natively on Linux AMD64 and ARM64 and publishes both architectures under one [Docker Hub](https://hub.docker.com/r/chackl/you-shall-not-pass) version.

The first Rust prerelease, `v0.1.0`, predates signing. For this version, pull the image and record its digest.

```sh
docker pull chackl/you-shall-not-pass:0.1.0
docker image inspect --format '{{index .RepoDigests 0}}' chackl/you-shall-not-pass:0.1.0
```

The version tag omits the initial `v`. The newest prerelease also gets `prerelease`. Stable versions can update their minor and major channels and `latest`. Each channel tracks the highest eligible version. Pin the verified digest for deployment.

## Verify a signed build

For releases and prereleases built by the signing workflow, use Cosign 3 and a current GitHub CLI with `gh attestation verify`. Replace the example tag below with the published tag. The version and both architecture images are signed by digest using GitHub Actions OIDC. The moving tags use the same signed index.

```sh
set -eu
tag=v1.2.3
repo=chackl1990/you-shall-not-pass
image=docker.io/chackl/you-shall-not-pass
identity="https://github.com/$repo/.github/workflows/dockerhub.yml@refs/tags/$tag"
issuer=https://token.actions.githubusercontent.com
digest=$(docker buildx imagetools inspect "$image:${tag#v}" | awk '$1=="Digest:" {print $2}')
test -n "$digest"
cosign verify --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" "$image@$digest"
gh attestation verify "oci://$image@$digest" --repo "$repo" --cert-identity "$identity"
printf 'YSNP_IMAGE=%s@%s\n' "$image" "$digest"
```

Only after both checks succeed, copy the printed setting into the Compose project's `.env`. To verify a single platform, resolve `${tag#v}-amd64` or `${tag#v}-arm64` in the same way.

The four archives and `SHA256SUMS` each have a matching `.sigstore.json` bundle on GitHub. To verify a download in the same shell, choose the architecture and replace `bin` with `docker` for the Docker archive.

```sh
archive="ysnp-$tag-linux-amd64-bin.tar.gz"
gh release download "$tag" --repo "$repo" --pattern "$archive" --pattern "$archive.sigstore.json"
cosign verify-blob --bundle "$archive.sigstore.json" --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer" "$archive"
gh attestation verify "$archive" --repo "$repo" --cert-identity "$identity"
```

The [in-app updater](updates.md#prepare-and-restart) uses the separate Ed25519 manifest and the five individual programs for the host architecture. An operator can verify the GitHub provenance of each of these files with the same `gh attestation verify` command.

## Download an archive

[GitHub Releases](https://github.com/chackl1990/you-shall-not-pass/releases) includes `SHA256SUMS` and two archives per platform. Substitute `arm64` for `amd64` on ARM64.

- `ysnp-v0.1.0-linux-amd64-docker.tar.gz` contains the single-platform runtime image with Angie.
- `ysnp-v0.1.0-linux-amd64-bin.tar.gz` contains the five static Rust executables from the same build and the license files. The executables alone need the runtime layout and Angie.

For offline use, download the matching image archive and checksum file from the same trusted release to a private directory. Verify the checksum for the selected file before loading it.

```sh
archive=ysnp-v0.1.0-linux-amd64-docker.tar.gz
grep -F "  $archive" SHA256SUMS | sha256sum --check - && docker load --input "$archive"
```

Set `YSNP_IMAGE=chackl/you-shall-not-pass:0.1.0-amd64` for this loaded image and skip the pull step below. The checksums detect damaged downloads. The signed in-app updater requires its own [verification and signing process](updates.md#prepare-and-restart).

## Run an image without Git

Use a private working directory on a supported Linux Docker host. Copy [compose.dockerhub.yaml](../compose.dockerhub.yaml) from the matching revision as `compose.yaml`. Set `YSNP_IMAGE` to the exact trusted repository and digest, such as `chackl/you-shall-not-pass@sha256:<digest>`, in the private project environment. Select `YSNP_DATA_DIR` explicitly for existing storage. The default is `./data`. Check the directory before starting, since Docker can create a missing bind path.

Keep ports 81 and 82 on trusted networks. Publish both TCP and UDP for client HTTP/3 and add any stream ports. Confirm Landlock ABI 3 or later and seccomp support. Keep the read-only root, restricted capabilities, no-new-privileges policy and tmpfs configuration.

```sh
docker compose config --quiet
docker compose pull ysnp
docker compose up -d --no-build ysnp
docker compose ps ysnp
docker compose logs --tail 30 ysnp
docker compose exec ysnp /usr/local/bin/ysnp-management healthcheck
docker compose exec ysnp /usr/local/bin/ysnp-management isolation
```

Compare the certificate fingerprint in a trusted terminal. On a new installation only, follow [First administrator](../README.md#first-administrator). For existing storage follow the [offline preparation](rust-migration.md#use-existing-data) before starting a replacement service.

## Storage and upgrades

Retain the Compose project name, verified image digest, storage path, named volumes, secret mounts, port bindings and custom overlays. The application stores the SQLite database, key, certificate files, backups and logs in `/data`. The private volumes for updates, console and gateway state are separate. Never run two writers against the same installation.

Before switching digests, verify a [backup](backup.md) and review any [selected application or Angie patch](updates.md#persistence-and-recovery). Record the old image and the exact Compose settings. Set the new verified digest in the same project, pull it and recreate `ysnp` with the commands above. Recheck TLS, sign-in rules, streams and monitoring before restoring public access.

The source-based `./upgrade.sh` builds the local image from a checkout. For this image-only procedure use the supplied digest and Compose file. A signed application update is a separate operation with its own [verification requirements](updates.md#prepare-and-restart).
