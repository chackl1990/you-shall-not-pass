---
aliases:
  - "Docker Hub releases"
tags:
  - ysnp/operations
---

# Docker Hub releases

[Handbook](README.md) · [Application updates](updates.md) · [Architecture](architecture.md)

## Run an image without Git

Use a dedicated directory and the standalone [Compose file](https://github.com/chackl1990/you-shall-not-pass/blob/main/compose.dockerhub.yaml). Save it as `compose.yaml`. For a published version, prefer the file from its GitHub tag. The Docker Hub namespace is `chackl`. Only use a tag after the corresponding **Docker Hub release** run succeeds.

```sh
mkdir you-shall-not-pass
cd you-shall-not-pass
curl -fSL https://raw.githubusercontent.com/chackl1990/you-shall-not-pass/v0.0.1/compose.dockerhub.yaml -o compose.yaml
echo 'YSNP_IMAGE=chackl/you-shall-not-pass:0.0.1' > .env
docker compose config --quiet
docker compose pull gate
docker compose run --rm --no-deps --entrypoint ruby gate --disable=all bin/ysnp isolation
```

Read the [license and mandatory use restrictions](https://github.com/chackl1990/you-shall-not-pass/blob/main/LICENSE). Private GitHub repositories require authenticated access to download the Compose file. Private Docker Hub repositories require `docker login`.

Restrict ports 81 and 82 to trusted clients before startup. The supplied mappings publish on all interfaces. Allow TCP and UDP on 443 for HTTPS and HTTP/3. If the Landlock probe fails, review [isolation](updates.md#landlock-and-gem-installation) first. After a successful probe, run `docker compose up -d gate`. Follow the [first administrator instructions](https://github.com/chackl1990/you-shall-not-pass#3-create-the-first-administrator). Verify the certificate fingerprint in the logs before using the setup token.

### Storage and upgrades

- Keep `./data` private and backed up. It holds the database, keys, certificates and configuration. The named `gems` volume preserves the writable gem cache and individual updates. Keep the same Compose project name. Do not share that volume across architectures or Ruby installations.
- Application code comes from the image. A signed in-console application update survives a restart but is replaced when the container is recreated. A change to the dependency files resets the active gem baseline. Complete certificate operations and [back up](backup.md) before upgrading.
- Change `YSNP_IMAGE` in `.env` to the desired version or digest, then run `docker compose pull gate` and `docker compose up -d --no-build gate`. Verify the console, proxy hosts and streams. A digest pins exact contents even if a version is rebuilt. Avoid `docker compose down -v` if you want to keep gem updates.
- The checkout-based [install and update scripts](https://github.com/chackl1990/you-shall-not-pass#installation) build locally. Keep those deployments separate. Do not combine their `./app:/app` mount with this standalone file.

## Publish from GitHub

Keep **dockerbuild** for manual checks and optional private GHCR publication. The separate [Docker Hub release workflow](https://github.com/chackl1990/you-shall-not-pass/blob/main/.github/workflows/dockerhub.yml) responds to a published GitHub release, including a published pre-release. A push to main, a tag alone, a draft or an edit does not publish an image.

1. Create `chackl/you-shall-not-pass` on Docker Hub. Verify visibility. A public image distributes the Ruby source, assets and license. Never put secrets in tracked application files.
2. Restrict the GitHub environment `dockerhub-production` to **Tag** pattern `v*`. Set `DOCKERHUB_USERNAME` to `chackl` and `DOCKERHUB_TOKEN` to a token with repository read and write access. Protect creation, updates and deletion of release tags with a GitHub ruleset. Only trusted maintainers should publish releases. Keep the signing private key exclusively in `production-signing`.
3. Wait for **rubytest** and **sign** to succeed on the intended main push. Choose that exact commit for a new tag such as `v0.0.1`. The tag must be `vX.Y.Z` with three decimal components and no leading zeros. Select **Set as a pre-release** for previews. Publish the release and monitor **Actions → Docker Hub release**.
4. Verify the resulting image with `docker buildx imagetools inspect chackl/you-shall-not-pass:0.0.1`. Expect one Linux AMD64 and one Linux ARM64 image. The GitHub release is visible before the build finishes. If a job fails, inspect the run and rerun failed jobs for transient issues. Use a new version for source changes or a later stable release. The workflow can also be started manually on an existing published release tag in Actions. It applies the same test and signature checks.

| GitHub publication | Docker Hub tags |
| --- | --- |
| Pre-release `v0.0.1` | `0.0.1`, `prerelease` |
| Stable `v1.2.3` | `1.2.3`, `1.2`, `1`, `latest` |

Preview and stable channels are independent. Older versions only move aliases for which there is no newer published version of the same kind. A newer GitHub release with a failed build can therefore hold back an alias. Editing a preview into a stable release is not a new publication. Publish a new stable tag.

### Verification and failure handling

The workflow checks the latest matching main push, the test step and signing job, and verifies the Ed25519 proof in `update-signatures` against all application files. The proof covers application files and the commit. It is not a container signature. A missing proof, extra file or mismatched hash stops the release.

Native runners build each platform once, using the release SHA and version as OCI labels. Both run the Ruby suite, offline gem checks, startup and monitoring tests. Only successful builds are transferred to the publishing job as short-lived workflow artifacts. That job rechecks the release and tag, loads both images without starting them and checks their architecture and revision before Docker Hub login.

Technical tags `sha-<commit>-amd64` and `sha-<commit>-arm64` hold the platform images. The publisher checks their configuration digests and verifies the version index before updating channel tags. Registry writes happen sequentially. A failure during publication can leave platform tags or some aliases published. Check the registry and rerun the workflow after correcting the cause.

### Local tests

From a clean checkout, run `ruby scripts/test-docker-release.rb` and `bash dockerbuild/test/publish-hub.sh`. The latter uses a mock Docker CLI and jq. Neither needs production credentials. Test the actual runtimes using the manual **dockerbuild** workflow with publication unchecked.
