---
aliases:
  - "Application updates"
tags:
  - ysnp/operations
---

# Application updates

[Handbook](README.md) · [Installation](rust-migration.md) · [Backup and restore](backup.md) · [Angie](angie.md)

Use [Docker Hub](dockerhub.md) for a published image or a local rebuild for unpublished changes from `main`. The **Updates** page manages signed application assets, vendor-signed Angie packages and restarts. A push to this branch does not publish an application bundle or a container image. The gateway runs in one container without a source mount or a Docker socket.

Release downloads and Angie package checks run under separate unprivileged user IDs with no capabilities. Landlock excludes installation data and backups. Only the local coordinator can change the update selection. It checks signed application files again before activation. Downloaded Angie packages pass through a separate offline verification directory.

If the updater cannot establish its sandbox, use a manual container replacement on the Docker host. There is no unrestricted network fallback. The proxy does not depend on a successful update check. Recreate the container to install supervisor changes.

## Replace the container image

### Switch to main

Existing installations can keep their checkout, Compose project and build cache. Before switching, [back up the installation](backup.md), check `git status --short` and preserve local changes. If you already use `main`, continue with [Build locally](#build-locally).

If you cloned only `rust-dev`, add `main` to the branches that Git fetches from the same repository.

```sh
git remote set-branches --add origin main
git fetch origin
git switch main
```

With a full clone, use `git fetch origin` and `git switch main`. Keep local development commits on their own branch. Switching branches leaves the running container in place.

### Build locally

Use the original checkout and Compose project. Check `git status --short` before pulling and preserve any local changes. Keep the existing container so the script can recover its storage, network mode and published ports. Read [Use existing data](rust-migration.md#use-existing-data) before the first upgrade.

**Upgrading a service named `gate`.** Retain the old container in the same project. Rename the service key in local Compose overrides to `ysnp`. Run the full `./upgrade.sh` once. The script creates the replacement without starting it, stops only this project's `gate`, starts `ysnp` and removes the stopped container without deleting volumes. The default local image is `ysnp:local`. Compose names the container `<project>-ysnp-1`. Update any service references in scripts or scrape targets, for example `http://ysnp:82/metrics`. The database filename remains `gate.sqlite`.

If Docker cannot start the replacement, the old container stays stopped. Check `docker compose ps --all` and the error before continuing. Keep only one writer on the data directory. When both service names exist the script refuses to choose between them.

1. Record the current image, Compose files, environment and mount paths. Save a [verified backup](backup.md). Keep a private offline snapshot including `master.key` and hidden files before switching runtimes.
2. Run these commands on `main` in the project directory.

   ```sh
   git pull --ff-only origin main
   ./upgrade.sh
   ```

3. Review the build result and type `yes` when ready to recreate `ysnp`. The script builds and loads the replacement image before the restart prompt. A running service can continue serving during compilation. Stop a service caught in a startup loop with `docker compose stop ysnp` before retrying.
4. Check the mounted data, ports, administration, sign-in rules, HTTPS and streams. A previously configured installation should show its usual accounts. If it asks for first setup, stop it and verify the mount before continuing.

   ```sh
   docker compose ps ysnp
   docker compose logs --tail 30 ysnp
   docker compose exec ysnp /usr/local/bin/ysnp-management healthcheck
   docker compose exec ysnp /usr/local/bin/ysnp-management isolation
   docker compose exec -T --user 0:0 ysnp /usr/local/bin/ysnp-supervisor update status
   ```

`./upgrade.sh --rebuild-image` is the explicit form. `./update.sh` remains a compatibility entry point. Use `--compose-ports` only to replace existing publications with the current Compose configuration. Keep any host-specific settings for [later manual commands](rust-migration.md#manual-compose-commands).

The [builder](rust-migration.md#build-cpu-limit) limits CPU use to half of the Docker host's CPUs, uses idle scheduling for the compiler and retains dependencies under `rust/build/compile`. It reuses unchanged binaries in `rust/build` after verifying their inputs and digests. A source change can rebuild all five programs in the application package. An architecture, toolchain or dependency change can also rebuild dependencies. The installation and upgrade scripts run no test suites.

### Pull a published image

Use the [Docker Hub image or the architecture-specific Docker archive](dockerhub.md) from the published release. [Verify the image or archive](dockerhub.md#verify-a-signed-build) before installation. The workflow also publishes the individual programs and signed manifests used by the supervisor.

**If you installed the original unsigned `v0.1.0`**, replace the image once using the [Docker Hub instructions](../README.md#backups-and-updates). Its supervisor still requires the retired update workflow. Keep the existing data and update volumes. The signed [v0.1.0 prerelease](https://github.com/chackl1990/you-shall-not-pass/releases/tag/v0.1.0) contains the updated supervisor.

To distinguish the builds, check the running container's image revision. The original starts with `e96e3fb`. The signed rebuild starts with `9666838`.

```sh
docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$(docker compose ps -q ysnp)"
```

## Prepare and restart

> [!WARNING]
> **Back up all data and verify the backup before applying an emergency update.** Use **Application updates** or **Angie OSS Update** only when a critical security vulnerability has a released fix and you are waiting for the next Docker image.
>
> The patch is temporary. On the Docker host, [build or pull the patched image and recreate the container](#replace-the-container-image) as soon as possible. Restarting the existing container alone leaves the old image in place. Check the running version and the selected update after replacement.

Open **Updates** as an administrator. Review the running revision, the verified target and the selection for the next startup. Choose **Latest release**, **Latest pre-release** or **Custom release** with a published tag. The check interval is 1–168 hours and defaults to 6. **Save interval** stores only the hours. It preserves the saved source and last check, and does not request a manual check. **Check now** refreshes eligibility. Automatic checks report availability only.

If an older installation saved the retired `main` channel, the updated supervisor switches to **Latest release** at startup and clears the previous check result. This preserves the selected build, rollback selection, version threshold and check interval. On an older supervisor, save a supported source and run a fresh check. To install unpublished changes from the `main` branch, [rebuild the image](#replace-the-container-image).

A remote build must be an explicitly published release for the correct repository, commit and CPU architecture. The supervisor requires all seven uploaded assets for the local architecture. It verifies the Ed25519 signature and checks that the signed tag, commit and prerelease flag match the GitHub release and its Git reference. It checks the ELF architecture and SHA-256 of every program before activation. It never needs access to Actions runs or jobs. The updater does not start workflows.

Every channel, including a custom tag, requires a commit strictly ahead of the running revision and the highest previously prepared revision. The supervisor checks GitHub's commit comparison when checking and again before staging. Missing revision information or an inconclusive comparison prevents an update. A signed version tag must also exceed both the version in the image and the highest recorded version. For example, `v2.0.0-rc.10` follows `v2.0.0-rc.2`, and `v2.0.0` follows both. Build metadata alone never raises the version. The one exception is a release whose first start was interrupted. After the automatic return to the previous selection, that exact release can be prepared again. Its signature and files are verified once more. A signed build without a version number retains the previous version threshold.

To stage the verified selection, choose **Prepare application update** and confirm the action. The service rechecks the selection before preparing it. The Docker image tag and the application update channel are separate settings. To follow previews, choose **Latest pre-release** in the console or stage a newer prerelease in the running Compose project. For stable releases use `release`.

```sh
docker compose exec -T --user 0:0 ysnp /usr/local/bin/ysnp-supervisor update stage prerelease
docker compose exec -T --user 0:0 ysnp /usr/local/bin/ysnp-supervisor update status
```

With a source checkout, use one of the following alternatives.

```sh
./upgrade.sh release
./upgrade.sh prerelease
./upgrade.sh custom v1.2.3
```

These commands stage a release. Activation is a separate decision. Verify the proposed version first. Run `docker compose restart ysnp` for a Docker Hub installation or `./upgrade.sh --restart` from the checkout to restart the existing container without building a new image. This also works for a previously prepared release. Restarting alone cannot deploy local source changes.

## Service controls

| Control | Effect |
| --- | --- |
| Restart application | Restarts the Rust application services, ends application sessions and closes relayed streams. Angie stays up with its current configuration. Compatible engine tuning can be deferred. |
| Restart Angie | Checks configuration and replaces the engine and workers. HTTP connections and TLS streams can close. |
| Restart Docker | Stops the processes in `ysnp`. The Docker restart policy is responsible for bringing that container back. Keep terminal access for `docker compose restart ysnp`. |

For an emergency application update, back up all data, stage the verified release and choose **Restart application**. The supervisor tests the running Angie configuration and keeps the master, workers and files in place. A change to the worker count or numeric proxy header, server name or variable hash sizes can wait. The gateway checks the active configuration against the sealed snapshot. A change to routing, authorization, upstreams, streams, certificates or other required configuration still blocks this handoff.

Check the active application version after signing in again. Deferred settings take effect the next time a configuration change replaces Angie or the container starts. Until then, an Angie-side fix in those settings is **not active**. Schedule a rebuild or replacement with the patched image on the Docker host. A later routing edit may close connections when it applies the pending settings.

Older releases can report `snapshot configuration changed, recreate the preview` during an application restart. No migration preview is needed. A patch in a later release cannot change an already staged package. Plan a maintenance window for that version if the application restart is refused.

Respect the busy indication during certificate jobs, restores and maintenance. Wait for the service to become ready and sign in again when required. An external host restart or process failure can interrupt a job.

## Persistence and recovery

At container startup, the supervisor compares each emergency update with its counterpart in the image. It reads the application version from the signed release manifest and compares Angie package versions including the Alpine revision (`-rN`). This check works offline. A newer compatible patch stays active. When the image provides the same or a newer version, the supervisor switches that component back to the image and removes the superseded package files, including obsolete rollback copies. Application releases without a comparable signed version stay in place.

The private `updates` volume keeps the channel, schedule, highest signed release marker and newer packages. Preserve the volume with the installation. Deleting `selection.json` also discards the downgrade protection recorded there. Startup checks and status queries are read-only. Only a normal container start performs cleanup.

Check **Updates** or run the following command after replacing the image. A null `selected` means the application comes from the image. A null `angie_selected` means the same for Angie. Compare `active.current` with the image revision and `active.angie` with the expected package version.

```sh
docker compose exec -T --user 0:0 ysnp /usr/local/bin/ysnp-supervisor update details
```

Images up to and including `v0.1.6` can still start an older selected application. Replace the container with an image that includes the updated supervisor to enable automatic cleanup. An in-app update cannot replace that supervisor.

The supervisor validates a new trial and can return to the previous selection after a failed start. A trusted operator can also request the previous application selection if it is still compatible with the installation.

```sh
docker compose exec -T --user 0:0 ysnp /usr/local/bin/ysnp-supervisor update status
docker compose exec -T --user 0:0 ysnp /usr/local/bin/ysnp-supervisor update rollback
./upgrade.sh --restart
```

Review the previous selection before running the rollback. This changes application selection only. Both manual and automatic recovery preserve the update threshold in the private `updates` volume. A rollback cannot undo changes to stored data. For storage recovery use the [backup procedure](backup.md).

## Emergency security patches

**Prepare Angie patch** verifies a matching Angie server and headers-more module for the current architecture and supported release series. The supervisor checks vendor signatures and rejects mismatched or older packages. Prepare both together. Use **Restart Angie** or a container restart to activate the verified pair. Check the reported version, traffic and logs afterwards.

For a new Angie series, a base system update, a compiler change or new Rust dependencies, review the source and build a replacement image. Runtime dependency installation is not needed. Keep the vendor trust anchors and [isolation policy](architecture.md#filesystem-access) intact.

## GitHub API usage

Check network access, repository permissions and the available release assets if **Check now** fails. The interface distinguishes an authentication problem from an API limit and an unverifiable target. Observe the reported retry time. Keep download URLs and credentials out of support reports.

### Optional GitHub token

Use a dedicated read-only token with the narrow permissions required to read repository metadata, Git references, commits, releases and assets. Keep it in a protected file outside the checkout. The [Compose overlay](../compose.github.yaml) mounts it read-only at `/run/secrets/ysnp_github_token`. Add the overlay to the same set of Compose files used for the installation and keep it for later recreation.

```sh
export YSNP_GITHUB_TOKEN_PATH=/etc/ysnp/github_token
export COMPOSE_FILE="${COMPOSE_FILE:-compose.yaml}:compose.github.yaml"
```

Use these exports before installation or recreation. If you already use custom files or overrides, include them in `COMPOSE_FILE` too. Never pass the token value in an argument, commit it or put it into the compiler cache. Revoke a suspected leaked token and replace the mounted file.

## Release signing

Publishing a release or prerelease on a `vMAJOR.MINOR.PATCH` tag runs the [release workflow](../.github/workflows/dockerhub.yml). Both native builds must finish before signing. The workflow checks that the tag resolves to the checked-out commit on `main` and that the live release still matches the event. The signing job compares the manifest produced by each image's supervisor with the files in the matching binary archive.

The `production-signing` environment uses the existing `YSNP_SIGNING_PRIVATE_KEY` secret. The unencrypted Ed25519 PEM must match [the embedded public key](../dockerbuild/update-signing.pub). A missing or mismatched key stops publication. The signing step sends the key to OpenSSL on standard input. Docker and the publication job receive only public material.

The `dockerhub-production` job uses GitHub OIDC for Cosign and GitHub artifact attestations. It verifies the signatures on the archives, checksums and Docker digests before attaching the signed files to the release. Use the [verification commands](dockerhub.md#verify-a-signed-build) for these artifacts.

## Offline application signing

Release operators use [scripts/sign-app.sh](../scripts/sign-app.sh) on a clean checkout and a local Linux image built from that exact commit. Supply `release` or `prerelease`, the tag, an absolute private key path, an absolute new output directory and optionally the local image name.

```sh
./scripts/sign-app.sh release v1.2.3 /secure/signing.key /secure/release-amd64 ysnp:local
```

The operator-owned Ed25519 key must have mode 0400 or 0600 and match [the trusted public key](../dockerbuild/update-signing.pub). Keep the key and output outside the checkout. Only public material is used in Docker. The script checks the image revision, extracts the five executables, verifies the generated manifest against the files, signs it outside Docker and verifies the signature.

The output has seven assets per architecture, prefixed with `x86_64-` or `aarch64-`. These are the five executables, `manifest.json` and `manifest.sig`. Repeat with the corresponding image on each supported architecture. The script does not create Git tags, publish assets or trigger any checks. The corresponding release must be published and its tag must resolve to the signed commit.
