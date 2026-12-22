# Application updates

Open **Operations → Updates** as a management administrator. The application checks the public GitHub repository `chackl1990/you-shall-not-pass` on startup and every 24 hours. An automatic check never installs software. **Save and check now** stores the selection and checks immediately.

| Source | Selection |
| --- | --- |
| Latest Release | GitHub's latest published stable release (default) |
| Latest Pre-Release | Most recently published non-draft pre-release among the 100 most recent releases |
| Custom Release | Published release tag such as `v1.2.3`. Branches, repository URLs and arbitrary commit IDs are not accepted. |
| Current main commit with passing Ruby tests | The current tip of main. The updater never falls back to an older commit. |

Every source requires the latest matching rubytest workflow run for the exact target commit to have completed successfully on a push to main. The job and its Ruby test step must also have succeeded. The updater checks again before downloading. Missing or deleted runs, skipped steps and manual Docker builds cannot authorize updates. Checks can report that no matching release or successful test exists. Checks use HTTPS to api.github.com without credentials. A rate limit or unavailable API leaves installation disabled until a successful check. Set `YSNP_DISABLE_UPDATE_CHECK=1` to suppress automatic checks on isolated systems.

## Prepare and restart

1. Save a backup of the installation and a separate copy of any local source changes. The data backup does not include application files. A custom release can be older than the running application.
2. Review the tag and commit, then select **Prepare update** and confirm. The gateway checks the source again. If the commit changed, check again and review the new target.
3. Wait for **Restart required**. The download fetches changed files from raw.githubusercontent.com under the pinned commit's app/ directory. Matching local files are reused. The gateway checks Git blob hashes and stages the verified files under `/app/.ysnp-next`. No code changes are applied to the running server.
4. Select **Restart Docker** and confirm. Wait for sign-in to return. The management process stops cleanly and Compose restarts it with `restart: unless-stopped`. The GUI cannot read the Docker restart policy. A custom installation without a restart policy stays stopped. Keep host access available.

To restart from the Docker host, use the same project and Compose files as the running installation.

```sh
docker compose restart gate
docker compose logs --tail 50 gate
```

The restart interrupts active connections. The entrypoint verifies the staged files, replaces managed files and removes obsolete files tracked by the previous in-app update. It clears compiled portal templates and records the installed revision in `/app/.ysnp-installed`. The current runtime checks for missing gems before starting the service. Confirm the new revision under **Updates**.

## Service controls

A red dot next to **Updates** means a restart is required. The panel at the top lists the affected services and provides a confirmation button for each. The same operations are also available without a pending update. Only management administrators can start them. Wait for running installations and certificate orders to finish.

| Button | Activates | Effect |
| --- | --- | --- |
| **Restart Ruby** | Prepared gems | Replaces the management interpreter in place and starts a fresh public renderer. Sessions end, stream grants and relay connections close, and authorization pauses briefly. The NGINX master stays up. |
| **Restart NGINX** | An NGINX patch | Validates the configuration before replacing the master and workers. HTTP connections and NGINX TLS streams can close. Ruby, its sessions and its relay keep running. |
| **Restart Docker** | Staged application files and all prepared runtime changes | Exits the gateway for the Docker restart policy. This restarts only the gate container. It does not restart the Docker daemon or replace the image. |

When an application update is staged, one Docker restart covers all pending changes. No Docker socket mount is needed. A container restart does not rebuild the image. For a new health probe or system packages, build or pull the updated image and recreate the container.

## Persistence and recovery

- The default `compose.yaml` uses a writable `./app:/app` mount containing the complete application to keep changes across container recreation. Without this mount a normal restart retains the update in the container's writable layer. Removing or recreating that container replaces the application with the image copy. Do not mount an empty app directory.
- The updater leaves `/app/gems`, `/data`, Compose, Docker build files and the image untouched. The gem installer can add dependencies at startup. The runtime must match the major and minor versions in app/.ruby-version and meet its minimum patch level. New system dependencies require a compatible image.
- Only use trusted releases. Git object checks verify file content against GitHub metadata. They do not authenticate an independent release signature. Managed source edits can be overwritten. Use a separate deployment copy if you develop locally.
- If activation stops midway, the staged copy remains available for another restart. Resolve storage or permission errors first. For a damaged download or incompatible release, stop the container and restore a known-good application directory and matching backup before starting it again. Keep logs private.

## Gem maintenance

The container starts NGINX from the last usable configuration when available. It checks installed gems before starting Ruby. Once management and the portal are running, a separate installer checks for compatible updates. The current lock and its gems stay available to the running processes. Validated changes are staged at `/app/gems/.runtime/pending.lock`. If the installed gem set is unchanged, no restart is requested. After a successful automatic check with changed dependencies, Ruby restarts automatically as soon as any ongoing certificate validation finishes. This ends sessions and interrupts streams. NGINX stays up. The next checks run every 24 hours and only resolve available versions into a disposable lockfile. **Check gems** does the same on demand. The table shows current and available versions. No installation or restart takes place on these checks. Select **Update gems** to resolve and install the latest compatible versions manually, then **Restart Ruby** when prompted. The installer validates them again before replacing the active lock and pruning obsolete versions. A Ruby-only restart does not trigger a second update check. The committed lockfile seeds the runtime lock in `/app/gems/.runtime`. On a failed update the installer checks the prior lock. When the application dependency files change, the new application lock becomes the baseline. Startup needs network access if required dependencies are absent.

The startup check also restores missing versions pinned by `/app/Gemfile.lock`. Commands launched outside the entrypoint may still use that lock. Cleanup retains the versions required by either lock and removes unused installed versions from `/app/gems` only. When the runtime works but checkout repair fails, the service can still start and skips cleanup until the next successful repair. Automatic updates can introduce versions outside the set tested in CI. Set `YSNP_DISABLE_GEM_UPDATE=1` to skip automatic resolution. **Update gems** requests a one-time background refresh even with that option set. Never share this cache across unrelated services.

## Emergency security patches

Use **Operations → Updates → Emergency security patch** when a vendor has published a fix before the next YouShallNotPass release. Check the vendor advisory and the versions shown in the signed-in sidebar. Make a [backup](backup.md) first and keep access to the Docker host. All actions here are manual. Replace temporary deployments with a maintained, patched image as soon as possible.

### NGINX via APT

1. Acknowledge the warning and select **Prepare NGINX update via APT**. The service uses private APT lists for the [official stable repository](https://nginx.org/en/linux_packages.html) on Debian Trixie, AMD64 or ARM64. It accepts a newer package in the installed major and minor series. A missing candidate does not prove that the installed version is safe.
2. APT verifies the package and matching source against the signed indexes. The service extracts the binary in a private directory under `/opt/ysnp`, builds the matching headers-more module and tests the current configuration with `nginx -t`. It leaves the running master and system package database alone. Docker logs contain build diagnostics. Older images missing the nginx.org keyring or build tools need an image refresh.
3. After successful preparation select **Restart NGINX**. Active connections may close. Check both the sidebar version and the affected endpoints. An unconfirmed trial rolls back on the next startup. Recreating the container removes this temporary update. Check that the replacement image contains the fix.

### Ruby from the official Docker image

The interpreter comes from the [official Ruby image](https://hub.docker.com/_/ruby). A gem update, application update or restart cannot install a new interpreter. The GUI has no Docker socket. Use a Docker host with the project checkout, including the current `dockerbuild/Dockerfile` supporting `RUBY_IMAGE`. An application-only update does not replace that file.

Run the following from the directory containing `compose.yaml`. Use the same Compose files, project name, data mount and application mount as the running instance. The example uses the newest patch in the 4.0 series. For an exact version, replace `4.0-trixie` with the fixed release tag from Docker Hub. The default build still uses `ruby:trixie`.

```sh
docker compose build --pull --build-arg RUBY_IMAGE=ruby:4.0-trixie gate
docker compose run --rm --no-deps --entrypoint ruby gate -v
docker compose run --rm --no-deps --entrypoint nginx gate -v
```

Compare both versions with the advisories **before replacing the live container**. If the official Ruby tag still lacks the fix, stop here and apply the vendor mitigation until a fixed image is available. Preserve the running container while investigating a build failure. Recreating the container ends all connections and clears temporary NGINX patches.

```sh
docker compose up -d --no-build --pull never --force-recreate gate
docker compose ps gate
```

Wait for the health check. Sign in again, confirm both runtime versions and verify hosts, authentication and streams. Publish a refreshed production image with the updated base through the normal release process.
