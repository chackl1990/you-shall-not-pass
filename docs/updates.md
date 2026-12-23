# Application updates

Open **Operations → Updates** as a management administrator. The gateway checks GitHub, gems, Ruby on Docker Hub and NGINX via APT at startup and every **6 hours** by default. Automatic checks report availability only.

Set **Update check interval (hours)** to a whole number from 1 to 168. **Check Ruby App Update** saves the source and interval and immediately checks the app, Ruby and NGINX. Changing the interval resets the scheduled wait without a restart. **Check gems** checks dependencies separately. Runtime and gem checks require a managed installation.

| Source | Selection |
| --- | --- |
| Latest Release | GitHub's latest published stable release (default) |
| Latest Pre-Release | Most recently published non-draft pre-release among the 100 most recent releases |
| Custom Release | Published release tag such as `v1.2.3`. Branches, repository URLs and arbitrary commit IDs are not accepted. |
| Current main commit with passing Ruby tests | The current tip of main. The updater never falls back to an older commit. |

Every source requires the latest matching rubytest workflow run for the exact target commit to have completed successfully on a push to main. The job and its Ruby test step must also have succeeded. The updater checks again before downloading. Missing or deleted runs, skipped steps and manual Docker builds cannot authorize updates. Checks can report that no matching release or successful test exists. Checks use HTTPS to api.github.com without credentials. A rate limit or unavailable API leaves installation disabled until a successful check. Set `YSNP_DISABLE_UPDATE_CHECK=1` to suppress scheduled app and runtime checks. Gem checks have a separate switch below.

## Prepare and restart

1. Save a backup of the installation and a separate copy of any local source changes. The data backup does not include application files. A custom release can be older than the running application.
2. Review the tag and commit, then select **Prepare update** and confirm. The gateway checks the source again. If the commit changed, check again and review the new target.
3. Wait for **Restart required**. The download fetches changed files from raw.githubusercontent.com under the pinned commit's app/ directory. Matching local files are reused. The gateway checks Git blob hashes and stages the verified files under `/app/.ysnp-next`. No code changes are applied to the running server.
4. Select **Restart Ruby** and confirm. Ruby verifies the staged files before stopping. A damaged download blocks the restart. A [local file conflict](#when-local-files-change) sets the update aside and allows the restart to proceed. During activation NGINX keeps listening, sessions end, stream connections close and new HTTP authorizations pause briefly.
5. Sign in again and confirm the installed revision under **Updates**. The gateway checks the files again at activation, replaces managed files, removes obsolete files tracked by the previous update and clears compiled portal templates. It records the installed revision in `/app/.ysnp-installed`.

If you cannot use the console, a full container restart also checks the staged files before applying them. This interrupts all connections. Use the same project and Compose files as the running installation.

```sh
docker compose restart gate
docker compose logs --tail 50 gate
```

The three restart buttons share the top row. A required restart is highlighted in red. Below them, **Update Ruby Apps and Scripts** controls application updates and **Update Ruby Gems / Dependencies** manages gems.

## When local files change

Before downloading, the updater records the contents of managed files under `/app` as hashes. At container startup and Ruby restart, it checks for additions, changes and deletions since preparation. File timestamps and changes under `/app/gems` do not affect this check. Edits already present when you prepare an update can still be replaced.

If the files changed or an older update lacks this record, the gateway moves `.ysnp-next` to an inactive `/app/.ysnp-skipped-*` directory and starts with the local files. The container logs report the skip. **Operations → Updates** displays a warning while any such directory remains. Review these copies and move them to private storage outside the checkout to clear the warning. Run **Check Ruby App Update** before preparing a replacement.

An older running updater can still activate a pending download. For the first manual rollout or to recover files already overwritten, [stop the service and copy a trusted checkout](development.md#replace-the-mounted-application). The skipped directory contains the staged update, so it cannot recover lost local edits.

## Service controls

A red dot next to **Updates** means a restart is required. The panel at the top lists the affected services and provides a confirmation button for each. The same operations are also available without a pending update. Only management administrators can start them. Wait for running installations and certificate orders to finish.

| Button | Activates | Effect |
| --- | --- | --- |
| **Restart Ruby** | Prepared application files, gems or a Ruby patch | Restarts Ruby-Management, Ruby-Public and any active stream relay. Sessions end, stream grants and relay connections close, and authorization pauses briefly. The NGINX master stays up. |
| **Restart NGINX** | An NGINX patch | Validates the configuration before replacing the master and workers. HTTP connections and NGINX TLS streams can close. Ruby, its sessions and its relay keep running. |
| **Restart Docker** | All prepared changes | Stops the entire gateway and relies on Docker to restart the same container. All connections close and sessions end. |

The supplied Compose file uses `restart: unless-stopped`. The GUI cannot inspect that policy. With automatic restarts disabled, **Restart Docker** leaves the container stopped. Keep host access available. No Docker socket mount is needed. For new system packages, [replace the container image](#replace-the-container-image).

## Persistence and recovery

- The default `compose.yaml` uses a writable `./app:/app` mount containing the complete application to keep changes across container recreation. Without this mount a normal restart retains the update in the container's writable layer. Removing or recreating that container replaces the application with the image copy. Do not mount an empty app directory.
- The updater leaves `/app/gems`, `/data`, Compose, Docker build files and the image untouched. The gem installer can add dependencies at startup. The runtime must match the major and minor versions in app/.ruby-version and meet its minimum patch level. New system dependencies require a compatible image.
- Only use trusted releases. Git object checks verify file content against GitHub metadata. They do not authenticate an independent release signature. Managed source edits can be overwritten. Use a separate deployment copy if you develop locally.
- If activation stops midway, the staged copy remains available for another restart. Resolve storage or permission errors first. For a damaged download or incompatible release, stop the container and restore a known-good application directory and matching backup before starting it again. Keep logs private.

## Landlock and gem installation

**Upgrading a previous deployment.** Make a [backup](backup.md) first. The first upgrade from the previous process layout replaces the old NGINX master and may briefly interrupt traffic. Use a container restart to load the new supervisor and all service profiles. No new mounts or host ownership changes are required. The PID and NGINX sockets move to `/data/nginx-run/`, and [live certificate paths](certificates.md) gain a `live/` component. Review custom directives that read other files.

The Docker host supplies the kernel for both Alpine and Debian deployments. An image change alone cannot enable [Landlock](https://docs.kernel.org/userspace-api/landlock.html). The gateway checks the kernel ABI and tests an actual denial in a temporary process. It requires ABI 3 or newer for file truncation protection. Check the same image and container policy before first boot, even with an empty gem cache.

```sh
docker compose run --rm --no-deps --entrypoint ruby gate --disable=all bin/ysnp isolation
```

The check exits successfully only if enforcement works. Once running, use **Settings → Security** to review the reported state for NGINX, Ruby-Management, Ruby-Public, Ruby-Relay, the gem installer and the update worker. See [process permissions](architecture.md#filesystem-access) for the read and write boundaries. An idle process has no active filter to report. Seccomp for Ruby-Public is independent.

| Mode | When the probe succeeds | When the probe fails |
| --- | --- | --- |
| **Protected** (default) | Apply each process profile | Existing services and app or runtime jobs can run without Landlock. Allow gem metadata checks only and block gem installation. First boot stops if dependencies are missing. |
| **Strict** | Apply each process profile | Stop startup before launching a saved NGINX configuration. |
| **Compatibility** | Apply each process profile | Permit installation and service operation without Landlock. Gem code has the container's root access to application data. |

If enforcement succeeds but a child cannot apply its profile, that child fails. An administrator can save the mode under **Settings → Security** and select **Restart Docker**. The mode lives in `/data/.landlock-mode` so boot can read it before loading RubyGems or SQLite. Treat it as a separate deployment setting when restoring to a new volume. A Ruby-only restart retains the active mode.

If the host cannot provide Landlock, review its kernel configuration, enabled security modules and container policy. Keep the existing seccomp protections. Only if you accept the risk of unrestricted installation, set `YSNP_LANDLOCK_MODE=compatibility` in the Compose project's private `.env` file and run `docker compose up -d --force-recreate gate`. The shipped Compose file passes the value through. Older Compose files need the new environment entry. To restore the saved mode, remove the override and recreate the container. To recover from an unusable Strict mode with a working cache, use `YSNP_LANDLOCK_MODE=protected` instead.

## Gem maintenance

- **At startup**, NGINX starts with the last usable configuration when available. Ruby restores missing locked dependencies and activates any previously prepared gem set. This can require network access. The subsequent automatic check uses a temporary lockfile to list available versions. It never installs proposed versions or requests a restart.
- **During operation**, use **Update gems** to install compatible versions in the background, then **Restart Ruby** to activate them. The installer resolves compatible versions again, so the result may differ from the earlier check or from the versions tested in CI. Installation and validation can execute package code with the container's privileges.
- **To disable automatic gem checks**, set `YSNP_DISABLE_GEM_UPDATE=1`. Manual checks, manual updates and restoration of locked dependencies remain available.

These operations are subject to the isolation mode above. With a blocked installer, version checks read registry metadata for installed packages. A newer published version may be incompatible. No replacement set is resolved, downloaded or promoted in this mode.

The installer keeps the running versions available while it checks the new set. It records pending versions in `/app/gems/.runtime/pending.lock` and validates them again before activation. Changes to the application's dependency files reset the baseline to `/app/Gemfile.lock`.

At startup the existing Bundler verification step records the exact library search order and native extension directories. A fresh interpreter checks the result with `--disable=all` before activation. Only the active set supplies `/app/gems/.runtime/load-paths`. A staged update leaves the live paths unchanged. Ruby-Management loads RubyGems APIs for its dependencies and runs without Bundler. Ruby-Public and Ruby-Relay each receive the library paths needed for their own startup. Development setups outside the managed gem directory retain Bundler startup.

Startup also restores missing versions required by `/app/Gemfile.lock` for commands run outside the entrypoint. Cleanup removes only unused versions in `/app/gems` and preserves those needed by either lockfile. If the running set works but restoring the checkout dependencies fails, startup can continue and cleanup waits for a successful repair. Keep each installation's gem cache private.

## Emergency security patches

Use **Operations → Updates → Emergency Patch** when a vendor has published a fix before the next YouShallNotPass release. Check the advisory against the versions in the signed-in sidebar. Make a [backup](backup.md), keep access to the Docker host and activate any pending changes first.

Select **Check for updates** beside NGINX or Ruby to check that component without preparing a patch. NGINX checks the signed APT index. Ruby checks Docker Hub metadata without downloading image layers. The status appears next to the installed version and resets when management restarts. A failed check never confirms that a component is current.

An administrator must request each patch and confirm the restart. Preparation needs internet access and free space in the container. **Up to date** reports what the selected source offers for the current series. Check the advisory to confirm that the required fix is available.

**Replace the container with a patched production image as soon as possible.** Temporary patches live under `/opt/ysnp`. They survive a normal container restart. Recreating the container removes them. If a trial fails before the service confirms startup, the next container start reverts that trial.

### NGINX via APT

1. Acknowledge the warning and select **Prepare NGINX update via APT**. The gateway checks the signed [nginx.org stable repository](https://nginx.org/en/linux_packages.html) for Debian Trixie on AMD64 or ARM64. It stays within the installed major and minor series and includes packaging fixes when the installed package revision is known.
2. If the check reports **✅ Up to date**, no restart is needed. **Force-Update** runs the check again and can reinstall the exact package if its revision is known and still available. A newer eligible version takes priority. Downgrades are blocked.
3. For an eligible package, APT verifies the binary and matching source against the signed indexes. The gateway extracts the binary, builds the matching headers-more module and runs `nginx -t` against the current configuration. The system package database stays unchanged. Check Docker logs for build failures. Older images missing the nginx.org keyring or build tools need an image refresh.
4. When prompted, select **Restart NGINX**. Check the signed-in sidebar and test affected endpoints. For a packaging-only fix, the displayed upstream version can stay the same. Check the active revision with `docker compose exec gate cat /opt/ysnp/nginx/package-version`.

### Ruby from the official Docker image

1. Acknowledge the warning and select **Prepare Ruby update from Docker Hub**. On Ruby 4.0 the gateway checks the [official Ruby image](https://hub.docker.com/_/ruby) tagged `ruby:4.0-trixie`. It accepts only a newer patch in the running series for Linux AMD64 or ARM64. The same version reports **✅ Up to date**. Ruby has no forced reinstall.
2. The gateway verifies the selected image metadata and layer digests, extracts only files under `/usr/local` from the Ruby layers and tests the interpreter with the installed gems, management code and public portal. Docker Hub rate limits, an unfamiliar image layout or a failed compatibility check can prevent preparation. The running interpreter stays active.
3. When prompted, select **Restart Ruby**. Sign in again, confirm the Ruby version and test a protected host. If Docker Hub has yet to publish the required fix, follow the vendor's mitigation guidance.

## Replace the container image

Run these commands from the project directory on the Docker host. Keep the existing Compose files, project name and mounts. The default `./app:/app` mount takes precedence over the image's application files. Update those files separately under **Operations → Updates**. Back up local edits and `./data` first.

### Pull a published image

Use an account with access to the private package. If needed, enter your GitHub username and a [classic personal access token with package read permission](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry) at the login prompt.

```sh
docker login ghcr.io
export YSNP_IMAGE=ghcr.io/chackl1990/you-shall-not-pass:latest
docker compose pull gate
```

After a successful pull, continue with [version checks](#check-versions-and-recreate). The `latest` tag changes when the private main image is published. A push to main only runs the Ruby tests.

### Build locally

If a suitable published image is unavailable, use a current checkout with `dockerbuild/Dockerfile` and the `RUBY_IMAGE` build argument. The example selects the 4.0 series. The default build uses `ruby:trixie`.

```sh
export YSNP_IMAGE=you-shall-not-pass:local
docker compose build --pull --build-arg RUBY_IMAGE=ruby:4.0-trixie gate
```

### Check versions and recreate

Use the same shell so `YSNP_IMAGE` still selects the image you just pulled or built. Check the replacement while the existing gateway keeps running.

```sh
docker compose run --rm --no-deps --pull never --entrypoint ruby gate -v
docker compose run --rm --no-deps --pull never --entrypoint nginx gate -v
docker compose run --rm --no-deps --pull never --entrypoint dpkg-query gate -W nginx
```

**Stop here unless the replacement includes all required fixes.** Check both versions and the NGINX package revision against the advisories. Recreating the container ends sessions, closes connections and removes all temporary patches.

```sh
docker compose up -d --no-build --pull never --force-recreate gate
docker compose ps gate
```

Wait for the management login page to respond. Sign in again, confirm both runtime versions and verify hosts, authentication and streams. Save the selected `YSNP_IMAGE` value in the project's `.env` file for future Compose commands. With no override, `compose.yaml` selects `you-shall-not-pass:local`.
