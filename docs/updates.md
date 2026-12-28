---
aliases:
  - "Application updates"
tags:
  - ysnp/operations
---

# Application updates

[Handbook](README.md) · [Ruby-Management scheduling](management-timers.md) · [Backup and restore](backup.md)

**First upgrade to Angie OSS?** Follow the [Angie migration guide](angie.md) to switch the image and mounted app together.
Open **Operations → Updates** as a management administrator. The gateway checks GitHub, gems, Ruby on Docker Hub and Angie via APT at startup and every **6 hours** by default. Automatic checks report availability only.

Set **Update check interval (hours)** to a whole number from 1 to 168. **Check Ruby App Update** saves the source and interval and immediately checks the app, Ruby and Angie. Changing the interval resets the scheduled wait without a restart. **Check gems** checks dependencies separately. Runtime and gem checks require a managed installation.

| Source | Selection |
| --- | --- |
| Latest Release | GitHub's latest published stable release (default) |
| Latest Pre-Release | Most recently published non-draft pre-release among the 100 most recent releases |
| Custom Release | Published release tag such as `v1.2.3`. Branches, repository URLs and arbitrary commit IDs are not accepted. |
| Current main commit with passing Ruby tests | The current tip of main. The updater never falls back to an older commit. |

Every source requires an Ed25519 signature (except an explicitly enabled unsigned main developer mode) and the latest matching rubytest workflow run for the exact target commit to have completed successfully on a push to main. The job and its Ruby test step must also have succeeded. The updater checks again before downloading. Missing or deleted runs, skipped steps and manual Docker builds cannot authorize updates. Checks can report that no matching release or successful test exists. Checks use HTTPS and default to anonymous access. A rate limit or unavailable API leaves installation disabled until a successful check. Set `YSNP_DISABLE_UPDATE_CHECK=1` to suppress scheduled app and runtime checks. Gem checks have a separate switch below.

## GitHub API usage

**Operations → Updates** shows the last observed remaining requests, the limit and the reset time in your browser's time zone when GitHub supplies those headers. The page reads stored numbers. Opening it does not call GitHub. Another client using the same address or account can consume the same quota.

| Successful main check | REST requests |
| --- | ---: |
| Previous implementation | 6 |
| First check or changed commit | 5 |
| Same commit with a cached file list | 3 |
| During a known cooldown | 0 |

Counts exclude raw file and signature downloads and the separate installation check. Release lookup and annotated tags can cost extra requests. The updater resolves the branch or tag again and checks the exact main workflow and job every time. A recursive Git tree replaces two directory requests. Truncated results fail closed. Management keeps one verified file list of up to 256 KiB in RAM. A cache hit still requires signature verification and comparison with local files. The isolated installation worker checks the commit independently. Restarting Management clears the cache and cooldown.

- **HTTP 401** means authentication failed. Check the token and its expiry.
- **HTTP 403** without quota or retry evidence indicates denied access. Check network policy and repository permissions. A 403 with zero remaining requests or a retry instruction is treated as a limit.
- **HTTP 429** indicates throttling. The updater uses the later applicable time from `Retry-After` and an exhausted quota's `X-RateLimit-Reset`. Without usable timing information it waits 60 seconds. Check again after the displayed time or wait for the next scheduled check. There is no background retry loop.

### Optional GitHub token

Anonymous access remains available. To use an authenticated quota, create a dedicated [fine-grained personal access token](https://github.com/settings/personal-access-tokens/new) with a short expiry. Limit access to the public project. The updater only reads repository contents, releases and Actions runs and jobs. If granting repository permissions, choose **Contents → Read-only** and **Actions → Read-only**. Never grant write access or use the application signing key.

1. On the Docker host, create a private directory `/etc/ysnp` and a root-owned regular file `/etc/ysnp/github_token` with mode `0600`. Use a secure editor to store just the token on one line. Keep it outside the checkout, the build context and the data volume.
2. Uncomment the following entry under `services.gate.volumes` in the host's Compose file.

   ```yaml
   - /etc/ysnp/github_token:/run/secrets/ysnp_github_token:ro
   ```

3. Run `docker compose up -d --force-recreate gate` from the Compose directory. This interrupts active sessions and streams. Choose **Check Ruby App Update** and confirm the quota. “Token file configured” indicates the file exists. A successful response confirms access.
4. To rotate the token, replace the file securely and recreate the container. To return to anonymous access, remove the mount, recreate the container and revoke the unused token.

The bearer header is sent only to `api.github.com`. Public files and signatures on `raw.githubusercontent.com` remain anonymous. See [GitHub REST rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api).

## Prepare and restart

1. Save a backup of the installation and a separate copy of any local source changes. The data backup does not include application files. A custom release can be older than the running application.
2. Review the tag and commit, then select **Prepare update** and confirm. The gateway checks the source again. If the commit changed, check again and review the new target.
3. Wait for **Restart required**. The download fetches changed files from raw.githubusercontent.com under the pinned commit's app/ directory. Matching local files are reused. The gateway checks Git blob hashes and stages the verified files under `/app/.ysnp-next`. No code changes are applied to the running server.
4. Select **Restart Ruby** and confirm. Ruby verifies the staged files before stopping. A damaged download blocks the restart. A [local file conflict](#when-local-files-change) sets the update aside and allows the restart to proceed. During activation Angie keeps listening, sessions end, stream connections close and new HTTP authorizations pause briefly.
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

A red dot next to **Updates** means a restart is required. The panel at the top lists the affected services and provides a confirmation button for each. The same operations are also available without a pending update. Only management administrators can start them. Wait for running installations and certificate work to finish.

All three managed restart buttons are disabled while certificate tests, issuance, renewal, replacement or revocation are running. The backend rejects restart requests (including a backup restore requiring a Docker restart), even if the page has not refreshed yet. Once a restart is reserved, new active certificate work cannot start until it finishes. Certificate work queued for later does not prevent restarts. The check is shared in memory; no additional background job polls certificate state. Forced restarts or termination from the Docker host, an orchestrator or the operating system cannot be prevented by management. Wait for the certificate operations to finish before invoking those externally.

| Button | Activates | Effect |
| --- | --- | --- |
| **Restart Ruby** | Prepared application files, gems or a Ruby patch | Restarts Ruby-Management, Ruby-Public and any active stream relay. Sessions end, stream grants and relay connections close, and authorization pauses briefly. The Angie master stays up. |
| **Restart Angie** | An Angie patch | Validates the configuration before replacing the master and workers. HTTP connections and Angie TLS streams can close. Ruby, its sessions and its relay keep running. |
| **Restart Docker** | All prepared changes | Stops the entire gateway and relies on Docker to restart the same container. All connections close and sessions end. |

The supplied Compose file uses `restart: unless-stopped`. The GUI cannot inspect that policy. With automatic restarts disabled, **Restart Docker** leaves the container stopped. Keep host access available. No Docker socket mount is needed. For new system packages, [replace the container image](#replace-the-container-image).

## Persistence and recovery

- The default `compose.yaml` uses a writable `./app:/app` mount containing the complete application to keep changes across container recreation. Without this mount a normal restart retains the update in the container's writable layer. Removing or recreating that container replaces the application with the image copy. Do not mount an empty app directory.
- The updater leaves `/app/gems`, `/data`, Compose, Docker build files and the image untouched. The gem installer can add dependencies at startup. The runtime must match the major and minor versions in app/.ruby-version and meet its minimum patch level. New system dependencies require a compatible image.
- Only use trusted releases. The Ed25519 signature authenticates the exact commit and SHA-256 for each application file. Git object checks and the exact-commit build gate remain required; they are not substitutes for the signature. Managed source edits can be overwritten. Use a separate deployment copy if you develop locally.
- If activation stops midway, the staged copy remains available for another restart. Resolve storage or permission errors first. For a damaged download or incompatible release, stop the container and restore a known-good application directory and matching backup before starting it again. Keep logs private.

## Landlock and gem installation

**Switching to Angie OSS** requires a [matching image and checkout](angie.md). A Ruby restart cannot migrate the server binary.

The Docker host supplies the kernel for both Alpine and Debian deployments. An image change alone cannot enable [Landlock](https://docs.kernel.org/userspace-api/landlock.html). The gateway checks the kernel ABI and tests an actual denial in a temporary process. It requires ABI 3 or newer for file truncation protection. Check the same image and container policy before first boot, even with an empty gem cache.

```sh
docker compose run --rm --no-deps --entrypoint ruby gate --disable=all bin/ysnp isolation
```

The check exits successfully only if enforcement works. Once running, use **Settings → Security** to review the reported state for Angie, Ruby-Management, Ruby-Public, Ruby-Relay, the gem installer and the update worker. See [process permissions](architecture.md#filesystem-access) for the read and write boundaries. An idle process has no active filter to report. Seccomp for Ruby-Public is independent.

| Mode | When the probe succeeds | When the probe fails |
| --- | --- | --- |
| **Protected** (default) | Apply each process profile | Existing services and app or runtime jobs can run without Landlock. Allow gem metadata checks only and block gem installation. First boot stops if dependencies are missing. |
| **Strict** | Apply each process profile | Stop startup before launching a saved Angie configuration. |
| **Compatibility** | Apply each process profile | Permit installation and service operation without Landlock. Gem code has the container's root access to application data. |

If enforcement succeeds but a child cannot apply its profile, that child fails. An administrator can save the mode under **Settings → Security** and select **Restart Docker**. The mode lives in `/data/.landlock-mode` so boot can read it before loading RubyGems or SQLite. Treat it as a separate deployment setting when restoring to a new volume. A Ruby-only restart retains the active mode.

If the host cannot provide Landlock, review its kernel configuration, enabled security modules and container policy. Keep the existing seccomp protections. Only if you accept the risk of unrestricted installation, set `YSNP_LANDLOCK_MODE=compatibility` in the Compose project's private `.env` file and run `docker compose up -d --force-recreate gate`. The shipped Compose file passes the value through. Older Compose files need the new environment entry. To restore the saved mode, remove the override and recreate the container. To recover from an unusable Strict mode with a working cache, use `YSNP_LANDLOCK_MODE=protected` instead.

## Gem maintenance

The Docker build installs the locked Bundler and gems at their runtime path for each Linux target (AMD64 and ARM64). It moves them to `/opt/ysnp/gems` in the same layer because Compose mounts the checkout over `/app`. The build needs network access and retains the compiler for emergency updates. Keep `app/gems` local. Git and the Docker build context exclude it, and signing rejects commits containing the cache.

At each boot the installer checks the Ruby build, platform and contents of both dependency files under its normal installation lock. Landlock grants read-only access to the image copy. Protected mode still refuses a cold installation without enforcement. When the image matches, the installer fills empty and partial caches from `/opt/ysnp/gems` before Bundler validation. It logs `Using prebuilt gems from the image.` only when it copies missing entries. A complete cache needs no copy. Existing package directories, executables and active or pending lockfiles are preserved.

If the image bundle is missing or incompatible, the startup log explains why. `Restoring locked gems` means validation failed and Bundler is attempting installation. In contrast, `candidate.lock` and `Fetching gem metadata` after management starts can be the read-only update check. This check does not install packages.

An older image, changed dependency files or a different Ruby build can require downloads and compilation. Local versions newer than the image and corrupt files inside existing package directories may also need repair from RubyGems. Do not share a writable cache across architectures or Ruby installations. Keep the existing cache when rebuilding on the same platform. Use a separate clean deployment when changing platforms.


- **At startup**, Angie starts with the last usable configuration when available. Ruby restores missing locked dependencies and activates any previously prepared gem set. This can require network access. The subsequent automatic check uses a temporary lockfile to list available versions. It never installs proposed versions or requests a restart.
- **During operation**, use **Update gems** to install compatible versions in the background, then **Restart Ruby** to activate them. The installer resolves compatible versions again, so the result may differ from the earlier check or from the versions tested in CI. Installation and validation can execute package code with the container's privileges.
- **To disable automatic gem checks**, set `YSNP_DISABLE_GEM_UPDATE=1`. Manual checks, manual updates and restoration of locked dependencies remain available.

These operations are subject to the isolation mode above. With a blocked installer, version checks read registry metadata for installed packages. A newer published version may be incompatible. No replacement set is resolved, downloaded or promoted in this mode.

The installer keeps the running versions available while it checks the new set. It records pending versions in `/app/gems/.runtime/pending.lock` and validates them again before activation. Changes to the application's dependency files reset the baseline to `/app/Gemfile.lock`.

At startup the existing Bundler verification step records the exact library search order and native extension directories. A fresh interpreter checks the result with `--disable=all` before activation. Only the active set supplies `/app/gems/.runtime/load-paths`. A staged update leaves the live paths unchanged. Ruby-Management loads RubyGems APIs for its dependencies and runs without Bundler. Ruby-Public and Ruby-Relay each receive the library paths needed for their own startup. Development setups outside the managed gem directory retain Bundler startup.

Startup also restores missing versions required by `/app/Gemfile.lock` for commands run outside the entrypoint. Cleanup removes only unused versions in `/app/gems` and preserves those needed by either lockfile. If the running set works but restoring the checkout dependencies fails, startup can continue and cleanup waits for a successful repair. Keep each installation's gem cache private.

## Emergency security patches

Use **Operations → Updates → Emergency Patch** when a vendor has published a fix before the next YouShallNotPass release. Check the advisory against the versions in the signed-in sidebar. Make a [backup](backup.md), keep access to the Docker host and activate any pending changes first.

Select **Check for updates** beside Angie or Ruby to check that component without preparing a patch. Angie checks the signed APT index. Ruby checks Docker Hub metadata without downloading image layers. The status appears next to the installed version and resets when management restarts. A failed check never confirms that a component is current.

An administrator must request each patch and confirm the restart. Preparation needs internet access and free space in the container. **Up to date** reports what the selected source offers for the current series. Check the advisory to confirm that the required fix is available.

**Replace the container with a patched production image as soon as possible.** Temporary patches live under `/opt/ysnp`. They survive a normal container restart. Recreating the container removes them. If a trial fails before the service confirms startup, the next container start reverts that trial.

### Angie via APT

1. Acknowledge the warning and select **Prepare Angie update via APT**. The gateway checks the signed [Angie OSS repository](https://en.angie.software/angie/docs/installation/oss_packages/) for Debian Trixie on AMD64 or ARM64. It stays within the installed major and minor series and includes packaging fixes when the installed package revision is known.
2. If the check reports **✅ Up to date**, no restart is needed. **Force-Update** runs the check again and can reinstall the exact package if its revision is known and still available. A newer eligible version takes priority. Downgrades are blocked.
3. APT verifies both package downloads against the signed index. The gateway extracts Angie and the matching headers-more module without installing them. It checks the pair in isolation, then validates the active configuration with `angie -t` before switching. Missing versions or incompatible modules stop preparation. The system package database stays unchanged.
4. When prompted, select **Restart Angie**. Check the signed-in sidebar and test affected endpoints. For a packaging-only fix, the displayed upstream version can stay the same. Check the active revision with `docker compose exec gate cat /opt/ysnp/nginx/package-version`.

### Ruby from the official Docker image

1. Acknowledge the warning and select **Prepare Ruby update from Docker Hub**. On Ruby 4.0 the gateway checks the [official Ruby image](https://hub.docker.com/_/ruby) tagged `ruby:4.0-trixie`. It accepts only a newer patch in the running series for Linux AMD64 or ARM64. The same version reports **✅ Up to date**. Ruby has no forced reinstall.
2. The gateway verifies the selected image metadata and layer digests, extracts only files under `/usr/local` from the Ruby layers and tests the interpreter with the installed gems, management code and public portal. Docker Hub rate limits, an unfamiliar image layout or a failed compatibility check can prevent preparation. The running interpreter stays active.
3. When prompted, select **Restart Ruby**. Sign in again, confirm the Ruby version and test a protected host. If Docker Hub has yet to publish the required fix, follow the vendor's mitigation guidance.

## Replace the container image

For a standalone Docker Hub deployment follow [storage and upgrades](dockerhub.md#storage-and-upgrades). The following instructions apply to a local checkout.

Run these commands from the project directory on the Docker host. Keep the existing Compose files, project name and mounts. The default `./app:/app` mount takes precedence over the image's application files. Update those files separately under **Operations → Updates**. Back up local edits and `./data` first.

### Pull a published image

This section covers private GHCR images. See [Docker Hub](dockerhub.md) for automatic release images.

Use an account with access to the private package. If needed, enter your GitHub username and a [classic personal access token with package read permission](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry) at the login prompt.

```sh
docker login ghcr.io
export YSNP_IMAGE=ghcr.io/chackl1990/you-shall-not-pass:latest
docker compose pull gate
```

After a successful pull, continue with [version checks](#check-versions-and-recreate). The `latest` tag changes when the private main image is published. A push to main only runs the Ruby tests.

### Build locally

If a suitable published image is unavailable, use a current checkout with `dockerbuild/Dockerfile` and the `RUBY_IMAGE` build argument. Both CI and the default build use `ruby:4.0-trixie` to receive patch releases within the supported Ruby series. Check native gem compatibility before changing the minor version.

```sh
export YSNP_IMAGE=you-shall-not-pass:local
docker compose build --pull --build-arg RUBY_IMAGE=ruby:4.0-trixie gate
```

### Check versions and recreate

Use the same shell so `YSNP_IMAGE` still selects the image you just pulled or built. Check the replacement while the existing gateway keeps running.

```sh
docker compose run --rm --no-deps --pull never --entrypoint ruby gate -v
docker compose run --rm --no-deps --pull never --entrypoint angie gate -v
docker compose run --rm --no-deps --pull never --entrypoint dpkg-query gate -W angie angie-module-headers-more
```

**Stop here unless the replacement includes all required fixes.** Check both versions and the Angie package revision against the advisories. Recreating the container ends sessions, closes connections and removes all temporary patches.

```sh
docker compose up -d --no-build --pull never --force-recreate gate
docker compose ps gate
```

Wait for the management login page to respond. Sign in again, confirm both runtime versions and verify hosts, authentication and streams. Save the selected `YSNP_IMAGE` value in the project's `.env` file for future Compose commands. With no override, `compose.yaml` selects `you-shall-not-pass:local`.

## Automatic application signing

On a push to main, `rubytest` runs the application tests and `ruby scripts/test-signing.rb` with temporary keys. A fresh runner then checks out the same SHA and runs the signing scripts without starting the application. Only the signing step receives the private PEM. The publication step uses the job's write token to create or fast-forward `update-signatures` with `<commit>.json`. A conflicting proof fails publication. No main commit is created.

Restrict the GitHub environment `production-signing` to main. Store the matching Ed25519 private PEM as the multiline environment secret `YSNP_SIGNING_PRIVATE_KEY`. Allow the workflow token to publish to the signature branch. Protect main and require review for workflows and scripts. Control of the signing job can expose the key. Never commit it or put it in the image. If signing fails, check the environment, key match and branch rules, then rerun the failed job. The updater checks the workflow result and verifies the commit and every application file at staging and activation.


The image installs the maintainer's **public** Ed25519 key as `/etc/ysnp-update-signing.pub` (SHA-256 of DER public key: `9439e88d43478d30ae201f84345e441ce6af867479782968fbd2be0aa9fb303b`). Check it with `openssl pkey -pubin -in dockerbuild/update-signing.pub -outform DER | openssl dgst -sha256`. An existing image needs a rebuild, or an operator-controlled read-only bind of the public PEM at this exact path. Verify the fingerprint through an independent trusted channel.

## Offline application signing

For manual recovery only, after reviewing the exact commit and its successful rubytest result, use a trusted clone and run on the signing machine:

```sh
COMMIT=$(git rev-parse HEAD)
ruby scripts/sign-app.rb "$COMMIT" /secure/location/ysnp-signing-private.pem > "$COMMIT.json"
```

Publish only the resulting JSON attestation as `<commit>.json` at the root of the separate `update-signatures` branch. Do not copy the private key. The signature covers the repository, immutable commit and exact list of app files with SHA-256 hashes. The signature branch is untrusted transport. Manual signing does not bypass a failed workflow. Recheck the signature and source on staging and again at activation. A changed commit needs a new signature. The initial switch from an older application must be installed via a trusted checkout/image because the old updater does not enforce this policy.

By default every update source, including main, must be signed. For development only, set `YSNP_ALLOW_UNSIGNED_MAIN=1` in the container environment and recreate it; the console shows a warning. Only an exact current tested main commit can use that override. Release and pre-release sources still require signatures. Remove the override before production. An explicitly selected older signed release can be restored after sensitive confirmation; no silent automatic downgrade occurs.

Gem emergency updates remain independently resolvable and updateable within the existing dependency compatibility gate; the signed source includes the initial Gemfile and lockfile, not the mutable runtime gem lock/cache. No new gem version freeze or required package checksum was added. Angie continues to use signed APT packages.

## Update one gem

In **Operations → Updates**, run **Check gems**. Choose **Update** beside an installed gem with a proposed change. New and removed dependencies belong to the full update. Bundler uses the active runtime lock and `--conservative` to limit dependency changes. The full check can show a version that requires a coordinated update. If no separate update resolves, the running set stays active. Use **Update gems** for a full resolution. After validation, choose **Restart Ruby** to activate the staged lock before preparing another update. Run the check again to refresh the list.
