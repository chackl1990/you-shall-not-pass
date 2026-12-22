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
| **Restart Ruby** | Prepared gems or a Ruby patch | Replaces the management interpreter in place and starts a fresh public renderer. Sessions end, stream grants and relay connections close, and authorization pauses briefly. The NGINX master stays up. |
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

## Temporary security patches

**Replace the container with a refreshed image as soon as possible.** A temporary patch lives only in the current container's writable layer. It does not update the image or protect other replicas. Recreating the container with an old image restores its old runtime.

1. Back up the data. Keep host access available. Check free disk and memory before compiling. The default container memory limit may need adjustment for Ruby builds.
2. Verify the vendor release and SHA-256 for the official `.tar.gz` archive independently. For Nginx verify the vendor signature before calculating the digest. Choose a newer patch in the running major.minor series. A change of series requires an image update.
3. Under **Updates → Emergency security patch**, select Ruby or Nginx, enter the version and checksum, acknowledge the warning and confirm. No automated check initiates a build. The source URL is fixed to `cache.ruby-lang.org` or `nginx.org`. Existing images may fetch missing development files through signed Debian indexes. Compilation uses one job.
4. After the build and preflight checks succeed, use **Restart Ruby** or **Restart NGINX** as indicated at the top of **Updates**. The first successful private Nginx status probe confirms the trial. A subsequent startup rolls back an unconfirmed trial. Check the version and the affected services. The probe alone does not establish full compatibility.
5. Refresh the deployment image immediately, including its base runtime, recreate the container and verify the installed version again. Keep the existing application and data mounts. Use `docker compose build --pull --no-cache gate` for a local build followed by `docker compose up -d --force-recreate gate`.
