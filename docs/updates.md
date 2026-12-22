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
4. On the Docker host, use the same project and Compose files as the running installation.

```sh
docker compose restart gate
docker compose logs --tail 50 gate
```

The restart interrupts active connections. The entrypoint verifies the staged files, replaces managed files and removes obsolete files tracked by the previous in-app update. It clears compiled portal templates and records the installed revision in `/app/.ysnp-installed`. The current runtime checks for missing gems before starting the service. Confirm the new revision under **Updates**.

## Persistence and recovery

- The default `compose.yaml` uses a writable `./app:/app` mount containing the complete application to keep changes across container recreation. Without this mount a normal restart retains the update in the container's writable layer. Removing or recreating that container replaces the application with the image copy. Do not mount an empty app directory.
- The updater leaves `/app/gems`, `/data`, Compose, Docker build files and the image untouched. The gem installer can add dependencies at startup. The runtime must match the major and minor versions in app/.ruby-version and meet its minimum patch level. New system dependencies require a compatible image.
- Only use trusted releases. Git object checks verify file content against GitHub metadata. They do not authenticate an independent release signature. Managed source edits can be overwritten. Use a separate deployment copy if you develop locally.
- If activation stops midway, the staged copy remains available for another restart. Resolve storage or permission errors first. For a damaged download or incompatible release, stop the container and restore a known-good application directory and matching backup before starting it again. Keep logs private.
