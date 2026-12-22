# Test a checkout with the published image

Use a trusted checkout on a Linux Docker host with Compose 2.24.4 or newer for the port override. The container runs the local code as root. Restrict access to the test ports at the firewall before starting. The default development ports are HTTP 28080, HTTPS 28443 and management HTTPS 28081. Change the left side in compose.dev.yaml if needed.

Run these commands from the repository root in a dedicated shell. Authenticate Docker to ghcr.io with package read access first. Use a matching release image if your checkout needs a specific version.

```sh
export COMPOSE_PROJECT_NAME=ysnp-dev
export COMPOSE_FILE=compose.yaml:compose.dev.yaml
export YSNP_IMAGE=ghcr.io/chackl1990/you-shall-not-pass:latest
docker compose pull gate
docker compose up -d --no-build --pull never
docker compose logs gate
```

The development metrics endpoint is `http://SERVER-IP:28082/metrics`. Restrict it to a trusted network.

Open https://SERVER-IP:28081 and follow the first-run instructions in the README. Keep the setup token private. This instance starts with a separate ./data-dev directory. Never point two instances at the same data. The original /tmp RAM mount remains in effect.

## Edit and test

Keep the three exports active for all development commands. Repeat them when opening a new shell.

```sh
docker compose restart gate
docker compose logs --tail 50 gate
```

- Edit Ruby files under `app/` and restart the service. Restart after catalog changes and edits to the four portal templates (auth, continue, confirm_stream and stream).
- Reload the browser after editing management templates in `app/views/` or CSS and JavaScript in `app/public/`.
- Recreate the container when changing mounts, replacing the whole app directory or changing ports. With the new runtime, restart after changing Gemfile and Gemfile.lock together. Changes to Ruby, Nginx modules or system libraries require a matching image.
- Run `docker compose down` in the same shell to stop the test project. The test data remains. Close that shell before managing your normal installation.

## Use one application mount

For an existing deployment, keep the current service, ports, project name and data mapping. Remove the old individual source mounts, the /app/lib tmpfs and the bin/dev command override. Preserve the /tmp tmpfs. For an installation already using ./data the volume list is:

```yaml
volumes:
  - ./data:/data
  - ./app:/app
```

From the repository root run `docker compose up -d --force-recreate --no-build --pull never gate` once with your existing Compose settings. Check the data mapping first. Do not initialize a new account if a previously configured instance unexpectedly shows setup.

The application directory includes the Gemfile, lockfile, scripts, providers, catalog, Nginx relay, templates, tests and static assets. The mount hides the image's compiled portal templates. The portal compiles the source templates in memory at startup before installing its filesystem restrictions. Running the service requires write access to app/gems. Preparing and activating [application updates](updates.md) also requires write access to app/. The default compose.yaml also mounts the entire checkout's app directory. Recreate an existing container once with `docker compose up -d --no-build --force-recreate gate`. Subsequent source changes need only a restart. Pulling an image alone does not replace mounted code. GUI updates write into the local checkout, so check `git status` before pulling from Git.

## Gem installation

The Nginx-based image copies /usr/local from `ruby:trixie`. On startup Ruby installs any missing locked dependencies and cleans unused versions under /app/gems. Compatible updates are staged in the background after both Ruby processes start. When the automatic startup check installs new versions it restarts Ruby. For manually staged updates, select **Restart Ruby**. See [gem maintenance](updates.md#gem-maintenance). The first boot requires network access. A complete cache can start offline. Native extensions need a writable filesystem that supports execution. Do not share the cache across architectures, Ruby versions or untrusted deployments. The cache is excluded from Git and Docker builds.

The development override uses one writable application mount. For a read-only checkout, create app/gems first and mount a separate writable volume at /app/gems. Preserve the existing /data mount. Older images using /usr/local/bundle still use their preinstalled dependencies. Build or pull the new image once to enable startup installation.

Run Docker commands at the repository root using the Compose files. To build explicitly, run `docker build -f dockerbuild/Dockerfile -t you-shall-not-pass:local .`. For local Ruby and browser tests, change to app/ first.
