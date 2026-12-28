---
aliases:
  - "Test a checkout with the published image"
tags:
  - ysnp/development
---

# Test a checkout with the published image

[Handbook](README.md) · [HTTPS management API](api.md) · [Architecture and data boundaries](architecture.md)

Use a trusted checkout on a Linux Docker host with Compose 2.24.4 or newer for the port override. The container runs the local code as root. Restrict access to the test ports at the firewall before starting. The default development ports are HTTP 28080/TCP, HTTPS 28443/TCP and 28443/UDP, management HTTPS 28081/TCP and metrics HTTP 28082/TCP. Keep the same external port on both HTTPS mappings when editing `compose.dev.yaml`.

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

## Check HTTP/3

The development override maps both TCP and UDP port 28443 to container port 443. Recreate an existing development container after changing its port mappings. Check the published ports and the Angie build first.

```sh
docker compose port --protocol udp gate 443
docker compose exec -T gate angie -V 2>&1 | grep -- --with-http_v3_module
```

Use the DNS name of a configured HTTPS host or stream sign-in page with a trusted certificate. For a host, check **Hosts → SSL/TLS → HTTP/3**. The box is checked by default for both new and existing HTTPS hosts.

Replace `app.example.org` in the following commands. The first request checks that `Alt-Svc` advertises port 28443. The second requires a curl build with HTTP/3 and prints `3` on success.

```sh
curl -sSI https://app.example.org:28443/ | grep -i '^alt-svc:'
curl --http3-only -sS -o /dev/null -w '%{http_version}\n' https://app.example.org:28443/
```

If HTTPS over TCP works but HTTP/3 fails, check UDP port 28443 on the firewall, NAT and Docker host. The management and metrics ports remain TCP-only.

## Edit and test

Keep the three exports active for all development commands. Repeat them when opening a new shell.

```sh
docker compose restart gate
docker compose logs --tail 50 gate
```

- Edit Ruby files under `app/` and restart the service. Restart after catalog changes and edits to the four portal templates (auth, continue, confirm_stream and stream).
- Reload the browser after editing management templates in `app/views/` or CSS and JavaScript in `app/public/`.
- Recreate the container when changing mounts, replacing the whole app directory or changing ports. With the new runtime, restart after changing Gemfile and Gemfile.lock together. Changes to Ruby, Angie modules or system libraries require a matching image.
- Run `docker compose down` in the same shell to stop the test project. The test data remains. Close that shell before managing your normal installation.

## Use one application mount

For an existing deployment, keep the current service, ports, project name and data mapping. Remove the old individual source mounts, the /app/lib tmpfs and the bin/dev command override. Preserve the /tmp tmpfs. For an installation already using ./data the volume list is:

```yaml
volumes:
  - ./data:/data
  - ./app:/app
```

Check the data mapping first. Do not initialize a new account if a previously configured instance unexpectedly shows setup.

The `./app:/app` mount supplies the running code even after an image rebuild. The portal compiles the source templates in memory at startup before installing its filesystem restrictions. Running the service requires write access to `app/gems`. Preparing and activating [application updates](updates.md) also requires write access to `app/`. GUI updates write into the local checkout, so check `git status` before pulling from Git.

## Replace the mounted application

Use the original Compose project and mounts. Older running versions lack the [local file check](updates.md#when-local-files-change). Stop the service before copying, including the first time you install this protection.

1. Back up the data and local source changes separately. Run `docker compose stop gate` from the Compose directory. This disconnects clients.
2. Run `ls -la ./app`. If `./app/.ysnp-next` exists, move it to private storage outside the checkout before starting any container. This prevents an older updater from activating it.
3. Copy the complete contents of the trusted release's `app/` into `./app/`, including `.ruby-version`. Keep `./app/gems` and the existing `/data` mount intact. Confirm that `./app/bin/start` and `./app/views/editor.erb` belong to the intended release.
4. With a compatible local image, run `docker compose up -d --force-recreate --no-build --pull never gate`. If the image also needs rebuilding, use `docker compose up -d --force-recreate --build gate` instead. Review `docker compose logs --tail 50 gate`.

If an earlier startup already overwrote files, repeat these steps using a clean copy of the intended release and restore local edits from your backup. A manual copy can leave the revision in `.ysnp-installed` unchanged. Verify the files inside the running container against the trusted copy.

## Gem installation

The image installs Angie OSS and its matching headers-more package on `ruby:4.0-trixie`. On startup Ruby installs any missing locked dependencies and cleans unused versions under /app/gems. Startup and periodic checks report compatible updates. Only **Update gems** prepares them. Select **Restart Ruby** to activate prepared updates. See [gem maintenance](updates.md#gem-maintenance). Buildx prepares a separate bundle for each target CPU. With a matching image, both an empty cache and a complete cache can start offline. The Docker smoke test exercises cold boot, partial cache repair and warm boot with networking disabled. Run `sh dockerbuild/test/compose_scripts.sh` to test the host scripts with a simulated Docker CLI. Native extensions need a writable filesystem that supports execution. Do not share the cache across architectures, Ruby versions or untrusted deployments. The cache is excluded from Git and Docker builds.

The development override uses one writable application mount. For a read-only checkout, create app/gems first and mount a separate writable volume at /app/gems. Preserve the existing /data mount. Older images using /usr/local/bundle still use their preinstalled dependencies. Build or pull the new image once to enable startup installation.

Run Docker commands at the repository root using the Compose files. To build explicitly, run `docker build -f dockerbuild/Dockerfile -t you-shall-not-pass:local .`. For local Ruby and browser tests, change to app/ first.

## Runtime dependencies

Management starts Puma directly. Tests use Rack requests without a separate Rack test runner. The application implements authenticator codes with Ruby OpenSSL, renders enrollment QR codes in Ruby and reads country codes from MMDB files. No schema migration or new TOTP enrollment is required.

The management process loads CSV, bcrypt, ZIP, QR, MMDB, DNS update and HTML/XML support on demand. These dependencies remain available for imported accounts, backup restore, renewal and emergency updates. Avoid eagerly requiring the full bundle. Run `bundle exec ruby test/gem_maintenance_test.rb` in `app/` to check the production load path without Bundler.

For Nokogiri, keep the platform packages for both `x86_64-linux-gnu` and `aarch64-linux-gnu` in the lockfile. With the supported Ruby 4.0 Debian image, Bundler uses the packaged extension. Check with `bundle exec ruby -rnokogiri -e 'puts Gem.loaded_specs.fetch("nokogiri").full_name'`. A generic package can still compile on unsupported platforms or if the environment forces the Ruby platform. Do not copy native gem caches between architectures. See the [installation guide](https://nokogiri.org/tutorials/installing_nokogiri.html).
