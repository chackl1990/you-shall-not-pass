# <img src="app/public/mark.svg" width="48" height="48" align="center" alt=""> YouShallNotPass

Self-hosted NGINX reverse proxy with a Ruby dashboard, automatic HTTPS, LDAP, TOTP, and TCP/UDP forwarding. Runs in Docker.

**Private preview.** One container runs Nginx, a Puma control process, a separate Ruby host and stream sign-in renderer, a TCP/UDP relay and background workers. The English console uses local Tabler assets and a left navigation bar. SQLite, secrets and certificates live in one persistent data volume.

**Status** · Suitable for isolated evaluation. The [compatibility checklist](docs/npm-feature-matrix.md) tracks Nginx Proxy Manager v2.17.1. Full parity, a live migration and production readiness remain open. See [release gates](ROADMAP.md).

## Develop without rebuilding

[Run the published image with local Ruby files](docs/development.md) on separate ports with separate data. The override mounts the complete application with `./app:/app`. Ruby installs missing dependencies under `app/gems/` when the container starts. Keep persistent storage separate. Recreate an existing development container once to replace its old mounts. Restart the service after Ruby changes.

## Repository layout

- [app/](app/) contains the Ruby application, dependencies manifest, templates, local Tabler assets and tests.
- [dockerbuild/](dockerbuild/) contains the Dockerfile, module builder and container tests. The Compose files live at the repository root. Run Compose there to preserve the relative data paths.
- [docs/](docs/) contains operator and developer guides.

The first start needs access to RubyGems and time to compile native extensions. Compose mounts `./app:/app` and `./data:/data` by default. Keep a complete, trusted checkout on the Docker host. The mounted files take precedence over the code in the image. When switching from the old gems-only mount, run `docker compose up -d --no-build --force-recreate gate` once with your existing image. After application changes run `docker compose restart gate`. Use a separate trusted checkout for development. Keep the executable gem cache private and separate between CPU architectures.

## Application updates

Open **Operations → Updates** as an administrator. GitHub checks run at startup and every 24 hours. Select a release or a tested main commit and confirm the download. A red dot beside **Updates** indicates a pending restart. Use **Restart Ruby** for prepared application files, gems or an emergency Ruby patch from the official Docker image. Use **Restart NGINX** for a staged APT patch. [Replace the container image](docs/updates.md#replace-the-container-image) as soon as possible after either emergency patch. The supplied Compose file disables periodic Docker health checks, including on older images. Apply this change with `docker compose up -d --no-build --force-recreate gate` after updating the Compose file. See [application updates](docs/updates.md) for persistence, source rules and recovery.

## Updating an existing installation

The default Compose file now mounts `./data:/data` and publishes the HTTPS console on port 81 and the HTTP metrics endpoint on port 82 on all host interfaces. Restrict both ports at the network firewall before starting. Confirm which storage the current container uses **before** replacing the Compose file.

```sh
docker inspect "$(docker compose ps -q gate)" --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Type}} {{.Name}} {{.Source}}{{end}}{{end}}'
```

[Back up the full installation](docs/backup.md) first. If you have a named volume, keep its original Compose mapping and project name until you migrate. To switch, stop the original service and restore an offline snapshot into a fresh `./data` directory as described in the backup guide. Keep the original volume for rollback. Never start two services on the same writable data or initialize a new administrator if setup unexpectedly reappears.

## Start an isolated instance

Use Docker Compose with ports 80, 443, 81 and 82 available. On a machine already running NPM, test this project on a separate machine or change the published host ports first. Give YouShallNotPass a separate writable volume.

```sh
docker compose up -d --build
docker compose logs gate
```

1. Open `https://SERVER-IP:81` in your browser. Replace SERVER-IP with the Docker host's LAN address. The console requires HTTPS. No tunnel is needed.
2. Compare the certificate SHA-256 fingerprint with the container log before entering the one-time setup token. Keep the log private. A restart regenerates the token while there are no management accounts.
3. Create the first administrator and optionally enroll an authenticator. Save recovery codes outside the installation. To restrict the console to one name later, open it under that name first and use **Settings → Management**. Leave the field blank for IP access.
4. Assign a trusted certificate in **Settings → Management**. The initial server timezone is Europe/Vienna unless overridden by TZ. The browser suggests its own time zone during setup and renders log times locally.
5. For a first private application, follow the example below. To stage existing services, use [NPM import](docs/migration.md).

The container runs as UID and GID 0 throughout its lifetime, including Ruby and Nginx. Only mount trusted data and DNS provider scripts. They can execute as root inside the container. The entrypoint protects a new empty data directory with mode 0700. On upgrade it transfers ownership of the old UID 10001 backup directory itself to root. It never recursively changes stored files. Back up before upgrading as new root-owned files may require a permissions review before a downgrade.

For a fresh install from a root shell, Docker can manage a named volume instead. Use `docker compose -f compose.yaml -f compose.volume.yaml up -d --build` and keep those same two files for subsequent operations. Do not switch storage modes on an existing installation without migrating the data first.

Back up the entire data directory including its master key. Bridge mode requires explicit TCP and UDP port mappings for each stream. Host networking is optional on Linux and exposes management on all interfaces. Restrict it with a firewall before starting.

```sh
docker compose -f compose.yaml -f compose.host.yaml up -d --build
```

## Images and releases

The [rubytest workflow](.github/workflows/rubytest.yml) runs on every push to main. All update sources require a successful run for the exact target commit. Start [dockerbuild](.github/workflows/dockerbuild.yml) manually. For private publication select **Publish verified release images to private GHCR**. Leaving it unchecked runs tests only. Package visibility is checked separately from repository visibility. Before building, the workflow checks both existing GHCR packages by name. Both must report private visibility. A public package, missing metadata or an API error stops publication before any upload. The first release builds the AMD64 and ARM64 base `ghcr.io/chackl1990/ysnp-base:trixie-<hash>`. The hash covers the Dockerfile stages preceding the application and the Nginx module build script. The base combines the Ruby runtime with Nginx and the dependencies needed to install native gems. The application layer includes the lockfile and Tabler. Keep all dependency inputs in that hash if adding new files to the base.

Subsequent releases resolve the matching base by digest. Select **Force rebuild base image** with publication enabled to refresh Debian packages. Force a base rebuild to pick up upstream image updates to the Ruby or Nginx tags. Local builds and test-only dispatches build from source without private registry credentials. The workflow tests initialization, Ruby and HTTPS before pushing an application candidate. It starts both architectures by digest before promoting the main image to `latest`.

To use the published image after a successful release, authenticate Docker to private GHCR and run these commands from the matching checkout. Keep the same `YSNP_IMAGE` setting in your deployment environment.

```sh
export YSNP_IMAGE=ghcr.io/chackl1990/you-shall-not-pass:latest
docker compose pull gate
docker compose up -d --no-build --pull never
```

## Recover console access

Run these commands on the Docker host in the original Compose directory. Restrict incoming traffic at the firewall first. Removing a global block affects the whole proxy. Keep the original `/data` mount and `master.key`. Stop the service and take a private [offline backup](docs/backup.md). The backup contains unencrypted keys.

```sh
docker compose stop gate
sudo install -d -m 0700 -o 0 -g 0 "$PWD/backups"
docker compose run --rm --no-deps -v "$PWD/backups:/backups" gate bundle exec ruby bin/backup create "/backups/pre-recovery-$(date -u +%Y%m%dT%H%M%SZ).zip"
docker compose run --rm --no-deps gate bundle exec ruby bin/recover status
```

Choose only the operation you need. Use the IDs and usernames from `status`.

### Reset the global blocklist

Replace `17` with one list ID from `settings.global_ids`. To clear the entire global blocklist, repeat for each ID until `global_ids` is empty. The lists and their host assignments stay intact.

```sh
docker compose run --rm --no-deps gate bundle exec ruby bin/recover unblock 17 --confirm
```

If a separate management or global lock blocks your IP, use its ID from `locks` with [the unlock command](docs/recovery.md).

### Reset the administrator password

Replace `alice` with an enabled username from `administrators`. Enter the new password twice at the hidden prompts (at least 10 characters). The reset revokes that administrator’s sessions and API tokens. TOTP remains enabled if configured.

```sh
docker compose run --rm --no-deps gate bundle exec ruby bin/recover reset-password alice --confirm
```

Only if the TOTP device is also lost, add `--reset-totp` before `--confirm` to require fresh enrollment at the next login.

### Verify and restart

```sh
docker compose run --rm --no-deps gate bundle exec ruby bin/recover status
docker compose start gate
```

Sign in and restore the intended restrictions before reopening traffic.

## Protect a host

1. Under **User lists**, create a local list. Select **Add member** and set a password. For [LDAP](docs/ldap.md), choose LDAP over TLS and add only permitted usernames. Management users are separate and have no implicit application access.
2. Under **Certificates**, issue or import a certificate covering the service hostname. New installations start with **Let's Encrypt requests** paused. Check the queue before enabling requests and use staging for tests.
3. Under **Hosts**, create a proxy host, enter the domain and destination, and select the certificate. For a service in another container, join a shared Docker network and enter the upstream service name. Loopback points to the proxy container itself.
4. In **Login**, select GUI login + TOTP and the user lists allowed to sign in. The first successful password check prompts for authenticator enrollment.
5. To skip only the code on a trusted network, create an IP or network list under **Access lists**. Assign it under **Login → Skip OTP only**. Password and membership still apply. In TOTP-only mode this exception removes the sole credential.
6. In **Access**, choose AND to require both network approval and login. Default allow with OR can make the service public. Full login exemptions are independent of OTP exceptions.
7. Save, inspect **Logs**, and test from both allowed and denied clients. No access lists are created automatically.

**Streams** support TCP and UDP independently or together. An authenticated stream needs a distinct authorization hostname and matching TLS certificate. Open its authorization link and keep the tab connected. A grant covers everyone sharing the source IP. Closing the tab requests immediate revocation. Lost heartbeats expire after 30 seconds by default. See [routing and streams](docs/proxy.md).

## Volatile request data

Use the supplied Compose file on upgrade and recreate the container. A writable tmpfs mounted at `/tmp` is required. Compose allocates up to 64 MiB for temporary files and sets equal memory and memory-plus-swap limits (512 MiB by default, configurable via `YSNP_MEMORY_LIMIT`). On hosts without swap accounting, disable host swap to keep memory off disk. For direct Docker runs include `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777 --memory=512m --memory-swap=512m`. Older log files on existing volumes are left untouched. Review those separately.

## Monitor NGINX

Use **Operations → Monitoring → Enable monitoring** to start or stop collection, dashboard polling and `/metrics`. Monitoring is on by default. Open **Overview** for live HTTP rates, latency and errors. The panel updates every ten seconds. Administrators also see NGINX connection states and separate Ruby process statistics. Prometheus can read aggregate and per-host [metrics](docs/monitoring.md) at `http://SERVER-IP:82/metrics`. HTTP exposes the token and data in transit. Only allow the monitoring system on a trusted network. **A bearer API key is required by default, including after upgrading.** Administrators can copy the generated key or change this requirement under **Operations → Monitoring**. A mounted token takes precedence. Restrict network access because metrics include host display names.

## Operator guides

| Task | Guide |
| --- | --- |
| Use the console, search assignments and confirm changes | [Management console](docs/console.md) |
| Understand process boundaries and stored data | [Architecture](docs/architecture.md) |
| Sign in, enroll TOTP or change passwords | [Authentication](docs/auth.md) |
| Configure access rules, GeoIP, IP feeds and locks | [Network policies](docs/access.md) |
| Configure LDAPS | [Directory lists](docs/ldap.md) |
| Issue and replace TLS certificates | [Certificate services](docs/certificates.md) |
| Configure additional DNS adapters | [DNS providers](docs/dns-providers.md) |
| Route subpaths to other upstreams | [Custom locations](docs/locations.md) |
| Preview a SQLite migration | [Import procedure](docs/migration.md) |
| Scrape metrics and interpret the dashboard | [Monitoring](docs/monitoring.md) |
| Automate changes | [Native and NPM-style APIs](docs/api.md) |
| Back up or restore an installation | [Scheduled snapshots, console restore and offline recovery](docs/backup.md) |
| Resolve lockout from the Docker host | [Local recovery](docs/recovery.md) |
| Review trust boundaries before exposure | [Security](SECURITY.md) |

## Verification

Run the Ruby suite in the same image as the application. Tests use disposable databases and local listeners.

```sh
docker compose build gate
docker run --rm you-shall-not-pass:local bundle exec ruby -Itest -e 'Dir["test/*_test.rb"].sort.each { |f| require_relative f }'
```

For local development use Linux with libseccomp2, Ruby 4.0.10, Bundler 4, Nginx with auth_request, stub_status, headers-more and stream support. The checkout includes Tabler 1.8.5 in `app/public/`. With Chromium and Python Playwright available, run the browser checks **sequentially** in an isolated environment. They share test ports and temporarily ignore self-signed TLS for the disposable installation.

```sh
cd app
python test/browser.py
python test/console.py
python test/restart.py
python test/isolation.py
python test/stream_browser.py
python test/locations.py
python test/import_browser.py
python test/monitoring_smoke.py
python test/monitoring_browser.py
```

This private repository has no public license grant. The [Tabler license](app/Tabler-LICENSE) applies to its bundled assets.
