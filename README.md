# <img src="public/mark.svg" width="48" height="48" align="center" alt=""> YouShallNotPass

Self-hosted NGINX reverse proxy with a Ruby dashboard, automatic HTTPS, LDAP, TOTP, and TCP/UDP forwarding. Runs in Docker.

**Private preview.** One container runs Nginx, a Puma control process, a separate Ruby host and stream sign-in renderer, a TCP/UDP relay and background workers. The English console uses local Tabler assets and a left navigation bar. SQLite, secrets and certificates live in one persistent data volume.

**Status** · Suitable for isolated evaluation. The [compatibility checklist](docs/npm-feature-matrix.md) tracks Nginx Proxy Manager v2.17.1. Full parity, a live migration and production readiness remain open. See [release gates](ROADMAP.md).

## Updating an existing installation

The [repository](https://github.com/chackl1990/you-shall-not-pass) and image names changed. The Compose service `gate`, volume key `data`, database, master key, environment variables, API paths and existing authenticator secrets are unchanged. Keep your checkout directory or set `COMPOSE_PROJECT_NAME` to the **existing** project name before starting from a renamed directory. Otherwise Compose can create a new empty volume.

[Back up the full installation](docs/backup.md) first. From the running installation, record its project and volume before switching directories.

```sh
docker inspect "$(docker compose ps -q gate)" --format '{{ index .Config.Labels "com.docker.compose.project" }}'
docker inspect "$(docker compose ps -q gate)" --format '{{ range .Mounts }}{{ if eq .Destination "/data" }}{{ .Name }} {{ .Source }}{{ end }}{{ end }}'
git remote set-url origin https://github.com/chackl1990/you-shall-not-pass.git
```

Check the same volume is mounted after the update. If an existing installation unexpectedly shows first-time setup, stop it and check the project name and mounts. Keep the original data and never run two containers against the same writable directory.

## Start an isolated instance

Use Docker Compose with ports 80, 443 and 81 available. On a machine already running NPM, test this project on a separate machine or change the published host ports first. Give YouShallNotPass a separate writable volume.

```sh
docker compose up -d --build
docker compose logs gate
```

1. On the Docker host visit [https://localhost:81](https://localhost:81). The bridge configuration binds management to loopback. For a remote server, use an SSH tunnel or an equivalent trusted connection. For example, forward local port 8181 to the Docker host's 127.0.0.1:81 and open https://localhost:8181.
2. Compare the certificate SHA-256 fingerprint with the container log before entering the one-time setup token. Keep the log private. A restart regenerates the token while there are no management accounts.
3. Create the first administrator and optionally enroll an authenticator. Save recovery codes outside the installation. Leave the hostname empty until DNS works. Setting a hostname restricts management requests after reload.
4. Assign a trusted certificate in **Settings → Management**. The initial server timezone is Europe/Vienna unless overridden by TZ. The browser suggests its own time zone during setup and renders log times locally.
5. For a first private application, follow the example below. To stage existing services, use [NPM import](docs/migration.md).

The service runs as UID/GID 10001. Back up the entire named volume including its master key. Bridge mode requires explicit TCP and UDP port mappings for each stream. Host networking is optional on Linux and exposes management on all interfaces. Restrict it with a firewall before starting.

```sh
docker compose -f compose.yaml -f compose.host.yaml up -d --build
```

The [release workflow](.github/workflows/ci.yml) runs only on manual dispatch. Use local tests during development. Publishing requires selecting the publish checkbox. The workflow tests the non-root container and its HTTPS setup endpoint before attempting a private multi-architecture push to GHCR. Main builds target `ghcr.io/chackl1990/you-shall-not-pass:latest`. Verify the workflow result and image digest before deployment. The commands above build the local checkout directly.

## Protect a host

1. Under **User lists**, create a local list. Select **Add member** and set a password. For [LDAP](docs/ldap.md), choose LDAP over TLS and add only permitted usernames. Management users are separate and have no implicit application access.
2. Under **Certificates**, issue or import a certificate covering the service hostname. Test ACME with staging before production.
3. Under **Hosts**, create a proxy host, enter the domain and destination, and select the certificate. For a service in another container, join a shared Docker network and enter the upstream service name. Loopback points to the proxy container itself.
4. In **Login**, select GUI login + TOTP and the user lists allowed to sign in. The first successful password check prompts for authenticator enrollment.
5. To skip only the code on a trusted network, create an IP or network list under **Access lists**. Assign it under **Login → Skip OTP only**. Password and membership still apply. In TOTP-only mode this exception removes the sole credential.
6. In **Access**, choose AND to require both network approval and login. Default allow with OR can make the service public. Full login exemptions are independent of OTP exceptions.
7. Save, inspect **Logs**, and test from both allowed and denied clients. No access lists are created automatically.

**Streams** support TCP and UDP independently or together. An authenticated stream needs a distinct authorization hostname and matching TLS certificate. Open its authorization link and keep the tab connected. A grant covers everyone sharing the source IP. Closing the tab requests immediate revocation. Lost heartbeats expire after 30 seconds by default. See [routing and streams](docs/proxy.md).

## Volatile request data

Use the supplied Compose file on upgrade and recreate the container. A writable tmpfs mounted at `/tmp` is required. Compose allocates up to 64 MiB for temporary files and sets equal memory and memory-plus-swap limits (512 MiB by default, configurable via `YSNP_MEMORY_LIMIT`). On hosts without swap accounting, disable host swap to keep memory off disk. For direct Docker runs include `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777 --memory=512m --memory-swap=512m`. Older log files on existing volumes are left untouched. Review those separately.

## Monitor NGINX

Open **Overview** for live HTTP rates, latency and errors. The panel updates every two seconds. Administrators also see NGINX connection states. Configure a separate read-only bearer secret for Prometheus under [Monitoring](docs/monitoring.md). The optional exporter uses HTTPS on the existing management port and opens no extra listener.

## Operator guides

| Task | Guide |
| --- | --- |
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
| Back up or restore an installation | [Scheduled snapshots and offline restore](docs/backup.md) |
| Resolve lockout from the Docker host | [Local recovery](docs/recovery.md) |
| Review trust boundaries before exposure | [Security](SECURITY.md) |

## Verification

Run the Ruby suite in the same image as the application. Tests use disposable databases and local listeners.

```sh
docker compose build gate
docker run --rm you-shall-not-pass:local bundle exec ruby -Itest -e 'Dir["test/*_test.rb"].sort.each { |f| require_relative f }'
```

For local development use Linux with libseccomp2, Ruby 4.0.10, Bundler 4, Nginx with auth_request, stub_status, headers-more and stream support. Install the exact Tabler assets as shown in the Dockerfile. With Chromium and Python Playwright available, run the browser checks **sequentially** in an isolated environment. They share test ports and temporarily ignore self-signed TLS for the disposable installation.

```sh
python test/browser.py
python test/console.py
python test/isolation.py
python test/stream_browser.py
python test/locations.py
python test/import_browser.py
python test/monitoring_smoke.py
python test/monitoring_browser.py
```

This private repository has no public license grant. The [Tabler license](docs/Tabler-LICENSE) applies to its bundled assets.
