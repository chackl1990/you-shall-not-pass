# NginxRubyGate

Private preview of a Ruby-managed reverse proxy for Docker. One container runs Nginx, a Puma application, a TCP/UDP relay and background workers. The English console uses local Tabler assets and a left navigation bar. SQLite, secrets and certificates live in one persistent data volume.

**Status** · Suitable for isolated evaluation. The [compatibility checklist](docs/npm-feature-matrix.md) tracks Nginx Proxy Manager v2.17.1. Full parity, a live migration and production readiness remain open. See [release gates](ROADMAP.md).

## Start an isolated instance

Use Docker Compose with ports 80, 443 and 81 available. On a machine already running NPM, test this project on a separate machine or change the published host ports first. Do not mount the NPM data volume as Gate's writable volume.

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

The [build workflow](.github/workflows/ci.yml) tests the non-root container and its HTTPS setup endpoint before attempting a private multi-architecture push to GHCR. Main builds target `ghcr.io/chackl1990/nginx-ruby-gate:latest`. Verify the workflow result and image digest before deployment. The commands above build the local checkout directly.

## Protect a host

1. Under **User lists**, create a local list. Select **Add member** and set a password. For [LDAP](docs/ldap.md), choose LDAP over TLS and add only permitted usernames. Management users are separate and have no implicit application access.
2. Under **Certificates**, issue or import a certificate covering the service hostname. Test ACME with staging before production.
3. Under **Hosts**, create a proxy host, enter the domain and destination, and select the certificate. For a service in another container, join a shared Docker network and enter the upstream service name. Loopback inside Gate refers to Gate itself.
4. In **Login**, select GUI login + TOTP and the user lists allowed to sign in. The first successful password check prompts for authenticator enrollment.
5. To skip only the code on a trusted network, create an IP or network list under **Access lists**. Assign it under **Login → Skip OTP only**. Password and membership still apply. In TOTP-only mode this exception removes the sole credential.
6. In **Access**, choose AND to require both network approval and login. Default allow with OR can make the service public. Full login exemptions are independent of OTP exceptions.
7. Save, inspect **Logs**, and test from both allowed and denied clients. No access lists are created automatically.

**Streams** support TCP and UDP independently or together. An authenticated stream needs a distinct authorization hostname and matching TLS certificate. Open its authorization link and keep the tab connected. A grant covers everyone sharing the source IP. Closing the tab requests immediate revocation. Lost heartbeats expire after 30 seconds by default. See [routing and streams](docs/proxy.md).

## Operator guides

| Task | Guide |
| --- | --- |
| Understand process boundaries and stored data | [Architecture](docs/architecture.md) |
| Sign in, enroll TOTP or change passwords | [Authentication](docs/auth.md) |
| Configure access rules, GeoIP, IP feeds and locks | [Network policies](docs/access.md) |
| Configure LDAPS | [Directory lists](docs/ldap.md) |
| Issue TLS certificates and add DNS scripts | [Certificate services](docs/certificates.md) |
| Preview a SQLite migration | [Import procedure](docs/migration.md) |
| Automate changes | [Native and NPM-style APIs](docs/api.md) |
| Back up or restore an installation | [Offline backup](docs/backup.md) |
| Resolve lockout from the Docker host | [Local recovery](docs/recovery.md) |
| Review trust boundaries before exposure | [Security](SECURITY.md) |

## Verification

Run the Ruby suite in the same image as the application. Tests use disposable databases and local listeners.

```sh
docker compose build gate
docker run --rm nginx-ruby-gate:local bundle exec ruby -Itest -e 'Dir["test/*_test.rb"].sort.each { |f| require_relative f }'
```

For local development use Ruby 3.3, Bundler, Nginx with auth_request, headers-more and stream support. Install the exact Tabler assets as shown in the Dockerfile. With Chromium and Python Playwright available, run the browser checks **sequentially** in an isolated environment. They share test ports and temporarily ignore self-signed TLS for the disposable installation.

```sh
python test/browser.py
python test/console.py
python test/isolation.py
python test/stream_browser.py
```

This private repository has no public license grant. The [Tabler license](docs/Tabler-LICENSE) applies to its bundled assets.
