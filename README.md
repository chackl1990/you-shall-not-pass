# <img src="app/public/mark.svg" width="48" height="48" align="center" alt=""> YouShallNotPass

The Docker service **`ysnp` runs Angie OSS and five Rust executables in one container**. Public handles browser sign-in. Management serves the private console and API and imports NGINX Proxy Manager snapshots. The supervisor manages processes, backups and updates. The certificate service issues and renews TLS certificates. Relay forwards TCP and UDP traffic.

> [!WARNING]
> **[Prerelease builds](https://github.com/chackl1990/you-shall-not-pass/releases)** are for testing. Start on a dedicated Linux test host. Keep a separate, verified backup before letting a prerelease write to an existing installation. Use an isolated copy for rehearsals. Restrict management and metrics to trusted networks before starting Docker. Read the [anonymized security audit](docs/security-audit-v0.1.0.md). An independent human audit is still outstanding.

[Install](#installation) · [Reuse existing data](#reuse-an-existing-data-directory) · [First administrator](#first-administrator) · [Updates](#backups-and-updates) · [Operator commands](#operator-commands) · [Architecture](#architecture) · [NPM import](#migrate-from-npm) · [Guides](#operator-guides) · [License and use restrictions](#license)

## Installation

**Use [Docker Hub](https://hub.docker.com/r/chackl/you-shall-not-pass) for most installations.** Choose a [self-build](#2-self-build-from-source) if you need local changes or a specific commit.

Both methods require a Linux AMD64 or ARM64 host with Docker Engine and Compose v2.24.4 or newer. The kernel must support Landlock ABI 3 or later and seccomp user notification. Linux 6.2 or newer with Landlock enabled is a useful starting point.

Restrict [ports 81 and 82](#ports) to trusted networks before starting. If you already have data, read [Reuse an existing data directory](#reuse-an-existing-data-directory) first.

### 1. Docker Hub (recommended)

The [Docker Hub Compose file](compose.dockerhub.yaml) uses **`chackl/you-shall-not-pass:prerelease`** by default. Docker selects the AMD64 or ARM64 image with Angie and all five Rust executables.

**New installation.** Download the file into an empty private directory, then [start the service](#pull-and-start-the-image).

```sh
curl -fsSL https://raw.githubusercontent.com/chackl1990/you-shall-not-pass/main/compose.dockerhub.yaml -o compose.yaml
```

**Existing Docker Hub installation.** Check the [release notes](https://github.com/chackl1990/you-shall-not-pass/releases) and [back up your data](#backups-and-updates). Edit just `image` and `pull_policy` under the existing `ysnp` service in `compose.yaml`. Keep your ports, volumes and other settings.

```yaml
services:
  ysnp:
    image: ${YSNP_IMAGE:-chackl/you-shall-not-pass:prerelease}
    pull_policy: always
```

If your shell or `.env` already sets `YSNP_IMAGE`, it overrides the default. Use `YSNP_IMAGE=chackl/you-shall-not-pass:prerelease` there to follow the latest prerelease, or [pin a verified digest](docs/dockerhub.md#verify-a-signed-build) to stay on one build.

#### Pull and start the image

With `pull_policy: always`, each `docker compose up` checks Docker Hub even when the image is already present locally. Run these commands in the Compose project directory.

```sh
docker compose config --quiet
docker compose up -d --no-build ysnp
```

To download the image without changing the running container, use `docker compose pull ysnp`. Run the `up` command above when you are ready to apply it.

The default data directory is `./data`. On a new installation, continue with [First administrator](#first-administrator). For other versions or offline installation from a GitHub release archive, see the [image installation guide](docs/dockerhub.md).

### 2. Self-build from source

For a local build, you also need Git, Buildx with the `docker-container` driver and enforceable cgroup CPU quotas. The installer refuses a build without a verified CPU limit. Some rootless daemons cannot enforce that limit.

The build contacts Docker Hub, the Alpine package mirrors, the Rust package registry, `docker.angie.software` and `download.angie.software`. Use a trusted checkout. The image is built locally from `main`.

```sh
git clone --branch main --single-branch https://github.com/chackl1990/you-shall-not-pass.git
cd you-shall-not-pass
```

Choose the installer options for your local build.

- For an empty installation run `./install.sh`. The default bind is `./data`.
- For an existing directory read [Reuse an existing data directory](#reuse-an-existing-data-directory) before starting.
- For a fresh Docker-managed data volume run `./install.sh --volume`.
- For a Linux host network add `--host`. Protect all listener ports with the host firewall first. Docker port mappings do not apply in host mode.
- For a separate, limited preview on the Docker host's loopback interface use [the preview commands](docs/rust-migration.md#loopback-preview). The full gateway uses `./install.sh` without `--preview`.

The temporary compiler and BuildKit take turns under a **50% Docker CPU limit** at minimum CPU weight. Cargo runs up to two jobs with Linux idle CPU and I/O scheduling and nice level 19. The [local build cache](docs/rust-migration.md#build-cpu-limit) lives in `./rust/build/compile`. The five finished programs are in `./rust/build`. Both paths are ignored by Git. The running gateway has a separate default memory limit of 512 MiB. Installation and upgrade do not run the test suite.

### Ports

Both the [Docker Hub](compose.dockerhub.yaml) and [self-build](compose.yaml) Compose files publish these ports on **all host interfaces** by default. Restrict access to ports 81 and 82 before starting. Keep the console on a dedicated management hostname or IP.

| Host port | Protocol | Purpose |
| --- | --- | --- |
| 80/TCP | HTTP | Proxied sites, redirects and ACME HTTP-01 challenges |
| 443/TCP | HTTPS | TLS sites and stream sign-in pages |
| 443/UDP | HTTPS over QUIC (HTTP/3) | The same TLS sites and stream sign-in pages |
| **81/TCP** | **HTTPS only** | **Public sign-in for the management console** at `https://SERVER-IP:81` |
| 82/TCP | HTTP only | Prometheus at `http://SERVER-IP:82/metrics` on a trusted network |

**Client HTTP/2 and HTTP/3 are on by default for HTTPS hosts.** In **Hosts → SSL/TLS**, enabling HTTP/3 also enables HTTP/2. Turning off HTTP/2 turns off HTTP/3. HTTP/1.1 stays available. Both work with plain HTTP backends. Both switches are off and unavailable on a host without HTTPS. Stream sign-in pages also support HTTP/3. Stream forwarding uses separate ports.

Allow both TCP and UDP on port 443 through the firewall and any port forwarding. Keep the external port the same for both protocols. Browsers can still use HTTPS over TCP when UDP is unavailable.

[Publish each stream port](docs/rust-migration.md#change-stream-ports) for TCP, UDP or both. Keep internal proxy ports on trusted networks. For alternative HTTP, HTTPS and metrics ports, see [Compose settings](docs/rust-migration.md#manual-compose-commands).

### Reuse an existing data directory

For an existing **YouShallNotPass** installation, keep the complete directory, including hidden files, `gate.sqlite`, the matching `master.key`, certificate material, account data, provider files and backups. Never print or commit these files. Stop the old gateway before taking an offline copy. Copy with ownership, permissions and relative links intact. A live copy of the SQLite file alone can miss WAL changes.

The host controls its mount ownership, mode and ACLs. The gateway does not require a fixed UID or mode at `/data` and does not change it. Keep the directory on trusted storage with a working write path and SQLite locking. Host-side access to the master key and backups gives access to the installation. Keep those files private. Keep `/data` outside the source tree when possible.

**For Docker Hub installations**, set `YSNP_DATA_DIR` to the absolute path of the copied directory in the project's `.env` before starting the service. Check that the directory exists and contains the expected files. Docker can create an empty directory if you mistype the path. For an existing Compose project, preserve its name, volumes and overrides as described in [Storage and upgrades](docs/dockerhub.md#storage-and-upgrades).

**For a self-build on a separate test host**, mount the copied host directory. For example, when the host directory is `/data`, use

```sh
./install.sh --manage-data /data
```

The argument is the absolute directory on the Docker host. It must already exist. For subsequent manual Compose invocations set `YSNP_DATA_DIR=/data` in the project's private `.env` or export it in the shell. Keep the same Compose project name. The `--data` option belongs to the read-only preview.

**For a self-build within an existing Compose project**, keep the original project name and the existing container. Stop it, take the offline backup, and switch the trusted checkout to `main`. Preserve any custom Compose files and review their mounts. Remove any obsolete `/app` bind from private overrides. Then run

```sh
./upgrade.sh
```

The script discovers the previous writable bind or named volume, host network, read-only NPM source, mounted tokens and published ports. It builds first and asks before starting `ysnp`. The first upgrade from `gate` prepares the new container, stops the old one and removes it after Docker starts `ysnp`. Rename the service key in any private Compose override from `gate` to `ysnp` before upgrading. A stopped container is sufficient. Removing it with `docker compose down` loses the mount information used for discovery. See [manual Compose examples](docs/rust-migration.md#manual-compose-commands).

The supervisor locks the installation, checks the key, updates the schema in place and clears temporary browser grants. **Sign in with the existing administrator.** No setup token or NPM import is required. The service loads [JSON provider definitions](docs/dns-providers.md) and never executes imported scripts. Keep a test copy isolated from production upstreams, DNS APIs and certificate issuance.

If a saved route fails on startup, the supervisor retries the affected host without custom directives and disables any host or stream that still fails validation. Check **Hosts**, **Streams** and **Settings** for [startup recovery warnings](docs/recovery.md#automatic-recovery-at-startup). Administrators can review the previous configuration before re-enabling a service.

### First administrator

Check startup in a private terminal.

```sh
docker compose ps ysnp
docker compose logs --tail 30 ysnp
```

Wait for the local TLS certificate fingerprint. Open `https://SERVER-IP:81` and compare the SHA-256 fingerprint before trusting the certificate. For a fresh installation only, generate a one-time token.

```sh
docker compose exec ysnp /usr/local/bin/ysnp-management setup-token
```

Enter it on the setup screen and create the administrator. The token expires after ten minutes. A new token or restart invalidates the previous one. Store any recovery codes privately.

## Operator commands

For the running service, use the absolute binary path.

```sh
docker compose exec ysnp /usr/local/bin/ysnp-management --help
docker compose exec ysnp /usr/local/bin/ysnp-management healthcheck
docker compose exec ysnp /usr/local/bin/ysnp-management isolation
```

For offline work, stop `ysnp` and use the same project, data mount and overlays. The image entry point accepts a restricted set of management commands.

```sh
docker compose stop ysnp
docker compose run --rm --no-deps --pull never ysnp ysnp-management status
docker compose start ysnp
```

Check the [offline recovery guide](docs/recovery.md) before changing an account, restoring data or removing a lock. A second writer is rejected while a running gateway owns the installation lock.

## Why this proxy exists

I wanted to grant access to an office whose IP changes with DynDNS, authorize a TCP or UDP stream from a browser, and require an authenticator code outside trusted networks while still checking the password inside them. For sites behind Cloudflare, I wanted the proxy to accept connections only from Cloudflare and keep its IP ranges up to date automatically.

I also kept pasting the same directives into the **Advanced** field. I turned those into switches and value fields for redirects, buffering, timeouts and request body buffers. Prometheus and the dashboard let me see what the proxy is doing.

Over the Christmas holidays, those small decisions became an AI-assisted project to build a new reverse proxy with its own web console. I bring nearly 20 years of experience in programming and IT, including 10 years developing IT concepts and supporting my own customers. AI helped me turn these requirements into working software. I wanted to bring my existing configuration along, so I developed an importer for NPM’s SQLite database. [Compatibility with NPM 2.17.1](docs/npm-feature-matrix.md) is still a work in progress.


**Host availability:** Per-proxy offline fallback and maintenance mode support a neutral page, custom HTML or an alternative destination, after access checks and required sign-in. [Configuration and limits](docs/proxy.md#availability-and-maintenance).

**Error pages and codes.** In **Settings → Error pages / codes**, [configure blocked IPs](docs/access.md#blocked-connections) and choose how to handle unknown hostnames. Select **444** to close the connection without an HTTP response. Existing explicit 404 settings persist until changed. Set global gateway-error HTML or inherit, disable or override it per HTTP host. Angie serves the static page directly. [Details](docs/proxy.md#custom-gateway-error-pages).

## Architecture

[![Angie OSS and five Rust executables in the ysnp Docker container](docs/architecture.svg)](docs/architecture.svg)

[Open the full-size SVG](docs/architecture.svg) · [Follow a request through the container](docs/architecture.md#request-path)

Angie accepts HTTPS on port 81 and on any [management console hostname](docs/proxy.md#local-management-console). Public serves the sign-in form. Sign in with your management account and complete any required second factor. For each protected request, Angie checks the session with Public and forwards the request directly to Management with a single-use key. The key stays inside the container. The [management API](docs/api.md) also requires this browser session and its own credentials. Port 82 keeps its separate monitoring policy. A second Public instance serves application logins in isolation when needed.

PID 1 installs a mandatory Landlock policy before starting services. Workers inherit it and apply additional role-specific Landlock and seccomp restrictions. Angie runs in a restricted filesystem. It sees generated routes and the live certificates for those routes. Management users never grant application access. Assign application user lists explicitly.

Read [the process and storage boundaries](docs/architecture.md) and [the Rust components](docs/rust-components.md).

**Angie OSS** accepts client connections and makes a separate request to each upstream. [Upstream HTTP version](docs/proxy.md#upstream-http-version) sets the upper limit. HTTP/3 also permits HTTP/2, HTTP/1.1 and HTTP/1.0, while HTTP/2 permits both older versions. Each HTTPS destination uses its own negotiated protocol, independently of the browser.

To reach this console on a dedicated HTTPS hostname, choose [**Management console**](docs/proxy.md#local-management-console) as the host type. If the login page loads but the form returns HTTP 403, check the host type. A regular proxy to port 81 removes the console’s CSRF cookie. [Convert the existing host](docs/proxy.md#local-management-console) and reopen the login page.

### Traffic to proxy hosts

[![Client traffic through Angie, mandatory checks, IP rules and login decisions for proxy hosts](docs/host-traffic.svg)](docs/host-traffic.svg)

In **Hosts → Access**, select Allow and Deny lists and set the rules for conflicting or missing matches. Choose the authentication method under **Login**. Individual paths can have their own rules.

Use **AND** when a local IP denial must stop the request. With **OR**, allowed addresses skip login and other addresses can still authenticate. For ordinary host traffic, global blocks, required Cloudflare checks and effective hard locks take precedence. [See the evaluation order and exceptions](docs/access.md#evaluation-order).

### Let's Encrypt on TCP port 80

[![HTTP-01 request through Angie to the certificate responder or a trusted device](docs/http01-traffic.svg)](docs/http01-traffic.svg)

**IP deny exception.** All source IPs, including blocked addresses, can fetch an active HTTP-01 proof for the matching domain and token. With **Hosts → SSL/TLS → Acme passthrough** enabled, this also applies to valid challenge paths for that host between tests. Only GET and HEAD without a query string qualify. Other paths keep their access rules.

Angie checks with the challenge handler first. A local test or validation takes priority over the device. Only an explicit miss can reach the [configured HTTP challenge port](docs/proxy.md). Enable passthrough only for a device you trust to obtain certificates for that hostname.

New certificates default to **Let’s Encrypt → HTTP-01**. Run either test directly from **Domain names**. If you enter several names, select one per test. The form displays each domain’s separate local and external test results. Failed, warning and untested domains trigger a warning before submission. You can still continue. Application, Angie and container restart controls are locked during active certificate work.

Under **Certificates → Test HTTP-01 routing**, administrators can use one shared domain field for a local check or an [external test with Let’s Debug](docs/certificates.md#test-http-01-routing). The external test requires explicit consent. **The hostname and results are public.** The summary appears in **Overview** and **Certificates** for five minutes. Click **×** on either page to dismiss it from both.

With **Persist access logs** enabled, open **Logs → Access → [HTTP-01 source](docs/monitoring.md#http-01-response-sources)**. Filter for `acme-local` (local proof), `acme-passthrough` (device response) or `acme-missing` (no proof and passthrough off). Challenge tokens stay hidden.

<details>
<summary><strong>HTTP-01 diagnostics</strong> · Local test, Let’s Debug and dashboard results</summary>

### Local test

**Run local test** checks whether Angie returns the temporary proof from the challenge handler. The example shows a successful loopback request. Check public DNS and firewall rules separately.

[![Certificates page with the sidebar and a successful local HTTP-01 test for photos.example.org](docs/screenshots/http01-local.png)](docs/screenshots/http01-local.png)

### External test

Read the privacy notice and confirm before selecting **Run external test**. The example shows the consent control before submission. No domain was submitted to an external service for these screenshots.

[![Let’s Debug privacy notice and consent before an external test](docs/screenshots/http01-external.png)](docs/screenshots/http01-external.png)

### Dashboard result

Administrators see the latest result at the top of **Overview** for up to five minutes. A completed external test links to the public report. The example shows the successful local proof and its dismiss button.

[![Overview dashboard with the sidebar, dismissible local HTTP-01 result](docs/screenshots/http01-dashboard.png)](docs/screenshots/http01-dashboard.png)

</details>

<details>
<summary><strong>HTTP-01 screenshots</strong> · Validation and device passthrough</summary>

| Certificates → Let's Encrypt | Hosts → SSL/TLS |
| --- | --- |
| ![New certificate with staging selected, a successful local test and an untested domain](docs/screenshots/acme-validation.png) | ![Passthrough to HTTP port 8080 with the application on HTTPS port 5001](docs/screenshots/acme-passthrough.png) |

</details>

### Traffic to TCP and UDP streams

[![TCP and UDP stream access through Relay, IP Allow and Deny lists, browser authorization and optional TCP TLS termination](docs/stream-traffic.svg)](docs/stream-traffic.svg)

With **No authentication**, the network rules decide whether Relay forwards traffic. With **AND**, a denied IP cannot sign in. With **OR**, a denied IP can still qualify by signing in. Global blocks and effective hard locks take precedence.

**Every authenticated stream requires a live browser grant**, even when a network rule skips credentials. Open the linked stream name in **Streams** from the same source IP as the stream client. Keep the tab connected. Clients sharing that IP can use the stream within the configured admission window.

[Stream routing and revocation](docs/proxy.md#tcp-and-udp) · [IP rules and login exceptions](docs/access.md#evaluation-order)

## Screenshots

These screenshots show the Rust console with fictional records and sample traffic from an isolated Linux test system. The resource readings come from an emulator and do not predict production performance.

![Overview with HTTP traffic, process resources, relay traffic and Angie latency and TLS metrics](docs/screenshots/angie-overview.png)

[View the per-host charts with sample traffic](docs/screenshots/angie-http-history.png) · [How to read the charts](docs/monitoring.md#http-history-by-host)

<details>
<summary><strong>Hosts</strong> · Compare domains, status, routing and authentication</summary>

![Hosts table with six proxy hosts and their authentication settings](docs/screenshots/angie-hosts.png)

Click a name to open the site in another tab. Click the rest of the row to edit it.

</details>

<details>
<summary><strong>Access and Login</strong> · Restrict a host and exempt the office network from TOTP</summary>

Under **Settings → Network → Country source**, [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite) is the default. You can also select IPdeny. The gateway checks the selected provider every 24 hours and retains the last valid database if an update fails. See [country data and access rules](docs/access.md). [IP Geolocation by DB-IP](https://db-ip.com/) is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

Under **Access lists**, add validated addresses in batches or search for countries by name or two-letter code. Select all, remove all or invert the country selection. An active search limits these actions to matching countries. [Access list guide](docs/access.md#lists)

Angie checks simple IPv4 and IPv6 lists directly on eligible proxy hosts and locations. This includes CIDRs, address ranges and confirmed DynDNS matches. Each host's generated configuration combines duplicates and resolves overlaps using its conflict rule. Shared lists stay unchanged. A DynDNS address change takes effect without reloading Angie. Sign-in, locks, trusted proxies and more complex rules keep the full gateway check. See [how IP checks work](docs/access.md#native-ip-checks) for the Compose requirement and DNS expiry behavior.

| Addresses and networks | Country selection |
| --- | --- |
| ![Add and remove addresses](docs/screenshots/access-addresses.png) | ![Search by country name or code](docs/screenshots/access-countries.png) |

| Network access | Application sign-in |
| --- | --- |
| ![Host deny list with the HTTP-01 exception](docs/screenshots/angie-access.png) | ![Login editor with TOTP for two user lists and a code exemption for the office network](docs/screenshots/angie-login.png) |
| The Access tab shows when HTTP-01 requests are exempt from IP denials. | Only members of Engineering or Operations may sign in. The office network skips the code and still requires a password. |

</details>

<details>
<summary><strong>TCP and UDP streams</strong> · Configure the port, IP rules and authentication</summary>

This loopback example uses one incoming port for both protocols. For a deployment, [publish both protocols](docs/rust-migration.md#change-stream-ports). The sign-in page can automatically select a matching certificate for the authorization hostname. To terminate TCP TLS, explicitly select a certificate for the TCP listener.

![Stream General tab with TCP and UDP enabled, the destination, authorization hostname, restricted connection mode and browser timeout](docs/screenshots/stream-general.png)

**Access** uses Default Deny and AND. The Home network is allowed. Blocked devices are denied even if they also match Home.

![Stream Access tab with Home allowed, Blocked devices denied and Deny wins selected](docs/screenshots/stream-access.png)

**Login** requires membership in the Operations application list. Home skips the TOTP code only. The password and live browser grant are still required.

![Stream Login tab with GUI login and TOTP, the Operations user list and Home OTP exemption](docs/screenshots/stream-login.png)

</details>

<details>
<summary><strong>Browser authorization</strong> · Sign in, keep the stream active and revoke access</summary>

Select the linked name in **Streams**. The public sign-in page opens in a separate tab. The earlier layout shown below used a separate authorization link.

![Streams table with the Authorize stream link under the TCP and UDP forwarding rule](docs/screenshots/stream-list.png)

| Sign in from the stream client's source IP | Keep the authorization tab open |
| --- | --- |
| ![Public stream sign-in with empty username and password fields](docs/screenshots/stream-signin.png) | ![Restricted browser grant with live TCP and UDP associations, admission windows, source ports and durations](docs/screenshots/stream-active.png) |

The browser panel refreshes every three seconds. In either mode, **Block new connections** immediately stops new TCP connections and UDP associations. Active connections continue while the grant and access rules allow them. In unrestricted mode, anyone sharing the IP can open new connections until you block them or revoke access.

![Unrestricted browser grant showing the insecure warning and an active TCP connection](docs/screenshots/stream-insecure.png)

**Other devices sharing this IP can use the stream.** Select **Revoke access and sign out** to end this grant. [How stream permissions are rechecked](docs/proxy.md#tcp-and-udp)

</details>

<details>
<summary><strong>Security hardening</strong> · Sensitive-action confirmation, upstream trust and session settings</summary>

![Password confirmation for a single host change](docs/screenshots/security-confirmation.png)

**[Filters](docs/request-filters.md)** let you apply ordered path rules directly in Angie. Open **Filters** and paste one pattern per line in **Text list** or choose **Example filters**. Use `*.php` at any depth or `/*.php` at the root. Switch to **Individual rules** to change the order, action or case sensitivity of a single path. Assign the set and choose a deny response under **Hosts → Edit → Filters**. Custom locations inherit the host order until you assign their own sets. Use **Test path** before saving and check the set and rule hit counts afterwards.

**Hosts → General → Connection and TLS diagnostics → Test upstream connection** checks the unsaved primary destination. [Troubleshoot TLS failures and empty HTTP 200 responses](docs/proxy.md#test-the-primary-destination). The test shows HTTP/1.1, HTTP/2, HTTP/3 and WebSockets separately. Enter a WebSocket path if the application uses a dedicated endpoint. A new host selects the highest confirmed eligible version unless you choose one manually. Existing hosts get a recommendation. WebSocket upgrade defaults to on.

![Enter the host and destination before testing the backend](docs/screenshots/upstream-general.png)

![Four protocol results on a disposable HTTPS listener with a trusted private certificate chain](docs/screenshots/upstream-protocols.png)

The first entry is selectable. Verify the SHA-256 fingerprints independently before choosing **Add selected certificates**. A self-signed device certificate can be trusted directly. An issued server certificate needs its trusted CA chain. Test again before saving.

![Selectable server certificate, intermediate and root CA](docs/screenshots/upstream-chain.png)

![Untrusted server certificate and name mismatch](docs/screenshots/upstream-certificate.png)

![Explicit exception and a virtual host returning an empty HTTP 200](docs/screenshots/upstream-empty.png)

![Successful connection using a private CA, matching TLS name and Host override](docs/screenshots/upstream-verified.png)

![TCP and UDP stream connection limits](docs/screenshots/security-stream-limits.png)

![Management security settings with absolute session and API token limits](docs/screenshots/security-session-settings.png)

</details>

See the [SQLite import preview](#preview-and-review) for the migration screen.

## Security settings

Open **Settings → Security** as an administrator. The [login delay](docs/auth.md) defaults to five seconds and accepts 2–60 seconds. After a failed sign-in, Angie delays the entire response for at least five seconds. The button stays disabled during the wait and the form displays no countdown. Five consecutive failures from one IP on the same service trigger a permanent soft lock until explicitly lifted. Clients sharing a source IP can share the waiting period on the same host. Review the enforced Landlock status here.

New access events use **Domain and sanitized path** by default. Choose **Domain only** for applications with sensitive URL formats. Add literal URL redaction terms under Security. [Previously written logs and backups](SECURITY.md) still need review after upgrading.

## Protect a host

Proxy hosts stream uploads and responses by default, including existing and imported hosts without an explicit buffering preference. Change the two [buffering switches](docs/proxy.md#uploads-and-request-buffering) independently under **Hosts → Edit → Advanced**. The maximum request size still applies when streaming.

**Hosts → General → Upstream HTTP version** selects HTTP/1.1, HTTP/2 or HTTP/3 for the connection from Angie to the backend. HTTP/1.1 is the default. HTTP/2 and HTTP/3 require HTTPS on the host and every destination. [Check backend requirements](docs/proxy.md#upstream-http-version) before switching.

**WebSocket upgrade** works with any upstream HTTP version. Angie sends classic WebSocket upgrades over HTTP/1.1 on the same TCP port, including when ordinary requests use HTTP/3 over UDP. The public listener supports HTTP/1.1 alongside HTTP/2 and HTTP/3. [Protocol selection and Extended CONNECT limits](docs/proxy.md#classic-websockets).

<details>
<summary><strong>WebSocket routing and client protocols</strong></summary>

![HTTP/3 upstream with WebSocket upgrade enabled in General](docs/screenshots/websocket-upstream.png)

![HTTP/3 and HTTP/2 enabled together on the client TLS listener](docs/screenshots/websocket-client.png)

</details>

**Logs → Access** combines requests for visible services. Administrators can select **Management** under **Scope** for console requests. **Logs → Management** shows only internal Rust service events. Filter by **Decision** to see only **Blocked** or **Allowed** requests. The log shows the incoming protocol as `http`, `https`, `http1.1`, `https1.1`, `http2` or `http3`. When a proxy upstream returns headers, Angie appends the outgoing HTTP version. For example, `http3-http1.1` means HTTP/3 in and HTTP/1.1 out. [Filter by client protocol or exact pair](docs/monitoring.md#searching-access-logs).


This example publishes a Git service and requires an approved network and a user login.

1. In **User lists**, create a local list and choose **Add member**. Management accounts have no automatic access to applications.
2. In **Certificates**, import or issue a certificate covering the hostname. New installations pause Let’s Encrypt requests. Review the queue before enabling requests. Test with staging first.
3. In **Hosts → Add host**, set **Domains / Sources** to `git.example.org`, **Destination** to `git` and **Forward port** to `3000` for a backend named `git` on a shared Docker network. Replace these examples with your own values. Inside the proxy container, `127.0.0.1` points to the proxy itself.
4. Under **SSL/TLS**, verify the selected certificate and **Force HTTPS**. Under **Login**, select **GUI login + TOTP** and assign the permitted application user lists.
5. Under **Access**, choose **Default Deny** and **Deny wins**. Assign your allowed networks or DynDNS entries from **Access lists**. Choose **AND** to require both network approval and login. **Default Allow** with **OR** can admit visitors without a login.
6. To skip only the code on a trusted network, assign a static IP or network list under **Login → Skip OTP only**. In TOTP-only mode this removes the sole credential. Test both allowed and denied clients and check the logs.

For a Cloudflare-only host, enable **Require Cloudflare connection**. An allow list cannot bypass that check. Shared Cloudflare IPs alone do not identify your zone. See [network policies](docs/access.md).

**Streams** can forward TCP and UDP independently or together. An authenticated stream needs a distinct authorization hostname and matching TLS certificate. Open its linked name in **Streams** and keep the tab connected. **Restricted mode** opens a separate 60-second window for each protocol on the first admitted flow. Idle UDP associations expire after 60 seconds. **Block new connections** closes both windows early. **Allow new connections for 60 seconds** reopens them. Automatic refreshes never reopen a closed window. In **Unrestricted (Insecure)** mode you can also block and resume new connections. The controls affect everyone sharing the source IP. Closing the tab requests revocation. Lost heartbeats expire after 30 seconds by default. See [routing and streams](docs/proxy.md#tcp-and-udp).

## Migrate from NPM

The importer reads snapshots from NGINX Proxy Manager (NPM).

> [!CAUTION]
> **One-way import from SQLite only. There is no automatic fallback or export back to NPM.** The projects store accounts, access policies and certificates differently. Keep your original NPM installation and a tested backup. Changes made in YouShallNotPass will not appear in NPM.

The importer targets NPM **v2.17.1**. MySQL, MariaDB and PostgreSQL are unsupported. Rehearse on isolated ports or a separate host. Never point `./data` at NPM’s data or let both proxies write to the same storage.

### 1. Back up both installations

- **NPM** — Record its exact image version and mounts. Stop it in its own Compose directory for a consistent copy of the database and certificates. Back up the entire `/data` and `/etc/letsencrypt` mounts, Compose files, environment, keys and any external secrets. Keep a verified encrypted copy off the machine.
- **YouShallNotPass** — [Install](#installation) it separately and create the first administrator. Go to **Operations → Backups → Create backup**, choose **Verify** on the new row and copy the ZIP off the machine. Keep the pre-import backup even after a successful test.

The example below assumes a dedicated [NPM Compose directory](https://nginxproxymanager.com/setup/) with `./data` and `./letsencrypt` bind mounts. Run it in that directory with access to all its files. Install the [SQLite CLI](https://sqlite.org/cli.html) before stopping NPM. Plan for downtime while you make both copies. If you use named volumes or different paths, back up those actual mounts instead. The archive is private but unencrypted. Store it securely before proceeding.

```sh
(
  set -eu
  umask 077
  command -v sqlite3 >/dev/null
  test -f ./data/database.sqlite
  test -d ./letsencrypt
  docker compose stop
  backup_dir=$(mktemp -d ../npm-backup.XXXXXXXX)
  tar -czf "$backup_dir/npm.tar.gz" .
  tar -tzf "$backup_dir/npm.tar.gz" >/dev/null
  printf 'NPM backup saved in %s\n' "$backup_dir"
)
```

Keep NPM stopped for the next step. Listing the archive checks readability. Test a restore in isolation before changing traffic.

### 2. Prepare a separate import copy

From the same NPM directory, use the `sqlite3` command-line tool to create a consistent database. The example uses a fresh directory and stops if it exists. Never delete a live SQLite WAL file to force an import.

```sh
(
  set -eu
  umask 077
  mkdir ../npm-snapshot
  mkdir ../npm-snapshot/data
  sqlite3 -readonly ./data/database.sqlite ".backup '../npm-snapshot/data/database.sqlite'"
  sqlite3 -readonly ../npm-snapshot/data/database.sqlite 'PRAGMA integrity_check'
)
```

Continue only if the check prints `ok`. A database alone is enough for preview. To include certificates, copy the corresponding `data/custom_ssl/npm-<id>` and `letsencrypt/live/npm-<id>` directories into the same relative locations in `npm-snapshot`. Include the matching `letsencrypt/archive/npm-<id>` directories for relative symlinks. Keep `keys.json`, Certbot accounts and hooks out of the import directory.

You can now restart the original with `docker compose start` in the NPM directory if the test deployment is isolated. If testing on another machine, transfer the snapshot securely. Keep `npm-snapshot` outside the YouShallNotPass project directory.

### 3. Mount the snapshot read-only

**For Docker Hub installations**, save [compose.migration.yaml](compose.migration.yaml) from the matching release alongside `compose.yaml`. Set `YSNP_NPM_DIR` in `.env` to the absolute path of the snapshot and include the overlay when starting the gateway.

```sh
docker compose -f compose.yaml -f compose.migration.yaml up -d --no-build ysnp
```

**For self-builds**, use `./install.sh --migration /absolute/path/to/npm-snapshot` for a fresh gateway or `./upgrade.sh --migration /absolute/path/to/npm-snapshot` during a rebuild.

Both methods mount the snapshot read-only at `/migration`. Keep it separate from `/data`. Only a trusted, consistent offline snapshot belongs there. The container never needs the live NPM database.

### Preview and review

Sign in as an administrator and open **NPM import**. The link appears when the snapshot is mounted. Preview first. Review warnings, TLS coverage and every ambiguous identity. Import once, then review the disabled resources before enabling them individually. TLS plans can point to matching replacement certificates. A plan never enables services.

![Read-only preview before importing disabled services](docs/screenshots/angie-migration.png)

Remove the snapshot after review by recreating the service with the original project, installation and port mappings, omitting the migration overlay. A routine `./upgrade.sh` preserves an existing import mount. See [the full guide](docs/migration.md) for identity conflicts, access-list conversion, default sites, CLI import and review procedures.

## Backups and updates

**Backups** supports manual snapshots, interval and retention settings, verification and staged restoration. Keep a verified encrypted copy off the server. The ZIP itself contains secrets and key material. Configuration, credentials and certificates need the matching database and master key. Archive logs separately. See [backup and restore](docs/backup.md).

Save an offline backup and keep the same Compose project.

**For Docker Hub installations**, [update the service settings](#1-docker-hub-recommended) once if your Compose file still uses `pull_policy: missing`. Then repeat the [pull and start commands](#pull-and-start-the-image) to follow `:prerelease`. If you pinned a digest, update `YSNP_IMAGE` in `.env` to the new verified digest first. See [Storage and upgrades](docs/dockerhub.md#storage-and-upgrades).

**For self-builds**, [switch to `main`](docs/updates.md#switch-to-main) first if your checkout still tracks `rust-dev`. Then update the checkout and rebuild.

```sh
git pull --ff-only origin main
./upgrade.sh
```

Use `./upgrade.sh --restart` to restart the existing container without building. Use `--compose-ports` on a rebuild only when you intend to replace existing port bindings with the current Compose configuration. `update.sh` remains a compatibility entry point.

The **Updates** page controls signed application updates, signed Angie patches, restart operations and the update schedule. The release workflow signs the update files for both Linux architectures on published releases and prereleases. The supervisor checks the manifest signature, tag, commit, channel and program hashes. [Verify images and archives](docs/dockerhub.md#verify-a-signed-build) before installation.

Keep the `updates` volume when replacing the container. At startup the supervisor removes emergency packages once the image includes the same or a newer version. It checks the application and Angie separately and preserves newer patches, preferences and the downgrade protection marker. See [update recovery](docs/updates.md#persistence-and-recovery) for version checks and older images.

**Already running the original unsigned `v0.1.0`?** [Replace the old image once](docs/updates.md#pull-a-published-image) to install the new supervisor. For subsequent application patches, choose **Latest pre-release** on the [Updates page](docs/updates.md#prepare-and-restart).

## Recover console access

Keep the service private while recovering access. Stop it and use `ysnp-management status` with the original mount to identify the relevant administrator, list or lock. Follow [the recovery guide](docs/recovery.md) for a scoped unlock, global list removal, hostname reset or password reset. Enter passwords only at the terminal prompts. Restart the original container and verify the intended restrictions before restoring traffic.

## Monitor Angie

Open **Overview** for HTTP traffic, per-host responses, process CPU and memory, and TCP/UDP throughput. The visible page refreshes every three seconds. Under **Operations → Monitoring**, choose the collection settings, allowed source IP lists and API key requirement. Select **Save** and confirm once to apply all three sections together.

[![Traffic collection, source IP lists and API key access with one Save button](docs/screenshots/monitoring-settings.png)](docs/monitoring.md)

Under **Angie · HTTP history without Management Console**, choose **24 hours** or **7 days**. The three [per-host charts](docs/monitoring.md#http-history-by-host) show requests, bytes sent and bytes received separately. Each host keeps the same color. Select a bar segment for details or focus the bar to read the interval breakdown.

Prometheus uses `http://SERVER-IP:82/metrics`. If an earlier deployment still publishes only on loopback, follow the [port mapping checks](docs/monitoring.md#configure-the-scraper). A bearer key is required by default. Copy it under **Monitoring** and select an IP allow list for the scraper. An empty selection adds no IP restriction. HTTP carries the key and metrics in clear text, including host and certificate names. Keep port 82 on a trusted network. See [Prometheus configuration and metrics](docs/monitoring.md).

The administrator dashboard shows **Host 2xx** by country alongside host errors, unassigned requests and TLS rejections. Under **Settings → VictoriaLogs**, [connect a single node or cluster](docs/victorialogs.md). Sending, reading and local detail storage are separate choices. Remote reads never fall back to local logs. Counters, hourly totals and locks stay local.

Monitoring is on by default. Angie writes temporary access data in RAM. **Turning off monitoring stops all access logs** and removes the temporary access files. Existing archives and per-service preferences are retained. **Persist access logs** defaults to on for hosts and streams. **Monitoring** also enables persistent logs for unassigned HTTP requests and rejected TLS handshakes by default. Existing explicit choices are preserved. [Review log storage](docs/monitoring.md#saving-access-events) before upgrading. These files contain IP addresses and can include URL paths. Busy services can generate heavy disk writes.

## Uninstall

**To stop temporarily**, use `docker compose stop ysnp`. Resume with `docker compose start ysnp`. To uninstall, follow the steps below.

1. Move traffic away and remove DNS records, port forwards and monitoring jobs that point to this instance. Removing the container does not switch traffic back to NPM.
2. Create and verify a last backup. Copy it somewhere outside the checkout. Save any logs, Compose overrides, secrets and local code changes you need separately.
3. In the YouShallNotPass project directory, use the same project name and Compose files you used for installation. For a default install, run the commands below.

```sh
docker compose down
docker compose ps -a
```

[Compose down](https://docs.docker.com/reference/cli/docker/compose/down/) removes the project's containers and default network.

Compose retains bind mounts and named volumes by default. Keep the data, installation key, recovery copies and private configuration together until you have verified the backup. Securely dispose of confidential copies only after you no longer need them.

## Operator guides

Browse the [handbook](docs/README.md) or open the `docs` folder as an Obsidian vault and start with `README.md`.

| Task | Guide |
| --- | --- |
| Use the console, search assignments and confirm changes | [Management console](docs/console.md) |
| Understand process boundaries and stored data | [Architecture](docs/architecture.md) |
| Sign in, enroll TOTP or change passwords | [Authentication](docs/auth.md) |
| Reuse the browser login and challenge flow | [Login forms](docs/login-forms.md) |
| Trace Allow, Deny, whitelist and lock decisions | [IP filtering](docs/ip-filtering.md) |
| Understand throttling and recent successful logins | [Login limits](docs/login-throttling.md) |
| Remove a management lock or global blocklist assignment | [Shell recovery](docs/recovery.md#unblock-from-the-shell) |
| Filter paths, choose responses and inspect hits | [Filters](docs/request-filters.md) |
| Configure access rules, GeoIP, IP feeds and locks | [Network policies](docs/access.md) |
| Issue and replace TLS certificates | [Certificate services](docs/certificates.md) |
| Configure DNS-01 for all 90 catalog entries (built-in adapters and custom JSON) | [DNS providers](docs/dns-providers.md) |
| Understand the Angie runtime | [Angie upgrade guide](docs/angie.md) |
| Select HTTP/1.1, HTTP/2 or HTTP/3 for the backend | [Upstream HTTP version](docs/proxy.md#upstream-http-version) |
| Route subpaths to other upstreams | [Custom locations](docs/locations.md) |
| Preview a SQLite migration | [Import procedure](docs/migration.md) |
| Scrape metrics and interpret the dashboard | [Monitoring](docs/monitoring.md) |
| Check resource usage and build time | [Performance measurements](docs/performance.md) |
| Automate changes | [Native and NPM-style APIs](docs/api.md) |
| Back up or restore an installation | [Scheduled snapshots, console restore and offline recovery](docs/backup.md) |
| Resolve lockout from the Docker host | [Local recovery](docs/recovery.md) |
| Review trust boundaries before exposure | [Security](SECURITY.md) |

## Development and deployment options

See [local development](docs/development.md) for isolated Compose ports and the optional loopback preview. Build a local image with `YSNP_RUST_IMAGE=ysnp:local sh dockerbuild/rust/build.sh`. Keep the same CPU ceiling on local Cargo builds. On a host with a two-CPU allowance, bind Cargo and its children to one allowed CPU.

## Verification

The [Rust workflow](.github/workflows/rusttest.yml) builds all service binaries and tests all targets with the locked dependencies on pull requests and pushes to `rust-dev` and `main`.

Run the checks separately from installation. Use a disposable environment. These commands do not publish anything. The example uses one of two available CPUs. Adapt the affinity to the [local CPU budget](docs/development.md#local-checks).

```sh
taskset -c 0 nice -n 19 ionice -c 3 chrt --idle 0 cargo test --jobs 1 --locked --release --all-targets --manifest-path rust/Cargo.toml
sh dockerbuild/test/compose_scripts.sh
bash dockerbuild/test/release.sh
bash dockerbuild/test/publish-hub.sh
```

The optional [browser smoke check](dockerbuild/test/managed.py) uses a locally built image, Docker Compose, Python 3, Playwright and Chromium. Run `python3 dockerbuild/test/managed.py --run` on a compatible Linux test machine. It uses a separate project, temporary storage and loopback ports. See [validation limits](docs/rust-migration.md#validation) for the distinction between local fixtures and external services.

## License

YouShallNotPass is source available under the [MIT License with Additional Use Restrictions](LICENSE). All three sections form one license. The unmodified MIT License is unavailable as a separate option for this project.

**Commercial use, modification, resale, redistribution and paid hosting are permitted** subject to the full license. Preserve its terms in forks, sublicenses, binaries and container images. Providers of hosted or managed proxy services must pass the restrictions on to customers. You may keep your changes private.

**Prohibited uses** include illegal activities, terrorism, human trafficking, dark web services, deployments that put human or animal safety at risk, and the operation or protection of critical infrastructure. The license also prohibits use by or for healthcare facilities, medical and veterinary practices, pharmacies, medicine manufacturers, governments and state institutions, including outsourced operations.

Read [Sections 2 and 3](LICENSE) for the full scope and conditions. The container includes `/LICENSE`. Angie, [Tabler](app/Tabler-LICENSE) and other third-party components retain their own licenses.

## Security hardening

- Temporary account throttling is scoped to each host, stream or the console. Up to five networks with successful sign-ins in the last 24 hours remain subject to credential checks and IP locks but are exempt from the temporary account throttle.
- Manager edits cannot change domains, certificates, stream listener identities or upstream trust.
- [Per-action confirmation](docs/auth.md#sensitive-actions) in the console for sensitive changes. The API has a separate token-bound confirmation window.
- [DNS credential warnings](docs/dns-providers.md) for providers that may require full account passwords.
- Verified HTTPS upstreams by default for new hosts, including HTTP/1.1; expected certificate DNS name and private CA support.
- Per-client and per-stream TCP/UDP limits with shared capacity reserve.
- Verified Ed25519 application releases, signed Angie APKs and separate activation checks.

See [security policy](SECURITY.md), [authentication](docs/auth.md), [proxy](docs/proxy.md), [updates](docs/updates.md) and [security validation](docs/security-hardening.md).

### Security audit for [v0.1.0](https://github.com/chackl1990/you-shall-not-pass/releases/tag/v0.1.0)

The [anonymized report from December 31, 2026](docs/security-audit-v0.1.0.md) focuses on the public login forms and the Angie OSS reverse proxy. The review found no critical or high-severity issues. It highlights a risk for operators who rely on external IP lists or DNS to block traffic. If a source becomes unavailable, affected blocks may stop applying while sign-in requirements remain in effect.

### AI-assisted development and security

Security is especially important when AI helps write code. Multiple AI systems have reviewed the project, and I have also manually exercised a number of scenarios. Their findings inform the ongoing hardening and regression tests; they are not a substitute for an independent security audit.

The project also underwent three AI-assisted repository security scans with OpenAI Codex Security on December 23, 2026. A particular focus of the security review and subsequent hardening has been the login forms for both application access and the management console: preventing authentication bypasses, enforcing server-side access checks, protecting sessions and form submissions, and applying failed-login limits and IP-based blocking. These scans covered earlier development revisions; they do not certify the current release or guarantee the absence of vulnerabilities.

Cross-checking access and authentication through dedicated login screens is not a new idea. I asked for this approach to be implemented here, with particular attention to preventing authentication bypasses and keeping the public login flow isolated from management functionality. The login paths are also protected by IP-based blocking and failed-attempt limits. These controls are examined deliberately, and any findings are addressed and tested as development continues. See [the security model](SECURITY.md) for the controls and their limitations.
