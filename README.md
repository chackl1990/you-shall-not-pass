# <img src="app/public/mark.svg" width="48" height="48" align="center" alt=""> YouShallNotPass

> [!WARNING]
> **Keep your working gateway on the current version.** This Rust development branch can test selected services on Docker host or container loopback. It cannot replace a complete installation yet. Do not move your host, data, DNS or public traffic to this branch. The architecture, screenshots and operator guides under “Ruby gateway reference” describe the existing gateway.

## Rust preview

Use a separate checkout on a Linux test host with Docker Compose and Buildx. The installer and `./update.sh --rebuild-image` limit the build container to [50% of Docker CPU capacity](docs/rust-migration.md#build-cpu-limit). The running services keep their existing CPU allocation. Build and start with a consistent copy of the existing data, or omit `--data` for automatic detection of `./data`. The preview verifies the database and installation key read-only. It can start without data.

```sh
git clone --branch rust-dev --single-branch https://github.com/chackl1990/you-shall-not-pass.git ysnp-rust
cd ysnp-rust
./install.sh --data /absolute/path/to/data-copy
```

Open **https://127.0.0.1:8181** on the Docker host. Verify the certificate fingerprint in the logs first. Sign in with a saved, enabled administrator account and its enrolled authenticator when required. An empty user store uses the single-use CLI code. Each sensitive action needs its own fresh code, valid for ten minutes. After five consecutive failures, [unlock the exact console IP from the Docker host](docs/rust-migration.md#console-locks-and-recovery).

The [English console](docs/rust-gui.md) reuses the local Tabler assets, sidebar, color preference, filtering, sorting and browser time display. **Overview**, **Hosts**, **Streams** and **Inventory** show saved data. **Security** and **Logs** manage automatic console locks and display recent sign-ins. **Overview** shows live Angie measurements and **Certificates** shows saved validity and renewal information. Manager access, editors and automatic certificate renewal remain pending.

Open **Migration check** to review individual host and stream exclusions before [testing private routes](docs/rust-migration.md#private-route-tests). Routing defaults to off. Use [synthetic data](docs/rust-components.md#start-with-synthetic-data) on a dedicated test host. The Rust services support a subset of HTTP and TLS routes, classic WebSockets, IP controls, Basic, browser sign-in with existing TOTP factors, TOTP-only sign-in, local HTTP-01 checks and restricted TCP/UDP forwarding.

For a local rehearsal, [test mode](docs/rust-migration.md#docker-host-rehearsal) checks every active route before publishing HTTP on 127.0.0.1:19080 and HTTPS on 127.0.0.1:19443 over TCP and UDP. Optional [Prometheus access](docs/rust-migration.md#monitoring) requires a saved token and explicit IP rules. No default change to ports 80 or 443 is needed.

In **Updates**, choose **Release**, **Prerelease** or **Custom Release** with an exact published tag. Saving a channel, checking it, staging signed binaries and restarting are separate actions.

`./update.sh` stages signed release binaries from the saved channel. `./update.sh --restart` asks for confirmation before activation. With no compatible signed Rust assets, use a reviewed checkout and `./update.sh --rebuild-image` for a new local development image. Compilers run only in the Docker builder. The running image contains no Ruby, gems, shell or build tools.

Read [installation, migration and rollback](docs/rust-migration.md) and [component status and NPM import](docs/rust-components.md) before testing. Plain `docker compose up` at the repository root still targets the legacy gateway.

## Ruby gateway reference

> [!NOTE]
> **Pre-release — long-term testing in progress.** YouShallNotPass is already undergoing long-term testing in real-world test environments. Feedback and bug reports are welcome. Production use is not yet recommended, and the development branch may introduce breaking changes.

YouShallNotPass runs [Angie OSS](https://en.angie.software/angie/docs/) and a Ruby management console in one Docker container. Angie is compatible with much of the NGINX configuration syntax and adds features such as native monitoring and **HTTP/3 proxying to upstream servers**. Check third-party modules and custom directives before migrating.

**HTTP/3 works on both sides of the proxy.** For clients, publish and allow inbound **UDP 443** alongside **TCP 443** in Docker, the firewall and any port forwarding rules. For an HTTP/3 upstream, enable HTTPS on the host and all destinations, choose **HTTP/3 (QUIC)** and allow outbound UDP to the destination’s configured port (usually 443). The destination must support QUIC. Use a trusted certificate. Classic WebSockets also need TCP on that destination port. [Configure each side independently](docs/proxy.md#upstream-http-version).

> [!WARNING]
> This pre-release has not had an independent security audit. An incorrect access rule can expose private services or lock you out of the console.

[Installation](#installation) · [Operator commands](#operator-commands) · [Architecture](#architecture) · [Screenshots](#screenshots) · [Protect a host](#protect-a-host) · [Migrate from NPM](#migrate-from-npm) · [Recovery](#recover-console-access) · [Uninstall](#uninstall) · [Guides](#operator-guides) · [License](#license)

**License** · [MIT-based license with additional mandatory use restrictions](LICENSE). Read the [prohibited uses](#license) before installation or redistribution.

> [!IMPORTANT]
> **Port 81 requires HTTPS.** Open `https://SERVER-IP:81`. Plain HTTP on this port will fail.

## Why this proxy exists

I wanted to grant access to an office whose IP changes with DynDNS, authorize a TCP or UDP stream from a browser, and require an authenticator code outside trusted networks while still checking the password inside them. For sites behind Cloudflare, I wanted the proxy to accept connections only from Cloudflare and keep its IP ranges up to date automatically.

I also kept pasting the same directives into the **Advanced** field. I turned those into switches and value fields for redirects, buffering, timeouts and request body buffers. Prometheus and the dashboard let me see what the proxy is doing.

Over the Christmas holidays, those small decisions became an AI-assisted project to build a new reverse proxy with its own web console. I bring nearly 20 years of experience in programming and IT, including 10 years developing IT concepts and supporting my own customers. AI helped me turn these requirements into working software. I wanted to bring my existing configuration along, so I developed an importer for NPM’s SQLite database. [Compatibility with NPM 2.17.1](docs/npm-feature-matrix.md) is still a work in progress.


**Host availability:** Per-proxy offline fallback and maintenance mode support a neutral page, custom HTML or an alternative destination, after access checks and required sign-in. [Configuration and limits](docs/proxy.md#availability-and-maintenance).

**Custom error pages:** Set global gateway-error HTML in Settings or inherit, disable or override it per HTTP host. Angie serves the static page directly; no Ruby-Public request is needed. [Details](docs/proxy.md#custom-gateway-error-pages).

## Architecture

[![Angie OSS client and upstream protocols, supervision and Landlock inside the Docker container](docs/architecture.svg)](docs/architecture.svg)

[Open the full-size SVG](docs/architecture.svg) · [Follow a request through the container](docs/architecture.md#request-path)

**Angie OSS** accepts client connections and makes a separate request to the upstream. Each proxy host can use [HTTP/1.1, HTTP/2 or HTTP/3](docs/proxy.md#upstream-http-version). For example, a browser connecting over TCP can use a service that Angie reaches over QUIC.

Angie evaluates [static IP rules](docs/access.md#native-ip-checks) locally on eligible proxy routes. For dynamic rules, credentials and sessions it asks **Ruby-Management** through `checks.sock`. The check omits the application URL and request body. For host and stream sign-in pages, Angie connects to **Ruby-Public** through `public.sock`. Ruby-Public asks Ruby-Management to verify credentials over private channels. The browser connection stays at Angie. **Ruby-Relay** forwards permitted TCP and UDP traffic for enabled streams.

The lower diagram shows how the **supervisor** starts Angie, Ruby-Management and temporary update jobs. It accepts fixed commands over a private socket pair. Ruby-Management starts Ruby-Public and the optional relay.

Angie counts HTTP traffic by service and protocol and records request and upstream timings. Successful WebSocket upgrades and recognized standing HTTP connections are excluded from HTTP latency (including mean and percentiles) and have their own connection counts in the dashboard and Prometheus. Ruby-Management reads the private status socket every five seconds, adds operating system and policy data and serves the [dashboard and Prometheus metrics](docs/monitoring.md#native-angie-metrics). Only administrators see global Angie statistics in the console. When upgrading, update [Prometheus selectors](docs/monitoring.md#prometheus-migration). See [management tasks and polling intervals](docs/management-timers.md).

When **Linux Landlock** is enforced, Ruby-Management can read application files and write to `/data`. Angie can read the live TLS keys but cannot open the database or the installation key. The supervisor retains the rights needed to activate updates. See the [file permissions for each process](docs/architecture.md#filesystem-access) and check **Settings → Security** for the actual status.

In this example only Internet traffic crosses the edge firewall. Trusted LAN clients connect directly to Angie for the console and API (HTTPS on port 81) and Prometheus (HTTP on port 82). Angie forwards these requests to Ruby-Management. Keep both ports restricted to trusted networks. See [process communication and data boundaries](docs/architecture.md).

To reach this console on a dedicated HTTPS hostname, choose [**Management console**](docs/proxy.md#local-management-console) as the host type. If the login page loads but the form returns HTTP 403, check the host type. A regular proxy to port 81 removes the console’s CSRF cookie. [Convert the existing host](docs/proxy.md#local-management-console) and reopen the login page.

### Traffic to proxy hosts

[![Client traffic through Angie, mandatory checks, IP rules and login decisions for proxy hosts](docs/host-traffic.svg)](docs/host-traffic.svg)

In **Hosts → Access**, select Allow and Deny lists and set the rules for conflicting or missing matches. Choose the authentication method under **Login**. Individual paths can have their own rules.

Use **AND** when a local IP denial must stop the request. With **OR**, allowed addresses skip login and other addresses can still authenticate. For ordinary host traffic, global blocks, required Cloudflare checks and effective hard locks take precedence. [See the evaluation order and exceptions](docs/access.md#evaluation-order).

### Let's Encrypt on TCP port 80

[![HTTP-01 request through Angie to Ruby-Management or a trusted device](docs/http01-traffic.svg)](docs/http01-traffic.svg)

**IP deny exception.** All source IPs, including blocked addresses, can fetch an active HTTP-01 proof for the matching domain and token. With **Hosts → SSL/TLS → Let's Encrypt port 80 passthrough** enabled, this also applies to valid challenge paths for that host between tests. Only GET and HEAD without a query string qualify. Other paths keep their access rules.

Angie asks Ruby-Management first. A local test or validation takes priority over the device. Only an explicit miss can reach the [configured HTTP challenge port](docs/proxy.md). Enable passthrough only for a device you trust to obtain certificates for that hostname.

New certificates default to **Let’s Encrypt → HTTP-01**. Run either test directly from **Domain names**. If you enter several names, select one per test. The form displays each domain’s separate local and external test results. Failed, warning and untested domains trigger a warning before submission; you can still continue. Ruby, Angie and Docker restart controls are locked during active certificate work.

Under **Certificates → Test HTTP-01 routing**, administrators can use one shared domain field for a local check or an [external test with Let’s Debug](docs/certificates.md#test-http-01-routing). The external test requires explicit consent. **The hostname and results are public.** The latest summary appears on the admin dashboard and under Certificates for 15 minutes.

With **Persist access logs** enabled, open **Logs → Access → [HTTP-01 source](docs/monitoring.md#http-01-response-sources)**. Filter for `acme-ruby` (local proof), `acme-passthrough` (device response) or `acme-missing` (no proof and passthrough off). Challenge tokens stay hidden.

<details>
<summary><strong>HTTP-01 diagnostics</strong> · Local test, Let’s Debug and dashboard results</summary>

### Local test

**Run local test** checks whether Angie returns the temporary proof from Ruby-Management. The example shows a successful loopback request. Check public DNS and firewall rules separately.

[![Certificates page with the sidebar and a successful local HTTP-01 test for photos.example.org](docs/screenshots/http01-local.png)](docs/screenshots/http01-local.png)

### External test

Read the privacy notice and confirm before selecting **Run external test**. This example uses a simulated Let’s Debug response. The warning indicates that different IP addresses returned inconsistent responses. No domain was submitted for these screenshots.

[![Certificates page showing the Let’s Debug privacy notice, consent checkbox and simulated warning about multiple IP addresses](docs/screenshots/http01-external.png)](docs/screenshots/http01-external.png)

### Dashboard result

Administrators see the latest result at the top of **Overview** for 15 minutes. A completed external test links to the public report. The screenshot shows the same simulated warning and one minute of sample traffic.

[![Overview dashboard with the sidebar, latest HTTP-01 result and one minute of sample traffic](docs/screenshots/http01-dashboard.png)](docs/screenshots/http01-dashboard.png)

</details>

<details>
<summary><strong>HTTP-01 screenshots</strong> · Validation and device passthrough</summary>

| Certificates → Let's Encrypt | Hosts → SSL/TLS |
| --- | --- |
| ![New certificate with staging selected, both HTTP-01 tests and sample passed, failed (simulated external) and untested domains](docs/screenshots/acme-validation.png) | ![Passthrough to HTTP port 8080 with the application on HTTPS port 5001](docs/screenshots/acme-passthrough.png) |

</details>

### Traffic to TCP and UDP streams

[![TCP and UDP stream access through Ruby-Relay, IP Allow and Deny lists, browser authorization and optional TCP TLS termination](docs/stream-traffic.svg)](docs/stream-traffic.svg)

With **No authentication**, the network rules decide whether Ruby-Relay forwards traffic. With **AND**, a denied IP cannot sign in. With **OR**, a denied IP can still qualify by signing in. Global blocks and effective hard locks take precedence.

**Every authenticated stream requires a live browser grant**, even when a network rule skips credentials. Open **Authorize stream** from the same source IP as the stream client and keep the tab connected. Clients sharing that IP can use the stream within the configured admission window.

[Stream routing and revocation](docs/proxy.md#tcp-and-udp) · [IP rules and login exceptions](docs/access.md#evaluation-order)

## Screenshots

These screenshots show the development console with fictional services, simulated traffic and a sample SQLite database. The overview shows one minute of simulated activity sampled every ten seconds.

![Overview with HTTP traffic, process resources, relay traffic and Angie latency and TLS metrics](docs/screenshots/angie-overview.png)

[View the per-host charts with sample traffic](docs/screenshots/angie-http-history.png) · [How to read the charts](docs/monitoring.md#http-history-by-host)

<details>
<summary><strong>Hosts</strong> · Compare domains, status, routing and authentication</summary>

![Hosts table with six proxy hosts and their authentication settings](docs/screenshots/angie-hosts.png)

Click a name to open the site in another tab. Click the rest of the row to edit it.

</details>

<details>
<summary><strong>Access and Login</strong> · Restrict a host and exempt the office network from TOTP</summary>

Under **Access lists**, add validated addresses in batches or search for countries by name or two-letter code. Select all, remove all or invert the country selection. An active search limits these actions to matching countries. [Access list guide](docs/access.md#lists)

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

This loopback example uses one incoming port for both protocols. For a deployment, publish the port for both TCP and UDP and choose a trusted certificate for the authorization hostname.

![Stream General tab with TCP and UDP enabled, the destination, authorization hostname, restricted connection mode and browser timeout](docs/screenshots/stream-general.png)

**Access** uses Default Deny and AND. The Home network is allowed. Blocked devices are denied even if they also match Home.

![Stream Access tab with Home allowed, Blocked devices denied and Deny wins selected](docs/screenshots/stream-access.png)

**Login** requires membership in the Streaming application list. Home skips the TOTP code only. The password and live browser grant are still required.

![Stream Login tab with GUI login and TOTP, the Streaming user list and Home OTP exemption](docs/screenshots/stream-login.png)

</details>

<details>
<summary><strong>Browser authorization</strong> · Sign in, keep the stream active and revoke access</summary>

Choose **Authorize stream** in the Streams table. The public sign-in page opens in a separate tab without the management sidebar.

![Streams table with the Authorize stream link under the TCP and UDP forwarding rule](docs/screenshots/stream-list.png)

| Sign in from the stream client's source IP | Keep the authorization tab open |
| --- | --- |
| ![Public stream sign-in with empty username and password fields](docs/screenshots/stream-signin.png) | ![Restricted browser grant with live TCP and UDP associations, admission windows, source ports and durations](docs/screenshots/stream-active.png) |

Unrestricted mode explicitly warns that new flows can be opened by anyone sharing the IP throughout the grant:

![Unrestricted browser grant showing the insecure warning and an active TCP connection](docs/screenshots/stream-insecure.png)

**Other devices sharing this IP can use the stream.** Select **Revoke access and sign out** to end this grant. [How stream permissions are rechecked](docs/proxy.md#tcp-and-udp)

</details>

<details>
<summary><strong>Security hardening</strong> · Sensitive-action confirmation, upstream trust and session settings</summary>

![One-time confirmation while saving a host](docs/screenshots/security-confirmation.png)

**Hosts → General → Test upstream connection** checks the unsaved primary destination. [Troubleshoot TLS failures and empty HTTP 200 responses](docs/proxy.md#test-the-primary-destination). The test shows HTTP/1.1, HTTP/2, HTTP/3 and WebSockets separately. Enter a WebSocket path if the application uses a dedicated endpoint. A new host selects the highest confirmed eligible version unless you choose one manually. Existing hosts get a recommendation. WebSocket upgrade defaults to on.

![Enter the host and destination before testing the backend](docs/screenshots/upstream-general.png)

![Four protocol results on a disposable HTTPS listener with an explicitly accepted test certificate](docs/screenshots/upstream-protocols.png)

The test shows the available certificate chain, including local issuers when available. Verify the SHA-256 fingerprints with the operator before choosing **Add selected CAs**. Retest the draft and save only after verification succeeds.

![Select intermediate or root certificates from the upstream chain](docs/screenshots/upstream-chain.png)

![Untrusted server certificate and name mismatch](docs/screenshots/upstream-certificate.png)

![Explicit exception and a virtual host returning an empty HTTP 200](docs/screenshots/upstream-empty.png)

![Successful connection using a private CA, matching TLS name and Host override](docs/screenshots/upstream-verified.png)

![TCP and UDP stream connection limits](docs/screenshots/security-stream-limits.png)

![Management security settings with absolute session and API token limits](docs/screenshots/security-session-settings.png)

</details>

See the [SQLite import preview](#preview-and-review) for the migration screen.

## Installation

**Moving from a pre-Angie image?** Follow the [Angie migration and rollback procedure](docs/angie.md) first. Rebuild the image and deploy the matching app checkout together. Keep the existing data and installation key.

### 1. Prepare an isolated Docker host

Use Docker Engine and Docker Compose v2 on Linux. For local builds, also install Git and use a trusted checkout. The local build needs no private registry credentials. The build downloads the locked gems and prepares native extensions for the target CPU (AMD64 or ARM64). A matching image can populate an empty gem cache or restore missing packages in a partially populated cache without contacting RubyGems. Allow space for both the image and the writable copy in `./app/gems`.

The default [compose.yaml](compose.yaml) publishes these ports on **all host interfaces**. Restrict access to ports 81 and 82 before starting. Keep the console on a dedicated management hostname or IP.

| Host port | Protocol | Purpose |
| --- | --- | --- |
| 80/TCP | HTTP | Proxied sites, redirects and ACME HTTP-01 challenges |
| 443/TCP | HTTPS | TLS sites and stream sign-in pages |
| 443/UDP | HTTPS over QUIC (HTTP/3) | The same TLS sites and stream sign-in pages |
| **81/TCP** | **HTTPS only** | **Management console** at `https://SERVER-IP:81` |
| 82/TCP | HTTP only | Prometheus at `http://SERVER-IP:82/metrics` on a trusted network |

**Client HTTP/2 and HTTP/3 are on by default for HTTPS hosts.** In **Hosts → SSL/TLS**, enabling HTTP/3 also enables HTTP/2. Turning off HTTP/2 turns off HTTP/3. HTTP/1.1 stays available. Both work with plain HTTP backends. Both switches are off and unavailable on a host without HTTPS. Stream sign-in pages also support HTTP/3. Stream forwarding uses separate ports.

Allow both TCP and UDP on port 443 through the firewall and any port forwarding. Keep the external port the same for both protocols. Browsers can still use HTTPS over TCP when UDP is unavailable.

On an existing Compose installation, add `"443:443/udp"` alongside the TCP mapping and recreate the container with `docker compose up -d --force-recreate gate`. This briefly interrupts traffic. Updating `/app` alone cannot publish a Docker port.

If NPM already uses these ports, use a second machine or change the **left side** of each conflicting mapping before launch. For example, `"8181:81"` moves the console to `https://SERVER-IP:8181`. Give each installation its own data directory. Publish each additional stream port explicitly for TCP, UDP or both.

### 2. Choose an installation method

#### Docker Hub without a checkout

After a successful [Docker Hub release](docs/dockerhub.md), download [compose.dockerhub.yaml](compose.dockerhub.yaml) as `compose.yaml` in a new directory. No local build or Git checkout is required. The file defaults to the **prerelease** testing channel. For example, after the first preview is published, pin its version with the following commands.

```sh
echo 'YSNP_IMAGE=chackl/you-shall-not-pass:0.0.1' > .env
docker compose pull gate
docker compose run --rm --no-deps --entrypoint ruby gate --disable=all bin/ysnp isolation
```

After the enforcement test passes, run `docker compose up -d gate` and continue with [Verify startup](#verify-startup). Keep `./data` and the named gem volume. This installation takes application code from the image. Container recreation replaces in-console application changes. See [storage and upgrades](docs/dockerhub.md#storage-and-upgrades) before updating. The checkout instructions below are a separate option.

#### Build the legacy gateway from a Git checkout

Use a separate checkout of `main` for these legacy instructions. Keep its data directory separate from the preview. The scripts on `rust-dev` only operate on the preview.

**Check Landlock before the first installation.** The default **Protected** mode requires Landlock ABI 3 or newer to install missing gems. Support depends on the running Linux kernel and the container policy. The same check works on Alpine and Debian Docker hosts.

```sh
git clone https://github.com/chackl1990/you-shall-not-pass.git
cd you-shall-not-pass
docker compose config --quiet
docker compose build gate
docker compose run --rm --no-deps --entrypoint ruby gate --disable=all bin/ysnp isolation
```

Continue when the probe prints `enforcement test passed`. If it fails, [check the isolation settings](docs/updates.md#landlock-and-gem-installation) first. **Compatibility** permits code from gem packages to run as root without Landlock when enforcement is unavailable. An existing working cache can still start in Protected mode.

```sh
docker compose up -d gate
docker compose ps gate
docker compose logs -f gate
```

#### Update an existing local image

Back up the installation and finish certificate operations first. Use the update script from the existing Ruby checkout on `main`. For registry images use the [published image procedure](docs/updates.md#pull-a-published-image). See [signed application updates and individual gem updates](docs/updates.md) for in-console operations.

#### Verify startup

Run subsequent Compose commands from this directory. Keep the logs private. Look for `Management certificate SHA256` and the command for creating a setup token. Press Ctrl+C to leave the log viewer. The container keeps running.

| Host path | Container path | What to keep |
| --- | --- | --- |
| `./app` (local build only) | `/app` | Complete application checkout, including views and public assets. Ruby writes dependencies to `./app/gems`. |
| `./data` | `/data` | SQLite database, `master.key`, certificates, providers, logs and local backups. Losing the key can make encrypted data unusable. |
| RAM-backed tmpfs | `/tmp` | Temporary Angie data. Keep the supplied tmpfs and memory settings. |

The container runs as **root (0:0)**, including Ruby and Angie. For checkout installations the writable application mount overrides the image’s application files. Anyone who can modify the code, gems or DNS provider scripts can run code as root inside the container. Review [security notes](SECURITY.md) before granting access.

### 3. Create the first administrator

1. Open **`https://SERVER-IP:81`** from a trusted network. Compose publishes ports 81 and 82 on all host interfaces without a bind variable or a `.env` file. Restrict both ports with a Docker-aware firewall before starting the container.
2. The initial certificate is self-signed. Compare its SHA-256 fingerprint with the container log before trusting it or entering the token.
3. When you are ready to submit the form, run this command in a private terminal on the Docker host.

   ```sh
   docker compose exec gate ruby bin/ysnp setup-token
   ```

   The command prints a one-time token valid for **10 minutes**. Each run immediately invalidates the previous token. Expiration and restarts leave you without a token until you run the command again. The service never writes the token to its logs.

4. Enter the token, choose a username and enter a password of at least 10 characters twice. Check the suggested time zone. If you enable TOTP, save the recovery codes outside the installation. The setup command stops working once the account exists.
5. Sign in and open **Overview**. Use **Settings → Management** to assign a trusted certificate. Before restricting the console to one hostname, open it under that name. Leave the restriction empty for IP access.
6. Under **Operations → Backups**, choose **Create backup** and **Verify**. Store an encrypted copy outside the host. See [backups](#backups-and-updates).

## Operator commands

Run [`bin/ysnp`](app/bin/ysnp) from the original Compose directory on the Docker host. To list the commands and their arguments while the service is running, use

```sh
docker compose exec gate ruby bin/ysnp --help
```

| Service state | Command after `ruby bin/ysnp` | Purpose |
| --- | --- | --- |
| Running | `setup-token` | Issue a [first administrator token](#3-create-the-first-administrator). |
| Running | `isolation` | Check the kernel and container policy in a fresh process. See Settings → Security for the live process states. |
| Running | `healthcheck` | Return exit code 0 when management, portal and Angie processes are present. |
| Stopped | `status` | Show enabled administrator names, management settings and lock IDs. |
| Stopped | `unlock`, `unblock`, `reset-management`, `reset-password` | [Recover console access](docs/recovery.md) with an explicit confirmation. |
| Stopped | `backup create`, `backup restore` | [Save or restore a private snapshot](docs/backup.md#create-an-offline-snapshot). |
| Stopped | `migration preview`, `migration import` | [Inspect or import a read-only NPM snapshot](docs/migration.md#offline-cli-and-tests). |

Use `docker compose exec gate ruby bin/ysnp COMMAND` for the running service. For offline operations, stop the service and use `docker compose run --rm --no-deps gate ruby bin/ysnp COMMAND`. Keep the original data mount unless you are restoring into an empty destination. The [recovery steps](#recover-console-access) below include the backup mount and restart commands. Existing scripts such as `bin/setup-token`, `bin/recover` and `bin/backup` remain available.

## Security settings

Open **Settings → Security** as an administrator. The [login delay](docs/auth.md) defaults to five seconds and accepts 2–60 seconds. TOTP Only always waits five seconds after a wrong code. Five consecutive failures from one IP on the same service trigger a permanent soft lock until explicitly lifted. A failed password check releases its Ruby worker immediately. Clients sharing a source IP can share the waiting period on the same host. Review the [Landlock mode](docs/updates.md#landlock-and-gem-installation) and each process's actual status here.

New access events use **Domain and sanitized path** by default. Choose **Domain only** for applications with sensitive URL formats. Add literal URL redaction terms under Security. [Previously written logs and backups](SECURITY.md) still need review after upgrading.

## Protect a host

**Hosts → General → Upstream HTTP version** selects HTTP/1.1, HTTP/2 or HTTP/3 for the connection from Angie to the backend. HTTP/1.1 is the default. HTTP/2 and HTTP/3 require HTTPS on the host and every destination. [Check backend requirements](docs/proxy.md#upstream-http-version) before switching.

**WebSocket upgrade** works with any upstream HTTP version. Angie sends classic WebSocket upgrades over HTTP/1.1 on the same TCP port, including when ordinary requests use HTTP/3 over UDP. The public listener supports HTTP/1.1 alongside HTTP/2 and HTTP/3. [Protocol selection and Extended CONNECT limits](docs/proxy.md#classic-websockets).

<details>
<summary><strong>WebSocket routing and client protocols</strong></summary>

![HTTP/3 upstream with WebSocket upgrade enabled in General](docs/screenshots/websocket-upstream.png)

![HTTP/3 and HTTP/2 enabled together on the client TLS listener](docs/screenshots/websocket-client.png)

</details>

**Logs → Access** shows the incoming protocol as `http`, `https`, `http1.1`, `https1.1`, `http2` or `http3`. When a proxy upstream returns headers, Angie appends the outgoing HTTP version. For example, `http3-http1.1` means HTTP/3 in and HTTP/1.1 out. [Filter by client protocol or exact pair](docs/monitoring.md#searching-access-logs).


This example publishes a Git service and requires an approved network and a user login.

1. In **User lists**, create a local list and choose **Add member**. Management accounts have no automatic access to applications.
2. In **Certificates**, import or issue a certificate covering the hostname. New installations pause Let’s Encrypt requests. Review the queue before enabling requests. Test with staging first.
3. In **Hosts → Add host**, set **Domains / Sources** to `git.example.org`, **Destination** to `git` and **Forward port** to `3000` for a backend named `git` on a shared Docker network. Replace these examples with your own values. Inside the proxy container, `127.0.0.1` points to the proxy itself.
4. Under **SSL/TLS**, verify the selected certificate and **Force HTTPS**. Under **Login**, select **GUI login + TOTP** and assign the permitted application user lists.
5. Under **Access**, choose **Default Deny** and **Deny wins**. Assign your allowed networks or DynDNS entries from **Access lists**. Choose **AND** to require both network approval and login. **Default Allow** with **OR** can admit visitors without a login.
6. To skip only the code on a trusted network, assign a static IP or network list under **Login → Skip OTP only**. In TOTP-only mode this removes the sole credential. Test both allowed and denied clients and check the logs.

For a Cloudflare-only host, enable **Require Cloudflare connection**. An allow list cannot bypass that check. Shared Cloudflare IPs alone do not identify your zone. See [network policies](docs/access.md).

**Streams** can forward TCP and UDP independently or together. An authenticated stream needs a distinct authorization hostname and matching TLS certificate. Open **Authorize stream** and keep the tab connected. **Restricted mode** opens independent TCP and UDP 60-second admission windows at the first admitted flow of each protocol. Existing flows retain access while the grant and policy remain active; idle UDP associations expire after 60 seconds. The **Allow new connections for 60 seconds** button explicitly reopens both enabled windows without disconnecting existing flows. Heartbeats never reopen them. **Unrestricted (Insecure)** permits new flows throughout the IP grant. Both modes share access with clients on the same public IP. The browser panel shows active connections and remaining windows without additional polling. Closing the tab requests revocation. Lost heartbeats expire after 30 seconds by default. See [routing and streams](docs/proxy.md).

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

You can now restart the original with `docker compose start` in the NPM directory if the test deployment is isolated. If testing on another machine, transfer the snapshot securely. Place `npm-snapshot` next to the `you-shall-not-pass` checkout, outside the build context.

### 3. Mount the snapshot read-only

In the **YouShallNotPass** checkout, add the third mount to the existing `services.gate.volumes` section of `compose.yaml`. Keep your existing application and data mounts.

```yaml
    volumes:
      - ./data:/data
      - ./app:/app
      - ../npm-snapshot:/migration:ro
```

```sh
docker compose config --quiet
docker compose up -d --no-build --force-recreate gate
```

### Preview and review

Sign in as an administrator and choose **Operations → NPM import → Check source and preview**. The menu entry appears only while the snapshot directory is mounted. Preview does not modify either installation.

<details>
<summary><strong>See the migration preview</strong> · Review services and missing TLS files</summary>

![NPM import preview for example services showing which services need TLS files](docs/screenshots/angie-migration.png)

Check the certificate status for each service before enabling HTTPS.

</details>

1. Check the counts, domains, TLS files and warnings. Resolve any ambiguity about users with the same name and different Basic Auth passwords. The importer keeps their credentials separate by application list.
2. Select **Import disabled services** once. Imported services and management accounts start disabled. The same SQLite snapshot cannot be imported twice. If certificates arrive later, use [certificate plans](docs/migration.md#restore-tls-coverage).
3. Review destinations, custom Angie directives, network rules, managers, sign-in requirements and stream port mappings. Recreate renewal orders and DNS credentials. Imported certificate files do **not** renew automatically.
4. Save the review, enable one service at a time in isolation and test both permitted and rejected requests. Check TLS, logs and stream grant expiry. Restart and retest.
5. Remove the `/migration:ro` mount and repeat the two Compose commands above. Keep the source backup private. Move ports or DNS only after testing. If you need to return to NPM, you must bring your original installation back online and redirect traffic yourself.

See the [full migration guide](docs/migration.md) for identity conflicts, access-list conversion, default sites, CLI import and review procedures.

## Backups and updates

**Backups** live in `./data/backups/` with the default mount. At startup and hourly, management cleans up expired database history and then checks for a due backup. Each ZIP contains the database, master key, private keys and provider scripts. ZIP files are **unencrypted** and exclude `/data/logs`. Protect logs separately if you need them. [Schedule, verify or restore a backup](docs/backup.md) before upgrading. A console restore requires your password and restarts the container.

**Operations → Updates** checks for app, gem, Ruby and Angie updates at startup and every 6 hours by default. Set the interval to 1–168 hours on that page. Installing updates requires administrator action. Every application source requires a successful `rubytest` run and an Ed25519 signature for the exact commit. The provided public key is built into the image; see [automatic signing after tests](docs/updates.md#automatic-application-signing). Use **Check gems** and **Update** next to one gem or **Update gems** for all. Restart Ruby to activate compatible changes. Gems remain independently updateable for emergency security fixes. The red dot indicates a pending restart.

The Updates page shows the remaining GitHub API quota and reset or retry times. An unchanged main check uses three REST requests with a warm cache, down from six. [Configure an optional read-only GitHub token](docs/updates.md#optional-github-token) for authenticated checks. Anonymous checks remain the default.

If you [replace the mounted application manually](docs/development.md#replace-the-mounted-application), stop the container before copying files. At startup the updated launcher [sets a prepared update aside](docs/updates.md#when-local-files-change) if managed files have changed since preparation or the original file hashes are missing.

| Prepared change | Action |
| --- | --- |
| Application update, gems or emergency Ruby patch | **Restart Ruby** |
| Angie patch via APT | **Restart Angie** |
| Full service restart | **Restart Docker** |
| Image, port or mount change | Recreate the container from the Docker host |

[Replace the image](docs/updates.md#replace-the-container-image) promptly after an emergency patch. See [update and recovery procedures](docs/updates.md) for manual gem updates and temporary runtime patches.

<details>
<summary><strong>Upgrading an older installation</strong> · Check storage before changing Compose files</summary>

Run this in the existing project before changing anything.

```sh
docker inspect "$(docker compose ps -q gate)" --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Type}} {{.Name}} {{.Source}}{{end}}{{end}}'
```

Keep the same project name and original data mount. To move from a named volume, stop the original and [restore an offline backup](docs/backup.md#restore-an-offline-snapshot-into-an-empty-directory) into a fresh directory. Preserve the old volume. If setup unexpectedly asks for a new administrator, stop and check the mounts.

The current Compose file mounts the full `./app` tree and disables periodic Docker health checks. Recreate the container after switching from older mounts. Check permissions when upgrading from UID 10001. The entrypoint adjusts the old backup directory itself without recursively changing stored files.

</details>

## Recover console access

Run these commands on the Docker host in the original Compose directory. Restrict incoming traffic at the firewall first. Removing a global block affects the whole proxy. Keep the original `/data` mount and `master.key`. Stop the service and take a private [offline backup](docs/backup.md). The backup contains unencrypted keys.

```sh
docker compose stop gate
sudo install -d -m 0700 -o 0 -g 0 "$PWD/backups"
docker compose run --rm --no-deps -v "$PWD/backups:/backups" gate ruby bin/ysnp backup create "/backups/pre-recovery-$(date -u +%Y%m%dT%H%M%SZ).zip"
docker compose run --rm --no-deps gate ruby bin/ysnp status
```

Choose only the operation you need. Use the IDs and usernames from `status`.

### Reset the global blocklist

Replace `17` with one list ID from `settings.global_ids`. To clear the entire global blocklist, repeat for each ID until `global_ids` is empty. The lists and their host assignments stay intact.

```sh
docker compose run --rm --no-deps gate ruby bin/ysnp unblock 17 --confirm
```

If a separate management or global lock blocks your IP, use its ID from `locks` with [the unlock command](docs/recovery.md).

### Reset the administrator password

Replace `alice` with an enabled username from `administrators`. Enter the new password twice at the hidden prompts (at least 10 characters). The reset revokes that administrator’s sessions and API tokens. TOTP remains enabled if configured.

```sh
docker compose run --rm --no-deps gate ruby bin/ysnp reset-password alice --confirm
```

Only if the TOTP device is also lost, add `--reset-totp` before `--confirm` to require fresh enrollment at the next login.

### Verify and restart

```sh
docker compose run --rm --no-deps gate ruby bin/ysnp status
docker compose start gate
```

Sign in and restore the intended restrictions before reopening traffic.

## Monitor Angie

[Management startup and GeoIP benchmarks](docs/performance.md#native-ruby-components) cover on-demand loading, the country reader and prebuilt Nokogiri packages for AMD64 and ARM64.

Open **Overview** for HTTP traffic, per-host responses, process CPU and memory, and TCP/UDP throughput. Live charts refresh every ten seconds. **Operations → Monitoring** controls collection, dashboard polling and `/metrics`.

Under **Angie · HTTP history without Management Console**, choose **24 hours** or **7 days**. The three [per-host charts](docs/monitoring.md#http-history-by-host) show requests, bytes sent and bytes received separately. Each host keeps the same color. Select a bar segment for details or focus the bar to read the interval breakdown.

Prometheus uses `http://SERVER-IP:82/metrics`. If an earlier deployment still publishes only on loopback, follow the [port mapping checks](docs/monitoring.md#configure-the-scraper). A bearer key is required by default. Copy it under **Monitoring** and select an IP allow list for the scraper. An empty selection adds no IP restriction. HTTP carries the key and metrics in clear text, including host display names. Keep port 82 on a trusted network. See [Prometheus configuration and metrics](docs/monitoring.md).

Monitoring is on by default. Angie writes temporary access data in RAM. **Turning off monitoring stops all access logs** and removes the temporary access files. Existing archives and per-service preferences are retained. **Persist access logs** defaults to on for hosts and streams. **Monitoring** also enables persistent logs for unassigned HTTP requests and rejected TLS handshakes by default. Existing explicit choices are preserved. [Review log storage](docs/monitoring.md#saving-access-events) before upgrading. These files contain IP addresses and can include URL paths. Busy services can generate heavy disk writes.

## Uninstall

**To stop temporarily**, use `docker compose stop gate`. Resume with `docker compose start gate`. To uninstall, follow the steps below.

1. Move traffic away and remove DNS records, port forwards and monitoring jobs that point to this instance. Removing the container does not switch traffic back to NPM.
2. Create and verify a last backup. Copy it somewhere outside the checkout. Save any logs, Compose overrides, secrets and local code changes you need separately.
3. In the YouShallNotPass project directory, use the same project name and Compose files you used for installation. For a default install, run the commands below.

```sh
docker compose down
docker compose ps -a
```

[Compose down](https://docs.docker.com/reference/cli/docker/compose/down/) removes the project’s container and default network. The bind-mounted `./data` and `./app` directories remain. To reinstall with the same data, keep the full checkout and follow the [startup steps](#installation).

**To remove the remaining files permanently**, verify your external backup first. Check the directory with `pwd`, then remove only the dedicated YouShallNotPass checkout, including `./data`, `./app/gems` and any local backups. Remove the separate `npm-snapshot` staging copy securely when no longer needed. Keep the original NPM installation and its independent backup.

If you selected Docker-managed storage, identify the exact data volume before shutdown. Compose retains it by default. Delete it separately only if you intend to erase that installation. If no other installation uses the locally built image, you can also run `docker image rm you-shall-not-pass:local`.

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
| Configure access rules, GeoIP, IP feeds and locks | [Network policies](docs/access.md) |
| Issue and replace TLS certificates | [Certificate services](docs/certificates.md) |
| Configure DNS-01 for all 90 catalog entries (Ruby adapters, live verification pending) | [DNS providers](docs/dns-providers.md) |
| Migrate from a pre-Angie image or roll back | [Angie upgrade guide](docs/angie.md) |
| Select HTTP/1.1, HTTP/2 or HTTP/3 for the backend | [Upstream HTTP version](docs/proxy.md#upstream-http-version) |
| Route subpaths to other upstreams | [Custom locations](docs/locations.md) |
| Preview a SQLite migration | [Import procedure](docs/migration.md) |
| Scrape metrics and interpret the dashboard | [Monitoring](docs/monitoring.md) |
| Compare CPU time, memory use and benchmark workloads | [Performance measurements](docs/performance.md) |
| Automate changes | [Native and NPM-style APIs](docs/api.md) |
| Back up or restore an installation | [Scheduled snapshots, console restore and offline recovery](docs/backup.md) |
| Resolve lockout from the Docker host | [Local recovery](docs/recovery.md) |
| Review trust boundaries before exposure | [Security](SECURITY.md) |

## Development and deployment options

<details>
<summary><strong>Repository layout, development mounts and alternative deployments</strong></summary>

- [app/](app/) holds Ruby code, dependency manifests, views, Tabler assets and tests. [dockerbuild/](dockerbuild/) contains the Dockerfile, Angie package installer and container tests. Run Compose from the repository root.
- [Develop without rebuilding](docs/development.md) with a separate checkout and data directory. Keep executable gem caches private and separate between CPU architectures. Restart Ruby after Ruby code changes.
- For a new named volume, use `docker compose -f compose.yaml -f compose.volume.yaml up -d --build gate`. Keep both files for subsequent operations.
- For Linux host networking, use `docker compose -f compose.yaml -f compose.host.yaml up -d --build gate`. Port mappings no longer apply. Restrict management and metrics at the host before launch.
- [Performance settings](docs/proxy.md#global-performance-settings) provide a configurable Angie worker count, optional bounded HTTP connection reuse, upload streaming, QUIC GSO and a shared TLS cache. New hosts use smaller body buffers and shorter connect/send timeouts. [Native monitoring counters](docs/monitoring.md#native-angie-metrics) are enabled by default; existing logs and metrics are preserved. Certificate issuance, renewal and storage stay in Ruby; Angie reads the live certificate pairs under its read-only Landlock rules.
- Compose provides a 128 MiB tmpfs at `/tmp` and equal memory and memory-plus-swap limits (512 MiB by default, configurable via `YSNP_MEMORY_LIMIT`). For direct Docker runs include `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777 --memory=512m --memory-swap=512m`. Recreate an existing container to apply the larger mount: `docker compose up -d --force-recreate gate`. The mount ceiling is not preallocated; it shares the container memory limit. On hosts without swap accounting, disable swap if temporary data must stay off disk.

</details>

<details>
<summary><strong>Images and releases</strong> · Docker Hub, CI, private GHCR and local builds</summary>

[Docker Hub release](.github/workflows/dockerhub.yml) publishes tested Linux AMD64 and ARM64 images on GitHub release publication. Pre-releases update the numeric version and `prerelease`. Stable releases also publish major and minor aliases and `latest`. See [release checks and channel rules](docs/dockerhub.md#publish-from-github).

[rubytest](.github/workflows/rubytest.yml) runs on pushes to main. [dockerbuild](.github/workflows/dockerbuild.yml) runs manually. With publication unchecked, it tests without pushing. Private publication requires both existing GHCR packages to report private visibility. A public package, unavailable metadata or an API error stops publication.

The shared base `ghcr.io/chackl1990/ysnp-base:trixie-<hash>` includes Ruby, Angie and build dependencies for native gems. Its hash covers the base stages and Angie package installer. Include new dependency inputs in that hash. Subsequent builds resolve the base by digest. Select **Force rebuild base image** when publishing to refresh upstream images and Debian packages. The release workflow checks AMD64 and ARM64 before promotion.

For an account with package read access, follow the [published image instructions](docs/updates.md#pull-a-published-image) from a matching checkout. Preserve the `YSNP_IMAGE` setting for subsequent commands. The `./app` mount still overrides the application code in the image.

</details>

## Verification

<details>
<summary><strong>Run Ruby and browser tests</strong></summary>

Run the Ruby suite in the same image as the application. Tests use disposable databases and local listeners.

```sh
sh dockerbuild/test/compose_scripts.sh
docker compose build gate
docker run --rm --tmpfs /tmp:rw,nosuid,nodev,size=256m,mode=1777 you-shall-not-pass:local bundle exec ruby -Itest -e 'Dir["test/*_test.rb"].sort.each { |f| require_relative f }'
```

For local development use Linux with libseccomp2, Ruby 4.0.10, Bundler 4, Angie with SCGI, auth_request, stub_status, the native API and metric module, HTTP/3, headers-more and stream support. The checkout includes Tabler 1.8.5 in `app/public/`. With Chromium and Python Playwright available, run the browser checks **sequentially** in an isolated environment. They share test ports and temporarily ignore self-signed TLS for the disposable installation.

```sh
cd app
python test/browser.py
python test/console.py
python test/access_lists_browser.py
python test/restart.py
python test/isolation.py
python test/stream_browser.py
python test/locations.py
python test/upstream_browser.py
python test/import_browser.py
python test/monitoring_smoke.py
python test/monitoring_browser.py
```

</details>

## License

YouShallNotPass is source available under the [MIT License with Additional Use Restrictions](LICENSE). All three sections form one license. The unmodified MIT License is unavailable as a separate option for this project.

**Commercial use, modification, resale, redistribution and paid hosting are permitted** subject to the full license. Preserve its terms in forks, sublicenses, binaries and container images. Providers of hosted or managed proxy services must pass the restrictions on to customers. You may keep your changes private.

**Prohibited uses** include illegal activities, terrorism, human trafficking, dark web services, deployments that put human or animal safety at risk, and the operation or protection of critical infrastructure. The license also prohibits use by or for healthcare facilities, medical and veterinary practices, pharmacies, medicine manufacturers, governments and state institutions, including outsourced operations.

Read [Sections 2 and 3](LICENSE) for the full scope and conditions. The [application copy](app/lib/LICENSE.txt) ships with the container and application updates. Angie, Ruby, [Tabler](app/Tabler-LICENSE) and other third-party components retain their own licenses.

## Security hardening

- Temporary account throttling is scoped to each host, stream or the console. Up to five networks with successful sign-ins in the last 24 hours remain subject to credential checks and IP locks but are exempt from the temporary account throttle.
- Manager edits cannot change domains, certificates, stream listener identities or upstream trust.
- [Per-action confirmation](docs/auth.md#sensitive-actions) in the console for sensitive changes. The API has a separate token-bound confirmation window.
- [DNS credential warnings](docs/dns-providers.md) for providers that may require full account passwords.
- Verified HTTPS upstreams by default for new hosts, including HTTP/1.1; expected certificate DNS name and private CA support.
- Per-client and per-stream TCP/UDP limits with shared capacity reserve.
- Automatic Ed25519 signing after successful main tests, independent gem emergency updates, signed Angie APT packages and the existing build gate.

See [security policy](SECURITY.md), [authentication](docs/auth.md), [proxy](docs/proxy.md), [updates](docs/updates.md) and [security validation](docs/security-hardening.md).

### AI-assisted development and security

Security is especially important when AI helps write code. Multiple AI systems have reviewed the project, and I have also manually exercised a number of scenarios. Their findings inform the ongoing hardening and regression tests; they are not a substitute for an independent security audit.

The project also underwent three AI-assisted repository security scans with OpenAI Codex Security on December 23, 2026. A particular focus of the security review and subsequent hardening has been the login forms for both application access and the management console: preventing authentication bypasses, enforcing server-side access checks, protecting sessions and form submissions, and applying failed-login limits and IP-based blocking. These scans covered earlier development revisions; they do not certify the current release or guarantee the absence of vulnerabilities.

Cross-checking access and authentication through dedicated login screens is not a new idea. I asked for this approach to be implemented here, with particular attention to preventing authentication bypasses and keeping the public login flow isolated from management functionality. The login paths are also protected by IP-based blocking and failed-attempt limits. These controls are examined deliberately, and any findings are addressed and tested as development continues. See [the security model](SECURITY.md) for the controls and their limitations.
