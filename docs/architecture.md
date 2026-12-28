---
aliases:
  - "Architecture and data boundaries"
tags:
  - ysnp/setup
---

# Architecture and data boundaries

[Handbook](README.md) · [Authentication](auth.md) · [Management console](console.md)

[![Network routes, supervisor, process ownership and Landlock file permissions inside Docker](architecture.svg)](architecture.svg)

In the upper diagram, solid arrows trace web requests and stream traffic. Responses travel back along the same paths. Dashed arrows show internal requests, decisions and notifications. Ruby-Management checks each configuration with `angie -t`. After a reload, it verifies the active revision through `status.sock`.

The lower diagram shows which process starts each service or job. The supervisor and Ruby-Management exchange commands over a private socket pair. Green locks mark services with [Landlock profiles](#filesystem-access). Check **Settings → Security** for the actual status on your host.

In this example, only Internet traffic crosses the edge firewall. Trusted LAN clients connect directly to Angie for the console, API and metrics. The supplied Compose file publishes ports 81 and 82 on the host. Restrict those ports to trusted clients and forward only public web and required stream ports at the network edge.

| Incoming traffic | Route inside the container |
| --- | --- |
| HTTP applications on 80/TCP and HTTPS applications on 443/TCP and 443/UDP | Angie handles [eligible static IP decisions](access.md#native-ip-checks) locally and sends remaining checks to Ruby-Management over `checks.sock`. Angie forwards permitted requests to the configured host. |
| Host and stream sign-in pages on 443/TCP and 443/UDP | Angie sends portal requests to Ruby-Public over `public.sock`. Ruby-Public asks Ruby-Management to verify sign-ins over private socket pairs and returns the response to Angie. |
| Console and API on 81/TCP, metrics on 82/TCP | Angie sends these requests directly to Puma in Ruby-Management, including the console login. |
| Optional [management console host](proxy.md#local-management-console) on 443 | Angie first checks the host policy over `checks.sock`. Only approved UI requests go to Puma. The console checks its own session. |
| Published TCP and UDP stream ports | Ruby-Relay asks Ruby-Management for access and forwards permitted traffic to the stream target. Optional TCP TLS termination adds a hop through Angie. |

**The public HTTP connection ends at Angie.** For HTTP/3, Angie terminates QUIC on UDP port 443. HTTPS hosts and stream sign-in pages use the same access checks and upstreams over either transport. Only the separate stream data ports go to Ruby-Relay.

**Hosts → General → Upstream HTTP version** controls the second connection. After authorization, Angie connects to the selected destination using HTTP/1.1 or HTTP/2 over TCP, or HTTP/3 over QUIC and UDP. The same choice applies to every custom location. See [upstream requirements](proxy.md#upstream-http-version).

The editor enables upstream HTTP/2 and HTTP/3 only for an HTTPS host with HTTPS on every route. A host with a plain HTTP backend can still accept both client protocols.

**Hosts → SSL/TLS → HTTP/2** and **HTTP/3** default to on for HTTPS hosts. Enabling client HTTP/3 includes HTTP/2 and HTTP/1.1. Angie advertises the public HTTPS port in `Alt-Svc`, so both TCP and UDP must reach the same external port.

Even before a user signs in, Ruby-Management can receive a structured policy check or a credential verification request over a private channel. Ruby-Public cannot forward a public HTTP request to an arbitrary management route.

## Runtime

The [Dockerfile](https://github.com/chackl1990/you-shall-not-pass/blob/main/dockerbuild/Dockerfile) uses Ruby on Debian Trixie and installs the [signed Angie OSS packages](https://github.com/chackl1990/you-shall-not-pass/blob/main/dockerbuild/install-angie.sh), including headers-more. The base image checks HTTP/2 and HTTP/3 proxying, stream, SCGI, access checks and status reporting with `angie -t`.

### Startup and supervision

1. [bin/boot](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/bin/boot) acquires the exclusive data lock and runs the [Landlock probe](updates.md#landlock-and-gem-installation). Use one replica per data directory.
2. On warm startup, the gateway checks the RAM buffer paths and validates the saved configuration with `angie -t`. An eligible configuration lets Angie start before gem verification. Requests requiring authorization fail closed until the decision service is ready. A pending restore skips warm startup.
3. [prepare-gems](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/bin/prepare-gems) checks the managed cache under an exclusive lock, copies missing packages from the matching image bundle, installs any remaining missing locked dependencies and validates the active library paths. Automatic update checks report newer versions. Installing those versions requires an administrator action.
4. The supervisor starts [Ruby-Management](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/bin/start) with `--disable=all` for the managed bundle. Ruby-Management initializes SQLite, certificates and private listeners. It generates a fresh configuration if needed and starts the threaded Puma server, Ruby-Public and the optional relay.

The supervisor holds the data lock and tracks the Angie master. It has no web listener and waits for work without polling. Ruby-Management can request a fixed set of maintenance actions over a private socket pair. For an app update, the [update job](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/lib/update_job.rb) accepts a commit ID and the worker verifies the tested revision before downloading. The supervisor selects the staging directory and activates prepared app files after Ruby-Management exits. A [Ruby restart](updates.md#service-controls) can keep the Angie master running.

### Filesystem access

These are the main file permissions when Landlock is enforced. They apply inside the existing container and require no manual permission changes to the `./app` and `./data` bind mounts. System libraries, DNS resolver files and devices such as `/dev/null` are allowed where needed.

| Process | Access while running |
| --- | --- |
| Angie master and workers | Read generated configuration, default HTML, the system CA bundle, TLS key pairs in `/data/certificates/live` (read-only). Write PID and socket files under `/data/nginx-run` and temporary logs and buffers in a private tmpfs directory. No access to SQLite, `master.key`, ACME accounts or backups. |
| Ruby-Management | Read `/app` and the optional `/migration` source. Read and write `/data`, including the database, encryption key, certificates, logs and backups. Read system counters and use temporary event files for monitoring. |
| Ruby-Public | Load forms and assets first, then serve them from memory. No further file opens. A separate seccomp filter restricts system calls. |
| Ruby-Relay | Read resolver settings and system libraries. Receive routes and access decisions over private channels. |
| Gem installer | Read dependency manifests, validation code, build tools and the read-only image bundle at `/opt/ysnp/gems`. Write to `/app/gems` and `/dev/null`. |
| Application and runtime update workers | Read the files needed for the selected job and prepare changes in private staging directories. No access to `/data`. |

The [Angie launcher](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/lib/angie_isolation.rb) applies the profile before configuration testing and startup. Workers inherit the master’s profile, including permission to read live private keys. Configuration and certificate directories remain readable across atomic file replacements. Custom directives that require files outside this profile can fail validation or fail when serving a request.

**Trust boundary.** The supervisor retains write access for activation. Ruby-Management can read application secrets. Installed gems and [DNS provider scripts](certificates.md) run with the permissions of the process that loads them. Keep the application mount, cache and provider code under operator control. See [remaining risks](https://github.com/chackl1990/you-shall-not-pass/blob/main/SECURITY.md#isolation-and-remaining-risks).

### Local operations

The [operator command](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/bin/ysnp) runs a fixed set of local tools. Recovery, backup and migration take the same exclusive data lock as the service. Before the first management account exists, `ruby bin/ysnp setup-token` talks directly to Ruby-Management over the owner-only Unix socket `/data/run/setup.sock`. Angie has no route to this socket. Ruby-Management issues a new token only on request, keeps the verifier and 10-minute deadline in memory and closes the socket on successful [setup](auth.md).

### Host and stream portal

The generated configuration explicitly suppresses the implicit SCGI `HTTP_HOST` parameter. A worker with an older configuration may still supply it. The access listener discards it before validating the remaining fields. Angie selects the host by its internal ID, and the listener checks the route revision against the current configuration.

Angie uses three private Unix sockets under `/data/run`. Each has a separate role.

| Socket | Listener | Purpose |
| --- | --- | --- |
| `checks.sock` | Ruby-Management, SCGI | Check network rules, locks, host sessions and Basic credentials. The listener accepts only authorization checks. |
| `public.sock` | Ruby-Public, SCGI | Serve host and stream sign-in pages, forms and assets, including browser requests to keep a stream grant active. |
| `management.sock` | Ruby-Management, HTTP via Puma | Handle HTTP-01 lookups, the console, API, metrics and private health probes. |

Ruby-Management launches [Ruby-Public](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/bin/portal) with a fresh Ruby interpreter and `--disable=all`. It passes in the bound `public.sock` listener and private socket pairs for communicating with Ruby-Management. The portal has no published TCP port or SQLite connection. Restart Ruby after an application update to activate the new listeners and regenerate the Angie configuration.

Portal workers wait for connections and each uses a dedicated channel for decisions. Both ends block on I/O while idle. Ordinary host access checks skip this exchange. SQLite reuses prepared queries and indexes locks by scope. Each check reads current policy, including global blocks and session revocations. No access decision is cached.

Ruby-Public loads its templates and public assets before accepting traffic. A bounded startup-configurable number of worker threads handle requests (eight by default, two to eight via `YSNP_PORTAL_WORKERS`). The worker readiness barrier runs before seccomp is applied; client acceptance starts only after the filter is installed. A Linux seccomp allowlist lets those workers accept connections on the inherited listener, read and write messages and render responses. It blocks opening files, creating sockets, connecting to other services and starting new processes. The processes share the container and user ID. This design still relies on trusted startup code, templates and management code.

Native deployments require the filter. The ARM64 QEMU smoke test in [docker_smoke.sh](https://github.com/chackl1990/you-shall-not-pass/blob/main/dockerbuild/test/docker_smoke.sh) uses a test-only startup flag to skip the guest filter. The same emulated test permits Compatibility mode for first installation. Never use the emulation flag in a deployment.

Ruby-Management monitors Ruby-Public and restarts it after an exit. While the portal is unavailable, users cannot complete a new portal sign-in. Existing host sessions and network rules still go through `checks.sock`. A failed access check denies the request. Angie never retries a portal request against Puma. If Ruby-Management or another critical service exits, the supplied Compose restart policy handles container recovery.

### On-demand stream process

Ruby-Management waits for committed stream or settings changes. It starts [Ruby-Relay](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/bin/relay) with `--disable=all` when at least one stream is enabled. Disabling or deleting the last enabled stream closes its listeners and stops the child. No stream process runs on a host-only installation.

Management sends validated listener and destination fields, revision numbers, the monitoring flag and the review interval over a private Unix socket. It also signals configuration changes through a pipe. With no active flows or pending statistics the child sleeps in `IO.select` until a packet, connection or update arrives. The relay sends payloads directly to the target unless TCP TLS termination is enabled. In that case the relay sends the encrypted connection to a private Angie stream socket. Angie terminates TLS and forwards **plain TCP** to the target. UDP traffic always goes directly through the relay. The management process decides on admission and periodic reauthorization, receives access events and merges traffic deltas. A control connection failure closes live sockets. Management retries unexpected exits with delays from one to thirty seconds. Clients must reconnect. Counters can lose the last unreported interval.

Authorization requests and replies carry both the listener configuration revision and the access policy revision. The relay discards stale replies. An access change triggers a new check of active clients without rebuilding listeners. A [route change](proxy.md#tcp-and-udp) pauses the affected stream before Angie activation. Management waits for confirmation that the relay has closed the old listeners and connections. It releases the pause after commit or rollback. The private TLS socket name includes a digest of the stream ID and route, so overlapping Angie workers with different upstreams use different endpoints.

The relay uses a fresh interpreter with a minimal environment and no inherited application database descriptors. It runs under the same container UID and needs network access. Management supervises the optional relay internally.

### Docker health checks

The image disables periodic Docker probes. Compose also sets `healthcheck.disable: true` for existing images. Recreate the service with `docker compose up -d --no-build --force-recreate gate` to apply the updated Compose configuration. A container restart alone preserves its existing health check. Recreating the service interrupts active connections and sessions and removes temporary in-container patches.

Angie stores per-service totals and shared latency histograms in memory. Ruby-Management samples them over the private status socket once every five seconds. The dashboard and Prometheus share this sample. Ruby reads individual events for hourly history, access policies and country statistics. See [native monitoring](monitoring.md#native-angie-metrics).

Startup checks, process supervision, Angie reload validation and optional status monitoring are independent. Docker reports the running state without a health status. The private `/health` handler and `bin/healthcheck` remain for older images and application updaters that require these files.

### Storage

| Path | Purpose |
| --- | --- |
| /data/gate.sqlite | Sequel storage with SQLite WAL and indexed record kinds |
| /data/master.key | Installation encryption key. Loss prevents recovery of encrypted values |
| /data/nginx | Generated configuration and default HTML |
| /data/nginx-run | Master PID, `status.sock` and route-specific `tls-*.sock` listeners |
| /tmp | Bounded tmpfs for request buffers and transient event data |
| /data/backups | Owner-only [online snapshots](backup.md) with a copy of the installation key. Protect the volume as a secret. |
| /data/run | Private sockets for access checks, sign-in portals, Puma and first-time setup |
| /data/certificates/live | Named TLS key pair directories, including management and fallback certificates |
| /data/certificates | Local CA and ACME account state outside the live key directory |
| /data/providers/dns | Operator-installed Ruby extensions |
| /data/country.mmdb | Optional country database |
| /migration | Optional read-only source snapshot |

The service migrates existing named certificate pairs into `/data/certificates/live` at startup. Update any external certificate paths after checking the new directory. The operating system account can read private keys. Encryption at rest for selected values protects a database copied without the key. An attacker with access to the full volume can obtain both. Preserve file permissions and encrypt off-host backups.

## Request path

### HTTP-01 on port 80

![HTTP-01 validation and passthrough](http01-traffic.svg)

Angie checks the original HTTP request for GET or HEAD and a single token of 1–256 ASCII letters, digits, underscores or hyphens. It rejects query strings and encoded paths. It sets the private scope and passthrough flag itself and uses `proxy_pass` over `management.sock`. The handler has no console or API dispatch. It looks up the lowercased hostname and case-sensitive token in RAM.

An active match returns the proof to any IP. On a miss with passthrough enabled, private status 461 selects the device location for any IP. Otherwise global checks run before a 404. Errors do not select the device. Neither a reload nor a file write is needed to register a proof.

### Application requests

1. Angie selects the host and location. Its internal `auth_request` sends limited metadata directly to Ruby-Management over `checks.sock`. This includes the selected scope, network context and relevant cookie data. The check omits the original URL and request body, including uploads. Only a Basic authentication policy needs the `Authorization` header for the check.
2. Ruby-Management resolves the client address and checks global blocks, locks and the selected network policy. These checks also apply when the host uses **No authentication**. The default HTTP site and HTTP-to-HTTPS redirects use [global checks](access.md#global-checks-through-cloudflare).
3. If the policy requires a login, Ruby-Management verifies the session or Basic credentials. Angie uses the result to allow access, deny it or request sign-in. It removes internal session cookies before forwarding an approved application request to its backend.

### Browser sign-in

1. For a host or stream portal, Angie sends the browser's sign-in request to Ruby-Public over `public.sock`. Ruby-Public serves the assets, parses cookies and forms and checks the CSRF token.
2. Ruby-Public sends a bounded message for the selected operation over a private socket pair. Depending on the operation, the message includes the scope, network context, session token or encrypted form fields. The protocol cannot dispatch an HTTP request to an arbitrary management route.
3. Ruby-Management checks policy and signs a token for the current credential form. Ruby-Public renders the response with that token. Management verifies the token before issuing the one-use challenge and again before decrypting the submission. Only Management holds the signing key, verifies credentials and manages sessions and stream leases. [Separate sign-in limits](auth.md#implementation-and-limits) reserve capacity for management, portal forms and Basic authentication. The browser's next application request follows the usual access check.

For a stream with browser authorization, each tab uses its own random identifier and sends HTTPS heartbeats through Ruby-Public. Ruby-Management stores a verifier and checks the grant, session, membership and IP policy when Ruby-Relay requests access or rechecks a connection. A network exemption can skip a login step while the user still needs to confirm access and keep the tab open. **The grant is shared by clients behind the same source IP.** Restricted mode bounds new TCP and UDP admissions to independent 60-second windows; unrestricted mode permits new flows for the grant lifetime. Management stores per-cohort monotonic deadlines with the volatile lease rows; the relay distinguishes new flow admission from existing flow rechecks. Multiple tabs share the same deadlines. An authenticated, live tab can explicitly renew both enabled windows for 60 seconds; heartbeats never renew them. Existing flows are bound to their grant cohort and cannot be revived by a new grant. On actual socket open/close, the relay sends a compact event to Management, which retains only active socket summaries indexed by stream, IP and cohort. The browser receives these summaries with its existing heartbeat; no additional poller or per-packet reporting is required. Closing the tab requests revocation. A network drop, suspended tab or blocked beacon can delay expiration until the configured timeout.

### Dashboard traffic

Angie records management traffic under the admin scope, including requests through a dedicated console hostname. Ruby-Management reads the temporary Angie events and saves hourly aggregates for HTTP history. One scoped query supplies the summary and the [request, sent and received charts](monitoring.md#http-history-by-host). Stream portal requests appear in the summary. Ruby-Relay reports TCP and UDP transfers separately. Opening the history does not read archived access files.

## Data model

Store uses integer keys and JSON documents in the records table. Identity tickets, challenges, OTP replay protection, recovery codes, API tokens, stream grants, failed attempt counters and feed snapshots have dedicated tables. References are validated at write time. Linked accounts, lists and certificates must be detached before removal.

| Object | References and constraints |
| --- | --- |
| Management user | May be administrator or appear in manager_ids on hosts and streams. No application password lookup uses this store |
| Application user list | Local accounts only. Each member belongs to exactly one list. A username may recur across lists |
| Host or stream | Assigns managers and user lists separately. References allow, deny, full bypass and OTP-only exemption lists |
| Network list | IP, network, DNS, country, feed or combination. Combined lists reject cycles |
| Settings | Global block references, trusted proxies, GeoIP source, management TLS selection, default site and HTTP directives |
| Lock | Global, management or per-resource scope. Only scoped soft lock removal is delegated |
| Revision | Encrypted previous service record. Restore revalidates references, configuration and access settings |

## Extension points

Use [DNS adapters](certificates.md) for new providers and the [management API](api.md) for automation. Angie changes belong in the settings or host editor. Configuration generation, validation, activation and failed reload recovery are described in [routing](proxy.md).

## Docker Hub releases

Published releases trigger the [Docker Hub workflow](dockerhub.md#publish-from-github). It uses native AMD64 and ARM64 runners and an isolated publication job. Private GHCR packages are optional and independent.

## Private release packages

Both `you-shall-not-pass` and `ysnp-base` must exist as private GHCR packages before publication. Grant the release repository write access under **Package settings → Manage Actions access** for each package. The release guard stops before the build if either visibility cannot be confirmed.

Do not initialize these packages using the public repository's Actions token. During initial creation GitHub can inherit the repository's public visibility. Initialize with a personal GHCR login or a dedicated private workflow and verify the resulting package visibility before uploading any project content.

## Container verification

Every push to main runs **rubytest**. It checks the application without building an image.
For a manual check or private GHCR publication, open **dockerbuild → Run workflow**
and select the release ref. The default checks AMD64 and emulated ARM64
without publishing. Select **Publish verified release images to private GHCR**
to publish from `main`, `develop` or a `vX.Y.Z` tag. The private release job
checks that the Buildx builder reports both platforms and first uploads
a private commit candidate tagged `sha-<commit>`. It reads the index
digest emitted by BuildKit and selects one Linux image digest per target
architecture. Each image must match the commit label, boot with an empty
volume, serve the setup form over HTTPS, deny anonymous scrapes, pass a
[monitoring](monitoring.md) check with a disposable token and exit cleanly on
SIGTERM. QEMU provides ARM64 execution on the AMD64 runner.

Only after both images pass does the workflow promote that same index to
`latest`, `develop` or the version tag. A failed candidate can remain
under its commit tag. The smoke check never prints the setup token.

### Optional local ARM64 check

Run with a Docker engine that supports ARM64, either natively or through
a registered emulator. From the repository root, build a single local
image and test it with the same script used by CI.

```sh
docker buildx build -f dockerbuild/Dockerfile --platform linux/arm64 --load -t gate:test-arm64 .
bash dockerbuild/test/docker_smoke.sh gate:test-arm64 linux/arm64
```

The script also accepts a preloaded image reference and an optional third
argument with the expected commit SHA. It uses a fresh anonymous volume,
an ephemeral loopback port and the disposable installation's self-signed
certificate. It removes the container and anonymous volume on exit. This
checks startup and shutdown. Test throughput on native hardware separately.

## Security hardening

An authentication retry budget is updated inline in the existing Ruby-Management authentication slots. It holds bounded network, account and service/stage counters, not a background timer. The stream child counts TCP and UDP flows jointly per stream and per IPv4 or IPv6 /64, including pending TCP connections. Counters are incremented on admission and decremented on close, not derived from access logs. Default limits are 112 per stream, 32 per client per stream and 384 overall, with four slots reserved for each less-active stream up to 96 shared reserve slots. More configured streams than the reserve budget can cover do not have a guaranteed reservation. The console retains the live browser information and one-minute grant modes. Configuration changes preserve the existing relay process boundary.

A separate GitHub Actions job signs each successful main push after rubytest and publishes its manifest to `update-signatures`. The image stores the public Ed25519 verification key at `/etc/ysnp-update-signing.pub` outside the writable app directory. The isolated updater can read it but cannot write it. Application staging and activation independently verify the signed SHA-256 manifest, with the original Git blob and build-gate checks retained. No gem, Ruby or Angie emergency update is pinned by this signature.
