---
aliases:
  - "Architecture and data boundaries"
tags:
  - ysnp/setup
---

# Architecture and data boundaries

[Handbook](README.md) · [Rust components](rust-components.md) · [Installation](rust-migration.md) · [Authentication](auth.md)

The Compose service `ysnp` runs Angie OSS and five Rust executables in one container. Each executable can serve several roles. A process listing can therefore show more than five entries. The compiler and BuildKit run only while building the image.

[![Network paths, process roles and Landlock boundaries in ysnp](architecture.svg)](architecture.svg)

## Runtime

### Startup and supervision

The image entrypoint is `ysnp-supervisor launch run`. PID 1 enforces Landlock, verifies the selected application and Angie version, obtains the installation lock, checks the database and matching master key and prepares the private service sockets. It validates generated routes with `angie -t` before exposing them. It owns the startup and restart sequence, child reaping, signal forwarding and pending restore or update decisions.

The image contains no shell, general-purpose web server for management, writable application mount or Docker socket. Use [the operator commands](../README.md#operator-commands) for initial enrollment, process health, isolation and offline access recovery.

### Filesystem access

The [Compose policy](../compose.yaml) drops all capabilities before adding the small set needed for the supervisor, identity changes, privileged ports, chroot and cross-UID data access. `no-new-privileges` is mandatory. The filesystem is read-only except for explicitly writable mounts. Landlock ABI 3 or later and seccomp user notification must work on the host.

- The supervisor installs [an inherited filesystem policy](../rust/src/isolation.rs). It can access managed data, selected update slots, system trust material, the Angie jail and private runtime paths. Data files cannot be executed. Management displays the installed ABI under **Settings → Security**.
- Root helpers can use `DAC_OVERRIDE` for a trusted bind mount owned by a different host UID. There is no `CHOWN` capability. The service keeps existing host directory ownership, modes and ACLs. Filesystem protections on the host still matter. Any host process with access to the master key and database may recover secrets or alter the installation.
- Network-facing workers change identities, drop the root data-access capability and narrow their file access. Angie runs inside a second root. Its view contains the approved binary, module, libraries, validated configuration, active TLS material, sockets, logs and buffers. It cannot open the installation database, backup archive or update credentials.
- Public uses UID 115 for the console and UID 113 for application sign-in. The private management service uses UID 110. Short-lived helpers perform authorized database operations over private channels. The access gateway and relay use UID 111. HTTP-01 uses UID 112 and monitoring UID 114. These identities are internal to the container. Host directory ownership stays unchanged.
- Console and gateway runtime stores use separate Docker volumes. Generated configuration, sockets, buffers, routing tables and transient jobs have dedicated tmpfs mounts. Do not mount an arbitrary host directory over these paths.

### Storage

Only the supervisor can open [local backups](backup.md). It verifies new archives before publishing them or pruning older scheduled copies. The other processes inherit a Landlock policy before execution with no grant on the data directory as a whole. Database writers share individual files pinned by the supervisor’s WAL connection.

The writable installation lives at `/data`. Preserve `gate.sqlite`, `master.key`, certificates, backups and hidden files together. The key must match the database. Keep one writer for the entire installation. The existing `.offline.lock` coordinates the running service with recovery, backup and import commands. Never delete that lock to force concurrent access.

The optional `/migration` mount is a **read-only NPM snapshot**. Existing installations are opened directly at `/data`. No copy to `/migration` is needed for them. The [migration guide](rust-migration.md#use-existing-data) explains how to preserve a bind or named volume.

The `updates` volume stores verified release selections separately from application data. The console and gateway volumes hold private service state. A [data backup](backup.md) cannot replace the Docker image, Compose files or external secret files. Keep those deployment details separately.

## Request path

### HTTP-01 on port 80

Angie sends eligible HTTP-01 requests to the private responder. An exact active token for the selected hostname takes precedence over global access rules. An enabled device passthrough can handle a missing proof for the matching host. No other request inherits this exception. Proof values stay in memory and must never appear in logs. See [certificate routing](certificates.md#test-http-01-routing).

### Application requests

1. Angie selects a host and normalizes the route, including any [custom location](locations.md). Client protocol and [upstream HTTP version](proxy.md#upstream-http-version) are separate choices.
2. An internal request asks the Rust gateway to evaluate the server-selected policy. The effective client address depends on the trusted proxy settings. Global blocks, list rules, locks, exceptions and any required credentials are checked before proxying.
3. On success Angie forwards the request under the configured upstream TLS, header, path and timeout rules. On denial the configured block response or sign-in flow applies. Redirects, HTTPS upgrades, maintenance pages and the default host are also subject to policy.
4. The access and monitoring services publish bounded summaries and authorized [logs](monitoring.md). Managers see only assigned resources.

### Host and stream portal

`ysnp-public` renders the public sign-in and stream pages. It receives limited requests on private channels and has no direct access to the management database. The gateway authenticates application members against explicit local lists. Administrators and managers receive no application access by virtue of their management roles.

### Browser sign-in

Angie terminates HTTPS on port 81 and the [management host](proxy.md#local-management-console). The supervisor creates two Unix sockets on private tmpfs. The [Public console process](../rust/src/bin/ysnp-public/console.rs) inherits `auth.sock` and [Management](../rust/src/bin/ysnp-management/ingress.rs) inherits `http.sock`. Both check the peer credentials of the Angie worker. Public has no database, broker, filesystem or outbound socket access. The application sign-in process receives no console channel.

1. On a management host, Angie first checks the host policy. On both entry points, `auth_request` sends the method, request URI, host, client address inputs and management cookie pair to Public. The check omits the body, application cookies and API credentials. Public asks the private session authority for the current session state over an inherited socket pair.
2. Public renders [sign-in, setup and authenticator forms](../rust/src/bin/ysnp-public/signin.rs). Management validates the sealed submission, account, network policy and factors. Initial setup requires the one-time token on port 81.
3. After sign-in, Public generates a random 256-bit key per request. It registers a digest over the private channel and sends the key to Angie in the internal check response. Angie overwrites any client-supplied key and passes the request directly to Management. Management consumes the grant once, within ten seconds, and verifies the session, client address, entry point, hostname, method and URI including the query. It checks permissions again before acting. A pending second factor grants no console access. A forced password change limits access to the account flow.
4. The [API](api.md) requires the same browser session on port 81 and matching API credentials. Port 82 remains independent. No management service listens on an alternate HTTP port in live mode.

### Failed sign-ins

Angie uses `auth_delay` for the five-second wait. For host, stream and console forms including port 81, Public saves the failed response under Angie's request ID and immediately closes the upstream connection. Angie intercepts the private status 470, applies the delay and fetches the response once, without the original cookies, headers or form body. Each Public process can hold 64 such responses. If a response is missing or expired, Angie returns HTTP 503 after the delay.

Authenticated API token requests go directly to Management. The isolated preview terminates TLS in Public. Each of these two paths holds up to 64 pending replies and uses a private channel for slot numbers and completion signals. Management makes a fixed request to Angie's loopback listener for each slot. Angie releases the reply after the same delay. No credentials or TLS keys travel over this channel. If all slots are occupied or Angie cannot confirm completion, the service closes the connection.

### On-demand stream process

`ysnp-relay` handles TCP and UDP forwarding. Authenticated streams require a live browser grant. A tab renews its authorization, and expiry or revocation terminates access. A grant is tied to a source address. Everyone sharing the same public IP may be able to use it while it is active. Review [stream policy](proxy.md#tcp-and-udp) before exposing any listener.

An isolated stream edit updates listeners and grants through the private relay channel. Raw TCP and UDP access events go directly to the log receiver. Only browser sign-in pages and TCP TLS termination need corresponding Angie routes. If you disable the last active stream, an already running relay can sleep with no public sockets until a new configuration arrives.

## Operations

Use [monitoring](monitoring.md) for traffic and resource history, [updates](updates.md) for service controls, [backups](backup.md) for recovery points and [offline recovery](recovery.md) for lockout. Inspect a boot failure in a private terminal. Do not disable the sandbox, loosen mount permissions or publish service logs to diagnose it.
