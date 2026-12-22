# Architecture and data boundaries

## Runtime

The [Dockerfile](../dockerbuild/Dockerfile) copies /usr/local from `ruby:trixie` into Nginx stable on Debian Trixie. A temporary stage compiles the headers-more filter using the matching Nginx package source. Stream support is built into this Nginx binary. Startup runs [prepare-gems](../app/bin/prepare-gems) under an exclusive cache lock before the application starts. The cache at /app/gems holds executable code and must be trusted.

[bin/boot](../app/bin/boot) acquires the exclusive storage lock, checks the RAM buffer location and runs `nginx -t` on the previous generated configuration. When available, NGINX starts with this configuration before Bundler verification. New requests requiring authorization fail closed until Puma is ready. On first installation or when validation fails, the application generates and validates a fresh configuration first.

The boot process passes the lock, NGINX child and diagnostic pipe across exec to [bin/start](../app/bin/start). It prepares the schema, default certificate and runtime sockets. An unchanged configuration reuses the running NGINX workers. A changed configuration goes through the normal validation and reload checks. Compatible gem updates start in the background after the services come up. [Service controls](updates.md#service-controls) can replace either runtime independently. An Nginx master and threaded Puma server share the container. The optional Ruby-Relay process owns stream ports. Separate threads schedule certificate work, feed refresh, backups and log retention. The supervisor exits if a critical server stops. Use one replica per data directory. Two long-lived Ruby processes divide management and portal rendering. The Puma process alone owns form challenges, login concurrency controls and boot-bound sessions.

Ruby-Public waits on a pipe. Ruby-Management sends the page type, step and flags only when rendering a portal page and substitutes sensitive values after rendering. There is no periodic configuration sync. NGINX sends access subrequests directly to management and reloads validated configuration on changes. Docker checks process presence in `/proc` every 30 seconds. Monitoring separately samples NGINX status every three seconds while enabled.

### Host and stream portal

The supervisor starts [bin/portal](../app/bin/portal) with a fresh Ruby interpreter before opening SQLite on initial startup. Replacement processes also start with a clean environment and unrelated descriptors closed. The image build compiles the four ERB templates into Ruby source. A source checkout compiles them on startup instead. The child runs with `--disable=all`, explicitly loads Fiddle for seccomp, uses a 1 MiB native stack limit and talks only over two inherited pipes. It receives a page type, a stage and fixed display flags. It has no Rack server, published port, configuration, record IDs or request data. The parent escapes and inserts dynamic values once after rendering, including CSRF fields, enrollment details, recovery codes and stream information. Login decisions, redirects, Basic checks, HTTP parsing, cookies and all credential operations remain in Puma. Static assets and heartbeat requests need no rendering round trip.

Both processes run as UID 0 in the same container. After trusted initialization the portal installs a Linux seccomp allowlist across its threads and checks that opening a file fails before becoming ready. File opens, network sockets and spawning other processes are excluded. This does not isolate a compromised parent or protect against modified startup code. The returned HTML is trusted presentation code. The only exception for foreign-architecture CI is the explicit ARM64 QEMU smoke command in dockerbuild/test/docker_smoke.sh, which skips the guest filter. Never use that test command for a deployment. Native deployments require the filter.

The parent bounds and serializes frames. A broken or stalled channel cannot fall back to management rendering. A template exception returns an empty error frame. The affected request receives a generic HTTP 503 and the renderer can accept the next request. If the child exits or the channel fails, management replaces the isolated renderer with fresh pipes and updates the monitored PID. Failed requests are never replayed. Repeated failures delay further attempts by 5, 10, 20, 40 and then 60 seconds. NGINX, sessions and the relay stay up during this recovery.

The management main thread blocks on a signal-aware queue for up to five seconds between supervision checks. Ruby-Public blocks until a request arrives on its pipe. Neither needs a separate idle loop. If management itself exits or an essential service such as Puma, NGINX or the relay supervisor thread terminates, the supplied Compose restart policy handles container recovery. A process presence check cannot detect an unresponsive thread.

### On-demand stream process

Ruby-Management waits for committed stream or settings changes. It starts [Ruby-Relay](../app/bin/relay) with `--disable=all` when at least one stream is enabled. Disabling or deleting the last enabled stream closes its listeners and stops the child. No stream process runs on a host-only installation.

Management sends only validated listener and destination fields, the monitoring flag and the review interval over a private Unix socket. It also signals configuration changes through a pipe. With no active flows or pending statistics the child sleeps in `IO.select` until a packet, connection or update arrives. Payload bytes stay in the relay. The management process decides on admission and periodic reauthorization, receives access events and merges traffic deltas. A control connection failure closes live sockets. Management retries unexpected exits with delays from one to thirty seconds. Clients must reconnect. Counters can lose the last unreported interval.

The relay uses a fresh interpreter with a minimal environment and no inherited application database descriptors. It runs under the same container UID and needs network access. The separate Ruby-Public seccomp restrictions remain unchanged. The optional relay is supervised internally and is outside the fixed Docker probe.

### Container health

The [native Docker health probe](../dockerbuild/healthcheck.c) reads only `/proc/<pid>/stat` and `/proc/<pid>/cmdline`. It looks for Ruby-Management (`bin/start`) and two live direct children, Ruby-Public (`/app/bin/portal`) and the NGINX master. A different Ruby job or an orphaned NGINX worker cannot stand in for these processes. Stopped, traced, zombie and dead processes fail the check. No sockets, HTTP requests, page renders, PID files or subprocesses are involved.

The interval is 30 seconds with a five-second timeout, five-minute startup grace period and three retries. Inspect the result with `docker compose ps`. This is a process presence check. It cannot detect a hung application, broken routing, dead workers under a surviving master, or an unreachable upstream. Startup, reload validation and optional status monitoring still use the private NGINX listener.

The static binary is installed at `/usr/local/bin/ysnp-healthcheck`. Rebuild and recreate the container to replace an older native probe. Mounting `/app` alone leaves the image binary unchanged. The private `/health` handler remains for compatibility with those images. Legacy images invoking [bin/healthcheck](../app/bin/healthcheck) use the Ruby process check after an application update.

### Storage

| Path | Purpose |
| --- | --- |
| /data/gate.sqlite | Sequel storage with SQLite WAL and indexed record kinds |
| /data/master.key | Installation encryption key. Loss prevents recovery of encrypted values |
| /data/nginx | Generated configuration, PID and private sockets |
| /tmp | Bounded tmpfs for request buffers and transient event data |
| /data/backups | Owner-only [online snapshots](backup.md) with a copy of the installation key. Protect the volume as a secret. |
| /data/run | Private Puma socket |
| /data/certificates | Named TLS key pair directories, local authority and ACME state |
| /data/acme | HTTP-01 challenges |
| /data/providers/dns | Operator-installed Ruby extensions |
| /data/country.mmdb | Optional country database |
| /migration | Optional read-only source snapshot |

The operating system account can read private keys. Encryption at rest for selected values protects a database copied without the key. An attacker with access to the full volume can obtain both. Preserve file permissions and encrypt off-host backups.

## Request path

Nginx supplies the trusted management, host or stream scope and the connection address via a private socket. Ruby applies trusted proxy rules, the global blocklist, locks, network decisions and login requirements. The protected backend receives filtered cookies. Form authentication state is scoped to the resource. Administrative assets are served only for authorized management sessions. The public form uses a small separate stylesheet and encrypted input script.

Each authenticated stream tab sends periodic HTTPS requests with its own random identifier. Only a verifier is stored. The relay checks expiration, session validity, membership and IP policy on each active review. Closing a tab sends a best-effort stop message. A network drop, suspended background tab or blocked beacon can delay closure until the configured timeout. The last matching grant controls access. A full network bypass or OTP-only exemption grants access without a browser session by design.

## Data model

Store uses integer keys and JSON documents in the records table. Identity tickets, challenges, OTP replay protection, recovery codes, API tokens, stream grants, failed attempt counters and feed snapshots have dedicated tables. References are validated at write time. Linked accounts, lists and certificates must be detached before removal.

| Object | References and constraints |
| --- | --- |
| Management user | May be administrator or appear in manager_ids on hosts and streams. No application password lookup uses this store |
| Application user list | Local or LDAPS. Each member belongs to exactly one list. A username may recur across lists |
| Host or stream | Assigns managers and user lists separately. References allow, deny, full bypass and OTP-only exemption lists |
| Network list | IP, network, DNS, country, feed or combination. Combined lists reject cycles |
| Settings | Global block references, trusted proxies, GeoIP source, management TLS selection, default site and HTTP directives |
| Lock | Global, management or per-resource scope. Only scoped soft lock removal is delegated |
| Revision | Encrypted previous service record. Restore revalidates references, configuration and access settings |

## Extension points

Use [DNS adapters](certificates.md) for new providers and the [management API](api.md) for automation. Nginx changes belong in the settings or host editor. Configuration generation, validation, activation and failed reload recovery are described in [routing](proxy.md).

## Private release packages

Both `you-shall-not-pass` and `ysnp-base` must exist as private GHCR packages before publication. Grant the release repository write access under **Package settings → Manage Actions access** for each package. The release guard stops before the build if either visibility cannot be confirmed.

Do not initialize these packages using the public repository's Actions token. During initial creation GitHub can inherit the repository's public visibility. Initialize with a personal GHCR login or a dedicated private workflow and verify the resulting package visibility before uploading any project content.

## Container verification

Every push to main runs **rubytest**. It checks the application without building an image.
At release time, open **dockerbuild → Run workflow**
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
