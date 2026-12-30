---
aliases:
  - "Rust component preview"
tags:
  - ysnp/development
  - ysnp/migration
---

# Rust component preview

[Handbook](README.md) · [Rust installation and updates](rust-migration.md) · [NPM migration](migration.md) · [Access policies](access.md)

> [!WARNING]
> Use a disposable Linux test environment. Keep the existing gateway running. The Rust preview supports a subset of saved routes on **container or Docker host loopback**. Never expose the test listeners publicly, point production DNS at them or mount live data.

## What starts

The image contains five Rust programs. The console and application gateway run as separate processes of the same executable.

| Program | Role in the preview |
| --- | --- |
| `ysnp-supervisor` | Starts and monitors the workers, brokers operations and verifies signed updates. A separate restricted process checks the configuration and guards Angie. |
| `ysnp-management` | Handles NPM migration, prepares the snapshot, serves the HTTPS console as UID 110 and handles application access decisions in a separate gateway as UID 111. A dedicated metrics process runs as UID 114. |
| `ysnp-certificates` | Runs the in-memory HTTP-01 proof broker and local probe as UID 112. |
| `ysnp-public` | Renders browser sign-in pages as UID 113 when a supported GUI host needs them. |
| `ysnp-relay` | Handles TCP and UDP when the gateway has eligible static stream routes. |

By default Compose publishes only the management console at **https://127.0.0.1:8181**. The private Angie health check uses port 19081. HTTP tests use 19080 and HTTPS tests use 19443 on container loopback. The default `YSNP_RUST_ROUTING=0` leaves saved services inactive. The local HTTP-01 probe works without a mounted database.

**Hosts**, **Streams**, **Certificates** and **Inventory** show a read-only snapshot. **Overview** adds live Angie samples and the earliest saved certificate deadlines. Counts cover all records. The service tables show up to 100 rows each. Enabled services and saved sign-in locks are database counts, not live traffic or current preview locks. **Migration check** explains which active IDs qualify for loopback testing. A successful report can include exclusions. It does not check connectivity or prove a production migration is safe.

## Start with synthetic data

From the repository root on a dedicated Linux test host with Cargo installed, create a private fixture outside the checkout. The example takes one new directory path and an optional `--admin` switch. It refuses to reuse an existing directory. The host command builds a test helper. The runtime image contains no compiler.

```sh
test_root=$(mktemp -d) || exit 1
cargo run --manifest-path rust/Cargo.toml --locked --release --example gateway_fixture -- "$test_root/data" || exit 1
YSNP_RUST_ROUTING=1 ./install.sh --data "$test_root/data"
```

The fixture contains 21 synthetic records, two local application lists, fresh encrypted test data and a new self-signed identity for `tls.test`. **Its demo password and both TOTP test factors are public.** The default fixture contains no management account. Use the [console code procedure](rust-migration.md#open-updates). Keep the directory while the preview uses it. Never reuse its credentials, keys or certificate.

| Fixture | Expected behavior with the corresponding local probe running |
| --- | --- |
| `proxy.test`, `deny.test` | Forward an allowed HTTP request and keep a denied request away from the backend. |
| `basic.test`, `gui.test`, `otp.test`, `code.test` | Exercise Basic, sealed browser login, browser login with a mandatory second factor and TOTP-only sign-in. |
| `ws.test`, `tls.test` | Exercise a classic WebSocket upgrade and an assigned TLS identity with HTTP/3 disabled and HSTS including subdomains. |
| `h1.test`, `h2.test`, `h3.test` | Use a separate reporting origin on port 20143 in the isolated protocol test below. |
| `unsupported.test` | Exclude the TOTP-only host with no keys and report the missing enrollment. |
| TCP 20011 and UDP 20012 | Forward loopback traffic to the test echo servers on 20001 and 20002. |

The fixture creates data only. It never starts backend servers. Run the probes in the same disposable runtime environment as the gateway. In mode 1 a request from the Docker host's own loopback cannot reach the internal listeners.

For the local administrator rehearsal, append `--admin` after a fresh directory name. This adds user `alice` with the public example password and RFC test authenticator in [admin_probe.rs](../rust/examples/admin_probe.rs). The invalid TOTP test host is inactive so the strict plan can pass. Use only a disposable VM disconnected from other networks. Never use public example credentials on a shared host.

### Test both HTTP connections in an isolated VM

The [protocol test configuration](../dockerbuild/rust-probe/protocols.conf) is only for a disposable VM with no external interfaces. It is not part of the deployed image. Use the generated test data and the same network namespace as the private routes. Never use a real certificate or add test trust to a host operating system.

1. Before making the disposable Angie filesystem read-only, append the fixture's `certificates/live/tls.test--12/fullchain.pem` to the **VM's temporary jail copy** of `/etc/ssl/certs/ca-certificates.crt`. Start the normal isolated gateway with routing enabled. Keep the synthetic key and the original data directory outside the jail.
2. In the disposable VM, run a second test-only Angie process outside the jail with `angie-debug -e stderr -c /tmp/protocols.conf`. It reads the generated gateway certificate for verification. The process serves as both client and reporting origin. The test only uses loopback. The reporting origin listens for TCP and UDP on port 20143.
3. Request `http://127.0.0.1:20100/h1`, then `/h2` and `/h3`. The client sends each request over the matching TLS protocol to the private gateway on port 19443. The generated host routes in turn use their fixed upstream HTTP version and verify the origin name `tls.test`. Check the **response body** from the origin for `HTTP/1.1`, `HTTP/2.0` and `HTTP/3.0` respectively. A successful response over QUIC exercises transfer beyond configuration syntax and Alt-Svc advertisement.
4. Stop the test process and discard the VM and its test trust. This test does not cover browser negotiation, public networks or third-party upstreams.

## NPM import in management

Mount the source using `--migration DIR` and use **Operations → NPM import** with a saved administrator. **Check source and preview** reads the source without staging changes. Review counts, service names, certificate references and notices. Only a managed installation accepts writes. To import, provide a fresh local confirmation code. The exact snapshot digest is checked again. Import keeps services and users disabled. The last 20 reports are available for review. The page shows the first 100 rows in each section. The offline command returns the entire report.

## Try a read-only NPM preview

Use a **trusted offline SQLite backup** from Nginx Proxy Manager. Put exactly one regular file at `database.sqlite` or `data/database.sqlite` inside a dedicated snapshot directory. Exclude signing keys, certificate files, scripts and unrelated backups. If SQLite sidecars exist, make a consistent backup again. Never remove a live journal or WAL to satisfy the check.

Set `SNAPSHOT` to the absolute path of the dedicated directory and `RUST_PREVIEW_IMAGE` to a locally built preview image. This command runs only the importer, with networking disabled, no destination volume and a read-only snapshot.

```sh
docker run --rm --pull=never --network none --read-only \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --mount "type=bind,src=${SNAPSHOT:?Set the snapshot directory},dst=/migration,readonly" \
  --entrypoint /usr/local/bin/ysnp-management \
  "${RUST_PREVIEW_IMAGE:?Set the local preview image}" migrate preview
```

The report contains a SHA-256 snapshot identifier, counts, service and certificate inventories, warnings and a recognized default-site choice. Keep reports private. They can identify services and domains. Preview does not create a destination database or check conflicts against an existing installation.

### Staging on a disposable copy

1. Stop all writers before copying a test installation. Verify its backup and retain the original separately. Use an **independent, disposable copy** of the entire data directory, including `gate.sqlite` and its matching `master.key`. Keep that directory outside the source snapshot.
2. Review the report and use the exact 64-character `snapshot` digest. The write command is `ysnp-management migrate import SNAPSHOT_SHA256`. For an isolated trial, keep the same image, entry point and read-only source as above, add only the disposable copy as a writable mount at `/data`, and replace `migrate preview` with `migrate import` and the digest. Never mount the live volume.
3. Inspect the returned report. Only the write pass compares names, domains and stream ports against the destination. Discard the test copy after evaluation. There is no automatic undo or production cutover.

The importer checks SQLite integrity, the destination key and encrypted metrics credential, and requires an enabled administrator. It takes the offline lock, stages records in one transaction, checks the source again before commit and rejects a repeated snapshot. A matching digest binds the reviewed SQLite bytes. It does not authenticate their origin.

### What crosses the boundary

- Hosts, redirects, dead hosts and streams start disabled and blocked for review. Literal custom paths can inherit a policy or reference a different list. An unresolved location override stays blocked. Unsafe or duplicate paths and unresolved host ACLs abort the import.
- Ordered IP rules become disjoint ranges. IPv4-mapped addresses do not create an extra IPv4 grant. Basic credentials remain separate across lists. Imported local user lists start disabled. Ambiguous credentials within a list abort the transaction.
- Management accounts start disabled without administrator or service grants. Source permissions and roles are review metadata. Supported bcrypt hashes are retained. Other passwords require reset. Valid enabled TOTP secrets are encrypted with the destination key. Review re-enrollment warnings.
- TLS entries become plans linked to affected services. Recorded names are compared with hostnames, including single-label wildcards. **No PEM pair is read, verified or installed.** Assign and verify replacement certificates separately.
- Free-form proxy directives, scripts, DNS credentials, old sessions and API tokens are excluded. Review client IP trust and any original routing restrictions before recreating them. Audit import keeps selected action fields and omits raw metadata. Timestamps without a zone are interpreted as UTC. Global default-site settings remain unchanged.

## Private routing and worker interfaces

### HTTP and TLS

At startup the gateway reads the mounted snapshot, prepares private configuration and checks it with Angie before serving requests. Unsupported individual routes can be omitted. Ambiguous hostnames, conflicting listeners or a missing selected certificate can block startup. Inspect **Migration check** with routing disabled first when evaluating an existing backup.

Destinations accept IP addresses or validated DNS names. At startup each DNS name resolves to one address, with the original name retained for certificate verification unless the administrator supplied a different expected name. The resolver ignores loopback, link-local, multicast, unspecified and broadcast answers. DNS failover needs a fresh configuration. If the second rendering no longer matches, the service refuses to start.

Plain HTTP uses HTTP/1.1. HTTPS can select HTTP/1.1, HTTP/2 or HTTP/3. Classic WebSocket upgrades use HTTP/1.1. A verified HTTPS origin can use the system trust store or a saved bundle of up to 16 CA certificates and 64 KiB. Only an explicit saved verification opt-out with the insecure acknowledgement disables verification. This exposes the primary connection to impersonation. Secondary HTTPS destinations always require system trust and a DNS name.

Supported maintenance and offline rules can serve a neutral response, a static HTML page or an alternate target. Access checks still apply before showing maintenance content. The startup helper deduplicates custom pages and CA bundles by digest. Angie reads only the resulting files alongside the generated configuration. Numeric keepalive pools are bounded and apply only to compatible plain HTTP/1.1 destinations. Anonymous single-label wildcards must be unambiguous even against disabled hosts. Custom directives, locations, authenticated wildcards, response caches and dynamic feeds remain unavailable.

A saved certificate is checked against its assigned names and matching private key. The startup helper copies the selected pair into restricted configuration tmpfs. Angie cannot read the original data directory. Hosts without an assigned certificate use the temporary test identity. When enabled, HSTS uses a one-year lifetime and optionally covers subdomains. Do not visit a real hostname with this test setup. A browser can remember HSTS after you stop the test.

Ordinary application cookies pass directly through Angie. If a browser includes a gateway cookie, the private access check removes the gateway session and CSRF cookies before sending application cookies to the backend. Other application cookies such as `__Host-app` retain their names and values. The test rejects unexpected internal headers at the backend. Malformed or oversized mixed headers can be dropped or denied.

### Browser portal

The launcher gives the portal a private Unix SCGI listener on descriptor 3 and a decision channel on descriptor 4. The worker validates HTTPS metadata, form fields, CSRF, origins and sealed envelopes. Landlock and seccomp restrict it after initialization. The gateway checks policy, opens the one-use envelope, verifies local application credentials and manages scoped sessions. The management console uses separate one-time codes.

The preview supports existing enrolled TOTP factors on eligible GUI hosts. Test password-only, mandatory second factor and TOTP-only flows separately. TOTP-only hosts accept up to 64 configured keys, counting disabled keys towards the cap. A missing or invalid active key set cannot authorize a request. The form accepts a single six-digit code and has no username or persistent sign-in option. A failed code starts a five-second wait. Five consecutive failures create a persistent address lock. Pending verification cannot authorize a backend request. A gateway restart ends browser sessions. Full account setup, password changes, factor enrollment, recovery and browser-authorized streams remain migration work.

### HTTP-01 broker

Angie sends matching challenge requests to `/run/certificates/http01.sock` inside its jail. Only the separate control socket at `/run/ysnp/certificates.sock` can register proofs. A proof lives in memory for up to 300 seconds or until its owning connection closes. Exact GET and HEAD requests match a case-insensitive hostname and case-sensitive token. A local proof takes priority. For a miss on a passthrough-enabled route, Angie handles the internal 461 response by contacting the configured HTTP destination without forwarding client cookies or credentials. A miss without passthrough is denied.

Run this check from the checkout with a running preview. It registers a random proof and retrieves it through Angie on loopback.

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 112:112 angie /usr/local/bin/ysnp-management http01 probe.test
```

The check cannot verify public DNS, firewall rules or internet reachability. ACME issuance, renewal, DNS provider adapters and full restart coordination remain incomplete. An external container restart can interrupt a probe.

### TCP and UDP relay

The gateway launches the relay with `YSNP_LOOPBACK_ONLY=1`, a wake descriptor on standard input and a private decision channel on descriptor 3. Eligible streams use an IP or a startup-resolved DNS destination and explicit `login=none`. Static allow and deny lists, combined networks, defaults, conflict ordering and global rules apply. Even an IP exemption cannot replace a required live browser grant. Reserved ports, including ports below 1024, are excluded. Do not start a standalone relay to bypass these restrictions.

The relay checks new TCP connections and UDP associations and rechecks permissions periodically. Loss of the control channel stops the relay. The shared capacity is 384 flows with per-service and per-client limits. Browser grants, shared-IP admission windows, stream TLS termination and live policy editing are unavailable in this preview.

## Local checks

Run the following from the repository root. Cargo tests compile and run the test harnesses. They do not execute the integration probes' main functions.

```sh
cargo test --manifest-path rust/Cargo.toml --locked --release --all-targets
sh dockerbuild/test/compose_scripts.sh
```

For a separate disposable Docker smoke test, use a host with Docker, Compose, Buildx and Python 3. It builds a fresh image without host ports or data binds and checks startup, readiness, HTTP-01, update status, runtime files and code issuance. Exit 77 means Docker was unavailable.

```sh
sh dockerbuild/test/rust_preview.sh --run
```

### Integration probes

The [Rust examples](../rust/examples) are development tools. Build them on the test host for the target architecture. Run them sequentially in a disposable VM with the matching runtime filesystem and loopback network. They are absent from the shipped runtime image. Do not relax the production isolation settings to install them.

| Example | What to check |
| --- | --- |
| `gateway_fixture NEW_DIRECTORY` | Creates the synthetic dataset above. Its unit tests check permissions, encrypted data, TLS name matching and refusal to reuse a directory. |
| `gateway_fixture NEW_DIRECTORY --admin`, `admin_probe` | Use a separate fixture with a disposable enabled administrator and TOTP. The invalid TOTP test host is inactive for strict validation. Run the probe as UID 110 to check password, second factor, dashboard, one-time confirmation and logout. |
| `metrics_probe < NEW_DIRECTORY/metrics-probe.token` | Only in the isolated VM. Enable metrics on the synthetic fixture and run after the gateway probe. Check denials and authenticated protocol, latency and certificate samples. The generated test token file has mode 0600. Remove it with the fixture. |
| `gateway_probe` | Starts temporary test backends and checks TCP, UDP, proxy denial, Basic credential stripping, HTTP-01 passthrough and invalid requests, WebSocket echo, the saved TLS identity and HTTP/3 advertisement. |
| `browser_probe`, `browser_probe --otp`, `browser_probe --code-only` | Run sequentially on port 20005. Check sealed login, session cookies, application cookie preservation, logout and both TOTP modes. Wait for a new code interval before repeating a successful TOTP run. |
| `console` | Exercises HTTPS sign-in, cached inventory, console logs and locks, channel changes, replay rejection and logout. Use a disposable console volume because the probe changes the saved channel. |
| `jail`, `upload` | Require dedicated isolation and upload test setups. The upload probe expects special Angie routes and a free port 19082. |

The probes do not establish production parity. Public routing, the full administrative editor and API, live monitoring, backup and restore, and the remaining authentication and certificate workflows still need end-to-end verification.
