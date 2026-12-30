---
aliases:
  - "Rust component preview"
tags:
  - ysnp/development
  - ysnp/migration
---

# Rust component preview

[Handbook](README.md) · [Existing migration guide](migration.md) · [Access policies](access.md)

The `rust-dev` image builds separate programs under `/usr/local/bin`. The update console is separate from application sign-in. The console does not yet supply the policy decisions, certificate workflows or stream grants described below. The preview does not start the portal, certificate broker or relay as an integrated gateway. Keep it isolated from production traffic and production data.

## Try a read-only NPM preview

Use a **trusted offline SQLite backup** from Nginx Proxy Manager. Put exactly one regular file at `database.sqlite` or `data/database.sqlite` inside a dedicated snapshot directory. Exclude signing keys, certificate files, scripts and unrelated backups. If SQLite sidecars exist, make a consistent backup again. Never remove a live journal or WAL to satisfy the check.

Set `SNAPSHOT` to the absolute path of the dedicated directory and `RUST_PREVIEW_IMAGE` to a locally built preview image. This command runs only the importer, with networking disabled, no destination volume and a read-only snapshot.

```sh
docker run --rm --pull=never --network none --read-only \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --mount "type=bind,src=${SNAPSHOT:?Set the snapshot directory},dst=/migration,readonly" \
  --entrypoint /usr/local/bin/ysnp-migrate \
  "${RUST_PREVIEW_IMAGE:?Set the local preview image}" preview
```

The report contains a SHA-256 snapshot identifier, counts, service and certificate inventories, warnings and a recognized default-site choice. Keep reports private. They can identify services and domains. Preview does not create a destination database or check conflicts against an existing installation.

### Staging on a disposable copy

1. Stop all writers before copying a test installation. Verify its backup and retain the original separately. Use an **independent, disposable copy** of the entire data directory, including `gate.sqlite` and its matching `master.key`. Keep that directory outside the source snapshot.
2. Review the report and use the exact 64-character `snapshot` digest. The write command is `ysnp-migrate import SNAPSHOT_SHA256`. For an isolated trial, keep the same image, entry point and read-only source as above, add only the disposable copy as a writable mount at `/data`, and replace `preview` with `import` and the digest. Never mount the live volume.
3. Inspect the returned report. Only the write pass compares names, domains and stream ports against the destination. Discard the test copy after evaluation. There is no automatic undo or production cutover.

The importer checks SQLite integrity, the destination key and encrypted metrics credential, and requires an enabled administrator. It takes the offline lock, stages records in one transaction, checks the source again before commit and rejects a repeated snapshot. A matching digest binds the reviewed SQLite bytes. It does not authenticate their origin.

### What crosses the boundary

- Hosts, redirects, dead hosts and streams start disabled and blocked for review. Literal custom paths can inherit a policy or reference a different list. An unresolved location override stays blocked. Unsafe or duplicate paths and unresolved host ACLs abort the import.
- Ordered IP rules become disjoint ranges. IPv4-mapped addresses do not create an extra IPv4 grant. Basic credentials remain separate across lists. Imported local user lists start disabled. Ambiguous credentials within a list abort the transaction.
- Management accounts start disabled without administrator or service grants. Source permissions and roles are review metadata. Supported bcrypt hashes are retained. Other passwords require reset. Valid enabled TOTP secrets are encrypted with the destination key. Review re-enrollment warnings.
- TLS entries become plans linked to affected services. Recorded names are compared with hostnames, including single-label wildcards. **No PEM pair is read, verified or installed.** Assign and verify replacement certificates separately.
- Free-form proxy directives, scripts, DNS credentials, old sessions and API tokens are excluded. Review client IP trust and any original routing restrictions before recreating them. Audit import keeps selected action fields and omits raw metadata. Timestamps without a zone are interpreted as UTC. Global default-site settings remain unchanged.

## Private worker interfaces

These workers require a launcher and trusted management peers. Do not publish their sockets, substitute an always-allow responder or point their control channels at Angie.

### Browser portal · `ysnp-portal`

Each unprivileged worker expects a private Unix SCGI listener on file descriptor 3 and a connected management socket on descriptor 4. Landlock denies filesystem access after initialization. The syscall filter limits the worker to handling inherited connections and processing requests. Forms and local assets are compiled into the binary.

The worker validates bounded HTTPS SCGI metadata, scope, form fields, CSRF, submitted origins and sealed credential envelopes. It passes a limited request to management and renders its response. The form routes support `/_gate/` and the outer `/_access/` prefix. There is a manual key entry screen for TOTP enrollment. An unavailable or malformed management response stops the worker without replaying the submission.

**Remaining work** includes management-side challenge issuance and decryption, identity checks, limits, session and access decisions, browser grants and a launcher for the isolated workers. A rendered login form alone cannot protect a host.

### HTTP-01 broker · `ysnp-certificates`

The broker accepts proof registrations on `/run/ysnp/certificates.sock` from its own unprivileged UID. Angie UID 100 has a separate delivery endpoint at `/opt/angie/run/certificates/http01.sock` outside the jail, visible inside as `/run/certificates/http01.sock` if provisioned. The launcher must prepare trusted parent directories and handle stale sockets.

A proof lives in memory for up to 300 seconds or until its owning control connection closes. Only an exact GET or HEAD challenge lookup can return it. The hostname is case-insensitive and the token is case-sensitive. A miss returns internal status 461 only when Angie explicitly signals passthrough. Otherwise it returns 403. Malformed requests return 404. The broker never contacts the backend itself.

The local probe compares a random proof through the loopback HTTP listener. It cannot verify public DNS or internet reachability. Work and restart reservations exclude one another only when callers participate.

**Remaining work** includes Angie routing that supplies trusted headers and handles 461, global policy integration, lifecycle and restart coordination, ACME issuance and renewal, DNS adapters and private-key storage. The broker alone cannot prevent an external container restart.

### TCP and UDP relay · `ysnp-relay`

The unprivileged relay expects a wake descriptor on standard input and a private management connection on descriptor 3. Management supplies versioned routes, permission-check timing and decisions. Configured listeners bind all IPv4 interfaces and, unless `NRG_IPV6=0`, IPv6 interfaces. Keep tests in an isolated network namespace.

New TCP connections and UDP associations require an explicit grant. The relay rechecks live grants periodically and on policy changes, closes changed or revoked flows and exits on management channel loss. The combined capacity is 384 flows. Per-service and per-client limits share a reserve for other streams. IPv6 clients are grouped by /64. Browser-granted flows report connection details to management.

**Remaining work** includes the management policy and browser heartbeat service, shared-IP admission windows, stream configuration and TLS socket provisioning. Anyone sharing an authorized public IP may be able to open a connection during its admission window.

## Local checks

From the repository root, run these checks with the locked Rust dependencies.

```sh
cd rust
cargo test --locked --release --lib npm
cargo test --locked --release --bin ysnp-portal --bin ysnp-certificates --bin ysnp-relay
```

The tests use temporary databases, private socket pairs and loopback traffic. They cover component behavior with test peers. End-to-end authorization, public HTTP-01, real certificate issuance and production migration remain separate verification tasks.
