# YouShallNotPass release roadmap

The first stable release depends on the [NPM v2.17.1 acceptance matrix](docs/npm-feature-matrix.md). Its unchecked items remain open where a feature has local tests but still needs a side-by-side comparison. Track deliberate differences in authentication, permissions and privacy alongside the results.

## Implementation milestones · 2026-12-22

These checkboxes track implementation. The [compatibility matrix](docs/npm-feature-matrix.md) tracks independent comparisons against the reference.

- [x] **[Console](docs/console.md)** · Compact record dialogs, clickable rows, domain lists, searchable assignments, role checks and browser-local timestamps.
- [x] **[Monitoring](docs/monitoring.md)** · Nginx HTTP totals and per-host status classes, separate Ruby-Management and Ruby-Public CPU and RSS, container resources, TCP/UDP relay counters, and update availability. Dashboard polling runs every 10 seconds. RAM log reads default to 15 seconds.
- [x] **Diagnostics** · Text logs with optional auto-scroll, scoped access events and separate diagnostics for response buffering, configured open-file limits and exhausted worker slots.
- [x] **[Certificate requests](docs/certificates.md)** · Persistent ACME pause and resume, request log, DNS wait status, editable 60-second default timeout and changes during an active wait.
- [x] **[Application delivery](docs/updates.md)** · Default `./app:/app` mount, GitHub source selection, exact-commit test requirement, automatic `rubytest` on main and manually dispatched `dockerbuild`.
- [x] **Container maintenance controls** · Separate Ruby, NGINX and container restarts, saved configuration startup, background gem staging, restart notifications and manual NGINX updates via APT and Ruby image replacement instructions. End-to-end container verification remains below.

## Verified locally

| Check | Result | Remaining boundary |
| --- | --- | --- |
| Imported access policies | 3,276 matching decisions across 52 synthetic policies | Rehearse a complete installation and rollback |
| HTTP routing | 136 matching status and redirect responses across 34 reference fixtures | Verify custom directives and production traffic |
| Authentication and relay | Browser checks cover isolated user lists, OTP exceptions, stream grants and disconnects | Reproduce an intermittent TCP disconnect immediately after editing a stream. The unchanged rerun passed. |
| Gem maintenance | Local package source exercised upgrade, stale removal, dependency removal and failed resolution | Repeat with production RubyGems, native extensions and both image architectures |

## Available for evaluation

- **Management** runs on Puma behind Nginx, with local Tabler assets, HTTPS setup and form login, separate management roles, TOTP and recovery. Public responses suppress common server identifiers. Administrators can check GitHub for releases and tested main commits and prepare application updates for a container restart.
- **[HTTP routing](docs/proxy.md)** covers reverse proxies, redirects, 404 hosts, default pages, TLS, visual and JSON [location editing](docs/locations.md), per-prefix access, administrator directives, revisions and tested reloads with rollback.
- **[Access](docs/access.md)** includes local and LDAPS application lists, independent Basic credentials, GUI login, named TOTP, OTP exemptions, IP and network rules, DNS, countries, feeds, global blocks, Cloudflare peer filtering and lock management.
- **Streams** support TCP, UDP or both, optional TCP TLS termination and browser-maintained IP grants. Revocation affects active flows. All devices sharing the authorized source IP can use the grant.
- **[Certificates](docs/certificates.md)** support self-signed and internal issuance, PEM inspection and replacement, ZIP export, HTTP-01, [25 of 90 DNS integrations](docs/npm-feature-matrix.md#dns-integrations-90), renewal and ACME revocation.
- **[SQLite migration](docs/migration.md)** includes preview, staged imports, saved review reports, disabled services, warnings for conflicts and masked credentials, linked access lists, explicit default-site adoption and certificate replacement plans.
- **Operations** include scoped sign-in records, text logs with optional access history, categorized Nginx errors, log rotation, [live NGINX monitoring and Prometheus](docs/monitoring.md), HTTP activity over 24 hours or seven days, manual and scheduled [backups](docs/backup.md), checksum verification, console restore with password confirmation and rollback, and offline recovery.
- **[Management API](docs/api.md)** includes native endpoints and handlers for all 70 method and path pairs in the reference inventory. Isolated tests cover selected workflows and security boundaries. Full client compatibility remains open.

## Remaining deployment checks

- [ ] Exercise the Docker restart policy after staging an application update and after a normal GUI restart on amd64 and arm64. Verify session invalidation, recovery after network loss and reuse of the mounted gem cache.
- [ ] Test signed NGINX package staging and rebuilding from a newer Ruby image in disposable containers on both architectures. Verify failed startup rollback, resource usage and replacement by a refreshed image. No automatic runtime patching.
- [ ] Verify Grafana queries after the status-label change and validate access restrictions on host display names in the deployment.

## Work before production

1. **Rehearse migration and rollback.** Compare complete NPM installations with the gateway using the same requests. Include older SQLite schemas, missing and mismatched certificate files, source defaults, legacy snippets, custom locations, masked passwords and ownership conflicts. Verify individual activation, restart, backup restoration and return to the original installation.
2. **Verify routing and access.** Compare redirects, caching, header handling, trusted proxies, location inheritance, browser authentication and lock behavior. Exercise TCP TLS, UDP, shared addresses, IPv6, network loss and grant expiry with real clients. Measure the relay’s 384-flow limit and test destination changes.
3. **Complete DNS and ACME coverage.** Implement the remaining 65 reference integrations. Verify all providers in controlled zones, including simultaneous challenges, failure cleanup and renewals. Exercise public staging, production issuance, account recovery and revocation with operator approval.
4. **Compare API contracts.** Test real automation clients against both deployments. Record accepted fields, defaults, responses, error cases, filters and expansions per method. Keep management and application identities separate. Preserve administrator-only revision checks, key export confirmation and restricted manager preview.
5. **Validate operations and deployment.** Test log rotation, backup retention, off-host recovery and service revision rollback under load. Review remaining configuration comparison and header controls. Measure LDAP latency, large feed updates and concurrent traffic. Complete Linux amd64 and arm64 runtime checks and obtain independent security review.
