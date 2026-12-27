# YouShallNotPass release roadmap

The first stable release depends on the [NPM v2.17.1 acceptance matrix](docs/npm-feature-matrix.md). Its unchecked items remain open where a feature has local tests but still needs a side-by-side comparison. Track deliberate differences in authentication, permissions and privacy alongside the results.

## Implementation milestones · 2026-12-22

These checkboxes track implementation. The [compatibility matrix](docs/npm-feature-matrix.md) tracks independent comparisons against the reference.

- [x] **[Console](docs/console.md)** · Compact record dialogs, clickable rows, domain lists, searchable assignments, role checks and browser-local timestamps.
- [x] **[Monitoring](docs/monitoring.md)** · Angie HTTP totals and per-host status classes, separate Ruby-Management and Ruby-Public CPU and RSS, container resources, TCP/UDP relay counters, and update availability. Dashboard polling runs every 10 seconds. RAM log reads default to 15 seconds. Administrators can stop monitoring and configure the generated Prometheus key independently. The relay sleeps when no listeners are configured.
- [x] **Diagnostics** · Text logs with optional auto-scroll, daily access files enabled per service, legacy SQLite access export, scoped log views and separate diagnostics for response buffering, configured open-file limits and exhausted worker slots.
- [x] **[Certificate requests](docs/certificates.md)** · Persistent ACME pause and resume, request log, DNS wait status, editable 60-second default timeout and changes during an active wait.
- [x] **[Application delivery](docs/updates.md)** · Default `./app:/app` mount, GitHub source selection, automatic `rubytest` on main, required passing tests for the selected commit and manual `dockerbuild`. **Restart Ruby** activates prepared application files while Angie keeps running.
- [x] **Container maintenance controls** · Separate Ruby, Angie and container restarts, saved configuration startup, scheduled checks every 6 hours by default, manual gem updates and restart notifications.
- [x] **[Emergency patches](docs/updates.md#emergency-security-patches)** · Administrators can check Ruby and Angie versions independently and prepare a temporary Ruby patch from the official Docker Hub image or an Angie patch from the signed APT repository. Angie offers **Force-Update** after an **Up to date** result. Each patch requires a separate restart.

## Local verification

The [Angie test record](docs/angie.md#acceptance-checks) covers the migration, protocol tests, package checks and remaining platform work. The NPM comparisons below were repeated with Angie.

| Check | Result | Remaining boundary |
| --- | --- | --- |
| Imported access policies | 3,276 matching decisions across 52 synthetic policies | Rehearse a complete installation and rollback |
| HTTP routing | 136 matching status and redirect responses across 34 reference fixtures | Verify custom directives and production traffic |
| Authentication and relay | Browser checks cover isolated user lists, OTP exceptions, stream grants and disconnects | Reproduce an intermittent TCP disconnect immediately after editing a stream. The unchanged rerun passed. |
| Gem maintenance | Local package source exercised upgrade, stale removal, dependency removal and failed resolution | Repeat with production RubyGems, native extensions and both image architectures |
| Ruby image updates | Local registry fixtures covered both architectures. Archive tests exercised Ruby binaries, internal links, long names and rejection of unsafe paths. | Verify a newer official patch from Docker Hub on both architectures |

## Available for evaluation

- **Management** runs on Puma behind Angie, with local Tabler assets, HTTPS setup and form login, separate management roles, TOTP and recovery. Public responses suppress common server identifiers. Administrators can check GitHub for releases and tested main commits and activate application updates with **Restart Ruby**.
- **[HTTP routing](docs/proxy.md)** covers the dedicated [management console host](docs/proxy.md#local-management-console), reverse proxies, redirects, 404 hosts, default pages, TLS, visual and JSON [location editing](docs/locations.md), per-prefix access, administrator directives, revisions and tested reloads with rollback.
- **[Access](docs/access.md)** includes local and LDAPS application lists, independent Basic credentials, GUI login, named TOTP, OTP exemptions, IP and network rules, DNS, countries, feeds, global blocks, Cloudflare peer filtering and lock management.
- **Streams** support TCP, UDP or both, optional TCP TLS termination and browser-maintained IP grants. Revocation affects active flows. All devices sharing the authorized source IP can use the grant.
- **[Certificates](docs/certificates.md)** support self-signed and internal issuance, PEM inspection and replacement, ZIP export, HTTP-01, [90 DNS catalog entries with Ruby adapters, pending live checks](docs/npm-feature-matrix.md#dns-integrations-90), renewal and ACME revocation.
- **[SQLite migration](docs/migration.md)** includes preview, staged imports, saved review reports, disabled services, warnings for conflicts and masked credentials, linked access lists, explicit default-site adoption and certificate replacement plans.
- **Operations** include scoped sign-in records, text logs with optional access history, categorized Angie errors, log rotation, [live Angie monitoring and Prometheus](docs/monitoring.md), [per-host requests, sent bytes and received bytes](docs/monitoring.md#http-history-by-host) over 24 hours or seven UTC days, manual and scheduled [backups](docs/backup.md), checksum verification, console restore with password confirmation and rollback, and offline recovery.
- **[Management API](docs/api.md)** includes native endpoints and handlers for all 70 method and path pairs in the reference inventory. Isolated tests cover selected workflows and security boundaries. Full client compatibility remains open.

## Security controls implemented

- [x] Console-only, ten-minute first administrator tokens and a shared [operator command](README.md#operator-commands).
- [x] Separate sign-in queues and configurable retry delays without sleeping Ruby workers.
- [x] Per-service URL retention controls and literal redaction terms for new log events.
- [x] Revision checks for TCP and UDP, versioned TLS endpoints and rechecks of active stream permissions.
- [x] [Landlock profiles](docs/architecture.md#filesystem-access) for Angie, management, public, relay, gem installation and update jobs. A trusted supervisor owns the Angie master and application activation. Protected mode blocks new gem installation when isolation is unavailable.

## Planned Gem safeguards

- [ ] **Package integrity** · Evaluate registry-provided checksums for independently resolvable emergency gem updates; do not freeze installed gem versions or block compatible security fixes.
- [ ] **Version approval** · Show all dependency changes and bind administrator approval to the exact versions reviewed. Require a new review if the resolved set changes.

## Planned filtering tools

- [ ] **Bot and scanner blocklists** · Evaluate optional IP feeds such as [Blocklist.de](https://www.blocklist.de/) alongside the existing custom feeds. Show the source, last successful refresh and a preview of matches against recent access logs before enabling a list.
- [ ] **Per-host path rules** · Let operators review common scan targets, such as requests for PHP files on a host that never serves PHP. Support exceptions and a log-only trial before blocking any requests.

## Remaining deployment checks

Repeat the [Angie acceptance checks](docs/angie.md#acceptance-checks) on both architectures before release.

- [ ] Activate a staged application update with **Restart Ruby** on AMD64 and ARM64. Verify that Angie stays up, sessions end and the mounted gem cache is reused. Check recovery after network loss and the Docker restart policy separately.
- [ ] Test signed Angie package updates and reinstalls, and prepare a newer Ruby patch from Docker Hub in disposable containers on both architectures. Verify rollback after failed startup and measure resource usage.
- [ ] [Replace temporary patches](docs/updates.md#replace-the-container-image) with a published GHCR image and a local build. Verify both runtimes, the mounted application revision and management login after recreation.
- [ ] Verify Grafana queries after the status-label change and validate access restrictions on host display names in the deployment.

## Work before production

1. **Rehearse migration and rollback.** Compare complete NPM installations with the gateway using the same requests. Include older SQLite schemas, missing and mismatched certificate files, source defaults, legacy snippets, custom locations, masked passwords and ownership conflicts. Verify individual activation, restart, backup restoration and return to the original installation.
2. **Verify routing and access.** Compare redirects, caching, header handling, trusted proxies, location inheritance, browser authentication and lock behavior. Exercise TCP TLS, UDP, shared addresses, IPv6, network loss and grant expiry with real clients. Measure the relay’s 384-flow limit and test destination changes.
3. **Complete DNS and ACME coverage.** Implement the remaining 65 reference integrations. Verify all providers in controlled zones, including simultaneous challenges, failure cleanup and renewals. Exercise public staging, production issuance, account recovery and revocation with operator approval.
4. **Compare API contracts.** Test real automation clients against both deployments. Record accepted fields, defaults, responses, error cases, filters and expansions per method. Keep management and application identities separate. Preserve administrator-only revision checks, key export confirmation and restricted manager preview.
5. **Validate operations and deployment.** Test log rotation, backup retention, off-host recovery and service revision rollback under load. Review remaining configuration comparison and header controls. Measure LDAP latency, large feed updates and concurrent traffic. Complete Linux amd64 and arm64 runtime checks and obtain independent security review.
