# Release gates

The first stable release requires the [NPM v2.17.1 matrix](docs/npm-feature-matrix.md). Unchecked items are acceptance targets even where implementation and isolated tests exist.

## Available for evaluation

- Container startup, local console assets, encrypted setup and form login, separate management roles, TOTP and recovery
- HTTP reverse proxy, redirects, 404 hosts, TLS, custom location JSON, raw admin directives, service revisions and reload checks
- Local and LDAPS application lists, network policies, named TOTP, OTP-only IP exemptions, Cloudflare peer filtering, lock management, DNS and feed snapshots
- TCP/UDP relay with browser IP grants and active connection withdrawal
- Certificates, internal CA, HTTP-01, eight DNS adapters and renewal worker
- SQLite staging importer with per-list Basic credentials, warnings and inactive services
- REST operations, partial NPM endpoint compatibility, log views and offline backup and recovery

## Remaining before production

1. Compare real NPM installations with Gate under identical requests. Cover all relevant schema revisions, certificate archives, legacy location overrides and permissions. Include startup, cutover, rollback and restart drills.
2. Complete the reference DNS catalog. Exercise challenge creation and cleanup against operator-controlled zones. Verify public ACME staging, renewal, account management and revocation. Test TLS stream termination with real clients.
3. Expand API compatibility against the reference OpenAPI inventory. Close gaps in certificate administration, log sources, advanced location permissions, user management and narrowly scoped automation.
4. Finish operator UX for per-location access, managed headers, scheduled backups, historical traffic statistics, error log browsing and complete configuration diffs. The current backup interface is a local CLI.
5. Measure concurrent connections, LDAP latency and large feeds. Test unreliable browser connectivity, NAT, IPv6 and address changes. Complete ARM64 runtime testing, review access isolation and perform an independent security assessment.
