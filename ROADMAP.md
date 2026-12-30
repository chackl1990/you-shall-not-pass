# YouShallNotPass release roadmap

This branch is the Rust port of the [Ruby baseline](https://github.com/chackl1990/you-shall-not-pass/tree/34a0d4532513ea874c7ae46d8f748af41b3e11d4). Use [the installation instructions](docs/rust-migration.md) for a test deployment. The existing NPM comparison and performance notes describe the historical version.

## Available for evaluation

- The [single container](docs/architecture.md) runs Angie OSS and five static Rust programs. Management includes the console, API and NPM importer. The supervisor handles lifecycle and signed updates. Public serves the sign-in pages, the relay forwards streams and the certificate service handles certificate work and HTTP-01.
- [Routing](docs/proxy.md) includes reverse proxies, redirects, default responses, custom locations, the management host, TLS, WebSockets, availability settings and HTTP/2 and HTTP/3. Device HTTP-01 passthrough uses a separate HTTP port. Legacy HTTPS destinations and restored revisions default to certificate verification unless an exception was explicitly confirmed.
- [Access](docs/access.md) separates management accounts from local application lists. It includes Basic credentials, browser authentication, TOTP, IP and network rules, countries, feeds, global blocks, trusted proxies and locks. Browser-maintained stream grants have a shared-IP risk.
- [Certificates](docs/certificates.md) include local issuance, PEM handling, HTTP-01, renewals and the [DNS provider catalog and JSON editor](docs/dns-providers.md). Provider credentials are separate from definitions.
- [NPM import](docs/migration.md) reads an isolated snapshot. Imported services remain disabled until reviewed. The [management API](docs/api.md) includes native and NPM-style handlers. Compatibility with every third-party client has not been established.
- [Monitoring](docs/monitoring.md), [backups](docs/backup.md), [recovery](docs/recovery.md) and [maintenance](docs/updates.md) use the Rust runtime. Existing Ruby installations can be opened in place after an offline backup. There is no supported in-place downgrade.

## Local verification

See [local checks](docs/development.md#local-checks) and the [validation scope](docs/rust-migration.md#validation). Development checks run locally. Neither installing nor upgrading runs a test suite. An unpublished `rust-dev` commit uses a source rebuild. Remote signed updates keep their exact-commit eligibility requirement.

## Planned filtering tools

- [ ] **Bot and scanner blocklists** · Evaluate optional IP feeds such as [Blocklist.de](https://www.blocklist.de/) alongside the existing custom feeds. Show the source, last successful refresh and a preview of matches against recent access logs before enabling a list.
- [ ] **Per-host path rules** · Let operators review common scan targets, such as requests for PHP files on a host that never serves PHP. Support exceptions and a log-only trial before blocking any requests.

## Remaining deployment checks

Before a production release, validate the actual image, production settings and external integrations in a controlled environment.

1. Repeat the [Angie acceptance checks](docs/angie.md#acceptance-checks) using the official signed packages on native AMD64 and ARM64 hosts. Exercise bridge and host networking, actual port bindings, IPv6, the enforced sandbox and realistic resource limits.
2. Rehearse a cutover using an offline copy of representative data. Verify recovery from an off-host backup. Check account roles, application access, revocation, imported locations, certificate chains, network rules and automation clients.
3. Exercise real DNS provider accounts in authorized test zones and ACME staging before requesting public certificates. Verify concurrent orders, renewal, cleanup and failure recovery. Fixture results cannot verify external provider behavior.
4. Review the release process and verify signed application activation, recovery and signed Angie package replacement on both platforms. A source build alone cannot verify remote release eligibility or publication.
5. Check sustained traffic, log retention, backup rotation, resource usage and monitoring queries on the target system. Review the [security notes](SECURITY.md) before publishing any listener.
