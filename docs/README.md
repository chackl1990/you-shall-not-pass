---
aliases:
  - "YouShallNotPass handbook"
tags:
  - ysnp/index
---

# YouShallNotPass handbook

This handbook covers the `main` checkout. Start with [installation and data reuse](rust-migration.md) and [the console checklist](rust-gui.md). Open **docs** as a vault in Obsidian or follow the relative links in the checkout.

## Find a procedure

| I want to… | Start here | Then check |
| --- | --- | --- |
| Install, upgrade or preview the Rust gateway | [Installation and migration](rust-migration.md) | [Component guide](rust-components.md) |
| Run a verified prebuilt image | [Image deployment](dockerhub.md) | [Updates](updates.md) |
| Set up the first administrator | [Authentication](auth.md) | [Management console](console.md) |
| Recover a locked console | [Shell recovery](recovery.md) | [IP rules and whitelist](ip-filtering.md) |
| Explain a rejected login | [Failure limits and recent networks](login-throttling.md) | [Login forms](login-forms.md) |
| Publish a web application | [Host routing](proxy.md) | [TLS certificates](certificates.md) |
| Approve a TCP or UDP connection | [Stream routing](proxy.md) | [Network policy](access.md) |
| Investigate a failed renewal | [Challenge tests](certificates.md) | [DNS adapters](dns-providers.md) |
| Prepare an upgrade | [Backup and restore](backup.md) | [Update verification](updates.md) |

## Traffic diagrams

[![Angie OSS and the five Rust programs](architecture.svg)](architecture.svg)

Follow [the request path](architecture.md#request-path) to see how Angie and the Rust services communicate over private sockets.

[System architecture](architecture.svg) · [HTTP hosts](host-traffic.svg) · [TCP and UDP streams](stream-traffic.svg) · [HTTP-01 challenge routing](http01-traffic.svg)

## Guide index

### Getting started

- [Management console](console.md)
- [Architecture and data boundaries](architecture.md)
- [Authentication](auth.md)
- [Migrating Nginx Proxy Manager to YouShallNotPass](migration.md)
- [Nginx Proxy Manager compatibility](npm-feature-matrix.md)
- [Angie OSS in the Rust gateway](angie.md)

### Access and recovery

- [Network access and sign-in protection](access.md)
- [IP filtering, locks and whitelist precedence](ip-filtering.md)
- [Reusing the login forms](login-forms.md)
- [Login limits and protection against account lockout](login-throttling.md)
- [Local recovery](recovery.md)
- [Security hardening validation](security-hardening.md)
- [Anonymized security audit for v0.1.0](security-audit-v0.1.0.md)

### Routing and certificates

- [Angie routing and streams](proxy.md)
- [Request filters and hit counts](request-filters.md)
- [Custom proxy locations](locations.md)
- [TLS certificates](certificates.md)
- [DNS-01 adapters](dns-providers.md)

### Operations

- [Angie monitoring](monitoring.md)
- [VictoriaLogs](victorialogs.md)
- [Backup and restore](backup.md)
- [Application updates](updates.md)
- [Management scheduling](management-timers.md)
- [CPU, memory and compiler cache](performance.md)

### Development

- [HTTPS management API](api.md)
- [Build and test Rust locally](development.md)

## Using the vault offline

Keep the screenshots and SVG files alongside the notes. Search for `tag:ysnp/access` to narrow results to access and recovery. The other topic tags are `ysnp/setup`, `ysnp/routing`, `ysnp/operations` and `ysnp/development`. Use Backlinks to find references to the current guide.

No community plugins are required. For new links, select relative paths and disable Wikilinks under **Files and links** so GitHub can follow them too. Existing GitHub section links may open at the top of a note in Obsidian. Use Outline to jump to the section.

[Installation](../README.md#installation) · [Security notes](../SECURITY.md)

Links to source files and top-level guides require the complete checkout or repository access.
