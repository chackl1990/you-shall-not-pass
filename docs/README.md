---
aliases:
  - "YouShallNotPass handbook"
tags:
  - ysnp/index
---

# YouShallNotPass handbook

Open the **docs** folder as a vault in Obsidian and bookmark **README**. Follow the links below or use Quick Switcher to search by guide title. Each guide links back here and to related notes. The Outline pane lists sections within long guides.

## Find a procedure

| I want to… | Start here | Then check |
| --- | --- | --- |
| Test the isolated Rust preview | [Installation and migration](rust-migration.md) | [Component status and NPM](rust-components.md) |
| Install or publish Docker Hub images | [Docker Hub](dockerhub.md) | [Updates](updates.md) |
| Set up the first administrator | [Authentication](auth.md) | [Management console](console.md) |
| Recover a locked console | [Shell recovery](recovery.md) | [IP rules and whitelist](ip-filtering.md) |
| Explain a rejected login | [Failure limits and recent networks](login-throttling.md) | [Login forms](login-forms.md) |
| Publish a web application | [Host routing](proxy.md) | [TLS certificates](certificates.md) |
| Approve a TCP or UDP connection | [Stream routing](proxy.md) | [Network policy](access.md) |
| Investigate a failed renewal | [Challenge tests](certificates.md) | [DNS adapters](dns-providers.md) |
| Prepare an upgrade | [Backup and restore](backup.md) | [Update verification](updates.md) |

## Traffic diagrams

[System architecture](architecture.svg) · [HTTP hosts](host-traffic.svg) · [TCP and UDP streams](stream-traffic.svg) · [HTTP-01 challenge routing](http01-traffic.svg)

## Guide index

### Getting started

- [Management console](console.md)
- [Architecture and data boundaries](architecture.md)
- [Authentication](auth.md)
- [Migrating Nginx Proxy Manager to YouShallNotPass](migration.md)
- [Nginx Proxy Manager compatibility](npm-feature-matrix.md)
- [Moving to Angie OSS](angie.md)

### Access and recovery

- [Network access and sign-in protection](access.md)
- [IP filtering, locks and whitelist precedence](ip-filtering.md)
- [Reusing the login forms](login-forms.md)
- [Login limits and protection against account lockout](login-throttling.md)
- [Local recovery](recovery.md)
- [Security hardening validation](security-hardening.md)

### Routing and certificates

- [Angie routing and streams](proxy.md)
- [Custom proxy locations](locations.md)
- [TLS certificates](certificates.md)
- [DNS-01 adapters](dns-providers.md)

### Operations

- [Angie monitoring](monitoring.md)
- [Backup and restore](backup.md)
- [Application updates](updates.md)
- [Ruby-Management scheduling](management-timers.md)
- [CPU and memory measurements](performance.md)

### Development

- [HTTPS management API](api.md)
- [Test a checkout with the published image](development.md)

## Using the vault offline

Keep the screenshots and SVG files alongside the notes. Search for `tag:ysnp/access` to narrow results to access and recovery. The other topic tags are `ysnp/setup`, `ysnp/routing`, `ysnp/operations` and `ysnp/development`. Use Backlinks to find references to the current guide.

No community plugins are required. For new links, select relative paths and disable Wikilinks under **Files and links** so GitHub can follow them too. Existing GitHub section links may open at the top of a note in Obsidian. Use Outline to jump to the section.

[Installation](https://github.com/chackl1990/you-shall-not-pass/blob/main/README.md) · [Security policy](https://github.com/chackl1990/you-shall-not-pass/blob/main/SECURITY.md)

These two links and links to source files outside the vault open the current main branch on GitHub and require network access and repository permissions.
