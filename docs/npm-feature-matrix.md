---
aliases:
  - "Nginx Proxy Manager compatibility"
tags:
  - ysnp/setup
---

# Nginx Proxy Manager compatibility

> This historical comparison concerns the [Ruby version at 34a0d45](https://github.com/chackl1990/you-shall-not-pass/tree/34a0d4532513ea874c7ae46d8f748af41b3e11d4). For current Rust operation, see the [installation guide](rust-migration.md) and [components](rust-components.md).

[Handbook](README.md) · [Moving to Angie OSS](angie.md) · [Migrating Nginx Proxy Manager to YouShallNotPass](migration.md)

Reference [Nginx Proxy Manager v2.17.1](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1).
This is an acceptance checklist. Check a box only after a corresponding NPM fixture and YouShallNotPass configuration pass a side-by-side behavior test. A working UI or a successful import alone does not establish parity.

## Local comparisons

The following checks use disposable databases and loopback Angie processes. Run them with the same dependencies as the Ruby suite, an unprivileged user and a trusted source checkout. The HTTP comparison uses source templates as executable Angie configuration. Do not point it at an untrusted repository. For an independent reference, set `NPM_REFERENCE_BINARY` to the absolute path of the reference server. See the [Angie validation notes](angie.md) for the comparison environment.

```sh
cd app
bundle exec ruby test/compare/access.rb
NPM_SOURCE=/path/to/nginx-proxy-manager-2.17.1 bundle exec ruby test/compare/http.rb
```

| Result | Scope | Boundaries |
| --- | --- | --- |
| 3,276 matching decisions | 52 synthetic SQLite policies, 21 client addresses and three credential states | Compares imported network and password decisions to Angie directives equivalent to the NPM access template. Includes overlaps, IPv4-mapped IPv6, implicit deny and both satisfy modes. No browser sessions. |
| 136 matching responses | 34 redirect and 404 hosts over HTTP and HTTPS with two request paths each | Compares status and Location against the NPM templates rendered with a limited Liquid interpreter. Covers force SSL, preserving paths, query strings, percent encoding, schemes and trailing slashes. The harness changes file paths and listeners. |

These are repeatable checks for specific behaviors. A full side-by-side rehearsal using the operator’s deployment and snapshots remains separate acceptance work.

## Current implementation

| Area | Available for evaluation | Limits to verify before cutover |
| --- | --- | --- |
| [SQLite import](migration.md) | Read-only preview, certificate validation, console checks for source changes, disabled services and management accounts, saved reports and current service status | Reconcile every conflict, masked password, access override, custom directive, TLS gap and source permission. Test backup recovery separately. |
| [HTTP and streams](proxy.md) | Proxy, redirect and 404 hosts, TLS, [visual location editing](locations.md), prefix-specific access, administrator snippets, revisions, configuration validation and reload checks | Translate external includes. Test proxy headers, upstream trust, custom paths and both protocols on every published stream port. The relay caps simultaneous flows at 384 and resolves upstream names at listener startup. |
| [Access](access.md) | Independent application lists, ordered NPM network conversion, Basic credentials, form login, named TOTP, OTP exemptions, global blocks and per-service locks | Validate network decisions and bypasses from several source addresses. Browser stream grants apply to the shared IP; restricted mode adds independent TCP and UDP admission windows. |
| Default site | Welcome, 404, 444, HTML and redirects for unmatched HTTP traffic | Applying a supported source default requires administrator confirmation. Recreate HTML and redirects manually. Unknown HTTPS names fail during TLS negotiation. |
| [TLS](certificates.md) | PEM validation, replacement, ZIP export, local issuers, HTTP-01 and DNS-01, renewal worker and revocation of unassigned ACME certificates | Imported PEMs need manual renewal or replacement. Import plans need explicit orders and new credentials. Check real DNS propagation, external HTTP routing and expiry. |
| Operations | Scoped sign-in, access and audit views, administrator-only categorized Angie errors, [per-host requests and separate sent and received charts](monitoring.md#http-history-by-host) for 24 hours or seven UTC days, rotation and [scheduled backups](backup.md) | Traffic charts exclude raw stream bytes. Snapshots contain keys and require protected off-host storage. Restore runs offline into an empty volume. |

## Acceptance matrix

| Verified | Reference | Scenarios to compare |
| --- | --- | --- |
| [ ] | Setup, dashboard | Empty installation, initial admin, host counts, update check, navigation, appearance, inline help |
| [ ] | Proxy hosts | Multiple names, IDNs, wildcards, forward protocol, IPv4/IPv6, DNS and Docker upstreams, ports, disable/enable, delete |
| [ ] | Proxy headers | Host, real IP, forwarded protocol and scheme, trusted proxy boundaries, WebSocket upgrade |
| [ ] | Locations | Default and custom paths, upstream path rewriting, advanced fragments, ACL inheritance, nested asset paths |
| [ ] | Security | Common exploit blocking, static asset caching, SSL redirect, HTTP/2, HSTS and subdomains |
| [ ] | Redirections | Fixed and automatic schemes, destination path, preserve original URI and query, each supported status code |
| [ ] | Dead hosts | 404 over HTTP and HTTPS, aliases, forced SSL and custom configuration |
| [ ] | Default site | Welcome, 404, 444, custom HTML and redirect for unmatched names |
| [ ] | Angie configuration | Server and location snippets, custom global includes, invalid configuration rollback, offline status and recovery |
| [ ] | Streams | TCP, UDP, both on one port, TCP SSL termination, separate logs, IPv6 listeners and DNS targets |
| [ ] | Access lists | Reuse, multiple Basic accounts, username conflicts, forwarded Authorization, IP/CIDR, first match, implicit deny all, satisfy all/any |
| [ ] | Certificate lifecycle | Custom chain and key validation, upload, download, expiry, rotation, deletion protection, ACME terms and HTTP test |
| [ ] | ACME | HTTP-01 with redirects/ACLs, wildcard DNS-01, propagation, credentials, autorenewal, manual renewal and cleanup |
| [ ] | Users and permissions | Admin, user, disabled accounts, ownership, visibility, per-resource view/manage, permission metadata, login as user |
| [ ] | Login | Password change, token issuance and refresh, TOTP enrollment and verification, backup codes and TOTP removal |
| [ ] | Operations | CRUD audit details, system and per-resource logs, tail and source permissions, settings, version and reports |
| [ ] | Automation | Authentication, authorization, scope, status codes, field names, filters, expansions and error responses for each route below |
| [ ] | Migration | SQLite snapshot across schema revisions, deleted records, conflicting identities, certificate files, disabled review and restore |

### Scope decisions

The management interface uses an HTTPS form on port 81. Managers receive explicit service assignments. Raw Angie changes remain administrator-only. Application user lists are separate from management users. NPM sessions and tokens cannot sign in to the gateway. SQLite is the sole supported migration source. DNS integrations are Ruby provider scripts.

Anonymous responses omit gateway revision details. Operators must also review upstream content, custom pages and headers for identifying information. The administrator revision check uses locally supplied values. A restricted, opt-in manager preview replaces unrestricted impersonation. Document these intentional differences separately when comparing the installations.

### Source map

* [Database migrations](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1/backend/migrations) cover table names and schema revisions up to `20260906220000_user_permission_meta.js`.
* [NPM templates](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1/backend/templates) cover HTTP hosts, locations, streams, certificates, default site, security and access policies.
* [Backend services](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1/backend/internal) and [frontend dialogs](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1/frontend/src/modals) establish runtime and UI behavior.
* [Migration guide](migration.md) describes the actual conversion boundaries and test procedure.

## NPM API inventory

The [OpenAPI document](https://github.com/NginxProxyManager/nginx-proxy-manager/blob/v2.17.1/backend/schema/swagger.json) declares 70 operations under `/api`. The authenticated route index covers all 70 method and path pairs. It also lists `DELETE /tokens` and `POST /nginx/certificates/{certID}/revoke`. The checklist below tracks behavior for each reference route. Its boxes remain open until all listed methods have passed a comparison against the reference installation.

From `app/`, run `bundle exec ruby test/api_test.rb` for isolated tests of token rotation and revocation, TOTP, manager isolation and preview, scoped logs, default settings, host and stream operations, shared access lists and location links, PEM validation and export, HTTP challenge routing and private revision reporting. These tests use synthetic data. They cover selected requests and rejection cases. The schema endpoint supplies an operation index without complete models.

Review the [API guide](api.md) before connecting automation. Opaque bearer tokens, exact resource assignments, restricted fields, filtered logs, default-site settings, opt-in preview and password confirmation for key export differ from NPM. HTTP validation checks the local listener only. Compare payloads, response fields, status codes, filters, expansions and error handling with the client in use.

| Verified | Path | Methods |
| --- | --- | --- |
| [ ] | `/` | GET |
| [ ] | `/audit-log` | GET |
| [ ] | `/audit-log/{id}` | GET |
| [ ] | `/logs/sources` | GET |
| [ ] | `/logs/tail` | GET |
| [ ] | `/nginx/access-lists` | GET, POST |
| [ ] | `/nginx/access-lists/{listID}` | GET, PUT, DELETE |
| [ ] | `/nginx/certificates` | GET, POST |
| [ ] | `/nginx/certificates/dns-providers` | GET |
| [ ] | `/nginx/certificates/validate` | POST |
| [ ] | `/nginx/certificates/test-http` | POST |
| [ ] | `/nginx/certificates/{certID}` | GET, DELETE |
| [ ] | `/nginx/certificates/{certID}/download` | GET |
| [ ] | `/nginx/certificates/{certID}/renew` | POST |
| [ ] | `/nginx/certificates/{certID}/upload` | POST |
| [ ] | `/nginx/proxy-hosts` | GET, POST |
| [ ] | `/nginx/proxy-hosts/{hostID}` | GET, PUT, DELETE |
| [ ] | `/nginx/proxy-hosts/{hostID}/enable` | POST |
| [ ] | `/nginx/proxy-hosts/{hostID}/disable` | POST |
| [ ] | `/nginx/redirection-hosts` | GET, POST |
| [ ] | `/nginx/redirection-hosts/{hostID}` | GET, PUT, DELETE |
| [ ] | `/nginx/redirection-hosts/{hostID}/enable` | POST |
| [ ] | `/nginx/redirection-hosts/{hostID}/disable` | POST |
| [ ] | `/nginx/dead-hosts` | GET, POST |
| [ ] | `/nginx/dead-hosts/{hostID}` | GET, PUT, DELETE |
| [ ] | `/nginx/dead-hosts/{hostID}/enable` | POST |
| [ ] | `/nginx/dead-hosts/{hostID}/disable` | POST |
| [ ] | `/nginx/streams` | GET, POST |
| [ ] | `/nginx/streams/{streamID}` | GET, PUT, DELETE |
| [ ] | `/nginx/streams/{streamID}/enable` | POST |
| [ ] | `/nginx/streams/{streamID}/disable` | POST |
| [ ] | `/reports/hosts` | GET |
| [ ] | `/schema` | GET |
| [ ] | `/settings` | GET |
| [ ] | `/settings/{settingID}` | GET, PUT |
| [ ] | `/tokens` | GET, POST |
| [ ] | `/tokens/2fa` | POST |
| [ ] | `/version/check` | GET |
| [ ] | `/users` | GET, POST |
| [ ] | `/users/{userID}` | GET, PUT, DELETE |
| [ ] | `/users/{userID}/2fa` | POST, GET, DELETE |
| [ ] | `/users/{userID}/2fa/enable` | POST |
| [ ] | `/users/{userID}/2fa/backup-codes` | POST |
| [ ] | `/users/{userID}/auth` | PUT |
| [ ] | `/users/{userID}/permissions` | PUT |
| [ ] | `/users/{userID}/login` | POST |

## DNS integrations (90)

The [upstream plugin registry](https://github.com/NginxProxyManager/nginx-proxy-manager/blob/v2.17.1/backend/certbot/dns-plugins.json) lists 90 integrations. **90 of 90** have bundled Ruby code. This includes a Hetzner Cloud alias and the DNS multi router. Legacy API availability and live interoperability remain unverified. The word “bundled” below identifies files in [providers/dns](https://github.com/chackl1990/you-shall-not-pass/tree/main/app/providers/dns/). Each checkbox tracks live acceptance for that provider.

See [certificate setup](certificates.md) and [DNS adapter configuration](dns-providers.md). Local request tests in `test/dns_adapters_test.rb` and `test/native_dns_test.rb` intercept HTTP and DNS updates. For each provider verify scoped credentials, creation, concurrent challenges, public TXT propagation, cleanup after failure and renewal against an operator-controlled zone.

- [ ] `acmedns` · bundled
- [ ] `active24` · bundled
- [ ] `aliyun` · bundled
- [ ] `arvan` · bundled
- [ ] `azure` · bundled
- [ ] `baidu` · bundled
- [ ] `beget` · bundled
- [ ] `bunny` · bundled
- [ ] `cdmon` · bundled
- [ ] `cloudflare` · bundled
- [ ] `cloudns` · bundled
- [ ] `cloudxns` · bundled
- [ ] `constellix` · bundled
- [ ] `corenetworks` · bundled
- [ ] `cpanel` · bundled
- [ ] `ddnss` · bundled
- [ ] `desec` · bundled
- [ ] `digitalocean` · bundled
- [ ] `directadmin` · bundled
- [ ] `dnsimple` · bundled
- [ ] `dnsmadeeasy` · bundled
- [ ] `dnsmulti` · bundled
- [ ] `dnspod` · bundled
- [ ] `domainoffensive` · bundled
- [ ] `domeneshop` · bundled
- [ ] `duckdns` · bundled
- [ ] `dynu` · bundled
- [ ] `easydns` · bundled
- [ ] `edgedns` · bundled
- [ ] `edgeone` · bundled
- [ ] `eurodns` · bundled
- [ ] `firstdomains` · bundled
- [ ] `freedns` · bundled
- [ ] `gandi` · bundled
- [ ] `gcore` · bundled
- [ ] `glesys` · bundled
- [ ] `godaddy` · bundled
- [ ] `google` · bundled
- [ ] `googledomains` · bundled
- [ ] `he` · bundled
- [ ] `he-ddns` · bundled
- [ ] `hetzner` · bundled
- [ ] `hetzner-cloud` · bundled
- [ ] `hosterby` · bundled
- [ ] `hostinger` · bundled
- [ ] `hostingnl` · bundled
- [ ] `hover` · bundled
- [ ] `infomaniak` · bundled
- [ ] `inwx` · bundled
- [ ] `ionos` · bundled
- [ ] `ip-projects` · bundled
- [ ] `ispconfig` · bundled
- [ ] `isset` · bundled
- [ ] `joker` · bundled
- [ ] `kas` · bundled
- [ ] `leaseweb` · bundled
- [ ] `linode` · bundled
- [ ] `loopia` · bundled
- [ ] `luadns` · bundled
- [ ] `lws` · bundled
- [ ] `mchost24` · bundled
- [ ] `mijnhost` · bundled
- [ ] `namecheap` · bundled
- [ ] `namecom` · bundled
- [ ] `netcup` · bundled
- [ ] `nicru` · bundled
- [ ] `njalla` · bundled
- [ ] `nsone` · bundled
- [ ] `oci` · bundled
- [ ] `ovh` · bundled
- [ ] `plesk` · bundled
- [ ] `porkbun` · bundled
- [ ] `powerdns` · bundled
- [ ] `rcode0` · bundled
- [ ] `regru` · bundled
- [ ] `rfc2136` · bundled
- [ ] `rockenstein` · bundled
- [ ] `route53` · bundled
- [ ] `scaleway` · bundled
- [ ] `selectelv2` · bundled
- [ ] `simply` · bundled
- [ ] `spaceship` · bundled
- [ ] `strato` · bundled
- [ ] `tencentcloud` · bundled
- [ ] `timeweb` · bundled
- [ ] `transip` · bundled
- [ ] `vultr` · bundled
- [ ] `websupport` · bundled
- [ ] `wedos` · bundled
- [ ] `zoneedit` · bundled
