---
aliases:
  - "Nginx Proxy Manager compatibility"
tags:
  - ysnp/setup
---

# Nginx Proxy Manager compatibility

[Handbook](README.md) · [Moving to Angie OSS](angie.md) · [Migrating Nginx Proxy Manager to YouShallNotPass](migration.md)

Reference [Nginx Proxy Manager v2.17.1](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1).
This is an acceptance checklist. Check a box only after a corresponding NPM fixture and YouShallNotPass configuration pass a side-by-side behavior test. A working UI or a successful import alone does not establish parity.

## Local comparisons

Start with the [local Rust checks](development.md#local-checks). Use a disposable copy of the source database for import rehearsals. Compare the same requests, network policies, redirects and credentials against both installations in isolation. Keep imported hosts and streams disabled until their rules, upstreams and certificates have been reviewed.

The [Rust API tests](../rust/src/api/tests.rs) and [DNS tests](../rust/src/dns/tests.rs) use synthetic records. These checks cover specific behaviors. A deployment comparison still needs the operator’s own fixtures and an independent reference instance.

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

The management interface uses an HTTPS form on port 81. Managers receive explicit service assignments. Raw Angie changes remain administrator-only. Application user lists are separate from management users. NPM sessions and tokens cannot sign in to the gateway. SQLite is the sole supported migration source. DNS integrations use JSON definitions and Rust adapters.

Anonymous responses omit gateway revision details. Operators must also review upstream content, custom pages and headers for identifying information. The administrator revision check uses locally supplied values. A restricted, opt-in manager preview replaces unrestricted impersonation. Document these intentional differences separately when comparing the installations.

### Source map

* [Database migrations](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1/backend/migrations) cover table names and schema revisions up to `20260906220000_user_permission_meta.js`.
* [NPM templates](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1/backend/templates) cover HTTP hosts, locations, streams, certificates, default site, security and access policies.
* [Backend services](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1/backend/internal) and [frontend dialogs](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1/frontend/src/modals) establish runtime and UI behavior.
* [Migration guide](migration.md) describes the actual conversion boundaries and test procedure.

## NPM API inventory

The [OpenAPI document](https://github.com/NginxProxyManager/nginx-proxy-manager/blob/v2.17.1/backend/schema/swagger.json) declares 70 operations under `/api`. The authenticated route index covers all 70 method and path pairs. It also lists `DELETE /tokens` and `POST /nginx/certificates/{certID}/revoke`. The checklist below tracks behavior for each reference route. Its boxes remain open until all listed methods have passed a comparison against the reference installation.

The [local API tests](../rust/src/api/tests.rs) check token handling, permissions, access lists and resource changes. The schema endpoint supplies an operation index without complete models. Verify the requests used by each client before switching it over.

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

The [upstream plugin registry](https://github.com/NginxProxyManager/nginx-proxy-manager/blob/v2.17.1/backend/certbot/dns-plugins.json) lists 90 integrations. All 90 have entries in the [bundled catalog](../rust/src/dns/providers.json), including a Hetzner Cloud alias and the DNS multi router. Each checkbox tracks live acceptance for that provider. An entry alone does not establish that the provider still supports the API.

See [certificate setup](certificates.md) and [DNS adapter configuration](dns-providers.md). The [local request tests](../rust/src/dns/tests.rs) use synthetic responses. For each provider verify scoped credentials, creation, concurrent challenges, public TXT propagation, cleanup after failure and renewal against an operator-controlled zone.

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
