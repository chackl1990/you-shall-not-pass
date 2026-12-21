# Nginx Proxy Manager compatibility

Reference [Nginx Proxy Manager v2.17.1](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1).
This is an acceptance checklist. Check a box only after a corresponding NPM fixture and Gate configuration pass a side-by-side behavior test. A working UI or a successful import alone does not establish parity.

## Local comparisons

The following checks use disposable databases and loopback Nginx processes. Run them with the same dependencies as the Ruby suite, an unprivileged user and a trusted source checkout. The HTTP comparison uses source templates as executable Nginx configuration. Do not point it at an untrusted repository.

```sh
bundle exec ruby test/compare/access.rb
NPM_SOURCE=/path/to/nginx-proxy-manager-2.17.1 bundle exec ruby test/compare/http.rb
```

| Result | Scope | Boundaries |
| --- | --- | --- |
| 3,276 matching decisions | 52 synthetic SQLite policies, 21 client addresses and three credential states | Compares imported network and password decisions to Nginx directives equivalent to the NPM access template. Includes overlaps, IPv4-mapped IPv6, implicit deny and both satisfy modes. No browser sessions. |
| 136 matching responses | 34 redirect and 404 hosts over HTTP and HTTPS with two request paths each | Compares status and Location against the NPM templates rendered with a limited Liquid interpreter. Covers force SSL, preserving paths, query strings, percent encoding, schemes and trailing slashes. The harness changes file paths and listeners. |

These are repeatable checks for specific behaviors. A full NPM deployment and real operator snapshots remain separate acceptance work.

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
| [ ] | Nginx configuration | Server and location snippets, custom global includes, invalid configuration rollback, offline status and recovery |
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

The local management interface uses an HTTPS form on port 81. A host manager receives explicit assignments rather than NPM's visibility model. Raw Nginx changes remain admin-only. Existing NPM sessions and tokens must never grant access to Gate. SQLite is the sole supported source database. DNS integrations use Ruby provider files instead of installing Certbot packages.

### Source map

* [Database migrations](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1/backend/migrations) cover table names and schema revisions up to `20260906220000_user_permission_meta.js`.
* [Nginx templates](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1/backend/templates) cover HTTP hosts, locations, streams, certificates, default site, security and access policies.
* [Backend services](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1/backend/internal) and [frontend dialogs](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1/frontend/src/modals) establish runtime and UI behavior.
* [Migration guide](migration.md) describes the actual conversion boundaries and test procedure.

## NPM API inventory

The [OpenAPI document](https://github.com/NginxProxyManager/nginx-proxy-manager/blob/v2.17.1/backend/schema/swagger.json) declares 70 operations under /api. Record support per method as contract tests land.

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

The [upstream plugin registry](https://github.com/NginxProxyManager/nginx-proxy-manager/blob/v2.17.1/backend/certbot/dns-plugins.json) is a target inventory. Verify scoped credentials, creation, concurrent challenges, TXT propagation, cleanup after failure and renewal per provider.

- [ ] `acmedns`
- [ ] `active24`
- [ ] `aliyun`
- [ ] `arvan`
- [ ] `azure`
- [ ] `baidu`
- [ ] `beget`
- [ ] `bunny`
- [ ] `cdmon`
- [ ] `cloudflare`
- [ ] `cloudns`
- [ ] `cloudxns`
- [ ] `constellix`
- [ ] `corenetworks`
- [ ] `cpanel`
- [ ] `ddnss`
- [ ] `desec`
- [ ] `digitalocean`
- [ ] `directadmin`
- [ ] `dnsimple`
- [ ] `dnsmadeeasy`
- [ ] `dnsmulti`
- [ ] `dnspod`
- [ ] `domainoffensive`
- [ ] `domeneshop`
- [ ] `duckdns`
- [ ] `dynu`
- [ ] `easydns`
- [ ] `edgedns`
- [ ] `edgeone`
- [ ] `eurodns`
- [ ] `firstdomains`
- [ ] `freedns`
- [ ] `gandi`
- [ ] `gcore`
- [ ] `glesys`
- [ ] `godaddy`
- [ ] `google`
- [ ] `googledomains`
- [ ] `he`
- [ ] `he-ddns`
- [ ] `hetzner`
- [ ] `hetzner-cloud`
- [ ] `hosterby`
- [ ] `hostinger`
- [ ] `hostingnl`
- [ ] `hover`
- [ ] `infomaniak`
- [ ] `inwx`
- [ ] `ionos`
- [ ] `ip-projects`
- [ ] `ispconfig`
- [ ] `isset`
- [ ] `joker`
- [ ] `kas`
- [ ] `leaseweb`
- [ ] `linode`
- [ ] `loopia`
- [ ] `luadns`
- [ ] `lws`
- [ ] `mchost24`
- [ ] `mijnhost`
- [ ] `namecheap`
- [ ] `namecom`
- [ ] `netcup`
- [ ] `nicru`
- [ ] `njalla`
- [ ] `nsone`
- [ ] `oci`
- [ ] `ovh`
- [ ] `plesk`
- [ ] `porkbun`
- [ ] `powerdns`
- [ ] `rcode0`
- [ ] `regru`
- [ ] `rfc2136`
- [ ] `rockenstein`
- [ ] `route53`
- [ ] `scaleway`
- [ ] `selectelv2`
- [ ] `simply`
- [ ] `spaceship`
- [ ] `strato`
- [ ] `tencentcloud`
- [ ] `timeweb`
- [ ] `transip`
- [ ] `vultr`
- [ ] `websupport`
- [ ] `wedos`
- [ ] `zoneedit`
