---
aliases:
  - "Network access and sign-in protection"
tags:
  - ysnp/access
---

# Network access and sign-in protection

[Handbook](README.md) · [IP filtering, locks and whitelist precedence](ip-filtering.md) · [Security hardening validation](security-hardening.md)

Implementation guides cover [login forms](login-forms.md), [IP filtering](ip-filtering.md), [login limits and recent successful networks](login-throttling.md) and [shell recovery](recovery.md#unblock-from-the-shell).

## Lists

YouShallNotPass creates no access lists on first startup. Administrators define lists and assign them to hosts, streams or the global blocklist. Managers can release a soft lock for an assigned resource. Only administrators can create or change lists, add locks, lift hard locks or exempt an address.

Choose one of three types when creating a list.

| Type | Accepted values |
| --- | --- |
| IP / Networks & Ranges / DNS | Mix IPv4, IPv6, CIDR prefixes, inclusive ranges such as `10.2.0.4-10.2.0.17` and trusted DNS names such as `office.example.org`. Paste one or more entries separated by commas or new lines and choose **Add entries**. |
| Countries | Search by country name or two-letter code, then choose **Add**. For example, Austria · AT, Switzerland · CH and Germany · DE. |
| IP feeds | A public HTTPS URL or a source from the optional catalog. |

**Selected entries** shows the current draft. Filter entries and select **Remove** to exclude one. Adding addresses validates the entire batch before changing the draft. Duplicate entries are ignored. Country names appear in English and can also be searched in German and the browser language. One search filters both country columns. **Select all**, **Remove all** and **Invert selection** affect all matching countries, including those beyond **Show more**. Inverting swaps selected and unselected countries within the filter. Clear the search to apply an action to the full list. Only the two-letter codes are saved. Switching list types preserves each draft until the editor closes. **Save list** applies the active type after confirmation. **Cancel** discards all edits.

Existing combined lists remain editable. They match any enabled child list and cannot contain cycles. New lists use the three types above. An address list containing even one DNS entry is ineligible for OTP exemptions. IPv4-mapped clients use the equivalent IPv4 address.

A disabled list matches nothing. Changes apply to all assignments. Review the global blocklist and incoming associations before disabling or editing a list.

## Reading the Access tab

Hosts, streams and individual paths use a red **❌ Deny** and a green **✅ Allow**. The filled radio button marks the selected action. Matching list panels use the same accents. **Default rule** applies when neither list matches. **If conflict** applies when both match.

With authentication enabled, **AND** requires a permitted address and a successful login unless a login exception applies. **OR** lets permitted addresses through without a login. Other addresses can still sign in, including those on the service’s Deny list. Global blocks and hard locks remain in effect.

## Native IP checks

For direct requests to a proxy host or location with sign-in disabled, Angie can check IPv4 and IPv6 addresses, CIDRs and inclusive ranges inside the private access check. This happens automatically. The same rules determine global blocks, the default decision and which list wins a conflict. Request filters, rate limits, denial responses and access logging still apply.

The generator combines duplicate and overlapping ranges separately for each host and each location with its own policy. A global block takes priority. Where Allow and Deny overlap, the host or location's conflict rule determines which side keeps that part of the range. Two hosts can use the same lists with opposite conflict rules. The saved lists stay unchanged. Identical DNS names are checked once per policy and remain independent of any static address that happens to match today.

The Rust gateway handles sign-in, locks, whitelists, trusted proxies, Cloudflare checks, country data and external feeds. It also handles forwarded client headers, cookies that need cleaning, custom directives and policies that exceed [the native limits](ip-filtering.md#enforce-and-verify). An allowed IP can still require sign-in, depending on the combination mode and configured exceptions.

For DynDNS, recreate the container with the current Compose file for [Docker Hub](../compose.dockerhub.yaml) or [a local build](../compose.yaml) to provide the private `/opt/angie/run/acl` tmpfs. The resolver updates address entries only when the set of addresses changes. An identical answer renews the validity period. Neither operation reloads Angie. Angie can confirm a match while the entry is valid. For missing or uncertain matches, near expiry or without the mount, Rust checks the current source and its exact deadline. The [DNS settings](#dynamic-data) also apply when the resolver is unavailable.

When management applies a policy change, the supervisor checks any changed Angie files with `angie -t` before activation. Check the activation result and investigate any rejected configuration before relying on a new policy.

## Evaluation order

**IP deny exception for HTTP-01.** On TCP port 80, all source IPs can request `/.well-known/acme-challenge/<token>` with GET or HEAD and no query when either condition holds.

- A test, issuance or renewal is active for this exact domain and token.
- **Acme passthrough** is enabled for this proxy host. This includes the time between tests.

Global blocks, host deny lists, hard locks, required Cloudflare connections and sign-in do not restrict these requests. [Local proofs take priority](http01-traffic.svg). For other paths the usual evaluation order applies.

1. A global blocklist match denies access, even to administrators and whitelisted addresses. Test a new list before assigning it here. Keep a local recovery path outside the web interface.
2. Cloudflare-only hosts require a verified connection address in Cloudflare's published proxy networks. This check alone does not establish which Cloudflare account forwarded a request. Consider additional origin authentication.
3. A matching whitelist exempts a client from hard and soft locks. A hard lock denies a request, including requests carrying an existing session. Soft locks apply to new sign-ins.
4. Calculate the host's network decision using the table below.
5. Apply authentication. In AND mode the network check must pass first. A matching login bypass list skips the login only after a successful network check. In OR mode a successful network decision suffices and other clients must authenticate. With no login configured, only the network decision applies.

| Allow match | Deny match | Result |
| --- | --- | --- |
| No | No | Default rule, initially Allow |
| Yes | No | Allow |
| No | Yes | Deny |
| Yes | Yes | Conflict rule, initially Deny wins |

**OR with Default Allow may admit everyone without login.** For a private LAN bypass, choose Default Deny, add the LAN under Allow and use OR, or keep AND and explicitly assign a bypass list. Never depend on OR to enforce both requirements.

### Blocked connections

**Settings → Error pages / codes → Blocked connection handling** controls what happens after a final HTTP access denial. It leaves the evaluation order, sign-in challenges and upstream responses unchanged. In OR mode a failed network check can still lead to sign-in.

- **444 · Close connection without a response** is the default. [Angie records 444](https://en.angie.software/angie/docs/configuration/modules/http/http_rewrite/) internally and sends no HTTP status line. Over HTTPS the TLS handshake has already completed. With HTTP/2 or HTTP/3 the client may see a stream error. Cloudflare may return [error 520](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-5xx-errors/error-520/).
- **403 · Forbidden** gives clients an explicit HTTP error. The reason stays in the gateway's [access logs and metrics](monitoring.md#blocked-http-requests).

To close both denied connections and unknown HTTP hosts, choose **444** and set **Unmatched requests** to **Follow blocked connection handling**. An explicit 404 remains in effect until changed.

![Blocked addresses and unknown hostnames on the same settings tab](screenshots/error-codes.png)

| Reason | Decision |
| --- | --- |
| `global_block` | A global blocklist matched. |
| `hard_lock` | An active hard lock applies. |
| `cloudflare_required` | The gateway could not verify the required Cloudflare peer. |
| `deny_list` | A matching Deny list determined the network denial. |
| `default_deny` | No list matched and the default rule denied access. |
| `unassigned_host` | The [default site](proxy.md#http) handled an unmatched HTTP request with 444 or 403. |
| `invalid_request` | Angie rejected a malformed request with 400 at the default listener and closed the connection with internal status 444. |

Malformed requests that reach the default listener's HTTP 400 error handler always close silently, including when a different default site or 403 response is configured. This runs before normal network policy evaluation when parsing fails early. Configured host and upstream HTTP 400 responses keep their original handling. Other protocol error statuses and TLS handshake rejections are unchanged.

### Require Cloudflare connection

When this switch is on, Angie must see a direct peer in the current Cloudflare ranges. A visitor connecting directly to the origin gets blocked even with an Allow match or a valid login. Cloudflare traffic still follows the host rules. Both lists evaluate the visitor address from `CF-Connecting-IP`. If this header is missing, they evaluate the Cloudflare peer address. On proxied requests the verified visitor address replaces both `X-Forwarded-For` and `X-Real-IP`. Access logs and host error country counters use that same address. An unavailable or expired Cloudflare range list blocks access until it recovers.

For example, with Default Deny and an Allow list for your office, office clients can pass the network check through Cloudflare. A direct connection from the office remains blocked. Use AND if you want all other addresses denied even with a valid password.

Only trusted peers may supply the client IP. The forwarded chain is traversed from right to left until the first untrusted hop. Configure the edge proxy to overwrite public forwarding headers. A directly connected untrusted sender cannot change its address by supplying these headers.

### Global checks through Cloudflare

The default site and unmatched HTTP-01 tokens without passthrough use global rules. HTTP-to-HTTPS redirects and the root of a stream sign-in page also enforce the service's network rules, hard locks and Cloudflare requirement.

With a global blocklist or active global hard lock, the gateway verifies the direct peer against Cloudflare's published ranges before using `CF-Connecting-IP`. Both the verified edge and the visitor must pass the global checks. A whitelist cannot override a global blocklist. Other peers and requests without the header follow the usual trusted proxy rules.

These global rules also enable background refresh of Cloudflare ranges when no service has **Require Cloudflare connection** selected. The gateway uses the local snapshot during requests. If a global check needs the Cloudflare ranges and the snapshot is missing or expired, it denies the request until the refresh succeeds. This can briefly affect requests with Cloudflare metadata just after enabling a global rule.

## OTP exemptions

Assign individual IP or network lists to the resource's OTP exemptions. A visitor on an enabled matching list can skip the one-time code. The password and user list membership still apply to GUI sign-ins. With TOTP Only, the code is the sole credential, so a match can open access directly. Every device sharing the address receives that exception. Use narrowly scoped, trusted addresses.

On streams with authentication enabled, network exceptions waive credentials only. The visitor still opens the authorization URL, confirms the shared-IP warning and keeps the browser tab connected. A stream set to No authentication uses its network rules directly.

The OTP exception never overrides a global block, Cloudflare requirement, hard lock or failed network decision. A soft lock still blocks a new sign-in. In OR mode a client that failed the network check must still supply the credential required by TOTP Only. Full login exceptions are separate. Missing references, invalid addresses and unsupported list types disable the OTP exception. DNS, country, combined and external feed lists cannot grant it.

## Locks and logs

Five consecutive failures for one client IP on the same host, stream or management scope produce a permanent soft lock. Successful authentication before the fifth failure clears that counter. If 16 addresses in one IPv6 /64 are locked on the same service, a single lock for the whole /64 replaces them. Removing an automatic lock starts a fresh count. TOTP Only always imposes a five-second delay on incorrect codes. Even a valid code cannot start a session from a soft-locked IP. Temporary account throttling is separate for each service. See [sign-in protection](auth.md). A whitelist preserves overlapping locks, so removing that exemption can reactivate an earlier block.

Use **Security** to manage rules or view them inside an assigned host or stream. Under **Logs**, select a tab and narrow results by scope where available. Sign-ins use pages of ten with browser-local times. File views show the latest 500 matching lines in UTC.

- **Sign-ins** supports IP and outcome filters. A rapidly changing view can be paused with the refresh switch.
- **HTTP access** reads the daily text files of the services you can manage.
- **Changes** shows configuration actions on assigned services. Managers see whether they performed an action, without the names of other operators.
- **Angie errors** is administrator-only. Each warning or error has its own line. The category and hint are followed by the [sanitized Angie diagnostic](monitoring.md#interpreting-angie-warnings). Earlier lines retain their original format.

## Traffic history and retention

**Overview → Angie · HTTP history without Management Console** includes the viewer’s currently assigned hosts and stream sign-in pages. The [per-host charts](monitoring.md#http-history-by-host) show only hosts, with separate bars for requests, sent bytes and received bytes. Changing a manager’s assignments changes which history they can see. Management traffic, unmatched requests, health probes and raw relay transfers are excluded. Missing periods and intervals outside retention have zero counts.

The worker saves nonempty hourly aggregates roughly once a minute. Only time, scope ID, counts and bytes enter traffic history. A crash can lose the current unflushed interval. Diagnostics follow the daily file rotation and log retention settings.

With monitoring enabled, select **General → Persist access logs** on a host or stream to retain its access events in daily text files. The setting is on by default. Existing explicit opt-outs are preserved. See [saving access events](monitoring.md#saving-access-events) for retention, write load and privacy.

## Dynamic data

A background worker refreshes sources. Requests use local snapshots. The worker has a 192 MiB address space limit, or the container’s lower inherited limit. If it stops, the supervisor restarts only that worker. Repeated failures increase the restart delay from one second to at most one minute. Existing snapshots keep their original expiry times.

- In **Settings → Network → DNS servers in lookup order**, enter one IPv4 or IPv6 address per line. Use `local` for the nameservers from `/etc/resolv.conf` at that position. The default order is `1.1.1.1`, `8.8.8.8`, then `local`. Up to 16 entries are allowed. The worker queries A and AAAA on one server at a time and stops at the first server that returns usable addresses. This applies to DNS entries in access lists, locks and trusted proxies. Public resolvers can see the names queried. For private zones, configure only your trusted internal resolvers.
- DNS records use the shortest returned TTL bounded to 60 seconds through 24 hours. Successful A and AAAA results are retained for the configured grace period after expiry, 300 seconds by default. Failed lookups retry after 60 seconds. Without a valid snapshot, DNS deny lists and soft or hard locks deny access to the affected scope, including management for global rules. This also applies before the first successful lookup. Expired DNS addresses cannot grant access, whitelist a client or bypass authentication. Ensure DNS works before adding global rules and keep a Docker recovery path available. Use Default Deny for private services. Set a short grace period for frequently reassigned addresses.
- **Trusted proxy DNS grace in seconds** applies independently of **List DNS grace in seconds**. Both default to 300 seconds (5 minutes) after the DNS TTL expires and accept 0–86,400 seconds. Zero stops using expired addresses immediately. Retries do not extend the deadline. Changing the server order or a grace period invalidates the affected snapshots and requests a fresh lookup. Older cached snapshots without a matching DNS policy also require a fresh lookup. If a forwarded address depends on a proxy with no valid snapshot, the gateway denies the request as `source_unavailable`. This includes the first lookup before a successful resolution. Direct requests without forwarded addresses and explicitly trusted IP ranges continue to work.
- The optional catalog in [feeds.json](../app/catalog/feeds.json) contains URLs only. Review upstream usage and redistribution terms before you enable a source. The [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) entries use newline-delimited JSON. The [Cloudflare](https://www.cloudflare.com/ips/) entries use plain text.
- Feed formats are plain text with `#` or `;` comments, headerless CSV using a zero-based column, JSON arrays of strings or objects, and newline-delimited JSON with an address key. JSON object roots may instead specify a key containing an array of addresses. Plain and gzip files are accepted. Input and expanded size are capped at 8 MiB each and 250,000 entries. The default update interval is six hours. The worker streams gzip decompression and reads one JSON or CSV row at a time. The selected CSV address field must fit in 4 KiB.
- Source URLs must use HTTPS on port 443. Redirects, embedded credentials and private destinations are rejected. Keep secrets out of URLs. Enforce egress isolation separately for sensitive networks.
- A failed feed update retains the most recent valid snapshot for the same URL and parser. A required feed with no valid snapshot denies access. Check its status before assigning it to the global blocklist. The separate Cloudflare-only check refreshes both official lists every six hours and allows one additional day of grace after expiry.
- **Settings → Network → Country source** defaults to [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite) ([IP Geolocation by DB-IP](https://db-ip.com/), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). No account or API key is required. [IPdeny](https://www.ipdeny.com/ipblocks/), the country provider used by [OpenWrt banIP](https://github.com/openwrt/packages/blob/master/net/banip/files/banip.feeds), remains available. YSNP keeps explicitly saved provider choices on upgrade.
- The worker checks the selected built-in provider every 24 hours, including after a failure. DB-IP publishes monthly files. Each check uses the current UTC month. IPdeny provides separate IPv4 and IPv6 archives. Both must validate before the new index can become active. The old IPdeny interval setting no longer applies.
- Each IPdeny archive is limited to 32 MiB before and after decompression. The MMDB limit is 64 MiB. The worker stores validated data in `/data/geoip/` and skips rewriting unchanged files. Existing `/data/country.ipdeny` and `/data/country.mmdb` files continue to work until the first successful refresh. If a download or validation fails, the last good data stays active. Country rules, access logs and monitoring use local lookups. A missing or unreadable database denies access when a country list is evaluated.
- Country lists and geolocation databases can disagree for hosted services. A network registration can cover several deployment regions. Changing the country source affects both logging and access decisions. Previously recorded log entries keep their original country code.
- **Test source** checks the selected source without saving, publishing a database or changing the next scheduled check. It validates the DB-IP or custom MMDB file, both IPdeny archives or the active local index when downloads are paused. Errors identify the failing stage. Private destinations, credentials in URLs and redirects are blocked.
- Existing custom URLs, manual MMDB installations and paused updates keep their settings. **Keep local data** stops downloads and keeps the last database. **Custom MMDB URL** accepts a direct HTTPS link to a raw or gzip-compressed country or city database. Fixed URLs refresh daily. Custom templates with `{YYYY-MM}` refresh monthly, except for the built-in DB-IP URL which is always checked daily. A successful MMDB download replaces the active IPdeny index.
