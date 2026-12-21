# Network access and sign-in protection

## Lists

YouShallNotPass creates no access lists on first startup. Administrators define lists and assign them to hosts, streams or the global blocklist. Managers can release a soft lock for an assigned resource. Only administrators can create or change lists, add locks, lift hard locks or exempt an address.

Use these entry formats.

| Type | Accepted values |
| --- | --- |
| IP | Single IPv4 or IPv6 addresses. IPv4-mapped clients use the equivalent IPv4 address. |
| Network | A CIDR prefix, a single IP or an inclusive range such as `10.2.0.4-10.2.0.17`. |
| DNS | Fully qualified names such as `office.example.org`. Use names controlled by a trusted operator. |
| Country | Two-letter country codes such as AT, CH and DE. |
| Feed | Public HTTPS URL or a source from the optional catalog. |
| Combined | Union of the enabled child lists, including other combined lists. Cycles are rejected. |

A disabled list matches nothing. Changes apply to all assignments. Review the global blocklist and incoming associations before disabling or editing a list.

## Evaluation order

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

Only trusted peers may supply the client IP. The forwarded chain is traversed from right to left until the first untrusted hop. Configure the edge proxy to overwrite public forwarding headers. A directly connected untrusted sender cannot change its address by supplying these headers.

## OTP exemptions

Assign individual IP or network lists to the resource's OTP exemptions. A visitor on an enabled matching list can skip the one-time code. The password and user list membership still apply to GUI sign-ins. With TOTP Only, the code is the sole credential, so a match can open access directly. Every device sharing the address receives that exception. Use narrowly scoped, trusted addresses.

On streams with authentication enabled, network exceptions waive credentials only. The visitor still opens the authorization URL, confirms the shared-IP warning and keeps the browser tab connected. A stream set to No authentication uses its network rules directly.

The OTP exception never overrides a global block, Cloudflare requirement, hard lock or failed network decision. A soft lock still blocks a new sign-in. In OR mode a client that failed the network check must still supply the credential required by TOTP Only. Full login exceptions are separate. Missing references, invalid addresses and unsupported list types disable the OTP exception. DNS, country, combined and external feed lists cannot grant it.

## Locks and logs

Five consecutive failures for one client IP on the same host, stream or management scope produce a permanent soft lock. Successful authentication before the fifth failure clears that counter. Removing an automatic lock starts a fresh count. A whitelist preserves overlapping locks, so removing that exemption can reactivate an earlier block.

Use **Security** to manage rules or view them inside an assigned host or stream. Under **Logs**, select a tab and narrow results by scope. Results are limited to 500 matches in pages of ten. The browser shows timestamps in its own timezone.

- **Sign-ins** supports IP and outcome filters. A rapidly changing view can be paused with the refresh switch.
- **HTTP access** displays the socket peer, method, response body size and status from the latest 2 MiB of current and rotated files. A peer can be a proxy. The management view omits paths, headers, host text and custom method names. It uses a server-generated scope to restrict manager visibility.
- **Changes** shows configuration actions on assigned services. Managers see whether they performed an action, without the names of other operators.
- **Nginx errors** is administrator-only. The supervisor reads Nginx diagnostics through a local pipe. Only the minute, severity, predefined category and event count are retained. The original messages may contain sensitive details and are discarded. Abrupt termination can lose the current batch.

## Traffic history and retention

**Overview → HTTP activity** shows requests by response class and the total response body size across the viewer's currently assigned hosts and stream authorization pages. The chart excludes the management console, default site, health probes and raw TCP or UDP connections. Select a bar for its interval details. The hourly view includes the current hour and 23 preceding hours. The weekly view uses seven UTC calendar days, including today. Missing history and periods outside the configured retention window have zero counts.

The worker updates totals approximately once a minute. It commits per-service hourly counters and the input offset together. Only the counters, timestamps and service identifiers are needed for charting. The raw HTTP access file contains peer IPs and host names. Restrict access to the data volume and backups.

The application rotates a nonempty access log after the UTC day changes or the file reaches 16 MiB, whichever the worker detects first. The check interval allows larger files under load. It asks the supervised Nginx process to reopen its files. Avoid running an additional external rotator. Archived files are removed once their last modification time is older than the retention setting, which defaults to 30 days. Diagnostics and traffic summaries expire by their aggregation timestamps. Backups and any external copies require separate retention policies.

## Dynamic data

A background worker refreshes sources. Requests use local snapshots.

- DNS records use the shortest returned TTL with a minimum of 60 seconds. Successful A and AAAA results are retained for the configured grace period after expiry, 300 seconds by default. Failed lookups retry after 60 seconds. An expired DNS entry matches nothing, which can also remove a deny match. Use Default Deny for private services. Set a short grace period for frequently reassigned addresses.
- The optional catalog in [feeds.json](../catalog/feeds.json) contains URLs only. Review upstream usage and redistribution terms before you enable a source. The [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) entries use newline-delimited JSON. The [Cloudflare](https://www.cloudflare.com/ips/) entries use plain text.
- Feed formats are plain text with `#` or `;` comments, headerless CSV using a zero-based column, JSON arrays of strings or objects, and newline-delimited JSON with an address key. JSON object roots may instead specify a key containing an array of addresses. Plain and gzip files are accepted. Input and expanded size are capped at 8 MiB each and 250,000 entries. The default update interval is six hours.
- Source URLs must use HTTPS on port 443. Redirects, embedded credentials and private destinations are rejected. Keep secrets out of URLs. Enforce egress isolation separately for sensitive networks.
- A failed feed update retains the most recent valid snapshot for the same URL and parser. A required feed with no valid snapshot denies access. Check its status before assigning it to the global blocklist. The separate Cloudflare-only check refreshes both official lists every six hours and allows one additional day of grace after expiry.
- Install a compatible MaxMind-format country or city database at `/data/country.mmdb`. An optional direct HTTPS download URL for a raw or gzip-compressed MMDB enables daily checks. On a successful update the validated file replaces the old file atomically. An unreadable database denies access when a country list is evaluated. An address with no country record matches no country.
