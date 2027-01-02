---
aliases:
  - "Angie monitoring"
tags:
  - ysnp/operations
---

# Angie monitoring

[Handbook](README.md) · [Backup and restore](backup.md) · [CPU and memory measurements](performance.md)

See [VictoriaLogs](victorialogs.md) for remote storage, log queries and how to switch off local detail logs while keeping counters and locks.

Open **Operations → Monitoring** to configure traffic collection, allowed source IP lists and API key access. Select **Save** and confirm once. The server applies all three sections together. If another administrator has changed the settings, reload the page and review the current values before saving again. A mounted bearer token always takes precedence.

![All monitoring settings share a single Save button](screenshots/monitoring-settings.png)

Administrators can switch off **Operations → Monitoring → Enable monitoring**. It is on by default. Saving with the switch off stops all access logging, even for services with persistence enabled. Angie disables access logging and the samplers, archive writer and Angie error reader stop. The gateway removes the temporary `access.log` and `access.log.old` from its private RAM directory. Existing archives are preserved. Angie can still use tmpfs for temporary request and response buffers. Custom file logging or external Angie includes can override the logging policy. Remove them before turning monitoring off. The dashboard hides measurements and stops polling. Both `/metrics` and `/monitoring/live` return 404, even with a valid key. The key and log preferences are retained. The existing history still follows the log retention policy.

![Password confirmation when pausing monitoring](screenshots/monitoring-confirmation.png)

Authentication, security records, stream authorization checks and startup checks keep working. Re-enabling monitoring starts a new measurement window. Requests during the pause are never replayed. Angie's own server-wide counters can still include traffic during the pause.

**Overview** refreshes every three seconds while the page is visible. Angie asks Public to check the session on each refresh. Management serves `/monitoring/live` directly through Angie. This includes the service and lock counts, the live charts, the host table, recent services, sign-ins and any HTTP-01 result. The 60-second chart builds up in the browser. The server saves hourly totals about once a minute. History updates when new totals are available, keeping the selected period and the sort order in the live table. These views work independently of Prometheus.

**Angie · Responses by host** lists the response count, all five HTTP classes and body bytes for each visible host in the current sampled window. The aggregate rate includes stream sign-in pages. Both views exclude console traffic on port 81 and on the optional [management console hostname](proxy.md#local-management-console). Angie connection states include all listeners.

The console, access gateway and monitoring worker use `ysnp-management` in separate roles. Angie sends policy checks over a private Unix socket. `ysnp-public` handles browser sign-in and stream pages and `ysnp-relay` forwards TCP and UDP traffic. See [management scheduling](management-timers.md).

## What the numbers mean

| Signal | Source and scope |
| --- | --- |
| Requests/s, inbound and outbound bytes/s | Completed requests, request bytes and response body bytes divided by the sample window in seconds (30 by default). The first interval after startup can be partial. |
| Average duration | Mean Angie request time for completed requests with valid timing. Includes time receiving the request and sending the response. A dash means no measurements. |
| 4xx and 5xx | Counts over the same window. These include access rejections and missing paths. |
| Active, reading, writing, waiting | Server-wide [Angie status](https://en.angie.software/angie/docs/configuration/modules/http/http_stub_status/) from the private status socket. Shown only for administrators. Idle keep-alive connections count as active. |
| Engine and log health | A missing or stale measurement is displayed separately from zero traffic. The browser retries automatically. Dashboard access ends on session loss. |

Managers see HTTP data only for currently assigned hosts and stream authorization pages. The live endpoint checks assignments on each request. The traffic figures omit management requests, default virtual hosts, and raw TCP/UDP relay bytes. The Angie process counters include all listeners, including internal probes and management activity. A quiet server can therefore still report active connections.

## RAM collector and resource usage

Under **Settings → Angie**, configure the access log read interval from 1 to 60 seconds. The default is 30. Existing settings, including a saved 15-second interval, are preserved. Saving takes effect on the next sampler cycle. The HTTP window spans the last complete seconds at read time, with a minimum of 10 seconds and at least one read interval. The dashboard continues polling every three seconds between batches. Angie status, CPU, RSS and TCP/UDP sampling remain independent.

Angie sends monitoring events through a private Unix socket. Temporary request files use a separate tmpfs at `/opt/angie/var/cache/angie` in the container. Compose allocates up to 96 MiB for this cache across all hosts. A full cache can cause buffered transfers to fail. For large transfers, check the [buffering switches](proxy.md#uploads-and-request-buffering) under **Hosts → Edit → Advanced**.

With monitoring enabled, Angie keeps producing events in RAM even when **Persist access logs** is off. Dashboard and Prometheus counters continue updating. SQLite stores hourly traffic totals independently of [individual access events](#saving-access-events).

## HTTP history by host

**Angie · HTTP history without Management Console** covers HTTP requests to assigned hosts and stream sign-in portals. It excludes management traffic, internal probes, unmatched requests and raw relay transfers. **Inbound** measures the Angie request length (request line, headers and body) per second. **Received** shows the corresponding total in MiB for 24 hours or 7 days. Existing history retains its original totals and contributes zero received bytes before the new log format takes effect. **Outbound** and **Sent** measure response body bytes. These measurements exclude TLS overhead.

Choose **24 hours** for the current hour and the previous 23 hours, labeled in browser time. Choose **7 days** for today and the previous six calendar days in UTC. The selector updates the summary and all three charts together, keeping the live graphs and scroll position.

| Chart | Height of each stacked bar | Detail for one host |
| --- | --- | --- |
| Angie · HTTP history by host | Completed requests | Request count, 4xx and 5xx responses |
| Angie · HTTP traffic by host Sent | Response body bytes sent by Angie to clients | Bytes sent |
| Angie · HTTP traffic by host Received | Request bytes received by Angie from clients | Bytes received |

Each graph uses its own vertical scale. Compare the axis values when checking upload and download volumes. Each host keeps its color across all three graphs and both periods.

Hover over a segment or tap it to see that host’s values. Focus a bar with the keyboard to read the interval total and the contributing hosts. Managers see only their assigned hosts. Stream sign-in pages contribute to the summary only, so its totals can exceed the sum of the host bars. The three graphs share one history query and work with persistent access logs switched off.

![Hourly requests and bytes by service](screenshots/angie-http-history.png)

## Native Angie metrics

**Settings → Angie → Native Angie monitoring counters** is on by default. The monitoring service reads the private Angie status API with a timeout and response size limit. Dashboard refreshes and protected Prometheus scrapes share the full sample for up to three seconds. Between requests, the monitoring service collects only the counters needed for recent traffic rates. The raw API stays private.

Every host-specific series includes `host_id` and `host_name`. This includes the six Angie request, response and wire byte series with `scope="hosts_7"` for host 7, as well as host response classes and blocked requests. Every certificate series includes `certificate_id` and `certificate_name`. The names come from the configured records. If a name is missing, the exporter uses `Host #7` or `Certificate #7` with the corresponding ID. Listener totals, country aggregates and unassigned requests have no host label.

To show responses per second by host and HTTP status, use the following query.

```promql
sum by (host_id, host_name, status) (rate(angie_http_responses_total{host_id!=""}[5m]))
```

| Angie series | What it measures |
| --- | --- |
| `angie_native_metrics_up` | Availability of a fresh sample |
| `angie_connections_active` | All active client connections including idle ones. Available even when native counters are disabled. |
| `angie_http_protocol_requests_total` | Client protocol groups http, https, http2 and http3. See access logs for the exact HTTP/1.x version. |
| `angie_http_requests_total`, `angie_http_requests_processing`, `angie_http_requests_discarded_total`, `angie_http_responses_total` | Service activity and status codes. Discarded requests can lack a response. |
| `angie_http_wire_bytes_received_total`, `angie_http_wire_bytes_sent_total` | Traffic including headers |
| `angie_request_duration_seconds`, `angie_upstream_duration_seconds` | Histograms for completed ordinary HTTP requests and the final timed upstream attempt; successful upgrades and recognized standing connections are excluded |
| `angie_standing_connections_active` | Estimated number of open standing HTTP connections, by `type` (`websocket` or `stream`) |
| `angie_standing_connections_opened_total`, `angie_standing_connections_closed_total` | Cumulative successful opens and closes, by the same two fixed types |
| `angie_upstream_failures_total` | Estimated failures based on upstream 502 or 504 without header timing |
| `angie_tls_handshaked_total`, `angie_tls_reuses_total`, `angie_tls_failed_total`, `angie_tls_timedout_total` | TLS outcomes in monitored server zones |
| `angie_slab_pages` | Used and free shared memory pages across slab zones, separate from process RSS |

The administrator overview estimates p50, p95 and p99 by interpolation over cumulative histogram buckets. A dash indicates missing data or a percentile above the last finite bound (60 seconds). For a rolling five-minute p95 use `histogram_quantile(0.95, sum by (le) (rate(angie_request_duration_seconds_bucket[5m])))`.

Angie counts final statuses including 444 and 499, request bytes and response body bytes for all monitored HTTP requests. Only ordinary HTTP requests contribute to per-service latency sum and sample count. Native Angie maps recognize successful protocol upgrades (101), successful CONNECT tunnels and successful body responses with `text/event-stream` (SSE) or `multipart/x-mixed-replace` (for example MJPEG). HEAD, 204 and 205 responses are not treated as streams. HTTP errors, failed upgrades and ordinary slow HTTP requests remain in the latency statistics. TCP and UDP relay connections are already measured separately; their lifetimes never enter the HTTP latency histogram. Generic chunked responses, downloads, long polling and arbitrary streaming formats cannot be identified reliably without application-specific information, so they remain in ordinary HTTP latency rather than being silently excluded.

The administrator dashboard has a separate **Standing connections** table for WebSockets and other recognized HTTP streams. It displays **Open now**, **Opened total** and **Closed total**, without latency or duration statistics. Angie counts a successful open during response preparation and counts the close when the request ends. The monitoring service subtracts the two native counters, bounded below by zero, in the same private API sample; no extra polling, log scans, per-connection storage or new shared memory zone is needed. The open count is an estimate: connections opened before the new configuration was loaded are not counted, and an unclean worker exit can leave an unmatched open until the counters reset. A full Angie restart resets the counters. Ordinary HTTP keep-alive sockets and failed upgrades are not standing HTTP connections in this table. TCP and UDP traffic uses the separate relay statistics.

The former WebSocket/HTTP stream duration and handshake histograms are no longer collected or exported. Use `sum(angie_standing_connections_active)` for the combined live count or `increase(angie_standing_connections_opened_total[5m])` for successful opens during the last five minutes. The access log retains the actual duration internally and adds a fixed `long_lived` classification for the log-based fallback. No raw headers or new high-cardinality labels are exported. The fallback excludes 101 responses even with older logs; other recognized streams require the new classification. Standing connection counters are available only with native monitoring enabled.

The updated native latency zone and timed-count keys start fresh after the first configuration reload, so old standing connections cannot contaminate the new HTTP latency mean. Existing request and byte counters keep their usual lifetimes. Prometheus ranges spanning the migration can still include old samples until the range advances. The monitoring service derives live rates from successive samples and skips duplicate live aggregation in the log reader. Restarts and zone recreation can reset counters. The first sample sets a baseline. Turning off native counters restores log-based live totals. Turning off monitoring stops both paths.

The monitoring service processes buffered events for exact UTC hourly history, policy block reasons, country counts and detailed logs. These can arrive after the native totals. Monitoring also tracks rejected SNI, relay traffic, managed certificates, updates, sandbox state and Linux resources. Angie peer, cache and rate-limit statistics require corresponding configured zones and are outside this export.

## Process and stream graphs

Only administrators see global resources. CPU is measured in units of one logical CPU (100% per core). Angie RSS sums the master and worker resident sizes and can count shared pages more than once. Container figures use Linux cgroup v2 including page cache. Missing sources display a dash. The stream relay measures successful socket writes, not wire overhead. Upstream is toward the target and downstream is toward the client. A UDP association is active until closed or idle for 60 seconds.

The administrator dashboard shows TCP and UDP traffic in each direction with cumulative bytes and 60-second rate graphs. The browser computes average bytes per second from successive relay samples, starting with the reported rate.

The dashboard separates CPU and memory for the container, Angie and the Rust components. Process series retain their previous aliases for existing queries.

Process CPU readings use Linux per-process CPU clocks across all threads, with `/proc` ticks as a fallback. The dashboard displays two decimal places. One fully used core equals 100%. Angie runs one master and two workers by default; **Settings → Angie → Worker mode** can select one or 1–8 custom workers. The master manages configuration and workers handle connections. During a reload, older workers can stay alive to finish active requests. The process counters include the master and workers. Summed resident memory (RSS) can count shared pages more than once. Process metrics are sampled independently of access logs and remain available during a failed Angie status probe while kernel samples are fresh.

Additional series use the `youshallnotpass_` prefix.

| Suffix | Reading |
| --- | --- |
| `rust_management_cpu_percent`, `rust_management_rss_bytes` | Management and access services |
| `rust_public_cpu_percent`, `rust_public_rss_bytes` | Public forms, assets and sign-in page rendering |
| `rust_relay_cpu_percent`, `rust_relay_rss_bytes` | TCP/UDP forwarding process while running |
| `angie_cpu_percent`, `angie_rss_bytes` | Angie process group |
| `container_cpu_percent`, `container_cpu_seconds_total` | CPU consumption and cumulative seconds |
| `container_memory_bytes`, `container_memory_limit_bytes` | Memory usage and finite limit |
| `tcp_active`, `udp_active` | Current connections and associations |
| `tcp_opened_total`, `tcp_rejected_total`, `udp_opened_total`, `udp_rejected_total` | Opened flows and rejected admissions |
| `tcp_upstream_bytes_total`, `tcp_downstream_bytes_total`, `udp_upstream_bytes_total`, `udp_downstream_bytes_total` | Cumulative forwarded bytes. Use rate over a range for throughput. |

## Saving access events

Under **Hosts** or **Streams**, open a service to change **General → Persist access logs**. The switch defaults to on. After an update, records without a saved choice use the new default. Explicit off settings and imported `access_log off` settings remain off unless you enable storage for that service. The local management console has no per-host access archive. Disabling monitoring pauses all collection and preserves those choices.

For traffic without an assigned host, administrators can enable **Persist Unassigned HTTP logs** and **Persist TLS rejected logs** independently under **Monitoring**. Both default to on, including after an upgrade if no choice was saved. Explicit off settings are preserved. Each writes direct peer IPs and country codes to disk, which can increase write load. Only new events are saved. Open the corresponding **Logs** tab or click its column heading in the dashboard country table.

**Unassigned** records UTC time, the incoming protocol (`http`, `https`, `http1.1`, `https1.1`, `http2` or `http3`), the label `unassigned-http`, country code, peer IP, method, status, response bytes, and optional source and reason. Use **Logs → Unassigned → Block reason** to distinguish `invalid_request` from `unassigned_host` in current and archived logs. **TLS rejected** records UTC observation time, event type, country code, peer IP and the reason for the rejection. New unassigned HTTP entries end with `host=example.org` for the normalized requested name without a port, or `host=/` for an IP address, missing name or invalid name. This field contains no path or query. Older entries remain readable without it. New rejected TLS entries end with `sni=example.org` or `sni=/` if no valid DNS name was available. Treat these client-supplied names as untrusted. They can reveal private domains. Disable **Persist TLS rejected logs** to stop collecting names.

```text
2026-12-23T03:05:21Z TLS rejected ZZ 192.0.2.15  No matching HTTPS host (SNI missing or unrecognized) sni=unknown.example.org
2026-12-23T03:05:22Z TLS rejected ZZ 192.0.2.16  No matching HTTPS host (SNI missing or unrecognized) sni=/
```

The default HTTPS listener rejects the connection before HTTP. Check whether the client offered a name matching an enabled HTTPS host. The server address in the rejection diagnostic identifies the listener. Only a separate ClientHello message supplies the requested name.

With monitoring and TLS rejection persistence enabled, Angie sends filtered SNI messages through the existing private pipe. The log receiver keeps one candidate per worker (64 workers maximum) and matches both worker and connection IDs. Only explicit rejections are archived. Accepted handshakes can generate temporary candidates. The log stores lowercase DNS names without a trailing dot. Missing, invalid, IP-only or unmatched values become `/`. A full pipe can also cause missing names. Older lines remain unchanged.

After updating a running installation, restart Angie to load the packaged `angie-debug` executable. A configuration reload alone cannot switch binaries. Future emergency patches use the same build variant. An older active patch without debug support continues to return `/` until replaced. Filtering adds work per TLS handshake. No raw ClientHello or certificate contents are saved.

**Logs → Access** combines both decisions by default. Choose **Blocked** under **Decision** to show gateway denials, including network policy blocks, failed access checks and request filter actions **Deny**, **Not found** and **Drop**. **Allowed** shows the remaining requests, including errors returned by the destination. For example, an upstream 403 appears under **Allowed**. If an older record has no source, the viewer treats 401, 403, 429 and 444 as blocked.

With local reads, **Access** reads the files in `/data/logs/` (`./data/logs/` with the default mount). Each service gets its own directory on its first saved event. The folder and file prefix use the first domain without the path, or the stream authorization domain, with the service name as fallback. Unsafe filename characters are replaced and a wildcard becomes `wildcard.`. The numeric ID preserves access control across renames.

| View | Example active file under `/data/logs/` |
| --- | --- |
| Host access | `hosts/example.org-#7/example.org-#7-2026-12-22.log` |
| Stream access | `streams/db.example.org-#8/db.example.org-#8-2026-12-22.log` |
| ACME | `acme/acme.log` |
| Unassigned | `nginx/unassigned-http.log` |
| TLS rejected | `nginx/tls-rejected.log` |
| Angie errors | `nginx/error.log` |
| Management console access (administrators only) | `management/access.log` |
| Management service notices | `management/management.log` |
| Public | `public/public.log` |
| Relay | `relay/relay.log` |
| Changes | `changes/changes.log` |

**Logs → Management** shows internal Rust service notices such as startup, configuration reloads and updates. Only administrators can view these notices.

**Logs → Access** includes HTTP requests to port 81 and all configured management console hosts for administrators only. Choose **Management** in the **Scope** filter to isolate these requests. Managers cannot see this scope or its entries, even in the combined view. With access details enabled, request entries show UTC time, protocol, country, client IP, method, a fixed route name, status and response bytes. Paths outside the route list are redacted. Query strings, request bodies and credentials are omitted. Live chart and log refreshes are excluded. The viewer also separates older console request lines from internal notices when reading archived logs.

Requests to unknown sites belong to **Unassigned**. Service denials appear in **Access** with **Blocked** selected. The Management viewer skips duplicate host denial summaries written by older builds. Existing archives remain intact.

Files appear when an event is written. Each diagnostic has its own line. Angie errors show the configured name and stable ID when the server matches a known host or stream. Older ID-only lines stay unchanged. New proxy hosts use a 100 MiB request body limit. For existing hosts, open [Advanced → client_max_body_size](proxy.md) to set the limit. With the switch off, Angie inherits the configured limit (1 MiB by default). The `client_body_buffer_size` setting controls buffering only. The GUI reads these text files directly, including the ACME panel on **Certificates**. The process files contain selected application diagnostics. Raw console output can contain setup secrets. Changes are recorded after a successful transaction. Host and stream entries preserve the name at the time of the change, followed by a stable identifier such as `example.org [Host 39]`. Scope filters also match older ID-only entries. Managers only see changes on assigned services, with other operators anonymized. Sign-ins remain in a separate table.

The field immediately after the UTC timestamp shows the protocol received by Angie. HTTP/1.1 uses `http1.1` over plain TCP and `https1.1` over TLS. Earlier versions such as HTTP/1.0 retain `http` and `https`. Historical entries with these two labels can include HTTP/1.1. HTTP/2 and HTTP/3 use `http2` and `http3`. Search for `http1.1 | https1.1` to include both transports. A CDN such as Cloudflare can use a different protocol to reach Angie than the visitor used to reach the CDN. URL logging is independent of the protocol field. Saved URLs keep their original `http://` or `https://` scheme. Raw TCP and UDP traffic and rejected TLS handshakes have no HTTP scheme. Older lines remain readable without this field.

For proxy hosts, Angie appends `-http1.0`, `-http1.1`, `-http2` or `-http3` when it receives complete response headers from the final upstream attempt, including error responses. The suffix uses the active route’s `proxy_http_version` and shows the actual choice for this request, which can be below the configured maximum. For example, `http3-http1.1` means the client used HTTP/3 and Angie used HTTP/1.1 to the backend, with or without upstream TLS. Local replies, access denials, cache hits without an upstream exchange and connection failures without response headers retain just the client protocol. Existing files are unchanged.

The remaining host and stream access fields are the hostname from the log folder without its ID, two-letter country code, IP address, method or relay protocol, status, bytes, an optional response source, an optional block reason and an optional HTTP URL. The writer uses the local country database and cached IP results. A lookup never sends the address to an external service. Private or unknown addresses and a missing database produce `ZZ`. The console preserves the original text of older lines, including IP-first entries and lines with internal service IDs. For a host with **Require Cloudflare connection**, the access check supplies the visitor IP after verifying the Cloudflare peer. Requests without a verified visitor address use the direct peer IP. TCP and UDP events have no URL.

### HTTP-01 response sources

Enable **Persist access logs** on the host. Open **Logs → Access → HTTP-01 source** to filter by the final response. The internal lookup before passthrough does not create a second entry.

| Source | Meaning |
| --- | --- |
| `acme-local` | The local HTTP-01 responder returned an active proof. This includes local tests and HEAD requests. |
| `acme-passthrough` | Angie sent HTTP/1.1 to the [configured device](proxy.md) and received response headers, including redirects and errors. Check the status to see whether it served the proof. |
| `acme-missing` | No local proof matched and passthrough was off. The responder returned 404 without contacting a device. |

```text
2026-12-25T10:01:00Z http1.1 nas.example.org ZZ 192.0.2.4 GET 200 87 acme-local
2026-12-25T10:01:02Z http1.1-http1.1 nas.example.org ZZ 192.0.2.4 GET 404 14 acme-passthrough
2026-12-25T10:01:05Z http1.1 lab.example.org ZZ 192.0.2.4 GET 404 0 acme-missing
```

These examples omit URLs. In sanitized URL mode, the challenge token appears as `[redacted]`. A 200 describes the HTTP response only. Check **Logs → ACME** for the certificate order result. Historical lines without a label cannot identify the responder.

### Other response sources

Other HTTP 4xx and 5xx entries include the source after the byte count. `access-denied` means the access check returned 401 or 403. `upstream` means the upstream returned response headers. `angie` covers local responses, client disconnects and gateway failures without complete upstream headers. Older entries remain unchanged.

```text
2026-12-23T03:05:19Z http1.1 unassigned-http CN 192.0.2.14 GET 499 0 angie host=/
2026-12-23T03:05:20Z https example.org AT 192.0.2.15 GET 403 9 upstream https://example.org/
2026-12-23T18:54:08Z http3-http1.1 mail.example.org ZZ 10.100.0.254 GET 301 162 https://mail.example.org/
2026-12-23T18:54:09Z http3 mail.example.org ZZ 10.100.0.254 GET 444 0 access-denied reason=deny_list https://mail.example.org/
2026-12-23T18:54:10Z http1.1 unassigned-http ZZ 192.0.2.14 GET 444 0 angie reason=unassigned_host host=example.org
2026-12-26T09:05:45Z http unassigned-http ZZ 192.0.2.15 GET 444 0 angie reason=invalid_request host=/
```

### Choosing how much of a URL to save

In **General**, choose the URL setting below **Persist access logs** for each host or stream sign-in page. The setting affects new entries only. Previously saved lines remain unchanged on disk, in the live view, in searches and in compressed history. The service label, IP address and traffic counters are independent of this choice.

| Option | URL saved for a request to `https://example.org/photos/42?size=small` |
| --- | --- |
| Disabled URL | No URL field |
| Domain only | `https://example.org` |
| Domain and sanitized path (default) | `https://example.org/photos/42` |
| Domain and allowlisted paths | `https://example.org/photos/42` if `/photos/42` is listed, otherwise `https://example.org` |

Domain entries include the scheme and any explicit port. Enter up to 64 exact, case-sensitive paths, one per line, each starting with `/` and up to 256 characters long. A path never includes its children automatically. Omit query strings, wildcards, percent encoding, duplicate slashes and relative segments. Sensitive matches keep only the domain even if listed.

Angie filters the original request URI before writing the RAM log. It omits query strings, headers and bodies. The receiver checks the selected policy again before queuing the event. In sanitized mode the first recognized marker masks the rest of the path. For example, `/api/key/abc/details` becomes `/api/key/[redacted]` and `/code/123` becomes `/code/[redacted]`. ACME challenge values are always masked. Percent-encoded and unsupported paths become `/[redacted]`.

Matching is case-insensitive. Built-in terms cover `token`, `password`, `secret`, `session`, `reset`, `invite`, `oauth`, `auth/`, `otp/`, `totp`, `challenge`, `passcode`, `code`, `key`, `api-key`, `api_key`, `apikey`, `_sealed`, `_csrf`, `verification`, `activate` and `recover`. Administrators can extend these terms for every service under **Settings**. Enter up to 32 literal terms, one per line, each with 1–64 ASCII letters, digits, dots, underscores or hyphens. The filter can match part of a word. Use **Domain only** or **Disabled URL** if unrecognized paths could expose private information.

### Searching access logs

Use **Quick search by client protocol** under **Logs → Access** to select `http`, `https`, `http1.1`, `https1.1`, `http2` or `http3`. These links replace the search text and keep the selected scope and IP filter. **All** clears the search text. A client filter such as `http3` includes historical `http3` lines and all `http3-…` pairs. Enter `http3-http1.1` in **Search** for that exact pair. A request logged as `http2-http3` matches the `http2` client filter.

The [HTTP-01 source](#http-01-response-sources) buttons also keep the scope and IP filter. Search for `acme-passthrough 404` to find device-side misses or `acme-local | acme-passthrough` for both response paths. These terms match the source field only. To search for the same text inside a URL, use `url:acme-local`.

For a more specific search, combine protocols, country codes, URL fragments and HTTP status codes in **Search**. Separate terms with a space to require all of them. Use `|` between alternatives. The scope and IP filters apply to every alternative, including during live refresh and when loading older entries. Hover over the information icon for examples.

- `AT /api 5xx` finds Austrian requests whose saved URL contains `/api` and whose status is 500–599. The forms `5XX` and `5**` work the same way.
- `-favicon` excludes lines containing that text, ignoring case. `-url:js` restricts the exclusion to the URL. Country codes, status patterns and protocols still match their own fields, so `-DE -5xx -http3` excludes all three.
- `http3 -favicon | http2 -404` applies each exclusion only to its own alternative. Use the same exclusion on both sides of `|` to apply it to both groups.
- `DE 404 | AT 403` finds German requests with status 404 or Austrian requests with status 403.
- `url:js` looks for the fragment `js` in the saved URL. Use this prefix when a fragment looks like a country code or status.

Search accepts up to 16 terms and 256 characters. The console checks current permissions and filters on each request. It preserves UTC timestamps, spacing and exact byte counts. The live view searches up to 4 MiB of today's logs and shows up to 500 matches. Disable **Follow** to keep your reading position.

### Rotation and retention

The log writer splits each local detail file at 64 MiB between batches. **Settings → Local detail log limit in GiB** defaults to 5 GiB and accepts 1–1024 GiB. It covers recognized local log files across all services, including compressed parts. The oldest files are removed to make room, preferring closed parts for the same day. This may shorten the configured retention period. Database statistics, counters, lock state, backups and remote VictoriaLogs storage are outside this limit. Keep free space for compression and the database.

The viewer skips unreadable files and oversized legacy gzip archives so other logs and earlier days stay accessible. Inspect a skipped archive directly on the Docker host.

Live log views pause polling while the tab is hidden and check for updates when it becomes visible. For local files, each refresh verifies permissions, filters and file metadata. If these inputs are unchanged, the server skips reading and sending the same lines again. VictoriaLogs views still query the remote store on each visible refresh so they can pick up events from other writers.

Once a day after midnight UTC, the writer compresses the previous day with fast gzip compression. Startup catches up on missed rotations. The access files keep their date and gain `.gz`. Other files rotate to date-stamped names such as `nginx/error-2026-12-22.log.gz` and new events go to `nginx/error.log`. All these archives use **Settings → Log retention in days** (1–365, default 30). Rotation and retention continue when monitoring is off. Late arrivals can create an additional part. Older shared files move from `/data/access-logs` to `/data/logs/legacy` on upgrade. Choose **Load older entries** to pause refresh and prepend up to 500 matching lines. The first click continues before the displayed entries in the active `.log` files, including filtered views. Older daily archives follow only after those files are exhausted. The server keeps up to 256 recent positions in RAM without log contents. If a position expires, choose **Return to latest**. A scan can return zero matches and still have an earlier window to search. Each click searches up to 4 MiB of uncompressed text. Large gzip files may take longer because decompression starts at the beginning. No decompressed file is written. Choose **Return to latest** to resume live updates.

The raw Angie input stays in RAM. SQLite keeps sign-ins and hourly totals, with no individual access events in those totals.

**Disk writes and privacy.** Busy services can generate large files containing IP addresses. The writer batches up to 4,096 lines at a time and queues at most 65,536 events. Saving starts at the next full second after enabling the service setting. The writer runs at the log read interval or when a batch fills. A crash or full queue can lose events. The management log reports overflow and write failures.

Turning storage off stops new events. The console hides expired lines after the configured retention period (30 days by default). Whole files are deleted after all lines for that UTC day have expired. Keep the directory private. New [snapshots](backup.md) exclude the files. Back them up separately if needed.

On the first start after upgrading, the gateway exports the previous SQLite access history to separate daily `-legacy-` files and drops the old table only after a successful export. If the export fails, check disk space and permissions before restarting to retry. Existing snapshots are unchanged.

## Scrape the dedicated HTTP endpoint

Use `http://SERVER-IP:82/metrics`. The HTTPS console on port 81 and the optional management console host both return 404 for this path. Port 82 serves only the metrics endpoint. Requests use the direct peer address for global blocks and management hard locks. The console hostname restriction does not apply to port 82.

### Restrict the source IP

1. Open **Access → Access lists** and create a list containing only static IPv4 or IPv6 addresses, CIDR networks or ranges. For example, enter `192.0.2.15` on its own line for a single scraper. Entries with DNS names, feeds and countries are excluded from this selector.
2. Open **Operations → Monitoring → Prometheus access**. Search under **Allowed source IP lists**, select the lists and click **Save**.
3. Check that the scraper can still reach `/metrics`. If a proxy or source NAT sits in front, use the address Angie actually sees. Forwarded client IP headers are ignored. Other clients sharing that peer address also pass this check.

No selection permits all source IPs. With a selection, the peer must match at least one enabled list. A selected empty or disabled list grants no access. Global blocks, management hard locks and the independent bearer key setting still apply. The filter only affects `/metrics`. It works with a mounted key and with keyless scraping. Changes take effect on the next request without a restart.

### Configure the scraper

The metrics listener handles connections sequentially. A slow client can delay other scrapes. Keep port 82 internal. For a scraper on the Docker host with bridge networking, set `YSNP_METRICS_PORT=127.0.0.1:82` in the Compose environment, recreate the container and scrape `http://127.0.0.1:82/metrics`. For a remote scraper use a private address and restrict the published Docker port to its source IP in the firewall. Host networking ignores port mappings, so enforce this restriction on the host. Keep the bearer key and the metrics allow list enabled.

**Network protection.** The HTTP connection carries the bearer key and metric values in clear text. Restrict access to your scraper over a private network or VPN. Remove the port mapping if only containers on the same Compose network need to scrape `http://ysnp:82/metrics`.

The supplied bridge configuration publishes `81:81` and `82:82` on all interfaces. No bind variables are needed. Before upgrading, restrict both ports to trusted sources. If a remote GET reports **connection refused**, check `docker compose port ysnp 82`. A mapping to `127.0.0.1` only accepts local connections. Update the Compose file, then run `docker compose up -d --no-build --force-recreate ysnp` during a maintenance window. This interrupts active connections. Check the mapping again and verify TCP reachability from the scraper. A protected endpoint should return HTTP 403 to a GET without credentials from an otherwise permitted peer. A HEAD request is not a valid scrape. Updating `/app` alone cannot publish a new port. If you publish another host port, set `YSNP_METRICS_PUBLIC_PORT` in the container environment to show that port in the console. The development override publishes port 28082. With host networking, reserve TCP port 82 on the host.

**HTTP GET `/metrics` requires a bearer API key by default**, including after upgrading an installation that previously allowed anonymous scrapes. Existing scrapers without a key will receive HTTP 403. When monitoring is off, the endpoint returns HTTP 404 regardless of the key setting.

1. Sign in as a management administrator and open **Operations → Monitoring**. The page shows the scrape URL and whether **Require API key** is on. A management session or management API token cannot authorize a scrape.
2. Select **Copy key**. Store the key in a private file readable by the Prometheus service, for example `/run/secrets/metrics_token` inside the Prometheus container. If automatic copying fails, use your browser’s copy command on the selected key. Keep it out of URLs, shell history, access logs and source control.
3. Add the following job to your [Prometheus configuration](https://prometheus.io/docs/prometheus/latest/configuration/configuration/). Replace the hostname and port with the gateway address reachable from Prometheus. Remove any previous `tls_config` for this job.

```yaml
scrape_configs:
  - job_name: youshallnotpass
    scheme: http
    metrics_path: /metrics
    scrape_interval: 15s
    scrape_timeout: 5s
    authorization:
      type: Bearer
      credentials_file: /run/secrets/metrics_token
    static_configs:
      - targets: ["proxy.example.test:82"]
```

4. Validate with `promtool check config /etc/prometheus/prometheus.yml` and reload Prometheus. Check `up == 1` for scrape success and `angie_up == 1` for a healthy Angie probe.

The gateway generates the key once and encrypts it in `gate.sqlite` with the installation key. Protect backups because they include both the database and `master.key`. Restarting the gateway preserves the key and your access choice. Turning **Require API key** off and on reuses the same key. The key grants access only to metrics.

To allow keyless scraping, turn off **Require API key**, select **Save** and confirm. Omit the `authorization` block in Prometheus. Anyone who can reach the metrics listener and passes its network rules can then read metrics, including host and certificate IDs and display names. Restrict access to trusted networks.

## Use an external bearer token

An external secret takes precedence over the generated key and any saved choice to allow keyless scraping. The management page shows the file status and hides the key and switch. A missing, unreadable or invalid configured file blocks all scrapes.

1. Create a random secret in a private directory outside the checkout and data volume. Give the gateway and Prometheus access to matching copies.

```sh
umask 077
openssl rand -hex 32 > metrics_token
export YSNP_METRICS_TOKEN_PATH="$PWD/metrics_token"
sudo chown 0:0 "$YSNP_METRICS_TOKEN_PATH"
```

2. From the project directory include the optional Compose override. Preserve your existing project name and any other overrides. Keep the host path in your deployment configuration for future recreation.

```sh
docker compose -f compose.yaml -f compose.monitoring.yaml up -d
```

3. Under **Operations → Monitoring**, check for **Token configured**. Use the same Prometheus configuration shown above. The gateway rereads the file for each bearer authentication attempt. Use a regular file containing 32–128 ASCII letters, digits, hyphens or underscores with an optional trailing newline. File symlinks are rejected.

The Compose override explicitly sets `YSNP_METRICS_TOKEN_FILE` to `/run/secrets/metrics_token`. For manual mounts, set this variable to the absolute path inside the gateway container to enforce file authentication even if the mount is missing at startup. The gateway also detects a file at the standard path automatically. Once detected, removing that file blocks scraping until it returns or the gateway restarts.

Rotate both copies together. Recreate any container whose bind mount still points to an old inode after atomic replacement. Removing both the external configuration and the mount and restarting the gateway restores the saved local choice. Check **Require API key** before exposing the listener.

## Prometheus migration

Update alert rules, recording rules and dashboards when upgrading. Use the current selectors below for Angie. Historical samples remain under their original names until Prometheus expires them.

| Previous selector | Current selector |
| --- | --- |
| `nginx_up` | `angie_up` |
| `nginx_connections_*` | `angie_connections_*` with the same suffix. Use the existing active gauge only once. |
| `nginx_http_requests_total` | `angie_http_listener_requests_total` across all listeners including monitoring |
| `youshallnotpass_nginx_cpu_percent`, `youshallnotpass_nginx_rss_bytes` | `youshallnotpass_angie_cpu_percent`, `youshallnotpass_angie_rss_bytes` |
| `youshallnotpass_landlock_enabled{process="nginx"}` | `youshallnotpass_landlock_enabled{process="angie"}` |

The existing `angie_http_requests_total{scope="…"}` counter remains per service. Adding it to the listener total would count service requests twice.

## Exported metrics

The endpoint returns [Prometheus text format 0.0.4](https://prometheus.io/docs/instrumenting/exposition_formats/) with HELP and TYPE records. The endpoint exposes host and certificate IDs, display names, certificate status and HTTP status classes. Display names may contain domains or internal information. Restrict access or configure a scrape token. Use Prometheus target labels for instance and environment.

| Series | Type | Meaning |
| --- | --- | --- |
| `youshallnotpass_certificate_validity_days` | Gauge | Original lifetime from start to expiry in fractional days |
| `youshallnotpass_certificate_remaining_days` | Gauge | Days until expiry, negative after expiration |
| `youshallnotpass_certificate_status` | Gauge | Value 1 for the current `status` label, e.g. `ready`, `expired`, `queued`, `waiting_for_dns_timeout` or `error` |
| `angie_up` | Gauge | Latest private status read succeeded and is fresh |
| `angie_connections_active`, `angie_connections_reading`, `angie_connections_writing`, `angie_connections_waiting` | Gauges | Current connection counts by state |
| `angie_connections_accepted_total`, `angie_connections_handled_total` | Counters | Accepted and handled connections |
| `angie_http_listener_requests_total` | Counter | Requests across all Angie listeners |
| `youshallnotpass_update_available` | Gauge | 1 when the stored check reports an available app update, including one staged for restart. 0 when current, unchecked or the check failed. Scraping never contacts GitHub. |
| `youshallnotpass_last_sample_timestamp_seconds` | Gauge | Unix time of the latest probe attempt |
| `youshallnotpass_access_log_up` | Gauge | RAM log available and collector caught up, regardless of persistence |
| `youshallnotpass_country_events_total` | Counter | Logged IP country and event type for TLS rejections, unassigned HTTP requests and host 2xx, 4xx and 5xx responses |
| `youshallnotpass_tls_handshakes_rejected_total` | Counter | Explicit TLS handshake rejections at the default HTTPS listener, before HTTP |
| `youshallnotpass_unassigned_http_requests_total` | Counter | Requests logged by the Angie default site |
| `youshallnotpass_unassigned_http_responses_total` | Counter | Default site responses split by `status_class` (1xx through 5xx) |
| `youshallnotpass_unassigned_http_response_bytes_total` | Counter | Response body bytes logged by the default site |
| `youshallnotpass_http_blocked_requests_total` | Counter | [Gateway blocks](#blocked-http-requests) by scope, reason and status |
| `youshallnotpass_http_requests_total` | Counter | Logged service requests |
| `youshallnotpass_http_request_bytes_total` | Counter | Logged service request bytes including headers and body |
| `youshallnotpass_http_response_bytes_total` | Counter | Logged service response body bytes |
| `youshallnotpass_http_client_errors_total`, `youshallnotpass_http_server_errors_total` | Counters | 4xx and 5xx service responses |
| `youshallnotpass_http_request_duration_seconds_total`, `youshallnotpass_http_timed_requests_total` | Counters | Sum and sample count of measured ordinary HTTP service durations; excludes successful upgrades and recognized HTTP streams |

Certificate gauges use `certificate_id` and `certificate_name` for each record in **Certificates**. The exporter omits duration samples when the relevant dates are unknown. Only the current status is emitted. For example, use `youshallnotpass_certificate_remaining_days < 14` for an expiry alert and `youshallnotpass_certificate_status{status="error"} == 1` for failed orders.

**TLS handshakes rejected** on the administrator dashboard is a cumulative count since monitoring started. With monitoring enabled, the default HTTPS server sends filtered rejection events to the existing nonblocking pipe. The reader counts explicit `ssl_reject_handshake` events such as missing or unrecognized SNI. It discards the raw message and unrelated informational events. There are no IP or hostname labels, database writes or extra polling jobs. Other TLS failures and client disconnects are excluded. Under heavy load a full pipe can drop events. Monitoring pauses collection while disabled. To graph rejections over five minutes use `increase(youshallnotpass_tls_handshakes_rejected_total[5m])`.

Expand **Angie · Requests and TLS rejections by country** on the administrator dashboard. Totals start with the monitoring process. The dashboard shows English country names. Hover over a name to see the two-letter code used in the Prometheus `country` label. **Unassigned HTTP** counts requests handled by the Angie default site across all response codes, for example when no configured hostname matches. **Host 5xx** and the `host_5xx` country metric exclude Angie gateway errors (502 or 504 with no complete response headers from the final upstream attempt). This includes connection failures and timeouts. A backend that returns its own 502 or 504 still counts. Host totals and access logs retain both cases. For host responses the country uses the verified Cloudflare visitor address when available. Other events use the direct peer address. `ZZ` means unknown, private, missing address or unavailable database. The default [country source](access.md) is DB-IP Country Lite. YSNP checks the selected built-in provider every 24 hours. Previously counted events retain their original code.

| `event` | Counted once for |
| --- | --- |
| `tls_rejected` | An explicit handshake rejection on the default HTTPS listener |
| `unassigned_http` | Any request on the default HTTP site, including its 404 responses |
| `host_2xx` | A configured host returning HTTP 200–299 |
| `host_4xx` | A configured host returning a client error |
| `host_5xx` | A configured host returning a server error, excluding Angie 502/504 failures before upstream headers |

Management, stream sign-in pages and assigned 1xx and 3xx responses are excluded. The [country lookup](../rust/src/feeds/table.rs) reads the local IPdeny or MMDB data. Country totals use aggregated labels. They do not export individual client addresses.

```promql
sum by (country, event) (increase(youshallnotpass_country_events_total[5m]))
```

The administrator dashboard shows **Unassigned** in **Angie · Responses by host**, including when there are no configured hosts. It counts logged HTTP requests handled by the default site. These counters exclude management, internal probes, stream portals and configured hosts. They never use incoming hostnames as labels. A 404 returned by a configured host stays with that host. TLS handshakes rejected before an HTTP request produce no HTTP sample. The dashboard shows the current sample window. For five-minute totals use `increase(youshallnotpass_unassigned_http_requests_total[5m])`.

The counter `youshallnotpass_host_http_responses_total` has five series per configured host, including idle hosts. Match `host_id` to the number on **Hosts**. `host_name` is the configured display name. Renaming a host starts new series. Replace old Grafana filters such as `status_class="2xx"` with `status_class="Success (2xx)"`. The `status_class` values are Info (1xx), Success (2xx), Redirect (3xx), Client-Error (4xx) and Server-Error (5xx). These count the logged status, so a 101 upgrade counts while interim 100 responses before a final 200 do not count separately. All aliases share a host ID. Stream portals and management requests do not enter these series.

```promql
sum by (host_id, host_name, status_class) (rate(youshallnotpass_host_http_responses_total[5m]))
```

Use `rate(youshallnotpass_http_requests_total[5m])` for traffic and `increase(youshallnotpass_http_server_errors_total[5m])` for errors. For mean request time in milliseconds use the following query, which omits periods without timed requests.

```promql
1000 * rate(youshallnotpass_http_request_duration_seconds_total[5m])
/ (rate(youshallnotpass_http_timed_requests_total[5m]) > 0)
```

For availability alerts, monitor `up{job="youshallnotpass"} == 0` as well as both health gauges. When Angie itself stops, the HTTPS endpoint also becomes unreachable.

The visible dashboard refreshes every three seconds. An authorized dashboard request or scrape collects Angie status, CPU, RSS and TCP/UDP counters when the previous sample has expired. If Angie is unavailable, the next request can retry after one second.

After the initial counter sample, the monitor sleeps while there is no HTTP traffic and no dashboard or metrics reader. The event collector signals completed service requests in batches, even when access log persistence is off. During traffic the monitor refreshes the rolling counters at most once every three seconds. The first request after a quiet period counts against the last baseline. Older requests age out of the window as usual.

This optimization requires a container with the updated supervisor. Older supervisors and disconnected event channels use the previous three-second polling interval. The access log interval in Settings (30 seconds by default) and active stream authorization checks are independent.

The first enabled stream starts the relay. The relay can wait with all listeners closed after you disable the last active stream. Idle listeners wait for socket events or configuration changes. Active flows keep their half-second housekeeping interval. The TCP/UDP permission check interval in **Settings → Angie** defaults to 3 seconds and accepts fractional values from 0.1 to 60 seconds. Committed access changes and explicit revocations trigger an additional check of active clients, even when monitoring is off.

Service counters reset at process startup and when monitoring resumes. The collector skips old records, keeps up to two retired log descriptors across rotation and drains up to one chunk per configured interval second (maximum 32 chunks) per descriptor per read. Each chunk holds up to 1 MiB or 8,192 lines. The live window holds at most 4,096 service IDs per second. During a backlog, stale input or overflow the health gauge falls to zero and affected series are omitted. Sustained overload or rapid repeated rotations can lose live samples. Hourly history uses the same parsed events.

## Log processing

The access log reader recognizes the exact JSON format generated by YouShallNotPass and extracts the fields needed for counters and the RAM log directly. Escaped values, alternate field order and older formats use the JSON parser. Both paths apply the same limits and skip incomplete lines until they are complete. Hourly aggregates are written in batches of up to 128 rows. IP addresses, methods and URLs stay out of those aggregates.

The Angie error reader caches up to 128 diagnostic fingerprints and their classifications in memory. Repeated errors reuse the classification. The reader resolves the host and severity for each line. The cache holds no raw messages or request fields.

## Blocked HTTP requests

When monitoring is enabled, `youshallnotpass_http_blocked_requests_total` counts [gateway decisions](access.md#blocked-connections) independently of file persistence. Only observed combinations appear. The default listener reports malformed HTTP requests it would otherwise reject with 400 as `invalid_request` with status 444, separately from `unassigned_host`. Older 400 entries remain unchanged. The labels are `reason`, `status` (444 or 403) and `scope`. Host and stream scopes include `host_id` and `host_name` or `stream_id` and `stream_name`. The other scopes are `default`, `admin` and `metrics`. IP addresses, URLs and access list names never appear in these labels.

```promql
sum by (scope, reason, status) (increase(youshallnotpass_http_blocked_requests_total[5m]))
```

With persistence enabled, saved host, stream portal and unassigned HTTP lines include `reason=…` after the source. The console and metrics endpoint do not create access files. Upstream 403 responses, ordinary authentication failures and TLS rejections before HTTP do not increment this counter. The internal access check can still report 403 in the access gateway when the final Angie result is 444.

## Investigating HTTP 403 responses

**Console login only.** If the login page opens through a proxy hostname but `POST /login/challenge` returns 403, try the direct HTTPS console on port 81. A regular proxy to this same gateway removes private cookies before forwarding the challenge. Use the [Management console host type](proxy.md#local-management-console) for this hostname. Keep CSRF protection enabled.

With monitoring enabled, correlate the host and time under **Logs → Access** with **Blocked** selected with the [blocked request reason](#blocked-http-requests). Review the affected resource and its matching network, lock and sign-in policy. Management accounts and application list members have separate authentication rules.

An HTTP 403 can also originate in an Angie directive or in the application behind the proxy. The access log's response size alone cannot distinguish the source. When both the HTTP redirect and HTTPS application are denied for several hosts, check the global entries first.

## Interpreting Angie warnings

With monitoring enabled, check **Logs → Angie errors** for upstream TLS failures. Angie keeps raw request diagnostics out of the container log. An expired upstream certificate still fails verification. Renew the backend certificate and check its chain and expected DNS name.

**Proxy header hash** means Angie could not build an optimal lookup table for proxy headers. The generated HTTP configuration uses `proxy_headers_hash_max_size 1024` and `proxy_headers_hash_bucket_size 128`. Explicit HTTP overrides take precedence for each setting separately.

**Empty request URI** means Angie tried to use a named error handler before it had a URI. The generated configuration routes early request-line errors through a fixed internal URI. Default-listener HTTP 400 errors close silently and log `reason=invalid_request`; other request-line errors retain the original HTTP status. A malformed request alone does not identify a bot.

Open **Logs → Angie errors** as an administrator or read `/data/logs/nginx/error.log`. Each warning, error, critical message, alert or emergency includes the Angie diagnostic after the summary. **Other Angie diagnostic** means that no category matched. Read the text at the end of the line for the actual reason. **Reading client request** identifies the processing phase. A dash means that part of the summary was unavailable. The discarded details of older entries cannot be recovered.

The first timestamp is the UTC time when the gateway recorded the event. Angie can include its own timestamp in its process time zone. The process and thread numbers, connection number, system error, server and upstream address appear when available. For example, `20#21: *146` identifies process 20, thread 21 and connection 146. Use the timestamp and these identifiers together to correlate events. A connection can carry several requests. A warning during configuration reload may have no connection or host at all. The reader limits each input line to 8 KiB and marks oversized entries with `[truncated]`.

The reader extracts a limited set of request fields. It uses the service's **Persist access logs** setting for matched servers and **Unassigned HTTP** otherwise. When enabled, the context can include a client address, host, request method, filtered path, HTTP version and referrer origin. The service URL setting also limits request, upstream and subrequest paths in new diagnostics. **Disabled URL** also suppresses the incoming host and referrer. The client address is the peer reported by Angie, which may be a proxy. When disabled, the reader omits client addresses, host headers, referrers and request paths. Operational details such as the server name and upstream address can still appear.

Query strings, raw request headers, quoted request fragments, local paths and recognized sensitive values are omitted or replaced with `[redacted]`. A configuration warning can retain the file name and line number. Keep the error log private. Safe-looking URL paths, addresses and custom module diagnostics may still contain personal or deployment-specific information. Review entries before sharing them.

**Management unavailable** identifies Angie connection errors involving the private console or access-check socket. Compare the time with startup and application restarts. For persistent failures, check the [service health](../README.md#operator-commands) and the container log. A different upstream socket may belong to another service. A single request can produce several diagnostics.

A temporary file warning means that Angie wrote part of a request or response to the cache. The transfer can still complete successfully. If transfers fail, check free space on `/opt/angie/var/cache/angie`. For HTTP 413, check **Maximum request size** separately.

The configuration warning `worker_connections exceed open file resource limit` compares the configured connection count with the process file limit. Compose sets soft and hard `nofile` to 8192 for 2048 configured connections per worker. Recreate the container for changed limits to apply. An actual shortage of connection slots is shown separately as **Connection capacity**.

## Isolation status

The supervisor reads counters for its service tree and passes numeric samples to the monitoring worker. The exporter needs no general access to `/proc`. Review **Settings → Security** to confirm the inherited supervisor policy and individual process status.

The following gauges use boot results and the current process sample. Each required role must install its sandbox before becoming ready. Scraping does not run a kernel probe.

| Metric | Meaning |
| --- | --- |
| `youshallnotpass_landlock_available` | 1 when the enforcement probe at boot passed. |
| `youshallnotpass_landlock_abi` | Reported kernel ABI, or 0 if unavailable. |
| `youshallnotpass_landlock_enabled{process="public"}` | 1 for the running, sampled Public process. The same gauge covers `angie`, `management` and `relay`. Inactive processes are omitted. |
| `youshallnotpass_public_seccomp_enabled` | 1 when the protected Public process is running in the sample. |

See the [runtime isolation policy](architecture.md#filesystem-access) and [operating requirements](rust-migration.md#build-and-start).

## Upstream failure reasons

Search **Logs → Access** with **Allowed** selected for `reason=upstream_empty_response` (proxied GET, status 200, zero body bytes sent), `reason=upstream_gateway_error` (local 502) or `reason=upstream_timeout` (local 504). An empty response can be intentional. The byte count describes the downstream transfer. A 502 returned by the backend with complete headers retains the source `upstream`. These conditions do not increment policy block counters.

In **Logs → Angie errors**, look for `reason=upstream_certificate_untrusted`, `upstream_certificate_name_mismatch`, `upstream_certificate_expired`, `upstream_certificate_not_yet_valid`, `upstream_tls_error`, `upstream_connection_refused`, `upstream_connection_failed`, `upstream_timeout` or `upstream_closed`. Only recognized diagnostic prefixes receive a reason. The access stream does not carry the TLS verification error. Matching the streams by IP or timestamp can confuse concurrent requests, so details stay with the original diagnostic. Use [the manual test](proxy.md#test-the-primary-destination) to check a specific destination.
