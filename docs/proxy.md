---
aliases:
  - "Angie routing and streams"
tags:
  - ysnp/routing
---

# Angie routing and streams

[Handbook](README.md) · [Custom proxy locations](locations.md) · [DNS-01 adapters](dns-providers.md)

The database is the source of truth. The [route renderer](../rust/src/routes/live.rs) generates the active Angie configuration on tmpfs. Review it in management. Save changes through the editor so they survive a restart.

Angie requires a Host header or HTTP/2 or HTTP/3 authority for every website and rejects absolute URLs in the request line. For HTTPS, the requested hostname must match the name sent during the TLS handshake (SNI). A mismatch returns HTTP 421, including when both names are aliases of the same host. Clients must open a connection for the requested name.

Angie limits each direct peer across public HTTP and HTTPS hosts to 60 requests per second, with a burst allowance of 120 extra requests and at most 64 active requests. HTTP/2 and HTTP/3 streams count individually. Excess requests receive HTTP 429. These limits apply before the trusted proxy check. Clients behind the same reverse proxy or NAT share this budget. The private health checks and sign-in timer use a separate listener.

Angie waits 10 seconds for request headers, 15 seconds between body reads and 15 seconds for an idle keepalive connection. It reuses a connection for at most 500 requests. TLS termination uses TLS 1.2 with ECDHE and AES-GCM or ChaCha20-Poly1305, or TLS 1.3. Session tickets are disabled. HTTPS-only sites with an assigned certificate default to a one-year HSTS policy unless explicitly disabled. Enable **HSTS subdomains** only when all subdomains support HTTPS. The gateway sends HSTS only over HTTPS. Browsers can remember the policy until its expiration even if the setting is later disabled.

## New proxy hosts

**Force HTTPS**, **WebSocket upgrade** and **Block common exploits** start enabled. The **Proxy redirects** switch starts off (`proxy_redirect off`), as do both [buffering switches](#uploads-and-request-buffering).

When you finish entering a source, **SSL/TLS → Certificate** selects a currently valid certificate covering all source domains, ignoring path prefixes. A matching wildcard takes priority over an exact certificate. For example, `*.example.org` covers `app.example.org` but neither `example.org` nor `a.b.example.org`. Saving checks the final domain list even if you never open the SSL/TLS tab. Without a match, Angie uses the default self-signed certificate for HTTPS. Manual selections survive domain changes. Choose **Automatic** to resume matching. Editing or importing an existing host preserves its certificate choice.

**Acme passthrough** is off by default. Only administrators can change passthrough and its destination port. While it is enabled, only they can change the host part of the destination, because that device answers the certificate challenges. Managers can still change the application port and folder. Enable it only for a trusted device that should be able to obtain a certificate for this host. Point public TCP port 80 at Angie. Angie first asks the private HTTP-01 responder for an active proof. A matching local test or validation takes priority. All source IPs can reach that proof, including globally denied and hard-locked addresses. With passthrough enabled, this exception covers every valid HTTP-01 token path on the host. A management error never triggers forwarding. For a missing token, Angie forwards only HTTP GET or HEAD requests for `/.well-known/acme-challenge/<token>` without a query string. This route bypasses the host login, host network rules and HTTPS redirect. The device receives the original hostname and challenge path over HTTP, without client cookies or authorization headers. The **HTTP challenge destination port** defaults to 80. For a destination of `https://device:5001/app`, choosing port 8080 sends the challenge to `http://device:8080/.well-known/acme-challenge/<token>`. Redirects returned by the device are passed through to the client. Other requests keep their usual routing. If the entire host goes to the wrong service, check the domain’s A and AAAA records and **General → Forward port**. This is a separate setting that also defaults to 80. **Force HTTPS** controls the browser connection independently of the upstream protocol.

Under **Advanced**, new proxy hosts use a 5-second connect timeout, 30-second send timeouts and a 100 MiB request body limit. The read timeout is 3600 seconds for hosts created with WebSocket upgrade enabled and 60 seconds otherwise. Turning off a timeout or the request size limit in the editor omits that directive and leaves Angie to inherit its value.

An upstream timeout while reading response headers means the backend did not send the next data in time. Check **Advanced → Upstream read timeout** (`proxy_read_timeout`) and compare it with the backend response times. This timeout limits gaps between reads, including the first response, and can affect idle WebSockets. The built-in inherited value is 60 seconds. Check custom directives for location overrides. Increasing the connect timeout does not extend the wait for response headers.

The editor warns before shortening a timeout, including when you turn off an override. A bare number means seconds. Use explicit units such as `250ms`, `60s` or `2m`. New timeout overrides must be positive. The separate maximum request size still accepts zero to remove its limit.

### Uploads and request buffering

Open **Hosts → Edit → Advanced**. New, existing and imported proxy hosts stream uploads and responses by default. YSNP generates `proxy_request_buffering off` and `proxy_buffering off` unless you explicitly enable either option. Each switch works independently. Saved settings remain in effect. Explicit Angie directives on the host take precedence over the controls. A custom location can override them for its own path.

- **Request buffering (uploads)** lets administrators make Angie collect the request body before sending it upstream. While off, **Request body buffer** shows **Off** and the size and presets are disabled. Each time you enable buffering, the size starts at `128k`. Enter a size or choose **Standard** (128 KiB) or **Upload** (256 KiB). **Streaming** turns buffering off. Opening a host with buffering enabled keeps its saved size.
- **Response buffering** lets Angie read ahead when the destination sends data faster than the client receives it. Leave it off for streaming responses.
- **Maximum request size** (`client_max_body_size`) applies in both modes. Allow for the entire upload, including multipart overhead. To disable the limit explicitly, set its value to `0`.

Streaming large transfers reduces temporary file usage. A slow client can keep the upstream connection open longer, and Angie generally cannot retry an upload once forwarding has started. Buffered uploads can fill the [96 MiB Angie cache](monitoring.md#ram-collector-and-resource-usage) shared by all hosts. The default configuration keeps response buffering in memory (`proxy_max_temp_file_size 0`).

**Reuse HTTP/1.1 upstream connections** is opt-in. HTTPS from the browser to Angie is supported. If the destination uses HTTPS, HTTP/2 or HTTP/3, the switch stays disabled and explains why. Keep the existing transport security on the destination. The gateway allocates a separate bounded pool per host and route (two idle connections per worker, 15-second idle timeout, 100 requests per connection, at most 64 pools). It preserves source-path rewriting, Host forwarding, WebSocket upgrade and the access check on each request. The initial implementation is limited to plain HTTP/1.1 origins with proxy redirects disabled, no forwarded Authorization, and no custom HTTP/server/location directives. It does not reuse HTTPS or HTTP/2/3 upstream connections, avoiding changes to legacy TLS session verification, connection-bound authentication or custom directive behavior. Only enable it for destinations that safely support persistent connections.

## Global performance settings

Under **Settings → Angie**, choose **Low Memory** (one worker), **Balanced** (two workers, the existing default) or **Custom** (1–8 workers). Consider one worker on low-traffic, single-vCPU systems. A reload can briefly retain old workers while requests drain. The optional shared 2 MiB TLS session cache and QUIC segmentation offload (GSO) are disabled by default; enable and measure on your system. GSO needs Linux UDP_SEGMENT support and has an effect only on QUIC listeners. The TLS setting does not relax upstream certificate verification. Explicit existing custom TLS/GSO settings take precedence.

Use `YSNP_PORTAL_WORKERS=2` in the Compose environment for a smaller Public worker pool. The valid range is 2–8 and the default is 8. This also reduces the number of decision channels to the gateway. A smaller pool can increase latency during concurrent logins.

## Test the primary destination

New proxy hosts start with HTTP on port 80 and **Persist access logs** enabled. When you select HTTPS and all destinations support a secure configuration, the editor selects **Up to HTTP/3 (QUIC)**. Enter the port used by your backend. Saved hosts keep their original settings.

HTTP destinations cannot use IPv4 or IPv6 link-local addresses. This includes mapped IPv4 addresses, DNS results, existing hosts, location overrides, alternative pages and HTTP-01 forwarding. Private LAN addresses remain supported. Replace link-local destinations before upgrading.

The gateway checks loopback and all local IPv4 and IPv6 interface addresses when preparing routes. A destination cannot point back to a gateway listener through the container's own address, a DNS name or a previously saved address. This includes custom locations, alternate targets and HTTP-01 forwarding. Other local services can use a separate port. Stream targets also cannot point to a local stream listener using the same transport protocol.

The icons at the top right of **Edit** let you enable or disable a host, switch maintenance mode on or off for proxies, view the host's logs or close the editor. Host actions apply to the saved configuration. Save any edits first.

Under **Hosts → General**, enter the public domain, protocol, destination and port. When switching an existing or imported HTTP host to HTTPS, enter the backend's TLS port. Verification starts enabled. The HTTP-01 port stays separate. Select **Test upstream connection** before saving. For a wildcard, supply an exact host for the test. This admin action uses the unsaved fields. Only one manual test runs at a time per management process. Its four independent checks run concurrently with deadlines of four seconds for HTTP/2 and HTTP/3 and seven seconds for HTTP/1.1 and WebSockets. There is no background polling.

1. For HTTPS, compare the issuer, names, validity dates and SHA-256 fingerprint with a trusted source. Set **Expected certificate DNS name** to the backend identity for verification and TLS SNI. Use **Private upstream trust bundle** for a self-signed device certificate or a private CA chain.
2. Keep **Verify HTTPS upstream certificate** enabled. This also applies to existing hosts that have no recorded choice or no confirmed exception. A certificate failure can produce a 502 for this destination. If a legacy device requires an exception, clear the verification checkbox and tick **I accept the risk of skipping verification of this HTTPS upstream**. Confirm the change when saving. It applies only to the primary destination for this host, across HTTP/1.1, HTTP/2 and HTTP/3. An impersonator could read or alter traffic. Custom HTTPS locations keep verification enabled. Re-enable verification as soon as the device has a valid certificate.
3. For **HTTP 200 with an empty body**, compare the public name with the HTTP Host used when connecting directly. Try the backend IP or its configured virtual host in **Upstream Host override** and repeat the test. For example, use `10.0.0.10` if that address serves the correct site. Enter a bare name or IP without a scheme, path or port. The override applies only to the main destination. X-Forwarded-Host keeps the public authority. Check redirects and cookies after changing it.
4. Save the host and confirm the sensitive action. Test the actual public URL. Client HTTP/2 and HTTP/3 settings are independent of this decision.

### Interpret the protocol test

| Result | What confirms support |
| --- | --- |
| HTTP/1.1 | A valid HTTP/1.1 response to an anonymous GET. The empty-body check uses this response. |
| HTTP/2 | A HEAD response negotiated over TLS/TCP as HTTP/2. An HTTP/1.1 response does not count. |
| HTTP/3 | A HEAD response over QUIC/UDP using HTTP/3 only. A TCP fallback cannot confirm this row. |
| WebSockets | A classic HTTP/1.1 upgrade with status 101, correct Upgrade and Connection headers and the matching Sec-WebSocket-Accept value. |

The optional **WebSocket path** is an absolute backend path such as `/socket`, without a query string. A blank field uses the destination path. This test-only field is never saved as a route. WebSocket upgrade starts enabled on new hosts and is independent of test results. A negative test on one path does not rule out support elsewhere. Some applications need authentication, an Origin header or a specific subprotocol. Blocked UDP, unavailable client support and handshake failures remain unconfirmed. Plain HTTP destinations skip both HTTPS-only checks.

The editor selects the highest confirmed eligible HTTP version for a new proxy unless you already made a manual selection. An existing host receives a recommendation only. The test never saves the form, disables verification, changes client protocols or automatically retries production requests on another version. A 401, 403 or 405 can confirm a transport even when the application rejects the request. Check the actual application after saving. Custom locations, advanced directives and authenticated flows are outside the test.

The [Rust probe](../rust/src/diagnostics/upstream.rs) checks the selected trust policy for each connection. The displayed chain comes from HTTP/1.1 and can differ on QUIC. The diagnostic sends no cookies or login credentials and follows no redirects. Prefer a DNS identity and check the actual public URL through Angie after saving.

![Red confirmation for an explicit TLS exception](screenshots/security-upstream-tls.png)

![General tab with destination and protocol test](screenshots/upstream-general.png)
![Protocol results and verified private certificate chain](screenshots/upstream-verified.png)

### Review the upstream certificate chain

The test lists the certificate chain and any additional certificates sent by the server, once per unique certificate. **Server** identifies a certificate sent over TLS. **System trust** and **Private trust bundle** identify locally supplied issuers. A server may omit the root. When neither side supplies it, obtain its public PEM from the operator. The probe does not download missing issuers.

1. Compare each candidate’s SHA-256 fingerprint with a trusted source, such as the CA administrator or a local export from the backend. A self-signed root sent by a server is not proof of identity.
2. Select **Server certificate** for the first entry or choose its issuing certificates. A self-signed device certificate can be trusted directly. An issued server certificate needs its trusted CA chain even when selected. Include the root and any intermediates missing from the server. An issued leaf does not pin the connection. Only currently valid certificates on this path can be added, and entries already in the bundle are skipped.
3. Choose **Add selected certificates** and confirm the fingerprint check. Selected certificates are appended to the unsaved PEM field, preserving existing entries. The limit is 16 certificates and 64 KiB. A private bundle replaces system trust for this host and all its custom locations.
4. Enable verification, test again and save the host. A trusted certificate still needs to match the configured name and validity period. When a self-signed device replaces its certificate, verify the new fingerprint before updating the bundle.

![Review the upstream chain before importing a CA](screenshots/upstream-chain.png)

### Upstream HTTP version

Under **Hosts → General → Upstream HTTP version**, select the highest version Angie may use for the origin. Each saved destination, including each custom location, negotiates independently of the visitor’s HTTP version. The **SSL/TLS** tab controls the client connection. ACME passthrough continues to use HTTP/1.1.

| Choice | Allowed upstream protocols, in order of preference |
| --- | --- |
| HTTP/1.1 | Default for existing, new and imported hosts. Classic WebSockets use this transport for all three choices. |
| Up to HTTP/2 | HTTP/2, HTTP/1.1, HTTP/1.0 over TLS on TCP |
| Up to HTTP/3 (QUIC) | HTTP/3 on UDP, then HTTP/2, HTTP/1.1 or HTTP/1.0 over TLS on TCP |

For either higher limit, enable HTTPS on the host and every destination. A TCP-only origin works with either selection. To use QUIC, allow UDP to the same destination port. The origin’s TLS identity and trust settings apply to every version. A lower HTTP version never changes an HTTPS URL to plain HTTP. The public Host header is preserved unless overridden.

When you remove HTTPS from the host or any destination, the editor resets the selector to HTTP/1.1 and disables it. Partial API edits that remove HTTPS also reset the upstream version. Review this change before saving, especially if you rely on upstream certificate verification. Restore HTTPS and choose the desired version again to re-enable it.

A gateway worker checks TLS ALPN on TCP and, for the HTTP/3 limit, QUIC on UDP. When a TLS server omits ALPN, the worker sends an unauthenticated `OPTIONS *` to distinguish HTTP/1.0 from HTTP/1.1. It sends no visitor data and follows no redirects. Matching destinations share results. The worker checks on activation and every five minutes, retrying unreachable destinations after 30 seconds. When startup finds only TCP under the HTTP/3 limit, the worker rechecks that result once after 30 seconds. A timeout keeps the previous choice for that policy. Before the first successful check the compatibility setting is HTTP/1.1 over TLS. The gateway keeps the results in tmpfs and Angie selects [proxy_http_version](https://en.angie.software/angie/docs/configuration/modules/http/http_proxy/) before forwarding. It never replays a request to try another protocol. Check the [access log](monitoring.md) for the version used.

### Classic WebSockets

Enable **Hosts → General → WebSocket upgrade** independently of **Upstream HTTP version**. Check older hosts because versions that disabled WebSockets when choosing HTTP/2 or HTTP/3 may have saved the switch as off. New hosts default to on. No database conversion is required.

| Incoming request with upgrades enabled | Up to HTTP/2 | Up to HTTP/3 |
| --- | --- | --- |
| Ordinary page, API or media request | Best available up to HTTP/2 | Best available up to HTTP/3 |
| Classic WebSocket upgrade | HTTP/1.1 over TLS/TCP | HTTP/1.1 over TLS/TCP |

Allow TCP on the same backend port as UDP for a QUIC origin that also serves WebSockets. The backend must speak HTTP/1.1 there. A WebSocket connection can coexist with a page served over HTTP/3. Failed normal requests are never replayed on another transport.

Angie evaluates lazy maps for a classic HTTP/1.1 GET with `Upgrade: websocket` and an `Upgrade` token in `Connection`. For HTTP/2 and HTTP/3 upstreams, an [in-location proxy_http_version](https://en.angie.software/angie/docs/configuration/modules/http/http_proxy/#proxy-http-version) selects HTTP/1.1 before connecting. The existing location keeps its access controls, URL mapping, cookie policy and upstream TLS settings. A successful tunnel returns 101. Check the access log after the connection closes for `https1.1-http1.1` on a secure classic handshake.

**Extended CONNECT.** [RFC 8441](https://www.rfc-editor.org/rfc/rfc8441.html) and [RFC 9220](https://www.rfc-editor.org/rfc/rfc9220.html) require the server to advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL` (0x08) with value 1. In local TLS and QUIC tests, Angie OSS 1.12.7 advertised HTTP/2 settings 0x03, 0x04 and 0x05 and HTTP/3 settings 0x01 and 0x07. Neither listener advertised 0x08. Clients need classic HTTP/1.1 WebSocket support. This setting does not enable a general CONNECT tunnel.

![WebSocket upgrade on a QUIC host](screenshots/websocket-upstream.png)

### Applications with their own login

Select **No authentication** to leave sign-in to the application. Angie still checks network rules, global blocks and locks with the gateway over `checks.sock`. This internal HTTP check sends no request body. Public forms use a separate listener and retain their own size limits.

Selecting **No authentication** in the host editor switches off **Pass Authorization to upstream** when you save. Check applications that need Bearer tokens or Basic credentials, since they may respond with HTTP 401 without this header. Enabling gateway authentication again leaves forwarding off until you explicitly enable it for a trusted backend. A location with an independent access policy has its own forwarding setting.

### Local management console

To open this gateway's own console on a dedicated HTTPS hostname, sign in on port 81 as an administrator. Under **Hosts**, create a host or edit the existing proxy and choose **General → Host type → Management console**. Enter one exact hostname, select a trusted certificate and restrict **Access** to trusted networks before enabling it. If Settings restricts the management hostname, use that same name. Remove assigned managers, custom locations and server directives before converting a host.

Saving this host type applies the same console protection as port 81. Angie first checks the host policy over `checks.sock`. It uses `auth_request` on `/run/console/auth.sock` for the Public session check, then sends protected requests to Management on `/run/console/http.sock` with a single-use key. Choose **Login → Management account only** for one sign-in with a management account and any required second factor. Existing optional application protection at `/_access/` remains a separate check. Console account pages and assets keep `/_gate/`. There is no destination address, Docker port loop or separate upstream certificate to configure. Normal application proxies continue to strip gateway cookies and reserve portal paths, even when their upstream uses port 81.

If a regular proxy to this gateway already shows the login page but returns 403 on submission, change that existing record. Keep the hostname and TLS certificate. The destination and port fields disappear when you choose **Management console**. Save, open the hostname in a fresh tab and sign in again. Angie reloads the configuration automatically. The direct port 81 login remains available during the change. A different application listening on port 81 should keep its usual proxy host.

The new hostname exposes the console wherever that HTTPS listener is reachable and host policy permits access. Angie's HTTPS listener on port 81 remains independent of host rules. Keep it on a trusted network. Initial setup and the management API remain on port 81. Metrics stay on port 82.

## Applying a change

1. Management checks permissions, field values, duplicate names, protocols and ports. A simple change to a display name only updates the record and its audit entry. For routing or policy changes the supervisor prepares a candidate on private tmpfs.
2. The supervisor compares every generated file, including the TLS material, with the current configuration. It runs `angie -t` before activating any changed files. A failed validation retains the previous configuration.
3. Management acknowledges the database transaction. A rejected change restores the saved configuration.
4. If the generated files changed, the supervisor replaces Angie so its Landlock rules cover the new files. When the files match exactly, it keeps Angie and the existing files. The gateway applies the updated access policy. A stream-only change reuses the active addresses of unrelated HTTP targets when available. Host changes, a full reload or a service restart refresh those DNS lookups.

Initial startup also validates the rendered configuration. An ambiguous transaction during activation fails closed and the next startup reconstructs routes from committed data. Raw HTTP, server and location directives are trusted administrative code with the privileges of the Angie runtime. Review migrated fragments before activation. Custom directives can circumvent generated access checks.

## HTTP

### HTTP/3 per host

**Hosts → SSL/TLS → HTTP/2** and **HTTP/3** control how clients reach Angie. Both default to on. HTTP/2 also accepts HTTP/1.1 and HTTP/1.0. HTTP/3 accepts all three lower versions, even on an older host saved with HTTP/3 on and HTTP/2 off. Turning off HTTP/2 clears HTTP/3. Turning off only HTTP/3 leaves HTTP/2 available. An assigned certificate, Force HTTPS, a login requirement or the management console type activates host HTTPS. Without HTTPS both switches are off and unavailable.

| Host | Destination and all custom locations | Client options | Upstream options |
| --- | --- | --- | --- |
| HTTP only | HTTP or HTTPS | HTTP/1.x | HTTP/1.1 |
| HTTPS enabled | At least one plain HTTP target | HTTP/1.x, HTTP/2, HTTP/3 | HTTP/1.1 |
| HTTPS enabled | All HTTPS | HTTP/1.x, HTTP/2, HTTP/3 | HTTP/1.1, up to HTTP/2 or up to HTTP/3 |

![Client TLS protocol controls](screenshots/websocket-client.png)

Turning off a client protocol leaves the selected upstream version unchanged. The [access log](monitoring.md#searching-access-logs) shows the client protocol followed by the upstream HTTP version when the backend returns headers, for example `http3-http1.1`.

**Streams → General → HTTP/3 on the sign-in page** controls the web portal independently of stream data. HTTP/3 uses QUIC on the same external port as HTTPS over TCP. It does not enable TLS on a plain HTTP host. The dedicated console and metrics ports remain TCP-only.

Publish both protocols in Compose and forward both at the firewall. After adding the UDP mapping, recreate the container once. See [installation](../README.md#ports) and [verification](development.md#check-http3). A build without the [Angie HTTP/3 module](https://en.angie.software/angie/docs/configuration/modules/http/http_v3/) continues serving HTTPS over TCP and shows a warning in the editor.

Enabled sites advertise HTTP/3 through `Alt-Svc` for one hour. Disabling it stops advertising HTTP/3 and prevents new QUIC connections for that name. A client with a cached advertisement may briefly retry UDP before using TCP. If all secure sites and portals have HTTP/3 disabled, Angie omits the UDP listener. HTTP/2 keeps its own switch.

### HTTP routing

- Public handles management sign-in over HTTPS on port 81. A configured management hostname restricts acceptable Host names. Use a distinct domain for administration. Install an appropriate certificate before exposing the service remotely.
- Port 82 serves [Prometheus metrics](monitoring.md#scrape-the-dedicated-http-endpoint) over HTTP only. Keep the port on a trusted network. The console stays on HTTPS port 81.
- Use TCP 80 for HTTP and TCP 443 for HTTPS. With HTTP/3 enabled, publish UDP 443 too. An unknown or missing TLS name fails during the handshake. For an unmatched HTTP request, **Settings → Error pages / codes → Unmatched requests** defaults to **Follow blocked connection handling**. This follows the [444 or 403 choice](access.md#blocked-connections). You can explicitly select 444, 403, 404, a welcome page, a 302 redirect or sandboxed custom HTML. Saved choices survive an upgrade. Custom pages have a 256 KiB limit. Static snapshots are stored by content digest.
- Angie uses `auth_request` before the content phase, including custom locations, redirects and 404 hosts. It sends [access checks](architecture.md#application-requests) directly to the access gateway. The check includes the `Authorization` header only for Basic authentication. `ysnp-public` handles [portal pages, forms and assets](architecture.md#browser-sign-in) over `public.sock`. Reserved paths begin with `/_gate/`, `/_nrg/` and `/.well-known/acme-challenge/`. Avoid overlapping custom locations. HTTP challenges and the default site apply global checks. HTTPS upgrades and stream sign-in redirects also check the destination’s network rules and hard locks before redirecting. A sign-in challenge still runs only over HTTPS. If certificate validation is blocked by these policies, use DNS validation.
- Login-enabled hosts force HTTPS. Without an assigned certificate, Angie uses a separate self-signed fallback that does not contain the management hostname. Replace it with a matching certificate before signing in. The application session cookies are stripped from requests to the backend. Set Forward Authorization only when required by the backend.
- Explicit Force HTTPS uses a 301 redirect for NPM compatibility. The implicit upgrade on login-enabled sites uses 308. On redirection hosts, Preserve path and query appends the original request URI directly. Omit a trailing slash in the destination to avoid a double slash.
- Static asset caching sets a 30-minute browser expiration. It does not create a shared response cache. The common-exploit option is a small rule set. HTTPS upstream connections use SNI and verify certificates by default. A private trust bundle replaces system trust for this host and its custom locations. The expected DNS name and the [confirmed verification exception](#test-the-primary-destination) apply only to the primary destination. Custom locations use their own destination names. Angie verifies each TLS connection using the generated trust files or the system CA store.
- Angie keeps ordinary proxied responses in memory by default with [`proxy_max_temp_file_size 0;`](https://en.angie.software/angie/docs/configuration/modules/http/http_proxy/). When a slow client fills the buffers, Angie pauses reading from the backend. This can keep upstream connections open longer. Explicit limits in advanced HTTP, server or location settings take precedence. If enabled, temporary proxy files use the container's `/tmp` tmpfs. This limit leaves uploads unchanged and does not apply to responses written by `proxy_cache` or `proxy_store`.
- With monitoring enabled, the [RAM collector](monitoring.md) processes events even when access log persistence is off. Saving individual requests to disk after parsing requires **Persist access logs** on that host or stream. This defaults to on and increases disk writes. Explicit opt-outs are preserved. Angie diagnostics are classified separately.
- Keep [all internal listeners](architecture.md#host-and-stream-portal) private. Calling an internal service directly bypasses trusted header generation. Publish only the configured Angie and stream ports.

## Filters

Assign ordered [request filter sets](request-filters.md) under **Hosts → Edit → Filters**. Angie evaluates the original normalized path before upstream prefix replacement. The first match wins. Select a response for **Deny** on the host. A location can replace the host order with its own sets.

## Custom locations

Use a literal prefix such as `/reports/`. Angie selects the most specific prefix for the normalized request path. Each configured location and the implicit root invoke a dedicated internal authorization check. Angie overwrites the incoming selector and scope, and strips them before contacting the backend. A revision ties the selector to the stored configuration. A stale worker selecting a superseded route receives a denial.

Omit `access` to inherit all host authentication and network rules. To require a separate Basic account list **and** a local network list, use this structure with the IDs of your own lists.

```json
{
  "path": "/reports/",
  "scheme": "http",
  "target": "reports",
  "port": 8080,
  "access": {
    "login": "basic",
    "user_list_ids": [12],
    "default_rule": "deny",
    "allow_ids": [15],
    "deny_ids": [],
    "conflict": "deny",
    "logic": "and",
    "forward_auth": false
  }
}
```

- A separate location policy replaces login, network rules and exceptions. Global blocks, Cloudflare requirements, host locks and log scope still apply. A network-only policy uses `"login": "none"` and no user lists. A policy with `"logic": "or"` and a permissive network decision can skip Basic authentication.
- A Basic location upgrades the entire host to HTTPS. Explicit overrides do not forward Authorization unless enabled. For imported overrides the source list determines forwarding. Set this only if the upstream is trusted to receive the credentials.
- `{"blocked":true}` denies the location. Missing or disabled linked lists and out-of-date API assignments fail closed. Resolve imported ACL errors before activation. A forced password change on an account assigned only to a Basic sublocation requires administrator intervention. The host portal cannot change a location-only password.
- Common advanced fragments can use `$forward_scheme`, `$server` and `$port` for the host target and `$forward_host` for the normalized original host with its matching port. Both `$x_forwarded_scheme` and `$x_forwarded_proto` reflect the connection to Angie. Access checks start from `$realip_remote_addr` before applying YouShallNotPass's trusted proxy rules. Existing NPM include files are not installed. Translate them before activation.

## Availability and maintenance

Under **Hosts**, select **Pause** to disable a host or **Play** to enable it. The striped barrier toggles maintenance mode for a proxy. Amber means that maintenance is selected. An enabled host in maintenance displays **Maintenance** in the status column. A disabled host stays **Disabled** until enabled again. Only administrators see the trash button. Each action requires confirmation and checks the current version of the host.

To change the response, open **Hosts → Edit → Pages**. The default **Neutral page** returns HTTP 503. Maintenance starts off. Switching it off preserves the selected response for the next maintenance window. A pending or failed certificate renewal keeps the currently assigned certificate selected. Check **Certificates** for the failure details and the expiry date.

- **When the destination is unavailable:** choose a neutral error, an alternative HTTP/HTTPS destination (hostname or IP and port), or custom HTML. Angie handles this passively when the primary connection fails and produces a gateway 502/504 before the response is sent. No additional polling is required. Actual HTTP 502/504 responses from an available application are passed through as before. The default preserves 502/504 and uses the configured gateway error page (neutral by default); an explicit offline custom page returns 503.
- **Enable maintenance mode:** requests stop reaching the primary and custom-location destinations after the configuration is validated and reloaded. Choose a neutral maintenance message (503), custom HTML (503), or an alternative destination. Turn maintenance off to resume the configured destination. In-flight requests or upgraded connections on old workers can finish during a graceful reload.
- For either alternative, supply optional custom HTML for the terminal fallback; leave it blank for the relevant neutral 503 page. A fallback is not attempted after a response has begun. GET/HEAD are the only methods forwarded to alternatives; other methods receive the terminal page to avoid duplicate writes. The alternative uses HTTP/1.1, the original path and query, its own Host header and verified HTTPS when selected. Client headers, credentials, cookies and request bodies are not forwarded, and alternative Set-Cookie is suppressed. Configure only trusted alternatives; URLs can contain sensitive data. This is a status-site fallback, not a transparent stateful cluster. The alternative cannot be the same configured destination or location endpoint. Its hostname must resolve when Angie validates the configuration.
- Access rules, hard/global blocks, per-location policies and required login precede availability responses, including maintenance. Existing explicit login exemptions still apply. The reserved portal/login routes and the intentional HTTP-01 exception (including enabled ACME passthrough) remain available for authentication and renewals. Custom server and location directives must be removed before enabling maintenance, since arbitrary privileged snippets could bypass the mode.
- Custom HTML is limited to 256 KiB and served with a sandboxing Content Security Policy (no script or external resources); inline styling and data images are allowed. Availability pages are internal and cannot be requested directly. The host list displays a **Maintenance** badge while enabled. The native API supports the same stored fields; NPM-compatible endpoints preserve the fields without changing their schema.

## Custom gateway error pages

In **Settings → Error pages / codes**, administrators can choose the neutral built-in response or enter custom HTML. In **Hosts → Edit → Pages**, proxy, redirect and 404 hosts can inherit the global preference (default), force the neutral response, or supply their own HTML. Assigned managers can edit their own hosts. The management console, stream authorization portal and metrics endpoint remain neutral.

Angie serves a content-addressed, internal static file generated by the route renderer when configuration is applied. The page requires no call to `ysnp-public` or polling. HTML is limited to 256 KiB, is not interpolated into Angie directives, and is delivered with no-store and sandbox CSP (inline CSS and embedded data images only). The original gateway HTTP status is preserved. Ordinary upstream application responses are passed through, including HTTP errors. Login prompts, redirects, ACME responses, private policy responses and silent 444 closes are not replaced. Unassigned malformed HTTP requests remain silent 444; early TLS protocol errors remain neutral. Explicit offline alternatives/custom HTML and maintenance responses take precedence. Existing database records need no migration.

## Public response privacy

The generated configuration requires the headers-more filter, installed from the same signed Angie repository as the server. Set `NGINX_HEADERS_MODULE` for installations where the module lives outside the default Debian path. Missing modules fail validation.

The HTTP filter removes the `Server` header, `X-Angie`/`X-Angie-*` and `X-Nginx`/`X-Nginx-*` headers, and common proxy/framework identifiers on all response statuses, including upstream responses. Native redirects and errors use short generic text while preserving the original status, destination and Basic challenge. Invalid HTTP-01 paths or methods and invalid metrics requests also return neutral text, independently of location-level error handling. Malformed default-listener requests retain their silent 444 close. Valid HTTP-01 proofs and device passthrough payloads are unchanged. The default welcome page contains no product name. The reload probe exposes only a random configuration identifier over a private Unix socket.

This reduces direct disclosure, not protocol fingerprinting. TLS handshake details, ALPN, HTTP/2 settings, QUIC/HTTP/3 behavior and timing can still suggest a server implementation. No anonymity guarantee is possible. Application HTML, application error bodies, cookies, custom headers and assets can independently reveal versions. Configure each upstream to suppress that information. The filter leaves application content intact, including TCP/UDP stream payloads. Audit privileged custom directives and operator-supplied pages separately. The authenticated console, authenticated metrics and internal logs intentionally retain Angie names for maintenance; restrict their ports to trusted networks.

## TCP and UDP

New streams start with **Persist access logs** enabled. Under **Streams → SSL/TLS**, **Automatic** matches the **Authorization hostname** against valid certificates when you save a stream with browser sign-in. A matching wildcard takes priority. If there is no match, the browser page uses its default self-signed certificate. You can also select a browser certificate manually.

**Terminate TLS on TCP port** stays off by default. To enable it, select a TCP certificate manually, even if a browser certificate already matches. Plain TCP, TLS passthrough and UDP require no certificate on the relay. Existing streams keep their assigned certificates.

The first enabled stream starts [ysnp-relay](architecture.md#on-demand-stream-process). Its event loop in [the relay](../rust/src/bin/ysnp-relay.rs) owns incoming TCP and UDP sockets, forwards bytes and asks the access gateway to check each new peer against the shared access policy. This permits live, per-IP revocation without reloading Angie for every authorization. For optional TCP TLS termination, ysnp-relay passes the encrypted connection to Angie over a private Unix socket. Angie uses the selected certificate and forwards plain TCP to the stream target. An authentication page always uses HTTPS and can use the same certificate. UDP payloads are passed through unchanged.

- Click a row to edit it. A linked stream name opens its authorization page. The pause or play icon disables or enables the stream. The crossed circle revokes all current browser grants for that stream. The trash icon deletes the stream. The editor also links to the stream's logs. Actions depend on your permissions.
- In bridge mode publish each incoming port for each selected protocol. Confirm that the address reaching the relay is the original source IP. Do not put an address-translating stream proxy in front of IP-based authorization. Publishing ports through Docker Desktop or a user-space proxy may hide the original address.
- Keep the stream page connected. The grant belongs to the source IP. **Other devices sharing this address can use the stream.** Multiple tabs on one IP share a browser authorization cohort. A missed close notification is handled by the configured timeout.
- Under **Streams → General → Browser connection mode**, choose **Restricted** (the default for new native streams) or **Unrestricted (Insecure)** (the previous behavior, retained for existing streams and NPM imports). The setting applies only when browser authorization is enabled; network-only streams still follow the configured IP rules.
- **Restricted TCP:** the first admitted connection starts a 60-second window that never renews automatically for additional TCP connections. At its end, new connections are denied even if all existing ones have closed. Already admitted TCP connections stay open while browser authorization and policy remain valid, subject to normal socket timeouts. To admit additional flows, explicitly select **Allow new connections for 60 seconds** in a currently authorized browser tab; it opens the two enabled protocol windows from the click without disconnecting existing flows. Ending every live tab and authorizing again also starts a fresh cohort. Heartbeats and opening extra tabs alone never extend a window.
- **Restricted UDP:** independent of TCP, the first admitted datagram starts a 60-second window for new source-IP/source-port associations. After the window, only the previously admitted, still-active associations can forward datagrams. An association expires after 60 seconds without a client datagram; a later datagram from that same source port is a new association and is blocked until a fresh browser grant or the explicit 60-second button. NAT rebinding may therefore need reauthorization. The window starts upon policy admission, even if the destination is unreachable.
- **Unrestricted (Insecure):** new TCP connections and UDP associations can be admitted for the lifetime of the browser grant. Anyone sharing the IP can use it. Restricted mode reduces, but does not eliminate, this shared-IP risk; another client behind the same NAT could be admitted during the initial window or spoof/reuse an active UDP source tuple. Neither mode replaces application-layer authentication, SSH keys, a VPN or end-to-end cryptography.
- Select **Block new connections** to immediately close the TCP and UDP windows or suspend unrestricted access. The block applies to all tabs for this stream and IP. Open connections and active UDP associations continue while the grant is valid. **Allow new connections for 60 seconds** opens a fresh window in restricted mode. **Allow new connections** resumes unrestricted access. Closing the last authorized tab or revoking access ends the grant.
- The authenticated browser panel refreshes every three seconds, more often for short grant timeouts. It lists established TCP sockets and active UDP associations for the same stream, source IP and grant cohort (protocol, source port, duration), plus each protocol's admission window. It uses the existing heartbeat and bounded in-memory relay socket information, even if monitoring is disabled. No payloads, other source IPs, credentials or internal upstream addresses are displayed.
- The relay checks every new client. Committing a change to an access list, stream network rule or lock queues an immediate check of active clients. Explicitly revoking a grant or closing its tab also triggers a check. The relay checks each stream and source IP once per pass. It closes both sides of denied TCP connections and discards denied UDP associations. Clients that remain authorized keep their connections.
- **Settings → Angie → TCP/UDP permission check interval** controls periodic checks, including detection of expired grants and missed close notifications. It defaults to 3 seconds. Values from 0.1 to 60 seconds accept a decimal point or comma. Longer intervals reduce database queries and can add up to one check interval after a grant expires. Idle TCP connections have a one-hour timeout and idle UDP associations expire in 60 seconds. TCP half-closes are propagated.
- Changing a target, incoming port, protocol or TLS route, disabling a stream or deleting it closes that stream's old listeners and connections. Route, authentication and connection-mode changes require fresh browser grants. The relay updates compatible listeners in place and acknowledges the change as soon as it takes effect. Five seconds is the confirmation timeout. A change to shared permissions or the privileges required to bind a port can restart the relay and disconnect other streams.
- Each TLS route uses a versioned private socket. A new Angie worker cannot redirect an older route to a different target through that socket. The relay discards authorization replies that overlap a revision change. It rechecks active clients and closes pending admissions with stale replies.
- Up to 16 active stream tabs can share a session. The limit is 64 per identified member, 128 per client network and 4,096 overall. Opening another tab does not evict an active tab. Closing a tab or letting its grant expire frees a slot.
- Across all listeners, the relay accepts up to 128 simultaneous TCP and UDP flows per client network and 384 overall. The per-stream limits also apply. For quotas, each IPv4 address and each IPv6 /64 counts as one network. Measure load before production use. Destination names resolve when a listener starts. Restart or reconfigure the stream after changing an upstream DNS address.
- If a public port is already in use or the target fails to resolve, check the service log and the actual listener. Angie checks its own configuration. Access log status 200 denotes acceptance by the stream policy and does not guarantee delivery to the upstream service.

## Smoke tests

Run the [local checks](development.md) after building. Test a successful and a denied request, credentials and cookie handling, host and location routing, HTTP-01 exceptions and the configured TLS policy. For streams, check admission, expiry, authorization renewal and live revocation with both TCP and UDP.
