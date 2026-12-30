---
aliases:
  - "Angie routing and streams"
tags:
  - ysnp/routing
---

# Angie routing and streams

[Handbook](README.md) · [Custom proxy locations](locations.md) · [DNS-01 adapters](dns-providers.md)

The database is the source of truth. `lib/proxy.rb` generates `$DATA/nginx/nginx.conf` and the management UI can preview it. Avoid editing the generated file, which is replaced on startup and configuration changes.

## New proxy hosts

**Force HTTPS**, **WebSocket upgrade** and **Block common exploits** start enabled. **Proxy redirects** and **Response buffering** start disabled, which adds `proxy_redirect off` and `proxy_buffering off`. Enabling either removes its generated override. Response buffering controls data flowing from the destination to the client. Existing and imported hosts retain their settings.

When you finish entering a source, **SSL/TLS → Certificate** selects a currently valid certificate covering all source domains, ignoring path prefixes. A matching wildcard takes priority over an exact certificate. For example, `*.example.org` covers `app.example.org` but neither `example.org` nor `a.b.example.org`. Saving checks the final domain list even if you never open the SSL/TLS tab. Without a match, Angie uses the default self-signed certificate for HTTPS. Manual selections survive domain changes. Choose **Automatic** to resume matching. Editing or importing an existing host preserves its certificate choice.

**Let's Encrypt port 80 passthrough** is off by default. Enable it only for a trusted device that should be able to obtain a certificate for this host. Point public TCP port 80 at Angie. Angie uses `proxy_pass` to check Ruby-Management memory first. A matching local test or validation takes priority. All source IPs can reach that proof, including globally denied and hard-locked addresses. With passthrough enabled, this exception covers every valid HTTP-01 token path on the host. A management error never triggers forwarding. For a missing token, Angie forwards only HTTP GET or HEAD requests for `/.well-known/acme-challenge/<token>` without a query string. This route bypasses the host login, host network rules and HTTPS redirect. The device receives the original hostname and challenge path over HTTP, without client cookies or authorization headers. The **HTTP challenge destination port** defaults to 80. For a destination of `https://device:5001/app`, choosing port 8080 sends the challenge to `http://device:8080/.well-known/acme-challenge/<token>`. Redirects returned by the device are passed through to the client. Other requests keep their usual routing. If the entire host goes to the wrong service, check the domain’s A and AAAA records and **General → Forward port**. This is a separate setting that also defaults to 80. **Force HTTPS** controls the browser connection independently of the upstream protocol.

Under **Advanced**, each generated directive has its own switch and value. New proxy hosts use a 10-second connect timeout, 120-second send timeouts, a 128 KiB request-body buffer and a 100 MiB request-body limit. The read timeout is 3600 seconds for hosts created with WebSocket upgrade enabled and 120 seconds otherwise. Existing and imported hosts retain their explicit values and previous inheritance rules. Turning off a switch preserves its value but omits the directive; custom directives take precedence.

### Uploads and request buffering

Administrators can change **Hosts → General → Request buffering (uploads)** independently of **Response buffering**. New proxy hosts stream uploads by default (`proxy_request_buffering off`). Existing and imported hosts keep their saved preference. When an older host has no preference, it continues to inherit Angie's setting, normally on. Explicit custom directives take precedence.

Leave request buffering off for large uploads. The destination can receive the body as it arrives, so a slow client can occupy an upstream connection for longer. Once transmission has started, Angie generally cannot retry the request. With buffering enabled, large uploads can fill the default 128 MiB tmpfs shared with temporary proxy files and monitoring events. There is no disk fallback.

Under **Advanced**, the **Standard** (128 KiB) and **Upload** (256 KiB) presets turn request buffering on. **Streaming** (128 KiB) turns it off. Presets update the switch in General without saving, changing response buffering or adjusting the body limit. For uploads above the default 100 MiB, increase `client_max_body_size` to cover the full request, including multipart overhead. A value of 0 disables the size limit.

**Reuse HTTP/1.1 upstream connections** is opt-in. The gateway allocates a separate bounded pool per host and route (two idle connections per worker, 15-second idle timeout, 100 requests per connection, at most 64 pools). It preserves source-path rewriting, Host forwarding, WebSocket upgrade and the access check on each request. The initial implementation is limited to plain HTTP/1.1 origins with proxy redirects disabled, no forwarded Authorization, and no custom HTTP/server/location directives. It does not reuse HTTPS or HTTP/2/3 upstream connections, avoiding changes to legacy TLS session verification, connection-bound authentication or custom directive behavior. Only enable it for destinations that safely support persistent connections.

## Global performance settings

Under **Settings → Angie**, choose **Low Memory** (one worker), **Balanced** (two workers, the existing default) or **Custom** (1–8 workers). Consider one worker on low-traffic, single-vCPU systems. A reload can briefly retain old workers while requests drain. The optional shared 2 MiB TLS session cache and QUIC segmentation offload (GSO) are disabled by default; enable and measure on your system. GSO needs Linux UDP_SEGMENT support and has an effect only on QUIC listeners. The TLS setting does not relax upstream certificate verification. Explicit existing custom TLS/GSO settings take precedence.

For smaller Ruby thread pools, set `YSNP_PORTAL_WORKERS=2` through Compose and recreate the container. Valid values are 2–8; 8 is the unchanged default. This changes Public workers, their matching Management decision channels and access listener workers together. A smaller pool can increase latency with concurrent logins. The supervisor still starts and checks the isolated child; no access check is bypassed.

## Test the primary destination

Under **Hosts → General**, enter the public domain, protocol, destination and port. Select **Test upstream connection** before saving. For a wildcard, supply an exact host for the test. This admin action uses the unsaved fields. Only one manual test runs at a time per management process. Its four independent checks run concurrently with deadlines of four seconds for HTTP/2 and HTTP/3 and seven seconds for HTTP/1.1 and WebSockets. There is no background polling.

1. For HTTPS, inspect the issuer, subject or alternative names, local validity times and SHA-256 fingerprint. A private CA and a wrong name can fail independently. Paste the issuing CA bundle under **Private upstream CA certificates** and set **Expected certificate DNS name** to the backend identity for verification and TLS SNI. A short-lived leaf certificate is unsuitable as a CA.
2. Keep verification enabled. For a trusted legacy destination with an invalid certificate, disable **Verify HTTPS upstream certificate**, read the warning and check **I accept invalid certificates** before testing or saving. This explicitly permits an unauthenticated primary server for HTTP/1.1, HTTP/2 or HTTP/3. TLS still encrypts traffic. A server impersonating the target can read or alter it. The exception keeps custom HTTPS locations verified. Legacy HTTP/1.1 settings remain effective until edited. Re-enable verification after replacing the certificate.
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

Ruby uses the system curl executable for the two HEAD requests. Each transfer checks the configured trust policy independently. The displayed certificate chain belongs to the HTTP/1.1 connection and may differ on QUIC. The diagnostic sends no cookies or login credentials and follows no redirects. A successful IP identity check in Ruby does not guarantee identical IP matching in Angie. Prefer a DNS identity.

![General tab with destination and protocol test](screenshots/upstream-general.png)
![Protocol results and verified private certificate chain](screenshots/upstream-verified.png)

### Review the upstream certificate chain

The test lists the OpenSSL certification path and any additional certificates sent by the server, once per unique certificate. **Server** identifies a certificate sent over TLS. **System trust** and **Private CA bundle** identify locally supplied issuers. A server may omit the root. When neither side supplies it, obtain its public PEM from the operator. The probe does not download missing issuers.

1. Compare each candidate’s SHA-256 fingerprint with a trusted source, such as the CA administrator or a local export from the backend. A self-signed root sent by a server is not proof of identity.
2. Select the required CA certificates and choose **Add selected CAs**. Prefer the verified root when the server already sends its intermediates. Only currently valid CA certificates linked to the leaf are selectable. The leaf, unrelated certificates and duplicates cannot be added with this button.
3. Confirm the fingerprint check. Selected certificates are appended to the unsaved PEM field, preserving existing entries. The limit is 16 CA certificates and 64 KiB. A private bundle replaces system trust for this host and all its custom locations.
4. Enable verification, test again and save the host with the usual sensitive-action confirmation. Adding a CA does not fix a name mismatch or expired certificate.

![Review the upstream chain before importing a CA](screenshots/upstream-chain.png)

### Upstream HTTP version

Select **Hosts → General → Upstream HTTP version** for each proxy host. Angie applies [proxy_http_version](https://en.angie.software/angie/docs/configuration/modules/http/http_proxy/) to the default destination and every custom location. The client can use a different HTTP version. The SSL/TLS tab controls client connections. ACME passthrough continues to use HTTP/1.1.

| Choice | Backend requirements |
| --- | --- |
| HTTP/1.1 | Default for existing, new and imported hosts. Classic WebSockets use this transport for all three choices. |
| HTTP/2 | An HTTPS host and HTTP/2 over TLS on every backend TCP port. |
| HTTP/3 (QUIC) | An HTTPS host, HTTPS on every destination and outbound UDP to each forward port. A TCP-only origin cannot serve these requests. |

For a QUIC origin, set **Upstream protocol** to **https**, enter the origin DNS name and its UDP port, then choose **HTTP/3 (QUIC)**. Use a certificate valid for the destination and trusted by the container's system CA bundle. Verification is on by default. The public Host header is preserved unless overridden. WebSocket upgrade is available for both versions.

When you remove HTTPS from the host or any destination, the editor resets the selector to HTTP/1.1 and disables it. Partial API edits that remove HTTPS also reset the upstream version. Review this change before saving, especially if you rely on upstream certificate verification. Restore HTTPS and choose the desired version again to re-enable it.

At request time, a failed connection never switches protocols. A successful configuration check does not prove that the destination accepts QUIC. Confirm the negotiated protocol in the backend log, including for custom locations. Check UDP routing, the backend certificate chain and its DNS name if forwarding fails. Revert to HTTP/1.1 and recheck any WebSocket requirements to restore the prior transport.

### Classic WebSockets

Enable **Hosts → General → WebSocket upgrade** independently of **Upstream HTTP version**. Check older hosts because versions that disabled WebSockets when choosing HTTP/2 or HTTP/3 may have saved the switch as off. New hosts default to on. No database conversion is required.

| Incoming request with upgrades enabled | Selected HTTP/2 backend | Selected HTTP/3 backend |
| --- | --- | --- |
| Ordinary page, API or media request | HTTP/2 over TLS/TCP | HTTP/3 over QUIC/UDP |
| Classic WebSocket opening handshake | HTTP/1.1 over TLS/TCP | HTTP/1.1 over TLS/TCP |

Allow TCP on the same backend port as UDP for a QUIC origin that also serves WebSockets. The backend must speak HTTP/1.1 there. A WebSocket connection can coexist with a page served over HTTP/3. Failed normal requests are never replayed on another transport.

Angie evaluates lazy maps for a classic HTTP/1.1 GET with `Upgrade: websocket` and an `Upgrade` token in `Connection`. For HTTP/2 and HTTP/3 upstreams, an [in-location proxy_http_version](https://en.angie.software/angie/docs/configuration/modules/http/http_proxy/#proxy-http-version) selects HTTP/1.1 before connecting. The existing location keeps its access controls, URL mapping, cookie policy and upstream TLS settings. No additional Ruby request or backend capability probe runs. A successful tunnel returns 101. Check the access log after the connection closes for `https1.1-http1.1` on a secure classic handshake.

**Extended CONNECT.** [RFC 8441](https://www.rfc-editor.org/rfc/rfc8441.html) and [RFC 9220](https://www.rfc-editor.org/rfc/rfc9220.html) require the server to advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL` (0x08) with value 1. In local TLS and QUIC tests, Angie OSS 1.12.7 advertised HTTP/2 settings 0x03, 0x04 and 0x05 and HTTP/3 settings 0x01 and 0x07. Neither listener advertised 0x08. Clients need classic HTTP/1.1 WebSocket support. This setting does not enable a general CONNECT tunnel.

![WebSocket upgrade on a QUIC host](screenshots/websocket-upstream.png)

### Applications with their own login

Select **No authentication** to leave sign-in to the application. Angie still checks network rules, global blocks and locks directly with Ruby-Management over `checks.sock`. This internal SCGI check omits the original URL and request body. Even if Angie reports the original content length, the check never reads the body. Portal forms use a separate listener and retain their own size limits.

For applications such as Portainer that send a Bearer token after sign-in, enable **Login → Pass Authorization to upstream** for that trusted application. A successful login followed by HTTP 401 on API calls can indicate that the header is missing. This switch also forwards Basic credentials if the host uses Basic authentication.

### Local management console

To open this gateway's own console on a dedicated HTTPS hostname, sign in on port 81 as an administrator. Under **Hosts**, create a host or edit the existing proxy and choose **General → Host type → Management console**. Enter one exact hostname, select a trusted certificate and restrict **Access** to trusted networks before enabling it. If Settings restricts the management hostname, use that same name. Remove assigned managers, custom locations and server directives before converting a host.

Angie checks the host policy over `checks.sock` before connecting to the private console listener at `management.sock`. There is no destination address, Docker port loop or separate upstream certificate to configure. The console always requires its own account and configured second factor. An optional host login uses `/_access/` and separate cookies. Console account pages and assets keep `/_gate/`. Normal proxy hosts continue to strip gateway cookies and reserve portal paths, even when their upstream uses port 81.

If a regular proxy to this gateway already shows the login page but returns 403 on submission, change that existing record. Keep the hostname and TLS certificate. The destination and port fields disappear when you choose **Management console**. Save, open the hostname in a fresh tab and sign in again. Angie reloads the configuration automatically. The direct port 81 login remains available during the change. A different application listening on port 81 should keep its usual proxy host.

The new hostname exposes the console wherever that HTTPS listener is reachable and host policy permits access. The console's direct HTTPS listener on port 81 remains independent of host rules. Keep it on a trusted network. Initial setup and the management API remain on port 81. Metrics stay on port 82.

## Applying a change

1. Validate structured fields, duplicate names, protocol and port combinations. Render a private candidate file under the data directory.
2. Run `angie -t` against the candidate. A failing check leaves the previous file active.
3. Rename the candidate atomically and signal the Angie master to reload.
4. Probe a private status socket for the candidate's unique identifier. A failure restores the old file, requests a second reload and raises an error to roll back the management transaction.

An initial startup performs the first two checks and writes the configuration before starting the Angie master. Restore saved host revisions through management to roll back an intentional edit. Raw HTTP, server and location directives are trusted administrative code with the full privileges of the Angie runtime. Review all migrated fragments before activation. In particular, custom rewrite or location directives may circumvent the generated access checks. Keep data, certificate and configuration directories private.

## HTTP

### HTTP/3 per host

**Hosts → SSL/TLS → HTTP/2** and **HTTP/3** control how clients reach Angie. Both default to on. HTTP/3 includes HTTP/2 and HTTP/1.1, including on an older host saved with HTTP/3 on and HTTP/2 off. Turning off HTTP/2 clears HTTP/3. Turning off only HTTP/3 leaves HTTP/2 available. An assigned certificate, Force HTTPS, a login requirement or the management console type activates host HTTPS. Without HTTPS both switches are off and unavailable.

| Host | Destination and all custom locations | Client options | Upstream options |
| --- | --- | --- | --- |
| HTTP only | HTTP or HTTPS | HTTP/1.x | HTTP/1.1 |
| HTTPS enabled | At least one plain HTTP target | HTTP/1.x, HTTP/2, HTTP/3 | HTTP/1.1 |
| HTTPS enabled | All HTTPS | HTTP/1.x, HTTP/2, HTTP/3 | HTTP/1.1, HTTP/2 or HTTP/3 |

![Client TLS protocol controls](screenshots/websocket-client.png)

Turning off a client protocol leaves the selected upstream version unchanged. The [access log](monitoring.md#searching-access-logs) shows the client protocol followed by the upstream HTTP version when the backend returns headers, for example `http3-http1.1`.

**Streams → General → HTTP/3 on the sign-in page** controls the web portal independently of stream data. HTTP/3 uses QUIC on the same external port as HTTPS over TCP. It does not enable TLS on a plain HTTP host. The dedicated console and metrics ports remain TCP-only.

Publish both protocols in Compose and forward both at the firewall. After adding the UDP mapping, recreate the container once. See [installation](https://github.com/chackl1990/you-shall-not-pass/blob/main/README.md) and [verification](development.md#check-http3). A build without the [Angie HTTP/3 module](https://en.angie.software/angie/docs/configuration/modules/http/http_v3/) continues serving HTTPS over TCP and shows a warning in the editor.

Enabled sites advertise HTTP/3 through `Alt-Svc` for one hour. Disabling it stops advertising HTTP/3 and prevents new QUIC connections for that name. A client with a cached advertisement may briefly retry UDP before using TCP. If all secure sites and portals have HTTP/3 disabled, Angie omits the UDP listener. HTTP/2 keeps its own switch.

### HTTP routing

- Port 81 serves the HTTPS management application. A configured management hostname restricts acceptable Host names. Use a distinct domain for administration. Install an appropriate certificate before exposing the service remotely.
- Port 82 serves [Prometheus metrics](monitoring.md#scrape-the-dedicated-http-endpoint) over HTTP only. Keep the port on a trusted network. The console stays on HTTPS port 81.
- Use TCP 80 for HTTP and TCP 443 for HTTPS. With HTTP/3 enabled, publish UDP 443 too. An unknown or missing TLS name fails during the handshake. For an unmatched HTTP request, **Settings → Angie → Unmatched requests** defaults to **Follow Security**. This follows the [444 or 403 choice](access.md#blocked-connections). You can explicitly select 444, 403, 404, a welcome page, a 302 redirect or sandboxed custom HTML. Saved choices survive an upgrade. Custom pages have a 256 KiB limit. Static snapshots are stored by content digest.
- Angie uses `auth_request` before the content phase, including custom locations, redirects and 404 hosts. It sends [access checks](architecture.md#application-requests) directly to Ruby-Management. The check includes the `Authorization` header only for Basic authentication. Ruby-Public handles [portal pages, forms and assets](architecture.md#browser-sign-in) over `public.sock`. Reserved paths begin with `/_gate/`, `/_nrg/` and `/.well-known/acme-challenge/`. Avoid overlapping custom locations. HTTP challenges and the default site apply global checks. HTTPS upgrades and stream sign-in redirects also check the destination’s network rules and hard locks before redirecting. A sign-in challenge still runs only over HTTPS. If certificate validation is blocked by these policies, use DNS validation.
- Login-enabled hosts force HTTPS. Without an assigned certificate, Angie uses a separate self-signed fallback that does not contain the management hostname. Replace it with a matching certificate before signing in. The application session cookies are stripped from requests to the backend. Set Forward Authorization only when required by the backend.
- Explicit Force HTTPS uses a 301 redirect for NPM compatibility. The implicit upgrade on login-enabled sites uses 308. On redirection hosts, Preserve path and query appends the original request URI directly. Omit a trailing slash in the destination to avoid a double slash.
- Static asset caching sets a 30-minute browser expiration. It does not create a shared response cache. The common-exploit option is a small rule set, not a WAF. HTTPS upstream connections use SNI. New proxy hosts verify HTTPS upstream certificates by default, including HTTP/1.1. Existing hosts without the new setting retain their old HTTP/1.1 behavior. Under General, use **Verify HTTPS upstream certificate**, **Expected certificate DNS name** for an IP-address primary backend, and optionally paste a public CA PEM bundle. For an explicit primary-only exception see [Test the primary destination](#test-the-primary-destination). An empty private bundle uses the operating system trust store. A custom bundle replaces system trust for the host and its locations, and must contain CA certificates only. The expected DNS name applies to the primary destination and SNI; custom locations use their own destination names. Ruby writes content-addressed trust files beneath the existing Angie read-only configuration root. Angie performs the TLS verification without Ruby work per request.
- Angie keeps ordinary proxied responses in memory by default with [`proxy_max_temp_file_size 0;`](https://en.angie.software/angie/docs/configuration/modules/http/http_proxy/). When a slow client fills the buffers, Angie pauses reading from the backend. This can keep upstream connections open longer. Explicit limits in advanced HTTP, server or location settings take precedence. If enabled, temporary proxy files use the container's `/tmp` tmpfs. This limit leaves uploads unchanged and does not apply to responses written by `proxy_cache` or `proxy_store`.
- With monitoring enabled, the [RAM collector](monitoring.md) processes events even when access log persistence is off. Saving individual requests to disk after parsing requires **Persist access logs** on that host or stream. This defaults to on and increases disk writes. Explicit opt-outs are preserved. Angie diagnostics are classified separately.
- In production keep [all application listeners](architecture.md#host-and-stream-portal) and the status endpoint on their default private Unix sockets. Only the console, API, metrics and private probes use the Puma listener. Loopback TCP substitutes are for isolated integration tests only. Calling Puma directly bypasses trusted Angie header generation.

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

Open **Hosts → Edit → Availability** for a proxy host. Existing hosts retain the neutral error response unless a global error page is configured; maintenance defaults to off.

- **When the destination is unavailable:** choose a neutral error, an alternative HTTP/HTTPS destination (hostname or IP and port), or custom HTML. Angie handles this passively when the primary connection fails and produces a gateway 502/504 before the response is sent. No additional polling is required. Actual HTTP 502/504 responses from an available application are passed through as before. The default preserves 502/504 and uses the configured gateway error page (neutral by default); an explicit offline custom page returns 503.
- **Enable maintenance mode:** requests stop reaching the primary and custom-location destinations after the configuration is validated and reloaded. Choose a neutral maintenance message (503), custom HTML (503), or an alternative destination. Turn maintenance off to resume the configured destination. In-flight requests or upgraded connections on old workers can finish during a graceful reload.
- For either alternative, supply optional custom HTML for the terminal fallback; leave it blank for the relevant neutral 503 page. A fallback is not attempted after a response has begun. GET/HEAD are the only methods forwarded to alternatives; other methods receive the terminal page to avoid duplicate writes. The alternative uses HTTP/1.1, the original path and query, its own Host header and verified HTTPS when selected. Client headers, credentials, cookies and request bodies are not forwarded, and alternative Set-Cookie is suppressed. Configure only trusted alternatives; URLs can contain sensitive data. This is a status-site fallback, not a transparent stateful cluster. The alternative cannot be the same configured destination or location endpoint. Its hostname must resolve when Angie validates the configuration.
- Access rules, hard/global blocks, per-location policies and required login precede availability responses, including maintenance. Existing explicit login exemptions still apply. The reserved portal/login routes and the intentional HTTP-01 exception (including enabled ACME passthrough) remain available for authentication and renewals. Custom server and location directives must be removed before enabling maintenance, since arbitrary privileged snippets could bypass the mode.
- Custom HTML is limited to 256 KiB and served with a sandboxing Content Security Policy (no script or external resources); inline styling and data images are allowed. Availability pages are internal and cannot be requested directly. The host list displays a **Maintenance** badge while enabled. The native API supports the same stored fields; NPM-compatible endpoints preserve the fields without changing their schema.

## Custom gateway error pages

In **Settings → Error pages**, administrators can choose the neutral built-in response or enter custom HTML. In **Hosts → Edit → Error pages**, proxy, redirect and 404 hosts can inherit the global preference (default), force the neutral response, or supply their own HTML. Assigned managers can edit their own hosts. The management console, stream authorization portal and metrics endpoint remain neutral.

Angie serves a content-addressed, internal static file generated by Ruby-Management when configuration is applied. No Ruby-Public call or polling is involved in rendering the error. HTML is limited to 256 KiB, is not interpolated into Angie directives, and is delivered with no-store and sandbox CSP (inline CSS and embedded data images only). The original gateway HTTP status is preserved. Ordinary upstream application responses are passed through, including HTTP errors. Login prompts, redirects, ACME responses, private policy responses and silent 444 closes are not replaced. Unassigned malformed HTTP requests remain silent 444; early TLS protocol errors remain neutral. Explicit offline alternatives/custom HTML and maintenance responses take precedence. Existing database records need no migration.

## Public response privacy

The generated configuration requires the headers-more filter, installed from the same signed Angie repository as the server. Set `NGINX_HEADERS_MODULE` for installations where the module lives outside the default Debian path. Missing modules fail validation.

The HTTP filter removes the `Server` header, `X-Angie`/`X-Angie-*` and `X-Nginx`/`X-Nginx-*` headers, and common proxy/framework identifiers on all response statuses, including upstream responses. Native redirects and errors use short generic text while preserving the original status, destination and Basic challenge. Invalid HTTP-01 paths or methods and invalid metrics requests also return neutral text, independently of location-level error handling. Malformed default-listener requests retain their silent 444 close. Valid HTTP-01 proofs and device passthrough payloads are unchanged. The default welcome page contains no product name. The reload probe exposes only a random configuration identifier over a private Unix socket.

This reduces direct disclosure, not protocol fingerprinting. TLS handshake details, ALPN, HTTP/2 settings, QUIC/HTTP/3 behavior and timing can still suggest a server implementation. No anonymity guarantee is possible. Application HTML, application error bodies, cookies, custom headers and assets can independently reveal versions. Configure each upstream to suppress that information. The filter leaves application content intact, including TCP/UDP stream payloads. Audit privileged custom directives and operator-supplied pages separately. The authenticated console, authenticated metrics and internal logs intentionally retain Angie names for maintenance; restrict their ports to trusted networks.

## TCP and UDP

The first enabled stream starts [Ruby-Relay](architecture.md#on-demand-stream-process). Its event loop in `lib/stream_relay.rb` owns incoming TCP and UDP sockets, forwards bytes and asks management to check each new peer against the shared access policy. This permits live, per-IP revocation without reloading Angie for every authorization. For optional TCP TLS termination, Ruby-Relay passes the encrypted connection to Angie over a private Unix socket. Angie uses the selected certificate and forwards plain TCP to the stream target. An authentication page always uses HTTPS and can use the same certificate. UDP payloads are passed through unchanged.

- In bridge mode publish each incoming port for each selected protocol. Confirm that the address reaching the relay is the original source IP. Do not put an address-translating stream proxy in front of IP-based authorization. Publishing ports through Docker Desktop or a user-space proxy may hide the original address.
- Keep the stream page connected. The grant belongs to the source IP. **Other devices sharing this address can use the stream.** Multiple tabs on one IP share a browser authorization cohort. A missed close notification is handled by the configured timeout.
- Under **Streams → General → Browser connection mode**, choose **Restricted** (the default for new native streams) or **Unrestricted (Insecure)** (the previous behavior, retained for existing streams and NPM imports). The setting applies only when browser authorization is enabled; network-only streams still follow the configured IP rules.
- **Restricted TCP:** the first admitted connection starts a 60-second window that never renews automatically for additional TCP connections. At its end, new connections are denied even if all existing ones have closed. Already admitted TCP connections stay open while browser authorization and policy remain valid, subject to normal socket timeouts. To admit additional flows, explicitly select **Allow new connections for 60 seconds** in a currently authorized browser tab; it opens the two enabled protocol windows from the click without disconnecting existing flows. Ending every live tab and authorizing again also starts a fresh cohort. Heartbeats and opening extra tabs alone never extend a window.
- **Restricted UDP:** independent of TCP, the first admitted datagram starts a 60-second window for new source-IP/source-port associations. After the window, only the previously admitted, still-active associations can forward datagrams. An association expires after 60 seconds without a client datagram; a later datagram from that same source port is a new association and is blocked until a fresh browser grant or the explicit 60-second button. NAT rebinding may therefore need reauthorization. The window starts upon policy admission, even if the destination is unreachable.
- **Unrestricted (Insecure):** new TCP connections and UDP associations can be admitted for the lifetime of the browser grant. Anyone sharing the IP can use it. Restricted mode reduces, but does not eliminate, this shared-IP risk; another client behind the same NAT could be admitted during the initial window or spoof/reuse an active UDP source tuple. Neither mode replaces application-layer authentication, SSH keys, a VPN or end-to-end cryptography.
- The authenticated browser panel lists established TCP sockets and active UDP associations for the same stream, source IP and grant cohort (protocol, source port, duration), plus each protocol's admission window. It uses the existing heartbeat and bounded in-memory relay socket information, even if monitoring is disabled. No payloads, other source IPs, credentials or internal upstream addresses are displayed.
- The relay checks every new client. Committing a change to an access list, stream network rule or lock queues an immediate check of active clients. Explicitly revoking a grant or closing its tab also triggers a check. The relay checks each stream and source IP once per pass. It closes both sides of denied TCP connections and discards denied UDP associations. Clients that remain authorized keep their connections.
- **Settings → Angie → TCP/UDP permission check interval** controls periodic checks, including detection of expired grants and missed close notifications. It defaults to 3 seconds. Values from 0.1 to 60 seconds accept a decimal point or comma. Longer intervals reduce database queries and can add up to one check interval after a grant expires. Idle TCP connections have a one-hour timeout and idle UDP associations expire in 60 seconds. TCP half-closes are propagated.
- When you change a target, incoming port, protocol or TLS configuration, disable a stream or delete it, the relay first closes that stream's listeners and all its TCP and UDP connections. Management waits up to five seconds for confirmation before proceeding. Other streams stay available. The relay resumes from the committed configuration after success or rollback. Even a failed edit can require clients to reconnect. Successful route, authentication or connection-mode changes require fresh browser grants.
- Each TLS route uses a versioned private socket. A new Angie worker cannot redirect an older route to a different target through that socket. The relay discards authorization replies that overlap a revision change. It rechecks active clients and closes pending admissions with stale replies.
- This initial implementation has a global cap of 384 simultaneous TCP and UDP flows. Measure load before production use. Destination names resolve when a listener starts. Restart or reconfigure the stream after changing an upstream DNS address.
- Stream bind or resolution failures are retried and logged by the relay. Angie syntax validation does not establish that the public relay port is available. Log status 200 denotes acceptance by the stream policy, not successful delivery to the upstream service.

## Smoke tests

From `app/`, run `bundle exec ruby test/proxy_test.rb` and `bundle exec ruby test/stream_control_test.rb` with Ruby dependencies, Angie and the stream module installed. The tests exercise live HTTP and HTTPS forwarding, Basic Auth, the GUI redirect, custom defaults, global blocking, HTTP challenges, cookie filtering, reload failure, TCP and UDP delivery and active revocation. The stream tests verify TCP and UDP admission windows, UDP association expiry, existing-flow continuity, shared-tab behavior, browser status isolation, legacy lease schema migration, stale grants, immediate revocation, and committed targets. A TLS client verifies the selected certificate, exchanges data with a plaintext backend and tests target changes across commit and rollback. The test runner substitutes loopback for Unix sockets on restricted hosts.
