---
aliases:
  - "TLS certificates"
tags:
  - ysnp/routing
---

# TLS certificates

[Handbook](README.md) · [DNS-01 adapters](dns-providers.md) · [Custom proxy locations](locations.md)

## DNS timeout

For DNS-01 the default delay is 60 seconds. Select a certificate under **Certificates**, change **DNS timeout (seconds)** and save a value from 0 to 900. A paused order stays **Queued**. The request log records when the worker creates the TXT record and starts waiting for DNS propagation. A change during the wait takes effect relative to TXT creation and applies to subsequent renewals. Reducing the delay below elapsed time starts validation immediately. The status refreshes without reloading open forms.

## First start

The administration listener uses a self-signed P-256 certificate covering localhost, loopback and the configured management name. Compare its SHA-256 fingerprint with the one in the container log over a trusted channel before entering setup credentials. Assign a trusted certificate and restrict the administrative listener to a trusted network before opening access.

## Pause and resume Let's Encrypt

The **Let's Encrypt requests** switch at the top of **Certificates** saves immediately and persists across restarts. New installations start paused. On the first upgrade, installations with an existing issued ACME certificate keep automatic renewal enabled. Check this switch before testing. Both staging and production, HTTP-01 and DNS-01, and orders from the API follow the same setting.

While paused, new requests and due renewals stay queued. An order already underway can finish, including DNS cleanup. Existing certificates remain usable until expiry. Revocations are blocked and must be requested explicitly after resuming. Local issuance and PEM uploads remain available. Switching on wakes the worker to process all queued requests sequentially, including queued retries. Review the queue first to avoid unnecessary production orders.

## Diagnose an ACME failure

A failed order shows the certificate name and ID, validation method, DNS provider when applicable, staging or production, the failed step and the next retry in local time. Click the certificate name to inspect its **ACME and DNS request log**. **Refresh log** reads the latest 100 certificate events in chronological order. The most recent event is at the bottom. Older attempts can lack details. A new attempt records its own diagnostic.

- For **HTTP-01**, check all advertised IPv4 and IPv6 addresses and public TCP port 80. A routing test covers a temporary proof. The issuer also checks the actual challenge and domain authorization.
- For **DNS-01**, check the provider name and the step in its [JSON definition](dns-providers.md#define-a-provider-in-the-console). `create[0] · POST · HTTP 403` identifies the first create request. Confirm the token's permissions for that zone. A successful HTTP response followed by `capture failed` means the response did not supply the expected identifier. Verify the JSON pointer and type.
- If cleanup failed, inspect the zone for the specific leftover TXT record. Other orders may still need records at the same name.
- A revocation failure needs an explicit retry. Check the issuing account and confirm the certificate's state before resubmitting.

The console shows known error categories and HTTP status codes. It omits request URLs, headers, credentials, TXT values and raw provider or issuer messages.

## Test HTTP-01 routing

As an administrator, open **Certificates → Test HTTP-01 routing**. Both buttons use the same domain field. Enter one hostname without a scheme, port, path or wildcard. Use the ASCII form of international domain names.

| Test | What it checks |
| --- | --- |
| **Run local test** | The local test calls the local Angie HTTP listener over loopback with the selected Host header. A matching response verifies the local route. This does not check public DNS, NAT or firewalls. |
| **Run external test** | After consent, the diagnostic worker sends a request to the [Let’s Debug API](https://github.com/letsdebug/letsdebug#web-api-usage). Let’s Debug checks the domain from outside your network and compares the response to a temporary random value. |

Both tests work while certificate orders are paused. They do not enable orders, issue a certificate, change DNS or reload Angie. Each test has its own temporary token in the certificate responder’s memory. The exact proof is available to all source IPs on TCP port 80, including globally blocked IPs. It takes priority over device passthrough. To check a device’s own renewal, inspect [HTTP-01 response sources](monitoring.md#http-01-response-sources) during that renewal.

### Before sending an external test

Use only a public domain you control. **Recent tests and results are publicly searchable by domain.** The provider receives the hostname, a random test path and expected response and can see your outbound IP. It may contact Let’s Encrypt staging and publish DNS and network diagnostics. Never submit internal names. The test does not send account keys, credentials or active ACME proofs. The consent checkbox applies to one submission.

Allow outbound HTTPS to `letsdebug.net` on TCP 443. Check public A and AAAA records and allow incoming HTTP on TCP 80 through any firewall, CDN or load balancer. If the local test succeeds but the external test fails, compare the public addresses and check whether each routes to this installation.

### Reading the result

Administrators see the latest summary in **Certificates** and **Overview** for five minutes. Click **×** to dismiss it from both pages. A new test replaces the summary. Restarting management clears it. Dismissing an external result clears the local summary only. The public Let’s Debug report remains available from the provider. A successful diagnostic cannot guarantee issuance.

Only one external test runs at a time. Management checks its status every three seconds for up to 40 seconds. No scheduled task or background polling runs afterward. A timeout ends local polling and removes the proof, but the provider may still finish or publish the test. Wait before retrying a rate-limited request. The local test shares its concurrency limit with the local API.

## Add a certificate

New certificates default to **Let’s Encrypt** with **HTTP-01** validation. Import plans retain their selected source. Both test buttons use the names already entered in the certificate form. For several names, select one at a time. Only the selected name goes to the test service. Results appear in the form without saving the certificate.

The form shows each domain’s overall status (Passed, Failed, Warning or Not tested), plus separate local and external results. Either successful test suffices unless the other test has a failure or warning. A retry replaces the previous result for that test; removing a name discards its results. When you submit, the browser identifies failed, warning and untested domains. Cancel to review or retest them, or confirm to continue anyway. DNS-01 and other certificate sources skip this warning.

While a local test, API routing test, external test, certificate issuance or renewal is active, all three [managed restart controls](updates.md#service-controls) are locked. The protection also covers certificate replacement and revocation. A pending restart prevents new active certificate work. Paused or queued requests and requests in retry backoff do not prevent restarts.

Use an administrator account. Enter a comma- or whitespace-separated list of names. International names must be supplied in ASCII (Punycode) form.

| Source | Behavior |
| --- | --- |
| Self-signed | Creates a one-year P-256 keypair and leaf certificate. Clients need to trust the replacement after rotation. |
| Internal certificate authority | Issues a one-year P-256 certificate from a local root. Download the public root at `/certificates/ca.pem` as an administrator. Verify the fingerprint separately before trusting the root. |
| Import | Paste PEM leaf first, followed by any intermediate certificates. Provide the matching unencrypted RSA or EC PEM key. Dates, key match, names and chain order are checked. Verify issuer trust independently. Replace imports manually before expiry. |
| Let's Encrypt | Accept the subscriber agreement and specify an email. The form defaults to production. Select staging for tests. The API still defaults to staging unless explicitly overridden. |

The internal CA has a ten-year lifetime. Trusting it permits this server to issue certificates for any DNS domain. Plan a trust rollover before the CA expires. Automatic root rotation and revocation distribution are outside the current implementation.

### Domain validation

HTTP-01 requires public port 80 to reach YouShallNotPass for every listed domain. Angie proxies `/.well-known/acme-challenge/<token>` to the HTTP-01 responder. [All IPs can fetch the matching proof](access.md#evaluation-order), even when blocked. A local proof takes priority over [device passthrough](proxy.md). The certificate service removes the proof after success or failure. Lookups expire after five minutes at most. Restarting the HTTP-01 responder clears its in-memory proofs. Issued certificates remain on disk.

To diagnose a 404, use the [HTTP-01 source filters](monitoring.md#http-01-response-sources) under **Logs → Access**. A response marked `acme-passthrough` came from the device. A response marked `acme-missing` means the local proof was absent and passthrough was disabled. Enable **Persist access logs** on the host before testing.

![HTTP-01 validation](screenshots/acme-validation.png)

DNS-01 supports wildcards. Use one DNS zone per order or select DNS multi to route different zones to their own adapters. Specify the propagation delay in seconds (0–900). Some providers require several minutes. Where possible restrict token privileges to DNS updates in that zone.

| Provider | Required fields |
| --- | --- |
| Cloudflare | Scoped API token with DNS Edit and Zone Read for discovery. An explicit zone ID is optional. |
| DigitalOcean | API token, zone name |
| DNSimple | API token, account ID, zone name |
| Hetzner Cloud | Cloud API token, zone name |
| Linode | API token, zone name, domain ID |
| netcup | Customer number, API key, API password, zone name |
| Porkbun | API key, secret API key, zone name |
| Vultr | API token, zone name |

The [additional DNS adapters](dns-providers.md) cover the other 82 catalog entries. Review integration limits before granting DNS access. With Cloudflare automatic discovery, the gateway tries each parent name, most specific first, and requires one active matching zone visible to the token. Use an explicit ID if the token cannot list zones. A migration records the provider name and never copies a DNS token. Supply fresh credentials for renewals.

## Managing issued certificates

The routes below require an active Public browser session on port 81 and an [API token](api.md) for the same administrator. Both the native API and its compatibility routes use these operations. The path names below are relative to `/api/v1/certificates`. Keep PEM inputs in request bodies, never in query strings or URLs.

| Operation | Request | Result |
| --- | --- | --- |
| Inspect PEM | `POST /validate` | Validates the supplied certificate, key and optional intermediates without storing them. |
| Replace an import | `POST /{id}/upload` | Installs a matching chain and private key under the existing ID. |
| Renew | `POST /{id}/renew` | Queues a new ACME, internal or self-signed certificate. |
| Download public chain | `GET /{id}/download` | Returns a ZIP archive with leaf and full chain, plus intermediate certificates when present. |
| Export keypair | `GET /{id}/download?include_private_key=true` | Adds the unencrypted private key only after a fresh password check via the `X-Confirm-Password` header. |
| Revoke | `POST /{id}/revoke` | Sends an explicit, irreversible revocation request for an unassigned ACME certificate. |
| Delete | `DELETE /{id}` | Removes stored files and metadata locally. This does not revoke the certificate. |

### PEM inspection and replacement

Use the fields `certificate`, `certificate_key` and `intermediate_certificate` as JSON strings or multipart files. Submit the leaf certificate first, followed by any intermediate certificates in issuer order. The server verifies validity dates, chain order, issuer signatures, TLS server purpose, requested identities and key correspondence. Do not treat successful inspection as proof of public trust. A supplied final issuer can be a private trust anchor.

Supply an unencrypted RSA or EC private key for the first upload. For a replacement, omit `certificate_key` to reuse the current key. If the certificate uses a different key, include it in the same request. Supply the entire chain on every upload. The service limits keys to 64 KiB and chains to 20 certificates and 512 KiB. Replacements must preserve the configured domain names, including attached hosts and stream authentication domains. If validation or the Angie reload callback fails, the transaction restores the previous record and active files.

The NPM compatibility API also supports the two-step workflow for custom certificates. An empty initial `other` record stays in `awaiting_upload` until the first valid upload provides a keypair. An import without an explicit domain list uses the certificate's DNS and IP subject alternative names, falling back to the common name for certificates without SANs.

A ZIP containing `privkey.pem` is sensitive even after its certificate expires. Keep it off shared devices and prevent intermediaries and client tooling from logging the password header. The API only exports the selected server key, never the CA signing key, DNS credentials or ACME account key.

### Revocation

Detach the certificate from management, hosts and streams first, including disabled assignments. The service contacts the issuing ACME directory using its existing account. A record imported from NPM has no associated ACME account in this installation. Revoke that certificate with the original issuer separately.

Supply a JSON body with `confirm` set to true and an optional `reason` number. Choose the [Let's Encrypt reason](https://letsencrypt.org/docs/revoking/) that describes the incident.

| Code | Meaning |
| --- | --- |
| 0 | Unspecified |
| 1 | Key compromise |
| 4 | Superseded |
| 5 | Cessation of operation |

The record enters `revoking` before contacting the issuer. A successful response or an issuer report that the certificate is already revoked sets `revoked`. If confirmation fails, the record enters `revoke_failed`. Verify account availability and retry the same request. All three statuses block new assignments, renewal and download. A request interrupted by a restart can be retried. Never assume a network failure means the issuer ignored the request.

### Worker and storage

The certificate worker runs a scheduled check once an hour. It records the last completed check using the modification time of `/data/certificates/.certificate-check.lock`. Restarting the worker or the container with the same data directory preserves the remaining interval. On first startup, after a restore without the marker or after at least an hour of downtime, the worker checks once immediately. A scheduled check reviews local records. The log shows how many certificates needed work. Startup still prepares the local management and fallback certificates so Angie can start.

Under **Certificates**, choose **Remaining lifetime** and **Save threshold**. Choose 1/2, 1/4 (default), 1/8, 1/16 or 1/32. A previously saved fraction outside these choices stays in effect until you save a new one. The due date is the leaf expiry minus the selected fraction of its original validity period. For a 90-day certificate, 1/4 means 22 days and 12 hours remaining. The setting recalculates existing managed certificates and applies to new ones, including local and management certificates. Imported PEM certificates require manual replacement. Choose a fraction that leaves enough time for the hourly interval, DNS validation and retries.

**Check certificates now** queues an administrator check without changing the hourly schedule. Open the certificate log and select **Refresh log** for the result. The log retains the latest 100 events including orders, installations and failures. Manual checks respect the Let's Encrypt switch. The separate per-certificate renewal action can still request an early renewal.

The worker reuses encrypted ACME account keys from existing installations, including P-256 and P-384. New accounts use P-256. A previously saved encrypted account can be read from a regular, singly linked file with mode `0755`. The worker validates the encrypted data with the installation’s master key. It refuses symbolic links and group or other write access. Plaintext TLS keys must remain private. If an order failed during account setup, keep the account files and the existing certificate record. Use **Renew** on that record after upgrading or wait for its scheduled retry. The event log identifies failed steps and reports recognized issuer errors without recording challenges, provider credentials or raw response text.

New orders, resumed requests and retries wake the worker independently of the hourly check. Failed attempts use increasing delays up to twelve hours. Check the certificate status and retry after correcting configuration. A request failure does not replace the live certificate. A forced shutdown during DNS-01 validation can leave a TXT record behind. Verify the exact TXT record before removing it to avoid affecting another pending order.

The certificate worker manages creation, renewal, revocation and atomic replacement. A separate responder holds temporary HTTP-01 proofs in memory. The supervisor prepares the active TLS pairs for Angie under its isolated runtime root. Angie has no access to the data mount. On disk, pairs use `/data/certificates/live/<name>--<id>/fullchain.pem` and `privkey.pem`. Names come from the certificate display name, which defaults to the first domain. A wildcard becomes `wildcard`, unsafe characters are replaced and the ID keeps duplicate names separate. For example, `*.example.org` with ID 12 uses `wildcard.example.org--12`. Built-in certificates use `management` and `fallback`.

Back up the volume before upgrading. The first startup moves existing named pairs into `live/`. Update external file consumers to include this new directory. CA and ACME account files remain outside it. A conflict at the destination stops migration to avoid overwriting a key. At startup the application converts legacy links to regular directories, keeps previous archives under `.versions` and retires the old links after Angie accepts the new paths. Update any external consumers of the old numeric paths. Renewals use a Linux atomic directory exchange (`renameat2` with `RENAME_EXCHANGE`) on the data filesystem. The old pair remains available for rollback until the transaction commits. Use a volume that supports this operation.

Keep the data volume private. Private keys for live and archived versions are readable by the service account. DNS credentials, ACME account keys and the internal CA key are encrypted using the installation key. Protect backups of both the installation key and the volume. Deleting a certificate removes its stored versions without revoking it at the issuer.

## Adding a DNS adapter

Open **DNS providers → New provider** as an administrator. Enter a [declarative HTTPS definition](dns-providers.md#define-a-provider-in-the-console), then configure the credentials separately under **Certificates**. The Rust service never loads executable extensions from `/data`.

## Verification and coverage

The [local checks](development.md#local-checks) include certificate storage, lifecycle and provider fixtures. Confirm real DNS publication, cleanup and HTTP reachability in a test zone with ACME staging before requesting public certificates.

Review the [Let's Encrypt integration guide](https://letsencrypt.org/docs/integration-guide/) and [validation methods](https://letsencrypt.org/docs/challenge-types/).
