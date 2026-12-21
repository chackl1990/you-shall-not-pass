# TLS certificates

## First start

The administration listener uses a self-signed P-256 certificate covering localhost, loopback and the configured management name. Compare its SHA-256 fingerprint with the one in the container log over a trusted channel before entering setup credentials. Assign a trusted certificate and restrict the administrative listener to a trusted network before opening access.

## Add a certificate

Use an administrator account. Enter a comma- or whitespace-separated list of names. International names must be supplied in ASCII (Punycode) form.

| Source | Behavior |
| --- | --- |
| Self-signed | Creates a one-year P-256 keypair and leaf certificate. Clients need to trust the replacement after rotation. |
| Internal certificate authority | Issues a one-year P-256 certificate from a local root. Download the public root at `/certificates/ca.pem` as an administrator. Verify the fingerprint separately before trusting the root. |
| Import | Paste PEM leaf first, followed by any intermediate certificates. Provide the matching unencrypted RSA or EC PEM key. Dates, key match, names and chain order are checked. Verify issuer trust independently. Replace imports manually before expiry. |
| Let's Encrypt | Accept the subscriber agreement and specify an email. Leave staging enabled while testing. Create a separate production order with staging disabled once validation works. |

The internal CA has a ten-year lifetime. Trusting it permits this server to issue certificates for any DNS domain. Plan a trust rollover before the CA expires. Automatic root rotation and revocation distribution are outside the current implementation.

### Domain validation

HTTP-01 requires public port 80 to reach NginxRubyGate for every listed domain. Nginx serves challenges under `/.well-known/acme-challenge/` before normal host authentication. DNS-01 supports wildcards. Use one DNS zone per order with the DNS scripts below. Specify the propagation delay in seconds (0–900). Some providers require several minutes. Where possible restrict token privileges to DNS updates in that zone.

| Provider | Required fields |
| --- | --- |
| Cloudflare | API token with DNS edit permission, zone ID |
| DigitalOcean | API token, zone name |
| DNSimple | API token, account ID, zone name |
| Hetzner Cloud | Cloud API token, zone name |
| Linode | API token, zone name, domain ID |
| netcup | Customer number, API key, API password, zone name |
| Porkbun | API key, secret API key, zone name |
| Vultr | API token, zone name |

### Operations

The certificate worker processes pending orders and renewals. Generated leaves renew with one third of their lifetime remaining, or half for lifetimes up to ten days. Failed attempts use increasing delays up to twelve hours. Check the certificate status and retry after correcting configuration. A request failure does not replace the live certificate. A forced shutdown during validation can leave challenge data behind. Verify the exact TXT record before removing it to avoid affecting another pending order.

Nginx reads versioned files under `/data/certificates`. Keep the data volume private. Private keys for live and archived versions are readable by the service account. DNS credentials, ACME account keys and the internal CA key are encrypted using the installation key. Protect backups of both the installation key and the volume. Deleting a certificate removes its stored versions without revoking it at the issuer.

## Adding a DNS adapter

Install a trusted Ruby file in `/data/providers/dns/` and restart the service. Only operators with filesystem access should do this. These scripts run with the full application privileges. The built-in examples live in `providers/dns/`.

1. Define a subclass of `Certificates::DNSProvider`. Use a fixed HTTPS hostname in the `HOST` constant, a display name in `LABEL` and an array of required string field names in `FIELDS`.
2. Implement `create_txt(fqdn, value)` returning an identifier that identifies only the new record.
3. Implement `delete_txt(identifier)` to delete just that record. Avoid replacing a complete record set.
4. Register your class with `Certificates.register('unique-slug', YourProviderClass)`. The new certificate form builds its inputs from the provider metadata.
5. Exercise creation and cleanup against a test zone and staging account before production use.

## Verification and coverage

Run `bundle exec ruby test/certificates_test.rb`. The suite covers real local issuance, import, rotation and a simulated ACME transaction using a local signer. DNS adapter tests use simulated responses. No public ACME issuer or live DNS account was modified during testing. The eight bundled adapters cover a subset of the [reference catalog](https://github.com/NginxProxyManager/nginx-proxy-manager/blob/v2.17.1/backend/certbot/dns-plugins.json). Other providers, delegated CNAME handling, independent connection tests, multi-zone DNS credentials, ACME account management, ARI and issuer-side revocation remain open.

Review the [Let's Encrypt integration guide](https://letsencrypt.org/docs/integration-guide/), [validation methods](https://letsencrypt.org/docs/challenge-types/) and [Ruby ACME client](https://github.com/unixcharles/acme-client).
