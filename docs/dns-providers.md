# DNS-01 adapters

Use a **single authoritative zone per order**. Enter the zone as a lower-case ASCII DNS name such as `example.org`. Supply zone or domain identifiers exactly as shown in the provider control panel. For a wildcard certificate the provider receives a TXT owner such as `_acme-challenge.example.org`. The scripts handle the provider’s required relative or fully qualified name.

See [TLS certificates](certificates.md) for the UI, storage and custom provider contract. This guide covers the additional adapters in [providers/dns](../app/providers/dns/). Each link points to a vendor reference.

| Adapter | Required fields | DNS operation |
| --- | --- | --- |
| [ArvanCloud](https://www.arvancloud.ir/docs/api/cdn/4.0#operation/dns_records.create) · `arvan` | `api_key`, `zone` | Use a DNS write token for the CDN DNS API. Creates a separate TXT record; cleanup uses its ID. |
| [ClouDNS](https://www.cloudns.net/wiki/article/58/) · `cloudns` | `auth_type`, `auth_id`, `auth_password`, `zone` | Choose `auth-id`, `sub-auth-id` or `sub-auth-user`; enter the corresponding ID or username. Uses HTTPS POST form data, and [exact record lookup](https://www.cloudns.net/wiki/article/57/) with bounded pagination before [ID-based removal](https://www.cloudns.net/wiki/article/59/). |
| [my.host](https://mijn.host/api/doc/api-4592845) · `mijnhost` | `api_key`, `zone`, `service_id` | Hosting DNS API v2, `hosting:write` permission; service ID is the hosting account identifier. [Cleanup](https://mijn.host/api/doc/api-4592846) matches the full name, type and value. Standalone registrar DNS zones without a hosting service are not covered by this adapter. |
| [Bunny DNS](https://bunny.net/docs/api-reference/core/dns-zone/add-dns-record) · `bunny` | `api_key`, `zone`, `zone_id` | Authorize DNS zone updates. Bunny creates one record via PUT on the records collection. Cleanup uses the returned ID. |
| [DNS Made Easy](https://api-docs.dnsmadeeasy.com/) · `dnsmadeeasy` | `api_key`, `api_secret`, `zone`, `domain_id` | Use a numeric managed domain ID. Synchronize the clock before signing DNS requests. |
| [Domeneshop](https://api.domeneshop.no/docs/) · `domeneshop` | `api_token`, `api_secret`, `zone`, `domain_id` | Uses the API token and secret as HTTP Basic credentials. The domain ID is numeric. |
| [Dynu](https://www.dynu.com/support/api) · `dynu` | `api_key`, `zone`, `domain_id` | Provide the numeric DNS service domain ID. The API key must allow record creation and deletion. |
| [Gandi LiveDNS](https://api.gandi.net/docs/livedns/) · `gandi` | `api_token`, `zone` | Use a personal access token. PATCH adds or removes just the quoted challenge value. |
| [GleSYS](https://github.com/glesys/api-docs/wiki/API-Documentation#domainaddrecord) · `glesys` | `account`, `api_key`, `zone` | Use a cloud account and a key restricted to adding and deleting DNS records. Both operations use POST. |
| [GoDaddy](https://developer.godaddy.com/en/docs/references/rest/domains/v3/create-dns-record) · `godaddy` | `api_token`, `zone` | The v3 endpoint requires a personal access token. Legacy API key pairs are incompatible. TTL is 600 seconds. |
| [Infomaniak](https://developer.infomaniak.com/docs/api/post/2/zones/%7Bzone%7D/records) · `infomaniak` | `api_token`, `zone` | Use a bearer token with DNS write access. Cleanup targets the returned record ID. |
| [IONOS Hosting](https://developer.hosting.ionos.com/docs/dns) · `ionos` | `api_key`, `zone`, `zone_id` | Enter the full `prefix.secret` key. Allow zone reads and record updates. A preliminary check rejects conflicting record types at the owner name. |
| [LuaDNS](https://www.luadns.com/api.html) · `luadns` | `email`, `api_key`, `zone`, `zone_id` | HTTP Basic authentication using the account email and API key. |
| [Name.com Core](https://docs.name.com/api/v1/reference/dns/create-record) · `namecom` | `username`, `api_token`, `zone` | Use production API credentials with access to the named zone. |
| [OVHcloud EU](https://api.eu.ovhcloud.com/1.0/domain.json) · `ovh` | `application_key`, `application_secret`, `consumer_key`, `zone` | Allow POST on `/domain/zone/ZONE/record` and `/refresh` under that zone plus DELETE on its `/record/*` path. Keep the system clock synchronized for [request signatures](https://github.com/ovh/python-ovh/blob/master/ovh/client.py). |
| [PowerDNS Authoritative](https://doc.powerdns.com/authoritative/http-api/zone.html) · `powerdns` | `api_key`, `server_id`, `zone` | Operator setup required below. The server ID is typically `localhost`. |
| [Scaleway](https://www.scaleway.com/en/developers/api/domains-and-dns) · `scaleway` | `secret_key`, `zone` | Use a secret key with DNS access. The delete selector includes owner, type and content. |
| [Simply.com](https://api.simply.com/3/doc/) · `simply` | `api_token`, `zone` | Use an account API key. The zone name must also be the product handle. |
| [Spaceship](https://docs.spaceship.dev/) · `spaceship` | `api_key`, `api_secret`, `zone` | Grant `dnsrecords:write`. Conflicts are checked before adding the value. Removal includes the exact TXT data. |
| [Websupport v2](https://rest.websupport.sk/v2/docs) · `websupport` | `api_key`, `api_secret`, `service_id`, `zone` | Use the DNS service ID and a synchronized clock. Allow record listing and creation and deletion of individual records. Cleanup refuses ambiguous matches. |

## PowerDNS endpoint

Set the container environment variable `NRG_POWERDNS_HOST` to the operator-controlled hostname serving the PowerDNS HTTP API over HTTPS on port 443, for example `pdns-api.example.org`. Restart after changing it. The API must be reachable on `/api/v1/servers/{server_id}/zones/{zone}.` and use a certificate trusted by the container. Restrict its network access to the proxy service. The endpoint stays out of editable credentials.

Use a server with [EXTEND and PRUNE support](https://doc.powerdns.com/authoritative/changelog/5.1.html). Older servers lacking these operations cannot safely apply the narrow changes required here. Never use a zone-wide replacement for a single ACME token.

## Verification and operational limits

Run `bundle exec ruby test/dns_adapters_test.rb` from `app/`. Tests intercept HTTP locally, check request methods, paths, authentication headers and JSON or form bodies, and exercise targeted cleanup including a rejected OVHcloud refresh. They do not prove successful publication at a live provider.

Before production, use a test zone and ACME staging. Confirm the new value appears on every authoritative nameserver, the certificate validates, and cleanup retains other TXT values. Increase the propagation wait when required. An ambiguous timeout may leave a TXT record at the provider. Compare the exact value and name to your challenge before manual removal. Keep API credentials scoped to the intended zone and protect backups containing them.
