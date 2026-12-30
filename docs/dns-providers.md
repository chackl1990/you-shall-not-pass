---
aliases:
  - "DNS-01 adapters"
tags:
  - ysnp/routing
---

# DNS-01 adapters

[Handbook](README.md) · [Angie routing and streams](proxy.md) · [TLS certificates](certificates.md)

> **Credential warning** — Some providers, including Strato, Hover and Hurricane Electric, may require a full account password. Compromise could affect other zones or account settings. Prefer a dedicated account or a restricted token scoped to the required zone where available. The certificate form displays a warning for password fields and DNS multi. Check every nested provider before saving.

Use a **single authoritative zone per order** unless you select DNS multi. Enter the zone as a lower-case ASCII DNS name such as `example.org`. Supply zone or domain identifiers exactly as shown in the provider control panel. For a wildcard certificate the provider receives a TXT owner such as `_acme-challenge.example.org`. The adapters handle the provider’s required relative or fully qualified name.

The [built-in catalog](../rust/src/dns/providers.json) contains 90 provider definitions. For certificate issuance see [TLS certificates](certificates.md). Use [custom JSON](#define-a-provider-in-the-console) for an additional HTTPS API.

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

## Define a provider in the console

Sign in as an administrator and open **DNS providers → New provider**. Edit the JSON and confirm with your current password. The new provider appears in the DNS-01 certificate form. The definition describes the API. Enter actual credentials only when configuring the certificate. Store backups securely because the matching master key is included.

Use a new lowercase slug for a copy of a built-in HTTP definition. Only shipped providers can use a native `protocol`. Existing definitions in use are protected against replacement or deletion. For an incompatible API change use a new slug, migrate the certificates, and then remove the unused definition.

This is the editor's example for a hypothetical provider. Replace the hostname and paths using the provider's API documentation.

```json
{
  "slug": "example",
  "label": "Example DNS",
  "host": "api.example.org",
  "fields": ["api_token"],
  "headers": {"Authorization": "Bearer {credential.api_token}"},
  "create": [{
    "method": "POST",
    "path": "/zones/{zone}/records",
    "json": {"name": "{relative}", "type": "TXT", "value": "{value}", "ttl": 300},
    "capture": {"id": "/record/id"}
  }],
  "verify": [{
    "method": "GET",
    "path": "/zones/{zone}/records/{result.id}",
    "expect": {"/record/value": "{value}", "/record/type": "TXT"}
  }],
  "delete": [{
    "method": "DELETE",
    "path": "/zones/{zone}/records/{result.id}"
  }]
}
```

- Use a fixed HTTPS hostname on port 443. Redirects are blocked. Restrict credentials to the required zone and record types. Review the endpoint before sharing a secret.
- `fields` lists credential names. Use `{credential.api_token}` in a header or use `"basic": ["username", "password"]` with those two credential fields for HTTP Basic. Never paste a password, key or token directly into the JSON.
- `create`, optional `verify` and `delete` contain ordered request steps. The combined limit is 16. The definition is limited to 24 KiB. A step can use query parameters, headers, a form or a JSON body. There is no shell or script execution.
- `{zone}` is the authoritative zone. `{domain}` is the name being validated. `{name}` is the full challenge owner and `{relative}` is relative to that zone. Use `{value}` for the raw TXT value or `{quoted}` when the API expects a quoted value.
- `capture` uses JSON Pointers into the response. The example stores the provider's record ID for `{result.id}` in later requests. `expect` checks the returned value and type. Verification cannot overwrite the cleanup receipt. Target deletion by the captured record or exact value. Avoid overwriting other TXT values.

## PowerDNS endpoint

Set the container environment variable `NRG_POWERDNS_HOST` to the operator-controlled hostname serving the PowerDNS HTTP API over HTTPS on port 443, for example `pdns-api.example.org`. Recreate the service after changing it. The API must be reachable on `/api/v1/servers/{server_id}/zones/{zone}.` and use a certificate trusted by the container. Restrict its network access to the proxy service. The endpoint stays out of editable credentials.

Use a server with [EXTEND and PRUNE support](https://doc.powerdns.com/authoritative/changelog/5.1.html). Older servers lacking these operations cannot safely apply the narrow changes required here. Never use a zone-wide replacement for a single ACME token.

## Additional native integrations

Choose **Certificates → New certificate → Let's Encrypt → Validation**. All credential fields are strings. Existing encrypted provider records keep their format. Re-enter credentials when migrating from another product. The entries below use declarative HTTP requests or fixed Rust implementations. Confirm API support with your provider before relying on automatic renewal.

**Protect existing DNS data.** When the form asks for `exclusive`, enter `yes` only for an isolated ACME zone with no other writers or production records. Some APIs replace a whole TXT set or release a single slot. Namecheap and EuroDNS write a whole zone. Their extra read before saving cannot prevent a concurrent update. Namecheap only accepts plain challenge TXT records here. Beget needs a pre-existing, dedicated challenge subdomain. STRATO requires an otherwise empty TXT/CNAME form. Do not run parallel orders against these zones.

* Set any listed `YSNP_DNS_*_HOST` in the container environment before startup. Use a trusted hostname only, without scheme, path or port. Panel access requires HTTPS on 443 with a valid certificate. For a panel on another port, provide a trusted HTTPS endpoint. Edge DNS requires the assigned Akamai API hostname. ACME-DNS requires prior registration, the full original challenge owner in `owner` and the matching CNAME delegation.
* RFC 2136 requires `YSNP_DNS_RFC2136_SERVER` set to the DNS server IP, TCP port 53, a fully qualified TSIG key name and a Base64 HMAC-SHA256 secret. Restrict updates to challenge TXT records. TSIG authenticates DNS traffic without encrypting it.
* For Google, OCI and TransIP, encode the entire PEM private key as single-line Base64. Use Google service account email and managed zone ID. For OCI supply the tenancy and user OCIDs, fingerprint, commercial region and zone OCID. Route 53 uses the standard AWS partition and a hosted zone ID without the path prefix. Azure uses the public cloud and a service principal. Use narrowly scoped credentials.
* Google Domains and CloudXNS are legacy protocols. Confirm continued service and domain ownership independently before using credentials. CloudXNS requires explicit opt-in via `YSNP_DNS_CLOUDXNS_HOST` set to `www.cloudxns.net` and uses the legacy vendor MD5 authenticator. The Hetzner names both use current Cloud credentials.
* FreeDNS, Hurricane Electric, STRATO, Hover and 1st Domains depend on panel login behavior. Changed markup, MFA or interactive challenges may prevent operation. Keep MFA enabled and choose a scoped API or delegated validation when needed. ACME-DNS and HE-DDNS retain a value until rotation.
* DNS multi accepts one compact JSON object in `routes_json`. The most specific matching zone selects a registered adapter. Recursion is rejected. For example, `{"example.org":{"provider":"timeweb","credentials":{"api_token":"REPLACE"}}}`. The map key supplies the zone. Do not put secrets in source control.

| Adapter | Required fields | Service or environment variable |
| --- | --- | --- |
| `acmedns` | `zone`, `username`, `password`, `subdomain`, `owner` | `YSNP_DNS_ACMEDNS_HOST` |
| `active24` | `zone`, `api_key`, `api_secret`, `service_id` | `rest.active24.cz` |
| `aliyun` | `zone`, `access_key_id`, `secret_key` | `alidns.aliyuncs.com` |
| `azure` | `zone`, `tenant_id`, `client_id`, `client_secret`, `subscription`, `resource_group`, `exclusive` | `management.azure.com` |
| `baidu` | `zone`, `access_key`, `secret_key` | `dns.baidubce.com` |
| `beget` | `zone`, `username`, `password`, `exclusive` | `api.beget.com` |
| `cdmon` | `zone`, `api_key` | `api-domains.cdmon.services` |
| `cloudxns` | `zone`, `api_key`, `secret`, `domain_id` | `YSNP_DNS_CLOUDXNS_HOST` |
| `constellix` | `zone`, `api_key`, `secret_key`, `domain_id` | `api.dns.constellix.com` |
| `corenetworks` | `zone`, `username`, `password` | `beta.api.core-networks.de` |
| `cpanel` | `zone`, `username`, `api_token` | `YSNP_DNS_CPANEL_HOST` |
| `ddnss` | `zone`, `api_token`, `exclusive` | `ddnss.de` |
| `desec` | `zone`, `api_token`, `exclusive` | `desec.io` |
| `directadmin` | `zone`, `username`, `password` | `YSNP_DNS_DIRECTADMIN_HOST` |
| `dnsmulti` | `routes_json` | `Zone map` |
| `dnspod` | `zone`, `login_token` | `dnsapi.cn` |
| `domainoffensive` | `zone`, `api_token`, `exclusive` | `my.do.de` |
| `duckdns` | `zone`, `api_token`, `exclusive` | `www.duckdns.org` |
| `easydns` | `zone`, `api_token`, `api_key` | `rest.easydns.net` |
| `edgedns` | `zone`, `client_token`, `access_token`, `client_secret`, `exclusive` | `YSNP_DNS_EDGEDNS_HOST` |
| `edgeone` | `zone`, `secret_id`, `secret_key`, `zone_id` | `teo.intl.tencentcloudapi.com` |
| `eurodns` | `zone`, `app_id`, `api_key`, `exclusive` | `rest-api.eurodns.com` |
| `firstdomains` | `zone`, `username`, `password` | `www2.1stdomains.nz` |
| `freedns` | `zone`, `username`, `password`, `domain_id`, `exclusive` | `freedns.afraid.org` |
| `gcore` | `zone`, `api_key`, `exclusive` | `api.gcore.com` |
| `google` | `zone`, `project`, `managed_zone`, `client_email`, `private_key_base64`, `exclusive` | `dns.googleapis.com` |
| `googledomains` | `zone`, `access_token` | `acmedns.googleapis.com` |
| `he-ddns` | `zone`, `password`, `exclusive` | `dyn.dns.he.net` |
| `he` | `zone`, `username`, `password`, `zone_id` | `dns.he.net` |
| `hetzner` | `api_token`, `zone` | `api.hetzner.cloud` |
| `hosterby` | `zone`, `access_key`, `secret_key`, `order_id`, `exclusive` | `serviceapi.hoster.by` |
| `hostinger` | `zone`, `api_token`, `exclusive` | `developers.hostinger.com` |
| `hostingnl` | `zone`, `api_key` | `api.hosting.nl` |
| `hover` | `zone`, `username`, `password` | `www.hover.com` |
| `inwx` | `zone`, `username`, `password` | `api.domrobot.com` |
| `ip-projects` | `zone`, `api_key` | `api.ip-projects.de` |
| `ispconfig` | `zone`, `username`, `password`, `server_id`, `client_id`, `zone_id` | `YSNP_DNS_ISPCONFIG_HOST` |
| `isset` | `zone`, `api_token`, `domain_id` | `customer.isset.net` |
| `joker` | `zone`, `username`, `password`, `exclusive` | `svc.joker.com` |
| `kas` | `zone`, `username`, `password` | `kasapi.kasserver.com` |
| `leaseweb` | `zone`, `api_key`, `exclusive` | `api.leaseweb.com` |
| `loopia` | `zone`, `username`, `password` | `api.loopia.se` |
| `lws` | `zone`, `username`, `api_key` | `api.lws.net` |
| `mchost24` | `zone`, `api_token`, `domain_id` | `mc-host24.de` |
| `namecheap` | `zone`, `api_user`, `api_key`, `username`, `client_ip`, `exclusive` | `api.namecheap.com` |
| `nicru` | `zone`, `client_id`, `client_secret`, `username`, `password`, `scope`, `service` | `api.nic.ru` |
| `njalla` | `zone`, `api_token` | `njal.la` |
| `nsone` | `zone`, `api_key`, `exclusive` | `api.nsone.net` |
| `oci` | `zone`, `region`, `zone_id`, `tenancy`, `user_id`, `fingerprint`, `private_key_base64` | `dns.<region>.oraclecloud.com` |
| `plesk` | `zone`, `username`, `password`, `site_id` | `YSNP_DNS_PLESK_HOST` |
| `rcode0` | `zone`, `api_token`, `exclusive` | `my.rcodezero.at` |
| `regru` | `zone`, `username`, `password` | `api.reg.ru` |
| `rfc2136` | `zone`, `key_name`, `secret` | `YSNP_DNS_RFC2136_SERVER` |
| `rockenstein` | `zone`, `api_token`, `exclusive` | `api.rox.net` |
| `route53` | `zone`, `access_key_id`, `secret_access_key`, `zone_id`, `exclusive` | `route53.amazonaws.com` |
| `selectelv2` | `zone`, `username`, `password`, `account_id`, `project_name`, `zone_id`, `exclusive` | `api.selectel.ru` |
| `strato` | `zone`, `username`, `password`, `package_id`, `exclusive` | `www.strato.de` |
| `tencentcloud` | `zone`, `secret_id`, `secret_key` | `dnspod.tencentcloudapi.com` |
| `timeweb` | `zone`, `api_token` | `api.timeweb.cloud` |
| `transip` | `zone`, `username`, `private_key_base64` | `api.transip.nl` |
| `wedos` | `zone`, `username`, `password` | `api.wedos.com` |
| `zoneedit` | `zone`, `username`, `api_token` | `dynamic.zoneedit.com` |

## Verification and operational limits

The [local Rust checks](development.md#local-checks) exercise request construction, authentication, response checks and cleanup using simulated services. They cannot establish successful publication at a live provider.

Before production, use a test zone and ACME staging. Confirm the new value appears on every authoritative nameserver, the certificate validates, and cleanup retains other TXT values. Increase the propagation wait when required. An ambiguous timeout may leave a TXT record at the provider. Compare the exact value and name to your challenge before manual removal. Keep API credentials scoped to the intended zone and protect backups containing them.
