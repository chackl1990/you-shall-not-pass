---
aliases:
  - "Migrating Nginx Proxy Manager to YouShallNotPass"
tags:
  - ysnp/setup
---

# Migrating Nginx Proxy Manager to YouShallNotPass

[Handbook](README.md) · [Nginx Proxy Manager compatibility](npm-feature-matrix.md) · [Authentication](auth.md)

Use an administrator account and a **trusted, offline SQLite snapshot**. The reference release is [NPM v2.17.1](npm-feature-matrix.md). MySQL, MariaDB and PostgreSQL sources are unsupported. The importer stages every service and management account **disabled**. It leaves the running default site unchanged.

## Before importing

1. Set up the gateway on a separate test host or isolated ports. Match the container time zone to the source for NPM’s local audit timestamps. Create and verify a [backup](backup.md) of the destination, including its master key. Keep an encrypted copy outside the volume.
2. Stop NPM before copying the source, or use SQLite’s backup operation and capture matching certificate files. A nonempty WAL is rejected. Never discard a live WAL to bypass this check.
3. Stage the files below outside the repository and Docker build context. The source can contain plaintext passwords, provider credentials and private keys. Leave `keys.json`, Certbot accounts and hooks on the original installation.
4. Supply the snapshot directory using `./install.sh --migration /srv/npm-snapshot` for a new service or `./upgrade.sh --migration /srv/npm-snapshot` for an existing service. The snapshot is mounted read-only at `/migration`. Keep it separate from `/data`. The [manual Compose instructions](rust-migration.md#manual-compose-commands) cover additional overlays.

| Path relative to the snapshot root | Contents |
| --- | --- |
| `data/database.sqlite` or `database.sqlite` | Exactly one consistent copy |
| `data/custom_ssl/npm-<id>/` | Optional custom `fullchain.pem` and `privkey.pem` |
| `letsencrypt/live/npm-<id>/` | Optional Let’s Encrypt `fullchain.pem` and `privkey.pem` |
| `letsencrypt/archive/` | Keep the original layout when the live files are relative symlinks |

The importer reads regular files resolving inside the snapshot root. It opens SQLite read-only, enables query-only mode, disables trusted schema, checks database integrity and skips deleted rows. A database alone is sufficient for review. Services referencing unavailable TLS material need a replacement before activation.

## Preview and stage

The import link and page are available only while the snapshot directory exists. Enabling a reviewed service hides the import notice and preserves its origin in the database.

As an administrator open **Operations → NPM import** and select **Check source and preview**. Review the counts, last source migration filename, certificate inventory, source service states, warnings and records. The migration filename identifies a schema revision. Confirm the application release separately. Preview validates the available PEM pairs and checks recorded certificate names against hostnames. Treat reports as private because they contain service names, addresses and account identifiers.

Choose **Import disabled services** only after reviewing the snapshot. The console binds the reviewed SQLite and certificate file set to SHA-256 digests. If either changes, preview again. The same SQLite bytes cannot be imported twice, even if PEMs arrive later. Use the certificate workflow below for late files. Staging writes the target records in one transaction and removes newly created certificate files on failure.

Reopen a report under **Previous imports**. The page lists the 20 most recent imports. Certificate availability and source details describe the original snapshot. The service checklist also shows the current state of each destination record.

| Current status | Next step |
| --- | --- |
| Needs review | Open the service, correct blocking issues and check any remaining administrator review requirement. |
| Disabled | Verify every setting before enabling the service individually. |
| Enabled | Check routing, TLS, allowed and rejected requests, and logs in the test environment. |
| Removed | The original import record remains available after the destination service is deleted. |

## Resolve access and identity warnings

- **Management users** start disabled with no grants. Source roles, permissions and owner IDs provide context only. Resolve renamed accounts if emails were missing or already in use. Supported bcrypt hashes are retained. Valid enabled TOTP secrets are re-encrypted. Reset unsupported credentials, complete any required TOTP enrollment and grant administration or explicit service assignments separately. Signing keys, sessions, API tokens and recovery codes stay behind.
- **Basic users** stay in separate local application user lists. Services sharing a source list share its destination list. Different passwords for an identical username across lists are preserved independently and flagged. Passwords are hashed with Argon2id. Rotate passwords shorter than 10 characters. A password consisting of one character repeated one to three times, such as a mask of `xxx`, is treated as a possible placeholder. That member stays disabled until an explicit password reset. The original mask cannot authenticate. Check longer masks manually.
- **Invalid credentials** or duplicate usernames within one list invalidate that list. Services with an invalid or missing referenced list require review and default to deny. Reconcile accounts and assignments before removing restrictions.
- **Network access** follows source client rows in increasing ID order. Already decided ranges are subtracted to preserve first-match behavior in disjoint allow and deny lists. A nonempty client list implies default deny. Satisfy Any applies when both network rules and credentials exist. Check source ordering, Authorization forwarding, trusted peers and the [effective policy](access.md). Supported composite lists retain links to their API records.
- **Custom locations** inherit host policy unless a distinct positive source access list overrides it. A resolved override retains its own policy and requires review. An unresolved override blocks that prefix. Inspect every [custom location](locations.md), including the longest matching prefix and any new upstream path.
- **Audit history** transfers only timestamps, action, object and source identifiers. Historical event payloads can contain secrets and are excluded.

## Restore TLS coverage

Both custom and Let’s Encrypt PEM pairs become imported certificates. Their renewal remains manual. The inventory includes source names, expiry, provider hints and reference counts. A certificate plan is created for missing or rejected files and for every source Let’s Encrypt certificate, even when a valid pair was imported. Plans never issue orders automatically.

1. Choose **Prepare certificate** for a plan. Check the prefilled names, source and supported provider. Import the correct PEM pair or create a new managed [certificate](certificates.md). Supply fresh credentials for [DNS-01](dns-providers.md). Provider credentials and renewal configuration do not transfer. Test ACME staging first and create a separate production order once validation works.
2. Select a ready, non-staging certificate and choose **Assign**. This only updates disabled services linked to the same snapshot and plan with no assigned certificate. Actual certificate coverage is checked against the service names. For a stream without an authorization domain the plan’s names must be covered.
3. Review the result for each service. Assignment can clear a TLS-only block. Other review reasons remain in place. Enabled services and existing assignments are skipped. Replace a mismatched or expiring assignment in the individual editor, including any imported Let’s Encrypt pair that should switch to managed renewal.

## Review and cut over

Review proxies, redirects, 404 hosts and TCP/UDP streams individually. Verify domain and port conflicts, wildcard coverage, destination, HTTPS behavior, WebSockets and published stream protocols. Source enabled flags are informational. Treat imported NPM configuration fragments as privileged code. Translate unavailable includes, check client IP trust and inspect any disabled access logging. A recognized legacy check for a missing Cloudflare client header adds a Cloudflare peer restriction. Verify the origin path and trusted proxies before enabling it.

When the service editor requires review, an administrator must check the box labeled **I have checked the destination, access rules, custom directives and TLS settings.** Saving a review and activating a service are separate decisions. The API cannot dismiss this review.

If the source referenced a certificate, assign a matching certificate before completing the review. For a Cloudflare-only host, you can instead enable **Access → Require Cloudflare connection** and either keep your selected origin certificate or choose **SSL/TLS → Default self-signed certificate**. For this host, review skips the hostname match. A selected certificate must still be ready, current and pass the server certificate chain and fingerprint checks. You can confirm the review and enable the host in the same save. Using Cloudflare for DNS alone does not qualify. Streams, ordinary hosts and automatic batch assignments still require matching names. To turn off the Cloudflare restriction on an enabled host, assign a matching certificate in the same save or first disable the host.

The exception leaves HTTPS and login settings unchanged. Without an assigned certificate, Angie uses the self-signed fallback when HTTPS is required and serves HTTP only otherwise. Cloudflare [Full (strict)](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/) requires a matching, trusted origin certificate. [Flexible](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/flexible/) sends HTTP to the origin and will loop if the host redirects to HTTPS.

For unmatched HTTP names, **Apply source default site** explicitly applies a recognized welcome (`congratulations`), 404 or 444 default and reloads Angie. This affects the running default immediately. Recreate custom redirects, HTML, global includes and other settings manually.

Enable each service in isolation. Compare the source and destination with valid, missing and rejected credentials, allowed and blocked addresses, and direct requests to protected paths. For authenticated streams verify browser grant expiry and shared-IP behavior. Review logs, confirm upstream isolation, restart and retest before moving DNS or ports. Remove the snapshot mount and recreate the container. Store the original snapshot securely.

**The import is one-way.** There is no automatic fallback or conversion from YouShallNotPass back to NPM. Returning to NPM requires your original installation or its own verified backup and a manual traffic switch. Recreate any later changes yourself. The [pre-import YouShallNotPass backup](backup.md) restores only this gateway. Use a separate empty data directory for an offline restore.

## Offline CLI and tests

After administrator setup run the following from the project directory with the local image built. The CLI takes an exclusive offline lock. Review the first report before running the import. Keep the source immutable between commands because the CLI does not pass the console’s preview token between invocations.

```sh
docker compose stop ysnp
docker compose run --rm --no-deps -v "$PWD/../snapshot:/migration:ro" --pull never ysnp ysnp-management migration preview
```

After reviewing the report, set `SNAPSHOT_TOKEN` to the complete `snapshot` value in the report. This pins both the database and certificate files. Use the same Compose settings as the stopped service.

```sh
docker compose run --rm --no-deps -v "$PWD/../snapshot:/migration:ro" --pull never ysnp ysnp-management migration import "$SNAPSHOT_TOKEN"
docker compose start ysnp
```

Use the [local checks](development.md#local-checks) for conversion fixtures. Rehearse the full workflow on an isolated copy before cutover. Confirm that the staged services are disabled and review each access policy and certificate before enabling a listener.
