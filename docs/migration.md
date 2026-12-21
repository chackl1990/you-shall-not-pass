# Migrating an NPM SQLite installation

Use a **trusted, offline snapshot**. NPM can store plaintext Basic passwords, DNS credentials and private keys. Keep the entire snapshot private. Do not copy it into the repository or Docker build context.

1. Back up Gate's complete data directory, including its master key. Stop NPM before copying or use SQLite's own backup operation to capture a consistent database. A live WAL is rejected.
2. Stage `data/database.sqlite`, `data/custom_ssl/npm-<id>/{fullchain,privkey}.pem` and `letsencrypt/live/npm-<id>/{fullchain,privkey}.pem`. Preserve the Let's Encrypt archive if relative symlinks are used. Only regular files resolving inside the snapshot root are followed.
3. Bind-mount the snapshot root read-only at `/migration` in the Gate container. Example Compose volume entry: `- ./snapshot:/migration:ro`. Override the root with `NPM_DIR` if needed.
4. Sign in as an administrator and preview the migration. Confirm the latest database migration filename, counts, warnings, locations, and username conflicts. The schema revision is not a release number.
5. Import the reviewed immutable snapshot. The report records its SHA-256 digest. The same SQLite snapshot cannot be imported twice. Preview only checks certificate presence. Import validates the key and chain, which may change the result.
6. Review every resource. Check passwords, owners, HTTPS, client ACLs, advanced configuration, certificate expiration, forwarded headers, port publishing and upstream destinations. Enable services individually in an isolated deployment and test before switching DNS or ports.
7. Unmount and securely store the snapshot. To roll back a completed migration restore the pre-import Gate backup. This procedure never modifies the original NPM installation.

## Conversion rules

* The importer reads NPM tables directly in SQLite read-only mode. MySQL, MariaDB and PostgreSQL are out of scope. Deleted records are excluded. Target writes share one transaction and newly imported certificate files are removed on failure.
* HTTP hosts, redirects, 404 hosts, custom locations and TCP/UDP streams are staged **disabled**. Source owner IDs and enabled flags are informational. Raw fragments require administrator review. Port and domain warnings are advisory. Verify wildcards and conflicts before activation.
* For NPM's ordered address rules, the importer processes client rows in increasing ID order, subtracting already decided ranges before creating disjoint lists. A non-empty client ACL has an implicit deny. Compare against the actual source configuration if its order differed. Satisfy Any applies only if both network and password checks exist.
* Basic users from multiple lists share one non-administrative identity. Passwords from NPM's access_list_auth table are hashed with Argon2id per list assignment. Existing short credentials receive a warning. Different passwords on different hosts remain distinct. The corresponding new user has a random, unknown general password. Deleting a user assignment or changing the host's login method changes how these credentials are used.
* A collision with an existing Gate username, duplicate credentials in one list or a missing referenced ACL produces a warning and denies access to affected services until reviewed. Missing certificates and location ACLs that differ from the host ACL also default to deny. Reconcile those locations manually before activation. Do not enable services with unresolved warnings.
* Management accounts import disabled without administrative or manager grants. Original roles and permissions remain source metadata. Supported bcrypt hashes and enabled TOTP secrets are retained. The latter are re-encrypted. Reset any invalid credentials, review roles, and assign rights explicitly. No sessions, backup codes or API tokens are carried over.
* Historical audit events are labeled NPM and visible to administrators. Only timestamps, action, object and source identifiers transfer. Match the Gate container time zone to the source before import because NPM stores local SQLite timestamps. Avoid copying raw event metadata, which can contain secrets.
* Both custom and Let's Encrypt PEMs become imported certificates. Configure new ACME orders and DNS credentials before expiry. Certbot accounts, automated renewal settings, global includes, default-site configuration and NPM global settings need separate handling. No upstream shell commands or Certbot hooks run during import.

For the test suite run `bundle exec ruby test/migration_test.rb`. Fixtures exercise simulated SQLite snapshots. A live NPM test remains required before cutover.

## Local CLI

After initial administrator setup stop the service and run these commands from the project directory in a one-off application container with the same data volume and read-only snapshot mounted. Review the first report before running the second command. The CLI has the same source layout and disabled-by-default policy as the GUI.

```sh
bundle exec ruby lib/migration.rb preview
bundle exec ruby lib/migration.rb import
```
