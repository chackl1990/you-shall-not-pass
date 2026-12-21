# Backup and restore

**Sensitive contents.** Snapshots are unencrypted. Each contains the master
key, certificate keys, account records, access policies, logs stored in SQLite
and installed provider scripts. Keep the owner-only permissions and encrypt
any external copies. Never commit snapshots or attach them to a ticket.
A checksum detects accidental changes but does not prove a snapshot is
trustworthy. Restore only your own trusted snapshots. An installed provider
can execute Ruby code at startup.

## Management console

An administrator can open **Operations → Backups** and choose **Create
snapshot** while the service is running. This writes a private directory
under `/data/backups`. The console can verify checksums or delete a named
snapshot. Keys, file contents and downloads are never served through this
page. Keep separate encrypted backups outside the data volume. A local
snapshot cannot recover a lost volume.

The scheduler starts disabled. Select **Hourly**, **Daily** or **Weekly** and
keep between 1 and 100 scheduled snapshots. Saving starts a fresh interval
of 1, 24 or 168 hours. The console displays the next run in browser time.
The worker checks once a minute, catches up once after downtime, and retries
a failed job after 15 minutes. A busy certificate or snapshot operation
defers that run to the next check. A successful scheduled backup prunes
older scheduled copies beyond the configured count. It leaves manual
snapshots untouched. Review the audit log for backup operations.

The online worker pins a SQLite read snapshot, including committed WAL
changes. It holds a write reservation while capturing local files and
coordinates with the certificate worker. Reading the proxy configuration
remains possible, but writes may wait. It then copies SQLite pages through
the database backup API, removes temporary authentication state in the
copy, verifies integrity and publishes the completed directory by rename.
The snapshots do not contain snapshots of earlier snapshots. Avoid external
changes to provider files or keys during capture.

### Recover from a console snapshot

Use the identifier shown under **Snapshot directory**. Find the name of
the original Compose data volume before stopping the original project.
Mount that volume read-only at a different path in the recovery container.
The example uses a new project called `gate-recovered`. Review the
snapshotted providers and access policy before startup.

```sh
original=$(docker inspect "$(docker compose ps -q gate)" --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}')
test -n "$original" || exit 1
docker compose stop gate
docker compose -p gate-recovered run --rm --no-deps -v "$original:/previous:ro" gate \
  bundle exec ruby bin/backup restore /previous/backups/SNAPSHOT_DIRECTORY
docker compose -p gate-recovered up -d
```

Sign in again after restoration. The restored schedule is the one saved
with the snapshot. Confirm the settings before resuming normal operation.

## Create an offline snapshot

Run these operations on the Docker host. Stop **all** processes that use the
volume. The command takes the same exclusive lock as the application and
refuses to proceed while it is running. Use a private, trusted filesystem on
which only the operator can alter the snapshot or data.

Run in the project directory with the local image already built. Choose a
fresh directory name for each snapshot. On standard Linux Docker the image
runs as UID and GID 10001. Adjust host ownership if using user namespaces.

```sh
sudo install -d -m 0700 -o 10001 -g 10001 "$PWD/backups"
docker compose stop gate
docker compose run --rm --no-deps -v "$PWD/backups:/backups" gate \
  bundle exec ruby bin/backup create /backups/before-change
docker compose start gate
```

The CLI validates the copied SQLite database and key, discards browser
sessions, API tokens, pending form challenges and stream grants, and writes a checksum
manifest. It omits generated Nginx files, runtime sockets and transient
ACME challenge files. Raw Nginx access logs are omitted, while database log
records are preserved. Nginx is regenerated on startup. It preserves the
application's versioned certificate links and rejects other links.

## Restore an offline snapshot into an empty volume

Keep the previous Compose project stopped and its volumes intact. Use a
fresh Compose project name to create a separate data volume. For example,
the following commands use `gate-recovered`. Do not deploy the recovered
instance until you have reviewed its configuration and DNS providers.

```sh
docker compose stop gate
docker compose -p gate-recovered run --rm --no-deps \
  -v "$PWD/backups:/backups:ro" gate \
  bundle exec ruby bin/backup restore /backups/before-change
docker compose -p gate-recovered up -d
```

Use the same image version as the original installation. Keep using the
new project name for subsequent Compose commands. The CLI refuses to
overwrite an existing installation. If an operation is interrupted, use a
fresh destination for the retry. Check HTTPS, sign in again and verify
access policies, stream port mappings and certificates before switching
production traffic. To roll back, stop the recovered project before
starting the original one.
