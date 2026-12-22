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

The application normalizes the mode of its own backup directory to 0700. It refuses symbolic links and foreign owners. If storage is unavailable, inspect the mount, UID mapping and filesystem permissions. The default container uses UID 0. Keep existing snapshots private and avoid recursive permission changes.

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

Use the identifier shown under **Snapshot directory**. With the default bind mount, a new project name still points to the same directory. Stop the service and keep the original directory intact. The example assumes a separate, empty destination next to the original. Replace SNAPSHOT_DIRECTORY before running the restore.

```sh
docker compose stop gate
sudo install -d -m 0700 -o 0 -g 0 ./data-recovered
docker compose run --rm --no-deps -v "$PWD/data:/previous:ro" -v "$PWD/data-recovered:/data" gate \
  bundle exec ruby bin/backup restore /previous/backups/SNAPSHOT_DIRECTORY
```

After successful verification, change the Compose mount to `./data-recovered:/data`, review the providers and access policy and start the service with `docker compose up -d`.

Sign in again after restoration. The restored schedule is the one saved
with the snapshot. Confirm the settings before resuming normal operation.

## Create an offline snapshot

Run these operations on the Docker host. Stop **all** processes that use the
volume. The command takes the same exclusive lock as the application and
refuses to proceed while it is running. Use a private, trusted filesystem on
which only the operator can alter the snapshot or data.

Run in the project directory with the local image already built. Choose a
fresh directory name for each snapshot. On standard Linux Docker the image
runs as UID and GID 0. Adjust host ownership if using user namespaces.

```sh
sudo install -d -m 0700 -o 0 -g 0 "$PWD/backups"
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

## Restore an offline snapshot into an empty directory

Use the same image version as the original installation. Keep the previous service stopped and its storage intact. The CLI refuses to overwrite an existing installation. Use a fresh destination on every attempt.

```sh
docker compose stop gate
sudo install -d -m 0700 -o 0 -g 0 ./data-recovered
docker compose run --rm --no-deps -v "$PWD/data-recovered:/data" \
  -v "$PWD/backups:/backups:ro" gate \
  bundle exec ruby bin/backup restore /backups/before-change
```

After successful verification, update the Compose mount to `./data-recovered:/data` and start the service. When migrating from a named volume, an empty `./data` can instead be used for both the restore and deployment. Check HTTPS, sign in again and verify access policies, stream port mappings and certificates before switching production traffic. To roll back, stop the recovered service before restoring the original mount.
