---
aliases:
  - "Backup and restore"
tags:
  - ysnp/operations
---

# Backup and restore

[Handbook](README.md) · [Application updates](updates.md) · [Angie monitoring](monitoring.md)

**Sensitive contents.** Snapshots are unencrypted. Each contains the master
key, certificate keys, account records, access policies, logs stored in SQLite
and any local provider files in the backup. The Rust service treats legacy
provider scripts as inert data. It never runs them. Keep copies private and
encrypt them before transferring them. Never commit snapshots or attach
them to a ticket. A checksum detects accidental changes. Restore only
known, trusted snapshots.

New snapshots exclude `/data/logs`. Protect these files separately if
you need them. Restoring a snapshot leaves the files in place. Keep files
from other installations separate because the console filters by service ID.
Older snapshots can contain individual access events and peer IP addresses.

## Management console

The supervisor creates, verifies, restores and removes local backups. Management sends fixed requests through a private channel and displays the authorized snapshot list and results. Its helpers receive access to individual live database files and specific working folders. Management, Public, Relay, Angie and Certificates cannot list the backup directory or open, create, replace or delete its archives. Landlock does not hide all file metadata for a known path. These rules apply inside the service. They do not restrict the Docker host or another mount of the same files.

Every new manual, scheduled, safety and offline snapshot goes through the same full checksum verification as **Verify**. The supervisor reads the completed ZIP or folder before publishing it. A failure during creation or verification leaves previous copies in place. **Last verified** is stored in the installation database for each local snapshot and survives restarts and upgrades on the same volume. Changes to file metadata, including a copy to a different filesystem, can invalidate the file identity. The console then shows the previous check separately and asks you to verify the current file. A dash means no successful check is recorded for this snapshot. Run **Verify** again after storage changes or before relying on an old copy. The timestamp does not guarantee that the contents are still intact.

An administrator can open **Operations → Backups** and choose **Create backup** while the service is running. Manual backups, scheduled backups and safety copies made before a restore are individual ZIP files in `/data/backups` (mode 0600). Existing backup directories remain usable. Use the complete filename including `.zip` to restore directly. Keep each archive intact. The manifest records empty directories and supported legacy certificate links. ZIP compression provides no encryption. Allow space for temporary uncompressed files during creation, verification and restore. The ZIP format supports up to 16 GiB of file contents and a 16 MiB manifest. The console can verify checksums or delete a named
snapshot. Keys, file contents and downloads are never served through this
page. Keep separate encrypted backups outside the data volume. A local
snapshot cannot recover a lost volume.

The service keeps the owner, mode and ACL of an existing `/data` or `/data/backups` mount. It rejects links in place of these directories. Check for a writable filesystem, available space, working file locks and a usable UID mapping if creating a backup fails. Landlock limits the service's filesystem access. Host users with access to this directory can still read or replace files.

Working folders named `.snapshot-…`, `.prepare-…` or `.finished-…` hold an unencrypted copy of the installation while a job runs. If a job is killed, for example by a power failure, the supervisor removes its folder at the next start, before the next console operation or within about an hour. **Restart application** and **Restart Docker** are refused while a backup job is active. Try again when it has finished. An external `docker compose restart` does not wait.

To delete a backup, select **Delete**, check the filename and tick the confirmation box. To change the schedule, including turning it off or changing retention, review the frequency and number to keep, then tick the confirmation box. Both operations require your management password and, if enrolled, a fresh authenticator code. Cancel to leave the existing backups and schedule unchanged. **Create backup** and **Verify** remain available without this extra confirmation.

The scheduler starts disabled. Select **Hourly**, **Daily** or **Weekly** and
keep between 1 and 100 scheduled snapshots. Saving starts a fresh interval
of 1, 24 or 168 hours. The console displays the due time in browser time.
At startup and then hourly the supervisor tries to remove expired
database history and checks the schedule. A retention error is logged
independently of the backup check.
A backup can therefore start about an hour after its due time. Only one missed
run is caught up. Busy jobs wait for the next check. Failed jobs retry on the
first check at least an hour later. Manual backups remain available on demand.

A successful scheduled backup prunes
older scheduled copies beyond the configured count. It leaves manual
snapshots untouched. Review the audit log for backup operations.

The supervisor pins a SQLite read snapshot, including committed WAL
changes. It holds a write reservation while capturing local files and
coordinates with the certificate worker. Reading the proxy configuration
remains possible, but writes may wait. It then copies SQLite pages through
the database backup API, removes temporary authentication state in the
copy, verifies integrity and publishes the completed ZIP file by rename.
The snapshots do not contain snapshots of earlier snapshots. Avoid external
changes to provider files or keys during capture.

### Restore in the management console

1. Keep host access available and take an independent encrypted backup. Check that the selected snapshot came from a trusted source. Prepare the management address, administrator credentials and second factor that worked on that date. Check free space for both a staged copy and a new safety snapshot.
2. Open **Operations → Backups**, choose **Restore** on the exact row and review the timestamp and backup name. Confirm replacement of the current data and separately acknowledge that removed managers and old Authenticator keys can regain access. Enter the current signed-in administrator’s password. The secure form sends the password and snapshot identifier together. Only administrators in the supervised container can start a restore. Finish pending updates and certificate work first.
3. Choose **Restore and restart**. Stop making changes. The service verifies checksums, checks the database, master key and administrator availability and saves a manual safety snapshot. It then exits. The Compose restart policy starts the container again. If automatic restarts are disabled, start the container from the Docker host.
4. Sign in again with credentials from the selected snapshot. Check **Logs → Changes** for the result and safety snapshot name. Verify policies, certificates, management hostname, DNS providers, backup schedule and application access. Reissue API tokens as required.

For both console and offline restores, keep external access restricted until you have reviewed all restored accounts, manager assignments and Authenticator enrollments. Remove obsolete accounts and replace old keys before reopening access.

The service never opens the restored database alongside the old one. Startup skips the saved Angie configuration, checks the staged files again, moves aside the previous data and regenerates the configuration. If startup stops before confirmation, the next start reinstates the previous files. Check Docker logs if the console stays unavailable. For a restore that starts successfully but has unsuitable settings, restore the manual safety snapshot or follow the offline instructions below.

Restoring replaces the database, master key, certificates, local providers and country data (IPdeny or MMDB). Sessions, stream leases and API tokens expire. Local snapshots and unrelated top-level files remain in place. The service regenerates runtime directories. This requires writable storage under `/data` with same-filesystem renames. Application code, the container image and Compose settings stay unchanged.

### Recover from a console snapshot offline

Use the identifier shown under **Snapshot**. With the default bind mount, a new project name still points to the same directory. Stop the service and keep the original directory intact. The example assumes a separate, empty destination next to the original. Replace BACKUP_NAME before running the restore.

```sh
docker compose stop ysnp
umask 077
mkdir ./data-recovered
docker compose run --rm --no-deps --pull never -v "$PWD/data:/previous:ro" -v "$PWD/data-recovered:/data" ysnp \
  backup restore /previous/backups/BACKUP_NAME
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
fresh filename ending in `.zip` for each backup. A destination without this suffix uses the legacy directory format. Use the same [Compose files, project and data path](rust-migration.md#manual-compose-commands) as the service. Bind the backup directory separately. The supervisor derives a separate Landlock policy for this command. Creation already verifies the finished copy. The second command illustrates how to check it again later.

```sh
umask 077
mkdir -p "$PWD/backups"
docker compose stop ysnp
docker compose run --rm --no-deps --pull never -v "$PWD/backups:/backups" ysnp \
  backup create /backups/before-change.zip
docker compose run --rm --no-deps --pull never -v "$PWD/backups:/backups:ro" ysnp \
  backup verify /backups/before-change.zip
docker compose start ysnp
```

The CLI validates the copied SQLite database and key, discards browser
sessions, API tokens, pending form challenges and stream grants, and writes a checksum
manifest. It omits generated Angie files, runtime sockets and legacy
ACME challenge files. Active HTTP-01 proofs exist only in management RAM. Raw Angie access logs are omitted, while database log
records are preserved. Angie is regenerated on startup. New certificates use regular directories. Older snapshots can contain the
application's legacy certificate links. The archive reader accepts only the expected legacy certificate links. Other symbolic links are rejected.

## Restore an offline snapshot into an empty directory

Use the same image version as the original installation. Keep the previous service stopped and its storage intact. The CLI refuses to overwrite an existing installation. Use a fresh destination on every attempt.

```sh
docker compose stop ysnp
umask 077
mkdir ./data-recovered
docker compose run --rm --no-deps --pull never -v "$PWD/data-recovered:/data" \
  -v "$PWD/backups:/backups:ro" ysnp \
  backup restore /backups/before-change.zip
```

After successful verification, update the Compose mount to `./data-recovered:/data` and start the service. When migrating from a named volume, an empty `./data` can instead be used for both the restore and deployment. Check HTTPS, sign in again and verify access policies, stream port mappings and certificates before switching production traffic. To roll back, stop the recovered service before restoring the original mount.
