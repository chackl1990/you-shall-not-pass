# Offline backup and restore

Run these operations on the Docker host. Stop **all** processes that use the
volume. The command takes the same exclusive lock as the application and
refuses to proceed while it is running. Use a private, trusted filesystem on
which only the operator can alter the snapshot or data.

**Sensitive contents.** Snapshots are unencrypted. Each contains the master
key, certificate keys, account records, access policies, logs stored in SQLite
and installed provider scripts. Keep the owner-only permissions and encrypt
any external copies. Never commit snapshots or attach them to a ticket.
A checksum detects accidental changes but does not prove a snapshot is
trustworthy. Restore only your own trusted snapshots. An installed provider
can execute Ruby code at startup.

## Create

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
ACME challenge files. Nginx is regenerated on startup. It preserves the
application's versioned certificate links and rejects other links.

## Restore into an empty volume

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
