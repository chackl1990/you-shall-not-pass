# Local recovery

Use a trusted Docker host with the correct Compose project. Stop the service,
restrict access to the management port at the firewall and take an
[offline snapshot](backup.md). Keep other traffic blocked while changing
global controls. Review the current management settings, administrator
names and lock IDs.

```sh
docker compose stop gate
docker compose run --rm --no-deps gate bundle exec ruby bin/recover status
```

Choose only the operation you need. Replace the example IDs and username
with the results of the status command. All changes require `--confirm`
as the last argument and create an audit entry.

| Command after `bundle exec ruby bin/recover` | Effect |
|---|---|
| `unlock 12 --confirm` | Remove one management or global soft or hard lock by lock ID. |
| `unblock 17 --confirm` | Detach one global blocklist entry by list ID. This can affect access across the entire proxy. Other assignments and the list itself remain intact. |
| `reset-management --confirm` | Remove the management hostname restriction and revert to the built-in management certificate. HTTPS stays enabled. |
| `reset-password alice --confirm` | Prompt for a new password on an interactive terminal. Revoke the enabled administrator's sessions and API tokens. |
| `reset-password alice --reset-totp --confirm` | Additionally forget a lost TOTP device and require fresh enrollment at the next login. |

For example, to remove lock 12 only and restart the service, run

```sh
docker compose run --rm --no-deps gate bundle exec ruby bin/recover unlock 12 --confirm
docker compose start gate
```

Keep the original data volume and master key. This command never creates
an administrator or recovers lost encryption keys. Verify the management
certificate fingerprint in the container log before signing in. Reinstate
the intended restrictions before restoring normal network access.
