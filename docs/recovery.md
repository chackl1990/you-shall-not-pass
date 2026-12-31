---
aliases:
  - "Local recovery"
tags:
  - ysnp/access
---

# Local recovery

[Handbook](README.md) · [Security hardening validation](security-hardening.md) · [Login limits and protection against account lockout](login-throttling.md)

## Automatic recovery at startup

On a normal container start, the supervisor checks the stored routes and runs `angie -t` before opening the public listeners. If a check fails, it tests smaller groups of services to isolate the problem. These checks can take extra time on installations with many failing routes.

- **Hosts** get another check with custom server and location directives removed. The proxy keeps the configured locations, access policies, TLS verification and tuning switches. If the check still fails, the host stays disabled with its original settings. The supervisor also leaves the host disabled if it recognizes an access restriction such as `deny all` in the failing directives.
- **Streams** that fail validation are disabled. The checks include invalid destinations, missing TLS identities and occupied TCP or UDP ports. A disabled stream loses its browser grants.
- **Settings → Angie** can show a warning about custom HTTP directives. The supervisor only tries removing them if the base configuration fails even with all services excluded. It stops if it recognizes access restrictions in those directives or the base still fails.

The supervisor saves changes together after the complete configuration passes. The container log identifies affected records by ID. Sign in as an administrator on port 81, check the warnings and open **Previous version** to compare the encrypted original with the active settings. Review any access restrictions in custom directives before allowing traffic. The supervisor cannot infer the purpose of arbitrary Angie code. Correct the settings and save, then enable any disabled services you want to bring back.

Normal edits, backup restore trials and update trials still require a valid configuration. A broken installation key, inaccessible database or invalid management TLS configuration can still prevent startup. Keep an [offline backup](backup.md) before upgrading.

## Offline recovery

Use a trusted Docker host with the correct Compose project and the same [Compose files and data mount](rust-migration.md#manual-compose-commands) used for installation. Check the stopped container's actual mount before running a one-off command. The defaults use `./data`. Stop the service,
restrict access to the management port at the firewall and take an
[offline snapshot](backup.md). Keep other traffic blocked while changing
global controls. Review the current management settings, administrator
names and lock IDs.

```sh
docker compose stop ysnp
umask 077
mkdir -p "$PWD/backups"
docker compose run --rm --no-deps -v "$PWD/backups:/backups" --pull never ysnp backup create "/backups/pre-recovery-$(date -u +%Y%m%dT%H%M%SZ).zip"
docker compose run --rm --no-deps --pull never ysnp ysnp-management status
```

Choose only the operation you need. Replace the example IDs and username
with the results of the status command. All changes require `--confirm`
as the last argument and create an audit entry.

| Command after `docker compose run --rm --no-deps --pull never ysnp ysnp-management` | Effect |
|---|---|
| `unlock 12 --confirm` | Remove one management or global soft or hard lock by lock ID. |
| `unblock 17 --confirm` | Detach one global blocklist entry by list ID. This can affect access across the entire proxy. Other assignments and the list itself remain intact. |
| `reset-management --confirm` | Remove the management hostname restriction and revert to the built-in management certificate. HTTPS stays enabled. |
| `reset-password alice --confirm` | Prompt for a new password on an interactive terminal. Revoke the enabled administrator's sessions and API tokens. |
| `reset-password alice --reset-totp --confirm` | Additionally forget a lost TOTP device and require fresh enrollment at the next login. |

## Unblock from the shell

Run the preparation commands above first. Stop if the snapshot fails. The ZIP contains the master key and private keys. Keep it outside public directories. If the offline lock is busy, find the process still using the volume before proceeding.

Read the JSON from `status`. Compare the actual client address with `locks[].rule`, `scope`, `type` and `expires_at`. Separately check `settings.global_ids` against your configured lists. **Choose only the matching case.** The numbers below are examples. Neither command accepts an IP address as its identifier.

### A single soft or hard lock

If the matching row has scope `admin` or `global`, type `soft` or `hard` and ID 12, run

```sh
docker compose run --rm --no-deps --pull never ysnp ysnp-management unlock 12 --confirm
```

Look for `Recovery change saved` and verify the ID is gone. This also clears the failure counter for the same scope and exact rule. Removing a subnet lock affects the entire subnet. The command refuses whitelist entries and host or stream locks. Manage those in the console.

### A list assigned to the global blocklist

If list 17 is the confirmed cause and you accept temporarily lifting that assignment for **every matching client**, run

```sh
docker compose run --rm --no-deps --pull never ysnp ysnp-management unblock 17 --confirm
```

Look for `Recovery change saved` and verify that list 17 has been detached. This retains the list, its members and its other assignments. Use the console to correct the list and reapply the global restriction before reopening access. A whitelist cannot override a global blocklist.

### Verify either change

```sh
docker compose run --rm --no-deps --pull never ysnp ysnp-management status
```

Check that only the intended lock ID or global assignment disappeared. Review overlapping rules if necessary. A [temporary throttle](login-throttling.md) alone needs no database change. Once the offline state is correct, start the service and run the health check after startup.

```sh
docker compose start ysnp
docker compose exec ysnp /usr/local/bin/ysnp-management healthcheck
```

Keep the original data volume and master key. This command never creates
an administrator or recovers lost encryption keys. Verify the management
certificate fingerprint in the container log before signing in. Reinstate
the intended restrictions before restoring normal network access.
