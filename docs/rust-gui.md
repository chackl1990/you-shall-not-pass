---
aliases:
  - "Rust console compatibility"
tags:
  - ysnp/development
  - ysnp/migration
---

# Rust console compatibility

[Handbook](README.md) · [Installation](rust-migration.md) · [Private routing and test data](rust-components.md)

> [!WARNING]
> Keep the working gateway in service. The Rust console shares the management design but does not yet support all management operations. The screenshots in the main operator guide still describe the existing gateway.

## What to compare

Start with a [disposable fixture](rust-components.md#start-with-synthetic-data). In a wide window and on a phone, open each available page. Check its heading, the selected navigation item, the original logo and the light and dark modes. On the phone, expand and collapse the sidebar. Wide tables should scroll inside the card. Do not rely on an enabled badge as evidence that a proxy is accepting traffic.

| Existing screen or flow | Available in the Rust preview | Still needed before replacing the gateway |
| --- | --- | --- |
| Management sign-in and account | Neutral English form and short-lived console codes. Sign out invalidates the session. | Existing administrators and managers, their factors and permissions, account management and API sessions. |
| Overview | Read-only counters from the snapshot. | Live graphs, service and connection data, operational alerts and HTTP-01 results. |
| Hosts and Streams | Saved rows, filtering, sorting, login mode, ports and request buffering status. | Complete editor dialogs, upstream testing, validation, confirmed writes, rollback and status changes. |
| Management users, User lists, Access lists | Inventory totals. | Membership management, invitations and resets, IP rules and country selection. |
| Security | Current console peer and automatic console locks. Fresh confirmation per unlock. | Global and service policies, hard locks, exceptions and scoped manager actions. |
| Certificates | Saved count, checks for assigned pairs during route preparation and a local proof test from the CLI. | Issuance, DNS providers, renewal, import and replacement, and the original diagnostic screens. |
| Logs | Console sign-in and confirmation history. Sort and filter the displayed page. Load older entries with a stable cursor. | Scoped gateway logs, live updates, archives and access filters. |
| Monitoring and Backups | No equivalent console screen. | Dashboard sampling, Prometheus, backup scheduling, verification and restore. |
| NPM import | Separate offline Rust importer. | Interactive review, conflict resolution and enablement after review. |
| Angie and Settings | Read-only diagnostics under Migration check. | Global editor, service controls, configuration review and restart coordination. |
| Updates | Release selector, conditional tag field, checking and staging signed binaries. | Full service lifecycle, restart controls and the Angie package workflow in the console. |
| Application login | Basic, browser password, existing enrolled TOTP and TOTP-only. The portal uses the original browser scripts and neutral style. | Enrollment, recovery, password changes, browser grants and connection information for protected streams. |

The Rust-only **Inventory** and **Migration check** pages help review a copy before routing. Missing operations are not offered as active controls. The application portal and the management console are distinct authentication boundaries.

## Local checks

1. Open a host list. Filter for `otp.test`, clear the search and click a column heading twice. Repeat on **Streams**. The order and visible rows should change without a reload.
2. On **Updates**, switch from **Release** to **Custom Release**. The published tag field should appear and become required. Switch to **Prerelease**. The field should disappear and cease to be required. Changing the selection alone must not stage an update.
3. On **Logs**, verify local timestamps, IP addresses and the outcome of a successful and a failed console check. Order by time and filter the current page. An unauthenticated request must not reveal a log entry.
4. Use **Security** with a disposable address. Verify that only a current session plus a fresh code can remove that row. A stale form, wrong origin, replayed code or unknown row must not release another address. Retain the [shell recovery procedure](rust-migration.md#console-locks-and-recovery).
5. With private routing enabled, use the [local probes](rust-components.md#local-checks) to verify each supported sign-in method. The pending second-factor cookie cannot reach the application. After login, application cookies must pass through and private cookies must stay at the gateway. Signing out must invalidate the old cookie.

Before cutover, repeat the complete flows with a representative isolated copy on both architectures. Verify equivalent permissions, records, sessions and network effects as well as appearance.
