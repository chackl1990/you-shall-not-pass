---
aliases:
  - "Management scheduling"
tags:
  - ysnp/operations
---

# Management scheduling

[Handbook](README.md) · [Component roles](rust-components.md) · [Updates](updates.md) · [Monitoring](monitoring.md)

The Rust supervisor starts the services and their maintenance jobs in one container. The intervals below describe normal operation. Existing deadlines, queue state, errors and a busy service can delay a run. Saved dates use UTC and the console displays browser-local time.

## Background work

| Work | Schedule | What to check |
| --- | --- | --- |
| [Monitoring](../rust/src/bin/ysnp-management/monitoring.rs) | Traffic totals every 3 s. Full samples on demand, shared for up to 3 s. An unavailable sample can retry after 1 s. | The dashboard and authorized scrapes share samples. Pausing monitoring stops live sampling. |
| [Access logs](../rust/src/logbook/receiver.rs) | Configurable read interval and buffered writes | Allow time for the configured interval before expecting a new event. Persistent logs rotate by UTC date. |
| [Backups](../rust/src/backups.rs) | Hourly check and manual requests | The backup policy determines whether an archive is due. Verify the last result and retention in Backups. |
| [Feed scheduler](../rust/src/feeds/scheduler.rs) | Wakes for due sources and configuration changes | DNS uses its TTL. Cloudflare normally refreshes after 6 h. External list intervals are configurable. Refresh failures use a retry deadline and the configured grace period. |
| Country data | DB-IP Country Lite (default) or IPdeny every 24 h, including retries | DB-IP publishes monthly. Custom MMDB URLs retain their own schedule. Check the last successful update and next check in Settings. Downloads can be paused. |
| [Certificate renewal](../rust/src/certificates/renewal.rs) | Hourly scheduling plus pending orders and manual work | Check certificate eligibility, retry deadlines, order status and the pause control. |
| [Updates](../rust/src/bin/ysnp-supervisor/maintenance.rs) | Every 6 h by default, configurable from 1 to 168 h | Availability checks do not install a release. Review network errors and API retry times before requesting another check. |

## Connections and browser activity

| Trigger | Work |
| --- | --- |
| Application request | Angie obtains the applicable [access decision](architecture.md#application-requests) before forwarding. |
| Host or policy edit | Management validates the change and coordinates [configuration activation](proxy.md#applying-a-change) with the supervisor. |
| TCP or UDP admission | The relay checks the source and stream policy. Active flows remain subject to rechecks, expiry and revocation. |
| Stream authorization tab | [The page](../app/public/stream.js) updates the table and renews the grant every 3 seconds. With a timeout below 10 seconds, the interval drops to 30% of that timeout. |
| Visible dashboard | [The browser](../app/public/monitoring.js) polls every 3 seconds while visible. A new viewer uses the shared sample. |
| Log viewer | Live views use the interval supplied by management. Loading older entries pauses automatic refresh. |
| Diagnostics and update progress | Active pages request fresh state while a task is running. A refresh does not submit another job. |
| Prometheus | The external scraper sets the interval. Each request must pass the configured source and bearer checks. |

## Diagnosing a delay

Check the last successful time, next due time, pause controls and service health first. Verify host time and DNS resolution for scheduled work. Keep backoff in place after failures. A manual restart can interrupt an order, active stream or backup. Review [the service controls](updates.md#service-controls) before restarting.
