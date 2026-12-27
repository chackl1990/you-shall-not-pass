---
aliases:
  - "Ruby-Management scheduling"
tags:
  - ysnp/operations
---

# Ruby-Management scheduling

[Handbook](README.md) · [CPU and memory measurements](performance.md) · [Application updates](updates.md)

These are application defaults, not observations of a particular installation. Some workers wait after each run, so a slow task can extend the interval. Several jobs share a wakeup.

## Background work

| Work | Default | When it runs |
| --- | --- | --- |
| Angie status, native statistics, process CPU/RSS, cgroup and relay samples | 5 s | Monitoring enabled. One sampler shares results with the dashboard and Prometheus. A missing status or changed PID triggers an earlier retry. |
| RAM access log reader | 30 s, configurable 1–60 s | Saved intervals still apply. Shares the sampler. Checks for new data, records history, countries and block reasons, queues saved logs. First read, backlog or missing file can trigger 1 s retries. |
| Monitoring disabled | 1 s and 60 s | The two monitoring threads check the enable flag only. No status or access log reads. |
| Temporary access log rotation | At a completed read | Rotate a nonempty file at 2 MiB or after 60 s. Reopen via USR1. |
| Traffic history | 60 s | Flush hourly aggregates in batches of 128 while monitoring is enabled. |
| GeoIP file version for monitoring | 5 min | Flag the local file for a check on the next country lookup. This does not change policy checks or feed downloads. |
| Archive writer | On log read or each 4,096 queued rows | Sleeps on a queue. Rotation and gzip run at the first daily pass after midnight UTC. File pruning follows the retention cutoff day. |
| Process health and restart checks | Up to 5 s | Signals, policy edits and restart deadlines wake the loop early. Certificate activity and restart admission are coordinated in memory. An active certificate operation rejects a managed restart before it is scheduled. Puma thread reaping is configured at 5 s. |
| Security cleanup | Startup, then 60 s | Expire sessions, form keys, used OTP records older than 120 s and stream grants. The same worker updates the access archive cutoff each pass. |
| Database cleanup and backup check | Startup, then 60 min after each run | One worker deletes expired login, audit, Angie error and traffic history records, then immediately checks for a due backup. Login records expire by event or update time. Retention defaults to 30 days even with monitoring disabled. Backups default to off. Busy or failed jobs wait for the next eligible pass. |
| Feed scheduler | Startup, then 60 s | Check due sources, including DNS names in lists, locks and trusted proxies. |
| DNS | Shortest DNS TTL, minimum 60 s | Next due feed pass. DNS errors normally retry after 60 s. |
| Cloudflare ranges | 6 h when needed | Next due feed pass. A failed refresh normally retries after 60 s. |
| External lists | 6 h per list, configurable 5 min–7 days | Enabled feeds only. On failure retry after 60 s. |
| Country database | IPdeny 6 h, MMDB daily or monthly, or paused | MMDB retries after 1 h or 6 h for monthly sources. IPdeny retries after 6 h. |
| Certificate checks | Hourly | Uses a persisted schedule. Manual requests and pending orders can wake it sooner. Revocation contention retries after 5 s, worker errors after 5 min. Failed orders back off from 5 min to 12 h. |
| App, gems, Ruby and Angie update checks | Startup, then 6 h, configurable 1–168 h | Subject to installation mode, update switches and pending jobs. Changing the interval resets the wait. |

## Connections and browser activity

| Trigger | Cadence | Work |
| --- | --- | --- |
| HTTP request | Per request | Angie resolves eligible static policy locally. Other checks call Ruby over SCGI. [Policy details](access.md#native-ip-checks). |
| Policy edit | On change | Invalidate before writing. Committed changes can wake management to regenerate Angie rules. No periodic regeneration. |
| New TCP connection or UDP association | On admission | Ruby-Relay asks management to check the peer. |
| Active streams | 3 s, configurable 0.1–60 s | One recheck per stream and source IP per pass. New flow admission checks the independent 60 s browser windows (renewable only by explicit authorized browser action) only at admission; socket status is reported on open/close and returned on the existing heartbeat (no extra timer). Rules and grant revocation can force earlier checks. Relay housekeeping runs in the separate relay process at up to 0.5 s intervals or sooner for shorter review periods. Idle listeners can block indefinitely. |
| Stream authorization tab | Minimum of 10 s and 30% of timeout | 9 s at the default 30 s timeout. Closing requests immediate revocation. |
| Visible dashboard | 10 s per tab | Uses shared samples and current assignments. No new Angie probe per viewer. |
| Log viewer | Access read interval or 5 s | Only for auto-updating views. Optional table auto-refresh checks every 10 s. |
| Certificate status badges | First after 2 s, then 5 s | Visible pages with status badges. |
| Update progress and restart availability | First after 2.5 s or 5 s for restart, then 5 s during updates or restart; 15 s on idle managed Updates page | Only visible pages. The status includes the in-memory certificate activity flag; backend protection is immediate. |
| Prometheus | External scrape interval | No built-in scrape timer. Token validation and response formatting run per scrape. |

## Bounded waits and retries

During configuration reload, readiness is checked up to 50 times with a 100 ms delay. ACME validation checks every 2 s for up to 180 s. DNS propagation waits on a configurable deadline or a notification. A failed relay restarts with a 1–30 s backoff. Repeated public portal failures use 5–60 s delays. Worker wait failures retry after 5 s. Socket accept failures can back off for 100 ms. These are not permanent polling loops.

The access listener, setup token socket, portal channels, relay control socket, Angie error reader and service supervisor normally block on I/O or notifications. The browser's one-second authentication countdown does not issue a request every second.

Sources: [startup workers](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/bin/start), [sampling](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/lib/monitoring.rb), [feeds](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/lib/feeds.rb), [certificate scheduler](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/lib/acme_requests.rb), [relay](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/lib/stream_relay.rb), [browser scripts](https://github.com/chackl1990/you-shall-not-pass/tree/main/app/public).
