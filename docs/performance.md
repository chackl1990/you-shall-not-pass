---
aliases:
  - "CPU and memory measurements"
tags:
  - ysnp/operations
---

# CPU and memory measurements

> These measurements describe the [Ruby baseline at 34a0d45](https://github.com/chackl1990/you-shall-not-pass/tree/34a0d4532513ea874c7ae46d8f748af41b3e11d4). They cannot be used to predict Rust memory, throughput or latency. Use that checkout to reproduce the measurements.

[Handbook](README.md) · [Angie monitoring](monitoring.md) · [Ruby-Management scheduling](management-timers.md)

The biggest savings came from removing repeated database reads in the management console, reading shorter sections of the log archive and reusing buffers in the stream relay. In a console workload with 100 hosts and 1,000 application members, peak process memory fell by **28.9 MiB** and process memory after garbage collection fell by **4.7 MiB**. A quiet installation will see a different result.

The comparison uses [30a7aa3](https://github.com/chackl1990/you-shall-not-pass/commit/30a7aa3129aeffd9e10b0ccbd1dc32a9da57f70e) as the baseline. All measurements used synthetic data on Linux x86-64 with Ruby 4.0.10 and the locked dependencies. We measured CPU time per operation, excluding time spent waiting for other processes. The tests ran on shared hardware with variable throughput. Percentages describe individual workloads. They overlap and cannot be added or applied to the entire container.

## Management and policy

Each row measures a warm request or operation. The console fixture has 100 hosts, 100 certificates, 40 lists with 25 members each and 500 sign-in records. The request tests include Rack, session verification, database reads and response rendering. The live dashboard JSON is measured separately below.

| Operation | CPU before | CPU after | Reduction | Ruby objects before → after |
| --- | ---: | ---: | ---: | ---: |
| User list overview | 312.23 ms | 4.60 ms | 98.5% | 326,145 → 2,290 |
| Open dashboard | 22.06 ms | 8.16 ms | 63.0% | 16,893 → 8,272 |
| New host form | 33.87 ms | 11.01 ms | 67.5% | 18,554 → 12,130 |
| Certificate status badges | 1.38 ms | 0.89 ms | 35.9% | 1,780 → 737 |
| Authenticated Tabler CSS request | 2.25 ms | 1.13 ms | 50.0% | 377 → 380 |
| Manager assigned to the last of 100 hosts | 804 µs | 195 µs | 75.7% | 1,344 → 42 |
| Scheduled feed check with unchanged lists | 7.25 ms | 0.65 ms | 91.0% | 21,027 → 317 |
| Local MMDB country lookup | 389 µs | 96 µs | 75.4% | 237 → 111 |
| Ruby policy with Cloudflare and a DNS list | 1.52 ms | 0.48 ms | 68.6% | 460 → 344 |
| Ruby policy with 100 nonmatching soft locks | 2.78 ms | 0.67 ms | 75.9% | 2,406 → 962 |
| Build 100,000 disjoint IPv4 intervals | 1.23 s | 0.92 s | 24.7% | 1,500,048 → 1,300,048 |

The list overview now counts members in one grouped SQLite query. The dashboard fetches the six sign-ins it displays. The full log view retains its original limit. Forms read only the required choices and reuse them within the request. Ruby compiles each fixed ERB template once per file version and reuses allowlisted asset bytes. Responses, bindings and user data stay outside the template cache. The browser still receives `no-store`.

Service and settings reads share a SQLite snapshot. Assignment checks query current numeric IDs and scope results on every request. Only the parsed bounds of up to 1,024 static rules are retained. The country reader checks file identity on every policy lookup and serializes access during replacement. The MMDB fixture used a small 24-level tree. A real database under parallel load can behave differently.

The scheduler fixture used 100 hosts and two lists of 10,000 IPs each, one also containing a DNS name. A list revision invalidates the derived names and feed keys. Every pass still reads current locks, trusted proxies and due times. An external feed is checked again before downloading. DNS answers, lock expiry and authorization decisions remain live. Badge fields follow committed certificate changes and the display checks active DNS waits and validation separately.

Five lookups against the IPv4 index allocated zero objects before and after. The basic policy check without lists fell from 204 to 160 objects. Its CPU results varied across runs, so we do not claim a reliable speedup for that case. These policy benchmarks cover requests that reach Ruby. Angie continues to handle eligible requests directly.

## Monitoring

The fixture uses 100 hosts, 50 assigned to one manager, and a 38,561-byte native Angie response. The two versions produced byte-identical admin JSON, manager JSON and Prometheus text for the fixture. The CPU measurements include serialization. They exclude the network path to a browser or scraper.

| Operation | CPU before | CPU after | Reduction | Temporary Ruby bytes before → after |
| --- | ---: | ---: | ---: | ---: |
| Admin dashboard JSON | 1.38 ms | 0.42 ms | 69.5% | 316,045 → 66,861 |
| Manager dashboard JSON | 1.07 ms | 0.55 ms | 49.1% | 286,664 → 34,912 |
| Prometheus response | 2.82 ms | 1.56 ms | 44.5% | 489,880 → 239,384 |

The dashboard selects only visible service IDs. The browser skips unchanged cell formatting and sorting. Prometheus writes into a single output buffer and reuses label prefixes. The native status reader reuses a temporary buffer for a connection and the sampler shares the summary of unchanged counters. The browser change was tested for behavior only.

A native update across 100 changing hosts used 304 objects for deltas, down from 1,504. When a single native counter changed, the full sampler allocated 2,011 objects instead of 2,514. The status socket read used about 94,057 temporary bytes instead of 143,332. Reading synthetic process statistics for eight processes used about 28,493 bytes instead of 38,349. The CPU results for these I/O operations and native polling varied. In particular, the unchanged sample was 2.8% faster in one comparison and 15.9% slower in another. No steady-state CPU reduction is established for an idle gateway.

## Log archive and relay

History requests read backwards in 64 KiB blocks and stop after 500 matches. A missing IP substring can rule out a block while preserving partial lines at the boundary. Compressed history still requires sequential decompression. Reading its last 4 MiB now avoids a second joined copy. Permissions, filters, page cursors and retention still apply.

| Operation | CPU before | CPU after | Reduction | Ruby objects before → after |
| --- | ---: | ---: | ---: | ---: |
| Plain archive, 500 rows | 9.38 ms | 2.53 ms | 73.0% | 44,998 → 2,793 |
| Plain archive, absent IP | 41.14 ms | 4.10 ms | 90.0% | 42,480 → 238 |
| Gzip archive, 500 rows | 26.45 ms | 12.95 ms | 51.0% | 45,304 → 3,096 |
| Gzip archive, absent IP | 36.64 ms | 12.24 ms | 66.6% | 42,785 → 478 |
| TCP relay, one 32 KiB transfer | 65.57 µs | 37.38 µs | 43.0% | 29 → 21 |
| TCP relay, 64 open flows, one active, 512 B | 290.69 µs | 214.51 µs | 26.2% | 155 → 21 |
| UDP relay, 1 KiB round trip | 43.53 µs | 35.69 µs | 18.0% | 37 → 31 |

Continuous log ingestion showed no clear CPU change. Anonymous events used nine objects instead of eleven. The unfiltered recent page used about 15% fewer objects with variable CPU timing.

The relay reuses a read buffer of up to 64 KiB. It copies pending TCP bytes into each flow and preserves partial writes. The benchmark checks the received bytes using Unix socket pairs for the TCP code path and real UDP over loopback. It measures established transfers only. Real network latency, admission and periodic access reviews are outside this timing. In production the stream review interval and early revocation hooks are unchanged.

## Memory and trade-offs

| Separate workload or structure | Before | After | Saved |
| --- | ---: | ---: | ---: |
| Console process peak RSS | 119.24 MiB | 90.32 MiB | 28.92 MiB |
| Console process RSS after GC | 57.97 MiB | 53.28 MiB | 4.69 MiB |
| IPv4 build process peak RSS | 73.33 MiB | 58.70 MiB | 14.63 MiB |
| IPv4 build process RSS after GC | 71.20 MiB | 58.07 MiB | 13.13 MiB |
| IPv4 interval index containers alone | 4.79 MiB | 1.95 MiB | 2.84 MiB |
| Full archive queue, 65,536 test events | 26.50 MiB | 19.00 MiB | 7.50 MiB |
| Recent ring, 2,048 test events | 848 KiB | 608 KiB | 240 KiB |

Two integer arrays per address family replace individual interval objects. The log queue and ring share recurring validated labels. Their figures count event hashes and distinct string objects by identity. The ring and queue can reference the same events, and the queue normally drains well before it fills. The table shows separate views of memory and must not be summed.

The warmed console retained **0.88 MiB more live Ruby objects by size** after garbage collection, rising from 5.83 to 6.71 MiB. Compiled templates, CSS, prepared statements and badge fields consume memory while reducing repeated work. RSS includes allocator pages, SQLite and runtime memory. It depends on workload order and allocator behavior. These figures do not predict Docker cgroup memory, which also includes other processes, file cache and tmpfs.

## Reproduce the workloads

Use an isolated Linux development checkout with the dependencies from [Verification](https://github.com/chackl1990/you-shall-not-pass/blob/main/README.md#verification). Run the same scripts from this revision against both application directories. Set `BENCH` once to the absolute path of this revision's `docs/benchmarks` folder, then run the commands below from each checkout's `app` directory. The scripts use disposable databases, test data and local sockets. They require no production data.

```sh
for workload in console policy feeds ranges; do
  bundle exec ruby "$BENCH/management.rb" "$workload"
done
RUNS=11 ITERS=60 bundle exec ruby -Itest "$BENCH/metrics.rb"
RUNS=11 bundle exec ruby "$BENCH/logs.rb"
bundle exec ruby "$BENCH/relay.rb"
```

- [Management](https://github.com/chackl1990/you-shall-not-pass/blob/34a0d4532513ea874c7ae46d8f748af41b3e11d4/docs/benchmarks/management.rb) uses five rounds per warm process and the median of the process medians. Two baseline–candidate–candidate–baseline sequences provided four processes per revision. The index build and process memory samples used one such sequence with two fresh processes per revision.
- [Monitoring](https://github.com/chackl1990/you-shall-not-pass/blob/34a0d4532513ea874c7ae46d8f748af41b3e11d4/docs/benchmarks/metrics.rb) and [logs](https://github.com/chackl1990/you-shall-not-pass/blob/34a0d4532513ea874c7ae46d8f748af41b3e11d4/docs/benchmarks/logs.rb) use the median of 11 rounds. For the figures above, the changed components were timed alternately in one Ruby process with common fixtures. The standalone scripts support independent checkouts. Compare the three monitoring output digests under matching conditions.
- [Relay](https://github.com/chackl1990/you-shall-not-pass/blob/34a0d4532513ea874c7ae46d8f748af41b3e11d4/docs/benchmarks/relay.rb) used five rounds per process in one alternating sequence. Each round sent 10,000 large TCP transfers, 3,000 small TCP transfers with 64 open flows or 5,000 UDP round trips.
- CPU uses `CLOCK_PROCESS_CPUTIME_ID`. Allocation counts use `GC.stat(:total_allocated_objects)`. Temporary bytes estimate Ruby heap growth over ten calls with GC paused. The relay's optional string measurement spans 100 operations. Retained object sizes use `ObjectSpace`. Linux reports current and peak RSS via `/proc/self/status`.

No [polling interval](management-timers.md), authorization timeout, retention limit, Angie worker count, tmpfs size, database schema or deployment setting changed. Before extrapolating, compare [management, relay, Angie and container metrics](monitoring.md) at similar traffic rates, open stream counts and dashboard activity. ARM64, enforced Landlock, Docker startup and a live production traffic mix still require separate validation.

## Native Ruby components

Baseline [48d57a7](https://github.com/chackl1990/you-shall-not-pass/commit/48d57a7a1cd30645f746d845a5fdc8edb8b95477), Linux AMD64, Ruby 4.0.10. Five alternating pairs of fresh processes measured the increase from loading `lib/app` after Bundler setup. Each sample ran GC before and after the load. The median RSS increase from `/proc/self/smaps_rollup` fell from 25,232 to 20,368 KiB, saving **4.75 MiB**. Live Ruby objects fell from 52,025 to 40,653. Process CPU medians were 0.96 and 0.57 seconds, with high run-to-run variation. This measures startup only. Features loaded later retain some of that memory.

The country lookup comparison used the [MaxMind test databases](https://github.com/maxmind/MaxMind-DB/tree/main/test-data). For each database, 3,008 IPv4/IPv6 addresses gave the same country and prefix length as the previous reader. The following single-process CPU samples cover 10,000 direct lookups cycling through eight addresses with warm pages, bypassing the application address cache. The old reader loaded the small test files into memory.

| Fixture | Previous CPU | Ruby reader CPU | Allocated objects before → after |
| --- | ---: | ---: | ---: |
| GeoIP2 Country | 2.18 s | 1.21 s | 3,112,717 → 332,509 |
| GeoLite2 Country | 1.83 s | 0.89 s | 2,773,937 → 350,011 |
| GeoIP2 City | 2.55 s | 0.89 s | 3,989,964 → 375,024 |

These measurements do not predict whole-container CPU use or cold random reads on a production database. IPdeny is unchanged. The AMD64 prebuilt Nokogiri 1.20.0 package installed locally in 1.68 seconds without compiling libxml2 or libxslt, excluding download and dependency installation.
