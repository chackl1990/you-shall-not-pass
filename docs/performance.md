---
aliases:
  - "CPU and memory measurements"
tags:
  - ysnp/operations
---

# CPU and memory measurements

[Handbook](README.md) · [Angie monitoring](monitoring.md) · [Management scheduling](management-timers.md)

## Check the running service

On **Overview**, compare CPU and memory for the container, Angie and the Rust components. One fully occupied logical CPU reads as 100%. The dashboard refreshes every three seconds while visible. Use the same traffic mix, measurement period and Angie worker count when comparing two builds. Wait until startup and any configuration reload have finished.

During an active session the overview uses one private read-only helper for repeated requests. The helper checks account status and service assignments in a fresh transaction on every refresh. It exits after 30 seconds without an overview request. While nobody is viewing or scraping metrics, the monitor maintains the traffic window without scanning the process tree or building detailed charts.

Saving a display name does not reload services. Compatible changes to a stream update the relay over its private channel. When the complete generated configuration matches the active files, the supervisor keeps Angie running. Changed Angie files still require validation. See [applying a change](proxy.md#applying-a-change).

In the Compose directory, inspect the current container and the local build cache with these read-only commands.

```sh
docker compose ps ysnp
docker stats --no-stream "$(docker compose ps -q ysnp)"
du -sh ./rust/build/compile
du -h ./rust/build/ysnp-*
```

Docker reports container totals. The sum of resident process sizes can include the same shared pages several times. Linux cgroup memory also accounts for file cache and tmpfs. For detailed readings use the [process and stream graphs](monitoring.md#process-and-stream-graphs). The relay appears only when it runs.

## What a rebuild costs

The [build script](../dockerbuild/rust/build.sh) caps the compiler at 50% of the logical CPU capacity reported by the Docker daemon. On a four-CPU daemon, the cap is two CPUs. The compiler runs at the lowest CPU weight with idle scheduling, nice level 19, idle I/O and at most two Cargo jobs. It checks the effective cgroup limits before compiling. This budget applies to the build. The running service has its own resource settings.

One local AMD64 measurement used Rust 1.101.0, an optimized static musl build, two available build CPUs, cached source downloads and an empty dependency build directory. Each repeat started with fresh temporary storage. These times exclude Docker image assembly, registry traffic and startup.

| Change | Work done | Local observation |
| --- | --- | --- |
| First build | Compile dependencies and five Rust programs | 8 min 03 s |
| Identical inputs and outputs | Verify the manifest and reuse all five files | Cargo skipped |
| A source change in one program | Rebuild the application package and reuse compiled dependencies | 3 min 20 s |

This run retained about 407 MiB of compiled dependencies for one architecture. Space for Cargo downloads, the compiler image and the Docker build cache is additional. Build time varies with host load and storage. Idle scheduling gives foreground jobs priority.

The [compiler script](../dockerbuild/rust/compile.sh) keeps the Cargo registry, compiled dependencies and checksums under `./rust/build/compile`. It checks source files, embedded assets, compiler identity and output hashes. An unchanged Git commit can still contain local edits. Changing the toolchain, target, dependency graph or flags can require recompilation.

The five executable files are in `./rust/build`. Only changed binaries are replaced. Temporary files and application build artifacts use three tmpfs mounts with a combined size limit of 1 GiB. Memory is allocated as files are written. Compiler processes need additional RAM. Keep the checkout and its cache private and writable by the build user. Neither the compiler nor the build cache needs access to `/data`.

## Limit writes during operation

- Review **Persist access logs** per service and the unassigned HTTP and TLS options under **Monitoring**. The access log interval controls batching. A longer interval increases the time before entries appear.
- Review retention and scheduled backups before changing them. Database writes, renewed certificates and backups still need durable storage.
- Use the single **Save** action in **Monitoring** to apply collection and scrape settings together. Pausing monitoring stops new access logs and Prometheus collection. The [monitoring guide](monitoring.md) describes the effects on stored history and security records.
