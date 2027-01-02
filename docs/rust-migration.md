# Install the Rust gateway

[Handbook](README.md) · [Architecture](architecture.md) · [Backups](backup.md) · [Recovery](recovery.md)

Use a separate Linux test host first. The default installation is a writable gateway with real listeners. Angie OSS remains the HTTP and TLS engine. The Rust image contains no interpreter or mounted application tree.

## Build and start

Use a native AMD64 or ARM64 Docker Engine host with Compose v2.24.4 or newer, Buildx, enforceable CPU quotas, Landlock ABI 3 or later and seccomp user notification. Use a Docker-aware firewall. The standard bridge publishes HTTP on 80/TCP, HTTPS on 443/TCP and UDP, management HTTPS on 81/TCP and metrics HTTP on 82/TCP. Keep 81 and 82 private. Each stream needs its TCP and/or UDP publication.

```sh
git clone --branch main --single-branch https://github.com/chackl1990/you-shall-not-pass.git
cd you-shall-not-pass
```

Run one of the following from the project directory.

- `./install.sh` creates a new gateway using `./data` or a previously configured `YSNP_DATA_DIR`.
- `./install.sh --manage-data /srv/ysnp/data` uses an existing private directory. Replace the example with the host's actual path.
- `./install.sh --volume` selects a Docker-managed data volume. Set `YSNP_DATA_VOLUME` to preserve a known existing name.
- Add `--migration /srv/npm-snapshot` to mount a [separate NPM snapshot](migration.md) read-only. You do not need this to reuse an existing installation.
- Add `--host` for Linux host networking. Docker port mappings do not protect listeners in this mode.

Use `docker compose ps ysnp` and `docker compose logs --tail 30 ysnp` privately. Wait for the TLS certificate fingerprint. Compare it with the certificate at `https://SERVER-IP:81`. A cold build may take considerably longer than a restart.

On a new installation generate one single-use setup token.

```sh
docker compose exec ysnp /usr/local/bin/ysnp-management setup-token
```

Enter it and the new account details on the setup screen within ten minutes. A replacement token or service restart invalidates the previous token. An existing installation uses its current management accounts.

## Use existing data

Preserve the existing Compose project name and any override files. A separate clone with a different default project name cannot discover a previous service automatically.

1. In the existing console, create and verify a backup. Keep an encrypted copy outside the host. Save the original Compose files, environment and separately mounted secrets.
2. In the original project, stop the current service with `docker compose stop ysnp` (or `docker compose stop gate` before the service rename). Keep the stopped container so the upgrade script can inspect its mount. A consistent offline copy must include hidden files, certificate directories and the matching `master.key`. Never point two gateways at the same data.
3. For a rehearsal, securely copy the entire stopped directory with ownership, modes and links intact. Keep this copy isolated from production traffic, certificate authorities and DNS provider APIs. Existing scheduled work can resume on startup.
4. Choose one path below. The Rust supervisor takes the installation lock, checks the database against its key, creates missing service tables, checks required columns and discards temporary grants. A partial database or an incorrect key stops startup. Keep the untouched snapshot for recovery.
5. Sign in with the previous administrator. Check the management certificate fingerprint, host assignments, application lists, certificate coverage and backups before introducing traffic.

**Storage compatibility.** The service no longer adds missing columns to older identity, token, lease or hourly traffic tables. Certificate pairs must already be under `certificates/live/`. Startup stops if it finds an unsupported schema or a pair available only in the previous layout. Before upgrading such an installation, use a compatible earlier release on an isolated copy to complete the conversion and verify the resulting backup.

### Existing directory on a new host

**Existing HTTPS destinations.** A stored proxy with no explicit TLS policy, or with verification turned off but no confirmed exception, starts with certificate verification enabled. This default applies to stored hosts and to restored historical revisions. Startup does not rewrite the host. A self-signed or mismatched backend can now return 502. Open **Hosts → General**, check the expected certificate name and add the private CA where appropriate. Only a confirmed per-host exception can disable verification for the primary destination. HTTPS locations keep their own identity checks. See [testing the primary destination](proxy.md#test-the-primary-destination).

**HTTP-01 passthrough.** A proxy may have an HTTP or HTTPS primary destination with an optional application folder. When passthrough is enabled, Angie checks local proofs first. On an explicit miss it sends only the original challenge path to the device over HTTP on its own port (default 80). The application scheme, port, path and TLS policy stay independent. See [proxy hosts](proxy.md#new-proxy-hosts).

For a host path of `/data`, use the following in a fresh checkout. The variable is also important for later manual Compose commands. Retain it in your private project environment.

```sh
export YSNP_DATA_DIR=/data
./install.sh --manage-data "$YSNP_DATA_DIR"
```

The operator controls host ownership, modes and ACLs. The live gateway does not require a fixed mode or owner at the data mount. It never runs `chmod` or `chown` on that directory or an existing backup mount. New private files use restrictive creation modes. Keep the host storage trusted and private. Landlock protects processes inside the container and cannot restrict independent processes on the host.

The container grants `DAC_OVERRIDE` to root service tasks for compatibility with existing host UIDs. It has no `CHOWN` capability. The mandatory Landlock policy confines filesystem access from startup. Network listeners drop the extra capability and apply narrower policies. This does not turn a read-only mount into writable storage. Docker user namespaces, NFS root squashing and the backing filesystem can still prevent access. SQLite must support its normal locks and WAL files. A symlink in place of a regular database or key, a hard-linked key or a mismatched key stops startup.

The explicit bind refuses to create a missing source. Do not mount individual database files. No setup token or NPM import is involved.

### Existing Compose service

After taking the backup, [switch the original clean checkout to `main`](updates.md#switch-to-main) and verify the revision. Resolve any local Compose changes before switching. Remove obsolete `/app` mounts from private overrides. Keep the same Compose project and working directory.

```sh
./upgrade.sh
```

The script reads the previous writable `/data` bind or named volume, preserves the read-only migration source and mounted token files, and reuses the configured port bindings. It builds first and asks for confirmation before replacing the container. A normal rebuild keeps any existing loopback address, TCP/UDP mapping and additional stream port. Use `./upgrade.sh --compose-ports` only to deliberately adopt the new Compose mappings. `./upgrade.sh --restart` keeps the container, mounts and ports. No test suite runs during these operations.

Keep all original mounts if using custom deployment tooling. Only the data directory belongs at `/data`. The image supplies its own application. The console, gateway and update volumes have separate owners. Do not mount them over the installation directory. The gateway never executes operator-provided DNS scripts. Recreate their behavior with [JSON definitions](dns-providers.md).

## Manual Compose commands

Compose resolves variables and files again for every new container. An `export` inside an installer cannot change its parent shell. Keep the setup in a private `.env` or export the same variables before a manual recreation or offline operation.

```sh
export YSNP_DATA_DIR=/srv/ysnp/data
export COMPOSE_FILE=compose.yaml:compose.data.yaml
docker compose config --quiet
docker compose ps ysnp
```

Use `compose.volume.yaml` and `YSNP_DATA_VOLUME` for a named volume instead. Append `compose.host.yaml` for host mode. Append `compose.migration.yaml` with `YSNP_NPM_DIR` only while reviewing NPM. Use `compose.monitoring.yaml` with `YSNP_METRICS_TOKEN_PATH` or `compose.github.yaml` with `YSNP_GITHUB_TOKEN_PATH` to mount external secrets. Keep token files private, outside the checkout. Use `docker compose config --quiet` to avoid printing resolved configuration.

For alternative host ports set `YSNP_MANAGEMENT_PORT` and `YSNP_METRICS_PORT`, or supply an explicit port overlay. `YSNP_HTTP_PUBLIC_PORT`, `YSNP_HTTPS_PUBLIC_PORT` and `YSNP_METRICS_PUBLIC_PORT` control generated links, redirects and HTTP/3 advertisements. Keep them consistent with the actual public endpoints. See [development](development.md) for a dedicated loopback-only project.

### Change stream ports

In bridge mode, add each incoming stream port to `compose.override.yaml` in the project directory. Merge the entries into any existing `ysnp` service configuration. This example publishes port 25565 for both protocols on all host interfaces. Include only the protocols you enable in **Streams** and restrict incoming traffic in the host firewall.

```yaml
services:
  ysnp:
    ports:
      - "25565:25565/tcp"
      - "25565:25565/udp"
```

If you set `COMPOSE_FILE` explicitly, include `compose.override.yaml` in that file list. Check the existing bindings with `docker compose ps ysnp`. Keep every required port and address restriction, including any loopback bindings, in the merged Compose configuration. **`--compose-ports` replaces the container's entire set of published ports.** The upgrade reuses the existing data mount.

```sh
docker compose config --quiet
./upgrade.sh --compose-ports
docker compose ps ysnp
```

A restart keeps the existing port bindings. For host networking, configure the listener in **Streams** and adjust the host firewall. Docker port mappings do not apply in that mode.

## Build CPU limit

`dockerbuild/rust/build.sh` creates a dedicated Buildx worker. Its CFS quota is 50,000 microseconds per logical Docker CPU for each 100,000 microsecond period. Docker CPU shares are set to the minimum of 2, which corresponds to a weight of 1 on cgroup v2. The script checks the effective kernel limits and refuses an unlimited build. It never switches the global builder.

The first run also prepares a pinned local compiler image. During compilation the BuildKit worker stops and a disposable compiler runs under the same quota and priority. The compiler checks the kernel limits before invoking Cargo with up to two jobs, nice 19, `SCHED_IDLE` and idle I/O priority. Actual disk scheduling depends on the device scheduler. The Docker daemon loads images outside the worker.

Use a local Docker Engine with access to the project path. Source files are mounted read-only. Only `./rust/build` is writable in the checkout. The compiler has no access to the installation's `/data`. Build files stay out of Git.

- `./rust/build/compile` holds the Cargo registry, host and target dependencies and the build manifest. Allow roughly 400 MiB per architecture for compiled dependencies, plus downloads. The first run with this layout fills a new cache.
- `./rust/build` contains `ysnp-supervisor`, `ysnp-management`, `ysnp-certificates`, `ysnp-public` and `ysnp-relay`. The runtime image copies these five programs. It has no build mount or compiler.
- If the sources, embedded assets, compiler and output hashes match the manifest, the script skips Cargo. An application edit rebuilds the project on tmpfs while reusing compatible dependencies. Dependency, feature or toolchain changes can require a larger rebuild.
- Compiler scratch and application artifacts have a combined tmpfs ceiling of 1 GiB. Allow additional memory for the compiler. These limits are separate from the gateway's memory cap.

Keep the checkout and executable cache under trusted control. Do not copy caches from untrusted sources. If a builder named `ysnp-rust-dev-half` already exists, check for a concurrent or interrupted build before removing it.

### Image export and recovery

For the gateway image, the first Buildx call fills the local builder cache. A new session exports a Docker archive. Only a completed export reaches `docker image load`. A failed build never starts or recreates the gateway. The script prefers `/dev/shm` with at least 128 MiB free and otherwise uses a private temporary directory under `TMPDIR` or `/tmp`. The archive is removed on exit.

If an older Buildx invocation stopped with `DeadlineExceeded: no active session` during OCI export, keep the builder cache. Check for an existing service with `docker compose ps --all ysnp`. Update the checkout and repeat the original install command, including the correct data path. If an earlier gateway already exists, use the upgrade command. Review the build output for `exporting to docker image format` followed by `Loaded image`.

## Loopback preview

This optional preview uses Compose project `ysnp-rust-dev` and service `angie`. It is separate from the full `ysnp` service. Keep any existing data out of the preview checkout. Use a consistent isolated copy for `--data`. The preview publishes management on `https://127.0.0.1:8181`.

```sh
./install.sh --preview
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 110:110 angie /usr/local/bin/ysnp-management ready
```

Use `./install.sh --preview --data /absolute/path/to/copy` for a read-only rehearsal. The flags `YSNP_RUST_ROUTING=test` and `YSNP_RUST_METRICS=1` enable the private route exercise and protected scrape with a suitable copy. The preview scripts describe their isolated listener addresses. Use `./upgrade.sh --preview --rebuild-image` to rebuild it.

## Validation

Local checks use synthetic data and separate Linux guests. An AMD64 Docker container and an emulated ARM64 OCI container opened an offline installation, retained TLS fingerprints, recognized existing users and scopes, and verified an existing backup ZIP in the console. The application also ran on fresh storage. The checks used Angie OSS 1.12.8 and the matching headers-more module compiled from source. They did not exercise a live public CA, customer DNS accounts or external publication.

The standard Dockerfile requires the pinned official Angie image and signed Alpine packages. The development environment denied the official download with HTTP 403 and its rootless daemon could not apply the requested build quota. A full vendor-image build on a compatible host remains to be verified. Do not disable package signatures, kernel isolation or CPU limits to accommodate an unsuitable host.

For local verification commands see [Development](development.md). For pending and activated updates see [Updates](updates.md).
