---
aliases:
  - "Rust preview installation and updates"
tags:
  - ysnp/development
  - ysnp/migration
---

# Rust preview installation and updates

[Handbook](README.md) · [Component status and NPM import](rust-components.md) · [GUI compatibility](rust-gui.md) · [Legacy recovery](recovery.md)

> [!WARNING]
> Keep the working gateway and its backups. This branch is a development preview. It starts a local HTTPS management console, isolated Angie and private Rust services. Test selected saved routes on container loopback or use the strict Docker host rehearsal below. Do not switch DNS, ports or production traffic.

## Build and start

Use a dedicated Linux test host with recent Docker Engine, BuildKit, Buildx and Compose. Use a separate checkout of `rust-dev`. The two scripts target only project `ysnp-rust-dev`, service `angie`. The default Compose file at repository root still runs the Ruby gateway.

- AMD64 and ARM64 use native musl binaries. The image build downloads locked Rust dependencies, an official Angie Minimal Alpine image and signed Angie packages. The final filesystem contains the five Rust executables, the restricted Angie tree, APK tools and trust material. There is no shell, compiler, Ruby interpreter or gem installation at startup.
- The kernel and container policy must support Landlock ABI 3 or later, seccomp user notification, `PR_SET_MDWE`, `close_range` and `execveat`. Use a recent kernel such as Linux 6.18 with Landlock enabled. Startup fails when required controls are unavailable. Do not switch to privileged mode or disable seccomp.
- The preview publishes **127.0.0.1:8181/tcp** only. The server listens on the container interface so keep untrusted containers off its network. Angie serves **127.0.0.1:19081/health** inside the container. Public HTTP, HTTPS, stream and metrics ports remain closed in this preview.

```sh
git clone --branch rust-dev --single-branch https://github.com/chackl1990/you-shall-not-pass.git ysnp-rust
cd ysnp-rust
./install.sh --data /absolute/path/to/data-copy
```

With no argument, `./install.sh` detects `./data` in the checkout. Missing or empty default data starts a clean preview without a gateway database. An explicit path must already exist. Installation builds the image and starts the service. It refuses to overwrite an existing preview. The supervisor verifies the selected binaries, loads the saved profile and runs isolated `angie -t` before starting Angie. Neither installer nor upgrade runs tests or waits for a successful login. Run this separate readiness check after startup to verify Angie and the HTTPS management stylesheet with the current local certificate.

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 110:110 angie /usr/local/bin/ysnp-management ready
```

The previous `./update.sh` command delegates to `./upgrade.sh`. When moving from a seven-program preview, restore the bundled selection with its original launcher before rebuilding. Old signed manifests cannot be activated with the five-program supervisor.

### Editable installation

Use a separate, owner-only directory on a test system. The following commands start a fresh installation. The same option accepts a stopped, consistent copy of the Ruby data directory. Keep an independent backup. A downgrade to Ruby after writing with Rust is unsupported.

```sh
mkdir -m 700 ./data-rust
./install.sh --manage-data ./data-rust
```

A writable installation holds the Ruby `.offline.lock` throughout its lifetime. An existing database must match its original `master.key` and encrypted metrics credential. Only an empty directory can receive a new key and database. Neither a missing file nor a locked directory is an invitation to start over. The service refuses startup in those cases. The writable bind must belong to the container's root UID and be private. The scripts do not change ownership.

Sign in with the existing administrator or, for an empty user store, obtain a one-time token as described below and create the first administrator over HTTPS. The form encrypts the setup token and password using the login challenge. Existing accounts, including disabled accounts, prevent this initial setup. For an NPM import add `--migration /absolute/path/to/snapshot` on installation or an image rebuild. The separate snapshot directory stays read-only. The scripts recover both mount modes on restart and rebuild.

## Build CPU limit

Both `./install.sh` and `./upgrade.sh --rebuild-image` use [the same host build script](../dockerbuild/rust/build.sh). Ordinary binary updates, restarts and the running services do not use the builder. The preview Compose file only starts a local image, so it cannot silently rebuild using an uncapped default builder.

1. Read the logical CPU count from the Docker daemon. On Docker Desktop this is the capacity assigned to the Docker VM.
2. Start a dedicated [Buildx docker-container worker](https://docs.docker.com/build/builders/drivers/docker-container/) named `ysnp-rust-dev-half`. Set a shared CPU quota of **50,000 µs per logical CPU in each 100,000 µs period**. Verify the Docker configuration and Linux cgroup value before the build. Missing controls, an unlimited quota or a conflicting builder stop the build.
3. Use up to half as many Cargo jobs as CPUs, rounded up. Three CPUs allow two jobs sharing 1.5 CPUs of execution time. The same quota covers parallel build stages. Short sampling windows may show higher or lower usage. Docker daemon work outside the builder, such as loading the finished image, is outside this quota.
4. Load the local image and remove the temporary builder, retaining its BuildKit cache for future builds. The global builder selection stays unchanged. After an interrupted build, inspect `docker buildx inspect ysnp-rust-dev-half`. Only if it belongs to this project and is idle, run `docker buildx rm --keep-state ysnp-rust-dev-half` before retrying.

Local Alpine Linux 6.18.71 VM tests used two CPU-bound tasks per virtual CPU for about seven seconds. CPU utilization below is the change in cgroup v2 `cpu.stat` usage divided by elapsed time and virtual CPU count. These measurements exercise the scheduler, not a Docker build.

| Architecture | vCPUs | With quota | Without quota |
| --- | ---: | ---: | ---: |
| AMD64 | 1 | 49.66% | 86.60% |
| AMD64 | 3 | 49.49% | 86.97% |
| ARM64 | 1 | 50.49% | 97.52% |
| ARM64 | 3 | 50.07% | 99.26% |

## Existing data and manual preparation

**No database conversion is required for verification.** The default read-only mode does not modify the source. It cannot yet take over a running gateway.

1. Save a verified backup including certificates, configuration, the entire database and its matching 32-byte `master.key`. Keep the backup private and outside the checkout. Retain the previous image and application version.
2. Prefer an independent, consistent copy taken after a clean stop of the source, or use SQLite's backup facility and copy the matching installation key. Never copy just `gate.sqlite` from a running installation. Missing committed changes in an omitted WAL cannot be detected from the main file alone.
3. Put `gate.sqlite` and `master.key` together in the test directory. A live WAL requires both `gate.sqlite-wal` and a populated `gate.sqlite-shm`. A checkpointed snapshot without either sidecar is also supported. Never remove sidecars to resolve an error. On incomplete sidecars or a pending recovery journal, create a fresh consistent backup with the original software.
4. The `--data` bind is read-only. At startup the application checks the installation marker, encrypted metrics credential and saved administrator profile. If there are users but no eligible administrator, correct the source setup before retrying. It does not validate every secret, policy or external service. For a missing schema, wrong key or permission error, check the snapshot and original version. Do not create a replacement key or make private files world-readable.
5. On a subsequent image rebuild, the script recovers the existing data bind. If the preview was created without data, attach a copy using `./upgrade.sh --rebuild-image --data /absolute/path/to/data-copy`. A second data directory cannot silently replace an existing bind.

NPM is a separate format. Use the [Rust importer on a separate offline snapshot](rust-components.md#try-a-read-only-npm-preview). Never point the import destination at live data.

## Inspect a snapshot

After signing in, use **Overview**, **Hosts**, **Streams** or **Inventory** in the sidebar. Use **Filter records** and the sortable headings to examine the rows on screen. The theme button uses the existing browser preference. Counts cover saved hosts, streams, network lists, management users, application members and certificates. Up to 100 hosts and 100 streams appear in detail. Host rows show up to 16 normalized domains, their saved state and the stored request buffering setting. An inherited setting may be affected by custom directives. Stream rows show the saved listening port and TCP or UDP selection. Neither view indicates traffic is flowing.

The first authenticated request loads a bounded, filtered snapshot. The broker caches the result in memory until restart. A separate inspection process reads only the database, its WAL files and the key. It returns no credentials, upstream targets, host path suffixes or certificate bytes. If a data check fails, the page reports that the inventory is unavailable.

To evaluate a static IP decision against the mounted backup, replace the sample scope and address. Use an actual ID from Inventory. Supported scopes are `hosts:ID`, `streams:ID`, `admin`, `global` and `metrics`.

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 0:0 angie /usr/local/bin/ysnp-management check-access hosts:2 192.0.2.5
```

This command reads the mounted snapshot on each invocation. It does not write an audit entry, grant access or test passwords. A successful command means that evaluation finished. Read the decision and lock status. Even an **Allow** result cannot grant management access or a stream session. Missing lists, invalid rules and dynamic sources without trusted data cannot generate an affirmative decision. Cloudflare, country lists, DNS and feed refreshes are not connected to the preview.

## Private route tests

Use [synthetic data](rust-components.md#start-with-synthetic-data) or a consistent offline test copy. The preview never updates the original gateway database. Keep the copy unchanged while mounted. Use **Migration check** with routing disabled to see eligibility and exclusions by service ID. The console caches this report. For a fresh check against the mounted copy run the following command.

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 0:0 angie /usr/local/bin/ysnp-management compatibility
```

A matching result describes the startup plan. Disabled or unsupported services stay inactive. A conflicting hostname or wildcard can prevent the entire preview from starting with routing enabled. No target health check or live authorization is implied. Review destinations and restrict outgoing traffic before submitting requests. Use a disposable network. A read-only data bind cannot prevent changes at an upstream service.

To opt in on a new installation, use `YSNP_RUST_ROUTING=1 ./install.sh --data /absolute/path/to/data-copy`. For an existing preview, run only the relevant command.

```sh
# Enable local routes on a preview with a mounted test copy.
YSNP_RUST_ROUTING=1 ./upgrade.sh --rebuild-image
# Return to inventory and local diagnostic checks only.
YSNP_RUST_ROUTING=0 ./upgrade.sh --rebuild-image
```

The installer requires a nonempty snapshot for private routing. An ordinary image rebuild retains the installed choice. A restart cannot change the switch. When recreating the service manually, explicitly set the same value along with the data bind and any Angie package overrides.

- **HTTP and TLS** in mode 1 use 127.0.0.1 inside the container on 19080 and 19443. Supported TLS routes can offer HTTP/2 and HTTP/3. Keep the matching `certificates/live` tree from the snapshot for assigned certificates. Invalid key material stops preparation. The fallback identity is temporary and self-signed. An assigned pair is never silently replaced by that identity.
- **Authentication** uses application list members only. Supported browser routes use sealed credentials, a session bound to the service and source IP, and an existing TOTP enrollment when required. TOTP-only hosts use separate encrypted host keys. An incomplete second step cannot grant access. Login and authorization failures remain subject to limits and IP rules. Use the private `gateway` volume for each installation and retain it across restarts. The source database stays unchanged.
- **Streams** use private listeners and the saved port. Only eligible TCP and UDP services with static admission rules and no browser sign-in can start. Do not remove authentication to make an existing stream qualify.
- **HTTP-01** can be tested without DNS changes. The first command below registers a temporary proof, verifies it through the local listener and releases it. The next two commands inspect or lift an automatic application lock. Replace `2` with the actual host ID and the example address with the exact peer. They cannot change snapshot rules or clear a temporary rate limit.

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 112:112 angie /usr/local/bin/ysnp-management http01 proxy.test
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 111:111 angie /usr/local/bin/ysnp-management gateway-blocked 2
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 111:111 angie /usr/local/bin/ysnp-management gateway-unblock 2 192.0.2.5
```

See [component details](rust-components.md#private-routing-and-worker-interfaces) for account, certificate, network and relay restrictions.

## Docker host rehearsal

Use an isolated machine and a private copy of test data. Review the saved backend names and destinations first. The compatibility command resolves DNS and requests during a rehearsal may reach real services. Do not mix the test network with untrusted containers.

| `YSNP_RUST_ROUTING` | HTTP and HTTPS | Unsupported active service |
| --- | --- | --- |
| `0` (default) | No saved routes | Review the report without forwarding |
| `1` | Container loopback | Individual services may be omitted |
| `test` | Docker host loopback on 19080 TCP and 19443 TCP/UDP | Reject the plan before activating it |

The strict option checks each enabled host and stream. Streams remain on container loopback in both modes. A successful plan checks configuration and the selected local certificates. It cannot verify live backends, client address translation, application permissions or complete feature parity. The installer preserves these settings during rebuilds unless explicitly changed. A restart cannot change them.

```sh
# New, separate installation
YSNP_RUST_ROUTING=test ./install.sh --data /absolute/path/to/data-copy

# Or change an existing preview, preserving its original data bind
YSNP_RUST_ROUTING=test ./upgrade.sh --rebuild-image

# Replace the example hostname with an assigned test name
curl --resolve example.test:19443:127.0.0.1 https://example.test:19443/
```

Use a trusted client CA for the test certificate. Check an allowed and a denied request, each login step, WebSockets, redirects and the server-side protocol. Do not disable existing authentication, lists or TLS checks to force the test to pass. Disable the rehearsal and local scrape with `YSNP_RUST_ROUTING=0 YSNP_RUST_METRICS=0 ./upgrade.sh --rebuild-image`. The current gateway continues to own the public ports.

## Monitoring

**Overview** gets live data from an authenticated endpoint. A worker running as UID 114 reads fixed loopback Angie status endpoints on demand. The browser requests a sample every three seconds while the graph is visible, retries unavailable data after ten seconds and pauses on a hidden tab. The worker shares a short-lived sample between dashboard and scraper. HTTP protocol counts, activity, errors and latency use native Angie counters when native metrics are enabled. Standing connections have separate counts and do not enter the ordinary latency histogram.

`YSNP_RUST_METRICS=1 ./upgrade.sh --rebuild-image` requests a local Prometheus endpoint at `http://127.0.0.1:8182/metrics`. This is an IPv4 test interface. Keep port 8182 private. The worker requires monitoring enabled in the snapshot, a valid saved bearer token and explicit static IP or network allow lists. Global and admin locks still apply. Docker may translate the peer address. If an external token file or trusted forwarding proxies are configured, this listener stays off. An empty or disabled configuration produces no anonymous scrape. Native metrics disabled means only the available basic connection and application samples remain. The full legacy metrics catalog is still incomplete.

## Console locks and recovery

Use a separate test account and authenticator. Sign in with an enabled administrator's saved credentials. A configured authenticator requires a second step. Password changes, new enrollments, recovery codes and manager scopes are unavailable. A database with user records never enables CLI-only login. To see the eligibility check without usernames or secrets, run the following command.

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 0:0 angie /usr/local/bin/ysnp-management admin-compatibility
```

A failed sign-in or sensitive confirmation starts the saved delay, five seconds by default. A blocked retry returns HTTP 429 with `Retry-After` without testing another code. A 60-second window permits five failures per address or IPv6 /64 and 60 per service for each stage. The preview uses the direct peer address. A tunnel or shared NAT can give several people the same address.

Five consecutive failed checks for the same exact address across sign-in and confirmations create a persistent soft lock. A correct code cannot unlock it. A successful check before the fifth failure resets the consecutive count. The service stores locks and up to 2,048 recent login records in the separate `console` volume. Preserve that volume and the `updates` volume across restarts. The check never writes to the original gateway database.

Open **Logs** for sign-ins and confirmation attempts or **Security** to inspect automatic console locks. Both show up to 100 entries per page with local timestamps, filtering and sortable columns. **Load older entries** follows the last record ID, so new arrivals do not shift page boundaries. **Show latest** returns to the first page. **Unlock** needs a fresh code for each row and a session from an allowed address. Use the shell if you cannot sign in. These screens do not edit the source snapshot or manage application locks.

List blocked addresses in a trusted terminal. Replace the example address with the one displayed. The second command removes only that address's automatic console soft lock and counter. It does not clear unrelated restrictions, a temporary cooldown or any record in the legacy gateway.

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 110:110 angie /usr/local/bin/ysnp-management blocked
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 110:110 angie /usr/local/bin/ysnp-management unblock 192.0.2.5
```

Wait for the temporary window to expire and generate a fresh sign-in code below.

## Open Updates

From the checkout on the Docker host, display the TLS certificate SHA-256 fingerprint and issue a single-use code in a private terminal.

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml logs --tail 30 angie
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 110:110 angie /usr/local/bin/ysnp-management token
```

Visit **https://127.0.0.1:8181**. For a remote machine, tunnel the same local port over SSH. Compare the browser certificate fingerprint with the log before entering the code. The certificate is generated again on each start. The code expires after ten minutes. A new code invalidates the previous unused one. For an empty user store the one-time login session lasts 15 minutes. Saved administrators use the configured session lifetime and optional remember policy. A console code only confirms a sensitive action for a signed-in administrator when user records exist. Restarting clears all sessions and codes.

Under **Updates**, select the channel in **Update source**. **Published release tag** appears only for **Custom Release**. Review the selection and enter a fresh code to **Save channel**. The private named volume retains the selection. **Check for updates** resolves the published tag. A published tag alone does not guarantee compatible binaries. **Stage update** needs another fresh code. It downloads and verifies the selected release and leaves the running processes alone. Inspect **Selected for next restart** before restarting.

| Selection | Resolution in chackl1990/you-shall-not-pass |
| --- | --- |
| Release (default) | GitHub's latest published stable release |
| Prerelease | Newest published prerelease by publication time among the first 100 returned releases |
| Custom Release | Exact published stable or prerelease tag, e.g. `v1.2.3-rc.1`. No branches, raw commits, paths or arbitrary URLs |

## Command line

Run one staging command. An explicit channel applies once. It does not change the saved preference.

```sh
./upgrade.sh
./upgrade.sh release
./upgrade.sh prerelease
./upgrade.sh custom v1.2.3-rc.1
```

- **Activate** with `./upgrade.sh --restart`. When prompted type `yes`. The preview disconnects clients and restarts. Finish any independent certificate work first. No automated restart or scheduler is enabled.
- **Rebuild the development image** with `./upgrade.sh --rebuild-image` from a reviewed checkout. Only this option and initial installation build an image. Compilation happens in a separate Docker build stage. The script does not pull Git commits. The saved binary selection survives a rebuild and takes priority over the image. An active Angie patch requires explicit review.
- **Roll back** by running the command below and then `./upgrade.sh --restart`. It swaps the current selection with the previous selection after verification. An empty previous selection means the bundled version. If the service cannot start, use the recovery command instead of exec, then start the stopped container with the original project and mounts.

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 0:0 angie /usr/local/bin/ysnp-supervisor update rollback
```

Recovery for a **stopped** preview only, without rebuilding or changing the installed container's binds:

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml run --rm --no-deps --pull never --entrypoint /usr/local/bin/ysnp-supervisor angie update rollback
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml start angie
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 110:110 angie /usr/local/bin/ysnp-management ready
```

Stop the preview with `docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml stop angie`. No rollback of Ruby data is necessary. Preserve the updates, gateway and console volumes. Never use a volume-removal command as a migration step.

## Signed application binaries

Staging uses the fixed public GitHub repository, with no build, release creation, Actions workflow or source download. Existing Ruby release archives cannot be used. If a signed Rust release is unavailable the selected binaries remain unchanged.

On a trusted release host, place the five static executables in `/release` using their unprefixed names. Use `ysnp-supervisor update manifest COMMIT TAG release` or `ysnp-supervisor update manifest COMMIT TAG prerelease` on the target architecture. COMMIT is the full lowercase 40-hex source revision. Save stdout verbatim to `manifest.json`. Have the trusted signer sign those exact bytes with Ed25519 and save the raw 64-byte signature as `manifest.sig`. Keep the private key outside the image. The public key is embedded from `dockerbuild/update-signing.pub`. Use `ysnp-supervisor update verify COMMIT` on the complete directory before publishing.

Prefix each uploaded filename with `x86_64-` or `aarch64-`, including the manifest and signature. For example, `aarch64-ysnp-management` and `aarch64-manifest.sig`. The five names are `ysnp-management`, `ysnp-supervisor`, `ysnp-relay`, `ysnp-public` and `ysnp-certificates`. Each ELF is limited to 64 MiB. The immutable image launcher checks the signature, repository, tag, release type, architecture, commit and SHA-256 file set. The launcher and broker themselves remain image-controlled. The runtime starts the supervisor, console, gateway and certificate broker. The portal and stream relay depend on the selected routes. The importer runs separately. Refreshing the trust anchor requires a reviewed image rebuild.

## Angie emergency update

An administrator can stage the latest matching **newer** Angie and headers-more APKs from the fixed Angie Alpine v3.24 repository. Set `ANGIE_PATCH` to the exact vendor version including its revision. The minimum baseline is 1.12.8-r0. The updater rejects older, repeated, unsigned, missing or mismatched packages. It extracts the versioned pair and a new digest baseline outside Angie's filesystem without executing package scripts.

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 0:0 angie /usr/local/bin/ysnp-supervisor update angie "${ANGIE_PATCH:?Set the exact newer vendor version}"
```

Activation requires a Compose implementation with volume subpaths. Preserve the original data bind and review all mounts. For an installation using a data copy, set `YSNP_RUST_DATA` to that same absolute path. For a preview without data, omit only the data override and its environment variable. Use the same files on subsequent recreations.

```sh
export ANGIE_PATCH="${ANGIE_PATCH:?Set the staged version}"
export YSNP_RUST_DATA="${YSNP_RUST_DATA:?Set the original absolute data directory}"
preview() {
  docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml \
    -f dockerbuild/rust/install-data.yaml -f dockerbuild/rust/angie-patch.yaml "$@"
}
preview config
preview run --rm --no-deps --pull never angie check
# Continue only after a successful check and during an approved interruption.
preview up -d --no-deps --no-build --pull never --force-recreate angie
preview exec -T --user 110:110 angie /usr/local/bin/ysnp-management ready
```

The pair and baseline must be mounted read-only together. If preflight fails, keep the current service. If activation fails, recreate with the previous reviewed override or original bundled configuration, preserving the data bind. An ABI or library change may require a new image.

## Verification and release blockers

Run `sh dockerbuild/test/compose_scripts.sh` at the repository root and `cargo test --locked --release --all-targets` in `rust/`. The script tests simulate Docker. On a dedicated Docker test host with Python 3, run `sh dockerbuild/test/rust_preview.sh --run` for a disposable capped build, startup, console checks and image inspection without published ports or gateway data. This opt-in test returns 77 if the Docker daemon is unavailable. The examples in `rust/examples` are disposable VM probes. The console example changes the saved channel and session. The upload example needs the test locations from `dockerbuild/rust-probe/upload.conf`. Never add those test paths to a public listener.

### Local validation on the migration branch

The local release run passed 168 Rust tests. Two offline QEMU guests running Alpine and Angie OSS 1.12.8 passed 46 runtime checks each on AMD64 and ARM64. The checks covered administrator password and TOTP login, session rotation, active locks across restarts, invalid route rejection, the strict listener configuration, restricted metrics, DNS names from the guest hosts file, CA file generation, custom maintenance and offline HTML, WebSocket upgrade, TCP and UDP. The protocol origins reported HTTP/1.1, HTTP/2 and HTTP/3. The 160 MiB fixed-length and 16 MiB chunked uploads passed. The executable digest remained unchanged.

Chromium checked ten pages at 1366 and 375 pixels with local fixtures. Synthetic monitor responses tested chart updates. The Compose configuration and shell tests passed. No Docker daemon was available for an actual image build, network publication, rollback or CPU quota test in Docker. The VM checks used cross-compiled musl executables and isolated runtime filesystems. No live credentials, public DNS or operator data were used.

### What still prevents a cutover

- Manager access, the full API, service editors, writable configuration and role-scoped operations are incomplete. Request buffering is displayed and honored for supported snapshots. Editing it still requires the existing gateway.
- The routing subset lacks public serving, complete IP source support, custom directives and locations, authenticated wildcards, caching and some TLS and upstream options. Browser-authorized streams and the full account lifecycle, including enrollment, recovery and password changes, remain pending.
- ACME orders, renewals, DNS provider adapters, some monitoring families, access log archives, backups and restore are still missing. Offline NPM import is separate from the management UI.
- Require a real Docker installation and rollback on both architectures, browser and external upstream interoperability, representative migrated data and end-to-end equivalence tests before replacing a gateway. The current VM tests use synthetic data.
