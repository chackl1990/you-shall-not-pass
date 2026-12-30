---
aliases:
  - "Rust preview installation and updates"
tags:
  - ysnp/development
  - ysnp/migration
---

# Rust preview installation and updates

[Handbook](README.md) · [Component status and NPM import](rust-components.md) · [Legacy recovery](recovery.md)

> [!WARNING]
> Keep the working gateway and its backups. This branch is a development preview. It starts a local HTTPS update console and an isolated Angie health endpoint. It neither serves your sites nor enforces the policies of an existing installation. Do not switch DNS, ports or production traffic.

## Build and start

Use a dedicated Linux test host with recent Docker Engine, BuildKit, Buildx and Compose. Use a separate checkout of `rust-dev`. The two scripts target only project `ysnp-rust-dev`, service `angie`. The default Compose file at repository root still runs the Ruby gateway.

- AMD64 and ARM64 use native musl binaries. The image build downloads locked Rust dependencies, an official Angie Minimal Alpine image and signed Angie packages. The final filesystem contains the seven Rust executables, the restricted Angie tree, APK tools and trust material. There is no shell, compiler, Ruby interpreter or gem installation at startup.
- The kernel and container policy must support Landlock ABI 3 or later, seccomp user notification, `PR_SET_MDWE`, `close_range` and `execveat`. Use a recent kernel such as Linux 6.18 with Landlock enabled. Startup fails when required controls are unavailable. Do not switch to privileged mode or disable seccomp.
- The preview publishes **127.0.0.1:8181/tcp** only. The server listens on the container interface so keep untrusted containers off its network. Angie serves **127.0.0.1:19081/health** inside the container. Public HTTP, HTTPS, stream and metrics ports remain closed in this preview.

```sh
git clone --branch rust-dev --single-branch https://github.com/chackl1990/you-shall-not-pass.git ysnp-rust
cd ysnp-rust
./install.sh --data /absolute/path/to/data-copy
```

With no argument, `./install.sh` detects `./data` in the checkout. Missing or empty default data starts a clean preview without a gateway database. An explicit path must already exist. Installation builds the image, checks supplied data, verifies the selected binaries and runs isolated `angie -t`. It refuses to overwrite an existing preview. The final readiness check expects both an Angie health response and a successful HTTPS sign-in page with the current local certificate.

## Build CPU limit

Both `./install.sh` and `./update.sh --rebuild-image` use [the same host build script](../dockerbuild/rust/build.sh). Ordinary binary updates, restarts and the running services do not use the builder. The preview Compose file only starts a local image, so it cannot silently rebuild using an uncapped default builder.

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

**No database conversion is required for verification.** The preview does not migrate or modify your original data. It cannot yet take over a running gateway.

1. Save a verified backup including certificates, configuration, the entire database and its matching 32-byte `master.key`. Keep the backup private and outside the checkout. Retain the previous image and application version.
2. Prefer an independent, consistent copy taken after a clean stop of the source, or use SQLite's backup facility and copy the matching installation key. Never copy just `gate.sqlite` from a running installation. Missing committed changes in an omitted WAL cannot be detected from the main file alone.
3. Put `gate.sqlite` and `master.key` together in the test directory. A live WAL requires both `gate.sqlite-wal` and a populated `gate.sqlite-shm`. A checkpointed snapshot without either sidecar is also supported. Never remove sidecars to resolve an error. On incomplete sidecars or a pending recovery journal, create a fresh consistent backup with the original software.
4. The bind is read-only. Preflight verifies the installation marker, encrypted metrics credential and JSON record IDs. It does not validate every secret, policy or external service. For a missing schema, wrong key or permission error, check the snapshot and original version. Do not create a replacement key or make private files world-readable.
5. On a subsequent image rebuild, the script recovers the existing read-only bind. If the preview was created without data, attach a copy using `./update.sh --rebuild-image --data /absolute/path/to/data-copy`. A second data directory cannot silently replace an existing bind.

NPM is a separate format. Use the [Rust importer on a separate offline snapshot](rust-components.md#try-a-read-only-npm-preview). Never point the import destination at live data.

## Inspect a snapshot

After signing in, select **Inventory** in the sidebar. Counts cover saved hosts, streams, network lists, management users, application members and certificates. Up to 100 hosts and 100 streams appear in detail. Host rows show up to 16 normalized domains, their saved state and the stored request buffering setting. An inherited setting may be affected by custom directives. Stream rows show the saved listening port and TCP or UDP selection. Neither view indicates traffic is flowing.

The first authenticated request loads a bounded, filtered snapshot. The broker caches the result in memory until restart. A separate inspection process reads only the database, its WAL files and the key. It returns no credentials, upstream targets, host path suffixes or certificate bytes. If a data check fails, the page reports that the inventory is unavailable.

To evaluate a static IP decision against the mounted backup, replace the sample scope and address. Use an actual ID from Inventory. Supported scopes are `hosts:ID`, `streams:ID`, `admin`, `global` and `metrics`.

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 0:0 angie /usr/local/bin/ysnp-management check-access hosts:2 192.0.2.5
```

This command reads the mounted snapshot on each invocation. It does not write an audit entry, grant access or test passwords. A successful command means that evaluation finished. Read the decision and lock status. Even an **Allow** result cannot grant management access or a stream session. Missing lists, invalid rules and dynamic sources without trusted data cannot generate an affirmative decision. Cloudflare, country lists, DNS and feed refreshes are not connected to the preview.

## Console locks and recovery

A failed sign-in or sensitive confirmation starts a five-second delay. A blocked retry returns HTTP 429 with `Retry-After` without testing another code. A 60-second window permits five failures per address or IPv6 /64 and 60 per service for each stage. The preview uses the direct peer address. A tunnel or shared NAT can give several people the same address.

Five consecutive failed checks for the same exact address across sign-in and confirmations create a persistent soft lock. A correct code cannot unlock it. A successful check before the fifth failure resets the consecutive count. The service stores locks and up to 2,048 recent login records in the separate `console` volume. Preserve that volume and the `updates` volume across restarts. The check never writes to the original gateway database.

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

Visit **https://127.0.0.1:8181**. For a remote machine, tunnel the same local port over SSH. Compare the browser certificate fingerprint with the log before entering the code. The certificate is generated again on each start. The code expires after ten minutes. A new code invalidates the previous unused one. One administrator session is supported, expiring after 15 minutes without extension. Restarting clears all sessions and codes.

Under **Updates**, select a channel and enter a fresh code to **Save channel**. The private named volume retains the selection. **Check for updates** resolves the published tag. A published tag alone does not guarantee compatible binaries. **Stage update** needs another fresh code. It downloads and verifies the selected release and leaves the running processes alone. Inspect **Selected for next restart** before restarting.

| Selection | Resolution in chackl1990/you-shall-not-pass |
| --- | --- |
| Release (default) | GitHub's latest published stable release |
| Prerelease | Newest published prerelease by publication time among the first 100 returned releases |
| Custom Release | Exact published stable or prerelease tag, e.g. `v1.2.3-rc.1`. No branches, raw commits, paths or arbitrary URLs |

## Command line

Run one staging command. An explicit channel applies once. It does not change the saved preference.

```sh
./update.sh
./update.sh release
./update.sh prerelease
./update.sh custom v1.2.3-rc.1
```

- **Activate** with `./update.sh --restart`. After preflight type `yes`. The preview disconnects clients and restarts. Finish any independent certificate work first. No automated restart or scheduler is enabled.
- **Rebuild the development image** with `./update.sh --rebuild-image` from a reviewed checkout. Only this option and initial installation build an image. Compilation happens in a separate Docker build stage. The script does not pull Git commits. The saved binary selection survives a rebuild and takes priority over the image. An active Angie patch requires explicit review.
- **Roll back** by running the command below and then `./update.sh --restart`. It swaps the current selection with the previous selection after verification. An empty previous selection means the bundled version. If the service cannot start, use the recovery command instead of exec, then start the stopped container with the original project and mounts.

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 0:0 angie /usr/local/bin/ysnp-update rollback
```

Recovery for a **stopped** preview only, without rebuilding or changing the installed container's binds:

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml run --rm --no-deps --pull never --entrypoint /usr/local/bin/ysnp-update angie rollback
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml start angie
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 110:110 angie /usr/local/bin/ysnp-management ready
```

Stop the preview with `docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml stop angie`. No rollback of Ruby data is necessary. Preserve the updates volume. Never use a volume-removal command as a migration step.

## Signed application binaries

Staging uses the fixed public GitHub repository, with no build, release creation, Actions workflow or source download. Existing Ruby release archives cannot be used. If a signed Rust release is unavailable the selected binaries remain unchanged.

On a trusted release host, place the seven static executables in `/release` using their unprefixed names. Use `ysnp-update manifest COMMIT TAG release` or `ysnp-update manifest COMMIT TAG prerelease` on the target architecture. COMMIT is the full lowercase 40-hex source revision. Save stdout verbatim to `manifest.json`. Have the trusted signer sign those exact bytes with Ed25519 and save the raw 64-byte signature as `manifest.sig`. Keep the private key outside the image. The public key is embedded from `dockerbuild/update-signing.pub`. Use `ysnp-update verify COMMIT` on the complete directory before publishing.

Prefix each uploaded filename with `x86_64-` or `aarch64-`, including the manifest and signature. For example, `aarch64-ysnp-management` and `aarch64-manifest.sig`. The seven names are `ysnp-management`, `ysnp-supervisor`, `ysnp-migrate`, `ysnp-update`, `ysnp-relay`, `ysnp-portal` and `ysnp-certificates`. Each ELF is limited to 64 MiB. The immutable image launcher checks the signature, repository, tag, release type, architecture, commit and SHA-256 file set. The launcher and broker themselves remain image-controlled. The running preview only starts the selected supervisor and management service. Refreshing the trust anchor requires a reviewed image rebuild.

## Angie emergency update

An administrator can stage the latest matching **newer** Angie and headers-more APKs from the fixed Angie Alpine v3.24 repository. Set `ANGIE_PATCH` to the exact vendor version including its revision. The minimum baseline is 1.12.8-r0. The updater rejects older, repeated, unsigned, missing or mismatched packages. It extracts the versioned pair and a new digest baseline outside Angie's filesystem without executing package scripts.

```sh
docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 0:0 angie /usr/local/bin/ysnp-update angie "${ANGIE_PATCH:?Set the exact newer vendor version}"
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

The preview is missing the complete management API and dashboard, integrated gateway roles, application policy enforcement and per-account throttling on live traffic, host and stream editors and configuration generation, integrated browser grants, certificate issuance and renewal, DNS provider adapters, live monitoring, log archive, backups and restore. The request buffering switch in the existing Ruby editor is separate from the preview console. See [component boundaries](rust-components.md). Require end-to-end equivalence tests on both architectures and a successful real Docker deployment before any production migration.
