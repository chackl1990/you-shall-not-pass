---
aliases:
  - "Local Rust development"
tags:
  - ysnp/development
---

# Local Rust development

[Handbook](README.md) · [Installation](rust-migration.md) · [Component boundaries](rust-components.md)

Use the `rust-dev` checkout. Keep the `main` branch as the Ruby reference. Do all testing locally. The gateway needs Angie OSS and the five Rust programs in [the runtime image](../dockerbuild/rust/Dockerfile). Running individual executables from the host bypasses the intended container layout and supervision.

## Build a local image

Use a local AMD64 or ARM64 Linux Docker daemon with a working CFS CPU quota, Compose v2.24.4 or newer and Buildx. For the running service the kernel must support Landlock ABI 3 or later and seccomp user notification. Use a private checkout on a filesystem that permits build scripts to execute.

```sh
YSNP_RUST_IMAGE=ysnp-rust-gate:local sh dockerbuild/rust/build.sh
```

This creates the local image without starting the gateway. The temporary compiler runs at idle priority with [a 50% CPU limit](rust-migration.md#build-cpu-limit). It reads the Rust sources and embedded assets, never the active installation. The compiler cache lives in `./rust/build/compile`. The five static programs in `./rust/build` are also copied into the runtime image. The build rechecks the inputs and output digests on subsequent runs. Do not copy binaries or caches between untrusted checkouts.

## Start a separate writable installation

Choose a previously unused project name and an empty data directory. Keep the environment exports in the current terminal for every Compose command, including recovery. Inspect effective publications with `docker compose ps`. A bridge network and loopback publications still allow outbound connections. Use synthetic data with no production credentials.

```sh
export COMPOSE_PROJECT_NAME=ysnp-dev
export COMPOSE_FILE=compose.yaml:compose.dev.yaml
export YSNP_DATA_DIR="$PWD/data-dev"
docker compose config --quiet
./install.sh
docker compose ps gate
docker compose logs --tail 30 gate
```

Compare the console's certificate fingerprint in a private terminal and open `https://127.0.0.1:28081`. When the enrollment page is ready, run `docker compose exec gate /usr/local/bin/ysnp-management setup-token`. The development overlay publishes HTTP on 28080, HTTPS on 28443/TCP and UDP, and the HTTP metrics endpoint on 28082. Keep the metrics credential private.

For the read-only, isolated routing exercise see [loopback preview](rust-migration.md#loopback-preview). Keep the preview and development data separate. Never run two writers against the same installation.

## Replace the mounted application

The Rust application and its browser assets ship in the image. Edit the sources, rebuild with `./upgrade.sh` and confirm the restart after a successful build. `./upgrade.sh --restart` alone preserves the current image. Build artifacts, compiler caches and the Docker socket are absent from the runtime mounts. See [updates](updates.md) for the signed release channel.

## Check HTTP/3

Enable HTTPS and HTTP/3 on an isolated test host. Publish the same external port over TCP and UDP. Use a client with HTTP/3 support and a trusted test certificate. Check both the negotiated version and the response. The example uses an existing test CA supplied outside the checkout.

```sh
curl --version
curl --http3-only --cacert "$TEST_CA" --resolve "site.test:28443:127.0.0.1" \
  -sS -o /dev/null -w '%{http_version} %{http_code}\n' https://site.test:28443/
```

The connection from the client to Angie and the [upstream protocol](proxy.md#upstream-http-version) are configured separately.

## Local checks

Use Rust 1.101.0, the locked dependency set and a C toolchain for SQLite. Run Cargo under the same half-CPU budget. In the configured cloud shell use `ysnp_cargo` after sourcing `/workspace/ysnp-env.sh`. On a two-CPU Linux host with CPU 0 available, an equivalent single-CPU invocation is shown below.

```sh
taskset -c 0 nice -n 19 ionice -c 3 chrt --idle 0 cargo test \
  --jobs 1 --locked --release --all-targets --manifest-path rust/Cargo.toml
sh dockerbuild/test/compose_scripts.sh
```

The script tests use a mock Docker CLI. For a live browser check, build `ysnp-rust-gate:local` locally, install Python Playwright and Chromium, then run `python3 dockerbuild/test/managed.py --run`. It uses a separate Compose project and disposable storage. The optional `sh dockerbuild/test/rust_preview.sh --run` builds and checks the isolated preview. Neither installation nor upgrade invokes these suites.

Review [validation limits](rust-migration.md#validation) before relying on an emulated run for a release. The legacy Ruby workflows belong to the reference branch.
