---
aliases:
  - "Rust component guide"
tags:
  - ysnp/development
  - ysnp/migration
---

# Rust components

[Handbook](README.md) · [Installation](rust-migration.md) · [Architecture](architecture.md) · [Console](rust-gui.md)

## What starts

In the default deployment, `./install.sh` builds the image and starts one writable service named `ysnp`. The private preview below is optional. Its loopback addresses, read-only snapshot and test routing apply only when the preview is explicitly selected.

- [ysnp-supervisor](../rust/src/bin/ysnp-supervisor.rs) runs as PID 1, owns the installation lock, starts Angie and service workers, brokers operations, creates and verifies backups, handles restores and verifies application updates. Its Angie guard checks the sandbox before executing the engine.
- [ysnp-management](../rust/src/bin/ysnp-management.rs) checks management sessions and serves the console and API on a private Unix socket for Angie. Its other roles enforce access, import NPM data, manage local lists, serve metrics, archive logs and refresh sources.
- [ysnp-certificates](../rust/src/bin/ysnp-certificates.rs) manages TLS certificates and isolates the HTTP-01 proof responder from key storage.
- [ysnp-public](../rust/src/bin/ysnp-public.rs) serves setup and login forms and issues single-use keys to Angie for access to the private console. A separate process handles application sign-in and stream grants. For that process, `YSNP_PORTAL_WORKERS` selects between two and eight worker channels.
- [ysnp-relay](../rust/src/bin/ysnp-relay.rs) forwards TCP and UDP flows under the stream policy and any required live browser grant.

Angie OSS remains the proxy. The supervisor checks generated configuration before activation. The [runtime image](../dockerbuild/rust/Dockerfile) receives the five static programs from `rust/build`. The host's compiler cache is excluded from the build context.

## Isolated preview

Run `./install.sh --preview` for a separate, loopback-only project on `https://127.0.0.1:8181`. See the [preview procedure](rust-migration.md#loopback-preview) for readiness and read-only rehearsal. The normal service listens on management port 81. Use only a consistent copy or disposable synthetic data here.

## Start with synthetic data

On a two-CPU test host with CPU 0 available, use Cargo from the repository root to create a private fixture outside the checkout. The example takes one new directory path and an optional `--admin` switch. It refuses to reuse an existing directory. The host command builds a test helper. The runtime image contains no compiler.

```sh
test_root=$(mktemp -d) || exit 1
taskset -c 0 nice -n 19 ionice -c 3 chrt --idle 0 cargo run -j 1 --manifest-path rust/Cargo.toml --locked --release --example gateway_fixture -- "$test_root/data" || exit 1
YSNP_RUST_ROUTING=1 ./install.sh --data "$test_root/data"
```

The fixture contains 21 synthetic records, two local application lists, fresh encrypted test data and a new self-signed identity for `tls.test`. **Its demo password and both TOTP test factors are public.** The default fixture contains no management account. Use the [first administrator procedure](../README.md#first-administrator). Keep the directory while the preview uses it. Never reuse its credentials, keys or certificate.

| Fixture | Expected behavior with the corresponding local probe running |
| --- | --- |
| `proxy.test`, `deny.test` | Forward an allowed HTTP request and keep a denied request away from the backend. |
| `basic.test`, `gui.test`, `otp.test`, `code.test` | Exercise Basic, sealed browser login, browser login with a mandatory second factor and TOTP-only sign-in. |
| `ws.test`, `tls.test` | Exercise a classic WebSocket upgrade and an assigned TLS identity with HTTP/3 disabled and HSTS including subdomains. |
| `h1.test`, `h2.test`, `h3.test` | Use a separate reporting origin on port 20143 in the isolated protocol test below. |
| `unsupported.test` | Exclude the TOTP-only host with no keys and report the missing enrollment. |
| TCP 20011 and UDP 20012 | Forward loopback traffic to the test echo servers on 20001 and 20002. |

The fixture creates data only. It never starts backend servers. Run the probes in the same disposable runtime environment as the gateway. In mode 1 a request from the Docker host's own loopback cannot reach the internal listeners.

For the local administrator rehearsal, append `--admin` after a fresh directory name. This adds user `alice` with the public example password and RFC test authenticator in [admin_probe.rs](../rust/examples/admin_probe.rs). The invalid TOTP test host is inactive so the strict plan can pass. Use only a disposable VM disconnected from other networks. Never use public example credentials on a shared host.

### Test both HTTP connections in an isolated VM

The [protocol test configuration](../dockerbuild/rust-probe/protocols.conf) is only for a disposable VM with no external interfaces. It is not part of the deployed image. Use the generated test data and the same network namespace as the private routes. Never use a real certificate or add test trust to a host operating system.

1. Before making the disposable Angie filesystem read-only, append the fixture's `certificates/live/tls.test--12/fullchain.pem` to the **VM's temporary jail copy** of `/etc/ssl/certs/ca-certificates.crt`. Start the normal isolated gateway with routing enabled. Keep the synthetic key and the original data directory outside the jail.
2. In the disposable VM, run a second test-only Angie process outside the jail with `angie-debug -e stderr -c /tmp/protocols.conf`. It reads the generated gateway certificate for verification. The process serves as both client and reporting origin. The test only uses loopback. The reporting origin listens for TCP and UDP on port 20143.
3. Request `http://127.0.0.1:20100/h1`, then `/h2` and `/h3`. The client sends each request over the matching TLS protocol to the private gateway on port 19443. The generated host routes in turn use their fixed upstream HTTP version and verify the origin name `tls.test`. Check the **response body** from the origin for `HTTP/1.1`, `HTTP/2.0` and `HTTP/3.0` respectively. A successful response over QUIC exercises transfer beyond configuration syntax and Alt-Svc advertisement.
4. Stop the test process and discard the VM and its test trust. This test does not cover browser negotiation, public networks or third-party upstreams.

## NPM import in management

Mount the source using `--migration DIR` and use **Operations → NPM import** with a saved administrator. **Check source and preview** reads the source without staging changes. Review counts, service names, certificate references and notices. Only a managed installation accepts writes. To import, provide a fresh local confirmation code. The exact snapshot digest is checked again. Import keeps services and users disabled. The last 20 reports are available for review. The page shows the first 100 rows in each section. The offline command returns the entire report.


## Private routing and worker interfaces

[Live routes](../rust/src/routes/live.rs) bind Angie authorization to the selected host, stream or location. The [access gateway](../rust/src/bin/ysnp-management/gateway.rs) checks the selected policy. The public renderer has no direct database access. Control messages and temporary proofs stay on private channels. See [the request path](architecture.md#request-path) and [filesystem access](architecture.md#filesystem-access) for the service boundaries.

## Local checks

Use the [local verification commands](development.md#local-checks). The Cargo suite builds the examples as test harnesses. To exercise a probe's main function, run it manually with its matching isolated fixture.

### Integration probes

The [Rust examples](../rust/examples) are development tools. Build them on the test host for the target architecture. Run them sequentially in a disposable VM with the matching runtime filesystem and loopback network. They are absent from the shipped runtime image. Do not relax the production isolation settings to install them.

| Example | What to check |
| --- | --- |
| `gateway_fixture NEW_DIRECTORY` | Creates the synthetic dataset above. Its unit tests check permissions, encrypted data, TLS name matching and refusal to reuse a directory. |
| `gateway_fixture NEW_DIRECTORY --admin`, `admin_probe` | Use a separate fixture with a disposable enabled administrator and TOTP. The invalid TOTP test host is inactive for strict validation. Run the probe as UID 110 to check password, second factor, dashboard, one-time confirmation and logout. |
| `metrics_probe < NEW_DIRECTORY/metrics-probe.token` | Only in the isolated VM. Enable metrics on the synthetic fixture and run after the gateway probe. Check denials and authenticated protocol, latency and certificate samples. The generated test token file has mode 0600. Remove it with the fixture. |
| `gateway_probe` | Starts temporary test backends and checks TCP, UDP, proxy denial, Basic credential stripping, HTTP-01 passthrough and invalid requests, WebSocket echo, the saved TLS identity and HTTP/3 advertisement. |
| `browser_probe`, `browser_probe --otp`, `browser_probe --code-only` | Run sequentially on port 20005. Check sealed login, session cookies, application cookie preservation, logout and both TOTP modes. Wait for a new code interval before repeating a successful TOTP run. |
| `console` | Exercises HTTPS sign-in, cached inventory, console logs and locks, channel changes, replay rejection and logout. Use a disposable console volume because the probe changes the saved channel. |
| `jail`, `upload` | Require dedicated isolation and upload test setups. The upload probe expects special Angie routes and a free port 19082. |

The probes use synthetic data and exercise selected boundaries. The [validation notes](rust-migration.md#validation) describe the separate managed-container checks and remaining production verification.
