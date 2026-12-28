---
aliases:
  - "Moving to Angie OSS"
tags:
  - ysnp/setup
---

# Moving to Angie OSS

[Handbook](README.md) · [Management console](console.md) · [Nginx Proxy Manager compatibility](npm-feature-matrix.md)

Deploy the image and the application checkout together. Compose mounts `./app` over the code in the image. A Ruby restart or an emergency package update alone cannot switch engines.

## Upgrade and rollback

1. Rehearse on a copy in an isolated network. Record the current image digest, checkout, Compose files, environment and mount paths. Save a [verified backup](backup.md) including the installation key. Preserve the previous image and any local changes separately.
2. Check **Operations → Updates** for pending changes. Resolve outstanding updates on the original installation first. If activation was interrupted, recover it with the original image and checkout before continuing. Keep the staged files until recovery is complete.
3. Stop the old instance before changing the mounted app. Take a consistent offline snapshot of the data directory. Deploy the new checkout, including `app/.angie-oss`. Use the same data directory and Compose project. Keep the previous image under a separate tag if rebuilding locally.
4. For the default local build, run the following from the new checkout. Include any original Compose overrides. For a published image, follow [the image instructions](updates.md#pull-a-published-image) instead.

   ```sh
   docker compose build --pull gate
   docker compose up -d --force-recreate gate
   docker compose exec gate /usr/sbin/angie -v
   docker compose logs --tail 50 gate
   ```

5. Check the console, access rules, certificates, streams and monitoring before exposing the instance. Review privileged snippets and module paths. The service validates saved configurations with `angie -t` and regenerates configuration from SQLite when the saved file cannot load. Fix incompatible custom directives in the source configuration.
6. To roll back, stop the new container. Restore the original app, image, Compose settings and matching offline data snapshot together, then recreate the old service. Changes made after the snapshot will be lost. Never share writable data between running instances.

## Compatibility

- Existing SQLite records need no schema migration. The optional JSON field `upstream_http_version` defaults to `"1.1"` for old hosts, old revisions and NPM imports. The native API and editor support `"2"` and `"3"`. NPM imports stay inactive for review. Client HTTP/3 and the stream data path remain independent.
- [Upstream selection](proxy.md#upstream-http-version) applies to all locations on the host. Both higher upstream versions require host HTTPS and HTTPS on every route. A client on HTTP/1.1 over TLS can reach an HTTP/3 backend. Both client switches default to on with host HTTPS, including for HTTP backends. HTTP/3 needs outbound UDP and HTTPS on every route. Opening inbound UDP 443 only serves clients. Verify the protocol at the destination.
- Enable [WebSocket upgrade](proxy.md#classic-websockets) for automatic HTTP/1.1 handling of classic WebSockets alongside a fixed HTTP/2 or HTTP/3 upstream. Existing WebSocket toggles are preserved. Existing HTTP/1.1 upstream TLS settings are preserved; new hosts verify HTTPS destinations by default. For verified HTTPS upstreams, Angie checks the destination identity against the certificate using system trust or a host-specific private CA bundle. An explicit expected DNS name can override an IP-address primary destination and SNI. It disables TLS session reuse on verified routes to avoid sharing a session with an unverified legacy destination. Failed connections do not trigger a protocol downgrade.
- The Ruby launcher and configuration validator use `app/lib/angie_isolation.rb`. The service, supervisor client, diagnostics and status modules use Angie names. The TCP and UDP relay lives in `app/lib/stream_relay.rb`. Deploy the complete application tree and restart the container once so the running supervisor uses the new launcher path. The signed updater tracks the former relay directory when removing obsolete files or restoring a previous version.
- Existing paths such as `/data/nginx/nginx.conf`, `/data/nginx-run` and `/opt/ysnp/nginx`, NPM-compatible `/api/nginx` routes and internal component IDs remain stable. Update [Prometheus selectors](monitoring.md#prometheus-migration) when upgrading. These names refer to Angie. Angie OSS is the only web server installed by the image.
- The application manifest requires `.angie-oss`. This prevents a managed app-only update across the engine change in either direction. The exact-commit `rubytest` requirement remains in force. [Emergency patches](updates.md#emergency-security-patches) use a dedicated APT keyring and matching signed repository versions of Angie and headers-more. An image replacement discards temporary patches.

## Acceptance checks

Run the [Ruby and browser suites](https://github.com/chackl1990/you-shall-not-pass/blob/main/README.md#verification) and the manual `dockerbuild` tests before a release. Repeat on AMD64 and native ARM64, including bridge and host networks.

| Area | Evidence from the migration | Remaining validation |
| --- | --- | --- |
| Routing | Angie OSS 1.12.7 forwarded HTTP/1.1, HTTP/2 and HTTP/3 to local origins on AMD64 and under ARM64 user-mode emulation. A mismatched certificate name returned 502. Cleartext HTTP/2 upstreams are disabled by the host policy. | Verify UDP reachability, certificate chains and custom locations on the deployment network. Check client-side QUIC independently. |
| Application | Ruby 4.0.10 passed 446 tests and 6,249 assertions with zero skips. All nine browser and monitoring scripts passed, including a separate rerun of the isolation script. Live tests logged all four client protocols against one HTTP/1.1 origin. The editor tests covered independent switches, TLS removal, custom locations and a saved HTTP/3 host. | Concurrent runs saw empty portal replies and a browser login timeout. A diagnostic run also lost a connection fetching a protected asset. Repeat under container load. |
| NPM | 3,276 policy responses and 136 HTTP responses matched the reference fixtures with Angie serving both sides. The HTTP comparison used NPM v2.17.1 templates. | Rehearse a full backup, import and restore with operator data. Test custom snippets separately. |
| Packages | Signed AMD64 and ARM64 packages were checked. An isolated AMD64 APT run prepared 1.12.6 to 1.12.7, detected the current version, reinstalled it on request and rejected a wrong key. | Exercise live patch activation and rollback under the supervisor on both container architectures. |
| Isolation and Docker | Profile rules, process identity, restart handling and monitoring ran locally. The kernel reported Landlock ABI 0. No Docker engine was available. | Verify enforced Landlock, startup with existing data, resource limits, both network modes and the two native images before release. Emulation does not cover these checks. |

## Performance follow-up

The default deployment shares a 128 MiB tmpfs with Angie access events and request/response buffers. It still has a 512 MiB default container limit; the tmpfs ceiling is not reserved memory. Recreate an existing container for the mount change. See [upload presets and worker settings](proxy.md#global-performance-settings) and [native metrics](monitoring.md#native-angie-metrics).

Ruby retains certificate management. Angie reads only the live pairs and challenge material under its existing Landlock profile; the generator rejects native ACME directives. The available Landlock mode and kernel determine whether the read-only restriction is enforced. No certificate-write directory or capability was added to Angie.

Local validation with Ruby 4.0.10 and signed Angie OSS 1.12.7 (AMD64):

- The full Ruby suite completed 451 tests and 6,339 assertions with zero failures/errors/skips. A subsequent focused test transferred a 2 MiB buffered upload and a separate 2 MiB streamed upload with authentication, and confirmed a denied streamed request did not reach the backend (121 assertions).
- A one-worker real Angie fixture proved four requests across two configured hosts used two backend connections, preserving distinct host pools and rewritten paths. The actual savings depend on traffic and the upstream.
- Native API generation, JSON validation, numeric allowlists, private/public endpoint separation, protocol counter and status counts, the signed-package configuration check, warm start and legacy log-policy validation passed. Existing HTTP/2 and HTTP/3 upstream TLS-verification tests remain in the full suite.
- A separate 2-worker Ruby portal run completed 26 tests / 367 assertions with no failures or errors. Public workers now reach a startup barrier before the existing seccomp filter is installed. This mitigates a possible race without changing the syscall allowlist; it does not establish the cause of the earlier intermittent CI portal failures.
- Browser, console, restart, stream, location, NPM import and monitoring suites passed on the initial performance run. The isolation browser test had an intermittent socket hang-up retrieving a protected asset, also observed during the earlier Angie migration. Its isolated rerun passed, as did the console rerun with all three upload presets and the monitoring smoke rerun checking the four native protocol counters on the protected exporter. Repeat under container load.

Remaining release checks: Docker was unavailable, and native ARM64, enforced Landlock, actual tmpfs pressure and bridge/host networking were not verified in this environment. No reliable CPU/RAM benchmark was available (the local process/PSS reader could not access the required process details). Compare CPU, container memory, peak memory during large uploads, request throughput, p95/p99 latency, connection counts and log loss under identical workloads before choosing non-default worker counts, GSO, TLS cache or upstream keepalive settings. See [native monitoring](monitoring.md#native-angie-metrics) for counter sources and reset behavior. HTTPS connection pooling remains deliberately disabled. No release or update-signing behavior has changed.

## Official Angie references

- [Debian packages, architectures and signing key](https://en.angie.software/angie/docs/installation/oss_packages/)
- [Proxy module and upstream HTTP versions](https://en.angie.software/angie/docs/configuration/modules/http/http_proxy/)
- [Client HTTP/3 and QUIC](https://en.angie.software/angie/docs/configuration/modules/http/http_v3/)
- [Headers More](https://en.angie.software/angie/docs/configuration/modules/external-modules/headers-more/) and [Stub Status](https://en.angie.software/angie/docs/configuration/modules/http/http_stub_status/)

- [Native API](https://en.angie.software/angie/docs/configuration/modules/http/http_api/), [custom metrics](https://en.angie.software/angie/docs/configuration/custom-metrics/) and [error log filters](https://en.angie.software/angie/docs/configuration/modules/core/#error-log).
