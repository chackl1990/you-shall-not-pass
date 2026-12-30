---
aliases:
  - "Angie OSS in the Rust gateway"
tags:
  - ysnp/setup
---

# Angie OSS in the Rust gateway

[Handbook](README.md) · [Installation](rust-migration.md) · [Routing](proxy.md) · [Updates](updates.md)

Angie OSS handles HTTP, HTTPS, QUIC and TCP TLS termination. The Rust services manage policy, sign-in, certificates, monitoring and stream forwarding. One `ysnp` container runs these processes. The [runtime image](../dockerbuild/rust/Dockerfile) includes a verified Angie executable and matching headers-more module. There is no application source mount.

## Upgrade and recovery

1. Rehearse on isolated storage. Record the current image digest, Compose project, overrides, ports and paths. Keep the matching [data backup](backup.md) private.
2. Finish any pending restore or activation with the current installation. Stop the old service and take a consistent snapshot including hidden files and `master.key`. Keep the stopped container so the [upgrade procedure](rust-migration.md#existing-compose-service) can inspect its mount and port bindings.
3. For an existing Compose installation run `./upgrade.sh` from the new checkout. The build precedes the restart prompt. A remote signed application update is a separate operation. See [service controls](updates.md#service-controls).
4. Review the [acceptance checks](#acceptance-checks). Keep access restricted until the saved policy and certificates have been confirmed. Never share writable data between running installations.

The supervisor validates each changed configuration and every startup with `angie -t`. If a custom directive fails, review it against the deployed module set. Changing the generated configuration by hand cannot repair the saved record. If the original installation must be recovered, use its matching offline snapshot and deployment files together. There is no supported in-place downgrade.

## Compatibility

- An [existing installation](rust-migration.md#use-existing-data) retains its proxy, stream and certificate records. The NPM-style `/api/nginx` paths remain available when compatibility mode is enabled. Import an external NPM snapshot separately under [Migration](migration.md).
- Client HTTP/3 and the [upstream HTTP version](proxy.md#upstream-http-version) are independent. Configure both TCP and UDP listeners for client QUIC. The default upstream protocol version is HTTP/1.1.
- HTTPS upstream certificates are verified by default, including legacy records with no confirmed exception. Review [the primary name and CA](proxy.md#test-the-primary-destination) if the backend returns a TLS error. An HTTP-01 device fallback has a separate HTTP port, even when the main application uses HTTPS.
- The [guard](../rust/src/bin/ysnp-supervisor/guard.rs) confines Angie to a private filesystem root with Landlock and seccomp. Configuration, selected key pairs and temporary buffers live on tmpfs. The supervisor replaces the process when a new set of files needs a new access policy. See [applying changes](proxy.md#applying-a-change).
- Apply verified [Angie package patches](updates.md#emergency-security-patches) separately from the Rust application. Use a rebuilt image for changes to the platform or series.

## Acceptance checks

Check `docker compose ps ysnp`, then run the [health and isolation commands](../README.md#operator-commands). Confirm the expected Angie version in Updates and the enforced profiles under Settings. Test the direct console, allowed and denied clients, browser authentication, certificate chain, local HTTP-01 routing, TCP/UDP access and authorized monitoring. The [validation notes](rust-migration.md#validation) distinguish local checks from a production image build.

## Official Angie references

- [OSS packages, architectures and signing key](https://en.angie.software/angie/docs/installation/oss_packages/)
- [Proxy module and upstream HTTP versions](https://en.angie.software/angie/docs/configuration/modules/http/http_proxy/)
- [Client HTTP/3 and QUIC](https://en.angie.software/angie/docs/configuration/modules/http/http_v3/)
- [Headers More](https://en.angie.software/angie/docs/configuration/modules/external-modules/headers-more/) and [Stub Status](https://en.angie.software/angie/docs/configuration/modules/http/http_stub_status/)

- [Native API](https://en.angie.software/angie/docs/configuration/modules/http/http_api/), [custom metrics](https://en.angie.software/angie/docs/configuration/custom-metrics/) and [error log filters](https://en.angie.software/angie/docs/configuration/modules/core/#error-log).
