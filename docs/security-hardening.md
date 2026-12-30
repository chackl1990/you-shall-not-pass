---
aliases:
  - "Security hardening validation"
tags:
  - ysnp/access
---

# Security hardening validation

[Handbook](README.md) · [Security notes](../SECURITY.md) · [Access](access.md) · [Local recovery](recovery.md)

## Installation boundaries

- Keep the Docker host, source checkout, compiler cache, image and update volume under trusted control. New secrets are private. Existing mount ownership and modes are preserved. Restrict host access to `/data` and backups because the installation key can decrypt the saved credentials.
- PID 1 enforces Landlock for the service and passes a restricted filesystem policy to its descendants. Trusted root helpers use `DAC_OVERRIDE` for managed files. Network-facing workers drop capabilities and use narrower profiles. Check [the runtime policy](architecture.md#filesystem-access) and [the actual host](../README.md#operator-commands).
- Protect management and metrics at the host firewall. Authenticate scrapes, restrict their source networks and keep API tokens separate from application identities. Review the [global HTTP-01 exception](architecture.md#http-01-on-port-80) before allowing device passthrough.
- Sign-in limits include temporary memory budgets and persistent locks. Remembered and normal sessions have separate deadlines. Sensitive console operations require fresh confirmation. See [authentication](auth.md) and [login limits](login-throttling.md).
- HTTPS proxy destinations use Angie certificate verification by default. This includes old hosts and historical revisions with no confirmed exception. Prefer an expected DNS name and a verified CA. An explicit [exception](proxy.md#test-the-primary-destination) permits impersonation of the primary server.
- Review all imported destinations and privileged directives. The [NPM importer](migration.md) reads a separate snapshot. Imported services stay disabled for review. A trusted manager can redirect their assigned services to reachable internal destinations.
- Application signatures and vendor package checks are separate. The offline signing key stays outside Docker. See [update trust](updates.md#offline-application-signing).

## Local verification

Use [the local checks](development.md#local-checks) and review the [validation scope](rust-migration.md#validation). Verify accepted and denied requests, application membership, live stream revocation and host-specific TLS settings on the target network. Repeat the health and isolation checks after host kernel, security profile or engine changes. Review the operator logs locally and remove credentials, addresses and tokens from any report.

A successful check covers the selected configuration and test inputs. It cannot certify a production deployment, external provider credentials, release signing infrastructure or the behavior of unreviewed directives.
