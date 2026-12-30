---
aliases:
  - "Rust console guide"
tags:
  - ysnp/setup
---

# Rust console guide

[Handbook](README.md) · [Management console](console.md) · [Local recovery](recovery.md)

Open the management hostname or IP over HTTPS on port 81. Compare the certificate fingerprint in a trusted Docker terminal. An existing installation uses the accounts and factors already saved in `/data`. Issue a [setup token](rust-migration.md#build-and-start) only for an uninitialized service. If a previously configured gateway unexpectedly shows the first administrator page, stop and check its data mount before enrolling anyone.

## After an upgrade

1. Open **Settings → Security**. Confirm that the supervisor reports an enforced Landlock ABI. Review the management, Angie and Public rows. Under **Settings → Error pages / codes**, check the responses for blocked connections and unmatched requests.
2. Check **Hosts**, **Streams**, **Access lists** and **User lists**. Verify an allowed and a denied request. Test an application identity separately from a management account. Managers should see only their assigned resources.
3. Check active pairs and renewal dates under **Certificates**. Administrator-defined [DNS providers](dns-providers.md#define-a-provider-in-the-console) can be edited directly in the console. Credential values belong on the certificate.
4. Under **Backups**, verify a known archive before making changes and create a fresh backup. Protect the unencrypted archive outside the host. See [recovery](backup.md).
5. Review the dashboard, scoped logs and [metrics policy](monitoring.md). Keep the management and metrics ports on trusted networks.

## Administrator operations

- **NPM import** reads the separate `/migration` snapshot. Review the proposed changes before importing. New services stay disabled. [Import instructions](migration.md)
- **Updates** can check and stage signed releases and matching Angie packages. Use the source rebuild for a new `rust-dev` commit. [Update instructions](updates.md)
- **Security** shows locks and allowed exceptions. Use [offline recovery](recovery.md#unblock-from-the-shell) when console access is unavailable.

The optional [read-only preview](rust-migration.md#loopback-preview) deliberately restricts operations. Use a disposable writable installation for changes, backups or enrollment.
