---
aliases:
  - "Security hardening validation"
tags:
  - ysnp/access
---

# Security hardening validation

[Handbook](README.md) · [Network access and sign-in protection](access.md) · [Local recovery](recovery.md)

The changes are additive to the JSON-backed records and SQLite session tables. The API token and browser identity tables add nullable columns; existing normal sessions are invalidated on restart as before. Existing persistent application sessions retain their recorded expires value without further renewal. Existing API tokens without a chain deadline retain their original expiry. Existing TLS HTTP/1.1 settings remain unchanged until edited. Management persistent sessions default off. No database rows or access lists are dropped.

## Cost model and limitations

- Authentication only: bounded monotonic RAM budgets (4,096 entries per realm) and one precomputed Argon2id dummy verifier, which intentionally uses more CPU for unknown accounts. No sleeps or new periodic work. Persistent IP locks remain exact-address records, and unknown names cannot create permanent account locks.
- Stream relay: two bounded counters per active connection cohort and stream; reserved capacity maintained on admission, drop or a committed configuration change. No log parsing or new monitoring poll.
- TLS verification is native Angie; extra handshake CPU and private CA parsing only when configured. No Ruby request-side certificate verification.
- Session confirmation, expiry and update signature checks are demand-driven. No new steady-state background jobs.
- The runtime installer leaves the checkout Gemfile and lock unchanged. Runtime gem security updates remain independent.
- Existing manager trust boundary permits internal forwarding destinations. Basic authentication is explicitly password-only. Temporary account/service limits can still cause transient denial of service; table eviction and restarts clear RAM limits.
- A dedicated GitHub Actions job signs the exact tested main commit using an environment secret. The first update with this verifier must be deployed from trusted source/image. The public key alone cannot create a signature. Do not mark an unsigned commit signed.

## Local verification

- Full Ruby suite with locally installed Angie OSS: 513 tests, 7,779 assertions, no failures, errors or skips. After the legacy rollback adjustment, the console suite passed again (34 tests, 588 assertions).
- Disposable Chromium browser smoke test (`python test/security_browser.py`) passed with real management pages, confirmation, HTTPS trust options, stream limits and session settings. Screenshots use fictional data.
- The local kernel or sandbox did not expose Landlock; the UI correctly reports the limitation. Real Docker startup, `no-new-privileges` in the release container, and ARM64/AMD64 release builds still require the release gate. No production proxy, live DNS zone or production signing key was available for these tests.
