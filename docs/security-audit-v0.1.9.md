# YouShallNotPass security audit

**Anonymized follow-up review · January 2, 2027 · Prerelease reference `v0.1.9`**

The review compared an initial snapshot with a revised snapshot that included fixes.
The revised snapshot matched the preceding corrected copy byte for byte. A separate
addendum addressed two further issues. The report gives no commit hash for these
snapshots. Its conclusions apply to the reviewed files and do not establish which
fixes shipped in the [v0.1.9 prerelease](https://github.com/chackl1990/you-shall-not-pass/releases/tag/v0.1.9).

## Summary

The reviewer reported no open critical or high findings in the revised snapshot.
All six medium findings were addressed. **A1 remains a medium risk behind a CDN**
because **Cache assets** can override `no-store`. The reviewer rated N3 low to medium.

| Severity and scope | Initial snapshot | Revised snapshot |
|---|---:|---:|
| Critical or high | 0 | 0 |
| Medium | 6 | 0 |
| Low, first reported in this review cycle | 12 | 11 as reported |
| Low, carried over from earlier reviews | 7 | 7 |

The original summary counts 11 open low findings from this cycle. The detailed list
contains 12 entries (N2–N13). N1 was fixed, N6 was substantially mitigated and N13
was added. The report also lists E1 and E2 separately. Both remained in the revised
snapshot and were addressed in the addendum.

Paths below are relative to `rust/src/` unless they start with `docs/`.
`mgmt/` abbreviates `bin/ysnp-management/` and `sup/` abbreviates `bin/ysnp-supervisor/`.

## Fixes reviewed

| ID | Finding | Reported outcome and evidence |
|---|---|---|
| M1 | Letter case affected 404 and Drop rules | Fixed in nginx tests |
| M2 | A trailing path after a PHP filename affected `*.php` matching | Fixed in nginx tests |
| M3 | Managers could change the ACME forwarding destination | Fixed in an API test |
| M4 | An application member could slow down all services | The reported case was addressed. Partial testing and source inspection support the fix. See N13 for remaining risk. |
| M5 | Backup remnants contained the master key | Cleanup passed testing. The reviewer checked the restart guard by source inspection only. |
| M6 | An interrupted first start blocked updates | Fix confirmed by a test |
| N1 | Packaging did not compare the tag with the application version | Fix checked with a script using three tags |

### Limits and operator guidance

- **Redirect** keeps its case setting and does not match appended paths to avoid redirect loops. Use **Deny**, **404** or **Drop** to protect a path.
- **Regular expressions** are not extended automatically. The report pairs `~ [.]php$` with `~ [.]php/` for trailing paths. Patterns such as `*[.]php` that express the dot as a character class also need separate handling.
- **Offline backups** outside `/data` can leave a `.snapshot-…` directory after interruption. Operators must remove these remnants manually.
- **Certificate directories** named `.new-…` or `.retired-…` are retained because they may contain the only valid key pair after a crash.
- **Image downgrades** can fail after an interrupted update. An older image may be unable to read the new entry in `selection.json` until an update starts successfully.
- **ACME forwarding** retains destinations changed before forwarding was enabled or before the update. Administrators should check the destination of every host with **Acme passthrough** enabled.

## Addendum

The reviewer identified two low-severity issues in the corrections and reported the following changes in a separate addendum.

- **E1** (`backups.rs`, `perform`). Failure to remove a backup remnant blocked all console backup actions, including creation and restore. The addendum logs a warning in the container and allows the action to continue.
- **E2** (`sup/releases.rs`, `permits`). When two signed version tags referred to one commit, retrying the lower tag could lower the stored minimum version. This did not allow installation of an older commit. The addendum rejects tags below the stored minimum and includes a regression test.

## Open findings from this review cycle

The reviewer grouped these findings under low severity. The last column records recommendations from the report.

| ID | Finding | Recommendation |
|---|---|---|
| N2 | The release workflow does not require a successful `rusttest` run | Check the result in the signing job and review GitHub tag protection |
| N3 | Partial DNS responses can leave blocklists incomplete (low to medium, `feeds/resolver.rs:191`) | Try another resolver on error and retain previous values if resolution fails |
| N4 | Permanent locks may be ineffective across changing IPv6 addresses (`access.rs`) | Also count failures per /64 |
| N5 | `failed_attempts` grows without a bound (`access.rs`) | Add timestamps and a size limit |
| N6 | One member can still exhaust pending application sign-ins across services. The new limit reduces exposure to about 150 of 4,096 slots per account and service, or roughly 28 services to fill the pool. | Apply a per-account limit as in the console |
| N7 | A soft lock ends active sessions, contrary to `docs/ip-filtering.md:34` | Decide the intended behavior and align the documentation |
| N8 | The update helper can stop update checks indefinitely (`sup/github.rs`) | Cap the wait at 24 hours |
| N9 | Failure to remove an old backup triggers hourly full backups (`backups.rs`, `tick`) | Record success before cleanup |
| N10 | The `prerelease` tag misses stable fixes and image signatures are not checked on installation | Keep the tag current and recommend pinning a digest |
| N11 | The metrics listener on port 82 can stall (`mgmt/monitoring.rs`) | Check the client IP before reading and keep the port internal |
| N12 | Startup can stall in host network mode (`mgmt/monitoring.rs:44`) | Place the socket in a private tmpfs |
| N13 (new) | Password checks share the event loop with all access checks (`mgmt/gateway.rs`, `run`) | Use a small Argon2 worker pool with a global resource budget |

**N13 evidence.** The reviewer measured about 75 ms per failed check on a busy test
machine. At the reported limit of 60 failures per minute per service, that amounts
to 4.5 seconds per minute per service. The reviewer estimated that around 13
login-enabled services and at least 12 client networks could occupy most of the
loop without an account. This was a calculation based on source inspection.
The reviewer did not reproduce the load scenario.

## Findings carried over from earlier reviews

The report describes the relevant code as unchanged.

| ID | Finding |
|---|---|
| A1 | **Cache assets** overrides `no-store` (`routes/live.rs:1351`). The reviewer rated this medium behind a CDN. |
| A2 | `X-Original-URL` and similar headers reach the backend |
| A3 | An application member can sign users out of other services |
| A4 | The update helper stores the manifest without independently checking its signature |
| A5 | The update helper and console share UID 115 |
| A6 | The update helper has no time or output limit |
| A7 | High traffic on one service can displace logs from other services |

The reviewer also noted that the sign-in log omits attempts with a correct password
and no second factor, that HTTP hosts and streams accept `fd00:ec2::254` as a
destination, and that backups using an older schema pass validation.

## Priorities proposed in the report

1. Apply the addendum (E1 and E2), run `rusttest` and then release.
2. Address A1, N3, N4 and A2.
3. Address N2, N5, N7, N8, N9 and N13.
4. Schedule the remaining work according to effort.

## Tests and limitations

- **Release-mode suite.** On the revised snapshot with the addendum, all tests passed except `legacy_proxy_tls_is_verified_…`. The reviewer attributed the failure to a test container IP conflict and reported that the test passed on an isolated network.
- **Dependency check.** The reviewer reported that `cargo audit` found no known vulnerabilities in 261 dependencies at the time of review.
- **Coverage.** This round focused on the corrections. The reviewer reported that the remaining code was unchanged from the initial snapshot and did not reread it in full.
- **Independence.** The reviewer also authored the corrections. An independent review is advisable, particularly for `gateway/member.rs`, `releases.rs` and `activation.rs`.
- **Untested areas.** The review did not exercise Angie itself, a running application container, sign-in under load, the restart guard during a backup, the project's browser tests, HTTP/2, HTTP/3, ARM64, live certificate issuance or actual updates.
