# YouShallNotPass security audit

**Anonymized report · December 31, 2026 · Release reference `v0.1.0`**

The review focused on the public login forms and the Angie OSS reverse proxy. It combined source inspection
with selected tests on an unmodified build. Four additional reviews covered the other components listed in
[Methodology](#methodology).

> **Version scope.** The original report identifies the reviewed source as `main` without recording a commit
> hash. The project associates this report with the `v0.1.0` prerelease (tagged commit `9666838`).
> The findings describe the snapshot reviewed on the date above.

The status labels reflect the original review.

- **[verified]** The review confirmed the observation against the source or build.
- **[read]** The review relied on source inspection without exercising the behavior at runtime.

## Overall verdict

**No critical, high, or practically exploitable medium issues.** The authentication core, the Angie generator,
and the management layer are consistently fail-closed and defensive. All previously reported items are
effectively fixed (see below). What remains are low-severity, mostly conditional items (defense-in-depth, or
dependent on operations / the trust model).

The most notable finding is a **fail-open asymmetry**: list-/DNS-backed **blocking** entries (deny / global-block
/ lock) are *not* enforced while their source is unavailable, whereas **allow** lists stay fail-closed. This
weakens IP blocking (not authentication itself) during a source outage.

| # | Finding | Severity | Attacker | Status |
|---|---------|----------|----------|--------|
| F1 | List/DNS-backed deny/block/lock entries go **fail-open** on source outage | Low–Medium (conditional) | Unauth., only during a source outage | **verified** |
| F2 | `main` channel: in-place downgrade via compromised GitHub responses | Low (conditional) | Attacker in the GitHub response path (in trust model) | **verified** |
| F3 | Stub DNS resolver without 0x20/DNSSEC (16-bit TxID + port + source-IP pin) | Low | Off-/on-path container↔resolver | **verified** |
| F4 | `feed_url`/DNS providers allow internal/loopback targets (blind SSRF, https:443) | Low | Admin/operator-configured | read (partly verified) |
| F5 | User enumeration via hash-type timing (Argon2 dummy vs. legacy bcrypt) | Low/Info | Unauth. | read |
| F6 | Global challenge buffer (4096) briefly fillable with ≥64 distinct /64s | Info (by design) | Unauth. with IP diversity | **verified** |
| — | Further by-design info (5-min API window, `forward_auth`, manager HTML, single feeds worker, maxminddb) | Info | various | read |

---

## F1 — Source-backed deny/block/lock entries go fail-open  [verified]

**Severity:** Low–Medium, conditional. **Attacker:** unauth. internet client whose IP would be covered by a
list-/DNS-backed blocking entry — **only** while that source is unavailable/expired.

**Mechanism.** `feeds::lookup` (`rust/src/feeds/table.rs:137-158`) returns `Err` for an expired/empty source,
and for keys prefixed `dns:` that error is converted to `Ok(false)` at the end (`table.rs:153-157`; design
comment at `feeds.rs:48`: "List misses are optional, proxy resolution errors are not"). The two consumers treat
this **differently**:

- **Allow lists / trusted proxy** (`Ranges::matches`, `access.rs:126-139`): propagate the error as
  `Reason::SourceUnavailable` (`.map_err(...)?`). For `dns:` allow entries it becomes `Ok(false)` → no match →
  under default-deny this means **denied** = fail-closed. **Good.**
- **Deny lists / global block / manual locks** (`Locks::get`, `access.rs:405`): use
  `feeds::lookup(key, ip, now).unwrap_or(false)` explicitly. Any error → `false` → the blocking entry **does not
  match** → the IP is **not** blocked = **fail-open**.

**Impact.** A block/deny/lock rule that references a list/DNS source stops being enforced during a source outage
(e.g. shortly after a container restart before the background refresh runs, or when a feed/DNS source is
unreachable). An IP that this rule would block gets through. This is **not** an authentication bypass — the
sign-in requirement remains; it is a weakening of IP-level blocking (defense-in-depth).

**Mitigating factors.** Affects only operator-configured, source-backed entries. Automatic 5-failure soft-locks
use the **exact IP** (`self.soft.contains(ip)`), and static CIDR rules use the in-memory ranges — both
fail-closed. "Source unavailable" is not attacker-controllable (background resolver), typically transient.
Documented in SECURITY.md as optional list-miss behavior.

**Fix.** For blocking-type sources (deny/block/lock), treat the "unavailable" error as *keep blocking*
(fail-closed) instead of a miss — i.e. in `Locks::get`, don't `.unwrap_or(false)`; on `Err`, count the rule as
"unknown → applies" (or document the behavior as deliberate). Leave the allow semantics unchanged.

---

## F2 — `main` channel: in-place downgrade via compromised GitHub responses  [verified]

**Severity:** Low, conditional. **Attacker:** someone who supplies GitHub API responses (anticipated by the trust
model); the signing key stays trusted.

`permits` (`rust/src/bin/ysnp-supervisor/releases.rs:45-50`) enforces a SemVer floor only when both the marker
and the candidate have a SemVer. `main-<sha>` tags have none (`github::version` → `None`) → branch `_ => true`.
Monotonicity for `main` then rests solely on the ancestry check `ahead(marker, target)`, which the **GitHub
compare API** answers. An attacker in the GitHub response path can thus roll a `main` install back to an
**earlier** signed `main` commit (violates "No in-place downgrade", but only for `main`). It affects only
authentic, signed code — no RCE, only a version rollback (can re-introduce already-fixed issues). For the SemVer
channels `release`/`prerelease`/`custom` the downgrade protection is intact.

**Fix.** Maintain GitHub-independent monotonicity for `main` (e.g. co-sign the marker's commit/build time as a
floor) or exclude `main` from automatic selection; at minimum document that `main` offers no downgrade protection
against a compromised GitHub.

---

## F3 — Stub DNS resolver without 0x20/DNSSEC  [verified]

**Severity:** Low. **Attacker:** off-/on-path between container and upstream resolver.

`rust/src/feeds/resolver.rs:26-29` sets a random **16-bit** transaction ID; answers are validated only by TxID +
question + `connect()` source-IP pinning (`is_answer`), without 0x20 case randomization or DNSSEC. A successful
off-path spoof (forge source IP = resolver + guess the 16-bit ID + ephemeral port within the timeout) could
corrupt the resolution of a DNS-backed ACL/trusted-proxy rule. Practically hard (source-IP pinning + ephemeral
port + the actual recursion is done by the upstream resolver).

**Fix.** Add 0x20 case randomization of the question, or use TCP/DoT for configured resolvers.

---

## F4 — Internal/loopback targets in `feed_url` and DNS providers (blind SSRF)  [read]

**Severity:** Low. **Attacker:** admin/operator-configured (feeds/DNS providers are central/trusted).

`feed_url` (`rust/src/management/validation.rs`) requires HTTPS on port 443, a non-empty host and no `@`.
It allows blind server-side GET requests to private, loopback, link-local and internal destinations.
Likewise, `dns.rs::domain()` (`dns.rs:150`) accepts internal service names. These checks do not prevent
DNS rebinding from a public name to a private address. SECURITY.md assigns egress restrictions to the
deployment. A related issue with loopback upstreams was already fixed.

**Fix.** Reject resolved target IPs in private/loopback/link-local/ULA ranges and forbid internal special TLDs
(`.internal`, `.consul`, `.corp`, …) — or document the behavior as deliberate.

---

## F5 — User enumeration via hash-type timing  [read]

**Severity:** Low/Info. **Attacker:** unauth.

The dummy path for unknown accounts always computes Argon2 (expensive); existing legacy accounts with bcrypt
(cost 4, from the NPM import) verify noticeably faster (`identity.rs:40-69`, `basic.rs:423-435`). Response time
thus distinguishes "existing legacy account" from "unknown/Argon2 account". No bypass, only enumeration of a
subset.

**Fix.** Match the dummy work to the namespace's hash type, or transparently rehash legacy hashes to Argon2 on
login.

---

## F6 and further by-design info

- **F6 [Info] — global challenge buffer.** `MAX_PENDING = 4096` (`envelopes.rs`); per network 64, per session 16.
  With ≥64 distinct /64 networks the global buffer could be briefly filled, slowing new challenges (= new logins);
  self-healing after 90 s, bounded by the per-network/session caps. **[verified]**
- **[Info]** 5-minute API confirmation window after login (documented); an attacker still needs a valid
  account-bound bearer **and** a public session of the same account.
- **[Info]** `forward_auth` is manager-toggleable — no escalation, since managers already control the upstream
  target.
- **[Info]** Manager-editable `error_html`/`maintenance_html`/`redirect_url` is served with sandbox CSP/no-store
  (no script execution).
- **[Info]** The feed/sources worker is a single process; its failure only stops source refreshes (fail-closed
  after grace), no direct exploit — the supervisor now restarts it individually.
- **[Info]** `maxminddb 0.35.0`: no RUSTSEC advisory confirmed for 0.35; the MMDB is operator-/TLS-trusted and
  `verify()`-checked before publish. (The RUSTSEC cited in the previous audit was for ≤0.30 and is resolved by the
  upgrade to 0.35.)

---

## Confirmed solid (focus: login forms + Angie)  [verified]

- **Login crypto:** HMAC-bound form token (scope/ip/csrf/session/operation/login + timestamp, constant-time,
  10-min TTL); per-challenge ephemeral X25519; HKDF-SHA256 + AES-256-GCM with the challenge id as salt/AAD; the
  challenge is **consumed before decryption** (single-use); exact field sets per stage (no field injection). No
  credential bypass.
- **DoS (the former headline issue):** structurally fixed. Failed replies live in a **bounded** `Pending` map
  (max 64, TTL 30 s, single-use); the worker replies immediately (status 470), Angie orchestrates the delay.
  Invalid `_sealed` attempts now count toward the throttle (`invalid_form` → `record`). No worker blocks.
- **Rendering:** no XSS — all reflected values (incl. `username`) go through `escape()`, the login form does not
  reflect typed input, tokens/redirect targets are validated.
- **SCGI ingress:** Origin==Host, double-submit CSRF, field whitelist, no query parameters, IP parsing — strict.
- **Angie:** SNI≠Host is rejected with 421 on **every** host (host desync closed); every upstream location goes
  through `auth_request /_nrg/check/<index>`; manager-controllable values (domains/paths/upstream) are restricted
  to safe character sets (no config injection); raw directives are admin-only; own addresses as upstream are
  rejected.
- **`select()` password check** (`member.rs`): at all three call sites (386/514/655) it is throttle-gated
  (`limits.wait` before, `attempt` after), the GUI paths additionally behind `forms.open` — **no ungated password
  oracle**.
- **Management/API:** save boundary enforced in both the console **and** API paths; CSRF/per-action confirmation
  not bypassable/replayable (sealed-envelope single-use + TOTP single-use + `intent` binding); API tokens
  account-bound, invalidated on fingerprint change; no SQLi/path traversal/triggerable panics.
- **TOTP replay:** per-secret monotonic watermark via atomic SQLite UPSERT; each code exactly once; constant-time
  compare.
- **XFF/trusted proxy:** "rightmost-untrusted" walk; an unresolvable DNS trusted-proxy source →
  `SourceUnavailable` → Deny (test `unavailable_trusted_proxy_cannot_turn_into_a_direct_visitor`).
- **Update chain/ACME/isolation:** Ed25519 `verify_strict` against a pinned key, triple verification up to
  activation, `O_NOFOLLOW`/uid/mode checks; ACME fail-closed, foreign-domain cert only with real ownership;
  Landlock ABI≥3 (per-inode grants), seccomp deny-list, APK key pinning.

**Fixed since the last audit (verified):** non-blocking delay, `invalid_form` throttle coupling, SNI/Host guard
on all hosts, DNS trusted-proxy fail-closed, `maxminddb` 0.35 + single-worker restart, `limit_req`/`limit_conn` +
timeouts + ciphers/HSTS, per-session/network challenge caps, `acme_*` in ADMIN, backup `delete`/`schedule`
confirmation, release monotonicity (SemVer channels), CI Rust tests, own-address loopback guard, API non-admin
field filter.

---

## Reproduction / tests

In-scope tests run on this build (`cargo test`, all green): `envelopes` (6), `throttle` (9), `routes::live` (3,
incl. the SNI/Host guard test), `access` (14, incl. the trusted-proxy fail-closed test), `ysnp-public` (16, incl.
`pending_forms_are_bounded_single_use_and_expire`), gateway `member`/`browser` (24).

## Methodology

The review checked the login forms, their cryptographic controls and the Angie configuration against the
source code and the project test suite. Four parallel reviews covered the following areas.

- Authentication, accounts and access control
- Management, the API and authorization
- The supervisor, updates, certificates and process isolation
- Relay, DNS, logging, feeds, storage and backups

Each reported finding was checked again against the source. The review used an unmodified copy of the
repository and ran the selected tests with `cargo test`.
