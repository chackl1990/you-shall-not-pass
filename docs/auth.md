---
aliases:
  - "Authentication"
tags:
  - ysnp/setup
---

# Authentication

[Handbook](README.md) · [Migrating Nginx Proxy Manager to YouShallNotPass](migration.md) · [Architecture and data boundaries](architecture.md)

Implementation guides cover [login forms](login-forms.md), [IP filtering](ip-filtering.md), [login limits and recent successful networks](login-throttling.md) and [shell recovery](recovery.md#unblock-from-the-shell).

Connect to the HTTPS management port (81 by default). Verify the bootstrap certificate fingerprint against the container log. When the form is ready, run `docker compose exec ysnp /usr/local/bin/ysnp-management setup-token` in a private terminal on the Docker host. This command works only while the service is running and no management account exists. Run `docker compose exec ysnp /usr/local/bin/ysnp-management --help` for all [operator commands](../README.md#operator-commands).

The one-time token expires 10 minutes after issuance. Running the command again immediately invalidates the previous token. The service keeps only a verifier and deadline in memory. Neither startup nor expiration generates a token. If the service restarts or the token expires, run the command again. Keep the terminal output private.

Setup creates the administrator, stores the time zone and can begin authenticator enrollment. To restrict the management hostname later, open Settings through that exact hostname first. Management returns HTTP 421 for other hostnames, including localhost. If locked out, follow the [recovery guide](recovery.md).

The management portal accepts enabled administrators and users assigned as managers of at least one host or stream. Management rights alone do not grant application access. Application users are separate members of local lists. A host or stream only accepts enabled members of its explicitly assigned, enabled lists. Each local list owns its passwords, allowing the same username to have different passwords in different lists.

Angie accepts HTTPS on port 81 and on a management console host. Public serves the sign-in form and authorizes each protected request with a single-use key. Angie passes the request directly to Management. Management verifies your management credentials and any required second factor over private channels. The same browser session opens the console and gates access to the [API](api.md). The login form uses `/login` for GET and POST. Its public files and form challenge use `/login/`. Existing bookmarks pointing at `/_gate/login` redirect to `/login` when signed out. Sign out with the CSRF-protected form at `/_gate/logout`. Use `/account` to change your password or sign out all sessions.

Ordinary host and stream sign-in pages use `/_gate/login`. On a [management console host](proxy.md#local-management-console), select **Management account only** for a single Public login. An explicitly configured application login adds a separate check at `/_access/login` with its own cookies. It grants no management rights. See the [request path](architecture.md#browser-sign-in).

The console checks the CSRF cookie and the submitted token on `POST /login/challenge` before verifying credentials. For HTTP 403 through a proxy to the same gateway, check the [console host configuration](proxy.md#local-management-console) first. Normal application proxies filter the gateway’s private cookies.

## Enrollment and recovery

A management user with a configured authenticator must enter a code. Requiring TOTP for an unenrolled user forces setup before access. GUI hosts honor a member’s TOTP requirement or can require it for every member. A matching OTP exemption skips this factor only. A host in TOTP-only mode can then be reached without a code. The policy is re-evaluated for each request and sessions issued under an exemption cannot be reused without it. Management login never accepts this exemption. Pending tickets expire after five minutes and do not authorize any application requests. Confirm the QR code using a six-digit code. Save the eight one-time recovery codes immediately. Each code substitutes for an authenticator code in an interactive login after a successful password check. A new enrollment invalidates the previous codes. Store only their verifiers in the database. Codes cannot complete enrollment or authenticate a TOTP-only host. API clients use actual TOTP codes.

Basic authentication is the standard browser protocol over HTTPS. On forced change, use the separate password-change tab and then reload the application. The change applies to the matched local list member. Management credentials are independent. Stream authorization uses the browser login page.

For repeated Basic requests the gateway can reuse a successful password check for up to 30 seconds. It holds up to 512 keyed digests in memory, each bound to the exact authorization header, route and client IP. Hits never extend the window. Credential changes and policy reloads discard these digests. Network rules, rate limits, locks and the sign-in audit still apply to every request.

## Implementation and limits

- Every credential form gets a separate signed token when management prepares the page. It expires after 10 minutes or when management restarts. Reload a stale page before trying again. The token is bound to the CSRF cookie, session, console or service, login mode, operation and client IP. The signing key stays in Management memory.
- Authenticator enrollment, second-factor verification and TOTP-only sign-in use the same checks. After the password step the new form is tied to the pending five-minute session. The encrypted object allows only the `code` field. Enrollment and TOTP-only sign-in require exactly six digits. Only second-factor verification also accepts a recovery code.
- The browser sends the token when requesting a challenge and again when submitting credentials. Each encrypted submission needs a matching one-use challenge valid for 90 seconds. Separate tabs can request independent challenges. Login forms require Web Crypto with X25519 support and use HKDF-SHA256 and AES-256-GCM. TLS remains essential for scripts, cookies, Basic authentication and API clients.
- Both listeners accept URL-encoded credential forms up to 32 KiB. The encrypted envelope and the decrypted fields must each be a single flat JSON object. Each step allows only its expected fields with string values. Reloading a page issues a fresh form token without creating a database entry.
- TOTP uses a 160-bit random secret, Base32 and HMAC-SHA1 with six digits and a 30-second step. The verifier checks the previous, current and next steps using fixed-length comparisons. The database atomically rejects a previously accepted or older step. Existing encrypted keys, imported Base32 secrets and recovery codes keep their formats. QR enrollment runs locally on demand. The SVG contains only generated geometry. Treat the image and manual setup key as secrets.
- New passwords have a 10-character minimum and use Argon2id. Imported bcrypt verifiers remain usable. TOTP enrollment secrets and ephemeral private keys are encrypted with the installation key. Protect the database, backups and key separately.
- Normal sessions default to 12 hours (configurable 1–24) and end on restart. Remembered sessions default to 30 days (1–90), with a fixed server expiry and matching browser cookie; activity does not extend them. Management Remember me is off by default and can be explicitly enabled. Disabling it also invalidates existing remembered management sessions. Existing application remembered sessions retain their previously stored expiry but no longer extend. Streams never remember sessions. API bearer tokens expire after one hour, with a default absolute renewal chain of seven days (1–30). Old bearer tokens without a recorded chain deadline can only rotate until their original expiry.
- Password validation has bounded concurrency. Management sign-in, API token issuance, application access and sensitive confirmations each enforce their own authorization rules.
- **Settings → Security → Login delay** sets the retry interval. Password and code sign-ins enforce a minimum of five seconds. Longer settings remain in force up to 60 seconds. **TOTP Only** always requires a five-second wait after an incorrect code. Five consecutive failures from the same IP on one service trigger a persistent [soft lock](access.md#locks-and-logs). A valid code cannot lift the lock. A successful sign-in before the fifth failure resets the consecutive count.
- Each host, stream and the management console has separate 60-second windows for password, OTP and sensitive confirmation attempts. Five failures throttle the source network or the account for the remainder of the window. Sixty failures throttle the whole service for that stage. Unknown usernames count too. TOTP Only has no username and uses the network and service limits.
- A completed sign-in with a username remembers up to five source networks for that account on that service for 24 hours since each network's last success. An IPv4 address counts individually and IPv6 uses a /64. These networks can continue password and OTP sign-ins during a temporary account throttle. They still need valid credentials. Network and service limits, retry delays, access policy, soft and hard locks and sensitive confirmations remain in force. A shared IP can represent multiple people.
- Management and application tables are separate. Each holds at most 4,096 account and service combinations for successful networks. Entries expire on use and are discarded on eviction or restart. No periodic cleanup task or database table is needed. Management token requests and backup reauthentication share the console delay. Existing sessions and sign-out remain usable.
- After a failed sign-in, the server holds the complete response, including the HTTP headers, for five seconds. This applies to the direct and proxied console, the token API, GUI hosts and stream sign-ins. The submit button locks immediately. The form clears any previous error and shows no message or countdown while the request is pending. A successful sign-in can continue immediately. Longer retry intervals keep the button disabled for the remaining time. An early retry from another client can return HTTP 429 with `Retry-After`. Angie delays a failed Basic login using [auth_delay](https://en.angie.software/angie/docs/configuration/modules/http/). Restarting the service clears short deadlines. The separate lock policy still applies.
- Management and public forms each have their own challenge counter per client IP and can each issue one challenge at a time within their reserved capacity. A shared client IP does not combine the two counters.
- A busy form returns HTTP 429 with a retry interval. A busy Basic handler denies authentication. Browsers may send Basic credentials on every request. Pages that load many assets concurrently may work better with a GUI login and session cookie. Verify real client IP resolution before deployment.
- Keep the management interface on a separate hostname. Only trusted administrators should operate the proxy and its application origins.

## Verification

Use the [local checks](development.md#local-checks) for authentication and form binding. Check management and application accounts separately, including denied access. The browser check uses a disposable installation and synthetic credentials.

## Sensitive actions

Administrators and assigned managers need confirmation to create, delete, enable, disable or reconfigure hosts and streams. This includes destinations, domains, listener ports, certificates, custom directives, maintenance, login mode, OTP keys, list assignments and access exceptions. Changes limited to a service name, description or log preferences do not require confirmation. Access-list changes require confirmation, including native network lists and NPM access lists. Confirmation never adds permissions.

The console asks for your own management password and, if enrolled, an unused TOTP code on **each sensitive submission**, including the first after login. If you just used a code, wait for the authenticator to display the next one. Cancel the dialog to keep editing. A wrong password or code counts toward sign-in limits. Retrying requires a fresh confirmation.

This applies to account and policy changes, certificate replacement, restore, rollback and update preparation or activation. Password changes, private key exports, revocations and restores collect credentials in their own forms. No second tab or session-wide approval is needed. Older sessions with a stored confirmation deadline also require per-action credentials.

[API clients](api.md) need an active Public browser session on port 81. After sign-in they retain their separate token confirmation window and can send `X-Confirm-Password` and `X-Confirm-Code` over HTTPS. Never log the confirmation headers. Basic login remains password-only. Member TOTP requirements only apply to GUI login.

Unknown, disabled or unassigned accounts incur an Argon2id dummy verification when no local verifier was checked. Successfully used bcrypt hashes are upgraded once when the submitted password is at most 72 bytes. Longer bcrypt inputs keep their original hashes. Verification times can vary by algorithm.
