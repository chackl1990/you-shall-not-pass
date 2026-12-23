# Authentication

Connect to the HTTPS management port (81 by default). Verify the bootstrap certificate fingerprint against the container log before entering the one-time setup token. A restart regenerates the token while no users exist. Setup creates the administrator, stores the time zone, and can begin authenticator enrollment. To restrict the management hostname later, open Settings through that exact hostname first. Nginx returns HTTP 421 for other hostnames, including localhost. If locked out, follow the [recovery guide](recovery.md).

The management portal accepts enabled administrators and users assigned as managers of at least one host or stream. Management rights alone do not grant application access. Application users are separate members of local or LDAP lists. A host or stream only accepts enabled members of its explicitly assigned, enabled lists. Each local list owns its passwords, allowing the same username to have different passwords in different lists. LDAP lists use directory verification exclusively. Manage their passwords in the directory.

The management sign-in form uses `/login` for GET and POST. Its public files and form challenge use `/login/`. Existing management bookmarks pointing at `/_gate/login` redirect to `/login` when signed out. Sign out by posting the CSRF-protected form at `/_gate/logout`. Use `/_gate/account` to change your password or sign out all sessions.

Ordinary host and stream sign-in pages use `/_gate/login`. On a [management console host](proxy.md#local-management-console), the optional host sign-in uses `/_access/login` and separate cookies. Completing that step allows you to reach the console sign-in. It grants no management rights. NGINX sends host session checks directly to Ruby-Management and sends portal forms to Ruby-Public. See the [request path](architecture.md#request-path).

The console checks the CSRF cookie and the submitted token on `POST /login/challenge` before verifying credentials. For HTTP 403 through a proxy to the same gateway, check the [console host configuration](proxy.md#local-management-console) first. Normal application proxies filter the gateway’s private cookies.

## Enrollment and recovery

A management user with a configured authenticator must enter a code. Requiring TOTP for an unenrolled user forces setup before access. GUI hosts honor a member’s TOTP requirement or can require it for every member. A matching OTP exemption skips this factor only. A host in TOTP-only mode can then be reached without a code. The policy is re-evaluated for each request and sessions issued under an exemption cannot be reused without it. Management login never accepts this exemption. Pending tickets expire after five minutes and do not authorize any application requests. Confirm the QR code using a six-digit code. Save the eight one-time recovery codes immediately. Each code substitutes for an authenticator code in an interactive login after a successful password check. A new enrollment invalidates the previous codes. Store only their verifiers in the database. Codes cannot complete enrollment or authenticate a TOTP-only host. API clients use actual TOTP codes.

Basic authentication is the standard browser protocol over HTTPS. On forced change, use the separate password-change tab and then reload the application. The change applies to the matched local list member. Management credentials are independent. Stream authorization uses the browser login page.

## Implementation and limits

- Login forms require Web Crypto with X25519 support. A one-use, 90-second challenge binds the encrypted fields to the browser’s CSRF cookie, portal session, scope, operation and client IP. The JavaScript and Ruby implementations use HKDF-SHA256 and AES-256-GCM. This additional protection applies to the HTML forms. TLS remains essential for scripts, cookies, Basic authentication and API clients.
- New passwords have a 10-character minimum and use Argon2id. Imported bcrypt verifiers remain usable. TOTP enrollment secrets and ephemeral private keys are encrypted with the installation key. Protect the database, backups and key separately.
- Ordinary sessions last up to 12 hours and end on restart. Remembered sessions use a 90-day browser cookie and an idle timeout renewed server-side at most hourly. The browser cookie itself expires 90 days after issuance. Stream enrollment never offers a remembered login. A stream grant is a separate, shorter browser lease.
- Ruby-Management reserves two simultaneous checks for management operations, two for host and stream forms, and two for HTTP Basic authentication. Management operations include console sign-in, API token issuance, two-factor verification and backup reauthentication. The six slots are fixed. Failed credentials retain a slot in their own group during the five-second delay.
- Management and public forms each have their own challenge counter per client IP and can each issue one challenge at a time within their reserved capacity. A shared client IP does not combine the two counters.
- A busy form returns HTTP 429 with a retry interval. A busy Basic handler denies authentication. Browsers may send Basic credentials on every request. Pages that load many assets concurrently may work better with a GUI login and session cookie. Verify real client IP resolution before deployment.
- Keep the management interface on a separate hostname. Only trusted administrators should operate the proxy and its application origins.

## Verification

From `app/`, run `bundle exec ruby test/identity_test.rb`. The Chromium smoke test uses a disposable data folder, local admin port 18444, the normal container startup command and bundled Tabler assets. Run `python test/browser.py` from `app/` in an isolated test environment containing the Ruby bundle, Nginx, Chromium and Python Playwright. It ignores TLS validation only for the temporary locally generated certificate.
